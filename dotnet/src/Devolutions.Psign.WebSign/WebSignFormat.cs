using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Json;

namespace Devolutions.Psign.WebSign;

/// <summary>Where a WebSign payload was found (Rust <c>WebSignCarrier</c>).</summary>
public enum WebSignCarrier
{
    /// <summary>Dedicated <c>WIN_CERTIFICATE</c> entry (<c>wRevision</c> 0x0300, type 0x0010).</summary>
    UnsignedEntry,

    /// <summary>Unauthenticated attribute of the first Authenticode SignerInfo.</summary>
    Pkcs7Attribute,
}

/// <summary>Semantic WebSign verification failures (Rust <c>WebSignVerifyError</c>).</summary>
public enum WebSignVerifyErrorKind
{
    /// <summary>The PE carries no WebSign payload.</summary>
    NotSigned,

    /// <summary>The Ed25519 signature does not verify against the supplied key.</summary>
    BadSignature,

    /// <summary>The signature verifies but the key's thumbprint differs from the embedded kid.</summary>
    KeyMismatch,
}

/// <summary>A semantic verification failure.</summary>
public sealed class WebSignVerifyException : PsignException
{
    public WebSignVerifyException(WebSignVerifyErrorKind kind)
        : base(Text(kind))
    {
        Kind = kind;
    }

    public WebSignVerifyErrorKind Kind { get; }

    public static string Text(WebSignVerifyErrorKind kind) => kind switch
    {
        WebSignVerifyErrorKind.NotSigned => "file has no WebSign signature",
        WebSignVerifyErrorKind.BadSignature => "signature verification failed",
        _ => "embedded key identifier does not match supplied public key",
    };
}

/// <summary>The fixed 352-byte WebSign payload.</summary>
public sealed record WebSignPayload(byte[] Signature, byte[] Kid, string KeyDomain)
{
    /// <summary>Base64url text form of the embedded kid.</summary>
    public string KidB64 => WebSignFormat.Base64UrlEncode(Kid);

    /// <summary>Parse and validate a raw 352-byte payload.</summary>
    public static WebSignPayload Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != WebSignFormat.PayloadLength)
        {
            throw new PsignException($"WebSign payload must be exactly {WebSignFormat.PayloadLength} bytes (got {bytes.Length})");
        }

        var signature = bytes[..64].ToArray();
        var kid = bytes.Slice(64, 32).ToArray();
        var domain = WebSignFormat.ParseKeyDomainField(bytes[96..]);
        return new WebSignPayload(signature, kid, domain);
    }

    /// <summary>Serialize to the fixed 352-byte layout.</summary>
    public byte[] ToBytes()
    {
        var output = new byte[WebSignFormat.PayloadLength];
        Signature.CopyTo(output, 0);
        Kid.CopyTo(output, 64);
        WebSignFormat.KeyDomainField(KeyDomain).CopyTo(output, 96);
        return output;
    }

    public bool Equals(WebSignPayload? other) =>
        other is not null && Signature.AsSpan().SequenceEqual(other.Signature) && Kid.AsSpan().SequenceEqual(other.Kid) && KeyDomain == other.KeyDomain;

    public override int GetHashCode() => HashCode.Combine(KeyDomain, Convert.ToHexString(Kid));
}

/// <summary>A payload found in a PE file.</summary>
public sealed record ExtractedWebSign(ushort FormatVersion, WebSignCarrier Carrier, WebSignPayload Payload);

/// <summary>Successful verification details.</summary>
public sealed record WebSignVerification(ExtractedWebSign Extracted, byte[] Digest);

/// <summary>A validated Ed25519 public JWK.</summary>
public sealed record WebSignPublicJwk(byte[] PublicKey, string Kid)
{
    public static WebSignPublicJwk FromPublicKey(byte[] publicKey) => new(publicKey, WebSignFormat.JwkThumbprintB64(publicKey));

    /// <summary>Compact JSON in the reference member order: <c>kty, crv, x, kid</c>.</summary>
    public string ToJson() =>
        $"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{WebSignFormat.Base64UrlEncode(PublicKey)}\",\"kid\":\"{Kid}\"}}";

    public bool Equals(WebSignPublicJwk? other) => other is not null && PublicKey.AsSpan().SequenceEqual(other.PublicKey) && Kid == other.Kid;

    public override int GetHashCode() => Kid.GetHashCode(StringComparison.Ordinal);
}

/// <summary>A validated key record (<c>/.well-known/webkeys/v1/&lt;kid&gt;</c>).</summary>
public sealed record WebKeyRecord(WebSignPublicJwk Jwk, string State, string? RevokedAt, string? RevocationReason, string? Description)
{
    public bool IsActive => State == "active";

    /// <summary>Compact JSON in the reference member order: <c>jwk</c>, <c>status</c>, optional <c>description</c>.</summary>
    public string ToJson()
    {
        var sb = new StringBuilder();
        sb.Append("{\"jwk\":").Append(Jwk.ToJson()).Append(",\"status\":{");
        if (IsActive)
        {
            sb.Append("\"state\":\"active\"");
        }
        else
        {
            sb.Append("\"state\":\"revoked\",\"revoked_at\":").Append(RustJson.String(RevokedAt!))
                .Append(",\"revocation_reason\":").Append(RustJson.String(RevocationReason!));
        }

        sb.Append('}');
        if (Description is not null)
        {
            sb.Append(",\"description\":").Append(RustJson.String(Description));
        }

        sb.Append('}');
        return sb.ToString();
    }

    /// <summary>Throw unless the key may be used for new trust decisions.</summary>
    public void EnsureActive()
    {
        if (!IsActive)
        {
            throw new PsignException($"key {Jwk.Kid} was revoked at {RevokedAt} ({RevocationReason})");
        }
    }
}

/// <summary>
/// WebSign (Ed25519 PE signatures bound to a DNS domain; <see href="https://sherief.fyi/post/websign/"/>). Port of Rust
/// <c>psign_websign</c>: payload layout, key-domain canonicalization, RFC 7638 thumbprints, key-record validation,
/// the PE digest, extraction / embedding / removal, and verification against a supplied key.
/// </summary>
public static class WebSignFormat
{
    public const string AttributeOid = "1.3.6.1.4.1.66218.1.1";
    public const int SignatureLength = 64;
    public const int KidLength = 32;
    public const int KeyDomainFieldLength = 256;
    public const int KeyDomainMaxLength = 253;
    public const int PayloadLength = 352;
    public const ushort UnsignedEntryRevision = 0x0300;
    public const ushort UnsignedEntryCertificateType = 0x0010;
    public const int UnsignedEntryHeaderLength = 12;
    public const ushort FormatVersion = 1;
    public const string WebKeyPathPrefix = "/.well-known/webkeys/v1/";

    /// <summary>DER encoding of <see cref="AttributeOid"/>.</summary>
    public static ReadOnlySpan<byte> AttributeOidDer => [0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x84, 0x83, 0x2A, 0x01, 0x01];

    /// <summary>Envelope magic <c>WEBSIGN\0</c>.</summary>
    public static ReadOnlySpan<byte> UnsignedEntryMagic => "WEBSIGN\0"u8;

    private const int UnsignedEntryLength = 8 + UnsignedEntryHeaderLength + PayloadLength;
    private static ReadOnlySpan<byte> SignedDataOidDer => [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];

    // ------------------------------------------------------------------------------------------------
    // Base64url and thumbprints
    // ------------------------------------------------------------------------------------------------

    public static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Strict unpadded base64url decode (Rust <c>URL_SAFE_NO_PAD</c> plus a canonical re-encode check).</summary>
    public static byte[] Base64UrlDecode(string text)
    {
        if (text.Length % 4 == 1 || text.Any(c => !(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_')))
        {
            throw new PsignException("invalid base64url data");
        }

        var standard = text.Replace('-', '+').Replace('_', '/');
        standard += (standard.Length % 4) switch { 2 => "==", 3 => "=", _ => string.Empty };
        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(standard);
        }
        catch (FormatException)
        {
            throw new PsignException("invalid base64url data");
        }

        if (Base64UrlEncode(bytes) != text)
        {
            throw new PsignException("invalid base64url data");
        }

        return bytes;
    }

    public static string JwkThumbprintInput(ReadOnlySpan<byte> publicKey) =>
        $"{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{Base64UrlEncode(publicKey)}\"}}";

    public static byte[] JwkThumbprint(ReadOnlySpan<byte> publicKey) => SHA256.HashData(Encoding.ASCII.GetBytes(JwkThumbprintInput(publicKey)));

    public static string JwkThumbprintB64(ReadOnlySpan<byte> publicKey) => Base64UrlEncode(JwkThumbprint(publicKey));

    public static byte[] DecodeKid(string kid)
    {
        byte[] bytes;
        try
        {
            bytes = Base64UrlDecode(kid);
        }
        catch (PsignException)
        {
            throw new PsignException("kid must be base64url");
        }

        return bytes.Length == KidLength ? bytes : throw new PsignException("kid must decode to 32 bytes");
    }

    // ------------------------------------------------------------------------------------------------
    // Key domain
    // ------------------------------------------------------------------------------------------------

    /// <summary>Lowercase (ASCII) and validate a key domain for signing.</summary>
    public static string CanonicalizeKeyDomain(string input)
    {
        var lowered = new string(input.Select(c => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c).ToArray());
        ValidateKeyDomain(lowered);
        return lowered;
    }

    /// <summary>Require an already-canonical ASCII hostname (validators never normalize).</summary>
    public static void ValidateKeyDomain(string domain)
    {
        int byteLength = Encoding.UTF8.GetByteCount(domain);
        if (byteLength == 0 || byteLength > KeyDomainMaxLength)
        {
            throw new PsignException("key domain must be a canonical ASCII hostname of 1 to 253 bytes");
        }

        if (IsIpv4Literal(domain))
        {
            throw new PsignException("key domain must not be an IP literal");
        }

        foreach (var label in domain.Split('.'))
        {
            if (label.Length == 0)
            {
                throw new PsignException("key domain must be a canonical ASCII hostname (empty label)");
            }

            if (Encoding.UTF8.GetByteCount(label) > 63)
            {
                throw new PsignException("key domain labels must be at most 63 characters");
            }

            if (label.StartsWith('-') || label.EndsWith('-'))
            {
                throw new PsignException("key domain labels must not begin or end with '-'");
            }

            if (!label.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-'))
            {
                throw new PsignException("key domain must be a canonical ASCII hostname (only a-z, 0-9, '-' and '.')");
            }
        }
    }

    private static bool IsIpv4Literal(string domain)
    {
        var parts = domain.Split('.');
        return parts.Length == 4 && parts.All(p => p.Length is > 0 and <= 3 && p.All(c => c is >= '0' and <= '9') && int.Parse(p, System.Globalization.CultureInfo.InvariantCulture) <= 255);
    }

    /// <summary>The 256-byte NUL-padded key-domain field.</summary>
    public static byte[] KeyDomainField(string domain)
    {
        ValidateKeyDomain(domain);
        var field = new byte[KeyDomainFieldLength];
        Encoding.ASCII.GetBytes(domain).CopyTo(field, 0);
        return field;
    }

    /// <summary>Parse the 256-byte NUL-padded key-domain field (exact padding, canonical hostname).</summary>
    public static string ParseKeyDomainField(ReadOnlySpan<byte> field)
    {
        int end = field.IndexOf((byte)0);
        if (end < 0)
        {
            throw new PsignException("embedded key domain is not NUL-terminated");
        }

        if (field[end..].ContainsAnyExcept((byte)0))
        {
            throw new PsignException("embedded key domain padding is not zero");
        }

        string domain;
        try
        {
            domain = new UTF8Encoding(false, true).GetString(field[..end]);
        }
        catch (DecoderFallbackException)
        {
            throw new PsignException("embedded key domain is not ASCII");
        }

        try
        {
            ValidateKeyDomain(domain);
        }
        catch (PsignException e)
        {
            throw new PsignException("embedded key domain is not canonical", e);
        }

        return domain;
    }

    public static string WebKeyUrl(string domain, string kid)
    {
        ValidateKeyDomain(domain);
        DecodeKid(kid);
        return $"https://{domain}{WebKeyPathPrefix}{kid}";
    }

    /// <summary>The 288-byte signed message: <c>digest || key_domain field</c>.</summary>
    public static byte[] SignedMessage(ReadOnlySpan<byte> digest, string keyDomain)
    {
        var message = new byte[32 + KeyDomainFieldLength];
        digest.CopyTo(message);
        KeyDomainField(keyDomain).CopyTo(message, 32);
        return message;
    }

    // ------------------------------------------------------------------------------------------------
    // PE layout and digest
    // ------------------------------------------------------------------------------------------------

    /// <summary>PE header offsets WebSign needs.</summary>
    public readonly record struct PeLayout(int ChecksumOffset, int SecurityDirOffset, int CertOffset, int CertSize);

    public static PeLayout Layout(ReadOnlySpan<byte> pe)
    {
        if (pe.Length < 0x40 || BinaryPrimitives.ReadUInt16LittleEndian(pe) != 0x5A4D)
        {
            throw new PsignException("not a PE file (missing MZ header)");
        }

        long peOffset = BinaryPrimitives.ReadUInt32LittleEndian(pe[0x3C..]);
        if (peOffset + 4 > pe.Length || !pe.Slice((int)peOffset, 4).SequenceEqual("PE\0\0"u8) || peOffset + 24 > pe.Length)
        {
            throw new PsignException("not a PE file (missing PE signature)");
        }

        int optional = (int)peOffset + 24;
        int dataDirs = optional + 2 <= pe.Length ? BinaryPrimitives.ReadUInt16LittleEndian(pe[optional..]) switch
        {
            0x10B => optional + 96,
            0x20B => optional + 112,
            _ => -1,
        } : -1;
        if (dataDirs < 0)
        {
            throw new PsignException("not a PE file (unknown optional header magic)");
        }

        int checksumOffset = optional + 64;
        int securityDirOffset = dataDirs + (4 * 8);
        if (securityDirOffset + 8 > pe.Length || checksumOffset + 4 > pe.Length)
        {
            throw new PsignException("PE file too small for its data directories");
        }

        // The security entry must lie inside the optional header the file declares; otherwise its
        // 8 bytes belong to the section table and must be neither excluded from the digest nor written.
        int sizeOfOptionalHeader = BinaryPrimitives.ReadUInt16LittleEndian(pe[((int)peOffset + 20)..]);
        uint numberOfRvaAndSizes = BinaryPrimitives.ReadUInt32LittleEndian(pe[(dataDirs - 4)..]);
        if (numberOfRvaAndSizes <= 4 || securityDirOffset + 8 > optional + sizeOfOptionalHeader)
        {
            throw new PsignException("PE optional header has no security data directory");
        }

        long certOffset = BinaryPrimitives.ReadUInt32LittleEndian(pe[securityDirOffset..]);
        long certSize = BinaryPrimitives.ReadUInt32LittleEndian(pe[(securityDirOffset + 4)..]);
        if (certSize == 0)
        {
            certOffset = 0;
        }
        else
        {
            if (certOffset + certSize > pe.Length)
            {
                throw new PsignException("certificate table extends past end of file");
            }

            if (certOffset < securityDirOffset + 8)
            {
                throw new PsignException("certificate table offset is invalid");
            }
        }

        return new PeLayout(checksumOffset, securityDirOffset, (int)certOffset, (int)certSize);
    }

    /// <summary>SHA-256 image digest WebSign signs (file order, minus CheckSum, security directory and cert table).</summary>
    public static byte[] PeDigest(ReadOnlySpan<byte> pe)
    {
        var layout = Layout(pe);
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        h.AppendData(pe[..layout.ChecksumOffset]);
        h.AppendData(pe[(layout.ChecksumOffset + 4)..layout.SecurityDirOffset]);
        int afterSecurity = layout.SecurityDirOffset + 8;
        if (layout.CertSize != 0)
        {
            if (layout.CertOffset > afterSecurity)
            {
                h.AppendData(pe[afterSecurity..layout.CertOffset]);
            }

            h.AppendData(pe[(layout.CertOffset + layout.CertSize)..]);
        }
        else
        {
            h.AppendData(pe[afterSecurity..]);
        }

        return h.GetHashAndReset();
    }

    // ------------------------------------------------------------------------------------------------
    // Certificate table
    // ------------------------------------------------------------------------------------------------

    private readonly record struct CertEntry(int Offset, int Length, int PaddedLength, ushort Revision, ushort CertType)
    {
        public ReadOnlySpan<byte> Body(ReadOnlySpan<byte> pe) => pe[(Offset + 8)..(Offset + Length)];

        public bool IsPkcs7 => Revision == 0x0200 && CertType == 0x0002;

        public bool IsWebSign => Revision == UnsignedEntryRevision && CertType == UnsignedEntryCertificateType;

        public bool IsV1WebSign(ReadOnlySpan<byte> pe)
        {
            var body = Body(pe);
            return IsWebSign && body.Length >= UnsignedEntryHeaderLength && body[..8].SequenceEqual(UnsignedEntryMagic)
                && BinaryPrimitives.ReadUInt16LittleEndian(body[8..]) == FormatVersion;
        }
    }

    private static int Align8(int n) => (n + 7) & ~7;

    private static (List<CertEntry> Entries, int End) CertEntries(ReadOnlySpan<byte> pe, PeLayout layout)
    {
        var entries = new List<CertEntry>();
        if (layout.CertSize == 0)
        {
            return (entries, 0);
        }

        if ((layout.CertOffset & 7) != 0 || (layout.CertSize & 7) != 0)
        {
            throw new PsignException("certificate table is not 8-byte aligned");
        }

        int end = layout.CertOffset + layout.CertSize;
        int cursor = layout.CertOffset;
        while (cursor < end)
        {
            int remaining = end - cursor;
            if (remaining < 8)
            {
                throw new PsignException("certificate table contains a truncated WIN_CERTIFICATE header");
            }

            long length = BinaryPrimitives.ReadUInt32LittleEndian(pe[cursor..]);
            if (length < 8 || length > remaining)
            {
                throw new PsignException("invalid WIN_CERTIFICATE length");
            }

            int padded = Align8((int)length);
            if (padded > remaining)
            {
                throw new PsignException("WIN_CERTIFICATE padding extends past the certificate table");
            }

            entries.Add(new CertEntry(cursor, (int)length, padded, BinaryPrimitives.ReadUInt16LittleEndian(pe[(cursor + 4)..]), BinaryPrimitives.ReadUInt16LittleEndian(pe[(cursor + 6)..])));
            cursor += padded;
        }

        return (entries, cursor);
    }

    /// <summary>The unsigned-PE carrier <c>WIN_CERTIFICATE</c> entry (header, envelope, payload, padding).</summary>
    public static byte[] UnsignedEntryBytes(ReadOnlySpan<byte> payload)
    {
        var entry = new byte[Align8(UnsignedEntryLength)];
        BinaryPrimitives.WriteUInt32LittleEndian(entry, UnsignedEntryLength);
        BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(4), UnsignedEntryRevision);
        BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(6), UnsignedEntryCertificateType);
        UnsignedEntryMagic.CopyTo(entry.AsSpan(8));
        BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(16), FormatVersion);
        BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(18), PayloadLength);
        payload.CopyTo(entry.AsSpan(20));
        return entry;
    }

    private static WebSignPayload? ParseUnsignedEntryBody(ReadOnlySpan<byte> body)
    {
        if (body.Length < UnsignedEntryHeaderLength || !body[..8].SequenceEqual(UnsignedEntryMagic))
        {
            return null;
        }

        if (BinaryPrimitives.ReadUInt16LittleEndian(body[8..]) != FormatVersion)
        {
            return null;
        }

        if (BinaryPrimitives.ReadUInt16LittleEndian(body[10..]) != PayloadLength || body.Length != UnsignedEntryHeaderLength + PayloadLength)
        {
            throw new PsignException("WebSign unsigned entry has an invalid payload length");
        }

        return WebSignPayload.Parse(body[UnsignedEntryHeaderLength..]);
    }

    // ------------------------------------------------------------------------------------------------
    // Minimal DER walker (same rules as the Rust module)
    // ------------------------------------------------------------------------------------------------

    private readonly record struct Tlv(byte Tag, int Start, int ContentStart, int End)
    {
        public int Length => End - Start;
    }

    private static Tlv ParseTlv(ReadOnlySpan<byte> data, int start, int limit)
    {
        if (limit - start < 2)
        {
            throw new PsignException("truncated DER element");
        }

        byte tag = data[start];
        if ((tag & 0x1F) == 0x1F)
        {
            throw new PsignException("multi-byte DER tags are not supported");
        }

        byte first = data[start + 1];
        int header;
        long len;
        if ((first & 0x80) == 0)
        {
            header = 2;
            len = first;
        }
        else
        {
            int n = first & 0x7F;
            if (n == 0 || n > 4 || limit - start < 2 + n)
            {
                throw new PsignException("unsupported DER length encoding");
            }

            len = 0;
            for (int i = 0; i < n; i++)
            {
                len = (len << 8) | data[start + 2 + i];
            }

            header = 2 + n;
        }

        if (header + len > limit - start)
        {
            throw new PsignException("DER element length exceeds its container");
        }

        return new Tlv(tag, start, start + header, start + header + (int)len);
    }

    private static List<Tlv> Children(ReadOnlySpan<byte> data, int start, int end)
    {
        var list = new List<Tlv>();
        int pos = start;
        while (pos < end)
        {
            var t = ParseTlv(data, pos, end);
            list.Add(t);
            pos = t.End;
        }

        return list;
    }

    private static byte[] DerTlv(byte tag, ReadOnlySpan<byte> content)
    {
        var length = Devolutions.Psign.Core.Asn1.Der.EncodeLength(content.Length);
        var output = new byte[1 + length.Length + content.Length];
        output[0] = tag;
        length.CopyTo(output, 1);
        content.CopyTo(output.AsSpan(1 + length.Length));
        return output;
    }

    /// <summary><c>Attribute ::= SEQUENCE { OID, SET { OCTET STRING payload } }</c>.</summary>
    public static byte[] AttributeDer(ReadOnlySpan<byte> payload)
    {
        var set = DerTlv(0x31, DerTlv(0x04, payload));
        return DerTlv(0x30, [.. AttributeOidDer, .. set]);
    }

    private sealed class SignedDataParts
    {
        public required byte[] ContentType { get; init; }

        public required List<byte[]> Prefix { get; init; }

        public required List<(int Start, int ContentStart, int End)> SignerInfos { get; init; }

        public required byte[] Source { get; init; }
    }

    private static SignedDataParts ParseSignedData(byte[] pkcs7)
    {
        var outer = ParseTlv(pkcs7, 0, pkcs7.Length);
        if (outer.Tag != 0x30)
        {
            throw new PsignException("PKCS#7 ContentInfo is not a SEQUENCE");
        }

        var ci = Children(pkcs7, outer.ContentStart, outer.End);
        if (ci.Count != 2 || !pkcs7.AsSpan(ci[0].Start, ci[0].Length).SequenceEqual(SignedDataOidDer) || ci[1].Tag != 0xA0)
        {
            throw new PsignException("PKCS#7 is not signedData");
        }

        var sd = ParseTlv(pkcs7, ci[1].ContentStart, ci[1].End);
        if (sd.Tag != 0x30 || sd.End != ci[1].End)
        {
            throw new PsignException("failed to parse signedData");
        }

        var children = Children(pkcs7, sd.ContentStart, sd.End);
        if (children.Count == 0)
        {
            throw new PsignException("empty signedData");
        }

        var set = children[^1];
        if (set.Tag != 0x31 || children.Count - 1 < 3)
        {
            throw new PsignException("failed to parse signedData signerInfos");
        }

        var signers = Children(pkcs7, set.ContentStart, set.End);
        if (signers.Count == 0 || signers.Any(s => s.Tag != 0x30))
        {
            throw new PsignException("signedData has no SignerInfo");
        }

        return new SignedDataParts
        {
            ContentType = pkcs7.AsSpan(ci[0].Start, ci[0].Length).ToArray(),
            Prefix = children.Take(children.Count - 1).Select(c => pkcs7.AsSpan(c.Start, c.Length).ToArray()).ToList(),
            SignerInfos = signers.Select(s => (s.Start, s.ContentStart, s.End)).ToList(),
            Source = pkcs7,
        };
    }

    private static (List<byte[]> Head, List<byte[]> Attrs) SplitSignerInfo(byte[] data, (int Start, int ContentStart, int End) signer)
    {
        var children = Children(data, signer.ContentStart, signer.End);
        if (children.Count < 5)
        {
            throw new PsignException("failed to parse SignerInfo");
        }

        var last = children[^1];
        if (last.Tag == 0xA1)
        {
            var attrs = Children(data, last.ContentStart, last.End);
            if (attrs.Any(a => a.Tag != 0x30))
            {
                throw new PsignException("invalid unauthenticated attribute encoding");
            }

            return (children.Take(children.Count - 1).Select(c => data.AsSpan(c.Start, c.Length).ToArray()).ToList(),
                attrs.Select(a => data.AsSpan(a.Start, a.Length).ToArray()).ToList());
        }

        return (children.Select(c => data.AsSpan(c.Start, c.Length).ToArray()).ToList(), []);
    }

    private static bool AttributeIsWebSign(byte[] attr)
    {
        try
        {
            var seq = ParseTlv(attr, 0, attr.Length);
            var oid = ParseTlv(attr, seq.ContentStart, seq.End);
            return attr.AsSpan(oid.Start, oid.Length).SequenceEqual(AttributeOidDer);
        }
        catch (PsignException)
        {
            return false;
        }
    }

    private static WebSignPayload DecodeAttributeValue(byte[] data, Tlv value)
    {
        if (value.Tag == 0x04)
        {
            return WebSignPayload.Parse(data.AsSpan(value.ContentStart, value.End - value.ContentStart));
        }

        if ((value.Tag & 0x20) != 0)
        {
            var inner = ParseTlv(data, value.ContentStart, value.End);
            if (inner.Tag == 0x04 && inner.End == value.End)
            {
                RequireDerLength(inner);
                return WebSignPayload.Parse(data.AsSpan(inner.ContentStart, inner.End - inner.ContentStart));
            }
        }

        throw new PsignException("WebSign attribute value is not an OCTET STRING");
    }

    /// <summary>Rejects a non-minimal length encoding (DER requires the shortest form).</summary>
    private static void RequireDerLength(Tlv tlv)
    {
        int contentLength = tlv.End - tlv.ContentStart;
        if (tlv.ContentStart - tlv.Start != 1 + Devolutions.Psign.Core.Asn1.Der.EncodeLength(contentLength).Length)
        {
            throw new PsignException("WebSign attribute is not DER encoded");
        }
    }

    private static WebSignPayload? PayloadFromPkcs7(byte[] pkcs7)
    {
        var parts = ParseSignedData(pkcs7);
        var (_, attrs) = SplitSignerInfo(pkcs7, parts.SignerInfos[0]);
        WebSignPayload? found = null;
        foreach (var attr in attrs.Where(AttributeIsWebSign))
        {
            if (found is not null)
            {
                throw new PsignException("SignerInfo carries more than one WebSign attribute");
            }

            var seq = ParseTlv(attr, 0, attr.Length);
            var fields = Children(attr, seq.ContentStart, seq.End);
            if (fields.Count != 2 || fields[1].Tag != 0x31)
            {
                throw new PsignException("invalid WebSign attribute encoding");
            }

            var values = Children(attr, fields[1].ContentStart, fields[1].End);
            if (values.Count != 1)
            {
                throw new PsignException("WebSign attribute must carry exactly one value");
            }

            foreach (var tlv in new[] { seq, fields[1], values[0] })
            {
                RequireDerLength(tlv);
            }

            found = DecodeAttributeValue(attr, values[0]);
        }

        return found;
    }

    private static byte[] RebuildSignedData(SignedDataParts parts, byte[] firstSigner)
    {
        var signerInfos = new List<byte> { };
        signerInfos.AddRange(firstSigner);
        foreach (var other in parts.SignerInfos.Skip(1))
        {
            signerInfos.AddRange(parts.Source.AsSpan(other.Start, other.End - other.Start).ToArray());
        }

        var sd = parts.Prefix.SelectMany(p => p).Concat(DerTlv(0x31, signerInfos.ToArray())).ToArray();
        var ci = parts.ContentType.Concat(DerTlv(0xA0, DerTlv(0x30, sd))).ToArray();
        return DerTlv(0x30, ci);
    }

    /// <summary>X.690 §11.6 <c>SET OF</c> order: octet-string comparison, the shorter padded with trailing zeros.</summary>
    private static int DerSetOrder(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        int length = Math.Max(a.Length, b.Length);
        for (int i = 0; i < length; i++)
        {
            int x = i < a.Length ? a[i] : 0;
            int y = i < b.Length ? b[i] : 0;
            if (x != y)
            {
                return x.CompareTo(y);
            }
        }

        return 0;
    }

    /// <summary>First SignerInfo rebuilt with <paramref name="unsignedAttrs"/> (the <c>[1]</c> field omitted when empty).</summary>
    private static byte[] BuildFirstSigner(List<byte[]> head, List<byte[]> unsignedAttrs)
    {
        var signer = head.SelectMany(h => h).ToList();
        if (unsignedAttrs.Count > 0)
        {
            signer.AddRange(DerTlv(0xA1, unsignedAttrs.SelectMany(a => a).ToArray()));
        }

        return DerTlv(0x30, signer.ToArray());
    }

    /// <summary>
    /// Place the WebSign attribute in the first SignerInfo, replacing any existing one, at its DER
    /// <c>SET OF</c> position (before the first attribute that sorts after it; the others keep their order).
    /// </summary>
    public static byte[] EmbedPayloadInPkcs7(byte[] pkcs7, ReadOnlySpan<byte> payload)
    {
        var parts = ParseSignedData(pkcs7);
        var attribute = AttributeDer(payload);
        var (head, attrs) = SplitSignerInfo(pkcs7, parts.SignerInfos[0]);
        var unauth = attrs.Where(a => !AttributeIsWebSign(a)).ToList();
        int position = unauth.FindIndex(a => DerSetOrder(a, attribute) > 0);
        unauth.Insert(position < 0 ? unauth.Count : position, attribute);
        return RebuildSignedData(parts, BuildFirstSigner(head, unauth));
    }

    /// <summary><paramref name="pkcs7"/> without WebSign attributes in its first SignerInfo, or <c>null</c> when it has none.</summary>
    private static byte[]? StripWebSignFromPkcs7(byte[] pkcs7)
    {
        if (!TryParseSignedData(pkcs7))
        {
            return null;
        }

        var parts = ParseSignedData(pkcs7);
        var (head, attrs) = SplitSignerInfo(pkcs7, parts.SignerInfos[0]);
        if (!attrs.Any(AttributeIsWebSign))
        {
            return null;
        }

        return RebuildSignedData(parts, BuildFirstSigner(head, attrs.Where(a => !AttributeIsWebSign(a)).ToList()));
    }

    private static bool Pkcs7HasWebSignAttribute(byte[] pkcs7)
    {
        try
        {
            var parts = ParseSignedData(pkcs7);
            return SplitSignerInfo(pkcs7, parts.SignerInfos[0]).Attrs.Any(AttributeIsWebSign);
        }
        catch (PsignException)
        {
            return false;
        }
    }

    /// <summary>The carrier entry: the first PKCS#7 entry that parses as signedData (-1 when none).</summary>
    private static int PrimaryPkcs7Index(byte[] pe, List<CertEntry> entries) =>
        entries.FindIndex(e => e.IsPkcs7 && TryParseSignedData(e.Body(pe).ToArray()));

    private static bool TryParseSignedData(byte[] body)
    {
        try
        {
            ParseSignedData(body);
            return true;
        }
        catch (PsignException)
        {
            return false;
        }
    }

    // ------------------------------------------------------------------------------------------------
    // Extraction / embedding / removal
    // ------------------------------------------------------------------------------------------------

    /// <summary>Find the WebSign payload; <c>null</c> when absent, throws for malformed carriers or duplicates.</summary>
    public static ExtractedWebSign? Extract(byte[] pe)
    {
        var layout = Layout(pe);
        var (entries, _) = CertEntries(pe, layout);
        int primaryPkcs7 = PrimaryPkcs7Index(pe, entries);
        ExtractedWebSign? found = null;
        for (int i = 0; i < entries.Count; i++)
        {
            var entry = entries[i];
            WebSignPayload? payload = null;
            var carrier = WebSignCarrier.UnsignedEntry;
            if (entry.IsWebSign)
            {
                payload = ParseUnsignedEntryBody(entry.Body(pe));
            }
            else if (i == primaryPkcs7)
            {
                payload = PayloadFromPkcs7(entry.Body(pe).ToArray());
                carrier = WebSignCarrier.Pkcs7Attribute;
            }
            else if (entry.IsPkcs7 && Pkcs7HasWebSignAttribute(entry.Body(pe).ToArray()))
            {
                // Only the first signedData entry is a carrier (the one embedding writes to).
                throw new PsignException("WebSign attribute found outside the first Authenticode signature");
            }

            if (payload is not null)
            {
                if (found is not null)
                {
                    throw new PsignException("PE carries more than one WebSign payload for format version 1");
                }

                found = new ExtractedWebSign(FormatVersion, carrier, payload);
            }
        }

        return found;
    }

    /// <summary>Zero-pad an unsigned PE to an 8-byte boundary so its digest is final.</summary>
    public static byte[] PrepareForSigning(byte[] pe)
    {
        var layout = Layout(pe);
        if (layout.CertSize == 0 && pe.Length % 8 != 0)
        {
            var padded = new byte[Align8(pe.Length)];
            pe.CopyTo(padded, 0);
            return padded;
        }

        return pe;
    }

    private static void PushRewrittenEntry(List<byte> table, CertEntry entry, byte[] body)
    {
        int start = table.Count;
        int exact = 8 + body.Length;
        int length = entry.Length % 8 == 0 ? Align8(exact) : exact;
        Span<byte> header = stackalloc byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)length);
        BinaryPrimitives.WriteUInt16LittleEndian(header[4..], entry.Revision);
        BinaryPrimitives.WriteUInt16LittleEndian(header[6..], entry.CertType);
        table.AddRange(header.ToArray());
        table.AddRange(body);
        while (table.Count < start + Align8(exact))
        {
            table.Add(0);
        }
    }

    private static byte[] Splice(byte[] pe, PeLayout layout, byte[] table, bool clearTable)
    {
        var output = new List<byte>(pe.Length + table.Length);
        output.AddRange(pe.AsSpan(0, layout.CertOffset).ToArray());
        output.AddRange(table);
        output.AddRange(pe.AsSpan(layout.CertOffset + layout.CertSize).ToArray());
        var bytes = output.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(layout.SecurityDirOffset), clearTable ? 0u : (uint)layout.CertOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(layout.SecurityDirOffset + 4), (uint)table.Length);
        return bytes;
    }

    /// <summary>Embed <paramref name="payload"/> into a PE prepared with <see cref="PrepareForSigning"/>.</summary>
    public static byte[] Embed(byte[] pe, ReadOnlySpan<byte> payload)
    {
        var layout = Layout(pe);
        var newEntry = UnsignedEntryBytes(payload);
        if (layout.CertSize == 0)
        {
            if (pe.Length % 8 != 0)
            {
                throw new PsignException("unsigned PE must be prepared (8-byte aligned) before embedding WebSign");
            }

            var output = new byte[pe.Length + newEntry.Length];
            pe.CopyTo(output, 0);
            newEntry.CopyTo(output, pe.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(layout.SecurityDirOffset), (uint)pe.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(layout.SecurityDirOffset + 4), (uint)newEntry.Length);
            return output;
        }

        var (entries, entriesEnd) = CertEntries(pe, layout);
        int pkcs7Index = PrimaryPkcs7Index(pe, entries);
        var table = new List<byte>();
        bool placed = false;
        for (int i = 0; i < entries.Count; i++)
        {
            var entry = entries[i];
            if (i == pkcs7Index)
            {
                PushRewrittenEntry(table, entry, EmbedPayloadInPkcs7(entry.Body(pe).ToArray(), payload));
                placed = true;
            }
            else if (entry.IsV1WebSign(pe))
            {
                if (pkcs7Index < 0 && !placed)
                {
                    table.AddRange(newEntry);
                    placed = true;
                }
            }
            else if (entry.IsPkcs7 && StripWebSignFromPkcs7(entry.Body(pe).ToArray()) is { } stripped)
            {
                // A stray attribute in a later signature would duplicate the payload.
                PushRewrittenEntry(table, entry, stripped);
            }
            else
            {
                table.AddRange(pe.AsSpan(entry.Offset, entry.PaddedLength).ToArray());
            }
        }

        if (!placed)
        {
            table.AddRange(newEntry);
        }

        table.AddRange(pe.AsSpan(entriesEnd, layout.CertOffset + layout.CertSize - entriesEnd).ToArray());
        return Splice(pe, layout, table.ToArray(), clearTable: false);
    }

    /// <summary>Remove version-1 carrier entries and WebSign attributes; returns the image and whether anything changed.</summary>
    public static (byte[] Image, bool Removed) Remove(byte[] pe)
    {
        var layout = Layout(pe);
        if (layout.CertSize == 0)
        {
            return (pe, false);
        }

        var (entries, entriesEnd) = CertEntries(pe, layout);
        var table = new List<byte>();
        bool removed = false;
        foreach (var entry in entries)
        {
            if (entry.IsV1WebSign(pe))
            {
                removed = true;
                continue;
            }

            if (entry.IsPkcs7 && StripWebSignFromPkcs7(entry.Body(pe).ToArray()) is { } stripped)
            {
                PushRewrittenEntry(table, entry, stripped);
                removed = true;
                continue;
            }

            table.AddRange(pe.AsSpan(entry.Offset, entry.PaddedLength).ToArray());
        }

        if (!removed)
        {
            return (pe, false);
        }

        table.AddRange(pe.AsSpan(entriesEnd, layout.CertOffset + layout.CertSize - entriesEnd).ToArray());
        return (Splice(pe, layout, table.ToArray(), clearTable: table.Count == 0), true);
    }

    // ------------------------------------------------------------------------------------------------
    // Verification
    // ------------------------------------------------------------------------------------------------

    /// <summary>Strict Ed25519 verification (Rust <c>verify_strict</c> rules).</summary>
    public static bool VerifyEd25519(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature) =>
        Ed25519.Verify(publicKey, message, signature);

    /// <summary>Verify the WebSign signature of <paramref name="pe"/> against <paramref name="publicKey"/> (offline).</summary>
    public static WebSignVerification Verify(byte[] pe, ReadOnlySpan<byte> publicKey)
    {
        var extracted = Extract(pe) ?? throw new WebSignVerifyException(WebSignVerifyErrorKind.NotSigned);
        var digest = PeDigest(pe);
        var message = SignedMessage(digest, extracted.Payload.KeyDomain);
        if (!Ed25519.Verify(publicKey, message, extracted.Payload.Signature))
        {
            throw new WebSignVerifyException(WebSignVerifyErrorKind.BadSignature);
        }

        if (!JwkThumbprint(publicKey).AsSpan().SequenceEqual(extracted.Payload.Kid))
        {
            throw new WebSignVerifyException(WebSignVerifyErrorKind.KeyMismatch);
        }

        return new WebSignVerification(extracted, digest);
    }

    // ------------------------------------------------------------------------------------------------
    // JWKs and key records
    // ------------------------------------------------------------------------------------------------

    /// <summary>Allowed <c>revocation_reason</c> values.</summary>
    public static readonly string[] RevocationReasons = ["rotation", "compromised", "policy"];

    /// <summary>JSON object members, last duplicate wins, sorted like serde_json's <c>BTreeMap</c>.</summary>
    public static SortedDictionary<string, JsonElement> ParseJsonObject(string json, string what)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(json);
        }
        catch (JsonException)
        {
            throw new PsignException($"invalid {what} JSON");
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new PsignException($"{what} must be a JSON object");
            }

            return ToMap(doc.RootElement.Clone());
        }
    }

    private static SortedDictionary<string, JsonElement> ToMap(JsonElement obj)
    {
        var map = new SortedDictionary<string, JsonElement>(RustJson.Utf8Comparer);
        foreach (var p in obj.EnumerateObject())
        {
            map[p.Name] = p.Value;
        }

        return map;
    }

    private static void RequireOnlyMembers(SortedDictionary<string, JsonElement> obj, string[] allowed, string what)
    {
        var extra = obj.Keys.FirstOrDefault(k => !allowed.Contains(k));
        if (extra is not null)
        {
            throw new PsignException($"{what} contains unexpected member \"{extra}\"");
        }
    }

    private static string StrMember(SortedDictionary<string, JsonElement> obj, string name, string what)
    {
        if (!obj.TryGetValue(name, out var value))
        {
            throw new PsignException($"{what} is missing \"{name}\"");
        }

        return value.ValueKind == JsonValueKind.String ? value.GetString()! : throw new PsignException($"{what} member \"{name}\" must be a string");
    }

    /// <summary>Validate the public members of an Ed25519 JWK object; <paramref name="extraAllowed"/> lists extra members.</summary>
    public static WebSignPublicJwk ParseJwkObject(SortedDictionary<string, JsonElement> obj, params string[] extraAllowed)
    {
        RequireOnlyMembers(obj, ["kty", "crv", "x", "kid", .. extraAllowed], "JWK");
        if (StrMember(obj, "kty", "JWK") != "OKP")
        {
            throw new PsignException("JWK kty must be OKP");
        }

        if (StrMember(obj, "crv", "JWK") != "Ed25519")
        {
            throw new PsignException("JWK crv must be Ed25519");
        }

        byte[] x;
        try
        {
            x = Base64UrlDecode(StrMember(obj, "x", "JWK"));
        }
        catch (PsignException e) when (e.Message == "invalid base64url data")
        {
            throw new PsignException("JWK x must be base64url");
        }

        if (x.Length != 32)
        {
            throw new PsignException("JWK x must decode to 32 bytes");
        }

        if (!Ed25519.IsValidPublicKey(x))
        {
            throw new PsignException("JWK x is not a valid Ed25519 public key");
        }

        var kid = StrMember(obj, "kid", "JWK");
        var expected = JwkThumbprintB64(x);
        if (kid != expected)
        {
            throw new PsignException("JWK kid does not match computed thumbprint");
        }

        return new WebSignPublicJwk(x, expected);
    }

    public static WebSignPublicJwk ParsePublicJwk(string json) => ParseJwkObject(ParseJsonObject(json, "JWK"));

    /// <summary>Validate an RFC 3339 UTC timestamp <c>YYYY-MM-DDTHH:MM:SS[.fraction]Z</c>.</summary>
    public static void ValidateRfc3339Utc(string value)
    {
        static PsignException Err() => new("revoked_at must be an RFC 3339 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)");
        if (value.Length < 20 || value[^1] != 'Z' || !value.All(char.IsAscii))
        {
            throw Err();
        }

        if (value[4] != '-' || value[7] != '-' || value[10] != 'T' || value[13] != ':' || value[16] != ':')
        {
            throw Err();
        }

        int? Digits(int start, int length)
        {
            var s = value.Substring(start, length);
            return s.All(c => c is >= '0' and <= '9') ? int.Parse(s, System.Globalization.CultureInfo.InvariantCulture) : null;
        }

        var (year, month, day, hour, minute, second) = (Digits(0, 4), Digits(5, 2), Digits(8, 2), Digits(11, 2), Digits(14, 2), Digits(17, 2));
        if (year is null || month is null || day is null || hour is null || minute is null || second is null)
        {
            throw Err();
        }

        var rest = value[19..^1];
        if (rest.Length != 0 && !(rest.Length >= 2 && rest[0] == '.' && rest[1..].All(c => c is >= '0' and <= '9')))
        {
            throw Err();
        }

        if (month is < 1 or > 12 || year == 0 || day == 0 || day > DateTime.DaysInMonth(year.Value, month.Value) || hour > 23 || minute > 59 || second > 59)
        {
            throw Err();
        }
    }

    /// <summary>Parse and validate a key record; <paramref name="expectedKid"/> is the URL kid when known.</summary>
    public static WebKeyRecord ParseWebKeyRecord(string json, string? expectedKid)
    {
        var obj = ParseJsonObject(json, "key record");
        RequireOnlyMembers(obj, ["jwk", "status", "description"], "key record");
        if (!obj.TryGetValue("jwk", out var jwkElement))
        {
            throw new PsignException("key record is missing \"jwk\"");
        }

        if (jwkElement.ValueKind != JsonValueKind.Object)
        {
            throw new PsignException("key record member \"jwk\" must be an object");
        }

        var jwk = ParseJwkObject(ToMap(jwkElement));
        if (expectedKid is not null && jwk.Kid != expectedKid)
        {
            throw new PsignException($"key record kid {jwk.Kid} does not match requested kid {expectedKid}");
        }

        if (!obj.TryGetValue("status", out var statusElement))
        {
            throw new PsignException("key record is missing \"status\"");
        }

        if (statusElement.ValueKind != JsonValueKind.Object)
        {
            throw new PsignException("key record member \"status\" must be an object");
        }

        var status = ToMap(statusElement);
        RequireOnlyMembers(status, ["state", "revoked_at", "revocation_reason"], "key record status");
        var state = StrMember(status, "state", "key record status");
        string? revokedAt = null;
        string? reason = null;
        switch (state)
        {
            case "active":
                if (status.ContainsKey("revoked_at") || status.ContainsKey("revocation_reason"))
                {
                    throw new PsignException("revoked_at and revocation_reason are only allowed when state is revoked");
                }

                break;
            case "revoked":
                revokedAt = StrMember(status, "revoked_at", "key record status");
                ValidateRfc3339Utc(revokedAt);
                reason = StrMember(status, "revocation_reason", "key record status");
                if (!RevocationReasons.Contains(reason))
                {
                    throw new PsignException("revocation_reason must be one of rotation, compromised, policy");
                }

                break;
            default:
                throw new PsignException($"key record status.state \"{state}\" is not active or revoked");
        }

        string? description = null;
        if (obj.TryGetValue("description", out var d))
        {
            description = d.ValueKind == JsonValueKind.String ? d.GetString() : throw new PsignException("key record member \"description\" must be a string");
        }

        return new WebKeyRecord(jwk, state, revokedAt, reason, description);
    }

    /// <summary>Apply the spec's HTTP status / content-type rules to a key-record response.</summary>
    public static WebKeyRecord InterpretWebKeyResponse(int status, string? contentType, byte[] body, string kid)
    {
        switch (status)
        {
            case 200:
                break;
            case 404:
                throw new PsignException($"no key record exists for kid {kid} (HTTP 404)");
            case 503:
                throw new PsignException($"key record for kid {kid} is temporarily unavailable (HTTP 503)");
            default:
                throw new PsignException($"key record request for kid {kid} failed with HTTP {status}");
        }

        var mediaType = contentType?.Split(';')[0].Trim().ToLowerInvariant();
        if (mediaType != "application/json")
        {
            throw new PsignException("key record Content-Type must be application/json");
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(body);
        }
        catch (DecoderFallbackException)
        {
            throw new PsignException("key record is not UTF-8");
        }

        return ParseWebKeyRecord(text, kid);
    }

    /// <summary>Verification key from JSON: public JWK, private JWK (d ignored) or an active key record.</summary>
    public static (WebSignPublicJwk Jwk, WebKeyRecord? Record) ParseVerificationKeyJson(string json)
    {
        var obj = ParseJsonObject(json, "key");
        if (obj.ContainsKey("jwk"))
        {
            var record = ParseWebKeyRecord(json, null);
            record.EnsureActive();
            return (record.Jwk, record);
        }

        return (ParseJwkObject(obj, "d"), null);
    }
}
