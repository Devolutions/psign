using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Cms;
using Devolutions.Psign.Core.Crypto;
using Devolutions.Psign.Core.X509;
using Devolutions.Psign.Signing.Internal;

namespace Devolutions.Psign.Signing.Keys;

/// <summary>
/// A pure ML-DSA (FIPS 204; ML-DSA-44/65/87) private key in seed and/or expanded form (port of Rust
/// <c>psign_signing::ml_dsa_key::MlDsaPrivateKey</c>).
/// </summary>
/// <remarks>
/// PKCS#8 <c>PrivateKeyInfo</c> carries the <c>id-ml-dsa-*</c> algorithm (parameters absent) and the RFC 9881
/// <c>ML-DSA-PrivateKey</c> CHOICE inside <c>privateKey</c>: <c>seed [0] IMPLICIT OCTET STRING (SIZE (32))</c>,
/// <c>expandedKey OCTET STRING</c>, or <c>both SEQUENCE { seed, expandedKey }</c>. All three forms are accepted (plus the
/// bare 32-byte seed and bare expanded key written by early implementations); keys are written back in the compact
/// <c>seed</c> form when the seed is known, otherwise as <c>expandedKey</c>. Signatures use the FIPS 204 deterministic
/// variant with an empty context string, so Rust and C# signatures can be compared byte for byte.
/// </remarks>
public sealed class MlDsaPrivateKey
{
    private const string ProbeMessage = "psign ML-DSA expanded key consistency probe";

    private readonly byte[]? _seed;
    private readonly byte[] _expanded;
    private readonly byte[] _publicKey;

    private MlDsaPrivateKey(MlDsaParameterSet set, byte[]? seed, byte[] expanded, byte[] publicKey)
    {
        ParameterSet = set;
        _seed = seed;
        _expanded = expanded;
        _publicKey = publicKey;
    }

    /// <summary>Parameter set.</summary>
    public MlDsaParameterSet ParameterSet { get; }

    /// <summary>The 32-byte seed (<c>ξ</c>), when known (a copy).</summary>
    public byte[]? Seed => _seed?.ToArray();

    /// <summary>Encoded public key (<c>pkEncode</c>; a copy).</summary>
    public byte[] PublicKey => _publicKey.ToArray();

    /// <summary><c>SignerInfo.signatureAlgorithm</c> / certificate <c>signatureAlgorithm</c> (absent parameters).</summary>
    public AlgorithmIdentifier SignatureAlgorithm => MlDsaX509.AlgorithmIdentifier(ParameterSet);

    /// <summary>Derive a key from a 32-byte FIPS 204 seed (<c>ξ</c>).</summary>
    public static MlDsaPrivateKey FromSeed(MlDsaParameterSet set, ReadOnlySpan<byte> seed)
    {
        if (seed.Length != 32)
        {
            throw new PsignException($"{MlDsaX509.Name(set)} private key seed must be 32 bytes");
        }

        var (publicKey, expanded) = MlDsa.GenerateKeyFromSeed(set, seed);
        return new MlDsaPrivateKey(set, seed.ToArray(), expanded, publicKey);
    }

    /// <summary>Generate a fresh key from the operating-system RNG.</summary>
    public static MlDsaPrivateKey Generate(MlDsaParameterSet set)
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        try
        {
            return FromSeed(set, seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>
    /// Decode an expanded (<c>skEncode</c>) private key. The key is checked for internal consistency by signing and
    /// verifying a probe message, since the expanded form is not self-validating.
    /// </summary>
    public static MlDsaPrivateKey FromExpandedBytes(MlDsaParameterSet set, ReadOnlySpan<byte> bytes)
    {
        var expectedLength = MlDsa.PrivateKeySize(set);
        if (bytes.Length != expectedLength)
        {
            throw new PsignException($"{MlDsaX509.Name(set)} expanded private key must be {expectedLength} bytes (got {bytes.Length})");
        }

        byte[] publicKey;
        try
        {
            publicKey = MlDsa.PublicKeyFromExpandedKey(set, bytes);
        }
        catch (ArgumentException)
        {
            throw new PsignException("ML-DSA expanded private key is malformed");
        }
        catch (CryptographicException e)
        {
            throw new PsignException("ML-DSA expanded private key is internally inconsistent", e);
        }

        var key = new MlDsaPrivateKey(set, null, bytes.ToArray(), publicKey);
        var probe = Encoding.ASCII.GetBytes(ProbeMessage);
        var signature = key.Sign(probe);
        try
        {
            MlDsaX509.Verify(set, publicKey, probe, signature);
        }
        catch (PsignException e)
        {
            throw new PsignException("ML-DSA expanded private key is internally inconsistent", e);
        }

        return key;
    }

    /// <summary>Whether DER/BER <c>PrivateKeyInfo</c> bytes declare an <c>id-ml-dsa-*</c> algorithm OID.</summary>
    public static bool IsMlDsaPkcs8Der(ReadOnlySpan<byte> der)
    {
        try
        {
            var reader = new AsnReader(der.ToArray(), AsnEncodingRules.BER);
            var seq = reader.ReadSequence();
            _ = seq.ReadIntegerBytes();
            var alg = seq.ReadSequence();
            var oid = alg.ReadObjectIdentifier();
            return MlDsaX509.IsMlDsaOid(oid);
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    /// <summary>
    /// Parse PEM (<c>PRIVATE KEY</c>) or DER PKCS#8 bytes; returns <c>null</c> when they hold a key of another algorithm
    /// (so callers can fall back to RSA parsing).
    /// </summary>
    public static MlDsaPrivateKey? FromPemOrDer(ReadOnlySpan<byte> bytes)
    {
        byte[] der;
        if (TryGetUtf8(bytes, out var text) && text.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            var fromPem = PemPrivateKeyDer(text);
            if (fromPem is null)
            {
                return null;
            }

            der = fromPem;
        }
        else
        {
            der = bytes.ToArray();
        }

        try
        {
            if (!IsMlDsaPkcs8Der(der))
            {
                return null;
            }

            return FromPkcs8Der(der);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    /// <summary>Parse PEM <c>-----BEGIN PRIVATE KEY-----</c> PKCS#8.</summary>
    public static MlDsaPrivateKey FromPkcs8Pem(string pem)
    {
        var der = PemPrivateKeyDer(pem) ?? throw new PsignException("private key PEM label must be PRIVATE KEY");
        try
        {
            return FromPkcs8Der(der);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    /// <summary>Parse DER PKCS#8 <c>PrivateKeyInfo</c> / <c>OneAsymmetricKey</c> carrying an ML-DSA key.</summary>
    public static MlDsaPrivateKey FromPkcs8Der(ReadOnlySpan<byte> der)
    {
        if (!TryDecodePrivateKeyInfo(der, out var info))
        {
            throw new PsignException("decode PKCS#8 PrivateKeyInfo: malformed DER");
        }

        try
        {
            if (MlDsaX509.FromOid(info.AlgorithmOid) is not { } set)
            {
                throw new PsignException($"PKCS#8 private key algorithm {info.AlgorithmOid} is not ML-DSA");
            }

            if (info.HasParameters)
            {
                throw new PsignException($"{MlDsaX509.Name(set)} PKCS#8 AlgorithmIdentifier parameters must be absent");
            }

            var key = FromPrivateKeyOctets(set, info.PrivateKey);
            if (info.PublicKey is { } publicKey && !publicKey.AsSpan().SequenceEqual(key._publicKey))
            {
                key.ClearSecrets();
                throw new PsignException($"{MlDsaX509.Name(set)} PKCS#8 publicKey does not match the private key");
            }

            return key;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(info.PrivateKey);
        }
    }

    internal void ClearSecrets()
    {
        if (_seed is not null)
        {
            CryptographicOperations.ZeroMemory(_seed);
        }

        CryptographicOperations.ZeroMemory(_expanded);
    }

    /// <summary>Encoded expanded private key (<c>skEncode</c>; a copy).</summary>
    public byte[] ExpandedKeyBytes() => _expanded.ToArray();

    /// <summary>DER <c>SubjectPublicKeyInfo</c> for the public key.</summary>
    public byte[] SubjectPublicKeyInfoDer() => MlDsaX509.SubjectPublicKeyInfoDer(ParameterSet, _publicKey);

    /// <summary>Pure ML-DSA signature (deterministic variant, empty context) over <paramref name="message"/>.</summary>
    public byte[] Sign(ReadOnlySpan<byte> message) => SignWithContext(message, ReadOnlySpan<byte>.Empty);

    /// <summary>
    /// ML-DSA signature (deterministic variant) over <paramref name="message"/> with a FIPS 204 context string (composite
    /// ML-DSA signs with its <c>Label</c>; see <see cref="CompositeMlDsaPrivateKey"/>).
    /// </summary>
    public byte[] SignWithContext(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context) =>
        MlDsa.SignWithValidatedExpandedKey(ParameterSet, _expanded, message, context, deterministic: true);

    /// <summary>Whether <paramref name="cert"/>'s subject public key is this key's public key.</summary>
    public bool MatchesCertificate(CertificateInfo cert)
    {
        try
        {
            var (set, key) = MlDsaX509.SpkiPublicKey(cert.SubjectPublicKeyInfo);
            return set == ParameterSet && key.AsSpan().SequenceEqual(_publicKey);
        }
        catch (PsignException)
        {
            return false;
        }
    }

    /// <summary>Throw unless <paramref name="cert"/> carries this key's public key.</summary>
    public void EnsureMatchesCertificate(CertificateInfo cert)
    {
        if (!MatchesCertificate(cert))
        {
            throw new PsignException($"{MlDsaX509.Name(ParameterSet)} private key does not match certificate public key");
        }
    }

    /// <summary>DER PKCS#8 <c>PrivateKeyInfo</c> (v1, no public key, no attributes).</summary>
    public byte[] ToPkcs8Der()
    {
        var octets = PrivateKeyOctets();
        try
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                writer.WriteInteger(0);
                writer.WriteEncodedValue(SignatureAlgorithm.Encode());
                writer.WriteOctetString(octets);
            }

            return writer.Encode();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(octets);
        }
    }

    /// <summary>PEM PKCS#8 (<c>-----BEGIN PRIVATE KEY-----</c>, 64-column base64, trailing newline).</summary>
    public string ToPkcs8Pem()
    {
        var der = ToPkcs8Der();
        try
        {
            return Pem.Encode("PRIVATE KEY", der);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    /// <summary>RFC 9881 <c>ML-DSA-PrivateKey</c> octets: <c>seed</c> when known, otherwise <c>expandedKey</c>.</summary>
    private byte[] PrivateKeyOctets()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        if (_seed is not null)
        {
            writer.WriteOctetString(_seed, new Asn1Tag(TagClass.ContextSpecific, 0));
        }
        else
        {
            writer.WriteOctetString(_expanded);
        }

        return writer.Encode();
    }

    private static MlDsaPrivateKey FromPrivateKeyOctets(MlDsaParameterSet set, byte[] octets)
    {
        var name = MlDsaX509.Name(set);
        var expandedLength = MlDsa.PrivateKeySize(set);

        // Pre-RFC 9881 bare seed: checked first because a random seed may begin with any byte, including the
        // 0x04 / 0x30 tags of the RFC 9881 CHOICE alternatives.
        if (octets.Length == 32)
        {
            return FromSeed(set, octets);
        }

        if (octets.Length > 0)
        {
            switch (octets[0])
            {
                // seed [0] IMPLICIT OCTET STRING
                case 0x80 when octets.Length == 34 && octets[1] == 32:
                    return FromSeed(set, octets.AsSpan(2));

                // expandedKey OCTET STRING
                case 0x04 when octets.Length != expandedLength:
                    {
                        byte[] inner;
                        try
                        {
                            var reader = new AsnReader(octets, AsnEncodingRules.DER);
                            inner = reader.ReadOctetString();
                            reader.ThrowIfNotEmpty();
                        }
                        catch (AsnContentException e)
                        {
                            throw new PsignException($"{name} expandedKey OCTET STRING: {e.Message}");
                        }

                        try
                        {
                            return FromExpandedBytes(set, inner);
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(inner);
                        }
                    }

                // both SEQUENCE { seed, expandedKey }
                case 0x30 when octets.Length != expandedLength:
                    {
                        byte[] seed;
                        byte[] expanded;
                        try
                        {
                            var reader = new AsnReader(octets, AsnEncodingRules.DER);
                            var seq = reader.ReadSequence();
                            seed = seq.ReadOctetString();
                            expanded = seq.ReadOctetString();
                            seq.ThrowIfNotEmpty();
                            reader.ThrowIfNotEmpty();
                        }
                        catch (AsnContentException e)
                        {
                            throw new PsignException($"{name} private key SEQUENCE: {e.Message}");
                        }

                        try
                        {
                            if (seed.Length != 32)
                            {
                                throw new PsignException($"{name} private key seed must be 32 bytes");
                            }

                            var key = FromSeed(set, seed);
                            if (!CryptographicOperations.FixedTimeEquals(key._expanded, expanded))
                            {
                                throw new PsignException($"{name} private key expandedKey does not match its seed");
                            }

                            return key;
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(seed);
                            CryptographicOperations.ZeroMemory(expanded);
                        }
                    }
            }
        }

        // Pre-RFC 9881 bare expanded key.
        if (octets.Length == expandedLength)
        {
            return FromExpandedBytes(set, octets);
        }

        throw new PsignException($"unsupported {name} private key encoding ({octets.Length} bytes)");
    }

    internal readonly record struct PrivateKeyInfoParts(string AlgorithmOid, bool HasParameters, byte[] PrivateKey, byte[]? PublicKey);

    /// <summary>Strict DER decode of <c>OneAsymmetricKey</c> (RFC 5958): version 0/1, algorithm, privateKey, [0] attributes, [1] publicKey.</summary>
    internal static bool TryDecodePrivateKeyInfo(ReadOnlySpan<byte> der, out PrivateKeyInfoParts parts)
    {
        parts = default;
        try
        {
            var reader = new AsnReader(der.ToArray(), AsnEncodingRules.DER);
            var seq = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            if (!seq.TryReadInt32(out var version) || version is not (0 or 1))
            {
                return false;
            }

            var alg = seq.ReadSequence();
            var oid = alg.ReadObjectIdentifier();
            var hasParameters = alg.HasData;
            if (hasParameters)
            {
                _ = alg.ReadEncodedValue();
                alg.ThrowIfNotEmpty();
            }

            var privateKey = seq.ReadOctetString();
            var attributesTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            if (seq.HasData && seq.PeekTag() == attributesTag)
            {
                _ = seq.ReadEncodedValue();
            }

            byte[]? publicKey = null;
            var publicKeyTag = new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: false);
            if (seq.HasData && seq.PeekTag() == publicKeyTag)
            {
                if (version != 1)
                {
                    CryptographicOperations.ZeroMemory(privateKey);
                    return false;
                }

                publicKey = seq.ReadBitString(out var unusedBits, publicKeyTag);
                if (unusedBits != 0)
                {
                    CryptographicOperations.ZeroMemory(privateKey);
                    return false;
                }
            }

            if (seq.HasData)
            {
                CryptographicOperations.ZeroMemory(privateKey);
                return false;
            }

            parts = new PrivateKeyInfoParts(oid, hasParameters, privateKey, publicKey);
            return true;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    internal static bool TryGetUtf8(ReadOnlySpan<byte> bytes, out string text)
    {
        try
        {
            text = new UTF8Encoding(false, true).GetString(bytes);
            return true;
        }
        catch (DecoderFallbackException)
        {
            text = string.Empty;
            return false;
        }
    }

    /// <summary>DER inside the first <c>-----BEGIN PRIVATE KEY-----</c> block, or <c>null</c> when there is none.</summary>
    internal static byte[]? PemPrivateKeyDer(string text)
    {
        const string begin = "-----BEGIN PRIVATE KEY-----";
        const string end = "-----END PRIVATE KEY-----";
        var start = text.IndexOf(begin, StringComparison.Ordinal);
        if (start < 0)
        {
            return null;
        }

        var bodyStart = start + begin.Length;
        var stop = text.IndexOf(end, bodyStart, StringComparison.Ordinal);
        if (stop < 0)
        {
            throw new PsignException("PRIVATE KEY PEM block is not terminated");
        }

        if (text.IndexOf(begin, stop + end.Length, StringComparison.Ordinal) >= 0)
        {
            throw new PsignException("PRIVATE KEY PEM contains multiple PRIVATE KEY blocks");
        }

        var b64 = new StringBuilder();
        try
        {
            foreach (var c in text.AsSpan(bodyStart, stop - bodyStart))
            {
                if (!char.IsWhiteSpace(c))
                {
                    b64.Append(c);
                }
            }

            if (b64.Length == 0)
            {
                throw new PsignException("PRIVATE KEY PEM block is empty");
            }

            return Convert.FromBase64String(b64.ToString());
        }
        catch (FormatException e)
        {
            throw new PsignException($"decode PRIVATE KEY PEM base64: {e.Message}");
        }
        finally
        {
            b64.Clear();
        }
    }
}
