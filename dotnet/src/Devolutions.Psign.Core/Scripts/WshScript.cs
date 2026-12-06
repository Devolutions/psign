using System.Text;
using Devolutions.Psign.Core.Authenticode;
using Devolutions.Psign.Core.Text;

namespace Devolutions.Psign.Core.Scripts;

/// <summary>Windows Script Host subject kind (Rust <c>WshKind</c>).</summary>
public enum WshKind
{
    /// <summary><c>.vbs</c> / <c>.vbe</c> — <c>OID_VBSSIP</c>.</summary>
    Vbs,

    /// <summary><c>.js</c> / <c>.jse</c> — <c>OID_JSSIP</c>.</summary>
    Js,

    /// <summary><c>.wsf</c>.</summary>
    Wsf,
}

/// <summary>Text encoding of a WSH script, kept when the signature block is inserted (Rust <c>WshTextEncoding</c>).</summary>
public enum WshTextEncoding
{
    /// <summary>BOM-less UTF-8 (ASCII, or a <c>.wsf</c> declaring UTF-8).</summary>
    Utf8,

    /// <summary>UTF-8 with a byte order mark.</summary>
    Utf8Bom,

    /// <summary>UTF-16LE with a byte order mark.</summary>
    Utf16Le,

    /// <summary>UTF-16BE with a byte order mark.</summary>
    Utf16Be,
}

/// <summary>
/// A WSH script decoded for signing: the text without any existing signature block and where the new block goes (Rust
/// <c>PreparedWshScript</c>).
/// </summary>
public sealed class PreparedWshScript
{
    private readonly char[] _units;

    internal PreparedWshScript(WshKind kind, WshTextEncoding encoding, char[] units, int insertAt)
    {
        Kind = kind;
        Encoding = encoding;
        _units = units;
        InsertAt = insertAt;
    }

    /// <summary>Script language.</summary>
    public WshKind Kind { get; }

    /// <summary>Encoding of the input, reused for the signed output.</summary>
    public WshTextEncoding Encoding { get; }

    /// <summary>UTF-16 code-unit offset where the signature block is inserted.</summary>
    public int InsertAt { get; }

    /// <summary>
    /// Bytes hashed into the WSH <c>SpcIndirectData</c> digest: the UTF-16LE script text followed by the little-endian
    /// <c>u32</c> code-unit offset of the signature block (<c>wshext.dll</c> <c>HashFile</c>; Rust <c>digest_payload</c>).
    /// </summary>
    public byte[] DigestPayload()
    {
        var payload = new byte[(_units.Length * 2) + 4];
        RustText.Utf16LeBytes(_units).CopyTo(payload, 0);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(_units.Length * 2), (uint)InsertAt);
        return payload;
    }

    /// <summary>The <c>SpcIndirectDataContent</c> for this script (Rust <c>wsh_authenticode_spc_indirect_data</c>).</summary>
    public SpcIndirectDataContent SpcIndirectData(AuthenticodeHashKind kind) =>
        SpcIndirectDataContent.ForWsh(Kind, kind, kind.Hash(DigestPayload()));

    /// <summary>The signed script: the text with the signature block inserted, in the original encoding (Rust <c>embed_pkcs7</c>).</summary>
    public byte[] EmbedPkcs7(ReadOnlySpan<byte> pkcs7Der)
    {
        if (pkcs7Der.IsEmpty)
        {
            throw new PsignException("WSH PKCS#7 signature must not be empty");
        }

        var block = WshScript.FormatSignatureBlock(Kind, pkcs7Der);
        var units = new char[_units.Length + block.Length];
        _units.AsSpan(0, InsertAt).CopyTo(units);
        block.CopyTo(units.AsSpan(InsertAt));
        _units.AsSpan(InsertAt).CopyTo(units.AsSpan(InsertAt + block.Length));
        switch (Encoding)
        {
            case WshTextEncoding.Utf16Le:
                return [0xFF, 0xFE, .. RustText.Utf16LeBytes(units)];
            case WshTextEncoding.Utf16Be:
                return [0xFE, 0xFF, .. RustText.Utf16BeBytes(units)];
            default:
                byte[] utf8;
                try
                {
                    utf8 = new UTF8Encoding(false, true).GetBytes(units);
                }
                catch (EncoderFallbackException e)
                {
                    throw new PsignException("WSH script contains unpaired UTF-16 surrogates", e);
                }

                return Encoding == WshTextEncoding.Utf8Bom ? [0xEF, 0xBB, 0xBF, .. utf8] : utf8;
        }
    }
}

/// <summary>
/// Windows Script Host Authenticode (<c>wshext.dll</c>) — PKCS#7 indirect digest vs recomputed hash (port of
/// <c>wsh_script.rs</c>). <c>HashFile</c> hashes the UTF-16LE bytes of the stripped script followed by a little-endian
/// <c>u32</c> equal to the UTF-16 index of the begin marker in the original subject.
/// </summary>
public static class WshScript
{
    /// <summary>Classify a WSH extension (case-insensitive), or <c>null</c>.</summary>
    public static WshKind? WshKindFromExt(string ext) => RustText.ToAsciiLowercase(ext) switch
    {
        "vbs" or "vbe" => WshKind.Vbs,
        "js" or "jse" => WshKind.Js,
        "wsf" => WshKind.Wsf,
        _ => null,
    };

    /// <summary>Begin marker (<c>BegSigBlock</c>).</summary>
    public static string BeginMarker(WshKind kind) => kind switch
    {
        WshKind.Vbs => "\r\n'' SIG '' Begin signature block",
        WshKind.Js => "\r\n// SIG // Begin signature block",
        _ => "\r\n<signature>",
    };

    /// <summary>End marker (<c>EndSigBlock</c>).</summary>
    public static string EndMarker(WshKind kind) => kind switch
    {
        WshKind.Vbs => "\r\n'' SIG '' End signature block\r\n",
        WshKind.Js => "\r\n// SIG // End signature block\r\n",
        _ => "\r\n</signature>\r\n",
    };

    /// <summary>Line-local prefix inside the signature block (<c>Comment</c> without the leading CRLF).</summary>
    public static string SigLinePrefix(WshKind kind) => kind switch
    {
        WshKind.Vbs => "'' SIG '' ",
        WshKind.Js => "// SIG // ",
        _ => "** SIG ** ",
    };

    private static ReadOnlySpan<char> TrimCr(ReadOnlySpan<char> line)
    {
        while (!line.IsEmpty && line[0] == '\r')
        {
            line = line[1..];
        }

        while (!line.IsEmpty && line[^1] == '\r')
        {
            line = line[..^1];
        }

        return line;
    }

    private static List<(int Start, int Length)> SplitLinesUtf16(ReadOnlySpan<char> region)
    {
        var lines = new List<(int, int)>();
        int pos = 0;
        while (pos < region.Length)
        {
            int i = region[pos..].IndexOf('\n');
            if (i >= 0)
            {
                lines.Add((pos, i));
                pos += i + 1;
            }
            else
            {
                lines.Add((pos, region.Length - pos));
                pos = region.Length;
            }
        }

        return lines;
    }

    /// <summary>Collect the ASCII base64 payload of the signature region (Rust <c>extract_base64_ascii</c>).</summary>
    public static byte[] ExtractBase64Ascii(ReadOnlySpan<char> region, WshKind kind)
    {
        var prefix = SigLinePrefix(kind);
        var ascii = new StringBuilder();
        foreach (var (start, length) in SplitLinesUtf16(region))
        {
            var line = TrimCr(region.Slice(start, length));
            if (line.IsEmpty)
            {
                continue;
            }

            if (!line.StartsWith(prefix, StringComparison.Ordinal))
            {
                throw new PsignException($"WSH signature region line missing {DebugString(prefix)} prefix");
            }

            foreach (char cu in line[prefix.Length..])
            {
                if (cu < 128)
                {
                    ascii.Append(cu);
                }
                else
                {
                    throw new PsignException("non-ASCII in WSH base64 payload");
                }
            }
        }

        var trimmed = new StringBuilder();
        foreach (char c in ascii.ToString())
        {
            if (!char.IsWhiteSpace(c))
            {
                trimmed.Append(c);
            }
        }

        if (trimmed.Length == 0)
        {
            throw new PsignException("empty WSH base64 payload");
        }

        return Encoding.ASCII.GetBytes(trimmed.ToString());
    }

    /// <summary>
    /// Strip the last WSH signature block; returns the remaining units and the UTF-16 index of the begin marker (Rust
    /// <c>strip_wsh_signature_units</c>).
    /// </summary>
    public static (char[] Stripped, uint BeginOffset) StripWshSignatureUnits(ReadOnlySpan<char> units, WshKind kind)
    {
        var beg = BeginMarker(kind);
        int last = RustText.LastIndexOf(units, beg);
        if (last < 0)
        {
            throw new PsignException($"WSH begin signature marker not found ({DebugString(beg)})");
        }

        var tail = units[last..];
        var end = EndMarker(kind);
        int er = RustText.IndexOf(tail, end);
        if (er < 0)
        {
            throw new PsignException("WSH end signature marker not found");
        }

        int after = last + er + end.Length;
        var result = new char[last + (units.Length - after)];
        units[..last].CopyTo(result);
        units[after..].CopyTo(result.AsSpan(last));
        return (result, (uint)last);
    }

    /// <summary>Extract PKCS#7 DER from the last WSH signature block (Rust <c>extract_pkcs7_der</c>).</summary>
    public static byte[] ExtractPkcs7Der(ReadOnlySpan<char> units, WshKind kind)
    {
        var beg = BeginMarker(kind);
        int last = RustText.LastIndexOf(units, beg);
        if (last < 0)
        {
            throw new PsignException("WSH begin marker not found");
        }

        var tail = units[(last + beg.Length)..];
        int er = RustText.IndexOf(tail, EndMarker(kind));
        if (er < 0)
        {
            throw new PsignException("WSH end marker not found");
        }

        var ascii = ExtractBase64Ascii(tail[..er], kind);
        try
        {
            return Base64Standard.Decode(ascii);
        }
        catch (FormatException e)
        {
            throw new PsignException($"WSH base64 decode: {e.Message}", e);
        }
    }

    /// <summary>Verify the WSH digest binding (Rust <c>verify_wsh_digest_consistency</c>).</summary>
    public static void VerifyWshDigestConsistency(ReadOnlySpan<byte> raw, string ext) => WshDigestReport(raw, ext);

    /// <summary>
    /// Decode file bytes for WSH processing: <see cref="PsScript.FileUtf16Units"/> with a leading UTF-8 BOM removed.
    /// </summary>
    public static char[] SubjectUnits(ReadOnlySpan<byte> raw)
    {
        var units = PsScript.FileUtf16Units(raw);
        if (raw.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]) && units.Length > 0 && units[0] == '﻿')
        {
            return units[1..];
        }

        return units;
    }

    /// <summary>Verify the WSH digest binding and return the PKCS#7 with embedded and recomputed digests (Rust <c>wsh_digest_report</c>).</summary>
    public static ScriptAuthenticodeDigestReport WshDigestReport(ReadOnlySpan<byte> raw, string ext)
    {
        var kind = WshKindFromExt(ext) ?? throw new PsignException($"not a WSH script extension .{ext}");
        var units = SubjectUnits(raw);
        var pkcs7 = ExtractPkcs7Der(units, kind);
        AuthenticodeSignature sig;
        try
        {
            sig = AuthenticodeSignature.Parse(pkcs7);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            throw new PsignException($"Authenticode PKCS#7 parse failed: {e.Message}", e);
        }

        var embedded = sig.Digest;
        var hkind = sig.IndirectData.HashKind
            ?? throw new PsignException($"unsupported Authenticode digest algorithm OID {sig.IndirectData.DigestAlgorithm.Oid}");
        if (embedded.Length != hkind.DigestLength())
        {
            throw new PsignException(
                $"Authenticode digest length {embedded.Length} does not match algorithm {hkind.Name()} ({hkind.DigestLength()} bytes)");
        }
        var (stripped, beginOff) = StripWshSignatureUnits(units, kind);
        var payload = new byte[(stripped.Length * 2) + 4];
        RustText.Utf16LeBytes(stripped).CopyTo(payload, 0);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(stripped.Length * 2), beginOff);
        var computed = PsScript.HashPayload(hkind, payload);
        if (!computed.AsSpan().SequenceEqual(embedded))
        {
            throw new PsignException("WSH Authenticode digest mismatch (wshext strip + offset dword vs PKCS#7)");
        }

        return new ScriptAuthenticodeDigestReport(pkcs7, embedded.ToArray(), computed);
    }

    /// <summary><c>SpcSigInfo.sipGuid</c> octets (little-endian GUID layout) written by <c>wshext.dll</c> signing (Rust <c>WshKind::sip_guid</c>).</summary>
    public static byte[] SipGuid(WshKind kind) => kind switch
    {
        // {1629F04E-2799-4DB5-8FE5-ACE10F17EBAB}
        WshKind.Vbs => [0x4e, 0xf0, 0x29, 0x16, 0x99, 0x27, 0xb5, 0x4d, 0x8f, 0xe5, 0xac, 0xe1, 0x0f, 0x17, 0xeb, 0xab],
        // {06C9E010-38CE-11D4-A2A3-00104BD35090}
        WshKind.Js => [0x10, 0xe0, 0xc9, 0x06, 0xce, 0x38, 0xd4, 0x11, 0xa2, 0xa3, 0x00, 0x10, 0x4b, 0xd3, 0x50, 0x90],
        // {1A610570-38CE-11D4-A2A3-00104BD35090}
        _ => [0x70, 0x05, 0x61, 0x1a, 0xce, 0x38, 0xd4, 0x11, 0xa2, 0xa3, 0x00, 0x10, 0x4b, 0xd3, 0x50, 0x90],
    };

    /// <summary>
    /// Decode a WSH script for signing, dropping an existing signature block and locating the insert point used by
    /// <c>wshext.dll</c>: the end of <c>.vbs</c> / <c>.js</c> scripts, or before the last <c>&lt;/package&gt;</c> (else
    /// <c>&lt;/job&gt;</c>) of <c>.wsf</c> files (Rust <c>prepare_wsh_for_signing</c>).
    /// <para>
    /// Scripts must be UTF-16 (with BOM), UTF-8 with BOM, or BOM-less text that Windows decodes the same way as UTF-8:
    /// ASCII, or a <c>.wsf</c> whose XML declaration is absent or names UTF-8. BOM-less non-ASCII <c>.vbs</c> / <c>.js</c>
    /// text is decoded by Windows with the system ANSI code page and is rejected.
    /// </para>
    /// </summary>
    public static PreparedWshScript PrepareForSigning(ReadOnlySpan<byte> raw, string ext)
    {
        var kind = WshKindFromExt(ext) ?? throw new PsignException($"not a WSH script extension .{ext}");
        WshTextEncoding encoding;
        char[] units;
        if (raw.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]))
        {
            if ((raw.Length - 2) % 2 != 0)
            {
                throw new PsignException("UTF-16LE WSH script has an odd byte length");
            }

            encoding = WshTextEncoding.Utf16Le;
            units = PsScript.FileUtf16Units(raw);
        }
        else if (raw.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]))
        {
            if ((raw.Length - 2) % 2 != 0)
            {
                throw new PsignException("UTF-16BE WSH script has an odd byte length");
            }

            encoding = WshTextEncoding.Utf16Be;
            units = PsScript.FileUtf16Units(raw);
        }
        else
        {
            var body = raw;
            encoding = WshTextEncoding.Utf8;
            if (raw.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]))
            {
                encoding = WshTextEncoding.Utf8Bom;
                body = raw[3..];
            }

            var text = RustText.TryFromUtf8(body)
                ?? throw new PsignException("WSH script is neither UTF-16 nor valid UTF-8; save it as UTF-8 with BOM or UTF-16");
            if (encoding == WshTextEncoding.Utf8 && !IsAscii(text) && !WsfDeclaresUtf8(kind, text))
            {
                throw new PsignException(
                    "WSH script has non-ASCII text without a byte order mark; Windows decodes it with the system ANSI code page, so save it as UTF-8 with BOM or UTF-16 before signing");
            }

            units = text.ToCharArray();
        }

        if (RustText.LastIndexOf(units, BeginMarker(kind)) >= 0)
        {
            try
            {
                units = StripWshSignatureUnits(units, kind).Stripped;
            }
            catch (PsignException e)
            {
                throw new PsignException($"remove existing WSH signature block: {e.Message}", e);
            }
        }

        int insertAt;
        if (kind == WshKind.Wsf)
        {
            insertAt = LastIndexOfAsciiCaseInsensitive(units, "</package>");
            if (insertAt < 0)
            {
                insertAt = LastIndexOfAsciiCaseInsensitive(units, "</job>");
            }

            if (insertAt < 0)
            {
                throw new PsignException("WSF script has no </package> or </job> element to sign");
            }
        }
        else
        {
            insertAt = units.Length;
        }

        return new PreparedWshScript(kind, encoding, units, insertAt);
    }

    private static int LastIndexOfAsciiCaseInsensitive(ReadOnlySpan<char> haystack, string needleLower)
    {
        if (needleLower.Length == 0 || needleLower.Length > haystack.Length)
        {
            return -1;
        }

        for (int i = haystack.Length - needleLower.Length; i >= 0; i--)
        {
            bool match = true;
            for (int j = 0; j < needleLower.Length; j++)
            {
                char c = haystack[i + j];
                if (c >= 'A' && c <= 'Z')
                {
                    c = (char)(c + ('a' - 'A'));
                }

                if (c != needleLower[j])
                {
                    match = false;
                    break;
                }
            }

            if (match)
            {
                return i;
            }
        }

        return -1;
    }

    private static bool IsAscii(string text)
    {
        foreach (char c in text)
        {
            if (c >= 0x80)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Whether a BOM-less <c>.wsf</c> is decoded as UTF-8 by Windows: no XML declaration, no <c>encoding</c>
    /// pseudo-attribute, or <c>encoding="utf-8"</c> (Rust <c>wsf_declares_utf8</c>).
    /// </summary>
    internal static bool WsfDeclaresUtf8(WshKind kind, string text)
    {
        if (kind != WshKind.Wsf)
        {
            return false;
        }

        var trimmed = text.TrimStart();
        if (!trimmed.StartsWith("<?xml", StringComparison.Ordinal))
        {
            return true;
        }

        var afterXml = trimmed["<?xml".Length..];
        if (afterXml.Length == 0 || afterXml[0] is not (' ' or '\t' or '\r' or '\n'))
        {
            return true;
        }

        int close = afterXml.IndexOf("?>", StringComparison.Ordinal);
        if (close < 0)
        {
            return false;
        }

        var decl = afterXml[..close];
        var lower = RustText.ToAsciiLowercase(decl);
        int search = 0;
        while (true)
        {
            int at = lower.IndexOf("encoding", search, StringComparison.Ordinal);
            if (at < 0)
            {
                return true;
            }

            search = at + "encoding".Length;
            if (at > 0 && decl[at - 1] is not (' ' or '\t' or '\r' or '\n'))
            {
                continue;
            }

            var rest = lower.AsSpan(at + "encoding".Length).TrimStart();
            if (rest.IsEmpty || rest[0] != '=')
            {
                continue;
            }

            rest = rest[1..].TrimStart();
            if (rest.IsEmpty || rest[0] is not ('"' or '\''))
            {
                return false;
            }

            char quote = rest[0];
            rest = rest[1..];
            int endQuote = rest.IndexOf(quote);
            if (endQuote < 0)
            {
                return false;
            }

            var value = rest[..endQuote];
            return value.SequenceEqual("utf-8") || value.SequenceEqual("utf8");
        }
    }

    /// <summary>
    /// Format a PKCS#7 blob as a <c>wshext.dll</c> signature block: begin marker, base64 lines of 33 bytes (a final 1–2
    /// byte remainder joins the previous line, as Windows does), end marker (Rust <c>format_wsh_signature_block</c>).
    /// </summary>
    public static string FormatSignatureBlock(WshKind kind, ReadOnlySpan<byte> pkcs7Der)
    {
        var prefix = SigLinePrefix(kind);
        var block = new StringBuilder(BeginMarker(kind));
        block.Append("\r\n");
        var rest = pkcs7Der;
        while (!rest.IsEmpty)
        {
            int take = rest.Length >= 36 ? 33 : rest.Length;
            block.Append(prefix);
            block.Append(Convert.ToBase64String(rest[..take]));
            block.Append("\r\n");
            rest = rest[take..];
        }

        block.Append(EndMarker(kind).AsSpan("\r\n".Length));
        return block.ToString();
    }

    /// <summary>Rust <c>{:?}</c> rendering of a <c>&amp;str</c> (quoted; CR, LF, TAB, double quote and backslash escaped).</summary>
    internal static string DebugString(string s)
    {
        var sb = new StringBuilder(s.Length + 2);
        sb.Append('"');
        foreach (char c in s)
        {
            sb.Append(c switch
            {
                '\r' => "\\r",
                '\n' => "\\n",
                '\t' => "\\t",
                '"' => "\\\"",
                '\\' => "\\\\",
                _ => c.ToString(),
            });
        }

        sb.Append('"');
        return sb.ToString();
    }
}
