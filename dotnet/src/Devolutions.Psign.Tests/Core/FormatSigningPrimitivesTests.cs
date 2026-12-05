using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Authenticode;
using Devolutions.Psign.Core.Cab;
using Devolutions.Psign.Core.Catalog;
using Devolutions.Psign.Core.Cms;
using Devolutions.Psign.Core.Esd;
using Devolutions.Psign.Core.Msi;
using Devolutions.Psign.Core.Scripts;
using Devolutions.Psign.Signing.Cms;
using Devolutions.Psign.Signing.Portable;
using Devolutions.Psign.Tests.Signing;
using OpenMcdf;
using Xunit;

namespace Devolutions.Psign.Tests.Core;

/// <summary>
/// Unit tests for the format primitives behind portable signing of every Authenticode format: the CAB <c>SpcLink</c>
/// signature-offset digest, CAB strip / re-sign, WSH block formatting and preparation, WIM/ESD staging, catalog re-sign,
/// MSI signature-stream sector order and PowerShell signature-block stripping (ports of the Rust primitives in
/// <c>cab_digest.rs</c>, <c>pkcs7.rs</c>, <c>wsh_script.rs</c>, <c>esd_digest.rs</c>, <c>catalog_digest.rs</c>,
/// <c>msi_digest.rs</c> and <c>ps_script.rs</c>).
/// </summary>
public sealed class FormatSigningPrimitivesTests
{
    private const string UnsignedCab = "generated-unsigned/cab/sample.cab";

    // ------------------------------------------------------------------ CAB

    [Fact]
    public void CabSpcLinkCarriesSignatureOffsetDigest()
    {
        var offsetDigest = AuthenticodeHashKind.Sha384.Hash([131, 0, 0, 0]);
        Assert.StartsWith("ED290FF7", Convert.ToHexString(offsetDigest), StringComparison.Ordinal);

        var link = SpcIndirectDataContent.CabSpcLinkValueDer(AuthenticodeHashKind.Sha384, 131);
        byte[] expected =
        [
            0xa1, 0x58, 0x04, 0x10, .. SpcIndirectDataContent.SpcCabSerializedObjectClassId,
            0x04, 0x44, 0x31, 0x42, 0x30, 0x40, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x05, 0x01,
            0x31, 0x32, 0x04, 0x30, .. offsetDigest,
        ];
        Assert.Equal(expected, link);

        var indirect = SpcIndirectDataContent.ForCab(AuthenticodeHashKind.Sha384, new byte[48], 131);
        Assert.Equal(Oids.SpcLink, indirect.DataType);
        Assert.Equal(offsetDigest, SpcIndirectDataContent.CabSpcLinkSignatureOffsetDigest(indirect));
        Assert.Equal(offsetDigest, SpcIndirectDataContent.CabSpcLinkSignatureOffsetDigest(SpcIndirectDataContent.Parse(indirect.Encode())));

        // The SHA-256 form for sigpos 0x1234 is what the previous hardcoded value happened to carry for its CAB.
        var sha256 = SpcIndirectDataContent.CabSpcLinkValueDer(AuthenticodeHashKind.Sha256, 0x1234);
        Assert.Equal(0x48, sha256[1]);

        // Non-serialized-object links (legacy <<<Obsolete>>> file link) and other data types carry no offset digest.
        var legacy = new SpcIndirectDataContent(Oids.SpcLink, [0xa2, 0x02, 0x80, 0x00], AlgorithmIdentifier.WithNull(AuthenticodeHashKind.Sha256.Oid()), new byte[32]);
        Assert.Null(SpcIndirectDataContent.CabSpcLinkSignatureOffsetDigest(legacy));
        Assert.Null(SpcIndirectDataContent.CabSpcLinkSignatureOffsetDigest(SpcIndirectDataContent.ForPe(AuthenticodeHashKind.Sha256, new byte[32])));
    }

    [Fact]
    public void CabSignatureAreaIsPaddedToEightBytes()
    {
        Assert.Equal(0, CabDigest.SignatureAreaLength(0));
        Assert.Equal(8, CabDigest.SignatureAreaLength(1));
        Assert.Equal(8, CabDigest.SignatureAreaLength(8));
        Assert.Equal(104, CabDigest.SignatureAreaLength(100));

        var unsigned = Fixtures.Bytes(UnsignedCab);
        var fake = Enumerable.Repeat((byte)0x5A, 100).ToArray();
        var signed = CabDigest.AppendAuthenticodePkcs7Signature(unsigned, fake);
        var ctx = CabDigest.ParseContext(signed);
        Assert.Equal((uint)(unsigned.Length + 24), ctx.SigPos);
        Assert.Equal(104u, ctx.SigLen);
        Assert.Equal(unsigned.Length + 24 + 104, signed.Length);
        Assert.Equal([.. fake, 0, 0, 0, 0], CabDigest.SignaturePkcs7Der(signed));
        Assert.Equal(ctx.SigPos, CabDigest.SignatureOffsetForSigning(unsigned));
        Assert.Equal(ctx.SigPos, CabDigest.SignatureOffsetForSigning(signed));
    }

    [Fact]
    public void CabStripRestoresUnsignedLayoutAndResignReplacesSignature()
    {
        var unsigned = Fixtures.Bytes(UnsignedCab);
        Assert.Equal(unsigned, CabDigest.StripAuthenticodeSignature(unsigned));

        var first = CabDigest.AppendAuthenticodePkcs7Signature(unsigned, Enumerable.Repeat((byte)0x11, 37).ToArray());
        Assert.Equal(unsigned, CabDigest.StripAuthenticodeSignature(first));

        // Re-signing strips the existing signature first instead of rejecting the reserve header.
        var second = CabDigest.AppendAuthenticodePkcs7Signature(first, Enumerable.Repeat((byte)0x22, 50).ToArray());
        Assert.Equal(CabDigest.AppendAuthenticodePkcs7Signature(unsigned, Enumerable.Repeat((byte)0x22, 50).ToArray()), second);
        Assert.Equal(unsigned, CabDigest.StripAuthenticodeSignature(second));

        foreach (var kind in new[] { AuthenticodeHashKind.Sha256, AuthenticodeHashKind.Sha384, AuthenticodeHashKind.Sha512 })
        {
            Assert.Equal(CabDigest.AuthenticodeDigestForSigning(unsigned, kind), CabDigest.AuthenticodeDigestForSigning(first, kind));
            Assert.Equal(
                CabDigest.ComputeAuthenticodeDigest(second, CabDigest.ParseContext(second), kind),
                CabDigest.AuthenticodeDigestForSigning(first, kind));
        }

        // A reserve layout with per-folder reserve bytes is not rewritten (the context parser rejects it first).
        var perFolder = (byte[])first.Clone();
        perFolder[38] = 4;
        var e = Assert.Throws<PsignException>(() => CabDigest.StripAuthenticodeSignature(perFolder));
        Assert.Contains("unsupported CAB additional header size", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CabSignedTwiceVerifiesAndRejectsWrongSignatureOffsetDigest()
    {
        using var pfx = PfxIdentity.Default();
        var unsigned = Fixtures.Bytes(UnsignedCab);
        var once = Devolutions.Psign.Signing.Cab.CabSigning.Sign(unsigned, AuthenticodeHashKind.Sha256, pfx.Signer, pfx.Chain, pfx.Key);
        CabDigest.VerifyDigestConsistency(once);
        var twice = Devolutions.Psign.Signing.Cab.CabSigning.Sign(once, AuthenticodeHashKind.Sha384, pfx.Signer, pfx.Chain, pfx.Key);
        CabDigest.VerifyDigestConsistency(twice);
        Assert.Equal(CabDigest.ParseContext(once).SigPos, CabDigest.ParseContext(twice).SigPos);

        // Same digest, but an SpcLink carrying the hash of another signature offset: rejected like Windows does.
        var wrong = Pkcs7Builder.CreateAuthenticode(
            SpcIndirectDataContent.ForCab(AuthenticodeHashKind.Sha256, CabDigest.AuthenticodeDigestForSigning(unsigned, AuthenticodeHashKind.Sha256), 999),
            AuthenticodeHashKind.Sha256,
            pfx.Signer,
            pfx.Chain,
            pfx.Key);
        var bad = CabDigest.AppendAuthenticodePkcs7Signature(unsigned, wrong);
        var sigpos = CabDigest.ParseContext(bad).SigPos;
        var e = Assert.Throws<PsignException>(() => CabDigest.VerifyDigestConsistency(bad));
        Assert.Equal($"CAB SpcLink signature-offset digest does not match the signature offset {sigpos} (Windows reports a hash mismatch)", e.Message);
    }

    // ------------------------------------------------------------------ WSH

    [Fact]
    public void WshSipGuidsAndSpcSigInfo()
    {
        Assert.Equal(new Guid("1629F04E-2799-4DB5-8FE5-ACE10F17EBAB").ToByteArray(), WshScript.SipGuid(WshKind.Vbs));
        Assert.Equal(new Guid("06C9E010-38CE-11D4-A2A3-00104BD35090").ToByteArray(), WshScript.SipGuid(WshKind.Js));
        Assert.Equal(new Guid("1A610570-38CE-11D4-A2A3-00104BD35090").ToByteArray(), WshScript.SipGuid(WshKind.Wsf));
        Assert.Equal(new Guid("9F3053C5-439D-4BF7-8A77-04F0450A1D9F").ToByteArray(), SpcIndirectDataContent.EsdSipGuid.ToArray());

        var vbs = SpcIndirectDataContent.SpcSigInfoValueDer(1, WshScript.SipGuid(WshKind.Vbs));
        Assert.Equal("30240201010410" + Convert.ToHexString(WshScript.SipGuid(WshKind.Vbs)) + "020100020100020100020100020100", Convert.ToHexString(vbs));
        var wim = SpcIndirectDataContent.SpcSigInfoValueDer(0x10000, SpcIndirectDataContent.EsdSipGuid);
        Assert.StartsWith("302602030100000410", Convert.ToHexString(wim), StringComparison.Ordinal);

        // The PowerShell value (version 0x10000) is the stable SignTool value.
        Assert.Equal(
            SpcIndirectDataContent.SpcScriptSigInfoValueDer.ToArray()[..9],
            SpcIndirectDataContent.SpcSigInfoValueDer(0x10000, new byte[16])[..9]);
        Assert.Equal(
            SpcIndirectDataContent.SpcMsiSigInfoValueDer.ToArray(),
            SpcIndirectDataContent.SpcSigInfoValueDer(2, SpcIndirectDataContent.SpcMsiSigInfoValueDer.ToArray()[7..23]));
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 1)]
    [InlineData(33, 1)]
    [InlineData(34, 1)]
    [InlineData(35, 1)]
    [InlineData(36, 2)]
    [InlineData(66, 2)]
    [InlineData(68, 2)]
    [InlineData(69, 3)]
    public void WshBlockSplitsBase64Into33ByteLines(int length, int lines)
    {
        var pkcs7 = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
        var block = WshScript.FormatSignatureBlock(WshKind.Js, pkcs7);
        Assert.StartsWith("\r\n// SIG // Begin signature block\r\n", block, StringComparison.Ordinal);
        Assert.EndsWith("// SIG // End signature block\r\n", block, StringComparison.Ordinal);
        var body = block["\r\n// SIG // Begin signature block\r\n".Length..^"// SIG // End signature block\r\n".Length];
        var bodyLines = body.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(lines, bodyLines.Length);
        Assert.All(bodyLines, l => Assert.StartsWith("// SIG // ", l, StringComparison.Ordinal));
        Assert.All(bodyLines.SkipLast(1), l => Assert.Equal("// SIG // ".Length + 44, l.Length));
        Assert.Equal(pkcs7, Convert.FromBase64String(string.Concat(bodyLines.Select(l => l["// SIG // ".Length..]))));

        Assert.StartsWith("\r\n'' SIG '' Begin signature block\r\n", WshScript.FormatSignatureBlock(WshKind.Vbs, [1]), StringComparison.Ordinal);
        Assert.Equal("\r\n<signature>\r\n** SIG ** AQ==\r\n</signature>\r\n", WshScript.FormatSignatureBlock(WshKind.Wsf, [1]));
    }

    [Fact]
    public void WsfInsertsBeforeLastPackageElseJob()
    {
        const string package = "<package>\r\n<job id=\"a\"><script>x</script></job>\r\n<job id=\"b\"></job>\r\n</package>\r\n";
        var prepared = WshScript.PrepareForSigning(Encoding.ASCII.GetBytes(package), "wsf");
        Assert.Equal(package.LastIndexOf("</package>", StringComparison.Ordinal), prepared.InsertAt);

        const string job = "<job id=\"a\"><script>x</script></job>\r\n<job id=\"b\"></job>\r\n";
        prepared = WshScript.PrepareForSigning(Encoding.ASCII.GetBytes(job), "WSF");
        Assert.Equal(job.LastIndexOf("</job>", StringComparison.Ordinal), prepared.InsertAt);
        var signed = Encoding.ASCII.GetString(prepared.EmbedPkcs7([1, 2, 3]));
        Assert.Equal(job.Insert(prepared.InsertAt, "\r\n<signature>\r\n** SIG ** AQID\r\n</signature>\r\n"), signed);

        var e = Assert.Throws<PsignException>(() => WshScript.PrepareForSigning("<script/>"u8.ToArray(), "wsf"));
        Assert.Equal("WSF script has no </package> or </job> element to sign", e.Message);

        // Script files take the block at the end; the payload hashes the text and the u32 offset.
        var vbs = WshScript.PrepareForSigning("WScript.Echo 1\r\n"u8.ToArray(), "vbs");
        Assert.Equal(16, vbs.InsertAt);
        Assert.Equal([.. Encoding.Unicode.GetBytes("WScript.Echo 1\r\n"), 16, 0, 0, 0], vbs.DigestPayload());
    }

    [Fact]
    public void WshPrepareKeepsEncodingAndReplacesExistingBlock()
    {
        const string text = "WScript.Echo \"hé\"\r\n";
        byte[] Le(string s) => [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(s)];
        byte[] Be(string s) => [0xFE, 0xFF, .. Encoding.BigEndianUnicode.GetBytes(s)];
        byte[] Bom(string s) => [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(s)];
        foreach (var (encode, encoding) in new (Func<string, byte[]>, WshTextEncoding)[]
        {
            (Le, WshTextEncoding.Utf16Le),
            (Be, WshTextEncoding.Utf16Be),
            (Bom, WshTextEncoding.Utf8Bom),
        })
        {
            var prepared = WshScript.PrepareForSigning(encode(text), "vbs");
            Assert.Equal(encoding, prepared.Encoding);
            var once = prepared.EmbedPkcs7([0xAA]);
            Assert.Equal(encode(text + WshScript.FormatSignatureBlock(WshKind.Vbs, [0xAA])), once);

            var again = WshScript.PrepareForSigning(once, "vbs");
            Assert.Equal(prepared.DigestPayload(), again.DigestPayload());
            Assert.Equal(encode(text + WshScript.FormatSignatureBlock(WshKind.Vbs, [0xBB])), again.EmbedPkcs7([0xBB]));
        }

        var ascii = WshScript.PrepareForSigning("x = 1\n"u8.ToArray(), "js");
        Assert.Equal(WshTextEncoding.Utf8, ascii.Encoding);
    }

    [Fact]
    public void WshPrepareRejectsAmbiguousEncodings()
    {
        var e = Assert.Throws<PsignException>(() => WshScript.PrepareForSigning(Encoding.UTF8.GetBytes("x = \"é\"\r\n"), "vbs"));
        Assert.StartsWith("WSH script has non-ASCII text without a byte order mark", e.Message, StringComparison.Ordinal);

        e = Assert.Throws<PsignException>(() => WshScript.PrepareForSigning([0x78, 0xFF, 0x0A], "js"));
        Assert.Equal("WSH script is neither UTF-16 nor valid UTF-8; save it as UTF-8 with BOM or UTF-16", e.Message);

        e = Assert.Throws<PsignException>(() => WshScript.PrepareForSigning([0xFF, 0xFE, 0x41], "js"));
        Assert.Equal("UTF-16LE WSH script has an odd byte length", e.Message);
        e = Assert.Throws<PsignException>(() => WshScript.PrepareForSigning([0xFE, 0xFF, 0x00, 0x41, 0x00], "js"));
        Assert.Equal("UTF-16BE WSH script has an odd byte length", e.Message);

        e = Assert.Throws<PsignException>(() => WshScript.PrepareForSigning("x"u8.ToArray(), "ps1"));
        Assert.Equal("not a WSH script extension .ps1", e.Message);

        // A begin marker without an end marker cannot be replaced.
        e = Assert.Throws<PsignException>(() => WshScript.PrepareForSigning("x\r\n// SIG // Begin signature block\r\n// SIG // AQ==\r\n"u8.ToArray(), "js"));
        Assert.Equal("remove existing WSH signature block: WSH end signature marker not found", e.Message);

        // BOM-less non-ASCII .wsf is accepted when the XML declaration is absent or names UTF-8.
        const string body = "<job><script>x = \"é\"</script></job>\r\n";
        Assert.Equal(WshTextEncoding.Utf8, WshScript.PrepareForSigning(Encoding.UTF8.GetBytes(body), "wsf").Encoding);
        Assert.Equal(WshTextEncoding.Utf8, WshScript.PrepareForSigning(Encoding.UTF8.GetBytes("  <?xml version=\"1.0\" encoding = 'UTF-8' ?>\r\n" + body), "wsf").Encoding);
        Assert.Equal(WshTextEncoding.Utf8, WshScript.PrepareForSigning(Encoding.UTF8.GetBytes("<?xml version=\"1.0\"?>\r\n" + body), "wsf").Encoding);
        Assert.Throws<PsignException>(() => WshScript.PrepareForSigning(Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"windows-1252\"?>\r\n" + body), "wsf"));
    }

    // ------------------------------------------------------------------ WIM / ESD

    [Theory]
    [InlineData("generated-unsigned/wim-esd/tiny.wim")]
    [InlineData("generated-unsigned/wim-esd/tiny.esd")]
    public void WimPrepareStagesSignatureOffsetAndResignsInPlace(string fixture)
    {
        using var pfx = PfxIdentity.Default();
        var image = Fixtures.Bytes(fixture);
        var prepared = EsdDigest.PrepareWimForSigning(image);
        Assert.Equal((ulong)image.Length, prepared.SignatureOffset);
        Assert.Equal(prepared.SignatureOffset, BinaryPrimitives.ReadUInt64LittleEndian(prepared.Header.AsSpan(0xBC)));
        Assert.True(prepared.Header.AsSpan(0xB4, 8).IndexOfAnyExcept((byte)0) < 0);

        var digest = prepared.Digest(image, AuthenticodeHashKind.Sha256);
        var pkcs7 = Pkcs7Builder.CreateAuthenticode(SpcIndirectDataContent.ForWim(AuthenticodeHashKind.Sha256, digest), AuthenticodeHashKind.Sha256, pfx.Signer, pfx.Chain, pfx.Key);
        var signed = prepared.Signed(image, pkcs7);
        Assert.Equal(image.Length + pkcs7.Length, signed.Length);
        Assert.Equal((uint)pkcs7.Length, BinaryPrimitives.ReadUInt32LittleEndian(signed.AsSpan(0xB4)));
        Assert.Equal(0x0001_0001u, BinaryPrimitives.ReadUInt32LittleEndian(signed.AsSpan(0xB8)));
        EsdDigest.VerifyWimEsdDigestConsistency(signed);

        // Re-signing reuses the existing signature offset and replaces the PKCS#7.
        var again = EsdDigest.PrepareWimForSigning(signed);
        Assert.Equal(prepared.SignatureOffset, again.SignatureOffset);
        Assert.Equal(digest, again.Digest(signed, AuthenticodeHashKind.Sha256));
        var pkcs7b = Pkcs7Builder.CreateAuthenticode(SpcIndirectDataContent.ForWim(AuthenticodeHashKind.Sha384, again.Digest(signed, AuthenticodeHashKind.Sha384)), AuthenticodeHashKind.Sha384, pfx.Signer, pfx.Chain, pfx.Key);
        var resigned = again.Signed(signed, pkcs7b);
        Assert.Equal(image.Length + pkcs7b.Length, resigned.Length);
        EsdDigest.VerifyWimEsdDigestConsistency(resigned);

        // The file-based writer produces the same bytes, in place or to another path.
        using var dir = new TempDir();
        var inPlace = dir.File("in-place" + Path.GetExtension(fixture));
        File.WriteAllBytes(inPlace, signed);
        EsdDigest.PrepareWimForSigning(inPlace).WriteSigned(inPlace, inPlace, pkcs7b);
        Assert.Equal(resigned, File.ReadAllBytes(inPlace));
        var copy = dir.File("copy" + Path.GetExtension(fixture));
        prepared.WriteSigned(Fixtures.Path(fixture), copy, pkcs7);
        Assert.Equal(signed, File.ReadAllBytes(copy));
    }

    [Fact]
    public void WimPrepareRejectsTrailingBytesAndBadHeaders()
    {
        var image = Fixtures.Bytes("generated-unsigned/wim-esd/tiny.wim");
        var e = Assert.Throws<PsignException>(() => EsdDigest.PrepareWimForSigning([.. image, 0, 0, 0]));
        Assert.Equal("WIM/ESD image has 3 bytes after its last header resource; refusing to overwrite them with a signature", e.Message);
        e = Assert.Throws<PsignException>(() => EsdDigest.PrepareWimForSigning(Fixtures.Bytes("generated-unsigned/wim-esd/bad-magic.wim")));
        Assert.Equal("not a WIM/ESD image (missing MSWIM magic at offset 0)", e.Message);
        e = Assert.Throws<PsignException>(() => EsdDigest.PrepareWimForSigning(image[..100]));
        Assert.Equal("read WIM/ESD header: failed to fill whole buffer", e.Message);
    }

    // ------------------------------------------------------------------ catalog

    [Fact]
    public void CatalogResignKeepsCtlContentAndReplacesSigners()
    {
        using var pfx = PfxIdentity.Default();
        var unsigned = Fixtures.Bytes("generated-unsigned/catalog/sample.cat");
        var econtent = CatalogDigest.CtlEContentDer(unsigned);
        Assert.Equal(CmsSignedData.Parse(unsigned).EncapContent, econtent);

        var signed = Pkcs7Builder.CreateSignedData(Oids.MsCtl, econtent, AuthenticodeHashKind.Sha256, pfx.Signer, pfx.Chain, pfx.Key);
        CatalogDigest.VerifyDigestConsistency(signed);
        Assert.Equal(econtent, CatalogDigest.CtlEContentDer(signed));
        Assert.Equal(CatalogDigest.Members(unsigned).Select(m => Convert.ToHexString(m.Digest)), CatalogDigest.Members(signed).Select(m => Convert.ToHexString(m.Digest)));

        var resigned = Pkcs7Builder.CreateSignedData(Oids.MsCtl, CatalogDigest.CtlEContentDer(signed), AuthenticodeHashKind.Sha512, pfx.Signer, pfx.Chain, pfx.Key);
        Assert.Single(CmsSignedData.Parse(resigned).SignerInfos);
        CatalogDigest.VerifyDigestConsistency(resigned);
    }

    [Fact]
    public void PortableCoreSignsCatalogWimAndWshFiles()
    {
        using var dir = new TempDir();
        foreach (var fixture in new[]
        {
            "generated-unsigned/catalog/sample.cat",
            "generated-unsigned/wim-esd/tiny.wim",
            "generated-unsigned/wim-esd/tiny.esd",
            "unsigned-sample.vbs",
            "unsigned-sample.js",
            "unsigned-sample.wsf",
        })
        {
            var path = dir.File(Path.GetFileName(fixture));
            File.Copy(Fixtures.Path(fixture), path);
            Assert.Equal(
                Path.GetExtension(path) switch { ".cat" => PortableFileFormat.Catalog, ".wim" or ".esd" => PortableFileFormat.Wim, _ => PortableFileFormat.WshScript },
                PortableCore.InferFormat(path));
            for (int round = 0; round < 2; round++)
            {
                var response = PortableCore.PortableSign(new PortableSignRequest
                {
                    Path = path,
                    HashAlgorithm = round == 0 ? PortableDigestAlgorithm.Sha256 : PortableDigestAlgorithm.Sha384,
                    PfxPath = Fixtures.Path("devolutions-authenticode/authenticode-test-cert.pfx"),
                    PfxPassword = PfxIdentity.Password,
                });
                Assert.True(response.Signature.Status == PortableSignatureStatus.Valid, $"{fixture} round {round}: {response.Signature.Status} {response.Signature.StatusMessage}");
            }
        }
    }

    // ------------------------------------------------------------------ MSI

    [Theory]
    [InlineData(3)]
    [InlineData(4)]
    public void ReplacingLargeSignatureStreamKeepsAscendingSectorChain(int version)
    {
        var cfb = CfbFile.Create(version == 3 ? CfbVersion.V3 : CfbVersion.V4);
        cfb.CreateStream("Payload", Enumerable.Repeat((byte)0xA5, 9000).ToArray());
        var unsigned = cfb.ToArray();

        var once = MsiDigest.EmbedPkcs7Signature(unsigned, Enumerable.Repeat((byte)0x11, 9000).ToArray());
        var secondSig = Enumerable.Range(0, 13_000).Select(i => (byte)(i % 251)).ToArray();

        // Plain compound-file replacement reuses the freed sectors last-freed first.
        var raw = CfbFile.Open((byte[])once.Clone());
        raw.CreateStream(MsiDigest.DigitalSignatureEntry, secondSig);
        var rawImage = raw.ToArray();

        var twice = MsiDigest.EmbedPkcs7Signature(once, secondSig);
        Assert.Equal(rawImage.Length, twice.Length);
        Assert.NotEqual(rawImage, twice);
        var rawChain = SignatureChain(rawImage);
        var chain = SignatureChain(twice);
        Assert.NotEqual(rawChain.Order(), rawChain);
        Assert.Equal(chain.Order(), chain);
        Assert.True(chain[0] < rawChain[0]);

        var normalized = (byte[])twice.Clone();
        MsiDigest.NormalizeRootStreamSectorOrder(normalized, MsiDigest.DigitalSignatureEntry);
        Assert.Equal(twice, normalized);
        Assert.Equal(secondSig, MsiDigest.DigitalSignaturePkcs7Der(twice));

        // An independent reader sees the same logical streams.
        using var root = RootStorage.Open(new MemoryStream(twice, writable: false));
        Assert.Equal(Enumerable.Repeat((byte)0xA5, 9000).ToArray(), ReadAll(root, "Payload"));
        Assert.Equal(secondSig, ReadAll(root, MsiDigest.DigitalSignatureEntry));
    }

    private static byte[] ReadAll(RootStorage root, string name)
    {
        using var s = root.OpenStream(name);
        var buffer = new byte[s.Length];
        s.ReadExactly(buffer);
        return buffer;
    }

    private static List<uint> SignatureChain(byte[] image)
    {
        var cfb = CfbFile.Open(image);
        var entry = cfb.FindChild(cfb.Root, MsiDigest.DigitalSignatureEntry)!;
        int ss = 1 << BinaryPrimitives.ReadUInt16LittleEndian(image.AsSpan(0x1E));
        var fatSectors = new List<uint>();
        for (int i = 0; i < 109; i++)
        {
            fatSectors.Add(BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(0x4C + (4 * i))));
        }

        var chain = new List<uint>();
        uint id = entry.StartSector;
        while (id <= 0xFFFF_FFFA)
        {
            chain.Add(id);
            var fat = fatSectors[(int)(id / (ss / 4))];
            id = BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(ss + ((int)fat * ss) + (4 * (int)(id % (ss / 4)))));
        }

        return chain;
    }

    // ------------------------------------------------------------------ PowerShell

    [Fact]
    public void StripPowerShellSignatureBlockKeepsEncodingAndSurroundingText()
    {
        const string unsigned = "Write-Output hi\r\n";
        const string signed = unsigned + "\r\n# SIG # Begin signature block\r\n# YWJj\r\n# SIG # End signature block\r\n";
        Assert.Equal(Encoding.ASCII.GetBytes(unsigned), PsScript.StripPowerShellSignatureBlock(Encoding.ASCII.GetBytes(signed), "ps1"));
        Assert.Equal(
            [0xEF, 0xBB, 0xBF, .. Encoding.ASCII.GetBytes(unsigned)],
            PsScript.StripPowerShellSignatureBlock([0xEF, 0xBB, 0xBF, .. Encoding.ASCII.GetBytes(signed)], "psm1"));
        Assert.Equal(
            [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(unsigned)],
            PsScript.StripPowerShellSignatureBlock([0xFF, 0xFE, .. Encoding.Unicode.GetBytes(signed)], "ps1"));
        Assert.Equal(
            [0xFE, 0xFF, .. Encoding.BigEndianUnicode.GetBytes(unsigned)],
            PsScript.StripPowerShellSignatureBlock([0xFE, 0xFF, .. Encoding.BigEndianUnicode.GetBytes(signed)], "ps1"));

        const string xml = "<a/>\r\n\r\n<!-- SIG # Begin signature block -->\r\n<!-- YWJj -->\r\n<!-- SIG # End signature block -->\r\n";
        Assert.Equal("<a/>\r\n"u8.ToArray(), PsScript.StripPowerShellSignatureBlock(Encoding.ASCII.GetBytes(xml), "ps1xml"));
        Assert.Equal(Encoding.ASCII.GetBytes(unsigned), PsScript.StripPowerShellSignatureBlock(Encoding.ASCII.GetBytes(unsigned), "ps1"));
        var e = Assert.Throws<PsignException>(() => PsScript.StripPowerShellSignatureBlock("x\r\n# SIG # Begin signature block\r\n# YWJj\r\n"u8.ToArray(), "ps1"));
        Assert.Equal("signature end marker not found", e.Message);
    }

    [Fact]
    public void ResigningPowerShellScriptReplacesTheBlock()
    {
        using var pfx = PfxIdentity.Default();
        var script = Fixtures.Bytes("unsigned-sample.ps1");
        var once = Devolutions.Psign.Signing.Scripts.ScriptSigner.SignScript(script, "ps1", AuthenticodeHashKind.Sha256, pfx.Signer, pfx.Chain, pfx.Key);
        var twice = Devolutions.Psign.Signing.Scripts.ScriptSigner.SignScript(once, "ps1", AuthenticodeHashKind.Sha256, pfx.Signer, pfx.Chain, pfx.Key);
        Assert.Equal(once, twice);
        PsScript.VerifyPowerShellClassDigest(twice, "ps1");
    }
}
