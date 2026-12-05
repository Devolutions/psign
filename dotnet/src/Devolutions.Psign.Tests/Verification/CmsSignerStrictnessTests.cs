using System.Formats.Asn1;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Asn1;
using Devolutions.Psign.Core.Authenticode;
using Devolutions.Psign.Core.Cms;
using Devolutions.Psign.Core.Pe;
using Devolutions.Psign.Verification;
using Xunit;

namespace Devolutions.Psign.Tests.Verification;

/// <summary>
/// Strict CMS <c>SignerInfo</c> checks (Rust <c>pkcs7.rs</c> tests): single-valued PKCS#9 <c>contentType</c> /
/// <c>messageDigest</c>, <c>contentType</c> bound to <c>eContentType</c>, Authenticode indirect digest algorithm and
/// content type bindings, and ML-DSA signers without <c>signedAttrs</c>. Every check runs before signature verification,
/// so the cases mutate a real signed <c>SignedData</c>.
/// </summary>
public class CmsSignerStrictnessTests
{
    private static byte[] Tiny32Pkcs7()
    {
        var embedded = PeAuthenticode.NthPkcs7(Fixtures.Bytes("pe-authenticode-upstream/tiny32.signed.efi"), 0);
        AsnDecoder.ReadEncodedValue(embedded, AsnEncodingRules.BER, out _, out _, out var length);
        return embedded[..length];
    }

    private static CmsSignedData Tiny32SignedData() => CmsSignedData.Parse(Tiny32Pkcs7());

    /// <summary>A fresh copy of the fixture with the only signer's signed attributes replaced by <paramref name="edit"/>.</summary>
    private static CmsSignedData WithSignedAttrs(Action<List<CmsAttribute>> edit)
    {
        var sd = Tiny32SignedData();
        var attrs = sd.SignerInfos[0].SignedAttributes!;
        edit(attrs);
        return sd;
    }

    private static void Replace(List<CmsAttribute> attrs, string oid, params byte[][] values)
    {
        int index = attrs.FindIndex(a => a.Oid == oid);
        Assert.True(index >= 0, oid);
        attrs[index] = new CmsAttribute(oid, values);
    }

    private static byte[] OctetString(byte fill)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.WriteOctetString(Enumerable.Repeat(fill, 32).ToArray());
        return w.Encode();
    }

    private static string ContentTypeError(CmsSignedData sd) =>
        Assert.Throws<PsignException>(() => CmsTrustHelpers.VerifySignerInfoContentTypeAttribute(sd, sd.SignerInfos[0])).Message;

    [Fact]
    public void ContentTypeAttributeMustBeSingleAndMatchEContentType()
    {
        var sd = Tiny32SignedData();
        CmsTrustHelpers.VerifySignerInfoContentTypeAttribute(sd, sd.SignerInfos[0]);

        var missing = WithSignedAttrs(attrs => attrs.RemoveAll(a => a.Oid == Oids.Pkcs9ContentType));
        Assert.Equal("PKCS#9 contentType attribute not found", ContentTypeError(missing));

        var wrong = WithSignedAttrs(attrs => Replace(attrs, Oids.Pkcs9ContentType, Der.EncodeOid(Oids.Pkcs7Data)));
        Assert.Equal(
            $"PKCS#9 contentType {Oids.Pkcs7Data} does not match eContentType {Oids.SpcIndirectData}",
            ContentTypeError(wrong));

        // The full verifiers reject it before the signature check.
        Assert.Contains(
            "does not match eContentType",
            Assert.Throws<PsignException>(() => CmsTrustHelpers.VerifyPkcs9MessageDigestAndSignature(wrong, 0, new byte[32])).Message,
            StringComparison.Ordinal);
        Assert.Contains(
            "does not match eContentType",
            Assert.Throws<PsignException>(() => CmsTrustHelpers.VerifyPkcs9MessageDigestAndRsaSha256(wrong, 0, new byte[32])).Message,
            StringComparison.Ordinal);

        var multiValued = WithSignedAttrs(attrs =>
            Replace(attrs, Oids.Pkcs9ContentType, Der.EncodeOid(Oids.SpcIndirectData), Der.EncodeOid(Oids.Pkcs7Data)));
        Assert.Equal("PKCS#9 contentType attribute must have exactly one value (got 2)", ContentTypeError(multiValued));

        var duplicated = WithSignedAttrs(attrs => attrs.Add(new CmsAttribute(Oids.Pkcs9ContentType, Der.EncodeOid(Oids.SpcIndirectData))));
        Assert.Equal("SignerInfo has more than one PKCS#9 contentType attribute", ContentTypeError(duplicated));

        // Absent signedAttrs: nothing to check.
        var noAttrs = Tiny32SignedData();
        noAttrs.SignerInfos[0].SignedAttributes = null;
        CmsTrustHelpers.VerifySignerInfoContentTypeAttribute(noAttrs, noAttrs.SignerInfos[0]);
    }

    [Fact]
    public void MessageDigestAttributeMustBeSingleAndSingleValued()
    {
        var sd = Tiny32SignedData();
        Assert.NotEmpty(CmsTrustHelpers.SignerInfoPkcs9MessageDigestOctets(sd.SignerInfos[0]));

        var multiValued = WithSignedAttrs(attrs => Replace(attrs, Oids.Pkcs9MessageDigest, OctetString(1), OctetString(2)));
        Assert.Equal(
            "PKCS#9 messageDigest attribute must have exactly one value (got 2)",
            Assert.Throws<PsignException>(() => CmsTrustHelpers.SignerInfoPkcs9MessageDigestOctets(multiValued.SignerInfos[0])).Message);

        var duplicated = WithSignedAttrs(attrs => attrs.Add(new CmsAttribute(Oids.Pkcs9MessageDigest, OctetString(3))));
        Assert.Equal(
            "SignerInfo has more than one PKCS#9 messageDigest attribute",
            Assert.Throws<PsignException>(() => CmsTrustHelpers.SignerInfoPkcs9MessageDigestOctets(duplicated.SignerInfos[0])).Message);

        var missing = WithSignedAttrs(attrs => attrs.RemoveAll(a => a.Oid == Oids.Pkcs9MessageDigest));
        Assert.Equal(
            "PKCS#9 messageDigest attribute not found",
            Assert.Throws<PsignException>(() => CmsTrustHelpers.SignerInfoPkcs9MessageDigestOctets(missing.SignerInfos[0])).Message);
    }

    [Fact]
    public void AuthenticodeIndirectDigestAlgorithmAndContentTypeAreBound()
    {
        var sd = Tiny32SignedData();
        var digest = SpcIndirectDataContent.Parse(sd.EncapContent!).Digest;
        CmsTrustHelpers.VerifyAuthenticodeIndirectDigestAndSignature(sd, 0, digest);

        var mismatched = Tiny32SignedData();
        var signerOid = mismatched.SignerInfos[0].DigestAlgorithm.Oid;
        mismatched.SignerInfos[0].DigestAlgorithm = AlgorithmIdentifier.WithNull(Oids.Sha384);
        Assert.Equal(
            $"SpcIndirectData digest algorithm {signerOid} does not match SignerInfo digestAlgorithm {Oids.Sha384}",
            Assert.Throws<PsignException>(() => CmsTrustHelpers.VerifyAuthenticodeIndirectDigestAndSignature(mismatched, 0, digest)).Message);

        var notIndirect = Tiny32SignedData();
        notIndirect.EncapContentType = Oids.Pkcs7Data;
        var expected = $"Authenticode eContentType must be SpcIndirectDataContent {Oids.SpcIndirectData} (got {Oids.Pkcs7Data})";
        Assert.Equal(
            expected,
            Assert.Throws<PsignException>(() => CmsTrustHelpers.VerifyAuthenticodeIndirectDigestAndSignature(notIndirect, 0, digest)).Message);
        Assert.Equal(
            expected,
            Assert.Throws<PsignException>(() => CmsTrustHelpers.VerifyAuthenticodeIndirectDigestAndRsaSha256(notIndirect, 0, digest)).Message);
    }

    [Fact]
    public void SignerWithoutSignedAttrsIsOnlyAllowedForIdData()
    {
        var noAttrs = Tiny32SignedData();
        noAttrs.SignerInfos[0].SignedAttributes = null;
        Assert.Equal(
            $"ML-DSA SignerInfo without signedAttrs is only allowed for id-data content (got {Oids.SpcIndirectData})",
            Assert.Throws<PsignException>(() => CmsTrustHelpers.VerifyMlDsaSignature(noAttrs, 0)).Message);
    }
}
