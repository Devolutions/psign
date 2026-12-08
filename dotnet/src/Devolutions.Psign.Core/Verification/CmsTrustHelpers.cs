using System.Security.Cryptography;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Asn1;
using Devolutions.Psign.Core.Authenticode;
using Devolutions.Psign.Core.Cms;
using Devolutions.Psign.Core.Crypto;
using Devolutions.Psign.Core.X509;

namespace Devolutions.Psign.Verification;

/// <summary>Signature family of a CMS <c>SignerInfo</c> signer key (Rust <c>pkcs7::CmsSignerKeyKind</c>).</summary>
internal enum CmsSignerKeyKind
{
    /// <summary>RSA (<c>rsaEncryption</c>) signer certificate.</summary>
    Rsa,

    /// <summary>Pure ML-DSA signer (RFC 9882).</summary>
    MlDsa,

    /// <summary>Composite ML-DSA signer (RFC 10082).</summary>
    CompositeMlDsa,

    /// <summary>Anything else (ECDSA, EdDSA, ...).</summary>
    Other,
}

/// <summary>Helpers on <see cref="CmsSignerKeyKind"/>.</summary>
internal static class CmsSignerKeyKindExtensions
{
    /// <summary>Rust <c>CmsSignerKeyKind::is_ml_dsa</c>: pure or composite ML-DSA (verified by psign rather than picky).</summary>
    public static bool IsMlDsa(this CmsSignerKeyKind kind) => kind is CmsSignerKeyKind.MlDsa or CmsSignerKeyKind.CompositeMlDsa;
}

/// <summary>
/// CMS helpers from Rust <c>psign_sip_digest::pkcs7</c> used by the portable trust fallback paths (RSA PKCS#1 v1.5 with
/// SHA-256/384/512 or pure ML-DSA <c>SignerInfo</c> verification over <c>signedAttrs</c>, digest bindings, signer
/// certificate resolution).
/// </summary>
internal static class CmsTrustHelpers
{
    /// <summary><c>parse_pkcs7_signed_data_der</c>.</summary>
    public static CmsSignedData ParsePkcs7SignedDataDer(ReadOnlySpan<byte> pkcs7)
    {
        try
        {
            return CmsSignedData.Parse(pkcs7);
        }
        catch (Exception e) when (e is System.Formats.Asn1.AsnContentException or FormatException)
        {
            throw new PsignException($"SignedData: {e.Message}");
        }
    }

    /// <summary><c>signed_data_certificate_for_signer_identifier</c>.</summary>
    public static CertificateInfo CertificateForSigner(CmsSignedData sd, CmsSignerInfo si) => sd.CertificateForSigner(si);

    /// <summary><c>signed_data_spc_indirect_message_digest_octets</c>.</summary>
    public static byte[] SpcIndirectMessageDigestOctets(CmsSignedData sd)
    {
        if (sd.EncapContent is null)
        {
            throw new PsignException("SignedData missing encapsulated content");
        }

        try
        {
            return SpcIndirectDataContent.Parse(sd.EncapContent).Digest;
        }
        catch (PsignException e)
        {
            throw new PsignException($"SpcIndirectDataContent: {e.Message}");
        }
    }

    /// <summary><c>signer_info_pkcs9_message_digest_octets</c>.</summary>
    public static byte[] SignerInfoPkcs9MessageDigestOctets(CmsSignerInfo si)
    {
        if (si.SignedAttributes is null)
        {
            throw new PsignException("SignerInfo has no authenticated attributes");
        }

        byte[]? found = null;
        foreach (var attr in si.SignedAttributes)
        {
            if (attr.Oid != Oids.Pkcs9MessageDigest)
            {
                continue;
            }

            if (found is not null)
            {
                throw new PsignException("SignerInfo has more than one PKCS#9 messageDigest attribute");
            }

            if (attr.Values.Count != 1)
            {
                throw new PsignException($"PKCS#9 messageDigest attribute must have exactly one value (got {attr.Values.Count})");
            }

            var v = attr.Values[0];
            var t = Der.First(v);
            if (t is null || t.Value.Tag != 0x04 || t.Value.End != v.Length)
            {
                throw new PsignException("messageDigest attribute OCTET STRING: unexpected ASN.1 DER tag");
            }

            found = t.Value.Value(v).ToArray();
        }

        return found ?? throw new PsignException("PKCS#9 messageDigest attribute not found");
    }

    /// <summary>
    /// <c>verify_signer_info_content_type_attribute</c> (RFC 5652 section 11.1): when <c>signedAttrs</c> are present they
    /// must carry exactly one single-valued PKCS#9 <c>contentType</c> attribute equal to <c>encapContentInfo.eContentType</c>.
    /// </summary>
    public static void VerifySignerInfoContentTypeAttribute(CmsSignedData sd, CmsSignerInfo si)
    {
        if (si.SignedAttributes is null)
        {
            return;
        }

        string? contentType = null;
        foreach (var attr in si.SignedAttributes)
        {
            if (attr.Oid != Oids.Pkcs9ContentType)
            {
                continue;
            }

            if (contentType is not null)
            {
                throw new PsignException("SignerInfo has more than one PKCS#9 contentType attribute");
            }

            if (attr.Values.Count != 1)
            {
                throw new PsignException($"PKCS#9 contentType attribute must have exactly one value (got {attr.Values.Count})");
            }

            var v = attr.Values[0];
            var t = Der.First(v);
            if (t is null || t.Value.Tag != 0x06 || t.Value.End != v.Length)
            {
                throw new PsignException("contentType attribute OBJECT IDENTIFIER: unexpected ASN.1 DER tag");
            }

            contentType = Der.DecodeOid(v) ?? throw new PsignException("contentType attribute OBJECT IDENTIFIER: malformed OID");
        }

        if (contentType is null)
        {
            throw new PsignException("PKCS#9 contentType attribute not found");
        }

        if (contentType != sd.EncapContentType)
        {
            throw new PsignException($"PKCS#9 contentType {contentType} does not match eContentType {sd.EncapContentType}");
        }
    }

    /// <summary>
    /// <c>signed_data_checked_spc_indirect_message_digest</c>: <c>SpcIndirectData.messageDigest.digest</c> for the
    /// <c>SignerInfo</c> at <paramref name="signerIndex"/>, after checking that <c>eContentType</c> is
    /// <c>SPC_INDIRECT_DATA_OBJID</c> and that the indirect digest algorithm matches <c>SignerInfo.digestAlgorithm</c>.
    /// </summary>
    private static byte[] CheckedSpcIndirectMessageDigest(CmsSignedData sd, int signerIndex)
    {
        if (sd.EncapContentType != Oids.SpcIndirectData)
        {
            throw new PsignException(
                $"Authenticode eContentType must be SpcIndirectDataContent {Oids.SpcIndirectData} (got {sd.EncapContentType})");
        }

        if (sd.EncapContent is null)
        {
            throw new PsignException("SignedData missing encapsulated content");
        }

        SpcIndirectDataContent indirect;
        try
        {
            indirect = SpcIndirectDataContent.Parse(sd.EncapContent);
        }
        catch (PsignException e)
        {
            throw new PsignException($"SpcIndirectDataContent: {e.Message}");
        }

        var si = SignerInfoAt(sd, signerIndex);
        EnsureDigestAlgorithmParamsAbsentOrNull(indirect.DigestAlgorithm);
        if (indirect.DigestAlgorithm.Oid != si.DigestAlgorithm.Oid)
        {
            throw new PsignException(
                $"SpcIndirectData digest algorithm {indirect.DigestAlgorithm.Oid} does not match SignerInfo digestAlgorithm {si.DigestAlgorithm.Oid}");
        }

        return indirect.Digest;
    }

    /// <summary><c>verify_signed_data_authenticode_indirect_digest_and_rsa_sha256_pkcs1v15_signature</c>.</summary>
    public static void VerifyAuthenticodeIndirectDigestAndRsaSha256(CmsSignedData sd, int signerIndex, ReadOnlySpan<byte> expectedSubjectDigest)
    {
        var indirect = CheckedSpcIndirectMessageDigest(sd, signerIndex);
        if (!indirect.AsSpan().SequenceEqual(expectedSubjectDigest))
        {
            throw new PsignException("SpcIndirectData messageDigest does not match expected subject digest");
        }

        var econtentDigest = SHA256.HashData(sd.EncapContentDigestInput());
        VerifyPkcs9MessageDigestAndRsaSha256(sd, signerIndex, econtentDigest);
    }

    /// <summary><c>verify_signed_data_pkcs9_message_digest_and_rsa_sha256_pkcs1v15_signature</c>.</summary>
    public static void VerifyPkcs9MessageDigestAndRsaSha256(CmsSignedData sd, int signerIndex, ReadOnlySpan<byte> expectedContentDigest)
    {
        if (signerIndex >= sd.SignerInfos.Count)
        {
            throw new PsignException($"SignerInfo index {signerIndex} out of range (len {sd.SignerInfos.Count})");
        }

        VerifySignerInfoContentTypeAttribute(sd, sd.SignerInfos[signerIndex]);
        var md = SignerInfoPkcs9MessageDigestOctets(sd.SignerInfos[signerIndex]);
        if (!md.AsSpan().SequenceEqual(expectedContentDigest))
        {
            throw new PsignException("PKCS#9 messageDigest does not match expected content digest");
        }

        VerifyRsaSha256Signature(sd, signerIndex);
    }

    private static void EnsureDigestAlgorithmListed(CmsSignedData sd, CmsSignerInfo si)
    {
        if (!sd.DigestAlgorithms.Any(a => a.Oid == si.DigestAlgorithm.Oid))
        {
            throw new PsignException($"SignedData digestAlgorithms does not contain SignerInfo digestAlgorithm {si.DigestAlgorithm.Oid}");
        }
    }

    private static void EnsureDigestAlgorithmParamsAbsentOrNull(AlgorithmIdentifier alg)
    {
        if (alg.Parameters is not null && !alg.HasNullParameters)
        {
            throw new PsignException($"digestAlgorithm {alg.Oid} parameters must be NULL or absent");
        }
    }

    private static void EnsureRsaSignatureAlgorithmMatchesDigest(CmsSignerInfo si)
    {
        var allowed = si.DigestAlgorithm.Oid switch
        {
            Oids.Sha256 => Oids.Sha256WithRsa,
            Oids.Sha384 => Oids.Sha384WithRsa,
            Oids.Sha512 => Oids.Sha512WithRsa,
            var other => throw new PsignException($"unsupported RSA SignerInfo digestAlgorithm {other}"),
        };
        if (si.SignatureAlgorithm.Oid != Oids.RsaEncryption && si.SignatureAlgorithm.Oid != allowed)
        {
            throw new PsignException(
                $"RSA SignerInfo signatureAlgorithm {si.SignatureAlgorithm.Oid} does not match digestAlgorithm {si.DigestAlgorithm.Oid}");
        }
    }

    private static void VerifyRsaSha256Signature(CmsSignedData sd, int signerIndex)
    {
        if (signerIndex >= sd.SignerInfos.Count)
        {
            throw new PsignException($"SignerInfo index {signerIndex} out of range (len {sd.SignerInfos.Count})");
        }

        var si = sd.SignerInfos[signerIndex];
        if (si.DigestAlgorithm.Oid != Oids.Sha256)
        {
            throw new PsignException($"CMS fallback trust requires SignerInfo digestAlgorithm SHA-256 (got {si.DigestAlgorithm.Oid})");
        }

        EnsureDigestAlgorithmParamsAbsentOrNull(si.DigestAlgorithm);
        EnsureDigestAlgorithmListed(sd, si);
        EnsureRsaSignatureAlgorithmMatchesDigest(si);
        var cert = CertificateForSigner(sd, si);
        string spkiAlg = cert.PublicKeyAlgorithm.Oid;
        if (spkiAlg != Oids.RsaEncryption)
        {
            throw new PsignException($"CMS fallback trust requires RSA public key (got algorithm OID {spkiAlg})");
        }

        using var rsa = RSA.Create();
        try
        {
            rsa.ImportSubjectPublicKeyInfo(cert.SubjectPublicKeyInfo, out _);
        }
        catch (CryptographicException e)
        {
            throw new PsignException($"RSA public key from certificate: {e.Message}");
        }

        if (si.SignedAttributes is null)
        {
            throw new PsignException("SignerInfo has no authenticated attributes");
        }

        var prehash = SHA256.HashData(si.SignedAttributesSetDer());
        bool ok;
        try
        {
            ok = rsa.VerifyHash(prehash, si.Signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            ok = false;
        }

        if (!ok)
        {
            throw new PsignException("RSA PKCS#1 v1.5 verify over signedAttrs (SHA-256): signature error");
        }
    }

    private static CmsSignerInfo SignerInfoAt(CmsSignedData sd, int signerIndex)
    {
        if (signerIndex < 0 || signerIndex >= sd.SignerInfos.Count)
        {
            throw new PsignException($"SignerInfo index {signerIndex} out of range (len {sd.SignerInfos.Count})");
        }

        return sd.SignerInfos[signerIndex];
    }

    /// <summary>
    /// <c>signed_data_signer_key_kind</c>: classify the signer of <c>SignerInfo</c> at <paramref name="signerIndex"/> by its
    /// <c>signatureAlgorithm</c> and certificate public key (a pure or composite ML-DSA <c>signatureAlgorithm</c> alone
    /// selects that kind). <c>Set</c> is the pure ML-DSA parameter set (<c>null</c> for composite and other signers).
    /// </summary>
    public static (CmsSignerKeyKind Kind, MlDsaParameterSet? Set) SignerKeyKind(CmsSignedData sd, int signerIndex)
    {
        var si = SignerInfoAt(sd, signerIndex);
        if (MlDsaX509.FromOid(si.SignatureAlgorithm.Oid) is { } sigSet)
        {
            return (CmsSignerKeyKind.MlDsa, sigSet);
        }

        if (CompositeMlDsa.IsCompositeOid(si.SignatureAlgorithm.Oid))
        {
            return (CmsSignerKeyKind.CompositeMlDsa, null);
        }

        var cert = CertificateForSigner(sd, si);
        if (MlDsaX509.SpkiParameterSet(cert.SubjectPublicKeyInfo) is { } keySet)
        {
            return (CmsSignerKeyKind.MlDsa, keySet);
        }

        if (CompositeMlDsa.SpkiAlgorithm(cert.SubjectPublicKeyInfo) is not null)
        {
            return (CmsSignerKeyKind.CompositeMlDsa, null);
        }

        return cert.PublicKeyAlgorithm.Oid == Oids.RsaEncryption ? (CmsSignerKeyKind.Rsa, null) : (CmsSignerKeyKind.Other, null);
    }

    /// <summary>
    /// <c>pkcs7_der_has_ml_dsa_signer</c>: whether the DER PKCS#7 / CMS <c>ContentInfo(SignedData)</c> has a pure or
    /// composite ML-DSA primary signer (<c>false</c> rather than an error when the blob cannot be decoded).
    /// </summary>
    public static bool Pkcs7DerHasMlDsaSigner(ReadOnlySpan<byte> pkcs7Der)
    {
        try
        {
            return SignerKeyKind(ParsePkcs7SignedDataDer(pkcs7Der), 0).Kind.IsMlDsa();
        }
        catch (Exception e) when (e is PsignException or System.Formats.Asn1.AsnContentException or FormatException or CryptographicException)
        {
            return false;
        }
    }

    /// <summary><c>cms_digest_encapsulated_econtent_bytes</c>: hash the <c>eContent</c> value octets with <paramref name="digestOid"/>.</summary>
    public static byte[] CmsDigestEncapsulatedEcontentBytes(string digestOid, CmsSignedData sd)
    {
        var payload = sd.EncapContentDigestInput();
        return digestOid switch
        {
            Oids.Sha256 => SHA256.HashData(payload),
            Oids.Sha1 => SHA1.HashData(payload),
            Oids.Sha384 => SHA384.HashData(payload),
            Oids.Sha512 => SHA512.HashData(payload),
            _ => throw new PsignException($"unsupported digest OID for CMS encap hash: {digestOid}"),
        };
    }

    /// <summary>
    /// <c>verify_signed_data_authenticode_indirect_digest_and_signature</c>: match <paramref name="expectedSubjectDigest"/>
    /// against <c>SpcIndirectData.messageDigest</c>, check PKCS#9 <c>messageDigest</c> against the encapsulated content
    /// hashed with <c>SignerInfo.digestAlgorithm</c>, then verify the signature with the signer certificate key. RSA
    /// signers with SHA-256 keep the RSA / SHA-256 rules (<see cref="VerifyAuthenticodeIndirectDigestAndRsaSha256"/>); RSA
    /// signers with SHA-384/512, pure ML-DSA-44/65/87 signers (RFC 9882) and composite ML-DSA signers (RFC 10082) hash the
    /// encapsulated content with <c>SignerInfo.digestAlgorithm</c>.
    /// </summary>
    public static void VerifyAuthenticodeIndirectDigestAndSignature(CmsSignedData sd, int signerIndex, ReadOnlySpan<byte> expectedSubjectDigest)
    {
        var kind = SignerKeyKind(sd, signerIndex).Kind;
        if (!kind.IsMlDsa() && !RsaSignerUsesSha384OrSha512(sd, signerIndex, kind))
        {
            VerifyAuthenticodeIndirectDigestAndRsaSha256(sd, signerIndex, expectedSubjectDigest);
            return;
        }

        var indirect = CheckedSpcIndirectMessageDigest(sd, signerIndex);
        if (!indirect.AsSpan().SequenceEqual(expectedSubjectDigest))
        {
            throw new PsignException("SpcIndirectData messageDigest does not match expected subject digest");
        }

        var si = SignerInfoAt(sd, signerIndex);
        var econtentDigest = CmsDigestEncapsulatedEcontentBytes(si.DigestAlgorithm.Oid, sd);
        VerifyPkcs9MessageDigestAndSignature(sd, signerIndex, econtentDigest);
    }

    /// <summary>
    /// <c>verify_signed_data_pkcs9_message_digest_and_signature</c>: match PKCS#9 <c>messageDigest</c> against
    /// <paramref name="expectedContentDigest"/>, then verify the <c>SignerInfo</c> signature (RSA PKCS#1 v1.5 with
    /// SHA-256/384/512, or pure or composite ML-DSA).
    /// </summary>
    public static void VerifyPkcs9MessageDigestAndSignature(CmsSignedData sd, int signerIndex, ReadOnlySpan<byte> expectedContentDigest)
    {
        var kind = SignerKeyKind(sd, signerIndex).Kind;
        VerifySignerInfoContentTypeAttribute(sd, SignerInfoAt(sd, signerIndex));
        bool rsaSha384OrSha512 = RsaSignerUsesSha384OrSha512(sd, signerIndex, kind);
        if (!kind.IsMlDsa() && !rsaSha384OrSha512)
        {
            VerifyPkcs9MessageDigestAndRsaSha256(sd, signerIndex, expectedContentDigest);
            return;
        }

        var md = SignerInfoPkcs9MessageDigestOctets(SignerInfoAt(sd, signerIndex));
        if (!md.AsSpan().SequenceEqual(expectedContentDigest))
        {
            throw new PsignException("PKCS#9 messageDigest does not match expected content digest");
        }

        if (rsaSha384OrSha512)
        {
            VerifyRsaSha384OrSha512Signature(sd, signerIndex);
        }
        else
        {
            VerifyMlDsaSignature(sd, signerIndex);
        }
    }

    /// <summary><c>rsa_signer_uses_sha384_or_sha512</c>: an RSA signer whose <c>SignerInfo.digestAlgorithm</c> is SHA-384 or SHA-512.</summary>
    private static bool RsaSignerUsesSha384OrSha512(CmsSignedData sd, int signerIndex, CmsSignerKeyKind kind) =>
        kind == CmsSignerKeyKind.Rsa && SignerInfoAt(sd, signerIndex).DigestAlgorithm.Oid is Oids.Sha384 or Oids.Sha512;

    /// <summary>
    /// <c>verify_signed_data_rsa_sha384_or_sha512_pkcs1v15_signature</c>: RSA PKCS#1 v1.5 over the DER <c>signedAttrs</c>
    /// with a SHA-384 or SHA-512 <c>SignerInfo.digestAlgorithm</c> (what <c>signtool /fd sha384|sha512</c> and psign produce).
    /// </summary>
    private static void VerifyRsaSha384OrSha512Signature(CmsSignedData sd, int signerIndex)
    {
        var si = SignerInfoAt(sd, signerIndex);
        EnsureDigestAlgorithmParamsAbsentOrNull(si.DigestAlgorithm);
        EnsureDigestAlgorithmListed(sd, si);
        EnsureRsaSignatureAlgorithmMatchesDigest(si);
        var cert = CertificateForSigner(sd, si);
        using var rsa = RSA.Create();
        try
        {
            rsa.ImportSubjectPublicKeyInfo(cert.SubjectPublicKeyInfo, out _);
        }
        catch (CryptographicException e)
        {
            throw new PsignException($"RSA public key from certificate: {e.Message}");
        }

        if (si.SignedAttributes is null)
        {
            throw new PsignException("SignerInfo has no authenticated attributes");
        }

        bool sha384 = si.DigestAlgorithm.Oid == Oids.Sha384;
        var attrs = si.SignedAttributesSetDer();
        var prehash = sha384 ? SHA384.HashData(attrs) : SHA512.HashData(attrs);
        bool ok;
        try
        {
            ok = rsa.VerifyHash(prehash, si.Signature, sha384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            ok = false;
        }

        if (!ok)
        {
            throw new PsignException($"RSA PKCS#1 v1.5 verify over signedAttrs ({(sha384 ? "SHA-384" : "SHA-512")}): signature error");
        }
    }

    /// <summary>
    /// <c>verify_signed_data_ml_dsa_signature</c>: verify a pure ML-DSA (RFC 9882) or composite ML-DSA (RFC 10082)
    /// <c>SignerInfo.signature</c>. The message is the DER <c>SignedAttributes</c> when present (always for Authenticode),
    /// otherwise the encapsulated content octets (only for <c>id-data</c> content); <c>SignerInfo.digestAlgorithm</c> must
    /// be SHA-256, SHA-384, or SHA-512 for pure ML-DSA and the composite pre-hash for composite ML-DSA.
    /// </summary>
    public static void VerifyMlDsaSignature(CmsSignedData sd, int signerIndex)
    {
        var si = SignerInfoAt(sd, signerIndex);
        if (CompositeMlDsa.FromOid(si.SignatureAlgorithm.Oid) is { } composite)
        {
            CompositeMlDsa.EnsureSupported(composite);
            var preHash = CompositeMlDsa.PreHash(composite);
            if (si.DigestAlgorithm.Oid != CompositeMlDsa.PreHashDigestOid(preHash))
            {
                throw new PsignException(
                    $"{CompositeMlDsa.Name(composite)} SignerInfo digestAlgorithm must be {CompositeMlDsa.PreHashName(preHash)} (RFC 10082); got {si.DigestAlgorithm.Oid}");
            }
        }

        int expectedVersion = si.SidIsIssuerAndSerialNumber ? 1 : 3;
        if (si.Version != expectedVersion)
        {
            throw new PsignException($"ML-DSA SignerInfo version {si.Version} does not match SignerIdentifier (expected {expectedVersion})");
        }

        var digestOid = si.DigestAlgorithm.Oid;
        int expectedDigestLen = digestOid switch
        {
            Oids.Sha256 => 32,
            Oids.Sha384 => 48,
            Oids.Sha512 => 64,
            _ => throw new PsignException($"ML-DSA SignerInfo digestAlgorithm must be SHA-256, SHA-384, or SHA-512 (got {digestOid})"),
        };

        EnsureDigestAlgorithmParamsAbsentOrNull(si.DigestAlgorithm);
        EnsureDigestAlgorithmListed(sd, si);
        VerifySignerInfoContentTypeAttribute(sd, si);
        var cert = CertificateForSigner(sd, si);
        byte[] message;
        if (si.SignedAttributes is not null)
        {
            var md = SignerInfoPkcs9MessageDigestOctets(si);
            if (md.Length != expectedDigestLen)
            {
                throw new PsignException(
                    $"ML-DSA SignerInfo messageDigest length {md.Length} does not match digestAlgorithm {digestOid} ({expectedDigestLen} bytes)");
            }

            message = si.SignedAttributesSetDer();
        }
        else
        {
            if (sd.EncapContentType != Oids.Pkcs7Data)
            {
                throw new PsignException(
                    $"ML-DSA SignerInfo without signedAttrs is only allowed for id-data content (got {sd.EncapContentType})");
            }

            if (sd.EncapContent is null)
            {
                throw new PsignException("ML-DSA SignerInfo without signedAttrs requires encapsulated content");
            }

            if (sd.EncapContent.Length == 0 || sd.EncapContent[0] != 0x04)
            {
                throw new PsignException("ML-DSA SignerInfo without signedAttrs requires OCTET STRING id-data eContent");
            }

            message = sd.EncapContentDigestInput();
        }

        try
        {
            CompositeMlDsa.VerifyPqWithSpki(cert.SubjectPublicKeyInfo, si.SignatureAlgorithm, message, si.Signature);
        }
        catch (PsignException e)
        {
            throw new PsignException($"ML-DSA verify over signedAttrs: {e.Message}");
        }
    }

    /// <summary>Validate canonical base-128 sub-identifiers without decoding them into fixed-width integers.</summary>
    internal static bool OidValueIsCanonical(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
        {
            return false;
        }

        bool startsSubidentifier = true;
        foreach (var b in value)
        {
            if (startsSubidentifier && b == 0x80)
            {
                return false;
            }

            startsSubidentifier = (b & 0x80) == 0;
        }

        return startsSubidentifier;
    }

    /// <summary>
    /// Search an EKU SEQUENCE for <paramref name="expectedOidValue"/> (OID content octets) without decoding unrelated
    /// OIDs into fixed-width arcs (Rust <c>trust_pkcs7::extended_key_usage_contains</c>).
    /// </summary>
    internal static bool ExtendedKeyUsageContains(ReadOnlySpan<byte> der, ReadOnlySpan<byte> expectedOidValue)
    {
        var outer = Der.First(der) ?? throw new PsignException("ExtendedKeyUsage extension header: malformed DER");
        if (outer.Tag != 0x30)
        {
            throw new PsignException("ExtendedKeyUsage extension is not a SEQUENCE");
        }

        if (outer.End != der.Length)
        {
            throw new PsignException("ExtendedKeyUsage extension trailing data: trailing data");
        }

        bool found = false;
        int pos = outer.ValueStart;
        while (pos < outer.ValueEnd)
        {
            var entry = Der.TlvAt(der, pos, outer.ValueEnd) ?? throw new PsignException("ExtendedKeyUsage OID header: malformed DER");
            if (entry.Tag != 0x06)
            {
                throw new PsignException("ExtendedKeyUsage entry is not an OBJECT IDENTIFIER");
            }

            var value = entry.Value(der);
            if (!OidValueIsCanonical(value))
            {
                throw new PsignException("ExtendedKeyUsage contains a non-canonical or truncated OID");
            }

            found |= value.SequenceEqual(expectedOidValue);
            pos = entry.End;
        }

        return found;
    }

    private static readonly byte[] CodeSigningOidValue = OidValue(Oids.EkuCodeSigning);

    internal static byte[] OidValue(string oid)
    {
        var tlv = Der.EncodeOid(oid);
        var t = Der.First(tlv)!.Value;
        return t.Value(tlv).ToArray();
    }

    /// <summary>Whether <paramref name="cert"/> carries any ExtendedKeyUsage extension.</summary>
    public static bool HasEkuExtension(CertificateInfo cert) =>
        cert.Extensions.Any(e => e.Oid == Oids.ExtendedKeyUsage);

    /// <summary><c>x509_cert_has_code_signing_eku</c>.</summary>
    public static bool HasCodeSigningEku(CertificateInfo cert)
    {
        foreach (var ext in cert.Extensions.Where(e => e.Oid == Oids.ExtendedKeyUsage))
        {
            if (ExtendedKeyUsageContains(ext.Value, CodeSigningOidValue))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Embedded X.509 certificates (non-certificate choices skipped; malformed ones are an error).</summary>
    public static List<CertificateInfo> EmbeddedCertificatesStrict(CmsSignedData sd, string errorPrefix)
    {
        var output = new List<CertificateInfo>();
        if (sd.Certificates is null)
        {
            return output;
        }

        foreach (var c in sd.Certificates)
        {
            if (c.Length == 0 || c[0] != 0x30)
            {
                continue;
            }

            try
            {
                output.Add(CertificateInfo.Parse(c));
            }
            catch (Exception e) when (e is PsignException or System.Formats.Asn1.AsnContentException or FormatException or CryptographicException)
            {
                throw new PsignException($"{errorPrefix}: {e.Message}");
            }
        }

        return output;
    }
}
