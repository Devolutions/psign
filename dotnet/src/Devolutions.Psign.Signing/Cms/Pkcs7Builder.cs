using System.Security.Cryptography;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Asn1;
using Devolutions.Psign.Core.Authenticode;
using Devolutions.Psign.Core.Cms;
using Devolutions.Psign.Core.Crypto;
using Devolutions.Psign.Core.X509;
using Devolutions.Psign.Signing.Keys;
using Devolutions.Psign.Signing.Providers;

namespace Devolutions.Psign.Signing.Cms;

/// <summary>Signed-attribute profile for generic CMS <c>SignedData</c> (Rust <c>Pkcs7SignedAttributeProfile</c>).</summary>
public enum Pkcs7SignedAttributeProfile
{
    /// <summary>RFC 5652 minimum: <c>contentType</c> and <c>messageDigest</c>.</summary>
    Basic,

    /// <summary>NuGet author signature attributes (includes <c>signingTime</c>).</summary>
    NuGetAuthor,

    /// <summary>NuGet author attributes without <c>signingTime</c> (stable across split prehash / from-signature steps).</summary>
    NuGetAuthorWithoutSigningTime,
}

/// <summary>Whether <c>encapContentInfo</c> embeds the signed content (Rust <c>Pkcs7ContentMode</c>).</summary>
public enum Pkcs7ContentMode
{
    Attached,
    Detached,
}

/// <summary>
/// Produces a raw signature over a digest of the DER signed attributes (RSA PKCS#1 v1.5). Implemented by local keys and
/// remote signers (Azure Key Vault, Azure Artifact Signing, precomputed signatures).
/// </summary>
public interface IDigestSigner
{
    /// <summary>Sign <paramref name="digest"/> (already hashed with <paramref name="hash"/>).</summary>
    byte[] SignDigest(byte[] digest, AuthenticodeHashKind hash);
}

/// <summary>Local RSA PKCS#1 v1.5 signer.</summary>
public sealed class RsaDigestSigner : IDigestSigner, IDisposable
{
    private readonly RSA _key;
    private readonly bool _ownsKey;

    public RsaDigestSigner(RSA key)
        : this(key, ownsKey: false)
    {
    }

    public RsaDigestSigner(RSA key, bool ownsKey)
    {
        _key = key;
        _ownsKey = ownsKey;
    }

    public byte[] SignDigest(byte[] digest, AuthenticodeHashKind hash) =>
        _key.SignHash(digest, hash.HashAlgorithmName(), RSASignaturePadding.Pkcs1);

    public void Dispose()
    {
        if (_ownsKey)
        {
            _key.Dispose();
        }
    }
}

/// <summary>Signer that returns a precomputed signature (split prehash / from-signature workflows).</summary>
public sealed class PrecomputedDigestSigner : IDigestSigner
{
    private readonly byte[] _signature;

    public PrecomputedDigestSigner(byte[] signature) => _signature = signature;

    public byte[] SignDigest(byte[] digest, AuthenticodeHashKind hash) => _signature;
}

/// <summary>
/// A signer that signs the DER signed attributes themselves rather than a digest of them, and names its own
/// <c>SignerInfo.signatureAlgorithm</c> (pure ML-DSA, RFC 9882). <see cref="Pkcs7Builder"/> detects this interface and
/// calls <see cref="SignMessage"/> instead of <see cref="IDigestSigner.SignDigest"/>.
/// </summary>
public interface IMessageSigner : IDigestSigner
{
    /// <summary><c>SignerInfo.signatureAlgorithm</c> written for signatures from this signer.</summary>
    AlgorithmIdentifier SignatureAlgorithm { get; }

    /// <summary>Sign <paramref name="message"/> (the DER <c>SignedAttributes</c> <c>SET OF Attribute</c> octets).</summary>
    byte[] SignMessage(byte[] message);
}

/// <summary>
/// Local pure ML-DSA signer (FIPS 204 deterministic variant, empty context; Rust <c>LocalSigningKey::MlDsa</c>). The
/// signature covers the DER signed attributes and <c>SignerInfo.signatureAlgorithm</c> is <c>id-ml-dsa-*</c> with absent
/// parameters.
/// </summary>
public sealed class MlDsaMessageSigner : IMessageSigner
{
    public MlDsaMessageSigner(MlDsaPrivateKey key) => Key = key;

    /// <summary>The ML-DSA private key.</summary>
    public MlDsaPrivateKey Key { get; }

    public AlgorithmIdentifier SignatureAlgorithm => Key.SignatureAlgorithm;

    public byte[] SignMessage(byte[] message) => Key.Sign(message);

    /// <summary>ML-DSA (pure mode) cannot sign a precomputed digest.</summary>
    public byte[] SignDigest(byte[] digest, AuthenticodeHashKind hash) =>
        throw new PsignException($"{MlDsaX509.Name(Key.ParameterSet)} keys sign the full message (pure ML-DSA); they cannot sign a precomputed digest");
}

/// <summary>
/// Local composite ML-DSA signer (RFC 10073 / RFC 10082; Rust <c>LocalSigningKey::CompositeMlDsa</c>). The signature covers
/// the DER signed attributes with an empty application context, <c>SignerInfo.signatureAlgorithm</c> is the
/// <c>id-MLDSA*-*</c> OID with absent parameters, and the CMS <c>digestAlgorithm</c> must be the composite pre-hash.
/// </summary>
public sealed class CompositeMlDsaMessageSigner : IMessageSigner
{
    public CompositeMlDsaMessageSigner(CompositeMlDsaPrivateKey key) => Key = key;

    /// <summary>The composite ML-DSA private key.</summary>
    public CompositeMlDsaPrivateKey Key { get; }

    public AlgorithmIdentifier SignatureAlgorithm => Key.SignatureAlgorithm;

    public byte[] SignMessage(byte[] message) => Key.Sign(message);

    /// <summary>Composite ML-DSA signs the full message; it cannot sign a precomputed digest.</summary>
    public byte[] SignDigest(byte[] digest, AuthenticodeHashKind hash) =>
        throw new PsignException($"{CompositeMlDsa.Name(Key.Algorithm)} keys sign the full message (composite ML-DSA); they cannot sign a precomputed digest");

    /// <summary>
    /// Throw unless <paramref name="digest"/> is the composite pre-hash (RFC 10082 ties the CMS <c>digestAlgorithm</c> to it;
    /// Rust <c>MessageSigner::ensure_digest</c>).
    /// </summary>
    public void EnsureDigest(AuthenticodeHashKind digest) => EnsureDigest(Key.Algorithm, digest);

    /// <inheritdoc cref="EnsureDigest(AuthenticodeHashKind)"/>
    public static void EnsureDigest(CompositeMlDsaAlgorithm algorithm, AuthenticodeHashKind digest)
    {
        var name = CompositeMlDsa.Name(algorithm);
        var required = CompositeMlDsa.PreHashDigest(algorithm)
            ?? throw new PsignException($"{name} (SHAKE256 pre-hash) is not supported");
        if (digest != required)
        {
            var cli = required == AuthenticodeHashKind.Sha256 ? "sha256" : "sha512";
            throw new PsignException(
                $"{name} signatures require the {CompositeMlDsa.PreHashName(CompositeMlDsa.PreHash(algorithm))} file digest (RFC 10082 ties the CMS digestAlgorithm to the composite pre-hash); sign with --digest {cli} (signtool /fd {cli})");
        }
    }
}

/// <summary>Message signer that returns a precomputed signature with its <c>SignerInfo.signatureAlgorithm</c>.</summary>
public sealed class PrecomputedMessageSigner : IMessageSigner
{
    private readonly byte[] _signature;

    public PrecomputedMessageSigner(byte[] signature, AlgorithmIdentifier signatureAlgorithm)
    {
        _signature = signature;
        SignatureAlgorithm = signatureAlgorithm;
    }

    public AlgorithmIdentifier SignatureAlgorithm { get; }

    public byte[] SignMessage(byte[] message) => _signature;

    public byte[] SignDigest(byte[] digest, AuthenticodeHashKind hash) => _signature;
}

/// <summary>
/// CMS / PKCS#7 <c>SignedData</c> producers (port of the producer half of Rust <c>pkcs7.rs</c>). Output is
/// byte-identical to the Rust implementation for the same inputs (deterministic RSA PKCS#1 v1.5, sorted DER sets).
/// </summary>
public static class Pkcs7Builder
{
    /// <summary>Ensure <paramref name="kind"/> is a SHA-2 algorithm supported by the portable producer.</summary>
    public static void RequireSigningDigest(AuthenticodeHashKind kind)
    {
        if (kind == AuthenticodeHashKind.Sha1)
        {
            throw new PsignException("portable signing supports SHA-256, SHA-384, and SHA-512 digests only");
        }
    }

    /// <summary>Digest algorithm identifier without parameters (generic CMS profile).</summary>
    public static AlgorithmIdentifier DigestAlgorithm(AuthenticodeHashKind kind) => AlgorithmIdentifier.Absent(kind.Oid());

    /// <summary>Digest algorithm identifier with NULL parameters (Authenticode profile).</summary>
    public static AlgorithmIdentifier AuthenticodeDigestAlgorithm(AuthenticodeHashKind kind) => AlgorithmIdentifier.WithNull(kind.Oid());

    /// <summary><c>shaNNNWithRSAEncryption</c> with NULL parameters.</summary>
    public static AlgorithmIdentifier RsaDigestSignatureAlgorithm(AuthenticodeHashKind kind) => AlgorithmIdentifier.WithNull(kind.RsaSignatureOid());

    /// <summary><c>rsaEncryption</c> with NULL parameters (Authenticode <c>SignerInfo.signatureAlgorithm</c>).</summary>
    public static AlgorithmIdentifier AuthenticodeRsaSignatureAlgorithm() => AlgorithmIdentifier.WithNull(Oids.RsaEncryption);

    // ---------------------------------------------------------------- attributes

    /// <summary>PKCS#9 <c>messageDigest</c>.</summary>
    public static CmsAttribute MessageDigestAttribute(byte[] digest) =>
        new(Oids.Pkcs9MessageDigest, Der.EncodeTlv(0x04, digest));

    /// <summary>PKCS#9 <c>contentType</c>.</summary>
    public static CmsAttribute ContentTypeAttribute(string contentType) =>
        new(Oids.Pkcs9ContentType, Der.EncodeOid(contentType));

    /// <summary>Empty <c>SpcSpOpusInfo</c> (<c>SEQUENCE {}</c>).</summary>
    public static CmsAttribute SpcSpOpusInfoAttribute() => new(Oids.SpcSpOpusInfo, [0x30, 0x00]);

    /// <summary><c>SpcStatementType</c> = individual code signing.</summary>
    public static CmsAttribute SpcStatementTypeAttribute() =>
        new(Oids.SpcStatementType, Der.EncodeSequence(Der.EncodeOid(Oids.SpcIndividualCodeSigning)));

    /// <summary>PKCS#9 <c>signingTime</c> encoded per RFC 5652 §11.3 (UTCTime for 1950..2049, GeneralizedTime otherwise).</summary>
    public static CmsAttribute SigningTimeAttribute(DateTimeOffset now) =>
        new(Oids.Pkcs9SigningTime, Asn1Time.EncodeTime(now));

    /// <summary>CAdES <c>commitmentTypeIndication</c> with only a commitment type identifier.</summary>
    public static CmsAttribute CommitmentTypeIndicationAttribute(string commitmentType) =>
        new(Oids.Pkcs9CommitmentTypeIndication, Der.EncodeSequence(Der.EncodeOid(commitmentType)));

    /// <summary>ESS <c>signingCertificateV2</c> with an explicit SHA-256 hash algorithm and issuer/serial.</summary>
    public static CmsAttribute SigningCertificateV2Attribute(CertificateInfo signerCert)
    {
        var hashAlgorithm = DigestAlgorithm(AuthenticodeHashKind.Sha256).Encode();
        var certHash = Der.EncodeTlv(0x04, SHA256.HashData(signerCert.RawData));
        var directoryName = Der.EncodeTlv(0xA4, signerCert.Issuer);
        var generalNames = Der.EncodeSequence(directoryName);
        var issuerSerial = Der.EncodeSequence(generalNames, signerCert.SerialNumberEncoded);
        var essCertIdV2 = Der.EncodeSequence(hashAlgorithm, certHash, issuerSerial);
        var certs = Der.EncodeSequence(essCertIdV2);
        return new CmsAttribute(Oids.Pkcs9SigningCertificateV2, Der.EncodeSequence(certs));
    }

    /// <summary>RFC 5652 §5.4 <c>eContent</c> digest: hash the value octets of <paramref name="econtentDer"/>.</summary>
    public static byte[] EncapsulatedContentDigest(byte[] econtentDer, AuthenticodeHashKind kind)
    {
        var t = Der.First(econtentDer);
        if (t is null || t.Value.End != econtentDer.Length)
        {
            throw new PsignException("trailing octets after encapsulated content DER");
        }

        return kind.Hash(t.Value.Value(econtentDer));
    }

    /// <summary>Authenticode signed attributes for <paramref name="indirect"/>.</summary>
    public static List<CmsAttribute> AuthenticodeSignedAttributes(SpcIndirectDataContent indirect, AuthenticodeHashKind kind)
    {
        var digest = EncapsulatedContentDigest(indirect.Encode(), kind);
        return
        [
            SpcSpOpusInfoAttribute(),
            ContentTypeAttribute(Oids.SpcIndirectData),
            SpcStatementTypeAttribute(),
            MessageDigestAttribute(digest),
        ];
    }

    /// <summary>Generic CMS signed attributes for a profile (Rust <c>pkcs7_signed_attrs</c>).</summary>
    public static List<CmsAttribute> SignedAttributes(
        string econtentType,
        byte[] econtentDer,
        AuthenticodeHashKind kind,
        Pkcs7SignedAttributeProfile profile,
        CertificateInfo? signerCert,
        DateTimeOffset? signingTime = null)
    {
        var digest = EncapsulatedContentDigest(econtentDer, kind);
        var attrs = new List<CmsAttribute>
        {
            ContentTypeAttribute(econtentType),
            MessageDigestAttribute(digest),
        };
        if (profile != Pkcs7SignedAttributeProfile.Basic)
        {
            if (signerCert is null)
            {
                throw new PsignException("NuGet author signed attributes require the signer certificate");
            }

            if (profile == Pkcs7SignedAttributeProfile.NuGetAuthor)
            {
                attrs.Add(SigningTimeAttribute(signingTime ?? DateTimeOffset.UtcNow));
            }

            attrs.Add(CommitmentTypeIndicationAttribute(Oids.CommitmentTypeProofOfOrigin));
            attrs.Add(SigningCertificateV2Attribute(signerCert));
        }

        return attrs;
    }

    /// <summary>DER <c>SET OF Attribute</c> (tag 0x31) — the octets signed per RFC 5652 §5.4.</summary>
    public static byte[] SignedAttributesDer(IEnumerable<CmsAttribute> attributes) => CmsAttribute.EncodeSet(0x31, attributes);

    /// <summary>Digest of the DER signed attributes that a (remote) RSA signer must sign.</summary>
    public static byte[] SignedAttributesDigest(IEnumerable<CmsAttribute> attributes, AuthenticodeHashKind kind) =>
        kind.Hash(SignedAttributesDer(attributes));

    /// <summary>
    /// The message signer behind <paramref name="signer"/> (itself, or the local key of a
    /// <see cref="LocalKeySigningProvider"/>), or <c>null</c> for digest signers.
    /// </summary>
    public static IMessageSigner? MessageSignerOf(IDigestSigner signer) => signer switch
    {
        IMessageSigner m => m,
        LocalKeySigningProvider p => p.Identity.Signer as IMessageSigner,
        _ => null,
    };

    /// <summary>
    /// Sign DER signed attributes: message signers (ML-DSA) sign the octets and supply their algorithm; digest signers sign
    /// the <paramref name="kind"/> hash and use <paramref name="digestSignatureAlgorithm"/>.
    /// </summary>
    private static (byte[] Signature, AlgorithmIdentifier SignatureAlgorithm) SignAttributes(
        IDigestSigner signer,
        List<CmsAttribute> attrs,
        AuthenticodeHashKind kind,
        AlgorithmIdentifier digestSignatureAlgorithm)
    {
        var der = SignedAttributesDer(attrs);
        if (MessageSignerOf(signer) is { } messageSigner)
        {
            (messageSigner as CompositeMlDsaMessageSigner)?.EnsureDigest(kind);
            return (messageSigner.SignMessage(der), messageSigner.SignatureAlgorithm);
        }

        return (signer.SignDigest(kind.Hash(der), kind), digestSignatureAlgorithm);
    }

    /// <summary>Replace the PKCS#9 <c>messageDigest</c> value.</summary>
    public static List<CmsAttribute> ReplaceMessageDigest(IEnumerable<CmsAttribute> attributes, byte[] newDigest)
    {
        bool found = false;
        var result = new List<CmsAttribute>();
        foreach (var a in attributes)
        {
            if (a.Oid == Oids.Pkcs9MessageDigest)
            {
                found = true;
                result.Add(MessageDigestAttribute(newDigest));
            }
            else
            {
                result.Add(a);
            }
        }

        if (!found)
        {
            throw new PsignException($"authenticated attributes contain no PKCS#9 messageDigest ({Oids.Pkcs9MessageDigest})");
        }

        return result;
    }

    // ---------------------------------------------------------------- Authenticode

    /// <summary>Digest a remote signer must sign for an Authenticode payload.</summary>
    public static byte[] AuthenticodeRemoteSignedAttributesDigest(SpcIndirectDataContent indirect, AuthenticodeHashKind kind) =>
        SignedAttributesDigest(AuthenticodeSignedAttributes(indirect, kind), kind);

    /// <summary>
    /// DER <c>SignedAttributes</c> an Authenticode signer signs for <paramref name="indirect"/> (Rust
    /// <c>authenticode_signed_attrs_der</c>): RSA signers sign a digest of these octets, pure ML-DSA signers (RFC 9882) and
    /// composite ML-DSA signers (RFC 10082) the octets themselves.
    /// </summary>
    public static byte[] AuthenticodeSignedAttributesDer(SpcIndirectDataContent indirect, AuthenticodeHashKind kind) =>
        SignedAttributesDer(AuthenticodeSignedAttributes(indirect, kind));

    /// <summary>Rust <c>validate_composite_ml_dsa_cms_builder_inputs</c>; <c>false</c> when neither side is composite.</summary>
    private static bool ValidateCompositeMlDsaBuilderInputs(
        CertificateInfo signerCert,
        byte[] signature,
        AlgorithmIdentifier signatureAlgorithm,
        AuthenticodeHashKind kind)
    {
        if (CompositeMlDsa.AlgorithmOf(signatureAlgorithm) is not { } sigAlg)
        {
            if (CompositeMlDsa.SpkiAlgorithm(signerCert.SubjectPublicKeyInfo) is { } certAlg)
            {
                throw new PsignException(
                    $"signer certificate carries a composite {CompositeMlDsa.Name(certAlg)} key but CMS signatureAlgorithm is {signatureAlgorithm.Oid}");
            }

            return false;
        }

        CompositeMlDsa.EnsureSupported(sigAlg);
        CompositeMlDsaAlgorithm keyAlg;
        try
        {
            (keyAlg, _) = CompositeMlDsa.SpkiPublicKey(signerCert.SubjectPublicKeyInfo);
        }
        catch (PsignException e)
        {
            throw new PsignException($"CMS composite ML-DSA signer certificate: {e.Message}", e);
        }

        if (keyAlg != sigAlg)
        {
            throw new PsignException(
                $"CMS signatureAlgorithm {CompositeMlDsa.Name(sigAlg)} does not match signer certificate {CompositeMlDsa.Name(keyAlg)} key");
        }

        var preHash = CompositeMlDsa.PreHash(sigAlg);
        var digestOid = kind.Oid();
        if (digestOid != CompositeMlDsa.PreHashDigestOid(preHash))
        {
            throw new PsignException(
                $"{CompositeMlDsa.Name(sigAlg)} requires {CompositeMlDsa.PreHashName(preHash)} as the CMS digestAlgorithm (RFC 10082); got {digestOid}");
        }

        if (signature.Length <= MlDsa.SignatureSize(CompositeMlDsa.MlDsaSet(sigAlg)))
        {
            throw new PsignException($"{CompositeMlDsa.Name(sigAlg)} CMS signature is too short ({signature.Length} bytes)");
        }

        return true;
    }

    private static void ValidateMlDsaBuilderInputs(
        CertificateInfo signerCert,
        byte[] signature,
        AlgorithmIdentifier signatureAlgorithm,
        AuthenticodeHashKind kind)
    {
        if (ValidateCompositeMlDsaBuilderInputs(signerCert, signature, signatureAlgorithm, kind))
        {
            return;
        }

        if (MlDsaX509.AlgorithmParameterSet(signatureAlgorithm) is not { } sigSet)
        {
            if (MlDsaX509.SpkiParameterSet(signerCert.SubjectPublicKeyInfo) is { } certSet)
            {
                throw new PsignException(
                    $"signer certificate carries a {MlDsaX509.Name(certSet)} key but CMS signatureAlgorithm is {signatureAlgorithm.Oid}");
            }

            return;
        }

        MlDsaParameterSet keySet;
        try
        {
            (keySet, _) = MlDsaX509.SpkiPublicKey(signerCert.SubjectPublicKeyInfo);
        }
        catch (PsignException e)
        {
            throw new PsignException($"CMS ML-DSA signer certificate: {e.Message}", e);
        }

        if (keySet != sigSet)
        {
            throw new PsignException(
                $"CMS signatureAlgorithm {MlDsaX509.Name(sigSet)} does not match signer certificate {MlDsaX509.Name(keySet)} key");
        }

        var expectedLen = MlDsa.SignatureSize(sigSet);
        if (signature.Length != expectedLen)
        {
            throw new PsignException(
                $"{MlDsaX509.Name(sigSet)} CMS signature must be {expectedLen} bytes (got {signature.Length})");
        }
    }

    /// <summary>
    /// Create Authenticode PKCS#7 <c>ContentInfo(SignedData)</c> DER. <paramref name="signer"/> receives the digest of the
    /// DER signed attributes.
    /// </summary>
    public static byte[] CreateAuthenticode(
        SpcIndirectDataContent indirect,
        AuthenticodeHashKind kind,
        CertificateInfo signerCert,
        IEnumerable<CertificateInfo> chainCerts,
        IDigestSigner signer)
    {
        RequireSigningDigest(kind);
        var attrs = AuthenticodeSignedAttributes(indirect, kind);
        var (signature, signatureAlgorithm) = SignAttributes(signer, attrs, kind, AuthenticodeRsaSignatureAlgorithm());
        ValidateMlDsaBuilderInputs(signerCert, signature, signatureAlgorithm, kind);
        var signerInfo = new CmsSignerInfo(
            1,
            CmsSignerInfo.IssuerAndSerialSid(signerCert),
            AuthenticodeDigestAlgorithm(kind),
            attrs,
            signatureAlgorithm,
            signature,
            null);
        return Assemble(Oids.SpcIndirectData, indirect.Encode(), AuthenticodeDigestAlgorithm(kind), signerCert, chainCerts, signerInfo, attached: true);
    }

    /// <summary>Create Authenticode PKCS#7 DER with a local RSA key.</summary>
    public static byte[] CreateAuthenticode(
        SpcIndirectDataContent indirect,
        AuthenticodeHashKind kind,
        CertificateInfo signerCert,
        IEnumerable<CertificateInfo> chainCerts,
        RSA key) => CreateAuthenticode(indirect, kind, signerCert, chainCerts, new RsaDigestSigner(key));

    /// <summary>Create Authenticode PKCS#7 DER from an externally produced RSA signature over the signed-attributes digest.</summary>
    public static byte[] CreateAuthenticodeWithSignature(
        SpcIndirectDataContent indirect,
        AuthenticodeHashKind kind,
        CertificateInfo signerCert,
        IEnumerable<CertificateInfo> chainCerts,
        byte[] encryptedDigest) =>
        CreateAuthenticode(indirect, kind, signerCert, chainCerts, new PrecomputedDigestSigner(encryptedDigest));

    /// <summary>
    /// Create Authenticode PKCS#7 DER from an externally produced signature over
    /// <see cref="AuthenticodeSignedAttributesDer"/> and the matching <c>SignerInfo.signatureAlgorithm</c> (for example
    /// <see cref="MlDsaX509.AlgorithmIdentifier"/>; Rust <c>create_authenticode_pkcs7_der_with_signature</c>).
    /// </summary>
    public static byte[] CreateAuthenticodeWithSignature(
        SpcIndirectDataContent indirect,
        AuthenticodeHashKind kind,
        CertificateInfo signerCert,
        IEnumerable<CertificateInfo> chainCerts,
        byte[] signature,
        AlgorithmIdentifier signatureAlgorithm) =>
        CreateAuthenticode(indirect, kind, signerCert, chainCerts, new PrecomputedMessageSigner(signature, signatureAlgorithm));

    // ---------------------------------------------------------------- generic CMS

    /// <summary>Digest a remote signer must sign for a generic CMS document.</summary>
    public static byte[] RemoteSignedAttributesDigest(
        string econtentType,
        byte[] econtentDer,
        AuthenticodeHashKind kind,
        Pkcs7SignedAttributeProfile profile = Pkcs7SignedAttributeProfile.Basic,
        CertificateInfo? signerCert = null) =>
        SignedAttributesDigest(SignedAttributes(econtentType, econtentDer, kind, profile, signerCert), kind);

    /// <summary>
    /// Create generic CMS <c>SignedData</c> (Rust <c>create_pkcs7_signed_data_der_rsa</c> /
    /// <c>create_pkcs7_signed_data_der_with_signed_attrs_and_rsa_signature</c>).
    /// </summary>
    public static byte[] CreateSignedData(
        string econtentType,
        byte[] econtentDer,
        AuthenticodeHashKind kind,
        CertificateInfo signerCert,
        IEnumerable<CertificateInfo> chainCerts,
        IDigestSigner signer,
        Pkcs7ContentMode contentMode = Pkcs7ContentMode.Attached,
        List<CmsAttribute>? signedAttributes = null)
    {
        RequireSigningDigest(kind);
        var attrs = signedAttributes ?? SignedAttributes(econtentType, econtentDer, kind, Pkcs7SignedAttributeProfile.Basic, null);
        var (signature, signatureAlgorithm) = SignAttributes(signer, attrs, kind, RsaDigestSignatureAlgorithm(kind));
        ValidateMlDsaBuilderInputs(signerCert, signature, signatureAlgorithm, kind);
        var signerInfo = new CmsSignerInfo(
            1,
            CmsSignerInfo.IssuerAndSerialSid(signerCert),
            DigestAlgorithm(kind),
            attrs,
            signatureAlgorithm,
            signature,
            null);
        return Assemble(econtentType, econtentDer, DigestAlgorithm(kind), signerCert, chainCerts, signerInfo, contentMode == Pkcs7ContentMode.Attached);
    }

    /// <summary>Create generic CMS <c>SignedData</c> with a local RSA key (attached content, basic attributes).</summary>
    public static byte[] CreateSignedData(
        string econtentType,
        byte[] econtentDer,
        AuthenticodeHashKind kind,
        CertificateInfo signerCert,
        IEnumerable<CertificateInfo> chainCerts,
        RSA key) =>
        CreateSignedData(econtentType, econtentDer, kind, signerCert, chainCerts, new RsaDigestSigner(key));

    /// <summary>Create unsigned CMS <c>SignedData</c> (no signer infos, no certificates) for catalogs prepared for later signing.</summary>
    public static byte[] CreateUnsignedSignedData(string econtentType, byte[] econtentDer, AlgorithmIdentifier digestAlgorithm)
    {
        var t = Der.First(econtentDer);
        if (t is null || t.Value.End != econtentDer.Length)
        {
            throw new PsignException("trailing octets after encapsulated content DER");
        }

        var sd = new CmsSignedData(1, [digestAlgorithm], econtentType, econtentDer, null, null, []);
        return sd.Encode();
    }

    private static byte[] Assemble(
        string econtentType,
        byte[] econtentDer,
        AlgorithmIdentifier digestAlgorithm,
        CertificateInfo signerCert,
        IEnumerable<CertificateInfo> chainCerts,
        CmsSignerInfo signerInfo,
        bool attached)
    {
        var t = Der.First(econtentDer);
        if (t is null || t.Value.End != econtentDer.Length)
        {
            throw new PsignException("trailing octets after encapsulated content DER");
        }

        var certs = new List<byte[]> { signerCert.RawData };
        foreach (var c in DedupChain(signerCert, chainCerts))
        {
            certs.Add(c.RawData);
        }

        var sd = new CmsSignedData(1, [digestAlgorithm], econtentType, attached ? econtentDer : null, certs, null, [signerInfo]);
        return sd.Encode();
    }

    /// <summary>Remove certificates equal to the signer or duplicated in the chain (Rust <c>dedup_chain_certs</c>).</summary>
    public static List<CertificateInfo> DedupChain(CertificateInfo signerCert, IEnumerable<CertificateInfo> chainCerts)
    {
        var seen = new List<byte[]> { signerCert.RawData };
        var unique = new List<CertificateInfo>();
        foreach (var c in chainCerts)
        {
            if (seen.Any(s => s.AsSpan().SequenceEqual(c.RawData)))
            {
                continue;
            }

            seen.Add(c.RawData);
            unique.Add(c);
        }

        return unique;
    }

    // ---------------------------------------------------------------- timestamps / mutation

    /// <summary>
    /// Attach a raw RFC 3161 <c>timeStampToken</c> <c>ContentInfo</c> as an unsigned attribute with
    /// <paramref name="attributeOid"/> (default Microsoft <c>1.3.6.1.4.1.311.3.3.1</c>), replacing any existing one.
    /// </summary>
    public static CmsSignedData AddTimestampToken(CmsSignedData sd, int signerIndex, ReadOnlySpan<byte> timestampToken, string attributeOid = Oids.MsRfc3161TimestampToken)
    {
        if (signerIndex < 0 || signerIndex >= sd.SignerInfos.Count)
        {
            throw new PsignException($"SignerInfo index {signerIndex} out of range (len {sd.SignerInfos.Count})");
        }

        var token = Pkcs7Wire.TryOuterSequencePrefix(timestampToken) ?? timestampToken.ToArray();
        var t = Der.First(token);
        if (t is null || t.Value.End != token.Length)
        {
            throw new PsignException("timestamp token ContentInfo: malformed DER");
        }

        if (t.Value.Tag != 0x30)
        {
            throw new PsignException("timestamp token ContentInfo must be an ASN.1 SEQUENCE");
        }

        var result = sd.Clone();
        var si = result.SignerInfos[signerIndex];
        var attrs = si.UnsignedAttributes?.Where(a => a.Oid != attributeOid).ToList() ?? [];
        attrs.Add(new CmsAttribute(attributeOid, token));
        si.UnsignedAttributes = attrs;
        return result;
    }

    /// <summary>Attach an RFC 3161 token using the CMS / PKCS#9 <c>id-aa-timeStampToken</c> attribute OID.</summary>
    public static CmsSignedData AddPkcs9TimestampToken(CmsSignedData sd, int signerIndex, ReadOnlySpan<byte> timestampToken) =>
        AddTimestampToken(sd, signerIndex, timestampToken, Oids.Pkcs9Rfc3161TimestampToken);

    /// <summary>Replace <c>encapContentInfo.eContent</c> with a new <c>SpcIndirectDataContent</c>.</summary>
    public static CmsSignedData ReplaceEncapsulatedSpcIndirect(CmsSignedData template, SpcIndirectDataContent indirect)
    {
        if (template.EncapContentType != Oids.SpcIndirectData)
        {
            throw new PsignException($"SignedData encap content type is not SPC_INDIRECT_DATA (got {template.EncapContentType})");
        }

        var result = template.Clone();
        result.EncapContent = indirect.Encode();
        return result;
    }

    /// <summary>Replace the signer info at <paramref name="index"/>.</summary>
    public static CmsSignedData ReplaceSignerInfo(CmsSignedData sd, int index, CmsSignerInfo signerInfo)
    {
        if (index < 0 || index >= sd.SignerInfos.Count)
        {
            throw new PsignException($"SignerInfo index {index} out of range (len {sd.SignerInfos.Count})");
        }

        var result = sd.Clone();
        result.SignerInfos[index] = signerInfo;
        return result;
    }
}
