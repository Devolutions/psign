using System.Security.Cryptography;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Crypto;
using Devolutions.Psign.Core.X509;
using Devolutions.Psign.Signing.Cms;

namespace Devolutions.Psign.Signing.Keys;

/// <summary>
/// Local signing key: RSA (PKCS#1 v1.5), pure ML-DSA-44/65/87 (FIPS 204; RFC 9882 in CMS), or composite ML-DSA (RFC 10073;
/// RFC 10082 in CMS). Port of Rust <c>psign_signing::LocalSigningKey</c>.
/// </summary>
/// <remarks>
/// ML-DSA signers sign the DER <c>SignedAttributes</c> directly (pure mode, empty context, deterministic), set
/// <c>SignerInfo.signatureAlgorithm</c> to <c>id-ml-dsa-*</c> with absent parameters, and keep the Authenticode SHA-2
/// <c>digestAlgorithm</c> (see <see cref="MlDsaMessageSigner"/>). Composite signers do the same with the
/// <c>id-MLDSA*-*</c> OID but require the composite pre-hash as the <c>digestAlgorithm</c> (see
/// <see cref="CompositeMlDsaMessageSigner"/> and <see cref="RequiredDigest"/>).
/// </remarks>
public sealed class LocalSigningKey
{
    private LocalSigningKey(PrivateKeyMaterial material) => Material = material;

    /// <summary>Canonical PKCS#8 key material.</summary>
    public PrivateKeyMaterial Material { get; }

    /// <summary>The ML-DSA key, when this is an ML-DSA key.</summary>
    public MlDsaPrivateKey? MlDsaKey => Material.MlDsaKey;

    /// <summary>The composite ML-DSA key, when this is a composite ML-DSA key.</summary>
    public CompositeMlDsaPrivateKey? CompositeMlDsaKey => Material.CompositeMlDsaKey;

    /// <summary>Whether this is a pure or composite ML-DSA key (both sign the DER signed attributes themselves).</summary>
    public bool IsMlDsa => Material.IsPostQuantum;

    /// <summary>Whether this is a composite ML-DSA key.</summary>
    public bool IsCompositeMlDsa => Material.CompositeMlDsaKey is not null;

    /// <summary>The file digest this key requires (the composite pre-hash), or <c>null</c> when any digest works.</summary>
    public AuthenticodeHashKind? RequiredDigest => CompositeMlDsaKey is { } composite ? CompositeMlDsa.PreHashDigest(composite.Algorithm) : null;

    /// <summary>
    /// Display name of the post-quantum algorithm (<c>ML-DSA-65</c>, <c>composite MLDSA65-ECDSA-P256-SHA512</c>), if any.
    /// </summary>
    internal string? PostQuantumName => MlDsaKey is { } mlDsa
        ? MlDsaX509.Name(mlDsa.ParameterSet)
        : CompositeMlDsaKey is { } composite ? $"composite {CompositeMlDsa.Name(composite.Algorithm)}" : null;

    /// <summary>
    /// Parse a PKCS#8 / PKCS#1 private key (PEM or DER) for <paramref name="signerCert"/>: ML-DSA keys are recognized by
    /// their <c>id-ml-dsa-*</c> PKCS#8 algorithm and must match the certificate; anything else is parsed as RSA (Rust
    /// <c>LocalSigningKey::from_pem_or_der</c>).
    /// </summary>
    public static LocalSigningKey FromPemOrDer(ReadOnlySpan<byte> keyBytes, CertificateInfo signerCert)
    {
        MlDsaPrivateKey? mlDsa;
        try
        {
            mlDsa = MlDsaPrivateKey.FromPemOrDer(keyBytes);
        }
        catch (PsignException e)
        {
            throw new PsignException("parse ML-DSA private key", e);
        }

        if (mlDsa is not null)
        {
            mlDsa.EnsureMatchesCertificate(signerCert);
            return new LocalSigningKey(PrivateKeyMaterial.FromMlDsa(mlDsa));
        }

        CompositeMlDsaPrivateKey? composite;
        try
        {
            composite = CompositeMlDsaPrivateKey.FromPemOrDer(keyBytes);
        }
        catch (PsignException e)
        {
            throw new PsignException("parse composite ML-DSA private key", e);
        }

        if (composite is not null)
        {
            composite.EnsureMatchesCertificate(signerCert);
            return new LocalSigningKey(PrivateKeyMaterial.FromCompositeMlDsa(composite));
        }

        if (MlDsaX509.SpkiParameterSet(signerCert.SubjectPublicKeyInfo) is not null)
        {
            throw new PsignException("signer certificate has an ML-DSA public key but the private key is not ML-DSA");
        }

        if (CompositeMlDsa.SpkiAlgorithm(signerCert.SubjectPublicKeyInfo) is { } certAlg)
        {
            throw new PsignException($"signer certificate has a composite {CompositeMlDsa.Name(certAlg)} public key but the private key is not composite ML-DSA");
        }

        try
        {
            return new LocalSigningKey(PrivateKeyLoader.ParseRsaPrivateKeyMaterial(keyBytes));
        }
        catch (PsignException e)
        {
            throw new PsignException("parse RSA private key", e);
        }
    }

    /// <summary>Wrap already-parsed key material (RSA or ML-DSA).</summary>
    public static LocalSigningKey FromMaterial(PrivateKeyMaterial material)
    {
        if (material.Algorithm is not (PrivateKeyAlgorithm.Rsa or PrivateKeyAlgorithm.MlDsa or PrivateKeyAlgorithm.CompositeMlDsa))
        {
            throw new PsignException($"portable signing supports RSA, ML-DSA and composite ML-DSA private keys only (got {material.AlgorithmOid})");
        }

        return new LocalSigningKey(material);
    }

    /// <summary>
    /// A new <see cref="RSA"/> instance for RSA-only formats (XMLDSig, RDP); throws naming <paramref name="format"/> when
    /// this key is ML-DSA (Rust <c>LocalSigningKey::require_rsa</c>).
    /// </summary>
    public RSA RequireRsa(string format)
    {
        if (PostQuantumName is { } name)
        {
            throw new PsignException($"{format} signing requires an RSA key; {name} keys are supported for Authenticode, catalog, NuGet, MSIX, and CMS signatures");
        }

        return Material.CreateRsa();
    }

    /// <summary>
    /// Signer for CMS producers: <see cref="RsaDigestSigner"/> (owns its key), <see cref="MlDsaMessageSigner"/> or
    /// <see cref="CompositeMlDsaMessageSigner"/>.
    /// </summary>
    public IDigestSigner CreateSigner() => Material.CreateDigestSigner();

    /// <summary>XML digital signatures (VSIX, ClickOnce, App Installer) have no ML-DSA <c>SignatureMethod</c>.</summary>
    public static PsignException XmlSignatureUnsupported() =>
        new("ML-DSA and composite ML-DSA keys cannot produce XML digital signatures (VSIX, ClickOnce, App Installer): XMLDSig defines no ML-DSA SignatureMethod; use an RSA certificate for these formats");
}
