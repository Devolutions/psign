using System.Formats.Asn1;
using System.Security.Cryptography;
using Devolutions.Psign.Core.Cms;
using Devolutions.Psign.Core.Crypto;

namespace Devolutions.Psign.Core.X509;

/// <summary>Signature verification over raw data using a <c>SubjectPublicKeyInfo</c>.</summary>
public static class SignatureVerifier
{
    /// <summary>
    /// Verify <paramref name="signature"/> over <paramref name="data"/> with the algorithm from
    /// <paramref name="signatureAlgorithm"/>. Supports RSA PKCS#1 v1.5 (with explicit sha*WithRSA or bare rsaEncryption
    /// plus <paramref name="digestHint"/>), RSA-PSS, ECDSA, pure ML-DSA-44/65/87 (RFC 9881: the key and signature
    /// algorithm must name the same parameter set, parameters absent, empty context string), and composite ML-DSA
    /// (RFC 10073, same rules).
    /// </summary>
    public static bool Verify(byte[] spkiDer, AlgorithmIdentifier signatureAlgorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, AuthenticodeHashKind? digestHint = null)
    {
        try
        {
            if (CompositeMlDsa.IsPqSignatureOid(signatureAlgorithm.Oid) || CompositeMlDsa.IsPqSpki(spkiDer))
            {
                CompositeMlDsa.VerifyPqWithSpki(spkiDer, signatureAlgorithm, data, signature);
                return true;
            }

            var hash = ResolveHash(signatureAlgorithm, digestHint);
            if (hash is null)
            {
                return false;
            }

            var spkiAlg = SpkiAlgorithm(spkiDer);
            if (!IsAlgorithmCompatible(spkiAlg, signatureAlgorithm.Oid))
            {
                return false;
            }

            if (spkiAlg == Oids.RsaEncryption || spkiAlg == Oids.RsaPss)
            {
                using var rsa = RSA.Create();
                rsa.ImportSubjectPublicKeyInfo(spkiDer, out _);
                var padding = signatureAlgorithm.Oid == Oids.RsaPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
                return rsa.VerifyData(data, signature, hash.Value.HashAlgorithmName(), padding);
            }

            if (spkiAlg == Oids.EcPublicKey)
            {
                using var ec = ECDsa.Create();
                ec.ImportSubjectPublicKeyInfo(spkiDer, out _);
                return ec.VerifyData(data, signature, hash.Value.HashAlgorithmName(), DSASignatureFormat.Rfc3279DerSequence);
            }

            return false;
        }
        catch (Exception e) when (e is CryptographicException or AsnContentException or PsignException)
        {
            return false;
        }
    }

    /// <summary>
    /// Verify a signature over a precomputed digest. RSA PKCS#1 v1.5 / PSS and ECDSA are supported.
    /// </summary>
    public static bool VerifyHash(byte[] spkiDer, AlgorithmIdentifier signatureAlgorithm, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature, AuthenticodeHashKind hash)
    {
        try
        {
            var spkiAlg = SpkiAlgorithm(spkiDer);
            if (!IsAlgorithmCompatible(spkiAlg, signatureAlgorithm.Oid))
            {
                return false;
            }

            if (spkiAlg == Oids.RsaEncryption || spkiAlg == Oids.RsaPss)
            {
                using var rsa = RSA.Create();
                rsa.ImportSubjectPublicKeyInfo(spkiDer, out _);
                var padding = signatureAlgorithm.Oid == Oids.RsaPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
                return rsa.VerifyHash(digest, signature, hash.HashAlgorithmName(), padding);
            }

            if (spkiAlg == Oids.EcPublicKey)
            {
                using var ec = ECDsa.Create();
                ec.ImportSubjectPublicKeyInfo(spkiDer, out _);
                return ec.VerifyHash(digest, signature, DSASignatureFormat.Rfc3279DerSequence);
            }

            return false;
        }
        catch (Exception e) when (e is CryptographicException or AsnContentException)
        {
            return false;
        }
    }

    private static bool IsAlgorithmCompatible(string spkiAlg, string signatureAlgOid) => spkiAlg switch
    {
        Oids.RsaEncryption => signatureAlgOid is Oids.Sha1WithRsa or Oids.Sha256WithRsa or Oids.Sha384WithRsa or Oids.Sha512WithRsa or Oids.RsaEncryption or Oids.RsaPss,
        Oids.RsaPss => signatureAlgOid == Oids.RsaPss,
        Oids.EcPublicKey => signatureAlgOid is Oids.EcdsaWithSha1 or Oids.EcdsaWithSha256 or Oids.EcdsaWithSha384 or Oids.EcdsaWithSha512 or Oids.EcPublicKey,
        _ => false,
    };

    /// <summary>Public key algorithm OID from a SubjectPublicKeyInfo.</summary>
    public static string SpkiAlgorithm(byte[] spkiDer)
    {
        var r = new AsnReader(spkiDer, AsnEncodingRules.BER).ReadSequence();
        var alg = r.ReadSequence();
        return alg.ReadObjectIdentifier();
    }

    /// <summary>Hash algorithm implied by a signature algorithm identifier.</summary>
    public static AuthenticodeHashKind? ResolveHash(AlgorithmIdentifier signatureAlgorithm, AuthenticodeHashKind? digestHint = null)
    {
        switch (signatureAlgorithm.Oid)
        {
            case Oids.Sha1WithRsa:
            case Oids.EcdsaWithSha1:
                return AuthenticodeHashKind.Sha1;
            case Oids.Sha256WithRsa:
            case Oids.EcdsaWithSha256:
                return AuthenticodeHashKind.Sha256;
            case Oids.Sha384WithRsa:
            case Oids.EcdsaWithSha384:
                return AuthenticodeHashKind.Sha384;
            case Oids.Sha512WithRsa:
            case Oids.EcdsaWithSha512:
                return AuthenticodeHashKind.Sha512;
            case Oids.RsaPss:
                return PssHash(signatureAlgorithm);
            case Oids.RsaEncryption:
            case Oids.EcPublicKey:
                return digestHint;
            default:
                return null;
        }
    }

    private static AuthenticodeHashKind? PssHash(AlgorithmIdentifier alg)
    {
        if (alg.Parameters is null)
        {
            return AuthenticodeHashKind.Sha1;
        }

        try
        {
            var r = new AsnReader(alg.Parameters, AsnEncodingRules.BER).ReadSequence();
            var tag0 = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            if (r.HasData && r.PeekTag().HasSameClassAndValue(tag0))
            {
                var hashAlg = r.ReadSequence(tag0).ReadSequence();
                return AuthenticodeHashKinds.FromOid(hashAlg.ReadObjectIdentifier());
            }

            return AuthenticodeHashKind.Sha1;
        }
        catch (AsnContentException)
        {
            return null;
        }
    }
}
