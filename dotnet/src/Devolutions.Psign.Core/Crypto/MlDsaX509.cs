using System.Formats.Asn1;
using Devolutions.Psign.Core.Asn1;
using Devolutions.Psign.Core.Cms;

namespace Devolutions.Psign.Core.Crypto;

/// <summary>
/// Raw pieces of a signed three-element X.509 structure (<c>Certificate</c> or <c>CertificateList</c>): the exact
/// to-be-signed TLV octets, the signature algorithm and the signature bits (Rust <c>ml_dsa::SignedStructureParts</c>).
/// </summary>
public sealed record MlDsaSignedStructureParts(byte[] Tbs, AlgorithmIdentifier SignatureAlgorithm, byte[] Signature);

/// <summary>
/// ML-DSA (FIPS 204) glue for X.509 certificates, CRLs, OCSP responses and CMS / Authenticode <c>SignerInfo</c> values
/// (port of Rust <c>psign_core::ml_dsa</c>). Scope matches AD CS code signing: the pure parameter sets ML-DSA-44, -65 and
/// -87 with an empty context string. Encodings follow RFC 9881 (<c>id-ml-dsa-*</c> with absent parameters, raw
/// <c>pkEncode</c> output in <c>subjectPublicKey</c>) and RFC 9882 (CMS: the signature covers the DER
/// <c>SignedAttributes</c>). Errors keep the Rust message text.
/// </summary>
public static class MlDsaX509
{
    /// <summary>Every supported parameter set, weakest first.</summary>
    public static IReadOnlyList<MlDsaParameterSet> All { get; } = [MlDsaParameterSet.MlDsa44, MlDsaParameterSet.MlDsa65, MlDsaParameterSet.MlDsa87];

    /// <summary>Map an <c>AlgorithmIdentifier.algorithm</c> OID (dotted decimal) to a parameter set.</summary>
    public static MlDsaParameterSet? FromOid(string? oid) =>
        oid is not null && MlDsa.TryGetParameterSet(oid.Trim(), out var set) ? set : null;

    /// <summary>Whether <paramref name="oid"/> is one of the pure ML-DSA OIDs.</summary>
    public static bool IsMlDsaOid(string? oid) => FromOid(oid) is not null;

    /// <summary>
    /// Parse a user-facing name: <c>ML-DSA-65</c>, <c>mldsa65</c>, <c>ML-DSA:65</c> (AD CS template spelling),
    /// <c>ml_dsa_65</c>, or the bare level <c>65</c> (case-insensitive).
    /// </summary>
    public static MlDsaParameterSet? FromName(string? name)
    {
        if (name is null)
        {
            return null;
        }

        var normalized = new string(name.Trim().Where(c => c is not ('-' or '_' or ':' or ' ')).ToArray()).ToLowerInvariant();
        return normalized switch
        {
            "mldsa44" or "44" => MlDsaParameterSet.MlDsa44,
            "mldsa65" or "65" => MlDsaParameterSet.MlDsa65,
            "mldsa87" or "87" => MlDsaParameterSet.MlDsa87,
            _ => null,
        };
    }

    /// <summary>Display name (<c>ML-DSA-44</c>, <c>ML-DSA-65</c>, <c>ML-DSA-87</c>).</summary>
    public static string Name(MlDsaParameterSet set) => MlDsa.GetName(set);

    /// <summary>NIST post-quantum security category.</summary>
    public static int SecurityCategory(MlDsaParameterSet set) => set switch
    {
        MlDsaParameterSet.MlDsa44 => 2,
        MlDsaParameterSet.MlDsa65 => 3,
        MlDsaParameterSet.MlDsa87 => 5,
        _ => throw new ArgumentOutOfRangeException(nameof(set)),
    };

    /// <summary><c>AlgorithmIdentifier</c> with absent parameters (RFC 9881 §2).</summary>
    public static AlgorithmIdentifier AlgorithmIdentifier(MlDsaParameterSet set) => Cms.AlgorithmIdentifier.Absent(MlDsa.GetOid(set));

    /// <summary>DER <c>SubjectPublicKeyInfo</c> for an encoded public key of <paramref name="set"/>.</summary>
    public static byte[] SubjectPublicKeyInfoDer(MlDsaParameterSet set, ReadOnlySpan<byte> publicKey)
    {
        CheckPublicKeyLength(set, publicKey.Length);
        return Der.EncodeSequence(AlgorithmIdentifier(set).Encode(), Der.EncodeTlv(0x03, [[0x00], publicKey.ToArray()]));
    }

    /// <summary>
    /// Parameter set of an ML-DSA <c>AlgorithmIdentifier</c> (<c>null</c> for other algorithms); throws when parameters
    /// are present (RFC 9881 requires them to be absent).
    /// </summary>
    public static MlDsaParameterSet? AlgorithmParameterSet(AlgorithmIdentifier alg)
    {
        if (FromOid(alg.Oid) is not { } set)
        {
            return null;
        }

        if (alg.Parameters is not null)
        {
            throw new PsignException($"{Name(set)} AlgorithmIdentifier parameters must be absent");
        }

        return set;
    }

    /// <summary>ML-DSA parameter set of a DER <c>SubjectPublicKeyInfo</c>, if it carries an ML-DSA key.</summary>
    public static MlDsaParameterSet? SpkiParameterSet(ReadOnlySpan<byte> spkiDer)
    {
        var (alg, _, _) = TrySplitSpki(spkiDer);
        return alg is null ? null : FromOid(alg.Oid);
    }

    /// <summary>Extract <c>(parameter set, encoded public key)</c> from an ML-DSA DER <c>SubjectPublicKeyInfo</c>.</summary>
    public static (MlDsaParameterSet Set, byte[] PublicKey) SpkiPublicKey(ReadOnlySpan<byte> spkiDer)
    {
        var (alg, key, unusedBits) = TrySplitSpki(spkiDer);
        if (alg is null || key is null)
        {
            throw new PsignException("decode SubjectPublicKeyInfo: malformed DER");
        }

        var set = AlgorithmParameterSet(alg)
            ?? throw new PsignException($"SubjectPublicKeyInfo algorithm {alg.Oid} is not ML-DSA");
        if (unusedBits != 0)
        {
            throw new PsignException($"{Name(set)} subjectPublicKey has unused bits");
        }

        CheckPublicKeyLength(set, key.Length);
        return (set, key);
    }

    /// <summary>Verify a pure ML-DSA signature (empty context string) over <paramref name="message"/>.</summary>
    public static void Verify(MlDsaParameterSet set, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature) =>
        VerifyWithContext(set, publicKey, message, signature, default);

    /// <summary>
    /// Verify an ML-DSA signature over <paramref name="message"/> with a FIPS 204 context string (composite ML-DSA uses its
    /// <c>Label</c>; see <see cref="CompositeMlDsa"/>).
    /// </summary>
    public static void VerifyWithContext(MlDsaParameterSet set, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context)
    {
        if (publicKey.Length != MlDsa.PublicKeySize(set))
        {
            throw new PsignException($"{Name(set)}: public key has invalid length {publicKey.Length}");
        }

        if (!MlDsa.Verify(set, publicKey, message, signature, context))
        {
            throw new PsignException($"{Name(set)} signature verification failed");
        }
    }

    /// <summary>
    /// Verify a pure ML-DSA signature over <paramref name="message"/> with the key in <paramref name="spkiDer"/>.
    /// <paramref name="signatureAlgorithm"/> (certificate <c>signatureAlgorithm</c>, CMS <c>SignerInfo.signatureAlgorithm</c>,
    /// ...) must name the same parameter set as the key.
    /// </summary>
    public static void VerifyWithSpki(ReadOnlySpan<byte> spkiDer, AlgorithmIdentifier signatureAlgorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        var (keySet, publicKey) = SpkiPublicKey(spkiDer);
        var sigSet = AlgorithmParameterSet(signatureAlgorithm)
            ?? throw new PsignException($"signature algorithm {signatureAlgorithm.Oid} is not ML-DSA");
        if (keySet != sigSet)
        {
            throw new PsignException($"signature algorithm {Name(sigSet)} does not match {Name(keySet)} public key");
        }

        Verify(keySet, publicKey, message, signature);
    }

    /// <summary>
    /// Split <c>SEQUENCE { tbs, AlgorithmIdentifier, BIT STRING }</c> without re-encoding the TBS part; non-DER encodings
    /// and trailing data inside or after the outer SEQUENCE are rejected ("signed structure has trailing data").
    /// </summary>
    public static MlDsaSignedStructureParts SplitSignedStructure(ReadOnlySpan<byte> der)
    {
        var outer = new AsnReader(der.ToArray(), AsnEncodingRules.DER);
        AsnReader inner;
        try
        {
            if (!outer.HasData)
            {
                throw new PsignException("signed structure header: malformed DER");
            }

            if (outer.PeekTag() != Asn1Tag.Sequence)
            {
                throw new PsignException("signed structure is not a SEQUENCE");
            }

            inner = outer.ReadSequence();
        }
        catch (AsnContentException e)
        {
            throw new PsignException($"signed structure header: {e.Message}");
        }

        byte[] tbs;
        try
        {
            if (!inner.HasData || inner.PeekTag() != Asn1Tag.Sequence)
            {
                throw new PsignException("signed structure TBS element is not a SEQUENCE");
            }

            tbs = inner.ReadEncodedValue().ToArray();
        }
        catch (AsnContentException e)
        {
            throw new PsignException($"signed structure TBS element: {e.Message}");
        }

        AlgorithmIdentifier signatureAlgorithm;
        try
        {
            signatureAlgorithm = ReadStrictAlgorithmIdentifier(inner);
        }
        catch (AsnContentException e)
        {
            throw new PsignException($"signed structure signatureAlgorithm: {e.Message}");
        }

        byte[] signature;
        int unusedBits;
        try
        {
            signature = inner.ReadBitString(out unusedBits);
        }
        catch (AsnContentException e)
        {
            throw new PsignException($"signed structure signature BIT STRING: {e.Message}");
        }

        if (unusedBits != 0)
        {
            throw new PsignException("signature BIT STRING has unused bits");
        }

        if (inner.HasData || outer.HasData)
        {
            throw new PsignException("signed structure has trailing data");
        }

        return new MlDsaSignedStructureParts(tbs, signatureAlgorithm, signature);
    }

    /// <summary>
    /// Whether a DER certificate is signed with pure or composite ML-DSA (its <c>signatureAlgorithm</c> is an ML-DSA or
    /// composite ML-DSA OID).
    /// </summary>
    public static bool CertificateDerIsMlDsaSigned(ReadOnlySpan<byte> certDer)
    {
        try
        {
            return CompositeMlDsa.IsPqSignatureOid(SplitSignedStructure(certDer).SignatureAlgorithm.Oid);
        }
        catch (PsignException)
        {
            return false;
        }
    }

    /// <summary>
    /// Verify a pure or composite ML-DSA-signed X.509 structure (<c>Certificate</c>, <c>CertificateList</c>, ...) given in
    /// DER with the issuer's DER <c>SubjectPublicKeyInfo</c>.
    /// </summary>
    public static void VerifySignedStructure(ReadOnlySpan<byte> signedDer, ReadOnlySpan<byte> issuerSpkiDer)
    {
        var parts = SplitSignedStructure(signedDer);
        CompositeMlDsa.VerifyPqWithSpki(issuerSpkiDer, parts.SignatureAlgorithm, parts.Tbs, parts.Signature);
    }

    private static void CheckPublicKeyLength(MlDsaParameterSet set, int length)
    {
        int expected = MlDsa.PublicKeySize(set);
        if (length != expected)
        {
            throw new PsignException($"{Name(set)} public key must be {expected} bytes (got {length})");
        }
    }

    private static AlgorithmIdentifier ReadStrictAlgorithmIdentifier(AsnReader reader)
    {
        var alg = reader.ReadSequence();
        var oid = alg.ReadObjectIdentifier();
        byte[]? parameters = alg.HasData ? alg.ReadEncodedValue().ToArray() : null;
        alg.ThrowIfNotEmpty();
        return new AlgorithmIdentifier(oid, parameters);
    }

    internal static (AlgorithmIdentifier? Algorithm, byte[]? Key, int UnusedBits) TrySplitSpki(ReadOnlySpan<byte> spkiDer)
    {
        try
        {
            var outer = new AsnReader(spkiDer.ToArray(), AsnEncodingRules.DER);
            var seq = outer.ReadSequence();
            outer.ThrowIfNotEmpty();
            var alg = ReadStrictAlgorithmIdentifier(seq);
            var key = seq.ReadBitString(out int unusedBits);
            seq.ThrowIfNotEmpty();
            return (alg, key, unusedBits);
        }
        catch (AsnContentException)
        {
            return (null, null, 0);
        }
    }
}
