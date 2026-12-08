using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Devolutions.Psign.Core.Asn1;
using Devolutions.Psign.Core.Cms;

namespace Devolutions.Psign.Core.Crypto;

/// <summary>
/// Composite ML-DSA algorithms of RFC 10073. The numeric value is the last arc of the OID
/// (<c>1.3.6.1.5.5.7.6.37</c> to <c>.54</c>).
/// </summary>
public enum CompositeMlDsaAlgorithm
{
    /// <summary><c>id-MLDSA44-RSA2048-PSS-SHA256</c>.</summary>
    MlDsa44Rsa2048PssSha256 = 37,

    /// <summary><c>id-MLDSA44-RSA2048-PKCS15-SHA256</c>.</summary>
    MlDsa44Rsa2048Pkcs15Sha256 = 38,

    /// <summary><c>id-MLDSA44-Ed25519-SHA512</c> (not supported by psign).</summary>
    MlDsa44Ed25519Sha512 = 39,

    /// <summary><c>id-MLDSA44-ECDSA-P256-SHA256</c>.</summary>
    MlDsa44EcdsaP256Sha256 = 40,

    /// <summary><c>id-MLDSA65-RSA3072-PSS-SHA512</c>.</summary>
    MlDsa65Rsa3072PssSha512 = 41,

    /// <summary><c>id-MLDSA65-RSA3072-PKCS15-SHA512</c>.</summary>
    MlDsa65Rsa3072Pkcs15Sha512 = 42,

    /// <summary><c>id-MLDSA65-RSA4096-PSS-SHA512</c>.</summary>
    MlDsa65Rsa4096PssSha512 = 43,

    /// <summary><c>id-MLDSA65-RSA4096-PKCS15-SHA512</c>.</summary>
    MlDsa65Rsa4096Pkcs15Sha512 = 44,

    /// <summary><c>id-MLDSA65-ECDSA-P256-SHA512</c>.</summary>
    MlDsa65EcdsaP256Sha512 = 45,

    /// <summary><c>id-MLDSA65-ECDSA-P384-SHA512</c>.</summary>
    MlDsa65EcdsaP384Sha512 = 46,

    /// <summary><c>id-MLDSA65-ECDSA-brainpoolP256r1-SHA512</c> (not supported by psign).</summary>
    MlDsa65EcdsaBrainpoolP256r1Sha512 = 47,

    /// <summary><c>id-MLDSA65-Ed25519-SHA512</c> (not supported by psign).</summary>
    MlDsa65Ed25519Sha512 = 48,

    /// <summary><c>id-MLDSA87-ECDSA-P384-SHA512</c>.</summary>
    MlDsa87EcdsaP384Sha512 = 49,

    /// <summary><c>id-MLDSA87-ECDSA-brainpoolP384r1-SHA512</c> (not supported by psign).</summary>
    MlDsa87EcdsaBrainpoolP384r1Sha512 = 50,

    /// <summary><c>id-MLDSA87-Ed448-SHAKE256</c> (not supported by psign).</summary>
    MlDsa87Ed448Shake256 = 51,

    /// <summary><c>id-MLDSA87-RSA3072-PSS-SHA512</c>.</summary>
    MlDsa87Rsa3072PssSha512 = 52,

    /// <summary><c>id-MLDSA87-RSA4096-PSS-SHA512</c>.</summary>
    MlDsa87Rsa4096PssSha512 = 53,

    /// <summary><c>id-MLDSA87-ECDSA-P521-SHA512</c>.</summary>
    MlDsa87EcdsaP521Sha512 = 54,
}

/// <summary>Pre-hash function <c>PH</c> of a composite algorithm (also its required CMS <c>digestAlgorithm</c>).</summary>
public enum CompositePreHash
{
    /// <summary>SHA-256.</summary>
    Sha256,

    /// <summary>SHA-512.</summary>
    Sha512,

    /// <summary>SHAKE256 with a 64-byte output (not supported by psign).</summary>
    Shake256,
}

/// <summary>Kind of the traditional component of a composite algorithm.</summary>
public enum CompositeTraditionalKind
{
    /// <summary>RSASSA-PSS with MGF1 over the same hash and a salt as long as the hash output.</summary>
    RsaPss,

    /// <summary>RSASSA-PKCS1-v1_5.</summary>
    RsaPkcs1v15,

    /// <summary>ECDSA with a DER <c>Ecdsa-Sig-Value</c> signature.</summary>
    Ecdsa,

    /// <summary>Ed25519 (not supported by psign).</summary>
    Ed25519,

    /// <summary>Ed448 (not supported by psign).</summary>
    Ed448,
}

/// <summary>ECDSA curve of a traditional component (its hash follows the curve).</summary>
public enum CompositeEcdsaCurve
{
    /// <summary>NIST P-256 with SHA-256.</summary>
    P256,

    /// <summary>NIST P-384 with SHA-384.</summary>
    P384,

    /// <summary>NIST P-521 with SHA-512.</summary>
    P521,

    /// <summary><c>brainpoolP256r1</c> with SHA-256 (not supported by psign).</summary>
    BrainpoolP256r1,

    /// <summary><c>brainpoolP384r1</c> with SHA-384 (not supported by psign).</summary>
    BrainpoolP384r1,
}

/// <summary>
/// Traditional component of a composite algorithm: RSA (<see cref="ModulusBits"/>, <see cref="Hash"/>), ECDSA
/// (<see cref="Curve"/>, <see cref="Hash"/>) or EdDSA.
/// </summary>
public sealed record CompositeTraditional(CompositeTraditionalKind Kind, int ModulusBits, HashAlgorithmName Hash, CompositeEcdsaCurve? Curve)
{
    /// <summary>Whether psign implements this traditional algorithm.</summary>
    public bool IsSupported => Kind switch
    {
        CompositeTraditionalKind.RsaPss or CompositeTraditionalKind.RsaPkcs1v15 => true,
        CompositeTraditionalKind.Ecdsa => Curve is CompositeEcdsaCurve.P256 or CompositeEcdsaCurve.P384 or CompositeEcdsaCurve.P521,
        _ => false,
    };

    /// <summary>Whether this is an RSA component.</summary>
    public bool IsRsa => Kind is CompositeTraditionalKind.RsaPss or CompositeTraditionalKind.RsaPkcs1v15;

    internal static CompositeTraditional RsaPss(int bits, HashAlgorithmName hash) => new(CompositeTraditionalKind.RsaPss, bits, hash, null);

    internal static CompositeTraditional RsaPkcs1(int bits, HashAlgorithmName hash) => new(CompositeTraditionalKind.RsaPkcs1v15, bits, hash, null);

    internal static CompositeTraditional Ecdsa(CompositeEcdsaCurve curve) => new(
        CompositeTraditionalKind.Ecdsa,
        0,
        curve switch
        {
            CompositeEcdsaCurve.P256 or CompositeEcdsaCurve.BrainpoolP256r1 => HashAlgorithmName.SHA256,
            CompositeEcdsaCurve.P384 or CompositeEcdsaCurve.BrainpoolP384r1 => HashAlgorithmName.SHA384,
            _ => HashAlgorithmName.SHA512,
        },
        curve);

    internal static CompositeTraditional EdDsa(CompositeTraditionalKind kind) => new(kind, 0, default, null);
}

/// <summary>
/// Composite ML-DSA (RFC 10073) for X.509 certificates, CRLs, OCSP responses and CMS / Authenticode <c>SignerInfo</c>
/// values (RFC 10082); port of Rust <c>psign_core::composite_ml_dsa</c>. A composite signature pairs a pure ML-DSA
/// component with a traditional signature over the message representative
/// <c>M' = Prefix || Label || len(ctx) || ctx || PH(M)</c>: the ML-DSA component signs <c>M'</c> with the
/// <c>Label</c> as its FIPS 204 context, the traditional component signs <c>M'</c> with its own hash, and both must
/// verify. Keys and signatures are the concatenations <c>mldsaPK || tradPK</c> and <c>mldsaSig || tradSig</c>; all
/// algorithm identifiers carry absent parameters. psign implements the RSA and NIST-curve ECDSA composites; the
/// Ed25519, Ed448 and Brainpool composites are recognized but rejected as unsupported. Errors keep the Rust text.
/// </summary>
public static class CompositeMlDsa
{
    /// <summary><c>Prefix</c> of the message representative: ASCII <c>CompositeAlgorithmSignatures2025</c>.</summary>
    public static ReadOnlySpan<byte> Prefix => "CompositeAlgorithmSignatures2025"u8;

    /// <summary>Largest application context string a composite signature accepts.</summary>
    public const int MaxContextLength = 255;

    /// <summary>OID prefix shared by every composite algorithm.</summary>
    public const string OidPrefix = "1.3.6.1.5.5.7.6.";

    /// <summary><c>id-shake256</c>.</summary>
    public const string Shake256Oid = "2.16.840.1.101.3.4.2.12";

    private sealed record Spec(string Name, string Label, MlDsaParameterSet MlDsa, CompositeTraditional Traditional, CompositePreHash PreHash);

    private static readonly HashAlgorithmName Sha256 = HashAlgorithmName.SHA256;
    private static readonly HashAlgorithmName Sha384 = HashAlgorithmName.SHA384;

    private static readonly Dictionary<CompositeMlDsaAlgorithm, Spec> Specs = new()
    {
        [CompositeMlDsaAlgorithm.MlDsa44Rsa2048PssSha256] = new("MLDSA44-RSA2048-PSS-SHA256", "COMPSIG-MLDSA44-RSA2048-PSS-SHA256", MlDsaParameterSet.MlDsa44, CompositeTraditional.RsaPss(2048, Sha256), CompositePreHash.Sha256),
        [CompositeMlDsaAlgorithm.MlDsa44Rsa2048Pkcs15Sha256] = new("MLDSA44-RSA2048-PKCS15-SHA256", "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", MlDsaParameterSet.MlDsa44, CompositeTraditional.RsaPkcs1(2048, Sha256), CompositePreHash.Sha256),
        [CompositeMlDsaAlgorithm.MlDsa44Ed25519Sha512] = new("MLDSA44-Ed25519-SHA512", "COMPSIG-MLDSA44-Ed25519-SHA512", MlDsaParameterSet.MlDsa44, CompositeTraditional.EdDsa(CompositeTraditionalKind.Ed25519), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa44EcdsaP256Sha256] = new("MLDSA44-ECDSA-P256-SHA256", "COMPSIG-MLDSA44-ECDSA-P256-SHA256", MlDsaParameterSet.MlDsa44, CompositeTraditional.Ecdsa(CompositeEcdsaCurve.P256), CompositePreHash.Sha256),
        [CompositeMlDsaAlgorithm.MlDsa65Rsa3072PssSha512] = new("MLDSA65-RSA3072-PSS-SHA512", "COMPSIG-MLDSA65-RSA3072-PSS-SHA512", MlDsaParameterSet.MlDsa65, CompositeTraditional.RsaPss(3072, Sha256), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa65Rsa3072Pkcs15Sha512] = new("MLDSA65-RSA3072-PKCS15-SHA512", "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", MlDsaParameterSet.MlDsa65, CompositeTraditional.RsaPkcs1(3072, Sha256), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa65Rsa4096PssSha512] = new("MLDSA65-RSA4096-PSS-SHA512", "COMPSIG-MLDSA65-RSA4096-PSS-SHA512", MlDsaParameterSet.MlDsa65, CompositeTraditional.RsaPss(4096, Sha384), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa65Rsa4096Pkcs15Sha512] = new("MLDSA65-RSA4096-PKCS15-SHA512", "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", MlDsaParameterSet.MlDsa65, CompositeTraditional.RsaPkcs1(4096, Sha384), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512] = new("MLDSA65-ECDSA-P256-SHA512", "COMPSIG-MLDSA65-ECDSA-P256-SHA512", MlDsaParameterSet.MlDsa65, CompositeTraditional.Ecdsa(CompositeEcdsaCurve.P256), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa65EcdsaP384Sha512] = new("MLDSA65-ECDSA-P384-SHA512", "COMPSIG-MLDSA65-ECDSA-P384-SHA512", MlDsaParameterSet.MlDsa65, CompositeTraditional.Ecdsa(CompositeEcdsaCurve.P384), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa65EcdsaBrainpoolP256r1Sha512] = new("MLDSA65-ECDSA-brainpoolP256r1-SHA512", "COMPSIG-MLDSA65-ECDSA-BP256-SHA512", MlDsaParameterSet.MlDsa65, CompositeTraditional.Ecdsa(CompositeEcdsaCurve.BrainpoolP256r1), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa65Ed25519Sha512] = new("MLDSA65-Ed25519-SHA512", "COMPSIG-MLDSA65-Ed25519-SHA512", MlDsaParameterSet.MlDsa65, CompositeTraditional.EdDsa(CompositeTraditionalKind.Ed25519), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa87EcdsaP384Sha512] = new("MLDSA87-ECDSA-P384-SHA512", "COMPSIG-MLDSA87-ECDSA-P384-SHA512", MlDsaParameterSet.MlDsa87, CompositeTraditional.Ecdsa(CompositeEcdsaCurve.P384), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa87EcdsaBrainpoolP384r1Sha512] = new("MLDSA87-ECDSA-brainpoolP384r1-SHA512", "COMPSIG-MLDSA87-ECDSA-BP384-SHA512", MlDsaParameterSet.MlDsa87, CompositeTraditional.Ecdsa(CompositeEcdsaCurve.BrainpoolP384r1), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa87Ed448Shake256] = new("MLDSA87-Ed448-SHAKE256", "COMPSIG-MLDSA87-Ed448-SHAKE256", MlDsaParameterSet.MlDsa87, CompositeTraditional.EdDsa(CompositeTraditionalKind.Ed448), CompositePreHash.Shake256),
        [CompositeMlDsaAlgorithm.MlDsa87Rsa3072PssSha512] = new("MLDSA87-RSA3072-PSS-SHA512", "COMPSIG-MLDSA87-RSA3072-PSS-SHA512", MlDsaParameterSet.MlDsa87, CompositeTraditional.RsaPss(3072, Sha256), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa87Rsa4096PssSha512] = new("MLDSA87-RSA4096-PSS-SHA512", "COMPSIG-MLDSA87-RSA4096-PSS-SHA512", MlDsaParameterSet.MlDsa87, CompositeTraditional.RsaPss(4096, Sha384), CompositePreHash.Sha512),
        [CompositeMlDsaAlgorithm.MlDsa87EcdsaP521Sha512] = new("MLDSA87-ECDSA-P521-SHA512", "COMPSIG-MLDSA87-ECDSA-P521-SHA512", MlDsaParameterSet.MlDsa87, CompositeTraditional.Ecdsa(CompositeEcdsaCurve.P521), CompositePreHash.Sha512),
    };

    /// <summary>Every RFC 10073 composite algorithm, in OID order.</summary>
    public static IReadOnlyList<CompositeMlDsaAlgorithm> All { get; } = Specs.Keys.OrderBy(a => (int)a).ToArray();

    /// <summary>The algorithms psign signs and verifies (RSA and NIST-curve ECDSA components), in OID order.</summary>
    public static IReadOnlyList<CompositeMlDsaAlgorithm> Supported { get; } = All.Where(IsSupported).ToArray();

    private static Spec Get(CompositeMlDsaAlgorithm alg) =>
        Specs.TryGetValue(alg, out var spec) ? spec : throw new ArgumentOutOfRangeException(nameof(alg));

    /// <summary>Map a dotted-decimal OID to a composite algorithm.</summary>
    public static CompositeMlDsaAlgorithm? FromOid(string? oid)
    {
        if (oid is null)
        {
            return null;
        }

        oid = oid.Trim();
        if (!oid.StartsWith(OidPrefix, StringComparison.Ordinal)
            || !int.TryParse(oid.AsSpan(OidPrefix.Length), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int arc)
            || oid.Length != OidPrefix.Length + arc.ToString(System.Globalization.CultureInfo.InvariantCulture).Length)
        {
            return null;
        }

        var alg = (CompositeMlDsaAlgorithm)arc;
        return Specs.ContainsKey(alg) ? alg : null;
    }

    /// <summary>Whether <paramref name="oid"/> is one of the composite ML-DSA OIDs.</summary>
    public static bool IsCompositeOid(string? oid) => FromOid(oid) is not null;

    /// <summary>
    /// Parse a user-facing name such as <c>id-MLDSA65-ECDSA-P256-SHA512</c>, <c>mldsa65-ecdsa-p256-sha512</c> or
    /// <c>ML-DSA-65-ECDSA-P256-SHA512</c> (case-insensitive; <c>-</c>, <c>_</c>, <c>:</c> and spaces are ignored), or a
    /// dotted OID.
    /// </summary>
    public static CompositeMlDsaAlgorithm? FromName(string? name)
    {
        if (name is null)
        {
            return null;
        }

        var trimmed = name.Trim();
        if (FromOid(trimmed) is { } byOid)
        {
            return byOid;
        }

        var normalized = Normalize(trimmed);
        if (normalized.StartsWith("id", StringComparison.Ordinal))
        {
            normalized = normalized[2..];
        }

        foreach (var alg in All)
        {
            if (Normalize(Name(alg)) == normalized)
            {
                return alg;
            }
        }

        return null;

        static string Normalize(string value) =>
            new string(value.Where(c => c is not ('-' or '_' or ' ' or ':')).ToArray()).ToLowerInvariant();
    }

    /// <summary><c>id-MLDSA*-*</c> OID (dotted decimal).</summary>
    public static string Oid(CompositeMlDsaAlgorithm alg)
    {
        _ = Get(alg);
        return OidPrefix + ((int)alg).ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>Display name without the <c>id-</c> prefix, for example <c>MLDSA65-ECDSA-P256-SHA512</c>.</summary>
    public static string Name(CompositeMlDsaAlgorithm alg) => Get(alg).Name;

    /// <summary>Lower-case CLI spelling, for example <c>mldsa65-ecdsa-p256-sha512</c>.</summary>
    public static string CliName(CompositeMlDsaAlgorithm alg) => Get(alg).Name.ToLowerInvariant();

    /// <summary>ASCII <c>Label</c> (domain separator), for example <c>COMPSIG-MLDSA65-ECDSA-P256-SHA512</c>.</summary>
    public static string Label(CompositeMlDsaAlgorithm alg) => Get(alg).Label;

    /// <summary>ML-DSA component parameter set.</summary>
    public static MlDsaParameterSet MlDsaSet(CompositeMlDsaAlgorithm alg) => Get(alg).MlDsa;

    /// <summary>Traditional component.</summary>
    public static CompositeTraditional Traditional(CompositeMlDsaAlgorithm alg) => Get(alg).Traditional;

    /// <summary>Pre-hash function <c>PH</c>; also the required CMS <c>SignerInfo.digestAlgorithm</c> (RFC 10082).</summary>
    public static CompositePreHash PreHash(CompositeMlDsaAlgorithm alg) => Get(alg).PreHash;

    /// <summary>Display name of a pre-hash (<c>SHA-256</c>, <c>SHA-512</c>, <c>SHAKE256</c>).</summary>
    public static string PreHashName(CompositePreHash preHash) => preHash switch
    {
        CompositePreHash.Sha256 => "SHA-256",
        CompositePreHash.Sha512 => "SHA-512",
        _ => "SHAKE256",
    };

    /// <summary>Digest OID that RFC 10082 requires for <c>SignerInfo.digestAlgorithm</c>.</summary>
    public static string PreHashDigestOid(CompositePreHash preHash) => preHash switch
    {
        CompositePreHash.Sha256 => Oids.Sha256,
        CompositePreHash.Sha512 => Oids.Sha512,
        _ => Shake256Oid,
    };

    /// <summary>The Authenticode digest matching the pre-hash, or <c>null</c> for SHAKE256.</summary>
    public static AuthenticodeHashKind? PreHashDigest(CompositeMlDsaAlgorithm alg) => PreHash(alg) switch
    {
        CompositePreHash.Sha256 => AuthenticodeHashKind.Sha256,
        CompositePreHash.Sha512 => AuthenticodeHashKind.Sha512,
        _ => null,
    };

    /// <summary>Whether psign signs and verifies this algorithm.</summary>
    public static bool IsSupported(CompositeMlDsaAlgorithm alg) => Traditional(alg).IsSupported;

    /// <summary>Throw unless psign implements this algorithm.</summary>
    public static void EnsureSupported(CompositeMlDsaAlgorithm alg)
    {
        if (!IsSupported(alg))
        {
            throw new PsignException(
                $"composite algorithm {Name(alg)} is not supported by psign (Ed25519, Ed448 and Brainpool components are not implemented)");
        }
    }

    /// <summary><c>AlgorithmIdentifier</c> with absent parameters.</summary>
    public static AlgorithmIdentifier AlgorithmIdentifier(CompositeMlDsaAlgorithm alg) => Cms.AlgorithmIdentifier.Absent(Oid(alg));

    /// <summary>
    /// Composite algorithm of an <c>AlgorithmIdentifier</c> (<c>null</c> for other algorithms); throws when parameters
    /// are present (RFC 10073 requires them to be absent).
    /// </summary>
    public static CompositeMlDsaAlgorithm? AlgorithmOf(AlgorithmIdentifier alg)
    {
        if (FromOid(alg.Oid) is not { } composite)
        {
            return null;
        }

        if (alg.Parameters is not null)
        {
            throw new PsignException($"{Name(composite)} AlgorithmIdentifier parameters must be absent");
        }

        return composite;
    }

    /// <summary>Composite algorithm of a DER <c>SubjectPublicKeyInfo</c>, if it carries a composite key.</summary>
    public static CompositeMlDsaAlgorithm? SpkiAlgorithm(ReadOnlySpan<byte> spkiDer)
    {
        var (alg, _, _) = MlDsaX509.TrySplitSpki(spkiDer);
        return alg is null ? null : FromOid(alg.Oid);
    }

    /// <summary>Extract <c>(algorithm, serialized composite public key)</c> from a composite DER <c>SubjectPublicKeyInfo</c>.</summary>
    public static (CompositeMlDsaAlgorithm Algorithm, byte[] PublicKey) SpkiPublicKey(ReadOnlySpan<byte> spkiDer)
    {
        var (alg, key, unusedBits) = MlDsaX509.TrySplitSpki(spkiDer);
        if (alg is null || key is null)
        {
            throw new PsignException("decode SubjectPublicKeyInfo: malformed DER");
        }

        var composite = AlgorithmOf(alg)
            ?? throw new PsignException($"SubjectPublicKeyInfo algorithm {alg.Oid} is not composite ML-DSA");
        if (unusedBits != 0)
        {
            throw new PsignException($"{Name(composite)} subjectPublicKey has unused bits");
        }

        return (composite, key);
    }

    /// <summary>DER <c>SubjectPublicKeyInfo</c> for a serialized composite public key (validated first).</summary>
    public static byte[] SubjectPublicKeyInfoDer(CompositeMlDsaAlgorithm alg, ReadOnlySpan<byte> publicKey)
    {
        _ = CompositePublicKey.Parse(alg, publicKey);
        return Der.EncodeSequence(AlgorithmIdentifier(alg).Encode(), Der.EncodeTlv(0x03, [[0x00], publicKey.ToArray()]));
    }

    /// <summary>Message representative <c>M' = Prefix || Label || len(ctx) || ctx || PH(M)</c> (RFC 10073 §3.2).</summary>
    public static byte[] MessageRepresentative(CompositeMlDsaAlgorithm alg, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
    {
        if (context.Length > MaxContextLength)
        {
            throw new PsignException($"composite signature context must be at most {MaxContextLength} bytes (got {context.Length})");
        }

        byte[] digest = PreHash(alg) switch
        {
            CompositePreHash.Sha256 => SHA256.HashData(message),
            CompositePreHash.Sha512 => SHA512.HashData(message),
            _ => throw new PsignException("SHAKE256 pre-hash is not supported"),
        };
        var label = Encoding.ASCII.GetBytes(Label(alg));
        var output = new byte[Prefix.Length + label.Length + 1 + context.Length + digest.Length];
        var span = output.AsSpan();
        Prefix.CopyTo(span);
        span = span[Prefix.Length..];
        label.CopyTo(span);
        span = span[label.Length..];
        span[0] = (byte)context.Length;
        span = span[1..];
        context.CopyTo(span);
        span = span[context.Length..];
        digest.CopyTo(span);
        return output;
    }

    /// <summary>Verify a composite signature over <paramref name="message"/> with application context <paramref name="context"/>.</summary>
    public static void Verify(CompositeMlDsaAlgorithm alg, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default) =>
        CompositePublicKey.Parse(alg, publicKey).Verify(message, signature, context);

    /// <summary>
    /// Verify a composite signature over <paramref name="message"/> (empty context, as in X.509 and CMS) with the key in
    /// <paramref name="spkiDer"/>; <paramref name="signatureAlgorithm"/> must name the same composite algorithm with
    /// absent parameters.
    /// </summary>
    public static void VerifyWithSpki(ReadOnlySpan<byte> spkiDer, AlgorithmIdentifier signatureAlgorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        var (keyAlg, publicKey) = SpkiPublicKey(spkiDer);
        var sigAlg = AlgorithmOf(signatureAlgorithm)
            ?? throw new PsignException($"signature algorithm {signatureAlgorithm.Oid} is not composite ML-DSA");
        if (keyAlg != sigAlg)
        {
            throw new PsignException($"signature algorithm {Name(sigAlg)} does not match {Name(keyAlg)} public key");
        }

        Verify(keyAlg, publicKey, message, signature);
    }

    /// <summary>Whether <paramref name="oid"/> names a pure or composite ML-DSA signature algorithm.</summary>
    public static bool IsPqSignatureOid(string? oid) => MlDsaX509.IsMlDsaOid(oid) || IsCompositeOid(oid);

    /// <summary>Whether a DER <c>SubjectPublicKeyInfo</c> carries a pure or composite ML-DSA key.</summary>
    public static bool IsPqSpki(ReadOnlySpan<byte> spkiDer) => MlDsaX509.SpkiParameterSet(spkiDer) is not null || SpkiAlgorithm(spkiDer) is not null;

    /// <summary>Verify a pure or composite ML-DSA signature over <paramref name="message"/> with the key in <paramref name="spkiDer"/>.</summary>
    public static void VerifyPqWithSpki(ReadOnlySpan<byte> spkiDer, AlgorithmIdentifier signatureAlgorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (IsCompositeOid(signatureAlgorithm.Oid) || SpkiAlgorithm(spkiDer) is not null)
        {
            VerifyWithSpki(spkiDer, signatureAlgorithm, message, signature);
        }
        else
        {
            MlDsaX509.VerifyWithSpki(spkiDer, signatureAlgorithm, message, signature);
        }
    }

    /// <summary>Named curve for <paramref name="curve"/> (NIST curves only).</summary>
    public static ECCurve NamedCurve(CompositeEcdsaCurve curve) => curve switch
    {
        CompositeEcdsaCurve.P256 => ECCurve.NamedCurves.nistP256,
        CompositeEcdsaCurve.P384 => ECCurve.NamedCurves.nistP384,
        CompositeEcdsaCurve.P521 => ECCurve.NamedCurves.nistP521,
        _ => throw new PsignException($"ECDSA curve {curve} is not supported"),
    };

    /// <summary>Named-curve OID (<c>ECParameters.namedCurve</c>).</summary>
    public static string CurveOid(CompositeEcdsaCurve curve) => curve switch
    {
        CompositeEcdsaCurve.P256 => "1.2.840.10045.3.1.7",
        CompositeEcdsaCurve.P384 => "1.3.132.0.34",
        CompositeEcdsaCurve.P521 => "1.3.132.0.35",
        CompositeEcdsaCurve.BrainpoolP256r1 => "1.3.36.3.3.2.8.1.1.7",
        _ => "1.3.36.3.3.2.8.1.1.11",
    };

    /// <summary>Field element / scalar size in bytes.</summary>
    public static int CurveFieldLength(CompositeEcdsaCurve curve) => curve switch
    {
        CompositeEcdsaCurve.P256 or CompositeEcdsaCurve.BrainpoolP256r1 => 32,
        CompositeEcdsaCurve.P384 or CompositeEcdsaCurve.BrainpoolP384r1 => 48,
        _ => 66,
    };

    /// <summary>Exact bit length of a big-endian unsigned integer.</summary>
    internal static int BitLength(ReadOnlySpan<byte> bigEndian)
    {
        int i = 0;
        while (i < bigEndian.Length && bigEndian[i] == 0)
        {
            i++;
        }

        if (i == bigEndian.Length)
        {
            return 0;
        }

        int bits = (bigEndian.Length - i - 1) * 8;
        for (byte b = bigEndian[i]; b != 0; b >>= 1)
        {
            bits++;
        }

        return bits;
    }
}

/// <summary>A parsed and validated composite public key (<c>mldsaPK || tradPK</c>; Rust <c>CompositePublicKey</c>).</summary>
public sealed class CompositePublicKey
{
    private readonly byte[] _traditional;

    private CompositePublicKey(CompositeMlDsaAlgorithm algorithm, byte[] mlDsa, byte[] traditional)
    {
        Algorithm = algorithm;
        MlDsaPublicKey = mlDsa;
        _traditional = traditional;
    }

    /// <summary>Composite algorithm.</summary>
    public CompositeMlDsaAlgorithm Algorithm { get; }

    /// <summary>Encoded ML-DSA component public key.</summary>
    public byte[] MlDsaPublicKey { get; }

    /// <summary>
    /// Split and validate a serialized composite public key: the ML-DSA key has its fixed size, an RSA key is a DER
    /// <c>RSAPublicKey</c> with the exact modulus size, and an ECDSA key is an uncompressed point on the curve.
    /// </summary>
    public static CompositePublicKey Parse(CompositeMlDsaAlgorithm alg, ReadOnlySpan<byte> publicKey)
    {
        CompositeMlDsa.EnsureSupported(alg);
        var name = CompositeMlDsa.Name(alg);
        int mlLength = MlDsa.PublicKeySize(CompositeMlDsa.MlDsaSet(alg));
        if (publicKey.Length <= mlLength)
        {
            throw new PsignException($"{name} public key is too short ({publicKey.Length} bytes)");
        }

        var key = new CompositePublicKey(alg, publicKey[..mlLength].ToArray(), publicKey[mlLength..].ToArray());
        var traditional = CompositeMlDsa.Traditional(alg);
        if (traditional.IsRsa)
        {
            using var rsa = key.ImportRsa();
        }
        else
        {
            using var ec = key.ImportEcdsa();
        }

        return key;
    }

    /// <summary>
    /// Verify a composite signature (<c>mldsaSig || tradSig</c>) over <paramref name="message"/> with application context
    /// <paramref name="context"/> (empty in X.509 and CMS). Both components must verify.
    /// </summary>
    public void Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
    {
        var name = CompositeMlDsa.Name(Algorithm);
        var set = CompositeMlDsa.MlDsaSet(Algorithm);
        var mPrime = CompositeMlDsa.MessageRepresentative(Algorithm, message, context);
        int mlSigLength = MlDsa.SignatureSize(set);
        if (signature.Length <= mlSigLength)
        {
            throw new PsignException($"{name} signature is too short ({signature.Length} bytes)");
        }

        try
        {
            MlDsaX509.VerifyWithContext(set, MlDsaPublicKey, mPrime, signature[..mlSigLength], Encoding.ASCII.GetBytes(CompositeMlDsa.Label(Algorithm)));
        }
        catch (PsignException e)
        {
            throw new PsignException($"{name} ML-DSA component: {e.Message}");
        }

        try
        {
            VerifyTraditional(mPrime, signature[mlSigLength..]);
        }
        catch (PsignException e)
        {
            throw new PsignException($"{name} traditional component: {e.Message}");
        }
    }

    private void VerifyTraditional(byte[] mPrime, ReadOnlySpan<byte> signature)
    {
        var traditional = CompositeMlDsa.Traditional(Algorithm);
        if (traditional.IsRsa)
        {
            using var rsa = ImportRsa();
            int size = (rsa.KeySize + 7) / 8;
            if (signature.Length != size)
            {
                throw new PsignException($"RSA signature must be {size} bytes (got {signature.Length})");
            }

            var padding = traditional.Kind == CompositeTraditionalKind.RsaPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
            bool ok;
            try
            {
                ok = rsa.VerifyData(mPrime, signature, traditional.Hash, padding);
            }
            catch (CryptographicException)
            {
                ok = false;
            }

            if (!ok)
            {
                throw new PsignException("RSA signature verification failed");
            }

            return;
        }

        using var ec = ImportEcdsa();
        if (!IsDerEcdsaSigValue(signature))
        {
            throw new PsignException("ECDSA signature is not a DER Ecdsa-Sig-Value");
        }

        bool valid;
        try
        {
            valid = ec.VerifyData(mPrime, signature, traditional.Hash, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (CryptographicException)
        {
            valid = false;
        }

        if (!valid)
        {
            throw new PsignException("ECDSA signature verification failed");
        }
    }

    /// <summary>Import the RSA component, checking canonical DER and the exact modulus size.</summary>
    internal RSA ImportRsa()
    {
        var name = CompositeMlDsa.Name(Algorithm);
        var traditional = CompositeMlDsa.Traditional(Algorithm);
        var rsa = RSA.Create();
        try
        {
            int read;
            try
            {
                rsa.ImportRSAPublicKey(_traditional, out read);
            }
            catch (CryptographicException e)
            {
                throw new PsignException($"{name} RSAPublicKey: {e.Message}");
            }

            if (read != _traditional.Length || !rsa.ExportRSAPublicKey().AsSpan().SequenceEqual(_traditional))
            {
                throw new PsignException($"{name} RSAPublicKey is not canonical DER");
            }

            int bits = CompositeMlDsa.BitLength(rsa.ExportParameters(false).Modulus);
            if (bits != traditional.ModulusBits)
            {
                throw new PsignException($"{name} requires a {traditional.ModulusBits}-bit RSA modulus (got {bits} bits)");
            }

            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    /// <summary>Import the ECDSA component (an uncompressed point on the algorithm's curve).</summary>
    internal ECDsa ImportEcdsa()
    {
        var name = CompositeMlDsa.Name(Algorithm);
        var curve = CompositeMlDsa.Traditional(Algorithm).Curve!.Value;
        int fieldLength = CompositeMlDsa.CurveFieldLength(curve);
        if (_traditional.Length != 1 + (2 * fieldLength) || _traditional[0] != 0x04)
        {
            throw new PsignException($"{name} ECDSA public key must be an uncompressed {1 + (2 * fieldLength)}-byte point");
        }

        var parameters = new ECParameters
        {
            Curve = CompositeMlDsa.NamedCurve(curve),
            Q = new ECPoint
            {
                X = _traditional.AsSpan(1, fieldLength).ToArray(),
                Y = _traditional.AsSpan(1 + fieldLength, fieldLength).ToArray(),
            },
        };
        try
        {
            parameters.Validate();
            return ECDsa.Create(parameters);
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            // CNG reports an off-curve point as PlatformNotSupportedException ("curve ... not valid for this platform").
            throw new PsignException($"{name} ECDSA public key is not on the curve");
        }
    }

    /// <summary>Whether <paramref name="signature"/> is a DER <c>SEQUENCE { INTEGER r, INTEGER s }</c> with nothing trailing.</summary>
    private static bool IsDerEcdsaSigValue(ReadOnlySpan<byte> signature)
    {
        try
        {
            var reader = new AsnReader(signature.ToArray(), AsnEncodingRules.DER);
            var seq = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            var r = seq.ReadInteger();
            var s = seq.ReadInteger();
            seq.ThrowIfNotEmpty();
            return r.Sign > 0 && s.Sign > 0;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }
}
