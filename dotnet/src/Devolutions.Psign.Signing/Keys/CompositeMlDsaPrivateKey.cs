using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Cms;
using Devolutions.Psign.Core.Crypto;
using Devolutions.Psign.Core.X509;
using Devolutions.Psign.Signing.Internal;

namespace Devolutions.Psign.Signing.Keys;

/// <summary>
/// A composite ML-DSA private key (RFC 10073) bound to its algorithm (port of Rust
/// <c>psign_signing::composite_ml_dsa_key::CompositeMlDsaPrivateKey</c>).
/// </summary>
/// <remarks>
/// The raw private key is <c>mldsaSeed || tradSK</c>: the 32-byte FIPS 204 seed of the ML-DSA component followed by a
/// DER <c>RSAPrivateKey</c> (two-prime) or a DER <c>ECPrivateKey</c> (RFC 5915 version 1, <c>parameters</c> set to the
/// named curve, no <c>publicKey</c>). PKCS#8 carries the composite OID with absent parameters and those bytes in
/// <c>privateKey</c>; an optional PKCS#8 <c>publicKey</c> must equal the composite public key. The ML-DSA component signs
/// deterministically with the composite <c>Label</c> as its context and RSASSA-PKCS1-v1_5 is deterministic, so those
/// signatures match Rust byte for byte; ECDSA uses the platform's randomized nonces (Rust uses RFC 6979) and RSASSA-PSS a
/// random salt, so ECDSA and PSS composite signatures are compared by verification instead.
/// </remarks>
public sealed class CompositeMlDsaPrivateKey
{
    private static readonly BigInteger P256Order = BigInteger.Parse("0FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);
    private static readonly BigInteger P384Order = BigInteger.Parse("0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973", System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);
    private static readonly BigInteger P521Order = BigInteger.Parse("001FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409", System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);

    private readonly MlDsaPrivateKey _mlDsa;
    private readonly byte[] _seed;
    private readonly byte[] _traditionalDer;
    private readonly byte[] _publicKey;

    private CompositeMlDsaPrivateKey(CompositeMlDsaAlgorithm algorithm, MlDsaPrivateKey mlDsa, byte[] seed, byte[] traditionalDer, byte[] traditionalPublicKey)
    {
        Algorithm = algorithm;
        _mlDsa = mlDsa;
        _seed = seed;
        _traditionalDer = traditionalDer;
        _publicKey = [.. mlDsa.PublicKey, .. traditionalPublicKey];

        // Validates the traditional public key encoding and size.
        _ = CompositePublicKey.Parse(algorithm, _publicKey);
    }

    /// <summary>Composite algorithm.</summary>
    public CompositeMlDsaAlgorithm Algorithm { get; }

    /// <summary>Serialized composite public key <c>mldsaPK || tradPK</c> (a copy).</summary>
    public byte[] PublicKey => _publicKey.ToArray();

    /// <summary><c>SignerInfo.signatureAlgorithm</c> / certificate <c>signatureAlgorithm</c> (absent parameters).</summary>
    public AlgorithmIdentifier SignatureAlgorithm => CompositeMlDsa.AlgorithmIdentifier(Algorithm);

    /// <summary>Generate a fresh key from the operating-system RNG (RSA components use exponent 65537).</summary>
    public static CompositeMlDsaPrivateKey Generate(CompositeMlDsaAlgorithm algorithm)
    {
        CompositeMlDsa.EnsureSupported(algorithm);
        var seed = RandomNumberGenerator.GetBytes(32);
        byte[]? tradDer = null;
        try
        {
            var traditional = CompositeMlDsa.Traditional(algorithm);
            byte[] tradPublic;
            if (traditional.IsRsa)
            {
                using var rsa = RSA.Create(traditional.ModulusBits);
                tradDer = rsa.ExportRSAPrivateKey();
                tradPublic = rsa.ExportRSAPublicKey();
            }
            else
            {
                var curve = traditional.Curve!.Value;
                using var ec = ECDsa.Create(CompositeMlDsa.NamedCurve(curve));
                var parameters = ec.ExportParameters(true);
                try
                {
                    tradDer = EncodeEcPrivateKey(curve, parameters.D!);
                    tradPublic = UncompressedPoint(parameters.Q);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(parameters.D);
                }
            }

            return new CompositeMlDsaPrivateKey(algorithm, MlDsaPrivateKey.FromSeed(CompositeMlDsa.MlDsaSet(algorithm), seed), seed, tradDer, tradPublic);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(tradDer);
            throw;
        }
    }

    /// <summary>Decode the raw composite private key <c>mldsaSeed || tradSK</c> (RFC 10073 §4.2).</summary>
    public static CompositeMlDsaPrivateKey FromPrivateKeyBytes(CompositeMlDsaAlgorithm algorithm, ReadOnlySpan<byte> bytes)
    {
        CompositeMlDsa.EnsureSupported(algorithm);
        var name = CompositeMlDsa.Name(algorithm);
        if (bytes.Length <= 32)
        {
            throw new PsignException($"{name} private key is too short ({bytes.Length} bytes)");
        }

        var seed = bytes[..32].ToArray();
        var tradDer = bytes[32..].ToArray();
        try
        {
            var traditional = CompositeMlDsa.Traditional(algorithm);
            byte[] tradPublic;
            if (traditional.IsRsa)
            {
                tradPublic = RsaPublicKeyFromPrivateDer(algorithm, tradDer);
            }
            else
            {
                // Like Rust, keep the ECPrivateKey in its canonical form (with the curve parameters), so an
                // input without the optional [0] parameters re-exports byte for byte the same in both stacks.
                var curve = traditional.Curve!.Value;
                var scalar = ReadEcPrivateKeyScalar(algorithm, curve, tradDer);
                try
                {
                    tradPublic = EcPublicKeyFromScalar(algorithm, curve, scalar);
                    var canonical = EncodeEcPrivateKey(curve, scalar);
                    CryptographicOperations.ZeroMemory(tradDer);
                    tradDer = canonical;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(scalar);
                }
            }

            return new CompositeMlDsaPrivateKey(algorithm, MlDsaPrivateKey.FromSeed(CompositeMlDsa.MlDsaSet(algorithm), seed), seed, tradDer, tradPublic);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(tradDer);
            throw;
        }
    }

    /// <summary>Whether DER <c>PrivateKeyInfo</c> bytes declare a composite ML-DSA algorithm OID.</summary>
    public static bool IsCompositePkcs8Der(ReadOnlySpan<byte> der)
    {
        try
        {
            var reader = new AsnReader(der.ToArray(), AsnEncodingRules.BER);
            var seq = reader.ReadSequence();
            _ = seq.ReadIntegerBytes();
            var alg = seq.ReadSequence();
            return CompositeMlDsa.IsCompositeOid(alg.ReadObjectIdentifier());
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    /// <summary>
    /// Parse PEM (<c>PRIVATE KEY</c>) or DER PKCS#8 bytes; returns <c>null</c> when they hold a key of another algorithm.
    /// </summary>
    public static CompositeMlDsaPrivateKey? FromPemOrDer(ReadOnlySpan<byte> bytes)
    {
        byte[] der;
        if (MlDsaPrivateKey.TryGetUtf8(bytes, out var text) && text.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            var fromPem = MlDsaPrivateKey.PemPrivateKeyDer(text);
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
            return IsCompositePkcs8Der(der) ? FromPkcs8Der(der) : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    /// <summary>Parse DER PKCS#8 <c>PrivateKeyInfo</c> / <c>OneAsymmetricKey</c> carrying a composite key.</summary>
    public static CompositeMlDsaPrivateKey FromPkcs8Der(ReadOnlySpan<byte> der)
    {
        if (!MlDsaPrivateKey.TryDecodePrivateKeyInfo(der, out var info))
        {
            throw new PsignException("decode PKCS#8 PrivateKeyInfo: malformed DER");
        }

        try
        {
            if (CompositeMlDsa.FromOid(info.AlgorithmOid) is not { } algorithm)
            {
                throw new PsignException($"PKCS#8 private key algorithm {info.AlgorithmOid} is not composite ML-DSA");
            }

            if (info.HasParameters)
            {
                throw new PsignException($"{CompositeMlDsa.Name(algorithm)} PKCS#8 AlgorithmIdentifier parameters must be absent");
            }

            var key = FromPrivateKeyBytes(algorithm, info.PrivateKey);
            if (info.PublicKey is { } publicKey && !publicKey.AsSpan().SequenceEqual(key._publicKey))
            {
                key.ClearSecrets();
                throw new PsignException($"{CompositeMlDsa.Name(algorithm)} PKCS#8 publicKey does not match the private key");
            }

            return key;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(info.PrivateKey);
        }
    }

    /// <summary>Raw composite private key <c>mldsaSeed || tradSK</c> (a copy).</summary>
    public byte[] PrivateKeyBytes() => [.. _seed, .. _traditionalDer];

    /// <summary>DER <c>SubjectPublicKeyInfo</c> for the public key.</summary>
    public byte[] SubjectPublicKeyInfoDer() => CompositeMlDsa.SubjectPublicKeyInfoDer(Algorithm, _publicKey);

    /// <summary>Composite signature over <paramref name="message"/> with the empty application context (X.509 and CMS).</summary>
    public byte[] Sign(ReadOnlySpan<byte> message) => SignWithContext(message, ReadOnlySpan<byte>.Empty);

    /// <summary>Composite signature <c>mldsaSig || tradSig</c> over <paramref name="message"/> with application context <paramref name="context"/>.</summary>
    public byte[] SignWithContext(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
    {
        var mPrime = CompositeMlDsa.MessageRepresentative(Algorithm, message, context);
        var mlDsaSignature = _mlDsa.SignWithContext(mPrime, Encoding.ASCII.GetBytes(CompositeMlDsa.Label(Algorithm)));
        var traditional = CompositeMlDsa.Traditional(Algorithm);
        byte[] tradSignature;
        if (traditional.IsRsa)
        {
            using var rsa = RSA.Create();
            rsa.ImportRSAPrivateKey(_traditionalDer, out _);
            var padding = traditional.Kind == CompositeTraditionalKind.RsaPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
            tradSignature = rsa.SignData(mPrime, traditional.Hash, padding);
        }
        else
        {
            using var ec = CreateEcdsa(traditional.Curve!.Value);
            tradSignature = ec.SignData(mPrime, traditional.Hash, DSASignatureFormat.Rfc3279DerSequence);
        }

        return [.. mlDsaSignature, .. tradSignature];
    }

    /// <summary>Whether <paramref name="cert"/>'s subject public key is this key's public key.</summary>
    public bool MatchesCertificate(CertificateInfo cert)
    {
        try
        {
            var (alg, key) = CompositeMlDsa.SpkiPublicKey(cert.SubjectPublicKeyInfo);
            return alg == Algorithm && key.AsSpan().SequenceEqual(_publicKey);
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
            throw new PsignException($"{CompositeMlDsa.Name(Algorithm)} private key does not match certificate public key");
        }
    }

    /// <summary>DER PKCS#8 <c>PrivateKeyInfo</c> (v1, no public key, no attributes).</summary>
    public byte[] ToPkcs8Der()
    {
        var octets = PrivateKeyBytes();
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

    internal void ClearSecrets()
    {
        CryptographicOperations.ZeroMemory(_seed);
        CryptographicOperations.ZeroMemory(_traditionalDer);
        _mlDsa.ClearSecrets();
    }

    private ECDsa CreateEcdsa(CompositeEcdsaCurve curve)
    {
        var scalar = ReadEcPrivateKeyScalar(Algorithm, curve, _traditionalDer);
        try
        {
            return ECDsa.Create(new ECParameters { Curve = CompositeMlDsa.NamedCurve(curve), D = scalar });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scalar);
        }
    }

    private static byte[] RsaPublicKeyFromPrivateDer(CompositeMlDsaAlgorithm algorithm, byte[] der)
    {
        var name = CompositeMlDsa.Name(algorithm);
        var traditional = CompositeMlDsa.Traditional(algorithm);

        // .NET imports BER and leaves key checks to the platform (with platform-specific errors). Check the key like
        // Rust first, so both stacks fail with the same text: strict two-prime DER with consistent n, e, d and primes,
        // the modulus size, then CRT values that match the key (Rust recomputes them and requires the re-encoded key
        // to equal its input).
        var (n, e, d, p, q, dp, dq, qInv) = ReadRsaPrivateKeyIntegers(name, der);
        if (p <= BigInteger.One || q <= BigInteger.One || p * q != n
            || BigInteger.Remainder(e * d, p - 1) != BigInteger.One
            || BigInteger.Remainder(e * d, q - 1) != BigInteger.One)
        {
            throw new PsignException($"{name} RSAPrivateKey is not a valid two-prime DER RSA private key");
        }

        long bits = n.GetBitLength();
        if (bits != traditional.ModulusBits)
        {
            throw new PsignException($"{name} requires a {traditional.ModulusBits}-bit RSA modulus (got {bits} bits)");
        }

        if (dp != BigInteger.Remainder(d, p - 1) || dq != BigInteger.Remainder(d, q - 1)
            || qInv.Sign < 0 || qInv >= p || BigInteger.Remainder(qInv * q, p) != BigInteger.One)
        {
            throw new PsignException($"{name} RSAPrivateKey CRT parameters do not match the key");
        }

        using var rsa = RSA.Create();
        try
        {
            rsa.ImportRSAPrivateKey(der, out int read);
            if (read != der.Length)
            {
                throw new PsignException($"{name} RSAPrivateKey: trailing data");
            }
        }
        catch (CryptographicException ex)
        {
            throw new PsignException($"{name} RSAPrivateKey: {ex.Message}");
        }

        return rsa.ExportRSAPublicKey();
    }

    private static (BigInteger N, BigInteger E, BigInteger D, BigInteger P, BigInteger Q, BigInteger Dp, BigInteger Dq, BigInteger QInv) ReadRsaPrivateKeyIntegers(string name, byte[] der)
    {
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            var seq = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            _ = seq.ReadInteger();
            var result = (seq.ReadInteger(), seq.ReadInteger(), seq.ReadInteger(), seq.ReadInteger(), seq.ReadInteger(), seq.ReadInteger(), seq.ReadInteger(), seq.ReadInteger());
            seq.ThrowIfNotEmpty();
            return result;
        }
        catch (AsnContentException)
        {
            throw new PsignException($"{name} RSAPrivateKey is not a valid two-prime DER RSA private key");
        }
    }

    private static byte[] EcPublicKeyFromScalar(CompositeMlDsaAlgorithm algorithm, CompositeEcdsaCurve curve, byte[] scalar)
    {
        try
        {
            using var ec = ECDsa.Create(new ECParameters { Curve = CompositeMlDsa.NamedCurve(curve), D = scalar });
            return UncompressedPoint(ec.ExportParameters(false).Q);
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            throw new PsignException($"{CompositeMlDsa.Name(algorithm)} ECDSA private key is out of range");
        }
    }

    /// <summary>Decode an RFC 5915 <c>ECPrivateKey</c> (version 1, matching curve, no <c>publicKey</c>) and check its scalar.</summary>
    private static byte[] ReadEcPrivateKeyScalar(CompositeMlDsaAlgorithm algorithm, CompositeEcdsaCurve curve, byte[] der)
    {
        var name = CompositeMlDsa.Name(algorithm);
        byte[] scalar;
        string? curveOid = null;
        bool hasPublicKey = false;
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            var seq = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            if (!seq.TryReadInt32(out int version) || version != 1)
            {
                throw new PsignException($"{name} ECPrivateKey version must be 1");
            }

            scalar = seq.ReadOctetString();
            var parametersTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            if (seq.HasData && seq.PeekTag() == parametersTag)
            {
                var parameters = seq.ReadSequence(parametersTag);
                curveOid = parameters.ReadObjectIdentifier();
                parameters.ThrowIfNotEmpty();
            }

            var publicKeyTag = new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true);
            if (seq.HasData && seq.PeekTag() == publicKeyTag)
            {
                _ = seq.ReadEncodedValue();
                hasPublicKey = true;
            }

            seq.ThrowIfNotEmpty();
        }
        catch (AsnContentException e)
        {
            throw new PsignException($"{name} ECPrivateKey: {e.Message}");
        }

        if (curveOid is not null && curveOid != CompositeMlDsa.CurveOid(curve))
        {
            CryptographicOperations.ZeroMemory(scalar);
            throw new PsignException($"{name} ECPrivateKey curve {curveOid} does not match the algorithm");
        }

        if (hasPublicKey)
        {
            CryptographicOperations.ZeroMemory(scalar);
            throw new PsignException($"{name} ECPrivateKey must not carry a publicKey (RFC 10073 §4.2)");
        }

        int fieldLength = CompositeMlDsa.CurveFieldLength(curve);
        if (scalar.Length != fieldLength)
        {
            CryptographicOperations.ZeroMemory(scalar);
            throw new PsignException($"{name} ECDSA private key must be {fieldLength} bytes (got {scalar.Length})");
        }

        var value = new BigInteger(scalar, isUnsigned: true, isBigEndian: true);
        var order = curve switch
        {
            CompositeEcdsaCurve.P256 => P256Order,
            CompositeEcdsaCurve.P384 => P384Order,
            _ => P521Order,
        };
        if (value.IsZero || value >= order)
        {
            CryptographicOperations.ZeroMemory(scalar);
            throw new PsignException($"{name} ECDSA private key is out of range");
        }

        return scalar;
    }

    private static byte[] EncodeEcPrivateKey(CompositeEcdsaCurve curve, byte[] scalar)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteOctetString(scalar);
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            {
                writer.WriteObjectIdentifier(CompositeMlDsa.CurveOid(curve));
            }
        }

        return writer.Encode();
    }

    private static byte[] UncompressedPoint(ECPoint q) => [0x04, .. q.X!, .. q.Y!];
}
