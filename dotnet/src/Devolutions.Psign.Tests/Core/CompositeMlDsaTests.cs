using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Cms;
using Devolutions.Psign.Core.Crypto;
using Devolutions.Psign.Core.X509;
using Devolutions.Psign.Signing.Cms;
using Devolutions.Psign.Signing.Keys;
using Devolutions.Psign.Signing.Pki;
using Devolutions.Psign.Verification;
using Xunit;

namespace Devolutions.Psign.Tests.Core;

/// <summary>
/// Composite ML-DSA (RFC 10073): metadata, the Appendix D message representative, the official Appendix E test vectors
/// (<c>tests/fixtures/composite-ml-dsa</c>, shared with Rust <c>tests/composite_ml_dsa_vectors.rs</c>), and key
/// generation / signing round trips.
/// </summary>
public class CompositeMlDsaTests
{
    private sealed record Vector(string TcId, byte[] Pk, byte[] X5c, byte[] Sk, byte[] SkPkcs8, byte[] S, byte[] SWithContext);

    private static readonly Lazy<(byte[] M, byte[] Ctx, Dictionary<string, Vector> Tests)> Vectors = new(() =>
    {
        using var doc = JsonDocument.Parse(Fixtures.Bytes("composite-ml-dsa/rfc10073-test-vectors.json"));
        var root = doc.RootElement;
        byte[] B64(JsonElement e, string name) => Convert.FromBase64String(e.GetProperty(name).GetString()!);
        var tests = new Dictionary<string, Vector>(StringComparer.Ordinal);
        foreach (var t in root.GetProperty("tests").EnumerateArray())
        {
            var id = t.GetProperty("tcId").GetString()!;
            tests[id] = new Vector(id, B64(t, "pk"), B64(t, "x5c"), B64(t, "sk"), B64(t, "sk_pkcs8"), B64(t, "s"), B64(t, "sWithContext"));
        }

        return (B64(root, "m"), B64(root, "ctx"), tests);
    });

    public static TheoryData<CompositeMlDsaAlgorithm> AllAlgorithms
    {
        get
        {
            var data = new TheoryData<CompositeMlDsaAlgorithm>();
            foreach (var alg in CompositeMlDsa.All)
            {
                data.Add(alg);
            }

            return data;
        }
    }

    /// <summary>Supported algorithms except the slow-to-generate RSA-4096 ones.</summary>
    public static TheoryData<CompositeMlDsaAlgorithm> FastSupportedAlgorithms
    {
        get
        {
            var data = new TheoryData<CompositeMlDsaAlgorithm>();
            foreach (var alg in CompositeMlDsa.Supported.Where(a => CompositeMlDsa.Traditional(a).ModulusBits != 4096))
            {
                data.Add(alg);
            }

            return data;
        }
    }

    [Fact]
    public void MetadataRoundTrips()
    {
        Assert.Equal(18, CompositeMlDsa.All.Count);
        Assert.Equal(13, CompositeMlDsa.Supported.Count);
        for (int i = 0; i < CompositeMlDsa.All.Count; i++)
        {
            var alg = CompositeMlDsa.All[i];
            Assert.Equal($"1.3.6.1.5.5.7.6.{37 + i}", CompositeMlDsa.Oid(alg));
            Assert.Equal(alg, CompositeMlDsa.FromOid(CompositeMlDsa.Oid(alg)));
            Assert.Equal(alg, CompositeMlDsa.FromName(CompositeMlDsa.Name(alg)));
            Assert.Equal(alg, CompositeMlDsa.FromName("id-" + CompositeMlDsa.Name(alg)));
            Assert.Equal(alg, CompositeMlDsa.FromName(CompositeMlDsa.CliName(alg)));
            Assert.StartsWith("COMPSIG-", CompositeMlDsa.Label(alg), StringComparison.Ordinal);
            Assert.Equal(CompositeMlDsa.Supported.Contains(alg), CompositeMlDsa.IsSupported(alg));
        }

        Assert.Equal(CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512, CompositeMlDsa.FromName("ML-DSA-65-ECDSA-P256-SHA512"));
        Assert.Equal(CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512, CompositeMlDsa.FromName("1.3.6.1.5.5.7.6.45"));
        Assert.Null(CompositeMlDsa.FromName("ml-dsa-65"));
        Assert.Null(CompositeMlDsa.FromOid("1.3.6.1.5.5.7.6.36"));
        Assert.Null(CompositeMlDsa.FromOid("1.3.6.1.5.5.7.6.045"));
        Assert.Throws<PsignException>(() => CompositeMlDsa.AlgorithmOf(AlgorithmIdentifier.WithNull(CompositeMlDsa.Oid(CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512))));
    }

    [Fact]
    public void MessageRepresentativeMatchesRfc10073AppendixD()
    {
        var message = Enumerable.Range(0, 10).Select(i => (byte)i).ToArray();
        var mPrime = CompositeMlDsa.MessageRepresentative(CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512, message, []);
        const string expected =
            "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
            + "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
            + "00"
            + "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f"
            + "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533";
        Assert.Equal(expected, Convert.ToHexString(mPrime).ToLowerInvariant());
        Assert.Throws<PsignException>(() => CompositeMlDsa.MessageRepresentative(CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512, message, new byte[256]));
    }

    [Theory]
    [MemberData(nameof(AllAlgorithms))]
    public void Rfc10073VectorsVerify(CompositeMlDsaAlgorithm alg)
    {
        var (m, ctx, tests) = Vectors.Value;
        var v = tests["id-" + CompositeMlDsa.Name(alg)];
        if (!CompositeMlDsa.IsSupported(alg))
        {
            var e = Assert.Throws<PsignException>(() => CompositeMlDsa.Verify(alg, v.Pk, m, v.S));
            Assert.Contains("not supported", e.Message, StringComparison.Ordinal);
            return;
        }

        CompositeMlDsa.Verify(alg, v.Pk, m, v.S);
        CompositeMlDsa.Verify(alg, v.Pk, m, v.SWithContext, ctx);
        Assert.Throws<PsignException>(() => CompositeMlDsa.Verify(alg, v.Pk, m, v.SWithContext));
        Assert.Throws<PsignException>(() => CompositeMlDsa.Verify(alg, v.Pk, [.. m, 0], v.S));

        // Flipping either component's signature bytes breaks verification.
        int mlLength = MlDsa.SignatureSize(CompositeMlDsa.MlDsaSet(alg));
        var tamperedMl = v.S.ToArray();
        tamperedMl[0] ^= 1;
        Assert.Contains("ML-DSA component", Assert.Throws<PsignException>(() => CompositeMlDsa.Verify(alg, v.Pk, m, tamperedMl)).Message, StringComparison.Ordinal);
        var tamperedTrad = v.S.ToArray();
        tamperedTrad[^1] ^= 1;
        Assert.Contains("traditional component", Assert.Throws<PsignException>(() => CompositeMlDsa.Verify(alg, v.Pk, m, tamperedTrad)).Message, StringComparison.Ordinal);
        Assert.True(v.S.Length > mlLength);

        // The self-signed x5c certificate verifies through the X.509 / chain paths.
        var cert = CertificateInfo.Parse(v.X5c);
        Assert.Equal(alg, CompositeMlDsa.SpkiAlgorithm(cert.SubjectPublicKeyInfo));
        Assert.Equal(v.Pk, CompositeMlDsa.SpkiPublicKey(cert.SubjectPublicKeyInfo).PublicKey);
        Assert.True(MlDsaX509.CertificateDerIsMlDsaSigned(v.X5c));
        MlDsaX509.VerifySignedStructure(v.X5c, cert.SubjectPublicKeyInfo);
        Assert.True(TrustChain.CertIsMlDsaSigned(cert));
        TrustChain.VerifyCertSignature(cert, cert);
        Assert.True(SignatureVerifier.Verify(cert.SubjectPublicKeyInfo, cert.SignatureAlgorithm, cert.TbsCertificate, cert.Signature));
    }

    [Theory]
    [MemberData(nameof(AllAlgorithms))]
    public void Rfc10073VectorKeysRoundTrip(CompositeMlDsaAlgorithm alg)
    {
        var (m, _, tests) = Vectors.Value;
        var v = tests["id-" + CompositeMlDsa.Name(alg)];
        if (!CompositeMlDsa.IsSupported(alg))
        {
            Assert.Throws<PsignException>(() => CompositeMlDsaPrivateKey.FromPrivateKeyBytes(alg, v.Sk));
            Assert.Throws<PsignException>(() => CompositeMlDsaPrivateKey.FromPkcs8Der(v.SkPkcs8));
            return;
        }

        var key = CompositeMlDsaPrivateKey.FromPrivateKeyBytes(alg, v.Sk);
        Assert.Equal(v.Sk, key.PrivateKeyBytes());
        Assert.Equal(v.Pk, key.PublicKey);
        Assert.True(CompositeMlDsaPrivateKey.IsCompositePkcs8Der(v.SkPkcs8));
        var fromPkcs8 = CompositeMlDsaPrivateKey.FromPkcs8Der(v.SkPkcs8);
        Assert.Equal(v.SkPkcs8, fromPkcs8.ToPkcs8Der());
        Assert.Equal(alg, CompositeMlDsaPrivateKey.FromPemOrDer(Encoding.ASCII.GetBytes(fromPkcs8.ToPkcs8Pem()))!.Algorithm);
        Assert.True(key.MatchesCertificate(CertificateInfo.Parse(v.X5c)));

        var material = PrivateKeyMaterial.FromPkcs8Der(v.SkPkcs8);
        Assert.Equal(PrivateKeyAlgorithm.CompositeMlDsa, material.Algorithm);
        Assert.Equal(v.SkPkcs8, material.Pkcs8Der);

        var signature = key.Sign(m);
        CompositeMlDsa.Verify(alg, v.Pk, m, signature);
    }

    [Theory]
    [MemberData(nameof(FastSupportedAlgorithms))]
    public void GeneratedKeysSignAndVerify(CompositeMlDsaAlgorithm alg)
    {
        var key = CompositeMlDsaPrivateKey.Generate(alg);
        var message = "psign composite ML-DSA"u8.ToArray();
        var signature = key.Sign(message);
        CompositeMlDsa.Verify(alg, key.PublicKey, message, signature);
        CompositeMlDsa.Verify(alg, key.PublicKey, message, key.SignWithContext(message, "ctx"u8), "ctx"u8);

        var reloaded = CompositeMlDsaPrivateKey.FromPkcs8Der(key.ToPkcs8Der());
        Assert.Equal(key.PublicKey, reloaded.PublicKey);
        Assert.Equal(key.PrivateKeyBytes(), reloaded.PrivateKeyBytes());

        // ML-DSA and RSASSA-PKCS1-v1_5 are deterministic, so PKCS#1 v1.5 composites reproduce byte for byte.
        if (CompositeMlDsa.Traditional(alg).Kind == CompositeTraditionalKind.RsaPkcs1v15)
        {
            Assert.Equal(signature, reloaded.Sign(message));
        }

        var spki = key.SubjectPublicKeyInfoDer();
        CompositeMlDsa.VerifyWithSpki(spki, CompositeMlDsa.AlgorithmIdentifier(alg), message, signature);
        Assert.Throws<PsignException>(() => CompositeMlDsa.VerifyWithSpki(spki, MlDsaX509.AlgorithmIdentifier(CompositeMlDsa.MlDsaSet(alg)), message, signature));
    }

    [Fact]
    public void CompositeSignerEnforcesThePreHashDigest()
    {
        CompositeMlDsaMessageSigner.EnsureDigest(CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512, AuthenticodeHashKind.Sha512);
        CompositeMlDsaMessageSigner.EnsureDigest(CompositeMlDsaAlgorithm.MlDsa44EcdsaP256Sha256, AuthenticodeHashKind.Sha256);
        var e = Assert.Throws<PsignException>(() => CompositeMlDsaMessageSigner.EnsureDigest(CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512, AuthenticodeHashKind.Sha256));
        Assert.Equal(
            "MLDSA65-ECDSA-P256-SHA512 signatures require the SHA-512 file digest (RFC 10082 ties the CMS digestAlgorithm to the composite pre-hash); sign with --digest sha512 (signtool /fd sha512)",
            e.Message);
    }

    [Fact]
    public void MalformedKeysAreRejected()
    {
        var (_, _, tests) = Vectors.Value;
        const CompositeMlDsaAlgorithm alg = CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512;
        var v = tests["id-" + CompositeMlDsa.Name(alg)];

        // Wrong curve / truncated traditional key / truncated public key.
        Assert.Throws<PsignException>(() => CompositeMlDsaPrivateKey.FromPrivateKeyBytes(CompositeMlDsaAlgorithm.MlDsa65EcdsaP384Sha512, v.Sk));
        Assert.Throws<PsignException>(() => CompositeMlDsaPrivateKey.FromPrivateKeyBytes(alg, v.Sk[..40]));
        Assert.Throws<PsignException>(() => CompositeMlDsaPrivateKey.FromPrivateKeyBytes(alg, v.Sk[..32]));
        Assert.Throws<PsignException>(() => CompositePublicKey.Parse(alg, v.Pk[..^1]));
        var offCurve = v.Pk.ToArray();
        offCurve[^1] ^= 1;
        Assert.Contains("not on the curve", Assert.Throws<PsignException>(() => CompositePublicKey.Parse(alg, offCurve)).Message, StringComparison.Ordinal);
    }

    private static BigInteger[] ReadRsaPrivateKey(byte[] der)
    {
        var seq = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        var values = new BigInteger[9];
        for (int i = 0; i < values.Length; i++)
        {
            values[i] = seq.ReadInteger();
        }

        return values;
    }

    private static byte[] WriteRsaPrivateKey(BigInteger[] values)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (var value in values)
            {
                writer.WriteInteger(value);
            }
        }

        return writer.Encode();
    }

    /// <summary>
    /// RSA components are checked like the Rust loader: strict DER, a consistent key, and CRT values that match it
    /// (Rust recomputes them and requires the re-encoded key to equal its input). Errors match the Rust text.
    /// </summary>
    [Fact]
    public void InconsistentRsaPrivateKeysAreRejectedWithTheRustText()
    {
        var (_, _, tests) = Vectors.Value;
        const CompositeMlDsaAlgorithm alg = CompositeMlDsaAlgorithm.MlDsa44Rsa2048Pkcs15Sha256;
        var v = tests["id-" + CompositeMlDsa.Name(alg)];
        var seed = v.Sk[..32];
        var rsaDer = v.Sk[32..];
        string Reject(byte[] traditional) =>
            Assert.Throws<PsignException>(() => CompositeMlDsaPrivateKey.FromPrivateKeyBytes(alg, [.. seed, .. traditional])).Message;

        // version, n, e, d, p, q, dP, dQ, qInv
        var parts = ReadRsaPrivateKey(rsaDer);
        Assert.Equal(rsaDer, WriteRsaPrivateKey(parts));

        var badD = (BigInteger[])parts.Clone();
        badD[3] = badD[2];
        Assert.Equal("MLDSA44-RSA2048-PKCS15-SHA256 RSAPrivateKey is not a valid two-prime DER RSA private key", Reject(WriteRsaPrivateKey(badD)));

        var swappedCrt = (BigInteger[])parts.Clone();
        (swappedCrt[6], swappedCrt[7]) = (swappedCrt[7], swappedCrt[6]);
        Assert.Equal("MLDSA44-RSA2048-PKCS15-SHA256 RSAPrivateKey CRT parameters do not match the key", Reject(WriteRsaPrivateKey(swappedCrt)));

        var unreducedQInv = (BigInteger[])parts.Clone();
        unreducedQInv[8] += unreducedQInv[4];
        Assert.Equal("MLDSA44-RSA2048-PKCS15-SHA256 RSAPrivateKey CRT parameters do not match the key", Reject(WriteRsaPrivateKey(unreducedQInv)));

        // BER (a non-minimal length) is valid for the .NET importer but not DER.
        Assert.Equal(0x82, rsaDer[1]);
        byte[] ber = [0x30, 0x83, 0x00, .. rsaDer[2..]];
        Assert.Equal("MLDSA44-RSA2048-PKCS15-SHA256 RSAPrivateKey is not a valid two-prime DER RSA private key", Reject(ber));
    }

    /// <summary>An ECPrivateKey without the optional curve parameters re-exports in the canonical form, like Rust.</summary>
    [Fact]
    public void EcPrivateKeysWithoutParametersReExportCanonically()
    {
        var (_, _, tests) = Vectors.Value;
        const CompositeMlDsaAlgorithm alg = CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512;
        var v = tests["id-" + CompositeMlDsa.Name(alg)];
        var ec = new AsnReader(v.Sk[32..], AsnEncodingRules.DER).ReadSequence();
        Assert.True(ec.TryReadInt32(out int version) && version == 1);
        var scalar = ec.ReadOctetString();
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteOctetString(scalar);
        }

        var key = CompositeMlDsaPrivateKey.FromPrivateKeyBytes(alg, [.. v.Sk[..32], .. writer.Encode()]);
        Assert.Equal(v.Sk, key.PrivateKeyBytes());
        Assert.Equal(v.SkPkcs8, key.ToPkcs8Der());
    }

    /// <summary>EMSA-PSS-ENCODE (RFC 8017 §9.1.1) with SHA-256 and an explicit salt length, signed with raw RSA.</summary>
    private static byte[] RsaPssSha256Sign(RSAParameters key, byte[] message, int saltLength)
    {
        const int hLen = 32;
        var n = new BigInteger(key.Modulus, isUnsigned: true, isBigEndian: true);
        int emBits = (int)n.GetBitLength() - 1;
        int emLen = (emBits + 7) / 8;
        var mHash = SHA256.HashData(message);
        var salt = RandomNumberGenerator.GetBytes(saltLength);
        var h = SHA256.HashData([.. new byte[8], .. mHash, .. salt]);
        var db = new byte[emLen - hLen - 1];
        db[emLen - saltLength - hLen - 2] = 0x01;
        salt.CopyTo(db, db.Length - saltLength);
        var mask = new byte[db.Length];
        for (int counter = 0, offset = 0; offset < mask.Length; counter++, offset += hLen)
        {
            var block = SHA256.HashData([.. h, (byte)(counter >> 24), (byte)(counter >> 16), (byte)(counter >> 8), (byte)counter]);
            block.AsSpan(0, Math.Min(hLen, mask.Length - offset)).CopyTo(mask.AsSpan(offset));
        }

        for (int i = 0; i < db.Length; i++)
        {
            db[i] ^= mask[i];
        }

        db[0] &= (byte)(0xFF >> (8 * emLen - emBits));
        byte[] em = [.. db, .. h, 0xBC];
        var d = new BigInteger(key.D, isUnsigned: true, isBigEndian: true);
        var s = BigInteger.ModPow(new BigInteger(em, isUnsigned: true, isBigEndian: true), d, n).ToByteArray(isUnsigned: true, isBigEndian: true);
        var signature = new byte[key.Modulus!.Length];
        s.CopyTo(signature, signature.Length - s.Length);
        return signature;
    }

    /// <summary>
    /// RFC 10073 fixes the RSASSA-PSS salt length to the hash length: a composite signature whose PSS component uses
    /// another salt length is rejected even though its ML-DSA component is valid (Rust:
    /// <c>rsa_pss_component_requires_hash_length_salt</c>).
    /// </summary>
    [Fact]
    public void RsaPssComponentRequiresHashLengthSalt()
    {
        var (m, _, tests) = Vectors.Value;
        const CompositeMlDsaAlgorithm alg = CompositeMlDsaAlgorithm.MlDsa44Rsa2048PssSha256;
        var v = tests["id-" + CompositeMlDsa.Name(alg)];
        using var rsa = RSA.Create();
        rsa.ImportRSAPrivateKey(v.Sk.AsSpan(32), out _);
        var key = rsa.ExportParameters(true);
        var mlDsaSignature = v.S[..MlDsa.SignatureSize(CompositeMlDsa.MlDsaSet(alg))];
        var mPrime = CompositeMlDsa.MessageRepresentative(alg, m, []);
        byte[] WithSalt(int saltLength) => [.. mlDsaSignature, .. RsaPssSha256Sign(key, mPrime, saltLength)];

        CompositeMlDsa.Verify(alg, v.Pk, m, WithSalt(32));
        foreach (int saltLength in new[] { 0, 20, 64 })
        {
            Assert.Throws<PsignException>(() => CompositeMlDsa.Verify(alg, v.Pk, m, WithSalt(saltLength)));
        }
    }

    private static byte[] DerTlv(byte tag, byte[] body)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteEncodedValue([tag, .. DerLength(body.Length), .. body]);
        return writer.Encode();
    }

    private static byte[] DerLength(int length) => length switch
    {
        < 0x80 => [(byte)length],
        < 0x100 => [0x81, (byte)length],
        _ => [0x82, (byte)(length >> 8), (byte)length],
    };

    private static byte[] CompositeSignedCrl(byte[] algorithmTlv, CompositeMlDsaPrivateKey key)
    {
        byte[] tbs = DerTlv(0x30, [0x02, 0x01, 0x01, .. algorithmTlv, 0x30, 0x00, .. DerTlv(0x17, Encoding.ASCII.GetBytes("240101000000Z")), .. DerTlv(0x17, Encoding.ASCII.GetBytes("250101000000Z"))]);
        return DerTlv(0x30, [.. tbs, .. algorithmTlv, .. DerTlv(0x03, [0x00, .. key.Sign(tbs)])]);
    }

    /// <summary>
    /// Composite-signed CRLs and OCSP responses verify against a composite issuer and fail when tampered, for another
    /// issuer key, or with <c>AlgorithmIdentifier</c> parameters (Rust: <c>verifies_composite_ml_dsa_crl_and_ocsp_signatures</c>).
    /// </summary>
    [Fact]
    public void CompositeCrlAndOcspSignaturesVerify()
    {
        var (_, _, tests) = Vectors.Value;
        const CompositeMlDsaAlgorithm alg = CompositeMlDsaAlgorithm.MlDsa44EcdsaP256Sha256;
        var v = tests["id-" + CompositeMlDsa.Name(alg)];
        var issuer = CertificateInfo.Parse(v.X5c);
        var key = CompositeMlDsaPrivateKey.FromPrivateKeyBytes(alg, v.Sk);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(CompositeMlDsa.Oid(alg));
        }

        var algorithmTlv = writer.Encode();
        var crl = OnlineTrust.ParseCertificateListDer(CompositeSignedCrl(algorithmTlv, key));
        Assert.Equal(alg, crl.SignatureHash.Composite);
        OnlineTrust.VerifyCrlSignature(crl, issuer);

        var tbs = crl.TbsTlv.ToArray();
        tbs[^1] ^= 0x01;
        Assert.Throws<PsignException>(() => OnlineTrust.VerifyCrlSignature(crl with { TbsTlv = tbs }, issuer));
        var signature = crl.Signature.ToArray();
        signature[^3] ^= 0x01;
        Assert.Throws<PsignException>(() => OnlineTrust.VerifyCrlSignature(crl with { Signature = signature }, issuer));

        var other = CertificateInfo.Parse(tests["id-" + CompositeMlDsa.Name(CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512)].X5c);
        Assert.StartsWith("CRL signature verification failed", Assert.Throws<PsignException>(() => OnlineTrust.VerifyCrlSignature(crl, other)).Message, StringComparison.Ordinal);

        byte[] withNull = [algorithmTlv[0], (byte)(algorithmTlv[1] + 2), .. algorithmTlv[2..], 0x05, 0x00];
        Assert.Null(OnlineTrust.SignatureAlgorithmFromAlgorithmIdentifierTlv(withNull));
        Assert.Contains("unsupported CRL signature algorithm", Assert.Throws<PsignException>(() => OnlineTrust.ParseCertificateListDer(CompositeSignedCrl(withNull, key))).Message, StringComparison.Ordinal);

        // OCSP responses go through the same signature check over the DER ResponseData.
        byte[] responseData = [0x30, 0x03, 0x02, 0x01, 0x00];
        var ocspSignature = key.Sign(responseData);
        var algorithm = OnlineTrust.OnlineSignatureAlgorithm.CompositeMlDsa(alg);
        OnlineTrust.VerifyOnlineSignature(algorithm, responseData, ocspSignature, issuer, "OCSP");
        Assert.StartsWith("OCSP signature verification failed", Assert.Throws<PsignException>(() => OnlineTrust.VerifyOnlineSignature(algorithm, [0x30, 0x03, 0x02, 0x01, 0x01], ocspSignature, issuer, "OCSP")).Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// Verifier side of RFC 10082: a composite <c>SignerInfo</c> whose <c>digestAlgorithm</c> is not the composite
    /// pre-hash is rejected with the Rust text. Signing refuses that combination, so the test signs with SHA-512 and
    /// rewrites the <c>SignerInfo.digestAlgorithm</c> OID (the last SHA-512 OID, after the certificates) to SHA-256
    /// (Rust: <c>composite_verifier_rejects_a_signer_info_digest_other_than_the_prehash</c>).
    /// </summary>
    [Fact]
    public void CompositeVerifierRejectsASignerInfoDigestOtherThanThePreHash()
    {
        byte[] sha512Oid = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
        var algorithm = TestPkiKeyAlgorithm.FromComposite(CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512);
        var root = TestPki.GenerateRootCa(new RootCaSpec("CN=psign Composite CMS Root"), algorithm);
        var leaf = TestPki.IssueCodeSigningCert(root.AsIssuer(), new CodeSigningCertSpec("CN=psign Composite CMS Leaf"), algorithm);
        var content = new AsnWriter(AsnEncodingRules.DER);
        content.WriteOctetString(Encoding.ASCII.GetBytes("psign composite CMS content"));
        var signer = leaf.PrivateKey.CreateDigestSigner();
        var der = Pkcs7Builder.CreateSignedData("1.2.840.113549.1.7.1", content.Encode(), AuthenticodeHashKind.Sha512, leaf.Certificate, [root.Certificate], signer);
        CmsTrustHelpers.VerifyMlDsaSignature(CmsSignedData.Parse(der), 0);

        int last = der.AsSpan().LastIndexOf(sha512Oid);
        Assert.True(last > 0);
        der[last + sha512Oid.Length - 1] = 0x01;
        var e = Assert.Throws<PsignException>(() => CmsTrustHelpers.VerifyMlDsaSignature(CmsSignedData.Parse(der), 0));
        Assert.Equal("MLDSA65-ECDSA-P256-SHA512 SignerInfo digestAlgorithm must be SHA-512 (RFC 10082); got 2.16.840.1.101.3.4.2.1", e.Message);
    }
}
