using System.Text;
using System.Text.Json;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Cms;
using Devolutions.Psign.Core.Crypto;
using Devolutions.Psign.Core.X509;
using Devolutions.Psign.Signing.Cms;
using Devolutions.Psign.Signing.Keys;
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
}
