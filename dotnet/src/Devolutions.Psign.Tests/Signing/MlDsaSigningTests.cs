using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Authenticode;
using Devolutions.Psign.Core.Cms;
using Devolutions.Psign.Core.Crypto;
using Devolutions.Psign.Core.Pe;
using Devolutions.Psign.Core.X509;
using Devolutions.Psign.Signing.Cms;
using Devolutions.Psign.Signing.Keys;
using Devolutions.Psign.Signing.Pki;
using Devolutions.Psign.Verification;
using Xunit;

namespace Devolutions.Psign.Tests.Signing;

/// <summary>
/// Pure ML-DSA signing unit tests: RFC 9881 PKCS#8 key forms (Rust <c>ml_dsa_key.rs</c>), the local key loader, ML-DSA
/// test PKI, PKCS#12, and RFC 9882 CMS signer infos.
/// </summary>
public class MlDsaSigningTests
{
    private const string Password = "MlDsaCodeSign123!";

    public static TheoryData<MlDsaParameterSet> AllSets => new()
    {
        MlDsaParameterSet.MlDsa44,
        MlDsaParameterSet.MlDsa65,
        MlDsaParameterSet.MlDsa87,
    };

    private static byte[] Seed(byte start = 0)
    {
        var seed = new byte[32];
        for (int i = 0; i < seed.Length; i++)
        {
            seed[i] = (byte)(start + i);
        }

        return seed;
    }

    private static string Pki(string set, string file) => Fixtures.Path($"ml-dsa-authenticode/pki/{set}-{file}");

    /// <summary>DER <c>PrivateKeyInfo</c> with raw <paramref name="privateKeyOctets"/> (RFC 9881 CHOICE contents).</summary>
    private static byte[] Pkcs8(string oid, byte[] privateKeyOctets, bool nullParameters = false, byte[]? publicKey = null)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteInteger(publicKey is null ? 0 : 1);
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(oid);
                if (nullParameters)
                {
                    w.WriteNull();
                }
            }

            w.WriteOctetString(privateKeyOctets);
            if (publicKey is not null)
            {
                w.WriteBitString(publicKey, 0, new Asn1Tag(TagClass.ContextSpecific, 1));
            }
        }

        return w.Encode();
    }

    private static byte[] SeedChoice(byte[] seed) => [0x80, 0x20, .. seed];

    private static byte[] ExpandedChoice(byte[] expanded)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.WriteOctetString(expanded);
        return w.Encode();
    }

    private static byte[] BothChoice(byte[] seed, byte[] expanded)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteOctetString(seed);
            w.WriteOctetString(expanded);
        }

        return w.Encode();
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void Pkcs8FormsRoundTrip(MlDsaParameterSet set)
    {
        var oid = MlDsa.GetOid(set);
        var key = MlDsaPrivateKey.FromSeed(set, Seed());
        var expanded = key.ExpandedKeyBytes();
        Assert.Equal(MlDsa.PrivateKeySize(set), expanded.Length);
        Assert.Equal(MlDsa.PublicKeySize(set), key.PublicKey.Length);

        // Canonical output: seed form, version 0, absent parameters.
        Assert.Equal(Pkcs8(oid, SeedChoice(Seed())), key.ToPkcs8Der());
        Assert.Equal(key.ToPkcs8Der(), MlDsaPrivateKey.FromPkcs8Pem(key.ToPkcs8Pem()).ToPkcs8Der());
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----\n", key.ToPkcs8Pem(), StringComparison.Ordinal);

        foreach (var octets in new[] { SeedChoice(Seed()), BothChoice(Seed(), expanded), Seed() })
        {
            var parsed = MlDsaPrivateKey.FromPkcs8Der(Pkcs8(oid, octets));
            Assert.Equal(set, parsed.ParameterSet);
            Assert.Equal(Seed(), parsed.Seed);
            Assert.Equal(key.PublicKey, parsed.PublicKey);
            Assert.Equal(key.ToPkcs8Der(), parsed.ToPkcs8Der());
        }

        // Without the seed psign keeps (and re-encodes) the expandedKey form.
        foreach (var octets in new[] { ExpandedChoice(expanded), expanded })
        {
            var parsed = MlDsaPrivateKey.FromPkcs8Der(Pkcs8(oid, octets));
            Assert.Null(parsed.Seed);
            Assert.Equal(key.PublicKey, parsed.PublicKey);
            Assert.Equal(expanded, parsed.ExpandedKeyBytes());
            Assert.Equal(Pkcs8(oid, ExpandedChoice(expanded)), parsed.ToPkcs8Der());
        }

        // Version 1 with a matching publicKey is accepted; the canonical re-encoding drops it.
        var withPublic = MlDsaPrivateKey.FromPkcs8Der(Pkcs8(oid, SeedChoice(Seed()), publicKey: key.PublicKey));
        Assert.Equal(key.ToPkcs8Der(), withPublic.ToPkcs8Der());

        var material = PrivateKeyMaterial.FromPkcs8Der(Pkcs8(oid, ExpandedChoice(expanded)));
        Assert.Equal(PrivateKeyAlgorithm.MlDsa, material.Algorithm);
        Assert.Equal(oid, material.AlgorithmOid);
        Assert.Equal(set, TestPkiKeyAlgorithm.Of(material).MlDsa);
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void SigningIsDeterministicPureMlDsa(MlDsaParameterSet set)
    {
        var key = MlDsaPrivateKey.FromSeed(set, Seed(7));
        var message = Encoding.ASCII.GetBytes("psign ML-DSA deterministic signing");
        var signature = key.Sign(message);
        Assert.Equal(MlDsa.SignatureSize(set), signature.Length);
        Assert.Equal(signature, key.Sign(message));
        Assert.Equal(signature, MlDsaPrivateKey.FromExpandedBytes(set, key.ExpandedKeyBytes()).Sign(message));
        MlDsaX509.Verify(set, key.PublicKey, message, signature);
        Assert.Throws<PsignException>(() => MlDsaX509.Verify(set, key.PublicKey, Encoding.ASCII.GetBytes("other"), signature));

        var signer = new MlDsaMessageSigner(key);
        Assert.Equal(MlDsa.GetOid(set), signer.SignatureAlgorithm.Oid);
        Assert.Null(signer.SignatureAlgorithm.Parameters);
        Assert.Equal(signature, signer.SignMessage(message));
        Assert.Equal(
            $"{MlDsa.GetName(set)} keys sign the full message (pure ML-DSA); they cannot sign a precomputed digest",
            Assert.Throws<PsignException>(() => signer.SignDigest(new byte[32], AuthenticodeHashKind.Sha256)).Message);
    }

    [Fact]
    public void MalformedKeysAreRejectedWithRustText()
    {
        const MlDsaParameterSet set = MlDsaParameterSet.MlDsa65;
        var oid = MlDsa.GetOid(set);
        var key = MlDsaPrivateKey.FromSeed(set, Seed());
        var expanded = key.ExpandedKeyBytes();

        Assert.Equal("ML-DSA-65 private key seed must be 32 bytes", Assert.Throws<PsignException>(() => MlDsaPrivateKey.FromSeed(set, new byte[31])).Message);
        Assert.Equal(
            "ML-DSA-65 expanded private key must be 4032 bytes (got 4031)",
            Assert.Throws<PsignException>(() => MlDsaPrivateKey.FromExpandedBytes(set, expanded.AsSpan(1))).Message);

        // Corrupting tr (bytes 64..127) keeps the encoding valid but breaks the sign / verify consistency probe.
        var corrupted = (byte[])expanded.Clone();
        corrupted[70] ^= 0x01;
        Assert.Equal(
            "ML-DSA expanded private key is internally inconsistent",
            Assert.Throws<PsignException>(() => MlDsaPrivateKey.FromExpandedBytes(set, corrupted)).Message);

        Assert.Equal(
            "ML-DSA-65 PKCS#8 AlgorithmIdentifier parameters must be absent",
            Assert.Throws<PsignException>(() => MlDsaPrivateKey.FromPkcs8Der(Pkcs8(oid, SeedChoice(Seed()), nullParameters: true))).Message);
        var otherPublic = MlDsaPrivateKey.FromSeed(set, Seed(1)).PublicKey;
        Assert.Equal(
            "ML-DSA-65 PKCS#8 publicKey does not match the private key",
            Assert.Throws<PsignException>(() => MlDsaPrivateKey.FromPkcs8Der(Pkcs8(oid, SeedChoice(Seed()), publicKey: otherPublic))).Message);
        Assert.Equal(
            "ML-DSA-65 private key expandedKey does not match its seed",
            Assert.Throws<PsignException>(() => MlDsaPrivateKey.FromPkcs8Der(Pkcs8(oid, BothChoice(Seed(1), expanded)))).Message);
        Assert.Equal(
            "unsupported ML-DSA-65 private key encoding (5 bytes)",
            Assert.Throws<PsignException>(() => MlDsaPrivateKey.FromPkcs8Der(Pkcs8(oid, [1, 2, 3, 4, 5]))).Message);

        using var rsa = RSA.Create(2048);
        var rsaPkcs8 = rsa.ExportPkcs8PrivateKey();
        Assert.False(MlDsaPrivateKey.IsMlDsaPkcs8Der(rsaPkcs8));
        Assert.Null(MlDsaPrivateKey.FromPemOrDer(rsaPkcs8));
        Assert.Null(MlDsaPrivateKey.FromPemOrDer(Encoding.ASCII.GetBytes(rsa.ExportPkcs8PrivateKeyPem())));
        Assert.Equal(
            "PKCS#8 private key algorithm 1.2.840.113549.1.1.1 is not ML-DSA",
            Assert.Throws<PsignException>(() => MlDsaPrivateKey.FromPkcs8Der(rsaPkcs8)).Message);
    }

    [Fact]
    public void X509HelpersFollowRfc9881()
    {
        var key = MlDsaPrivateKey.FromSeed(MlDsaParameterSet.MlDsa44, Seed());
        var spki = key.SubjectPublicKeyInfoDer();
        Assert.Equal(MlDsaParameterSet.MlDsa44, MlDsaX509.SpkiParameterSet(spki));
        var (set, publicKey) = MlDsaX509.SpkiPublicKey(spki);
        Assert.Equal(MlDsaParameterSet.MlDsa44, set);
        Assert.Equal(key.PublicKey, publicKey);

        Assert.Equal(MlDsaParameterSet.MlDsa65, MlDsaX509.FromName("ML-DSA-65"));
        Assert.Equal(MlDsaParameterSet.MlDsa65, MlDsaX509.FromName("ML-DSA:65"));
        Assert.Equal(MlDsaParameterSet.MlDsa87, MlDsaX509.FromName("mldsa87"));
        Assert.Equal(MlDsaParameterSet.MlDsa44, MlDsaX509.FromName("44"));
        Assert.Null(MlDsaX509.FromName("ml-dsa-99"));

        Assert.Equal(TestPkiKeyAlgorithm.Rsa, TestPkiKeyAlgorithm.Parse("RSA"));
        Assert.Equal("ml-dsa-65", TestPkiKeyAlgorithm.Parse("ml-dsa-65").Name);
        Assert.Equal(
            "unsupported key algorithm 'ed25519'; supported values are rsa, ml-dsa-44, ml-dsa-65, ml-dsa-87, "
            + "mldsa44-rsa2048-pss-sha256, mldsa44-rsa2048-pkcs15-sha256, mldsa44-ecdsa-p256-sha256, "
            + "mldsa65-rsa3072-pss-sha512, mldsa65-rsa3072-pkcs15-sha512, mldsa65-rsa4096-pss-sha512, "
            + "mldsa65-rsa4096-pkcs15-sha512, mldsa65-ecdsa-p256-sha512, mldsa65-ecdsa-p384-sha512, "
            + "mldsa87-ecdsa-p384-sha512, mldsa87-rsa3072-pss-sha512, mldsa87-rsa4096-pss-sha512, mldsa87-ecdsa-p521-sha512",
            Assert.Throws<PsignException>(() => TestPkiKeyAlgorithm.Parse(" ed25519 ")).Message);
    }

    [Fact]
    public void LocalSigningKeyMirrorsRustLoaderErrors()
    {
        var leaf65 = CertificateInfo.Parse(File.ReadAllBytes(Pki("ml-dsa-65", "code-signing.crt")));
        var key65 = File.ReadAllBytes(Pki("ml-dsa-65", "code-signing.key"));
        var key44 = File.ReadAllBytes(Pki("ml-dsa-44", "code-signing.key"));

        var local = LocalSigningKey.FromPemOrDer(key65, leaf65);
        Assert.True(local.IsMlDsa);
        Assert.IsType<MlDsaMessageSigner>(local.CreateSigner());
        Assert.Equal(
            "VSIX XML digital signature signing requires an RSA key; ML-DSA-65 keys are supported for Authenticode, catalog, NuGet, MSIX, and CMS signatures",
            Assert.Throws<PsignException>(() => local.RequireRsa("VSIX XML digital signature")).Message);

        var mismatch = Assert.Throws<PsignException>(() => LocalSigningKey.FromPemOrDer(key44, leaf65));
        Assert.Equal("ML-DSA-44 private key does not match certificate public key", mismatch.FullMessage);

        using var rsa = RSA.Create(2048);
        var rsaPem = Encoding.ASCII.GetBytes(rsa.ExportPkcs8PrivateKeyPem());
        Assert.Equal(
            "signer certificate has an ML-DSA public key but the private key is not ML-DSA",
            Assert.Throws<PsignException>(() => LocalSigningKey.FromPemOrDer(rsaPem, leaf65)).FullMessage);

        var malformed = Pkcs8(MlDsa.Oid65, [1, 2, 3]);
        Assert.Equal(
            "parse ML-DSA private key: unsupported ML-DSA-65 private key encoding (3 bytes)",
            Assert.Throws<PsignException>(() => LocalSigningKey.FromPemOrDer(malformed, leaf65)).FullMessage);
    }

    [Fact]
    public void TestPkiGeneratesMlDsaRootsLeavesAndPfx()
    {
        var root = TestPki.GenerateRootCa(new RootCaSpec("CN=psign ML-DSA Test Root"), TestPkiKeyAlgorithm.FromMlDsa(MlDsaParameterSet.MlDsa65));
        Assert.Equal(PrivateKeyAlgorithm.MlDsa, root.PrivateKey.Algorithm);
        Assert.Equal(MlDsa.Oid65, root.Certificate.SignatureAlgorithm.Oid);
        Assert.Null(root.Certificate.SignatureAlgorithm.Parameters);
        Assert.Equal(MlDsaParameterSet.MlDsa65, MlDsaX509.SpkiParameterSet(root.Certificate.SubjectPublicKeyInfo));

        var leaf = TestPki.IssueCodeSigningCert(root.AsIssuer(), new CodeSigningCertSpec("CN=psign ML-DSA Leaf"), TestPkiKeyAlgorithm.FromMlDsa(MlDsaParameterSet.MlDsa44));
        Assert.Equal(MlDsa.Oid65, leaf.Certificate.SignatureAlgorithm.Oid);
        Assert.Equal(MlDsaParameterSet.MlDsa44, MlDsaX509.SpkiParameterSet(leaf.Certificate.SubjectPublicKeyInfo));
        Assert.True(CmsTrustHelpers.HasCodeSigningEku(leaf.Certificate));
        TrustChain.VerifyCertChainAt(leaf.Certificate, [root.Certificate], DateTimeOffset.UtcNow);
        Assert.True(leaf.PrivateKey.MatchesCertificate(leaf.Certificate));

        // PFX round trip (PBES2 / AES-256-CBC key bag) and the ML-DSA-capable CA loaders.
        var pfx = TestPki.EncodePfxDer(leaf, Password);
        var identity = Pkcs12Identity.Parse(pfx, Password);
        Assert.Equal(leaf.CertificateDer, identity.SignerCertificateDer);
        Assert.Equal(leaf.PrivateKey.Pkcs8Der, identity.PrivateKey.Pkcs8Der);

        var rootPfx = TestPki.EncodePfxDer(root, Password);
        var issuer = TestPki.LoadTestCaIssuerFromPfx(rootPfx, Password);
        Assert.Equal(MlDsaParameterSet.MlDsa65, issuer.KeyAlgorithm.MlDsa);
        var fromPem = TestPki.LoadTestCaIssuerFromCertAndKey(root.CertificateDer, Encoding.ASCII.GetBytes(root.PrivateKeyPem));
        Assert.Equal(root.CertificateDer, fromPem.CertificateDer);
        Assert.Equal(
            "CA private key is ml-dsa-65, not RSA; load it with load_test_ca_issuer_from_pfx / load_test_ca_issuer_from_cert_and_key",
            Assert.Throws<PsignException>(() => TestPki.LoadCaIssuerFromPfx(rootPfx, Password)).Message);

        Assert.Equal(
            "issue-tls-server-cert requires an RSA issuing CA (got ml-dsa-65)",
            Assert.Throws<PsignException>(() => TestPki.IssueTlsServerCert(issuer, new TlsServerCertSpec(null, ["localhost"], []))).Message);
    }

    [Fact]
    public void RsaCaIssuesMlDsaLeaf()
    {
        var root = TestPki.GenerateRootCa(new RootCaSpec("CN=psign RSA Root"));
        Assert.True(TestPkiKeyAlgorithm.Of(root.PrivateKey).IsRsa);
        var leaf = TestPki.IssueCodeSigningCert(root.AsIssuer(), new CodeSigningCertSpec("CN=psign ML-DSA-87 Leaf"), TestPkiKeyAlgorithm.FromMlDsa(MlDsaParameterSet.MlDsa87));
        Assert.Equal("1.2.840.113549.1.1.11", leaf.Certificate.SignatureAlgorithm.Oid);
        Assert.Equal(MlDsaParameterSet.MlDsa87, MlDsaX509.SpkiParameterSet(leaf.Certificate.SubjectPublicKeyInfo));
        TrustChain.VerifyCertChainAt(leaf.Certificate, [root.Certificate], DateTimeOffset.UtcNow);
    }

    /// <summary>
    /// The library CMS producer rebuilds the committed (Rust-signed) PE fixture's PKCS#7 byte for byte from its
    /// <c>SpcIndirectDataContent</c> and the committed PKCS#8 key.
    /// </summary>
    [Theory]
    [InlineData("ml-dsa-44", AuthenticodeHashKind.Sha256)]
    [InlineData("ml-dsa-65", AuthenticodeHashKind.Sha384)]
    [InlineData("ml-dsa-87", AuthenticodeHashKind.Sha512)]
    public void AuthenticodePkcs7MatchesCommittedFixture(string set, AuthenticodeHashKind kind)
    {
        var image = Fixtures.Bytes($"ml-dsa-authenticode/signed/{set}/tiny32-pe-alias.exe");
        // The WIN_CERTIFICATE entry is 8-byte aligned; compare the DER ContentInfo only.
        var embedded = PeAuthenticode.NthPkcs7(image, 0);
        AsnDecoder.ReadEncodedValue(embedded, AsnEncodingRules.BER, out _, out _, out var derLength);
        Assert.All(embedded[derLength..], b => Assert.Equal(0, b));
        var expected = embedded[..derLength];
        var leaf = CertificateInfo.Parse(File.ReadAllBytes(Pki(set, "code-signing.crt")));
        var root = CertificateInfo.Parse(File.ReadAllBytes(Pki(set, "root-ca.crt")));
        var key = LocalSigningKey.FromPemOrDer(File.ReadAllBytes(Pki(set, "code-signing.key")), leaf);
        var indirect = PeAuthenticode.SpcIndirectDataAt(image, 0);

        var signer = key.CreateSigner();
        var pkcs7 = Pkcs7Builder.CreateAuthenticode(indirect, kind, leaf, [root], signer);
        Assert.Equal(expected, pkcs7);

        // Split flow: sign the DER signed attributes externally, then assemble.
        var attrs = Pkcs7Builder.AuthenticodeSignedAttributesDer(indirect, kind);
        var signature = key.MlDsaKey!.Sign(attrs);
        Assert.Equal(expected, Pkcs7Builder.CreateAuthenticodeWithSignature(indirect, kind, leaf, [root], signature, key.MlDsaKey.SignatureAlgorithm));

        var sd = CmsSignedData.Parse(pkcs7);
        var si = sd.SignerInfos[0];
        Assert.Equal(1, si.Version);
        Assert.Null(si.SignatureAlgorithm.Parameters);
        Assert.Equal(signature, si.Signature);
        CmsTrustHelpers.VerifyAuthenticodeIndirectDigestAndSignature(sd, 0, PeAuthenticode.Digest(image, kind));
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void GenericCmsSignedDataUsesMlDsaSignerInfo(MlDsaParameterSet set)
    {
        var root = TestPki.GenerateRootCa(new RootCaSpec("CN=psign CMS Root"), TestPkiKeyAlgorithm.FromMlDsa(set));
        var leaf = TestPki.IssueCodeSigningCert(root.AsIssuer(), new CodeSigningCertSpec("CN=psign CMS Leaf"), TestPkiKeyAlgorithm.FromMlDsa(set));
        var content = new AsnWriter(AsnEncodingRules.DER);
        content.WriteOctetString(Encoding.ASCII.GetBytes("psign ML-DSA CMS content"));
        var econtent = content.Encode();

        var signer = Assert.IsType<MlDsaMessageSigner>(leaf.PrivateKey.CreateDigestSigner());
        var der = Pkcs7Builder.CreateSignedData("1.2.840.113549.1.7.1", econtent, AuthenticodeHashKind.Sha512, leaf.Certificate, [root.Certificate], signer);
        var sd = CmsSignedData.Parse(der);
        var si = sd.SignerInfos[0];
        Assert.Equal(MlDsa.GetOid(set), si.SignatureAlgorithm.Oid);
        Assert.Null(si.SignatureAlgorithm.Parameters);
        Assert.Equal(MlDsa.SignatureSize(set), si.Signature.Length);
        Assert.Equal("2.16.840.1.101.3.4.2.3", si.DigestAlgorithm.Oid);
        Assert.Equal((CmsSignerKeyKind.MlDsa, (MlDsaParameterSet?)set), CmsTrustHelpers.SignerKeyKind(sd, 0));
        CmsTrustHelpers.VerifyMlDsaSignature(sd, 0);
        Assert.True(CmsTrustHelpers.Pkcs7DerHasMlDsaSigner(der));
    }
    /// <summary>
    /// A pre-RFC 9881 bare 32-byte seed is recognised before the RFC 9881 CHOICE tags, since a random seed may begin with
    /// 0x04, 0x30 or 0x80 (Rust <c>MlDsaPrivateKey::from_private_key_octets</c>).
    /// </summary>
    [Theory]
    [MemberData(nameof(AllSets))]
    public void BareSeedStartingWithChoiceTagLoadsAsSeed(MlDsaParameterSet set)
    {
        foreach (byte first in new byte[] { 0x04, 0x30, 0x80 })
        {
            var seed = Seed(first);
            var expected = MlDsaPrivateKey.FromSeed(set, seed);
            var parsed = MlDsaPrivateKey.FromPkcs8Der(Pkcs8(MlDsa.GetOid(set), seed));
            Assert.Equal(seed, parsed.Seed);
            Assert.Equal(expected.PublicKey, parsed.PublicKey);
            Assert.Equal(expected.ExpandedKeyBytes(), parsed.ExpandedKeyBytes());
            Assert.Equal(expected.ToPkcs8Der(), parsed.ToPkcs8Der());
        }
    }

    /// <summary>Trailing data inside or after a signed structure is rejected (Rust <c>ml_dsa::split_signed_structure</c>).</summary>
    [Fact]
    public void SplitSignedStructureRejectsTrailingData()
    {
        // SEQUENCE { tbs SEQUENCE {}, AlgorithmIdentifier { id-ml-dsa-44 }, BIT STRING aa bb }
        byte[] alg = [0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
        byte[] Signed(byte[] extra)
        {
            byte[] body = [0x30, 0x00, .. alg, 0x03, 0x03, 0x00, 0xaa, 0xbb, .. extra];
            return [0x30, (byte)body.Length, .. body];
        }

        var good = Signed([]);
        Assert.Equal(new byte[] { 0x30, 0x14 }, good[..2]);
        var parts = MlDsaX509.SplitSignedStructure(good);
        Assert.Equal(new byte[] { 0x30, 0x00 }, parts.Tbs);
        Assert.Equal(MlDsa.Oid44, parts.SignatureAlgorithm.Oid);
        Assert.Equal(new byte[] { 0xaa, 0xbb }, parts.Signature);

        Assert.Equal(
            "signed structure has trailing data",
            Assert.Throws<PsignException>(() => MlDsaX509.SplitSignedStructure(Signed([0x05, 0x00]))).Message);
        Assert.Equal(
            "signed structure has trailing data",
            Assert.Throws<PsignException>(() => MlDsaX509.SplitSignedStructure([.. good, 0x00])).Message);
    }

    /// <summary>A SubjectPublicKeyInfo with trailing data is not treated as an ML-DSA key.</summary>
    [Fact]
    public void SpkiWithTrailingDataIsRejected()
    {
        var key = MlDsaPrivateKey.FromSeed(MlDsaParameterSet.MlDsa44, Seed());
        var spki = MlDsaX509.SubjectPublicKeyInfoDer(MlDsaParameterSet.MlDsa44, key.PublicKey);
        Assert.Equal(MlDsaParameterSet.MlDsa44, MlDsaX509.SpkiParameterSet(spki));
        Assert.Null(MlDsaX509.SpkiParameterSet([.. spki, 0x00]));
        Assert.Throws<PsignException>(() => MlDsaX509.SpkiPublicKey([.. spki, 0x00]));
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void ExpandedKeyRejectsCorruptedT0(MlDsaParameterSet set)
    {
        var key = MlDsaPrivateKey.FromSeed(set, Seed());
        var badT0 = key.ExpandedKeyBytes();
        badT0[^5] ^= 0x01;
        Assert.Throws<System.Security.Cryptography.CryptographicException>(() => MlDsa.PublicKeyFromExpandedKey(set, badT0));
        var ex = Assert.Throws<PsignException>(() => MlDsaPrivateKey.FromExpandedBytes(set, badT0));
        Assert.Equal("ML-DSA expanded private key is internally inconsistent", ex.Message);
    }

    [Fact]
    public void Pkcs8RejectsPublicKeyInVersion0AndMalformedTags()
    {
        var key = MlDsaPrivateKey.FromSeed(MlDsaParameterSet.MlDsa44, Seed());
        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteInteger(0); // v1 does not allow publicKey [1] per RFC 5958
            w.WriteEncodedValue(MlDsaX509.AlgorithmIdentifier(MlDsaParameterSet.MlDsa44).Encode());
            w.WriteOctetString(key.Seed!);
            w.WriteBitString(key.PublicKey, 0, new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 1));
        }

        Assert.Throws<PsignException>(() => MlDsaPrivateKey.FromPkcs8Der(w.Encode()));
    }

    [Fact]
    public void MlDsaX509ValidatesNullsEnumsAndNonDerLengths()
    {
        Assert.Null(MlDsaX509.FromOid(null));
        Assert.False(MlDsaX509.IsMlDsaOid(null));
        Assert.Null(MlDsaX509.FromName(null));
        Assert.Throws<ArgumentOutOfRangeException>(() => MlDsaX509.SecurityCategory((MlDsaParameterSet)99));

        // Non-minimal long-form length (0x81 0x14 instead of 0x14) must be rejected by strict DER parser.
        byte[] alg = [0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
        byte[] body = [0x30, 0x00, .. alg, 0x03, 0x03, 0x00, 0xaa, 0xbb];
        byte[] nonDer = [0x30, 0x81, (byte)body.Length, .. body];
        Assert.Throws<PsignException>(() => MlDsaX509.SplitSignedStructure(nonDer));
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void TerminalRootExtractionSupportsMlDsaPkcs7(MlDsaParameterSet set)
    {
        var keyAlg = TestPkiKeyAlgorithm.FromMlDsa(set);
        var root = TestPki.GenerateRootCa(new RootCaSpec("CN=ML-DSA Root"), keyAlg);
        var leaf = TestPki.IssueCodeSigningCert(root.AsIssuer(), new CodeSigningCertSpec("CN=ML-DSA Leaf"), keyAlg);
        var content = new AsnWriter(AsnEncodingRules.DER);
        content.WriteOctetString("hello"u8.ToArray());
        var signer = Assert.IsType<MlDsaMessageSigner>(leaf.PrivateKey.CreateDigestSigner());
        var pkcs7 = Pkcs7Builder.CreateSignedData(
            "1.2.840.113549.1.7.1",
            content.Encode(),
            AuthenticodeHashKind.Sha512,
            leaf.Certificate,
            [root.Certificate],
            signer);

        var terminalRoot = TrustVerifyPe.Pkcs7SignedDataDerTerminalRoot(pkcs7);
        Assert.Equal(root.Certificate.RawData, terminalRoot.RawData);
    }

    [Fact]
    public void SignWithExpandedKeyRejectsCorruptedT0AndSameDnCaRotationResolvesMlDsaRoot()
    {
        var key = MlDsaPrivateKey.FromSeed(MlDsaParameterSet.MlDsa65, Seed());
        var badExpanded = key.ExpandedKeyBytes();
        badExpanded[^5] ^= 0x01;
        Assert.Throws<System.Security.Cryptography.CryptographicException>(
            () => MlDsa.SignWithExpandedKey(MlDsaParameterSet.MlDsa65, badExpanded, "msg"u8, default, deterministic: true));

        // Same-DN RSA + ML-DSA root CA rotation: RSA root comes first in pool, ML-DSA leaf must still resolve ML-DSA root.
        var rsaRoot = TestPki.GenerateRootCa(new RootCaSpec("CN=Shared Rotation CA"), TestPkiKeyAlgorithm.Rsa);
        var mlDsa65 = TestPkiKeyAlgorithm.FromMlDsa(MlDsaParameterSet.MlDsa65);
        var mlDsaRoot = TestPki.GenerateRootCa(new RootCaSpec("CN=Shared Rotation CA"), mlDsa65);
        var leaf = TestPki.IssueCodeSigningCert(mlDsaRoot.AsIssuer(), new CodeSigningCertSpec("CN=Rotation Leaf"), mlDsa65);

        var anchors = AnchorStore.Empty();
        anchors.MergeCertThumbprints([rsaRoot.Certificate, mlDsaRoot.Certificate]);
        var chain = TrustChain.IssuerChainExcludingLeaf(leaf.Certificate, [rsaRoot.Certificate, mlDsaRoot.Certificate], anchors);
        Assert.Single(chain);
        Assert.Equal(mlDsaRoot.Certificate.RawData, chain[0].RawData);
        TrustChain.VerifyCertChainAt(leaf.Certificate, chain, DateTimeOffset.UtcNow);
    }
}
