using System.Security.Cryptography;
using System.Text.Json;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Cms;
using Devolutions.Psign.Core.Crypto;
using Devolutions.Psign.Core.Pe;
using Devolutions.Psign.Core.X509;
using Devolutions.Psign.Signing.Keys;
using Devolutions.Psign.Tests.Cli;
using Devolutions.Psign.Verification;
using Xunit;

namespace Devolutions.Psign.Tests.Signing;

/// <summary>
/// Committed pure ML-DSA Authenticode fixtures (<c>tests/fixtures/ml-dsa-authenticode</c>): the test-only
/// ML-DSA-44/65/87 code-signing PKI, psign-signed vectors for every CMS-based format, and native Windows SDK
/// <c>signtool.exe</c> ML-DSA signatures. Port of Rust <c>tests/ml_dsa_fixtures.rs</c> against the managed stack; needs
/// no Rust tool.
/// </summary>
public class MlDsaFixtureTests
{
    private static readonly (string Name, MlDsaParameterSet Set)[] Sets =
    [
        ("ml-dsa-44", MlDsaParameterSet.MlDsa44),
        ("ml-dsa-65", MlDsaParameterSet.MlDsa65),
        ("ml-dsa-87", MlDsaParameterSet.MlDsa87),
    ];

    private static readonly Lazy<JsonDocument> Manifest = new(() =>
        JsonDocument.Parse(File.ReadAllBytes(Fixtures.Path("ml-dsa-authenticode/ml-dsa-fixtures.json"))));

    private static List<JsonElement> Entries() => [.. Manifest.Value.RootElement.GetProperty("entries").EnumerateArray()];

    private static string Password => Manifest.Value.RootElement.GetProperty("pfx_password").GetString()!;

    private static string Str(JsonElement entry, string name) => entry.GetProperty(name).GetString()!;

    private static bool IsSigned(JsonElement entry) => Str(entry, "kind") == "signed";

    private static string RepoPath(string relative) =>
        Path.Combine(Fixtures.RepoRoot, relative.Replace('/', Path.DirectorySeparatorChar));

    private static string Pki(string set, string file) => Fixtures.Path($"ml-dsa-authenticode/pki/{set}-{file}");

    private static MlDsaParameterSet SetOf(JsonElement entry) =>
        Sets.Single(s => s.Name == Str(entry, "parameter_set")).Set;

    /// <summary>Verify a committed signed fixture against <paramref name="trustedCa"/> with the managed CLI.</summary>
    private static CliResult Verify(string format, string path, string trustedCa) => format switch
    {
        "msix" => CliHarness.RunManaged("portable", "trust-verify-msix", path, "--trusted-ca", trustedCa),
        "catalog" => CliHarness.RunManaged("portable", "trust-verify-catalog", path, "--trusted-ca", trustedCa),
        _ => CliHarness.RunManaged("--mode", "portable", "verify", path, "--trusted-ca", trustedCa),
    };

    [Fact]
    public void ManifestEntriesMatchCommittedBytes()
    {
        var entries = Entries();
        Assert.Equal(84, entries.Count);
        foreach (var entry in entries)
        {
            var rel = Str(entry, "path");
            var bytes = File.ReadAllBytes(RepoPath(rel));
            Assert.True(bytes.Length == entry.GetProperty("size_bytes").GetInt64(), $"size mismatch for {rel}");
            Assert.True(Convert.ToHexStringLower(SHA256.HashData(bytes)) == Str(entry, "sha256"), $"sha256 mismatch for {rel}");
        }

        foreach (var (set, _) in Sets)
        {
            foreach (var format in new[] { "pe", "cab", "msi", "powershell", "vbscript", "jscript", "wsf", "wim", "esd", "zip", "nuget", "msix", "catalog" })
            {
                Assert.True(
                    entries.Any(e => IsSigned(e) && Str(e, "signer") == "psign" && Str(e, "parameter_set") == set && Str(e, "format") == format),
                    $"missing psign-signed {format} fixture for {set}");
            }
        }
    }

    [Fact]
    public void CommittedPkiIsAValidMlDsaCodeSigningChain()
    {
        foreach (var (set, parameterSet) in Sets)
        {
            var rootDer = File.ReadAllBytes(Pki(set, "root-ca.crt"));
            var leafDer = File.ReadAllBytes(Pki(set, "code-signing.crt"));
            var root = CertificateInfo.Parse(rootDer);
            var leaf = CertificateInfo.Parse(leafDer);
            Assert.Equal(parameterSet, MlDsaX509.SpkiParameterSet(root.SubjectPublicKeyInfo));
            Assert.Equal(parameterSet, MlDsaX509.SpkiParameterSet(leaf.SubjectPublicKeyInfo));
            foreach (var cert in new[] { root, leaf })
            {
                Assert.Equal(parameterSet, MlDsaX509.FromOid(cert.SignatureAlgorithm.Oid));
                Assert.Null(cert.SignatureAlgorithm.Parameters);
                Assert.True(TrustChain.CertIsMlDsaSigned(cert));
            }

            Assert.True(CmsTrustHelpers.HasCodeSigningEku(leaf), $"{set} leaf must carry the Code Signing EKU");
            TrustChain.VerifyCertChainAt(leaf, [root], DateTimeOffset.UtcNow);

            // PFX: signer certificate, matching ML-DSA private key, and the bundled root.
            var pfx = File.ReadAllBytes(Pki(set, "code-signing.pfx"));
            var identity = Pkcs12Identity.Parse(pfx, Password);
            Assert.Equal(leafDer, identity.SignerCertificateDer);
            Assert.Single(identity.ChainCertificatesDer);
            Assert.Equal(rootDer, identity.ChainCertificatesDer[0]);
            Assert.Equal(PrivateKeyAlgorithm.MlDsa, identity.PrivateKey.Algorithm);
            var pfxKey = MlDsaPrivateKey.FromPemOrDer(System.Text.Encoding.ASCII.GetBytes(identity.PrivateKeyPem));
            Assert.NotNull(pfxKey);
            Assert.Equal(parameterSet, pfxKey.ParameterSet);
            Assert.True(pfxKey.MatchesCertificate(leaf));
            Assert.ThrowsAny<Exception>(() => Pkcs12Identity.Parse(pfx, "wrong password"));

            // Root PFX holds the CA key and loads as an ML-DSA test CA issuer.
            var rootPfx = File.ReadAllBytes(Pki(set, "root-ca.pfx"));
            var rootIdentity = Pkcs12Identity.Parse(rootPfx, Password);
            Assert.Equal(rootDer, rootIdentity.SignerCertificateDer);
            Assert.True(rootIdentity.PrivateKey.MlDsaKey!.MatchesCertificate(root));

            // PKCS#8 key file (seed form) matches the same certificate.
            var key = MlDsaPrivateKey.FromPemOrDer(File.ReadAllBytes(Pki(set, "code-signing.key")));
            Assert.NotNull(key);
            Assert.True(key.MatchesCertificate(leaf));
            Assert.NotNull(key.Seed);
            Assert.Equal(pfxKey.PublicKey, key.PublicKey);

            // The generic local key loader accepts it for the leaf and rejects it for another set's leaf.
            Assert.True(LocalSigningKey.FromPemOrDer(File.ReadAllBytes(Pki(set, "code-signing.key")), leaf).IsMlDsa);
            var other = Sets.First(s => s.Name != set).Name;
            var otherLeaf = CertificateInfo.Parse(File.ReadAllBytes(Pki(other, "code-signing.crt")));
            Assert.Throws<PsignException>(() => LocalSigningKey.FromPemOrDer(File.ReadAllBytes(Pki(set, "code-signing.key")), otherLeaf));
        }
    }

    [Fact]
    public void CommittedSignedFixturesVerifyWithTheirRootOnly()
    {
        int checkedCount = 0;
        foreach (var entry in Entries().Where(IsSigned))
        {
            var rel = Str(entry, "path");
            var set = Str(entry, "parameter_set");
            var format = Str(entry, "format");
            var path = RepoPath(rel);
            var ok = Verify(format, path, Pki(set, "root-ca.crt"));
            Assert.True(ok.ExitCode == 0, $"{rel} should verify with its own root: {ok.Stderr}\n{ok.Stdout}");
            var other = Sets.First(s => s.Name != set).Name;
            var bad = Verify(format, path, Pki(other, "root-ca.crt"));
            Assert.True(bad.ExitCode != 0, $"{rel} must not verify with the {other} root\n{bad.Stdout}");
            checkedCount++;
        }

        Assert.Equal(66, checkedCount);
    }

    [Fact]
    public void CommittedPeAndCatalogSignersUseMlDsaAndManifestDigest()
    {
        foreach (var entry in Entries().Where(e => IsSigned(e) && Str(e, "format") is "pe" or "catalog"))
        {
            var rel = Str(entry, "path");
            var bytes = File.ReadAllBytes(RepoPath(rel));
            var pkcs7 = Str(entry, "format") == "pe" ? PeAuthenticode.NthPkcs7(bytes, 0) : bytes;
            var sd = CmsSignedData.Parse(pkcs7);
            var set = SetOf(entry);
            Assert.Equal((CmsSignerKeyKind.MlDsa, (MlDsaParameterSet?)set), CmsTrustHelpers.SignerKeyKind(sd, 0));
            var si = sd.SignerInfos[0];
            Assert.Null(si.SignatureAlgorithm.Parameters);
            Assert.Equal(MlDsa.GetOid(set), si.SignatureAlgorithm.Oid);
            Assert.Equal(MlDsa.SignatureSize(set), si.Signature.Length);
            var expectedDigest = Str(entry, "digest") switch
            {
                "sha256" => "2.16.840.1.101.3.4.2.1",
                "sha384" => "2.16.840.1.101.3.4.2.2",
                "sha512" => "2.16.840.1.101.3.4.2.3",
                var other => throw new InvalidOperationException($"unexpected digest {other}"),
            };
            Assert.Equal(expectedDigest, si.DigestAlgorithm.Oid);
            CmsTrustHelpers.VerifyMlDsaSignature(sd, 0);
        }
    }

    /// <summary>
    /// Deterministic ML-DSA: re-signing the committed source with the committed key / PFX through the managed CLI
    /// reproduces the committed (Rust-produced) fixture byte for byte.
    /// </summary>
    [Fact]
    public void ReproducibleFixturesResignByteIdentically()
    {
        using var temp = new TempDir();
        int checkedCount = 0;
        foreach (var entry in Entries().Where(e => IsSigned(e) && e.GetProperty("reproducible").GetBoolean()))
        {
            var rel = Str(entry, "path");
            var set = Str(entry, "parameter_set");
            var digest = Str(entry, "digest");
            var source = RepoPath(Str(entry, "source"));
            var output = temp.File($"{set}-{Path.GetFileName(rel)}");
            CliResult result;
            if (Str(entry, "format") == "catalog" && !source.EndsWith(".cat", StringComparison.OrdinalIgnoreCase))
            {
                result = CliHarness.RunManaged(
                    "portable", "sign-catalog",
                    "--cert", Pki(set, "code-signing.crt"),
                    "--key", Pki(set, "code-signing.key"),
                    "--chain-cert", Pki(set, "root-ca.crt"),
                    "--digest", digest,
                    "--output", output,
                    source);
            }
            else
            {
                File.Copy(source, output, overwrite: true);
                result = CliHarness.RunManaged(
                    "--mode", "portable", "sign",
                    "--pfx", Pki(set, "code-signing.pfx"),
                    "--password", Password,
                    "--digest", digest,
                    output);
            }

            Assert.True(result.ExitCode == 0, $"re-signing {source} failed: {result.Stderr}\n{result.Stdout}");
            Assert.True(
                File.ReadAllBytes(output).AsSpan().SequenceEqual(File.ReadAllBytes(RepoPath(rel))),
                $"re-signing {source} does not reproduce {rel}");
            checkedCount++;
        }

        Assert.Equal(39, checkedCount);
    }

    /// <summary>
    /// Native Windows SDK <c>signtool.exe</c> ML-DSA signatures (hedged, so only verified, not reproduced): the managed
    /// verifier accepts the extra SpcSpOpusInfo / SpcStatementType attributes.
    /// </summary>
    [Fact]
    public void NativeSigntoolFixturesAreMlDsaAuthenticode()
    {
        var native = Entries().Where(e => Str(e, "signer") == "signtool").ToList();
        Assert.Equal(3 * 8, native.Count);
        foreach (var (set, _) in Sets)
        {
            foreach (var format in new[] { "pe", "cab", "msi", "vbscript", "jscript", "wsf", "wim", "catalog" })
            {
                Assert.True(
                    native.Any(e => Str(e, "parameter_set") == set && Str(e, "format") == format),
                    $"missing native signtool {format} fixture for {set}");
            }
        }

        foreach (var entry in native.Where(e => Str(e, "format") == "pe"))
        {
            var rel = Str(entry, "path");
            var sd = CmsSignedData.Parse(PeAuthenticode.NthPkcs7(File.ReadAllBytes(RepoPath(rel)), 0));
            Assert.Equal(CmsSignerKeyKind.MlDsa, CmsTrustHelpers.SignerKeyKind(sd, 0).Kind);
            var attrs = sd.SignerInfos[0].SignedAttributes;
            Assert.NotNull(attrs);
            Assert.True(attrs.Any(a => a.Oid == "1.3.6.1.4.1.311.2.1.12"), $"{rel} should be a genuine signtool signature (SpcSpOpusInfo)");
            CmsTrustHelpers.VerifyMlDsaSignature(sd, 0);
        }
    }
}
