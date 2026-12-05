using System.Security.Cryptography;
using System.Text.Json;
using Devolutions.Psign.Core.Pe;
using Devolutions.Psign.Signing.Keys;
using Xunit;

namespace Devolutions.Psign.Tests.Cli;

/// <summary>
/// Pure ML-DSA differential tests against the Rust <c>psign-tool</c>: local-key and PFX signing produce identical bytes
/// for every CMS-based format, both tools verify each other's output (and the committed fixtures) identically, test PKI
/// / PFX / cert-store material interoperates both ways, and RSA-only formats fail with the same text.
/// </summary>
public class MlDsaRustDifferentialTests
{
    private const string Password = "MlDsaCodeSign123!";

    public static TheoryData<string, string> SetsAndDigests => new()
    {
        { "ml-dsa-44", "sha256" },
        { "ml-dsa-65", "sha384" },
        { "ml-dsa-87", "sha512" },
    };

    private static string Pki(string set, string file) => Fixtures.Path($"ml-dsa-authenticode/pki/{set}-{file}");

    private static string[] LocalSigner(string set) =>
        ["--cert", Pki(set, "code-signing.crt"), "--key", Pki(set, "code-signing.key"), "--chain-cert", Pki(set, "root-ca.crt")];

    private static string Norm(string s) => s.Replace("\r\n", "\n", StringComparison.Ordinal);

    /// <summary>
    /// Run both tools with <c>{out}</c> replaced by per-tool output paths; assert success and identical stdout / stderr
    /// modulo the output path.
    /// </summary>
    private static (string Rust, string Managed) SameWithOutput(TempDir dir, string name, params string[] args)
    {
        var rustOut = dir.File("rust-" + name);
        var managedOut = dir.File("managed-" + name);
        var rust = CliHarness.RunRust(args.Select(a => a.Replace("{out}", rustOut, StringComparison.Ordinal)).ToArray());
        var managed = CliHarness.RunManaged(args.Select(a => a.Replace("{out}", managedOut, StringComparison.Ordinal)).ToArray());
        Assert.True(rust.ExitCode == 0, $"rust failed ({rust.ExitCode}) for {string.Join(' ', args)}: {rust.Stderr}");
        Assert.True(managed.ExitCode == 0, $"managed failed ({managed.ExitCode}) for {string.Join(' ', args)}: {managed.Stderr}");
        Assert.Equal(rust.Stdout.Replace(rustOut, "{out}", StringComparison.Ordinal), managed.Stdout.Replace(managedOut, "{out}", StringComparison.Ordinal));
        Assert.Equal(Norm(rust.Stderr).Replace(rustOut, "{out}", StringComparison.Ordinal), Norm(managed.Stderr).Replace(managedOut, "{out}", StringComparison.Ordinal));
        return (rustOut, managedOut);
    }

    /// <summary>Top-level <c>sign</c> signs in place: copy <paramref name="source"/> for each tool, then sign both.</summary>
    private static (string Rust, string Managed) SameInPlace(TempDir dir, string name, string source, params string[] args)
    {
        var rustOut = dir.File("rust-" + name);
        var managedOut = dir.File("managed-" + name);
        File.Copy(source, rustOut);
        File.Copy(source, managedOut);
        var rust = CliHarness.RunRust([.. args, rustOut]);
        var managed = CliHarness.RunManaged([.. args, managedOut]);
        Assert.True(rust.ExitCode == 0, $"rust failed ({rust.ExitCode}) for {name}: {rust.Stderr}\n{rust.Stdout}");
        Assert.True(managed.ExitCode == 0, $"managed failed ({managed.ExitCode}) for {name}: {managed.Stderr}\n{managed.Stdout}");
        Assert.Equal(rust.Stdout.Replace(rustOut, "{out}", StringComparison.Ordinal), managed.Stdout.Replace(managedOut, "{out}", StringComparison.Ordinal));
        return (rustOut, managedOut);
    }

    private static void AssertSameFile(string rust, string managed) =>
        Assert.True(File.ReadAllBytes(rust).AsSpan().SequenceEqual(File.ReadAllBytes(managed)), $"{rust} and {managed} differ");

    /// <summary>Same non-zero exit code, stdout and stderr.</summary>
    private static void AssertSameError(params string[] args)
    {
        var rust = CliHarness.RunRust(args);
        var managed = CliHarness.RunManaged(args);
        Assert.True(rust.ExitCode == managed.ExitCode, $"exit code mismatch for {string.Join(' ', args)}: rust={rust.ExitCode} managed={managed.ExitCode}\nrust: {rust.Stderr}\nmanaged: {managed.Stderr}");
        Assert.NotEqual(0, rust.ExitCode);
        Assert.Equal(rust.Stdout, managed.Stdout);
        Assert.Equal(Norm(rust.Stderr), Norm(managed.Stderr));
    }

    private static string[] VerifyArgs(string format, string path, string trustedCa) => format switch
    {
        "msix" => ["portable", "trust-verify-msix", path, "--trusted-ca", trustedCa],
        "catalog" => ["portable", "trust-verify-catalog", path, "--trusted-ca", trustedCa],
        "nuget" => ["portable", "trust-verify-nupkg", path, "--trusted-ca", trustedCa],
        _ => ["--mode", "portable", "verify", path, "--trusted-ca", trustedCa],
    };

    [SkippableTheory]
    [MemberData(nameof(SetsAndDigests))]
    public void LocalKeyFormatSignersMatchRust(string set, string digest)
    {
        RustTool.Require();
        using var dir = new TempDir();
        var root = Pki(set, "root-ca.crt");
        var outputs = new List<(string Format, string Path)>();

        var pe = SameWithOutput(dir, "pe.exe", ["portable", "sign-pe", Fixtures.Path("generated-unsigned/pe/tiny32-pe-alias.exe"), .. LocalSigner(set), "--digest", digest, "--output", "{out}"]);
        AssertSameFile(pe.Rust, pe.Managed);
        PeAuthenticode.VerifyDigestConsistency(File.ReadAllBytes(pe.Managed));
        outputs.Add(("pe", pe.Managed));

        var cab = SameWithOutput(dir, "sample.cab", ["portable", "sign-cab", Fixtures.Path("generated-unsigned/cab/sample.cab"), .. LocalSigner(set), "--digest", digest, "--output", "{out}"]);
        AssertSameFile(cab.Rust, cab.Managed);
        outputs.Add(("cab", cab.Managed));

        var msi = SameWithOutput(dir, "tiny.msi", ["portable", "sign-msi", Fixtures.Path("generated-unsigned/installer/tiny.msi"), .. LocalSigner(set), "--digest", digest, "--output", "{out}"]);
        AssertSameFile(msi.Rust, msi.Managed);
        outputs.Add(("msi", msi.Managed));

        var cat = SameWithOutput(dir, "sample.cat", ["portable", "sign-catalog", .. LocalSigner(set), "--digest", digest, "--output", "{out}", Fixtures.Path("generated-unsigned/catalog/member.sys")]);
        AssertSameFile(cat.Rust, cat.Managed);
        Assert.Equal(Fixtures.Bytes($"ml-dsa-authenticode/signed/{set}/sample.cat"), File.ReadAllBytes(cat.Managed));
        outputs.Add(("catalog", cat.Managed));

        var companion = SameWithOutput(dir, "companion.p7", ["portable", "appinstaller-sign-companion", Fixtures.Path("generated-unsigned/appinstaller/sample.appinstaller"), "--digest", digest, .. LocalSigner(set), "--output", "{out}"]);
        AssertSameFile(companion.Rust, companion.Managed);

        // NuGet CMS carries signingTime: compare lengths and cross-verify.
        var nupkg = SameWithOutput(dir, "signed.nupkg", ["portable", "nupkg-sign", Fixtures.Path("package-signing/unsigned/sample.nupkg"), .. LocalSigner(set), "--output", "{out}"]);
        Assert.Equal(new FileInfo(nupkg.Rust).Length, new FileInfo(nupkg.Managed).Length);
        foreach (var output in new[] { nupkg.Rust, nupkg.Managed })
        {
            CliHarness.AssertSameOutput("portable", "trust-verify-nupkg", output, "--trusted-ca", root);
            CliHarness.AssertSameOutput("portable", "nupkg-signature-info", output);
        }

        foreach (var (format, path) in outputs)
        {
            CliHarness.AssertSameOutput(VerifyArgs(format, path, root));
            Assert.Equal(0, CliHarness.RunRust(VerifyArgs(format, path, root)).ExitCode);
        }
    }

    [SkippableTheory]
    [MemberData(nameof(SetsAndDigests))]
    public void TopLevelPfxSignMatchesRust(string set, string digest)
    {
        RustTool.Require();
        using var dir = new TempDir();
        string[] sign = ["--mode", "portable", "sign", "--pfx", Pki(set, "code-signing.pfx"), "--password", Password, "--digest", digest];
        var sources = new (string Name, string Source, string Committed)[]
        {
            ("tiny32-pe-alias.exe", "generated-unsigned/pe/tiny32-pe-alias.exe", $"ml-dsa-authenticode/signed/{set}/tiny32-pe-alias.exe"),
            ("unsigned-sample.ps1", "unsigned-sample.ps1", $"ml-dsa-authenticode/signed/{set}/unsigned-sample.ps1"),
            ("sample.zip", "zip-authenticode/unsigned/sample.zip", $"ml-dsa-authenticode/signed/{set}/sample.zip"),
            ("sample.msix", $"ml-dsa-authenticode/unsigned/{set}-sample.msix", $"ml-dsa-authenticode/signed/{set}/sample.msix"),
            ("tiny.msi", "generated-unsigned/installer/tiny.msi", $"ml-dsa-authenticode/signed/{set}/tiny.msi"),
            ("sample.cab", "generated-unsigned/cab/sample.cab", $"ml-dsa-authenticode/signed/{set}/sample.cab"),
        };
        foreach (var (name, source, committed) in sources)
        {
            var (rust, managed) = SameInPlace(dir, name, Fixtures.Path(source), sign);
            AssertSameFile(rust, managed);
            Assert.Equal(Fixtures.Bytes(committed), File.ReadAllBytes(managed));
        }
    }

    /// <summary>Both tools give identical verification output for every committed ML-DSA fixture, with the right and a wrong root.</summary>
    [SkippableFact]
    public void CommittedFixtureVerificationMatchesRust()
    {
        RustTool.Require();
        using var manifest = JsonDocument.Parse(Fixtures.Bytes("ml-dsa-authenticode/ml-dsa-fixtures.json"));
        int checkedCount = 0;
        foreach (var entry in manifest.RootElement.GetProperty("entries").EnumerateArray())
        {
            if (entry.GetProperty("kind").GetString() != "signed")
            {
                continue;
            }

            var set = entry.GetProperty("parameter_set").GetString()!;
            var format = entry.GetProperty("format").GetString()!;
            var path = Path.Combine(Fixtures.RepoRoot, entry.GetProperty("path").GetString()!.Replace('/', Path.DirectorySeparatorChar));
            var other = set == "ml-dsa-44" ? "ml-dsa-65" : "ml-dsa-44";
            CliHarness.AssertSameOutput(VerifyArgs(format, path, Pki(set, "root-ca.crt")));
            CliHarness.AssertSameOutput(VerifyArgs(format, path, Pki(other, "root-ca.crt")));
            checkedCount++;
        }

        Assert.Equal(66, checkedCount);
    }

    /// <summary>
    /// Test PKI and PFX material interoperates both ways: an ML-DSA root generated by one tool issues a leaf with the
    /// other (from its PFX and from its cert + PKCS#8 key), and both tools sign identically with the other tool's PFX.
    /// </summary>
    [SkippableFact]
    public void TestPkiAndPfxInteroperateWithRust()
    {
        RustTool.Require();
        using var dir = new TempDir();
        var pe = Fixtures.Path("generated-unsigned/pe/tiny32-pe-alias.exe");

        foreach (var (rootTool, leafTool) in new[] { ("rust", "managed"), ("managed", "rust") })
        {
            CliResult Run(string tool, params string[] args) => tool == "rust" ? CliHarness.RunRust(args) : CliHarness.RunManaged(args);

            var rootPfx = dir.File($"{rootTool}-root.pfx");
            var rootCert = dir.File($"{rootTool}-root.der");
            var rootKey = dir.File($"{rootTool}-root.key");
            var root = Run(rootTool, "portable", "generate-root-ca", "--subject", "CN=psign ML-DSA Interop Root", "--key-algorithm", "ml-dsa-65", "--cert-out", rootCert, "--key-out", rootKey, "--pfx-out", rootPfx, "--password", Password);
            Assert.True(root.ExitCode == 0, root.Stderr);

            var leafPfx = dir.File($"{leafTool}-leaf.pfx");
            var leaf = Run(leafTool, "portable", "issue-code-signing-cert", "--ca-pfx", rootPfx, "--ca-password", Password, "--subject", "CN=psign ML-DSA Interop Leaf", "--key-algorithm", "ml-dsa-44", "--pfx-out", leafPfx, "--password", Password);
            Assert.True(leaf.ExitCode == 0, leaf.Stderr);
            var leafFromKey = Run(leafTool, "portable", "issue-code-signing-cert", "--ca-cert", rootCert, "--ca-key", rootKey, "--subject", "CN=psign ML-DSA Interop Leaf 2", "--key-algorithm", "ml-dsa-87", "--cert-out", dir.File($"{leafTool}-leaf2.der"));
            Assert.True(leafFromKey.ExitCode == 0, leafFromKey.Stderr);

            // Both tools parse the PFX the same way (16-byte PBES2 salt for ML-DSA key bags).
            var identity = Pkcs12Identity.Parse(File.ReadAllBytes(leafPfx), Password);
            Assert.Equal(PrivateKeyAlgorithm.MlDsa, identity.PrivateKey.Algorithm);
            Assert.Single(identity.ChainCertificatesDer);
            Assert.Equal(File.ReadAllBytes(rootCert), identity.ChainCertificatesDer[0]);

            var (rustSigned, managedSigned) = SameInPlace(dir, $"{leafTool}-signed.exe", pe, "--mode", "portable", "sign", "--pfx", leafPfx, "--password", Password, "--digest", "sha256");
            AssertSameFile(rustSigned, managedSigned);
            CliHarness.AssertSameOutput("--mode", "portable", "verify", managedSigned, "--trusted-ca", rootCert);
            Assert.Equal(0, CliHarness.RunRust("--mode", "portable", "verify", managedSigned, "--trusted-ca", rootCert).ExitCode);
        }
    }

    /// <summary>ML-DSA keys in the portable cert store: identical import reports, stored files, and store-based signing.</summary>
    [SkippableFact]
    public void CertStoreImportAndSignMatchRust()
    {
        RustTool.Require();
        using var dir = new TempDir();
        const string set = "ml-dsa-65";
        var rustStore = dir.File("rust-store");
        var managedStore = dir.File("managed-store");

        var rust = CliHarness.RunRust("cert-store", "import-pfx", "--cert-store-dir", rustStore, "--password", Password, Pki(set, "code-signing.pfx"));
        var managed = CliHarness.RunManaged("cert-store", "import-pfx", "--cert-store-dir", managedStore, "--password", Password, Pki(set, "code-signing.pfx"));
        Assert.True(rust.ExitCode == 0, rust.Stderr);
        Assert.Equal(rust.ExitCode, managed.ExitCode);
        Assert.Equal(rust.Stdout.Replace(rustStore, "{store}", StringComparison.Ordinal), managed.Stdout.Replace(managedStore, "{store}", StringComparison.Ordinal));
        AssertSameStoreFiles(rustStore, managedStore);

        var rustStore2 = dir.File("rust-store2");
        var managedStore2 = dir.File("managed-store2");
        rust = CliHarness.RunRust("cert-store", "import", "--cert-store-dir", rustStore2, "--key", Pki(set, "code-signing.key"), Pki(set, "code-signing.crt"));
        managed = CliHarness.RunManaged("cert-store", "import", "--cert-store-dir", managedStore2, "--key", Pki(set, "code-signing.key"), Pki(set, "code-signing.crt"));
        Assert.True(rust.ExitCode == 0, rust.Stderr);
        Assert.Equal(rust.ExitCode, managed.ExitCode);
        Assert.Equal(rust.Stdout.Replace(rustStore2, "{store}", StringComparison.Ordinal), managed.Stdout.Replace(managedStore2, "{store}", StringComparison.Ordinal));
        AssertSameStoreFiles(rustStore2, managedStore2);
        AssertSameStoreFiles(rustStore, rustStore2);

        // A key that does not match the certificate is rejected with the same message.
        AssertSameError("cert-store", "import", "--cert-store-dir", dir.File("bad-store"), "--key", Pki("ml-dsa-44", "code-signing.key"), Pki(set, "code-signing.crt"));

        // Sign from the (Rust-written) store with both tools.
        var thumb = Convert.ToHexString(SHA1.HashData(File.ReadAllBytes(Pki(set, "code-signing.crt"))));
        var (rustSigned, managedSigned) = SameInPlace(
            dir,
            "store-signed.exe",
            Fixtures.Path("generated-unsigned/pe/tiny32-pe-alias.exe"),
            "--mode", "portable", "sign", "--sha1", thumb, "--cert-store-dir", rustStore, "--digest", "sha384");
        AssertSameFile(rustSigned, managedSigned);
        Assert.Equal(0, CliHarness.RunRust("--mode", "portable", "verify", managedSigned, "--trusted-ca", Pki(set, "root-ca.crt")).ExitCode);
    }

    private static void AssertSameStoreFiles(string rustStore, string managedStore)
    {
        var rustFiles = Directory.GetFiles(rustStore, "*", SearchOption.AllDirectories).Select(f => Path.GetRelativePath(rustStore, f)).Order(StringComparer.Ordinal).ToList();
        var managedFiles = Directory.GetFiles(managedStore, "*", SearchOption.AllDirectories).Select(f => Path.GetRelativePath(managedStore, f)).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(rustFiles, managedFiles);
        Assert.Contains(rustFiles, f => f.EndsWith(".key", StringComparison.Ordinal));
        foreach (var file in rustFiles)
        {
            Assert.Equal(File.ReadAllBytes(Path.Combine(rustStore, file)), File.ReadAllBytes(Path.Combine(managedStore, file)));
        }
    }

    /// <summary>RSA-only formats, ML-DSA issuing-CA limits, and key / certificate mismatches fail with the Rust text.</summary>
    [SkippableFact]
    public void MlDsaErrorsMatchRust()
    {
        RustTool.Require();
        using var dir = new TempDir();
        const string set = "ml-dsa-65";
        string[] signer = ["--cert", Pki(set, "code-signing.crt"), "--key", Pki(set, "code-signing.key")];
        var x = dir.File("x.out");

        AssertSameError(["portable", "vsix-sign", Fixtures.Path("generated-unsigned/optional-provider/probe.vsix"), .. signer, "--output", x]);
        AssertSameError(["portable", "clickonce-sign-manifest", Fixtures.Path("generated-unsigned/optional-provider/probe.manifest"), .. signer, "--output", x]);
        AssertSameError(["portable", "rdp", .. signer, "--output", x, Fixtures.Path("rdp/minimal.rdp")]);
        AssertSameError("portable", "issue-tls-server-cert", "--ca-pfx", Pki(set, "root-ca.pfx"), "--ca-password", Password, "--dns", "localhost", "--cert-out", x);

        var pe = Fixtures.Path("generated-unsigned/pe/tiny32-pe-alias.exe");
        AssertSameError("portable", "sign-pe", pe, "--cert", Pki(set, "code-signing.crt"), "--key", Pki("ml-dsa-44", "code-signing.key"), "--output", x);
        AssertSameError("portable", "sign-cab", Fixtures.Path("generated-unsigned/cab/sample.cab"), "--cert", Pki("ml-dsa-87", "code-signing.crt"), "--key", Pki(set, "code-signing.key"), "--output", x);

        using var rsa = RSA.Create(2048);
        var rsaKey = dir.File("rsa.key");
        File.WriteAllText(rsaKey, rsa.ExportPkcs8PrivateKeyPem());
        AssertSameError("portable", "sign-pe", pe, "--cert", Pki(set, "code-signing.crt"), "--key", rsaKey, "--output", x);
        AssertSameError("portable", "nupkg-sign", Fixtures.Path("package-signing/unsigned/sample.nupkg"), "--cert", Pki(set, "code-signing.crt"), "--key", rsaKey, "--output", x);
        Assert.False(File.Exists(x));

        var rust = CliHarness.RunRust("portable", "generate-root-ca", "--key-algorithm", "ml-dsa-99");
        var managed = CliHarness.RunManaged("portable", "generate-root-ca", "--key-algorithm", "ml-dsa-99");
        Assert.Equal(2, rust.ExitCode);
        Assert.Equal(2, managed.ExitCode);
        Assert.Equal(Norm(rust.Stderr).Split('\n')[0].ToLowerInvariant(), Norm(managed.Stderr).Split('\n')[0].ToLowerInvariant());
    }
}
