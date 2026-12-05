using Xunit;

namespace Devolutions.Psign.Tests.Cli;

/// <summary>
/// Differential tests against the Rust <c>psign-tool</c> for top-level portable signing (and re-signing) of CAB, WIM/ESD,
/// catalog, WSH (.vbs / .js / .wsf), MSI and PowerShell targets, with an RSA PFX and every ML-DSA PFX: both tools must
/// write byte-identical files, re-signing an already signed file must replace its signature identically, and both tools
/// must verify the results the same way.
/// </summary>
public class FormatSigningRustDifferentialTests
{
    private const string MlDsaPassword = "MlDsaCodeSign123!";

    /// <summary>
    /// Key (<c>rsa</c> or an ML-DSA parameter set), first digest, re-sign digest. The RSA case uses SHA-384 then SHA-512 so
    /// both tools exercise the RSA SHA-384/512 CMS fallback verifier (CAB and catalogs).
    /// </summary>
    public static TheoryData<string, string, string> Keys => new()
    {
        { "rsa", "sha384", "sha512" },
        { "ml-dsa-44", "sha256", "sha512" },
        { "ml-dsa-65", "sha384", "sha256" },
        { "ml-dsa-87", "sha512", "sha384" },
    };

    private static (string Pfx, string Password, string Root) Key(string key) => key == "rsa"
        ? (Fixtures.Path("devolutions-authenticode/authenticode-test-cert.pfx"), "CodeSign123!", Fixtures.Path("devolutions-authenticode/authenticode-test-ca.crt"))
        : (Fixtures.Path($"ml-dsa-authenticode/pki/{key}-code-signing.pfx"), MlDsaPassword, Fixtures.Path($"ml-dsa-authenticode/pki/{key}-root-ca.crt"));

    private static string[] Sign(string key, string digest)
    {
        var (pfx, password, _) = Key(key);
        return ["--mode", "portable", "sign", "--pfx", pfx, "--password", password, "--digest", digest];
    }

    private static string Norm(string s) => s.Replace("\r\n", "\n", StringComparison.Ordinal);

    private static string[] VerifyArgs(string path, string root) =>
        path.EndsWith(".cat", StringComparison.OrdinalIgnoreCase)
            ? ["portable", "trust-verify-catalog", path, "--trusted-ca", root]
            : ["--mode", "portable", "verify", path, "--trusted-ca", root];

    /// <summary>
    /// Sign <paramref name="rustPath"/> with Rust and <paramref name="managedPath"/> with the managed CLI in place; both
    /// must succeed (or, unless <paramref name="mustSucceed"/>, both fail with the same output) and leave identical bytes.
    /// Returns whether the signing succeeded.
    /// </summary>
    private static bool SignBoth(string rustPath, string managedPath, string[] sign, bool mustSucceed)
    {
        var rust = CliHarness.RunRust([.. sign, rustPath]);
        var managed = CliHarness.RunManaged([.. sign, managedPath]);
        Assert.True(
            rust.ExitCode == managed.ExitCode,
            $"exit code mismatch for {Path.GetFileName(rustPath)}: rust={rust.ExitCode} managed={managed.ExitCode}\nrust: {rust.Stderr}\nmanaged: {managed.Stderr}");
        Assert.Equal(rust.Stdout.Replace(rustPath, "{out}", StringComparison.Ordinal), managed.Stdout.Replace(managedPath, "{out}", StringComparison.Ordinal));
        Assert.Equal(Norm(rust.Stderr).Replace(rustPath, "{out}", StringComparison.Ordinal), Norm(managed.Stderr).Replace(managedPath, "{out}", StringComparison.Ordinal));
        if (mustSucceed)
        {
            Assert.True(rust.ExitCode == 0, $"rust failed ({rust.ExitCode}) for {rustPath}: {rust.Stderr}\n{rust.Stdout}");
        }

        Assert.True(
            File.ReadAllBytes(rustPath).AsSpan().SequenceEqual(File.ReadAllBytes(managedPath)),
            $"{rustPath} and {managedPath} differ");
        return rust.ExitCode == 0;
    }

    /// <summary>Sign a copy of <paramref name="source"/> with both tools, then re-sign both outputs with another digest.</summary>
    private static bool SignAndResign(TempDir dir, string key, string digest, string resignDigest, string source, string name, bool mustSucceed)
    {
        var rustPath = dir.File($"rust-{key}-{name}");
        var managedPath = dir.File($"managed-{key}-{name}");
        File.Copy(source, rustPath);
        File.Copy(source, managedPath);
        if (!SignBoth(rustPath, managedPath, Sign(key, digest), mustSucceed))
        {
            return false;
        }

        var root = Key(key).Root;
        CliHarness.AssertSameOutput(VerifyArgs(managedPath, root));
        Assert.Equal(0, CliHarness.RunRust(VerifyArgs(managedPath, root)).ExitCode);
        var signedOnce = File.ReadAllBytes(managedPath);

        Assert.True(SignBoth(rustPath, managedPath, Sign(key, resignDigest), mustSucceed: true));
        Assert.False(signedOnce.AsSpan().SequenceEqual(File.ReadAllBytes(managedPath)), $"re-signing {name} with {resignDigest} left it unchanged");
        CliHarness.AssertSameOutput(VerifyArgs(managedPath, root));
        Assert.Equal(0, CliHarness.RunRust(VerifyArgs(managedPath, root)).ExitCode);
        return true;
    }

    [SkippableTheory]
    [MemberData(nameof(Keys))]
    public void SignAndResignMatchRust(string key, string digest, string resignDigest)
    {
        RustTool.Require();
        using var dir = new TempDir();
        var sources = new (string Name, string Source)[]
        {
            ("sample.cab", "generated-unsigned/cab/sample.cab"),
            ("tiny.wim", "generated-unsigned/wim-esd/tiny.wim"),
            ("tiny.esd", "generated-unsigned/wim-esd/tiny.esd"),
            ("sample.cat", "generated-unsigned/catalog/sample.cat"),
            ("unsigned-sample.vbs", "unsigned-sample.vbs"),
            ("unsigned-sample.js", "unsigned-sample.js"),
            ("unsigned-sample.wsf", "unsigned-sample.wsf"),
            ("tiny.msi", "generated-unsigned/installer/tiny.msi"),
            ("unsigned-sample.ps1", "unsigned-sample.ps1"),
        };
        foreach (var (name, source) in sources)
        {
            Assert.True(SignAndResign(dir, key, digest, resignDigest, Fixtures.Path(source), name, mustSucceed: true));
        }
    }

    /// <summary>Malformed catalog <c>ContentInfo</c> headers fail with the Rust <c>der</c> crate's error text.</summary>
    [SkippableTheory]
    [InlineData("")]
    [InlineData("30")]
    [InlineData("3000")]
    [InlineData("300000")]
    [InlineData("3081")]
    [InlineData("3080")]
    [InlineData("308505")]
    [InlineData("30810506")]
    [InlineData("300506")]
    [InlineData("30020500")]
    [InlineData("3002a000")]
    [InlineData("3100")]
    [InlineData("020100")]
    [InlineData("a000")]
    [InlineData("0000")]
    [InlineData("1f00")]
    [InlineData("68656c6c6f")]
    public void MalformedCatalogErrorsMatchRust(string hex)
    {
        RustTool.Require();
        using var dir = new TempDir();
        var rustPath = dir.File("rust-bad.cat");
        var managedPath = dir.File("managed-bad.cat");
        File.WriteAllBytes(rustPath, Convert.FromHexString(hex));
        File.WriteAllBytes(managedPath, Convert.FromHexString(hex));
        Assert.False(SignBoth(rustPath, managedPath, Sign("rsa", "sha256"), mustSucceed: false));
    }

    /// <summary>Every generated WSH and PowerShell encoding / newline variant signs and re-signs identically (or fails identically).</summary>
    [SkippableTheory]
    [MemberData(nameof(Keys))]
    public void ScriptEncodingVariantsMatchRust(string key, string digest, string resignDigest)
    {
        RustTool.Require();
        using var dir = new TempDir();
        foreach (var folder in new[] { "wsh/vbs", "wsh/js", "wsh/wsf", "powershell/ps1" })
        {
            int signed = 0;
            foreach (var source in Directory.EnumerateFiles(Fixtures.Path($"generated-unsigned/scripts/{folder}")).Order(StringComparer.Ordinal))
            {
                var name = folder.Replace('/', '-') + "-" + Path.GetFileName(source);
                if (SignAndResign(dir, key, digest, resignDigest, source, name, mustSucceed: false))
                {
                    signed++;
                }
            }

            Assert.True(signed > 0, $"no {folder} variant could be signed");
        }
    }
}
