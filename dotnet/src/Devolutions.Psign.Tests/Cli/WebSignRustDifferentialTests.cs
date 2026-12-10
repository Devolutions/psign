using System.Net;
using System.Text;
using Devolutions.Psign.Tests.WebSign;
using Devolutions.Psign.WebSign;
using Xunit;

namespace Devolutions.Psign.Tests.Cli;

/// <summary>
/// WebSign differential tests against the Rust <c>psign-tool</c>: Ed25519 signing is deterministic, so both tools must
/// write byte-identical signed images for the same key; keys and key records produced by either tool work with the
/// other; and <c>websign-*</c> output and error text match.
/// </summary>
public class WebSignRustDifferentialTests
{
    private const string ReferenceSigned = "websign/reference-hello-signed.exe";
    private const string ReferenceRecord = "websign/reference-webkey.json";

    public static TheoryData<string> PeInputs => new()
    {
        "generated-unsigned/pe/tiny32-pe-alias.exe",
        "generated-unsigned/pe/tiny64-pe-alias.dll",
        "generated-signed/pe/tiny64-pe-alias.dll",
        "pe-authenticode-upstream/tiny64.signed.efi",
        ReferenceSigned,
    };

    private static string Norm(string s) => s.Replace("\r\n", "\n", StringComparison.Ordinal);

    private static CliResult Run(string tool, params string[] args) => tool == "rust" ? CliHarness.RunRust(args) : CliHarness.RunManaged(args);

    private static CliResult Ok(CliResult result, string what)
    {
        Assert.True(result.ExitCode == 0, $"{what} failed ({result.ExitCode}): {result.Stderr}\n{result.Stdout}");
        return result;
    }

    private static void AssertSameError(params string[] args)
    {
        var rust = CliHarness.RunRust(args);
        var managed = CliHarness.RunManaged(args);
        Assert.True(rust.ExitCode == managed.ExitCode, $"exit code mismatch for {string.Join(' ', args)}: rust={rust.ExitCode} managed={managed.ExitCode}\nrust: {rust.Stderr}\nmanaged: {managed.Stderr}");
        Assert.NotEqual(0, rust.ExitCode);
        Assert.Equal(rust.Stdout, managed.Stdout);
        Assert.Equal(Norm(rust.Stderr), Norm(managed.Stderr));
    }

    private static string WriteSeed(TempDir dir, byte fill = 0x5A)
    {
        var path = dir.File($"seed-{fill:x2}.bin");
        File.WriteAllBytes(path, Enumerable.Repeat(fill, 32).ToArray());
        return path;
    }

    /// <summary>Sign with both tools and require identical images and (path-normalized) stdout.</summary>
    private static (string RustOut, string ManagedOut) SignBoth(TempDir dir, string input, string name, params string[] keyArgs)
    {
        var rustOut = dir.File($"rust-{name}");
        var managedOut = dir.File($"managed-{name}");
        var rust = Ok(CliHarness.RunRust(["portable", "websign-sign", input, "-o", rustOut, .. keyArgs]), $"rust websign-sign {name}");
        var managed = Ok(CliHarness.RunManaged(["portable", "websign-sign", input, "-o", managedOut, .. keyArgs]), $"managed websign-sign {name}");
        Assert.Equal(rust.Stdout.Replace(rustOut, "OUT", StringComparison.Ordinal), managed.Stdout.Replace(managedOut, "OUT", StringComparison.Ordinal));
        Assert.Equal(File.ReadAllBytes(rustOut), File.ReadAllBytes(managedOut));
        return (rustOut, managedOut);
    }

    [SkippableTheory]
    [MemberData(nameof(PeInputs))]
    public void SigningIsByteIdenticalAndCrossVerifies(string fixture)
    {
        RustTool.Require();
        using var dir = new TempDir();
        var seed = WriteSeed(dir);
        var name = Path.GetFileName(fixture);
        var (rustOut, managedOut) = SignBoth(dir, Fixtures.Path(fixture), name, "--key-raw", seed, "--key-domain", "Keys.Example.COM");

        // Public JWK from the raw key via a key record, then cross-verify.
        var privateJwk = dir.File("private.jwk");
        File.WriteAllText(privateJwk, PrivateJwkFromSeed(dir, seed));
        var record = dir.File("record.json");
        Ok(CliHarness.RunRust("portable", "websign-webkey", "--jwk", privateJwk, "-o", record), "rust websign-webkey");
        foreach (var tool in new[] { "rust", "managed" })
        {
            foreach (var signed in new[] { rustOut, managedOut })
            {
                var verify = Ok(Run(tool, "portable", "websign-verify", signed, "--key-jwk", record), $"{tool} websign-verify {signed}");
                Assert.Contains("key_source: webkey-record\n", Norm(verify.Stdout), StringComparison.Ordinal);
                Ok(Run(tool, "portable", "websign-verify", signed, "--key-jwk", privateJwk), $"{tool} websign-verify (private JWK) {signed}");
            }
        }

        CliHarness.AssertSameOutput("portable", "websign-inspect", rustOut);
        CliHarness.AssertSameOutput("portable", "websign-inspect", rustOut, "--json");
        CliHarness.AssertSameOutput("portable", "websign-verify", rustOut, "--key-jwk", record);

        // Removal is identical too.
        var rustRemoved = dir.File("rust-removed");
        var managedRemoved = dir.File("managed-removed");
        Ok(CliHarness.RunRust("portable", "websign-remove", rustOut, "-o", rustRemoved), "rust websign-remove");
        Ok(CliHarness.RunManaged("portable", "websign-remove", rustOut, "-o", managedRemoved), "managed websign-remove");
        Assert.Equal(File.ReadAllBytes(rustRemoved), File.ReadAllBytes(managedRemoved));
    }

    /// <summary>The private JWK for a raw seed, produced by signing nothing: sign with --key-raw and read the kid back.</summary>
    private static string PrivateJwkFromSeed(TempDir dir, string seedPath)
    {
        using var key = Devolutions.Psign.WebSign.WebSignSigningKey.FromRawBytes(File.ReadAllBytes(seedPath));
        return key.PrivateJwkJson();
    }

    [SkippableFact]
    public void KeysFromEitherToolSignWithTheOther()
    {
        RustTool.Require();
        using var dir = new TempDir();
        var input = Fixtures.Path("generated-unsigned/pe/tiny64-pe-alias.dll");
        foreach (var (generator, signer) in new[] { ("rust", "managed"), ("managed", "rust") })
        {
            var privateJwk = dir.File($"{generator}-private.jwk");
            var publicJwk = dir.File($"{generator}-public.jwk");
            Ok(Run(generator, "portable", "websign-keygen", "-o", privateJwk, "-p", publicJwk), $"{generator} websign-keygen");
            var stdoutKeygen = Ok(Run(generator, "portable", "websign-keygen", "-o", dir.File($"{generator}-other.jwk")), $"{generator} websign-keygen stdout");
            Assert.StartsWith("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"", stdoutKeygen.Stdout, StringComparison.Ordinal);

            // Deterministic signatures: the JWK signs identically in both tools.
            var (rustOut, _) = SignBoth(dir, input, $"{generator}-keygen.dll", "--key-jwk", privateJwk, "--key-domain", "example.com");
            Ok(Run(signer, "portable", "websign-verify", rustOut, "--key-jwk", publicJwk), $"{signer} verifies {generator} key");

            // Records built by either tool from the same JWK are identical.
            CliHarness.AssertSameOutput("portable", "websign-webkey", "--jwk", publicJwk, "--description", "build key \"é\"\t1");
            CliHarness.AssertSameOutput("portable", "websign-webkey", "--jwk", privateJwk, "--state", "revoked", "--revoked-at", "2026-03-04T05:06:07.5Z", "--revocation-reason", "rotation");
            Assert.DoesNotContain("\"d\"", CliHarness.RunManaged("portable", "websign-webkey", "--jwk", privateJwk).Stdout, StringComparison.Ordinal);
        }
    }

    [SkippableFact]
    public void EphemeralSigningCrossVerifies()
    {
        RustTool.Require();
        using var dir = new TempDir();
        var input = Fixtures.Path("generated-unsigned/pe/tiny32-pe-alias.exe");
        foreach (var (signer, verifier) in new[] { ("rust", "managed"), ("managed", "rust") })
        {
            var output = dir.File($"{signer}-ephemeral.exe");
            var publicJwk = dir.File($"{signer}-ephemeral.jwk");
            Ok(Run(signer, "portable", "websign-sign", input, "-o", output, "--ephemeral", "--public-output", publicJwk, "--key-domain", "example.net"), $"{signer} ephemeral sign");
            Ok(Run(verifier, "portable", "websign-verify", output, "--key-jwk", publicJwk), $"{verifier} verifies {signer} ephemeral");
        }
    }

    [SkippableFact]
    public void InPlaceSigningAndRemoval()
    {
        RustTool.Require();
        using var dir = new TempDir();
        var seed = WriteSeed(dir);
        foreach (var tool in new[] { "rust", "managed" })
        {
            var path = dir.File($"{tool}-inplace.dll");
            File.Copy(Fixtures.Path("generated-signed/pe/tiny64-pe-alias.dll"), path);
            var sign = Ok(Run(tool, "portable", "websign-sign", path, "--in-place", "--key-raw", seed, "--key-domain", "example.com"), $"{tool} in-place sign");
            Assert.EndsWith($"Signed PE written to {path}\n", Norm(sign.Stdout), StringComparison.Ordinal);
            var remove = Ok(Run(tool, "portable", "websign-remove", path, "--in-place"), $"{tool} in-place remove");
            Assert.Equal($"WebSign removed; written to {path}\n", Norm(remove.Stdout));
            Assert.Equal(Fixtures.Bytes("generated-signed/pe/tiny64-pe-alias.dll"), File.ReadAllBytes(path));
        }
    }

    [SkippableFact]
    public void ReferenceFixtureOutputMatches()
    {
        RustTool.Require();
        var fixture = Fixtures.Path(ReferenceSigned);
        CliHarness.AssertSameOutput("portable", "websign-inspect", fixture);
        CliHarness.AssertSameOutput("portable", "websign-inspect", fixture, "--json");

        // Signed by an earlier reference revision (digest only): both tools reject it identically.
        AssertSameError("portable", "websign-verify", fixture, "--key-jwk", Fixtures.Path(ReferenceRecord));
    }

    [SkippableFact]
    public void ErrorsMatch()
    {
        RustTool.Require();
        using var dir = new TempDir();
        var seed = WriteSeed(dir);
        var unsigned = Fixtures.Path("generated-unsigned/pe/tiny64-pe-alias.dll");
        var notPe = Fixtures.Path("unsigned-sample.ps1");
        var signed = dir.File("signed.dll");
        Ok(CliHarness.RunRust("portable", "websign-sign", unsigned, "-o", signed, "--key-raw", seed, "--key-domain", "example.com"), "rust websign-sign");

        var otherSeed = WriteSeed(dir, 0x11);
        var otherJwk = dir.File("other.jwk");
        File.WriteAllText(otherJwk, PrivateJwkFromSeed(dir, otherSeed));
        var badKidJwk = dir.File("bad-kid.jwk");
        File.WriteAllText(badKidJwk, File.ReadAllText(otherJwk).Replace("\"kid\":\"", "\"kid\":\"x", StringComparison.Ordinal));
        var revokedRecord = dir.File("revoked.json");
        File.WriteAllText(revokedRecord, CliHarness.RunRust("portable", "websign-webkey", "--jwk", otherJwk, "--state", "revoked", "--revoked-at", "2026-01-01T00:00:00Z", "--revocation-reason", "compromised").Stdout);
        var notJson = dir.File("not.json");
        File.WriteAllText(notJson, "not json");
        var out1 = dir.File("out1");

        AssertSameError("portable", "websign-verify", unsigned, "--key-jwk", otherJwk);
        AssertSameError("portable", "websign-verify", signed, "--key-jwk", otherJwk);
        AssertSameError("portable", "websign-verify", signed, "--key-jwk", badKidJwk);
        AssertSameError("portable", "websign-verify", signed, "--key-jwk", revokedRecord);
        AssertSameError("portable", "websign-verify", signed, "--key-jwk", notJson);
        AssertSameError("portable", "websign-verify", signed);
        AssertSameError("portable", "websign-verify", signed, "--key-jwk", otherJwk, "--online");
        AssertSameError("portable", "websign-inspect", unsigned);
        AssertSameError("portable", "websign-inspect", notPe);
        AssertSameError("portable", "websign-remove", unsigned, "-o", out1);
        AssertSameError("portable", "websign-remove", signed);
        AssertSameError("portable", "websign-sign", unsigned, "-o", out1, "--in-place", "--key-raw", seed, "--key-domain", "example.com");
        AssertSameError("portable", "websign-sign", unsigned, "--key-raw", seed, "--key-domain", "example.com");
        AssertSameError("portable", "websign-sign", unsigned, "-o", out1, "--key-domain", "example.com");
        AssertSameError("portable", "websign-sign", unsigned, "-o", out1, "--key-raw", seed, "--key-jwk", otherJwk, "--key-domain", "example.com");
        AssertSameError("portable", "websign-sign", unsigned, "-o", out1, "--ephemeral", "--key-domain", "example.com");
        AssertSameError("portable", "websign-sign", unsigned, "-o", out1, "--key-raw", seed, "--public-output", dir.File("p.jwk"), "--key-domain", "example.com");
        AssertSameError("portable", "websign-sign", unsigned, "-o", out1, "--key-raw", seed, "--key-domain", "192.168.1.1");
        AssertSameError("portable", "websign-sign", unsigned, "-o", out1, "--key-raw", seed, "--key-domain", "bad_domain.com");
        AssertSameError("portable", "websign-sign", unsigned, "-o", out1, "--key-raw", unsigned, "--key-domain", "example.com");
        AssertSameError("portable", "websign-sign", unsigned, "-o", out1, "--key-jwk", badKidJwk, "--key-domain", "example.com");
        AssertSameError("portable", "websign-sign", notPe, "-o", out1, "--key-raw", seed, "--key-domain", "example.com");
        AssertSameError("portable", "websign-webkey", "--jwk", otherJwk, "--revoked-at", "2026-01-01T00:00:00Z");
        AssertSameError("portable", "websign-webkey", "--jwk", otherJwk, "--state", "revoked");
        AssertSameError("portable", "websign-webkey", "--jwk", otherJwk, "--state", "revoked", "--revoked-at", "yesterday", "--revocation-reason", "policy");
        AssertSameError("portable", "websign-webkey", "--jwk", badKidJwk);
        AssertSameError("portable", "websign-webkey", "--jwk", notJson);
        Assert.False(File.Exists(out1));
    }

    /// <summary>
    /// Edge cases: a WebSign attribute in a second PKCS#7 entry, extra unauthenticated attributes (sorted and not),
    /// non-DER attributes, PE headers without a security directory, off-curve keys and a clashing <c>--public-output</c>.
    /// </summary>
    [SkippableFact]
    public void EdgeCaseInputsMatch()
    {
        RustTool.Require();
        using var dir = new TempDir();
        var seed = WriteSeed(dir);
        var signedPe = Fixtures.Bytes("generated-signed/pe/tiny64-pe-alias.dll");
        var unsignedPe = Fixtures.Bytes("generated-unsigned/pe/tiny64-pe-alias.dll");
        var pkcs7 = WebSignTestPe.EntryBodies(signedPe)[0];
        var payload = WebSignTestPe.SamplePayload();
        var small = WebSignTestPe.TestAttribute(1, 4);
        var big = WebSignTestPe.TestAttribute(2, 2000);
        string Write(string name, byte[] bytes)
        {
            var path = dir.File(name);
            File.WriteAllBytes(path, bytes);
            return path;
        }

        // Sign and remove byte-identically.
        var inputs = new Dictionary<string, byte[]>
        {
            ["stray.dll"] = WebSignTestPe.WithPkcs7Entries(signedPe, pkcs7, WebSignFormat.EmbedPayloadInPkcs7(pkcs7, payload)),
            ["sorted.dll"] = WebSignTestPe.WithPkcs7Entries(signedPe, WebSignTestPe.WithUnsignedAttrs(pkcs7, small, big)),
            ["unsorted.dll"] = WebSignTestPe.WithPkcs7Entries(signedPe, WebSignTestPe.WithUnsignedAttrs(pkcs7, big, small)),
        };
        foreach (var (name, bytes) in inputs)
        {
            var (rustOut, _) = SignBoth(dir, Write(name, bytes), name, "--key-raw", seed, "--key-domain", "example.com");
            CliHarness.AssertSameOutput("portable", "websign-inspect", rustOut, "--json");
            var rustRemoved = dir.File($"rust-removed-{name}");
            var managedRemoved = dir.File($"managed-removed-{name}");
            Ok(CliHarness.RunRust("portable", "websign-remove", rustOut, "-o", rustRemoved), $"rust websign-remove {name}");
            Ok(CliHarness.RunManaged("portable", "websign-remove", rustOut, "-o", managedRemoved), $"managed websign-remove {name}");
            Assert.Equal(File.ReadAllBytes(rustRemoved), File.ReadAllBytes(managedRemoved));
        }

        var stray = dir.File("stray.dll");
        AssertSameError("portable", "websign-inspect", stray);

        // Non-DER WebSign attributes.
        static byte[] Tlv(byte tag, byte[] content) => [tag, .. Devolutions.Psign.Core.Asn1.Der.EncodeLength(content.Length), .. content];
        byte[] Attribute(byte[] value) => Tlv(0x30, [.. WebSignFormat.AttributeOidDer, .. Tlv(0x31, value)]);
        foreach (var (name, value) in new[] { ("long-form.dll", (byte[])[0x04, 0x83, 0x00, 0x01, 0x60, .. payload]), ("trailing.dll", Tlv(0xA0, [.. Tlv(0x04, payload), 0x05, 0x00])) })
        {
            var path = Write(name, WebSignTestPe.WithPkcs7Entries(signedPe, WebSignTestPe.WithUnsignedAttrs(pkcs7, Attribute(value))));
            AssertSameError("portable", "websign-inspect", path);
        }

        // PE headers without a usable security directory.
        var (peOffset, optional, dataDirs) = WebSignTestPe.HeaderOffsets(unsignedPe);
        var headers = new Dictionary<string, byte[]>
        {
            ["few-dirs.dll"] = WebSignTestPe.Patched(unsignedPe, dataDirs - 4, 4, 4),
            ["short-optional.dll"] = WebSignTestPe.Patched(unsignedPe, peOffset + 20, (uint)(dataDirs + 39 - optional), 2),
            ["far-lfanew.dll"] = WebSignTestPe.Patched(unsignedPe, 0x3C, 0xFFFF_FFF0, 4),
        };
        var out1 = dir.File("out1");
        foreach (var (name, bytes) in headers)
        {
            var path = Write(name, bytes);
            AssertSameError("portable", "websign-sign", path, "-o", out1, "--key-raw", seed, "--key-domain", "example.com");
            AssertSameError("portable", "websign-inspect", path);
        }

        // Off-curve key and a --public-output that would overwrite the signed PE.
        var x = WebSignTestPe.OffCurvePublicKey();
        var offCurve = dir.File("off-curve.jwk");
        File.WriteAllText(offCurve, $"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{WebSignFormat.Base64UrlEncode(x)}\",\"kid\":\"{WebSignFormat.JwkThumbprintB64(x)}\"}}");
        var signed = dir.File("rust-sorted.dll");
        AssertSameError("portable", "websign-verify", signed, "--key-jwk", offCurve);
        AssertSameError("portable", "websign-webkey", "--jwk", offCurve);
        var unsigned = Fixtures.Path("generated-unsigned/pe/tiny64-pe-alias.dll");
        AssertSameError("portable", "websign-sign", unsigned, "-o", out1, "--ephemeral", "--public-output", out1, "--key-domain", "example.com");
        Assert.False(File.Exists(out1));
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    [SkippableFact]
    public void ManagedOnlineVerificationUsesTheWellKnownUrl()
    {
        using var dir = new TempDir();
        var seed = WriteSeed(dir);
        var signed = dir.File("signed.dll");
        Ok(CliHarness.RunManaged("portable", "websign-sign", Fixtures.Path("generated-unsigned/pe/tiny64-pe-alias.dll"), "-o", signed, "--key-raw", seed, "--key-domain", "keys.example.com"), "managed websign-sign");
        var privateJwk = dir.File("private.jwk");
        File.WriteAllText(privateJwk, PrivateJwkFromSeed(dir, seed));
        var record = CliHarness.RunManaged("portable", "websign-webkey", "--jwk", privateJwk).Stdout;
        Uri? requested = null;
        using var handler = new StubHandler(request =>
        {
            requested = request.RequestUri;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(record, Encoding.UTF8, "application/json") };
        });
        var result = CliHarness.WithSigningHttpHandler(handler, () => CliHarness.RunManaged("portable", "websign-verify", signed, "--online"));
        Ok(result, "managed websign-verify --online");
        var kid = Norm(result.Stdout).Split('\n')[1]["kid: ".Length..];
        var url = $"https://keys.example.com/.well-known/webkeys/v1/{kid}";
        Assert.Equal(url, requested?.ToString());
        Assert.Equal($"signature: valid\nkid: {kid}\nkey_domain: keys.example.com\ncarrier: unsigned-entry\nkey_source: online\nwebkey_url: {url}\n", Norm(result.Stdout));

        using var gone = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        var missing = CliHarness.WithSigningHttpHandler(gone, () => CliHarness.RunManaged("portable", "websign-verify", signed, "--online"));
        Assert.NotEqual(0, missing.ExitCode);
        Assert.Contains($"no key record exists for kid {kid} (HTTP 404)", missing.Stderr, StringComparison.Ordinal);
    }
}
