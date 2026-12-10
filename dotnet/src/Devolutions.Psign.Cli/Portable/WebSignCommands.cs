using System.Text;
using Devolutions.Psign.Cli.Framework;
using Devolutions.Psign.Core;
using Devolutions.Psign.WebSign;

namespace Devolutions.Psign.Cli.Portable;

/// <summary>
/// <c>websign-*</c> portable commands (port of <c>src/portable_websign.rs</c>): WebSign Ed25519 PE signatures bound to a
/// key domain. Output and error text match the Rust tool.
/// </summary>
internal static class WebSignCommands
{
    private static readonly string[] StateValues = ["active", "revoked"];

    public static void Register(CommandSpec portable)
    {
        portable.Sub("websign-keygen", "Generate a WebSign Ed25519 key pair as JWKs.", c =>
        {
            c.Value("output", "PATH", "Write the private JWK (`kty`, `crv`, `x`, `kid`, `d`) here.").WithShort('o').Req();
            c.Value("public-output", "PATH", "Write the public JWK here (default: print it on stdout).").WithShort('p');
            c.Handler = p =>
            {
                using var key = WebSignSigningKey.Generate();
                var privateJwk = key.PrivateJwkJson();
                Output.WriteFile(p.Required("output"), Encoding.UTF8.GetBytes(privateJwk));
                var publicJwk = key.PublicJwk.ToJson();
                if (p.Value("public-output") is { } publicPath)
                {
                    Output.WriteFile(publicPath, Encoding.UTF8.GetBytes(publicJwk));
                }
                else
                {
                    Output.Line(publicJwk);
                }

                return 0;
            };
        });

        portable.Sub("websign-webkey", "Build a WebSign key record for /.well-known/webkeys/v1/<kid>.", c =>
        {
            c.Value("jwk", "PATH", "Public or private JWK file (a private JWK's `d` is never copied into the record).").Req();
            c.Value("output", "PATH", "Write the key record here (default: stdout).").WithShort('o');
            c.Value("description", null, "Optional informational top-level `description`.");
            c.Choice("state", StateValues, "active");
            c.Value("revoked-at", "RFC3339", "RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`); required with `--state revoked`.");
            c.Choice("revocation-reason", WebSignFormat.RevocationReasons, null, "Required with `--state revoked`.");
            c.Handler = p =>
            {
                var text = ReadText(p.Required("jwk"));
                SortedDictionary<string, System.Text.Json.JsonElement> obj;
                try
                {
                    obj = WebSignFormat.ParseJsonObject(text, "JWK");
                }
                catch (PsignException)
                {
                    throw new PsignException("websign-webkey: invalid JWK JSON");
                }

                var jwk = PeCommands.Wrap("websign-webkey", () => WebSignFormat.ParseJwkObject(obj, "d"));
                if (obj.ContainsKey("d"))
                {
                    // Validate the private half too, so a mismatched x/d pair is never published.
                    PeCommands.Wrap("websign-webkey", () => WebSignSigningKey.FromPrivateJwkJson(text).Dispose());
                }

                var revokedAt = p.Value("revoked-at");
                var reason = p.Value("revocation-reason");
                WebKeyRecord record;
                if (p.Required("state") == "active")
                {
                    if (revokedAt is not null || reason is not null)
                    {
                        throw new PsignException("websign-webkey: revocation fields are only valid with --state revoked");
                    }

                    record = new WebKeyRecord(jwk, "active", null, null, p.Value("description"));
                }
                else
                {
                    if (revokedAt is null || reason is null)
                    {
                        throw new PsignException("websign-webkey: --state revoked requires --revoked-at and --revocation-reason");
                    }

                    PeCommands.Wrap("websign-webkey", () => WebSignFormat.ValidateRfc3339Utc(revokedAt));
                    record = new WebKeyRecord(jwk, "revoked", revokedAt, reason, p.Value("description"));
                }

                var json = record.ToJson();
                if (p.Value("output") is { } outPath)
                {
                    Output.WriteFile(outPath, Encoding.UTF8.GetBytes(json));
                }
                else
                {
                    Output.Line(json);
                }

                return 0;
            };
        });

        portable.Sub("websign-sign", "Add a WebSign Ed25519 signature bound to a key domain to a PE file.", c =>
        {
            c.Positional("path", valueName: "PATH", help: "PE file to sign (Authenticode-signed or unsigned).");
            c.Value("output", "PATH", "Write the signed file here.").WithShort('o');
            c.Flag("in-place", "Replace the input file.");
            c.Value("key-jwk", "PATH", "Private JWK file.");
            c.Value("key-raw", "PATH", "Raw key file: 32-byte seed or 64-byte `seed || public key`.");
            c.Flag("ephemeral", "Sign with a one-time key that is never written to disk; requires `--public-output`.");
            c.Value("public-output", "PATH", "With `--ephemeral`: write the one-time public JWK here.");
            c.Value("key-domain", "HOST", "Domain that hosts the key record (lowercased; must be a canonical ASCII hostname).").Req();
            c.Handler = p =>
            {
                var path = p.Pos("path")!;
                var target = OutputTarget("websign-sign", path, p.Value("output"), p.Flag("in-place"));
                var keyJwk = p.Value("key-jwk");
                var keyRaw = p.Value("key-raw");
                bool ephemeral = p.Flag("ephemeral");
                var publicOutput = p.Value("public-output");
                int sources = (keyJwk is not null ? 1 : 0) + (keyRaw is not null ? 1 : 0) + (ephemeral ? 1 : 0);
                if (sources != 1)
                {
                    throw new PsignException("websign-sign: specify exactly one of --key-jwk, --key-raw or --ephemeral");
                }

                if (ephemeral != (publicOutput is not null))
                {
                    throw new PsignException("websign-sign: --ephemeral and --public-output must be used together");
                }

                if (publicOutput is not null && string.Equals(publicOutput, target, StringComparison.Ordinal))
                {
                    throw new PsignException("websign-sign: --public-output must differ from the signed PE path");
                }

                string keyDomain;
                try
                {
                    keyDomain = WebSignFormat.CanonicalizeKeyDomain(p.Required("key-domain"));
                }
                catch (PsignException e)
                {
                    throw new PsignException($"websign-sign: --key-domain: {e.Message}");
                }

                WebSignSigningKey key;
                if (keyJwk is not null)
                {
                    var text = ReadText(keyJwk);
                    key = PeCommands.Wrap("websign-sign --key-jwk", () => WebSignSigningKey.FromPrivateJwkJson(text));
                }
                else if (keyRaw is not null)
                {
                    var bytes = Output.ReadFile(keyRaw);
                    try
                    {
                        key = PeCommands.Wrap("websign-sign --key-raw", () => WebSignSigningKey.FromRawBytes(bytes));
                    }
                    finally
                    {
                        System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes);
                    }
                }
                else
                {
                    key = WebSignSigningKey.Generate();
                }

                WebSignSignedPe signed;
                string publicJwk;
                using (key)
                {
                    var pe = Output.ReadFile(path);
                    signed = PeCommands.Wrap("websign-sign", () => WebSignSigner.SignPe(pe, key, keyDomain));
                    publicJwk = key.PublicJwk.ToJson();
                }

                // Signed PE first: a failed write must not leave a published-looking key for no file.
                Output.WriteFile(target, signed.Image);
                if (publicOutput is not null)
                {
                    Output.WriteFile(publicOutput, Encoding.UTF8.GetBytes(publicJwk));
                }

                Output.Line($"kid: {signed.Payload.KidB64}");
                Output.Line($"key_domain: {signed.Payload.KeyDomain}");
                Output.Line($"webkey_url: {WebSignFormat.WebKeyUrl(signed.Payload.KeyDomain, signed.Payload.KidB64)}");
                Output.Line($"Signed PE written to {target}");
                return 0;
            };
        });

        portable.Sub("websign-inspect", "Print the WebSign payload embedded in a PE file.", c =>
        {
            c.Positional("path", valueName: "PATH");
            c.Flag("json", "Print one JSON object instead of `name: value` lines.");
            c.Handler = p =>
            {
                var path = p.Pos("path")!;
                var pe = Output.ReadFile(path);
                var extracted = ExtractOrFail("websign-inspect", path, pe);
                var payload = extracted.Payload;
                var url = WebSignFormat.WebKeyUrl(payload.KeyDomain, payload.KidB64);
                var carrier = CarrierText(extracted.Carrier);
                var signature = Convert.ToHexStringLower(payload.Signature);
                if (p.Flag("json"))
                {
                    Output.Line(
                        $"{{\"format_version\":{extracted.FormatVersion},\"carrier\":{JsonString(carrier)},\"signature\":{JsonString(signature)},"
                        + $"\"kid\":{JsonString(payload.KidB64)},\"key_domain\":{JsonString(payload.KeyDomain)},\"webkey_url\":{JsonString(url)}}}");
                }
                else
                {
                    Output.Line($"format_version: {extracted.FormatVersion}");
                    Output.Line($"carrier: {carrier}");
                    Output.Line($"signature: {signature}");
                    Output.Line($"kid: {payload.KidB64}");
                    Output.Line($"key_domain: {payload.KeyDomain}");
                    Output.Line($"webkey_url: {url}");
                }

                return 0;
            };
        });

        portable.Sub("websign-verify", "Verify a PE file's WebSign signature against a JWK, key record or the published key record.", c =>
        {
            c.Positional("path", valueName: "PATH");
            c.Value("key-jwk", "PATH", "Verify against this key: a public JWK, a private JWK or a key record (which must be active).");
            c.Flag("online", "Fetch the key record from `https://<key_domain>/.well-known/webkeys/v1/<kid>`.");
            c.Handler = p =>
            {
                var path = p.Pos("path")!;
                var context = $"websign-verify {path}";
                var keyJwk = p.Value("key-jwk");
                bool online = p.Flag("online");
                if ((keyJwk is not null ? 1 : 0) + (online ? 1 : 0) != 1)
                {
                    throw new PsignException("websign-verify: specify exactly one of --key-jwk or --online");
                }

                var pe = Output.ReadFile(path);
                WebSignVerification verification;
                string keySource;
                string? url = null;
                if (keyJwk is not null)
                {
                    var text = ReadText(keyJwk);
                    var (jwk, record) = PeCommands.Wrap($"websign-verify --key-jwk {keyJwk}", () => WebSignFormat.ParseVerificationKeyJson(text));
                    verification = PeCommands.Wrap(context, () => WebSignFormat.Verify(pe, jwk.PublicKey));
                    keySource = record is not null ? "webkey-record" : "jwk";
                }
                else
                {
                    var result = PeCommands.Wrap(context, () => WebSignSigner.VerifyPeOnline(pe, SigningCommands.HttpHandlerFactory?.Invoke()));
                    verification = result.Verification;
                    keySource = "online";
                    url = result.Url;
                }

                var payload = verification.Extracted.Payload;
                Output.Line("signature: valid");
                Output.Line($"kid: {payload.KidB64}");
                Output.Line($"key_domain: {payload.KeyDomain}");
                Output.Line($"carrier: {CarrierText(verification.Extracted.Carrier)}");
                Output.Line($"key_source: {keySource}");
                if (url is not null)
                {
                    Output.Line($"webkey_url: {url}");
                }

                return 0;
            };
        });

        portable.Sub("websign-remove", "Remove WebSign signatures from a PE file.", c =>
        {
            c.Positional("path", valueName: "PATH");
            c.Value("output", "PATH", "Write the result here.").WithShort('o');
            c.Flag("in-place", "Replace the input file.");
            c.Handler = p =>
            {
                var path = p.Pos("path")!;
                var target = OutputTarget("websign-remove", path, p.Value("output"), p.Flag("in-place"));
                var pe = Output.ReadFile(path);
                var (image, removed) = PeCommands.Wrap($"websign-remove {path}", () => WebSignFormat.Remove(pe));
                if (!removed)
                {
                    throw new PsignException($"websign-remove {path}", new WebSignVerifyException(WebSignVerifyErrorKind.NotSigned));
                }

                Output.WriteFile(target, image);
                Output.Line($"WebSign removed; written to {target}");
                return 0;
            };
        });
    }

    private static string ReadText(string path)
    {
        var bytes = Output.ReadFile(path);
        try
        {
            return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            throw new PsignException($"read {path}", new PsignException("stream did not contain valid UTF-8"));
        }
    }

    private static string OutputTarget(string command, string input, string? output, bool inPlace) => (output, inPlace) switch
    {
        (not null, true) => throw new PsignException($"{command}: use either --output or --in-place, not both"),
        (not null, false) => output,
        (null, true) => input,
        _ => throw new PsignException($"{command}: --output is required unless --in-place is set"),
    };

    private static ExtractedWebSign ExtractOrFail(string command, string path, byte[] pe) =>
        PeCommands.Wrap($"{command} {path}", () => WebSignFormat.Extract(pe))
        ?? throw new PsignException($"{command} {path}", new WebSignVerifyException(WebSignVerifyErrorKind.NotSigned));

    private static string CarrierText(WebSignCarrier carrier) =>
        carrier == WebSignCarrier.UnsignedEntry ? "unsigned-entry" : "pkcs7-attribute";

    private static string JsonString(string value) => Devolutions.Psign.Core.Json.RustJson.String(value);
}
