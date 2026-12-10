using System.Security.Cryptography;
using System.Text.Json;
using Devolutions.Psign.Core;

namespace Devolutions.Psign.WebSign;

/// <summary>An Ed25519 WebSign signing key (Rust <c>psign_websign::WebSignSigningKey</c>).</summary>
public sealed class WebSignSigningKey : IDisposable
{
    private readonly byte[] _seed;

    private WebSignSigningKey(byte[] seed)
    {
        _seed = seed;
        PublicKey = Ed25519.PublicKeyFromSeed(seed);
    }

    /// <summary>Raw Ed25519 public key.</summary>
    public byte[] PublicKey { get; }

    /// <summary>Public JWK (with kid).</summary>
    public WebSignPublicJwk PublicJwk => WebSignPublicJwk.FromPublicKey(PublicKey);

    /// <summary>Generate a fresh key from the OS CSPRNG.</summary>
    public static WebSignSigningKey Generate() => new(RandomNumberGenerator.GetBytes(32));

    /// <summary>Build a key from its 32-byte RFC 8032 seed.</summary>
    public static WebSignSigningKey FromSeed(ReadOnlySpan<byte> seed) =>
        seed.Length == 32 ? new WebSignSigningKey(seed.ToArray()) : throw new ArgumentException("Ed25519 seed must be 32 bytes");

    /// <summary>Raw key bytes: 32-byte seed or 64-byte <c>seed || public key</c>.</summary>
    public static WebSignSigningKey FromRawBytes(ReadOnlySpan<byte> bytes)
    {
        switch (bytes.Length)
        {
            case 32:
                return FromSeed(bytes);
            case 64:
                var key = FromSeed(bytes[..32]);
                if (!key.PublicKey.AsSpan().SequenceEqual(bytes[32..]))
                {
                    key.Dispose();
                    throw new PsignException("raw key public half does not match the public key derived from its seed");
                }

                return key;
            default:
                throw new PsignException($"raw key must be a 32-byte seed or a 64-byte seed||public key (got {bytes.Length} bytes)");
        }
    }

    /// <summary>Load a private JWK (exactly <c>kty, crv, x, kid, d</c>).</summary>
    public static WebSignSigningKey FromPrivateJwkJson(string json)
    {
        var obj = WebSignFormat.ParseJsonObject(json, "JWK");
        if (!obj.ContainsKey("d"))
        {
            throw new PsignException("private JWK must contain d");
        }

        var jwk = WebSignFormat.ParseJwkObject(obj, "d");
        var dElement = obj["d"];
        if (dElement.ValueKind != JsonValueKind.String)
        {
            throw new PsignException("JWK member \"d\" must be a string");
        }

        byte[] d;
        try
        {
            d = WebSignFormat.Base64UrlDecode(dElement.GetString()!);
        }
        catch (PsignException)
        {
            throw new PsignException("JWK d must be base64url");
        }

        try
        {
            if (d.Length != 32)
            {
                throw new PsignException("JWK d must decode to a 32-byte seed");
            }

            var key = FromSeed(d);
            if (!key.PublicKey.AsSpan().SequenceEqual(jwk.PublicKey))
            {
                key.Dispose();
                throw new PsignException("JWK x does not match the public key derived from d");
            }

            return key;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(d);
        }
    }

    /// <summary>Private JWK JSON in the reference member order <c>kty, crv, x, kid, d</c>.</summary>
    public string PrivateJwkJson()
    {
        var jwk = PublicJwk;
        return $"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{WebSignFormat.Base64UrlEncode(PublicKey)}\",\"kid\":\"{jwk.Kid}\",\"d\":\"{WebSignFormat.Base64UrlEncode(_seed)}\"}}";
    }

    /// <summary>Deterministic RFC 8032 signature.</summary>
    public byte[] Sign(ReadOnlySpan<byte> message) => Ed25519.Sign(_seed, message);

    public void Dispose() => CryptographicOperations.ZeroMemory(_seed);
}

/// <summary>Result of <see cref="WebSignSigner.SignPe"/>.</summary>
public sealed record WebSignSignedPe(byte[] Image, WebSignPayload Payload, byte[] Digest);

/// <summary>WebSign PE signing and HTTPS key-record retrieval (Rust <c>psign_websign</c>).</summary>
public static class WebSignSigner
{
    /// <summary>Largest key-record body accepted from the network.</summary>
    public const int WebKeyMaxBytes = 64 * 1024;

    /// <summary>Build the payload for an already-final image digest.</summary>
    public static WebSignPayload PayloadForDigest(byte[] digest, WebSignSigningKey key, string keyDomain)
    {
        var domain = WebSignFormat.CanonicalizeKeyDomain(keyDomain);
        var message = WebSignFormat.SignedMessage(digest, domain);
        return new WebSignPayload(key.Sign(message), WebSignFormat.JwkThumbprint(key.PublicKey), domain);
    }

    /// <summary>WebSign-sign a PE (signed or unsigned); the result is re-verified before it is returned.</summary>
    public static WebSignSignedPe SignPe(byte[] pe, WebSignSigningKey key, string keyDomain)
    {
        var prepared = WebSignFormat.PrepareForSigning(pe);
        var digest = WebSignFormat.PeDigest(prepared);
        var payload = PayloadForDigest(digest, key, keyDomain);
        var image = WebSignFormat.Embed(prepared, payload.ToBytes());
        try
        {
            WebSignFormat.Verify(image, key.PublicKey);
        }
        catch (PsignException e)
        {
            throw new PsignException("internal error: freshly WebSign-signed image does not verify", e);
        }

        return new WebSignSignedPe(image, payload, digest);
    }

    /// <summary>Fetch and validate the key record for <paramref name="kid"/> from <paramref name="domain"/> over HTTPS.</summary>
    public static WebKeyRecord FetchWebKeyRecord(string domain, string kid, HttpMessageHandler? handler = null) =>
        FetchWebKeyRecordFromUrl(WebSignFormat.WebKeyUrl(domain, kid), kid, handler);

    /// <summary>Fetch a key record from an explicit URL (no redirects, bounded body, no caching).</summary>
    public static WebKeyRecord FetchWebKeyRecordFromUrl(string url, string kid, HttpMessageHandler? handler = null)
    {
        using var client = handler is null
            ? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(30) }
            : new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(30) };
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.UserAgent.ParseAdd("psign");
        // HttpClient.Timeout stops at the response headers; this deadline also bounds the body read.
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        HttpResponseMessage response;
        try
        {
            // Async send blocked on: injected handlers (tests, proxies) need not implement the synchronous Send path.
            response = client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).GetAwaiter().GetResult();
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or InvalidOperationException)
        {
            throw new PsignException($"fetch key record {url}", e);
        }

        using (response)
        {
            byte[] body;
            try
            {
                using var stream = response.Content.ReadAsStreamAsync(deadline.Token).GetAwaiter().GetResult();
                using var buffer = new MemoryStream();
                var chunk = new byte[8192];
                int read;
                while ((read = stream.ReadAsync(chunk, deadline.Token).AsTask().GetAwaiter().GetResult()) > 0)
                {
                    buffer.Write(chunk, 0, read);
                    if (buffer.Length > WebKeyMaxBytes)
                    {
                        throw new PsignException($"key record {url} exceeds {WebKeyMaxBytes} bytes");
                    }
                }

                body = buffer.ToArray();
            }
            catch (Exception e) when (e is IOException or HttpRequestException or OperationCanceledException)
            {
                throw new PsignException($"read key record {url}", e);
            }

            // The raw header, like Rust: the typed ContentType is null when a parameter fails to parse.
            var contentType = response.Content.Headers.NonValidated.TryGetValues("Content-Type", out var values)
                ? values.FirstOrDefault()
                : null;
            try
            {
                return WebSignFormat.InterpretWebKeyResponse((int)response.StatusCode, contentType, body, kid);
            }
            catch (PsignException e)
            {
                throw new PsignException($"key record {url}", e);
            }
        }
    }

    /// <summary>Online verification result.</summary>
    public sealed record OnlineVerification(WebSignVerification Verification, WebKeyRecord Record, string Url);

    /// <summary>Extract, fetch the key record for the embedded domain and kid, require it active, then verify.</summary>
    public static OnlineVerification VerifyPeOnline(byte[] pe, HttpMessageHandler? handler = null)
    {
        var extracted = WebSignFormat.Extract(pe) ?? throw new WebSignVerifyException(WebSignVerifyErrorKind.NotSigned);
        var kid = extracted.Payload.KidB64;
        var url = WebSignFormat.WebKeyUrl(extracted.Payload.KeyDomain, kid);
        var record = FetchWebKeyRecordFromUrl(url, kid, handler);
        record.EnsureActive();
        return new OnlineVerification(WebSignFormat.Verify(pe, record.Jwk.PublicKey), record, url);
    }
}
