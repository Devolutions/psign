using System.Buffers.Binary;
using System.Net;
using System.Text;
using Devolutions.Psign.Core;
using Devolutions.Psign.Core.Pe;
using Devolutions.Psign.WebSign;
using Xunit;

namespace Devolutions.Psign.Tests.WebSign;

/// <summary>
/// WebSign (Ed25519 PE signatures bound to a key domain): payload / carrier encodings, the reference implementation's
/// fixture (<c>tests/fixtures/websign</c>, shared with Rust <c>tests/websign.rs</c>), signing round trips over unsigned
/// and Authenticode-signed PEs, tamper detection, JWK and key-record validation, and online verification over an
/// injected HTTP handler.
/// </summary>
public class WebSignTests
{
    private const string ReferenceSigned = "websign/reference-hello-signed.exe";
    private const string ReferenceKid = "Dv79_-A3-grnUj2SaMuyaPPoFi0jfNSP-L5mypBL59k";
    private const string ReferenceX = "K3uMHmMe8uzykBfUCnDUtQfIz4DzSeBwDSJs4sgGqOI";
    private const string UnsignedPe = "generated-unsigned/pe/tiny64-pe-alias.dll";
    private const string AuthenticodePe = "generated-signed/pe/tiny64-pe-alias.dll";

    private static WebSignSigningKey TestKey(byte fill = 0x42) => WebSignSigningKey.FromSeed(Enumerable.Repeat(fill, 32).ToArray());

    /// <summary>The reference fixture with its WebSign entry removed (the original unsigned hello.exe).</summary>
    private static byte[] ReferenceUnsigned()
    {
        var (image, removed) = WebSignFormat.Remove(Fixtures.Bytes(ReferenceSigned));
        Assert.True(removed);
        return image;
    }

    private static void AssertVerifyError(WebSignVerifyErrorKind kind, Action action)
    {
        var e = Assert.Throws<WebSignVerifyException>(action);
        Assert.Equal(kind, e.Kind);
    }

    // ----- encodings

    [Fact]
    public void Base64UrlIsStrict()
    {
        Assert.Equal("AQID", WebSignFormat.Base64UrlEncode([1, 2, 3]));
        Assert.Equal("_-8", WebSignFormat.Base64UrlEncode([0xFF, 0xEF]));
        Assert.Equal(new byte[] { 0xFF, 0xEF }, WebSignFormat.Base64UrlDecode("_-8"));
        Assert.Throws<PsignException>(() => WebSignFormat.Base64UrlDecode("_-8="));
        Assert.Throws<PsignException>(() => WebSignFormat.Base64UrlDecode("/+8"));
        Assert.Throws<PsignException>(() => WebSignFormat.Base64UrlDecode("_-9")); // non-canonical trailing bits
        Assert.Throws<PsignException>(() => WebSignFormat.Base64UrlDecode("A"));
    }

    [Fact]
    public void JwkThumbprintMatchesRfc8037()
    {
        var x = WebSignFormat.Base64UrlDecode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
        Assert.Equal("{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}", WebSignFormat.JwkThumbprintInput(x));
        Assert.Equal("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", WebSignFormat.JwkThumbprintB64(x));
        Assert.Equal(ReferenceKid, WebSignFormat.JwkThumbprintB64(WebSignFormat.Base64UrlDecode(ReferenceX)));
    }

    [Theory]
    [InlineData("example.com")]
    [InlineData("a.b-c.d0")]
    [InlineData("localhost")]
    [InlineData("xn--bcher-kva.example")]
    [InlineData("1.2.3.4.example")]
    public void ValidKeyDomains(string domain)
    {
        WebSignFormat.ValidateKeyDomain(domain);
        var field = WebSignFormat.KeyDomainField(domain);
        Assert.Equal(256, field.Length);
        Assert.Equal(domain, WebSignFormat.ParseKeyDomainField(field));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Example.com")]
    [InlineData("example.com.")]
    [InlineData(".example.com")]
    [InlineData("exa mple.com")]
    [InlineData("-example.com")]
    [InlineData("example-.com")]
    [InlineData("ex_ample.com")]
    [InlineData("bücher.example")]
    [InlineData("192.168.0.1")]
    [InlineData("a..b")]
    public void InvalidKeyDomains(string domain) => Assert.Throws<PsignException>(() => WebSignFormat.ValidateKeyDomain(domain));

    [Fact]
    public void KeyDomainLengthLimits()
    {
        var label63 = new string('a', 63);
        Assert.Throws<PsignException>(() => WebSignFormat.ValidateKeyDomain(new string('a', 64) + ".com"));
        var max = string.Join('.', label63, label63, label63, new string('a', 61)); // 253 bytes
        Assert.Equal(253, max.Length);
        WebSignFormat.ValidateKeyDomain(max);
        Assert.Throws<PsignException>(() => WebSignFormat.ValidateKeyDomain(max + "a"));
        Assert.Equal("example.com", WebSignFormat.CanonicalizeKeyDomain("EXAMPLE.Com"));
    }

    [Fact]
    public void KeyDomainFieldRejectsNonCanonicalPadding()
    {
        var field = WebSignFormat.KeyDomainField("example.com");
        field[200] = 1;
        Assert.Throws<PsignException>(() => WebSignFormat.ParseKeyDomainField(field));
        Assert.Throws<PsignException>(() => WebSignFormat.ParseKeyDomainField(new byte[256]));
    }

    [Fact]
    public void SignedMessageIsDigestThenDomainField()
    {
        var digest = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var message = WebSignFormat.SignedMessage(digest, "example.com");
        Assert.Equal(288, message.Length);
        Assert.Equal(digest, message[..32]);
        Assert.Equal(WebSignFormat.KeyDomainField("example.com"), message[32..]);
    }

    [Fact]
    public void AttributeOidEncoding()
    {
        var der = WebSignFormat.AttributeDer(new byte[WebSignFormat.PayloadLength]);
        Assert.Equal(0x30, der[0]);
        Assert.True(der.AsSpan().IndexOf(WebSignFormat.AttributeOidDer) > 0);
        Assert.Equal("2B0601040184832A0101", Convert.ToHexString(WebSignFormat.AttributeOidDer[2..]));
    }

    // ----- reference fixture

    [Fact]
    public void ReferenceFixturePayloadAndDigestParity()
    {
        var pe = Fixtures.Bytes(ReferenceSigned);
        var extracted = WebSignFormat.Extract(pe);
        Assert.NotNull(extracted);
        Assert.Equal(1, extracted.FormatVersion);
        Assert.Equal(WebSignCarrier.UnsignedEntry, extracted.Carrier);
        Assert.Equal(ReferenceKid, extracted.Payload.KidB64);
        Assert.Equal("sherief.fyi", extracted.Payload.KeyDomain);

        // The fixture was produced by an earlier revision of the reference tool that signed the bare digest; the
        // digest-only check proves byte-for-byte digest parity, and current-spec verification must reject it.
        var publicKey = WebSignFormat.Base64UrlDecode(ReferenceX);
        Assert.True(Ed25519.Verify(publicKey, WebSignFormat.PeDigest(pe), extracted.Payload.Signature));
        AssertVerifyError(WebSignVerifyErrorKind.BadSignature, () => WebSignFormat.Verify(pe, publicKey));
    }

    [Fact]
    public void ReferenceFixtureUnsignedEntryRoundTripsByteForByte()
    {
        var pe = Fixtures.Bytes(ReferenceSigned);
        var extracted = WebSignFormat.Extract(pe)!;
        var rebuilt = WebSignFormat.Embed(WebSignFormat.PrepareForSigning(ReferenceUnsigned()), extracted.Payload.ToBytes());
        Assert.Equal(pe, rebuilt);
    }

    [Fact]
    public void ReferenceKeyRecordFixtureParses()
    {
        var json = File.ReadAllText(Fixtures.Path("websign/reference-webkey.json"));
        var record = WebSignFormat.ParseWebKeyRecord(json, ReferenceKid);
        Assert.True(record.IsActive);
        Assert.Equal(ReferenceKid, record.Jwk.Kid);
        record.EnsureActive();
        var (jwk, parsedRecord) = WebSignFormat.ParseVerificationKeyJson(json);
        Assert.NotNull(parsedRecord);
        Assert.Equal(ReferenceX, WebSignFormat.Base64UrlEncode(jwk.PublicKey));
    }

    // ----- signing round trips

    [Fact]
    public void UnsignedPeRoundTrip()
    {
        using var key = TestKey();
        var original = Fixtures.Bytes(UnsignedPe);
        var signed = WebSignSigner.SignPe(original, key, "example.com");
        var verification = WebSignFormat.Verify(signed.Image, key.PublicKey);
        Assert.Equal(WebSignCarrier.UnsignedEntry, verification.Extracted.Carrier);
        Assert.Equal(key.PublicJwk.Kid, verification.Extracted.Payload.KidB64);
        Assert.Equal(signed.Digest, verification.Digest);

        // Deterministic: same key, same input, same bytes.
        Assert.Equal(signed.Image, WebSignSigner.SignPe(original, key, "example.com").Image);

        // The entry is 8-byte aligned and the security directory covers it exactly.
        var layout = WebSignFormat.Layout(signed.Image);
        Assert.Equal(signed.Image.Length, layout.CertOffset + layout.CertSize);
        Assert.Equal(0, layout.CertOffset % 8);
        Assert.Equal(376, layout.CertSize);

        // Re-signing replaces the entry rather than appending another.
        using var other = TestKey(0x43);
        var resigned = WebSignSigner.SignPe(signed.Image, other, "example.org");
        Assert.Equal(signed.Image.Length, resigned.Image.Length);
        WebSignFormat.Verify(resigned.Image, other.PublicKey);
        AssertVerifyError(WebSignVerifyErrorKind.BadSignature, () => WebSignFormat.Verify(resigned.Image, key.PublicKey));

        var (removed, wasRemoved) = WebSignFormat.Remove(signed.Image);
        Assert.True(wasRemoved);
        Assert.Equal(WebSignFormat.PrepareForSigning(original), removed);
        Assert.Null(WebSignFormat.Extract(removed));
        Assert.False(WebSignFormat.Remove(removed).Removed);
    }

    [Fact]
    public void AuthenticodeSignedPeUsesPkcs7AttributeCarrier()
    {
        using var key = TestKey();
        var original = Fixtures.Bytes(AuthenticodePe);
        var signed = WebSignSigner.SignPe(original, key, "example.com");
        var verification = WebSignFormat.Verify(signed.Image, key.PublicKey);
        Assert.Equal(WebSignCarrier.Pkcs7Attribute, verification.Extracted.Carrier);

        // The unauthenticated attribute does not disturb Authenticode.
        PeAuthenticode.VerifyDigestConsistency(signed.Image);

        var (removed, wasRemoved) = WebSignFormat.Remove(signed.Image);
        Assert.True(wasRemoved);
        Assert.Equal(original, removed);
    }

    [Fact]
    public void TamperingIsDetected()
    {
        using var key = TestKey();
        var signed = WebSignSigner.SignPe(ReferenceUnsigned(), key, "example.com").Image;
        WebSignFormat.Verify(signed, key.PublicKey);

        // Image byte covered by the digest.
        var image = (byte[])signed.Clone();
        image[0x1000] ^= 1;
        AssertVerifyError(WebSignVerifyErrorKind.BadSignature, () => WebSignFormat.Verify(image, key.PublicKey));

        // CheckSum is excluded from the digest.
        var checksum = (byte[])signed.Clone();
        var checksumOffset = WebSignFormat.Layout(signed).ChecksumOffset;
        BinaryPrimitives.WriteUInt32LittleEndian(checksum.AsSpan(checksumOffset), 0xDEADBEEF);
        WebSignFormat.Verify(checksum, key.PublicKey);

        var payloadOffset = WebSignFormat.Layout(signed).CertOffset + 8 + 12;

        // Signature byte.
        var signature = (byte[])signed.Clone();
        signature[payloadOffset + 5] ^= 1;
        AssertVerifyError(WebSignVerifyErrorKind.BadSignature, () => WebSignFormat.Verify(signature, key.PublicKey));

        // Key domain (still a valid hostname): the domain is authenticated.
        var domain = (byte[])signed.Clone();
        domain[payloadOffset + 96] = (byte)'f';
        Assert.Equal("fxample.com", WebSignFormat.Extract(domain)!.Payload.KeyDomain);
        AssertVerifyError(WebSignVerifyErrorKind.BadSignature, () => WebSignFormat.Verify(domain, key.PublicKey));

        // Uppercase domain is malformed rather than normalized.
        var upper = (byte[])signed.Clone();
        upper[payloadOffset + 96] = (byte)'E';
        Assert.Throws<PsignException>(() => WebSignFormat.Extract(upper));

        // kid swapped to another key's thumbprint.
        using var other = TestKey(0x44);
        var kid = (byte[])signed.Clone();
        WebSignFormat.JwkThumbprint(other.PublicKey).CopyTo(kid, payloadOffset + 64);
        AssertVerifyError(WebSignVerifyErrorKind.KeyMismatch, () => WebSignFormat.Verify(kid, key.PublicKey));
        AssertVerifyError(WebSignVerifyErrorKind.BadSignature, () => WebSignFormat.Verify(kid, other.PublicKey));

        // Wrong key (the signature is checked before the kid) and unsigned input.
        AssertVerifyError(WebSignVerifyErrorKind.BadSignature, () => WebSignFormat.Verify(signed, other.PublicKey));
        AssertVerifyError(WebSignVerifyErrorKind.NotSigned, () => WebSignFormat.Verify(ReferenceUnsigned(), key.PublicKey));
    }

    [Fact]
    public void UnknownVersionsAreIgnoredAndDuplicatesRejected()
    {
        using var key = TestKey();
        var signed = WebSignSigner.SignPe(Fixtures.Bytes(UnsignedPe), key, "example.com").Image;
        var layout = WebSignFormat.Layout(signed);
        var entry = signed.AsSpan(layout.CertOffset, layout.CertSize).ToArray();

        // Version 2 entry alone: no WebSign v1 signature.
        var v2Entry = (byte[])entry.Clone();
        BinaryPrimitives.WriteUInt16LittleEndian(v2Entry.AsSpan(16), 2);
        var v2 = WithCertTable(signed, layout, v2Entry);
        Assert.Null(WebSignFormat.Extract(v2));

        // v2 next to v1: the v1 entry is used.
        var mixed = WithCertTable(signed, layout, [.. v2Entry, .. entry]);
        Assert.Equal(key.PublicJwk.Kid, WebSignFormat.Extract(mixed)!.Payload.KidB64);
        WebSignFormat.Verify(mixed, key.PublicKey);

        // Two v1 entries are rejected.
        var duplicate = WithCertTable(signed, layout, [.. entry, .. entry]);
        Assert.Throws<PsignException>(() => WebSignFormat.Extract(duplicate));
    }

    private static byte[] WithCertTable(byte[] pe, WebSignFormat.PeLayout layout, byte[] table)
    {
        var result = new byte[layout.CertOffset + table.Length];
        pe.AsSpan(0, layout.CertOffset).CopyTo(result);
        table.CopyTo(result, layout.CertOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(layout.SecurityDirOffset + 4), (uint)table.Length);
        return result;
    }

    [Fact]
    public void RejectsNonPeAndBadDomains()
    {
        using var key = TestKey();
        Assert.Throws<PsignException>(() => WebSignSigner.SignPe("not a PE file"u8.ToArray(), key, "example.com"));
        Assert.Throws<PsignException>(() => WebSignSigner.SignPe(Fixtures.Bytes(UnsignedPe), key, "example.com."));
        Assert.Equal("example.com", WebSignSigner.SignPe(Fixtures.Bytes(UnsignedPe), key, "Example.COM").Payload.KeyDomain);
        Assert.Throws<PsignException>(() => WebSignSigner.SignPe(Fixtures.Bytes(UnsignedPe), key, "10.0.0.1"));
    }

    [Fact]
    public void LayoutRequiresASecurityDirectoryInsideTheOptionalHeader()
    {
        var pe = Fixtures.Bytes(UnsignedPe);
        WebSignFormat.Layout(pe);
        var (peOffset, optional, dataDirs) = WebSignTestPe.HeaderOffsets(pe);

        // NumberOfRvaAndSizes = 4: the "security entry" would be section table bytes.
        var fewDirs = WebSignTestPe.Patched(pe, dataDirs - 4, 4, 4);
        Assert.Contains("no security data directory", Assert.Throws<PsignException>(() => WebSignFormat.Layout(fewDirs)).Message, StringComparison.Ordinal);
        using var key = TestKey();
        Assert.Throws<PsignException>(() => WebSignSigner.SignPe(fewDirs, key, "example.com"));

        // SizeOfOptionalHeader one byte short of the security entry, then exactly enough.
        uint needed = (uint)(dataDirs + (5 * 8) - optional);
        var shortHeader = WebSignTestPe.Patched(pe, peOffset + 20, needed - 1, 2);
        Assert.Contains("no security data directory", Assert.Throws<PsignException>(() => WebSignFormat.Layout(shortHeader)).Message, StringComparison.Ordinal);
        WebSignFormat.Layout(WebSignTestPe.Patched(pe, peOffset + 20, needed, 2));

        // An e_lfanew near uint.MaxValue is an error, not an overflow.
        var far = WebSignTestPe.Patched(pe, 0x3C, 0xFFFF_FFF0, 4);
        Assert.Contains("missing PE signature", Assert.Throws<PsignException>(() => WebSignFormat.Layout(far)).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AttributeIsInsertedInDerSetOrderAndRemovalRestoresTheInput()
    {
        var pe = Fixtures.Bytes(AuthenticodePe);
        var pkcs7 = WebSignTestPe.EntryBodies(pe)[0];
        var small = WebSignTestPe.TestAttribute(1, 4); // 30 0c ... sorts before 30 82 01 74 (WebSign)
        var big = WebSignTestPe.TestAttribute(2, 2000); // 30 82 07 ... sorts after it
        var payload = WebSignTestPe.SamplePayload();
        var websign = WebSignFormat.AttributeDer(payload);

        var sorted = WebSignTestPe.WithUnsignedAttrs(pkcs7, small, big);
        var embedded = WebSignFormat.EmbedPayloadInPkcs7(sorted, payload);
        Assert.Equal([small, websign, big], WebSignTestPe.UnsignedAttrs(embedded));

        // Re-embedding replaces the attribute and keeps the position.
        var other = (byte[])payload.Clone();
        other[0] = 9;
        Assert.Equal([small, WebSignFormat.AttributeDer(other), big], WebSignTestPe.UnsignedAttrs(WebSignFormat.EmbedPayloadInPkcs7(embedded, other)));

        // Through a PE: sign, then remove restores the input byte for byte (sorted or not).
        using var key = TestKey();
        foreach (var attrs in new[] { new[] { small, big }, new[] { big, small } })
        {
            var input = WebSignTestPe.WithPkcs7Entries(pe, WebSignTestPe.WithUnsignedAttrs(pkcs7, attrs));
            var signed = WebSignSigner.SignPe(input, key, "example.com").Image;
            var attribute = WebSignFormat.AttributeDer(WebSignFormat.Extract(signed)!.Payload.ToBytes());
            List<byte[]> expected = attrs[0] == small ? [small, attribute, big] : [attribute, big, small];
            Assert.Equal(expected, WebSignTestPe.UnsignedAttrs(WebSignTestPe.EntryBodies(signed)[0]));
            AssertRemoved(input, signed);
        }
    }

    private static void AssertRemoved(byte[] expected, byte[] signed)
    {
        var (image, removed) = WebSignFormat.Remove(signed);
        Assert.True(removed);
        Assert.Equal(expected, image);
    }

    [Fact]
    public void OnlyTheFirstSignedDataEntryCarriesTheAttribute()
    {
        var pe = Fixtures.Bytes(AuthenticodePe);
        var pkcs7 = WebSignTestPe.EntryBodies(pe)[0];
        var clean = WebSignTestPe.WithPkcs7Entries(pe, pkcs7, pkcs7);
        Assert.Null(WebSignFormat.Extract(clean));

        // A WebSign attribute in a later signature is not a valid carrier.
        var tampered = WebSignTestPe.WithPkcs7Entries(pe, pkcs7, WebSignFormat.EmbedPayloadInPkcs7(pkcs7, WebSignTestPe.SamplePayload()));
        var error = Assert.Throws<PsignException>(() => WebSignFormat.Extract(tampered));
        Assert.Contains("outside the first Authenticode signature", error.Message, StringComparison.Ordinal);

        // Removal strips it; signing replaces it with the payload in the first signature.
        AssertRemoved(clean, tampered);
        using var key = TestKey();
        var signed = WebSignSigner.SignPe(tampered, key, "example.com").Image;
        Assert.Equal(pkcs7, WebSignTestPe.EntryBodies(signed)[1]);
        Assert.Equal(WebSignCarrier.Pkcs7Attribute, WebSignFormat.Verify(signed, key.PublicKey).Extracted.Carrier);
        AssertRemoved(clean, signed);
    }

    [Fact]
    public void WebSignAttributeMustBeDer()
    {
        var pe = Fixtures.Bytes(AuthenticodePe);
        var pkcs7 = WebSignTestPe.EntryBodies(pe)[0];
        var payload = WebSignTestPe.SamplePayload();
        static byte[] Tlv(byte tag, byte[] content) => [tag, .. Devolutions.Psign.Core.Asn1.Der.EncodeLength(content.Length), .. content];
        byte[] Attribute(byte[] value) => Tlv(0x30, [.. WebSignFormat.AttributeOidDer, .. Tlv(0x31, value)]);
        ExtractedWebSign? Carried(byte[] attr) =>
            WebSignFormat.Extract(WebSignTestPe.WithPkcs7Entries(pe, WebSignTestPe.WithUnsignedAttrs(pkcs7, attr)));
        var octets = Tlv(0x04, payload);

        Assert.Equal(payload, Carried(Attribute(octets))!.Payload.ToBytes());

        // A constructed wrapper is accepted, but only around exactly one OCTET STRING.
        Assert.NotNull(Carried(Attribute(Tlv(0xA0, octets))));
        var trailing = Assert.Throws<PsignException>(() => Carried(Attribute(Tlv(0xA0, [.. octets, 0x05, 0x00]))));
        Assert.Contains("not an OCTET STRING", trailing.Message, StringComparison.Ordinal);

        // Non-minimal length (0x83 00 01 60 for 352).
        var longForm = Assert.Throws<PsignException>(() => Carried(Attribute([0x04, 0x83, 0x00, 0x01, 0x60, .. payload])));
        Assert.Contains("not DER encoded", longForm.Message, StringComparison.Ordinal);
    }

    // ----- keys and records

    [Fact]
    public void JwkRejectsAPublicKeyOffTheCurve()
    {
        var x = WebSignTestPe.OffCurvePublicKey();
        var json = $"{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{WebSignFormat.Base64UrlEncode(x)}\",\"kid\":\"{WebSignFormat.JwkThumbprintB64(x)}\"}}";
        Assert.Equal("JWK x is not a valid Ed25519 public key", Assert.Throws<PsignException>(() => WebSignFormat.ParsePublicJwk(json)).Message);
    }

    [Fact]
    public void Rfc8037PrivateJwk()
    {
        const string json = "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k\"}";
        using var key = WebSignSigningKey.FromPrivateJwkJson(json);
        Assert.Equal("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", Convert.ToHexStringLower(key.PublicKey));
        Assert.Equal(
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"}",
            key.PrivateJwkJson());
        Assert.Equal(
            "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k\"}",
            key.PublicJwk.ToJson());
        using var roundTrip = WebSignSigningKey.FromPrivateJwkJson(key.PrivateJwkJson());
        Assert.Equal(key.PublicKey, roundTrip.PublicKey);
    }

    [Theory]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k\"}", "private JWK must contain d")]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k\"}", "JWK x does not match the public key derived from d")]
    [InlineData("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"wrong\"}", "JWK kid does not match computed thumbprint")]
    [InlineData("{\"kty\":\"EC\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"kid\":\"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k\"}", "JWK kty must be OKP")]
    public void PrivateJwkValidation(string json, string error)
    {
        var e = Assert.Throws<PsignException>(() => WebSignSigningKey.FromPrivateJwkJson(json));
        Assert.Equal(error, e.Message);
    }

    [Fact]
    public void RawKeyForms()
    {
        using var key = TestKey();
        var seed = Enumerable.Repeat((byte)0x42, 32).ToArray();
        using var fromSeed = WebSignSigningKey.FromRawBytes(seed);
        Assert.Equal(key.PublicKey, fromSeed.PublicKey);
        using var fromPair = WebSignSigningKey.FromRawBytes([.. seed, .. key.PublicKey]);
        Assert.Equal(key.PublicKey, fromPair.PublicKey);
        var bad = (byte[])key.PublicKey.Clone();
        bad[0] ^= 1;
        Assert.Throws<PsignException>(() => WebSignSigningKey.FromRawBytes([.. seed, .. bad]));
        Assert.Throws<PsignException>(() => WebSignSigningKey.FromRawBytes(seed[..31]));
        using var a = WebSignSigningKey.Generate();
        using var b = WebSignSigningKey.Generate();
        Assert.NotEqual(a.PublicKey, b.PublicKey);
    }

    [Fact]
    public void KeyRecords()
    {
        using var key = TestKey();
        var active = new WebKeyRecord(key.PublicJwk, "active", null, null, "test key");
        var activeJson = active.ToJson();
        Assert.StartsWith("{\"jwk\":{\"kty\":\"OKP\"", activeJson, StringComparison.Ordinal);
        var parsed = WebSignFormat.ParseWebKeyRecord(activeJson, key.PublicJwk.Kid);
        Assert.Equal(active, parsed);

        var revoked = new WebKeyRecord(key.PublicJwk, "revoked", "2026-01-02T03:04:05Z", "compromised", null);
        var revokedParsed = WebSignFormat.ParseWebKeyRecord(revoked.ToJson(), null);
        var e = Assert.Throws<PsignException>(revokedParsed.EnsureActive);
        Assert.Equal($"key {key.PublicJwk.Kid} was revoked at 2026-01-02T03:04:05Z (compromised)", e.Message);
        Assert.Throws<PsignException>(() => WebSignFormat.ParseVerificationKeyJson(revoked.ToJson()));

        Assert.Throws<PsignException>(() => WebSignFormat.ParseWebKeyRecord(activeJson, ReferenceKid));
        Assert.Throws<PsignException>(() => WebSignFormat.ParseWebKeyRecord(activeJson.Replace("\"active\"", "\"suspended\"", StringComparison.Ordinal), null));
        Assert.Throws<PsignException>(() => WebSignFormat.ParseWebKeyRecord(revoked.ToJson().Replace("compromised", "lost", StringComparison.Ordinal), null));
        Assert.Throws<PsignException>(() => WebSignFormat.ParseWebKeyRecord(revoked.ToJson().Replace("05Z", "05+00:00", StringComparison.Ordinal), null));
        Assert.Throws<PsignException>(() => WebSignFormat.ParseWebKeyRecord(activeJson.Replace("\"description\"", "\"extra\"", StringComparison.Ordinal), null));
    }

    [Theory]
    [InlineData("2026-01-02T03:04:05Z", true)]
    [InlineData("2026-01-02T03:04:05.123Z", true)]
    [InlineData("2024-02-29T00:00:00Z", true)]
    [InlineData("2023-02-29T00:00:00Z", false)]
    [InlineData("2026-01-02 03:04:05Z", false)]
    [InlineData("2026-01-02T03:04:05", false)]
    [InlineData("2026-01-02T24:00:00Z", false)]
    [InlineData("2026-01-02T03:04:05.Z", false)]
    public void Rfc3339Validation(string value, bool valid)
    {
        if (valid)
        {
            WebSignFormat.ValidateRfc3339Utc(value);
        }
        else
        {
            Assert.Throws<PsignException>(() => WebSignFormat.ValidateRfc3339Utc(value));
        }
    }

    [Fact]
    public void WebKeyResponseRules()
    {
        using var key = TestKey();
        var kid = key.PublicJwk.Kid;
        var body = Encoding.UTF8.GetBytes(new WebKeyRecord(key.PublicJwk, "active", null, null, null).ToJson());
        Assert.Equal(kid, WebSignFormat.InterpretWebKeyResponse(200, "application/json; charset=utf-8", body, kid).Jwk.Kid);
        Assert.Equal($"no key record exists for kid {kid} (HTTP 404)", Assert.Throws<PsignException>(() => WebSignFormat.InterpretWebKeyResponse(404, null, [], kid)).Message);
        Assert.Equal($"key record for kid {kid} is temporarily unavailable (HTTP 503)", Assert.Throws<PsignException>(() => WebSignFormat.InterpretWebKeyResponse(503, null, [], kid)).Message);
        Assert.Throws<PsignException>(() => WebSignFormat.InterpretWebKeyResponse(301, "application/json", body, kid));
        Assert.Throws<PsignException>(() => WebSignFormat.InterpretWebKeyResponse(200, "text/plain", body, kid));
        Assert.Throws<PsignException>(() => WebSignFormat.InterpretWebKeyResponse(200, null, body, kid));
    }

    // ----- online verification

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);
            return Task.FromResult(respond(request));
        }
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string body, string mediaType = "application/json") =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, mediaType) };

    [Fact]
    public void OnlineVerificationFetchesTheWellKnownRecord()
    {
        using var key = TestKey();
        var signed = WebSignSigner.SignPe(Fixtures.Bytes(UnsignedPe), key, "keys.example.com").Image;
        var record = new WebKeyRecord(key.PublicJwk, "active", null, null, null).ToJson();
        using var handler = new StubHandler(_ => JsonResponse(HttpStatusCode.OK, record));
        var result = WebSignSigner.VerifyPeOnline(signed, handler);
        var expectedUrl = $"https://keys.example.com/.well-known/webkeys/v1/{key.PublicJwk.Kid}";
        Assert.Equal(expectedUrl, result.Url);
        Assert.Equal(expectedUrl, Assert.Single(handler.Requests).ToString());
        Assert.Equal(WebSignCarrier.UnsignedEntry, result.Verification.Extracted.Carrier);
    }

    [Fact]
    public void OnlineVerificationFailures()
    {
        using var key = TestKey();
        var signed = WebSignSigner.SignPe(Fixtures.Bytes(UnsignedPe), key, "keys.example.com").Image;
        var kid = key.PublicJwk.Kid;

        using var notFound = new StubHandler(_ => JsonResponse(HttpStatusCode.NotFound, "{}"));
        var e = Assert.Throws<PsignException>(() => WebSignSigner.VerifyPeOnline(signed, notFound));
        Assert.Equal($"key record https://keys.example.com/.well-known/webkeys/v1/{kid}", e.Message);
        Assert.Equal($"no key record exists for kid {kid} (HTTP 404)", e.InnerException!.Message);

        var revoked = new WebKeyRecord(key.PublicJwk, "revoked", "2026-01-02T03:04:05Z", "rotation", null).ToJson();
        using var revokedHandler = new StubHandler(_ => JsonResponse(HttpStatusCode.OK, revoked));
        e = Assert.Throws<PsignException>(() => WebSignSigner.VerifyPeOnline(signed, revokedHandler));
        Assert.Equal($"key {kid} was revoked at 2026-01-02T03:04:05Z (rotation)", e.Message);

        using var redirect = new StubHandler(_ =>
        {
            var r = new HttpResponseMessage(HttpStatusCode.Found);
            r.Headers.Location = new Uri("https://elsewhere.example/");
            return r;
        });
        Assert.Throws<PsignException>(() => WebSignSigner.VerifyPeOnline(signed, redirect));
        Assert.Single(redirect.Requests);

        using var oversize = new StubHandler(_ => JsonResponse(HttpStatusCode.OK, new string(' ', WebSignSigner.WebKeyMaxBytes + 1)));
        e = Assert.Throws<PsignException>(() => WebSignSigner.VerifyPeOnline(signed, oversize));
        Assert.Contains("exceeds", e.Message, StringComparison.Ordinal);

        using var other = TestKey(0x45);
        var mismatched = new WebKeyRecord(other.PublicJwk, "active", null, null, null).ToJson();
        using var mismatchHandler = new StubHandler(_ => JsonResponse(HttpStatusCode.OK, mismatched));
        Assert.Throws<PsignException>(() => WebSignSigner.VerifyPeOnline(signed, mismatchHandler));
    }
}
