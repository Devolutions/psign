using System.Numerics;
using Devolutions.Psign.WebSign;
using Xunit;

namespace Devolutions.Psign.Tests.WebSign;

/// <summary>
/// Pure C# Ed25519 (RFC 8032): official test vectors, deterministic signing, and the strict verification rules shared
/// with Rust <c>ed25519-dalek</c> <c>verify_strict</c> (canonical S, no small-order A or R, exact R match).
/// </summary>
public class Ed25519Tests
{
    private static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493", System.Globalization.CultureInfo.InvariantCulture);

    public static TheoryData<string, string, string, string> Rfc8032Vectors => new()
    {
        {
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        },
        {
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        },
        {
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        },
    };

    [Theory]
    [MemberData(nameof(Rfc8032Vectors))]
    public void Rfc8032TestVectors(string seedHex, string publicHex, string messageHex, string signatureHex)
    {
        var seed = Convert.FromHexString(seedHex);
        var message = Convert.FromHexString(messageHex);
        var publicKey = Ed25519.PublicKeyFromSeed(seed);
        Assert.Equal(publicHex, Convert.ToHexStringLower(publicKey));
        var signature = Ed25519.Sign(seed, message);
        Assert.Equal(signatureHex, Convert.ToHexStringLower(signature));
        Assert.True(Ed25519.Verify(publicKey, message, signature));
    }

    [Fact]
    public void SignatureIsDeterministicAndBindsMessageAndKey()
    {
        var seed = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        var publicKey = Ed25519.PublicKeyFromSeed(seed);
        var message = "WebSign test message"u8.ToArray();
        var signature = Ed25519.Sign(seed, message);
        Assert.Equal(signature, Ed25519.Sign(seed, message));
        Assert.True(Ed25519.Verify(publicKey, message, signature));

        var otherMessage = (byte[])message.Clone();
        otherMessage[0] ^= 1;
        Assert.False(Ed25519.Verify(publicKey, otherMessage, signature));

        var otherKey = Ed25519.PublicKeyFromSeed(Enumerable.Range(2, 32).Select(i => (byte)i).ToArray());
        Assert.False(Ed25519.Verify(otherKey, message, signature));

        for (int bit = 0; bit < 512; bit += 37)
        {
            var tampered = (byte[])signature.Clone();
            tampered[bit / 8] ^= (byte)(1 << (bit % 8));
            Assert.False(Ed25519.Verify(publicKey, message, tampered));
        }
    }

    [Fact]
    public void RejectsWrongLengths()
    {
        var seed = new byte[32];
        var publicKey = Ed25519.PublicKeyFromSeed(seed);
        var signature = Ed25519.Sign(seed, []);
        Assert.False(Ed25519.Verify(publicKey[..31], [], signature));
        Assert.False(Ed25519.Verify(publicKey, [], signature[..63]));
        Assert.False(Ed25519.Verify(publicKey, [], [.. signature, 0]));
    }

    [Fact]
    public void RejectsNonCanonicalScalar()
    {
        // S + L verifies under the cofactorless equation but is rejected by strict verification.
        var seed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        var publicKey = Ed25519.PublicKeyFromSeed(seed);
        var signature = Ed25519.Sign(seed, []);
        var s = new BigInteger(signature.AsSpan(32), isUnsigned: true, isBigEndian: false);
        var malleated = (s + L).ToByteArray(isUnsigned: true, isBigEndian: false);
        Assert.True(malleated.Length <= 32);
        var forged = (byte[])signature.Clone();
        Array.Clear(forged, 32, 32);
        malleated.CopyTo(forged, 32);
        Assert.False(Ed25519.Verify(publicKey, [], forged));
    }

    [Fact]
    public void RejectsSmallOrderPoints()
    {
        // Identity point encoding: y = 1, x = 0.
        var identity = new byte[32];
        identity[0] = 1;
        var message = "m"u8.ToArray();

        // Small-order public key with R = identity, S = 0 satisfies [S]B = R + [k]A for any k; strict verify rejects it.
        var signature = new byte[64];
        identity.CopyTo(signature, 0);
        Assert.False(Ed25519.Verify(identity, message, signature));

        // Small-order R with a valid key.
        var seed = new byte[32];
        seed[0] = 7;
        var publicKey = Ed25519.PublicKeyFromSeed(seed);
        var good = Ed25519.Sign(seed, message);
        var badR = (byte[])good.Clone();
        identity.CopyTo(badR, 0);
        Assert.False(Ed25519.Verify(publicKey, message, badR));
    }

    [Fact]
    public void RejectsNonDecodablePublicKey()
    {
        // y = 2 has no square root for x on edwards25519.
        var invalid = new byte[32];
        invalid[0] = 2;
        var seed = new byte[32];
        var signature = Ed25519.Sign(seed, []);
        Assert.False(Ed25519.Verify(invalid, [], signature));
        Assert.False(Ed25519.IsValidPublicKey(invalid));
    }

    /// <summary>Same cases as Rust <c>public_keys_must_be_canonical_curve_points</c>.</summary>
    [Fact]
    public void PublicKeysMustBeCanonicalCurvePoints()
    {
        Assert.True(Ed25519.IsValidPublicKey(Ed25519.PublicKeyFromSeed(Enumerable.Repeat((byte)7, 32).ToArray())));
        Assert.False(Ed25519.IsValidPublicKey(new byte[31]));

        // y = p (non-canonical 0) is rejected; canonical y = 0 is a curve point.
        var yIsP = Enumerable.Repeat((byte)0xFF, 32).ToArray();
        yIsP[0] = 0xED;
        yIsP[31] = 0x7F;
        Assert.False(Ed25519.IsValidPublicKey(yIsP));
        var key = new byte[32];
        Assert.True(Ed25519.IsValidPublicKey(key));

        // x = 0 with the sign bit set (y = 1 and y = p - 1).
        key[0] = 1;
        Assert.True(Ed25519.IsValidPublicKey(key));
        key[31] = 0x80;
        Assert.False(Ed25519.IsValidPublicKey(key));
        var minusOne = Enumerable.Repeat((byte)0xFF, 32).ToArray();
        minusOne[0] = 0xEC;
        Assert.False(Ed25519.IsValidPublicKey(minusOne));
        minusOne[31] = 0x7F;
        Assert.True(Ed25519.IsValidPublicKey(minusOne));

        // Verification refuses the non-canonical encoding as a public key.
        Assert.False(Ed25519.Verify(yIsP, [], Ed25519.Sign(new byte[32], [])));
    }
}
