using System.Security.Cryptography;
using System.Text;
using Devolutions.Psign.Core.Crypto;
using Xunit;

namespace Devolutions.Psign.Tests.Core;

public class MlDsaTests
{
    private static readonly byte[] KatMessage = Encoding.ASCII.GetBytes("psign ml-dsa known answer");

    public static TheoryData<MlDsaParameterSet> AllSets => new()
    {
        MlDsaParameterSet.MlDsa44,
        MlDsaParameterSet.MlDsa65,
        MlDsaParameterSet.MlDsa87,
    };

    private static byte[] KatSeed()
    {
        var seed = new byte[32];
        for (int i = 0; i < seed.Length; i++)
        {
            seed[i] = (byte)i;
        }

        return seed;
    }

    private static string Sha256Hex(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    [Theory]
    [InlineData(MlDsaParameterSet.MlDsa44, "ML-DSA-44", MlDsa.Oid44, 1312, 2560, 2420)]
    [InlineData(MlDsaParameterSet.MlDsa65, "ML-DSA-65", MlDsa.Oid65, 1952, 4032, 3309)]
    [InlineData(MlDsaParameterSet.MlDsa87, "ML-DSA-87", MlDsa.Oid87, 2592, 4896, 4627)]
    public void SizesNamesAndOids(MlDsaParameterSet set, string name, string oid, int pk, int sk, int sig)
    {
        Assert.Equal(name, MlDsa.GetName(set));
        Assert.Equal(oid, MlDsa.GetOid(set));
        Assert.True(MlDsa.TryGetParameterSet(oid, out var parsed));
        Assert.Equal(set, parsed);
        Assert.Equal(pk, MlDsa.PublicKeySize(set));
        Assert.Equal(sk, MlDsa.PrivateKeySize(set));
        Assert.Equal(sig, MlDsa.SignatureSize(set));

        var (publicKey, privateKey) = MlDsa.GenerateKeyFromSeed(set, KatSeed());
        Assert.Equal(pk, publicKey.Length);
        Assert.Equal(sk, privateKey.Length);
        Assert.Equal(publicKey, MlDsa.PublicKeyFromSeed(set, KatSeed()));
        Assert.Equal(sig, MlDsa.Sign(set, KatSeed(), KatMessage, default).Length);
    }

    [Fact]
    public void OidsMatchNistValues()
    {
        Assert.Equal("2.16.840.1.101.3.4.3.17", MlDsa.Oid44);
        Assert.Equal("2.16.840.1.101.3.4.3.18", MlDsa.Oid65);
        Assert.Equal("2.16.840.1.101.3.4.3.19", MlDsa.Oid87);
        Assert.False(MlDsa.TryGetParameterSet("2.16.840.1.101.3.4.3.20", out _));
        Assert.False(MlDsa.TryGetParameterSet("1.2.840.113549.1.1.11", out _));
    }

    // Known answers produced by the RustCrypto `ml-dsa` 0.1.2 crate:
    // ExpandedSigningKey::<P>::from_seed(&[0, 1, ..., 31]), verifying_key().encode(), to_expanded(),
    // sign_deterministic(b"psign ml-dsa known answer", ctx) for ctx = [] and ctx = b"psign-ctx".
    [Theory]
    [InlineData(
        MlDsaParameterSet.MlDsa44,
        "9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46",
        "04bf6b9f579166a627961dfc5c3bf9717df868db88863856356c4668c8b56b0b",
        "fac6686ef3d5fbecf38598db6a78eb309118f97fabecd0b4d3538afafdffe43c",
        "50f373b3b99d01bee8ebd15a9fe0c20ccf4e22832a95d626017cb943691aca83")]
    [InlineData(
        MlDsaParameterSet.MlDsa65,
        "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
        "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063",
        "c625a533884608340a8056596538e4cb8e373778228314dae11a1e7823dba211",
        "996c7c5de8e80927809ff478b97c2e555e13462dca481430227fd454b14f14d4")]
    [InlineData(
        MlDsaParameterSet.MlDsa87,
        "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd",
        "764d3e223ed90c07bc91a0ab6ecd170e5c66ffe39f7039298596039a36005435",
        "1916e0fb8dbe5f5d69cff8b542b61a595d16308947c11e56a98fe45847a03fc7",
        "dfe585e1c9bbc8f58ce3288d503ffa80e5a4b387736c90ef1b942a173a4eeced")]
    public void MatchesRustMlDsaKnownAnswers(MlDsaParameterSet set, string pkSha256, string skSha256, string sigSha256, string sigCtxSha256)
    {
        var (publicKey, privateKey) = MlDsa.GenerateKeyFromSeed(set, KatSeed());
        Assert.Equal(pkSha256, Sha256Hex(publicKey));
        Assert.Equal(skSha256, Sha256Hex(privateKey));

        var signature = MlDsa.Sign(set, KatSeed(), KatMessage, default, deterministic: true);
        Assert.Equal(sigSha256, Sha256Hex(signature));
        Assert.True(MlDsa.Verify(set, publicKey, KatMessage, signature));

        var context = Encoding.ASCII.GetBytes("psign-ctx");
        var signatureWithContext = MlDsa.SignWithExpandedKey(set, privateKey, KatMessage, context, deterministic: true);
        Assert.Equal(sigCtxSha256, Sha256Hex(signatureWithContext));
        Assert.True(MlDsa.Verify(set, publicKey, KatMessage, signatureWithContext, context));
        Assert.False(MlDsa.Verify(set, publicKey, KatMessage, signatureWithContext));
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void SignRejectsExpandedKeyWithOutOfRangeSecretCoefficient(MlDsaParameterSet set)
    {
        var (_, privateKey) = MlDsa.GenerateKeyFromSeed(set, KatSeed());
        Assert.NotEmpty(MlDsa.SignWithExpandedKey(set, privateKey, KatMessage, default, deterministic: true));

        // s1 starts at offset 128; all-ones bits decode to eta - (2^bits - 1), which is below -eta for every set.
        privateKey[128] = 0xFF;
        var e = Assert.Throws<CryptographicException>(() => MlDsa.SignWithExpandedKey(set, privateKey, KatMessage, default, deterministic: true));
        Assert.Equal($"Invalid {MlDsa.GetName(set)} expanded private key.", e.Message);
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void SignVerifyRoundTrip(MlDsaParameterSet set)
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        var publicKey = MlDsa.PublicKeyFromSeed(set, seed);
        var message = Encoding.UTF8.GetBytes("round trip message for " + MlDsa.GetName(set));
        var context = new byte[] { 1, 2, 3, 4, 5 };

        foreach (var deterministic in new[] { true, false })
        {
            var noCtx = MlDsa.Sign(set, seed, message, default, deterministic);
            Assert.True(MlDsa.Verify(set, publicKey, message, noCtx));
            Assert.True(MlDsa.Verify(set, publicKey, message, noCtx, ReadOnlySpan<byte>.Empty));
            Assert.False(MlDsa.Verify(set, publicKey, message, noCtx, context));

            var withCtx = MlDsa.Sign(set, seed, message, context, deterministic);
            Assert.True(MlDsa.Verify(set, publicKey, message, withCtx, context));
            Assert.False(MlDsa.Verify(set, publicKey, message, withCtx));

            var maxCtx = new byte[MlDsa.MaxContextLength];
            var withMaxCtx = MlDsa.Sign(set, seed, message, maxCtx, deterministic);
            Assert.True(MlDsa.Verify(set, publicKey, message, withMaxCtx, maxCtx));
        }

        // Empty message.
        var emptySig = MlDsa.Sign(set, seed, ReadOnlySpan<byte>.Empty, default);
        Assert.True(MlDsa.Verify(set, publicKey, ReadOnlySpan<byte>.Empty, emptySig));
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void DeterministicSigningIsReproducibleAndHedgedIsNot(MlDsaParameterSet set)
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        var (publicKey, privateKey) = MlDsa.GenerateKeyFromSeed(set, seed);
        var message = Encoding.UTF8.GetBytes("deterministic");

        var a = MlDsa.Sign(set, seed, message, default, deterministic: true);
        var b = MlDsa.Sign(set, seed, message, default, deterministic: true);
        var c = MlDsa.SignWithExpandedKey(set, privateKey, message, default, deterministic: true);
        Assert.Equal(a, b);
        Assert.Equal(a, c);

        var h1 = MlDsa.Sign(set, seed, message, default);
        var h2 = MlDsa.SignWithExpandedKey(set, privateKey, message, default);
        Assert.NotEqual(h1, h2);
        Assert.True(MlDsa.Verify(set, publicKey, message, h1));
        Assert.True(MlDsa.Verify(set, publicKey, message, h2));
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void RejectsTamperedInputs(MlDsaParameterSet set)
    {
        var seed = KatSeed();
        var publicKey = MlDsa.PublicKeyFromSeed(set, seed);
        var signature = MlDsa.Sign(set, seed, KatMessage, default);
        Assert.True(MlDsa.Verify(set, publicKey, KatMessage, signature));

        // Tampered message.
        var badMessage = (byte[])KatMessage.Clone();
        badMessage[0] ^= 1;
        Assert.False(MlDsa.Verify(set, publicKey, badMessage, signature));

        // Tampered signature: c~, z and hint regions.
        foreach (var index in new[] { 0, 40, signature.Length / 2, signature.Length - 1 })
        {
            var badSig = (byte[])signature.Clone();
            badSig[index] ^= 0x01;
            Assert.False(MlDsa.Verify(set, publicKey, KatMessage, badSig));
        }

        // Wrong key.
        var otherSeed = (byte[])seed.Clone();
        otherSeed[31] ^= 0xFF;
        var otherKey = MlDsa.PublicKeyFromSeed(set, otherSeed);
        Assert.False(MlDsa.Verify(set, otherKey, KatMessage, signature));

        // Tampered public key.
        var badKey = (byte[])publicKey.Clone();
        badKey[100] ^= 0x10;
        Assert.False(MlDsa.Verify(set, badKey, KatMessage, signature));

        // Wrong parameter set (lengths mismatch).
        var otherSet = set == MlDsaParameterSet.MlDsa44 ? MlDsaParameterSet.MlDsa65 : MlDsaParameterSet.MlDsa44;
        Assert.False(MlDsa.Verify(otherSet, publicKey, KatMessage, signature));
    }

    [Theory]
    [MemberData(nameof(AllSets))]
    public void WrongLengthsAndMalformedHintsReturnFalse(MlDsaParameterSet set)
    {
        var seed = KatSeed();
        var publicKey = MlDsa.PublicKeyFromSeed(set, seed);
        var signature = MlDsa.Sign(set, seed, KatMessage, default, deterministic: true);

        Assert.False(MlDsa.Verify(set, publicKey.AsSpan(1), KatMessage, signature));
        Assert.False(MlDsa.Verify(set, [.. publicKey, 0], KatMessage, signature));
        Assert.False(MlDsa.Verify(set, publicKey, KatMessage, signature.AsSpan(1)));
        Assert.False(MlDsa.Verify(set, publicKey, KatMessage, [.. signature, 0]));
        Assert.False(MlDsa.Verify(set, ReadOnlySpan<byte>.Empty, KatMessage, ReadOnlySpan<byte>.Empty));
        Assert.False(MlDsa.Verify(set, publicKey, KatMessage, signature, new byte[256]));
        Assert.False(MlDsa.Verify((MlDsaParameterSet)42, publicKey, KatMessage, signature));

        int omega = set switch
        {
            MlDsaParameterSet.MlDsa44 => 80,
            MlDsaParameterSet.MlDsa65 => 55,
            _ => 75,
        };
        int k = set switch
        {
            MlDsaParameterSet.MlDsa44 => 4,
            MlDsaParameterSet.MlDsa65 => 6,
            _ => 8,
        };
        int hintStart = signature.Length - omega - k;

        // Hint count larger than omega.
        var tooMany = (byte[])signature.Clone();
        tooMany[^1] = (byte)(omega + 1);
        Assert.False(MlDsa.Verify(set, publicKey, KatMessage, tooMany));

        // Decreasing cumulative counts.
        var decreasing = (byte[])signature.Clone();
        decreasing[hintStart + omega] = (byte)(decreasing[hintStart + omega + 1] + 1);
        if (decreasing[hintStart + omega] > decreasing[hintStart + omega + 1])
        {
            Assert.False(MlDsa.Verify(set, publicKey, KatMessage, decreasing));
        }

        // Non-zero padding after the last used index.
        var padding = (byte[])signature.Clone();
        int used = padding[^1];
        if (used < omega)
        {
            padding[hintStart + omega - 1] = 1;
            Assert.False(MlDsa.Verify(set, publicKey, KatMessage, padding));
        }

        // Non-increasing indices within a polynomial.
        var unordered = (byte[])signature.Clone();
        int first = unordered[hintStart + omega];
        if (first >= 2)
        {
            (unordered[hintStart], unordered[hintStart + 1]) = (unordered[hintStart + 1], unordered[hintStart]);
            Assert.False(MlDsa.Verify(set, publicKey, KatMessage, unordered));
        }

        // z with an out-of-range coefficient (all-zero packed value => z = gamma1).
        var bigZ = (byte[])signature.Clone();
        int cTildeSize = set switch
        {
            MlDsaParameterSet.MlDsa44 => 32,
            MlDsaParameterSet.MlDsa65 => 48,
            _ => 64,
        };
        bigZ[cTildeSize] = 0;
        bigZ[cTildeSize + 1] = 0;
        bigZ[cTildeSize + 2] = (byte)(bigZ[cTildeSize + 2] & 0xF0);
        Assert.False(MlDsa.Verify(set, publicKey, KatMessage, bigZ));
    }

    [Fact]
    public void InvalidArgumentsThrowOnSign()
    {
        var set = MlDsaParameterSet.MlDsa44;
        Assert.Throws<ArgumentException>(() => MlDsa.GenerateKeyFromSeed(set, new byte[31]));
        Assert.Throws<ArgumentException>(() => MlDsa.Sign(set, new byte[33], KatMessage, default));
        Assert.Throws<ArgumentException>(() => MlDsa.Sign(set, KatSeed(), KatMessage, new byte[256]));
        Assert.Throws<ArgumentException>(() => MlDsa.SignWithExpandedKey(set, new byte[100], KatMessage, default));
        Assert.Throws<ArgumentOutOfRangeException>(() => MlDsa.PublicKeySize((MlDsaParameterSet)42));
    }

#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
    private static MLDsaAlgorithm PlatformAlgorithm(MlDsaParameterSet set) => set switch
    {
        MlDsaParameterSet.MlDsa44 => MLDsaAlgorithm.MLDsa44,
        MlDsaParameterSet.MlDsa65 => MLDsaAlgorithm.MLDsa65,
        _ => MLDsaAlgorithm.MLDsa87,
    };

    [Theory]
    [MemberData(nameof(AllSets))]
    public void InteroperatesWithPlatformMlDsa(MlDsaParameterSet set)
    {
        if (!MLDsa.IsSupported)
        {
            return;
        }

        var seed = RandomNumberGenerator.GetBytes(32);
        using var platform = MLDsa.ImportMLDsaPrivateSeed(PlatformAlgorithm(set), seed);
        var publicKey = MlDsa.PublicKeyFromSeed(set, seed);
        Assert.Equal(publicKey, platform.ExportMLDsaPublicKey());

        var message = Encoding.UTF8.GetBytes("platform interop");
        var context = Encoding.UTF8.GetBytes("ctx");

        var ours = MlDsa.Sign(set, seed, message, default);
        Assert.True(platform.VerifyData(message, ours));
        var oursCtx = MlDsa.Sign(set, seed, message, context);
        Assert.True(platform.VerifyData(message, oursCtx, context));
        Assert.False(platform.VerifyData(message, oursCtx));

        var theirs = platform.SignData(message);
        Assert.True(MlDsa.Verify(set, publicKey, message, theirs));
        var theirsCtx = platform.SignData(message, context);
        Assert.True(MlDsa.Verify(set, publicKey, message, theirsCtx, context));
        Assert.False(MlDsa.Verify(set, publicKey, message, theirsCtx));
    }
#pragma warning restore SYSLIB5006
#endif
}
