using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Devolutions.Psign.Core.Crypto;

/// <summary>FIPS 204 ML-DSA parameter sets.</summary>
public enum MlDsaParameterSet
{
    /// <summary>ML-DSA-44 (NIST security category 2).</summary>
    MlDsa44,

    /// <summary>ML-DSA-65 (NIST security category 3).</summary>
    MlDsa65,

    /// <summary>ML-DSA-87 (NIST security category 5).</summary>
    MlDsa87,
}

/// <summary>
/// Pure managed implementation of FIPS 204 ML-DSA (pure mode, external interface) for the
/// ML-DSA-44, ML-DSA-65 and ML-DSA-87 parameter sets. It does not depend on operating-system
/// post-quantum support and produces output byte-identical to the RustCrypto <c>ml-dsa</c> crate.
/// </summary>
/// <remarks>
/// Private keys are handled either as the 32-byte seed ξ (recommended) or as the FIPS 204
/// expanded private key encoding (<c>skEncode</c>). This implementation is not hardened against
/// timing side channels; it is intended for code-signing workflows.
/// </remarks>
public static class MlDsa
{
    /// <summary>id-ml-dsa-44 (NIST CSOR).</summary>
    public const string Oid44 = Oids.MlDsa44;

    /// <summary>id-ml-dsa-65 (NIST CSOR).</summary>
    public const string Oid65 = Oids.MlDsa65;

    /// <summary>id-ml-dsa-87 (NIST CSOR).</summary>
    public const string Oid87 = Oids.MlDsa87;

    /// <summary>Size in bytes of the private seed ξ.</summary>
    public const int SeedSize = 32;

    /// <summary>Maximum context string length in bytes.</summary>
    public const int MaxContextLength = 255;

    private const int N = 256;
    private const int Q = 8380417;
    private const int D = 13;
    private const int InvN = 8347681; // 256^-1 mod q

    private static readonly int[] Zetas = BuildZetas();

    private static readonly Params P44 = new(k: 4, l: 4, eta: 2, tau: 39, beta: 78, gamma1: 1 << 17, gamma2: (Q - 1) / 88, omega: 80, lambda: 128);
    private static readonly Params P65 = new(k: 6, l: 5, eta: 4, tau: 49, beta: 196, gamma1: 1 << 19, gamma2: (Q - 1) / 32, omega: 55, lambda: 192);
    private static readonly Params P87 = new(k: 8, l: 7, eta: 2, tau: 60, beta: 120, gamma1: 1 << 19, gamma2: (Q - 1) / 32, omega: 75, lambda: 256);

    /// <summary>Maps an ML-DSA algorithm OID to its parameter set.</summary>
    public static bool TryGetParameterSet(string oid, out MlDsaParameterSet set)
    {
        switch (oid)
        {
            case Oid44:
                set = MlDsaParameterSet.MlDsa44;
                return true;
            case Oid65:
                set = MlDsaParameterSet.MlDsa65;
                return true;
            case Oid87:
                set = MlDsaParameterSet.MlDsa87;
                return true;
            default:
                set = default;
                return false;
        }
    }

    /// <summary>Returns the algorithm OID for a parameter set.</summary>
    public static string GetOid(MlDsaParameterSet set) => set switch
    {
        MlDsaParameterSet.MlDsa44 => Oid44,
        MlDsaParameterSet.MlDsa65 => Oid65,
        MlDsaParameterSet.MlDsa87 => Oid87,
        _ => throw new ArgumentOutOfRangeException(nameof(set)),
    };

    /// <summary>Returns the display name ("ML-DSA-44", "ML-DSA-65" or "ML-DSA-87").</summary>
    public static string GetName(MlDsaParameterSet set) => set switch
    {
        MlDsaParameterSet.MlDsa44 => "ML-DSA-44",
        MlDsaParameterSet.MlDsa65 => "ML-DSA-65",
        MlDsaParameterSet.MlDsa87 => "ML-DSA-87",
        _ => throw new ArgumentOutOfRangeException(nameof(set)),
    };

    /// <summary>Encoded public key size in bytes (1312 / 1952 / 2592).</summary>
    public static int PublicKeySize(MlDsaParameterSet set) => Get(set).PkSize;

    /// <summary>Expanded private key (skEncode) size in bytes (2560 / 4032 / 4896).</summary>
    public static int PrivateKeySize(MlDsaParameterSet set) => Get(set).SkSize;

    /// <summary>Signature size in bytes (2420 / 3309 / 4627).</summary>
    public static int SignatureSize(MlDsaParameterSet set) => Get(set).SigSize;

    /// <summary>
    /// FIPS 204 ML-DSA.KeyGen_internal(ξ): derives the encoded public key and expanded private key
    /// from a 32-byte seed.
    /// </summary>
    public static (byte[] PublicKey, byte[] ExpandedPrivateKey) GenerateKeyFromSeed(MlDsaParameterSet set, ReadOnlySpan<byte> seed32)
    {
        var p = Get(set);
        if (seed32.Length != SeedSize)
        {
            throw new ArgumentException($"ML-DSA seed must be {SeedSize} bytes.", nameof(seed32));
        }

        // (ρ, ρ', K) ← H(ξ || IntegerToBytes(k, 1) || IntegerToBytes(l, 1), 128)
        Span<byte> expanded = stackalloc byte[128];
        int[][] s1 = [];
        int[][] s2 = [];
        var s1Hat = new int[p.L][];
        var t0 = new int[p.K][];
        var tmp = new int[N];
        try
        {
            Span<byte> kl = [(byte)p.K, (byte)p.L];
            Shake.Shake256(expanded, seed32, kl);
            var rho = expanded[..32].ToArray();
            var rhoPrime = expanded.Slice(32, 64);
            var key = expanded.Slice(96, 32);

            var aHat = ExpandA(p, rho);
            (s1, s2) = ExpandS(p, rhoPrime);

            for (int i = 0; i < p.L; i++)
            {
                s1Hat[i] = ToModQ(s1[i]);
                Ntt(s1Hat[i]);
            }

            var t1 = new int[p.K][];
            for (int i = 0; i < p.K; i++)
            {
                var t = MatrixRowTimesVector(aHat[i], s1Hat);
                InvNtt(t);
                t1[i] = new int[N];
                t0[i] = new int[N];
                for (int j = 0; j < N; j++)
                {
                    int v = AddModQ(t[j], ToModQ(s2[i][j]));
                    int r0 = v & ((1 << D) - 1);
                    if (r0 > (1 << (D - 1)))
                    {
                        r0 -= 1 << D;
                    }

                    t1[i][j] = (v - r0) >> D;
                    t0[i][j] = r0;
                }

                Array.Clear(t);
            }

            var pk = new byte[p.PkSize];
            rho.CopyTo(pk, 0);
            for (int i = 0; i < p.K; i++)
            {
                PackBits(t1[i], 10, pk.AsSpan(32 + (i * 320), 320));
            }

            var tr = new byte[64];
            Shake.Shake256(tr, pk);

            var sk = new byte[p.SkSize];
            int off = 0;
            rho.CopyTo(sk, off);
            off += 32;
            key.CopyTo(sk.AsSpan(off));
            off += 32;
            tr.CopyTo(sk, off);
            off += 64;
            int etaBytes = 32 * p.EtaBits;
            foreach (var s in s1)
            {
                BitPack(s, p.Eta, tmp);
                PackBits(tmp, p.EtaBits, sk.AsSpan(off, etaBytes));
                off += etaBytes;
            }

            foreach (var s in s2)
            {
                BitPack(s, p.Eta, tmp);
                PackBits(tmp, p.EtaBits, sk.AsSpan(off, etaBytes));
                off += etaBytes;
            }

            foreach (var t in t0)
            {
                BitPack(t, 1 << (D - 1), tmp);
                PackBits(tmp, D, sk.AsSpan(off, 32 * D));
                off += 32 * D;
            }

            return (pk, sk);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expanded);
            ClearPolys(s1);
            ClearPolys(s2);
            ClearPolys(s1Hat);
            ClearPolys(t0);
            Array.Clear(tmp);
        }
    }

    /// <summary>Derives the encoded public key from a 32-byte seed.</summary>
    public static byte[] PublicKeyFromSeed(MlDsaParameterSet set, ReadOnlySpan<byte> seed32)
    {
        var (pk, sk) = GenerateKeyFromSeed(set, seed32);
        CryptographicOperations.ZeroMemory(sk);
        return pk;
    }

    /// <summary>
    /// Derives the encoded public key (<c>pkEncode(ρ, t1)</c>) from an expanded private key (<c>skEncode</c>): decodes
    /// ρ, s1 and s2, recomputes <c>t = A·s1 + s2</c>, verifies that <c>t0</c> and <c>tr = H(pk)</c> match the encoded
    /// key, and returns <c>pk</c>. Throws <see cref="ArgumentException"/> for a wrong length or out-of-range s1 / s2
    /// coefficients, and <see cref="CryptographicException"/> when <c>t0</c> or <c>tr</c> is inconsistent.
    /// </summary>
    public static byte[] PublicKeyFromExpandedKey(MlDsaParameterSet set, ReadOnlySpan<byte> expandedPrivateKey)
    {
        var p = Get(set);
        if (expandedPrivateKey.Length != p.SkSize)
        {
            throw new ArgumentException($"{GetName(set)} expanded private key must be {p.SkSize} bytes.", nameof(expandedPrivateKey));
        }

        var rho = expandedPrivateKey[..32];
        var tr = expandedPrivateKey.Slice(64, 64);
        int off = 128;
        int etaBytes = 32 * p.EtaBits;
        var s1Hat = new int[p.L][];
        var s2 = new int[p.K][];
        var t0 = new int[N];
        var tmp = new int[N];
        Span<byte> expectedT0Bytes = stackalloc byte[32 * D];
        Span<byte> expectedTr = stackalloc byte[64];
        try
        {
            for (int i = 0; i < p.L; i++)
            {
                s1Hat[i] = DecodeEta(p, expandedPrivateKey.Slice(off, etaBytes));
                off += etaBytes;
            }

            for (int i = 0; i < p.K; i++)
            {
                s2[i] = DecodeEta(p, expandedPrivateKey.Slice(off, etaBytes));
                off += etaBytes;
            }

            int t0Off = off;

            foreach (var v in s1Hat)
            {
                Ntt(v);
            }

            var aHat = ExpandA(p, rho);
            var pk = new byte[p.PkSize];
            rho.CopyTo(pk);
            var t1 = new int[N];
            bool t0Matches = true;
            for (int i = 0; i < p.K; i++)
            {
                var t = MatrixRowTimesVector(aHat[i], s1Hat);
                try
                {
                    InvNtt(t);
                    for (int j = 0; j < N; j++)
                    {
                        int v = AddModQ(t[j], s2[i][j]);
                        int r0 = v & ((1 << D) - 1);
                        if (r0 > (1 << (D - 1)))
                        {
                            r0 -= 1 << D;
                        }

                        t1[j] = (v - r0) >> D;
                        t0[j] = r0;
                    }
                }
                finally
                {
                    Array.Clear(t);
                }

                BitPack(t0, 1 << (D - 1), tmp);
                PackBits(tmp, D, expectedT0Bytes);
                t0Matches &= CryptographicOperations.FixedTimeEquals(
                    expectedT0Bytes,
                    expandedPrivateKey.Slice(t0Off + (i * 32 * D), 32 * D));

                PackBits(t1, 10, pk.AsSpan(32 + (i * 320), 320));
            }

            Shake.Shake256(expectedTr, pk);
            bool trMatches = CryptographicOperations.FixedTimeEquals(expectedTr, tr);
            if (!t0Matches || !trMatches)
            {
                throw new CryptographicException("ML-DSA expanded private key is internally inconsistent.");
            }

            return pk;
        }
        finally
        {
            ClearPolys(s1Hat);
            ClearPolys(s2);
            Array.Clear(t0);
            Array.Clear(tmp);
            CryptographicOperations.ZeroMemory(expectedT0Bytes);
            CryptographicOperations.ZeroMemory(expectedTr);
        }
    }

    // Decodes an η-bounded polynomial (s1 / s2) and returns it reduced mod q; rejects out-of-range coefficients.
    private static int[] DecodeEta(Params p, ReadOnlySpan<byte> input)
    {
        var w = new int[N];
        UnpackBits(input, p.EtaBits, w);
        for (int j = 0; j < N; j++)
        {
            int c = p.Eta - w[j];
            if (c < -p.Eta || c > p.Eta)
            {
                Array.Clear(w);
                throw new ArgumentException("ML-DSA expanded private key has an out-of-range secret coefficient.");
            }

            w[j] = ToModQ(c);
        }

        return w;
    }

    /// <summary>
    /// FIPS 204 ML-DSA.Sign (pure, external interface) with a private key given as its 32-byte seed.
    /// When <paramref name="deterministic"/> is true, rnd is 32 zero bytes (deterministic variant);
    /// otherwise rnd is drawn from <see cref="RandomNumberGenerator"/> (hedged variant).
    /// </summary>
    public static byte[] Sign(MlDsaParameterSet set, ReadOnlySpan<byte> seed32, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, bool deterministic = false)
    {
        CheckContext(context);
        var (_, sk) = GenerateKeyFromSeed(set, seed32);
        try
        {
            return SignWithValidatedExpandedKey(set, sk, message, context, deterministic);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sk);
        }
    }

    /// <summary>
    /// FIPS 204 ML-DSA.Sign (pure, external interface) with a private key given in the expanded
    /// FIPS 204 skEncode form. Validates secret coefficient bounds, <c>t0</c>, and <c>tr</c> before signing.
    /// </summary>
    public static byte[] SignWithExpandedKey(MlDsaParameterSet set, ReadOnlySpan<byte> expandedPrivateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, bool deterministic = false)
    {
        var p = Get(set);
        CheckContext(context);
        if (expandedPrivateKey.Length != p.SkSize)
        {
            throw new ArgumentException($"{GetName(set)} expanded private key must be {p.SkSize} bytes.", nameof(expandedPrivateKey));
        }

        try
        {
            _ = PublicKeyFromExpandedKey(set, expandedPrivateKey);
        }
        catch (Exception e) when (e is ArgumentException or CryptographicException)
        {
            throw new CryptographicException($"Invalid {GetName(set)} expanded private key.", e);
        }

        return SignWithValidatedExpandedKey(set, expandedPrivateKey, message, context, deterministic);
    }

    internal static byte[] SignWithValidatedExpandedKey(MlDsaParameterSet set, ReadOnlySpan<byte> expandedPrivateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, bool deterministic = false)
    {
        var p = Get(set);
        CheckContext(context);
        if (expandedPrivateKey.Length != p.SkSize)
        {
            throw new ArgumentException($"{GetName(set)} expanded private key must be {p.SkSize} bytes.", nameof(expandedPrivateKey));
        }

        Span<byte> rnd = stackalloc byte[32];
        try
        {
            if (deterministic)
            {
                rnd.Clear();
            }
            else
            {
                RandomNumberGenerator.Fill(rnd);
            }

            return SignInternal(set, p, expandedPrivateKey, message, context, rnd);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rnd);
        }
    }

    /// <summary>
    /// FIPS 204 ML-DSA.Verify (pure, external interface). Returns false (never throws) for
    /// malformed keys, signatures, hints or over-long contexts.
    /// </summary>
    public static bool Verify(MlDsaParameterSet set, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
    {
        Params p;
        switch (set)
        {
            case MlDsaParameterSet.MlDsa44: p = P44; break;
            case MlDsaParameterSet.MlDsa65: p = P65; break;
            case MlDsaParameterSet.MlDsa87: p = P87; break;
            default: return false;
        }

        if (publicKey.Length != p.PkSize || signature.Length != p.SigSize || context.Length > MaxContextLength)
        {
            return false;
        }

        // sigDecode
        var cTilde = signature[..p.CTildeSize];
        int zBytes = 32 * p.Gamma1Bits;
        var z = new int[p.L][];
        for (int i = 0; i < p.L; i++)
        {
            z[i] = new int[N];
            UnpackBits(signature.Slice(p.CTildeSize + (i * zBytes), zBytes), p.Gamma1Bits, z[i]);
            for (int j = 0; j < N; j++)
            {
                int v = p.Gamma1 - z[i][j];
                if (Math.Abs(v) >= p.Gamma1 - p.Beta)
                {
                    return false;
                }

                z[i][j] = ToModQ(v);
            }
        }

        var h = HintBitUnpack(p, signature[(p.CTildeSize + (p.L * zBytes))..]);
        if (h is null)
        {
            return false;
        }

        // pkDecode
        var rho = publicKey[..32];
        var t1 = new int[p.K][];
        for (int i = 0; i < p.K; i++)
        {
            t1[i] = new int[N];
            UnpackBits(publicKey.Slice(32 + (i * 320), 320), 10, t1[i]);
        }

        var aHat = ExpandA(p, rho);

        Span<byte> tr = stackalloc byte[64];
        Shake.Shake256(tr, publicKey);
        Span<byte> mu = stackalloc byte[64];
        ComputeMu(tr, message, context, mu);

        var cHat = SampleInBall(p, cTilde);
        Ntt(cHat);

        for (int i = 0; i < p.L; i++)
        {
            Ntt(z[i]);
        }

        var w1 = new int[p.K][];
        for (int i = 0; i < p.K; i++)
        {
            var w = MatrixRowTimesVector(aHat[i], z);
            var t = t1[i];
            for (int j = 0; j < N; j++)
            {
                t[j] <<= D;
            }

            Ntt(t);
            for (int j = 0; j < N; j++)
            {
                w[j] = SubModQ(w[j], MulModQ(cHat[j], t[j]));
            }

            InvNtt(w);
            w1[i] = new int[N];
            for (int j = 0; j < N; j++)
            {
                w1[i][j] = UseHint(p, h[i][j], w[j]);
            }
        }

        Span<byte> cTildePrime = stackalloc byte[p.CTildeSize];
        ComputeCTilde(p, mu, w1, cTildePrime);
        return CryptographicOperations.FixedTimeEquals(cTilde, cTildePrime);
    }

    private static byte[] SignInternal(MlDsaParameterSet set, Params p, ReadOnlySpan<byte> sk, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, ReadOnlySpan<byte> rnd)
    {
        // skDecode
        var rho = sk[..32];
        var key = sk.Slice(32, 32);
        var tr = sk.Slice(64, 64);
        int off = 128;
        int etaBytes = 32 * p.EtaBits;
        var s1Hat = new int[p.L][];
        var s2Hat = new int[p.K][];
        var t0Hat = new int[p.K][];
        var y = new int[p.L][];
        var yHat = new int[p.L][];
        var z = new int[p.L][];
        var w = new int[p.K][];
        var wMinusCs2 = new int[p.K][];
        var tmp = new int[N];
        Span<byte> rhoPrimePrime = stackalloc byte[64];
        try
        {
            try
            {
                for (int i = 0; i < p.L; i++)
                {
                    s1Hat[i] = DecodeEta(p, sk.Slice(off, etaBytes));
                    off += etaBytes;
                }

                for (int i = 0; i < p.K; i++)
                {
                    s2Hat[i] = DecodeEta(p, sk.Slice(off, etaBytes));
                    off += etaBytes;
                }
            }
            catch (ArgumentException)
            {
                throw new CryptographicException($"Invalid {GetName(set)} expanded private key.");
            }

            for (int i = 0; i < p.K; i++)
            {
                t0Hat[i] = DecodeBounded(sk.Slice(off, 32 * D), D, 1 << (D - 1));
                off += 32 * D;
            }

            foreach (var v in s1Hat)
            {
                Ntt(v);
            }

            foreach (var v in s2Hat)
            {
                Ntt(v);
            }

            foreach (var v in t0Hat)
            {
                Ntt(v);
            }

            var aHat = ExpandA(p, rho);

            Span<byte> mu = stackalloc byte[64];
            ComputeMu(tr, message, context, mu);

            // ρ'' ← H(K || rnd || μ, 64)
            Shake.Shake256(rhoPrimePrime, key, rnd, mu);

            Span<byte> cTilde = stackalloc byte[p.CTildeSize];
            for (int i = 0; i < p.L; i++)
            {
                y[i] = new int[N];
                yHat[i] = new int[N];
                z[i] = new int[N];
            }

            var w1 = new int[p.K][];
            var h = new int[p.K][];
            for (int i = 0; i < p.K; i++)
            {
                w1[i] = new int[N];
                wMinusCs2[i] = new int[N];
                h[i] = new int[N];
            }

            int zBytes = 32 * p.Gamma1Bits;

            for (int kappa = 0; ; kappa += p.L)
            {
                if (kappa > ushort.MaxValue - p.L + 1)
                {
                    throw new CryptographicException("ML-DSA signing failed to converge.");
                }

                ExpandMask(p, rhoPrimePrime, kappa, y);
                for (int i = 0; i < p.L; i++)
                {
                    for (int j = 0; j < N; j++)
                    {
                        yHat[i][j] = ToModQ(y[i][j]);
                    }

                    Ntt(yHat[i]);
                }

                for (int i = 0; i < p.K; i++)
                {
                    ClearPoly(w[i]);
                    w[i] = MatrixRowTimesVector(aHat[i], yHat);
                    InvNtt(w[i]);
                    for (int j = 0; j < N; j++)
                    {
                        w1[i][j] = HighBits(p, w[i][j]);
                    }
                }

                ComputeCTilde(p, mu, w1, cTilde);
                var cHat = SampleInBall(p, cTilde);
                Ntt(cHat);

                // z = y + <<c s1>>
                bool reject = false;
                for (int i = 0; i < p.L && !reject; i++)
                {
                    PointwiseMul(cHat, s1Hat[i], tmp);
                    InvNtt(tmp);
                    for (int j = 0; j < N; j++)
                    {
                        int v = AddModQ(ToModQ(y[i][j]), tmp[j]);
                        z[i][j] = v;
                        if (Math.Abs(Centered(v)) >= p.Gamma1 - p.Beta)
                        {
                            reject = true;
                            break;
                        }
                    }
                }

                if (reject)
                {
                    continue;
                }

                // r0 = LowBits(w - <<c s2>>); also keep w - cs2 for the hint.
                for (int i = 0; i < p.K && !reject; i++)
                {
                    PointwiseMul(cHat, s2Hat[i], tmp);
                    InvNtt(tmp);
                    for (int j = 0; j < N; j++)
                    {
                        int v = SubModQ(w[i][j], tmp[j]);
                        wMinusCs2[i][j] = v;
                        Decompose(p, v, out _, out int r0);
                        if (Math.Abs(r0) >= p.Gamma2 - p.Beta)
                        {
                            reject = true;
                            break;
                        }
                    }
                }

                if (reject)
                {
                    continue;
                }

                int hintCount = 0;
                for (int i = 0; i < p.K && !reject; i++)
                {
                    PointwiseMul(cHat, t0Hat[i], tmp);
                    InvNtt(tmp);
                    for (int j = 0; j < N; j++)
                    {
                        int ct0 = tmp[j];
                        if (Math.Abs(Centered(ct0)) >= p.Gamma2)
                        {
                            reject = true;
                            break;
                        }

                        // h = MakeHint(-ct0, w - cs2 + ct0): HighBits(w - cs2 + ct0) != HighBits(w - cs2)
                        int r = AddModQ(wMinusCs2[i][j], ct0);
                        int hint = HighBits(p, r) != HighBits(p, wMinusCs2[i][j]) ? 1 : 0;
                        h[i][j] = hint;
                        hintCount += hint;
                    }
                }

                if (reject || hintCount > p.Omega)
                {
                    continue;
                }

                // sigEncode(c~, z mod± q, h)
                var sig = new byte[p.SigSize];
                cTilde.CopyTo(sig);
                for (int i = 0; i < p.L; i++)
                {
                    for (int j = 0; j < N; j++)
                    {
                        tmp[j] = p.Gamma1 - Centered(z[i][j]);
                    }

                    PackBits(tmp, p.Gamma1Bits, sig.AsSpan(p.CTildeSize + (i * zBytes), zBytes));
                }

                HintBitPack(p, h, sig.AsSpan(p.CTildeSize + (p.L * zBytes)));
                return sig;
            }
        }
        finally
        {
            // Secret key material (s1, s2, t0), the mask y and its derived values, and ρ''.
            ClearPolys(s1Hat);
            ClearPolys(s2Hat);
            ClearPolys(t0Hat);
            ClearPolys(y);
            ClearPolys(yHat);
            ClearPolys(z);
            ClearPolys(w);
            ClearPolys(wMinusCs2);
            Array.Clear(tmp);
            CryptographicOperations.ZeroMemory(rhoPrimePrime);
        }
    }

    private static void ClearPoly(int[]? poly)
    {
        if (poly is not null)
        {
            Array.Clear(poly);
        }
    }

    private static void ClearPolys(int[]?[] polys)
    {
        foreach (var poly in polys)
        {
            ClearPoly(poly);
        }
    }

    private static void CheckContext(ReadOnlySpan<byte> context)
    {
        if (context.Length > MaxContextLength)
        {
            throw new ArgumentException($"ML-DSA context must be at most {MaxContextLength} bytes.", nameof(context));
        }
    }

    private static Params Get(MlDsaParameterSet set) => set switch
    {
        MlDsaParameterSet.MlDsa44 => P44,
        MlDsaParameterSet.MlDsa65 => P65,
        MlDsaParameterSet.MlDsa87 => P87,
        _ => throw new ArgumentOutOfRangeException(nameof(set)),
    };

    // μ ← H(tr || M', 64) with M' = 0x00 || len(ctx) || ctx || M.
    private static void ComputeMu(ReadOnlySpan<byte> tr, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context, Span<byte> mu)
    {
        var s = Shake.Create256();
        s.Absorb(tr);
        s.Absorb(0);
        s.Absorb((byte)context.Length);
        s.Absorb(context);
        s.Absorb(message);
        s.Squeeze(mu);
    }

    // c~ ← H(μ || w1Encode(w1), λ/4)
    private static void ComputeCTilde(Params p, ReadOnlySpan<byte> mu, int[][] w1, Span<byte> cTilde)
    {
        int bytes = 32 * p.W1Bits;
        var encoded = new byte[p.K * bytes];
        for (int i = 0; i < p.K; i++)
        {
            PackBits(w1[i], p.W1Bits, encoded.AsSpan(i * bytes, bytes));
        }

        Shake.Shake256(cTilde, mu, encoded);
    }

    // ---- Sampling ----

    private static int[][][] ExpandA(Params p, ReadOnlySpan<byte> rho)
    {
        var a = new int[p.K][][];
        Span<byte> seed = stackalloc byte[34];
        rho.CopyTo(seed);
        var buf = new byte[Shake.Rate128];
        for (int r = 0; r < p.K; r++)
        {
            a[r] = new int[p.L][];
            for (int s = 0; s < p.L; s++)
            {
                seed[32] = (byte)s;
                seed[33] = (byte)r;
                a[r][s] = RejNttPoly(seed, buf);
            }
        }

        return a;
    }

    private static int[] RejNttPoly(ReadOnlySpan<byte> seed, byte[] buf)
    {
        var xof = Shake.Create128();
        xof.Absorb(seed);
        var a = new int[N];
        int j = 0;
        while (j < N)
        {
            xof.Squeeze(buf);
            for (int o = 0; o + 3 <= buf.Length && j < N; o += 3)
            {
                int v = buf[o] | (buf[o + 1] << 8) | ((buf[o + 2] & 0x7F) << 16);
                if (v < Q)
                {
                    a[j++] = v;
                }
            }
        }

        return a;
    }

    private static (int[][] S1, int[][] S2) ExpandS(Params p, ReadOnlySpan<byte> rhoPrime)
    {
        Span<byte> seed = stackalloc byte[66];
        var buf = new byte[Shake.Rate256];
        try
        {
            rhoPrime.CopyTo(seed);
            var s1 = new int[p.L][];
            var s2 = new int[p.K][];
            for (int r = 0; r < p.L; r++)
            {
                seed[64] = (byte)r;
                seed[65] = (byte)(r >> 8);
                s1[r] = RejBoundedPoly(p.Eta, seed, buf);
            }

            for (int r = 0; r < p.K; r++)
            {
                int idx = r + p.L;
                seed[64] = (byte)idx;
                seed[65] = (byte)(idx >> 8);
                s2[r] = RejBoundedPoly(p.Eta, seed, buf);
            }

            return (s1, s2);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(buf);
        }
    }

    // Returns coefficients in [-η, η].
    private static int[] RejBoundedPoly(int eta, ReadOnlySpan<byte> seed, byte[] buf)
    {
        var xof = Shake.Create256();
        try
        {
            xof.Absorb(seed);
            var a = new int[N];
            int j = 0;
            while (j < N)
            {
                xof.Squeeze(buf);
                for (int o = 0; o < buf.Length && j < N; o++)
                {
                    int z0 = buf[o] & 0x0F;
                    int z1 = buf[o] >> 4;
                    if (CoeffFromHalfByte(eta, z0, out int c0))
                    {
                        a[j++] = c0;
                    }

                    if (j < N && CoeffFromHalfByte(eta, z1, out int c1))
                    {
                        a[j++] = c1;
                    }
                }
            }

            return a;
        }
        finally
        {
            xof.Reset();
        }
    }

    private static bool CoeffFromHalfByte(int eta, int b, out int coeff)
    {
        if (eta == 2 && b < 15)
        {
            coeff = 2 - (b % 5);
            return true;
        }

        if (eta == 4 && b < 9)
        {
            coeff = 4 - b;
            return true;
        }

        coeff = 0;
        return false;
    }

    // Fills y with centered coefficients in [-γ1+1, γ1].
    private static void ExpandMask(Params p, ReadOnlySpan<byte> rhoPrimePrime, int kappa, int[][] y)
    {
        Span<byte> seed = stackalloc byte[66];
        var v = new byte[32 * p.Gamma1Bits];
        try
        {
            rhoPrimePrime.CopyTo(seed);
            for (int r = 0; r < p.L; r++)
            {
                int idx = kappa + r;
                seed[64] = (byte)idx;
                seed[65] = (byte)(idx >> 8);
                Shake.Shake256(v, seed);
                UnpackBits(v, p.Gamma1Bits, y[r]);
                for (int j = 0; j < N; j++)
                {
                    y[r][j] = p.Gamma1 - y[r][j];
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(v);
        }
    }

    // Returns c with τ coefficients in {-1, 1} (mod q representation).
    private static int[] SampleInBall(Params p, ReadOnlySpan<byte> rho)
    {
        var xof = Shake.Create256();
        xof.Absorb(rho);
        var buf = new byte[Shake.Rate256];
        xof.Squeeze(buf);
        ulong signs = BinaryPrimitives.ReadUInt64LittleEndian(buf);
        int pos = 8;
        var c = new int[N];
        for (int i = N - p.Tau; i < N; i++)
        {
            int j;
            do
            {
                if (pos == buf.Length)
                {
                    xof.Squeeze(buf);
                    pos = 0;
                }

                j = buf[pos++];
            }
            while (j > i);

            c[i] = c[j];
            c[j] = (signs & 1) == 0 ? 1 : Q - 1;
            signs >>= 1;
        }

        return c;
    }

    // ---- Rounding ----

    // r in [0, q). r0 = r mod± 2γ2, r1 per FIPS 204 Algorithm 36.
    private static void Decompose(Params p, int r, out int r1, out int r0)
    {
        int alpha = 2 * p.Gamma2;
        r0 = r % alpha;
        if (r0 > p.Gamma2)
        {
            r0 -= alpha;
        }

        if (r - r0 == Q - 1)
        {
            r1 = 0;
            r0 -= 1;
        }
        else
        {
            r1 = (r - r0) / alpha;
        }
    }

    private static int HighBits(Params p, int r)
    {
        Decompose(p, r, out int r1, out _);
        return r1;
    }

    private static int UseHint(Params p, int h, int r)
    {
        int m = (Q - 1) / (2 * p.Gamma2);
        Decompose(p, r, out int r1, out int r0);
        if (h == 1)
        {
            return r0 > 0 ? (r1 + 1) % m : (r1 - 1 + m) % m;
        }

        return r1;
    }

    // ---- Encoding ----

    // BitPack value transform: b - w (non-negative when w in [-a, b]).
    private static void BitPack(int[] w, int b, int[] output)
    {
        for (int j = 0; j < N; j++)
        {
            output[j] = b - w[j];
        }
    }

    // Decodes a BitPack(w, b - ?, b) polynomial and returns it reduced mod q.
    private static int[] DecodeBounded(ReadOnlySpan<byte> input, int bits, int b)
    {
        var w = new int[N];
        UnpackBits(input, bits, w);
        for (int j = 0; j < N; j++)
        {
            w[j] = ToModQ(b - w[j]);
        }

        return w;
    }

    private static void PackBits(ReadOnlySpan<int> values, int bits, Span<byte> output)
    {
        ulong acc = 0;
        int n = 0;
        int o = 0;
        foreach (int v in values)
        {
            acc |= (ulong)(uint)v << n;
            n += bits;
            while (n >= 8)
            {
                output[o++] = (byte)acc;
                acc >>= 8;
                n -= 8;
            }
        }
    }

    private static void UnpackBits(ReadOnlySpan<byte> input, int bits, Span<int> values)
    {
        ulong acc = 0;
        int n = 0;
        int i = 0;
        ulong mask = (1UL << bits) - 1;
        for (int j = 0; j < values.Length; j++)
        {
            while (n < bits)
            {
                acc |= (ulong)input[i++] << n;
                n += 8;
            }

            values[j] = (int)(acc & mask);
            acc >>= bits;
            n -= bits;
        }
    }

    private static void HintBitPack(Params p, int[][] h, Span<byte> y)
    {
        y.Clear();
        int index = 0;
        for (int i = 0; i < p.K; i++)
        {
            for (int j = 0; j < N; j++)
            {
                if (h[i][j] != 0)
                {
                    y[index++] = (byte)j;
                }
            }

            y[p.Omega + i] = (byte)index;
        }
    }

    // FIPS 204 Algorithm 21; returns null for malformed encodings.
    private static int[][]? HintBitUnpack(Params p, ReadOnlySpan<byte> y)
    {
        var h = new int[p.K][];
        int index = 0;
        for (int i = 0; i < p.K; i++)
        {
            h[i] = new int[N];
            int end = y[p.Omega + i];
            if (end < index || end > p.Omega)
            {
                return null;
            }

            int first = index;
            while (index < end)
            {
                if (index > first && y[index - 1] >= y[index])
                {
                    return null;
                }

                h[i][y[index]] = 1;
                index++;
            }
        }

        for (int i = index; i < p.Omega; i++)
        {
            if (y[i] != 0)
            {
                return null;
            }
        }

        return h;
    }

    // ---- Arithmetic mod q (all values canonical in [0, q)) ----

    private static int ToModQ(int v)
    {
        v %= Q;
        return v < 0 ? v + Q : v;
    }

    private static int[] ToModQ(int[] v)
    {
        var r = new int[N];
        for (int j = 0; j < N; j++)
        {
            r[j] = ToModQ(v[j]);
        }

        return r;
    }

    private static int Centered(int v) => v > (Q - 1) / 2 ? v - Q : v;

    private static int AddModQ(int a, int b)
    {
        int r = a + b;
        return r >= Q ? r - Q : r;
    }

    private static int SubModQ(int a, int b)
    {
        int r = a - b;
        return r < 0 ? r + Q : r;
    }

    private static int MulModQ(int a, int b) => (int)((long)a * b % Q);

    private static void PointwiseMul(int[] a, int[] b, int[] output)
    {
        for (int j = 0; j < N; j++)
        {
            output[j] = MulModQ(a[j], b[j]);
        }
    }

    private static int[] MatrixRowTimesVector(int[][] row, int[][] vHat)
    {
        var acc = new long[N];
        for (int s = 0; s < row.Length; s++)
        {
            var a = row[s];
            var v = vHat[s];
            for (int j = 0; j < N; j++)
            {
                acc[j] += (long)a[j] * v[j] % Q;
            }
        }

        var r = new int[N];
        for (int j = 0; j < N; j++)
        {
            r[j] = (int)(acc[j] % Q);
        }

        return r;
    }

    private static int[] BuildZetas()
    {
        var z = new int[N];
        for (int k = 0; k < N; k++)
        {
            int e = 0;
            for (int b = 0; b < 8; b++)
            {
                e |= ((k >> b) & 1) << (7 - b);
            }

            long r = 1;
            long baseV = 1753;
            while (e > 0)
            {
                if ((e & 1) != 0)
                {
                    r = r * baseV % Q;
                }

                baseV = baseV * baseV % Q;
                e >>= 1;
            }

            z[k] = (int)r;
        }

        return z;
    }

    // FIPS 204 Algorithm 41.
    private static void Ntt(int[] w)
    {
        int m = 0;
        for (int len = 128; len >= 1; len >>= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                int zeta = Zetas[++m];
                for (int j = start; j < start + len; j++)
                {
                    int t = MulModQ(zeta, w[j + len]);
                    w[j + len] = SubModQ(w[j], t);
                    w[j] = AddModQ(w[j], t);
                }
            }
        }
    }

    // FIPS 204 Algorithm 42.
    private static void InvNtt(int[] w)
    {
        int m = N;
        for (int len = 1; len < N; len <<= 1)
        {
            for (int start = 0; start < N; start += 2 * len)
            {
                int zeta = Q - Zetas[--m];
                for (int j = start; j < start + len; j++)
                {
                    int t = w[j];
                    w[j] = AddModQ(t, w[j + len]);
                    w[j + len] = MulModQ(zeta, SubModQ(t, w[j + len]));
                }
            }
        }

        for (int j = 0; j < N; j++)
        {
            w[j] = MulModQ(InvN, w[j]);
        }
    }

    private sealed class Params
    {
        public Params(int k, int l, int eta, int tau, int beta, int gamma1, int gamma2, int omega, int lambda)
        {
            K = k;
            L = l;
            Eta = eta;
            Tau = tau;
            Beta = beta;
            Gamma1 = gamma1;
            Gamma2 = gamma2;
            Omega = omega;
            Lambda = lambda;
            Gamma1Bits = gamma1 == 1 << 17 ? 18 : 20;
            EtaBits = eta == 2 ? 3 : 4;
            W1Bits = gamma2 == (Q - 1) / 88 ? 6 : 4;
            CTildeSize = lambda / 4;
            PkSize = 32 + (320 * k);
            SkSize = 128 + (32 * EtaBits * (k + l)) + (32 * D * k);
            SigSize = CTildeSize + (l * 32 * Gamma1Bits) + omega + k;
        }

        public int K { get; }

        public int L { get; }

        public int Eta { get; }

        public int Tau { get; }

        public int Beta { get; }

        public int Gamma1 { get; }

        public int Gamma2 { get; }

        public int Omega { get; }

        public int Lambda { get; }

        public int Gamma1Bits { get; }

        public int EtaBits { get; }

        public int W1Bits { get; }

        public int CTildeSize { get; }

        public int PkSize { get; }

        public int SkSize { get; }

        public int SigSize { get; }
    }
}
