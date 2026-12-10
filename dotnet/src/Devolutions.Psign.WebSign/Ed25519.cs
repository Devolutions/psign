using System.Security.Cryptography;

namespace Devolutions.Psign.WebSign;

/// <summary>
/// Managed Ed25519 (RFC 8032), used by WebSign. The BCL has no Ed25519, so this is a port of the public-domain TweetNaCl
/// arithmetic (16 x 16-bit limbs, constant-time conditional swaps and selects for secret-dependent steps).
/// <see cref="Verify"/> applies the same strict rules as Rust <c>ed25519_dalek::VerifyingKey::verify_strict</c>:
/// canonical <c>S</c>, both <c>A</c> and <c>R</c> must decode and must not have small order, and the recomputed
/// <c>R</c> must equal the signature's <c>R</c> byte for byte.
/// </summary>
public static class Ed25519
{
    /// <summary>Seed / public key / scalar length.</summary>
    public const int KeyLength = 32;

    /// <summary>Signature length.</summary>
    public const int SignatureLength = 64;

    private static readonly long[] Gf0 = new long[16];
    private static readonly long[] Gf1 = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    private static readonly long[] D =
    [
        0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
        0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203,
    ];

    private static readonly long[] D2 =
    [
        0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
    ];

    private static readonly long[] Bx =
    [
        0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
    ];

    private static readonly long[] By =
    [
        0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    ];

    private static readonly long[] SqrtM1 =
    [
        0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
        0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83,
    ];

    private static readonly long[] L =
    [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    /// <summary>Derive the public key of a 32-byte seed.</summary>
    public static byte[] PublicKeyFromSeed(ReadOnlySpan<byte> seed)
    {
        RequireLength(seed, KeyLength, "Ed25519 seed");
        var h = SHA512.HashData(seed);
        try
        {
            Clamp(h);
            var p = NewPoint();
            ScalarBase(p, h.AsSpan(0, 32));
            var pk = new byte[32];
            Pack(pk, p);
            return pk;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(h);
        }
    }

    /// <summary>Deterministic RFC 8032 signature of <paramref name="message"/> with a 32-byte seed.</summary>
    public static byte[] Sign(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> message)
    {
        RequireLength(seed, KeyLength, "Ed25519 seed");
        var d = SHA512.HashData(seed);
        var nonceInput = new byte[32 + message.Length];
        var x = new long[64];
        try
        {
            Clamp(d);
            var pk = new byte[32];
            var p = NewPoint();
            ScalarBase(p, d.AsSpan(0, 32));
            Pack(pk, p);

            d.AsSpan(32, 32).CopyTo(nonceInput);
            message.CopyTo(nonceInput.AsSpan(32));
            var r = SHA512.HashData(nonceInput);
            Reduce(r);
            p = NewPoint();
            ScalarBase(p, r.AsSpan(0, 32));
            var sig = new byte[64];
            Pack(sig, p);

            var h = HashRam(sig.AsSpan(0, 32), pk, message);
            for (int i = 0; i < 32; i++)
            {
                x[i] = r[i];
            }

            for (int i = 0; i < 32; i++)
            {
                for (int j = 0; j < 32; j++)
                {
                    x[i + j] += h[i] * (long)d[j];
                }
            }

            ModL(sig.AsSpan(32, 32), x);
            CryptographicOperations.ZeroMemory(r);
            return sig;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(d);
            CryptographicOperations.ZeroMemory(nonceInput.AsSpan(0, 32));
            Array.Clear(x);
        }
    }

    /// <summary>
    /// Whether <paramref name="publicKey"/> is a canonical RFC 8032 §5.1.3 encoding of a curve point:
    /// <c>y &lt; p</c>, not <c>x = 0</c> with the sign bit set, and on the curve (Rust
    /// <c>psign_websign::is_valid_ed25519_public_key</c>).
    /// </summary>
    public static bool IsValidPublicKey(ReadOnlySpan<byte> publicKey) =>
        publicKey.Length == KeyLength && IsCanonicalPointEncoding(publicKey) && UnpackNeg(NewPoint(), publicKey);

    private static bool IsCanonicalPointEncoding(ReadOnlySpan<byte> p)
    {
        bool sign = (p[31] & 0x80) != 0;
        int top = p[31] & 0x7F;
        var middle = p[1..31];
        bool middleAllFf = !middle.ContainsAnyExcept((byte)0xFF);

        // p = 2^255 - 19: the 255-bit y is >= p only as ED..FF 7F through FF..FF 7F.
        bool yNotReduced = top == 0x7F && middleAllFf && p[0] >= 0xED;

        // x = 0 exactly for y = 1 and y = p - 1; the sign bit must then be clear.
        bool yIsOne = p[0] == 1 && !middle.ContainsAnyExcept((byte)0) && top == 0;
        bool yIsMinusOne = p[0] == 0xEC && middleAllFf && top == 0x7F;
        return !yNotReduced && !(sign && (yIsOne || yIsMinusOne));
    }

    /// <summary>Strict verification (see the type remarks). Returns <c>false</c> for any malformed input.</summary>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != KeyLength || signature.Length != SignatureLength)
        {
            return false;
        }

        if (!IsCanonicalScalar(signature.Slice(32, 32)))
        {
            return false;
        }

        var negA = NewPoint();
        if (!IsCanonicalPointEncoding(publicKey) || !UnpackNeg(negA, publicKey) || IsSmallOrder(negA))
        {
            return false;
        }

        var negR = NewPoint();
        if (!UnpackNeg(negR, signature[..32]) || IsSmallOrder(negR))
        {
            return false;
        }

        var h = HashRam(signature[..32], publicKey, message);
        var p = NewPoint();
        ScalarMult(p, negA, h);
        var q = NewPoint();
        ScalarBase(q, signature.Slice(32, 32));
        Add(p, q);
        Span<byte> t = stackalloc byte[32];
        Pack(t, p);
        return t.SequenceEqual(signature[..32]);
    }

    private static void RequireLength(ReadOnlySpan<byte> value, int length, string what)
    {
        if (value.Length != length)
        {
            throw new ArgumentException($"{what} must be {length} bytes");
        }
    }

    private static void Clamp(byte[] h)
    {
        h[0] &= 248;
        h[31] &= 127;
        h[31] |= 64;
    }

    private static byte[] HashRam(ReadOnlySpan<byte> r, ReadOnlySpan<byte> a, ReadOnlySpan<byte> m)
    {
        var buf = new byte[64 + m.Length];
        r.CopyTo(buf);
        a.CopyTo(buf.AsSpan(32));
        m.CopyTo(buf.AsSpan(64));
        var h = SHA512.HashData(buf);
        Reduce(h);
        return h;
    }

    private static bool IsCanonicalScalar(ReadOnlySpan<byte> s)
    {
        for (int i = 31; i >= 0; i--)
        {
            if (s[i] < L[i])
            {
                return true;
            }

            if (s[i] > L[i])
            {
                return false;
            }
        }

        return false; // equal to L
    }

    private static long[][] NewPoint() => [new long[16], new long[16], new long[16], new long[16]];

    private static void Set(long[] r, long[] a) => Array.Copy(a, r, 16);

    private static void Car(long[] o)
    {
        for (int i = 0; i < 16; i++)
        {
            o[i] += 1L << 16;
            long c = o[i] >> 16;
            if (i < 15)
            {
                o[i + 1] += c - 1;
            }
            else
            {
                o[0] += 38 * (c - 1);
            }

            o[i] -= c << 16;
        }
    }

    private static void Sel(long[] p, long[] q, int b)
    {
        long c = ~(b - 1);
        for (int i = 0; i < 16; i++)
        {
            long t = c & (p[i] ^ q[i]);
            p[i] ^= t;
            q[i] ^= t;
        }
    }

    private static void Pack25519(Span<byte> o, long[] n)
    {
        var m = new long[16];
        var t = (long[])n.Clone();
        Car(t);
        Car(t);
        Car(t);
        for (int j = 0; j < 2; j++)
        {
            m[0] = t[0] - 0xffed;
            for (int i = 1; i < 15; i++)
            {
                m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                m[i - 1] &= 0xffff;
            }

            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            int b = (int)((m[15] >> 16) & 1);
            m[14] &= 0xffff;
            Sel(t, m, 1 - b);
        }

        for (int i = 0; i < 16; i++)
        {
            o[2 * i] = (byte)(t[i] & 0xff);
            o[(2 * i) + 1] = (byte)((t[i] >> 8) & 0xff);
        }
    }

    private static bool Neq(long[] a, long[] b)
    {
        Span<byte> c = stackalloc byte[32];
        Span<byte> d = stackalloc byte[32];
        Pack25519(c, a);
        Pack25519(d, b);
        return !CryptographicOperations.FixedTimeEquals(c, d);
    }

    private static int Parity(long[] a)
    {
        Span<byte> d = stackalloc byte[32];
        Pack25519(d, a);
        return d[0] & 1;
    }

    private static void Unpack25519(long[] o, ReadOnlySpan<byte> n)
    {
        for (int i = 0; i < 16; i++)
        {
            o[i] = n[2 * i] + ((long)n[(2 * i) + 1] << 8);
        }

        o[15] &= 0x7fff;
    }

    private static void A(long[] o, long[] a, long[] b)
    {
        for (int i = 0; i < 16; i++)
        {
            o[i] = a[i] + b[i];
        }
    }

    private static void Z(long[] o, long[] a, long[] b)
    {
        for (int i = 0; i < 16; i++)
        {
            o[i] = a[i] - b[i];
        }
    }

    private static void M(long[] o, long[] a, long[] b)
    {
        Span<long> t = stackalloc long[31];
        for (int i = 0; i < 16; i++)
        {
            for (int j = 0; j < 16; j++)
            {
                t[i + j] += a[i] * b[j];
            }
        }

        for (int i = 0; i < 15; i++)
        {
            t[i] += 38 * t[i + 16];
        }

        for (int i = 0; i < 16; i++)
        {
            o[i] = t[i];
        }

        Car(o);
        Car(o);
    }

    private static void S(long[] o, long[] a) => M(o, a, a);

    private static void Inv25519(long[] o, long[] input)
    {
        var c = (long[])input.Clone();
        for (int a = 253; a >= 0; a--)
        {
            S(c, c);
            if (a != 2 && a != 4)
            {
                M(c, c, input);
            }
        }

        Set(o, c);
    }

    private static void Pow2523(long[] o, long[] input)
    {
        var c = (long[])input.Clone();
        for (int a = 250; a >= 0; a--)
        {
            S(c, c);
            if (a != 1)
            {
                M(c, c, input);
            }
        }

        Set(o, c);
    }

    private static void Add(long[][] p, long[][] q)
    {
        long[] a = new long[16], b = new long[16], c = new long[16], d = new long[16], t = new long[16];
        long[] e = new long[16], f = new long[16], g = new long[16], h = new long[16];
        Z(a, p[1], p[0]);
        Z(t, q[1], q[0]);
        M(a, a, t);
        A(b, p[0], p[1]);
        A(t, q[0], q[1]);
        M(b, b, t);
        M(c, p[3], q[3]);
        M(c, c, D2);
        M(d, p[2], q[2]);
        A(d, d, d);
        Z(e, b, a);
        Z(f, d, c);
        A(g, d, c);
        A(h, b, a);
        M(p[0], e, f);
        M(p[1], h, g);
        M(p[2], g, f);
        M(p[3], e, h);
    }

    private static void CSwap(long[][] p, long[][] q, int b)
    {
        for (int i = 0; i < 4; i++)
        {
            Sel(p[i], q[i], b);
        }
    }

    private static void Pack(Span<byte> r, long[][] p)
    {
        long[] tx = new long[16], ty = new long[16], zi = new long[16];
        Inv25519(zi, p[2]);
        M(tx, p[0], zi);
        M(ty, p[1], zi);
        Pack25519(r, ty);
        r[31] ^= (byte)(Parity(tx) << 7);
    }

    private static void ScalarMult(long[][] p, long[][] q, ReadOnlySpan<byte> s)
    {
        Set(p[0], Gf0);
        Set(p[1], Gf1);
        Set(p[2], Gf1);
        Set(p[3], Gf0);
        for (int i = 255; i >= 0; i--)
        {
            int b = (s[i / 8] >> (i & 7)) & 1;
            CSwap(p, q, b);
            Add(q, p);
            Add(p, p);
            CSwap(p, q, b);
        }
    }

    private static void ScalarBase(long[][] p, ReadOnlySpan<byte> s)
    {
        var q = NewPoint();
        Set(q[0], Bx);
        Set(q[1], By);
        Set(q[2], Gf1);
        M(q[3], Bx, By);
        ScalarMult(p, q, s);
    }

    /// <summary>Decode <paramref name="p"/> and negate it (TweetNaCl <c>unpackneg</c>).</summary>
    private static bool UnpackNeg(long[][] r, ReadOnlySpan<byte> p)
    {
        long[] t = new long[16], chk = new long[16], num = new long[16], den = new long[16];
        long[] den2 = new long[16], den4 = new long[16], den6 = new long[16];
        Set(r[2], Gf1);
        Unpack25519(r[1], p);
        S(num, r[1]);
        M(den, num, D);
        Z(num, num, r[2]);
        A(den, r[2], den);
        S(den2, den);
        S(den4, den2);
        M(den6, den4, den2);
        M(t, den6, num);
        M(t, t, den);
        Pow2523(t, t);
        M(t, t, num);
        M(t, t, den);
        M(t, t, den);
        M(r[0], t, den);
        S(chk, r[0]);
        M(chk, chk, den);
        if (Neq(chk, num))
        {
            M(r[0], r[0], SqrtM1);
        }

        S(chk, r[0]);
        M(chk, chk, den);
        if (Neq(chk, num))
        {
            return false;
        }

        if (Parity(r[0]) == (p[31] >> 7))
        {
            Z(r[0], Gf0, r[0]);
        }

        M(r[3], r[0], r[1]);
        return true;
    }

    /// <summary>[8]P is the identity (X = 0 and Y = Z in extended coordinates).</summary>
    private static bool IsSmallOrder(long[][] point)
    {
        var p = NewPoint();
        for (int i = 0; i < 4; i++)
        {
            Set(p[i], point[i]);
        }

        for (int i = 0; i < 3; i++)
        {
            var copy = NewPoint();
            for (int k = 0; k < 4; k++)
            {
                Set(copy[k], p[k]);
            }

            Add(p, copy);
        }

        Span<byte> x = stackalloc byte[32];
        Pack25519(x, p[0]);
        foreach (var b in x)
        {
            if (b != 0)
            {
                return false;
            }
        }

        return !Neq(p[1], p[2]);
    }

    private static void ModL(Span<byte> r, long[] x)
    {
        long carry;
        for (int i = 63; i >= 32; i--)
        {
            carry = 0;
            int j;
            for (j = i - 32; j < i - 12; j++)
            {
                x[j] += carry - (16 * x[i] * L[j - (i - 32)]);
                carry = (x[j] + 128) >> 8;
                x[j] -= carry << 8;
            }

            x[j] += carry;
            x[i] = 0;
        }

        carry = 0;
        for (int j = 0; j < 32; j++)
        {
            x[j] += carry - ((x[31] >> 4) * L[j]);
            carry = x[j] >> 8;
            x[j] &= 255;
        }

        for (int j = 0; j < 32; j++)
        {
            x[j] -= carry * L[j];
        }

        for (int i = 0; i < 32; i++)
        {
            x[i + 1] += x[i] >> 8;
            r[i] = (byte)(x[i] & 255);
        }
    }

    /// <summary>Reduce a 64-byte little-endian value modulo L into its first 32 bytes.</summary>
    private static void Reduce(byte[] r)
    {
        var x = new long[64];
        for (int i = 0; i < 64; i++)
        {
            x[i] = r[i];
        }

        Array.Clear(r);
        ModL(r.AsSpan(0, 32), x);
    }
}
