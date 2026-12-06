using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Devolutions.Psign.Core.Crypto;

/// <summary>
/// Managed Keccak-f[1600] sponge with SHAKE128 / SHAKE256 incremental absorb and squeeze
/// (FIPS 202). Used by <see cref="MlDsa"/> so that ML-DSA does not depend on platform SHAKE
/// support (System.Security.Cryptography.Shake128/256 are unavailable on some platforms).
/// </summary>
internal sealed class Shake
{
    /// <summary>SHAKE128 rate in bytes.</summary>
    public const int Rate128 = 168;

    /// <summary>SHAKE256 rate in bytes.</summary>
    public const int Rate256 = 136;

    private static readonly ulong[] RoundConstants =
    [
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
        0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
        0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
        0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL,
    ];

    private readonly ulong[] _state = new ulong[25];
    private readonly byte[] _buffer;
    private readonly int _rate;
    private int _position;
    private bool _squeezing;

    private Shake(int rate)
    {
        _rate = rate;
        _buffer = new byte[rate];
    }

    /// <summary>Creates a new SHAKE128 instance.</summary>
    public static Shake Create128() => new(Rate128);

    /// <summary>Creates a new SHAKE256 instance.</summary>
    public static Shake Create256() => new(Rate256);

    /// <summary>Resets the sponge to its initial state (same rate), wiping any absorbed material.</summary>
    public void Reset()
    {
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_state.AsSpan()));
        CryptographicOperations.ZeroMemory(_buffer);
        _position = 0;
        _squeezing = false;
    }

    /// <summary>Absorbs more input. Must not be called after squeezing started.</summary>
    public void Absorb(ReadOnlySpan<byte> data)
    {
        if (_squeezing)
        {
            throw new InvalidOperationException("Cannot absorb after squeezing has started.");
        }

        while (data.Length > 0)
        {
            int take = Math.Min(_rate - _position, data.Length);
            data[..take].CopyTo(_buffer.AsSpan(_position));
            _position += take;
            data = data[take..];
            if (_position == _rate)
            {
                AbsorbBlock();
                _position = 0;
            }
        }
    }

    /// <summary>Absorbs a single byte.</summary>
    public void Absorb(byte value)
    {
        Span<byte> one = [value];
        Absorb(one);
    }

    /// <summary>Squeezes output; may be called repeatedly to continue the XOF stream.</summary>
    public void Squeeze(Span<byte> output)
    {
        if (!_squeezing)
        {
            // SHAKE domain separation (0x1F) and pad10*1.
            Array.Clear(_buffer, _position, _rate - _position);
            _buffer[_position] ^= 0x1F;
            _buffer[_rate - 1] ^= 0x80;
            AbsorbBlock();
            ExtractBlock();
            _position = 0;
            _squeezing = true;
        }

        while (output.Length > 0)
        {
            if (_position == _rate)
            {
                Permute(_state);
                ExtractBlock();
                _position = 0;
            }

            int take = Math.Min(_rate - _position, output.Length);
            _buffer.AsSpan(_position, take).CopyTo(output);
            _position += take;
            output = output[take..];
        }
    }

    /// <summary>One-shot SHAKE256 over the concatenation of the given inputs.</summary>
    public static void Shake256(Span<byte> output, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b = default, ReadOnlySpan<byte> c = default)
    {
        var s = Create256();
        try
        {
            s.Absorb(a);
            s.Absorb(b);
            s.Absorb(c);
            s.Squeeze(output);
        }
        finally
        {
            s.Reset();
        }
    }

    private void AbsorbBlock()
    {
        for (int i = 0; i < _rate / 8; i++)
        {
            _state[i] ^= BinaryPrimitives.ReadUInt64LittleEndian(_buffer.AsSpan(i * 8));
        }

        Permute(_state);
    }

    private void ExtractBlock()
    {
        for (int i = 0; i < _rate / 8; i++)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(_buffer.AsSpan(i * 8), _state[i]);
        }
    }

    /// <summary>Keccak-f[1600] permutation (24 rounds).</summary>
    internal static void Permute(ulong[] a)
    {
        ulong a00 = a[0], a01 = a[1], a02 = a[2], a03 = a[3], a04 = a[4];
        ulong a05 = a[5], a06 = a[6], a07 = a[7], a08 = a[8], a09 = a[9];
        ulong a10 = a[10], a11 = a[11], a12 = a[12], a13 = a[13], a14 = a[14];
        ulong a15 = a[15], a16 = a[16], a17 = a[17], a18 = a[18], a19 = a[19];
        ulong a20 = a[20], a21 = a[21], a22 = a[22], a23 = a[23], a24 = a[24];

        for (int round = 0; round < 24; round++)
        {
            // Theta
            ulong c0 = a00 ^ a05 ^ a10 ^ a15 ^ a20;
            ulong c1 = a01 ^ a06 ^ a11 ^ a16 ^ a21;
            ulong c2 = a02 ^ a07 ^ a12 ^ a17 ^ a22;
            ulong c3 = a03 ^ a08 ^ a13 ^ a18 ^ a23;
            ulong c4 = a04 ^ a09 ^ a14 ^ a19 ^ a24;
            ulong d0 = c4 ^ BitOperations.RotateLeft(c1, 1);
            ulong d1 = c0 ^ BitOperations.RotateLeft(c2, 1);
            ulong d2 = c1 ^ BitOperations.RotateLeft(c3, 1);
            ulong d3 = c2 ^ BitOperations.RotateLeft(c4, 1);
            ulong d4 = c3 ^ BitOperations.RotateLeft(c0, 1);
            a00 ^= d0; a05 ^= d0; a10 ^= d0; a15 ^= d0; a20 ^= d0;
            a01 ^= d1; a06 ^= d1; a11 ^= d1; a16 ^= d1; a21 ^= d1;
            a02 ^= d2; a07 ^= d2; a12 ^= d2; a17 ^= d2; a22 ^= d2;
            a03 ^= d3; a08 ^= d3; a13 ^= d3; a18 ^= d3; a23 ^= d3;
            a04 ^= d4; a09 ^= d4; a14 ^= d4; a19 ^= d4; a24 ^= d4;

            // Rho and Pi: B[y, 2x+3y] = ROT(A[x, y], r[x, y]); index = x + 5y.
            ulong b00 = a00;
            ulong b10 = BitOperations.RotateLeft(a01, 1);
            ulong b20 = BitOperations.RotateLeft(a02, 62);
            ulong b05 = BitOperations.RotateLeft(a03, 28);
            ulong b15 = BitOperations.RotateLeft(a04, 27);
            ulong b16 = BitOperations.RotateLeft(a05, 36);
            ulong b01 = BitOperations.RotateLeft(a06, 44);
            ulong b11 = BitOperations.RotateLeft(a07, 6);
            ulong b21 = BitOperations.RotateLeft(a08, 55);
            ulong b06 = BitOperations.RotateLeft(a09, 20);
            ulong b07 = BitOperations.RotateLeft(a10, 3);
            ulong b17 = BitOperations.RotateLeft(a11, 10);
            ulong b02 = BitOperations.RotateLeft(a12, 43);
            ulong b12 = BitOperations.RotateLeft(a13, 25);
            ulong b22 = BitOperations.RotateLeft(a14, 39);
            ulong b23 = BitOperations.RotateLeft(a15, 41);
            ulong b08 = BitOperations.RotateLeft(a16, 45);
            ulong b18 = BitOperations.RotateLeft(a17, 15);
            ulong b03 = BitOperations.RotateLeft(a18, 21);
            ulong b13 = BitOperations.RotateLeft(a19, 8);
            ulong b14 = BitOperations.RotateLeft(a20, 18);
            ulong b24 = BitOperations.RotateLeft(a21, 2);
            ulong b09 = BitOperations.RotateLeft(a22, 61);
            ulong b19 = BitOperations.RotateLeft(a23, 56);
            ulong b04 = BitOperations.RotateLeft(a24, 14);

            // Chi
            a00 = b00 ^ (~b01 & b02); a01 = b01 ^ (~b02 & b03); a02 = b02 ^ (~b03 & b04); a03 = b03 ^ (~b04 & b00); a04 = b04 ^ (~b00 & b01);
            a05 = b05 ^ (~b06 & b07); a06 = b06 ^ (~b07 & b08); a07 = b07 ^ (~b08 & b09); a08 = b08 ^ (~b09 & b05); a09 = b09 ^ (~b05 & b06);
            a10 = b10 ^ (~b11 & b12); a11 = b11 ^ (~b12 & b13); a12 = b12 ^ (~b13 & b14); a13 = b13 ^ (~b14 & b10); a14 = b14 ^ (~b10 & b11);
            a15 = b15 ^ (~b16 & b17); a16 = b16 ^ (~b17 & b18); a17 = b17 ^ (~b18 & b19); a18 = b18 ^ (~b19 & b15); a19 = b19 ^ (~b15 & b16);
            a20 = b20 ^ (~b21 & b22); a21 = b21 ^ (~b22 & b23); a22 = b22 ^ (~b23 & b24); a23 = b23 ^ (~b24 & b20); a24 = b24 ^ (~b20 & b21);

            // Iota
            a00 ^= RoundConstants[round];
        }

        a[0] = a00; a[1] = a01; a[2] = a02; a[3] = a03; a[4] = a04;
        a[5] = a05; a[6] = a06; a[7] = a07; a[8] = a08; a[9] = a09;
        a[10] = a10; a[11] = a11; a[12] = a12; a[13] = a13; a[14] = a14;
        a[15] = a15; a[16] = a16; a[17] = a17; a[18] = a18; a[19] = a19;
        a[20] = a20; a[21] = a21; a[22] = a22; a[23] = a23; a[24] = a24;
    }
}
