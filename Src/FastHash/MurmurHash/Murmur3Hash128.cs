// C# port of MurmurHash3 from aappleby/smhasher (92cf370), written by Austin Appleby and placed in the public domain.
// See THIRD-PARTY-NOTICES.txt at the repository root.
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static Genbox.FastHash.MurmurHash.MurmurHashConstants;

namespace Genbox.FastHash.MurmurHash;

/// <summary>Provides the 128-bit MurmurHash3 x64 algorithm.</summary>
public static class Murmur3Hash128
{
    /// <summary>Computes the hash of a 64-bit value using a zero seed.</summary>
    /// <param name="input">The value to hash.</param>
    /// <returns>The 128-bit hash.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static UInt128 ComputeIndex(ulong input) => ComputeIndex(input, 0);

    /// <summary>Computes the hash of a 64-bit value.</summary>
    /// <param name="input">The value to hash.</param>
    /// <param name="seed">The hash seed.</param>
    /// <returns>The 128-bit hash.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static UInt128 ComputeIndex(ulong input, uint seed)
    {
        ulong h1 = seed;
        ulong h2 = seed;
        ulong k1 = input;

        k1 *= C1_64;
        k1 = RotateLeft(k1, 31);
        k1 *= C2_64;
        h1 ^= k1;

        h1 ^= 8;
        h2 ^= 8;

        h1 += h2;
        h2 += h1;

        h1 = AA_xmxmx_Murmur_64(h1);
        h2 = AA_xmxmx_Murmur_64(h2);

        h1 += h2;
        h2 += h1;

        return new UInt128(h2, h1);
    }

    /// <summary>Computes the hash of a byte sequence using a zero seed.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <returns>The 128-bit hash.</returns>
    public static UInt128 ComputeHash(ReadOnlySpan<byte> data) => ComputeHash(data, 0);

    /// <summary>Computes the hash of a byte sequence.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <param name="seed">The hash seed.</param>
    /// <returns>The 128-bit hash.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static UInt128 ComputeHash(ReadOnlySpan<byte> data, uint seed)
    {
        ref byte dataReference = ref MemoryMarshal.GetReference(data);
        uint length = (uint)data.Length;
        uint nBlocks = length / 16;

        ulong h1 = seed;
        ulong h2 = seed;

        ulong k1;
        ulong k2;

        for (uint i = 0; i < nBlocks; i++)
        {
            k1 = Read64(ref dataReference, (i * 16) + 0);
            k2 = Read64(ref dataReference, (i * 16) + 8);

            k1 *= C1_64;
            k1 = RotateLeft(k1, 31);
            k1 *= C2_64;
            h1 ^= k1;

            h1 = RotateLeft(h1, 27);
            h1 += h2;
            h1 = (h1 * 5) + 0x52dce729;

            k2 *= C2_64;
            k2 = RotateLeft(k2, 33);
            k2 *= C1_64;
            h2 ^= k2;

            h2 = RotateLeft(h2, 31);
            h2 += h1;
            h2 = (h2 * 5) + 0x38495ab5;
        }

        uint rem = length & 15;

        int tail = (int)(length - rem);

        k1 = 0;
        k2 = 0;

        switch (rem)
        {
            case 15:
                k2 ^= (ulong)Unsafe.Add(ref dataReference, tail + 14) << 48;
                goto case 14;
            case 14:
                k2 ^= (ulong)Unsafe.Add(ref dataReference, tail + 13) << 40;
                goto case 13;
            case 13:
                k2 ^= (ulong)Unsafe.Add(ref dataReference, tail + 12) << 32;
                goto case 12;
            case 12:
                k2 ^= (ulong)Unsafe.Add(ref dataReference, tail + 11) << 24;
                goto case 11;
            case 11:
                k2 ^= (ulong)Unsafe.Add(ref dataReference, tail + 10) << 16;
                goto case 10;
            case 10:
                k2 ^= (ulong)Unsafe.Add(ref dataReference, tail + 9) << 8;
                goto case 9;
            case 9:
                k2 ^= Unsafe.Add(ref dataReference, tail + 8);

                k2 *= C2_64;
                k2 = RotateLeft(k2, 33);
                k2 *= C1_64;
                h2 ^= k2;

                goto case 8;
            case 8:
                k1 = Read64(ref dataReference, tail);
                k1 *= C1_64;
                k1 = RotateLeft(k1, 31);
                k1 *= C2_64;
                h1 ^= k1;
                break;
            case 7:
                k1 ^= (ulong)Unsafe.Add(ref dataReference, tail + 6) << 48;
                goto case 6;
            case 6:
                k1 ^= (ulong)Unsafe.Add(ref dataReference, tail + 5) << 40;
                goto case 5;
            case 5:
                k1 ^= (ulong)Unsafe.Add(ref dataReference, tail + 4) << 32;
                goto case 4;
            case 4:
                k1 ^= (ulong)Unsafe.Add(ref dataReference, tail + 3) << 24;
                goto case 3;
            case 3:
                k1 ^= (ulong)Unsafe.Add(ref dataReference, tail + 2) << 16;
                goto case 2;
            case 2:
                k1 ^= (ulong)Unsafe.Add(ref dataReference, tail + 1) << 8;
                goto case 1;
            case 1:
                k1 ^= Unsafe.Add(ref dataReference, tail);

                k1 *= C1_64;
                k1 = RotateLeft(k1, 31);
                k1 *= C2_64;
                h1 ^= k1;

                break;
        }

        h1 ^= length;
        h2 ^= length;

        h1 += h2;
        h2 += h1;

        h1 = AA_xmxmx_Murmur_64(h1);
        h2 = AA_xmxmx_Murmur_64(h2);

        h1 += h2;
        h2 += h1;

        return new UInt128(h2, h1);
    }
}