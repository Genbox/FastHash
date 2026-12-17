// C# port of AESNI_Hash from PeterRK/PageBloomFilter (src/aesni-hash.h, ae11846). Copyright (c) 2023, Ruan Kunliang.
// Distributed under the BSD 3-Clause license; see THIRD-PARTY-NOTICES.txt at the repository root.
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Diagnostics.CodeAnalysis;
#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
#endif

namespace Genbox.FastHash.AesniHash;

/// <summary>Provides 128-bit AES-NI hash functions.</summary>
public static class AesniHash128
{
    /// <summary>Gets whether the required CPU intrinsics are available.</summary>
    public static bool IsSupported =>
#if NET8_0_OR_GREATER
        Aes.IsSupported && Sse2.IsSupported && Ssse3.IsSupported;
#else
        false;
#endif

    /// <summary>Computes the hash of a 64-bit value with the default seed.</summary>
    /// <param name="input">The value to hash.</param>
    /// <returns>The 128-bit hash.</returns>
    /// <exception cref="PlatformNotSupportedException">Required CPU intrinsics are unavailable.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static UInt128 ComputeIndex(ulong input) => ComputeIndex(input, 0);

    /// <summary>Computes the hash of a 64-bit value with a seed.</summary>
    /// <param name="input">The value to hash.</param>
    /// <param name="seed">The hash seed.</param>
    /// <returns>The 128-bit hash.</returns>
    /// <exception cref="PlatformNotSupportedException">Required CPU intrinsics are unavailable.</exception>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static UInt128 ComputeIndex(ulong input, uint seed)
    {
#if NET8_0_OR_GREATER
        if (!IsSupported)
            throw new PlatformNotSupportedException("AesniHash requires AES, SSE2, and SSSE3 intrinsics.");

        Vector128<byte> res = Hash128Len8(input, seed);
        return Unsafe.As<Vector128<byte>, UInt128>(ref res);
#else
        throw new PlatformNotSupportedException("AesniHash requires AES, SSE2, and SSSE3 intrinsics.");
#endif
    }

    /// <summary>Computes the hash of data with the default seed.</summary>
    /// <param name="data">The data to hash.</param>
    /// <returns>The 128-bit hash.</returns>
    /// <exception cref="PlatformNotSupportedException">Required CPU intrinsics are unavailable.</exception>
    public static UInt128 ComputeHash(ReadOnlySpan<byte> data) => ComputeHash(data, 0);

    /// <summary>Computes the hash of data with a seed.</summary>
    /// <param name="data">The data to hash.</param>
    /// <param name="seed">The hash seed.</param>
    /// <returns>The 128-bit hash.</returns>
    /// <exception cref="PlatformNotSupportedException">Required CPU intrinsics are unavailable.</exception>
    public static UInt128 ComputeHash(ReadOnlySpan<byte> data, uint seed)
    {
#if NET8_0_OR_GREATER
        if (!IsSupported)
            throw new PlatformNotSupportedException("AesniHash requires AES, SSE2, and SSSE3 intrinsics.");

        Vector128<byte> res = Hash128(data, seed);
        return Unsafe.As<Vector128<byte>, UInt128>(ref res);
#else
        throw new PlatformNotSupportedException("AesniHash requires AES, SSE2, and SSSE3 intrinsics.");
#endif
    }

#if NET8_0_OR_GREATER
    [SuppressMessage("Major Code Smell", "S907:\"goto\" statement should not be used")]
    internal static Vector128<byte> Hash128(ReadOnlySpan<byte> data, uint seed = 0)
    {
        uint len = (uint)data.Length;

        Vector128<byte> a = Vector128.Create(seed).AsByte();
        Vector128<byte> b = Vector128.Create(len).AsByte();

        Vector128<byte> m = Vector128.Create(0x89abcdef, 0x01234567, 0xffff0000, 0xdeadbeef).AsByte();
        Vector128<byte> s = Vector128.Create((byte)12, 8, 4, 0, 13, 9, 5, 1, 14, 10, 6, 2, 15, 11, 7, 3);

        ref byte ptr = ref MemoryMarshal.GetReference(data);

        if (len > 80)
        {
            Vector128<byte> c = Aes.Encrypt(b, m);
            Vector128<byte> d = Aes.Decrypt(a, m);
            a = Aes.Encrypt(a, m);
            b = Aes.Decrypt(b, m);

            do
            {
                a = Sse2.Xor(a, Unsafe.ReadUnaligned<Vector128<byte>>(ref ptr));
                b = Sse2.Xor(b, Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref ptr, 16)));
                c = Sse2.Xor(c, Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref ptr, 32)));
                d = Sse2.Xor(d, Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref ptr, 48)));
                a = Ssse3.Shuffle(Aes.Encrypt(a, m), s);
                b = Ssse3.Shuffle(Aes.Decrypt(b, m), s);
                c = Ssse3.Shuffle(Aes.Encrypt(c, m), s);
                d = Ssse3.Shuffle(Aes.Decrypt(d, m), s);
                ptr = ref Unsafe.Add(ref ptr, 64);
                len -= 64;
            } while (len > 80);

            c = Aes.Encrypt(a, c);
            d = Aes.Decrypt(b, d);
            a = Aes.Encrypt(c, d);
            b = Aes.Decrypt(d, c);
        }

        while (len >= 16)
        {
            Mix(Unsafe.ReadUnaligned<Vector128<byte>>(ref ptr));
            ptr = ref Unsafe.Add(ref ptr, 16);
            len -= 16;
        }

        ulong x = 0;

        switch (len)
        {
            case 15:
                x |= (ulong)Unsafe.Add(ref ptr, 14) << 48;
                goto case 14;
            case 14:
                x |= (ulong)Unsafe.Add(ref ptr, 13) << 40;
                goto case 13;
            case 13:
                x |= (ulong)Unsafe.Add(ref ptr, 12) << 32;
                goto case 12;
            case 12:
                x |= Read32(ref ptr, 8);
                Mix(Vector128.Create(Read64(ref ptr), x).AsByte());
                break;
            case 11:
                x |= (uint)Unsafe.Add(ref ptr, 10) << 16;
                goto case 10;
            case 10:
                x |= (uint)Unsafe.Add(ref ptr, 9) << 8;
                goto case 9;
            case 9:
                x |= Unsafe.Add(ref ptr, 8);
                goto case 8;
            case 8:
                Mix(Vector128.Create(Read64(ref ptr), x).AsByte());
                break;
            case 7:
                x |= (ulong)Unsafe.Add(ref ptr, 6) << 48;
                goto case 6;
            case 6:
                x |= (ulong)Unsafe.Add(ref ptr, 5) << 40;
                goto case 5;
            case 5:
                x |= (ulong)Unsafe.Add(ref ptr, 4) << 32;
                goto case 4;
            case 4:
                x |= Read32(ref ptr);
                Mix(Vector128.Create(x, 0).AsByte());
                break;
            case 3:
                x |= (uint)Unsafe.Add(ref ptr, 2) << 16;
                goto case 2;
            case 2:
                x |= (uint)Unsafe.Add(ref ptr, 1) << 8;
                goto case 1;
            case 1:
                x |= ptr;
                Mix(Vector128.Create(x, 0).AsByte());
                break;
            default: // try to keep m & s from register spilling
                a = Sse2.Add(a, s);
                b = Sse2.Add(b, m);
                break;
        }

        return Aes.Encrypt(a, b);

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        void Mix(Vector128<byte> x2)
        {
            a = Aes.Encrypt(x2, a);
            a = Aes.Encrypt(a, m);
            b = Ssse3.Shuffle(Sse2.Xor(x2, b), s);
            b = Ssse3.Shuffle(Aes.Decrypt(b, m), s);
        }
    }

    // Called only for 0-16 bytes; full-vector inputs retain the final key additions.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Vector128<byte> Hash128Short(ReadOnlySpan<byte> data, uint seed)
    {
        uint len = (uint)data.Length;
        Vector128<byte> a = Vector128.Create(seed).AsByte();
        Vector128<byte> m = Vector128.Create(0x89abcdef, 0x01234567, 0xffff0000, 0xdeadbeef).AsByte();
        Vector128<byte> s = Vector128.Create((byte)12, 8, 4, 0, 13, 9, 5, 1, 14, 10, 6, 2, 15, 11, 7, 3);

        if (len == 0)
            return Aes.Encrypt(Sse2.Add(a, s), m);

        Vector128<byte> b = Vector128.Create(len).AsByte();
        Vector128<byte> x = ReadPartial128(ref MemoryMarshal.GetReference(data), (int)len);
        a = Aes.Encrypt(x, a);
        a = Aes.Encrypt(a, m);
        b = Ssse3.Shuffle(Sse2.Xor(x, b), s);
        b = Ssse3.Shuffle(Aes.Decrypt(b, m), s);

        if (len == 16)
        {
            a = Sse2.Add(a, s);
            b = Sse2.Add(b, m);
        }

        return Aes.Encrypt(a, b);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Vector128<byte> Hash128Len8(ulong input, uint seed = 0)
    {
        Vector128<byte> a = Vector128.Create(seed).AsByte();
        Vector128<byte> b = Vector128.Create(8u).AsByte();

        Vector128<byte> m = Vector128.Create(0x89abcdef, 0x01234567, 0xffff0000, 0xdeadbeef).AsByte();
        Vector128<byte> s = Vector128.Create((byte)12, 8, 4, 0, 13, 9, 5, 1, 14, 10, 6, 2, 15, 11, 7, 3);

        Vector128<byte> x2 = Vector128.Create(input, 0UL).AsByte();
        a = Aes.Encrypt(x2, a);
        a = Aes.Encrypt(a, m);
        b = Ssse3.Shuffle(Sse2.Xor(x2, b), s);
        b = Ssse3.Shuffle(Aes.Decrypt(b, m), s);
        return Aes.Encrypt(a, b);
    }
#endif
}