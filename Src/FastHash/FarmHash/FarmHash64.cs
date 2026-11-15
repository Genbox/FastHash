// C# port of google/farmhash 1.1.0 (0d859a8). Copyright (c) 2014 Google, Inc.
// Distributed under the MIT license; see THIRD-PARTY-NOTICES.txt at the repository root.
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static Genbox.FastHash.CityHash.CityHash64;
using static Genbox.FastHash.FarmHash.FarmHashConstants;

namespace Genbox.FastHash.FarmHash;

/// <summary>Provides the 64-bit FarmHash algorithm.</summary>
public static class FarmHash64
{
    /// <summary>Computes the hash of a 64-bit integer.</summary>
    /// <param name="input">The integer to hash.</param>
    /// <returns>The 64-bit FarmHash value.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong ComputeIndex(ulong input)
    {
        const ulong mul = K2 + 16;
        ulong a = input + K2;
        ulong b = input;
        ulong c = (RotateRight(b, 37) * mul) + a;
        ulong d = (RotateRight(a, 25) + b) * mul;
        return HashLen16(c, d, mul);
    }

    /// <summary>Computes the hash of a byte sequence.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <returns>The 64-bit FarmHash value.</returns>
    public static ulong ComputeHash(ReadOnlySpan<byte> data)
    {
        uint len = (uint)data.Length;

        if (len <= 32)
            return len <= 16 ? HashLen0to16(data, len) : HashLen17to32(data, len);

        if (len <= 64)
            return HashLen33to64(data, len);

        if (len <= 96)
            return HashLen65to96(data, len);

        if (len <= 256)
            return Hash64(data, len);

        return Hash64WithSeeds(data, len, 81, 0);
    }

    /// <summary>Computes the hash of a byte sequence using a seed.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <param name="seed">The hash seed.</param>
    /// <returns>The 64-bit FarmHash value.</returns>
    public static ulong ComputeHash(ReadOnlySpan<byte> data, ulong seed)
    {
        uint len = (uint)data.Length;
        return Hash64NaWithSeed(data, len, seed);
    }

    /// <summary>Computes the hash of a byte sequence using two seeds.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <param name="seed1">The first hash seed.</param>
    /// <param name="seed2">The second hash seed.</param>
    /// <returns>The 64-bit FarmHash value.</returns>
    public static ulong ComputeHash(ReadOnlySpan<byte> data, ulong seed1, ulong seed2) => Hash64NaWithSeeds(data, (uint)data.Length, seed1, seed2);

    private static ulong HashLen0to16(ReadOnlySpan<byte> data, uint length)
    {
        ref byte dataReference = ref MemoryMarshal.GetReference(data);

        if (length >= 8)
        {
            ulong mul = K2 + (length * 2);
            ulong a = Read64(ref dataReference) + K2;
            ulong b = Read64(ref dataReference, length - 8);
            ulong c = (RotateRight(b, 37) * mul) + a;
            ulong d = (RotateRight(a, 25) + b) * mul;
            return HashLen16(c, d, mul);
        }

        if (length >= 4)
        {
            ulong mul = K2 + (length * 2);
            ulong a = Read32(ref dataReference);
            return HashLen16(length + (a << 3), Read32(ref dataReference, length - 4), mul);
        }

        if (length > 0)
        {
            byte a = Unsafe.Add(ref dataReference, 0);
            byte b = Unsafe.Add(ref dataReference, (int)(length >> 1));
            byte c = Unsafe.Add(ref dataReference, (int)(length - 1));
            uint y = a + ((uint)b << 8);
            uint z = length + ((uint)c << 2);
            return ShiftMix((y * K2) ^ (z * K0)) * K2;
        }

        return K2;
    }

    private static ulong HashLen17to32(ReadOnlySpan<byte> data, uint length)
    {
        ref byte dataReference = ref MemoryMarshal.GetReference(data);
        ulong mul = K2 + (length * 2);
        ulong a = Read64(ref dataReference) * K1;
        ulong b = Read64(ref dataReference, 8);
        ulong c = Read64(ref dataReference, length - 8) * mul;
        ulong d = Read64(ref dataReference, length - 16) * K2;
        return HashLen16(RotateRight(a + b, 43) + RotateRight(c, 30) + d, a + RotateRight(b + K2, 18) + c, mul);
    }

    private static ulong HashLen33to64(ReadOnlySpan<byte> data, uint length)
    {
        const ulong mul0 = K2 - 30;
        ulong mul1 = (K2 - 30) + (2 * length);
        ulong h0 = H32(data, 0, 32, mul0);
        ulong h1 = H32(data, length - 32, 32, mul1);
        return ((h1 * mul1) + h0) * mul1;
    }

    private static ulong HashLen33to64Na(ReadOnlySpan<byte> data, uint length)
    {
        ref byte dataReference = ref MemoryMarshal.GetReference(data);
        ulong mul = K2 + (length * 2);
        ulong a = Read64(ref dataReference) * K2;
        ulong b = Read64(ref dataReference, 8);
        ulong c = Read64(ref dataReference, length - 8) * mul;
        ulong d = Read64(ref dataReference, length - 16) * K2;
        ulong y = RotateRight(a + b, 43) + RotateRight(c, 30) + d;
        ulong z = HashLen16(y, a + RotateRight(b + K2, 18) + c, mul);
        ulong e = Read64(ref dataReference, 16) * mul;
        ulong f = Read64(ref dataReference, 24);
        ulong g = (y + Read64(ref dataReference, length - 32)) * mul;
        ulong h = (z + Read64(ref dataReference, length - 24)) * mul;
        return HashLen16(RotateRight(e + f, 43) + RotateRight(g, 30) + h, e + RotateRight(f + a, 18) + g, mul);
    }

    private static ulong HashLen65to96(ReadOnlySpan<byte> data, uint length)
    {
        const ulong mul0 = K2 - 114;
        ulong mul1 = (K2 - 114) + (2 * length);
        ulong h0 = H32(data, 0, 32, mul0);
        ulong h1 = H32(data, 32, 32, mul1);
        ulong h2 = H32(data, length - 32, 32, mul1, h0, h1);
        return ((h2 * 9) + (h0 >> 17) + (h1 >> 21)) * mul1;
    }

    private static ulong H(ulong x, ulong y, ulong mul, byte r)
    {
        ulong a = (x ^ y) * mul;
        a ^= a >> 47;
        ulong b = (y ^ a) * mul;
        return RotateRight(b, r) * mul;
    }

    private static ulong H32(ReadOnlySpan<byte> data, uint offset, uint length, ulong mul, ulong seed0 = 0, ulong seed1 = 0)
    {
        ref byte dataReference = ref MemoryMarshal.GetReference(data);
        ulong a = Read64(ref dataReference, offset) * K1;
        ulong b = Read64(ref dataReference, 8 + offset);
        ulong c = Read64(ref dataReference, (length - 8) + offset) * mul;
        ulong d = Read64(ref dataReference, (length - 16) + offset) * K2;
        ulong u = RotateRight(a + b, 43) + RotateRight(c, 30) + d + seed0;
        ulong v = a + RotateRight(b + K2, 18) + c + seed1;
        a = ShiftMix((u ^ v) * mul);
        b = ShiftMix((v ^ a) * mul);
        return b;
    }

    private static UInt128 WeakHashLen32WithSeeds(ulong w, ulong x, ulong y, ulong z, ulong a, ulong b)
    {
        a += w;
        b = RotateRight(b + a + z, 21);
        ulong c = a;
        a += x;
        a += y;
        b += RotateRight(a, 44);
        return new UInt128(b + c, a + z);
    }

    private static UInt128 WeakHashLen32WithSeeds(ReadOnlySpan<byte> data, uint offset, ulong a, ulong b) => WeakHashLen32WithSeeds(Read64(ref MemoryMarshal.GetReference(data), offset),
        Read64(ref MemoryMarshal.GetReference(data), 8 + offset),
        Read64(ref MemoryMarshal.GetReference(data), 16 + offset),
        Read64(ref MemoryMarshal.GetReference(data), 24 + offset),
        a,
        b);

    private static ulong Hash64WithSeeds(ReadOnlySpan<byte> s, uint len, ulong seed0, ulong seed1)
    {
        ref byte sReference = ref MemoryMarshal.GetReference(s);
        if (len <= 64)
            return Hash64NaWithSeeds(s, len, seed0, seed1);

        // For strings over 64 bytes we loop.  Internal state consists of
        // 64 bytes: u, v, w, x, y, and z.
        ulong x = seed0;
        ulong y = (seed1 * K2) + 113;
        ulong z = ShiftMix(y * K2) * K2;
        UInt128 v = new UInt128(seed1, seed0);
        UInt128 w = new UInt128(0, 0);
        ulong u = x - z;
        x *= K2;
        ulong mul = K2 + (u & 0x82);

        // Set end so that after the loop we have 1 to 64 bytes left to process.
        uint end = ((len - 1) / 64) * 64;
        uint last64 = (end + ((len - 1) & 63)) - 63;
        uint remaining = end;
        ref byte blockReference = ref sReference;

        do
        {
            ulong a0 = Read64(ref blockReference);
            ulong a1 = Read64(ref blockReference, 8);
            ulong a2 = Read64(ref blockReference, 16);
            ulong a3 = Read64(ref blockReference, 24);
            ulong a4 = Read64(ref blockReference, 32);
            ulong a5 = Read64(ref blockReference, 40);
            ulong a6 = Read64(ref blockReference, 48);
            ulong a7 = Read64(ref blockReference, 56);
            x += a0 + a1;
            y += a2;
            z += a3;
            v = new UInt128(v.High + a5 + a1, v.Low + a4);
            w = new UInt128(w.High + a7, w.Low + a6);

            x = RotateRight(x, 26);
            x *= 9;
            y = RotateRight(y, 29);
            z *= mul;
            v = new UInt128(RotateRight(v.High, 30), RotateRight(v.Low, 33));
            w = new UInt128(w.High, (w.Low ^ x) * 9);
            z = RotateRight(z, 32);
            z += w.High;
            w = new UInt128(w.High + z, w.Low);
            z *= 9;
            Swap(ref u, ref y);

            z += a0 + a6;
            v = new UInt128(v.High + a3, v.Low + a2);
            w = new UInt128(w.High + a5 + a6, w.Low + a4);
            x += a1;
            y += a7;

            y += v.Low;
            v = new UInt128(v.High + w.Low, (v.Low + x) - y);
            w = new UInt128((w.High + x) - y, w.Low + v.High);
            x += w.High;
            w = new UInt128(RotateRight(w.High, 34), w.Low);
            Swap(ref u, ref z);
            blockReference = ref Unsafe.Add(ref blockReference, 64);
            remaining -= 64;
        } while (remaining != 0);

        // Make s point to the last 64 bytes of input.
        uint index = last64;
        u *= 9;
        v = new UInt128(RotateRight(v.High, 28), RotateRight(v.Low, 20));
        w = new UInt128(w.High, w.Low + ((len - 1) & 63));
        u += y;
        y += u;
        x = RotateRight((y - x) + v.Low + Read64(ref sReference, index + 8), 37) * mul;
        y = RotateRight(y ^ v.High ^ Read64(ref sReference, index + 48), 42) * mul;
        x ^= w.High * 9;
        y += v.Low + Read64(ref sReference, index + 40);
        z = RotateRight(z + w.Low, 33) * mul;
        v = WeakHashLen32WithSeeds(s, index + 0, v.High * mul, x + w.Low);
        w = WeakHashLen32WithSeeds(s, index + 32, z + w.High, y + Read64(ref sReference, index + 16));
        return H((HashLen16(v.Low + x, w.Low ^ y, mul) + z) - u, H(v.High + y, w.High + z, K2, 30) ^ x, K2, 31);
    }

    private static ulong Hash64NaWithSeed(ReadOnlySpan<byte> s, uint len, ulong seed) => Hash64NaWithSeeds(s, len, K2, seed);

    private static ulong Hash64NaWithSeeds(ReadOnlySpan<byte> s, uint len, ulong seed0, ulong seed1) => HashLen16(Hash64Na(s, len) - seed0, seed1);

    private static ulong Hash64Na(ReadOnlySpan<byte> s, uint len)
    {
        if (len <= 32)
        {
            if (len <= 16)
                return HashLen0to16(s, len);

            return HashLen17to32(s, len);
        }

        if (len <= 64)
            return HashLen33to64Na(s, len);

        return Hash64(s, len);
    }

    private static ulong Hash64(ReadOnlySpan<byte> s, uint len)
    {
        ref byte sReference = ref MemoryMarshal.GetReference(s);
        const ulong seed = 81;

        if (len <= 32)
        {
            if (len <= 16)
                return HashLen0to16(s, len);

            return HashLen17to32(s, len);
        }

        if (len <= 64)
            return HashLen33to64Na(s, len);

        // For strings over 64 bytes we loop. Internal state consists of 56 bytes: v, w, x, y, and z.
        ulong x = seed;
        ulong y = unchecked(seed * K1) + 113;
        ulong z = ShiftMix((y * K2) + 113) * K2;
        UInt128 v = new UInt128(0, 0);
        UInt128 w = new UInt128(0, 0);
        x = (x * K2) + Read64(ref sReference);

        // Set end so that after the loop we have 1 to 64 bytes left to process.
        uint index = 0;
        uint end = ((len - 1) / 64) * 64;
        uint last64 = (end + ((len - 1) & 63)) - 63;

        do
        {
            x = RotateRight(x + y + v.Low + Read64(ref sReference, index + 8), 37) * K1;
            y = RotateRight(y + v.High + Read64(ref sReference, index + 48), 42) * K1;
            x ^= w.High;
            y += v.Low + Read64(ref sReference, index + 40);
            z = RotateRight(z + w.Low, 33) * K1;
            v = WeakHashLen32WithSeeds(s, index, v.High * K1, x + w.Low);
            w = WeakHashLen32WithSeeds(s, index + 32, z + w.High, y + Read64(ref sReference, index + 16));
            Swap(ref z, ref x);
            index += 64;
        } while (index != end);

        ulong mul = K1 + ((z & 0xff) << 1);

        // Make s point to the last 64 bytes of input.
        index = last64;
        w = new UInt128(w.High, w.Low + ((len - 1) & 63));
        v = new UInt128(v.High, v.Low + w.Low);
        w = new UInt128(w.High, w.Low + v.Low);
        x = RotateRight(x + y + v.Low + Read64(ref sReference, index + 8), 37) * mul;
        y = RotateRight(y + v.High + Read64(ref sReference, index + 48), 42) * mul;
        x ^= w.High * 9;
        y += (v.Low * 9) + Read64(ref sReference, index + 40);
        z = RotateRight(z + w.Low, 33) * mul;
        v = WeakHashLen32WithSeeds(s, index + 0, v.High * mul, x + w.Low);
        w = WeakHashLen32WithSeeds(s, index + 32, z + w.High, y + Read64(ref sReference, index + 16));
        Swap(ref z, ref x);
        return HashLen16(HashLen16(v.Low, w.Low, mul) + (ShiftMix(y) * K0) + z, HashLen16(v.High, w.High, mul) + x, mul);
    }
}