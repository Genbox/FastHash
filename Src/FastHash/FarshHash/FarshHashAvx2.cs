#if NET8_0_OR_GREATER
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using static Genbox.FastHash.FarshHash.FarshHashConstants;
using static Genbox.FastHash.FarshHash.FarshHash32;

namespace Genbox.FastHash.FarshHash;

internal static class FarshHashAvx2
{
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static uint Hash32(ReadOnlySpan<byte> data, ulong seed)
    {
        ref byte current = ref MemoryMarshal.GetReference(data);
        ref uint keys = ref MemoryMarshal.GetReference(FARSH_KEYS.AsSpan());
        int remaining = data.Length;
        ulong sum = seed;

        while (remaining >= STRIPE)
        {
            sum = farsh_combine(sum, Sum32(ref current, ref keys, STRIPE));
            current = ref Unsafe.Add(ref current, STRIPE);
            remaining -= STRIPE;
        }

        if (remaining > 0)
            sum = farsh_combine(sum, Sum32(ref current, ref keys, remaining));

        return farsh_final(sum) ^ FARSH_KEYS[0];
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static ulong Hash64(ReadOnlySpan<byte> data, ulong seed)
    {
        ref byte current = ref MemoryMarshal.GetReference(data);
        ref uint keys = ref MemoryMarshal.GetReference(FARSH_KEYS.AsSpan());
        int remaining = data.Length;
        ulong low = seed, high = seed;

        while (remaining >= STRIPE)
        {
            Sum64(ref current, ref keys, STRIPE, out ulong lowBlock, out ulong highBlock);
            low = farsh_combine(low, lowBlock);
            high = farsh_combine(high, highBlock);
            current = ref Unsafe.Add(ref current, STRIPE);
            remaining -= STRIPE;
        }

        if (remaining > 0)
        {
            Sum64(ref current, ref keys, remaining, out ulong lowBlock, out ulong highBlock);
            low = farsh_combine(low, lowBlock);
            high = farsh_combine(high, highBlock);
        }

        return (farsh_final(low) ^ FARSH_KEYS[0]) | ((ulong)(farsh_final(high) ^ FARSH_KEYS[4]) << 32);
    }

    private static void ReadTail(ref byte data, int length, out uint first, out uint second)
    {
        first = 0;
        second = 0;

        for (int i = 0; i < length; i++)
        {
            if (i < 4)
                first |= (uint)Unsafe.Add(ref data, i) << (i * 8);
            else
                second |= (uint)Unsafe.Add(ref data, i) << ((i - 4) * 8);
        }
    }

    // Each uint addition wraps before its unsigned 32x32 -> 64-bit product.
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static ulong Sum32(ref byte data, ref uint keys, int length)
    {
        Vector256<ulong> sum = Vector256<ulong>.Zero;

        while (length >= 32)
        {
            Vector256<uint> input = Unsafe.ReadUnaligned<Vector256<uint>>(ref data);
            Vector256<uint> key = Vector256.LoadUnsafe(ref keys);
            Vector256<uint> keyed = Avx2.Add(input, key);
            sum = Avx2.Add(sum, Avx2.Multiply(keyed, Avx2.Shuffle(keyed, 0xF5)));
            data = ref Unsafe.Add(ref data, 32);
            keys = ref Unsafe.Add(ref keys, 8);
            length -= 32;
        }

        ulong result = Vector256.Sum(sum);

        while (length >= 8)
        {
            result += (Read32(ref data) + keys) * (ulong)(Read32(ref data, 4) + Unsafe.Add(ref keys, 1));
            data = ref Unsafe.Add(ref data, 8);
            keys = ref Unsafe.Add(ref keys, 2);
            length -= 8;
        }

        if (length > 0)
        {
            ReadTail(ref data, length, out uint a, out uint b);
            result += (a + keys) * (ulong)(b + Unsafe.Add(ref keys, 1));
        }

        return result;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static void Sum64(ref byte data, ref uint keys, int length, out ulong low, out ulong high)
    {
        Vector256<ulong> lowSum = Vector256<ulong>.Zero;
        Vector256<ulong> highSum = Vector256<ulong>.Zero;

        while (length >= 32)
        {
            Vector256<uint> input = Unsafe.ReadUnaligned<Vector256<uint>>(ref data);
            Vector256<uint> lowKeyed = Avx2.Add(input, Vector256.LoadUnsafe(ref keys));
            Vector256<uint> highKeyed = Avx2.Add(input, Vector256.LoadUnsafe(ref keys, 4));
            lowSum = Avx2.Add(lowSum, Avx2.Multiply(lowKeyed, Avx2.Shuffle(lowKeyed, 0xF5)));
            highSum = Avx2.Add(highSum, Avx2.Multiply(highKeyed, Avx2.Shuffle(highKeyed, 0xF5)));
            data = ref Unsafe.Add(ref data, 32);
            keys = ref Unsafe.Add(ref keys, 8);
            length -= 32;
        }

        low = Vector256.Sum(lowSum);
        high = Vector256.Sum(highSum);

        while (length >= 8)
        {
            uint a = Read32(ref data), b = Read32(ref data, 4);
            low += (a + keys) * (ulong)(b + Unsafe.Add(ref keys, 1));
            high += (a + Unsafe.Add(ref keys, 4)) * (ulong)(b + Unsafe.Add(ref keys, 5));
            data = ref Unsafe.Add(ref data, 8);
            keys = ref Unsafe.Add(ref keys, 2);
            length -= 8;
        }

        if (length > 0)
        {
            ReadTail(ref data, length, out uint a, out uint b);
            low += (a + keys) * (ulong)(b + Unsafe.Add(ref keys, 1));
            high += (a + Unsafe.Add(ref keys, 4)) * (ulong)(b + Unsafe.Add(ref keys, 5));
        }
    }
}
#endif