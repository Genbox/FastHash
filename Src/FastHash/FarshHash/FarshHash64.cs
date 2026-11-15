// C# port of Bulat-Ziganshin/FARSH 0.2.0 (d74ef3a). Copyright (c) 2015-16 Bulat Ziganshin.
// Distributed under the MIT license; see THIRD-PARTY-NOTICES.txt at the repository root.
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static Genbox.FastHash.FarshHash.FarshHashConstants;
using static Genbox.FastHash.FarshHash.FarshHash32;

#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics.X86;
#endif

namespace Genbox.FastHash.FarshHash;

/// <summary>Provides two packed 32-bit FARSH outputs corresponding to <c>farsh_n</c> with <c>n = 2</c>.</summary>
public static class FarshHash64
{
    /// <summary>Computes two packed FARSH hashes of a 64-bit integer using a zero seed.</summary>
    /// <param name="input">The integer to hash.</param>
    /// <returns>Hash 0 in the low 32 bits and hash 1 in the high 32 bits.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong ComputeIndex(ulong input) => ComputeIndex(input, 0);

    /// <summary>Computes two packed FARSH hashes of a 64-bit integer.</summary>
    /// <param name="input">The integer to hash.</param>
    /// <param name="seed">The hash seed.</param>
    /// <returns>Hash 0 in the low 32 bits and hash 1 in the high 32 bits.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong ComputeIndex(ulong input, ulong seed)
    {
        uint val1 = (uint)input;
        uint val2 = (uint)(input >> 32);

        ulong h = (val1 + FARSH_KEYS[0]) * (ulong)(val2 + FARSH_KEYS[1]);
        uint low = farsh_final(farsh_combine(seed, h)) ^ FARSH_KEYS[0];

        h = (val1 + FARSH_KEYS[4]) * (ulong)(val2 + FARSH_KEYS[5]);
        uint high = farsh_final(farsh_combine(seed, h)) ^ FARSH_KEYS[4];
        return low | ((ulong)high << 32);
    }

    /// <summary>Computes two packed FARSH hashes of a byte sequence using a zero seed.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <returns>Hash 0 in the low 32 bits and hash 1 in the high 32 bits.</returns>
    public static ulong ComputeHash(ReadOnlySpan<byte> data) => ComputeHash(data, 0);

    /// <summary>Computes two packed FARSH hashes of a byte sequence.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <param name="seed">The hash seed.</param>
    /// <returns>Hash 0 in the low 32 bits and hash 1 in the high 32 bits.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong ComputeHash(ReadOnlySpan<byte> data, ulong seed)
    {
        if (data.Length >= 64)
        {
#if NET8_0_OR_GREATER
            if (Avx2.IsSupported)
                return FarshHashAvx2.Hash64(data, seed);
#endif
            return HashScalar(data, seed);
        }

        return HashShort(data, seed);
    }

    // Let Tier1 inline this only when short inputs are hot, keeping bulk callers small.
    private static ulong HashShort(ReadOnlySpan<byte> data, ulong seed)
    {
        ulong lowSum = seed;
        ulong highSum = seed;

        if (!data.IsEmpty)
        {
            farsh_partial_block(data, 0, out ulong lowHash, out ulong highHash);
            lowSum = farsh_combine(lowSum, lowHash);
            highSum = farsh_combine(highSum, highHash);
        }

        uint low = farsh_final(lowSum) ^ FARSH_KEYS[0];
        uint high = farsh_final(highSum) ^ FARSH_KEYS[4];
        return low | ((ulong)high << 32);
    }

    private static ulong HashScalar(ReadOnlySpan<byte> data, ulong seed)
    {
        ulong lowSum = seed;
        ulong highSum = seed;
        uint length = (uint)data.Length;
        int offset = 0;

        while (length >= STRIPE)
        {
            farsh_full_block(data, offset, out ulong lowHash, out ulong highHash);
            lowSum = farsh_combine(lowSum, lowHash);
            highSum = farsh_combine(highSum, highHash);
            offset += STRIPE;
            length -= STRIPE;
        }

        if (length > 0)
        {
            farsh_partial_block(data, offset, out ulong lowHash, out ulong highHash);
            lowSum = farsh_combine(lowSum, lowHash);
            highSum = farsh_combine(highSum, highHash);
        }

        uint low = farsh_final(lowSum) ^ FARSH_KEYS[0];
        uint high = farsh_final(highSum) ^ FARSH_KEYS[4];
        return low | ((ulong)high << 32);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void farsh_full_block(ReadOnlySpan<byte> data, int offset, out ulong lowSum, out ulong highSum)
    {
        lowSum = 0;
        highSum = 0;

        ref byte current = ref Unsafe.Add(ref MemoryMarshal.GetReference(data), offset);

        // A stripe consumes 256 key words; the second hash uses four extra words.
        ref uint keys = ref MemoryMarshal.GetReference(FARSH_KEYS.AsSpan());

        for (int i = 0; i < STRIPE_ELEMENTS; i += 2)
        {
            uint val1 = Read32(ref current);
            uint val2 = Read32(ref current, sizeof(uint));
            lowSum += (val1 + keys) * (ulong)(val2 + Unsafe.Add(ref keys, 1));
            highSum += (val1 + Unsafe.Add(ref keys, 4)) * (ulong)(val2 + Unsafe.Add(ref keys, 5));
            current = ref Unsafe.Add(ref current, 8);
            keys = ref Unsafe.Add(ref keys, 2);
        }
    }

    private static void farsh_partial_block(ReadOnlySpan<byte> data, int offset, out ulong lowSum, out ulong highSum)
    {
        ref byte dataReference = ref MemoryMarshal.GetReference(data);
        ulong low = 0;
        ulong high = 0;
        int keyIndex = 0;
        int length = data.Length;

        uint chunks = (uint)((length - offset) >> 3);

        if (chunks > 0)
        {
            ref byte current = ref Unsafe.Add(ref dataReference, offset);

            // A partial block uses at most 256 key words; the second hash uses four extra words.
            ref uint keys = ref MemoryMarshal.GetReference(FARSH_KEYS.AsSpan());

            do
            {
                uint val1 = Read32(ref current);
                uint val2 = Read32(ref current, sizeof(uint));
                low += (val1 + keys) * (ulong)(val2 + Unsafe.Add(ref keys, 1));
                high += (val1 + Unsafe.Add(ref keys, 4)) * (ulong)(val2 + Unsafe.Add(ref keys, 5));
                current = ref Unsafe.Add(ref current, 8);
                keys = ref Unsafe.Add(ref keys, 2);
                offset += 8;
                keyIndex += 2;
            } while (--chunks > 0);
        }

        uint v1;
        uint v2;
        uint remaining = (uint)(length - offset);

        switch (remaining)
        {
            case 7:
                v1 = Read32(ref dataReference, offset);
                offset += 4;
                v2 = (uint)(Unsafe.Add(ref dataReference, offset) | (Unsafe.Add(ref dataReference, offset + 1) << 8) | (Unsafe.Add(ref dataReference, offset + 2) << 16));
                AddPartial(v1, v2);
                break;
            case 6:
                v1 = Read32(ref dataReference, offset);
                offset += 4;
                v2 = Read16(ref dataReference, offset);
                AddPartial(v1, v2);
                break;
            case 5:
                v1 = Read32(ref dataReference, offset);
                offset += 4;
                v2 = Unsafe.Add(ref dataReference, offset);
                AddPartial(v1, v2);
                break;
            case 4:
                v1 = Read32(ref dataReference, offset);
                AddPartial(v1, 0);
                break;
            case 3:
                v1 = (uint)(Unsafe.Add(ref dataReference, offset) | (Unsafe.Add(ref dataReference, offset + 1) << 8) | (Unsafe.Add(ref dataReference, offset + 2) << 16));
                AddPartial(v1, 0);
                break;
            case 2:
                v1 = Read16(ref dataReference, offset);
                AddPartial(v1, 0);
                break;
            case 1:
                v1 = Unsafe.Add(ref dataReference, offset);
                AddPartial(v1, 0);
                break;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        void AddPartial(uint value1, uint value2)
        {
            low += (value1 + FARSH_KEYS[keyIndex]) * (ulong)(value2 + FARSH_KEYS[keyIndex + 1]);
            high += (value1 + FARSH_KEYS[keyIndex + 4]) * (ulong)(value2 + FARSH_KEYS[keyIndex + 5]);
        }

        lowSum = low;
        highSum = high;
    }
}