// C# port of Bulat-Ziganshin/FARSH 0.2.0 (d74ef3a). Copyright (c) 2015-16 Bulat Ziganshin.
// Distributed under the MIT license; see THIRD-PARTY-NOTICES.txt at the repository root.
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static Genbox.FastHash.FarshHash.FarshHashConstants;

#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics.X86;
#endif

namespace Genbox.FastHash.FarshHash;

/// <summary>Provides the 32-bit FARSH algorithm.</summary>
public static class FarshHash32
{
    /// <summary>Computes the hash of a 32-bit integer using a zero seed.</summary>
    /// <param name="input">The integer to hash.</param>
    /// <returns>The 32-bit FARSH value.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint ComputeIndex(uint input) => ComputeIndex(input, 0);

    /// <summary>Computes the hash of a 32-bit integer.</summary>
    /// <param name="input">The integer to hash.</param>
    /// <param name="seed">The hash seed.</param>
    /// <returns>The 32-bit FARSH value.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint ComputeIndex(uint input, ulong seed)
    {
        ulong hash = (input + FARSH_KEYS[0]) * (ulong)FARSH_KEYS[1];
        return farsh_final(farsh_combine(seed, hash)) ^ FARSH_KEYS[0];
    }

    /// <summary>Computes the hash of a byte sequence using a zero seed.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <returns>The 32-bit FARSH value.</returns>
    public static uint ComputeHash(ReadOnlySpan<byte> data) => ComputeHash(data, 0);

    /// <summary>Computes the hash of a byte sequence.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <param name="seed">The hash seed.</param>
    /// <returns>The 32-bit FARSH value.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint ComputeHash(ReadOnlySpan<byte> data, ulong seed)
    {
#if NET8_0_OR_GREATER
        if (data.Length >= 64 && Avx2.IsSupported)
            return FarshHashAvx2.Hash32(data, seed);
#endif
        return HashScalar(data, seed);
    }

    private static uint HashScalar(ReadOnlySpan<byte> data, ulong seed)
    {
        ulong sum = seed;
        uint length = (uint)data.Length;
        int offset = 0;

        while (length >= STRIPE)
        {
            sum = farsh_combine(sum, farsh_full_block(data, offset));
            offset += STRIPE;
            length -= STRIPE;
        }

        if (length > 0)
            sum = farsh_combine(sum, farsh_partial_block(data, offset));

        return farsh_final(sum) ^ FARSH_KEYS[0];
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong farsh_full_block(ReadOnlySpan<byte> data, int offset)
    {
        ulong sum = 0;

        ref byte current = ref Unsafe.Add(ref MemoryMarshal.GetReference(data), offset);

        // A stripe consumes 256 words from the fixed key table.
        ref uint keys = ref MemoryMarshal.GetReference(FARSH_KEYS.AsSpan());

        for (int i = 0; i < STRIPE_ELEMENTS; i += 2)
        {
            uint val1 = Read32(ref current);
            uint val2 = Read32(ref current, sizeof(uint));
            sum += (val1 + keys) * (ulong)(val2 + Unsafe.Add(ref keys, 1));
            current = ref Unsafe.Add(ref current, 8);
            keys = ref Unsafe.Add(ref keys, 2);
        }

        return sum;
    }

    private static ulong farsh_partial_block(ReadOnlySpan<byte> data, int offset)
    {
        ref byte dataReference = ref MemoryMarshal.GetReference(data);
        ulong sum = 0;
        int keyindex = 0;
        int length = data.Length;

        uint chunks = (uint)((length - offset) >> 3);

        if (chunks > 0)
        {
            ref byte current = ref Unsafe.Add(ref dataReference, offset);

            // A partial block consumes at most 256 words from the fixed key table.
            ref uint keys = ref MemoryMarshal.GetReference(FARSH_KEYS.AsSpan());

            do
            {
                uint val1 = Read32(ref current);
                uint val2 = Read32(ref current, sizeof(uint));
                sum += (val1 + keys) * (ulong)(val2 + Unsafe.Add(ref keys, 1));
                current = ref Unsafe.Add(ref current, 8);
                keys = ref Unsafe.Add(ref keys, 2);
                offset += 8;
                keyindex += 2;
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
                v2 = (uint)(Unsafe.Add(ref dataReference, 0 + offset) | (Unsafe.Add(ref dataReference, 1 + offset) << 8) | (Unsafe.Add(ref dataReference, 2 + offset) << 16));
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
                v1 = (uint)(Unsafe.Add(ref dataReference, 0 + offset) | (Unsafe.Add(ref dataReference, 1 + offset) << 8) | (Unsafe.Add(ref dataReference, 2 + offset) << 16));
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
        void AddPartial(uint value1, uint value2) => sum += (value1 + FARSH_KEYS[keyindex]) * (ulong)(value2 + FARSH_KEYS[keyindex + 1]);

        return sum;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static ulong farsh_combine(ulong sum, ulong h)
    {
        h *= PRIME64_2;
        h += h >> 31;
        h *= PRIME64_1;
        sum ^= h;
        sum = ((sum + (sum >> 27)) * PRIME64_1) + PRIME64_4;
        return sum;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static uint farsh_final(ulong sum)
    {
        sum ^= sum >> 33;
        sum *= PRIME64_2;
        sum ^= sum >> 29;
        sum *= PRIME64_3;
        return (uint)sum ^ (uint)(sum >> 32);
    }
}