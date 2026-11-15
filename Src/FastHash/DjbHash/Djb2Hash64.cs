// C# implementation of the DJB2 hash by Daniel J. Bernstein, which is in the public domain.
// See THIRD-PARTY-NOTICES.txt at the repository root.
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static Genbox.FastHash.DjbHash.DjbHashConstants;

#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using Genbox.FastHash.Misc;
#endif

namespace Genbox.FastHash.DjbHash;

/// <summary>Provides the 64-bit DJB2 hash algorithm.</summary>
public static class Djb2Hash64
{
    /// <summary>Computes the hash of a 64-bit integer.</summary>
    /// <param name="input">The integer to hash.</param>
    /// <returns>The 64-bit DJB2 hash.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong ComputeIndex(ulong input)
    {
        ulong hash = InitHash;
        hash = (hash << 5) + hash + (input & 0xFF);
        hash = (hash << 5) + hash + ((input >> 8) & 0xFF);
        hash = (hash << 5) + hash + ((input >> 16) & 0xFF);
        hash = (hash << 5) + hash + ((input >> 24) & 0xFF);
        hash = (hash << 5) + hash + ((input >> 32) & 0xFF);
        hash = (hash << 5) + hash + ((input >> 40) & 0xFF);
        hash = (hash << 5) + hash + ((input >> 48) & 0xFF);
        hash = (hash << 5) + hash + ((input >> 56) & 0xFF);
        return hash;
    }

    /// <summary>Computes the hash of a byte sequence.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <returns>The 64-bit DJB2 hash.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong ComputeHash(ReadOnlySpan<byte> data)
    {
#if NET8_0_OR_GREATER
        if (data.Length >= 64 && Avx2.IsSupported && Ssse3.IsSupported)
            return HashAvx2(data);
#endif
        return HashScalar(data);
    }

    private static ulong HashScalar(ReadOnlySpan<byte> data)
    {
        ref byte dataReference = ref MemoryMarshal.GetReference(data);
        ulong hash = InitHash;

        int i = 0;

        for (; i <= data.Length - 4; i += 4)
        {
            // Four recurrence steps; the weighted bytes sum to at most 9,450,300.
            uint chunk = ((uint)Unsafe.Add(ref dataReference, i) * 35937)
                         + ((uint)Unsafe.Add(ref dataReference, i + 1) * 1089)
                         + ((uint)Unsafe.Add(ref dataReference, i + 2) * 33)
                         + Unsafe.Add(ref dataReference, i + 3);

            hash = (hash * 1185921) + chunk;
        }

        if (data.Length - i >= 2)
        {
            uint chunk = ((uint)Unsafe.Add(ref dataReference, i) * 33)
                         + Unsafe.Add(ref dataReference, i + 1);

            hash = (hash * 1089) + chunk;
            i += 2;
        }

        if (i < data.Length)
            hash = (hash << 5) + hash + Unsafe.Add(ref dataReference, i);

        return hash;
    }

#if NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static ulong HashAvx2(ReadOnlySpan<byte> data)
    {
        ref byte current = ref MemoryMarshal.GetReference(data);
        int remaining = data.Length;

        // Each lane handles a four-byte polynomial; the initial hash belongs to the last lane.
        Vector256<ulong> hash = Vector256.Create(0UL, 0UL, 0UL, InitHash);
        Vector256<ulong> multiplier = Vector256.Create(14621414978496356865UL);
        Vector128<sbyte> pairs = Vector128.Create((short)0x0121).AsSByte();
        Vector128<short> groups = Vector128.Create(0x00010441).AsInt16();

        do
        {
            Vector128<byte> input = Unsafe.ReadUnaligned<Vector128<byte>>(ref current);
            Vector128<short> pairSums = Ssse3.MultiplyAddAdjacent(input, pairs);
            Vector128<uint> chunks = Sse2.MultiplyAddAdjacent(pairSums, groups).AsUInt32();
            Vector256<ulong> widened = Avx2.ConvertToVector256Int64(chunks).AsUInt64();
            hash = Avx2.Add(Avx2Utilities.MultiplyLow(hash, multiplier), widened);
            current = ref Unsafe.Add(ref current, 16);
            remaining -= 16;
        } while (remaining >= 16);

        hash = Avx2Utilities.MultiplyLow(hash, Vector256.Create(1667889514952984961UL, 1406408618241UL, 1185921UL, 1UL));
        ulong result = Vector256.Sum(hash);

        while (remaining >= 4)
        {
            uint chunk = ((uint)current * 35937)
                         + ((uint)Unsafe.Add(ref current, 1) * 1089)
                         + ((uint)Unsafe.Add(ref current, 2) * 33)
                         + Unsafe.Add(ref current, 3);

            result = (result * 1185921) + chunk;
            current = ref Unsafe.Add(ref current, 4);
            remaining -= 4;
        }

        while (remaining-- > 0)
        {
            result = (result * 33) + current;
            current = ref Unsafe.Add(ref current, 1);
        }

        return result;
    }
#endif
}