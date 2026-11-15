// C# implementation of the DJB2 hash by Daniel J. Bernstein, which is in the public domain.
// See THIRD-PARTY-NOTICES.txt at the repository root.
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static Genbox.FastHash.DjbHash.DjbHashConstants;

#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
#endif

namespace Genbox.FastHash.DjbHash;

/// <summary>Provides the 32-bit DJB2 hash algorithm.</summary>
public static class Djb2Hash32
{
    /// <summary>Computes the hash of a 32-bit integer.</summary>
    /// <param name="input">The integer to hash.</param>
    /// <returns>The 32-bit DJB2 hash.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint ComputeIndex(uint input)
    {
        uint hash = InitHash;
        hash = (hash << 5) + hash + (input & 0xFF);
        hash = (hash << 5) + hash + ((input >> 8) & 0xFF);
        hash = (hash << 5) + hash + ((input >> 16) & 0xFF);
        hash = (hash << 5) + hash + ((input >> 24) & 0xFF);
        return hash;
    }

    /// <summary>Computes the hash of a byte sequence.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <returns>The 32-bit DJB2 hash.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint ComputeHash(ReadOnlySpan<byte> data)
    {
#if NET8_0_OR_GREATER
        if (data.Length >= 64 && Avx2.IsSupported)
            return HashAvx2(data);
#endif
        return HashScalar(data);
    }

    private static uint HashScalar(ReadOnlySpan<byte> data)
    {
        ref byte dataReference = ref MemoryMarshal.GetReference(data);
        uint hash = InitHash;

        int i = 0;

        for (; i <= data.Length - 4; i += 4)
        {
            // Expand four h = h * 33 + byte steps to shorten the dependency chain.
            hash = (hash * 1185921)
                   + ((uint)Unsafe.Add(ref dataReference, i) * 35937)
                   + ((uint)Unsafe.Add(ref dataReference, i + 1) * 1089)
                   + ((uint)Unsafe.Add(ref dataReference, i + 2) * 33)
                   + Unsafe.Add(ref dataReference, i + 3);
        }

        if (data.Length - i >= 2)
        {
            hash = (hash * 1089)
                   + ((uint)Unsafe.Add(ref dataReference, i) * 33)
                   + Unsafe.Add(ref dataReference, i + 1);

            i += 2;
        }

        if (i < data.Length)
            hash = (hash << 5) + hash + Unsafe.Add(ref dataReference, i);

        return hash;
    }

#if NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static uint HashAvx2(ReadOnlySpan<byte> data)
    {
        ref byte current = ref MemoryMarshal.GetReference(data);
        int remaining = data.Length;

        // Each lane handles a four-byte polynomial; the initial hash belongs to the last lane.
        Vector256<uint> hash = Vector256.Create(0u, 0u, 0u, 0u, 0u, 0u, 0u, InitHash);
        Vector256<uint> multiplier = Vector256.Create(288867329u);
        Vector256<sbyte> pairs = Vector256.Create((short)0x0121).AsSByte();
        Vector256<short> groups = Vector256.Create(0x00010441).AsInt16();

        do
        {
            Vector256<byte> input = Unsafe.ReadUnaligned<Vector256<byte>>(ref current);
            Vector256<short> pairSums = Avx2.MultiplyAddAdjacent(input, pairs);
            Vector256<uint> chunks = Avx2.MultiplyAddAdjacent(pairSums, groups).AsUInt32();
            hash = Avx2.Add(Avx2.MultiplyLow(hash, multiplier), chunks);
            current = ref Unsafe.Add(ref current, 32);
            remaining -= 32;
        } while (remaining >= 32);

        hash = Avx2.MultiplyLow(hash, Vector256.Create(3592153985u, 2887275265u, 1359805057u, 2463752705u, 1331628417u, 1954312449u, 1185921u, 1u));
        uint result = Vector256.Sum(hash);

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