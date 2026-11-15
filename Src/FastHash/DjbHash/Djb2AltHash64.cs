// C# implementation of the DJB2 hash by Daniel J. Bernstein, which is in the public domain.
// See THIRD-PARTY-NOTICES.txt at the repository root.
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using static Genbox.FastHash.DjbHash.DjbHashConstants;

namespace Genbox.FastHash.DjbHash;

/// <summary>Provides the 64-bit XOR variant of the DJB2 hash algorithm.</summary>
public static class Djb2AltHash64
{
    /// <summary>Computes the hash of a 64-bit integer.</summary>
    /// <param name="input">The integer to hash.</param>
    /// <returns>The 64-bit DJB2 XOR hash.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong ComputeIndex(ulong input)
    {
        ulong hash = InitHash;
        hash = ((hash << 5) + hash) ^ (input & 0xFF);
        hash = ((hash << 5) + hash) ^ ((input >> 8) & 0xFF);
        hash = ((hash << 5) + hash) ^ ((input >> 16) & 0xFF);
        hash = ((hash << 5) + hash) ^ ((input >> 24) & 0xFF);
        hash = ((hash << 5) + hash) ^ ((input >> 32) & 0xFF);
        hash = ((hash << 5) + hash) ^ ((input >> 40) & 0xFF);
        hash = ((hash << 5) + hash) ^ ((input >> 48) & 0xFF);
        hash = ((hash << 5) + hash) ^ ((input >> 56) & 0xFF);
        return hash;
    }

    /// <summary>Computes the hash of a byte sequence.</summary>
    /// <param name="data">The bytes to hash.</param>
    /// <returns>The 64-bit DJB2 XOR hash.</returns>
    public static ulong ComputeHash(ReadOnlySpan<byte> data)
    {
        ref byte dataReference = ref MemoryMarshal.GetReference(data);
        if (data.Length < 4)
            return ComputeShort(ref dataReference, data.Length);

        ulong hash = InitHash;
        int i = 0;

        do
        {
            hash = ((hash << 5) + hash) ^ Unsafe.Add(ref dataReference, i);
            hash = ((hash << 5) + hash) ^ Unsafe.Add(ref dataReference, i + 1);
            hash = ((hash << 5) + hash) ^ Unsafe.Add(ref dataReference, i + 2);
            hash = ((hash << 5) + hash) ^ Unsafe.Add(ref dataReference, i + 3);
            i += 4;
        } while (i <= data.Length - 4);

        if (data.Length - i >= 2)
        {
            hash = ((hash << 5) + hash) ^ Unsafe.Add(ref dataReference, i);
            hash = ((hash << 5) + hash) ^ Unsafe.Add(ref dataReference, i + 1);
            i += 2;
        }

        if (i < data.Length)
            hash = ((hash << 5) + hash) ^ Unsafe.Add(ref dataReference, i);

        return hash;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint ComputeShort(ref byte data, int length)
    {
        if (length == 0)
            return InitHash;

        uint hash = (uint)(InitHash * 33) ^ data;
        if (length == 1)
            return hash;

        hash = ((hash << 5) + hash) ^ Unsafe.Add(ref data, 1);
        if (length == 2)
            return hash;

        return ((hash << 5) + hash) ^ Unsafe.Add(ref data, 2);
    }
}