#if NET8_0_OR_GREATER
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace Genbox.FastHash.Misc;

internal static class Avx2Utilities
{
    // AVX2 widens even uint lanes; combine the cross terms modulo 2^64.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Vector256<ulong> MultiplyLow(Vector256<ulong> left, Vector256<ulong> right)
    {
        Vector256<ulong> low = Avx2.Multiply(left.AsUInt32(), right.AsUInt32());
        Vector256<ulong> cross = Avx2.Add(
            Avx2.Multiply(Avx2.ShiftRightLogical(left, 32).AsUInt32(), right.AsUInt32()),
            Avx2.Multiply(left.AsUInt32(), Avx2.ShiftRightLogical(right, 32).AsUInt32()));

        return Avx2.Add(low, Avx2.ShiftLeftLogical(cross, 32));
    }
}
#endif