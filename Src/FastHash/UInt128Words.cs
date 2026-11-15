using System.Runtime.InteropServices;

namespace Genbox.FastHash;

// Keep intermediate words directly accessible without System.UInt128 shift helpers.
[StructLayout(LayoutKind.Auto)]
internal readonly struct UInt128Words(ulong high, ulong low)
{
    internal readonly ulong Low = low;
    internal readonly ulong High = high;
}