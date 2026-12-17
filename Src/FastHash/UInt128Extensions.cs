using System.Diagnostics.CodeAnalysis;

namespace Genbox.FastHash;

/// <summary>Provides <c>Low</c> and <c>High</c> word accessors for <see cref="UInt128" />, which has no public word members.</summary>
[SuppressMessage("Design", "CA1034:Nested types should not be visible", Justification = "False positive: the analyzer treats a C# 14 extension block as a nested type.")]
public static class UInt128Extensions
{
    extension(UInt128 value)
    {
        /// <summary>Gets the low 64 bits of the value.</summary>
#if NET7_0_OR_GREATER
        public ulong Low => (ulong)value;
#else
        public ulong Low => value._lower;
#endif

        /// <summary>Gets the high 64 bits of the value.</summary>
#if NET7_0_OR_GREATER
        public ulong High => (ulong)(value >> 64);
#else
        public ulong High => value._upper;
#endif
    }

    // Classic extension methods, because extension properties need C# 14 at the call site.

    /// <summary>Gets the low 64 bits of a 128-bit value.</summary>
    /// <param name="value">The 128-bit value.</param>
    /// <returns>The low 64 bits of <paramref name="value" />.</returns>
    public static ulong GetLow(this UInt128 value) => value.Low;

    /// <summary>Gets the high 64 bits of a 128-bit value.</summary>
    /// <param name="value">The 128-bit value.</param>
    /// <returns>The high 64 bits of <paramref name="value" />.</returns>
    public static ulong GetHigh(this UInt128 value) => value.High;
}