#if NET7_0_OR_GREATER
// netstandard consumers reference System.UInt128 from this assembly. This forward lets them run on runtimes that have the real type.
// The analyzer treats a forwarded type as declared API and would demand every member of System.UInt128 in the baseline.
#pragma warning disable RS0016, RS0017, RS0026
[assembly: System.Runtime.CompilerServices.TypeForwardedTo(typeof(System.UInt128))]
#pragma warning restore RS0016, RS0017, RS0026
#else
using System.Globalization;
using System.Numerics;
using System.Runtime.InteropServices;

namespace System;

/// <summary>Represents an unsigned 128-bit integer. This is a minimal stand-in for System.UInt128, which this framework does not have.</summary>
[StructLayout(LayoutKind.Sequential)]
public readonly struct UInt128 : IEquatable<UInt128>
{
    internal readonly ulong _lower;
    internal readonly ulong _upper;

    /// <summary>Initializes a 128-bit value from its upper and lower words.</summary>
    /// <param name="upper">The upper (high) 64 bits.</param>
    /// <param name="lower">The lower (low) 64 bits.</param>
    public UInt128(ulong upper, ulong lower)
    {
        _lower = lower;
        _upper = upper;
    }

    /// <summary>Determines whether this value equals another 128-bit value.</summary>
    /// <param name="other">The value to compare.</param>
    /// <returns><see langword="true" /> when both words are equal; otherwise, <see langword="false" />.</returns>
    public bool Equals(UInt128 other) => _lower == other._lower && _upper == other._upper;

    /// <summary>Determines whether this value equals the specified object.</summary>
    /// <param name="obj">The object to compare.</param>
    /// <returns><see langword="true" /> when <paramref name="obj" /> is an equal <see cref="UInt128" />; otherwise, <see langword="false" />.</returns>
    public override bool Equals(object? obj) => obj is UInt128 other && Equals(other);

    /// <summary>Returns the hash code for this value.</summary>
    /// <returns>The hash code.</returns>
    public override int GetHashCode()
    {
        // HashCode is unavailable on netstandard2.0. A non-linear mix (splitmix64 finalizer) of the upper word
        // avoids the structured collisions a linear combination has, such as swapped halves summing to zero.
        ulong z = _upper;
        z = unchecked((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL);
        z = unchecked((z ^ (z >> 27)) * 0x94D049BB133111EBUL);
        z ^= z >> 31;
        return (z ^ _lower).GetHashCode();
    }

    /// <summary>Determines whether two values are equal.</summary>
    /// <param name="left">The first value to compare.</param>
    /// <param name="right">The second value to compare.</param>
    /// <returns><see langword="true" /> when the values are equal; otherwise, <see langword="false" />.</returns>
    public static bool operator ==(UInt128 left, UInt128 right) => left.Equals(right);

    /// <summary>Determines whether two values are not equal.</summary>
    /// <param name="left">The first value to compare.</param>
    /// <param name="right">The second value to compare.</param>
    /// <returns><see langword="true" /> when the values differ; otherwise, <see langword="false" />.</returns>
    public static bool operator !=(UInt128 left, UInt128 right) => !left.Equals(right);

    /// <summary>Returns the decimal representation of this value.</summary>
    /// <returns>The decimal string.</returns>
    public override string ToString() => ((new BigInteger(_upper) << 64) | _lower).ToString(CultureInfo.InvariantCulture);
}
#endif