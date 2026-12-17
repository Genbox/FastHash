// C# port of orlp/polyxor 0.1.0 (3123eb6). Copyright (c) 2026 Orson Peters.
// Distributed under the zlib license; see THIRD-PARTY-NOTICES.txt at the repository root.
using System.Diagnostics.CodeAnalysis;
#if NET8_0_OR_GREATER
using System.Runtime.Intrinsics;
#endif

namespace Genbox.FastHash.PolyXorHash;

/// <summary>A reusable streaming PolyXOR128 state. Instances are not thread-safe.</summary>
[SuppressMessage("Minor Code Smell", "S2325:Methods and properties that don't access instance data should be static", Justification = "Public instance API; the netstandard2.1 stubs only throw.")]
public sealed class PolyXorHasher
{
#if NET8_0_OR_GREATER
    private readonly PolyXorHashParams _parameters;
    private readonly byte[] _sponge = new byte[4096];
    private Vector128<ulong> _accum;
#endif

    /// <summary>Creates an empty hash state.</summary>
    /// <param name="parameters">Immutable parameters shared by hash states.</param>
    /// <exception cref="ArgumentNullException"><paramref name="parameters" /> is <see langword="null" />.</exception>
    /// <exception cref="PlatformNotSupportedException">Required carryless multiplication intrinsics are unavailable.</exception>
    public PolyXorHasher(PolyXorHashParams parameters)
    {
#if NET8_0_OR_GREATER
        ArgumentNullException.ThrowIfNull(parameters);
        PolyXorHash128.RequireSupported();
        _parameters = parameters;
        _accum = parameters.PolyZ;
#else
        throw new PlatformNotSupportedException(PolyXorHash128.UnsupportedMessage);
#endif
    }

    /// <summary>Gets the number of bytes hashed so far.</summary>
    public ulong Count { get; private set; }

    /// <summary>Adds input bytes to the state without allocating.</summary>
    /// <param name="data">The next bytes of the message.</param>
    public void Update(ReadOnlySpan<byte> data)
    {
#if NET8_0_OR_GREATER
        int buffered = (int)(Count & 4095);

        if (buffered != 0)
        {
            int absorb = Math.Min(data.Length, 4096 - buffered);
            data[..absorb].CopyTo(_sponge.AsSpan(buffered));
            Count += (ulong)absorb;
            if (buffered + absorb < 4096)
                return;

            PolyXorHash128.HashBlocks(_sponge, _parameters, ref _accum);
            data = data[absorb..];
        }

        int whole = data.Length & ~4095;

        if (whole != 0)
        {
            PolyXorHash128.HashBlocks(data[..whole], _parameters, ref _accum);
            Count += (ulong)whole;
            data = data[whole..];
        }

        data.CopyTo(_sponge);
        Count += (ulong)data.Length;
#else
        throw new PlatformNotSupportedException(PolyXorHash128.UnsupportedMessage);
#endif
    }

    /// <summary>Returns the raw hash without consuming the state.</summary>
    /// <returns>The 128-bit universal hash.</returns>
    public UInt128 FinalizeRaw()
    {
#if NET8_0_OR_GREATER
        return PolyXorHash128.ToUInt128(Raw());
#else
        throw new PlatformNotSupportedException(PolyXorHash128.UnsupportedMessage);
#endif
    }

    /// <summary>Returns an avalanched hash without consuming the state.</summary>
    /// <param name="tweak">An optional 64-bit avalanche tweak.</param>
    /// <returns>The avalanched 128-bit hash.</returns>
    public UInt128 FinalizeAvalanche(ulong tweak = 0)
    {
#if NET8_0_OR_GREATER
        return PolyXorHash128.ToUInt128(PolyXorHash128.Avalanche(Raw(), _parameters, tweak));
#else
        throw new PlatformNotSupportedException(PolyXorHash128.UnsupportedMessage);
#endif
    }

    /// <summary>Returns a MAC without consuming the state.</summary>
    /// <param name="nonce">The nonce; the top two bits are ignored.</param>
    /// <returns>The 128-bit authentication tag.</returns>
    /// <exception cref="InvalidOperationException">The parameters were initialized from entropy instead of an AES key.</exception>
    /// <exception cref="PlatformNotSupportedException">Required AES intrinsics are unavailable.</exception>
    public UInt128 FinalizeMac(UInt128 nonce)
    {
#if NET8_0_OR_GREATER
        return _parameters.Mac(Raw(), nonce);
#else
        throw new PlatformNotSupportedException(PolyXorHash128.UnsupportedMessage);
#endif
    }

    /// <summary>Resets the state for another message with the same parameters.</summary>
    public void Reset()
    {
#if NET8_0_OR_GREATER
        Count = 0;
        _accum = _parameters.PolyZ;
#else
        throw new PlatformNotSupportedException(PolyXorHash128.UnsupportedMessage);
#endif
    }

    /// <summary>Copies this in-progress state, sharing only immutable parameters.</summary>
    /// <returns>An independently mutable state.</returns>
    public PolyXorHasher Clone()
    {
#if NET8_0_OR_GREATER
        PolyXorHasher clone = new PolyXorHasher(_parameters) { Count = Count, _accum = _accum };
        _sponge.AsSpan(0, (int)(Count & 4095)).CopyTo(clone._sponge);
        return clone;
#else
        throw new PlatformNotSupportedException(PolyXorHash128.UnsupportedMessage);
#endif
    }

#if NET8_0_OR_GREATER
    private Vector128<ulong> Raw()
    {
        Vector128<ulong> accum = _accum;
        int buffered = (int)(Count & 4095);

        if (buffered != 0)
        {
            if (buffered <= sizeof(ulong))
            {
                // Use the same output-equivalent shortcut as one-shot hashing,
                // including short tails after full chunks. Upstream pads a real block.
                accum = PolyXorHash128.AbsorbShort(PolyXorHash128.ReadShort(_sponge.AsSpan(0, buffered)), accum, _parameters);
            }
            else
            {
                int padded = (buffered + 127) & ~127;
                _sponge.AsSpan(buffered, padded - buffered).Clear();
                PolyXorHash128.HashBlocks(_sponge.AsSpan(0, padded), _parameters, ref accum);
            }
        }

        return PolyXorHash128.Multiply(accum ^ _parameters.PolyU, Vector128.Create(Count, 0UL) ^ _parameters.PolyY);
    }
#endif
}