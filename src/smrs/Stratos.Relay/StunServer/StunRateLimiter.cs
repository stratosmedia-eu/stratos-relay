// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.StunServer;

/// <summary>
/// The per-source limit of the STUN responder, in fixed memory. UDP source addresses can be forged, so a table that grows
/// with every new address would let a flood fill the relay's memory; instead each source (IPv6: its /64) hashes, with a
/// per-process random seed, into one of 65,536 one-second counters. Two sources that share a counter share its allowance,
/// which only makes the limit stricter. A global cap bounds the answers per second whatever the sources. The addresses are
/// never stored (D-25). Used by the responder's single receive loop, so it needs no lock.
/// </summary>
internal sealed class StunRateLimiter
{
    /// <summary>The most answers per second in total.</summary>
    public const int GlobalPerSecond = 20_000;

    private const int Buckets = 1 << 16;

    private readonly int _perSecondPerSource;
    private readonly TimeProvider _timeProvider;
    private readonly long[] _windows = new long[Buckets];
    private readonly int[] _counts = new int[Buckets];
    private long _globalWindow;
    private int _globalCount;

    /// <summary>Creates the limiter.</summary>
    /// <param name="perSecondPerSource">Answers per second per source, at least 1.</param>
    /// <param name="timeProvider">The clock.</param>
    public StunRateLimiter(int perSecondPerSource, TimeProvider timeProvider)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(perSecondPerSource, 1);
        _perSecondPerSource = perSecondPerSource;
        _timeProvider = timeProvider;
    }

    /// <summary>Counts one request from a source.</summary>
    /// <param name="source">The source address.</param>
    /// <returns><c>true</c> when it may be answered.</returns>
    public bool TryAcquire(IPAddress source)
    {
        var second = _timeProvider.GetTimestamp() / _timeProvider.TimestampFrequency;
        if (_globalWindow != second)
        {
            _globalWindow = second;
            _globalCount = 0;
        }

        if (_globalCount >= GlobalPerSecond)
        {
            return false;
        }

        var bucket = Bucket(source);
        if (_windows[bucket] != second)
        {
            _windows[bucket] = second;
            _counts[bucket] = 0;
        }

        if (_counts[bucket] >= _perSecondPerSource)
        {
            return false;
        }

        _counts[bucket]++;
        _globalCount++;
        return true;
    }

    private static int Bucket(IPAddress source)
    {
        // HashCode is seeded randomly per process, so nobody outside can aim at another source's counter.
        Span<byte> bytes = stackalloc byte[16];
        RelayLimits.Partition(source).TryWriteBytes(bytes, out var written);
        var hash = default(HashCode);
        hash.AddBytes(bytes[..written]);
        return hash.ToHashCode() & (Buckets - 1);
    }
}
