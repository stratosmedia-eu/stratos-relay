// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Signaling;

/// <summary>
/// The proof-of-work difficulty each new connection's hello asks for (SMRS-04): the configured base while the relay is
/// calm, one more bit for each doubling of the handshake rate above the load threshold, never above the configured maximum.
/// The rate is counted per second, relay-wide, in two counters: no address or ID is kept.
/// </summary>
/// <param name="baseBits">The difficulty while the rate is at or below the threshold.</param>
/// <param name="maxBits">The highest difficulty.</param>
/// <param name="threshold">The handshakes per second above which the difficulty rises.</param>
/// <param name="timeProvider">The clock.</param>
internal sealed class ProofOfWorkDifficulty(int baseBits, int maxBits, int threshold, TimeProvider timeProvider)
{
    private readonly Lock _gate = new();
    private long _second = long.MinValue;
    private int _current;
    private int _previous;

    /// <summary>Counts one handshake and gives the difficulty for its hello.</summary>
    /// <returns>The difficulty in leading zero bits.</returns>
    public int Next()
    {
        int rate;
        lock (_gate)
        {
            var second = timeProvider.GetUtcNow().ToUnixTimeSeconds();
            if (second != _second)
            {
                _previous = second == _second + 1 ? _current : 0;
                _current = 0;
                _second = second;
            }

            _current++;

            // The busier of this second so far and the last whole one: the difficulty rises within the second a flood starts,
            // and stays up for one second after it ends.
            rate = Math.Max(_current, _previous);
        }

        var bits = baseBits;
        for (long limit = threshold; rate > limit && bits < maxBits; limit *= 2)
        {
            bits++;
        }

        return bits;
    }
}
