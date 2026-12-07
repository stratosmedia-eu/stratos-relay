// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Tunnel;

/// <summary>A byte budget per UTC day, kept in memory (a restart resets it, <c>TUNNEL.md</c> section 5.1). 0 means no cap.</summary>
/// <param name="limit">The bytes per day, or 0.</param>
/// <param name="timeProvider">The clock for the day.</param>
internal sealed class DayBudget(long limit, TimeProvider timeProvider)
{
    private readonly Lock _gate = new();
    private DateOnly _day;
    private long _used;

    /// <summary>Gets whether today's budget is used up.</summary>
    public bool IsSpent
    {
        get
        {
            if (limit == 0)
            {
                return false;
            }

            lock (_gate)
            {
                Roll();
                return _used >= limit;
            }
        }
    }

    /// <summary>Counts bytes against today's budget.</summary>
    /// <param name="bytes">The payload bytes of one frame.</param>
    /// <returns><c>false</c> when they do not fit any more (nothing is counted then).</returns>
    public bool TryAdd(long bytes)
    {
        if (limit == 0)
        {
            return true;
        }

        lock (_gate)
        {
            Roll();
            if (_used + bytes > limit)
            {
                _used = limit;
                return false;
            }

            _used += bytes;
            return true;
        }
    }

    private void Roll()
    {
        var today = DateOnly.FromDateTime(timeProvider.GetUtcNow().UtcDateTime);
        if (today != _day)
        {
            _day = today;
            _used = 0;
        }
    }
}
