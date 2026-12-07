// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Signaling;

/// <summary>
/// Lets a log line that a stranger can trigger through only a bounded number of times per minute (audit A4, M1c). It holds
/// no key and no address: one counter and the start of its window.
/// </summary>
/// <param name="perMinute">How many events are let through in each minute; at least 1.</param>
/// <param name="timeProvider">The clock.</param>
internal sealed class LogThrottle(int perMinute, TimeProvider timeProvider)
{
    private readonly Lock _gate = new();
    private long _windowStart = timeProvider.GetTimestamp();
    private int _count;

    /// <summary>Counts one event.</summary>
    /// <returns><c>true</c> when the event is within this minute's allowance and should be logged.</returns>
    public bool TryAcquire()
    {
        lock (_gate)
        {
            if (timeProvider.GetElapsedTime(_windowStart) >= TimeSpan.FromMinutes(1))
            {
                _windowStart = timeProvider.GetTimestamp();
                _count = 0;
            }

            return ++_count <= perMinute;
        }
    }
}
