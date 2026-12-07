// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Signaling;

/// <summary>
/// The per-connection message rate (D-32: rate limits per connection): a fixed one-minute window. Owned by the
/// connection's handler, the only reader, so it needs no lock.
/// </summary>
/// <param name="perMinute">Messages allowed per minute, at least 1.</param>
/// <param name="timeProvider">The clock.</param>
internal sealed class MessageBudget(int perMinute, TimeProvider timeProvider)
{
    private long _windowStart = timeProvider.GetTimestamp();
    private int _used;

    /// <summary>Counts one received message.</summary>
    /// <returns><c>true</c> while the connection is within its rate.</returns>
    public bool TryTake()
    {
        if (timeProvider.GetElapsedTime(_windowStart) >= TimeSpan.FromMinutes(1))
        {
            _windowStart = timeProvider.GetTimestamp();
            _used = 0;
        }

        return ++_used <= perMinute;
    }
}
