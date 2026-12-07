// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Signaling;

/// <summary>
/// The relay-wide budget of allowed client keys across all registered servers (SMRS-04, audit A7 L2): each server may allow
/// up to 1024 keys, so without a total a relay full of servers would need its whole connection cap × 150 KB of memory. A
/// server change that would pass the total is refused with <c>limit_exceeded</c>; the keys of a server that leaves come back.
/// Each server's first <c>floor</c> keys are <b>not</b> charged (audit A10 M1): without a floor, an attacker holding many cheap
/// server IDs could fill the shared pool and cut off every honest server that registers afterwards.
/// </summary>
/// <param name="max">The most keys the relay keeps in total, above the floors.</param>
/// <param name="floor">The keys each server may allow without drawing on the total; 0 for none.</param>
internal sealed class ClientKeyBudget(int max, int floor = 0)
{
    private int _used;

    /// <summary>Gets how many of a server's keys draw on the shared total.</summary>
    /// <param name="keys">The number of keys the server allows.</param>
    /// <returns>The keys above the floor, never negative.</returns>
    public int Charged(int keys) => Math.Max(0, keys - floor);

    /// <summary>Gets the number of keys held now.</summary>
    public int Used => Volatile.Read(ref _used);

    /// <summary>Reserves keys.</summary>
    /// <param name="count">How many, at least 0.</param>
    /// <returns><c>true</c> when the total stays within the budget; nothing is reserved otherwise.</returns>
    public bool TryReserve(int count)
    {
        if (Interlocked.Add(ref _used, count) <= max)
        {
            return true;
        }

        Interlocked.Add(ref _used, -count);
        return false;
    }

    /// <summary>Gives keys back.</summary>
    /// <param name="count">How many, at least 0.</param>
    public void Release(int count) => Interlocked.Add(ref _used, -count);
}
