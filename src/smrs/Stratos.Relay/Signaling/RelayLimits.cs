// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.Sockets;
using System.Threading.RateLimiting;
using Stratos.Relay.Configuration;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Signaling;

/// <summary>
/// The relay's first line against abuse of the signaling endpoint (audit A4, M1): a cap on open connections, a limit on
/// WebSocket upgrades per address, and a limit on new key pins per address. The per-connection message rate is here too (D-32),
/// and the per-server-ID limits on registrations and new sessions (SMRS-04). Addresses and server IDs live in memory only, as
/// limiter partitions that go away when idle (D-25).
/// </summary>
internal sealed class RelayLimits : IDisposable
{
    private readonly int _maxConnections;
    private readonly PartitionedRateLimiter<IPAddress> _upgrades;
    private readonly PartitionedRateLimiter<IPAddress> _newPins;
    private readonly PartitionedRateLimiter<Guid> _registrations;
    private readonly PartitionedRateLimiter<Guid> _sessions;
    private int _connections;

    /// <summary>Creates the limits from the relay options.</summary>
    /// <param name="options">The relay options; every limit must be at least 1.</param>
    /// <exception cref="InvalidOperationException">Thrown when a limit is below 1.</exception>
    public RelayLimits(RelayOptions options)
    {
        if (options.MaxConnections < 1 || options.UpgradesPerMinutePerAddress < 1 || options.NewPinsPerAddressPerHour < 1
            || options.MaxSessionsPerServer < 1 || options.MessagesPerMinutePerConnection < 1 || options.StunRequestsPerSecondPerAddress < 1
            || options.KeepAliveIntervalSeconds < 1 || options.KeepAliveTimeoutSeconds < 1
            || options.RegistrationsPerMinutePerServer < 1 || options.SessionsPerMinutePerServer < 1 || options.MaxClientKeysTotal < 1
            || options.PowLoadThreshold < 1)
        {
            throw new InvalidOperationException("Relay:MaxConnections, Relay:UpgradesPerMinutePerAddress, Relay:NewPinsPerAddressPerHour, Relay:MaxSessionsPerServer, Relay:MessagesPerMinutePerConnection, Relay:StunRequestsPerSecondPerAddress, Relay:KeepAliveIntervalSeconds, Relay:KeepAliveTimeoutSeconds, Relay:RegistrationsPerMinutePerServer, Relay:SessionsPerMinutePerServer, Relay:MaxClientKeysTotal and Relay:PowLoadThreshold must each be at least 1.");
        }

        if (options.ClientKeysPerServerFloor is < 1 or > RelayProtocol.MaxClientKeys)
        {
            throw new InvalidOperationException($"Relay:ClientKeysPerServerFloor must be from 1 to {RelayProtocol.MaxClientKeys}.");
        }

        if (options.PowBaseBits is < 0 or > RelayProtocol.MaxPowBits || options.PowMaxBits < options.PowBaseBits || options.PowMaxBits > RelayProtocol.MaxPowBits)
        {
            throw new InvalidOperationException($"Relay:PowBaseBits and Relay:PowMaxBits must be from 0 to {RelayProtocol.MaxPowBits}, and Relay:PowMaxBits at least Relay:PowBaseBits.");
        }

        MessagesPerMinutePerConnection = options.MessagesPerMinutePerConnection;

        _maxConnections = options.MaxConnections;
        _upgrades = PerAddress(options.UpgradesPerMinutePerAddress, TimeSpan.FromMinutes(1));
        _newPins = PerAddress(options.NewPinsPerAddressPerHour, TimeSpan.FromHours(1));
        _registrations = PerServer(options.RegistrationsPerMinutePerServer);
        _sessions = PerServer(options.SessionsPerMinutePerServer);
    }

    /// <summary>Gets how many messages one connection may send per minute.</summary>
    public int MessagesPerMinutePerConnection { get; }

    /// <summary>Takes an upgrade permit for an address, counting the attempt whatever follows.</summary>
    /// <param name="address">The remote address, or <c>null</c> when the transport gives none.</param>
    /// <returns><c>true</c> while the address is within its rate.</returns>
    public bool TryAcquireUpgrade(IPAddress? address) => Acquire(_upgrades, address);

    /// <summary>Takes a permit for pinning a new server ID from an address.</summary>
    /// <param name="address">The remote address, or <c>null</c> when the transport gives none.</param>
    /// <returns><c>true</c> while the address is within its rate.</returns>
    public bool TryAcquireNewPin(IPAddress? address) => Acquire(_newPins, address);

    /// <summary>Takes a permit for one welcomed registration of a server ID, from any address (SMRS-04).</summary>
    /// <param name="serverId">The verified server ID whose key matched its pin.</param>
    /// <returns><c>true</c> while the server ID is within its rate.</returns>
    public bool TryAcquireRegistration(Guid serverId) => Acquire(_registrations, serverId);

    /// <summary>Takes a permit for one new session with a server, from any address (SMRS-04).</summary>
    /// <param name="serverId">The server, which allows the client's key.</param>
    /// <returns><c>true</c> while the server ID is within its rate.</returns>
    public bool TryAcquireSession(Guid serverId) => Acquire(_sessions, serverId);

    /// <summary>Takes a connection slot.</summary>
    /// <returns><c>true</c> when the connection may stay open; then <see cref="ReleaseConnection"/> must follow.</returns>
    public bool TryAcquireConnection()
    {
        if (Interlocked.Increment(ref _connections) <= _maxConnections)
        {
            return true;
        }

        Interlocked.Decrement(ref _connections);
        return false;
    }

    /// <summary>Gets the number of connection slots taken now (for the load test and, later, the relay's metrics).</summary>
    public int OpenConnections => Volatile.Read(ref _connections);

    /// <summary>Gives a connection slot back.</summary>
    public void ReleaseConnection() => Interlocked.Decrement(ref _connections);

    /// <inheritdoc/>
    public void Dispose()
    {
        _upgrades.Dispose();
        _newPins.Dispose();
        _registrations.Dispose();
        _sessions.Dispose();
    }

    /// <summary>
    /// Maps an address to its limiter partition: an IPv4-mapped IPv6 address as IPv4, other IPv6 addresses to their /64,
    /// because one host usually holds a whole /64 and would otherwise choose a fresh address per attempt.
    /// </summary>
    /// <param name="address">The remote address.</param>
    /// <returns>The partition key.</returns>
    internal static IPAddress Partition(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return address;
        }

        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out _);
        bytes[8..].Clear();
        return new IPAddress(bytes);
    }

    private static PartitionedRateLimiter<IPAddress> PerAddress(int permits, TimeSpan window) =>
        PartitionedRateLimiter.Create<IPAddress, IPAddress>(address => RateLimitPartition.GetFixedWindowLimiter(
            Partition(address),
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = permits,
                Window = window,
                QueueLimit = 0,
                AutoReplenishment = true,
            }));

    private static PartitionedRateLimiter<Guid> PerServer(int permitsPerMinute) =>
        PartitionedRateLimiter.Create<Guid, Guid>(serverId => RateLimitPartition.GetFixedWindowLimiter(
            serverId,
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = permitsPerMinute,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true,
            }));

    private static bool Acquire(PartitionedRateLimiter<Guid> limiter, Guid serverId)
    {
        using var lease = limiter.AttemptAcquire(serverId);
        return lease.IsAcquired;
    }

    private static bool Acquire(PartitionedRateLimiter<IPAddress> limiter, IPAddress? address)
    {
        // No address (a test server, a unix socket) is one shared partition: the limit still holds.
        using var lease = limiter.AttemptAcquire(address ?? IPAddress.None);
        return lease.IsAcquired;
    }
}
