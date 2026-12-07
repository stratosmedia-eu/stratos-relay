// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Security.Cryptography;
using System.Threading.RateLimiting;
using Stratos.Relay.Protocol;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Tunnel;

/// <summary>
/// The relay's tunnels in memory (<c>TUNNEL.md</c> sections 3 and 5.1): the operator's switch per server, the tunnel counts,
/// the rates, the byte budgets per UTC day, and the single-use join secrets. Nothing here is written to disk or logged.
/// </summary>
internal sealed class TunnelBroker : IDisposable
{
    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<string, TunnelPair> _tunnels = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<Guid, DayBudget> _serverDays = new();
    private readonly DayBudget _relayDay;
    private readonly PartitionedRateLimiter<Guid> _perServer;
    private readonly PartitionedRateLimiter<IPAddress> _upgrades;
    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, int> _openPerServer = [];
    private readonly Dictionary<(Guid, string), int> _openPerClient = [];
    private int _open;

    /// <summary>Creates the broker.</summary>
    /// <param name="options">The operator's switch and limits.</param>
    /// <param name="timeProvider">The clock.</param>
    public TunnelBroker(MediaRelayOptions options, TimeProvider timeProvider)
    {
        options.Validate();
        Options = options;
        _timeProvider = timeProvider;
        _relayDay = new DayBudget(options.BytesPerDay, timeProvider);
        TotalRate = CreateRate(options.MbitPerSecondTotal);
        _perServer = PartitionedRateLimiter.Create<Guid, Guid>(serverId => RateLimitPartition.GetFixedWindowLimiter(serverId, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = options.TunnelsPerMinutePerServer,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
            AutoReplenishment = true,
        }));
        _upgrades = PartitionedRateLimiter.Create<IPAddress, IPAddress>(address => RateLimitPartition.GetFixedWindowLimiter(RelayLimits.Partition(address), _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = options.UpgradesPerMinutePerAddress,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
            AutoReplenishment = true,
        }));
    }

    /// <summary>Gets the operator's switch and limits.</summary>
    public MediaRelayOptions Options { get; }

    /// <summary>Gets the relay-wide rate cap, or <c>null</c> without one.</summary>
    public TokenBucketRateLimiter? TotalRate { get; }

    /// <summary>Gets how many tunnels exist (waiting or running).</summary>
    public int Count => Volatile.Read(ref _open);

    /// <summary>The capabilities the welcome of a server lists: connection help, and the media relay when the operator offers it.</summary>
    /// <param name="serverId">The registered server.</param>
    /// <returns>The capability names.</returns>
    public IReadOnlyList<string> CapabilitiesFor(Guid serverId) =>
        Options.Offers(serverId) ? [RelayCapabilities.ConnectionHelp, RelayCapabilities.MediaRelay] : [RelayCapabilities.ConnectionHelp];

    /// <summary>Counts an upgrade on <c>/relay/tunnel</c> against the per-address limit.</summary>
    /// <param name="address">The remote address, or <c>null</c>.</param>
    /// <returns><c>true</c> when within the limit.</returns>
    public bool TryAcquireUpgrade(IPAddress? address)
    {
        using var lease = _upgrades.AttemptAcquire(address ?? IPAddress.None);
        return lease.IsAcquired;
    }

    /// <summary>
    /// Creates a tunnel for a verified device whose server the operator offers the media relay and which allows the key, within
    /// the limits; the tunnel then waits for its server end.
    /// </summary>
    /// <param name="server">The server's signaling link.</param>
    /// <param name="clientKey">The device key, unpadded base64url.</param>
    /// <param name="device">The device's data connection.</param>
    /// <param name="tunnel">The new tunnel; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> when created; <c>false</c> past a limit (<see cref="RelayErrorCodes.LimitExceeded"/>).</returns>
    public bool TryCreate(ServerLink server, string clientKey, TunnelEnd device, [NotNullWhen(true)] out TunnelPair? tunnel)
    {
        tunnel = null;
        var serverId = server.ServerId;
        if (_relayDay.IsSpent || ServerDay(serverId).IsSpent)
        {
            return false;
        }

        lock (_gate)
        {
            if (_open >= Options.MaxTunnels
                || _openPerServer.GetValueOrDefault(serverId) >= Options.MaxTunnelsPerServer
                || _openPerClient.GetValueOrDefault((serverId, clientKey)) >= Options.MaxTunnelsPerClient)
            {
                return false;
            }

            // Counted only for an allowed key and within the counts, so a stranger cannot use up a server's allowance.
            using (var lease = _perServer.AttemptAcquire(serverId))
            {
                if (!lease.IsAcquired)
                {
                    return false;
                }
            }

            _open++;
            _openPerServer[serverId] = _openPerServer.GetValueOrDefault(serverId) + 1;
            _openPerClient[(serverId, clientKey)] = _openPerClient.GetValueOrDefault((serverId, clientKey)) + 1;
        }

        tunnel = new TunnelPair(this, server, clientKey, device, _timeProvider);
        _tunnels[tunnel.Id] = tunnel;
        return true;
    }

    /// <summary>
    /// Finds the waiting tunnel a <c>server.join</c> names and checks its secret in constant time. The secret is used up by the
    /// first join that names the tunnel, whatever the result.
    /// </summary>
    /// <param name="tunnelId">The tunnel ID.</param>
    /// <param name="joinSecret">The join secret, unpadded base64url.</param>
    /// <param name="server">The server's data connection.</param>
    /// <returns>The tunnel, joined; <c>null</c> when there is none, the secret is wrong, or it was used.</returns>
    public TunnelPair? TryJoin(string tunnelId, string joinSecret, TunnelEnd server)
    {
        if (!_tunnels.TryGetValue(tunnelId, out var tunnel)
            || !RelayEncoding.TryDecodeExact(joinSecret, Protocol.Tunnel.TunnelProtocol.JoinSecretBytes, out var offered)
            || !RelayEncoding.TryDecodeExact(tunnel.JoinSecret, Protocol.Tunnel.TunnelProtocol.JoinSecretBytes, out var expected))
        {
            return null;
        }

        var matches = CryptographicOperations.FixedTimeEquals(offered, expected);
        if (!matches)
        {
            // Used up by a wrong guess too: the device hears "not available", the guesser learns nothing more.
            tunnel.TryAbandon();
            return null;
        }

        return tunnel.TryJoin(server) ? tunnel : null;
    }

    /// <summary>The server declines a tunnel (<c>tunnel.refuse</c>); a refuse for a tunnel it does not have is dropped.</summary>
    /// <param name="server">The signaling link the refuse came on.</param>
    /// <param name="tunnelId">The tunnel ID.</param>
    public void Refuse(ServerLink server, string tunnelId)
    {
        if (_tunnels.TryGetValue(tunnelId, out var tunnel) && ReferenceEquals(tunnel.Server, server))
        {
            tunnel.TryAbandon();
        }
    }

    /// <summary>The server's signaling connection ended: its waiting tunnels end; running ones go on (<c>TUNNEL.md</c> 3.7).</summary>
    /// <param name="server">The link that ended.</param>
    public void ServerGone(ServerLink server)
    {
        foreach (var tunnel in _tunnels.Values)
        {
            if (ReferenceEquals(tunnel.Server, server))
            {
                tunnel.TryAbandon();
            }
        }
    }

    /// <summary>Forgets a tunnel that ended or was never joined, and gives back its counts.</summary>
    /// <param name="tunnel">The tunnel.</param>
    public void Release(TunnelPair tunnel)
    {
        if (!_tunnels.TryRemove(KeyValuePair.Create(tunnel.Id, tunnel)))
        {
            return;
        }

        lock (_gate)
        {
            _open--;
            Decrement(_openPerServer, tunnel.ServerId);
            Decrement(_openPerClient, (tunnel.ServerId, tunnel.ClientKey));
        }
    }

    /// <summary>Counts a frame against the server's and the relay's budgets of the day.</summary>
    /// <param name="serverId">The tunnel's server.</param>
    /// <param name="bytes">The payload bytes.</param>
    /// <returns><c>false</c> when a budget is used up.</returns>
    public bool TryAccount(Guid serverId, int bytes) => ServerDay(serverId).TryAdd(bytes) && _relayDay.TryAdd(bytes);

    /// <summary>Ends every tunnel with <c>shutdown</c> when the relay stops.</summary>
    public void CloseAll()
    {
        foreach (var tunnel in _tunnels.Values)
        {
            tunnel.TryAbandon();
            _ = tunnel.EndAsync(Protocol.Tunnel.TunnelCloseReasons.Shutdown, closer: null);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _perServer.Dispose();
        _upgrades.Dispose();
        TotalRate?.Dispose();
    }

    /// <summary>A token bucket of bytes for a rate cap in Mbit/s, or <c>null</c> for no cap.</summary>
    /// <param name="mbitPerSecond">The cap, or 0.</param>
    /// <returns>The bucket, or <c>null</c>.</returns>
    internal static TokenBucketRateLimiter? CreateRate(int mbitPerSecond)
    {
        if (mbitPerSecond == 0)
        {
            return null;
        }

        // Refilled ten times a second; the bucket holds at least one whole frame, so a frame never waits forever.
        var perTick = Math.Max(1, (int)Math.Min(int.MaxValue, mbitPerSecond * 125_000L / 10));
        return new TokenBucketRateLimiter(new TokenBucketRateLimiterOptions
        {
            TokenLimit = Math.Max(perTick, Protocol.Tunnel.TunnelProtocol.MaxFrameBytes),
            TokensPerPeriod = perTick,
            ReplenishmentPeriod = TimeSpan.FromMilliseconds(100),
            QueueLimit = int.MaxValue,
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
            AutoReplenishment = true,
        });
    }

    /// <summary>Waits for the tokens of one frame (back-pressure: the pump does not read on meanwhile).</summary>
    /// <param name="rate">The bucket, or <c>null</c>.</param>
    /// <param name="bytes">The frame's payload bytes.</param>
    /// <returns>A task that completes when the frame may go.</returns>
    internal static async ValueTask WaitAsync(TokenBucketRateLimiter? rate, int bytes)
    {
        if (rate is null)
        {
            return;
        }

        using var lease = await rate.AcquireAsync(bytes).ConfigureAwait(false);
    }

    private DayBudget ServerDay(Guid serverId) =>
        Options.BytesPerDayPerServer == 0 ? Unlimited : _serverDays.GetOrAdd(serverId, _ => new DayBudget(Options.BytesPerDayPerServer, _timeProvider));

    private static readonly DayBudget Unlimited = new(0, TimeProvider.System);

    private static void Decrement<TKey>(Dictionary<TKey, int> counts, TKey key)
        where TKey : notnull
    {
        var left = counts.GetValueOrDefault(key) - 1;
        if (left <= 0)
        {
            counts.Remove(key);
        }
        else
        {
            counts[key] = left;
        }
    }
}
