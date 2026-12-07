// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Threading.Channels;
using Stratos.Relay.Authority;
using Stratos.Relay.Protocol;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Cluster;

/// <summary>
/// This relay node's part in a cluster (SMRS-05, <c>PROTOCOL.md</c> section 14). Three jobs, all over the bus and none of them needed for
/// the node's own connections to work:
/// <list type="bullet">
/// <item><b>Rendezvous.</b> A client connects to a node that does not hold its server: the node asks the cluster, the node that holds
/// the server opens the session, and the two nodes pass the session's messages through the bus. The session logic stays on the node
/// of the server; the node of the client is a pipe.</item>
/// <item><b>Revocation fan-out.</b> A signed revocation list (or allowlist) one node fetched is passed on; every node checks the
/// signature itself, so the bus is not trusted for lists.</item>
/// <item><b>Subscriptions.</b> The node listens for open requests for each server registered on it, and stops when the server leaves.</item>
/// </list>
/// A bus that cannot be reached costs only the cluster features: requests answer <see cref="RelayErrorCodes.NotAvailable"/> and the
/// subscriptions are made again when it is back.
/// </summary>
internal sealed partial class ClusterNode : BackgroundService
{
    private static readonly TimeSpan RetryInterval = TimeSpan.FromSeconds(2);

    /// <summary>How long past a session's own lifetime the client's node keeps a pipe open for a holding node that never ended it.</summary>
    public static readonly TimeSpan PipeLifetimeGrace = TimeSpan.FromSeconds(5);

    private readonly IClusterBus _bus;
    private readonly SignalingRegistry _registry;
    private readonly RelayLimits _limits;
    private readonly AuthorityListRefresher? _lists;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _openTimeout;
    private readonly ILogger<ClusterNode> _logger;
    private readonly bool _plainBus;
    private readonly LogThrottle _busLog;
    private readonly ConcurrentDictionary<string, TaskCompletionSource<ClusterMessage>> _requests = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, StreamEntry> _streams = new(StringComparer.Ordinal);
    private readonly Dictionary<Guid, IAsyncDisposable> _subscribed = [];
    private readonly Channel<bool> _wake = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });

    /// <summary>Creates the node's cluster part.</summary>
    /// <param name="bus">The cluster bus.</param>
    /// <param name="registry">This node's registry of servers.</param>
    /// <param name="limits">This node's limits (the per-server session rate applies to sessions that come through the bus too).</param>
    /// <param name="lists">The list refresher, when the relay trusts an authority; <c>null</c> otherwise.</param>
    /// <param name="timeProvider">The clock.</param>
    /// <param name="openTimeout">How long an open request to the other nodes may take.</param>
    /// <param name="logger">The logger. It never receives a key, a nonce, a candidate, or an address.</param>
    /// <param name="plainBus">Whether the bus is not encrypted (a <c>nats://</c> address) or not signed in (no credentials); the node warns once.</param>
    public ClusterNode(IClusterBus bus, SignalingRegistry registry, RelayLimits limits, AuthorityListRefresher? lists, TimeProvider timeProvider, TimeSpan openTimeout, ILogger<ClusterNode> logger, bool plainBus = false)
    {
        _plainBus = plainBus;
        _bus = bus;
        _registry = registry;
        _limits = limits;
        _lists = lists;
        _timeProvider = timeProvider;
        _openTimeout = openTimeout;
        _logger = logger;
        _busLog = new LogThrottle(perMinute: 4, timeProvider);
    }

    /// <summary>Gets this node's ID in the cluster: random at every start, so a restarted node never receives its old sessions' messages.</summary>
    public string NodeId { get; } = Guid.NewGuid().ToString("N");

    /// <summary>Gets how many sessions of this node currently cross nodes (as the client's node or the server's node).</summary>
    public int OpenStreams => _streams.Count;

    /// <summary>Gets how many servers this node listens for on the bus right now.</summary>
    public int SubscribedServers
    {
        get
        {
            lock (_subscribed)
            {
                return _subscribed.Count;
            }
        }
    }

    /// <summary>
    /// Asks the cluster for a server this node does not hold, for a client whose signature the caller verified. The node that holds
    /// the server checks the allowed-key list and its own limits and opens the session.
    /// </summary>
    /// <param name="serverId">The server the client asks for.</param>
    /// <param name="clientKey">The client's verified public key, 32 bytes.</param>
    /// <param name="client">The client's connection on this node; the answers of the session are written to it.</param>
    /// <param name="cancellationToken">Token to cancel the request.</param>
    /// <returns>The session, or the refusal (<see cref="RelayErrorCodes.NotAvailable"/> when no node answers in time).</returns>
    public async Task<(RemoteSession? Session, RelayError? Error)> OpenRemoteAsync(Guid serverId, byte[] clientKey, ISignalPeer client, CancellationToken cancellationToken)
    {
        var token = Guid.NewGuid().ToString("N");
        var waiting = new TaskCompletionSource<ClusterMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        _requests[token] = waiting;
        ClusterMessage reply;
        try
        {
            await _bus.PublishAsync(ClusterSubjects.Server(serverId), ClusterFrames.WriteOpen(serverId, clientKey, NodeId), ClusterSubjects.Node(NodeId, token), cancellationToken).ConfigureAwait(false);
            reply = await waiting.Task.WaitAsync(_openTimeout, _timeProvider, cancellationToken).ConfigureAwait(false);
        }
        catch (ClusterBusException)
        {
            LogBusUnavailable();
            return (null, NotAvailable);
        }
        catch (TimeoutException)
        {
            return (null, NotAvailable);
        }
        finally
        {
            _requests.TryRemove(token, out _);
        }

        // An empty reply is the bus's "no responders" answer: no node holds the server.
        if (!ClusterFrames.TryReadAnswer(reply.Data, out var sessionId, out var holdingNode, out var errorCode))
        {
            return (null, NotAvailable);
        }

        if (errorCode.Length > 0)
        {
            return (null, new(RelayErrorCodes.Normalize(errorCode), "The server is not available through this relay."));
        }

        var session = new RemoteSession(this, holdingNode, sessionId);
        var stream = new ClusterStream(message => OnDownAsync(session, client, message));
        if (!_streams.TryAdd(sessionId, new StreamEntry(stream, () => OnDownOverflowAsync(session, client))))
        {
            stream.Complete();
            return (null, NotAvailable);
        }

        return (session, null);
    }

    /// <summary>Ends the messages of a session on this node.</summary>
    /// <param name="sessionId">The session ID.</param>
    public void EndStream(string sessionId)
    {
        if (_streams.TryRemove(sessionId, out var entry))
        {
            entry.Stream.Complete();
        }
    }

    /// <summary>Publishes a message, never throwing: a bus that is down is logged and the caller sees <c>false</c>.</summary>
    /// <param name="subject">The subject.</param>
    /// <param name="data">The payload.</param>
    /// <returns><c>true</c> when the bus took the message.</returns>
    public async Task<bool> TryPublishAsync(string subject, byte[] data)
    {
        try
        {
            using var timeout = new CancellationTokenSource(PeerLink.SendTimeout, _timeProvider);
            await _bus.PublishAsync(subject, data, replyTo: null, timeout.Token).ConfigureAwait(false);
            return true;
        }
        catch (ClusterBusException)
        {
            LogBusUnavailable();
            return false;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    /// <inheritdoc/>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_plainBus)
        {
            LogPlainBus();
        }

        void Wake(Guid _) => _wake.Writer.TryWrite(true);
        _registry.ServerRegistered += Wake;
        _registry.ServerUnregistered += Wake;
        if (_lists is not null)
        {
            _lists.RevocationsTaken += OnRevocationsTaken;
            _lists.AllowlistTaken += OnAllowlistTaken;
        }

        var core = new List<IAsyncDisposable>();
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    if (core.Count == 0)
                    {
                        await SubscribeCoreAsync(core, stoppingToken).ConfigureAwait(false);
                    }

                    await ReconcileAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (ClusterBusException)
                {
                    LogBusUnavailable();
                }

                // Woken by a registration; or every RetryInterval, which also retries what the bus refused.
                using var waiting = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                var woken = _wake.Reader.WaitToReadAsync(waiting.Token).AsTask();
                var elapsed = Task.Delay(RetryInterval, _timeProvider, waiting.Token);
                await Task.WhenAny(woken, elapsed).ConfigureAwait(false);
                await waiting.CancelAsync().ConfigureAwait(false);
                try
                {
                    await Task.WhenAll(woken, elapsed).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // The one that lost was cancelled; a stop is seen by the loop's condition.
                }

                _wake.Reader.TryRead(out _);
            }
        }
        catch (OperationCanceledException)
        {
            // The relay is stopping.
        }
        finally
        {
            _registry.ServerRegistered -= Wake;
            _registry.ServerUnregistered -= Wake;
            if (_lists is not null)
            {
                _lists.RevocationsTaken -= OnRevocationsTaken;
                _lists.AllowlistTaken -= OnAllowlistTaken;
            }

            foreach (var subscription in core)
            {
                await subscription.DisposeAsync().ConfigureAwait(false);
            }

            List<IAsyncDisposable> servers;
            lock (_subscribed)
            {
                servers = [.. _subscribed.Values];
                _subscribed.Clear();
            }

            foreach (var subscription in servers)
            {
                await subscription.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private async Task SubscribeCoreAsync(List<IAsyncDisposable> core, CancellationToken cancellationToken)
    {
        // All or nothing: a half-made set is undone, so the next try starts clean.
        try
        {
            core.Add(await _bus.SubscribeAsync(ClusterSubjects.NodeWildcard(NodeId), queueGroup: null, OnNodeMessageAsync, cancellationToken).ConfigureAwait(false));
            if (_lists is not null)
            {
                core.Add(await _bus.SubscribeAsync(ClusterSubjects.Revocations, queueGroup: null, OnRevocationsMessageAsync, cancellationToken).ConfigureAwait(false));
                core.Add(await _bus.SubscribeAsync(ClusterSubjects.Allowlist, queueGroup: null, OnAllowlistMessage, cancellationToken).ConfigureAwait(false));
            }
        }
        catch (ClusterBusException)
        {
            foreach (var subscription in core)
            {
                await subscription.DisposeAsync().ConfigureAwait(false);
            }

            core.Clear();
            throw;
        }
    }

    /// <summary>Makes the node's server subscriptions match its registry: one for each registered server, none for a server that left.</summary>
    private async Task ReconcileAsync(CancellationToken cancellationToken)
    {
        var wanted = _registry.ServerIds.ToHashSet();
        List<IAsyncDisposable> gone = [];
        lock (_subscribed)
        {
            foreach (var id in _subscribed.Keys.Where(id => !wanted.Contains(id)).ToArray())
            {
                gone.Add(_subscribed[id]);
                _subscribed.Remove(id);
            }
        }

        foreach (var subscription in gone)
        {
            await subscription.DisposeAsync().ConfigureAwait(false);
        }

        foreach (var id in wanted)
        {
            bool known;
            lock (_subscribed)
            {
                known = _subscribed.ContainsKey(id);
            }

            if (known)
            {
                continue;
            }

            var subscription = await _bus.SubscribeAsync(ClusterSubjects.Server(id), ClusterSubjects.HoldersGroup, message => OnOpenRequestAsync(id, message), cancellationToken).ConfigureAwait(false);
            lock (_subscribed)
            {
                if (!_subscribed.TryAdd(id, subscription))
                {
                    gone.Add(subscription);
                }
            }
        }

        foreach (var duplicate in gone)
        {
            await duplicate.DisposeAsync().ConfigureAwait(false);
        }
    }

    // ---- holding side: an open request for a server registered on this node -----------------------------------------------------

    private async ValueTask OnOpenRequestAsync(Guid serverId, ClusterMessage message)
    {
        if (message.ReplyTo is null)
        {
            return;
        }

        byte[] answer;
        Func<Task>? afterAnswer = null;
        if (!ClusterFrames.TryReadOpen(message.Data, out var requested, out var clientKey, out var askingNode) || requested != serverId || askingNode == NodeId)
        {
            // Not a request a node would send (or one this node asked itself: its own registry already said no).
            answer = ClusterFrames.WriteRefused(RelayErrorCodes.NotAvailable);
        }
        else
        {
            (answer, afterAnswer) = TryOpenHeld(serverId, clientKey, askingNode);
        }

        await TryPublishAsync(message.ReplyTo, answer).ConfigureAwait(false);

        // Only now does the server hear of the session: its first message must find the client's node already listening for it
        // (the bus keeps the order of one publisher, the client's node reads both subjects in one subscription; A16 M1).
        if (afterAnswer is not null)
        {
            await afterAnswer().ConfigureAwait(false);
        }
    }

    private (byte[] Answer, Func<Task>? AfterAnswer) TryOpenHeld(Guid serverId, byte[] clientKey, string askingNode)
    {
        if (!_registry.TryFind(serverId, clientKey, out var server))
        {
            return (ClusterFrames.WriteRefused(RelayErrorCodes.NotAvailable), null);
        }

        if (!_limits.TryAcquireSession(serverId))
        {
            return (ClusterFrames.WriteRefused(RelayErrorCodes.LimitExceeded), null);
        }

        var peer = new RemoteClientPeer(this, askingNode);
        var clientKeyText = RelayEncoding.Encode(clientKey);
        if (!_registry.TryOpenSession(server, peer, clientKeyText, out var session))
        {
            return (ClusterFrames.WriteRefused(RelayErrorCodes.LimitExceeded), null);
        }

        peer.SessionId = session.Id;
        var stream = new ClusterStream(message => OnUpAsync(session, peer, message));
        _streams[session.Id] = new StreamEntry(stream, () => OnUpOverflowAsync(session, peer));
        return (
            ClusterFrames.WriteAccepted(session.Id, NodeId),
            async () =>
            {
                if (!await server.Peer.SendAsync(RelayMessageWriter.Write(new SessionOpen(session.Id, clientKeyText))).ConfigureAwait(false))
                {
                    // The client's node already has its session: the close reaches it as "gone".
                    await session.CloseAsync(SessionCloseReasons.Gone, SessionSide.Server).ConfigureAwait(false);
                }
            });
    }

    /// <summary>A frame from the client's node, for a session this node holds.</summary>
    private static async ValueTask OnUpAsync(SignalingSession session, RemoteClientPeer peer, ClusterMessage message)
    {
        var data = message.Data;
        if (data.Length == 0 || data.Length > ClusterFrames.MaxFrameBytes)
        {
            return;
        }

        switch (data[0])
        {
            case ClusterFrames.UpGone:
                await session.CloseAsync(SessionCloseReasons.Gone, SessionSide.Client).ConfigureAwait(false);
                break;
            case ClusterFrames.Up:
                // The same checks and the same session logic as for a client on this node; an error ends the session like it ends a connection.
                var error = await RelaySignalingEndpoint.HandleClientMessageAsync(session, data[1..]).ConfigureAwait(false);
                if (error is not null)
                {
                    await peer.CloseAsync(RelayMessageWriter.Write(RelayErrorMessage.From(error)), WebSocketCloseStatus.PolicyViolation).ConfigureAwait(false);
                    await session.CloseAsync(SessionCloseReasons.Gone, SessionSide.Client).ConfigureAwait(false);
                }

                break;
            default:
                break;
        }
    }

    private static async Task OnUpOverflowAsync(SignalingSession session, RemoteClientPeer peer)
    {
        await peer.CloseAsync(RelayMessageWriter.Write(RelayErrorMessage.From(new(RelayErrorCodes.LimitExceeded, "The connection sends more messages than this relay allows."))), WebSocketCloseStatus.PolicyViolation).ConfigureAwait(false);
        await session.CloseAsync(SessionCloseReasons.Gone, SessionSide.Client).ConfigureAwait(false);
    }

    // ---- client side: frames for a client connected to this node ---------------------------------------------------------------

    /// <summary>A frame from the holding node, for a client connected here.</summary>
    private async ValueTask OnDownAsync(RemoteSession session, ISignalPeer client, ClusterMessage message)
    {
        var data = message.Data;
        if (data.Length == 0 || data.Length > ClusterFrames.MaxFrameBytes)
        {
            return;
        }

        switch (data[0])
        {
            case ClusterFrames.Down:
                if (!await client.SendAsync(data[1..]).ConfigureAwait(false))
                {
                    await session.EndAsync().ConfigureAwait(false);
                }

                break;
            case ClusterFrames.DownClose:
                EndStream(session.Id);
                await client.CloseAsync(data.Length > 1 ? data[1..] : null, WebSocketCloseStatus.NormalClosure).ConfigureAwait(false);
                break;
            default:
                break;
        }
    }

    private static async Task OnDownOverflowAsync(RemoteSession session, ISignalPeer client)
    {
        await session.EndAsync().ConfigureAwait(false);
        await client.CloseAsync(RelayMessageWriter.Write(RelayErrorMessage.From(new(RelayErrorCodes.LimitExceeded, "The session's messages arrive faster than this relay passes them on."))), WebSocketCloseStatus.PolicyViolation).ConfigureAwait(false);
    }

    // ---- bus dispatch ---------------------------------------------------------------------------------------------------------

    /// <summary>Everything addressed to this node: the answer to a request it made, or a frame of a session it serves.</summary>
    private ValueTask OnNodeMessageAsync(ClusterMessage message)
    {
        var token = message.LastToken;
        if (_requests.TryGetValue(token, out var waiting))
        {
            waiting.TrySetResult(message);
        }
        else if (_streams.TryGetValue(token, out var entry) && !entry.Stream.TryPost(message) && _streams.TryRemove(token, out _))
        {
            // The session fell too far behind: it ends instead of holding the bus subscription up.
            entry.Stream.Complete();
            _ = entry.OnOverflow();
        }

        return ValueTask.CompletedTask;
    }

    // ---- lists ----------------------------------------------------------------------------------------------------------------

    private async ValueTask OnRevocationsMessageAsync(ClusterMessage message)
    {
        if (_lists is not null && message.Data.Length is > 0 and <= MaxListBytes)
        {
            await _lists.TakeRevocationsFromClusterAsync(message.Data).ConfigureAwait(false);
        }
    }

    private ValueTask OnAllowlistMessage(ClusterMessage message)
    {
        if (_lists is not null && message.Data.Length is > 0 and <= MaxListBytes)
        {
            _lists.TakeAllowlistFromCluster(message.Data);
        }

        return ValueTask.CompletedTask;
    }

    private void OnRevocationsTaken(byte[] json) => _ = TryPublishListAsync(ClusterSubjects.Revocations, json);

    private void OnAllowlistTaken(byte[] json) => _ = TryPublishListAsync(ClusterSubjects.Allowlist, json);

    private async Task TryPublishListAsync(string subject, byte[] json)
    {
        if (json.Length <= MaxListBytes)
        {
            await TryPublishAsync(subject, json).ConfigureAwait(false);
        }
    }

    private static readonly RelayError NotAvailable = new(RelayErrorCodes.NotAvailable, "The server is not available through this relay.");

    /// <summary>A NATS server's default payload limit is 1 MiB; a list that is larger stays with the authority's own fetch.</summary>
    private const int MaxListBytes = 1024 * 1024 - 1024;

    private sealed record StreamEntry(ClusterStream Stream, Func<Task> OnOverflow);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The cluster bus is not encrypted or not signed in (Relay:ClusterNatsUrl without tls://, or no Relay:ClusterNatsCredsFile). It carries the device keys of connecting clients and the signaling of every cross-node session: use it only on a private network.")]
    private partial void LogPlainBus();

    [LoggerMessage(Level = LogLevel.Warning, Message = "The cluster bus cannot be reached; this node serves its own connections and tries again.")]
    private partial void LogBusUnavailableCore();

    private void LogBusUnavailable()
    {
        if (_busLog.TryAcquire())
        {
            LogBusUnavailableCore();
        }
    }
}
