// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.WebSockets;
using Stratos.Relay.Protocol;
using Stratos.Relay.Protocol.Authority;
using Stratos.Relay.Protocol.Tunnel;
using Stratos.Relay.Tunnel;

namespace Stratos.Relay.Signaling;

/// <summary>
/// The relay's WebSocket endpoint (SMRS-01, SMRS-02, <c>PROTOCOL.md</c>): the hello with a fresh nonce, then either a
/// server's signed registration (key pin, welcome, allowed-client changes, answers) or a client's signed connect request
/// for one server (allowed-key check, session, offer). Messages between the two are checked, re-written and passed on;
/// anything else, or anything malformed, gets an error and the connection is closed.
/// </summary>
/// <param name="verifier">This relay's registration verifier.</param>
/// <param name="pins">The server key pins.</param>
/// <param name="limits">The connection cap, the per-address and the per-connection limits.</param>
/// <param name="registry">The in-memory registry of registered servers and their sessions.</param>
/// <param name="difficulty">The proof-of-work difficulty for each new connection's hello (SMRS-04).</param>
/// <param name="keyBudget">The relay-wide budget of allowed client keys (SMRS-04).</param>
/// <param name="authority">The trusted registration authority, when the relay has one (certificates instead of pins, section 13.6).</param>
/// <param name="tunnels">The media relay's tunnels: what each welcome announces, and the server's refusals (TUNNEL.md).</param>
/// <param name="timeProvider">The clock for the challenge deadline.</param>
/// <param name="logger">The logger. It never receives a key, a nonce, a signature, a candidate, or an address.</param>
/// <param name="cluster">The node's part in a relay cluster (SMRS-05), or <c>null</c> for a node on its own.</param>
internal sealed partial class RelaySignalingEndpoint(
    RelayRegistrationVerifier verifier,
    ServerKeyPinStore pins,
    RelayLimits limits,
    SignalingRegistry registry,
    ProofOfWorkDifficulty difficulty,
    ClientKeyBudget keyBudget,
    Authority.AuthorityTrust authority,
    TunnelBroker tunnels,
    TimeProvider timeProvider,
    ILogger<RelaySignalingEndpoint> logger,
    Cluster.ClusterNode? cluster = null)
{
    /// <summary>The path of the endpoint.</summary>
    public const string Path = "/relay";

    private readonly LogThrottle _keyMismatchLog = new(perMinute: 20, timeProvider);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<PeerLink, byte> _open = new();

    /// <summary>
    /// Closes every open signaling connection with 1001 (going away) when the relay stops, so a restart does not wait for
    /// the host's shutdown timeout and servers reconnect at once (their first backoff step).
    /// </summary>
    public void CloseAll()
    {
        foreach (var peer in _open.Keys)
        {
            _ = peer.CloseAsync(lastMessage: null, WebSocketCloseStatus.EndpointUnavailable);
        }
    }

    /// <summary>Accepts a WebSocket upgrade that offers this protocol version and runs the connection.</summary>
    /// <param name="context">The request.</param>
    /// <returns>A task that completes when the connection ends.</returns>
    public async Task HandleAsync(HttpContext context)
    {
        if (!context.WebSockets.IsWebSocketRequest)
        {
            await WritePlainAsync(context, StatusCodes.Status404NotFound, "Not Found").ConfigureAwait(false);
            return;
        }

        if (!context.WebSockets.WebSocketRequestedProtocols.Contains(RelayProtocol.SubProtocol, StringComparer.Ordinal))
        {
            // No common protocol version: the upgrade is refused before any message.
            await WritePlainAsync(context, StatusCodes.Status400BadRequest, "Bad Request").ConfigureAwait(false);
            return;
        }

        var address = context.Connection.RemoteIpAddress;
        if (!limits.TryAcquireUpgrade(address))
        {
            await WritePlainAsync(context, StatusCodes.Status429TooManyRequests, "Too Many Requests").ConfigureAwait(false);
            return;
        }

        if (!limits.TryAcquireConnection())
        {
            await WritePlainAsync(context, StatusCodes.Status503ServiceUnavailable, "Service Unavailable").ConfigureAwait(false);
            return;
        }

        try
        {
            using var socket = await context.WebSockets.AcceptWebSocketAsync(RelayProtocol.SubProtocol).ConfigureAwait(false);
            using var peer = new PeerLink(socket, timeProvider);
            _open.TryAdd(peer, 0);
            try
            {
                await RunAsync(socket, peer, address, context.RequestAborted).ConfigureAwait(false);
            }
            finally
            {
                _open.TryRemove(peer, out _);
            }
        }
        catch (WebSocketException)
        {
            // The peer went away without a close frame; its sessions were closed on the way out.
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            // The connection was aborted (the relay is stopping, or the peer was cut off).
        }
        finally
        {
            limits.ReleaseConnection();
        }
    }

    private async Task RunAsync(WebSocket socket, PeerLink peer, IPAddress? address, CancellationToken aborted)
    {
        var buffer = new byte[RelayProtocol.MaxMessageBytes + 1];
        // The hello asks for more work while handshakes flood in; the work is checked before any signature (SMRS-04).
        var challenge = verifier.Begin(difficulty.Next());
        if (!await peer.SendAsync(RelayMessageWriter.Write(challenge.Hello)).ConfigureAwait(false))
        {
            return;
        }

        (byte[]? Message, RelayError? Error) first;
        using (var deadline = new CancellationTokenSource(verifier.ChallengeLifetime, timeProvider))
        using (var linked = CancellationTokenSource.CreateLinkedTokenSource(aborted, deadline.Token))
        {
            try
            {
                first = await ReceiveAsync(socket, buffer, linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested && !aborted.IsCancellationRequested)
            {
                // No answer in time. A cancelled receive leaves the socket unusable, so it is dropped without a message.
                LogRefused(RelayErrorCodes.ChallengeExpired);
                socket.Abort();
                return;
            }
        }

        if (first.Message is null)
        {
            await (first.Error is null ? AnswerCloseAsync(peer) : RefuseAsync(peer, first.Error)).ConfigureAwait(false);
            return;
        }

        if (!RelayMessageParser.TryParse(first.Message, out var envelope, out var error))
        {
            await RefuseAsync(peer, error).ConfigureAwait(false);
            return;
        }

        switch (envelope.Type)
        {
            case RelayMessageTypes.ServerRegister:
                await RunServerAsync(socket, peer, challenge, first.Message, buffer, address, aborted).ConfigureAwait(false);
                return;
            case RelayMessageTypes.ClientConnect:
                await RunClientAsync(socket, peer, challenge, first.Message, buffer, aborted).ConfigureAwait(false);
                return;
            default:
                await RefuseAsync(peer, Unexpected).ConfigureAwait(false);
                return;
        }
    }

    private async Task RunServerAsync(WebSocket socket, PeerLink peer, RelayRegistrationChallenge challenge, byte[] message, byte[] buffer, IPAddress? address, CancellationToken aborted)
    {
        if (!RelayMessageReader.TryReadRegister(message, out var register, out var error)
            || !challenge.TryVerify(register, out var registration, out error))
        {
            await RefuseAsync(peer, error).ConfigureAwait(false);
            return;
        }

        RelayCertificate? certificate = null;
        if (authority.IsEnabled)
        {
            // With an authority the certificate binds the server ID to its key (section 13.6): no pin, no database row.
            var decision = authority.CheckCertificate(register.Certificate, registration.ServerId, registration.PublicKey.Span, out certificate);
            if (decision != Authority.CertificateDecision.Accepted)
            {
                LogCertificateRefused(decision);
                await RefuseAsync(peer, new(RelayErrorCodes.CertificateRefused, "The registration needs a valid certificate of this relay's authority.")).ConfigureAwait(false);
                return;
            }
        }
        else if (!await CheckPinAsync(peer, registration, address, aborted).ConfigureAwait(false))
        {
            return;
        }

        // Counted only now, with the signature and the pin or certificate checked: nobody but the key holder can use up a server's allowance.
        if (!limits.TryAcquireRegistration(registration.ServerId))
        {
            await RefuseAsync(peer, new(RelayErrorCodes.LimitExceeded, "The server registers more often than this relay allows.")).ConfigureAwait(false);
            return;
        }

        // The welcome goes out before the registry knows the server, so no session.open can overtake it.
        if (!await peer.SendAsync(RelayMessageWriter.Write(new RelayWelcome([.. tunnels.CapabilitiesFor(registration.ServerId)]))).ConfigureAwait(false))
        {
            return;
        }

        var link = new ServerLink(registration.ServerId, peer, keyBudget, certificate);
        await registry.RegisterAsync(link).ConfigureAwait(false);
        try
        {
            await ReadLoopAsync(socket, peer, buffer, message => HandleServerMessageAsync(link, message), aborted).ConfigureAwait(false);
        }
        finally
        {
            await registry.UnregisterAsync(link).ConfigureAwait(false);
            link.ReleaseClients();
            tunnels.ServerGone(link);
        }
    }

    private async Task<bool> CheckPinAsync(PeerLink peer, RelayRegistration registration, IPAddress? address, CancellationToken aborted)
    {
        var pin = await pins.PinOrMatchAsync(registration.ServerId, registration.PublicKey, () => limits.TryAcquireNewPin(address), aborted).ConfigureAwait(false);
        if (pin == ServerKeyPinResult.NewPinRefused)
        {
            await RefuseAsync(peer, new(RelayErrorCodes.LimitExceeded, "Too many new server IDs were registered from this address.")).ConfigureAwait(false);
            return false;
        }

        if (pin == ServerKeyPinResult.Mismatch)
        {
            // The operator needs the server ID to reset the pin; nothing else is logged, and a stranger cannot fill the log:
            // past the allowance the line drops to debug level (the refusal's code is still logged there).
            if (_keyMismatchLog.TryAcquire())
            {
                LogKeyMismatch(registration.ServerId);
            }

            await RefuseAsync(peer, new(RelayErrorCodes.KeyMismatch, "The server ID is pinned to another key on this relay.")).ConfigureAwait(false);
            return false;
        }

        return true;
    }

    private async Task RunClientAsync(WebSocket socket, PeerLink peer, RelayRegistrationChallenge challenge, byte[] message, byte[] buffer, CancellationToken aborted)
    {
        if (!RelayMessageReader.TryReadConnect(message, out var connect, out var error)
            || !challenge.TryVerifyConnect(connect, out var request, out error))
        {
            await RefuseAsync(peer, error).ConfigureAwait(false);
            return;
        }

        // Checked after the signature, so a stranger who only knows a client's public key learns nothing either.
        if (!registry.TryFind(request.ServerId, request.ClientKey.Span, out var server))
        {
            if (cluster is not null)
            {
                // Not held here: another node of the cluster may hold it (SMRS-05).
                await RunRemoteClientAsync(socket, peer, request, buffer, aborted).ConfigureAwait(false);
                return;
            }

            await RefuseAsync(peer, new(RelayErrorCodes.NotAvailable, "The server is not available through this relay.")).ConfigureAwait(false);
            return;
        }

        // Counted only for an allowed key, so a stranger cannot use up the server's allowance (SMRS-04).
        if (!limits.TryAcquireSession(request.ServerId))
        {
            await RefuseAsync(peer, new(RelayErrorCodes.LimitExceeded, "The server gets more connect requests than this relay allows.")).ConfigureAwait(false);
            return;
        }

        var clientKey = RelayEncoding.Encode(request.ClientKey.Span);
        if (!registry.TryOpenSession(server, peer, clientKey, out var session))
        {
            await RefuseAsync(peer, new(RelayErrorCodes.LimitExceeded, "The server has too many open sessions.")).ConfigureAwait(false);
            return;
        }

        try
        {
            if (await peer.SendAsync(RelayMessageWriter.Write(new RelayConnected(session.Id))).ConfigureAwait(false)
                && await server.Peer.SendAsync(RelayMessageWriter.Write(new SessionOpen(session.Id, clientKey))).ConfigureAwait(false))
            {
                await ReadLoopAsync(socket, peer, buffer, message => HandleClientMessageAsync(session, message), aborted).ConfigureAwait(false);
            }
        }
        finally
        {
            // A client that leaves (or is refused) ends its session; the server hears "gone". A no-op when it ended already.
            await session.CloseAsync(SessionCloseReasons.Gone, SessionSide.Client).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// A client whose server another node holds (SMRS-05): the cluster opens the session there, and this connection becomes a pipe to
    /// it. Each message is checked for its form here and then passed up; everything else is the holding node's session logic.
    /// </summary>
    private async Task RunRemoteClientAsync(WebSocket socket, PeerLink peer, RelayConnectRequest request, byte[] buffer, CancellationToken aborted)
    {
        var (remote, refusal) = await cluster!.OpenRemoteAsync(request.ServerId, request.ClientKey.ToArray(), peer, aborted).ConfigureAwait(false);
        if (remote is null)
        {
            await RefuseAsync(peer, refusal!).ConfigureAwait(false);
            return;
        }

        // The session ends on the holding node at the latest when its lifetime does; this timer covers a node that went away.
        using var expiry = timeProvider.CreateTimer(
            static state => _ = ((Func<Task>)state!)(),
            () => EndRemoteAsync(peer, remote),
            TimeSpan.FromMilliseconds(RelayProtocol.SessionLifetimeMs) + Cluster.ClusterNode.PipeLifetimeGrace,
            Timeout.InfiniteTimeSpan);
        try
        {
            if (await peer.SendAsync(RelayMessageWriter.Write(new RelayConnected(remote.Id))).ConfigureAwait(false))
            {
                await ReadLoopAsync(socket, peer, buffer, message => HandleRemoteClientMessageAsync(remote, message), aborted).ConfigureAwait(false);
            }
        }
        finally
        {
            await remote.EndAsync().ConfigureAwait(false);
        }
    }

    private static async Task EndRemoteAsync(PeerLink peer, Cluster.RemoteSession remote)
    {
        await remote.EndAsync().ConfigureAwait(false);
        await peer.CloseAsync(RelayMessageWriter.Write(new SessionClose(remote.Id, SessionCloseReasons.Expired)), WebSocketCloseStatus.NormalClosure).ConfigureAwait(false);
    }

    private static async Task<RelayError?> HandleRemoteClientMessageAsync(Cluster.RemoteSession remote, byte[] message)
    {
        if (!RelayMessageParser.TryParse(message, out _, out var error))
        {
            return error;
        }

        // Dropping a message the bus did not take ends the session: the client cannot tell, and a session that lost a message is useless.
        return await remote.SendUpAsync(message).ConfigureAwait(false) ? null : new(RelayErrorCodes.NotAvailable, "The server is not available through this relay.");
    }

    /// <summary>Reads messages until the peer closes, counting each against the connection's rate; an error ends the connection.</summary>
    private async Task ReadLoopAsync(WebSocket socket, PeerLink peer, byte[] buffer, Func<byte[], Task<RelayError?>> handle, CancellationToken aborted)
    {
        var budget = new MessageBudget(limits.MessagesPerMinutePerConnection, timeProvider);
        while (true)
        {
            var (message, error) = await ReceiveAsync(socket, buffer, aborted).ConfigureAwait(false);
            if (message is null && error is null)
            {
                await AnswerCloseAsync(peer).ConfigureAwait(false);
                return;
            }

            if (error is null && !budget.TryTake())
            {
                error = new(RelayErrorCodes.LimitExceeded, "The connection sends more messages than this relay allows.");
            }

            error ??= await handle(message!).ConfigureAwait(false);
            if (error is not null)
            {
                await RefuseAsync(peer, error).ConfigureAwait(false);
                return;
            }
        }
    }

    /// <summary>A registered server's message. A message for a session the server no longer has (closed, expired) is dropped.</summary>
    private async Task<RelayError?> HandleServerMessageAsync(ServerLink link, byte[] message)
    {
        if (!RelayMessageParser.TryParse(message, out var envelope, out var error))
        {
            return error;
        }

        switch (envelope.Type)
        {
            case RelayMessageTypes.ServerClients:
                return RelayMessageReader.TryReadClients(message, out var clients, out error) && link.TryApplyClients(clients, out error) ? null : error;
            case RelayMessageTypes.SignalAnswer:
                if (!RelayMessageReader.TryReadAnswer(message, out var answer, out error))
                {
                    return error;
                }

                return link.TryGetSession(answer.Session, out var answered) ? await answered.OnAnswerAsync(answer).ConfigureAwait(false) : null;
            case RelayMessageTypes.SignalCandidates:
                if (!RelayMessageReader.TryReadCandidates(message, out var candidates, out error))
                {
                    return error;
                }

                return link.TryGetSession(candidates.Session, out var trickled) ? await trickled.OnCandidatesAsync(candidates, fromClient: false).ConfigureAwait(false) : null;
            case RelayMessageTypes.SessionClose:
                if (!RelayMessageReader.TryReadSessionClose(message, out var close, out error))
                {
                    return error;
                }

                if (link.TryGetSession(close.Session, out var closed))
                {
                    await closed.CloseAsync(SessionCloseReasons.Closed, SessionSide.Server).ConfigureAwait(false);
                }

                return null;
            case TunnelMessageTypes.TunnelRefuse when tunnels.Options.Offers(link.ServerId):
                if (!TunnelMessageReader.TryReadTunnelRefuse(message, out var refuse, out error))
                {
                    return error;
                }

                tunnels.Refuse(link, refuse.Tunnel);
                return null;
            default:
                return Unexpected;
        }
    }

    /// <summary>A client's message: always for its own session, in the session's order.</summary>
    internal static async Task<RelayError?> HandleClientMessageAsync(SignalingSession session, byte[] message)
    {
        if (!RelayMessageParser.TryParse(message, out var envelope, out var error))
        {
            return error;
        }

        switch (envelope.Type)
        {
            case RelayMessageTypes.SignalOffer:
                return !RelayMessageReader.TryReadOffer(message, out var offer, out error) ? error
                    : offer.Session != session.Id ? Unexpected
                    : await session.OnOfferAsync(offer).ConfigureAwait(false);
            case RelayMessageTypes.SignalCandidates:
                return !RelayMessageReader.TryReadCandidates(message, out var candidates, out error) ? error
                    : candidates.Session != session.Id ? Unexpected
                    : await session.OnCandidatesAsync(candidates, fromClient: true).ConfigureAwait(false);
            case RelayMessageTypes.SessionClose:
                if (!RelayMessageReader.TryReadSessionClose(message, out var close, out error))
                {
                    return error;
                }

                if (close.Session != session.Id)
                {
                    return Unexpected;
                }

                await session.CloseAsync(SessionCloseReasons.Closed, SessionSide.Client).ConfigureAwait(false);
                return null;
            default:
                return Unexpected;
        }
    }

    private static readonly RelayError Unexpected = new(RelayErrorCodes.UnexpectedMessage, "The message type is not expected now.");

    /// <summary>
    /// Receives one whole message, never more than one byte past the size cap. A close frame gives neither a message nor an
    /// error; a binary or oversized message gives the error.
    /// </summary>
    private static async Task<(byte[]? Message, RelayError? Error)> ReceiveAsync(WebSocket socket, byte[] buffer, CancellationToken cancellationToken)
    {
        var count = 0;
        while (true)
        {
            var result = await socket.ReceiveAsync(buffer.AsMemory(count), cancellationToken).ConfigureAwait(false);
            if (result.MessageType == WebSocketMessageType.Close)
            {
                return (null, null);
            }

            count += result.Count;
            if (count > RelayProtocol.MaxMessageBytes)
            {
                return (null, new(RelayErrorCodes.TooLarge, "The message is larger than the protocol allows."));
            }

            if (result.EndOfMessage)
            {
                return result.MessageType == WebSocketMessageType.Binary
                    ? (null, new(RelayErrorCodes.Malformed, "The protocol uses text frames only."))
                    : (buffer[..count], null);
            }
        }
    }

    private async Task RefuseAsync(PeerLink peer, RelayError error)
    {
        LogRefused(error.Code);
        var status = error.Code switch
        {
            RelayErrorCodes.TooLarge => WebSocketCloseStatus.MessageTooBig,
            RelayErrorCodes.Malformed or RelayErrorCodes.UnsupportedVersion or RelayErrorCodes.UnexpectedMessage => WebSocketCloseStatus.ProtocolError,
            _ => WebSocketCloseStatus.PolicyViolation,
        };

        await peer.CloseAsync(RelayMessageWriter.Write(RelayErrorMessage.From(error)), status).ConfigureAwait(false);
    }

    /// <summary>Answers the peer's close frame, completing the close handshake (a no-op when the relay started the close).</summary>
    private static Task AnswerCloseAsync(PeerLink peer) => peer.CloseAsync(lastMessage: null, WebSocketCloseStatus.NormalClosure);

    private static Task WritePlainAsync(HttpContext context, int status, string text)
    {
        context.Response.StatusCode = status;
        context.Response.ContentType = "text/plain";
        return context.Response.WriteAsync(text, context.RequestAborted);
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "A relay connection was refused: {Code}.")]
    private partial void LogRefused(string code);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Server {ServerId} tried to register with another key than the one pinned on this relay. Reset the pin if the server's owner replaced its key.")]
    private partial void LogKeyMismatch(Guid serverId);

    [LoggerMessage(Level = LogLevel.Debug, Message = "A registration's certificate was refused: {Decision}.")]
    private partial void LogCertificateRefused(Authority.CertificateDecision decision);
}
