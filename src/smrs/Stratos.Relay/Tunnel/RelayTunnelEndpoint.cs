// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net.WebSockets;
using Stratos.Relay.Protocol;
using Stratos.Relay.Protocol.Tunnel;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Tunnel;

/// <summary>
/// The relay's data-connection endpoint, <c>/relay/tunnel</c> (<c>TUNNEL.md</c> section 3), mapped only when the media relay
/// is on. Same subprotocol and hello as signaling, its own upgrade limit. A device answers with a signed <c>client.tunnel</c>,
/// a server with <c>server.join</c>; after <c>tunnel.ready</c> only binary frames pass, never inspected or logged.
/// </summary>
/// <param name="verifier">This relay's verifier, for the hello and the device's signature.</param>
/// <param name="limits">The relay's connection cap (data connections count against it).</param>
/// <param name="registry">The registered servers and their allowed keys.</param>
/// <param name="difficulty">The proof-of-work difficulty for each hello.</param>
/// <param name="broker">The tunnels and their limits.</param>
/// <param name="timeProvider">The clock.</param>
/// <param name="logger">The logger. It receives refusal codes only: never a key, a secret, a tunnel ID, an address or a byte count.</param>
internal sealed partial class RelayTunnelEndpoint(
    RelayRegistrationVerifier verifier,
    RelayLimits limits,
    SignalingRegistry registry,
    ProofOfWorkDifficulty difficulty,
    TunnelBroker broker,
    TimeProvider timeProvider,
    ILogger<RelayTunnelEndpoint> logger)
{
    private static readonly RelayError NotAvailable = new(RelayErrorCodes.NotAvailable, "The server is not available through this relay.");
    private static readonly RelayError Unexpected = new(RelayErrorCodes.UnexpectedMessage, "The message type is not expected now.");

    /// <summary>Accepts a WebSocket upgrade that offers this protocol version and runs one end of a tunnel.</summary>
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
            await WritePlainAsync(context, StatusCodes.Status400BadRequest, "Bad Request").ConfigureAwait(false);
            return;
        }

        if (!broker.TryAcquireUpgrade(context.Connection.RemoteIpAddress))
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
            using var end = new TunnelEnd(socket, timeProvider);
            await RunAsync(end, context.RequestAborted).ConfigureAwait(false);
        }
        catch (WebSocketException)
        {
            // The peer went away without a close frame; its tunnel was ended on the way out.
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            // The connection was aborted.
        }
        finally
        {
            limits.ReleaseConnection();
        }
    }

    private async Task RunAsync(TunnelEnd end, CancellationToken aborted)
    {
        var challenge = verifier.Begin(difficulty.Next());
        if (!await end.SendTextAsync(RelayMessageWriter.Write(challenge.Hello)).ConfigureAwait(false))
        {
            return;
        }

        (byte[]? Message, RelayError? Error) first;
        using (var deadline = new CancellationTokenSource(verifier.ChallengeLifetime, timeProvider))
        using (var linked = CancellationTokenSource.CreateLinkedTokenSource(aborted, deadline.Token))
        {
            try
            {
                first = await ReceiveControlAsync(end.Socket, linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested && !aborted.IsCancellationRequested)
            {
                LogRefused(RelayErrorCodes.ChallengeExpired);
                end.Socket.Abort();
                return;
            }
        }

        if (first.Message is null)
        {
            await (first.Error is null ? end.CloseAsync(null, WebSocketCloseStatus.NormalClosure) : RefuseAsync(end, first.Error)).ConfigureAwait(false);
            return;
        }

        if (!RelayMessageParser.TryParse(first.Message, out var envelope, out var error))
        {
            await RefuseAsync(end, error).ConfigureAwait(false);
            return;
        }

        switch (envelope.Type)
        {
            case TunnelMessageTypes.ClientTunnel:
                await RunDeviceAsync(end, challenge, first.Message, aborted).ConfigureAwait(false);
                return;
            case TunnelMessageTypes.ServerJoin:
                await RunServerAsync(end, challenge, first.Message, aborted).ConfigureAwait(false);
                return;
            default:
                await RefuseAsync(end, Unexpected).ConfigureAwait(false);
                return;
        }
    }

    private async Task RunDeviceAsync(TunnelEnd device, RelayRegistrationChallenge challenge, byte[] message, CancellationToken aborted)
    {
        if (!TunnelMessageReader.TryReadClientTunnel(message, out var request, out var error)
            || !challenge.TryVerifyTunnel(request, out var verified, out error))
        {
            await RefuseAsync(device, error).ConfigureAwait(false);
            return;
        }

        // After the signature, one answer for all three: not registered, not offered the media relay, key not allowed.
        if (!broker.Options.Offers(verified.ServerId) || !registry.TryFind(verified.ServerId, verified.ClientKey.Span, out var server))
        {
            await RefuseAsync(device, NotAvailable).ConfigureAwait(false);
            return;
        }

        var clientKey = RelayEncoding.Encode(verified.ClientKey.Span);
        if (!broker.TryCreate(server, clientKey, device, out var tunnel))
        {
            await RefuseAsync(device, new(RelayErrorCodes.LimitExceeded, "The relay carries no more tunnels for this server now.")).ConfigureAwait(false);
            return;
        }

        try
        {
            if (!await server.Peer.SendAsync(TunnelMessageWriter.Write(new TunnelOpen(tunnel.Id, clientKey, tunnel.JoinSecret))).ConfigureAwait(false))
            {
                tunnel.TryAbandon();
            }

            TunnelEnd? joined;
            try
            {
                joined = await tunnel.Joined.WaitAsync(TimeSpan.FromSeconds(broker.Options.JoinTimeoutSeconds), timeProvider, aborted).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                // The secret dies with the wait; a join that slipped in at the same moment still wins.
                joined = tunnel.TryAbandon() ? null : await tunnel.Joined.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // The device left. A join that won the race has nobody to pump for it: let that end go (SEC-AUDIT-POC L3).
                if (!tunnel.TryAbandon())
                {
                    await tunnel.AbortAsync().ConfigureAwait(false);
                }

                throw;
            }

            if (joined is null)
            {
                await RefuseAsync(device, NotAvailable).ConfigureAwait(false);
                return;
            }

            await tunnel.RunAsync(joined).ConfigureAwait(false);
        }
        finally
        {
            broker.Release(tunnel);
        }
    }

    private async Task RunServerAsync(TunnelEnd server, RelayRegistrationChallenge challenge, byte[] message, CancellationToken aborted)
    {
        if (!TunnelMessageReader.TryReadServerJoin(message, out var join, out var error)
            || !challenge.TryVerifyJoin(join, out error))
        {
            await RefuseAsync(server, error).ConfigureAwait(false);
            return;
        }

        if (broker.TryJoin(join.Tunnel, join.Join, server) is not { } tunnel)
        {
            await RefuseAsync(server, NotAvailable).ConfigureAwait(false);
            return;
        }

        // The device's handler runs the pumps; this connection lives until they stop.
        await tunnel.Completed.WaitAsync(aborted).ConfigureAwait(false);
    }

    /// <summary>Receives the one control message of a data connection, never more than one byte past the size cap.</summary>
    private static async Task<(byte[]? Message, RelayError? Error)> ReceiveControlAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        var buffer = new byte[RelayProtocol.MaxMessageBytes + 1];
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
                    ? (null, new(RelayErrorCodes.Malformed, "The control phase uses text frames only."))
                    : (buffer[..count], null);
            }
        }
    }

    private async Task RefuseAsync(TunnelEnd end, RelayError error)
    {
        LogRefused(error.Code);
        var status = error.Code switch
        {
            RelayErrorCodes.TooLarge => WebSocketCloseStatus.MessageTooBig,
            RelayErrorCodes.Malformed or RelayErrorCodes.UnsupportedVersion or RelayErrorCodes.UnexpectedMessage => WebSocketCloseStatus.ProtocolError,
            _ => WebSocketCloseStatus.PolicyViolation,
        };

        await end.CloseAsync(RelayMessageWriter.Write(RelayErrorMessage.From(error)), status).ConfigureAwait(false);
    }

    private static Task WritePlainAsync(HttpContext context, int status, string text)
    {
        context.Response.StatusCode = status;
        context.Response.ContentType = "text/plain";
        return context.Response.WriteAsync(text, context.RequestAborted);
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "A tunnel connection was refused: {Code}.")]
    private partial void LogRefused(string code);
}
