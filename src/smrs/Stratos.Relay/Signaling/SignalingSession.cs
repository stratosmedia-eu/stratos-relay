// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net.WebSockets;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Signaling;

/// <summary>
/// One client's attempt to reach one server (SMRS-02.1, 02.2): the offer, the answer, the start signal, a few candidate
/// messages each way, and the end. The relay passes on what it checked, re-written from the parsed message, and nothing else;
/// it never sends anything to a candidate address.
/// </summary>
internal sealed class SignalingSession
{
    /// <summary>The delay the relay gives both peers before they punch: enough for the start signal to reach both.</summary>
    public const int PunchDelayMs = 500;

    private readonly Lock _gate = new();
    private bool _offered;
    private bool _answered;
    private int _clientCandidates;
    private int _serverCandidates;
    private int _closed;
    private ITimer? _expiry;

    /// <summary>Creates the session.</summary>
    /// <param name="id">The session ID (<see cref="RelaySessionIds"/>).</param>
    /// <param name="server">The server.</param>
    /// <param name="client">The client's connection: on this node, or on another node of the cluster.</param>
    /// <param name="clientKey">The client's public key, unpadded base64url.</param>
    public SignalingSession(string id, ServerLink server, ISignalPeer client, string clientKey)
    {
        Id = id;
        Server = server;
        Client = client;
        ClientKey = clientKey;
    }

    /// <summary>Gets the session ID.</summary>
    public string Id { get; }

    /// <summary>Gets the server.</summary>
    public ServerLink Server { get; }

    /// <summary>Gets the client's connection.</summary>
    public ISignalPeer Client { get; }

    /// <summary>Gets the client's public key.</summary>
    public string ClientKey { get; }

    /// <summary>Gets whether the session ended.</summary>
    public bool IsClosed => Volatile.Read(ref _closed) != 0;

    /// <summary>Ends the session after <paramref name="lifetime"/> unless it ended before.</summary>
    /// <param name="lifetime">The session's lifetime.</param>
    /// <param name="timeProvider">The clock.</param>
    public void StartExpiry(TimeSpan lifetime, TimeProvider timeProvider) =>
        _expiry = timeProvider.CreateTimer(
            static state => _ = ((SignalingSession)state!).CloseAsync(SessionCloseReasons.Expired, initiator: null),
            this,
            lifetime,
            Timeout.InfiniteTimeSpan);

    /// <summary>The client's offer: once, first. Passed on to the server.</summary>
    /// <param name="offer">The checked offer.</param>
    /// <returns><c>null</c>, or the error to refuse the client's connection with.</returns>
    public async Task<RelayError?> OnOfferAsync(SignalOffer offer)
    {
        lock (_gate)
        {
            if (IsClosed)
            {
                return null;
            }

            if (_offered)
            {
                return Unexpected;
            }

            _offered = true;
        }

        await ForwardAsync(Server.Peer, RelayMessageWriter.Write(new SignalOffer(Id, offer.Candidates))).ConfigureAwait(false);
        return null;
    }

    /// <summary>The server's answer: once, after the offer. Passed on to the client, then the start signal goes to both.</summary>
    /// <param name="answer">The checked answer.</param>
    /// <returns><c>null</c>, or the error to refuse the server's connection with.</returns>
    public async Task<RelayError?> OnAnswerAsync(SignalAnswer answer)
    {
        lock (_gate)
        {
            if (IsClosed)
            {
                return null;
            }

            if (!_offered || _answered)
            {
                return Unexpected;
            }

            _answered = true;
        }

        var start = RelayMessageWriter.Write(new PunchStart(Id, PunchDelayMs));
        if (await ForwardAsync(Client, RelayMessageWriter.Write(new SignalAnswer(Id, answer.Candidates))).ConfigureAwait(false))
        {
            await ForwardAsync(Client, start).ConfigureAwait(false);
            await ForwardAsync(Server.Peer, start).ConfigureAwait(false);
        }

        return null;
    }

    /// <summary>More candidates: the client's after its offer, the server's after its answer, a few times each.</summary>
    /// <param name="candidates">The checked candidates.</param>
    /// <param name="fromClient">Whether the client sent them.</param>
    /// <returns><c>null</c>, or the error to refuse the sender's connection with.</returns>
    public async Task<RelayError?> OnCandidatesAsync(SignalCandidates candidates, bool fromClient)
    {
        lock (_gate)
        {
            if (IsClosed)
            {
                return null;
            }

            if (fromClient ? !_offered : !_answered)
            {
                return Unexpected;
            }

            var count = fromClient ? ++_clientCandidates : ++_serverCandidates;
            if (count > RelayProtocol.MaxCandidateMessagesPerSide)
            {
                return new(RelayErrorCodes.LimitExceeded, "The session's candidate messages are used up.");
            }
        }

        await ForwardAsync(fromClient ? Server.Peer : Client, RelayMessageWriter.Write(new SignalCandidates(Id, candidates.Candidates))).ConfigureAwait(false);
        return null;
    }

    /// <summary>
    /// Ends the session once: the server hears why unless it ended it itself or is gone; the client hears why unless it ended
    /// it itself, and its connection is closed either way (one connection, one session).
    /// </summary>
    /// <param name="reason">One of the <see cref="SessionCloseReasons"/>.</param>
    /// <param name="initiator">The side whose action or departure ended it; <c>null</c> when the lifetime ended.</param>
    /// <returns>A task that completes when both sides were told.</returns>
    public async Task CloseAsync(string reason, SessionSide? initiator)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return;
        }

        _expiry?.Dispose();
        Server.RemoveSession(Id);
        if (initiator != SessionSide.Server)
        {
            await Server.Peer.SendAsync(RelayMessageWriter.Write(new SessionClose(Id, reason))).ConfigureAwait(false);
        }

        var toClient = initiator == SessionSide.Client ? null : RelayMessageWriter.Write(new SessionClose(Id, reason));
        await Client.CloseAsync(toClient, WebSocketCloseStatus.NormalClosure).ConfigureAwait(false);
    }

    private static readonly RelayError Unexpected = new(RelayErrorCodes.UnexpectedMessage, "The message is not expected in this session now.");

    /// <summary>Passes a message on; a peer that cannot take it ends the session.</summary>
    private async Task<bool> ForwardAsync(ISignalPeer to, byte[] message)
    {
        if (await to.SendAsync(message).ConfigureAwait(false))
        {
            return true;
        }

        await CloseAsync(SessionCloseReasons.Gone, ReferenceEquals(to, Client) ? SessionSide.Client : SessionSide.Server).ConfigureAwait(false);
        return false;
    }
}
