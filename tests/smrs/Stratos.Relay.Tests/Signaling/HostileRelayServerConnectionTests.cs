// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net.WebSockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using NSec.Cryptography;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Tests.Signaling;

/// <summary>
/// Tests the server-side helper against a hostile relay (D-32: a relay can at most refuse service): a session for a client
/// key the server does not allow is closed without reaching the server's session handler.
/// </summary>
public sealed class HostileRelayServerConnectionTests : IAsyncDisposable
{
    private const string RelayId = "relay.hostile.example.org";
    private readonly Key _serverKey = Key.Create(SignatureAlgorithm.Ed25519);
    private readonly TaskCompletionSource<string> _closedByServer = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly string _allowedKey = RelayEncoding.Encode(new byte[32]);
    private readonly string _strangerKey = RelayEncoding.Encode(Enumerable.Repeat((byte)7, 32).ToArray());
    private readonly string _strangerSession = RelaySessionIds.Create();
    private readonly string _allowedSession = RelaySessionIds.Create();
    private WebApplication? _relay;

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (_relay is not null)
        {
            await _relay.DisposeAsync();
        }

        _serverKey.Dispose();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Verifies that the helper closes a session the relay opens for a key the server never allowed.</summary>
    [Fact]
    public async Task SessionOpen_KeyNotOnServersList_ClosedWithoutReachingHandler()
    {
        // Arrange
        var relayUri = await StartHostileRelayAsync();
        var sessions = new Sessions();
        await using var connection = new RelayServerConnection(new RelayServerSettings(relayUri, RelayId, Guid.CreateVersion7()), _serverKey, sessions);
        await connection.SetAllowedClientsAsync([_allowedKey], Ct);
        using var stop = new CancellationTokenSource();
        var run = connection.RunAsync(stop.Token);

        // Act
        var closed = await _closedByServer.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        var opened = await sessions.Opened.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await stop.CancelAsync();
        await run;

        // Assert
        closed.Should().Be(_strangerSession);
        opened.Should().Be(_allowedSession, "only the allowed client's session reaches the handler");
        sessions.OpenCount.Should().Be(1);
    }

    /// <summary>
    /// Verifies that a hostile relay cannot reach the server's session handler with a message for a session the helper
    /// refused or never saw, a repeated offer, a fifth candidate message, a start signal before the answer, or a 33rd
    /// session (audit A7, M1). Only the legitimate calls get through.
    /// </summary>
    [Fact]
    public async Task HostileRelay_UnknownOrExcessMessages_NeverReachHandler()
    {
        // Arrange
        var keys = Enumerable.Range(20, 9).Select(i => RelayEncoding.Encode(Enumerable.Repeat((byte)i, 32).ToArray())).ToArray();
        var refused = RelaySessionIds.Create();
        var good = RelaySessionIds.Create();
        var unknown = RelaySessionIds.Create();
        var overflow = RelaySessionIds.Create();
        var candidate = new RelayCandidate(RelayCandidateKinds.ServerReflexive, "203.0.113.7", 41000);
        var closedByServer = new List<string>();
        var relayUri = await StartHostileRelayAsync(async socket =>
        {
            // A session for a key the server never allowed, then an offer for it and for a session that never existed.
            await SendAsync(socket, RelayMessageWriter.Write(new SessionOpen(refused, _strangerKey)));
            closedByServer.Add(RelayMessageReader.TryReadSessionClose(await ReceiveAsync(socket), out var close, out _) ? close!.Session : "?");
            await SendAsync(socket, RelayMessageWriter.Write(new SignalOffer(refused, [candidate])));
            await SendAsync(socket, RelayMessageWriter.Write(new SignalOffer(unknown, [candidate])));
            await SendAsync(socket, RelayMessageWriter.Write(new SignalCandidates(unknown, [candidate])));
            await SendAsync(socket, RelayMessageWriter.Write(new PunchStart(unknown, 500)));

            // One good session: one offer reaches, the second does not; four candidate messages reach, the fifth does not;
            // the start signal comes before the answer and does not.
            await SendAsync(socket, RelayMessageWriter.Write(new SessionOpen(good, keys[0])));
            await SendAsync(socket, RelayMessageWriter.Write(new SignalOffer(good, [candidate])));
            await SendAsync(socket, RelayMessageWriter.Write(new SignalOffer(good, [candidate])));
            for (var i = 0; i < RelayProtocol.MaxCandidateMessagesPerSide + 1; i++)
            {
                await SendAsync(socket, RelayMessageWriter.Write(new SignalCandidates(good, [candidate])));
            }

            await SendAsync(socket, RelayMessageWriter.Write(new PunchStart(good, 500)));

            // Fill the server's slots (the good session holds one of keys[0]'s four), then the 33rd.
            for (var i = 0; i < RelayProtocol.MaxSessionsPerServer - 1; i++)
            {
                var key = keys[(i + 1) / RelayProtocol.MaxSessionsPerClient];
                await SendAsync(socket, RelayMessageWriter.Write(new SessionOpen(RelaySessionIds.Create(), key)));
            }

            await SendAsync(socket, RelayMessageWriter.Write(new SessionOpen(overflow, keys[8])));
            closedByServer.Add(RelayMessageReader.TryReadSessionClose(await ReceiveAsync(socket), out close, out _) ? close!.Session : "?");
            await SendAsync(socket, RelayMessageWriter.Write(new SignalOffer(overflow, [candidate])));

            // The end of the script: the relay closes the good session, which the handler does hear.
            await SendAsync(socket, RelayMessageWriter.Write(new SessionClose(good, SessionCloseReasons.Closed)));
            await ReceiveAsync(socket);
        }, allowedKeys: keys);
        var sessions = new Sessions();
        await using var connection = new RelayServerConnection(new RelayServerSettings(relayUri, RelayId, Guid.CreateVersion7()), _serverKey, sessions);
        await connection.SetAllowedClientsAsync(keys, Ct);
        using var stop = new CancellationTokenSource();
        var run = connection.RunAsync(stop.Token);

        // Act
        var closedGood = await sessions.Closed.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await stop.CancelAsync();
        await run;

        // Assert
        closedGood.Should().Be(good);
        closedByServer.Should().Equal(refused, overflow);
        sessions.OpenCount.Should().Be(RelayProtocol.MaxSessionsPerServer, "the refused and the 33rd session never reach the handler");
        sessions.OfferedSessions.Should().Equal(good);
        sessions.CandidateCount.Should().Be(RelayProtocol.MaxCandidateMessagesPerSide);
        sessions.PunchCount.Should().Be(0);
    }

    /// <summary>
    /// Verifies that the client helper ignores nothing it should not: a <c>session.close</c> for another session does not
    /// end this one, and a relay's error text and unknown code never reach the caller (audit A7, L4).
    /// </summary>
    /// <param name="code">The code the relay sends.</param>
    /// <param name="expected">The code the caller sees.</param>
    [Theory]
    [InlineData(RelayErrorCodes.LimitExceeded, RelayErrorCodes.LimitExceeded)]
    [InlineData("<script>alert(1)</script>", RelayErrorCodes.UnexpectedMessage)]
    public async Task Client_RelaysErrorText_NeverReachesCaller(string code, string expected)
    {
        // Arrange
        using var clientKey = Key.Create(SignatureAlgorithm.Ed25519);
        var relayUri = await StartHostileRelayAsync(async socket =>
        {
            await SendAsync(socket, RelayMessageWriter.Write(new RelayErrorMessage(code, "visit evil.example.org to fix this")));
            await ReceiveAsync(socket);
        }, serverHandshake: false);

        // Act
        var outcome = await RelayClientConnection.ConnectAsync(relayUri, RelayId, clientKey, Guid.CreateVersion7(), null, Ct);

        // Assert
        outcome.IsSuccess.Should().BeFalse();
        outcome.Error!.Code.Should().Be(expected);
        outcome.Error.Message.Should().NotContain("evil");
    }

    /// <summary>Verifies that a <c>session.close</c> for another session does not end the client's own session.</summary>
    [Fact]
    public async Task Client_CloseForOtherSession_DoesNotEndSession()
    {
        // Arrange
        using var clientKey = Key.Create(SignatureAlgorithm.Ed25519);
        var own = RelaySessionIds.Create();
        var other = RelaySessionIds.Create();
        var relayUri = await StartHostileRelayAsync(async socket =>
        {
            await ReceiveAsync(socket); // the client's offer
            await SendAsync(socket, RelayMessageWriter.Write(new SessionClose(other, SessionCloseReasons.Closed)));
            await ReceiveAsync(socket);
        }, serverHandshake: false, clientSession: own);
        var connected = await RelayClientConnection.ConnectAsync(relayUri, RelayId, clientKey, Guid.CreateVersion7(), null, Ct);
        await using var client = connected.Value!;

        // Act
        var outcome = await client.OfferAsync([new RelayCandidate(RelayCandidateKinds.ServerReflexive, "203.0.113.7", 41000)], Ct);

        // Assert: the foreign close is not "closed" for this session; it is an unexpected message.
        outcome.Error!.Code.Should().Be(RelayErrorCodes.UnexpectedMessage);
    }

    /// <summary>
    /// Verifies that a relay whose welcome did not announce the media relay cannot hand the server a tunnel: the server answers
    /// <c>unexpected_message</c>, closes, and its tunnel handler never sees it (TUNNEL.md section 3.3).
    /// </summary>
    [Fact]
    public async Task TunnelOpen_MediaRelayNotAnnounced_UnexpectedAndNeverHandled()
    {
        // Arrange
        var answer = new TaskCompletionSource<byte[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var relayUri = await StartHostileRelayAsync(async socket =>
        {
            await SendAsync(socket, Protocol.Tunnel.TunnelMessageWriter.Write(new Protocol.Tunnel.TunnelOpen(Protocol.Tunnel.TunnelIds.Create(), _allowedKey, Protocol.Tunnel.TunnelIds.CreateJoinSecret())));
            answer.TrySetResult(await ReceiveAsync(socket));
        });
        var tunnels = new CountingTunnels();
        var settings = new RelayServerSettings(relayUri, RelayId, Guid.CreateVersion7())
        {
            AllowedCapabilities = new HashSet<string>(StringComparer.Ordinal) { RelayCapabilities.ConnectionHelp, RelayCapabilities.MediaRelay },
        };
        await using var connection = new RelayServerConnection(settings, _serverKey, new Sessions(), tunnels: tunnels);
        await connection.SetAllowedClientsAsync([_allowedKey], Ct);
        using var stop = new CancellationTokenSource();
        var run = connection.RunAsync(stop.Token);

        // Act
        var reply = await answer.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await stop.CancelAsync();
        await run;

        // Assert
        RelayMessageReader.TryReadError(reply, out var error, out _).Should().BeTrue();
        error!.Code.Should().Be(RelayErrorCodes.UnexpectedMessage);
        tunnels.Count.Should().Be(0);
    }

    /// <summary>Counts the tunnels that reach the server's handler.</summary>
    private sealed class CountingTunnels : Protocol.Tunnel.IRelayTunnelHandler
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public ValueTask OnTunnelOpenAsync(Protocol.Tunnel.TunnelOpen open, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _count);
            return ValueTask.CompletedTask;
        }
    }

    /// <summary>
    /// A relay that registers the server properly (or, with <paramref name="serverHandshake"/> off, answers a client's connect
    /// request), then runs <paramref name="afterWelcome"/>.
    /// </summary>
    private async Task<Uri> StartHostileRelayAsync(
        Func<WebSocket, Task> afterWelcome,
        string[]? allowedKeys = null,
        bool serverHandshake = true,
        string? clientSession = null)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        _relay = builder.Build();
        _relay.UseWebSockets();
        _relay.Map("/relay", async context =>
        {
            using var socket = await context.WebSockets.AcceptWebSocketAsync(RelayProtocol.SubProtocol);
            if (serverHandshake)
            {
                var challenge = new RelayRegistrationVerifier(RelayId, TimeProvider.System).Begin();
                await SendAsync(socket, RelayMessageWriter.Write(challenge.Hello));
                RelayMessageReader.TryReadRegister(await ReceiveAsync(socket), out var register, out _).Should().BeTrue();
                challenge.TryVerify(register!, out _, out _).Should().BeTrue();
                await SendAsync(socket, RelayMessageWriter.Write(new RelayWelcome([RelayCapabilities.ConnectionHelp])));
                for (var received = 0; received < Math.Ceiling((allowedKeys?.Length ?? 1) / (double)RelayProtocol.MaxClientKeysPerMessage); received++)
                {
                    RelayMessageReader.TryReadClients(await ReceiveAsync(socket), out _, out _).Should().BeTrue();
                }
            }
            else
            {
                var challenge = new RelayRegistrationVerifier(RelayId, TimeProvider.System).Begin();
                await SendAsync(socket, RelayMessageWriter.Write(challenge.Hello));
                await ReceiveAsync(socket);
                if (clientSession is not null)
                {
                    await SendAsync(socket, RelayMessageWriter.Write(new RelayConnected(clientSession)));
                }
            }

            await afterWelcome(socket);
        });
        await _relay.StartAsync(Ct);
        return new Uri(_relay.Urls.First().Replace("http://", "ws://", StringComparison.Ordinal) + "/relay");
    }

    /// <summary>A relay that registers the server properly, then opens a session for a stranger's key and one for the allowed key.</summary>
    private async Task<Uri> StartHostileRelayAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        _relay = builder.Build();
        _relay.UseWebSockets();
        _relay.Map("/relay", async context =>
        {
            using var socket = await context.WebSockets.AcceptWebSocketAsync(RelayProtocol.SubProtocol);
            var challenge = new RelayRegistrationVerifier(RelayId, TimeProvider.System).Begin();
            await SendAsync(socket, RelayMessageWriter.Write(challenge.Hello));
            RelayMessageReader.TryReadRegister(await ReceiveAsync(socket), out var register, out _).Should().BeTrue();
            challenge.TryVerify(register!, out _, out _).Should().BeTrue();
            await SendAsync(socket, RelayMessageWriter.Write(new RelayWelcome([RelayCapabilities.ConnectionHelp])));
            RelayMessageReader.TryReadClients(await ReceiveAsync(socket), out _, out _).Should().BeTrue();

            await SendAsync(socket, RelayMessageWriter.Write(new SessionOpen(_strangerSession, _strangerKey)));
            if (RelayMessageReader.TryReadSessionClose(await ReceiveAsync(socket), out var close, out _))
            {
                _closedByServer.TrySetResult(close!.Session);
            }

            await SendAsync(socket, RelayMessageWriter.Write(new SessionOpen(_allowedSession, _allowedKey)));
            await ReceiveAsync(socket);
        });
        await _relay.StartAsync(Ct);
        return new Uri(_relay.Urls.First().Replace("http://", "ws://", StringComparison.Ordinal) + "/relay");
    }

    private static Task SendAsync(WebSocket socket, byte[] message) =>
        socket.SendAsync(message, WebSocketMessageType.Text, endOfMessage: true, CancellationToken.None);

    private static async Task<byte[]?> ReceiveAsync(WebSocket socket)
    {
        var buffer = new byte[RelayProtocol.MaxMessageBytes];
        var count = 0;
        while (true)
        {
            var result = await socket.ReceiveAsync(buffer.AsMemory(count), CancellationToken.None);
            if (result.MessageType == WebSocketMessageType.Close)
            {
                return null;
            }

            count += result.Count;
            if (result.EndOfMessage)
            {
                return buffer[..count];
            }
        }
    }

    /// <summary>Records the sessions that reach the server's handler.</summary>
    private sealed class Sessions : IRelayServerSessions
    {
        private readonly Lock _gate = new();
        private readonly List<string> _offered = [];
        private int _openCount;
        private int _candidateCount;
        private int _punchCount;

        public TaskCompletionSource<string> Opened { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<string> Closed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int OpenCount => Volatile.Read(ref _openCount);

        public int CandidateCount => Volatile.Read(ref _candidateCount);

        public int PunchCount => Volatile.Read(ref _punchCount);

        public string[] OfferedSessions
        {
            get
            {
                lock (_gate)
                {
                    return [.. _offered];
                }
            }
        }

        public ValueTask OnSessionOpenAsync(SessionOpen open, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _openCount);
            Opened.TrySetResult(open.Session);
            return ValueTask.CompletedTask;
        }

        public ValueTask OnOfferAsync(SignalOffer offer, CancellationToken cancellationToken)
        {
            lock (_gate)
            {
                _offered.Add(offer.Session);
            }

            return ValueTask.CompletedTask;
        }

        public ValueTask OnCandidatesAsync(SignalCandidates candidates, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _candidateCount);
            return ValueTask.CompletedTask;
        }

        public ValueTask OnPunchStartAsync(PunchStart start, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _punchCount);
            return ValueTask.CompletedTask;
        }

        public ValueTask OnSessionClosedAsync(SessionClose close, CancellationToken cancellationToken)
        {
            Closed.TrySetResult(close.Session);
            return ValueTask.CompletedTask;
        }
    }
}
