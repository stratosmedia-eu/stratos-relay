// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using NSec.Cryptography;
using Stratos.Relay.Protocol;
using Stratos.Relay.Protocol.Stun;
using Stratos.Relay.Signaling;
using Stratos.Relay.StunServer;
using Stratos.Relay.Tests.Database;

namespace Stratos.Relay.Tests.Signaling;

/// <summary>
/// Tests the relay node end to end (SMRS-02): servers registered through the server-side helper, clients through the client
/// helper or a raw socket, the STUN responder over real UDP, sessions, limits, and a node restart.
/// </summary>
public sealed class SignalingFlowTests : IAsyncLifetime
{
    private const string RelayId = "relay.test.example.org";
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"relay-flow-{Guid.CreateVersion7():N}");
    private readonly Key _serverKey = Key.Create(SignatureAlgorithm.Ed25519);
    private readonly Key _clientKey = Key.Create(SignatureAlgorithm.Ed25519);
    private readonly Guid _serverId = Guid.CreateVersion7();
    private readonly List<WebApplication> _apps = [];
    private readonly List<(CancellationTokenSource Stop, Task Run, RelayServerConnection Connection)> _servers = [];

    /// <inheritdoc/>
    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        foreach (var (stop, run, connection) in _servers)
        {
            await stop.CancelAsync();
            await run;
            await connection.DisposeAsync();
            stop.Dispose();
        }

        foreach (var app in _apps)
        {
            await app.DisposeAsync();
        }

        _serverKey.Dispose();
        _clientKey.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string ClientPublicKey => RelayEncoding.Encode(_clientKey.PublicKey.Export(KeyBlobFormat.RawPublicKey));

    /// <summary>
    /// The card's acceptance test: two peers on loopback learn their reflexive addresses from the node's STUN responder and
    /// get each other's through the node's signaling, with a start signal for both.
    /// </summary>
    [Fact]
    public async Task TwoPeers_ThroughNode_GetEachOthersReflexiveAddresses()
    {
        // Arrange
        var (app, relayUri) = await StartAsync();
        var stun = new IPEndPoint(IPAddress.Loopback, app.Services.GetRequiredService<StunResponder>().LocalPort);
        using var serverUdp = new UdpStunTransport(new IPEndPoint(IPAddress.Loopback, 0));
        using var clientUdp = new UdpStunTransport(new IPEndPoint(IPAddress.Loopback, 0));
        var serverReflexive = await new StunClient(serverUdp).QueryAsync(stun, Ct);
        var clientReflexive = await new StunClient(clientUdp).QueryAsync(stun, Ct);
        serverReflexive.Should().Be(serverUdp.LocalEndPoint, "on loopback the reflexive address is the socket's own");
        clientReflexive.Should().Be(clientUdp.LocalEndPoint);

        var sessions = new RecordingSessions { AnswerWith = [RelayCandidate.From(RelayCandidateKinds.ServerReflexive, serverReflexive!)] };
        await StartServerAsync(relayUri, sessions);

        // Act
        await using var client = await ConnectClientAsync(relayUri);
        var plan = await client.OfferAsync([RelayCandidate.From(RelayCandidateKinds.ServerReflexive, clientReflexive!)], Ct);

        // Assert
        plan.IsSuccess.Should().BeTrue(plan.Error?.Code);
        plan.Value!.Answer.Candidates.Single().TryGetEndPoint(out var serverSeen).Should().BeTrue();
        serverSeen.Should().Be(serverReflexive);
        plan.Value.Start.DelayMs.Should().Be(SignalingSession.PunchDelayMs);

        var open = await sessions.Opened.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct);
        open.ClientKey.Should().Be(ClientPublicKey);
        var offer = await sessions.Offered.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct);
        offer.Candidates.Single().TryGetEndPoint(out var clientSeen).Should().BeTrue();
        clientSeen.Should().Be(clientReflexive);
        (await sessions.Punched.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).Session.Should().Be(client.Session);
    }

    /// <summary>
    /// The card's restart test: after the node restarts on the same address, the server's helper registers again within
    /// seconds (backoff from 250 ms) and sends its allowed keys again, so a client gets through.
    /// </summary>
    [Fact]
    public async Task NodeRestart_ServerRegistersAgainWithinSeconds()
    {
        // Arrange
        var port = FreeTcpPort();
        var (first, relayUri) = await StartAsync(settings: [$"--urls=http://127.0.0.1:{port}"]);
        var connection = await StartServerAsync(relayUri, new RecordingSessions());

        // Act
        await first.StopAsync(Ct);
        var restartedAt = TimeProvider.System.GetTimestamp();
        await StartAsync(settings: [$"--urls=http://127.0.0.1:{port}"]);
        await WaitUntilAsync(() => connection.Registrations >= 2, TimeSpan.FromSeconds(15));
        var took = TimeProvider.System.GetElapsedTime(restartedAt);

        // Assert
        took.Should().BeLessThan(TimeSpan.FromSeconds(10));
        await using var client = await ConnectClientAsync(relayUri);
        client.Session.Should().NotBeNullOrEmpty();
    }

    /// <summary>
    /// Verifies that a client whose key the server does not allow and a client asking for a server that is not registered
    /// get the same answer, so a stranger cannot tell whether a server uses this relay.
    /// </summary>
    [Fact]
    public async Task Connect_KeyNotAllowedOrServerUnknown_SameNotAvailable()
    {
        // Arrange
        var (_, relayUri) = await StartAsync();
        var connection = await StartServerAsync(relayUri, new RecordingSessions(), allowClient: false);
        connection.IsRegistered.Should().BeTrue();

        // Act
        var notAllowed = await RelayClientConnection.ConnectAsync(relayUri, RelayId, _clientKey, _serverId, null, Ct);
        var unknown = await RelayClientConnection.ConnectAsync(relayUri, RelayId, _clientKey, Guid.CreateVersion7(), null, Ct);

        // Assert
        notAllowed.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
        unknown.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
        notAllowed.Error.Message.Should().Be(unknown.Error.Message);
    }

    /// <summary>Verifies that a session the server never answers ends at its lifetime, and both sides hear "expired".</summary>
    [Fact]
    public async Task Session_LifetimeEnds_BothHearExpired()
    {
        // Arrange
        var (_, relayUri) = await StartAsync(builder => builder.Services.AddSingleton(_ => new SignalingRegistry(TimeProvider.System, 32, TimeSpan.FromMilliseconds(400))));
        var sessions = new RecordingSessions { AutoAnswer = false };
        await StartServerAsync(relayUri, sessions);
        await using var client = await ConnectClientAsync(relayUri);

        // Act
        var plan = await client.OfferAsync([], Ct);

        // Assert
        plan.Error!.Code.Should().Be(SessionCloseReasons.Expired);
        (await sessions.Closed.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).Reason.Should().Be(SessionCloseReasons.Expired);
    }

    /// <summary>Verifies that a client that goes away ends its session, and the server hears "gone".</summary>
    [Fact]
    public async Task Client_Disconnects_ServerHearsGone()
    {
        // Arrange
        var (_, relayUri) = await StartAsync();
        var sessions = new RecordingSessions();
        await StartServerAsync(relayUri, sessions);
        using var socket = await RawClientAsync(relayUri);

        // Act
        socket.Abort();

        // Assert
        (await sessions.Closed.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).Reason.Should().Be(SessionCloseReasons.Gone);
    }

    /// <summary>Verifies that a client that breaks the session's order is refused, and the server hears "gone".</summary>
    /// <param name="first">The first message type the client sends after the connected message.</param>
    /// <param name="second">The second, or <c>null</c>.</param>
    [Theory]
    [InlineData("signal.offer", "signal.offer")]
    [InlineData("signal.candidates", null)]
    [InlineData("signal.answer", null)]
    [InlineData("server.clients", null)]
    public async Task Client_OutOfOrder_UnexpectedMessage(string first, string? second)
    {
        // Arrange
        var (_, relayUri) = await StartAsync();
        var sessions = new RecordingSessions { AutoAnswer = false };
        await StartServerAsync(relayUri, sessions);
        using var socket = await RawClientAsync(relayUri);
        var session = (await sessions.Opened.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).Session;

        // Act
        await SendAsync(socket, Message(first, session));
        if (second is not null)
        {
            await SendAsync(socket, Message(second, session));
        }

        // Assert
        (await ReceiveErrorAsync(socket)).Should().Be(RelayErrorCodes.UnexpectedMessage);
        socket.CloseStatus.Should().Be(WebSocketCloseStatus.ProtocolError);
        (await sessions.Closed.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).Reason.Should().Be(SessionCloseReasons.Gone);
    }

    /// <summary>Verifies that a client naming another session than its own is refused.</summary>
    [Fact]
    public async Task Client_OtherSessionId_UnexpectedMessage()
    {
        // Arrange
        var (_, relayUri) = await StartAsync();
        await StartServerAsync(relayUri, new RecordingSessions());
        using var socket = await RawClientAsync(relayUri);

        // Act
        await SendAsync(socket, RelayMessageWriter.Write(new SignalOffer(RelaySessionIds.Create(), [])));

        // Assert
        (await ReceiveErrorAsync(socket)).Should().Be(RelayErrorCodes.UnexpectedMessage);
    }

    /// <summary>Verifies that a server's sessions are capped: the client past the cap gets "limit_exceeded".</summary>
    [Fact]
    public async Task Sessions_PastServerCap_LimitExceeded()
    {
        // Arrange
        var (_, relayUri) = await StartAsync(settings: ["--Relay:MaxSessionsPerServer=1"]);
        await StartServerAsync(relayUri, new RecordingSessions { AutoAnswer = false });
        await using var held = await ConnectClientAsync(relayUri);

        // Act
        var second = await RelayClientConnection.ConnectAsync(relayUri, RelayId, _clientKey, _serverId, null, Ct);

        // Assert
        second.Error!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
    }

    /// <summary>
    /// Verifies that one client key cannot take every slot of a server (audit A7, L1): past four open sessions the same key
    /// gets "limit_exceeded", while another key on the list still gets through.
    /// </summary>
    [Fact]
    public async Task Sessions_OneClientKeyPastItsCap_LimitExceeded()
    {
        // Arrange
        var (_, relayUri) = await StartAsync();
        using var other = Key.Create(SignatureAlgorithm.Ed25519);
        var otherPublic = RelayEncoding.Encode(other.PublicKey.Export(KeyBlobFormat.RawPublicKey));
        var connection = await StartServerAsync(relayUri, new RecordingSessions { AutoAnswer = false });
        await connection.SetAllowedClientsAsync([ClientPublicKey, otherPublic], Ct);
        var held = new List<RelayClientConnection>();
        for (var i = 0; i < RelayProtocol.MaxSessionsPerClient; i++)
        {
            held.Add(await ConnectClientAsync(relayUri));
        }

        // Act
        var fifth = await RelayClientConnection.ConnectAsync(relayUri, RelayId, _clientKey, _serverId, null, Ct);
        var fromOther = await ConnectOtherAsync(relayUri, other);

        // Assert
        fifth.Error!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
        fromOther.IsSuccess.Should().BeTrue();
        foreach (var client in held.Append(fromOther.Value!))
        {
            await client.DisposeAsync();
        }
    }

    /// <summary>
    /// Verifies that a relay that stops answering without closing the connection (a black hole: power loss, a dropped route)
    /// is noticed by the server's helper within the keep-alive timeout, and that the relay drops a server that went silent the
    /// same way (audit A7, M2).
    /// </summary>
    [Fact]
    public async Task KeepAlive_RelayBlackHole_HelperLeavesRegisteredAndRelayDropsServer()
    {
        // Arrange: helper -> proxy -> relay, with one second pings and a two second timeout on both ends.
        var (_, relayUri) = await StartAsync(settings: ["--Relay:KeepAliveIntervalSeconds=1", "--Relay:KeepAliveTimeoutSeconds=2"]);
        await using var proxy = BlackHoleProxy.Start(relayUri.Port);
        var viaProxy = new Uri($"ws://127.0.0.1:{proxy.Port}{relayUri.AbsolutePath}");
        var settings = new RelayServerSettings(viaProxy, RelayId, _serverId)
        {
            KeepAliveInterval = TimeSpan.FromSeconds(1),
            KeepAliveTimeout = TimeSpan.FromSeconds(2),
            HandshakeTimeout = TimeSpan.FromSeconds(60),
        };
        var connection = await StartServerAsync(relayUri, new RecordingSessions(), settings: settings);
        await using (await ConnectClientAsync(relayUri))
        {
            // The server is reachable before the black hole.
        }

        // Act
        proxy.BlackHole = true;
        var start = TimeProvider.System.GetTimestamp();
        await WaitUntilAsync(() => !connection.IsRegistered, TimeSpan.FromSeconds(15));
        var helperNoticed = TimeProvider.System.GetElapsedTime(start);
        var gone = await WaitForNotAvailableAsync(relayUri, TimeSpan.FromSeconds(15));

        // Assert
        helperNoticed.Should().BeLessThan(TimeSpan.FromSeconds(10), "timeout plus one interval, not a TCP timeout of minutes");
        gone.Should().BeTrue("the relay drops a server that stopped answering its pings");
    }

    /// <summary>Verifies the per-connection message rate: past it the connection is closed with "limit_exceeded".</summary>
    [Fact]
    public async Task Connection_PastMessageRate_LimitExceeded()
    {
        // Arrange
        var (_, relayUri) = await StartAsync(settings: ["--Relay:MessagesPerMinutePerConnection=2"]);
        using var socket = await RawServerAsync(relayUri, _serverKey, _serverId);
        var clients = RelayMessageWriter.Write(new ServerClients(Add: [ClientPublicKey]));

        // Act
        for (var i = 0; i < 3; i++)
        {
            await SendAsync(socket, clients);
        }

        // Assert
        (await ReceiveErrorAsync(socket)).Should().Be(RelayErrorCodes.LimitExceeded);
        socket.CloseStatus.Should().Be(WebSocketCloseStatus.PolicyViolation);
    }

    /// <summary>
    /// Verifies one connection per server: a second registration of the same server replaces the first, which hears
    /// "replaced" and is closed.
    /// </summary>
    [Fact]
    public async Task Register_SameServerAgain_OlderConnectionReplaced()
    {
        // Arrange
        var (_, relayUri) = await StartAsync();
        using var older = await RawServerAsync(relayUri, _serverKey, _serverId);

        // Act
        using var newer = await RawServerAsync(relayUri, _serverKey, _serverId);

        // Assert
        (await ReceiveErrorAsync(older)).Should().Be(RelayErrorCodes.Replaced);
        newer.State.Should().Be(WebSocketState.Open);
    }

    /// <summary>Verifies that a server's answer for a session it does not have (closed, never opened) is dropped, not fatal.</summary>
    [Fact]
    public async Task Server_AnswerForUnknownSession_Dropped()
    {
        // Arrange
        var (_, relayUri) = await StartAsync();
        using var socket = await RawServerAsync(relayUri, _serverKey, _serverId);

        // Act
        await SendAsync(socket, RelayMessageWriter.Write(new SignalAnswer(RelaySessionIds.Create(), [])));
        await SendAsync(socket, RelayMessageWriter.Write(new ServerClients(Add: [ClientPublicKey])));
        await Task.Delay(200, Ct);

        // Assert
        socket.State.Should().Be(WebSocketState.Open);
    }

    private async Task<(WebApplication App, Uri RelayUri)> StartAsync(Action<WebApplicationBuilder>? configure = null, IReadOnlyList<string>? settings = null)
    {
        var app = RelayHosts.Build("sqlite", connectionString: null, _dataDir, RelayId, configure, settings);
        _apps.Add(app);
        await RelayHost.MigrateAsync(app, Ct);
        await app.StartAsync(Ct);
        return (app, new Uri(app.Urls.First().Replace("http://", "ws://", StringComparison.Ordinal) + RelaySignalingEndpoint.Path));
    }

    private async Task<RelayOutcome<RelayClientConnection>> ConnectOtherAsync(Uri relayUri, Key key)
    {
        var start = TimeProvider.System.GetTimestamp();
        while (true)
        {
            var outcome = await RelayClientConnection.ConnectAsync(relayUri, RelayId, key, _serverId, null, Ct);
            if (outcome.IsSuccess || outcome.Error!.Code != RelayErrorCodes.NotAvailable
                || TimeProvider.System.GetElapsedTime(start) > TimeSpan.FromSeconds(10))
            {
                return outcome;
            }

            await Task.Delay(50, Ct);
        }
    }

    /// <summary>Polls until a client asking for the server gets "not_available", or the time is up.</summary>
    private async Task<bool> WaitForNotAvailableAsync(Uri relayUri, TimeSpan timeout)
    {
        var start = TimeProvider.System.GetTimestamp();
        while (TimeProvider.System.GetElapsedTime(start) < timeout)
        {
            var outcome = await RelayClientConnection.ConnectAsync(relayUri, RelayId, _clientKey, _serverId, null, Ct);
            if (!outcome.IsSuccess)
            {
                return outcome.Error!.Code == RelayErrorCodes.NotAvailable;
            }

            await outcome.Value!.DisposeAsync();
            await Task.Delay(250, Ct);
        }

        return false;
    }

    private async Task<RelayServerConnection> StartServerAsync(Uri relayUri, RecordingSessions sessions, bool allowClient = true, RelayServerSettings? settings = null)
    {
        var connection = new RelayServerConnection(settings ?? new RelayServerSettings(relayUri, RelayId, _serverId), _serverKey, sessions);
        sessions.Connection = connection;
        await connection.SetAllowedClientsAsync(allowClient ? [ClientPublicKey] : [], Ct);
        var stop = new CancellationTokenSource();
        _servers.Add((stop, connection.RunAsync(stop.Token), connection));
        await WaitUntilAsync(() => connection.IsRegistered, TimeSpan.FromSeconds(10));
        return connection;
    }

    /// <summary>Connects the client, retrying "not_available" briefly: the relay applies the server's key list asynchronously.</summary>
    private async Task<RelayClientConnection> ConnectClientAsync(Uri relayUri)
    {
        var deadline = TimeProvider.System.GetTimestamp();
        while (true)
        {
            var outcome = await RelayClientConnection.ConnectAsync(relayUri, RelayId, _clientKey, _serverId, null, Ct);
            if (outcome.IsSuccess)
            {
                return outcome.Value;
            }

            outcome.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
            TimeProvider.System.GetElapsedTime(deadline).Should().BeLessThan(TimeSpan.FromSeconds(10), "the server's key list should reach the relay");
            await Task.Delay(50, Ct);
        }
    }

    /// <summary>A client on a bare socket, connected to the server; "not_available" is retried briefly, as above.</summary>
    private async Task<ClientWebSocket> RawClientAsync(Uri relayUri)
    {
        var start = TimeProvider.System.GetTimestamp();
        while (true)
        {
            var socket = new ClientWebSocket();
            socket.Options.AddSubProtocol(RelayProtocol.SubProtocol);
            await socket.ConnectAsync(relayUri, Ct);
            RelayMessageReader.TryReadHello(await ReceiveAsync(socket), out var hello, out _).Should().BeTrue();
            new RelayConnectSigner(_clientKey, RelayId, TimeProvider.System).TryAnswer(hello!, _serverId, out var request, out _, TestContext.Current.CancellationToken).Should().BeTrue();
            await SendAsync(socket, RelayMessageWriter.Write(request!));
            var reply = await ReceiveAsync(socket);
            if (RelayMessageReader.TryReadConnected(reply, out _, out _))
            {
                return socket;
            }

            socket.Dispose();
            RelayMessageReader.TryReadError(reply, out var refusal, out _).Should().BeTrue();
            refusal!.Code.Should().Be(RelayErrorCodes.NotAvailable);
            TimeProvider.System.GetElapsedTime(start).Should().BeLessThan(TimeSpan.FromSeconds(10), "the server's key list should reach the relay");
            await Task.Delay(50, Ct);
        }
    }

    private static async Task<ClientWebSocket> RawServerAsync(Uri relayUri, Key key, Guid serverId)
    {
        var socket = new ClientWebSocket();
        socket.Options.AddSubProtocol(RelayProtocol.SubProtocol);
        await socket.ConnectAsync(relayUri, Ct);
        RelayMessageReader.TryReadHello(await ReceiveAsync(socket), out var hello, out _).Should().BeTrue();
        new RelayRegistrationSigner(key, serverId, RelayId, TimeProvider.System).TryAnswer(hello!, out var answer, out _, TestContext.Current.CancellationToken).Should().BeTrue();
        await SendAsync(socket, RelayMessageWriter.Write(answer!));
        RelayMessageReader.TryReadWelcome(await ReceiveAsync(socket), out _, out var error).Should().BeTrue(error?.Message);
        return socket;
    }

    private static byte[] Message(string type, string session) => type switch
    {
        RelayMessageTypes.SignalOffer => RelayMessageWriter.Write(new SignalOffer(session, [])),
        RelayMessageTypes.SignalCandidates => RelayMessageWriter.Write(new SignalCandidates(session, [new(RelayCandidateKinds.Host, "127.0.0.1", 9)])),
        RelayMessageTypes.SignalAnswer => RelayMessageWriter.Write(new SignalAnswer(session, [])),
        _ => Encoding.UTF8.GetBytes($$"""{"v":1,"type":"{{type}}"}"""),
    };

    private static async Task<string> ReceiveErrorAsync(ClientWebSocket socket)
    {
        while (true)
        {
            var message = await ReceiveAsync(socket);
            message.Should().NotBeNull("the relay sends an error before it closes");
            if (RelayMessageReader.TryReadError(message, out var refusal, out _))
            {
                (await ReceiveAsync(socket)).Should().BeNull("the relay closes the connection after an error");
                return refusal!.Code;
            }
        }
    }

    private static async Task<byte[]?> ReceiveAsync(ClientWebSocket socket)
    {
        var buffer = new byte[RelayProtocol.MaxMessageBytes];
        var count = 0;
        while (true)
        {
            var result = await socket.ReceiveAsync(buffer.AsMemory(count), Ct);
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

    private static Task SendAsync(ClientWebSocket socket, byte[] message) =>
        socket.SendAsync(message, WebSocketMessageType.Text, endOfMessage: true, Ct);

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var start = TimeProvider.System.GetTimestamp();
        while (!condition())
        {
            TimeProvider.System.GetElapsedTime(start).Should().BeLessThan(timeout, "the condition should hold by then");
            await Task.Delay(25, Ct);
        }
    }

    private static int FreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    /// <summary>
    /// A TCP proxy on loopback. With <see cref="BlackHole"/> on it keeps every connection open but reads and discards what
    /// comes in and sends nothing on: the way a vanished host looks from the other end.
    /// </summary>
    private sealed class BlackHoleProxy : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly List<TcpClient> _clients = [];
        private readonly int _upstreamPort;
        private Task _accept = Task.CompletedTask;

        private BlackHoleProxy(int upstreamPort) => _upstreamPort = upstreamPort;

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public volatile bool BlackHole;

        public static BlackHoleProxy Start(int upstreamPort)
        {
            var proxy = new BlackHoleProxy(upstreamPort);
            proxy._listener.Start();
            proxy._accept = proxy.AcceptAsync();
            return proxy;
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            lock (_clients)
            {
                foreach (var client in _clients)
                {
                    client.Dispose();
                }
            }

            await _accept;
            _stop.Dispose();
        }

        private async Task AcceptAsync()
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    var downstream = await _listener.AcceptTcpClientAsync(_stop.Token);
                    var upstream = new TcpClient();
                    await upstream.ConnectAsync(IPAddress.Loopback, _upstreamPort, _stop.Token);
                    lock (_clients)
                    {
                        _clients.Add(downstream);
                        _clients.Add(upstream);
                    }

                    _ = PumpAsync(downstream.GetStream(), upstream.GetStream());
                    _ = PumpAsync(upstream.GetStream(), downstream.GetStream());
                }
            }
            catch (OperationCanceledException)
            {
                // The test ended.
            }
            catch (SocketException)
            {
                // The listener stopped.
            }
        }

        private async Task PumpAsync(NetworkStream from, NetworkStream to)
        {
            var buffer = new byte[4096];
            try
            {
                while (true)
                {
                    var count = await from.ReadAsync(buffer, _stop.Token);
                    if (count == 0)
                    {
                        return;
                    }

                    if (!BlackHole)
                    {
                        await to.WriteAsync(buffer.AsMemory(0, count), _stop.Token);
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException or InvalidOperationException)
            {
                // The connection ended.
            }
        }
    }

    /// <summary>A server's session handler that records what it hears and answers offers when asked to.</summary>
    private sealed class RecordingSessions : IRelayServerSessions
    {
        public RelayServerConnection? Connection { get; set; }

        public bool AutoAnswer { get; init; } = true;

        public IReadOnlyList<RelayCandidate> AnswerWith { get; init; } = [];

        public TaskCompletionSource<SessionOpen> Opened { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<SignalOffer> Offered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<PunchStart> Punched { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<SessionClose> Closed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ValueTask OnSessionOpenAsync(SessionOpen open, CancellationToken cancellationToken)
        {
            Opened.TrySetResult(open);
            return ValueTask.CompletedTask;
        }

        public async ValueTask OnOfferAsync(SignalOffer offer, CancellationToken cancellationToken)
        {
            Offered.TrySetResult(offer);
            if (AutoAnswer)
            {
                await Connection!.SendAsync(new SignalAnswer(offer.Session, AnswerWith), cancellationToken);
            }
        }

        public ValueTask OnCandidatesAsync(SignalCandidates candidates, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnPunchStartAsync(PunchStart start, CancellationToken cancellationToken)
        {
            Punched.TrySetResult(start);
            return ValueTask.CompletedTask;
        }

        public ValueTask OnSessionClosedAsync(SessionClose close, CancellationToken cancellationToken)
        {
            Closed.TrySetResult(close);
            return ValueTask.CompletedTask;
        }
    }
}
