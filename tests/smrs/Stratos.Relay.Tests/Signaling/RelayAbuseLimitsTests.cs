// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.WebSockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Logging;
using NSec.Cryptography;
using Stratos.Relay.Protocol;
using Stratos.Relay.Signaling;
using Stratos.Relay.Tests.Database;

namespace Stratos.Relay.Tests.Signaling;

/// <summary>Tests the abuse limits on the live endpoint (audit A4, M1), each with its own host and small limits.</summary>
public sealed class RelayAbuseLimitsTests : IAsyncLifetime
{
    private const string RelayId = "relay.test.example.org";
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"relay-abuse-{Guid.CreateVersion7():N}");
    private readonly List<WebApplication> _apps = [];

    /// <inheritdoc/>
    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        foreach (var app in _apps)
        {
            await app.DisposeAsync();
        }

        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private Task<Uri> StartAsync(params string[] settings) => StartAsync(null, settings);

    private async Task<Uri> StartAsync(Action<WebApplicationBuilder>? configure, params string[] settings)
    {
        var app = RelayHosts.Build("sqlite", connectionString: null, Path.Combine(_dataDir, _apps.Count.ToString(System.Globalization.CultureInfo.InvariantCulture)), RelayId, configure, settings);
        _apps.Add(app);
        await RelayHost.MigrateAsync(app, Ct);
        await app.StartAsync(Ct);
        return new Uri(app.Urls.First().Replace("http://", "ws://", StringComparison.Ordinal) + RelaySignalingEndpoint.Path);
    }

    private static async Task<ClientWebSocket> ConnectAsync(Uri uri)
    {
        var socket = new ClientWebSocket();
        socket.Options.AddSubProtocol(RelayProtocol.SubProtocol);
        await socket.ConnectAsync(uri, Ct);
        return socket;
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

    /// <summary>Registers a fresh server ID with a fresh key; returns the reply to the registration.</summary>
    private static async Task<byte[]?> RegisterNewServerAsync(Uri uri)
    {
        using var key = Key.Create(SignatureAlgorithm.Ed25519);
        var signer = new RelayRegistrationSigner(key, Guid.CreateVersion7(), RelayId, TimeProvider.System);
        using var socket = await ConnectAsync(uri);
        RelayMessageReader.TryReadHello(await ReceiveAsync(socket), out var hello, out var error).Should().BeTrue(error?.Message);
        signer.TryAnswer(hello!, out var answer, out error).Should().BeTrue(error?.Message);
        await socket.SendAsync(RelayMessageWriter.Write(answer!), WebSocketMessageType.Text, endOfMessage: true, Ct);
        return await ReceiveAsync(socket);
    }

    /// <summary>
    /// Verifies that upgrades past the per-address rate are answered 429 before any WebSocket exists, and that the answer
    /// names nothing.
    /// </summary>
    [Fact]
    public async Task Connect_PastUpgradeRate_Answers429()
    {
        // Arrange
        var uri = await StartAsync("--Relay:UpgradesPerMinutePerAddress=3");
        var open = new List<ClientWebSocket>();

        try
        {
            // Act
            for (var i = 0; i < 3; i++)
            {
                open.Add(await ConnectAsync(uri));
            }

            using var refused = new ClientWebSocket();
                refused.Options.AddSubProtocol(RelayProtocol.SubProtocol);
        refused.Options.CollectHttpResponseDetails = true;
            var act = () => refused.ConnectAsync(uri, Ct);

            // Assert
            await act.Should().ThrowAsync<WebSocketException>();
            refused.HttpStatusCode.Should().Be(HttpStatusCode.TooManyRequests);
        }
        finally
        {
            open.ForEach(socket => socket.Dispose());
        }
    }

    /// <summary>
    /// Verifies that the cap on open connections answers 503, and that a closed connection frees its slot.
    /// </summary>
    [Fact]
    public async Task Connect_PastConnectionCap_Answers503UntilASlotIsFree()
    {
        // Arrange
        var uri = await StartAsync("--Relay:MaxConnections=2", "--Relay:UpgradesPerMinutePerAddress=1000");
        using var first = await ConnectAsync(uri);
        using var second = await ConnectAsync(uri);

        // Act
        using var refused = new ClientWebSocket();
        refused.Options.AddSubProtocol(RelayProtocol.SubProtocol);
        refused.Options.CollectHttpResponseDetails = true;
        var act = () => refused.ConnectAsync(uri, Ct);
        await act.Should().ThrowAsync<WebSocketException>();
        var refusedStatus = refused.HttpStatusCode;
        await first.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, statusDescription: null, Ct);
        await ReceiveAsync(first);
        first.Abort();

        ClientWebSocket? again = null;
        for (var attempt = 0; attempt < 50 && again is null; attempt++)
        {
            try
            {
                again = await ConnectAsync(uri);
            }
            catch (WebSocketException)
            {
                await Task.Delay(100, Ct);
            }
        }

        // Assert
        refusedStatus.Should().Be(HttpStatusCode.ServiceUnavailable);
        again.Should().NotBeNull("a closed connection gives its slot back");
        again?.Dispose();
    }

    /// <summary>
    /// Verifies that one address can pin only so many new server IDs per hour: the next is refused with
    /// <c>limit_exceeded</c> (policy violation) and nothing is written for it.
    /// </summary>
    [Fact]
    public async Task Register_PastNewPinLimit_RefusedWithLimitExceeded()
    {
        // Arrange
        var uri = await StartAsync("--Relay:NewPinsPerAddressPerHour=2");

        // Act
        var first = await RegisterNewServerAsync(uri);
        var second = await RegisterNewServerAsync(uri);
        var third = await RegisterNewServerAsync(uri);

        // Assert
        RelayMessageReader.TryReadWelcome(first, out _, out _).Should().BeTrue();
        RelayMessageReader.TryReadWelcome(second, out _, out _).Should().BeTrue();
        RelayMessageReader.TryReadError(third, out var refusal, out _).Should().BeTrue();
        refusal!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
    }

    /// <summary>
    /// Verifies that a server that is already pinned can register again after the new-pin limit is used up: only new IDs count.
    /// </summary>
    [Fact]
    public async Task Register_PinnedServerAfterLimitUsedUp_StillWelcomed()
    {
        // Arrange
        var uri = await StartAsync("--Relay:NewPinsPerAddressPerHour=1");
        using var key = Key.Create(SignatureAlgorithm.Ed25519);
        var signer = new RelayRegistrationSigner(key, Guid.CreateVersion7(), RelayId, TimeProvider.System);

        async Task<byte[]?> RegisterAsync()
        {
            using var socket = await ConnectAsync(uri);
            RelayMessageReader.TryReadHello(await ReceiveAsync(socket), out var hello, out _).Should().BeTrue();
            signer.TryAnswer(hello!, out var answer, out _, TestContext.Current.CancellationToken).Should().BeTrue();
            await socket.SendAsync(RelayMessageWriter.Write(answer!), WebSocketMessageType.Text, endOfMessage: true, Ct);
            return await ReceiveAsync(socket);
        }

        // Act
        var first = await RegisterAsync();
        var again = await RegisterAsync();
        var other = await RegisterNewServerAsync(uri);

        // Assert
        RelayMessageReader.TryReadWelcome(first, out _, out _).Should().BeTrue();
        RelayMessageReader.TryReadWelcome(again, out _, out _).Should().BeTrue("the ID is pinned, so it needs no new permit");
        RelayMessageReader.TryReadError(other, out var refusal, out _).Should().BeTrue();
        refusal!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
    }

    private const string Secret = "the owner's private relay secret";

    /// <summary>
    /// The card's acceptance test for private relays: with a shared secret set, a server and a client without it are refused
    /// with <c>access_refused</c>, the same peers with it get through, and no log line at any level holds the secret.
    /// </summary>
    [Fact]
    public async Task PrivateRelay_PeersWithoutSecret_RefusedAndSecretNeverLogged()
    {
        // Arrange
        var logs = new CapturingLoggerProvider();
        var uri = await StartAsync(
            builder =>
            {
                builder.Logging.SetMinimumLevel(LogLevel.Trace);
                builder.Logging.AddProvider(logs);
            },
            $"--Relay:AccessSecret={Secret}");
        var secret = new RelayAccessSecret(Secret);
        using var serverKey = Key.Create(SignatureAlgorithm.Ed25519);
        using var clientKey = Key.Create(SignatureAlgorithm.Ed25519);
        var serverId = Guid.CreateVersion7();
        var settings = new RelayServerSettings(uri, RelayId, serverId) { InitialBackoff = TimeSpan.FromMilliseconds(50), MaxBackoff = TimeSpan.FromMilliseconds(200) };

        // Act: a server without the secret.
        await using var outsider = new RelayServerConnection(settings, serverKey, new NoSessions());
        using var stopOutsider = new CancellationTokenSource();
        var outsiderRun = outsider.RunAsync(stopOutsider.Token);
        await WaitUntilAsync(() => outsider.LastErrorCode is not null);
        await stopOutsider.CancelAsync();
        await outsiderRun;

        // Act: the same server with the secret, and clients without and with it.
        await using var owner = new RelayServerConnection(settings with { AccessSecret = secret }, serverKey, new NoSessions());
        await owner.SetAllowedClientsAsync([RelayEncoding.Encode(clientKey.PublicKey.Export(KeyBlobFormat.RawPublicKey))], Ct);
        using var stopOwner = new CancellationTokenSource();
        var ownerRun = owner.RunAsync(stopOwner.Token);
        await WaitUntilAsync(() => owner.IsRegistered);
        var clientWithout = await RelayClientConnection.ConnectAsync(uri, RelayId, clientKey, serverId, null, Ct);
        var clientWith = await ConnectAllowedAsync(uri, clientKey, serverId, secret);

        // Assert
        outsider.LastErrorCode.Should().Be(RelayErrorCodes.AccessRefused);
        outsider.IsRegistered.Should().BeFalse();
        clientWithout.Error!.Code.Should().Be(RelayErrorCodes.AccessRefused);
        clientWith.IsSuccess.Should().BeTrue(clientWith.Error?.Code);
        await clientWith.Value!.DisposeAsync();
        await stopOwner.CancelAsync();
        await ownerRun;
        logs.Lines.Should().NotBeEmpty("the capture should see the relay's log lines");
        logs.Lines.Should().AllSatisfy(line => line.Should().NotContain(Secret));
        logs.Lines.Should().Contain(line => line.Contains(RelayErrorCodes.AccessRefused, StringComparison.Ordinal), "the refusal's code is logged, the secret is not");
    }

    /// <summary>
    /// Verifies the per-server-ID registration rate (SMRS-04): attempts with another key (<c>key_mismatch</c>) do not use the
    /// server's allowance, the key holder's registrations do, and past it they get <c>limit_exceeded</c>.
    /// </summary>
    [Fact]
    public async Task Register_SameServerPastRate_LimitExceededAndMismatchNotCounted()
    {
        // Arrange
        var uri = await StartAsync("--Relay:RegistrationsPerMinutePerServer=2", "--Relay:UpgradesPerMinutePerAddress=1000");
        using var key = Key.Create(SignatureAlgorithm.Ed25519);
        using var squatter = Key.Create(SignatureAlgorithm.Ed25519);
        var serverId = Guid.CreateVersion7();
        var replies = new List<byte[]?>();

        // Act
        replies.Add(await RegisterAsync(uri, key, serverId));
        for (var i = 0; i < 3; i++)
        {
            replies.Add(await RegisterAsync(uri, squatter, serverId));
        }

        replies.Add(await RegisterAsync(uri, key, serverId));
        replies.Add(await RegisterAsync(uri, key, serverId));

        // Assert
        Codes(replies).Should().Equal("welcome", RelayErrorCodes.KeyMismatch, RelayErrorCodes.KeyMismatch, RelayErrorCodes.KeyMismatch, "welcome", RelayErrorCodes.LimitExceeded);
    }

    /// <summary>
    /// Verifies the per-server-ID session rate (SMRS-04): clients whose key the server does not allow get <c>not_available</c>
    /// and do not use the server's allowance; allowed clients do, and past it get <c>limit_exceeded</c>.
    /// </summary>
    [Fact]
    public async Task Connect_PastSessionRate_LimitExceededAndStrangersNotCounted()
    {
        // Arrange
        var uri = await StartAsync("--Relay:SessionsPerMinutePerServer=2", "--Relay:UpgradesPerMinutePerAddress=1000");
        using var serverKey = Key.Create(SignatureAlgorithm.Ed25519);
        using var clientKey = Key.Create(SignatureAlgorithm.Ed25519);
        using var stranger = Key.Create(SignatureAlgorithm.Ed25519);
        var serverId = Guid.CreateVersion7();
        await using var server = new RelayServerConnection(new RelayServerSettings(uri, RelayId, serverId), serverKey, new NoSessions());
        await server.SetAllowedClientsAsync([RelayEncoding.Encode(clientKey.PublicKey.Export(KeyBlobFormat.RawPublicKey))], Ct);
        using var stop = new CancellationTokenSource();
        var run = server.RunAsync(stop.Token);
        await WaitUntilAsync(() => server.IsRegistered);
        var first = await ConnectAllowedAsync(uri, clientKey, serverId, accessSecret: null);
        var codes = new List<string>();

        // Act
        for (var i = 0; i < 3; i++)
        {
            var outcome = await RelayClientConnection.ConnectAsync(uri, RelayId, stranger, serverId, null, Ct);
            codes.Add(outcome.Error!.Code);
        }

        var second = await RelayClientConnection.ConnectAsync(uri, RelayId, clientKey, serverId, null, Ct);
        var third = await RelayClientConnection.ConnectAsync(uri, RelayId, clientKey, serverId, null, Ct);

        // Assert
        first.IsSuccess.Should().BeTrue(first.Error?.Code);
        codes.Should().AllBe(RelayErrorCodes.NotAvailable);
        second.IsSuccess.Should().BeTrue(second.Error?.Code);
        third.Error!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
        await first.Value!.DisposeAsync();
        await second.Value!.DisposeAsync();
        await stop.CancelAsync();
        await run;
    }

    /// <summary>
    /// Verifies the relay-wide budget of allowed client keys (SMRS-04): a server whose list would pass it is refused with
    /// <c>limit_exceeded</c>, and the keys of a server that left come back for the next one.
    /// </summary>
    [Fact]
    public async Task Clients_PastRelayKeyBudget_LimitExceededAndKeysReturnOnLeave()
    {
        // Arrange
        var uri = await StartAsync("--Relay:MaxClientKeysTotal=3", "--Relay:ClientKeysPerServerFloor=1", "--Relay:UpgradesPerMinutePerAddress=1000", "--Relay:RegistrationsPerMinutePerServer=1000");
        using var firstKey = Key.Create(SignatureAlgorithm.Ed25519);
        using var secondKey = Key.Create(SignatureAlgorithm.Ed25519);
        using var thirdKey = Key.Create(SignatureAlgorithm.Ed25519);
        var thirdId = Guid.CreateVersion7();
        string[] three = [Text(1), Text(2), Text(3)];

        // Act
        using var first = await OpenRegisteredAsync(uri, firstKey, Guid.CreateVersion7());
        await SendAsync(first, new ServerClients(three));
        using var second = await OpenRegisteredAsync(uri, secondKey, Guid.CreateVersion7());
        await SendAsync(second, new ServerClients([Text(4), Text(5), Text(6)]));
        var refusal = await ReceiveAsync(second);
        await first.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, statusDescription: null, Ct);
        await ReceiveAsync(first);

        // The first server's keys come back once the relay has seen it leave; until then the third is refused and tries again.
        var acceptedAfterLeave = false;
        for (var attempt = 0; attempt < 50 && !acceptedAfterLeave; attempt++)
        {
            using var third = await OpenRegisteredAsync(uri, thirdKey, thirdId);
            await SendAsync(third, new ServerClients(three));
            await third.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, statusDescription: null, Ct);
            acceptedAfterLeave = await ReceiveAsync(third) is null;
            if (!acceptedAfterLeave)
            {
                await Task.Delay(100, Ct);
            }
        }

        // Assert
        RelayMessageReader.TryReadError(refusal, out var error, out _).Should().BeTrue();
        error!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
        acceptedAfterLeave.Should().BeTrue("the keys of a server that left come back to the budget");
    }

    /// <summary>
    /// Verifies the per-server floor (audit A10 M1): with the shared budget used up by another server, a new server can still
    /// allow as many keys as the floor, and only the keys above it are refused.
    /// </summary>
    [Fact]
    public async Task Clients_BudgetFull_NewServerStillGetsItsFloor()
    {
        // Arrange
        var uri = await StartAsync("--Relay:MaxClientKeysTotal=1", "--Relay:ClientKeysPerServerFloor=2", "--Relay:UpgradesPerMinutePerAddress=1000", "--Relay:RegistrationsPerMinutePerServer=1000");
        using var bigKey = Key.Create(SignatureAlgorithm.Ed25519);
        using var smallKey = Key.Create(SignatureAlgorithm.Ed25519);
        using var overKey = Key.Create(SignatureAlgorithm.Ed25519);

        // Act: the first server uses the whole shared budget (3 keys, 1 above the floor of 2).
        using var big = await OpenRegisteredAsync(uri, bigKey, Guid.CreateVersion7());
        await SendAsync(big, new ServerClients([Text(1), Text(2), Text(3)]));
        using var small = await OpenRegisteredAsync(uri, smallKey, Guid.CreateVersion7());
        await SendAsync(small, new ServerClients([Text(4), Text(5)]));
        await small.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, statusDescription: null, Ct);
        var floorReply = await ReceiveAsync(small);
        using var over = await OpenRegisteredAsync(uri, overKey, Guid.CreateVersion7());
        await SendAsync(over, new ServerClients([Text(7), Text(8), Text(9)]));
        var overReply = await ReceiveAsync(over);

        // Assert
        floorReply.Should().BeNull("two keys fit the floor even though the shared budget is used up");
        RelayMessageReader.TryReadError(overReply, out var error, out _).Should().BeTrue();
        error!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
    }

    private static string Text(int seed) => RelayEncoding.Encode(Enumerable.Repeat((byte)seed, RelayRegistrationTranscript.PublicKeyBytes).ToArray());

    private static IEnumerable<string> Codes(IEnumerable<byte[]?> replies) => replies.Select(reply =>
        RelayMessageReader.TryReadWelcome(reply, out _, out _) ? "welcome"
        : RelayMessageReader.TryReadError(reply, out var refusal, out _) ? refusal!.Code
        : "none");

    private static Task SendAsync(ClientWebSocket socket, ServerClients message) =>
        socket.SendAsync(RelayMessageWriter.Write(message), WebSocketMessageType.Text, endOfMessage: true, Ct);

    /// <summary>Registers with a key and server ID on a fresh connection; returns the reply. The connection is closed after it.</summary>
    private static async Task<byte[]?> RegisterAsync(Uri uri, Key key, Guid serverId)
    {
        using var socket = await ConnectAsync(uri);
        return await AnswerHelloAsync(socket, key, serverId);
    }

    /// <summary>Registers on a fresh connection and returns it open, after the welcome.</summary>
    private static async Task<ClientWebSocket> OpenRegisteredAsync(Uri uri, Key key, Guid serverId)
    {
        var socket = await ConnectAsync(uri);
        RelayMessageReader.TryReadWelcome(await AnswerHelloAsync(socket, key, serverId), out _, out var error).Should().BeTrue(error?.Message);
        return socket;
    }

    private static async Task<byte[]?> AnswerHelloAsync(ClientWebSocket socket, Key key, Guid serverId)
    {
        RelayMessageReader.TryReadHello(await ReceiveAsync(socket), out var hello, out var error).Should().BeTrue(error?.Message);
        new RelayRegistrationSigner(key, serverId, RelayId, TimeProvider.System).TryAnswer(hello!, out var answer, out error).Should().BeTrue(error?.Message);
        await socket.SendAsync(RelayMessageWriter.Write(answer!), WebSocketMessageType.Text, endOfMessage: true, Ct);
        return await ReceiveAsync(socket);
    }

    /// <summary>Connects an allowed client, retrying "not_available" briefly: the relay applies the server's key list asynchronously.</summary>
    private static async Task<RelayOutcome<RelayClientConnection>> ConnectAllowedAsync(Uri uri, Key clientKey, Guid serverId, RelayAccessSecret? accessSecret)
    {
        for (var attempt = 0; ; attempt++)
        {
            var outcome = await RelayClientConnection.ConnectAsync(uri, RelayId, clientKey, serverId, null, accessSecret, Ct);
            if (outcome.IsSuccess || outcome.Error!.Code != RelayErrorCodes.NotAvailable || attempt == 100)
            {
                return outcome;
            }

            await Task.Delay(50, Ct);
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var start = TimeProvider.System.GetTimestamp();
        while (!condition())
        {
            TimeProvider.System.GetElapsedTime(start).Should().BeLessThan(TimeSpan.FromSeconds(10), "the condition should hold by then");
            await Task.Delay(25, Ct);
        }
    }

    /// <summary>A server's session handler that does nothing: these tests only open sessions.</summary>
    private sealed class NoSessions : IRelayServerSessions
    {
        public ValueTask OnSessionOpenAsync(SessionOpen open, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnOfferAsync(SignalOffer offer, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnCandidatesAsync(SignalCandidates candidates, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnPunchStartAsync(PunchStart start, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnSessionClosedAsync(SessionClose close, CancellationToken cancellationToken) => ValueTask.CompletedTask;
    }

    /// <summary>Keeps every formatted log line, with its exception, at every level.</summary>
    private sealed class CapturingLoggerProvider : ILoggerProvider
    {
        private readonly System.Collections.Concurrent.ConcurrentQueue<string> _lines = new();

        public IReadOnlyList<string> Lines => [.. _lines];

        public ILogger CreateLogger(string categoryName) => new Logger(this, categoryName);

        public void Dispose()
        {
        }

        private sealed class Logger(CapturingLoggerProvider owner, string category) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                owner._lines.Enqueue($"{category} {logLevel} {formatter(state, exception)} {exception}");
        }
    }
}
