// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using NSec.Cryptography;
using Stratos.Relay.Protocol;
using Stratos.Relay.Protocol.Tunnel;
using Stratos.Relay.Signaling;
using Stratos.Relay.Tests.Database;
using Stratos.Relay.Tunnel;

namespace Stratos.Relay.Tests.Tunnel;

/// <summary>
/// Tests the media relay tunnel end to end (TUNNEL.md, job P2): a device through <see cref="RelayTunnelClient"/>, a server
/// through <see cref="RelayServerConnection"/> and <see cref="RelayTunnelJoiner"/>, the relay in process with its limits.
/// </summary>
public sealed class TunnelFlowTests : IAsyncLifetime
{
    private const string RelayId = "relay.test.example.org";
    private static readonly string[] On = ["--Relay:MediaRelay:Enabled=true", "--Relay:MediaRelay:Servers=*", "--Relay:PowBaseBits=0", "--Relay:PowMaxBits=0"];
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"relay-tunnel-{Guid.CreateVersion7():N}");
    private readonly Key _serverKey = Key.Create(SignatureAlgorithm.Ed25519);
    private readonly Key _deviceKey = Key.Create(SignatureAlgorithm.Ed25519);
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
        _deviceKey.Dispose();
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string DeviceKey => RelayEncoding.Encode(_deviceKey.PublicKey.Export(KeyBlobFormat.RawPublicKey));

    /// <summary>The job's acceptance test: a few MB pass both ways at once through the relay, byte for byte.</summary>
    [Fact]
    public async Task Tunnel_FewMegabytesBothWays_ArriveUnchanged()
    {
        // Arrange
        var relay = await StartAsync(On);
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        var up = RandomNumberGenerator.GetBytes(3 * 1024 * 1024);
        var down = RandomNumberGenerator.GetBytes(3 * 1024 * 1024);

        // Act
        await using var device = await OpenAsync(relay);
        await using var server = await handler.Tunnels.Reader.ReadAsync(Ct);
        var sends = Task.WhenAll(device.Stream.WriteAsync(up, Ct).AsTask(), server.Stream.WriteAsync(down, Ct).AsTask());
        var receivedUp = ReadExactlyAsync(server.Stream, up.Length);
        var receivedDown = ReadExactlyAsync(device.Stream, down.Length);
        await sends;

        // Assert
        (await receivedUp).Should().Equal(up);
        (await receivedDown).Should().Equal(down);
        server.TunnelId.Should().Be(device.TunnelId);
    }

    /// <summary>
    /// Verifies back-pressure: while the server does not read, the device's writes stall after a bounded amount (socket
    /// buffers, no queue in the relay); when the server reads, everything arrives.
    /// </summary>
    [Fact]
    public async Task Tunnel_ServerDoesNotRead_DeviceWritesStall()
    {
        // Arrange
        var relay = await StartAsync(On);
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        await using var device = await OpenAsync(relay);
        await using var server = await handler.Tunnels.Reader.ReadAsync(Ct);
        var chunk = new byte[64 * 1024];
        const long Target = 256L * 1024 * 1024;
        long written = 0;

        // Act
        var writer = Task.Run(
            async () =>
            {
                while (Interlocked.Read(ref written) < Target)
                {
                    await device.Stream.WriteAsync(chunk, Ct);
                    Interlocked.Add(ref written, chunk.Length);
                }
            },
            Ct);
        await Task.Delay(TimeSpan.FromSeconds(2), Ct);
        var stalledAt = Interlocked.Read(ref written);
        await Task.Delay(TimeSpan.FromMilliseconds(500), Ct);
        var stillAt = Interlocked.Read(ref written);

        // Assert
        writer.IsCompleted.Should().BeFalse("nothing reads the other end");
        stalledAt.Should().BeLessThan(64L * 1024 * 1024, "only the socket buffers on the way may fill up");
        stillAt.Should().Be(stalledAt, "the writer is blocked");
        var drained = await DrainAsync(server.Stream, Target);
        await writer;
        drained.Should().Be(Target);
    }

    /// <summary>Verifies the operator's switch: off, the relay has no tunnel endpoint (plain 404) and announces no media relay.</summary>
    [Fact]
    public async Task Relay_MediaRelayOff_NoEndpointAndNotAnnounced()
    {
        // Arrange
        var relay = await StartAsync([]);
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        using var http = new HttpClient();

        // Act
        var plain = await http.GetAsync(new Uri(relay.Http, TunnelProtocol.Path), Ct);
        var upgrade = async () =>
        {
            using var socket = new ClientWebSocket();
            socket.Options.AddSubProtocol(RelayProtocol.SubProtocol);
            await socket.ConnectAsync(relay.Data, Ct);
        };

        // Assert
        plain.StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await plain.Content.ReadAsStringAsync(Ct)).Should().Be("Not Found");
        await upgrade.Should().ThrowAsync<WebSocketException>();
        handler.Connection!.Capabilities.Should().NotContain(RelayCapabilities.MediaRelay);
    }

    /// <summary>Verifies that a server the operator did not list is not offered the media relay, and its device hears "not available".</summary>
    [Fact]
    public async Task Tunnel_ServerNotListed_NotAnnouncedAndNotAvailable()
    {
        // Arrange
        var relay = await StartAsync(["--Relay:MediaRelay:Enabled=true", $"--Relay:MediaRelay:Servers={Guid.CreateVersion7()}"]);
        var handler = await StartServerAsync(relay, TunnelMode.Join);

        // Act
        var outcome = await TryOpenAsync(relay);

        // Assert
        handler.Connection!.Capabilities.Should().NotContain(RelayCapabilities.MediaRelay);
        outcome.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
    }

    /// <summary>Verifies that a server whose owner did not allow the media relay refuses the tunnel itself, before the handler sees it.</summary>
    [Fact]
    public async Task Tunnel_OwnerDidNotAllowMediaRelay_RefusedByServerConnection()
    {
        // Arrange
        var relay = await StartAsync(On);
        var handler = await StartServerAsync(relay, TunnelMode.Join, allowMediaRelay: false);

        // Act
        var outcome = await TryOpenAsync(relay);

        // Assert
        outcome.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
        handler.Opened.Should().Be(0);
    }

    /// <summary>Verifies that a server's <c>tunnel.refuse</c> reaches the device as "not available".</summary>
    [Fact]
    public async Task Tunnel_ServerRefuses_DeviceGetsNotAvailable()
    {
        // Arrange
        var relay = await StartAsync(On);
        var handler = await StartServerAsync(relay, TunnelMode.Refuse);

        // Act
        var outcome = await TryOpenAsync(relay);

        // Assert
        outcome.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
        handler.Opened.Should().Be(1);
    }

    /// <summary>Verifies the join timeout: a server that never joins leaves the device with "not available" after it.</summary>
    [Fact]
    public async Task Tunnel_ServerNeverJoins_NotAvailableAfterJoinTimeout()
    {
        // Arrange
        var relay = await StartAsync([.. On, "--Relay:MediaRelay:JoinTimeoutSeconds=1"]);
        var handler = await StartServerAsync(relay, TunnelMode.Ignore);
        var start = TimeProvider.System.GetTimestamp();

        // Act
        var outcome = await TryOpenAsync(relay);

        // Assert
        outcome.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
        TimeProvider.System.GetElapsedTime(start).Should().BeGreaterThan(TimeSpan.FromMilliseconds(900));
        handler.Opened.Should().Be(1);
        relay.Broker.Count.Should().Be(0, "the waiting tunnel is forgotten");
    }

    /// <summary>Verifies that a wrong join secret is refused and uses the tunnel up, so the device hears "not available".</summary>
    [Fact]
    public async Task Join_WrongSecret_RefusedAndTunnelGone()
    {
        // Arrange
        var relay = await StartAsync(On);
        var handler = await StartServerAsync(relay, TunnelMode.WrongSecret);

        // Act
        var outcome = await TryOpenAsync(relay);
        var join = await handler.JoinErrors.Reader.ReadAsync(Ct);

        // Assert
        join.Code.Should().Be(RelayErrorCodes.NotAvailable);
        outcome.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
    }

    /// <summary>Verifies that a join secret works once: a second join with it is refused while the tunnel runs.</summary>
    [Fact]
    public async Task Join_SecretUsedTwice_SecondRefused()
    {
        // Arrange
        var relay = await StartAsync(On);
        var handler = await StartServerAsync(relay, TunnelMode.JoinTwice);

        // Act
        await using var device = await OpenAsync(relay);
        await using var server = await handler.Tunnels.Reader.ReadAsync(Ct);
        var second = await handler.JoinErrors.Reader.ReadAsync(Ct);

        // Assert
        second.Code.Should().Be(RelayErrorCodes.NotAvailable);
        await device.Stream.WriteAsync(new byte[] { 1, 2, 3 }, Ct);
        (await ReadExactlyAsync(server.Stream, 3)).Should().Equal(1, 2, 3);
    }

    /// <summary>Verifies the idle timeout: a tunnel without payload ends with <c>idle</c> at both ends.</summary>
    [Fact]
    public async Task Tunnel_NoPayload_EndsIdle()
    {
        // Arrange
        var relay = await StartAsync([.. On, "--Relay:MediaRelay:IdleSeconds=1"]);
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        await using var device = await OpenAsync(relay);
        await using var server = await handler.Tunnels.Reader.ReadAsync(Ct);

        // Act
        var deviceRead = await ReadToEndAsync(device.Stream);
        var serverRead = await ReadToEndAsync(server.Stream);

        // Assert
        deviceRead.Should().Be(0);
        serverRead.Should().Be(0);
        device.CloseReason.Should().Be(TunnelCloseReasons.Idle);
        server.CloseReason.Should().Be(TunnelCloseReasons.Idle);
    }

    /// <summary>Verifies the lifetime: a tunnel ends with <c>expired</c> when it is over, busy or not.</summary>
    [Fact]
    public async Task Tunnel_LifetimeOver_EndsExpired()
    {
        // Arrange
        var options = new MediaRelayOptions { Enabled = true, Servers = [MediaRelayOptions.AllServers], LifetimeOverride = TimeSpan.FromSeconds(1) };
        var relay = await StartAsync(["--Relay:PowBaseBits=0", "--Relay:PowMaxBits=0"], builder => builder.Services.AddSingleton(options));
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        await using var device = await OpenAsync(relay);
        await using var server = await handler.Tunnels.Reader.ReadAsync(Ct);

        // Act
        await ReadToEndAsync(device.Stream);

        // Assert
        device.CloseReason.Should().Be(TunnelCloseReasons.Expired);
    }

    /// <summary>Verifies the per-tunnel byte budget: past it the tunnel ends with <c>quota</c>.</summary>
    [Fact]
    public async Task Tunnel_PastByteBudget_EndsQuota()
    {
        // Arrange
        var relay = await StartAsync([.. On, "--Relay:MediaRelay:MaxBytesPerTunnel=100000"]);
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        await using var device = await OpenAsync(relay);
        await using var server = await handler.Tunnels.Reader.ReadAsync(Ct);

        // Act
        await WriteIgnoringEndAsync(device.Stream, 200_000);
        var received = await DrainAsync(server.Stream, long.MaxValue);

        // Assert
        received.Should().BeLessThanOrEqualTo(100_000);
        server.CloseReason.Should().Be(TunnelCloseReasons.Quota);
    }

    /// <summary>Verifies the relay's day budget: past it the tunnel ends with <c>quota</c> and a new one is refused for the day.</summary>
    [Fact]
    public async Task Tunnel_PastRelayDayBudget_QuotaThenLimitExceeded()
    {
        // Arrange
        var relay = await StartAsync([.. On, "--Relay:MediaRelay:BytesPerDay=100000"]);
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        await using (var device = await OpenAsync(relay))
        await using (var server = await handler.Tunnels.Reader.ReadAsync(Ct))
        {
            // Act
            await WriteIgnoringEndAsync(device.Stream, 200_000);
            await DrainAsync(server.Stream, long.MaxValue);
            server.CloseReason.Should().Be(TunnelCloseReasons.Quota);
        }

        var next = await TryOpenAsync(relay);

        // Assert
        next.Error!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
    }

    /// <summary>Verifies the per-device limit: one more tunnel than allowed is refused with <c>limit_exceeded</c>.</summary>
    [Fact]
    public async Task Tunnel_PastPerClientLimit_LimitExceeded()
    {
        // Arrange
        var relay = await StartAsync([.. On, "--Relay:MediaRelay:MaxTunnelsPerClient=1"]);
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        await using var first = await OpenAsync(relay);
        await using var firstServer = await handler.Tunnels.Reader.ReadAsync(Ct);

        // Act
        var second = await TryOpenAsync(relay);

        // Assert
        second.Error!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
    }

    /// <summary>Verifies that a text frame in the byte phase ends the tunnel: the sender gets <c>malformed</c>, the other end <c>closed</c>.</summary>
    [Fact]
    public async Task BytePhase_TextFrame_MalformedAndOtherEndClosed()
    {
        // Arrange
        var relay = await StartAsync(On);
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        using var raw = await RawDeviceAsync(relay);
        await using var server = await handler.Tunnels.Reader.ReadAsync(Ct);

        // Act
        await raw.SendAsync("{}"u8.ToArray(), WebSocketMessageType.Text, true, Ct);
        var answer = await ReceiveTextAsync(raw);
        await ReadToEndAsync(server.Stream);

        // Assert
        RelayMessageReader.TryReadError(answer, out var error, out _).Should().BeTrue();
        error!.Code.Should().Be(RelayErrorCodes.Malformed);
        server.CloseReason.Should().Be(TunnelCloseReasons.Closed);
    }

    /// <summary>Verifies that a frame past 64 KiB ends the tunnel with <c>too_large</c> and close code 1009.</summary>
    [Fact]
    public async Task BytePhase_OversizedFrame_TooLarge()
    {
        // Arrange
        var relay = await StartAsync(On);
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        using var raw = await RawDeviceAsync(relay);
        await using var server = await handler.Tunnels.Reader.ReadAsync(Ct);

        // Act
        await raw.SendAsync(new byte[TunnelProtocol.MaxFrameBytes + 1], WebSocketMessageType.Binary, true, Ct);
        var answer = await ReceiveTextAsync(raw);
        await ReceiveTextAsync(raw);

        // Assert
        RelayMessageReader.TryReadError(answer, out var error, out _).Should().BeTrue();
        error!.Code.Should().Be(RelayErrorCodes.TooLarge);
        raw.CloseStatus.Should().Be(WebSocketCloseStatus.MessageTooBig);
    }

    /// <summary>Verifies that the device ending the tunnel reaches the server as the end of its stream with <c>closed</c>.</summary>
    [Fact]
    public async Task Tunnel_DeviceCloses_ServerSeesClosed()
    {
        // Arrange
        var relay = await StartAsync(On);
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        var device = await OpenAsync(relay);
        await using var server = await handler.Tunnels.Reader.ReadAsync(Ct);

        // Act
        await device.DisposeAsync();
        var read = await ReadToEndAsync(server.Stream);

        // Assert
        read.Should().Be(0);
        server.CloseReason.Should().Be(TunnelCloseReasons.Closed);
        await WaitUntilAsync(() => relay.Broker.Count == 0, TimeSpan.FromSeconds(10));
    }

    /// <summary>
    /// Verifies a server that writes 10 MB and closes at once (what <c>Connection: close</c> does) loses no byte: the device
    /// reads all of it, then the end of the stream (P7: the response was cut short).
    /// </summary>
    [Fact]
    public async Task Tunnel_ServerWritesThenCloses_DeviceReadsEverything()
    {
        // Arrange
        var relay = await StartAsync(On);
        var handler = await StartServerAsync(relay, TunnelMode.Join);
        var body = RandomNumberGenerator.GetBytes(10 * 1024 * 1024);
        await using var device = await OpenAsync(relay);
        var server = await handler.Tunnels.Reader.ReadAsync(Ct);

        // Act
        var writing = Task.Run(
            async () =>
            {
                await server.Stream.WriteAsync(body, Ct);
                await server.DisposeAsync();
            },
            Ct);
        var received = new MemoryStream();
        await device.Stream.CopyToAsync(received, Ct);
        await writing;

        // Assert
        received.ToArray().Should().Equal(body);
    }

    private sealed record Relay(WebApplication App, Uri Http, Uri Signaling, Uri Data, TunnelBroker Broker);

    private async Task<Relay> StartAsync(IReadOnlyList<string> settings, Action<WebApplicationBuilder>? configure = null)
    {
        var app = RelayHosts.Build("sqlite", connectionString: null, _dataDir, RelayId, configure, settings);
        _apps.Add(app);
        await RelayHost.MigrateAsync(app, Ct);
        await app.StartAsync(Ct);
        var http = new Uri(app.Urls.First());
        var signaling = new Uri(app.Urls.First().Replace("http://", "ws://", StringComparison.Ordinal) + RelaySignalingEndpoint.Path);
        return new(app, http, signaling, TunnelProtocol.DataUri(signaling), app.Services.GetRequiredService<TunnelBroker>());
    }

    private async Task<TunnelHandler> StartServerAsync(Relay relay, TunnelMode mode, bool allowMediaRelay = true)
    {
        var settings = new RelayServerSettings(relay.Signaling, RelayId, _serverId)
        {
            AllowedCapabilities = allowMediaRelay
                ? new HashSet<string>(StringComparer.Ordinal) { RelayCapabilities.ConnectionHelp, RelayCapabilities.MediaRelay }
                : RelayCapabilities.Official,
        };
        var handler = new TunnelHandler(mode);
        var connection = new RelayServerConnection(settings, _serverKey, new NoSessions(), tunnels: handler);
        handler.Connection = connection;
        await connection.SetAllowedClientsAsync([DeviceKey], Ct);
        var stop = new CancellationTokenSource();
        _servers.Add((stop, connection.RunAsync(stop.Token), connection));
        await WaitUntilAsync(() => connection.IsRegistered, TimeSpan.FromSeconds(10));
        return handler;
    }

    /// <summary>Opens a tunnel, retrying "not available" briefly while the relay applies the server's key list.</summary>
    private async Task<RelayTunnel> OpenAsync(Relay relay)
    {
        var start = TimeProvider.System.GetTimestamp();
        while (true)
        {
            var outcome = await RelayTunnelClient.OpenAsync(relay.Data, RelayId, _deviceKey, _serverId, null, null, null, Ct);
            if (outcome.IsSuccess)
            {
                return outcome.Value;
            }

            outcome.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
            TimeProvider.System.GetElapsedTime(start).Should().BeLessThan(TimeSpan.FromSeconds(10));
            await Task.Delay(50, Ct);
        }
    }

    /// <summary>Opens a tunnel that is expected to fail; waits first until the relay has the server's key list.</summary>
    private async Task<RelayOutcome<RelayTunnel>> TryOpenAsync(Relay relay)
    {
        var registry = relay.App.Services.GetRequiredService<SignalingRegistry>();
        await WaitUntilAsync(() => registry.TryFind(_serverId, _deviceKey.PublicKey.Export(KeyBlobFormat.RawPublicKey), out _), TimeSpan.FromSeconds(10));
        var outcome = await RelayTunnelClient.OpenAsync(relay.Data, RelayId, _deviceKey, _serverId, null, null, null, Ct);
        if (outcome.IsSuccess)
        {
            await outcome.Value.DisposeAsync();
        }

        return outcome;
    }

    /// <summary>A device on a bare socket, in the byte phase, so a test can send what the stream never would.</summary>
    private async Task<ClientWebSocket> RawDeviceAsync(Relay relay)
    {
        var registry = relay.App.Services.GetRequiredService<SignalingRegistry>();
        await WaitUntilAsync(() => registry.TryFind(_serverId, _deviceKey.PublicKey.Export(KeyBlobFormat.RawPublicKey), out _), TimeSpan.FromSeconds(10));
        var socket = new ClientWebSocket();
        socket.Options.AddSubProtocol(RelayProtocol.SubProtocol);
        await socket.ConnectAsync(relay.Data, Ct);
        RelayMessageReader.TryReadHello(await ReceiveTextAsync(socket), out var hello, out _).Should().BeTrue();
        new RelayConnectSigner(_deviceKey, RelayId, TimeProvider.System).TryAnswerTunnel(hello!, _serverId, out var request, out _, Ct).Should().BeTrue();
        await socket.SendAsync(TunnelMessageWriter.Write(request!), WebSocketMessageType.Text, true, Ct);
        TunnelMessageReader.TryReadTunnelReady(await ReceiveTextAsync(socket), out _, out _).Should().BeTrue();
        return socket;
    }

    private static async Task<byte[]> ReceiveTextAsync(WebSocket socket)
    {
        var buffer = new byte[RelayProtocol.MaxMessageBytes];
        var count = 0;
        while (true)
        {
            var result = await socket.ReceiveAsync(buffer.AsMemory(count), Ct);
            if (result.MessageType == WebSocketMessageType.Close)
            {
                return [];
            }

            count += result.Count;
            if (result.EndOfMessage)
            {
                return buffer[..count];
            }
        }
    }

    private static async Task<byte[]> ReadExactlyAsync(Stream stream, int length)
    {
        var buffer = new byte[length];
        await stream.ReadExactlyAsync(buffer, Ct);
        return buffer;
    }

    private static async Task<long> DrainAsync(Stream stream, long limit)
    {
        var buffer = new byte[64 * 1024];
        long total = 0;
        while (total < limit)
        {
            var read = await stream.ReadAsync(buffer, Ct);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return total;
    }

    private static Task<long> ReadToEndAsync(Stream stream) => DrainAsync(stream, long.MaxValue);

    private static async Task WriteIgnoringEndAsync(Stream stream, int bytes)
    {
        try
        {
            await stream.WriteAsync(new byte[bytes], Ct);
        }
        catch (WebSocketException)
        {
            // The relay ended the tunnel while the bytes went out.
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var start = TimeProvider.System.GetTimestamp();
        while (!condition())
        {
            TimeProvider.System.GetElapsedTime(start).Should().BeLessThan(timeout, "the condition should hold by then");
            await Task.Delay(25, Ct);
        }
    }

    private enum TunnelMode
    {
        Join,
        Refuse,
        Ignore,
        WrongSecret,
        JoinTwice,
    }

    /// <summary>A server's tunnel handler that joins, refuses, ignores, or misbehaves, and hands joined tunnels to the test.</summary>
    private sealed class TunnelHandler(TunnelMode mode) : IRelayTunnelHandler
    {
        private int _opened;

        public RelayServerConnection? Connection { get; set; }

        public Channel<RelayTunnel> Tunnels { get; } = Channel.CreateUnbounded<RelayTunnel>();

        public Channel<RelayError> JoinErrors { get; } = Channel.CreateUnbounded<RelayError>();

        public int Opened => Volatile.Read(ref _opened);

        public async ValueTask OnTunnelOpenAsync(TunnelOpen open, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _opened);
            switch (mode)
            {
                case TunnelMode.Refuse:
                    await Connection!.SendAsync(new TunnelRefuse(open.Tunnel), cancellationToken);
                    return;
                case TunnelMode.Ignore:
                    return;
                default:
                    // Joined in the background, as the interface asks: the signaling loop goes on.
                    _ = Task.Run(() => JoinAsync(open), CancellationToken.None);
                    return;
            }
        }

        private async Task JoinAsync(TunnelOpen open)
        {
            var asked = mode == TunnelMode.WrongSecret ? open with { Join = TunnelIds.CreateJoinSecret() } : open;
            var outcome = await Connection!.JoinAsync(asked, configureSocket: null, CancellationToken.None);
            if (!outcome.IsSuccess)
            {
                await JoinErrors.Writer.WriteAsync(outcome.Error, CancellationToken.None);
                return;
            }

            await Tunnels.Writer.WriteAsync(outcome.Value, CancellationToken.None);
            if (mode == TunnelMode.JoinTwice)
            {
                var again = await Connection.JoinAsync(open, configureSocket: null, CancellationToken.None);
                await JoinErrors.Writer.WriteAsync(again.Error ?? new(RelayErrorCodes.Malformed, "joined twice"), CancellationToken.None);
            }
        }
    }

    private sealed class NoSessions : IRelayServerSessions
    {
        public ValueTask OnSessionOpenAsync(SessionOpen open, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnOfferAsync(SignalOffer offer, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnCandidatesAsync(SignalCandidates candidates, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnPunchStartAsync(PunchStart start, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnSessionClosedAsync(SessionClose close, CancellationToken cancellationToken) => ValueTask.CompletedTask;
    }
}
