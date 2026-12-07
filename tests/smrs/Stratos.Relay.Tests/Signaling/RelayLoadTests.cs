// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using NSec.Cryptography;
using Stratos.Relay.Protocol;
using Stratos.Relay.Signaling;
using Stratos.Relay.Tests.Database;

namespace Stratos.Relay.Tests.Signaling;

/// <summary>
/// The card's load test (SMRS-04): a few thousand connections in-process, from many loopback addresses, against one relay
/// with small limits. The limits must hold under the flood, and the relay must still serve a real server afterwards. The
/// 50,000-connection test on the target VPS is SMRS-06.
/// </summary>
public sealed class RelayLoadTests : IAsyncLifetime
{
    private const string RelayId = "relay.test.example.org";
    private const int Addresses = 120;
    private const int AttemptsPerAddress = 30;
    private const int UpgradesPerAddress = 25;
    private const int MaxConnections = 1500;
    private const int PowBaseBits = 4;
    private const int PowMaxBits = 8;
    private const int RegistrationsPerServer = 5;
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"relay-load-{Guid.CreateVersion7():N}");
    private WebApplication? _app;

    /// <inheritdoc/>
    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }

        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// Floods the relay with 3,600 upgrade attempts from 120 addresses (30 each), 256 at a time, every accepted connection
    /// held open. Verifies that no address gets more than its upgrade rate, that the open connections never pass the cap,
    /// that every refusal is a 429 or a 503, and that the hellos ask for more proof of work while the flood lasts. Then a
    /// flood of registrations of one server ID from many addresses is held to that server's rate. Finally, after the flood,
    /// a real server registers and a client reaches it.
    /// </summary>
    [Fact]
    public async Task Flood_ThousandsOfConnections_LimitsHoldAndRelayStillServes()
    {
        // Arrange
        if (!CanBind(IPAddress.Parse("127.0.0.2")))
        {
            Assert.Skip("This machine cannot bind 127.0.0.2 (only Linux and Windows route all of 127.0.0.0/8 to loopback); the load test needs many source addresses.");
        }

        var uri = await StartAsync();
        var limits = _app!.Services.GetRequiredService<RelayLimits>();
        var accepted = new ConcurrentBag<ClientWebSocket>();
        var acceptedPerAddress = new ConcurrentDictionary<int, int>();
        var statuses = new ConcurrentDictionary<HttpStatusCode, int>();
        var powBits = new ConcurrentBag<int>();
        var peakOpen = 0;
        using var gate = new SemaphoreSlim(256);
        using var invokers = new Invokers();

        // Act: the connection flood.
        var stopwatch = Stopwatch.StartNew();
        var flood = Enumerable.Range(0, Addresses * AttemptsPerAddress).Select(async attempt =>
        {
            var address = 2 + (attempt % Addresses);
            await gate.WaitAsync(Ct);
            try
            {
                var socket = NewSocket();
                try
                {
                    await socket.ConnectAsync(uri, invokers.For(address), Ct);
                }
                catch (WebSocketException)
                {
                    statuses.AddOrUpdate(socket.HttpStatusCode, 1, (_, n) => n + 1);
                    socket.Dispose();
                    return;
                }

                accepted.Add(socket);
                acceptedPerAddress.AddOrUpdate(address, 1, (_, n) => n + 1);
                InterlockedMax(ref peakOpen, limits.OpenConnections);
                RelayMessageReader.TryReadHello(await ReceiveAsync(socket), out var hello, out _).Should().BeTrue();
                powBits.Add(hello!.PowBits);
            }
            finally
            {
                gate.Release();
            }
        });
        await Task.WhenAll(flood);
        var floodTook = stopwatch.Elapsed;

        // Act: a flood of registrations of one server ID (its key holder, from 100 addresses the first flood did not use).
        foreach (var socket in accepted)
        {
            socket.Abort();
            socket.Dispose();
        }

        await WaitUntilAsync(() => limits.OpenConnections == 0, TimeSpan.FromSeconds(20));
        using var serverKey = Key.Create(SignatureAlgorithm.Ed25519);
        var serverId = Guid.CreateVersion7();
        var welcomes = 0;
        var limitExceeded = 0;
        var registrations = Enumerable.Range(0, 100).Select(async i =>
        {
            using var socket = NewSocket();
            await socket.ConnectAsync(uri, invokers.For(130 + i), Ct);
            RelayMessageReader.TryReadHello(await ReceiveAsync(socket), out var hello, out _).Should().BeTrue();
            new RelayRegistrationSigner(serverKey, serverId, RelayId, TimeProvider.System).TryAnswer(hello!, out var answer, out _, TestContext.Current.CancellationToken).Should().BeTrue();
            await socket.SendAsync(RelayMessageWriter.Write(answer!), WebSocketMessageType.Text, endOfMessage: true, Ct);
            var reply = await ReceiveAsync(socket);
            if (RelayMessageReader.TryReadWelcome(reply, out _, out _))
            {
                Interlocked.Increment(ref welcomes);
            }
            else if (RelayMessageReader.TryReadError(reply, out var refusal, out _) && refusal.Code == RelayErrorCodes.LimitExceeded)
            {
                Interlocked.Increment(ref limitExceeded);
            }
        });
        await Task.WhenAll(registrations);

        // Act: after the floods, a real server (from 127.0.0.1, an address the floods did not use) and its client.
        using var realKey = Key.Create(SignatureAlgorithm.Ed25519);
        using var clientKey = Key.Create(SignatureAlgorithm.Ed25519);
        var realId = Guid.CreateVersion7();
        await using var server = new RelayServerConnection(new RelayServerSettings(uri, RelayId, realId), realKey, new NoSessions());
        await server.SetAllowedClientsAsync([RelayEncoding.Encode(clientKey.PublicKey.Export(KeyBlobFormat.RawPublicKey))], Ct);
        using var stop = new CancellationTokenSource();
        var run = server.RunAsync(stop.Token);
        await WaitUntilAsync(() => server.IsRegistered, TimeSpan.FromSeconds(15));
        var client = await ConnectAllowedAsync(uri, clientKey, realId);

        TestContext.Current.TestOutputHelper?.WriteLine(
            $"flood {floodTook.TotalSeconds:F1} s: accepted {accepted.Count}, peak open {peakOpen}, 429 {statuses.GetValueOrDefault(HttpStatusCode.TooManyRequests)}, "
            + $"503 {statuses.GetValueOrDefault(HttpStatusCode.ServiceUnavailable)}, pow bits {powBits.Min()}..{powBits.Max()}; one server ID: {welcomes} welcomed, {limitExceeded} limit_exceeded");

        // Assert: the flood ran inside one challenge lifetime, so no slot was freed by a dropped handshake.
        floodTook.Should().BeLessThan(TimeSpan.FromSeconds(25), "the flood must finish before unanswered handshakes are dropped");
        accepted.Count.Should().BeLessThanOrEqualTo(MaxConnections);
        accepted.Count.Should().BeGreaterThan(MaxConnections / 2, "the relay should serve up to its cap");
        peakOpen.Should().BeLessThanOrEqualTo(MaxConnections);
        acceptedPerAddress.Values.Should().AllSatisfy(n => n.Should().BeLessThanOrEqualTo(UpgradesPerAddress));
        statuses.Keys.Should().BeSubsetOf([HttpStatusCode.TooManyRequests, HttpStatusCode.ServiceUnavailable]);
        statuses.GetValueOrDefault(HttpStatusCode.ServiceUnavailable).Should().BePositive("the cap was reached");
        (accepted.Count + statuses.Values.Sum()).Should().Be(Addresses * AttemptsPerAddress);
        powBits.Should().AllSatisfy(bits => bits.Should().BeInRange(PowBaseBits, PowMaxBits));
        powBits.Max().Should().BeGreaterThan(PowBaseBits, "the flood raises the difficulty");
        welcomes.Should().BeInRange(1, RegistrationsPerServer);
        (welcomes + limitExceeded).Should().Be(100);
        client.IsSuccess.Should().BeTrue(client.Error?.Code);

        await client.Value!.DisposeAsync();
        await stop.CancelAsync();
        await run;
    }

    private async Task<Uri> StartAsync()
    {
        _app = RelayHosts.Build("sqlite", connectionString: null, _dataDir, RelayId, settings:
        [
            $"--Relay:MaxConnections={MaxConnections}",
            $"--Relay:UpgradesPerMinutePerAddress={UpgradesPerAddress}",
            $"--Relay:PowBaseBits={PowBaseBits}",
            $"--Relay:PowMaxBits={PowMaxBits}",
            "--Relay:PowLoadThreshold=100",
            $"--Relay:RegistrationsPerMinutePerServer={RegistrationsPerServer}",
        ]);
        await RelayHost.MigrateAsync(_app, Ct);
        await _app.StartAsync(Ct);
        return new Uri(_app.Urls.First().Replace("http://", "ws://", StringComparison.Ordinal) + RelaySignalingEndpoint.Path);
    }

    private static ClientWebSocket NewSocket()
    {
        var socket = new ClientWebSocket();
        socket.Options.AddSubProtocol(RelayProtocol.SubProtocol);
        socket.Options.CollectHttpResponseDetails = true;
        return socket;
    }

    private static bool CanBind(IPAddress address)
    {
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(address, 0));
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    private static void InterlockedMax(ref int target, int value)
    {
        var current = Volatile.Read(ref target);
        while (value > current)
        {
            var seen = Interlocked.CompareExchange(ref target, value, current);
            if (seen == current)
            {
                return;
            }

            current = seen;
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

    private static async Task<RelayOutcome<RelayClientConnection>> ConnectAllowedAsync(Uri uri, Key clientKey, Guid serverId)
    {
        for (var attempt = 0; ; attempt++)
        {
            var outcome = await RelayClientConnection.ConnectAsync(uri, RelayId, clientKey, serverId, null, Ct);
            if (outcome.IsSuccess || outcome.Error!.Code != RelayErrorCodes.NotAvailable || attempt == 100)
            {
                return outcome;
            }

            await Task.Delay(50, Ct);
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

    /// <summary>One HTTP invoker per loopback source address (127.0.0.N), so the relay sees many clients.</summary>
    private sealed class Invokers : IDisposable
    {
        private readonly ConcurrentDictionary<int, HttpMessageInvoker> _byAddress = new();

        public HttpMessageInvoker For(int lastOctet) => _byAddress.GetOrAdd(lastOctet, octet => new HttpMessageInvoker(new SocketsHttpHandler
        {
            ConnectCallback = async (context, cancellationToken) =>
            {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    socket.Bind(new IPEndPoint(new IPAddress([127, 0, 0, (byte)octet]), 0));
                    await socket.ConnectAsync(context.DnsEndPoint, cancellationToken);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch (SocketException)
                {
                    socket.Dispose();
                    throw;
                }
            },
        }));

        public void Dispose()
        {
            foreach (var invoker in _byAddress.Values)
            {
                invoker.Dispose();
            }
        }
    }

    /// <summary>A server's session handler that does nothing.</summary>
    private sealed class NoSessions : IRelayServerSessions
    {
        public ValueTask OnSessionOpenAsync(SessionOpen open, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnOfferAsync(SignalOffer offer, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnCandidatesAsync(SignalCandidates candidates, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnPunchStartAsync(PunchStart start, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask OnSessionClosedAsync(SessionClose close, CancellationToken cancellationToken) => ValueTask.CompletedTask;
    }
}
