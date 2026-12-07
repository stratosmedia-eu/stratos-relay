// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Diagnostics;
using System.Net.WebSockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using NSec.Cryptography;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Tests.Signaling;

/// <summary>
/// Tests that a hostile relay cannot keep the server's CPU busy (audit A10 M2): "welcome, then close" does not reset the
/// reconnect backoff, a registration that lasted does, and a cancelled run stops inside the proof-of-work search.
/// </summary>
public sealed class HostileRelayBackoffTests : IAsyncDisposable
{
    private const string RelayId = "relay.hostile.example.org";
    private readonly Key _serverKey = Key.Create(SignatureAlgorithm.Ed25519);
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

    /// <summary>
    /// Verifies that a relay that asks for proof of work, welcomes the server and closes at once makes the reconnect delays
    /// grow (jitter is ±20 %, so each step is above the one before), not stay at the first step.
    /// </summary>
    [Fact]
    public async Task RunAsync_WelcomeThenClose_BackoffKeepsGrowing()
    {
        // Arrange
        var clock = new RecordingTimeProvider();
        var connections = 0;
        var fifth = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var relayUri = await StartRelayAsync(
            powBits: 1,
            onRegistered: () =>
            {
                if (Interlocked.Increment(ref connections) == 5)
                {
                    fifth.TrySetResult();
                }

                return Task.CompletedTask;
            });
        await using var connection = new RelayServerConnection(new RelayServerSettings(relayUri, RelayId, Guid.CreateVersion7()), _serverKey, new NoSessions(), clock);
        using var stop = new CancellationTokenSource();

        // Act
        var run = connection.RunAsync(stop.Token);
        await fifth.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
        await stop.CancelAsync();
        await run;

        // Assert
        var delays = clock.Delays.Take(4).ToArray();
        delays.Should().HaveCount(4);
        delays[0].Should().BeGreaterThanOrEqualTo(TimeSpan.FromMilliseconds(200)).And.BeLessThanOrEqualTo(TimeSpan.FromMilliseconds(300));
        for (var i = 1; i < delays.Length; i++)
        {
            delays[i].Should().BeGreaterThan(delays[i - 1], "a welcome that is followed by a close at once is not a lasting registration");
        }
    }

    /// <summary>Verifies that a registration that lasted a keep-alive timeout starts the backoff over.</summary>
    [Fact]
    public async Task RunAsync_RegistrationLasted_BackoffStartsOver()
    {
        // Arrange
        var clock = new RecordingTimeProvider();
        var connections = 0;
        var third = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var relayUri = await StartRelayAsync(
            powBits: 0,
            onRegistered: async () =>
            {
                var count = Interlocked.Increment(ref connections);
                if (count == 3)
                {
                    // Let the helper note when this registration started before the clock moves.
                    await Task.Delay(300, Ct);
                    clock.Skip(TimeSpan.FromSeconds(RelayProtocol.KeepAliveTimeoutSeconds + 1));
                }
                else if (count == 4)
                {
                    third.TrySetResult();
                }
            });
        await using var connection = new RelayServerConnection(new RelayServerSettings(relayUri, RelayId, Guid.CreateVersion7()), _serverKey, new NoSessions(), clock);
        using var stop = new CancellationTokenSource();

        // Act
        var run = connection.RunAsync(stop.Token);
        await third.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
        await stop.CancelAsync();
        await run;

        // Assert: the delays after the first two closes grow, the one after the long registration is back at the first step.
        var delays = clock.Delays.Take(3).ToArray();
        delays.Should().HaveCount(3);
        delays[1].Should().BeGreaterThanOrEqualTo(TimeSpan.FromMilliseconds(400));
        delays[2].Should().BeLessThanOrEqualTo(TimeSpan.FromMilliseconds(300));
    }

    /// <summary>
    /// Verifies that stopping the helper ends a proof-of-work search the relay asked for (24 bits, the protocol's maximum): the
    /// run ends and the relay never receives a registration.
    /// </summary>
    [Fact]
    public async Task RunAsync_StoppedDuringProofOfWork_EndsWithoutRegistering()
    {
        // Arrange
        var helloSent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var received = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        _relay = builder.Build();
        _relay.UseWebSockets();
        _relay.Map("/relay", async context =>
        {
            using var socket = await context.WebSockets.AcceptWebSocketAsync(RelayProtocol.SubProtocol);
            var hello = new RelayRegistrationVerifier(RelayId, TimeProvider.System).Begin().Hello with { PowBits = RelayProtocol.MaxPowBits };
            await SendAsync(socket, RelayMessageWriter.Write(hello));
            helloSent.TrySetResult();
            try
            {
                received.TrySetResult(await ReceiveAsync(socket) is not null);
            }
            catch (WebSocketException)
            {
                // The helper ended the connection without a close handshake: no registration came.
                received.TrySetResult(false);
            }
        });
        await _relay.StartAsync(Ct);
        var relayUri = new Uri(_relay.Urls.First().Replace("http://", "ws://", StringComparison.Ordinal) + "/relay");
        await using var connection = new RelayServerConnection(new RelayServerSettings(relayUri, RelayId, Guid.CreateVersion7()), _serverKey, new NoSessions());
        using var stop = new CancellationTokenSource();

        // Act
        var run = connection.RunAsync(stop.Token);
        await helloSent.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        await stop.CancelAsync();
        await run.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        var gotRegistration = await received.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);

        // Assert
        gotRegistration.Should().BeFalse("the search was cancelled before it found an answer");
    }

    /// <summary>A relay that sends a hello, reads the registration, welcomes the server and closes at once.</summary>
    private async Task<Uri> StartRelayAsync(int powBits, Func<Task> onRegistered)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        _relay = builder.Build();
        _relay.UseWebSockets();
        _relay.Map("/relay", async context =>
        {
            using var socket = await context.WebSockets.AcceptWebSocketAsync(RelayProtocol.SubProtocol);
            var hello = new RelayRegistrationVerifier(RelayId, TimeProvider.System).Begin().Hello with { PowBits = powBits };
            await SendAsync(socket, RelayMessageWriter.Write(hello));
            if (await ReceiveAsync(socket) is null)
            {
                return;
            }

            await SendAsync(socket, RelayMessageWriter.Write(new RelayWelcome([RelayCapabilities.ConnectionHelp])));
            await onRegistered();
            await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, CancellationToken.None);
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

    /// <summary>Records every delay the helper waits and lets it pass at once; the clock can be moved forward by hand.</summary>
    private sealed class RecordingTimeProvider : TimeProvider
    {
        private readonly Lock _gate = new();
        private readonly List<TimeSpan> _delays = [];
        private long _skipped;

        /// <inheritdoc/>
        public override long TimestampFrequency => Stopwatch.Frequency;

        /// <summary>Gets the delays asked for so far, in order.</summary>
        public IReadOnlyList<TimeSpan> Delays
        {
            get
            {
                lock (_gate)
                {
                    return [.. _delays];
                }
            }
        }

        /// <summary>Moves the monotonic clock forward.</summary>
        /// <param name="by">How far.</param>
        public void Skip(TimeSpan by) => Interlocked.Add(ref _skipped, (long)(by.TotalSeconds * Stopwatch.Frequency));

        /// <inheritdoc/>
        public override long GetTimestamp() => Stopwatch.GetTimestamp() + Interlocked.Read(ref _skipped);

        /// <inheritdoc/>
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            if (dueTime > TimeSpan.Zero && dueTime != Timeout.InfiniteTimeSpan)
            {
                lock (_gate)
                {
                    _delays.Add(dueTime);
                }

                return base.CreateTimer(callback, state, TimeSpan.Zero, period);
            }

            return base.CreateTimer(callback, state, dueTime, period);
        }
    }

    /// <summary>A handler that never gets a session.</summary>
    private sealed class NoSessions : IRelayServerSessions
    {
        /// <inheritdoc/>
        public ValueTask OnSessionOpenAsync(SessionOpen open, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        /// <inheritdoc/>
        public ValueTask OnOfferAsync(SignalOffer offer, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        /// <inheritdoc/>
        public ValueTask OnCandidatesAsync(SignalCandidates candidates, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        /// <inheritdoc/>
        public ValueTask OnPunchStartAsync(PunchStart start, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        /// <inheritdoc/>
        public ValueTask OnSessionClosedAsync(SessionClose close, CancellationToken cancellationToken) => ValueTask.CompletedTask;
    }
}
