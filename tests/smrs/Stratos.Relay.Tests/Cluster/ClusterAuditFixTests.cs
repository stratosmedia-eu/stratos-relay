// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Stratos.Relay.Cluster;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Tests.Cluster;

/// <summary>Tests for the findings of the A16 audit of SMRS-05 (A17): message order on the bus and the warning for a plain bus.</summary>
public sealed class ClusterAuditFixTests : ClusterTestBase
{
    private readonly InMemoryClusterHub _hub = new();

    /// <summary>
    /// A16 M1: the holding node publishes the "open accepted" answer before it tells the server about the session, so the server's
    /// first message (here: the offer's answer) can never reach the client's node before the client's node knows the session.
    /// </summary>
    [Fact]
    public async Task Connect_HoldingNode_PublishesTheAcceptBeforeAnyServerMessage()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", _hub.Connect());
        var recorder = new RecordingBus(_hub.Connect());
        var b = await Nodes.StartAsync("b", recorder);
        var sessions = new RecordingSessions();
        await RegisterServerAsync(b, sessions);

        // Act
        var outcome = await RelayFailover.ConnectAsync([a.Endpoint], ClientKey, ServerId, Candidates(), new RelayFailoverOptions { AttemptTimeout = TimeSpan.FromSeconds(10) }, timeProvider: null, Ct);

        // Assert
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);
        await using var result = outcome.Value!;
        var kinds = recorder.Kinds.ToArray();
        var accepted = Array.IndexOf(kinds, ClusterFrames.OpenAccepted);
        var down = Array.IndexOf(kinds, ClusterFrames.Down);
        accepted.Should().BeGreaterThanOrEqualTo(0);
        down.Should().BeGreaterThan(accepted, "no frame of the session may overtake the answer that announces it");
    }

    /// <summary>A16 M2: a node whose bus is neither encrypted nor signed in says so once at start, and says nothing about the address.</summary>
    [Fact]
    public async Task Start_PlainBusWithoutCredentials_LogsOneWarning()
    {
        // Arrange
        using var logs = new LinesProvider();

        // Act
        await Nodes.StartAsync("a", _hub.Connect(), logs: logs);

        await WaitUntilAsync(() => logs.Lines.Any(line => line.Contains("not encrypted or not signed in", StringComparison.Ordinal)), TimeSpan.FromSeconds(10));

        // Assert
        var lines = logs.Lines.Where(line => line.Contains("not encrypted or not signed in", StringComparison.Ordinal)).ToArray();
        lines.Should().ContainSingle();
        lines[0].Should().NotContain("cluster.test.invalid");
    }

    private sealed class RecordingBus(IClusterBus inner) : IClusterBus
    {
        private readonly ConcurrentQueue<byte> _kinds = new();

        public IEnumerable<byte> Kinds => _kinds;

        public ValueTask PublishAsync(string subject, byte[] data, string? replyTo, CancellationToken cancellationToken)
        {
            if (data.Length > 0)
            {
                _kinds.Enqueue(data[0]);
            }

            return inner.PublishAsync(subject, data, replyTo, cancellationToken);
        }

        public ValueTask<IAsyncDisposable> SubscribeAsync(string subject, string? queueGroup, Func<ClusterMessage, ValueTask> handler, CancellationToken cancellationToken) =>
            inner.SubscribeAsync(subject, queueGroup, handler, cancellationToken);

        public ValueTask DisposeAsync() => inner.DisposeAsync();
    }

    private sealed class LinesProvider : ILoggerProvider
    {
        private readonly ConcurrentQueue<string> _lines = new();

        public IReadOnlyList<string> Lines => [.. _lines];

        public ILogger CreateLogger(string categoryName) => new Logger(_lines);

        public void Dispose()
        {
        }

        private sealed class Logger(ConcurrentQueue<string> lines) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                lines.Enqueue(formatter(state, exception));
        }
    }
}
