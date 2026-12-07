// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.Cluster;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Tests.Cluster;

/// <summary>
/// SMRS-05 on a real NATS server (a container): the same rendezvous and the card's acceptance test as on the in-memory bus, plus what
/// only the real client shows: the "no responders" answer, and a bus that cannot be reached.
/// </summary>
public sealed class NatsClusterTests(NatsFixture nats) : ClusterTestBase, IClassFixture<NatsFixture>
{
    private NatsClusterBus Bus(string name) => new(nats.Url, credsFile: string.Empty, name);

    private Task<RelayOutcome<RelayFailoverResult>> ConnectAsync(params RelayEndpoint[] relays) =>
        RelayFailover.ConnectAsync(relays, ClientKey, ServerId, Candidates(), null, timeProvider: null, Ct);

    /// <summary>A client on node A reaches a server registered only on node B, through NATS.</summary>
    [Fact]
    public async Task Connect_ServerOnAnotherNode_BringsBothPeersToTheStartSignal()
    {
        // Arrange
        nats.SkipWhenUnavailable();
        var a = await Nodes.StartAsync("a", Bus("a"));
        var b = await Nodes.StartAsync("b", Bus("b"));
        var sessions = new RecordingSessions();
        await RegisterServerAsync(b, sessions);

        // Act
        var outcome = await ConnectAsync(a.Endpoint);

        // Assert
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);
        await using var result = outcome.Value!;
        (await sessions.Opened.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).ClientKey.Should().Be(ClientPublicKey);
        result.Plan.Answer.Candidates.Should().ContainSingle(candidate => candidate.Port == 40001);
        (await sessions.Punched.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).Session.Should().Be(result.Connection.Session);
    }

    /// <summary>
    /// The card's acceptance test on NATS: the server is on two nodes, the client's list names both, node A dies while the client
    /// waits for the answer, and the client connects through node B.
    /// </summary>
    [Fact]
    public async Task Connect_NodeKilledDuringTheAttempt_ConnectsThroughTheOtherNode()
    {
        // Arrange
        nats.SkipWhenUnavailable();
        var a = await Nodes.StartAsync("a", Bus("a"));
        var b = await Nodes.StartAsync("b", Bus("b"));
        var onA = new RecordingSessions { OnOffer = () => { _ = Task.Run(a.KillAsync, Ct); return Task.CompletedTask; } };
        var onB = new RecordingSessions();
        await RegisterServerAsync(a, onA);
        await RegisterServerAsync(b, onB);

        // Act
        var outcome = await ConnectAsync(a.Endpoint, b.Endpoint);

        // Assert
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);
        await using var result = outcome.Value!;
        onA.Offered.Task.IsCompleted.Should().BeTrue();
        result.Relay.RelayId.Should().Be(b.RelayId);
    }

    /// <summary>
    /// The holding node is killed while a client on another node waits: the client's node cannot tell, so the client's own attempt
    /// timeout moves it on to the next relay of its list.
    /// </summary>
    [Fact]
    public async Task Connect_HoldingNodeKilledDuringTheAttempt_TheAttemptTimeoutMovesTheClientOn()
    {
        // Arrange
        nats.SkipWhenUnavailable();
        var a = await Nodes.StartAsync("a", Bus("a"));
        var b = await Nodes.StartAsync("b", Bus("b"));
        var c = await Nodes.StartAsync("c", Bus("c"));
        var onB = new RecordingSessions { OnOffer = () => { _ = Task.Run(b.KillAsync, Ct); return Task.CompletedTask; } };
        var onC = new RecordingSessions();
        await RegisterServerAsync(b, onB);
        await RegisterServerAsync(c, onC);

        // Act: node A holds no server, so it asks the cluster; its request goes to B or C. Either way the client ends up served.
        var outcome = await RelayFailover.ConnectAsync([a.Endpoint, c.Endpoint], ClientKey, ServerId, Candidates(), new RelayFailoverOptions { AttemptTimeout = TimeSpan.FromSeconds(4) }, null, Ct);

        // Assert
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);
        await outcome.Value!.DisposeAsync();
    }

    /// <summary>With no node holding the server, NATS answers "no responders" and the client hears <c>not_available</c> long before the open timeout.</summary>
    [Fact]
    public async Task Connect_NoNodeHoldsTheServer_NoRespondersAnswersAtOnce()
    {
        // Arrange
        nats.SkipWhenUnavailable();
        var a = await Nodes.StartAsync("a", Bus("a"), ["--Relay:ClusterOpenTimeoutMs=20000"]);
        await Nodes.StartAsync("b", Bus("b"));
        await WaitUntilAsync(() => a.Cluster.OpenStreams == 0, TimeSpan.FromSeconds(5));
        var start = TimeProvider.System.GetTimestamp();

        // Act
        var outcome = await ConnectAsync(a.Endpoint);

        // Assert
        outcome.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
        TimeProvider.System.GetElapsedTime(start).Should().BeLessThan(TimeSpan.FromSeconds(8), "the 20 s open timeout was not what ended it");
    }

    /// <summary>A node whose NATS server cannot be reached still starts and serves its own servers; a request for another node's server fails fast.</summary>
    [Fact]
    public async Task BusUnreachable_NodeStartsAndServesItsOwnServers()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", new NatsClusterBus("nats://127.0.0.1:1", credsFile: string.Empty, "unreachable"), ["--Relay:ClusterOpenTimeoutMs=1000"]);
        await RegisterServerAsync(a, new RecordingSessions(), expectBus: false);

        // Act
        var local = await ConnectAsync(a.Endpoint);
        using var stranger = NSec.Cryptography.Key.Create(NSec.Cryptography.SignatureAlgorithm.Ed25519);
        var remote = await RelayFailover.ConnectAsync([a.Endpoint], stranger, Guid.CreateVersion7(), Candidates(), null, null, Ct);

        // Assert
        local.IsSuccess.Should().BeTrue(local.Error?.Code);
        await local.Value!.DisposeAsync();
        remote.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
    }
}
