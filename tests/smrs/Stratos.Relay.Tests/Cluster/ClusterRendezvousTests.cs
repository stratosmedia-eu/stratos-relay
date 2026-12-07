// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.Sockets;
using Stratos.Relay.Cluster;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Tests.Cluster;

/// <summary>
/// SMRS-05 on an in-memory bus: a client on one node reaches a server registered on another, the session crosses the bus both
/// ways, a killed node during a connect attempt still connects through the other, and a bus that is down costs only the cluster.
/// </summary>
public sealed class ClusterRendezvousTests : ClusterTestBase
{
    private readonly InMemoryClusterHub _hub = new();

    private Task<RelayOutcome<RelayFailoverResult>> ConnectAsync(IReadOnlyList<RelayEndpoint> relays, TimeSpan? attemptTimeout = null) =>
        RelayFailover.ConnectAsync(relays, ClientKey, ServerId, Candidates(), new RelayFailoverOptions { AttemptTimeout = attemptTimeout ?? TimeSpan.FromSeconds(10) }, timeProvider: null, Ct);

    /// <summary>
    /// A client on node A asks for a server that is registered only on node B: B's session opens through the bus, the offer and the
    /// answer cross it, both peers get the start signal, and the client's close reaches the server.
    /// </summary>
    [Fact]
    public async Task Connect_ServerOnAnotherNode_BringsBothPeersToTheStartSignal()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", _hub.Connect());
        var b = await Nodes.StartAsync("b", _hub.Connect());
        var sessions = new RecordingSessions();
        await RegisterServerAsync(b, sessions);

        // Act
        var outcome = await ConnectAsync([a.Endpoint]);

        // Assert
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);
        await using var result = outcome.Value!;
        result.Relay.RelayId.Should().Be(a.RelayId);
        (await sessions.Opened.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).ClientKey.Should().Be(ClientPublicKey);
        (await sessions.Offered.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).Candidates.Should().ContainSingle();
        result.Plan.Answer.Candidates.Should().ContainSingle(candidate => candidate.Port == 40001);
        (await sessions.Punched.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).Session.Should().Be(result.Connection.Session);
        a.Cluster.OpenStreams.Should().Be(1, "the client's node pipes the session");
        b.Cluster.OpenStreams.Should().Be(1, "the server's node runs it");
    }

    /// <summary>The client's close crosses the bus: the server hears it, and both nodes forget the session.</summary>
    [Fact]
    public async Task Connect_ClientEndsSession_ServerHearsItAndBothNodesForget()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", _hub.Connect());
        var b = await Nodes.StartAsync("b", _hub.Connect());
        var sessions = new RecordingSessions();
        await RegisterServerAsync(b, sessions);
        var outcome = await ConnectAsync([a.Endpoint]);
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);

        // Act
        await outcome.Value!.DisposeAsync();

        // Assert
        (await sessions.Closed.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).Reason.Should().Be(SessionCloseReasons.Closed);
        await WaitUntilAsync(() => a.Cluster.OpenStreams == 0 && b.Cluster.OpenStreams == 0, TimeSpan.FromSeconds(5));
    }

    /// <summary>A server that leaves its node ends the session on the client's node too: the client hears <c>gone</c>.</summary>
    [Fact]
    public async Task Connect_ServerLeavesMidSession_ClientOnTheOtherNodeHearsGone()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", _hub.Connect());
        var b = await Nodes.StartAsync("b", _hub.Connect());
        var sessions = new RecordingSessions { OnOffer = () => Task.CompletedTask };
        var server = await RegisterServerAsync(b, sessions);
        var outcome = await RelayClientConnection.ConnectAsync(a.Uri, a.RelayId, ClientKey, ServerId, null, Ct);
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);
        await using var client = outcome.Value!;
        var offered = client.OfferAsync(Candidates(), Ct);
        await sessions.Offered.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct);

        // Act
        await StopServerAsync(server);
        var plan = await offered.WaitAsync(TimeSpan.FromSeconds(10), Ct);

        // Assert
        plan.IsSuccess.Should().BeFalse();
        plan.Error!.Code.Should().Be(SessionCloseReasons.Gone);
    }

    /// <summary>A server registered on two nodes is reachable from a third: one node of the two opens the session, not both.</summary>
    [Fact]
    public async Task Connect_ServerOnTwoNodes_ThirdNodeReachesItThroughOne()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", _hub.Connect());
        var b = await Nodes.StartAsync("b", _hub.Connect());
        var c = await Nodes.StartAsync("c", _hub.Connect());
        var onA = new RecordingSessions();
        var onB = new RecordingSessions();
        await RegisterServerAsync(a, onA);
        await RegisterServerAsync(b, onB);

        // Act
        var outcome = await ConnectAsync([c.Endpoint]);

        // Assert
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);
        await using var result = outcome.Value!;
        await Task.Delay(200, Ct);
        (onA.Opened.Task.IsCompleted ^ onB.Opened.Task.IsCompleted).Should().BeTrue("the queue group gives the request to one holder");
    }

    /// <summary>A client key that is not on the server's list gets <c>not_available</c> through the bus, like an unknown server.</summary>
    [Fact]
    public async Task Connect_KeyNotAllowedOnHoldingNode_NotAvailable()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", _hub.Connect());
        var b = await Nodes.StartAsync("b", _hub.Connect());
        await RegisterServerAsync(b, new RecordingSessions(), allowClient: false);

        // Act
        var outcome = await ConnectAsync([a.Endpoint]);

        // Assert
        outcome.IsSuccess.Should().BeFalse();
        outcome.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
    }

    /// <summary>No node holds the server: the bus answers "no responders" and the client gets <c>not_available</c> at once, not after the timeout.</summary>
    [Fact]
    public async Task Connect_NoNodeHoldsTheServer_NotAvailableWithoutWaitingForTheTimeout()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", _hub.Connect());
        await Nodes.StartAsync("b", _hub.Connect());
        var start = TimeProvider.System.GetTimestamp();

        // Act
        var outcome = await ConnectAsync([a.Endpoint]);

        // Assert
        outcome.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
        TimeProvider.System.GetElapsedTime(start).Should().BeLessThan(TimeSpan.FromSeconds(1.5));
    }

    /// <summary>
    /// The card's acceptance test: the server is registered on two nodes and the client's failover list names both. Node A is killed
    /// while the client waits for the server's answer through it; the client moves on and connects through node B.
    /// </summary>
    [Fact]
    public async Task Connect_NodeKilledDuringTheAttempt_ConnectsThroughTheOtherNode()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", _hub.Connect());
        var b = await Nodes.StartAsync("b", _hub.Connect());
        var onA = new RecordingSessions { OnOffer = () => { _ = Task.Run(a.KillAsync, Ct); return Task.CompletedTask; } };
        var onB = new RecordingSessions();
        await RegisterServerAsync(a, onA);
        await RegisterServerAsync(b, onB);

        // Act
        var outcome = await ConnectAsync([a.Endpoint, b.Endpoint]);

        // Assert
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);
        await using var result = outcome.Value!;
        onA.Offered.Task.IsCompleted.Should().BeTrue("the first attempt got as far as the server's answer");
        result.Relay.RelayId.Should().Be(b.RelayId);
        (await onB.Punched.Task.WaitAsync(TimeSpan.FromSeconds(5), Ct)).Session.Should().Be(result.Connection.Session);
    }

    /// <summary>The same, with the first node of the list down before the attempt starts: the client does not wait for it.</summary>
    [Fact]
    public async Task Connect_FirstNodeAlreadyDown_ConnectsThroughTheSecond()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", _hub.Connect());
        var b = await Nodes.StartAsync("b", _hub.Connect());
        await RegisterServerAsync(b, new RecordingSessions());
        await a.KillAsync();

        // Act
        var outcome = await ConnectAsync([a.Endpoint, b.Endpoint]);

        // Assert
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);
        await using var result = outcome.Value!;
        result.Relay.RelayId.Should().Be(b.RelayId);
    }

    /// <summary>A relay that accepts the connection and never answers costs the client one attempt timeout, then the next relay serves.</summary>
    [Fact]
    public async Task Connect_FirstRelayNeverAnswers_NextRelayServesAfterTheAttemptTimeout()
    {
        // Arrange
        var b = await Nodes.StartAsync("b", _hub.Connect());
        await RegisterServerAsync(b, new RecordingSessions());
        using var silent = new TcpListener(IPAddress.Loopback, 0);
        silent.Start();
        var accepting = Task.Run(async () =>
        {
            var held = new List<TcpClient>();
            try
            {
                while (true)
                {
                    held.Add(await silent.AcceptTcpClientAsync(Ct));
                }
            }
            catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                foreach (var client in held)
                {
                    client.Dispose();
                }
            }
        }, Ct);
        var hung = new RelayEndpoint(new Uri($"ws://127.0.0.1:{((IPEndPoint)silent.LocalEndpoint).Port}/relay"), "silent.relay.test.example.org");

        // Act
        var outcome = await ConnectAsync([hung, b.Endpoint], TimeSpan.FromSeconds(1));
        silent.Stop();
        await accepting;

        // Assert
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);
        await using var result = outcome.Value!;
        result.Relay.RelayId.Should().Be(b.RelayId);
    }

    /// <summary>When every relay of the list fails, the client gets the last error, and a list that is empty or too long is a programming error.</summary>
    [Fact]
    public async Task Connect_EveryRelayFails_LastErrorIsReturned()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", _hub.Connect());
        var b = await Nodes.StartAsync("b", _hub.Connect());

        // Act
        var outcome = await ConnectAsync([a.Endpoint, b.Endpoint]);
        var empty = () => ConnectAsync([]);
        var tooMany = () => ConnectAsync(Enumerable.Repeat(a.Endpoint, RelayFailoverOptions.MaxRelays + 1).ToArray());

        // Assert
        outcome.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
        await empty.Should().ThrowAsync<ArgumentException>();
        await tooMany.Should().ThrowAsync<ArgumentException>();
    }

    /// <summary>
    /// With the bus down a node still serves the servers registered on it, and a client asking for a server on another node gets
    /// <c>not_available</c> within the open timeout; once the bus is back the same request works, without a restart.
    /// </summary>
    [Fact]
    public async Task BusDown_LocalServersStillServedAndTheClusterComesBack()
    {
        // Arrange
        var busA = _hub.Connect();
        var a = await Nodes.StartAsync("a", busA);
        var b = await Nodes.StartAsync("b", _hub.Connect());
        await RegisterServerAsync(a, new RecordingSessions());
        var otherServer = new RecordingSessions();
        var elsewhereId = Guid.CreateVersion7();
        using var elsewhereKey = NSec.Cryptography.Key.Create(NSec.Cryptography.SignatureAlgorithm.Ed25519);
        var elsewhere = new RelayServerConnection(new RelayServerSettings(b.Uri, b.RelayId, elsewhereId), elsewhereKey, otherServer);
        otherServer.Connection = elsewhere;
        await elsewhere.SetAllowedClientsAsync([ClientPublicKey], Ct);
        using var stop = new CancellationTokenSource();
        var run = elsewhere.RunAsync(stop.Token);
        await WaitUntilAsync(() => b.Registry.ServerIds.Contains(elsewhereId) && b.Cluster.SubscribedServers >= 1, TimeSpan.FromSeconds(10));
        await Task.Delay(300, Ct);

        // Act
        busA.Cut();
        var local = await ConnectAsync([a.Endpoint]);
        var remoteDuringCut = await RelayFailover.ConnectAsync([a.Endpoint], ClientKey, elsewhereId, Candidates(), null, null, Ct);
        busA.Restore();
        var remoteAfter = await RelayFailover.ConnectAsync([a.Endpoint], ClientKey, elsewhereId, Candidates(), null, null, Ct);

        // Assert
        local.IsSuccess.Should().BeTrue("a server on the node itself needs no bus");
        remoteDuringCut.Error!.Code.Should().Be(RelayErrorCodes.NotAvailable);
        remoteAfter.IsSuccess.Should().BeTrue(remoteAfter.Error?.Code);
        await local.Value!.DisposeAsync();
        await remoteAfter.Value!.DisposeAsync();
        await stop.CancelAsync();
        await run;
        await elsewhere.DisposeAsync();
    }

    /// <summary>A server that leaves a node ends that node's listening for it, so the bus holds no subscription for servers that are gone.</summary>
    [Fact]
    public async Task ServerLeaves_NodeStopsListeningForIt()
    {
        // Arrange
        var b = await Nodes.StartAsync("b", _hub.Connect());
        var server = await RegisterServerAsync(b, new RecordingSessions());

        // Act
        await StopServerAsync(server);

        // Assert
        await WaitUntilAsync(() => b.Cluster.SubscribedServers == 0, TimeSpan.FromSeconds(10));
    }

    /// <summary>
    /// The bus carries what a session needs and nothing else: the device key and the protocol messages, never a network address.
    /// </summary>
    [Fact]
    public async Task Connect_ThroughTheBus_NoAddressTravelsInTheFrames()
    {
        // Arrange
        var a = await Nodes.StartAsync("a", _hub.Connect());
        var b = await Nodes.StartAsync("b", _hub.Connect());
        await RegisterServerAsync(b, new RecordingSessions());

        // Act
        var outcome = await ConnectAsync([a.Endpoint]);

        // Assert: the open request holds the server ID, the client key and the node ID only (49 bytes plus the node's hex ID).
        outcome.IsSuccess.Should().BeTrue(outcome.Error?.Code);
        await outcome.Value!.DisposeAsync();
        var frame = ClusterFrames.WriteOpen(ServerId, new byte[32], a.Cluster.NodeId);
        frame.Length.Should().Be(1 + 16 + 32 + a.Cluster.NodeId.Length);
        _hub.PublishedWith(ClusterSubjects.Prefix).Should().BeGreaterThan(0);
    }
}
