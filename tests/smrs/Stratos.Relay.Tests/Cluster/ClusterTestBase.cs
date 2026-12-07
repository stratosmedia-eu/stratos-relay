// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using NSec.Cryptography;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Tests.Cluster;

/// <summary>What the cluster tests share: the keys, the servers' helpers and the waiting.</summary>
public abstract class ClusterTestBase : IAsyncLifetime
{
    private readonly List<(CancellationTokenSource Stop, Task Run, IAsyncDisposable Connection)> _servers = [];

    /// <summary>The server's identity key.</summary>
    protected Key ServerKey { get; } = Key.Create(SignatureAlgorithm.Ed25519);

    /// <summary>The client device's key.</summary>
    protected Key ClientKey { get; } = Key.Create(SignatureAlgorithm.Ed25519);

    /// <summary>The server's ID.</summary>
    protected Guid ServerId { get; } = Guid.CreateVersion7();

    /// <summary>The nodes of the test cluster.</summary>
    internal ClusterNodes Nodes { get; } = new();

    /// <summary>Gets the test's cancellation token.</summary>
    protected static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Gets the client key's text form.</summary>
    protected string ClientPublicKey => RelayEncoding.Encode(ClientKey.PublicKey.Export(KeyBlobFormat.RawPublicKey));

    /// <inheritdoc/>
    public virtual ValueTask InitializeAsync() => ValueTask.CompletedTask;

    /// <inheritdoc/>
    public virtual async ValueTask DisposeAsync()
    {
        foreach (var (stop, run, connection) in _servers)
        {
            await stop.CancelAsync();
            await run;
            await connection.DisposeAsync();
            stop.Dispose();
        }

        await Nodes.DisposeAsync();
        ServerKey.Dispose();
        ClientKey.Dispose();
        GC.SuppressFinalize(this);
    }

    /// <summary>Registers the server on one node through the server-side helper and waits until the node can serve it to this client.</summary>
    /// <param name="node">The node.</param>
    /// <param name="sessions">The server's session handler for that node.</param>
    /// <param name="allowClient">Whether the client key is on the server's list.</param>
    /// <param name="expectBus">Whether to wait for the node to listen for the server on the bus; <c>false</c> for a node whose bus is down.</param>
    /// <returns>The server's connection to the node.</returns>
    internal async Task<RelayServerConnection> RegisterServerAsync(TestNode node, RecordingSessions sessions, bool allowClient = true, bool expectBus = true)
    {
        var connection = new RelayServerConnection(new RelayServerSettings(node.Uri, node.RelayId, ServerId), ServerKey, sessions);
        sessions.Connection = connection;
        await connection.SetAllowedClientsAsync(allowClient ? [ClientPublicKey] : [], Ct);
        var stop = new CancellationTokenSource();
        _servers.Add((stop, connection.RunAsync(stop.Token), connection));
        await WaitUntilAsync(() => connection.IsRegistered, TimeSpan.FromSeconds(10));
        if (allowClient)
        {
            await WaitUntilAsync(() => node.Registry.TryFind(ServerId, ClientKey.PublicKey.Export(KeyBlobFormat.RawPublicKey), out _), TimeSpan.FromSeconds(10));
        }

        if (expectBus)
        {
            await WaitUntilAsync(() => node.Cluster.SubscribedServers >= 1, TimeSpan.FromSeconds(10));
        }

        return connection;
    }

    /// <summary>Stops a server's registration for good: its reconnect loop ends, so the node does not see it come back.</summary>
    /// <param name="connection">The connection <see cref="RegisterServerAsync"/> returned.</param>
    /// <returns>A task that completes when the server is gone.</returns>
    internal async Task StopServerAsync(RelayServerConnection connection)
    {
        var index = _servers.FindIndex(server => ReferenceEquals(server.Connection, connection));
        var (stop, run, _) = _servers[index];
        await stop.CancelAsync();
        await run;
        await connection.DisposeAsync();
    }

    /// <summary>Waits for a condition, failing the test when it does not hold in time.</summary>
    /// <param name="condition">The condition.</param>
    /// <param name="timeout">How long to wait.</param>
    /// <returns>A task that completes when the condition holds.</returns>
    protected static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var start = TimeProvider.System.GetTimestamp();
        while (!condition())
        {
            TimeProvider.System.GetElapsedTime(start).Should().BeLessThan(timeout, "the condition should hold by then");
            await Task.Delay(25, Ct);
        }
    }

    /// <summary>One candidate for the client's offers.</summary>
    protected static RelayCandidate[] Candidates() => [new(RelayCandidateKinds.Host, "127.0.0.1", 40000)];
}
