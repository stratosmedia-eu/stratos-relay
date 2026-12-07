// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Stratos.Relay.Cluster;
using Stratos.Relay.Protocol;
using Stratos.Relay.Signaling;
using Stratos.Relay.Tests.Database;

namespace Stratos.Relay.Tests.Cluster;

/// <summary>Starts relay nodes in this process that form a cluster over a bus the test supplies, and stops them again.</summary>
internal sealed class ClusterNodes : IAsyncDisposable
{
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"relay-cluster-{Guid.CreateVersion7():N}");
    private readonly List<TestNode> _nodes = [];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Starts a node with its own host name, port and data folder.</summary>
    /// <param name="name">A short name; the node's relay ID is <c>{name}.relay.test.example.org</c>.</param>
    /// <param name="bus">The bus the node uses (an in-memory one, or NATS through <see cref="NatsClusterBus"/>).</param>
    /// <param name="settings">More <c>--Relay:…</c> settings, or <c>null</c>.</param>
    /// <param name="logs">A logger provider to add to the node, or <c>null</c>.</param>
    /// <returns>The running node.</returns>
    public async Task<TestNode> StartAsync(string name, IClusterBus bus, IReadOnlyList<string>? settings = null, ILoggerProvider? logs = null)
    {
        var relayId = $"{name}.relay.test.example.org";
        List<string> all = ["--Relay:ClusterNatsUrl=nats://cluster.test.invalid:4222", "--Relay:ClusterOpenTimeoutMs=2000"];
        if (settings is not null)
        {
            all.AddRange(settings);
        }

        var app = RelayHosts.Build("sqlite", null, Path.Combine(_dataDir, name), relayId, builder =>
            {
                builder.Services.AddSingleton(bus);
                if (logs is not null)
                {
                    builder.Logging.AddProvider(logs);
                }
            },
            all);
        await RelayHost.MigrateAsync(app, Ct);
        await app.StartAsync(Ct);
        var node = new TestNode(relayId, app, new Uri(app.Urls.First().Replace("http://", "ws://", StringComparison.Ordinal) + RelaySignalingEndpoint.Path), bus);
        _nodes.Add(node);
        return node;
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        foreach (var node in _nodes)
        {
            await node.KillAsync();
        }

        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }
}

/// <summary>One running node of a test cluster.</summary>
/// <param name="RelayId">The node's relay ID (what clients sign for).</param>
/// <param name="App">The host.</param>
/// <param name="Uri">The node's signaling endpoint.</param>
/// <param name="Bus">The node's connection to the bus.</param>
internal sealed record TestNode(string RelayId, WebApplication App, Uri Uri, IClusterBus Bus)
{
    private int _killed;

    /// <summary>Gets the node's cluster part.</summary>
    public ClusterNode Cluster => App.Services.GetRequiredService<ClusterNode>();

    /// <summary>Gets the node's registry of servers.</summary>
    public SignalingRegistry Registry => App.Services.GetRequiredService<SignalingRegistry>();

    /// <summary>Gets the node as an entry of a client's failover list.</summary>
    public RelayEndpoint Endpoint => new(Uri, RelayId);

    /// <summary>Stops the node and takes it off the bus, like a killed process. Safe to call twice.</summary>
    /// <returns>A task that completes when the node is gone.</returns>
    public async Task KillAsync()
    {
        if (Interlocked.Exchange(ref _killed, 1) != 0)
        {
            return;
        }

        await App.StopAsync(CancellationToken.None);
        await Bus.DisposeAsync();
        await App.DisposeAsync();
    }
}
