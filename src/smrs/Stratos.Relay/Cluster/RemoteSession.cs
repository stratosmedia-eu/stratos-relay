// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Cluster;

/// <summary>
/// A session this node's client has with a server on another node (SMRS-05): the client's messages go up through the bus to the node
/// that holds the server, whose session logic does everything; its answers come back down (<see cref="ClusterNode"/> writes them to
/// the client).
/// </summary>
internal sealed class RemoteSession
{
    private readonly ClusterNode _node;
    private readonly string _holdingNode;
    private int _ended;

    /// <summary>Creates the handle; <see cref="ClusterNode.OpenRemoteAsync"/> does.</summary>
    /// <param name="node">This node.</param>
    /// <param name="holdingNode">The node that holds the server.</param>
    /// <param name="id">The session ID the holding node gave.</param>
    public RemoteSession(ClusterNode node, string holdingNode, string id)
    {
        _node = node;
        _holdingNode = holdingNode;
        Id = id;
    }

    /// <summary>Gets the session ID.</summary>
    public string Id { get; }

    /// <summary>Passes a client's message up to the session.</summary>
    /// <param name="message">The checked message.</param>
    /// <returns><c>true</c> when the bus took it.</returns>
    public Task<bool> SendUpAsync(byte[] message) =>
        _node.TryPublishAsync(ClusterSubjects.Node(_holdingNode, Id), ClusterFrames.Write(ClusterFrames.Up, message));

    /// <summary>The client's connection ended: the session ends on the holding node (once).</summary>
    /// <returns>A task that completes when the bus took the notice.</returns>
    public async Task EndAsync()
    {
        if (Interlocked.Exchange(ref _ended, 1) != 0)
        {
            return;
        }

        _node.EndStream(Id);
        await _node.TryPublishAsync(ClusterSubjects.Node(_holdingNode, Id), [ClusterFrames.UpGone]).ConfigureAwait(false);
    }
}
