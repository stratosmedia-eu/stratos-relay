// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net.WebSockets;

namespace Stratos.Relay.Cluster;

/// <summary>
/// A client whose connection is on another node of the cluster (SMRS-05), as the session on the node that holds the server sees
/// it: what the session sends to the client goes through the bus to the node the client is connected to, which writes it to
/// the client's socket; the close likewise.
/// </summary>
/// <param name="node">This node.</param>
/// <param name="clientNode">The node the client is connected to.</param>
internal sealed class RemoteClientPeer(ClusterNode node, string clientNode) : Signaling.ISignalPeer
{
    private int _closing;

    /// <summary>Gets or sets the session this peer serves; set once, right after the session opened.</summary>
    public string SessionId { get; set; } = string.Empty;

    /// <inheritdoc/>
    public bool IsClosing => Volatile.Read(ref _closing) != 0;

    /// <inheritdoc/>
    public async Task<bool> SendAsync(byte[] message)
    {
        if (IsClosing)
        {
            return false;
        }

        return await node.TryPublishAsync(ClusterSubjects.Node(clientNode, SessionId), ClusterFrames.Write(ClusterFrames.Down, message)).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async Task CloseAsync(byte[]? lastMessage, WebSocketCloseStatus status)
    {
        if (Interlocked.Exchange(ref _closing, 1) != 0)
        {
            return;
        }

        await node.TryPublishAsync(ClusterSubjects.Node(clientNode, SessionId), ClusterFrames.Write(ClusterFrames.DownClose, lastMessage ?? [])).ConfigureAwait(false);
        node.EndStream(SessionId);
    }
}
