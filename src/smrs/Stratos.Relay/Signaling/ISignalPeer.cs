// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net.WebSockets;

namespace Stratos.Relay.Signaling;

/// <summary>
/// What a session needs of the client it serves: a connection on this node (<see cref="PeerLink"/>), or one on another node of the
/// cluster, reached through the bus (<c>RemoteClientPeer</c>, SMRS-05).
/// </summary>
internal interface ISignalPeer
{
    /// <summary>Gets whether a close was started.</summary>
    bool IsClosing { get; }

    /// <summary>Sends one message unless the peer is closing.</summary>
    /// <param name="message">The UTF-8 bytes.</param>
    /// <returns><c>true</c> when sent.</returns>
    Task<bool> SendAsync(byte[] message);

    /// <summary>Starts the close once: the last message when given, then the close.</summary>
    /// <param name="lastMessage">The message to send before the close, or <c>null</c>.</param>
    /// <param name="status">The close code.</param>
    /// <returns>A task that completes when the close was started.</returns>
    Task CloseAsync(byte[]? lastMessage, WebSocketCloseStatus status);
}
