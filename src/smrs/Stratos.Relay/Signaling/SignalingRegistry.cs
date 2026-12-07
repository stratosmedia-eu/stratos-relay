// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Net.WebSockets;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Signaling;

/// <summary>
/// The node's in-memory registry of registered servers (SMRS-02.1): no database for signaling, so a restart starts empty
/// and the servers' reconnects fill it again. One connection per server ID: a new registration replaces the older one
/// (a server that lost its connection without the relay noticing comes straight back; the key pin keeps out anyone else).
/// </summary>
/// <param name="timeProvider">The clock for session lifetimes.</param>
/// <param name="maxSessionsPerServer">The most open sessions one server may have, at least 1.</param>
/// <param name="sessionLifetime">How long a session lives; <c>null</c> means <see cref="RelayProtocol.SessionLifetimeMs"/>.</param>
internal sealed class SignalingRegistry(TimeProvider timeProvider, int maxSessionsPerServer, TimeSpan? sessionLifetime = null)
{
    private readonly ConcurrentDictionary<Guid, ServerLink> _servers = new();
    private readonly TimeSpan _sessionLifetime = sessionLifetime ?? TimeSpan.FromMilliseconds(RelayProtocol.SessionLifetimeMs);

    /// <summary>Gets the number of registered servers.</summary>
    public int Count => _servers.Count;

    /// <summary>Gets the IDs of the registered servers, as of now.</summary>
    public Guid[] ServerIds => [.. _servers.Keys];

    /// <summary>Raised when a server registered on this node (again, after a replaced connection): the cluster listens for its open requests.</summary>
    public event Action<Guid>? ServerRegistered;

    /// <summary>Raised when a server's last connection on this node ended: the cluster stops listening for it.</summary>
    public event Action<Guid>? ServerUnregistered;

    /// <summary>Registers a server's connection, replacing (and closing) an older one of the same server.</summary>
    /// <param name="link">The new connection.</param>
    /// <returns>A task that completes when the older connection, if any, was told and its sessions closed.</returns>
    public async Task RegisterAsync(ServerLink link)
    {
        ServerLink? previous = null;
        _servers.AddOrUpdate(link.ServerId, link, (_, old) =>
        {
            previous = old;
            return link;
        });

        if (previous is not null && !ReferenceEquals(previous, link))
        {
            var replaced = RelayMessageWriter.Write(RelayErrorMessage.From(new(RelayErrorCodes.Replaced, "The server registered again on another connection.")));
            await previous.Peer.CloseAsync(replaced, WebSocketCloseStatus.PolicyViolation).ConfigureAwait(false);
            await CloseSessionsAsync(previous).ConfigureAwait(false);
        }

        ServerRegistered?.Invoke(link.ServerId);
    }

    /// <summary>
    /// Ends the registration of every server a check refuses, with an error and a close; its read loop then ends and unregisters it,
    /// which closes its sessions (audit A13, M1). New connects stop at once: <see cref="TryFind"/> skips a closing connection.
    /// </summary>
    /// <param name="refused">Tells whether a registered server must go.</param>
    /// <param name="error">The error the servers are told.</param>
    /// <returns>How many registrations were ended.</returns>
    public async Task<int> CloseRefusedAsync(Func<ServerLink, bool> refused, RelayError error)
    {
        var message = RelayMessageWriter.Write(RelayErrorMessage.From(error));
        var closed = 0;
        foreach (var link in _servers.Values)
        {
            if (!link.Peer.IsClosing && refused(link))
            {
                await link.Peer.CloseAsync(message, WebSocketCloseStatus.PolicyViolation).ConfigureAwait(false);
                closed++;
            }
        }

        return closed;
    }

    /// <summary>Removes a server's connection when it ends, unless a newer one replaced it already, and closes its sessions.</summary>
    /// <param name="link">The ended connection.</param>
    /// <returns>A task that completes when the sessions' clients were told.</returns>
    public Task UnregisterAsync(ServerLink link)
    {
        if (_servers.TryRemove(KeyValuePair.Create(link.ServerId, link)))
        {
            ServerUnregistered?.Invoke(link.ServerId);
        }

        return CloseSessionsAsync(link);
    }

    /// <summary>
    /// Finds a registered server that allows a client key. Not registered and not allowed give the same answer, so the
    /// caller tells a stranger nothing (<see cref="RelayErrorCodes.NotAvailable"/>).
    /// </summary>
    /// <param name="serverId">The server the client asks for.</param>
    /// <param name="clientKey">The client's verified public key.</param>
    /// <param name="server">The server when found and allowed.</param>
    /// <returns><c>true</c> when found and allowed.</returns>
    public bool TryFind(Guid serverId, ReadOnlySpan<byte> clientKey, [NotNullWhen(true)] out ServerLink? server)
    {
        if (_servers.TryGetValue(serverId, out server) && !server.Peer.IsClosing && server.Allows(clientKey))
        {
            return true;
        }

        server = null;
        return false;
    }

    /// <summary>Opens a session between a server and a client connection, within the server's session limit.</summary>
    /// <param name="server">The server.</param>
    /// <param name="client">The client's connection, on this node or on another one.</param>
    /// <param name="clientKey">The client's public key, unpadded base64url.</param>
    /// <param name="session">The session when opened; its lifetime runs from now.</param>
    /// <returns><c>true</c> when opened; <c>false</c> when the server has too many open.</returns>
    public bool TryOpenSession(ServerLink server, ISignalPeer client, string clientKey, [NotNullWhen(true)] out SignalingSession? session)
    {
        session = new SignalingSession(RelaySessionIds.Create(), server, client, clientKey);
        if (!server.TryAddSession(session, maxSessionsPerServer))
        {
            session = null;
            return false;
        }

        session.StartExpiry(_sessionLifetime, timeProvider);
        return true;
    }

    private static async Task CloseSessionsAsync(ServerLink link)
    {
        foreach (var session in link.GetSessions())
        {
            await session.CloseAsync(SessionCloseReasons.Gone, SessionSide.Server).ConfigureAwait(false);
        }
    }
}
