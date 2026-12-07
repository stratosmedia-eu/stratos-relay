// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Diagnostics.CodeAnalysis;
using Stratos.Relay.Protocol;
using Stratos.Relay.Protocol.Authority;

namespace Stratos.Relay.Signaling;

/// <summary>
/// A registered server in the node's in-memory registry: its connection, the client keys it allows, and its open sessions.
/// Nothing of it is stored; a relay restart forgets it and the server registers again (SMRS-02.1).
/// </summary>
/// <param name="serverId">The server's ID.</param>
/// <param name="peer">The server's connection.</param>
/// <param name="keyBudget">The relay-wide budget of allowed client keys, or <c>null</c> for none.</param>
/// <param name="certificate">
/// The certificate the registration was accepted with, or <c>null</c> on a relay without an authority. Kept so the relay can end
/// the registration when the certificate is revoked or runs out while the server stays connected (audit A13, M1).
/// </param>
internal sealed class ServerLink(Guid serverId, PeerLink peer, ClientKeyBudget? keyBudget = null, RelayCertificate? certificate = null)
{
    private readonly Lock _gate = new();
    private readonly AllowedClientKeys _clients = new(keyBudget);
    private readonly Dictionary<string, SignalingSession> _sessions = new(StringComparer.Ordinal);

    /// <summary>Gets the server's ID.</summary>
    public Guid ServerId { get; } = serverId;

    /// <summary>Gets the server's connection.</summary>
    public PeerLink Peer { get; } = peer;

    /// <summary>Gets the certificate the registration was accepted with, or <c>null</c> without an authority.</summary>
    public RelayCertificate? Certificate { get; } = certificate;

    /// <summary>Applies a change to the allowed client keys.</summary>
    /// <param name="change">The server's message.</param>
    /// <param name="error">The reason when refused; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> when applied.</returns>
    public bool TryApplyClients(ServerClients change, [NotNullWhen(false)] out RelayError? error)
    {
        lock (_gate)
        {
            return _clients.TryApply(change, out error);
        }
    }

    /// <summary>Forgets the allowed client keys and returns them to the relay's budget; called once the server has left.</summary>
    public void ReleaseClients()
    {
        lock (_gate)
        {
            _clients.Clear();
        }
    }

    /// <summary>Checks whether the server allows a client key.</summary>
    /// <param name="clientKey">The client's public key.</param>
    /// <returns><c>true</c> when allowed.</returns>
    public bool Allows(ReadOnlySpan<byte> clientKey)
    {
        lock (_gate)
        {
            return _clients.Contains(clientKey);
        }
    }

    /// <summary>
    /// Adds a session unless the server has <paramref name="max"/> open already, or the session's client key has
    /// <see cref="RelayProtocol.MaxSessionsPerClient"/> open: one key on the list cannot take every slot (audit A7, L1).
    /// </summary>
    /// <param name="session">The new session.</param>
    /// <param name="max">The most open sessions per server.</param>
    /// <returns><c>true</c> when added.</returns>
    public bool TryAddSession(SignalingSession session, int max)
    {
        lock (_gate)
        {
            if (_sessions.Count >= max)
            {
                return false;
            }

            var ofThisClient = 0;
            foreach (var open in _sessions.Values)
            {
                if (string.Equals(open.ClientKey, session.ClientKey, StringComparison.Ordinal))
                {
                    ofThisClient++;
                }
            }

            return ofThisClient < RelayProtocol.MaxSessionsPerClient && _sessions.TryAdd(session.Id, session);
        }
    }

    /// <summary>Finds an open session of this server.</summary>
    /// <param name="id">The session ID.</param>
    /// <param name="session">The session when open.</param>
    /// <returns><c>true</c> when found.</returns>
    public bool TryGetSession(string id, [NotNullWhen(true)] out SignalingSession? session)
    {
        lock (_gate)
        {
            return _sessions.TryGetValue(id, out session);
        }
    }

    /// <summary>Forgets a closed session.</summary>
    /// <param name="id">The session ID.</param>
    public void RemoveSession(string id)
    {
        lock (_gate)
        {
            _sessions.Remove(id);
        }
    }

    /// <summary>Gets the open sessions, to close them when the server goes away.</summary>
    /// <returns>A copy of the list.</returns>
    public SignalingSession[] GetSessions()
    {
        lock (_gate)
        {
            return [.. _sessions.Values];
        }
    }
}
