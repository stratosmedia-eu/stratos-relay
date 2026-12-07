// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Cluster;

/// <summary>The subjects of the cluster bus (<c>PROTOCOL.md</c>, section 14.2).</summary>
internal static class ClusterSubjects
{
    /// <summary>The prefix of every subject; the number is the cluster protocol's version.</summary>
    public const string Prefix = "stratos.relay.v1";

    /// <summary>The queue group of the nodes that hold a server: one of them gets each open request.</summary>
    public const string HoldersGroup = "holders";

    /// <summary>The subject of the signed revocation lists the nodes pass on.</summary>
    public const string Revocations = Prefix + ".revocations";

    /// <summary>The subject of the signed federation allowlists the nodes pass on.</summary>
    public const string Allowlist = Prefix + ".allowlist";

    /// <summary>Gets the subject a node holding a server listens on for open requests.</summary>
    /// <param name="serverId">The server's ID.</param>
    /// <returns>The subject.</returns>
    public static string Server(Guid serverId) => $"{Prefix}.server.{serverId:N}";

    /// <summary>Gets the subject of one token addressed to a node: an answer to its request, or the messages of one session.</summary>
    /// <param name="nodeId">The node's ID.</param>
    /// <param name="token">The request or session token.</param>
    /// <returns>The subject.</returns>
    public static string Node(string nodeId, string token) => $"{Prefix}.node.{nodeId}.{token}";

    /// <summary>Gets the subject a node listens on for everything addressed to it.</summary>
    /// <param name="nodeId">The node's ID.</param>
    /// <returns>The subject, with a last token wildcard.</returns>
    public static string NodeWildcard(string nodeId) => $"{Prefix}.node.{nodeId}.*";
}
