// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Cluster;

/// <summary>A message received from the cluster bus.</summary>
/// <param name="Subject">The subject it was published on.</param>
/// <param name="Data">The payload.</param>
/// <param name="ReplyTo">The subject to answer on, or <c>null</c>.</param>
internal readonly record struct ClusterMessage(string Subject, byte[] Data, string? ReplyTo)
{
    /// <summary>Gets the last token of the subject (after the last dot).</summary>
    public string LastToken => Subject[(Subject.LastIndexOf('.') + 1)..];
}
