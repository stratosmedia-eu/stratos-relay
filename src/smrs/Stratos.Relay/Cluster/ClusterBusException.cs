// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Cluster;

/// <summary>The cluster bus cannot be reached or refused an operation. The cluster features wait; local signaling goes on.</summary>
internal sealed class ClusterBusException : Exception
{
    /// <summary>Creates the exception.</summary>
    /// <param name="message">What failed; never a secret or an address of a peer.</param>
    /// <param name="inner">The bus client's exception.</param>
    public ClusterBusException(string message, Exception? inner = null)
        : base(message, inner)
    {
    }
}
