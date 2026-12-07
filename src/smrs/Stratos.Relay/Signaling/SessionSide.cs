// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Signaling;

/// <summary>The two peers of a <see cref="SignalingSession"/>.</summary>
internal enum SessionSide
{
    /// <summary>The client that asked for the server.</summary>
    Client,

    /// <summary>The registered server.</summary>
    Server,
}
