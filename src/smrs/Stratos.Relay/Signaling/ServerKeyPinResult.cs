// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Signaling;

/// <summary>What the key pin says about a verified registration.</summary>
internal enum ServerKeyPinResult
{
    /// <summary>The server ID was new; its key is pinned now.</summary>
    Pinned,

    /// <summary>The server ID is pinned to this same key.</summary>
    Matched,

    /// <summary>The server ID is pinned to another key; the registration is refused.</summary>
    Mismatch,

    /// <summary>The server ID is new, but the caller refused to pin it (the per-address limit); nothing was written.</summary>
    NewPinRefused,
}
