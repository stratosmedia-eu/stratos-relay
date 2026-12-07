// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Authority;

/// <summary>What the relay decided about a registration's certificate (section 13.6). Logged at debug level only.</summary>
internal enum CertificateDecision
{
    /// <summary>The certificate is valid; the server may register.</summary>
    Accepted,

    /// <summary>The registration has no certificate.</summary>
    Missing,

    /// <summary>The certificate is not in its exact form.</summary>
    Malformed,

    /// <summary>Not signed by a trusted authority key.</summary>
    Untrusted,

    /// <summary>For another server ID or key.</summary>
    WrongServer,

    /// <summary>Not valid yet.</summary>
    NotYetValid,

    /// <summary>Expired.</summary>
    Expired,

    /// <summary>On the revocation list.</summary>
    Revoked,

    /// <summary><c>Relay:RequireCurrentRevocations</c> is on and the relay has no current revocation list.</summary>
    NoCurrentRevocations,
}
