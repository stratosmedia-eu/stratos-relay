// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.RegistrationAuthority.Data;

/// <summary>A request waiting for its e-mailed code.</summary>
/// <param name="RequestId">The request's ID.</param>
/// <param name="Kind"><see cref="Register"/> or <see cref="Revoke"/>.</param>
/// <param name="ServerId">The server ID.</param>
/// <param name="PublicKey">The key to certify (registration only).</param>
/// <param name="EmailHash">The keyed hash of the owner's address.</param>
/// <param name="CodeHash">The keyed hash of the code.</param>
/// <param name="ExpiresAtMs">When the code stops working.</param>
/// <param name="Attempts">Wrong codes so far.</param>
internal sealed record PendingRequest(Guid RequestId, string Kind, Guid ServerId, byte[]? PublicKey, byte[] EmailHash, byte[] CodeHash, long ExpiresAtMs, int Attempts)
{
    /// <summary>The kind of a registration.</summary>
    public const string Register = "register";

    /// <summary>The kind of a revocation.</summary>
    public const string Revoke = "revoke";
}
