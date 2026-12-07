// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.RegistrationAuthority.Email;

/// <summary>A plain-text e-mail of the authority. <see cref="ToString"/> prints nothing of it (the body holds a code).</summary>
/// <param name="To">The normalized recipient address.</param>
/// <param name="Subject">The subject line.</param>
/// <param name="Body">The plain-text body.</param>
public sealed record EmailMessage(string To, string Subject, string Body)
{
    /// <inheritdoc/>
    public override string ToString() => "EmailMessage";
}
