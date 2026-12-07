// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.RegistrationAuthority.Email;

/// <summary>Sends the authority's e-mails (SMRS-03.1). Production: <see cref="SmtpEmailSender"/>; tests use a fake.</summary>
public interface IEmailSender
{
    /// <summary>Sends one plain-text e-mail.</summary>
    /// <param name="message">The e-mail.</param>
    /// <param name="cancellationToken">Token to cancel the send.</param>
    /// <returns>A task that completes when the mail server took the e-mail.</returns>
    Task SendAsync(EmailMessage message, CancellationToken cancellationToken);
}
