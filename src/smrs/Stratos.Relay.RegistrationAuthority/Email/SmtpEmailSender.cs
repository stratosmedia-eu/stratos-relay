// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.Mail;
using Stratos.Relay.RegistrationAuthority.Configuration;

namespace Stratos.Relay.RegistrationAuthority.Email;

/// <summary>
/// Sends through the SMTP server the operator configured (D-25: no third-party mail API), with STARTTLS unless that server is on
/// this machine. Uses the framework's <see cref="SmtpClient"/>, so the authority adds no mail package.
/// </summary>
internal sealed class SmtpEmailSender : IEmailSender
{
    private readonly AuthorityOptions _options;
    private readonly MailAddress _from;

    /// <summary>Checks the settings.</summary>
    /// <param name="options">The authority options.</param>
    /// <exception cref="InvalidOperationException">Thrown when a setting is missing or unsafe.</exception>
    public SmtpEmailSender(AuthorityOptions options)
    {
        if (string.IsNullOrWhiteSpace(options.SmtpHost) || options.SmtpPort is < 1 or > IPEndPoint.MaxPort)
        {
            throw new InvalidOperationException("Authority:SmtpHost and Authority:SmtpPort must name the operator's SMTP server.");
        }

        if (!EmailAddresses.TryNormalize(options.SmtpFrom, out var from))
        {
            throw new InvalidOperationException("Authority:SmtpFrom must be a plain e-mail address.");
        }

        if (!options.SmtpStartTls && !IsLocal(options.SmtpHost))
        {
            throw new InvalidOperationException("Authority:SmtpStartTls may be off only for an SMTP server on this machine.");
        }

        _options = options;
        _from = new MailAddress(from);
    }

    /// <inheritdoc/>
    public async Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(message);
        using var client = new SmtpClient(_options.SmtpHost, _options.SmtpPort)
        {
            EnableSsl = _options.SmtpStartTls,
            DeliveryMethod = SmtpDeliveryMethod.Network,
            Timeout = 30_000,
        };
        if (!string.IsNullOrEmpty(_options.SmtpUserName))
        {
            client.Credentials = new NetworkCredential(_options.SmtpUserName, _options.SmtpPassword);
        }

        using var mail = new MailMessage(_from, new MailAddress(message.To))
        {
            Subject = message.Subject,
            Body = message.Body,
            IsBodyHtml = false,
        };
        await client.SendMailAsync(mail, cancellationToken).ConfigureAwait(false);
    }

    private static bool IsLocal(string host) =>
        string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) || (IPAddress.TryParse(host, out var address) && IPAddress.IsLoopback(address));
}
