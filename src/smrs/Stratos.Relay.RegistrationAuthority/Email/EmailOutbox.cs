// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Threading.Channels;

namespace Stratos.Relay.RegistrationAuthority.Email;

/// <summary>
/// Sends the authority's e-mails in the background, so a request's answer never waits for the mail server and takes the same time
/// whether an e-mail goes out or not (a revocation request must not tell a stranger whether the address matched). Bounded: when
/// the queue is full the request is refused rather than queued without end. A message the transport cannot send (a bad address, a
/// failed STARTTLS or logon) is logged by its exception type and dropped: it never stops the loop or the host (audit A13, A4).
/// </summary>
/// <param name="sender">The mail transport.</param>
/// <param name="logger">The logger.</param>
internal sealed partial class EmailOutbox(IEmailSender sender, ILogger<EmailOutbox> logger) : BackgroundService
{
    private readonly Channel<EmailMessage> _queue = Channel.CreateBounded<EmailMessage>(new BoundedChannelOptions(1000)
    {
        FullMode = BoundedChannelFullMode.Wait,
        SingleReader = true,
    });

    /// <summary>Queues an e-mail.</summary>
    /// <param name="message">The e-mail.</param>
    /// <returns><c>false</c> when the queue is full.</returns>
    public bool TryQueue(EmailMessage message) => _queue.Writer.TryWrite(message);

    /// <inheritdoc/>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var message in _queue.Reader.ReadAllAsync(stoppingToken).ConfigureAwait(false))
        {
            try
            {
                await sender.SendAsync(message, stoppingToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is System.Net.Mail.SmtpException or IOException or InvalidOperationException
                or FormatException or ArgumentException or System.Security.Authentication.AuthenticationException
                || (exception is OperationCanceledException && !stoppingToken.IsCancellationRequested))
            {
                // The type only: an SMTP message can quote the recipient, which is personal data (D-25).
                LogSendFailed(exception.GetType().Name);
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "An e-mail of the authority could not be sent ({Reason}).")]
    private partial void LogSendFailed(string reason);
}
