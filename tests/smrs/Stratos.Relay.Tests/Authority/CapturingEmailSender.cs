// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Stratos.Relay.RegistrationAuthority.Email;

namespace Stratos.Relay.Tests.Authority;

/// <summary>The fake <see cref="IEmailSender"/> of the tests: keeps every e-mail in memory.</summary>
internal sealed partial class CapturingEmailSender : IEmailSender
{
    private readonly ConcurrentQueue<EmailMessage> _sent = new();

    /// <summary>Gets the e-mails sent so far.</summary>
    public IReadOnlyCollection<EmailMessage> Sent => _sent;

    /// <inheritdoc/>
    public Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        _sent.Enqueue(message);
        return Task.CompletedTask;
    }

    /// <summary>Waits for the <paramref name="count"/>-th e-mail to an address and returns its code.</summary>
    /// <param name="to">The recipient.</param>
    /// <param name="count">Which e-mail to that address, from 1.</param>
    /// <returns>The 6-digit code.</returns>
    public async Task<string> WaitForCodeAsync(string to, int count = 1)
    {
        for (var i = 0; i < 200; i++)
        {
            var mails = _sent.Where(mail => mail.To == to).ToArray();
            if (mails.Length >= count)
            {
                return Code().Match(mails[count - 1].Body).Groups[1].Value;
            }

            await Task.Delay(25, TestContext.Current.CancellationToken);
        }

        throw new TimeoutException("No e-mail arrived.");
    }

    /// <summary>Waits for the <paramref name="count"/>-th e-mail to an address and returns the request ID printed in it.</summary>
    /// <param name="to">The recipient.</param>
    /// <param name="count">Which e-mail to that address, from 1.</param>
    /// <returns>The request ID the e-mail names.</returns>
    public async Task<string> WaitForRequestIdAsync(string to, int count = 1)
    {
        await WaitForCodeAsync(to, count);
        var mails = _sent.Where(mail => mail.To == to).ToArray();
        return RequestId().Match(mails[count - 1].Body).Groups[1].Value;
    }

    [GeneratedRegex(@"^\s+(\d{6})$", RegexOptions.Multiline)]
    private static partial Regex Code();

    [GeneratedRegex(@"^Request ID: ([0-9a-f-]{36})$", RegexOptions.Multiline)]
    private static partial Regex RequestId();
}
