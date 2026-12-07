// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Diagnostics.CodeAnalysis;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.RegistrationAuthority.Email;

/// <summary>
/// The one form of an e-mail address the authority accepts: a plain ASCII address (dot-atom local part, a host name with a dot),
/// at most 254 characters, lowercased. Anything else (quoted parts, comments, white space, line breaks) is refused, which also
/// keeps an address from ever adding a mail header.
/// </summary>
internal static class EmailAddresses
{
    private const string LocalSpecials = ".!#$%&'*+/=?^_`{|}~-";

    /// <summary>Checks and normalizes an address.</summary>
    /// <param name="text">The address as the owner typed it.</param>
    /// <param name="normalized">The lowercase address; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> when the address is in the accepted form.</returns>
    public static bool TryNormalize(string? text, [NotNullWhen(true)] out string? normalized)
    {
        normalized = null;
        if (text is null || text.Length is 0 or > 254)
        {
            return false;
        }

        var lower = text.ToLowerInvariant();
        var at = lower.IndexOf('@', StringComparison.Ordinal);
        if (at is < 1 or > 64 || lower.IndexOf('@', at + 1) >= 0)
        {
            return false;
        }

        var local = lower[..at];
        var domain = lower[(at + 1)..];
        if (local.StartsWith('.') || local.EndsWith('.') || local.Contains("..", StringComparison.Ordinal)
            || !local.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' || LocalSpecials.Contains(c, StringComparison.Ordinal))
            || !domain.Contains('.', StringComparison.Ordinal) || !RelayIds.IsValid(domain))
        {
            return false;
        }

        normalized = lower;
        return true;
    }
}
