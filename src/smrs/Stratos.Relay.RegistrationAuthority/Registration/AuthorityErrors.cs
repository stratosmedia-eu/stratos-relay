// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Core.Results;

namespace Stratos.Relay.RegistrationAuthority.Registration;

/// <summary>The errors of the authority's use cases. Messages never repeat an address, a key or a code.</summary>
internal static class AuthorityErrors
{
    /// <summary>A field is missing or out of its form.</summary>
    public static readonly Error Malformed = Error.Validation("authority.malformed", "The request is not valid.");

    /// <summary>The e-mail address is not in the accepted form.</summary>
    public static readonly Error BadEmail = Error.Validation("authority.email_invalid", "The e-mail address is not a plain address the authority accepts.");

    /// <summary>The server's clock is too far off.</summary>
    public static readonly Error ClockSkew = Error.Validation("authority.clock_skew", "The server's clock is more than 5 minutes from the authority's.");

    /// <summary>A signature does not verify.</summary>
    public static readonly Error BadSignature = Error.Unauthorized("authority.signature_invalid", "The signature does not verify.");

    /// <summary>The server ID has a live certificate, or belongs to another address.</summary>
    public static readonly Error Registered = Error.Conflict("authority.registered", "This server ID is registered; renew its certificate, or revoke it first.");

    /// <summary>
    /// The code is wrong, or the request does not exist, expired or was used up. One answer for all, so confirming the request ID of
    /// a revocation whose address did not match looks the same as a wrong code (section 13.5).
    /// </summary>
    public static readonly Error CodeRefused = Error.Validation("authority.code_refused", "The code is wrong or the request has expired.");

    /// <summary>The certificate is not one this authority issued.</summary>
    public static readonly Error UnknownCertificate = Error.NotFound("authority.certificate_unknown", "The certificate is not one this authority issued.");

    /// <summary>The certificate is revoked or expired; the owner registers again.</summary>
    public static readonly Error NotRenewable = Error.Forbidden("authority.certificate_not_renewable", "The certificate is revoked or expired; register the server again.");

    /// <summary>The certificate is not yet in its renewal window.</summary>
    public static readonly Error TooEarly = Error.Unprocessable("authority.renewal_too_early", "The certificate is not in its renewal window yet.");

    /// <summary>The certificate was renewed already, with another key.</summary>
    public static readonly Error RenewedAlready = Error.Conflict("authority.renewed", "The certificate was renewed already.");

    /// <summary>The authority holds as many certificates as its revocation list can safely name.</summary>
    public static readonly Error AtCapacity = Error.RateLimited("authority.at_capacity", "The authority cannot take new registrations now; try again later.");

    /// <summary>The server ID got its share of first certificates in the last 30 days.</summary>
    public static readonly Error RegisteredTooOften = Error.RateLimited("authority.registered_too_often", "This server ID was registered too often lately; try again later.");

    /// <summary>A rate limit was reached.</summary>
    public static readonly Error RateLimited = Error.RateLimited("authority.rate_limited", "Too many requests; try again later.");
}
