// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.RegistrationAuthority.Configuration;

/// <summary>The <c>Authority</c> configuration section. Read by key, never bound (D-43).</summary>
public sealed class AuthorityOptions
{
    /// <summary>The name of the configuration section.</summary>
    public const string SectionName = "Authority";

    /// <summary>
    /// Gets or sets the folder for everything the authority keeps on disk: the SQLite file and its two key files in
    /// <c>identity/</c>. Empty means the per-user application data folder, <c>Stratos/authority</c> below it.
    /// </summary>
    public string DataDir { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the authority's ID: its public host name in lowercase. Servers sign their requests for this name only
    /// (section 13.5). Required.
    /// </summary>
    public string AuthorityId { get; set; } = string.Empty;

    /// <summary>Gets or sets how long a certificate is valid, in days (D-06: one year).</summary>
    public int CertificateLifetimeDays { get; set; } = 365;

    /// <summary>
    /// Gets or sets how many days before its end a certificate may be renewed. Servers renew 30 days before (D-06); the window is
    /// a little wider so a server that was off for a while still renews.
    /// </summary>
    public int RenewalWindowDays { get; set; } = 45;

    /// <summary>Gets or sets how long a signed list is valid, in hours; nodes should fetch a newer one before.</summary>
    public int ListLifetimeHours { get; set; } = 24;

    /// <summary>Gets or sets how long an e-mailed code is valid, in minutes.</summary>
    public int CodeLifetimeMinutes { get; set; } = 15;

    /// <summary>Gets or sets how many requests one address (IPv6: its /64) may send per hour to the request endpoints.</summary>
    public int RequestsPerHourPerAddress { get; set; } = 30;

    /// <summary>Gets or sets how many codes one e-mail address may receive per day (stops the authority being used to flood an inbox).</summary>
    public int CodesPerDayPerEmail { get; set; } = 5;

    /// <summary>Gets or sets how many registration e-mails the authority sends per hour in total.</summary>
    public int EmailsPerHour { get; set; } = 500;

    /// <summary>
    /// Gets or sets how many revocation e-mails the authority sends per hour in total. A budget of its own, so registration traffic
    /// can never use up the owner's way to revoke a stolen identity (audit A13, M2).
    /// </summary>
    public int RevocationEmailsPerHour { get; set; } = 100;

    /// <summary>
    /// Gets or sets how many renewals one server ID may make per day (after its signatures verified). A lost answer is repeated at
    /// most a few times; this stops a stolen key from being used to hammer the database.
    /// </summary>
    public int RenewalsPerDayPerServer { get; set; } = 10;

    /// <summary>
    /// Gets or sets how many first certificates (registrations, not renewals) one server ID gets in 30 days, so cycling one ID
    /// through register and revoke is slow (audit A13, M3).
    /// </summary>
    public int RegistrationsPerServerPer30Days { get; set; } = 3;

    /// <summary>
    /// Gets or sets the reverse proxies whose <c>X-Forwarded-For</c> the authority believes: addresses or networks (CIDR), separated
    /// by commas. Empty (the default) trusts none, and the rate limits then count the connection's own address. Behind the TLS
    /// proxy the README prescribes, set it to the proxy's address, or every client shares one bucket (audit A13, H1).
    /// </summary>
    public string TrustedProxies { get; set; } = string.Empty;

    /// <summary>Gets or sets the SMTP server the operator's mail goes out through (no third-party mail API, D-25). Required.</summary>
    public string SmtpHost { get; set; } = string.Empty;

    /// <summary>Gets or sets the SMTP port (587, submission with STARTTLS, by default).</summary>
    public int SmtpPort { get; set; } = 587;

    /// <summary>Gets or sets the SMTP user name; empty sends without authentication.</summary>
    public string SmtpUserName { get; set; } = string.Empty;

    /// <summary>Gets or sets the SMTP password, from the environment or a secret; never logged.</summary>
    public string SmtpPassword { get; set; } = string.Empty;

    /// <summary>Gets or sets the sender address of the codes. Required.</summary>
    public string SmtpFrom { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets whether the connection to the SMTP server is upgraded with STARTTLS. Required unless the SMTP server is on this
    /// machine (a local mail relay).
    /// </summary>
    public bool SmtpStartTls { get; set; } = true;

    /// <summary>Gets the full path of the data folder.</summary>
    /// <returns>The configured folder, or the default one.</returns>
    public string GetDataDir() =>
        Path.GetFullPath(string.IsNullOrWhiteSpace(DataDir)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Stratos", "authority")
            : DataDir);
}
