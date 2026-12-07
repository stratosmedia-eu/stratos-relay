// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.Configuration;
using Stratos.Relay.Protocol.Authority;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Authority;

/// <summary>
/// What a relay node trusts of the registration authority (SMRS-03.2 to 03.4): the configured authority keys, the newest verified
/// revocation list and federation allowlist. Everything is checked offline; the lists are kept in <c>{DataDir}/authority</c> so a
/// restart works without the authority. A list is replaced only by a verified one signed later.
/// </summary>
internal sealed partial class AuthorityTrust
{
    /// <summary>The file of the newest revocation list.</summary>
    public const string RevocationsFile = "revocations.json";

    /// <summary>The file of the newest federation allowlist.</summary>
    public const string FederationFile = "federation.json";

    private readonly RelayAuthorityKeys? _keys;
    private readonly RelayCertificateValidator? _validator;
    private readonly TimeProvider _timeProvider;
    private readonly bool _requireCurrentRevocations;
    private readonly string _folder;
    private readonly ILogger<AuthorityTrust> _logger;
    private readonly Lock _gate = new();
    private readonly LogThrottle _refusedLog;
    private RelayRevocationList? _revocations;
    private RelayFederationAllowlist? _allowlist;

    /// <summary>Creates the trust state and loads the stored lists.</summary>
    /// <param name="options">The relay options.</param>
    /// <param name="timeProvider">The clock.</param>
    /// <param name="logger">The logger.</param>
    /// <exception cref="InvalidOperationException">Thrown when <c>Relay:AuthorityKeys</c> is not a valid key list.</exception>
    public AuthorityTrust(RelayOptions options, TimeProvider timeProvider, ILogger<AuthorityTrust> logger)
    {
        _timeProvider = timeProvider;
        _logger = logger;
        _refusedLog = new LogThrottle(perMinute: 4, timeProvider);
        _requireCurrentRevocations = options.RequireCurrentRevocations;
        _folder = Path.Combine(options.GetDataDir(), "authority");
        if (string.IsNullOrWhiteSpace(options.AuthorityKeys))
        {
            return;
        }

        try
        {
            _keys = RelayAuthorityKeys.Parse(options.AuthorityKeys);
        }
        catch (ArgumentException)
        {
            throw new InvalidOperationException("Relay:AuthorityKeys must be 1 to 8 Ed25519 public keys in unpadded base64url, separated by commas.");
        }

        _validator = new RelayCertificateValidator(_keys, timeProvider);
        ReloadFiles();
    }

    /// <summary>Gets whether the relay trusts an authority (certificates required, federation by allowlist).</summary>
    public bool IsEnabled => _keys is not null;

    /// <summary>Gets the newest verified revocation list, or <c>null</c>.</summary>
    public RelayRevocationList? Revocations => Volatile.Read(ref _revocations);

    /// <summary>Gets the newest verified federation allowlist, or <c>null</c>.</summary>
    public RelayFederationAllowlist? Allowlist => Volatile.Read(ref _allowlist);

    /// <summary>Decides about a registration's certificate.</summary>
    /// <param name="text">The certificate's text form from the registration, or <c>null</c>.</param>
    /// <param name="serverId">The server ID whose signature verified.</param>
    /// <param name="serverKey">The key that signed the registration.</param>
    /// <returns><see cref="CertificateDecision.Accepted"/>, or why not.</returns>
    public CertificateDecision CheckCertificate(string? text, Guid serverId, ReadOnlySpan<byte> serverKey) =>
        CheckCertificate(text, serverId, serverKey, out _);

    /// <summary>Decides about a registration's certificate.</summary>
    /// <param name="text">The certificate's text form from the registration, or <c>null</c>.</param>
    /// <param name="serverId">The server ID whose signature verified.</param>
    /// <param name="serverKey">The key that signed the registration.</param>
    /// <param name="certificate">The parsed certificate when it was accepted; otherwise <c>null</c>.</param>
    /// <returns><see cref="CertificateDecision.Accepted"/>, or why not.</returns>
    public CertificateDecision CheckCertificate(string? text, Guid serverId, ReadOnlySpan<byte> serverKey, out RelayCertificate? certificate)
    {
        certificate = null;
        if (_validator is null)
        {
            return CertificateDecision.Accepted;
        }

        if (text is null)
        {
            return CertificateDecision.Missing;
        }

        if (!RelayCertificate.TryParse(text, out var parsed))
        {
            return CertificateDecision.Malformed;
        }

        var revocations = Revocations;
        if (_requireCurrentRevocations && (revocations is null || revocations.ExpiresAtMs <= _timeProvider.GetUtcNow().ToUnixTimeMilliseconds()))
        {
            return CertificateDecision.NoCurrentRevocations;
        }

        var decision = Decide(_validator.Check(parsed, serverId, serverKey, revocations));
        certificate = decision == CertificateDecision.Accepted ? parsed : null;
        return decision;
    }

    /// <summary>
    /// Checks a certificate a registered server was accepted with, against the lists and the clock as they are now (audit A13, M1).
    /// A missing or expired list does not end a registration even with <c>Relay:RequireCurrentRevocations</c>: that switch refuses
    /// new registrations, and an authority outage must not drop every connected server at once.
    /// </summary>
    /// <param name="certificate">The accepted certificate.</param>
    /// <returns><see cref="CertificateDecision.Accepted"/> while it still holds, or why not.</returns>
    public CertificateDecision CheckRegistered(RelayCertificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return _validator is null
            ? CertificateDecision.Accepted
            : Decide(_validator.Check(certificate, certificate.ServerId, certificate.ServerKey.Span, Revocations));
    }

    /// <summary>
    /// Tells whether a relay may get federation service from this node (SMRS-03.4): it must be on the newest allowlist with the
    /// identity key it proved it holds. No authority or no allowlist: nobody is admitted.
    /// </summary>
    /// <param name="relayId">The other relay's ID.</param>
    /// <param name="relayKey">Its Ed25519 identity key, 32 bytes.</param>
    /// <returns><c>true</c> when it is admitted.</returns>
    public bool IsAdmittedRelay(string relayId, ReadOnlySpan<byte> relayKey) => Allowlist?.IsAdmitted(relayId, relayKey) ?? false;

    /// <summary>Takes a revocation list when it verifies and is newer than the current one, and stores it.</summary>
    /// <param name="json">The signed document.</param>
    /// <returns><c>true</c> when the list was taken.</returns>
    public bool TryUpdateRevocations(ReadOnlySpan<byte> json)
    {
        if (_keys is null)
        {
            return false;
        }

        if (!RelayRevocationList.TryRead(json, _keys, out var list))
        {
            WarnRefused(RevocationsFile, "it is not signed by a key in Relay:AuthorityKeys, or it is damaged");
            return false;
        }

        lock (_gate)
        {
            if (!IsNewer(RevocationsFile, list.IssuedAtMs, _revocations?.IssuedAtMs))
            {
                return false;
            }

            Store(RevocationsFile, list.ToJson());
            Volatile.Write(ref _revocations, list);
        }

        LogRevocationsUpdated(list.Count);
        return true;
    }

    /// <summary>Takes a federation allowlist when it verifies and is newer than the current one, and stores it.</summary>
    /// <param name="json">The signed document.</param>
    /// <returns><c>true</c> when the list was taken.</returns>
    public bool TryUpdateAllowlist(ReadOnlySpan<byte> json)
    {
        if (_keys is null)
        {
            return false;
        }

        if (!RelayFederationAllowlist.TryRead(json, _keys, out var list))
        {
            WarnRefused(FederationFile, "it is not signed by a key in Relay:AuthorityKeys, or it is damaged");
            return false;
        }

        lock (_gate)
        {
            if (!IsNewer(FederationFile, list.IssuedAtMs, _allowlist?.IssuedAtMs))
            {
                return false;
            }

            Store(FederationFile, list.ToJson());
            Volatile.Write(ref _allowlist, list);
        }

        LogAllowlistUpdated(list.Count);
        return true;
    }

    /// <summary>Reads the stored lists again (the operator may place newer signed files there by hand).</summary>
    public void ReloadFiles()
    {
        if (_keys is null)
        {
            return;
        }

        if (TryReadFile(RevocationsFile) is { } revocations)
        {
            TryUpdateRevocations(revocations);
        }

        if (TryReadFile(FederationFile) is { } federation)
        {
            TryUpdateAllowlist(federation);
        }
    }

    /// <summary>Logs a warning when a list the relay holds is past its expiry (the authority was not reached in time).</summary>
    public void WarnWhenExpired()
    {
        var nowMs = _timeProvider.GetUtcNow().ToUnixTimeMilliseconds();
        if (Revocations is not { } revocations || revocations.ExpiresAtMs <= nowMs)
        {
            LogRevocationsNotCurrent();
        }

        if (Allowlist is not { } allowlist || allowlist.ExpiresAtMs <= nowMs)
        {
            LogAllowlistNotCurrent();
        }
    }

    private static CertificateDecision Decide(RelayCertificateCheck check) => check switch
    {
        RelayCertificateCheck.Valid => CertificateDecision.Accepted,
        RelayCertificateCheck.WrongServer => CertificateDecision.WrongServer,
        RelayCertificateCheck.NotYetValid => CertificateDecision.NotYetValid,
        RelayCertificateCheck.Expired => CertificateDecision.Expired,
        RelayCertificateCheck.Revoked => CertificateDecision.Revoked,
        _ => CertificateDecision.Untrusted,
    };

    // A list that is not taken is told to the operator with its reason (audit A13, A3): a node clock more than 5 minutes behind
    // refuses every list as "from the future", and nothing else would say why the lists never update. Not being newer is normal
    // (the same list, read again) and stays silent.
    private bool IsNewer(string name, long issuedAtMs, long? currentIssuedAtMs)
    {
        if (issuedAtMs > _timeProvider.GetUtcNow().ToUnixTimeMilliseconds() + Protocol.RelayProtocol.MaxClockSkewMs)
        {
            WarnRefused(name, "it is signed more than 5 minutes in the future; check this machine's clock");
            return false;
        }

        return currentIssuedAtMs is null || issuedAtMs > currentIssuedAtMs.Value;
    }

    private void WarnRefused(string name, string reason)
    {
        if (_refusedLog.TryAcquire())
        {
            LogListRefused(name, reason);
        }
    }

    private byte[]? TryReadFile(string name)
    {
        var path = Path.Combine(_folder, name);
        try
        {
            var info = new FileInfo(path);
            return info.Exists && info.Length <= 4 * 1024 * 1024 ? File.ReadAllBytes(path) : null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            LogFileUnreadable(name);
            return null;
        }
    }

    private void Store(string name, byte[] json)
    {
        try
        {
            Directory.CreateDirectory(_folder);
            var path = Path.Combine(_folder, name);
            var temporary = path + ".tmp";
            File.WriteAllBytes(temporary, json);
            File.Move(temporary, path, overwrite: true);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // The list still applies in memory; only a restart without the authority would miss it.
            LogFileUnwritable(name);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Authority revocation list updated: {Count} revoked certificates.")]
    private partial void LogRevocationsUpdated(int count);

    [LoggerMessage(Level = LogLevel.Information, Message = "Authority federation allowlist updated: {Count} admitted relays.")]
    private partial void LogAllowlistUpdated(int count);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The relay has no current revocation list from its authority; the newest one it has still applies.")]
    private partial void LogRevocationsNotCurrent();

    [LoggerMessage(Level = LogLevel.Warning, Message = "The relay has no current federation allowlist from its authority; the newest one it has still applies.")]
    private partial void LogAllowlistNotCurrent();

    [LoggerMessage(Level = LogLevel.Warning, Message = "The relay did not take the authority list {Name}: {Reason}.")]
    private partial void LogListRefused(string name, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The stored authority list {Name} cannot be read.")]
    private partial void LogFileUnreadable(string name);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The authority list {Name} cannot be stored.")]
    private partial void LogFileUnwritable(string name);
}
