// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using NSec.Cryptography;
using Stratos.Core.Results;
using Stratos.Relay.Protocol;
using Stratos.Relay.Protocol.Authority;
using Stratos.Relay.RegistrationAuthority.Configuration;
using Stratos.Relay.RegistrationAuthority.Data;
using Stratos.Relay.RegistrationAuthority.Email;
using Stratos.Relay.RegistrationAuthority.Keys;

namespace Stratos.Relay.RegistrationAuthority.Registration;

/// <summary>
/// The authority's use cases (SMRS-03.1, 03.3; PROTOCOL.md section 13.5): registration with an e-mailed code, renewal signed by the
/// current key, revocation by the owner's e-mail, operator commands, and the two signed lists. The owner's address is kept only as
/// a keyed hash; the e-mail goes out through the outbox and is never stored.
/// </summary>
internal sealed partial class AuthorityService : IDisposable
{
    /// <summary>The most wrong codes a request takes before it is gone.</summary>
    public const int MaxCodeAttempts = 5;

    /// <summary>
    /// Registrations are refused once this many certificates are unexpired (90 % of what a signed revocation list holds). Every
    /// unexpired certificate could be revoked, so below this the list can always be signed (audit A13, M3); a larger list format is a
    /// later question.
    /// </summary>
    public const int CertificateCapacity = RelayRevocationList.MaxEntries / 10 * 9;

    private static readonly TimeSpan ListCacheLifetime = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan RegistrationPeriod = TimeSpan.FromDays(30);

    private readonly AuthorityStore _store;
    private readonly AuthorityKeyFiles _keys;
    private readonly EmailOutbox _outbox;
    private readonly AuthorityOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<AuthorityService> _logger;
    private readonly PartitionedRateLimiter<string> _codesPerEmail;
    private readonly PartitionedRateLimiter<Guid> _renewalsPerServer;
    private readonly RateLimiter _emailsTotal;
    private readonly RateLimiter _revocationEmailsTotal;
    private readonly SemaphoreSlim _listGate = new(1, 1);
    private (RelayRevocationList List, byte[] Json, long SignedAt)? _revocations;
    private (RelayFederationAllowlist List, byte[] Json, long SignedAt)? _allowlist;
    private long _lastIssuedAtMs;
    private long _lastFullLogAt;

    /// <summary>Creates the service.</summary>
    /// <param name="store">The data access.</param>
    /// <param name="keys">The authority's keys.</param>
    /// <param name="outbox">The e-mail queue.</param>
    /// <param name="options">The authority options.</param>
    /// <param name="timeProvider">The clock.</param>
    /// <param name="logger">The logger.</param>
    public AuthorityService(AuthorityStore store, AuthorityKeyFiles keys, EmailOutbox outbox, AuthorityOptions options, TimeProvider timeProvider, ILogger<AuthorityService> logger)
    {
        _store = store;
        _keys = keys;
        _outbox = outbox;
        _options = options;
        _timeProvider = timeProvider;
        _logger = logger;
        _codesPerEmail = PartitionedRateLimiter.Create<string, string>(email => RateLimitPartition.GetFixedWindowLimiter(email, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = Math.Max(1, options.CodesPerDayPerEmail),
            Window = TimeSpan.FromDays(1),
            QueueLimit = 0,
        }));
        _emailsTotal = new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
        {
            PermitLimit = Math.Max(1, options.EmailsPerHour),
            Window = TimeSpan.FromHours(1),
            QueueLimit = 0,
        });
        _revocationEmailsTotal = new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
        {
            PermitLimit = Math.Max(1, options.RevocationEmailsPerHour),
            Window = TimeSpan.FromHours(1),
            QueueLimit = 0,
        });
        _renewalsPerServer = PartitionedRateLimiter.Create<Guid, Guid>(serverId => RateLimitPartition.GetFixedWindowLimiter(serverId, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = Math.Max(1, options.RenewalsPerDayPerServer),
            Window = TimeSpan.FromDays(1),
            QueueLimit = 0,
        }));
    }

    private long NowMs => _timeProvider.GetUtcNow().ToUnixTimeMilliseconds();

    /// <summary>Starts a registration: checks the server's signature and e-mails a code to the owner.</summary>
    /// <param name="request">The signed request.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The request's ID, to confirm with the code.</returns>
    public async Task<Result<Guid>> RequestRegistrationAsync(AuthorityRegistrationRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!RelayServerIds.TryParse(request.ServerId, out var serverId)
            || !RelayEncoding.TryDecodeExact(request.PublicKey, RelayRegistrationTranscript.PublicKeyBytes, out var publicKey)
            || !RelayEncoding.TryDecodeExact(request.Signature, SignatureAlgorithm.Ed25519.SignatureSize, out var signature))
        {
            return AuthorityErrors.Malformed;
        }

        if (!EmailAddresses.TryNormalize(request.Email, out var email))
        {
            return AuthorityErrors.BadEmail;
        }

        if (!IsFresh(request.TimestampMs))
        {
            return AuthorityErrors.ClockSkew;
        }

        var transcript = AuthorityRequestSigner.RegistrationTranscript(_options.AuthorityId, serverId, publicKey, request.Email, request.TimestampMs);
        if (!Verify(publicKey, transcript, signature))
        {
            return AuthorityErrors.BadSignature;
        }

        var emailHash = HashEmail(email);
        var nowMs = NowMs;
        if (await _store.GetEmailHashAsync(serverId, cancellationToken).ConfigureAwait(false) is { } stored
            && !AuthorityStore.IsReleased(stored)
            && (!CryptographicOperations.FixedTimeEquals(stored, emailHash) || await _store.HasLiveCertificateAsync(serverId, nowMs, cancellationToken).ConfigureAwait(false)))
        {
            return AuthorityErrors.Registered;
        }

        if (await CheckRegistrationAllowedAsync(serverId, cancellationToken).ConfigureAwait(false) is { } refused)
        {
            return refused;
        }

        return await StartRequestAsync(PendingRequest.Register, serverId, publicKey, email, emailHash, cancellationToken).ConfigureAwait(false) is { } requestId
            ? requestId
            : AuthorityErrors.RateLimited;
    }

    /// <summary>Confirms a registration with the code and issues the first certificate.</summary>
    /// <param name="requestId">The request's ID.</param>
    /// <param name="code">The 6-digit code from the e-mail.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The new certificate.</returns>
    public async Task<Result<RelayCertificate>> ConfirmRegistrationAsync(Guid requestId, string code, CancellationToken cancellationToken)
    {
        var claimed = await ClaimAsync(requestId, PendingRequest.Register, code, cancellationToken).ConfigureAwait(false);
        if (claimed.IsFailure)
        {
            return claimed.Error;
        }

        var request = claimed.Value;
        if (request.PublicKey is null)
        {
            return AuthorityErrors.CodeRefused;
        }

        if (await CheckRegistrationAllowedAsync(request.ServerId, cancellationToken).ConfigureAwait(false) is { } refused)
        {
            return refused;
        }

        var nowMs = NowMs;
        var certificate = Issue(request.ServerId, request.PublicKey, nowMs);
        if (!await _store.TryRegisterAsync(request.EmailHash, ToRecord(certificate), nowMs, cancellationToken).ConfigureAwait(false))
        {
            return AuthorityErrors.Registered;
        }

        LogIssued(request.ServerId);
        return certificate;
    }

    /// <summary>Renews a certificate: the current key signs for the next one, which may have a new key.</summary>
    /// <param name="request">The signed request.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The successor certificate (the same one again when a renewal with the same key is repeated).</returns>
    public async Task<Result<RelayCertificate>> RenewAsync(AuthorityRenewalRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!RelayCertificate.TryParse(request.Certificate, out var presented)
            || !RelayEncoding.TryDecodeExact(request.NewPublicKey, RelayRegistrationTranscript.PublicKeyBytes, out var newKey)
            || !RelayEncoding.TryDecodeExact(request.Signature, SignatureAlgorithm.Ed25519.SignatureSize, out var signature)
            || !RelayEncoding.TryDecodeExact(request.NewKeySignature, SignatureAlgorithm.Ed25519.SignatureSize, out var newKeySignature))
        {
            return AuthorityErrors.Malformed;
        }

        if (!IsFresh(request.TimestampMs))
        {
            return AuthorityErrors.ClockSkew;
        }

        // The database is the truth: the presented text must be exactly a certificate this authority issued.
        var serial = presented.Serial.ToArray();
        var current = await _store.GetCertificateAsync(serial, cancellationToken).ConfigureAwait(false);
        if (current is null || !string.Equals(current.Certificate, request.Certificate, StringComparison.Ordinal))
        {
            return AuthorityErrors.UnknownCertificate;
        }

        var transcript = AuthorityRequestSigner.RenewalTranscript(_options.AuthorityId, serial, current.ServerId, newKey, request.TimestampMs);
        if (!Verify(current.PublicKey, transcript, signature) || !Verify(newKey, transcript, newKeySignature))
        {
            return AuthorityErrors.BadSignature;
        }

        // After both signatures: only the key holder uses a server's allowance, and a shared address cannot starve it.
        using (var lease = _renewalsPerServer.AttemptAcquire(current.ServerId))
        {
            if (!lease.IsAcquired)
            {
                return AuthorityErrors.RateLimited;
            }
        }

        var nowMs = NowMs;
        if (current.RevokedAtMs is not null || current.NotAfterMs <= nowMs)
        {
            return AuthorityErrors.NotRenewable;
        }

        if (current.RenewedTo is { } successorSerial)
        {
            // A repeated renewal (the answer was lost) gets the same successor; another key is refused.
            var successor = await _store.GetCertificateAsync(successorSerial, cancellationToken).ConfigureAwait(false);
            return successor is not null && successor.RevokedAtMs is null && CryptographicOperations.FixedTimeEquals(successor.PublicKey, newKey)
                && RelayCertificate.TryParse(successor.Certificate, out var again)
                ? again
                : AuthorityErrors.RenewedAlready;
        }

        if (current.NotAfterMs - nowMs > (long)TimeSpan.FromDays(_options.RenewalWindowDays).TotalMilliseconds)
        {
            return AuthorityErrors.TooEarly;
        }

        var next = Issue(current.ServerId, newKey, nowMs);
        if (!await _store.TryRenewAsync(serial, ToRecord(next), cancellationToken).ConfigureAwait(false))
        {
            return AuthorityErrors.RenewedAlready;
        }

        LogRenewed(current.ServerId);
        return next;
    }

    /// <summary>
    /// Starts a revocation by the owner (D-06: "revoke a stolen identity via e-mail verification"). The answer is the same whether
    /// the address matches the registration or not, and the e-mail goes out in the background, so a stranger learns nothing.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>A request ID (a real one only when the address matched).</returns>
    public async Task<Result<Guid>> RequestRevocationAsync(AuthorityRevocationRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!RelayServerIds.TryParse(request.ServerId, out var serverId))
        {
            return AuthorityErrors.Malformed;
        }

        if (!EmailAddresses.TryNormalize(request.Email, out var email))
        {
            return AuthorityErrors.BadEmail;
        }

        var emailHash = HashEmail(email);
        var stored = await _store.GetEmailHashAsync(serverId, cancellationToken).ConfigureAwait(false);
        if (stored is null || !CryptographicOperations.FixedTimeEquals(stored, emailHash))
        {
            return Guid.CreateVersion7();
        }

        // A limit answers like a miss (no 429): six requests must not tell a stranger that this address owns this server. Every code
        // that did go out carries its request ID, so the owner can use any of them (audit A13, L1 and A1).
        return await StartRequestAsync(PendingRequest.Revoke, serverId, null, email, emailHash, cancellationToken).ConfigureAwait(false) ?? Guid.CreateVersion7();
    }

    /// <summary>Confirms a revocation with the code and revokes every live certificate of the server.</summary>
    /// <param name="requestId">The request's ID.</param>
    /// <param name="code">The 6-digit code from the e-mail.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>How many certificates were revoked.</returns>
    public async Task<Result<int>> ConfirmRevocationAsync(Guid requestId, string code, CancellationToken cancellationToken)
    {
        var claimed = await ClaimAsync(requestId, PendingRequest.Revoke, code, cancellationToken).ConfigureAwait(false);
        return claimed.IsFailure ? claimed.Error : await RevokeServerAsync(claimed.Value.ServerId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Revokes every live certificate of a server (the owner's confirmation, or the operator's command).</summary>
    /// <param name="serverId">The server ID.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>How many certificates were revoked.</returns>
    public async Task<int> RevokeServerAsync(Guid serverId, CancellationToken cancellationToken)
    {
        var count = await _store.RevokeServerAsync(serverId, NowMs, cancellationToken).ConfigureAwait(false);
        _revocations = null;
        LogRevoked(serverId, count);
        return count;
    }

    /// <summary>
    /// Frees a server ID (the operator's support command, audit A13, L2): its live certificates are revoked and its e-mail binding is
    /// erased, so the real owner can register it with their own address. Nobody else's server can be freed by the owner's request:
    /// this is an operator decision made outside the software.
    /// </summary>
    /// <param name="serverId">The server ID.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>How many certificates were revoked, or <c>null</c> when the server ID was never registered.</returns>
    public async Task<int?> ReleaseServerAsync(Guid serverId, CancellationToken cancellationToken)
    {
        var count = await _store.ReleaseServerAsync(serverId, NowMs, cancellationToken).ConfigureAwait(false);
        if (count is { } revoked)
        {
            _revocations = null;
            LogReleased(serverId, revoked);
        }

        return count;
    }

    /// <summary>Admits a relay to the federation (SMRS-03.3; the human admission process is outside the software).</summary>
    /// <param name="relayId">The relay ID.</param>
    /// <param name="relayKey">Its Ed25519 identity key, 43 characters.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>Success, or a validation error.</returns>
    public async Task<Result> AdmitRelayAsync(string relayId, string relayKey, CancellationToken cancellationToken)
    {
        if (!RelayIds.IsValid(relayId) || !RelayEncoding.TryDecodeExact(relayKey, RelayRegistrationTranscript.PublicKeyBytes, out var key))
        {
            return AuthorityErrors.Malformed;
        }

        await _store.AdmitRelayAsync(relayId, key, NowMs, cancellationToken).ConfigureAwait(false);
        _allowlist = null;
        return Result.Success();
    }

    /// <summary>Removes a relay from the federation: from the next list on, nodes, servers and clients stop trusting it.</summary>
    /// <param name="relayId">The relay ID.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns><c>true</c> when it was admitted.</returns>
    public async Task<bool> RemoveRelayAsync(string relayId, CancellationToken cancellationToken)
    {
        var removed = await _store.RemoveRelayAsync(relayId, cancellationToken).ConfigureAwait(false);
        _allowlist = null;
        return removed;
    }

    /// <summary>Gets the signed revocation list, signed again after a change and at least once a minute.</summary>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The list.</returns>
    public async Task<RelayRevocationList> GetRevocationListAsync(CancellationToken cancellationToken) =>
        (await GetRevocationsAsync(cancellationToken).ConfigureAwait(false)).List;

    /// <summary>Gets the signed revocation list as its JSON document, serialized once for as long as the list is current.</summary>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The document's bytes; callers must not change them.</returns>
    public async Task<byte[]> GetRevocationJsonAsync(CancellationToken cancellationToken) =>
        (await GetRevocationsAsync(cancellationToken).ConfigureAwait(false)).Json;

    /// <summary>Gets the signed federation allowlist, signed again after a change and at least once a minute.</summary>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The list.</returns>
    public async Task<RelayFederationAllowlist> GetAllowlistAsync(CancellationToken cancellationToken) =>
        (await GetFederationAsync(cancellationToken).ConfigureAwait(false)).List;

    /// <summary>Gets the signed federation allowlist as its JSON document, serialized once for as long as the list is current.</summary>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The document's bytes; callers must not change them.</returns>
    public async Task<byte[]> GetAllowlistJsonAsync(CancellationToken cancellationToken) =>
        (await GetFederationAsync(cancellationToken).ConfigureAwait(false)).Json;

    /// <summary>Deletes the requests whose code expired (called by the host now and then).</summary>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>How many were deleted.</returns>
    public Task<int> DeleteExpiredRequestsAsync(CancellationToken cancellationToken) => _store.DeleteExpiredRequestsAsync(NowMs, cancellationToken);

    /// <inheritdoc/>
    public void Dispose()
    {
        _codesPerEmail.Dispose();
        _renewalsPerServer.Dispose();
        _emailsTotal.Dispose();
        _revocationEmailsTotal.Dispose();
        _listGate.Dispose();
    }

    private async Task<(RelayRevocationList List, byte[] Json, long SignedAt)> GetRevocationsAsync(CancellationToken cancellationToken)
    {
        await _listGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_revocations is { } cached && !IsStale(cached.SignedAt))
            {
                return cached;
            }

            var nowMs = NowMs;
            var serials = await _store.ListRevokedAsync(nowMs, cancellationToken).ConfigureAwait(false);
            var issuedAt = NextIssuedAt(nowMs);
            var list = RelayRevocationList.Sign(_keys.SigningKey, issuedAt, issuedAt + ListLifetimeMs, serials.Select(serial => (ReadOnlyMemory<byte>)serial));
            var signed = (list, list.ToJson(), _timeProvider.GetTimestamp());
            _revocations = signed;
            return signed;
        }
        finally
        {
            _listGate.Release();
        }
    }

    private async Task<(RelayFederationAllowlist List, byte[] Json, long SignedAt)> GetFederationAsync(CancellationToken cancellationToken)
    {
        await _listGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_allowlist is { } cached && !IsStale(cached.SignedAt))
            {
                return cached;
            }

            var relays = await _store.ListRelaysAsync(cancellationToken).ConfigureAwait(false);
            var issuedAt = NextIssuedAt(NowMs);
            var list = RelayFederationAllowlist.Sign(_keys.SigningKey, issuedAt, issuedAt + ListLifetimeMs, relays.Select(relay => (relay.RelayId, (ReadOnlyMemory<byte>)relay.Key)));
            var signed = (list, list.ToJson(), _timeProvider.GetTimestamp());
            _allowlist = signed;
            return signed;
        }
        finally
        {
            _listGate.Release();
        }
    }

    // A new registration is refused while the authority is at its certificate capacity (M3), or when the server ID got its share of
    // first certificates lately. Revocations, renewals and the lists are never refused for either reason.
    private async Task<Error?> CheckRegistrationAllowedAsync(Guid serverId, CancellationToken cancellationToken)
    {
        var nowMs = NowMs;
        var unexpired = await _store.CountUnexpiredCertificatesAsync(nowMs, cancellationToken).ConfigureAwait(false);
        if (unexpired >= CertificateCapacity)
        {
            // The count only; at most one line a minute, so a stranger's requests cannot fill the log.
            var lastLog = Interlocked.Read(ref _lastFullLogAt);
            if (lastLog == 0 || _timeProvider.GetElapsedTime(lastLog) >= TimeSpan.FromMinutes(1))
            {
                Interlocked.Exchange(ref _lastFullLogAt, _timeProvider.GetTimestamp());
                LogAtCapacity(unexpired, CertificateCapacity);
            }

            return AuthorityErrors.AtCapacity;
        }

        var since = nowMs - (long)RegistrationPeriod.TotalMilliseconds;
        return await _store.CountRegistrationsSinceAsync(serverId, since, cancellationToken).ConfigureAwait(false) >= _options.RegistrationsPerServerPer30Days
            ? AuthorityErrors.RegisteredTooOften
            : null;
    }

    private long ListLifetimeMs => (long)TimeSpan.FromHours(_options.ListLifetimeHours).TotalMilliseconds;

    private bool IsStale(long signedAt) => _timeProvider.GetElapsedTime(signedAt) > ListCacheLifetime;

    // Strictly later than the last list of this process, so a node always takes the newer one (section 13.3).
    private long NextIssuedAt(long nowMs) => _lastIssuedAtMs = Math.Max(nowMs, _lastIssuedAtMs + 1);

    private bool IsFresh(long timestampMs)
    {
        var nowMs = NowMs;
        return timestampMs >= nowMs - RelayProtocol.MaxClockSkewMs && timestampMs <= nowMs + RelayProtocol.MaxClockSkewMs;
    }

    private static bool Verify(byte[] publicKey, byte[] transcript, byte[] signature) =>
        PublicKey.TryImport(SignatureAlgorithm.Ed25519, publicKey, KeyBlobFormat.RawPublicKey, out var key) && key is not null
        && SignatureAlgorithm.Ed25519.Verify(key, transcript, signature);

    private async Task<Guid?> StartRequestAsync(string kind, Guid serverId, byte[]? publicKey, string email, byte[] emailHash, CancellationToken cancellationToken)
    {
        // One bucket per kind of request: registration traffic to an address never uses up that address's revocation codes.
        using var perEmail = _codesPerEmail.AttemptAcquire(kind + ":" + Convert.ToHexString(emailHash));
        if (!perEmail.IsAcquired)
        {
            return null;
        }

        using var total = (kind == PendingRequest.Revoke ? _revocationEmailsTotal : _emailsTotal).AttemptAcquire();
        if (!total.IsAcquired)
        {
            return null;
        }

        var requestId = Guid.CreateVersion7();
        var code = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6", CultureInfo.InvariantCulture);
        var expiresAtMs = NowMs + (long)TimeSpan.FromMinutes(_options.CodeLifetimeMinutes).TotalMilliseconds;
        await _store.AddRequestAsync(new(requestId, kind, serverId, publicKey, emailHash, HashOfCode(requestId, code), expiresAtMs, 0), cancellationToken).ConfigureAwait(false);
        var action = kind == PendingRequest.Register ? "register the Stratos server" : "revoke the certificates of the Stratos server";
        var body = $"Your code to {action} {serverId:D} with the relay authority {_options.AuthorityId} is:\n\n    {code}\n\n"
            + $"Request ID: {requestId:D}\n\n"
            + $"It works for {_options.CodeLifetimeMinutes} minutes, once. If you did not ask for it, ignore this e-mail; nothing happens without the code.\n";
        if (!_outbox.TryQueue(new(email, $"Stratos relay code: {code}", body)))
        {
            await _store.TryDeleteRequestAsync(requestId, cancellationToken).ConfigureAwait(false);
            return null;
        }

        return requestId;
    }

    private async Task<Result<PendingRequest>> ClaimAsync(Guid requestId, string kind, string code, CancellationToken cancellationToken)
    {
        if (code is not { Length: 6 } || !code.All(char.IsAsciiDigit))
        {
            return AuthorityErrors.CodeRefused;
        }

        var request = await _store.GetRequestAsync(requestId, cancellationToken).ConfigureAwait(false);
        if (request is null || request.Kind != kind || request.ExpiresAtMs <= NowMs)
        {
            return AuthorityErrors.CodeRefused;
        }

        // Counted before the comparison, atomically: at most MaxCodeAttempts guesses per request, whatever runs in parallel.
        if (!await _store.TryCountAttemptAsync(requestId, MaxCodeAttempts, cancellationToken).ConfigureAwait(false))
        {
            await _store.TryDeleteRequestAsync(requestId, cancellationToken).ConfigureAwait(false);
            return AuthorityErrors.CodeRefused;
        }

        if (!CryptographicOperations.FixedTimeEquals(request.CodeHash, HashOfCode(requestId, code)))
        {
            return AuthorityErrors.CodeRefused;
        }

        // Single use: of two right answers in parallel, only the one that deletes the request goes on.
        return await _store.TryDeleteRequestAsync(requestId, cancellationToken).ConfigureAwait(false) ? request : AuthorityErrors.CodeRefused;
    }

    private RelayCertificate Issue(Guid serverId, byte[] publicKey, long nowMs) =>
        RelayCertificate.Issue(_keys.SigningKey, RandomNumberGenerator.GetBytes(RelayCertificate.SerialBytes), serverId, publicKey,
            nowMs, nowMs + (long)TimeSpan.FromDays(_options.CertificateLifetimeDays).TotalMilliseconds);

    private static CertificateRecord ToRecord(RelayCertificate certificate) =>
        new(certificate.Serial.ToArray(), certificate.ServerId, certificate.ServerKey.ToArray(), certificate.NotBeforeMs, certificate.NotAfterMs, certificate.Encode(), null, null);

    private byte[] HashEmail(string normalizedEmail) =>
        HMACSHA256.HashData(_keys.HashKey, Encoding.UTF8.GetBytes("email\n" + normalizedEmail));

    private byte[] HashOfCode(Guid requestId, string code) =>
        HMACSHA256.HashData(_keys.HashKey, Encoding.UTF8.GetBytes($"code\n{requestId:D}\n{code}"));

    [LoggerMessage(Level = LogLevel.Information, Message = "Certificate issued for server {ServerId}.")]
    private partial void LogIssued(Guid serverId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Certificate renewed for server {ServerId}.")]
    private partial void LogRenewed(Guid serverId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Server {ServerId} released by the operator; {Count} certificates revoked.")]
    private partial void LogReleased(Guid serverId, int count);

    [LoggerMessage(Level = LogLevel.Error, Message = "The authority holds {Count} unexpired certificates, at its capacity of {Capacity}: new registrations are refused until some expire. A larger revocation list format is needed.")]
    private partial void LogAtCapacity(long count, int capacity);

    [LoggerMessage(Level = LogLevel.Information, Message = "{Count} certificates of server {ServerId} revoked.")]
    private partial void LogRevoked(Guid serverId, int count);
}
