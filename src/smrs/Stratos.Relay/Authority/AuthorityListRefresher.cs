// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.Configuration;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Authority;

/// <summary>
/// Keeps the node's authority lists fresh (SMRS-03.2): at start and every <c>Relay:AuthorityRefreshMinutes</c> it fetches the signed
/// revocation list and federation allowlist from <c>Relay:AuthorityUrl</c>, or, without a URL, reads the stored files again.
/// Only signed lists are taken (<see cref="AuthorityTrust"/>), so the transport needs no trust of its own.
/// </summary>
/// <param name="trust">The node's trust state.</param>
/// <param name="registry">The node's registered servers, whose certificates are checked again after every refresh; or <c>null</c>.</param>
/// <param name="http">The client for the authority; null when the relay works offline.</param>
/// <param name="options">The relay options.</param>
/// <param name="timeProvider">The clock.</param>
/// <param name="logger">The logger.</param>
internal sealed partial class AuthorityListRefresher(
    AuthorityTrust trust,
    SignalingRegistry? registry,
    HttpClient? http,
    RelayOptions options,
    TimeProvider timeProvider,
    ILogger<AuthorityListRefresher> logger) : BackgroundService
{
    /// <summary>The path of the revocation list on the authority.</summary>
    public const string RevocationsPath = "authority/v1/revocations";

    /// <summary>The path of the federation allowlist on the authority.</summary>
    public const string FederationPath = "authority/v1/federation";

    /// <summary>Raised with the signed document when a revocation list fetched from the authority was newer and taken (SMRS-05: the cluster passes it on).</summary>
    public event Action<byte[]>? RevocationsTaken;

    /// <summary>Raised with the signed document when a federation allowlist fetched from the authority was newer and taken.</summary>
    public event Action<byte[]>? AllowlistTaken;

    /// <summary>
    /// Takes a revocation list another node of the cluster passed on, and ends the registrations it revokes. The document is checked
    /// exactly like one from the authority: the bus is not trusted for lists, only the authority's signature is.
    /// </summary>
    /// <param name="json">The signed document.</param>
    /// <returns>A task that completes when the registrations were checked.</returns>
    public async Task TakeRevocationsFromClusterAsync(byte[] json)
    {
        if (trust.TryUpdateRevocations(json))
        {
            await EndRefusedRegistrationsAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Takes a federation allowlist another node passed on; checked like one from the authority.</summary>
    /// <param name="json">The signed document.</param>
    public void TakeAllowlistFromCluster(byte[] json) => trust.TryUpdateAllowlist(json);

    /// <summary>Refreshes both lists once.</summary>
    /// <param name="cancellationToken">Token to cancel the refresh.</param>
    /// <returns>A task that completes when both lists were tried.</returns>
    public async Task RefreshOnceAsync(CancellationToken cancellationToken)
    {
        if (http is null)
        {
            trust.ReloadFiles();
        }
        else
        {
            if (await FetchAsync(RevocationsPath, cancellationToken).ConfigureAwait(false) is { } revocations
                && trust.TryUpdateRevocations(revocations))
            {
                RevocationsTaken?.Invoke(revocations);
            }

            if (await FetchAsync(FederationPath, cancellationToken).ConfigureAwait(false) is { } federation
                && trust.TryUpdateAllowlist(federation))
            {
                AllowlistTaken?.Invoke(federation);
            }
        }

        trust.WarnWhenExpired();
        await EndRefusedRegistrationsAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// Ends the registration of every connected server whose certificate was revoked, has run out, or whose authority key was removed
    /// (audit A13, M1): a registration is checked once at the start, so without this a stolen key that stays connected is never
    /// stopped by a revocation. The server is told <c>certificate_refused</c>; its helper backs off as for any refusal.
    /// </summary>
    /// <returns>A task that completes when the registrations were checked.</returns>
    public async Task EndRefusedRegistrationsAsync()
    {
        if (registry is null)
        {
            return;
        }

        var ended = await registry.CloseRefusedAsync(
            link => link.Certificate is { } certificate && trust.CheckRegistered(certificate) != CertificateDecision.Accepted,
            new(Protocol.RelayErrorCodes.CertificateRefused, "The registration's certificate is no longer valid on this relay.")).ConfigureAwait(false);
        if (ended > 0)
        {
            LogRegistrationsEnded(ended);
        }
    }

    /// <inheritdoc/>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(options.AuthorityRefreshMinutes), timeProvider);
        do
        {
            await RefreshOnceAsync(stoppingToken).ConfigureAwait(false);
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    private async Task<byte[]?> FetchAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            using var response = await http!.GetAsync(path, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                LogFetchFailed(path, (int)response.StatusCode);
                return null;
            }

            // Read at most one byte past the cap, so a hostile or broken answer cannot make the relay allocate more.
            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            var buffer = new byte[SignedListMaxBytes + 1];
            var count = 0;
            int read;
            while (count < buffer.Length && (read = await stream.ReadAsync(buffer.AsMemory(count), cancellationToken).ConfigureAwait(false)) > 0)
            {
                count += read;
            }

            return count > SignedListMaxBytes ? null : buffer[..count];
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException
            || (exception is TaskCanceledException && !cancellationToken.IsCancellationRequested))
        {
            LogFetchFailed(path, 0);
            return null;
        }
    }

    private const int SignedListMaxBytes = 4 * 1024 * 1024;

    [LoggerMessage(Level = LogLevel.Information, Message = "{Count} registrations ended: their certificates are revoked or have run out.")]
    private partial void LogRegistrationsEnded(int count);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Fetching {Path} from the authority failed (status {Status}); the newest list the relay has still applies.")]
    private partial void LogFetchFailed(string path, int status);
}
