// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Data.Common;

namespace Stratos.Relay.RegistrationAuthority.Registration;

/// <summary>
/// Deletes requests whose code expired, every few minutes, so unconfirmed address hashes do not stay (D-25). A failed sweep (the
/// database restarting, a full disk) is logged by its exception type and tried again at the next tick: it never ends the host
/// (audit A13, A4).
/// </summary>
/// <param name="sweep">Deletes the expired requests; returns how many.</param>
/// <param name="interval">The time between sweeps.</param>
/// <param name="timeProvider">The clock of the timer.</param>
/// <param name="logger">The logger.</param>
internal sealed partial class ExpiredRequestSweeper(
    Func<CancellationToken, Task<int>> sweep,
    TimeSpan interval,
    TimeProvider timeProvider,
    ILogger<ExpiredRequestSweeper> logger) : BackgroundService
{
    /// <summary>Runs one sweep.</summary>
    /// <param name="cancellationToken">Token to cancel the sweep.</param>
    /// <returns><c>true</c> when it ran, <c>false</c> when it failed (and was logged).</returns>
    public async Task<bool> SweepOnceAsync(CancellationToken cancellationToken)
    {
        try
        {
            await sweep(cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (Exception exception) when (exception is DbException or IOException or InvalidOperationException or TimeoutException)
        {
            // The type only: a database message can quote a value.
            LogSweepFailed(exception.GetType().Name);
            return false;
        }
    }

    /// <inheritdoc/>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(interval, timeProvider);
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
        {
            await SweepOnceAsync(stoppingToken).ConfigureAwait(false);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Deleting the expired requests failed ({Reason}); it is tried again at the next sweep.")]
    private partial void LogSweepFailed(string reason);
}
