// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Stratos.Relay.Health;

/// <summary>Healthy once the schema is current.</summary>
/// <param name="state">The record the host fills after the migrations.</param>
internal sealed class MigrationsHealthCheck(MigrationState state) : IHealthCheck
{
    /// <inheritdoc/>
    public Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default) =>
        Task.FromResult(state.IsCompleted ? HealthCheckResult.Healthy() : HealthCheckResult.Unhealthy("The migrations have not run."));
}
