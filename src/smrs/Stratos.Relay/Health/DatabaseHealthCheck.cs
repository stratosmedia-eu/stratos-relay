// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Microsoft.Extensions.Diagnostics.HealthChecks;
using Stratos.Core.Database;

namespace Stratos.Relay.Health;

/// <summary>Healthy when the database answers a trivial query.</summary>
/// <param name="db">The connection factory of the active provider.</param>
internal sealed class DatabaseHealthCheck(IDbConnectionFactory db) : IHealthCheck
{
    /// <inheritdoc/>
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        try
        {
            await using var connection = await db.CreateConnectionAsync(cancellationToken).ConfigureAwait(false);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT 1";
            await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            return HealthCheckResult.Healthy();
        }
        catch (System.Data.Common.DbException)
        {
            // The answer says "unhealthy" and nothing more: a driver message can name the host or the user.
            return HealthCheckResult.Unhealthy("The database does not answer.");
        }
    }
}
