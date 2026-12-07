// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Core.Database;
using Stratos.Database.Postgres;
using Stratos.Database.Sqlite;
using Stratos.Relay.Configuration;

namespace Stratos.Relay.Database;

/// <summary>Registers the relay's data access.</summary>
internal static class RelayDatabaseExtensions
{
    /// <summary>
    /// Registers the database provider that <c>Database:Provider</c> names (SQLite by default, D-15) with the relay's
    /// own migrations. SQLite needs no connection string: the file is <c>{DataDir}/database/stratos.db</c>.
    /// </summary>
    /// <param name="services">The service collection to add to.</param>
    /// <param name="configuration">The configuration with the <c>Database</c> section.</param>
    /// <param name="options">The relay options, for the data directory.</param>
    /// <returns><paramref name="services"/>, for chaining.</returns>
    public static IServiceCollection AddRelayDatabase(this IServiceCollection services, IConfiguration configuration, RelayOptions options)
    {
        services.AddStratosDatabase(configuration, SqliteDatabase.Provider, PostgresDatabase.Provider);
        services.AddSingleton(RelayMigrations.Override);
        services.PostConfigure<DatabaseOptions>(database =>
        {
            if (string.IsNullOrWhiteSpace(database.ConnectionString) && database.Provider == SqliteDatabase.ProviderName)
            {
                database.ConnectionString = SqliteDatabase.GetDefaultConnectionString(options.GetDataDir());
            }
        });
        return services;
    }
}
