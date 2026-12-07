// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Core.Database;
using Stratos.Core.Database.Migrations;
using Stratos.Database.Postgres;
using Stratos.Database.Sqlite;

namespace Stratos.Relay.RegistrationAuthority.Data;

/// <summary>The authority's database: the server's provider projects (D-15) with a schema and journal of its own.</summary>
internal static class AuthorityMigrations
{
    /// <summary>The journal table of the authority's migrations.</summary>
    public const string JournalTable = "authority_schema_versions";

    /// <summary>Gets the replacement for the server's migrations.</summary>
    public static CoreMigrationOverride Override { get; } = new(ForProvider);

    /// <summary>Registers the provider that <c>Database:Provider</c> names (SQLite by default) with the authority's migrations.</summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configuration">The configuration with the <c>Database</c> section.</param>
    /// <param name="dataDir">The data folder, for the default SQLite file.</param>
    /// <returns><paramref name="services"/>, for chaining.</returns>
    public static IServiceCollection AddAuthorityDatabase(this IServiceCollection services, IConfiguration configuration, string dataDir)
    {
        services.AddStratosDatabase(configuration, SqliteDatabase.Provider, PostgresDatabase.Provider);
        services.AddSingleton(Override);
        services.PostConfigure<DatabaseOptions>(database =>
        {
            if (string.IsNullOrWhiteSpace(database.ConnectionString) && database.Provider == SqliteDatabase.ProviderName)
            {
                database.ConnectionString = SqliteDatabase.GetDefaultConnectionString(dataDir);
            }
        });
        services.AddSingleton<AuthorityStore>();
        return services;
    }

    private static MigrationSource ForProvider(string provider)
    {
        var folder = provider switch
        {
            SqliteDatabase.ProviderName => "sqlite",
            PostgresDatabase.ProviderName => "postgres",
            _ => throw new InvalidOperationException($"The authority has no migrations for the database provider '{provider}'."),
        };

        return new("authority", typeof(AuthorityMigrations).Assembly, $"Stratos.Relay.RegistrationAuthority.migrations.{folder}.", JournalTable);
    }
}
