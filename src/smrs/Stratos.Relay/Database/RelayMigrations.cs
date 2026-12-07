// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Core.Database.Migrations;
using Stratos.Database.Postgres;
using Stratos.Database.Sqlite;

namespace Stratos.Relay.Database;

/// <summary>The relay's own database schema: scripts embedded per provider, with a journal table of their own.</summary>
internal static class RelayMigrations
{
    /// <summary>The journal table of the relay's migrations. The server's is <c>schema_versions</c>.</summary>
    public const string JournalTable = "relay_schema_versions";

    /// <summary>Gets the replacement for the server's migrations (RFED-03.2).</summary>
    public static CoreMigrationOverride Override { get; } = new(ForProvider);

    private static MigrationSource ForProvider(string provider)
    {
        var folder = provider switch
        {
            SqliteDatabase.ProviderName => "sqlite",
            PostgresDatabase.ProviderName => "postgres",
            _ => throw new InvalidOperationException($"The relay has no migrations for the database provider '{provider}'."),
        };

        return new("relay", typeof(RelayMigrations).Assembly, $"Stratos.Relay.migrations.{folder}.", JournalTable);
    }
}
