// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Data.Common;

namespace Stratos.Relay.Tests.Database;

/// <summary>
/// What one database provider gives the relay's contract suites: empty databases and its catalog in neutral
/// terms. Each provider has one class fixture-per-assembly (D-15, testing.md).
/// </summary>
public abstract class RelayDatabaseFixture
{
    /// <summary>Gets the value of <c>Database:Provider</c> that selects the provider.</summary>
    public abstract string ProviderName { get; }

    /// <summary>Creates a new, empty database. Skips the calling test when the provider's database is not available.</summary>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The connection string of the new database.</returns>
    public abstract Task<string> CreateDatabaseAsync(CancellationToken cancellationToken);

    /// <summary>Lists the tables of the database, without the database's own.</summary>
    /// <param name="connection">An open connection.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The table names, sorted.</returns>
    public abstract Task<IReadOnlyList<string>> GetTableNamesAsync(DbConnection connection, CancellationToken cancellationToken);

    /// <summary>Lists the column names of one table.</summary>
    /// <param name="connection">An open connection.</param>
    /// <param name="table">The table name.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The column names, sorted.</returns>
    public abstract Task<IReadOnlyList<string>> GetColumnNamesAsync(DbConnection connection, string table, CancellationToken cancellationToken);

    /// <summary>Reads a single text column from a query, for the catalog helpers.</summary>
    /// <param name="connection">An open connection.</param>
    /// <param name="sql">The query.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The values, sorted.</returns>
    protected static async Task<IReadOnlyList<string>> ReadStringsAsync(DbConnection connection, string sql, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var values = new List<string>();
        while (await reader.ReadAsync(cancellationToken))
        {
            values.Add(reader.GetString(0));
        }

        return values.Order(StringComparer.Ordinal).ToArray();
    }
}
