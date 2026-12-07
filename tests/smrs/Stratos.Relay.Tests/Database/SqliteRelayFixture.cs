// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Data.Common;
using Microsoft.Data.Sqlite;
using Stratos.Relay.Tests.Database;

[assembly: AssemblyFixture(typeof(SqliteRelayFixture))]

namespace Stratos.Relay.Tests.Database;

/// <summary>
/// Empty SQLite databases: one new file per call in a folder under the temp directory, deleted when the
/// assembly's tests are done. SQLite runs in the test process, so these tests need no Docker and are never skipped.
/// </summary>
public sealed class SqliteRelayFixture : RelayDatabaseFixture, IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "stratos-tests", $"relay-sqlite-{Guid.CreateVersion7():N}");

    /// <inheritdoc/>
    public override string ProviderName => "sqlite";

    /// <inheritdoc/>
    public void Dispose()
    {
        // Pooled connections keep the files open.
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    /// <inheritdoc/>
    public override Task<string> CreateDatabaseAsync(CancellationToken cancellationToken) =>
        Task.FromResult(new SqliteConnectionStringBuilder { DataSource = Path.Combine(_folder, $"{Guid.CreateVersion7():N}.db") }.ConnectionString);

    /// <inheritdoc/>
    public override Task<IReadOnlyList<string>> GetTableNamesAsync(DbConnection connection, CancellationToken cancellationToken) =>
        ReadStringsAsync(connection, "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'", cancellationToken);

    /// <inheritdoc/>
    public override Task<IReadOnlyList<string>> GetColumnNamesAsync(DbConnection connection, string table, CancellationToken cancellationToken) =>
        ReadStringsAsync(connection, $"SELECT name FROM pragma_table_info('{table}')", cancellationToken);
}
