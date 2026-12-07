// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Collections.Concurrent;
using System.Data.Common;
using DotNet.Testcontainers.Builders;
using Npgsql;
using Stratos.Relay.Tests.Database;
using Testcontainers.PostgreSql;

[assembly: AssemblyFixture(typeof(PostgresRelayFixture))]

namespace Stratos.Relay.Tests.Database;

/// <summary>
/// Empty PostgreSQL databases: from one Testcontainers container, or, on a machine without Docker, from the server
/// that <c>STRATOS_TEST_POSTGRES</c> names (testing.md). With neither, the tests that need a database are skipped
/// with a message; in CI (<c>CI=true</c>) a missing Docker daemon fails the run instead.
/// </summary>
public sealed class PostgresRelayFixture : RelayDatabaseFixture, IAsyncLifetime
{
    private const string Image = "postgres:17-alpine";
    private const string ServerVariable = "STRATOS_TEST_POSTGRES";

    private readonly ConcurrentBag<string> _databases = [];
    private PostgreSqlContainer? _container;
    private string? _serverConnectionString;
    private string _unavailableReason = "The PostgreSQL test server did not start.";

    /// <inheritdoc/>
    public override string ProviderName => "postgres";

    /// <inheritdoc/>
    public async ValueTask InitializeAsync()
    {
        if (Environment.GetEnvironmentVariable(ServerVariable) is { Length: > 0 } configured)
        {
            _serverConnectionString = configured;
            return;
        }

        try
        {
            _container = new PostgreSqlBuilder(Image).Build();
            await _container.StartAsync();
            _serverConnectionString = _container.GetConnectionString();
        }
        catch (DockerUnavailableException) when (!string.Equals(Environment.GetEnvironmentVariable("CI"), "true", StringComparison.OrdinalIgnoreCase))
        {
            _container = null;
            _unavailableReason = $"Needs Docker (Testcontainers) or a server in {ServerVariable}; this machine has neither.";
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        NpgsqlConnection.ClearAllPools();
        if (_container is not null)
        {
            await _container.DisposeAsync();
            return;
        }

        if (_serverConnectionString is null)
        {
            return;
        }

        // A shared server keeps what a container would throw away, so the test databases are dropped here.
        await using var connection = new NpgsqlConnection(_serverConnectionString);
        await connection.OpenAsync();
        foreach (var database in _databases)
        {
            await using var command = new NpgsqlCommand($"DROP DATABASE IF EXISTS {database} WITH (FORCE)", connection);
            await command.ExecuteNonQueryAsync();
        }
    }

    /// <inheritdoc/>
    public override async Task<string> CreateDatabaseAsync(CancellationToken cancellationToken)
    {
        Assert.SkipWhen(_serverConnectionString is null, _unavailableReason);

        // The name is generated here, never taken from input; a database name cannot be a parameter.
        var name = $"stratos_test_{Guid.CreateVersion7():N}";
        await using var connection = new NpgsqlConnection(_serverConnectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = new NpgsqlCommand($"CREATE DATABASE {name}", connection);
        await command.ExecuteNonQueryAsync(cancellationToken);
        _databases.Add(name);

        return new NpgsqlConnectionStringBuilder(_serverConnectionString) { Database = name }.ConnectionString;
    }

    /// <inheritdoc/>
    public override Task<IReadOnlyList<string>> GetTableNamesAsync(DbConnection connection, CancellationToken cancellationToken) =>
        ReadStringsAsync(connection, "SELECT tablename::text FROM pg_tables WHERE schemaname = 'public'", cancellationToken);

    /// <inheritdoc/>
    public override Task<IReadOnlyList<string>> GetColumnNamesAsync(DbConnection connection, string table, CancellationToken cancellationToken) =>
        ReadStringsAsync(connection, $"SELECT column_name::text FROM information_schema.columns WHERE table_schema = 'public' AND table_name = '{table}'", cancellationToken);
}
