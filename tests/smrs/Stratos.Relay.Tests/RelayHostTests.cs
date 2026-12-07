// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using Stratos.Relay.Tests.Database;

namespace Stratos.Relay.Tests;

/// <summary>Tests the relay host on its zero-setup default: SQLite in the data directory.</summary>
public sealed class RelayHostTests : IAsyncLifetime
{
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"relay-host-{Guid.CreateVersion7():N}");
    private Microsoft.AspNetCore.Builder.WebApplication? _app;
    private HttpClient? _client;

    /// <inheritdoc/>
    public async ValueTask InitializeAsync()
    {
        _app = RelayHosts.Build("sqlite", connectionString: null, _dataDir);
        await RelayHost.MigrateAsync(_app);
        await _app.StartAsync();
        _client = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        _client?.Dispose();
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }

        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that the live endpoint answers 200 and that the SQLite file lands in the data directory with no connection string set.
    /// </summary>
    [Fact]
    public async Task Live_DefaultConfiguration_Answers200AndCreatesDatabaseFile()
    {
        // Act
        var response = await _client!.GetAsync("/health/live", TestContext.Current.CancellationToken);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
        File.Exists(Path.Combine(_dataDir, "database", "stratos.db")).Should().BeTrue();
    }

    /// <summary>
    /// Verifies that the ready endpoint answers 200 once the migrations ran.
    /// </summary>
    [Fact]
    public async Task Ready_AfterMigrations_Answers200()
    {
        // Act
        var response = await _client!.GetAsync("/health/ready", TestContext.Current.CancellationToken);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    /// <summary>
    /// Verifies that a path no route answers gets a plain 404 with the body Not Found (SEC-08.1), whatever the prefix.
    /// </summary>
    /// <param name="path">The requested path.</param>
    [Theory]
    [InlineData("/")]
    [InlineData("/api/v1/anything")]
    [InlineData("/admin")]
    [InlineData("/relay")]
    public async Task Get_UnknownPath_AnswersPlain404(string path)
    {
        // Act
        var response = await _client!.GetAsync(path, TestContext.Current.CancellationToken);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).Should().Be("Not Found");
        response.Content.Headers.ContentType!.MediaType.Should().Be("text/plain");
    }

    /// <summary>
    /// Verifies that no response names the web server (SEC-08.1).
    /// </summary>
    [Fact]
    public async Task Get_AnyPath_SendsNoServerHeader()
    {
        // Act
        var response = await _client!.GetAsync("/health/live", TestContext.Current.CancellationToken);

        // Assert
        response.Headers.Contains("Server").Should().BeFalse();
    }
}
