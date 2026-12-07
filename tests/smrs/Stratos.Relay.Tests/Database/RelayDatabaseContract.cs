// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Microsoft.Extensions.DependencyInjection;
using Stratos.Core.Database;
using Stratos.Core.Database.Migrations;
using Microsoft.Extensions.Options;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Tests.Database;

/// <summary>
/// The relay's database contract, written once and run on every provider (D-15): the migrations create the relay's
/// own schema, never the server's, and the host reports its state through the health endpoints.
/// </summary>
/// <param name="fixture">The provider's assembly fixture.</param>
public abstract class RelayDatabaseContract(RelayDatabaseFixture fixture) : IAsyncLifetime
{
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"relay-host-{Guid.CreateVersion7():N}");
    private Microsoft.AspNetCore.Builder.WebApplication? _app;

    /// <inheritdoc/>
    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        GC.SuppressFinalize(this);
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }

        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    private async Task<Microsoft.AspNetCore.Builder.WebApplication> CreateHostAsync(CancellationToken cancellationToken)
    {
        var connectionString = await fixture.CreateDatabaseAsync(cancellationToken);
        return _app = RelayHosts.Build(fixture.ProviderName, connectionString, _dataDir);
    }

    /// <summary>
    /// Verifies that the first migration run creates the relay's own tables and nothing of the server's.
    /// </summary>
    [Fact]
    public async Task MigrateAsync_EmptyDatabase_CreatesRelayTablesOnly()
    {
        // Arrange
        var app = await CreateHostAsync(TestContext.Current.CancellationToken);

        // Act
        await RelayHost.MigrateAsync(app, TestContext.Current.CancellationToken);

        // Assert
        await using var connection = await app.Services.GetRequiredService<IDbConnectionFactory>().CreateConnectionAsync(TestContext.Current.CancellationToken);
        var tables = await fixture.GetTableNamesAsync(connection, TestContext.Current.CancellationToken);
        tables.Should().Equal("relay_schema_versions", "relay_settings", "server_keys");
    }

    /// <summary>
    /// Verifies that the settings table has the same columns on every provider.
    /// </summary>
    [Fact]
    public async Task MigrateAsync_EmptyDatabase_CreatesSettingsColumns()
    {
        // Arrange
        var app = await CreateHostAsync(TestContext.Current.CancellationToken);

        // Act
        await RelayHost.MigrateAsync(app, TestContext.Current.CancellationToken);

        // Assert
        await using var connection = await app.Services.GetRequiredService<IDbConnectionFactory>().CreateConnectionAsync(TestContext.Current.CancellationToken);
        var columns = await fixture.GetColumnNamesAsync(connection, "relay_settings", TestContext.Current.CancellationToken);
        columns.Should().Equal("key", "updated_at", "value");
    }

    /// <summary>
    /// Verifies that a second run finds the schema current and applies nothing.
    /// </summary>
    [Fact]
    public async Task MigrateAsync_RunTwice_AppliesNothingTheSecondTime()
    {
        // Arrange
        var app = await CreateHostAsync(TestContext.Current.CancellationToken);
        var runner = app.Services.GetRequiredService<IMigrationRunner>();
        var first = await runner.MigrateAsync(TestContext.Current.CancellationToken);

        // Act
        var second = await runner.MigrateAsync(TestContext.Current.CancellationToken);

        // Assert
        first.Should().HaveCount(2);
        first[0].Should().EndWith("0001_create_relay_settings.sql");
        first[1].Should().EndWith("0002_create_server_keys.sql");
        second.Should().BeEmpty();
    }

    /// <summary>
    /// Verifies that the database refuses a setting with an empty key, whichever provider runs it.
    /// </summary>
    [Fact]
    public async Task Settings_EmptyKey_IsRejected()
    {
        // Arrange
        var app = await CreateHostAsync(TestContext.Current.CancellationToken);
        await RelayHost.MigrateAsync(app, TestContext.Current.CancellationToken);
        await using var connection = await app.Services.GetRequiredService<IDbConnectionFactory>().CreateConnectionAsync(TestContext.Current.CancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = fixture.ProviderName == "postgres"
            ? "INSERT INTO relay_settings (key, value, updated_at) VALUES ('', '{}'::jsonb, now())"
            : "INSERT INTO relay_settings (key, value, updated_at) VALUES ('', '{}', '2026-10-30T00:00:00.000000Z')";

        // Act
        var act = () => command.ExecuteNonQueryAsync(TestContext.Current.CancellationToken);

        // Assert
        await act.Should().ThrowAsync<System.Data.Common.DbException>();
    }

    /// <summary>
    /// Verifies that the host answers 503 on the ready endpoint before the migrations ran, and 200 after.
    /// </summary>
    [Fact]
    public async Task Ready_BeforeAndAfterMigrations_Answers503Then200()
    {
        // Arrange
        var app = await CreateHostAsync(TestContext.Current.CancellationToken);
        await app.StartAsync(TestContext.Current.CancellationToken);
        using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

        // Act
        var before = await client.GetAsync("/health/ready", TestContext.Current.CancellationToken);
        await RelayHost.MigrateAsync(app, TestContext.Current.CancellationToken);
        var after = await client.GetAsync("/health/ready", TestContext.Current.CancellationToken);

        // Assert
        before.StatusCode.Should().Be(System.Net.HttpStatusCode.ServiceUnavailable);
        after.StatusCode.Should().Be(System.Net.HttpStatusCode.OK);
    }

    /// <summary>
    /// Verifies trust on first use on every provider: a new server ID pins its key, the same key matches, another key is a
    /// mismatch, and after the operator's reset a new key is pinned.
    /// </summary>
    [Fact]
    public async Task ServerKeyPins_FirstUseThenChangeThenReset_FollowsPin()
    {
        // Arrange
        var app = await CreateHostAsync(TestContext.Current.CancellationToken);
        await RelayHost.MigrateAsync(app, TestContext.Current.CancellationToken);
        var pins = new ServerKeyPinStore(app.Services.GetRequiredService<IDbConnectionFactory>(), app.Services.GetRequiredService<IOptions<DatabaseOptions>>());
        var serverId = Guid.CreateVersion7();
        var key = Enumerable.Repeat((byte)1, 32).ToArray();
        var otherKey = Enumerable.Repeat((byte)2, 32).ToArray();
        var ct = TestContext.Current.CancellationToken;

        // Act
        var first = await pins.PinOrMatchAsync(serverId, key, allowNewPin: null, ct);
        var same = await pins.PinOrMatchAsync(serverId, key, allowNewPin: null, ct);
        var changed = await pins.PinOrMatchAsync(serverId, otherKey, allowNewPin: null, ct);
        var reset = await pins.ResetAsync(serverId, ct);
        var afterReset = await pins.PinOrMatchAsync(serverId, otherKey, allowNewPin: null, ct);
        var oldKeyNow = await pins.PinOrMatchAsync(serverId, key, allowNewPin: null, ct);
        var otherServer = await pins.PinOrMatchAsync(Guid.CreateVersion7(), key, allowNewPin: null, ct);

        // Assert
        first.Should().Be(ServerKeyPinResult.Pinned);
        same.Should().Be(ServerKeyPinResult.Matched);
        changed.Should().Be(ServerKeyPinResult.Mismatch);
        reset.Should().BeTrue();
        afterReset.Should().Be(ServerKeyPinResult.Pinned);
        oldKeyNow.Should().Be(ServerKeyPinResult.Mismatch);
        otherServer.Should().Be(ServerKeyPinResult.Pinned);
    }

    /// <summary>
    /// Verifies that a refused new pin writes nothing (the same ID pins when allowed later), and that the permission is asked
    /// only for a new server ID, not for one that is already pinned.
    /// </summary>
    [Fact]
    public async Task ServerKeyPins_NewPinRefused_WritesNothingAndIsAskedOnlyForNewIds()
    {
        // Arrange
        var app = await CreateHostAsync(TestContext.Current.CancellationToken);
        await RelayHost.MigrateAsync(app, TestContext.Current.CancellationToken);
        var pins = new ServerKeyPinStore(app.Services.GetRequiredService<IDbConnectionFactory>(), app.Services.GetRequiredService<IOptions<DatabaseOptions>>());
        var serverId = Guid.CreateVersion7();
        var key = Enumerable.Repeat((byte)1, 32).ToArray();
        var asked = 0;
        var ct = TestContext.Current.CancellationToken;

        // Act
        var refused = await pins.PinOrMatchAsync(serverId, key, () => { asked++; return false; }, ct);
        var pinned = await pins.PinOrMatchAsync(serverId, key, () => { asked++; return true; }, ct);
        var matched = await pins.PinOrMatchAsync(serverId, key, () => { asked++; return false; }, ct);

        // Assert
        refused.Should().Be(ServerKeyPinResult.NewPinRefused);
        pinned.Should().Be(ServerKeyPinResult.Pinned);
        matched.Should().Be(ServerKeyPinResult.Matched);
        asked.Should().Be(2);
    }

    /// <summary>
    /// Verifies that resetting a server ID that has no pin reports that nothing was removed.
    /// </summary>
    [Fact]
    public async Task ServerKeyPins_ResetUnknownServer_ReturnsFalse()
    {
        // Arrange
        var app = await CreateHostAsync(TestContext.Current.CancellationToken);
        await RelayHost.MigrateAsync(app, TestContext.Current.CancellationToken);
        var pins = new ServerKeyPinStore(app.Services.GetRequiredService<IDbConnectionFactory>(), app.Services.GetRequiredService<IOptions<DatabaseOptions>>());

        // Act
        var reset = await pins.ResetAsync(Guid.CreateVersion7(), TestContext.Current.CancellationToken);

        // Assert
        reset.Should().BeFalse();
    }
}
