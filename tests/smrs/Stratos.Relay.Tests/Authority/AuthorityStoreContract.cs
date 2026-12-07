// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Stratos.Core.Database;
using Stratos.Relay.RegistrationAuthority.Data;
using Stratos.Relay.Tests.Database;

namespace Stratos.Relay.Tests.Authority;

/// <summary>
/// The registration authority's data access on one provider (D-15: every database test runs on SQLite and PostgreSQL). One migrated
/// database per class.
/// </summary>
/// <param name="fixture">The provider's fixture.</param>
public abstract class AuthorityStoreContract(RelayDatabaseFixture fixture) : IAsyncLifetime
{
    private const long Now = 1_793_450_000_000;
    private const long Year = 365L * 24 * 3_600_000;
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"authority-store-{Guid.CreateVersion7():N}");
    private readonly CapturingEmailSender _email = new();
    private WebApplication? _app;

    private AuthorityStore Store => _app!.Services.GetRequiredService<AuthorityStore>();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <inheritdoc/>
    public async ValueTask InitializeAsync()
    {
        var connectionString = await fixture.CreateDatabaseAsync(Ct);
        _app = await AuthorityHosts.StartAsync(fixture.ProviderName, connectionString, _dataDir, _email);
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.StopAsync(CancellationToken.None);
            await _app.DisposeAsync();
        }

        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }

        GC.SuppressFinalize(this);
    }

    private static CertificateRecord Certificate(Guid serverId, long notBefore = Now, long notAfter = Now + Year) =>
        new(RandomNumberGenerator.GetBytes(16), serverId, RandomNumberGenerator.GetBytes(32), notBefore, notAfter, "text", null, null);

    /// <summary>The migration creates the authority's four tables and its journal.</summary>
    [Fact]
    public async Task Migrate_CreatesAuthorityTables()
    {
        await using var connection = await _app!.Services.GetRequiredService<IDbConnectionFactory>().CreateConnectionAsync(Ct);
        var tables = await fixture.GetTableNamesAsync(connection, Ct);
        tables.Should().Contain(["authority_servers", "authority_certificates", "authority_requests", "authority_relays", "authority_schema_versions"]);
        (await fixture.GetColumnNamesAsync(connection, "authority_servers", Ct)).Should().BeEquivalentTo(["server_id", "email_hash", "registered_at_ms"], "the owner's address is kept as a hash only");
    }

    /// <summary>A registered server with a live certificate cannot register again until it is revoked.</summary>
    [Fact]
    public async Task TryRegister_LiveCertificate_BlocksTheNextUntilRevoked()
    {
        var serverId = Guid.CreateVersion7();
        var hash = RandomNumberGenerator.GetBytes(32);

        (await Store.TryRegisterAsync(hash, Certificate(serverId), Now, Ct)).Should().BeTrue();
        (await Store.TryRegisterAsync(hash, Certificate(serverId), Now, Ct)).Should().BeFalse();
        (await Store.HasLiveCertificateAsync(serverId, Now, Ct)).Should().BeTrue();

        (await Store.RevokeServerAsync(serverId, Now, Ct)).Should().Be(1);
        (await Store.HasLiveCertificateAsync(serverId, Now, Ct)).Should().BeFalse();
        (await Store.TryRegisterAsync(RandomNumberGenerator.GetBytes(32), Certificate(serverId), Now, Ct)).Should().BeFalse("another address cannot take the server ID");
        (await Store.TryRegisterAsync(hash, Certificate(serverId), Now, Ct)).Should().BeTrue("the owner's address registers it again");
        (await Store.GetEmailHashAsync(serverId, Ct)).Should().Equal(hash);
    }

    /// <summary>A certificate is renewed once; a revoked one is not renewed.</summary>
    [Fact]
    public async Task TryRenew_Once_SecondAndRevokedAreRefused()
    {
        var serverId = Guid.CreateVersion7();
        var first = Certificate(serverId);
        await Store.TryRegisterAsync(RandomNumberGenerator.GetBytes(32), first, Now, Ct);

        var next = Certificate(serverId);
        (await Store.TryRenewAsync(first.Serial, next, Ct)).Should().BeTrue();
        (await Store.TryRenewAsync(first.Serial, Certificate(serverId), Ct)).Should().BeFalse();
        var stored = await Store.GetCertificateAsync(first.Serial, Ct);
        stored!.RenewedTo.Should().Equal(next.Serial);

        await Store.RevokeServerAsync(serverId, Now, Ct);
        (await Store.TryRenewAsync(next.Serial, Certificate(serverId), Ct)).Should().BeFalse();
        (await Store.GetCertificateAsync(next.Serial, Ct))!.RevokedAtMs.Should().Be(Now);
    }

    /// <summary>
    /// A revocation running at the same moment as a renewal leaves nothing live: the two take the server's lock one after the other, so
    /// the revocation always sees the successor too (audit A13, L3). Repeated to give a race on PostgreSQL room to show.
    /// </summary>
    [Fact]
    public async Task RevokeAndRenew_AtTheSameTime_LeaveNothingLive()
    {
        for (var i = 0; i < 20; i++)
        {
            var serverId = Guid.CreateVersion7();
            var first = Certificate(serverId);
            await Store.TryRegisterAsync(RandomNumberGenerator.GetBytes(32), first, Now, Ct);

            var renew = Task.Run(async () => await Store.TryRenewAsync(first.Serial, Certificate(serverId), Ct), Ct);
            var revoke = Task.Run(async () => await Store.RevokeServerAsync(serverId, Now, Ct), Ct);
            await Task.WhenAll(renew, revoke);

            (await Store.HasLiveCertificateAsync(serverId, Now, Ct)).Should().BeFalse($"round {i}: a certificate stayed live after the revocation");
        }
    }

    /// <summary>
    /// Releasing a server ID revokes its live certificates and erases the address binding, but keeps the certificates (the revoked ones
    /// stay on the list); the next registration binds its own address. An unknown server ID is reported, not created.
    /// </summary>
    [Fact]
    public async Task ReleaseServer_RevokesAndFreesTheBinding()
    {
        var serverId = Guid.CreateVersion7();
        var squatter = RandomNumberGenerator.GetBytes(32);
        var squatted = Certificate(serverId);
        await Store.TryRegisterAsync(squatter, squatted, Now, Ct);

        (await Store.ReleaseServerAsync(serverId, Now, Ct)).Should().Be(1);
        (await Store.ReleaseServerAsync(Guid.CreateVersion7(), Now, Ct)).Should().BeNull();

        AuthorityStore.IsReleased((await Store.GetEmailHashAsync(serverId, Ct))!).Should().BeTrue();
        (await Store.GetCertificateAsync(squatted.Serial, Ct))!.RevokedAtMs.Should().Be(Now);
        (await Store.ListRevokedAsync(Now, Ct)).Should().ContainSingle().Which.Should().Equal(squatted.Serial);
        var owner = RandomNumberGenerator.GetBytes(32);
        (await Store.TryRegisterAsync(owner, Certificate(serverId), Now, Ct)).Should().BeTrue("the real owner binds the freed ID");
        (await Store.GetEmailHashAsync(serverId, Ct)).Should().Equal(owner);
        (await Store.TryRegisterAsync(squatter, Certificate(serverId), Now, Ct)).Should().BeFalse("the squatter's address no longer matches");
    }

    /// <summary>The capacity count takes every unexpired certificate; the registration count takes first certificates only, within the period.</summary>
    [Fact]
    public async Task Counts_UnexpiredCertificatesAndRegistrations()
    {
        var serverId = Guid.CreateVersion7();
        var first = Certificate(serverId, Now, Now + Year);
        await Store.TryRegisterAsync(RandomNumberGenerator.GetBytes(32), first, Now, Ct);
        await Store.TryRenewAsync(first.Serial, Certificate(serverId, Now + 10, Now + Year), Ct);
        var expired = Certificate(Guid.CreateVersion7(), Now - Year, Now - 1);
        await Store.TryRegisterAsync(RandomNumberGenerator.GetBytes(32), expired, Now - Year, Ct);

        (await Store.CountUnexpiredCertificatesAsync(Now, Ct)).Should().Be(2, "the renewed pair counts, the expired one does not");
        (await Store.CountRegistrationsSinceAsync(serverId, Now - 1000, Ct)).Should().Be(1, "the successor of a renewal is not a registration");
        (await Store.CountRegistrationsSinceAsync(serverId, Now + 1000, Ct)).Should().Be(0, "outside the period");
    }

    /// <summary>The revocation list holds revoked certificates that have not expired, and nothing else.</summary>
    [Fact]
    public async Task ListRevoked_OnlyUnexpiredRevoked()
    {
        var revoked = Guid.CreateVersion7();
        var shortLived = Certificate(revoked, Now, Now + 1000);
        var longLived = Certificate(revoked);
        await Store.TryRegisterAsync(RandomNumberGenerator.GetBytes(32), shortLived, Now, Ct);
        await Store.TryRenewAsync(shortLived.Serial, longLived, Ct);
        var kept = Certificate(Guid.CreateVersion7());
        await Store.TryRegisterAsync(RandomNumberGenerator.GetBytes(32), kept, Now, Ct);

        await Store.RevokeServerAsync(revoked, Now, Ct);
        var listed = await Store.ListRevokedAsync(Now + 2000, Ct);

        listed.Should().ContainSingle().Which.Should().Equal(longLived.Serial);
    }

    /// <summary>Attempts are counted atomically up to the limit, and a request is deleted once only.</summary>
    [Fact]
    public async Task Requests_AttemptsAndSingleUse()
    {
        var request = new PendingRequest(Guid.CreateVersion7(), PendingRequest.Register, Guid.CreateVersion7(), RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32), Now + 1000, 0);
        await Store.AddRequestAsync(request, Ct);

        var read = await Store.GetRequestAsync(request.RequestId, Ct);
        read!.ServerId.Should().Be(request.ServerId);
        read.PublicKey.Should().Equal(request.PublicKey);
        var counted = new List<bool>();
        for (var i = 0; i < 4; i++)
        {
            counted.Add(await Store.TryCountAttemptAsync(request.RequestId, 3, Ct));
        }

        counted.Should().Equal(true, true, true, false);
        (await Store.TryDeleteRequestAsync(request.RequestId, Ct)).Should().BeTrue();
        (await Store.TryDeleteRequestAsync(request.RequestId, Ct)).Should().BeFalse();

        await Store.AddRequestAsync(request with { RequestId = Guid.CreateVersion7(), Kind = PendingRequest.Revoke, PublicKey = null }, Ct);
        (await Store.DeleteExpiredRequestsAsync(Now + 1000, Ct)).Should().Be(1);
    }

    /// <summary>A relay is admitted, its key replaced, and removed.</summary>
    [Fact]
    public async Task Relays_AdmitReplaceRemove()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        await Store.AdmitRelayAsync("a.example.org", RandomNumberGenerator.GetBytes(32), Now, Ct);
        await Store.AdmitRelayAsync("a.example.org", key, Now, Ct);

        (await Store.ListRelaysAsync(Ct)).Should().ContainSingle().Which.Key.Should().Equal(key);
        (await Store.RemoveRelayAsync("a.example.org", Ct)).Should().BeTrue();
        (await Store.RemoveRelayAsync("a.example.org", Ct)).Should().BeFalse();
        (await Store.ListRelaysAsync(Ct)).Should().BeEmpty();
    }
}
