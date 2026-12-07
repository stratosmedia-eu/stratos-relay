// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Data.Common;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using NSec.Cryptography;
using Stratos.Core.Database;
using Stratos.Relay.Protocol.Authority;
using Stratos.Relay.RegistrationAuthority;
using Stratos.Relay.RegistrationAuthority.Data;
using Stratos.Relay.RegistrationAuthority.Email;
using Stratos.Relay.RegistrationAuthority.Keys;
using Stratos.Relay.RegistrationAuthority.Registration;

namespace Stratos.Relay.Tests.Authority;

/// <summary>
/// The fixes of audit A13 (SEC-AUDIT-SMRS-03) for the registration authority: the proxy-aware rate limit (H1), the revocation
/// budget and request ID in the mail (M2, A1), the certificate capacity and per-server registration limit (M3), revocation answers
/// that never reveal an owner (L1), the operator's release command (L2), and background services that survive failures (A4).
/// </summary>
public sealed class RegistrationAuthorityHardeningTests : IAsyncLifetime
{
    private const string Owner = "owner@example.org";
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"authority-hardening-{Guid.CreateVersion7():N}");
    private readonly CapturingEmailSender _email = new();
    private readonly ManualTimeProvider _time = new();
    private readonly List<WebApplication> _hosts = [];
    private readonly List<HttpClient> _clients = [];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <inheritdoc/>
    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        foreach (var client in _clients)
        {
            client.Dispose();
        }

        foreach (var host in _hosts)
        {
            await host.StopAsync(CancellationToken.None);
            await host.DisposeAsync();
        }

        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    private async Task<(WebApplication App, HttpClient Http, AuthorityClient Client)> StartAsync(params string[] settings)
    {
        var app = await AuthorityHosts.StartAsync("sqlite", null, _dataDir, _email, _time, settings);
        _hosts.Add(app);
        var http = new HttpClient { BaseAddress = new Uri(app.Urls.First() + "/") };
        _clients.Add(http);
        return (app, http, new AuthorityClient(http, _email, _time));
    }

    private static async Task<HttpStatusCode> PostBrokenAsync(HttpClient http, string path, string? forwardedFor = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent("{", Encoding.UTF8, "application/json") };
        if (forwardedFor is not null)
        {
            request.Headers.Add("X-Forwarded-For", forwardedFor);
        }

        using var response = await http.SendAsync(request, Ct);
        return response.StatusCode;
    }

    private static Key NewKey() => Key.Create(SignatureAlgorithm.Ed25519);

    private static async Task<(Key Key, Guid Id, RelayCertificate Certificate)> RegisterNewAsync(AuthorityClient client, string address = Owner)
    {
        var key = NewKey();
        var id = Guid.CreateVersion7();
        return (key, id, await client.RegisterAsync(key, id, address));
    }

    // --- H1: behind a trusted proxy the limit counts the client, not the proxy ---

    /// <summary>Two clients forwarded by a trusted proxy use two buckets: one's limit does not stop the other.</summary>
    [Fact]
    public async Task RateLimit_BehindTrustedProxy_CountsForwardedClients()
    {
        // Arrange: the test client connects from 127.0.0.1, which is the trusted "proxy".
        var (_, http, _) = await StartAsync("--Authority:TrustedProxies=127.0.0.1", "--Authority:RequestsPerHourPerAddress=2");

        // Act
        var first = new List<HttpStatusCode>();
        for (var i = 0; i < 3; i++)
        {
            first.Add(await PostBrokenAsync(http, "authority/v1/registrations", "198.51.100.1"));
        }

        var second = await PostBrokenAsync(http, "authority/v1/registrations", "198.51.100.2");

        // Assert
        first.Should().Equal(HttpStatusCode.BadRequest, HttpStatusCode.BadRequest, HttpStatusCode.TooManyRequests);
        second.Should().Be(HttpStatusCode.BadRequest, "another client has its own bucket");
    }

    /// <summary>A peer that is not a configured proxy cannot choose its own bucket with a header.</summary>
    [Fact]
    public async Task RateLimit_UntrustedPeer_IgnoresForwardedFor()
    {
        var (_, http, _) = await StartAsync("--Authority:RequestsPerHourPerAddress=2");

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 3; i++)
        {
            statuses.Add(await PostBrokenAsync(http, "authority/v1/registrations", $"198.51.100.{i + 1}"));
        }

        statuses.Should().Equal(HttpStatusCode.BadRequest, HttpStatusCode.BadRequest, HttpStatusCode.TooManyRequests);
    }

    /// <summary>A trusted proxy list that is not addresses or networks stops the authority at start.</summary>
    [Fact]
    public void ParseTrustedProxies_Garbage_IsRefused()
    {
        AuthorityHost.ParseTrustedProxies("10.0.0.1, 172.18.0.0/16, ::1").Should().HaveCount(3);
        AuthorityHost.ParseTrustedProxies(string.Empty).Should().BeEmpty();
        var act = () => AuthorityHost.ParseTrustedProxies("proxy.example.org");
        act.Should().Throw<InvalidOperationException>();
    }

    /// <summary>The shared-address limit of the request routes does not apply to renewals: their limit is per server.</summary>
    [Fact]
    public async Task Renew_SharedAddressOverRequestLimit_IsNotStarved()
    {
        var (_, http, _) = await StartAsync("--Authority:RequestsPerHourPerAddress=1");

        var registrations = new List<HttpStatusCode>();
        var renewals = new List<HttpStatusCode>();
        for (var i = 0; i < 4; i++)
        {
            registrations.Add(await PostBrokenAsync(http, "authority/v1/registrations"));
            renewals.Add(await PostBrokenAsync(http, "authority/v1/renewals"));
        }

        registrations.Should().Contain(HttpStatusCode.TooManyRequests);
        renewals.Should().AllBeEquivalentTo(HttpStatusCode.BadRequest);
    }

    /// <summary>After its signatures verify, one server ID renews only so often a day, whoever holds the key.</summary>
    [Fact]
    public async Task Renew_PerServerLimit_StopsRepeats()
    {
        // Arrange
        var (_, _, client) = await StartAsync("--Authority:RenewalsPerDayPerServer=2");
        var (key, _, first) = await RegisterNewAsync(client);
        _time.Advance(TimeSpan.FromDays(335));

        // Act
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 3; i++)
        {
            using var response = await client.PostAsync("authority/v1/renewals", AuthorityRequestSigner.CreateRenewal(key, key, first, AuthorityHosts.AuthorityId, _time), AuthorityJsonContext.Default.AuthorityRenewalRequest);
            statuses.Add(response.StatusCode);
        }

        // Assert
        statuses.Should().Equal(HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.TooManyRequests);
        key.Dispose();
    }

    // --- M2, A1, L1: the owner's way to revoke ---

    /// <summary>With the registration e-mail budget used up, a matching revocation still gets its code.</summary>
    [Fact]
    public async Task Revoke_RegistrationBudgetUsedUp_StillGetsCode()
    {
        // Arrange
        var (_, _, client) = await StartAsync("--Authority:EmailsPerHour=1");
        var (key, id, _) = await RegisterNewAsync(client);
        using var other = NewKey();
        using var refused = await client.PostAsync("authority/v1/registrations", AuthorityRequestSigner.CreateRegistration(other, Guid.CreateVersion7(), AuthorityHosts.AuthorityId, "second@example.org", _time), AuthorityJsonContext.Default.AuthorityRegistrationRequest);

        // Act
        var revoked = await client.RevokeAsync(id, Owner);

        // Assert
        refused.StatusCode.Should().Be(HttpStatusCode.TooManyRequests, "the registration budget is gone");
        revoked.Should().Be(HttpStatusCode.NoContent);
        key.Dispose();
    }

    /// <summary>Registration requests to an address never use up that address's revocation codes.</summary>
    [Fact]
    public async Task Revoke_AddressFloodedWithRegistrations_StillGetsCode()
    {
        // Arrange
        var (_, _, client) = await StartAsync("--Authority:CodesPerDayPerEmail=2");
        var (key, id, _) = await RegisterNewAsync(client);
        for (var i = 0; i < 3; i++)
        {
            using var flood = NewKey();
            using var response = await client.PostAsync("authority/v1/registrations", AuthorityRequestSigner.CreateRegistration(flood, Guid.CreateVersion7(), AuthorityHosts.AuthorityId, Owner, _time), AuthorityJsonContext.Default.AuthorityRegistrationRequest);
            if (i == 2)
            {
                response.StatusCode.Should().Be(HttpStatusCode.TooManyRequests, "the registration bucket of the address is used up");
            }
        }

        // Act / Assert
        (await client.RevokeAsync(id, Owner)).Should().Be(HttpStatusCode.NoContent);
        key.Dispose();
    }

    /// <summary>
    /// A request someone else made (a stranger who knows the address and the server ID, both easy to learn) still hands the owner a
    /// working code: the e-mail names the request ID, and confirming with it revokes.
    /// </summary>
    [Fact]
    public async Task Revoke_CodeFromSomeoneElsesRequest_WorksWithTheIdInTheMail()
    {
        // Arrange
        var (_, http, client) = await StartAsync();
        var (key, id, certificate) = await RegisterNewAsync(client);
        using (var byStranger = await client.PostAsync("authority/v1/revocations", new AuthorityRevocationRequest(id.ToString("D"), Owner), AuthorityJsonContext.Default.AuthorityRevocationRequest))
        {
            byStranger.StatusCode.Should().Be(HttpStatusCode.Accepted);
        }

        // Act: the owner has only the e-mail.
        var requestId = await _email.WaitForRequestIdAsync(Owner, 2);
        var code = await _email.WaitForCodeAsync(Owner, 2);
        using var confirmed = await client.ConfirmAsync("revocations", requestId, code);
        var list = await http.GetByteArrayAsync("authority/v1/revocations", Ct);

        // Assert
        confirmed.StatusCode.Should().Be(HttpStatusCode.NoContent);
        RelayRevocationList.TryRead(list, new RelayAuthorityKeys([_hosts[0].Services.GetRequiredService<AuthorityKeyFiles>().PublicKey]), out var verified).Should().BeTrue();
        verified!.Contains(certificate.Serial.Span).Should().BeTrue();
        key.Dispose();
    }

    /// <summary>
    /// Past the per-address limit a matching revocation request still answers 202, like a miss, and sends nothing more: six requests
    /// tell a stranger nothing about who owns the server.
    /// </summary>
    [Fact]
    public async Task Revoke_PastAddressLimit_AnswersLikeAMiss()
    {
        // Arrange
        var (_, _, client) = await StartAsync("--Authority:CodesPerDayPerEmail=2");
        var (key, id, _) = await RegisterNewAsync(client);
        var before = _email.Sent.Count;

        // Act
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 4; i++)
        {
            using var response = await client.PostAsync("authority/v1/revocations", new AuthorityRevocationRequest(id.ToString("D"), Owner), AuthorityJsonContext.Default.AuthorityRevocationRequest);
            statuses.Add(response.StatusCode);
        }

        await Task.Delay(100, Ct);

        // Assert
        statuses.Should().AllBeEquivalentTo(HttpStatusCode.Accepted);
        (_email.Sent.Count - before).Should().Be(2);
        key.Dispose();
    }

    // --- M3: capacity and cycling ---

    /// <summary>One server ID gets only so many first certificates in 30 days, so cycling one ID through register and revoke is slow.</summary>
    [Fact]
    public async Task Register_SameServerIdCycled_IsLimited()
    {
        // Arrange
        var (_, _, client) = await StartAsync("--Authority:RegistrationsPerServerPer30Days=2");
        var (key, id, _) = await RegisterNewAsync(client);
        (await client.RevokeAsync(id, Owner)).Should().Be(HttpStatusCode.NoContent);
        await client.RegisterAsync(key, id, Owner);
        (await client.RevokeAsync(id, Owner)).Should().Be(HttpStatusCode.NoContent);

        // Act
        using var third = await client.PostAsync("authority/v1/registrations", AuthorityRequestSigner.CreateRegistration(key, id, AuthorityHosts.AuthorityId, Owner, _time), AuthorityJsonContext.Default.AuthorityRegistrationRequest);
        _time.Advance(TimeSpan.FromDays(31));
        using var later = await client.PostAsync("authority/v1/registrations", AuthorityRequestSigner.CreateRegistration(key, id, AuthorityHosts.AuthorityId, Owner, _time), AuthorityJsonContext.Default.AuthorityRegistrationRequest);

        // Assert
        third.StatusCode.Should().Be(HttpStatusCode.TooManyRequests);
        later.StatusCode.Should().Be(HttpStatusCode.Accepted, "the period passed");
        key.Dispose();
    }

    /// <summary>A renewal's successor is not a registration: renewing does not use up the server's share.</summary>
    [Fact]
    public async Task Register_AfterRenewals_CountsOnlyFirstCertificates()
    {
        var (_, _, client) = await StartAsync();
        var (key, id, first) = await RegisterNewAsync(client);
        _time.Advance(TimeSpan.FromDays(335));
        using var renewed = await client.PostAsync("authority/v1/renewals", AuthorityRequestSigner.CreateRenewal(key, key, first, AuthorityHosts.AuthorityId, _time), AuthorityJsonContext.Default.AuthorityRenewalRequest);
        renewed.StatusCode.Should().Be(HttpStatusCode.OK);
        var store = _hosts[0].Services.GetRequiredService<AuthorityStore>();

        var registrations = await store.CountRegistrationsSinceAsync(id, 0, Ct);

        registrations.Should().Be(1);
        key.Dispose();
    }

    /// <summary>
    /// At the certificate capacity new registrations are refused, while a revocation still works and the list route keeps answering with
    /// a full list (100,000 entries, the most the format holds).
    /// </summary>
    [Fact]
    public async Task Register_AtCapacity_RefusedWhileRevocationAndListKeepWorking()
    {
        // Arrange: a real registration, then enough revoked rows to fill the list but one.
        var (app, http, client) = await StartAsync();
        var (key, id, certificate) = await RegisterNewAsync(client);
        await InsertRevokedAsync(app, RelayRevocationList.MaxEntries - 1);
        using var other = NewKey();

        // Act
        using var refused = await client.PostAsync("authority/v1/registrations", AuthorityRequestSigner.CreateRegistration(other, Guid.CreateVersion7(), AuthorityHosts.AuthorityId, "new@example.org", _time), AuthorityJsonContext.Default.AuthorityRegistrationRequest);
        var revoked = await client.RevokeAsync(id, Owner);
        var list = await http.GetByteArrayAsync("authority/v1/revocations", Ct);

        // Assert
        refused.StatusCode.Should().Be(HttpStatusCode.TooManyRequests);
        (await refused.Content.ReadAsStringAsync(Ct)).Should().Contain("authority.at_capacity");
        revoked.Should().Be(HttpStatusCode.NoContent);
        RelayRevocationList.TryRead(list, new RelayAuthorityKeys([app.Services.GetRequiredService<AuthorityKeyFiles>().PublicKey]), out var verified).Should().BeTrue();
        verified!.Count.Should().Be(RelayRevocationList.MaxEntries);
        verified.Contains(certificate.Serial.Span).Should().BeTrue();
        key.Dispose();
    }

    private static async Task InsertRevokedAsync(WebApplication app, int count)
    {
        var db = app.Services.GetRequiredService<IDbConnectionFactory>();
        var serverId = Guid.CreateVersion7().ToString("D");
        var nowMs = TimeProvider.System.GetUtcNow().ToUnixTimeMilliseconds();
        await using var connection = await db.CreateConnectionAsync(Ct);
        await using var transaction = await connection.BeginTransactionAsync(Ct);
        await using (var server = connection.CreateCommand())
        {
            server.Transaction = transaction;
            server.CommandText = "INSERT INTO authority_servers (server_id, email_hash, registered_at_ms) VALUES (@id, @hash, @now)";
            AddParameter(server, "@id", serverId);
            AddParameter(server, "@hash", RandomNumberGenerator.GetBytes(32));
            AddParameter(server, "@now", nowMs);
            await server.ExecuteNonQueryAsync(Ct);
        }

        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = "INSERT INTO authority_certificates (serial, server_id, public_key, not_before_ms, not_after_ms, certificate, revoked_at_ms, renewed_to) "
            + "VALUES (@serial, @id, @key, @from, @until, 'x', @now, NULL)";
        var serial = AddParameter(insert, "@serial", new byte[16]);
        AddParameter(insert, "@id", serverId);
        AddParameter(insert, "@key", new byte[32]);
        AddParameter(insert, "@from", nowMs - 1000);
        AddParameter(insert, "@until", nowMs + (365L * 24 * 3_600_000));
        AddParameter(insert, "@now", nowMs);
        for (var i = 0; i < count; i++)
        {
            serial.Value = RandomNumberGenerator.GetBytes(16);
            await insert.ExecuteNonQueryAsync(Ct);
        }

        await transaction.CommitAsync(Ct);
    }

    private static DbParameter AddParameter(DbCommand command, string name, object value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value;
        command.Parameters.Add(parameter);
        return parameter;
    }

    // --- L2: the operator frees a squatted ID ---

    /// <summary>
    /// <c>release-server</c> revokes the squatter's certificate (its serial stays on the list) and erases the address binding, so the real
    /// owner registers the server ID with their own address.
    /// </summary>
    [Fact]
    public async Task ReleaseServerCommand_FreesTheIdForItsRealOwner()
    {
        // Arrange: a squatter registers the ID first.
        var (app, _, client) = await StartAsync();
        var (squatterKey, id, squatted) = await RegisterNewAsync(client, "squatter@example.org");
        await app.StopAsync(CancellationToken.None);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        var output = new StringWriter();
        var error = new StringWriter();

        // Act
        var code = await AuthorityHost.RunAsync(["release-server", id.ToString("D"), $"--Authority:DataDir={_dataDir}", $"--Authority:AuthorityId={AuthorityHosts.AuthorityId}"], output, error);
        var unknown = await AuthorityHost.RunAsync(["release-server", Guid.CreateVersion7().ToString("D"), $"--Authority:DataDir={_dataDir}", $"--Authority:AuthorityId={AuthorityHosts.AuthorityId}"], new StringWriter(), new StringWriter());
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        var (second, http, secondClient) = await StartAsync();
        using var ownerKey = NewKey();
        var real = await secondClient.RegisterAsync(ownerKey, id, "real-owner@example.org");
        var list = await http.GetByteArrayAsync("authority/v1/revocations", Ct);

        // Assert
        code.Should().Be(0, error.ToString());
        output.ToString().Should().Contain("1 certificates revoked");
        unknown.Should().Be(1);
        real.ServerId.Should().Be(id);
        RelayRevocationList.TryRead(list, new RelayAuthorityKeys([second.Services.GetRequiredService<AuthorityKeyFiles>().PublicKey]), out var verified).Should().BeTrue();
        verified!.Contains(squatted.Serial.Span).Should().BeTrue("the squatter's certificate stays revoked");
        verified.Contains(real.Serial.Span).Should().BeFalse();
        squatterKey.Dispose();
    }

    /// <summary>A released ID has no owner address: a revocation request with the old address answers like a miss and sends nothing.</summary>
    [Fact]
    public async Task ReleasedServer_OldAddress_CannotRevoke()
    {
        var (app, _, client) = await StartAsync();
        var (key, id, _) = await RegisterNewAsync(client, "squatter@example.org");
        await app.Services.GetRequiredService<AuthorityService>().ReleaseServerAsync(id, Ct);
        var before = _email.Sent.Count;

        using var response = await client.PostAsync("authority/v1/revocations", new AuthorityRevocationRequest(id.ToString("D"), "squatter@example.org"), AuthorityJsonContext.Default.AuthorityRevocationRequest);
        await Task.Delay(100, Ct);

        response.StatusCode.Should().Be(HttpStatusCode.Accepted);
        _email.Sent.Count.Should().Be(before);
        key.Dispose();
    }

    // --- Cached list documents ---

    /// <summary>The list documents are serialized once for as long as the list is current, not on every anonymous request.</summary>
    [Fact]
    public async Task GetRevocationJson_WithinCacheWindow_ReturnsTheSameBytes()
    {
        var (app, _, _) = await StartAsync();
        var service = app.Services.GetRequiredService<AuthorityService>();

        var first = await service.GetRevocationJsonAsync(Ct);
        var second = await service.GetRevocationJsonAsync(Ct);
        var federation = await service.GetAllowlistJsonAsync(Ct);

        second.Should().BeSameAs(first);
        federation.Should().NotBeEmpty();
    }

    // --- A4: background services survive failures ---

    /// <summary>A failed sweep is logged and tried again; it never ends the service.</summary>
    [Fact]
    public async Task Sweeper_DatabaseFailure_KeepsRunning()
    {
        // Arrange
        var calls = 0;
        var sweeper = new ExpiredRequestSweeper(
            _ => ++calls == 1 ? throw new TestDbException() : Task.FromResult(0),
            TimeSpan.FromMilliseconds(20),
            TimeProvider.System,
            NullLogger<ExpiredRequestSweeper>.Instance);

        // Act
        await sweeper.StartAsync(Ct);
        for (var i = 0; i < 200 && Volatile.Read(ref calls) < 3; i++)
        {
            await Task.Delay(20, Ct);
        }

        // Assert
        Volatile.Read(ref calls).Should().BeGreaterThanOrEqualTo(3);
        sweeper.ExecuteTask!.IsCompleted.Should().BeFalse();
        await sweeper.StopAsync(CancellationToken.None);
    }

    /// <summary>One bad address or a failed logon drops that e-mail only: later codes still go out.</summary>
    [Fact]
    public async Task Outbox_FormatAndTlsFailures_DoNotStopTheLoop()
    {
        // Arrange
        var sender = new FailingEmailSender(new FormatException(), new System.Security.Authentication.AuthenticationException(), new ArgumentException("x"));
        var outbox = new EmailOutbox(sender, NullLogger<EmailOutbox>.Instance);
        await outbox.StartAsync(Ct);

        // Act
        for (var i = 0; i < 4; i++)
        {
            outbox.TryQueue(new($"user{i}@example.org", "subject", "body")).Should().BeTrue();
        }

        for (var i = 0; i < 200 && sender.Delivered.IsEmpty; i++)
        {
            await Task.Delay(20, Ct);
        }

        // Assert
        sender.Delivered.Should().ContainSingle().Which.To.Should().Be("user3@example.org");
        outbox.ExecuteTask!.IsCompleted.Should().BeFalse();
        await outbox.StopAsync(CancellationToken.None);
    }

    private sealed class TestDbException : DbException
    {
    }

    private sealed class FailingEmailSender(params Exception[] failures) : IEmailSender
    {
        private int _next;

        public System.Collections.Concurrent.ConcurrentQueue<EmailMessage> Delivered { get; } = new();

        public Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
        {
            var index = Interlocked.Increment(ref _next) - 1;
            if (index < failures.Length)
            {
                throw failures[index];
            }

            Delivered.Enqueue(message);
            return Task.CompletedTask;
        }
    }
}
