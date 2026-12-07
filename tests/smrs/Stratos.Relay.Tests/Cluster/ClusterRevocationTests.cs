// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using NSec.Cryptography;
using Stratos.Relay.Authority;
using Stratos.Relay.Cluster;
using Stratos.Relay.Protocol;
using Stratos.Relay.Protocol.Authority;
using Stratos.Relay.RegistrationAuthority.Keys;
using Stratos.Relay.Tests.Authority;

namespace Stratos.Relay.Tests.Cluster;

/// <summary>
/// SMRS-05 revocation fan-out: a revocation list one node fetched from the authority reaches the other nodes over the bus, where each
/// checks the authority's signature itself and ends the registrations the list revokes. The bus is never trusted for a list.
/// </summary>
public sealed class ClusterRevocationTests : ClusterTestBase
{
    private const string Owner = "owner@example.org";
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"relay-cluster-authority-{Guid.CreateVersion7():N}");
    private readonly CapturingEmailSender _email = new();
    private readonly InMemoryClusterHub _hub = new();
    private WebApplication? _authority;
    private HttpClient? _http;

    private AuthorityKeyFiles AuthorityKeys => _authority!.Services.GetRequiredService<AuthorityKeyFiles>();

    /// <inheritdoc/>
    public override async ValueTask InitializeAsync()
    {
        _authority = await AuthorityHosts.StartAsync("sqlite", null, Path.Combine(_dataDir, "authority"), _email);
        _http = new HttpClient { BaseAddress = new Uri(_authority.Urls.First() + "/") };
    }

    /// <inheritdoc/>
    public override async ValueTask DisposeAsync()
    {
        await base.DisposeAsync();
        _http?.Dispose();
        if (_authority is not null)
        {
            await _authority.StopAsync(CancellationToken.None);
            await _authority.DisposeAsync();
        }

        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    private Task<TestNode> StartNodeAsync(string name, bool fetchesFromAuthority) =>
        Nodes.StartAsync(
            name,
            _hub.Connect(),
            fetchesFromAuthority
                ? [$"--Relay:AuthorityKeys={AuthorityKeys.PublicKeyText}", $"--Relay:AuthorityUrl={_authority!.Urls.First()}"]
                : [$"--Relay:AuthorityKeys={AuthorityKeys.PublicKeyText}"]);

    /// <summary>
    /// A server stays connected to node B. The owner revokes its certificate; only node A refreshes from the authority. Node B, which
    /// never asked the authority, ends the registration because A passed the signed list on.
    /// </summary>
    [Fact]
    public async Task Revocation_FetchedByOneNode_EndsTheRegistrationOnAnother()
    {
        // Arrange
        var client = new AuthorityClient(_http!, _email, TimeProvider.System);
        var certificate = await client.RegisterAsync(ServerKey, ServerId, Owner);
        var a = await StartNodeAsync("a", fetchesFromAuthority: true);
        var b = await StartNodeAsync("b", fetchesFromAuthority: false);
        var server = new RelayServerConnection(new RelayServerSettings(b.Uri, b.RelayId, ServerId) { Certificate = () => certificate }, ServerKey, new RecordingSessions());
        using var stop = new CancellationTokenSource();
        var run = server.RunAsync(stop.Token);
        await WaitUntilAsync(() => server.IsRegistered && b.Registry.Count == 1, TimeSpan.FromSeconds(10));
        await WaitUntilAsync(() => b.Cluster.SubscribedServers == 1 && a.Cluster.OpenStreams == 0, TimeSpan.FromSeconds(10));
        await Task.Delay(300, Ct);

        // Act
        (await client.RevokeAsync(ServerId, Owner)).Should().Be(HttpStatusCode.NoContent);
        await a.App.Services.GetRequiredService<AuthorityListRefresher>().RefreshOnceAsync(Ct);

        // Assert
        await WaitUntilAsync(() => b.Registry.Count == 0, TimeSpan.FromSeconds(10));
        b.App.Services.GetRequiredService<AuthorityTrust>().Revocations!.Count.Should().Be(1);
        await WaitUntilAsync(() => server.LastErrorCode == RelayErrorCodes.CertificateRefused, TimeSpan.FromSeconds(10));
        await stop.CancelAsync();
        await run;
        await server.DisposeAsync();
    }

    /// <summary>
    /// Nothing but the authority's signature makes a list valid: a list signed by another key, a damaged list and noise on the bus are
    /// all ignored, and the registration stays.
    /// </summary>
    [Fact]
    public async Task Revocation_ForgedOrDamagedListOnTheBus_IsIgnored()
    {
        // Arrange
        var client = new AuthorityClient(_http!, _email, TimeProvider.System);
        var certificate = await client.RegisterAsync(ServerKey, ServerId, Owner);
        var b = await StartNodeAsync("b", fetchesFromAuthority: false);
        var server = new RelayServerConnection(new RelayServerSettings(b.Uri, b.RelayId, ServerId) { Certificate = () => certificate }, ServerKey, new RecordingSessions());
        using var stop = new CancellationTokenSource();
        var run = server.RunAsync(stop.Token);
        await WaitUntilAsync(() => server.IsRegistered && b.Registry.Count == 1, TimeSpan.FromSeconds(10));
        await WaitUntilAsync(() => b.Cluster.SubscribedServers == 1, TimeSpan.FromSeconds(10));
        using var other = Key.Create(SignatureAlgorithm.Ed25519);
        var nowMs = TimeProvider.System.GetUtcNow().ToUnixTimeMilliseconds();
        var forged = RelayRevocationList.Sign(other, nowMs, nowMs + 86_400_000, [certificate.Serial]).ToJson();
        var forger = _hub.Connect();

        // Act
        await forger.PublishAsync(ClusterSubjects.Revocations, forged, null, Ct);
        await forger.PublishAsync(ClusterSubjects.Revocations, forged[..(forged.Length / 2)], null, Ct);
        await forger.PublishAsync(ClusterSubjects.Revocations, [], null, Ct);
        await forger.PublishAsync(ClusterSubjects.Allowlist, "{}"u8.ToArray(), null, Ct);
        await Task.Delay(500, Ct);

        // Assert
        b.Registry.Count.Should().Be(1);
        b.App.Services.GetRequiredService<AuthorityTrust>().Revocations.Should().BeNull();
        await stop.CancelAsync();
        await run;
        await server.DisposeAsync();
    }
}
