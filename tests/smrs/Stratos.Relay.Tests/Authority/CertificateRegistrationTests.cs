// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using NSec.Cryptography;
using Stratos.Relay.Authority;
using Stratos.Relay.Protocol;
using Stratos.Relay.Protocol.Authority;
using Stratos.Relay.RegistrationAuthority.Keys;
using Stratos.Relay.RegistrationAuthority.Registration;
using Stratos.Relay.Signaling;
using Stratos.Relay.Tests.Database;

namespace Stratos.Relay.Tests.Authority;

/// <summary>
/// The acceptance of SMRS-03 end to end: a registration authority and a relay node that trusts it, both in this process. Expired
/// and revoked certificates are refused by the node; revoked and unadmitted relays get no federation trust.
/// </summary>
public sealed class CertificateRegistrationTests : IAsyncLifetime
{
    private const string RelayId = "relay.test.example.org";
    private const string Owner = "owner@example.org";
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"authority-node-{Guid.CreateVersion7():N}");
    private readonly CapturingEmailSender _email = new();
    private readonly Key _serverKey = Key.Create(SignatureAlgorithm.Ed25519);
    private readonly Guid _serverId = Guid.CreateVersion7();
    private readonly List<WebApplication> _relays = [];
    private WebApplication? _authority;
    private HttpClient? _http;
    private AuthorityClient? _client;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private AuthorityKeyFiles AuthorityKeys => _authority!.Services.GetRequiredService<AuthorityKeyFiles>();

    /// <inheritdoc/>
    public async ValueTask InitializeAsync()
    {
        _authority = await AuthorityHosts.StartAsync("sqlite", null, Path.Combine(_dataDir, "authority"), _email);
        _http = new HttpClient { BaseAddress = new Uri(_authority.Urls.First() + "/") };
        _client = new AuthorityClient(_http, _email, TimeProvider.System);
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        _serverKey.Dispose();
        _http?.Dispose();
        foreach (var relay in _relays)
        {
            await relay.StopAsync(CancellationToken.None);
            await relay.DisposeAsync();
        }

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

    private async Task<(WebApplication App, Uri Uri)> StartRelayAsync(bool online = true)
    {
        List<string> settings = [$"--Relay:AuthorityKeys={AuthorityKeys.PublicKeyText}"];
        if (online)
        {
            settings.Add($"--Relay:AuthorityUrl={_authority!.Urls.First()}");
        }

        var app = RelayHosts.Build("sqlite", null, Path.Combine(_dataDir, "relay"), RelayId, settings: settings);
        _relays.Add(app);
        await RelayHost.MigrateAsync(app, Ct);
        await app.StartAsync(Ct);
        return (app, new Uri(app.Urls.First().Replace("http://", "ws://", StringComparison.Ordinal) + RelaySignalingEndpoint.Path));
    }

    private static Task RefreshAsync(WebApplication relay) => relay.Services.GetRequiredService<AuthorityListRefresher>().RefreshOnceAsync(Ct);

    /// <summary>Runs the server's side of the handshake and returns the relay's first answer: <c>relay.welcome</c> or the error code.</summary>
    private static async Task<string> RegisterAsync(Uri relay, Key key, Guid serverId, RelayCertificate? certificate)
    {
        using var socket = new ClientWebSocket();
        socket.Options.AddSubProtocol(RelayProtocol.SubProtocol);
        await socket.ConnectAsync(relay, Ct);
        var hello = await ReceiveAsync(socket);
        RelayMessageReader.TryReadHello(hello, out var parsed, out _).Should().BeTrue();
        var signer = new RelayRegistrationSigner(key, serverId, RelayId, TimeProvider.System, certificate: certificate);
        signer.TryAnswer(parsed!, out var answer, out _, Ct).Should().BeTrue();
        await socket.SendAsync(RelayMessageWriter.Write(answer!), WebSocketMessageType.Text, endOfMessage: true, Ct);
        var reply = await ReceiveAsync(socket);
        if (RelayMessageReader.TryReadWelcome(reply, out _, out _))
        {
            return RelayMessageTypes.RelayWelcome;
        }

        RelayMessageReader.TryReadError(reply, out var error, out _).Should().BeTrue();
        return error!.Code;
    }

    private static async Task<byte[]> ReceiveAsync(ClientWebSocket socket)
    {
        var buffer = new byte[RelayProtocol.MaxMessageBytes];
        var count = 0;
        while (true)
        {
            var result = await socket.ReceiveAsync(buffer.AsMemory(count), Ct);
            result.MessageType.Should().Be(WebSocketMessageType.Text);
            count += result.Count;
            if (result.EndOfMessage)
            {
                return buffer[..count];
            }
        }
    }

    /// <summary>
    /// A server with the authority's certificate registers on the node; after the owner revokes it by e-mail and the node refreshes its
    /// list, the same registration is refused, also by a node restarted without the authority.
    /// </summary>
    [Fact]
    public async Task Register_CertificateThenRevoked_RefusedAfterRefreshAndRestart()
    {
        // Arrange
        var certificate = await _client!.RegisterAsync(_serverKey, _serverId, Owner);
        var (relay, uri) = await StartRelayAsync();

        // Act / Assert
        (await RegisterAsync(uri, _serverKey, _serverId, certificate)).Should().Be(RelayMessageTypes.RelayWelcome);
        (await _client.RevokeAsync(_serverId, Owner)).Should().Be(HttpStatusCode.NoContent);
        await RefreshAsync(relay);
        (await RegisterAsync(uri, _serverKey, _serverId, certificate)).Should().Be(RelayErrorCodes.CertificateRefused);

        await relay.StopAsync(Ct);
        var (_, offline) = await StartRelayAsync(online: false);
        (await RegisterAsync(offline, _serverKey, _serverId, certificate)).Should().Be(RelayErrorCodes.CertificateRefused, "the stored list applies offline");
    }

    /// <summary>
    /// A server that stays connected is ended when its certificate is revoked (audit A13, M1): the next refresh of the list closes the
    /// registration with <c>certificate_refused</c>, its clients can no longer reach it, and a refresh with nothing new leaves it alone.
    /// </summary>
    [Fact]
    public async Task Registered_ThenRevoked_IsEndedByTheNextRefresh()
    {
        // Arrange
        var certificate = await _client!.RegisterAsync(_serverKey, _serverId, Owner);
        var (relay, uri) = await StartRelayAsync();
        var registry = relay.Services.GetRequiredService<SignalingRegistry>();
        using var socket = await OpenRegistrationAsync(uri, _serverKey, _serverId, certificate);
        await RefreshAsync(relay);
        registry.Count.Should().Be(1, "nothing was revoked: the refresh leaves the registration alone");

        // Act
        (await _client.RevokeAsync(_serverId, Owner)).Should().Be(HttpStatusCode.NoContent);
        await RefreshAsync(relay);
        var told = await ReceiveAsync(socket);

        // Assert
        RelayMessageReader.TryReadError(told, out var error, out _).Should().BeTrue();
        error!.Code.Should().Be(RelayErrorCodes.CertificateRefused);
        var close = await socket.ReceiveAsync(new byte[16], Ct);
        close.MessageType.Should().Be(WebSocketMessageType.Close);
        await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, Ct);
        for (var i = 0; i < 200 && registry.Count > 0; i++)
        {
            await Task.Delay(25, Ct);
        }

        registry.Count.Should().Be(0);
    }

    private static async Task<ClientWebSocket> OpenRegistrationAsync(Uri relay, Key key, Guid serverId, RelayCertificate certificate)
    {
        var socket = new ClientWebSocket();
        socket.Options.AddSubProtocol(RelayProtocol.SubProtocol);
        await socket.ConnectAsync(relay, Ct);
        RelayMessageReader.TryReadHello(await ReceiveAsync(socket), out var hello, out _).Should().BeTrue();
        new RelayRegistrationSigner(key, serverId, RelayId, TimeProvider.System, certificate: certificate).TryAnswer(hello!, out var answer, out _, Ct).Should().BeTrue();
        await socket.SendAsync(RelayMessageWriter.Write(answer!), WebSocketMessageType.Text, endOfMessage: true, Ct);
        RelayMessageReader.TryReadWelcome(await ReceiveAsync(socket), out _, out _).Should().BeTrue();
        return socket;
    }

    /// <summary>
    /// A node that trusts an authority refuses a registration without a certificate, with an expired one, with one for another key (a
    /// squatter) or from another authority; and pins nothing, so the real server is never locked out by a squatter.
    /// </summary>
    [Fact]
    public async Task Register_WithoutValidCertificate_IsRefused()
    {
        // Arrange
        var (_, uri) = await StartRelayAsync();
        var nowMs = TimeProvider.System.GetUtcNow().ToUnixTimeMilliseconds();
        var serverKey = _serverKey.PublicKey.Export(KeyBlobFormat.RawPublicKey);
        var expired = RelayCertificate.Issue(AuthorityKeys.SigningKey, RandomNumberGenerator.GetBytes(16), _serverId, serverKey, nowMs - 86_400_000, nowMs - 1000);
        using var otherAuthority = Key.Create(SignatureAlgorithm.Ed25519);
        var foreign = RelayCertificate.Issue(otherAuthority, RandomNumberGenerator.GetBytes(16), _serverId, serverKey, nowMs, nowMs + 86_400_000);
        var valid = await _client!.RegisterAsync(_serverKey, _serverId, Owner);
        using var squatter = Key.Create(SignatureAlgorithm.Ed25519);

        // Act / Assert
        (await RegisterAsync(uri, _serverKey, _serverId, null)).Should().Be(RelayErrorCodes.CertificateRefused);
        (await RegisterAsync(uri, _serverKey, _serverId, expired)).Should().Be(RelayErrorCodes.CertificateRefused);
        (await RegisterAsync(uri, _serverKey, _serverId, foreign)).Should().Be(RelayErrorCodes.CertificateRefused);
        (await RegisterAsync(uri, squatter, _serverId, valid)).Should().Be(RelayErrorCodes.CertificateRefused);
        (await RegisterAsync(uri, squatter, _serverId, null)).Should().Be(RelayErrorCodes.CertificateRefused);
        (await RegisterAsync(uri, _serverKey, _serverId, valid)).Should().Be(RelayMessageTypes.RelayWelcome, "the squatter pinned nothing");
    }

    /// <summary>After a renewal with a new key, the node accepts the new certificate with the new key, and the old one still in the overlap.</summary>
    [Fact]
    public async Task Register_RenewedCertificateWithNewKey_IsAccepted()
    {
        // Arrange: an authority whose renewal window is the whole lifetime, so a renewal is allowed at once.
        await _authority!.StopAsync(CancellationToken.None);
        await _authority.DisposeAsync();
        _authority = await AuthorityHosts.StartAsync("sqlite", null, Path.Combine(_dataDir, "authority"), _email, null, "--Authority:CertificateLifetimeDays=30", "--Authority:RenewalWindowDays=30");
        using var http = new HttpClient { BaseAddress = new Uri(_authority.Urls.First() + "/") };
        var client = new AuthorityClient(http, _email, TimeProvider.System);
        var first = await client.RegisterAsync(_serverKey, _serverId, Owner);
        await Task.Delay(10, Ct);
        using var newKey = Key.Create(SignatureAlgorithm.Ed25519);
        using var renewed = await client.PostAsync("authority/v1/renewals", AuthorityRequestSigner.CreateRenewal(_serverKey, newKey, first, AuthorityHosts.AuthorityId, TimeProvider.System), AuthorityJsonContext.Default.AuthorityRenewalRequest);
        renewed.StatusCode.Should().Be(HttpStatusCode.OK);
        var issued = await System.Net.Http.Json.HttpContentJsonExtensions.ReadFromJsonAsync(renewed.Content, AuthorityJsonContext.Default.AuthorityCertificateIssued, Ct);
        RelayCertificate.TryParse(issued!.Certificate, out var next).Should().BeTrue();
        var (_, uri) = await StartRelayAsync();

        // Act / Assert
        (await RegisterAsync(uri, newKey, _serverId, next)).Should().Be(RelayMessageTypes.RelayWelcome);
        (await RegisterAsync(uri, _serverKey, _serverId, first)).Should().Be(RelayMessageTypes.RelayWelcome);
    }

    /// <summary>
    /// Federation admission (SMRS-03.3/03.4): a relay the operator admitted is trusted by the node after a refresh; once removed, it is
    /// not; a relay never admitted, or one presenting another key, never is.
    /// </summary>
    [Fact]
    public async Task Federation_AdmittedThenRemoved_TrustFollowsTheList()
    {
        // Arrange
        using var peer = Key.Create(SignatureAlgorithm.Ed25519);
        var peerKey = peer.PublicKey.Export(KeyBlobFormat.RawPublicKey);
        var service = _authority!.Services.GetRequiredService<AuthorityService>();
        await service.AdmitRelayAsync("eu-fra-1.relay.example.org", RelayEncoding.Encode(peerKey), Ct);
        var (relay, _) = await StartRelayAsync();
        await RefreshAsync(relay);
        var trust = relay.Services.GetRequiredService<AuthorityTrust>();

        // Act / Assert
        trust.IsAdmittedRelay("eu-fra-1.relay.example.org", peerKey).Should().BeTrue();
        trust.IsAdmittedRelay("eu-fra-1.relay.example.org", new byte[32]).Should().BeFalse();
        trust.IsAdmittedRelay("rogue.example.org", peerKey).Should().BeFalse();

        await service.RemoveRelayAsync("eu-fra-1.relay.example.org", Ct);
        await RefreshAsync(relay);
        trust.IsAdmittedRelay("eu-fra-1.relay.example.org", peerKey).Should().BeFalse();
    }

    /// <summary>The server-side helper sends the certificate its source gives, so a server registers on a node that requires one.</summary>
    [Fact]
    public async Task ServerConnection_WithCertificateSource_Registers()
    {
        // Arrange
        var certificate = await _client!.RegisterAsync(_serverKey, _serverId, Owner);
        var (_, uri) = await StartRelayAsync();
        var settings = new RelayServerSettings(uri, RelayId, _serverId) { Certificate = () => certificate };
        await using var connection = new RelayServerConnection(settings, _serverKey, new NoSessions());
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);

        // Act
        var run = connection.RunAsync(stop.Token);
        for (var i = 0; i < 200 && !connection.IsRegistered; i++)
        {
            await Task.Delay(50, Ct);
        }

        // Assert
        connection.IsRegistered.Should().BeTrue();
        await stop.CancelAsync();
        await run.ContinueWith(_ => { }, TaskScheduler.Default);
    }

    /// <summary>A handler that never gets a session.</summary>
    private sealed class NoSessions : IRelayServerSessions
    {
        /// <inheritdoc/>
        public ValueTask OnSessionOpenAsync(SessionOpen open, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        /// <inheritdoc/>
        public ValueTask OnOfferAsync(SignalOffer offer, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        /// <inheritdoc/>
        public ValueTask OnCandidatesAsync(SignalCandidates candidates, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        /// <inheritdoc/>
        public ValueTask OnPunchStartAsync(PunchStart start, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        /// <inheritdoc/>
        public ValueTask OnSessionClosedAsync(SessionClose close, CancellationToken cancellationToken) => ValueTask.CompletedTask;
    }
}
