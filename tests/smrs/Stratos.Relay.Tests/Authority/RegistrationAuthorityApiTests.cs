// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.Http.Json;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using NSec.Cryptography;
using Stratos.Relay.Protocol;
using Stratos.Relay.Protocol.Authority;
using Stratos.Relay.RegistrationAuthority.Keys;
using Stratos.Relay.RegistrationAuthority.Registration;

namespace Stratos.Relay.Tests.Authority;

/// <summary>Tests the registration authority's API end to end on SQLite (SMRS-03.1, section 13.5), with the e-mail captured.</summary>
public sealed class RegistrationAuthorityApiTests : IAsyncLifetime
{
    private const string Owner = "owner@example.org";
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"authority-api-{Guid.CreateVersion7():N}");
    private readonly CapturingEmailSender _email = new();
    private readonly ManualTimeProvider _time = new();
    private readonly Key _serverKey = Key.Create(SignatureAlgorithm.Ed25519);
    private readonly Guid _serverId = Guid.CreateVersion7();
    private WebApplication? _app;
    private HttpClient? _http;
    private AuthorityClient? _client;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private RelayCertificateValidator Validator => new(
        new RelayAuthorityKeys([_app!.Services.GetRequiredService<AuthorityKeyFiles>().PublicKey]), _time);

    /// <inheritdoc/>
    public async ValueTask InitializeAsync()
    {
        _app = await AuthorityHosts.StartAsync("sqlite", null, _dataDir, _email, _time, "--Authority:CodesPerDayPerEmail=5");
        _http = new HttpClient { BaseAddress = new Uri(_app.Urls.First() + "/") };
        _client = new AuthorityClient(_http, _email, _time);
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        _serverKey.Dispose();
        _http?.Dispose();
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
    }

    /// <summary>Request, code by e-mail, confirmation: the server gets a one-year certificate for its ID and key.</summary>
    [Fact]
    public async Task Register_WithEmailedCode_IssuesOneYearCertificate()
    {
        // Act
        var certificate = await _client!.RegisterAsync(_serverKey, _serverId, Owner);

        // Assert
        Validator.Check(certificate, _serverId, _serverKey.PublicKey.Export(KeyBlobFormat.RawPublicKey), null).Should().Be(RelayCertificateCheck.Valid);
        (certificate.NotAfterMs - certificate.NotBeforeMs).Should().Be((long)TimeSpan.FromDays(365).TotalMilliseconds);
        _email.Sent.Should().ContainSingle().Which.Body.Should().Contain(_serverId.ToString("D"));
    }

    /// <summary>A second registration while a certificate is live is a conflict.</summary>
    [Fact]
    public async Task Register_WhileLive_IsConflict()
    {
        await _client!.RegisterAsync(_serverKey, _serverId, Owner);
        using var again = await _client.PostAsync("authority/v1/registrations", AuthorityRequestSigner.CreateRegistration(_serverKey, _serverId, AuthorityHosts.AuthorityId, Owner, _time), AuthorityJsonContext.Default.AuthorityRegistrationRequest);
        again.StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    /// <summary>Requests that fail a check are refused before any e-mail is sent.</summary>
    /// <param name="change">Which defect to build.</param>
    /// <param name="status">The expected status.</param>
    [Theory]
    [InlineData("other-authority", HttpStatusCode.Unauthorized)]
    [InlineData("email-changed", HttpStatusCode.Unauthorized)]
    [InlineData("bad-email", HttpStatusCode.BadRequest)]
    [InlineData("header-injection", HttpStatusCode.BadRequest)]
    [InlineData("clock", HttpStatusCode.BadRequest)]
    [InlineData("zero-id", HttpStatusCode.BadRequest)]
    public async Task Register_BadRequest_IsRefusedWithoutEmail(string change, HttpStatusCode status)
    {
        var request = AuthorityRequestSigner.CreateRegistration(_serverKey, _serverId, change == "other-authority" ? "ca.other.example.org" : AuthorityHosts.AuthorityId, Owner, _time);
        request = change switch
        {
            "email-changed" => request with { Email = "thief@example.org" },
            "bad-email" => AuthorityRequestSigner.CreateRegistration(_serverKey, _serverId, AuthorityHosts.AuthorityId, "not an address", _time),
            "header-injection" => AuthorityRequestSigner.CreateRegistration(_serverKey, _serverId, AuthorityHosts.AuthorityId, "a@example.org\r\nBcc: b@example.org", _time),
            "clock" => request with { TimestampMs = request.TimestampMs - (6 * 60_000) },
            "zero-id" => request with { ServerId = Guid.Empty.ToString("D") },
            _ => request,
        };

        using var response = await _client!.PostAsync("authority/v1/registrations", request, AuthorityJsonContext.Default.AuthorityRegistrationRequest);

        response.StatusCode.Should().Be(status);
        response.Content.Headers.ContentType!.MediaType.Should().Be("application/problem+json");
        _email.Sent.Should().BeEmpty();
    }

    /// <summary>Five wrong codes use the request up: even the right code no longer works.</summary>
    [Fact]
    public async Task Confirm_FiveWrongCodes_RequestIsGone()
    {
        // Arrange
        using var started = await _client!.PostAsync("authority/v1/registrations", AuthorityRequestSigner.CreateRegistration(_serverKey, _serverId, AuthorityHosts.AuthorityId, Owner, _time), AuthorityJsonContext.Default.AuthorityRegistrationRequest);
        var requestId = (await started.Content.ReadFromJsonAsync(AuthorityJsonContext.Default.AuthorityRequestAccepted, Ct))!.RequestId;
        var code = await _email.WaitForCodeAsync(Owner);
        var wrong = code == "000000" ? "000001" : "000000";

        // Act
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < AuthorityService.MaxCodeAttempts; i++)
        {
            using var attempt = await _client.ConfirmAsync("registrations", requestId, wrong);
            statuses.Add(attempt.StatusCode);
        }

        using var right = await _client.ConfirmAsync("registrations", requestId, code);

        // Assert
        statuses.Should().AllBeEquivalentTo(HttpStatusCode.BadRequest);
        right.StatusCode.Should().Be(HttpStatusCode.BadRequest, "the request is gone; the answer is the same as for a wrong code");
    }

    /// <summary>A code works once: a second confirmation with the same code is refused.</summary>
    [Fact]
    public async Task Confirm_SameCodeTwice_SecondIsRefused()
    {
        using var started = await _client!.PostAsync("authority/v1/registrations", AuthorityRequestSigner.CreateRegistration(_serverKey, _serverId, AuthorityHosts.AuthorityId, Owner, _time), AuthorityJsonContext.Default.AuthorityRegistrationRequest);
        var requestId = (await started.Content.ReadFromJsonAsync(AuthorityJsonContext.Default.AuthorityRequestAccepted, Ct))!.RequestId;
        var code = await _email.WaitForCodeAsync(Owner);

        using var first = await _client.ConfirmAsync("registrations", requestId, code);
        using var second = await _client.ConfirmAsync("registrations", requestId, code);

        first.StatusCode.Should().Be(HttpStatusCode.OK);
        second.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    /// <summary>A code expires, and an expired request answers like a wrong code.</summary>
    [Fact]
    public async Task Confirm_ExpiredCode_IsRefused()
    {
        using var started = await _client!.PostAsync("authority/v1/registrations", AuthorityRequestSigner.CreateRegistration(_serverKey, _serverId, AuthorityHosts.AuthorityId, Owner, _time), AuthorityJsonContext.Default.AuthorityRegistrationRequest);
        var requestId = (await started.Content.ReadFromJsonAsync(AuthorityJsonContext.Default.AuthorityRequestAccepted, Ct))!.RequestId;
        var code = await _email.WaitForCodeAsync(Owner);
        _time.Advance(TimeSpan.FromMinutes(16));

        using var expired = await _client.ConfirmAsync("registrations", requestId, code);

        expired.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    /// <summary>Renewal in the window, signed by the old key, gives a certificate for the new key; a repeat gives the same one.</summary>
    [Fact]
    public async Task Renew_InWindowWithNewKey_IssuesSuccessorOnce()
    {
        // Arrange
        var first = await _client!.RegisterAsync(_serverKey, _serverId, Owner);
        using var newKey = Key.Create(SignatureAlgorithm.Ed25519);
        using (var early = await Renew(_serverKey, newKey, first))
        {
            early.StatusCode.Should().Be(HttpStatusCode.UnprocessableEntity, "a year is left");
        }

        _time.Advance(TimeSpan.FromDays(335));

        // Act
        using var renewed = await Renew(_serverKey, newKey, first);
        using var repeated = await Renew(_serverKey, newKey, first);
        using var otherKey = Key.Create(SignatureAlgorithm.Ed25519);
        using var conflicting = await Renew(_serverKey, otherKey, first);

        // Assert
        renewed.StatusCode.Should().Be(HttpStatusCode.OK);
        var next = await ReadCertificateAsync(renewed);
        Validator.Check(next, _serverId, newKey.PublicKey.Export(KeyBlobFormat.RawPublicKey), null).Should().Be(RelayCertificateCheck.Valid);
        Validator.Check(first, _serverId, _serverKey.PublicKey.Export(KeyBlobFormat.RawPublicKey), null).Should().Be(RelayCertificateCheck.Valid, "both are accepted during the overlap (D-06)");
        (await ReadCertificateAsync(repeated)).Encode().Should().Be(next.Encode());
        conflicting.StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    /// <summary>A renewal not signed by the certified key, or for a certificate the authority never issued, is refused.</summary>
    [Fact]
    public async Task Renew_WrongKeyOrForgedCertificate_IsRefused()
    {
        var first = await _client!.RegisterAsync(_serverKey, _serverId, Owner);
        _time.Advance(TimeSpan.FromDays(335));
        using var thief = Key.Create(SignatureAlgorithm.Ed25519);

        using var stolen = await Renew(thief, thief, first);
        using var forged = await Renew(_serverKey, _serverKey, RelayCertificate.Issue(thief, new byte[16], _serverId, _serverKey.PublicKey.Export(KeyBlobFormat.RawPublicKey), first.NotBeforeMs, first.NotAfterMs));

        stolen.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        forged.StatusCode.Should().Be(HttpStatusCode.NotFound);
    }

    /// <summary>
    /// The owner revokes by e-mail: the serial is on the next signed list, the certificate cannot be renewed, and the server ID can be
    /// registered again by the same address. A request with another address answers the same and sends nothing.
    /// </summary>
    [Fact]
    public async Task Revoke_ByOwnerEmail_ListsSerialAndAllowsNewRegistration()
    {
        // Arrange
        var certificate = await _client!.RegisterAsync(_serverKey, _serverId, Owner);
        using var stranger = await _client.PostAsync("authority/v1/revocations", new AuthorityRevocationRequest(_serverId.ToString("D"), "thief@example.org"), AuthorityJsonContext.Default.AuthorityRevocationRequest);

        // Act
        var status = await _client.RevokeAsync(_serverId, Owner);
        var list = await _http!.GetByteArrayAsync("authority/v1/revocations", Ct);

        var fakeId = (await stranger.Content.ReadFromJsonAsync(AuthorityJsonContext.Default.AuthorityRequestAccepted, Ct))!.RequestId;
        using var fakeConfirm = await _client.ConfirmAsync("revocations", fakeId, "123456");

        // Assert
        stranger.StatusCode.Should().Be(HttpStatusCode.Accepted);
        fakeConfirm.StatusCode.Should().Be(HttpStatusCode.BadRequest, "the same answer as a wrong code for a real request");
        _email.Sent.Should().NotContain(mail => mail.To == "thief@example.org");
        status.Should().Be(HttpStatusCode.NoContent);
        RelayRevocationList.TryRead(list, new RelayAuthorityKeys([_app!.Services.GetRequiredService<AuthorityKeyFiles>().PublicKey]), out var verified).Should().BeTrue();
        verified!.Contains(certificate.Serial.Span).Should().BeTrue();
        _time.Advance(TimeSpan.FromDays(335));
        using (var renewal = await Renew(_serverKey, _serverKey, certificate))
        {
            renewal.StatusCode.Should().Be(HttpStatusCode.Forbidden);
        }

        (await _client.RegisterAsync(_serverKey, _serverId, Owner)).ServerId.Should().Be(_serverId);
    }

    /// <summary>The allowlist names the relays the operator admitted, with their keys, and drops a removed one.</summary>
    [Fact]
    public async Task Federation_AdmitAndRemove_ShowInSignedList()
    {
        using var relayKey = Key.Create(SignatureAlgorithm.Ed25519);
        var service = _app!.Services.GetRequiredService<AuthorityService>();
        var key = relayKey.PublicKey.Export(KeyBlobFormat.RawPublicKey);
        (await service.AdmitRelayAsync("eu-fra-1.relay.example.org", RelayEncoding.Encode(key), Ct)).IsSuccess.Should().BeTrue();
        var trust = new RelayAuthorityKeys([_app.Services.GetRequiredService<AuthorityKeyFiles>().PublicKey]);

        RelayFederationAllowlist.TryRead(await _http!.GetByteArrayAsync("authority/v1/federation", Ct), trust, out var admitted).Should().BeTrue();
        await service.RemoveRelayAsync("eu-fra-1.relay.example.org", Ct);
        RelayFederationAllowlist.TryRead(await _http.GetByteArrayAsync("authority/v1/federation", Ct), trust, out var removed).Should().BeTrue();

        admitted!.IsAdmitted("eu-fra-1.relay.example.org", key).Should().BeTrue();
        removed!.IsAdmitted("eu-fra-1.relay.example.org", key).Should().BeFalse();
        removed.IssuedAtMs.Should().BeGreaterThan(admitted.IssuedAtMs);
    }

    /// <summary>One address gets at most the configured number of codes a day, so the authority cannot flood an inbox.</summary>
    [Fact]
    public async Task Register_SixthCodeForOneAddress_IsRateLimited()
    {
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 6; i++)
        {
            using var key = Key.Create(SignatureAlgorithm.Ed25519);
            using var response = await _client!.PostAsync("authority/v1/registrations", AuthorityRequestSigner.CreateRegistration(key, Guid.CreateVersion7(), AuthorityHosts.AuthorityId, Owner, _time), AuthorityJsonContext.Default.AuthorityRegistrationRequest);
            statuses.Add(response.StatusCode);
        }

        statuses.Should().Equal(Enumerable.Repeat(HttpStatusCode.Accepted, 5).Append(HttpStatusCode.TooManyRequests));
    }

    /// <summary>Bodies over 4 KB, other media types and broken JSON are refused; unknown paths get the plain 404.</summary>
    [Fact]
    public async Task Requests_OutOfForm_AreRefused()
    {
        using var large = await _http!.PostAsync("authority/v1/registrations", new StringContent(new string(' ', 5000), Encoding.UTF8, "application/json"), Ct);
        using var text = await _http.PostAsync("authority/v1/registrations", new StringContent("{}", Encoding.UTF8, "text/plain"), Ct);
        using var broken = await _http.PostAsync("authority/v1/registrations", new StringContent("{\"serverId\":1", Encoding.UTF8, "application/json"), Ct);
        using var unknown = await _http.GetAsync("authority/v2/anything", Ct);

        large.StatusCode.Should().Be(HttpStatusCode.RequestEntityTooLarge);
        text.StatusCode.Should().Be(HttpStatusCode.UnsupportedMediaType);
        broken.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        unknown.StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await unknown.Content.ReadAsStringAsync(Ct)).Should().Be("Not Found");
    }

    private Task<HttpResponseMessage> Renew(Key currentKey, Key newKey, RelayCertificate current) =>
        _client!.PostAsync("authority/v1/renewals", AuthorityRequestSigner.CreateRenewal(currentKey, newKey, current, AuthorityHosts.AuthorityId, _time), AuthorityJsonContext.Default.AuthorityRenewalRequest);

    private static async Task<RelayCertificate> ReadCertificateAsync(HttpResponseMessage response)
    {
        var issued = await response.Content.ReadFromJsonAsync(AuthorityJsonContext.Default.AuthorityCertificateIssued, Ct);
        RelayCertificate.TryParse(issued!.Certificate, out var certificate).Should().BeTrue();
        return certificate!;
    }
}
