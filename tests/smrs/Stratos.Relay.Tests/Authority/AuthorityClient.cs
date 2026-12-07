// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.Http.Json;
using NSec.Cryptography;
using Stratos.Relay.Protocol.Authority;

namespace Stratos.Relay.Tests.Authority;

/// <summary>What a server does against the authority's API, for the tests.</summary>
/// <param name="http">A client whose base address is the authority.</param>
/// <param name="email">The authority's e-mail capture.</param>
/// <param name="time">The clock the server signs with.</param>
internal sealed class AuthorityClient(HttpClient http, CapturingEmailSender email, TimeProvider time)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Sends a JSON request.</summary>
    /// <typeparam name="T">The body's type.</typeparam>
    /// <param name="path">The path.</param>
    /// <param name="body">The body.</param>
    /// <param name="typeInfo">Its JSON type info.</param>
    /// <returns>The answer.</returns>
    public Task<HttpResponseMessage> PostAsync<T>(string path, T body, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> typeInfo) =>
        http.PostAsJsonAsync(path, body, typeInfo, Ct);

    /// <summary>Registers a server: request, code from the e-mail, confirmation.</summary>
    /// <param name="serverKey">The server's key.</param>
    /// <param name="serverId">The server ID.</param>
    /// <param name="address">The owner's address.</param>
    /// <returns>The certificate.</returns>
    public async Task<RelayCertificate> RegisterAsync(Key serverKey, Guid serverId, string address)
    {
        var before = email.Sent.Count(mail => mail.To == address);
        var request = AuthorityRequestSigner.CreateRegistration(serverKey, serverId, AuthorityHosts.AuthorityId, address, time);
        using var started = await PostAsync("authority/v1/registrations", request, AuthorityJsonContext.Default.AuthorityRegistrationRequest);
        started.StatusCode.Should().Be(HttpStatusCode.Accepted);
        var accepted = await started.Content.ReadFromJsonAsync(AuthorityJsonContext.Default.AuthorityRequestAccepted, Ct);
        var code = await email.WaitForCodeAsync(address, before + 1);
        using var confirmed = await ConfirmAsync("registrations", accepted!.RequestId, code);
        confirmed.StatusCode.Should().Be(HttpStatusCode.OK);
        var issued = await confirmed.Content.ReadFromJsonAsync(AuthorityJsonContext.Default.AuthorityCertificateIssued, Ct);
        RelayCertificate.TryParse(issued!.Certificate, out var certificate).Should().BeTrue();
        return certificate!;
    }

    /// <summary>Revokes a server's certificates the owner's way: request, code, confirmation.</summary>
    /// <param name="serverId">The server ID.</param>
    /// <param name="address">The owner's address.</param>
    /// <returns>The confirmation's status.</returns>
    public async Task<HttpStatusCode> RevokeAsync(Guid serverId, string address)
    {
        var before = email.Sent.Count(mail => mail.To == address);
        using var started = await PostAsync("authority/v1/revocations", new AuthorityRevocationRequest(serverId.ToString("D"), address), AuthorityJsonContext.Default.AuthorityRevocationRequest);
        started.StatusCode.Should().Be(HttpStatusCode.Accepted);
        var accepted = await started.Content.ReadFromJsonAsync(AuthorityJsonContext.Default.AuthorityRequestAccepted, Ct);
        var code = await email.WaitForCodeAsync(address, before + 1);
        using var confirmed = await ConfirmAsync("revocations", accepted!.RequestId, code);
        return confirmed.StatusCode;
    }

    /// <summary>Confirms a request with a code.</summary>
    /// <param name="kind"><c>registrations</c> or <c>revocations</c>.</param>
    /// <param name="requestId">The request's ID.</param>
    /// <param name="code">The code.</param>
    /// <returns>The answer.</returns>
    public Task<HttpResponseMessage> ConfirmAsync(string kind, string requestId, string code) =>
        PostAsync($"authority/v1/{kind}/{requestId}/confirm", new AuthorityCodeConfirmation(code), AuthorityJsonContext.Default.AuthorityCodeConfirmation);
}
