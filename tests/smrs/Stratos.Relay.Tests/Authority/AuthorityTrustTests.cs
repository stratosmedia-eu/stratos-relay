// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NSec.Cryptography;
using Stratos.Relay.Authority;
using Stratos.Relay.Configuration;
using Stratos.Relay.Protocol;
using Stratos.Relay.Protocol.Authority;

namespace Stratos.Relay.Tests.Authority;

/// <summary>Tests the node's trust state: which signed lists it takes, keeps and applies (SMRS-03.2 to 03.4).</summary>
public sealed class AuthorityTrustTests : IDisposable
{
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"authority-trust-{Guid.CreateVersion7():N}");
    private readonly Key _authority = Key.Create(SignatureAlgorithm.Ed25519);
    private readonly Key _server = Key.Create(SignatureAlgorithm.Ed25519);
    private readonly ManualTimeProvider _time = new();

    /// <inheritdoc/>
    public void Dispose()
    {
        _authority.Dispose();
        _server.Dispose();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    private long NowMs => _time.GetUtcNow().ToUnixTimeMilliseconds();

    private byte[] ServerKey => _server.PublicKey.Export(KeyBlobFormat.RawPublicKey);

    private AuthorityTrust Create(bool requireCurrent = false, string? keys = null, ILogger<AuthorityTrust>? logger = null) => new(
        new RelayOptions { DataDir = _dataDir, AuthorityKeys = keys ?? RelayEncoding.Encode(_authority.PublicKey.Export(KeyBlobFormat.RawPublicKey)), RequireCurrentRevocations = requireCurrent },
        _time,
        logger ?? NullLogger<AuthorityTrust>.Instance);

    private byte[] Revocations(long issuedAt, params ReadOnlyMemory<byte>[] serials) =>
        RelayRevocationList.Sign(_authority, issuedAt, issuedAt + 3_600_000, serials).ToJson();

    private RelayCertificate Issue(Guid serverId) =>
        RelayCertificate.Issue(_authority, RandomNumberGenerator.GetBytes(16), serverId, ServerKey, NowMs, NowMs + 86_400_000);

    /// <summary>Without authority keys the trust is off and accepts every registration (trust on first use applies instead).</summary>
    [Fact]
    public void CheckCertificate_NoAuthority_IsDisabled()
    {
        var trust = Create(keys: string.Empty);
        trust.IsEnabled.Should().BeFalse();
        trust.CheckCertificate(null, Guid.CreateVersion7(), ServerKey).Should().Be(CertificateDecision.Accepted);
        trust.IsAdmittedRelay("a.example.org", ServerKey).Should().BeFalse();
    }

    /// <summary>A newer list replaces the current one; an older one, an equal one, one from the future or a forged one does not.</summary>
    [Fact]
    public void TryUpdateRevocations_TakesOnlyNewerSignedLists()
    {
        var trust = Create();
        using var forger = Key.Create(SignatureAlgorithm.Ed25519);

        trust.TryUpdateRevocations(Revocations(NowMs - 1000)).Should().BeTrue();
        trust.TryUpdateRevocations(Revocations(NowMs - 2000)).Should().BeFalse();
        trust.TryUpdateRevocations(Revocations(NowMs - 1000)).Should().BeFalse();
        trust.TryUpdateRevocations(Revocations(NowMs + 600_000)).Should().BeFalse("a list signed 10 minutes in the future is refused");
        trust.TryUpdateRevocations(RelayRevocationList.Sign(forger, NowMs, NowMs + 1000, []).ToJson()).Should().BeFalse();
        trust.TryUpdateRevocations(Revocations(NowMs)).Should().BeTrue();
        trust.Revocations!.IssuedAtMs.Should().Be(NowMs);
    }

    /// <summary>The lists are stored and a restarted node applies them without the authority.</summary>
    [Fact]
    public void Restart_LoadsStoredLists()
    {
        var serverId = Guid.CreateVersion7();
        var certificate = Issue(serverId);
        Create().TryUpdateRevocations(Revocations(NowMs, certificate.Serial)).Should().BeTrue();

        var restarted = Create();

        restarted.CheckCertificate(certificate.Encode(), serverId, ServerKey).Should().Be(CertificateDecision.Revoked);
    }

    /// <summary>The certificate decisions: missing, malformed, wrong key, valid.</summary>
    [Fact]
    public void CheckCertificate_Decisions()
    {
        var trust = Create();
        var serverId = Guid.CreateVersion7();
        var certificate = Issue(serverId);

        trust.CheckCertificate(null, serverId, ServerKey).Should().Be(CertificateDecision.Missing);
        trust.CheckCertificate("x", serverId, ServerKey).Should().Be(CertificateDecision.Malformed);
        trust.CheckCertificate(certificate.Encode(), serverId, new byte[32]).Should().Be(CertificateDecision.WrongServer);
        trust.CheckCertificate(certificate.Encode(), serverId, ServerKey).Should().Be(CertificateDecision.Accepted);
        _time.Advance(TimeSpan.FromDays(2));
        trust.CheckCertificate(certificate.Encode(), serverId, ServerKey).Should().Be(CertificateDecision.Expired);
    }

    /// <summary>With <c>RequireCurrentRevocations</c>, no list or an expired one refuses every certificate; by default the newest list applies.</summary>
    [Fact]
    public void CheckCertificate_RequireCurrentRevocations_RefusesWithoutCurrentList()
    {
        var serverId = Guid.CreateVersion7();
        var strict = Create(requireCurrent: true);
        strict.CheckCertificate(Issue(serverId).Encode(), serverId, ServerKey).Should().Be(CertificateDecision.NoCurrentRevocations);
        strict.TryUpdateRevocations(Revocations(NowMs));
        strict.CheckCertificate(Issue(serverId).Encode(), serverId, ServerKey).Should().Be(CertificateDecision.Accepted);

        _time.Advance(TimeSpan.FromHours(2));
        strict.CheckCertificate(Issue(serverId).Encode(), serverId, ServerKey).Should().Be(CertificateDecision.NoCurrentRevocations);
        Create().CheckCertificate(Issue(serverId).Encode(), serverId, ServerKey).Should().Be(CertificateDecision.Accepted, "by default an expired list still applies");
    }

    /// <summary>A relay gets federation service only while the newest allowlist names it with its key (SMRS-03.4).</summary>
    [Fact]
    public void IsAdmittedRelay_FollowsNewestAllowlist()
    {
        var trust = Create();
        using var relay = Key.Create(SignatureAlgorithm.Ed25519);
        var key = relay.PublicKey.Export(KeyBlobFormat.RawPublicKey);
        trust.IsAdmittedRelay("r.example.org", key).Should().BeFalse("no allowlist yet");

        trust.TryUpdateAllowlist(RelayFederationAllowlist.Sign(_authority, NowMs - 10, NowMs + 1000, [("r.example.org", key)]).ToJson()).Should().BeTrue();
        trust.IsAdmittedRelay("r.example.org", key).Should().BeTrue();
        trust.IsAdmittedRelay("r.example.org", ServerKey).Should().BeFalse();

        trust.TryUpdateAllowlist(RelayFederationAllowlist.Sign(_authority, NowMs, NowMs + 1000, []).ToJson()).Should().BeTrue();
        trust.IsAdmittedRelay("r.example.org", key).Should().BeFalse("removed from the newer list");
    }
    /// <summary>
    /// A registered server's certificate is checked again as the lists and the clock move (audit A13, M1): valid, then revoked by a
    /// newer list, then (for another certificate) run out.
    /// </summary>
    [Fact]
    public void CheckRegistered_FollowsRevocationAndExpiry()
    {
        var trust = Create();
        var certificate = Issue(Guid.CreateVersion7());
        var other = Issue(Guid.CreateVersion7());
        trust.CheckRegistered(certificate).Should().Be(CertificateDecision.Accepted);

        trust.TryUpdateRevocations(Revocations(NowMs, certificate.Serial)).Should().BeTrue();

        trust.CheckRegistered(certificate).Should().Be(CertificateDecision.Revoked);
        trust.CheckRegistered(other).Should().Be(CertificateDecision.Accepted);
        _time.Advance(TimeSpan.FromDays(2));
        trust.CheckRegistered(other).Should().Be(CertificateDecision.Expired);
    }

    /// <summary>A connected server is not dropped for want of a current list, even when new registrations need one: an outage must not end every registration.</summary>
    [Fact]
    public void CheckRegistered_RequireCurrentRevocations_DoesNotDropRegistered()
    {
        var strict = Create(requireCurrent: true);
        var certificate = Issue(Guid.CreateVersion7());

        strict.CheckCertificate(certificate.Encode(), certificate.ServerId, certificate.ServerKey.Span).Should().Be(CertificateDecision.NoCurrentRevocations);
        strict.CheckRegistered(certificate).Should().Be(CertificateDecision.Accepted);
    }

    /// <summary>A key the node no longer trusts ends the registrations that rely on it.</summary>
    [Fact]
    public void CheckRegistered_AuthorityKeyRemoved_IsUntrusted()
    {
        var certificate = Issue(Guid.CreateVersion7());
        using var rotated = Key.Create(SignatureAlgorithm.Ed25519);
        var trust = Create(keys: RelayEncoding.Encode(rotated.PublicKey.Export(KeyBlobFormat.RawPublicKey)));

        trust.CheckRegistered(certificate).Should().Be(CertificateDecision.Untrusted);
    }

    /// <summary>
    /// A list the node does not take is told to the operator with its reason (audit A13, A3): a clock behind, a foreign key. A list that
    /// is simply not newer is normal and silent, and the warnings are throttled.
    /// </summary>
    [Fact]
    public void TryUpdate_RefusedLists_AreLoggedWithTheirReason()
    {
        // Arrange
        var logger = new CapturingLogger<AuthorityTrust>();
        var trust = Create(logger: logger);
        using var forger = Key.Create(SignatureAlgorithm.Ed25519);

        // Act
        trust.TryUpdateRevocations(Revocations(NowMs));
        trust.TryUpdateRevocations(Revocations(NowMs - 5000));
        trust.TryUpdateRevocations(Revocations(NowMs + 600_000));
        trust.TryUpdateRevocations(RelayRevocationList.Sign(forger, NowMs + 1, NowMs + 1000, []).ToJson());
        trust.TryUpdateAllowlist(RelayFederationAllowlist.Sign(forger, NowMs, NowMs + 1000, []).ToJson());
        for (var i = 0; i < 10; i++)
        {
            trust.TryUpdateRevocations(Revocations(NowMs + 600_000 + i));
        }

        // Assert
        var warnings = logger.Entries.Where(entry => entry.Level == LogLevel.Warning).Select(entry => entry.Message).ToArray();
        warnings.Should().Contain(message => message.Contains("clock", StringComparison.Ordinal));
        warnings.Should().Contain(message => message.Contains("Relay:AuthorityKeys", StringComparison.Ordinal));
        warnings.Should().HaveCountLessThanOrEqualTo(4, "the warnings are throttled");
        logger.Entries.Should().NotContain(entry => entry.Message.Contains("not newer", StringComparison.Ordinal), "an older list is normal");
        warnings.Should().NotContain(message => message.Contains(RelayEncoding.Encode(forger.PublicKey.Export(KeyBlobFormat.RawPublicKey)), StringComparison.Ordinal));
    }
}
