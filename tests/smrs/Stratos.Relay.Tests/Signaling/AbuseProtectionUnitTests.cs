// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.Configuration;
using Stratos.Relay.Protocol;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Tests.Signaling;

/// <summary>
/// Tests the parts of the relay's abuse protection on their own (SMRS-04): the proof-of-work difficulty under load, the
/// per-server-ID limits, the relay-wide client key budget, and the private relay's secret settings.
/// </summary>
public sealed class AbuseProtectionUnitTests
{
    /// <summary>A wall clock a test moves by hand.</summary>
    private sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 10, 31, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }

    private static string Text(int seed) => RelayEncoding.Encode(Enumerable.Repeat((byte)seed, RelayRegistrationTranscript.PublicKeyBytes).ToArray());

    /// <summary>
    /// Verifies that the difficulty stays at the base while the handshake rate is at or below the threshold.
    /// </summary>
    [Fact]
    public void Next_AtOrBelowThreshold_StaysAtBase()
    {
        // Arrange
        var difficulty = new ProofOfWorkDifficulty(baseBits: 10, maxBits: 18, threshold: 100, new ManualClock());

        // Act
        var bits = Enumerable.Range(0, 100).Select(_ => difficulty.Next()).ToArray();

        // Assert
        bits.Should().AllSatisfy(b => b.Should().Be(10));
    }

    /// <summary>
    /// Verifies that the difficulty rises one bit per doubling of the rate above the threshold, within the same second, and
    /// never passes the maximum.
    /// </summary>
    [Fact]
    public void Next_RateDoubles_OneBitPerDoublingUpToMax()
    {
        // Arrange
        var difficulty = new ProofOfWorkDifficulty(baseBits: 10, maxBits: 13, threshold: 100, new ManualClock());

        // Act
        var bits = Enumerable.Range(1, 2000).Select(_ => difficulty.Next()).ToArray();

        // Assert
        bits[100].Should().Be(11, "handshake 101 is past the threshold");
        bits[199].Should().Be(11, "handshake 200 is twice the threshold, not more");
        bits[200].Should().Be(12);
        bits[400].Should().Be(13);
        bits[^1].Should().Be(13, "the maximum caps the difficulty");
    }

    /// <summary>
    /// Verifies that the raised difficulty holds for the second after a flood and falls back to the base once the rate is calm.
    /// </summary>
    [Fact]
    public void Next_AfterFlood_HoldsOneSecondThenFalls()
    {
        // Arrange
        var clock = new ManualClock();
        var difficulty = new ProofOfWorkDifficulty(baseBits: 4, maxBits: 20, threshold: 10, clock);
        for (var i = 0; i < 100; i++)
        {
            difficulty.Next();
        }

        // Act
        clock.Advance(TimeSpan.FromSeconds(1));
        var nextSecond = difficulty.Next();
        clock.Advance(TimeSpan.FromSeconds(1));
        var calm = difficulty.Next();

        // Assert
        nextSecond.Should().BeGreaterThan(4);
        calm.Should().Be(4);
    }

    /// <summary>
    /// Verifies that a server ID's registrations run out at its rate whatever the address, and that another server ID is not
    /// affected.
    /// </summary>
    [Fact]
    public void TryAcquireRegistration_PastRate_RefusesThatServerOnly()
    {
        // Arrange
        using var limits = new RelayLimits(new RelayOptions { RegistrationsPerMinutePerServer = 2 });
        var server = Guid.CreateVersion7();

        // Act
        var results = Enumerable.Range(0, 3).Select(_ => limits.TryAcquireRegistration(server)).ToArray();
        var other = limits.TryAcquireRegistration(Guid.CreateVersion7());

        // Assert
        results.Should().Equal(true, true, false);
        other.Should().BeTrue();
    }

    /// <summary>
    /// Verifies that new sessions with one server run out at its rate, and that another server is not affected.
    /// </summary>
    [Fact]
    public void TryAcquireSession_PastRate_RefusesThatServerOnly()
    {
        // Arrange
        using var limits = new RelayLimits(new RelayOptions { SessionsPerMinutePerServer = 3 });
        var server = Guid.CreateVersion7();

        // Act
        var results = Enumerable.Range(0, 4).Select(_ => limits.TryAcquireSession(server)).ToArray();
        var other = limits.TryAcquireSession(Guid.CreateVersion7());

        // Assert
        results.Should().Equal(true, true, true, false);
        other.Should().BeTrue();
    }

    /// <summary>
    /// Verifies that invalid proof-of-work or per-server settings stop the start-up with the setting's name.
    /// </summary>
    /// <param name="baseBits">The base difficulty.</param>
    /// <param name="maxBits">The maximum difficulty.</param>
    /// <param name="perServer">The per-server rates and the key budget.</param>
    [Theory]
    [InlineData(-1, 18, 1)]
    [InlineData(10, 9, 1)]
    [InlineData(10, RelayProtocol.MaxPowBits + 1, 1)]
    [InlineData(10, 18, 0)]
    public void Constructor_InvalidAbuseSettings_Throws(int baseBits, int maxBits, int perServer)
    {
        // Act
        var act = () => new RelayLimits(new RelayOptions
        {
            PowBaseBits = baseBits,
            PowMaxBits = maxBits,
            RegistrationsPerMinutePerServer = perServer,
            SessionsPerMinutePerServer = perServer,
            MaxClientKeysTotal = perServer,
        });

        // Assert
        act.Should().Throw<InvalidOperationException>().WithMessage("*Relay:*");
    }

    /// <summary>
    /// Verifies that the key budget is shared across servers: a change past the total is refused whole and reserves nothing,
    /// removals give keys back, and a server that leaves returns all of its keys.
    /// </summary>
    [Fact]
    public void TryApply_SharedBudget_RefusesPastTotalAndReturnsKeys()
    {
        // Arrange
        var budget = new ClientKeyBudget(3);
        var first = new AllowedClientKeys(budget);
        var second = new AllowedClientKeys(budget);
        first.TryApply(new ServerClients([Text(1), Text(2)]), out _).Should().BeTrue();

        // Act
        var pastTotal = second.TryApply(new ServerClients([Text(3), Text(4)]), out var error);
        var withinTotal = second.TryApply(new ServerClients([Text(3)]), out _);
        first.TryApply(new ServerClients(Remove: [Text(1)]), out _).Should().BeTrue();
        var afterRemoval = second.TryApply(new ServerClients([Text(4)]), out _);
        var usedBeforeLeave = budget.Used;
        second.Clear();

        // Assert
        pastTotal.Should().BeFalse();
        error!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
        withinTotal.Should().BeTrue();
        afterRemoval.Should().BeTrue();
        usedBeforeLeave.Should().Be(3);
        budget.Used.Should().Be(1);
        second.Count.Should().Be(0);
    }

    /// <summary>
    /// Verifies that the per-server floor is not charged to the shared budget (audit A10 M1): with the budget used up, another
    /// link can still apply keys up to the floor, keys above it are refused whole, and a leaving link returns only what it was charged.
    /// </summary>
    [Fact]
    public void TryApply_BudgetFull_FloorStillFitsAndOnlyExcessIsCharged()
    {
        // Arrange
        var budget = new ClientKeyBudget(max: 2, floor: 3);
        var big = new AllowedClientKeys(budget);
        var small = new AllowedClientKeys(budget);
        big.TryApply(new ServerClients([Text(1), Text(2), Text(3), Text(4), Text(5)]), out _).Should().BeTrue();
        var usedByBig = budget.Used;

        // Act
        var withinFloor = small.TryApply(new ServerClients([Text(6), Text(7), Text(8)]), out _);
        var aboveFloor = small.TryApply(new ServerClients([Text(9)]), out var error);
        big.Clear();

        // Assert
        usedByBig.Should().Be(2, "five keys with a floor of three charge two");
        withinFloor.Should().BeTrue();
        aboveFloor.Should().BeFalse();
        error!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
        small.Count.Should().Be(3, "the refused change left the list as it was");
        budget.Used.Should().Be(0, "the floor of the small link was never charged");
    }

    /// <summary>Verifies that a floor outside 1 to the protocol's key limit stops the start-up with the setting's name.</summary>
    /// <param name="floor">The floor.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(RelayProtocol.MaxClientKeys + 1)]
    public void Constructor_InvalidKeyFloor_Throws(int floor)
    {
        // Act
        var act = () => new RelayLimits(new RelayOptions { ClientKeysPerServerFloor = floor });

        // Assert
        act.Should().Throw<InvalidOperationException>().WithMessage("*Relay:ClientKeysPerServerFloor*");
    }

    /// <summary>
    /// Verifies that a secret from the environment is trimmed like one from a file (audit A10 L1), so the two forms of one secret
    /// agree, and that a value of only white space stops the start instead of running the relay public.
    /// </summary>
    [Fact]
    public void ReadAccessSecret_EnvironmentValueWithNewline_TrimmedLikeFile()
    {
        // Arrange
        var nonce = new byte[RelayProtocol.NonceBytes];

        // Act
        var secret = SignalingExtensions.ReadAccessSecret(new RelayOptions { AccessSecret = "a secret from the environment\n" });
        var blank = () => SignalingExtensions.ReadAccessSecret(new RelayOptions { AccessSecret = "                \n" });

        // Assert
        secret!.Verify("relay.example.org", nonce, new RelayAccessSecret("a secret from the environment").ComputeProof("relay.example.org", nonce)).Should().BeTrue();
        blank.Should().Throw<InvalidOperationException>().WithMessage("Relay:AccessSecret*");
    }

    /// <summary>
    /// Verifies that the secret is read from the setting first, then from the file (trimmed), that no setting means a public
    /// relay, and that a short secret or a missing file stop the start-up without the secret in the message.
    /// </summary>
    [Fact]
    public void ReadAccessSecret_SettingFileShortMissing_AsDocumented()
    {
        // Arrange
        var file = Path.Combine(Path.GetTempPath(), $"stratos-relay-secret-{Guid.CreateVersion7():N}");
        File.WriteAllText(file, "  a secret from a mounted file\n");

        try
        {
            // Act
            var none = SignalingExtensions.ReadAccessSecret(new RelayOptions());
            var fromSetting = SignalingExtensions.ReadAccessSecret(new RelayOptions { AccessSecret = "a secret from the environment" });
            var fromFile = SignalingExtensions.ReadAccessSecret(new RelayOptions { AccessSecretFile = file });
            var shortSecret = () => SignalingExtensions.ReadAccessSecret(new RelayOptions { AccessSecret = "too-short" });
            var missingFile = () => SignalingExtensions.ReadAccessSecret(new RelayOptions { AccessSecretFile = file + ".missing" });

            // Assert
            none.Should().BeNull();
            fromSetting.Should().NotBeNull();
            var nonce = new byte[RelayProtocol.NonceBytes];
            fromFile!.Verify("relay.example.org", nonce, new RelayAccessSecret("a secret from a mounted file").ComputeProof("relay.example.org", nonce)).Should().BeTrue();
            shortSecret.Should().Throw<InvalidOperationException>().Which.Message.Should().NotContain("too-short");
            missingFile.Should().Throw<InvalidOperationException>().WithMessage("Relay:AccessSecretFile*");
        }
        finally
        {
            File.Delete(file);
        }
    }
}
