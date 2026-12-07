// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using Stratos.Relay.Configuration;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Tests.Signaling;

/// <summary>Tests the relay's abuse limits on their own: the connection cap, the per-address rates, the log throttle.</summary>
public sealed class RelayLimitsTests
{
    /// <summary>A clock a test moves by hand.</summary>
    private sealed class ManualTime : TimeProvider
    {
        private long _ticks;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => _ticks;

        public void Advance(TimeSpan by) => _ticks += by.Ticks;
    }

    /// <summary>
    /// Verifies that connection slots run out at the cap and come back when released.
    /// </summary>
    [Fact]
    public void TryAcquireConnection_PastCap_RefusesUntilReleased()
    {
        // Arrange
        using var limits = new RelayLimits(new RelayOptions { MaxConnections = 2 });

        // Act
        var first = limits.TryAcquireConnection();
        var second = limits.TryAcquireConnection();
        var third = limits.TryAcquireConnection();
        limits.ReleaseConnection();
        var afterRelease = limits.TryAcquireConnection();

        // Assert
        (first, second, third, afterRelease).Should().Be((true, true, false, true));
    }

    /// <summary>
    /// Verifies that the upgrade rate is counted per address: one address is stopped, another is not.
    /// </summary>
    [Fact]
    public void TryAcquireUpgrade_PastRate_RefusesThatAddressOnly()
    {
        // Arrange
        using var limits = new RelayLimits(new RelayOptions { UpgradesPerMinutePerAddress = 3 });
        var noisy = IPAddress.Parse("203.0.113.7");
        var quiet = IPAddress.Parse("203.0.113.8");

        // Act
        var noisyResults = Enumerable.Range(0, 5).Select(_ => limits.TryAcquireUpgrade(noisy)).ToArray();
        var quietResult = limits.TryAcquireUpgrade(quiet);

        // Assert
        noisyResults.Should().Equal(true, true, true, false, false);
        quietResult.Should().BeTrue();
    }

    /// <summary>
    /// Verifies that two addresses in one IPv6 /64, and an IPv4 address with its IPv4-mapped IPv6 spelling, share a
    /// partition, so a host cannot dodge the limit by changing its address.
    /// </summary>
    [Fact]
    public void Partition_SameSubnetOrMappedForm_GivesSamePartition()
    {
        // Act
        var a = RelayLimits.Partition(IPAddress.Parse("2001:db8:1:2:aaaa:bbbb:cccc:dddd"));
        var b = RelayLimits.Partition(IPAddress.Parse("2001:db8:1:2::1"));
        var otherSubnet = RelayLimits.Partition(IPAddress.Parse("2001:db8:1:3::1"));
        var mapped = RelayLimits.Partition(IPAddress.Parse("::ffff:203.0.113.7"));

        // Assert
        a.Should().Be(b);
        a.Should().NotBe(otherSubnet);
        mapped.Should().Be(IPAddress.Parse("203.0.113.7"));
    }

    /// <summary>
    /// Verifies that a missing remote address is still limited, as one shared partition.
    /// </summary>
    [Fact]
    public void TryAcquireNewPin_NoAddress_StillLimited()
    {
        // Arrange
        using var limits = new RelayLimits(new RelayOptions { NewPinsPerAddressPerHour = 1 });

        // Act
        var first = limits.TryAcquireNewPin(null);
        var second = limits.TryAcquireNewPin(null);

        // Assert
        (first, second).Should().Be((true, false));
    }

    /// <summary>
    /// Verifies that a limit below 1 is refused when the limits are created (a start-up failure, not a silent open door).
    /// </summary>
    /// <param name="max">The connection cap.</param>
    /// <param name="upgrades">The upgrades per minute.</param>
    /// <param name="pins">The new pins per hour.</param>
    [Theory]
    [InlineData(0, 1, 1)]
    [InlineData(1, 0, 1)]
    [InlineData(1, 1, 0)]
    public void Constructor_LimitBelowOne_Throws(int max, int upgrades, int pins)
    {
        // Act
        var act = () => new RelayLimits(new RelayOptions { MaxConnections = max, UpgradesPerMinutePerAddress = upgrades, NewPinsPerAddressPerHour = pins });

        // Assert
        act.Should().Throw<InvalidOperationException>();
    }

    /// <summary>
    /// Verifies that the log throttle lets the allowance through in a minute, drops the rest, and starts again in the next.
    /// </summary>
    [Fact]
    public void TryAcquire_PastAllowance_DropsUntilNextMinute()
    {
        // Arrange
        var time = new ManualTime();
        var throttle = new LogThrottle(perMinute: 2, time);

        // Act
        var first = Enumerable.Range(0, 4).Select(_ => throttle.TryAcquire()).ToArray();
        time.Advance(TimeSpan.FromSeconds(61));
        var next = throttle.TryAcquire();

        // Assert
        first.Should().Equal(true, true, false, false);
        next.Should().BeTrue();
    }

    /// <summary>
    /// Verifies that a limit setting that is not a whole number stops the start-up with its name.
    /// </summary>
    [Fact]
    public void CreateBuilder_LimitNotANumber_Throws()
    {
        // Act
        var act = () => RelayHost.CreateBuilder(["--Relay:MaxConnections=lots"]);

        // Assert
        act.Should().Throw<InvalidOperationException>().WithMessage("*MaxConnections*");
    }
}
