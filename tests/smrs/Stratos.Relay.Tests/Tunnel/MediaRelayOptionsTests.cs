// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Microsoft.Extensions.Configuration;
using Stratos.Relay.Tunnel;

namespace Stratos.Relay.Tests.Tunnel;

/// <summary>Tests how the operator's media relay settings are read and checked (TUNNEL.md section 6.1).</summary>
public sealed class MediaRelayOptionsTests
{
    private static MediaRelayOptions Read(params (string Key, string Value)[] values) =>
        MediaRelayOptions.Read(new ConfigurationBuilder().AddInMemoryCollection(values.Select(v => KeyValuePair.Create<string, string?>(v.Key, v.Value))).Build());

    /// <summary>Verifies that the media relay is off by default and then offers nothing to anybody.</summary>
    [Fact]
    public void Read_NothingSet_OffAndOffersNothing()
    {
        // Act
        var options = Read();

        // Assert
        options.Enabled.Should().BeFalse();
        options.Servers.Should().BeEmpty();
        options.Offers(Guid.CreateVersion7()).Should().BeFalse();
        options.BytesPerDay.Should().Be(50L << 30);
    }

    /// <summary>Verifies that on with an empty list carries nothing, and that a list (array or comma form) or "*" chooses the servers.</summary>
    [Fact]
    public void Offers_ListOrStar_OnlyThoseServers()
    {
        // Arrange
        var listed = Guid.CreateVersion7();
        var other = Guid.CreateVersion7();

        // Act
        var empty = Read(("Relay:MediaRelay:Enabled", "true"));
        var array = Read(("Relay:MediaRelay:Enabled", "true"), ("Relay:MediaRelay:Servers:0", listed.ToString("D")));
        var comma = Read(("Relay:MediaRelay:Enabled", "true"), ("Relay:MediaRelay:Servers", $"{listed:D}, {other:D}"));
        var star = Read(("Relay:MediaRelay:Enabled", "true"), ("Relay:MediaRelay:Servers", "*"));
        var off = Read(("Relay:MediaRelay:Servers", "*"));

        // Assert
        empty.Offers(listed).Should().BeFalse();
        array.Offers(listed).Should().BeTrue();
        array.Offers(other).Should().BeFalse();
        comma.Offers(other).Should().BeTrue();
        star.Offers(other).Should().BeTrue();
        off.Offers(other).Should().BeFalse("the switch is off");
    }

    /// <summary>Verifies that a value the relay cannot use stops the start instead of running with a guess.</summary>
    /// <param name="key">The setting below <c>Relay:MediaRelay</c>.</param>
    /// <param name="value">The bad value.</param>
    [Theory]
    [InlineData("Enabled", "yes")]
    [InlineData("Servers", "019A3B4C-5D6E-7F80-9A1B-2C3D4E5F6A7B")]
    [InlineData("Servers", "not-a-server")]
    [InlineData("MaxTunnels", "0")]
    [InlineData("IdleSeconds", "-1")]
    [InlineData("BytesPerDay", "lots")]
    public void Read_BadValue_Throws(string key, string value)
    {
        // Act
        var read = () => Read(($"Relay:MediaRelay:{key}", value));

        // Assert
        read.Should().Throw<InvalidOperationException>().WithMessage("Relay:MediaRelay*");
    }
}
