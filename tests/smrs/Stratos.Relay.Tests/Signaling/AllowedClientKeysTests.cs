// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.Protocol;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Tests.Signaling;

/// <summary>Tests the list of client keys a registered server allows.</summary>
public sealed class AllowedClientKeysTests
{
    private static byte[] Key(int seed) => Enumerable.Repeat((byte)seed, 32).ToArray();

    private static string Text(int seed) => RelayEncoding.Encode(Key(seed));

    /// <summary>
    /// Verifies that added keys are allowed, removed ones no longer, and that removals apply before additions.
    /// </summary>
    [Fact]
    public void TryApply_AddThenRemove_UpdatesList()
    {
        // Arrange
        var keys = new AllowedClientKeys();

        // Act
        keys.TryApply(new ServerClients([Text(1), Text(2)]), out _).Should().BeTrue();
        keys.TryApply(new ServerClients([Text(3)], [Text(1), Text(3)]), out _).Should().BeTrue();

        // Assert
        keys.Contains(Key(1)).Should().BeFalse();
        keys.Contains(Key(2)).Should().BeTrue();
        keys.Contains(Key(3)).Should().BeTrue();
        keys.Count.Should().Be(2);
    }

    /// <summary>
    /// Verifies that a message with one invalid key is refused whole and changes nothing.
    /// </summary>
    [Fact]
    public void TryApply_OneInvalidKey_ChangesNothing()
    {
        // Arrange
        var keys = new AllowedClientKeys();

        // Act
        var ok = keys.TryApply(new ServerClients([Text(1), "AAAA"]), out var error);

        // Assert
        ok.Should().BeFalse();
        error!.Code.Should().Be(RelayErrorCodes.Malformed);
        keys.Count.Should().Be(0);
    }

    /// <summary>
    /// Verifies that one message may not change more keys than the protocol allows.
    /// </summary>
    [Fact]
    public void TryApply_TooManyInOneMessage_ReturnsLimitExceeded()
    {
        // Arrange
        var keys = new AllowedClientKeys();
        var add = Enumerable.Range(0, RelayProtocol.MaxClientKeysPerMessage + 1).Select(Text).ToArray();

        // Act
        var ok = keys.TryApply(new ServerClients(add), out var error);

        // Assert
        ok.Should().BeFalse();
        error!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
    }

    /// <summary>
    /// Verifies that the list stops at its maximum and keeps what it had.
    /// </summary>
    [Fact]
    public void TryApply_PastMaximum_ReturnsLimitExceeded()
    {
        // Arrange
        var keys = new AllowedClientKeys();
        var next = 0;
        while (keys.Count < AllowedClientKeys.MaxKeys)
        {
            var batch = Enumerable.Range(0, RelayProtocol.MaxClientKeysPerMessage)
                .Select(_ => RelayEncoding.Encode(BitConverter.GetBytes(next++).Concat(new byte[28]).ToArray()))
                .ToArray();
            keys.TryApply(new ServerClients(batch), out _).Should().BeTrue();
        }

        // Act
        var ok = keys.TryApply(new ServerClients([RelayEncoding.Encode(BitConverter.GetBytes(next).Concat(new byte[28]).ToArray())]), out var error);

        // Assert
        ok.Should().BeFalse();
        error!.Code.Should().Be(RelayErrorCodes.LimitExceeded);
        keys.Count.Should().Be(AllowedClientKeys.MaxKeys);
    }
}
