// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Stratos.Relay.Cluster;
using Stratos.Relay.Configuration;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Tests.Cluster;

/// <summary>The parts of the cluster that need no node: the frame format, the per-session stream and the settings checks.</summary>
public sealed class ClusterUnitTests
{
    /// <summary>An open request survives its own encoding and carries the server, the key and the node, and nothing else.</summary>
    [Fact]
    public void WriteOpen_ThenRead_GivesTheSameValues()
    {
        // Arrange
        var serverId = Guid.CreateVersion7();
        var key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

        // Act
        var frame = ClusterFrames.WriteOpen(serverId, key, "0123abcd");
        var ok = ClusterFrames.TryReadOpen(frame, out var readServer, out var readKey, out var readNode);

        // Assert
        ok.Should().BeTrue();
        readServer.Should().Be(serverId);
        readKey.Should().Equal(key);
        readNode.Should().Be("0123abcd");
        frame.Length.Should().Be(1 + 16 + 32 + 8);
    }

    /// <summary>
    /// A frame that is cut short, has the wrong kind, or a node ID with characters outside letters, digits, <c>_</c> and <c>-</c>
    /// (what could break a subject or a log line) is not an open request.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(49)]
    public void TryReadOpen_TooShort_IsRefused(int length)
    {
        var frame = ClusterFrames.WriteOpen(Guid.CreateVersion7(), new byte[32], "node");

        ClusterFrames.TryReadOpen(frame.AsSpan(0, length), out _, out _, out _).Should().BeFalse();
    }

    /// <summary>A node ID with a dot, a space or a control character is refused, and so is a wrong kind byte.</summary>
    [Theory]
    [InlineData("a.b")]
    [InlineData("a b")]
    [InlineData("a\nb")]
    [InlineData("")]
    public void TryReadOpen_BadNodeId_IsRefused(string nodeId)
    {
        var frame = new byte[49];
        frame[0] = ClusterFrames.Open;
        frame = [.. frame, .. Encoding.UTF8.GetBytes(nodeId)];

        ClusterFrames.TryReadOpen(frame, out _, out _, out _).Should().BeFalse();
        ClusterFrames.TryReadOpen([ClusterFrames.Up, .. frame[1..]], out _, out _, out _).Should().BeFalse();
    }

    /// <summary>The answer to an open request reads back as accepted or as a refusal with its code; a bad session ID is no answer.</summary>
    [Fact]
    public void Answer_AcceptedAndRefused_ReadBack()
    {
        // Arrange
        var session = RelaySessionIds.Create();

        // Act / Assert
        ClusterFrames.TryReadAnswer(ClusterFrames.WriteAccepted(session, "node1"), out var id, out var node, out var code).Should().BeTrue();
        (id, node, code).Should().Be((session, "node1", string.Empty));
        ClusterFrames.TryReadAnswer(ClusterFrames.WriteRefused(RelayErrorCodes.LimitExceeded), out _, out _, out code).Should().BeTrue();
        code.Should().Be(RelayErrorCodes.LimitExceeded);
        ClusterFrames.TryReadAnswer(ClusterFrames.WriteAccepted("not-a-session-id-at-all", "node1"), out _, out _, out _).Should().BeFalse();
        ClusterFrames.TryReadAnswer([], out _, out _, out _).Should().BeFalse("an empty answer is the bus's no-responders message");
    }

    /// <summary>A stream handles its messages one at a time in the order they came, and a message posted after it is complete is refused.</summary>
    [Fact]
    public async Task Stream_Messages_AreHandledInOrderAndOneAtATime()
    {
        // Arrange
        var seen = new List<int>();
        var running = 0;
        var overlapped = false;
        var stream = new ClusterStream(async message =>
        {
            overlapped |= Interlocked.Increment(ref running) > 1;
            await Task.Delay(1);
            seen.Add(message.Data[0]);
            Interlocked.Decrement(ref running);
        });

        // Act
        for (byte i = 0; i < 20; i++)
        {
            stream.TryPost(new ClusterMessage("s", [i], null)).Should().BeTrue();
        }

        stream.Complete();
        await stream.Completion;

        // Assert
        seen.Should().Equal(Enumerable.Range(0, 20));
        overlapped.Should().BeFalse();
        stream.TryPost(new ClusterMessage("s", [1], null)).Should().BeFalse();
    }

    /// <summary>A stream whose handler is stuck refuses messages once its queue is full, so the node can drop the session.</summary>
    [Fact]
    public async Task Stream_HandlerStuck_RefusesWhenFull()
    {
        // Arrange
        var release = new TaskCompletionSource();
        var stream = new ClusterStream(_ => new ValueTask(release.Task));
        var accepted = 0;

        // Act
        for (var i = 0; i < ClusterStream.Capacity + 10; i++)
        {
            if (stream.TryPost(new ClusterMessage("s", [0], null)))
            {
                accepted++;
            }
        }

        release.SetResult();
        stream.Complete();
        await stream.Completion;

        // Assert
        accepted.Should().BeLessThanOrEqualTo(ClusterStream.Capacity + 1);
        accepted.Should().BeLessThan(ClusterStream.Capacity + 10);
    }

    /// <summary>The subjects keep to NATS tokens: no dot or wildcard comes from a server ID or a node ID.</summary>
    [Fact]
    public void Subjects_FromIds_AreSingleTokens()
    {
        var serverId = Guid.CreateVersion7();

        ClusterSubjects.Server(serverId).Should().Be($"stratos.relay.v1.server.{serverId:N}");
        ClusterSubjects.Node("abc", "tok").Should().Be("stratos.relay.v1.node.abc.tok");
        new ClusterMessage("stratos.relay.v1.node.abc.tok", [], null).LastToken.Should().Be("tok");
    }

    /// <summary>Cluster settings that cannot work stop the start-up with a message that names the setting.</summary>
    [Theory]
    [InlineData("", "creds.txt", "ClusterNatsCredsFile")]
    [InlineData("http://nats:4222", "", "nats:// or tls://")]
    [InlineData("nats://nats:4222", "/does/not/exist.creds", "ClusterNatsCredsFile")]
    public void AddRelayCluster_InvalidSettings_Throw(string url, string creds, string mention)
    {
        var options = new RelayOptions { RelayId = "a.relay.test.example.org", ClusterNatsUrl = url, ClusterNatsCredsFile = creds };

        var add = () => new ServiceCollection().AddRelayCluster(options);

        add.Should().Throw<InvalidOperationException>().WithMessage($"*{mention}*");
    }

    /// <summary>A cluster URL needs a relay ID (a node is a relay with signaling), and an open timeout out of range is refused.</summary>
    [Fact]
    public void AddRelayCluster_NoRelayIdOrBadTimeout_Throw()
    {
        var noId = () => new ServiceCollection().AddRelayCluster(new RelayOptions { ClusterNatsUrl = "nats://nats:4222" });
        var badTimeout = () => new ServiceCollection().AddRelayCluster(new RelayOptions { RelayId = "a.relay.test.example.org", ClusterNatsUrl = "nats://nats:4222", ClusterOpenTimeoutMs = 5 });

        noId.Should().Throw<InvalidOperationException>().WithMessage("*RelayId*");
        badTimeout.Should().Throw<InvalidOperationException>().WithMessage("*ClusterOpenTimeoutMs*");
    }

    /// <summary>Without a cluster URL nothing is registered: a relay on its own is unchanged.</summary>
    [Fact]
    public void AddRelayCluster_NoUrl_RegistersNothing()
    {
        var services = new ServiceCollection();

        services.AddRelayCluster(new RelayOptions());

        services.Should().BeEmpty();
    }
}
