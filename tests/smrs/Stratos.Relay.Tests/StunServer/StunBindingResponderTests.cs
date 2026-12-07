// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Buffers.Binary;
using System.Net;
using Stratos.Relay.Protocol.Stun;
using Stratos.Relay.StunServer;

namespace Stratos.Relay.Tests.StunServer;

/// <summary>Tests the relay's answer rules for STUN datagrams (SMRS-02.2) and the fixed-memory per-source limit.</summary>
public sealed class StunBindingResponderTests
{
    /// <summary>RFC 5769 §2.1 sample request: ICE attributes, USERNAME, MESSAGE-INTEGRITY and FINGERPRINT.</summary>
    private static readonly byte[] SampleRequest = Convert.FromHexString(
        "000100582112a442b7e7a701bc34d686fa87dfae802200105354554e2074657374" + "20636c69656e74002400046e0001ff80290008932ff9b151263b36" +
        "000600096576746a3a68367659202020000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf");

    private static readonly byte[] TransactionId = Convert.FromHexString("0102030405060708090a0b0c");

    /// <summary>Verifies the answer to a Binding request: XOR-MAPPED-ADDRESS of the source, for IPv4 and IPv6, and nothing else.</summary>
    /// <param name="address">The source address.</param>
    [Theory]
    [InlineData("198.51.100.7")]
    [InlineData("2001:db8::42")]
    public void Respond_BindingRequest_ReportsSourceAndNothingElse(string address)
    {
        // Arrange
        var source = new IPEndPoint(IPAddress.Parse(address), 54321);

        // Act
        var answer = StunBindingResponder.Respond(StunMessageWriter.WriteBindingRequest(TransactionId), source);

        // Assert
        StunMessageReader.TryRead(answer, out var message).Should().BeTrue();
        message!.Type.Should().Be(Protocol.Stun.Stun.BindingSuccess);
        message.TransactionId.ToArray().Should().Equal(TransactionId);
        message.Attributes.Select(attribute => attribute.Type).Should().Equal(Protocol.Stun.Stun.XorMappedAddress, Protocol.Stun.Stun.Fingerprint);
        message.TryGetMappedAddress(out var mapped).Should().BeTrue();
        mapped.Should().Be(source);
    }

    /// <summary>Verifies that a request without FINGERPRINT gets an answer without one, and never a larger datagram than allowed.</summary>
    [Fact]
    public void Respond_NoFingerprint_AnswerWithoutAndWithinSize()
    {
        // Arrange: a bare 20-byte header, the smallest request.
        var request = StunMessageWriter.WriteBindingRequest(TransactionId)[..20];
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(2), 0);
        var source = new IPEndPoint(IPAddress.Parse("2001:db8::42"), 1);

        // Act
        var answer = StunBindingResponder.Respond(request, source);

        // Assert
        StunMessageReader.TryRead(answer, out var message).Should().BeTrue();
        message!.HasFingerprint.Should().BeFalse();
        answer!.Length.Should().BeLessThanOrEqualTo(request.Length + StunBindingResponder.MappedAddressBytes(source));
    }

    /// <summary>Verifies that the RFC 5769 request (ICE, credentials the relay does not check) still gets its mapped address.</summary>
    [Fact]
    public void Respond_RfcSampleRequest_Answered()
    {
        // Act
        var answer = StunBindingResponder.Respond(SampleRequest, new IPEndPoint(IPAddress.Parse("192.0.2.1"), 32853));

        // Assert
        StunMessageReader.TryRead(answer, out var message).Should().BeTrue();
        message!.Type.Should().Be(Protocol.Stun.Stun.BindingSuccess);
        message.HasFingerprint.Should().BeTrue();
        answer!.Length.Should().BeLessThan(SampleRequest.Length);
    }

    /// <summary>Verifies that datagrams which are not Binding requests, or are broken, get no answer at all.</summary>
    /// <param name="kind">What the datagram is.</param>
    [Theory]
    [InlineData("indication")]
    [InlineData("response")]
    [InlineData("other-method")]
    [InlineData("bad-fingerprint")]
    [InlineData("garbage")]
    public void Respond_NotABindingRequest_NoAnswer(string kind)
    {
        // Arrange
        var request = StunMessageWriter.WriteBindingRequest(TransactionId);
        switch (kind)
        {
            case "indication":
                BinaryPrimitives.WriteUInt16BigEndian(request, Protocol.Stun.Stun.BindingIndication);
                request = HeaderOnly(request);
                break;
            case "response":
                request = StunMessageWriter.WriteBindingSuccess(TransactionId, new IPEndPoint(IPAddress.Loopback, 1), fingerprint: true);
                break;
            case "other-method":
                BinaryPrimitives.WriteUInt16BigEndian(request, 0x0003);
                request = HeaderOnly(request);
                break;
            case "bad-fingerprint":
                request[^1] ^= 1;
                break;
            default:
                request = [0x17, 0x03, 0x03, 0x00];
                break;
        }

        // Act + Assert
        StunBindingResponder.Respond(request, new IPEndPoint(IPAddress.Loopback, 1)).Should().BeNull();
    }

    /// <summary>Verifies that an unknown comprehension-required attribute gets the 420 error with the attribute listed.</summary>
    [Fact]
    public void Respond_UnknownRequiredAttribute_Answers420()
    {
        // Arrange: header + an unknown attribute 0x0042 with 4 bytes of value.
        var request = new byte[28];
        StunMessageWriter.WriteBindingRequest(TransactionId).AsSpan(0, 20).CopyTo(request);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(2), 8);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(20), 0x0042);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(22), 4);
        var source = new IPEndPoint(IPAddress.Parse("198.51.100.7"), 9);

        // Act
        var answer = StunBindingResponder.Respond(request, source);

        // Assert
        StunMessageReader.TryRead(answer, out var message).Should().BeTrue();
        message!.Type.Should().Be(Protocol.Stun.Stun.BindingError);
        var error = message.Attributes.Single(attribute => attribute.Type == Protocol.Stun.Stun.ErrorCode).Value.ToArray();
        (error[2] * 100 + error[3]).Should().Be(420);
        message.Attributes.Single(attribute => attribute.Type == Protocol.Stun.Stun.UnknownAttributes).Value.ToArray().Should().Equal(0x00, 0x42);
        answer!.Length.Should().BeLessThanOrEqualTo(request.Length + StunBindingResponder.MappedAddressBytes(source));
    }

    /// <summary>Verifies that no datagram, however built, gets an answer larger than the request plus the mapped address (fuzz).</summary>
    [Fact]
    public void Respond_RandomRequests_NeverAmplifies()
    {
        var random = new Random(8489);
        var source = new IPEndPoint(IPAddress.Parse("2001:db8::1"), 3478);
        for (var i = 0; i < 20_000; i++)
        {
            var request = new byte[20 + (4 * random.Next(0, 12))];
            random.NextBytes(request);
            request[0] = 0x00;
            request[1] = 0x01;
            BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(2), (ushort)(request.Length - 20));
            BinaryPrimitives.WriteUInt32BigEndian(request.AsSpan(4), Protocol.Stun.Stun.MagicCookie);

            var answer = StunBindingResponder.Respond(request, source);

            if (answer is not null)
            {
                answer.Length.Should().BeLessThanOrEqualTo(request.Length + StunBindingResponder.MappedAddressBytes(source));
            }
        }
    }

    /// <summary>Verifies that the per-source limit refuses past its rate for that source only, and recovers the next second.</summary>
    [Fact]
    public void TryAcquire_PastRate_RefusesThatSourceUntilNextSecond()
    {
        // Arrange
        var clock = new SteppedClock();
        var limiter = new StunRateLimiter(perSecondPerSource: 3, clock);
        var noisy = IPAddress.Parse("2001:db8:1:2::1");
        var sameSubnet = IPAddress.Parse("2001:db8:1:2::9");

        // Act
        var first = Enumerable.Range(0, 3).Select(_ => limiter.TryAcquire(noisy)).ToArray();
        var fourth = limiter.TryAcquire(sameSubnet);
        clock.Advance(TimeSpan.FromSeconds(1));
        var nextSecond = limiter.TryAcquire(noisy);

        // Assert
        first.Should().AllBeEquivalentTo(true);
        fourth.Should().BeFalse("an IPv6 /64 counts as one source");
        nextSecond.Should().BeTrue();
    }

    /// <summary>The request's header alone (type kept, no attributes), so a changed type needs no new FINGERPRINT.</summary>
    private static byte[] HeaderOnly(byte[] request)
    {
        var header = request[..20];
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2), 0);
        return header;
    }

    /// <summary>A clock the test moves by hand.</summary>
    private sealed class SteppedClock : TimeProvider
    {
        private long _ticks = TimeSpan.TicksPerDay;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => _ticks;

        public void Advance(TimeSpan by) => _ticks += by.Ticks;
    }
}
