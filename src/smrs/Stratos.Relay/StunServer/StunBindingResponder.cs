// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using Stratos.Relay.Protocol.Stun;

namespace Stratos.Relay.StunServer;

/// <summary>
/// The relay's answer to one STUN datagram (SMRS-02.2, RFC 8489 Binding only). Pure, so the rules are tested without a socket:
/// <list type="bullet">
/// <item>only a well-formed Binding request is answered; indications, responses, other methods and anything malformed get nothing;</item>
/// <item>a FINGERPRINT that does not match drops the request; one that matches gets one in the answer;</item>
/// <item>the answer carries XOR-MAPPED-ADDRESS and nothing else: no SOFTWARE, no other address;</item>
/// <item>a comprehension-required attribute this code does not know gets the 420 error the RFC asks for;</item>
/// <item>no answer is ever larger than the request plus the mapped address it reports, so the relay amplifies nothing.</item>
/// </list>
/// </summary>
internal static class StunBindingResponder
{
    /// <summary>Builds the answer to a datagram.</summary>
    /// <param name="request">The received datagram.</param>
    /// <param name="source">The address and port it came from: what the answer reports.</param>
    /// <returns>The answer, or <c>null</c> when the datagram gets none.</returns>
    public static byte[]? Respond(ReadOnlySpan<byte> request, IPEndPoint source)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (!StunMessageReader.TryRead(request, out var message) || message.Type != Protocol.Stun.Stun.BindingRequest)
        {
            return null;
        }

        var unknown = message.Attributes.Select(attribute => attribute.Type).Where(type => !Protocol.Stun.Stun.IsUnderstood(type)).Distinct().ToArray();
        var answer = unknown.Length > 0
            ? StunMessageWriter.WriteUnknownAttributes(message.TransactionId.Span, unknown, message.HasFingerprint)
            : StunMessageWriter.WriteBindingSuccess(message.TransactionId.Span, source, message.HasFingerprint);
        return answer.Length <= request.Length + MappedAddressBytes(source) ? answer : null;
    }

    /// <summary>The size of the XOR-MAPPED-ADDRESS attribute for a source, header included.</summary>
    /// <param name="source">The source endpoint.</param>
    /// <returns>12 for IPv4, 24 for IPv6.</returns>
    internal static int MappedAddressBytes(IPEndPoint source) => 4 + StunAddress.GetValueLength(source.Address);
}
