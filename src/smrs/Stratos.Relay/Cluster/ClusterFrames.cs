// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Text;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Cluster;

/// <summary>
/// The frames nodes exchange about a session that crosses nodes (<c>PROTOCOL.md</c>, section 14.3): one kind byte, then the
/// payload. A frame is never larger than <see cref="MaxFrameBytes"/>; anything else is dropped.
/// </summary>
internal static class ClusterFrames
{
    /// <summary>The longest frame: a protocol message plus the longest header.</summary>
    public const int MaxFrameBytes = RelayProtocol.MaxMessageBytes + 128;

    /// <summary>Open request: <c>[1][server ID 16][client key 32][asking node's ID, ASCII]</c>.</summary>
    public const byte Open = 1;

    /// <summary>Open accepted: <c>[2][session ID, 22 ASCII][holding node's ID, ASCII]</c>.</summary>
    public const byte OpenAccepted = 2;

    /// <summary>Open refused: <c>[3][error code, ASCII]</c>.</summary>
    public const byte OpenRefused = 3;

    /// <summary>Client to server: <c>[16][the client's message]</c>.</summary>
    public const byte Up = 16;

    /// <summary>The client's connection ended: <c>[17]</c>.</summary>
    public const byte UpGone = 17;

    /// <summary>Server side to client: <c>[32][the message]</c>.</summary>
    public const byte Down = 32;

    /// <summary>The session ended, close the client's connection: <c>[33][optional last message]</c>.</summary>
    public const byte DownClose = 33;

    private const int NodeIdMaxBytes = 64;

    /// <summary>Writes an open request.</summary>
    /// <param name="serverId">The server the client asks for.</param>
    /// <param name="clientKey">The client's verified public key, 32 bytes.</param>
    /// <param name="nodeId">The asking node.</param>
    /// <returns>The frame.</returns>
    public static byte[] WriteOpen(Guid serverId, ReadOnlySpan<byte> clientKey, string nodeId)
    {
        var node = Encoding.ASCII.GetBytes(nodeId);
        var frame = new byte[1 + 16 + 32 + node.Length];
        frame[0] = Open;
        serverId.TryWriteBytes(frame.AsSpan(1, 16), bigEndian: true, out _);
        clientKey.CopyTo(frame.AsSpan(17, 32));
        node.CopyTo(frame.AsSpan(49));
        return frame;
    }

    /// <summary>Reads an open request.</summary>
    /// <param name="frame">The frame.</param>
    /// <param name="serverId">The server.</param>
    /// <param name="clientKey">The client key.</param>
    /// <param name="nodeId">The asking node.</param>
    /// <returns><c>true</c> when the frame is a well-formed open request.</returns>
    public static bool TryReadOpen(ReadOnlySpan<byte> frame, out Guid serverId, out byte[] clientKey, out string nodeId)
    {
        serverId = default;
        clientKey = [];
        nodeId = string.Empty;
        if (frame.Length is < 50 or > 49 + NodeIdMaxBytes || frame[0] != Open || !IsToken(frame[49..]))
        {
            return false;
        }

        serverId = new Guid(frame.Slice(1, 16), bigEndian: true);
        clientKey = frame.Slice(17, 32).ToArray();
        nodeId = Encoding.ASCII.GetString(frame[49..]);
        return true;
    }

    /// <summary>Writes the answer to an accepted open request.</summary>
    /// <param name="sessionId">The new session's ID.</param>
    /// <param name="nodeId">The node that holds the server.</param>
    /// <returns>The frame.</returns>
    public static byte[] WriteAccepted(string sessionId, string nodeId) => [OpenAccepted, .. Encoding.ASCII.GetBytes(sessionId), .. Encoding.ASCII.GetBytes(nodeId)];

    /// <summary>Reads the answer to an open request.</summary>
    /// <param name="frame">The frame.</param>
    /// <param name="sessionId">The session ID when accepted.</param>
    /// <param name="nodeId">The holding node when accepted.</param>
    /// <param name="errorCode">The error code when refused.</param>
    /// <returns><c>true</c> when the frame is a well-formed answer (accepted or refused).</returns>
    public static bool TryReadAnswer(ReadOnlySpan<byte> frame, out string sessionId, out string nodeId, out string errorCode)
    {
        sessionId = nodeId = errorCode = string.Empty;
        if (frame.Length == 0 || frame.Length > MaxFrameBytes)
        {
            return false;
        }

        if (frame[0] == OpenRefused)
        {
            errorCode = frame.Length > 1 && IsToken(frame[1..]) ? Encoding.ASCII.GetString(frame[1..]) : RelayErrorCodes.NotAvailable;
            return true;
        }

        if (frame[0] != OpenAccepted || frame.Length <= 1 + RelaySessionIdChars || frame.Length > 1 + RelaySessionIdChars + NodeIdMaxBytes)
        {
            return false;
        }

        sessionId = Encoding.ASCII.GetString(frame.Slice(1, RelaySessionIdChars));
        nodeId = Encoding.ASCII.GetString(frame[(1 + RelaySessionIdChars)..]);
        return RelaySessionIds.IsValid(sessionId) && IsToken(frame[(1 + RelaySessionIdChars)..]);
    }

    /// <summary>Writes a frame with a kind and an optional body.</summary>
    /// <param name="kind">The kind byte.</param>
    /// <param name="body">The body, or empty.</param>
    /// <returns>The frame.</returns>
    public static byte[] Write(byte kind, ReadOnlySpan<byte> body)
    {
        var frame = new byte[1 + body.Length];
        frame[0] = kind;
        body.CopyTo(frame.AsSpan(1));
        return frame;
    }

    /// <summary>Writes the refusal of an open request.</summary>
    /// <param name="errorCode">The error code.</param>
    /// <returns>The frame.</returns>
    public static byte[] WriteRefused(string errorCode) => Write(OpenRefused, Encoding.ASCII.GetBytes(errorCode));

    private const int RelaySessionIdChars = 22;

    /// <summary>A node ID or error code is plain ASCII letters, digits, <c>_</c> and <c>-</c>: nothing a subject or a log could misread.</summary>
    private static bool IsToken(ReadOnlySpan<byte> text)
    {
        if (text.Length is 0 or > NodeIdMaxBytes)
        {
            return false;
        }

        foreach (var b in text)
        {
            if (!(b is >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z' or >= (byte)'0' and <= (byte)'9' or (byte)'_' or (byte)'-'))
            {
                return false;
            }
        }

        return true;
    }
}
