// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net.WebSockets;

namespace Stratos.Relay.Signaling;

/// <summary>
/// One peer's WebSocket as the rest of the relay sees it: sends from any thread, one at a time, each with a deadline so a
/// peer that stops reading cannot hold up the peer on the other side of a session; and a close that any party may start
/// once. The connection's own handler stays the only reader.
/// </summary>
/// <param name="socket">The accepted socket.</param>
/// <param name="timeProvider">The clock for the deadlines.</param>
internal sealed class PeerLink(WebSocket socket, TimeProvider timeProvider) : ISignalPeer, IDisposable
{
    /// <summary>How long one send may take before the peer is dropped.</summary>
    public static readonly TimeSpan SendTimeout = TimeSpan.FromSeconds(10);

    /// <summary>How long a peer has to answer the relay's close frame before the connection is cut.</summary>
    public static readonly TimeSpan CloseGrace = TimeSpan.FromSeconds(5);

    private readonly SemaphoreSlim _send = new(1, 1);
    private int _closing;
    private ITimer? _abort;

    /// <summary>Gets whether a close was started.</summary>
    public bool IsClosing => Volatile.Read(ref _closing) != 0;

    /// <summary>Sends one message unless the link is closing.</summary>
    /// <param name="message">The UTF-8 bytes.</param>
    /// <returns><c>true</c> when sent; <c>false</c> when closing, gone, or too slow (then the connection is cut).</returns>
    public async Task<bool> SendAsync(byte[] message)
    {
        if (IsClosing)
        {
            return false;
        }

        await _send.WaitAsync().ConfigureAwait(false);
        try
        {
            if (IsClosing)
            {
                return false;
            }

            using var deadline = new CancellationTokenSource(SendTimeout, timeProvider);
            await RelayWireSend(message, deadline.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            // A cancelled send leaves the socket unusable: the peer stopped reading, so it is cut off.
            socket.Abort();
            return false;
        }
        catch (WebSocketException)
        {
            return false;
        }
        catch (ObjectDisposedException)
        {
            // The peer's handler ended and disposed the socket while another session's handler was sending to it.
            return false;
        }
        finally
        {
            _send.Release();
        }
    }

    /// <summary>
    /// Starts the close once: the last message (an error or a <c>session.close</c>) when given, then the close frame. The
    /// handler's read loop ends when the peer answers it; a peer that does not answer is cut off after <see cref="CloseGrace"/>.
    /// </summary>
    /// <param name="lastMessage">The message to send before the close frame, or <c>null</c>.</param>
    /// <param name="status">The close code.</param>
    /// <returns>A task that completes when the close frame is sent.</returns>
    public async Task CloseAsync(byte[]? lastMessage, WebSocketCloseStatus status)
    {
        await _send.WaitAsync().ConfigureAwait(false);
        try
        {
            if (Interlocked.Exchange(ref _closing, 1) != 0)
            {
                return;
            }

            using var deadline = new CancellationTokenSource(SendTimeout, timeProvider);
            if (lastMessage is not null)
            {
                await RelayWireSend(lastMessage, deadline.Token).ConfigureAwait(false);
            }

            await socket.CloseOutputAsync(status, statusDescription: null, deadline.Token).ConfigureAwait(false);
            _abort = timeProvider.CreateTimer(static state => AbortIfOpen((WebSocket)state!), socket, CloseGrace, Timeout.InfiniteTimeSpan);
        }
        catch (OperationCanceledException)
        {
            socket.Abort();
        }
        catch (WebSocketException)
        {
            // The peer closed first.
        }
        catch (ObjectDisposedException)
        {
            // The peer's handler ended and disposed the socket already.
        }
        finally
        {
            _send.Release();
        }
    }

    /// <summary>
    /// Ends the link when the connection's handler is done. The send lock is not disposed: other sessions' handlers may
    /// still hold a reference and try to send; they find the link closing and the socket gone, and give up quietly.
    /// </summary>
    public void Dispose()
    {
        Volatile.Write(ref _closing, 1);
        _abort?.Dispose();
    }

    private Task RelayWireSend(byte[] message, CancellationToken cancellationToken) =>
        socket.SendAsync(message, WebSocketMessageType.Text, endOfMessage: true, cancellationToken);

    private static void AbortIfOpen(WebSocket socket)
    {
        if (socket.State is WebSocketState.Open or WebSocketState.CloseSent or WebSocketState.CloseReceived)
        {
            socket.Abort();
        }
    }
}
