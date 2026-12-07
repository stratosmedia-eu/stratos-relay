// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net.WebSockets;

namespace Stratos.Relay.Tunnel;

/// <summary>
/// One data connection of a tunnel: sends are serialised (WebSocket allows one at a time) and bounded in time; a send that
/// does not complete in time cuts the connection, because a cancelled send leaves the socket unusable.
/// </summary>
/// <param name="socket">The accepted WebSocket.</param>
/// <param name="timeProvider">The clock for the deadlines.</param>
internal sealed class TunnelEnd(WebSocket socket, TimeProvider timeProvider) : IDisposable
{
    /// <summary>How long a control message (ready, close, error) may take to send.</summary>
    public static readonly TimeSpan ControlTimeout = TimeSpan.FromSeconds(10);

    /// <summary>How long a closed connection may take to answer the close before it is cut.</summary>
    public static readonly TimeSpan CloseGrace = TimeSpan.FromSeconds(5);

    private readonly SemaphoreSlim _send = new(1, 1);
    private int _closing;
    private ITimer? _abort;

    /// <summary>Gets the socket; only the pump that reads this end receives on it.</summary>
    public WebSocket Socket => socket;

    /// <summary>Sends a control message as a text frame.</summary>
    /// <param name="message">The UTF-8 bytes.</param>
    /// <returns><c>false</c> when the connection is closing or gone.</returns>
    public Task<bool> SendTextAsync(byte[] message) => SendAsync(message, WebSocketMessageType.Text, ControlTimeout);

    /// <summary>Sends one frame of payload.</summary>
    /// <param name="payload">The bytes.</param>
    /// <param name="timeout">How long the send may stay blocked (the idle timeout).</param>
    /// <returns><c>false</c> when the connection is closing or gone, or the send stayed blocked too long (then it is cut).</returns>
    public Task<bool> SendBinaryAsync(ReadOnlyMemory<byte> payload, TimeSpan timeout) => SendAsync(payload, WebSocketMessageType.Binary, timeout);

    /// <summary>
    /// Closes the connection once: the last message (when given) and the close frame, then a grace period before the
    /// connection is cut. When a blocked send holds the connection, it is cut at once.
    /// </summary>
    /// <param name="lastMessage">A last text message, or <c>null</c>.</param>
    /// <param name="status">The close status.</param>
    /// <returns>A task that completes when the close frame is sent or the connection is cut.</returns>
    public async Task CloseAsync(byte[]? lastMessage, WebSocketCloseStatus status)
    {
        if (Interlocked.Exchange(ref _closing, 1) != 0)
        {
            return;
        }

        if (!await _send.WaitAsync(CloseGrace).ConfigureAwait(false))
        {
            // A send is stuck on a peer that does not read: nothing can be said to it any more.
            socket.Abort();
            return;
        }

        try
        {
            using var deadline = new CancellationTokenSource(ControlTimeout, timeProvider);
            if (socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
            {
                if (lastMessage is not null && socket.State == WebSocketState.Open)
                {
                    await socket.SendAsync(lastMessage, WebSocketMessageType.Text, endOfMessage: true, deadline.Token).ConfigureAwait(false);
                }

                await socket.CloseOutputAsync(status, statusDescription: null, deadline.Token).ConfigureAwait(false);
            }

            _abort = timeProvider.CreateTimer(static state => AbortIfOpen((WebSocket)state!), socket, CloseGrace, Timeout.InfiniteTimeSpan);
        }
        catch (OperationCanceledException)
        {
            socket.Abort();
        }
        catch (WebSocketException)
        {
            // The peer is gone already.
        }
        catch (ObjectDisposedException)
        {
            // The handler ended and disposed the socket already.
        }
        finally
        {
            _send.Release();
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        Volatile.Write(ref _closing, 1);
        _abort?.Dispose();
    }

    private async Task<bool> SendAsync(ReadOnlyMemory<byte> payload, WebSocketMessageType type, TimeSpan timeout)
    {
        if (Volatile.Read(ref _closing) != 0)
        {
            return false;
        }

        await _send.WaitAsync().ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _closing) != 0)
            {
                return false;
            }

            using var deadline = new CancellationTokenSource(timeout, timeProvider);
            await socket.SendAsync(payload, type, endOfMessage: true, deadline.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            socket.Abort();
            return false;
        }
        catch (WebSocketException)
        {
            return false;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
        finally
        {
            _send.Release();
        }
    }

    private static void AbortIfOpen(WebSocket socket)
    {
        if (socket.State is WebSocketState.Open or WebSocketState.CloseSent or WebSocketState.CloseReceived)
        {
            socket.Abort();
        }
    }
}
