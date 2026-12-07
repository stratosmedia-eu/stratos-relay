// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net.WebSockets;
using System.Threading.RateLimiting;
using Stratos.Relay.Protocol;
using Stratos.Relay.Protocol.Tunnel;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Tunnel;

/// <summary>
/// One tunnel on the relay (<c>TUNNEL.md</c> sections 3 and 5): the device's data connection, the server's once it joined,
/// and the two pumps that copy binary frames between them. No queue: a pump reads the next frame only after the last one
/// was written, so a slow reader stops the writer through TCP. The payload is never logged, parsed or kept.
/// </summary>
internal sealed class TunnelPair
{
    private readonly TunnelBroker _broker;
    private readonly TimeProvider _timeProvider;
    private readonly TaskCompletionSource<TunnelEnd?> _joined = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _completed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private TokenBucketRateLimiter? _rate;
    private TunnelEnd? _server;
    private long _bytes;
    private long _lastPayload;
    private int _ended;

    /// <summary>Creates a tunnel that waits for its server end.</summary>
    /// <param name="broker">The registry that counts it.</param>
    /// <param name="server">The server's signaling link the tunnel was announced on.</param>
    /// <param name="clientKey">The device key, unpadded base64url.</param>
    /// <param name="device">The device's data connection.</param>
    /// <param name="timeProvider">The clock.</param>
    public TunnelPair(TunnelBroker broker, ServerLink server, string clientKey, TunnelEnd device, TimeProvider timeProvider)
    {
        _broker = broker;
        _timeProvider = timeProvider;
        Server = server;
        ClientKey = clientKey;
        Device = device;
        Id = TunnelIds.Create();
        JoinSecret = TunnelIds.CreateJoinSecret();
    }

    /// <summary>Gets the tunnel ID.</summary>
    public string Id { get; }

    /// <summary>Gets the one-time join secret. It goes to the server only, in <c>tunnel.open</c>, and is never logged.</summary>
    public string JoinSecret { get; }

    /// <summary>Gets the server's signaling link the tunnel was announced on.</summary>
    public ServerLink Server { get; }

    /// <summary>Gets the server's ID.</summary>
    public Guid ServerId => Server.ServerId;

    /// <summary>Gets the device key, unpadded base64url.</summary>
    public string ClientKey { get; }

    /// <summary>Gets the device's data connection.</summary>
    public TunnelEnd Device { get; }

    /// <summary>Gets a task that completes with the server's data connection, or <c>null</c> when the tunnel will not be joined.</summary>
    public Task<TunnelEnd?> Joined => _joined.Task;

    /// <summary>Gets a task that completes when both pumps stopped.</summary>
    public Task Completed => _completed.Task;

    /// <summary>Gets the payload bytes the tunnel carried so far, both directions.</summary>
    public long Bytes => Interlocked.Read(ref _bytes);

    /// <summary>Hands over the server's data connection; only the first call wins.</summary>
    /// <param name="server">The server's data connection.</param>
    /// <returns><c>true</c> when the tunnel was still waiting for it.</returns>
    public bool TryJoin(TunnelEnd server) => _joined.TrySetResult(server);

    /// <summary>Gives up waiting for the server end (refused, timed out, the server left).</summary>
    /// <returns><c>true</c> when the tunnel had not been joined yet.</returns>
    public bool TryAbandon() => _joined.TrySetResult(null);

    /// <summary>
    /// Ends a tunnel whose server end joined but whose pumps will never run (the device left in between): tells the joined
    /// end, and completes <see cref="Completed"/> so the server's handler stops waiting.
    /// </summary>
    /// <returns>A task that completes when the joined end was closed.</returns>
    public async Task AbortAsync()
    {
        if (_joined.Task is { IsCompletedSuccessfully: true, Result: { } joined })
        {
            _server = joined;
        }

        try
        {
            await EndAsync(TunnelCloseReasons.Closed, closer: null).ConfigureAwait(false);
        }
        finally
        {
            _completed.TrySetResult();
        }
    }

    /// <summary>Sends <c>tunnel.ready</c> to both ends, then runs the pumps, the idle check and the lifetime until the tunnel ends.</summary>
    /// <param name="server">The server's data connection, from <see cref="Joined"/>.</param>
    /// <returns>A task that completes when the tunnel ended.</returns>
    public async Task RunAsync(TunnelEnd server)
    {
        _server = server;
        _rate = TunnelBroker.CreateRate(_broker.Options.MbitPerSecondPerTunnel);
        Volatile.Write(ref _lastPayload, _timeProvider.GetTimestamp());
        var ready = TunnelMessageWriter.Write(new TunnelReady(Id));
        if (!await Device.SendTextAsync(ready).ConfigureAwait(false) || !await server.SendTextAsync(ready).ConfigureAwait(false))
        {
            await EndAsync(TunnelCloseReasons.Closed, closer: null).ConfigureAwait(false);
            _rate?.Dispose();
            _completed.TrySetResult();
            return;
        }

        var idle = TimeSpan.FromSeconds(_broker.Options.IdleSeconds);
        var period = TimeSpan.FromTicks(Math.Clamp(idle.Ticks / 4, TimeSpan.FromMilliseconds(100).Ticks, TimeSpan.FromSeconds(5).Ticks));
        using var idleCheck = _timeProvider.CreateTimer(_ => CheckIdle(idle), null, period, period);
        using var lifetime = _timeProvider.CreateTimer(_ => _ = EndAsync(TunnelCloseReasons.Expired, closer: null), null, _broker.Options.Lifetime, Timeout.InfiniteTimeSpan);
        try
        {
            await Task.WhenAll(PumpAsync(Device, server, idle), PumpAsync(server, Device, idle)).ConfigureAwait(false);
        }
        finally
        {
            _rate?.Dispose();
            _completed.TrySetResult();
        }
    }

    /// <summary>Ends the tunnel once: <c>tunnel.close</c> with the reason to each end that did not close itself.</summary>
    /// <param name="reason">One of the <see cref="TunnelCloseReasons"/>.</param>
    /// <param name="closer">The end that closed or broke the rules, or <c>null</c>.</param>
    /// <param name="closerError">The error for the end that broke the rules, or <c>null</c> when it simply closed.</param>
    /// <returns>A task that completes when both ends were told.</returns>
    public async Task EndAsync(string reason, TunnelEnd? closer, RelayError? closerError = null)
    {
        if (Interlocked.Exchange(ref _ended, 1) != 0)
        {
            return;
        }

        var status = reason switch
        {
            TunnelCloseReasons.Quota => WebSocketCloseStatus.PolicyViolation,
            TunnelCloseReasons.Shutdown => WebSocketCloseStatus.EndpointUnavailable,
            _ => WebSocketCloseStatus.NormalClosure,
        };
        var close = TunnelMessageWriter.Write(new TunnelClose(Id, reason));
        var tasks = new List<Task>(2);
        foreach (var end in new[] { Device, _server })
        {
            if (end is null)
            {
                continue;
            }

            if (!ReferenceEquals(end, closer))
            {
                tasks.Add(end.CloseAsync(close, status));
            }
            else if (closerError is not null)
            {
                tasks.Add(end.CloseAsync(RelayMessageWriter.Write(RelayErrorMessage.From(closerError)), CloseStatusFor(closerError)));
            }
            else
            {
                // It closed: complete the close handshake, nothing more to say.
                tasks.Add(end.CloseAsync(lastMessage: null, WebSocketCloseStatus.NormalClosure));
            }
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    private static WebSocketCloseStatus CloseStatusFor(RelayError error) => error.Code switch
    {
        RelayErrorCodes.TooLarge => WebSocketCloseStatus.MessageTooBig,
        _ => WebSocketCloseStatus.ProtocolError,
    };

    private void CheckIdle(TimeSpan idle)
    {
        if (_timeProvider.GetElapsedTime(Volatile.Read(ref _lastPayload)) > idle)
        {
            _ = EndAsync(TunnelCloseReasons.Idle, closer: null);
        }
    }

    private async Task PumpAsync(TunnelEnd from, TunnelEnd to, TimeSpan idle)
    {
        var buffer = new byte[TunnelProtocol.MaxFrameBytes + 1];
        try
        {
            while (true)
            {
                var count = 0;
                ValueWebSocketReceiveResult result;
                do
                {
                    // No token: a cancelled receive would cut the connection; the tunnel ends by closing both ends instead.
                    result = await from.Socket.ReceiveAsync(buffer.AsMemory(count), CancellationToken.None).ConfigureAwait(false);
                    if (result.MessageType == WebSocketMessageType.Close)
                    {
                        await EndAsync(TunnelCloseReasons.Closed, from).ConfigureAwait(false);
                        return;
                    }

                    if (result.MessageType == WebSocketMessageType.Text)
                    {
                        await EndAsync(TunnelCloseReasons.Closed, from, new(RelayErrorCodes.Malformed, "The byte phase carries binary frames only.")).ConfigureAwait(false);
                        return;
                    }

                    count += result.Count;
                    if (count > TunnelProtocol.MaxFrameBytes)
                    {
                        await EndAsync(TunnelCloseReasons.Closed, from, new(RelayErrorCodes.TooLarge, "The frame is larger than the protocol allows.")).ConfigureAwait(false);
                        return;
                    }
                }
                while (!result.EndOfMessage);

                if (count == 0)
                {
                    continue;
                }

                if (!TryAccount(count))
                {
                    await EndAsync(TunnelCloseReasons.Quota, closer: null).ConfigureAwait(false);
                    return;
                }

                await TunnelBroker.WaitAsync(_rate, count).ConfigureAwait(false);
                await TunnelBroker.WaitAsync(_broker.TotalRate, count).ConfigureAwait(false);
                Volatile.Write(ref _lastPayload, _timeProvider.GetTimestamp());
                if (!await to.SendBinaryAsync(buffer.AsMemory(0, count), idle).ConfigureAwait(false))
                {
                    // The other end is gone, closing, or did not read for the idle timeout (then it was cut).
                    await EndAsync(Volatile.Read(ref _ended) != 0 ? TunnelCloseReasons.Closed : TunnelCloseReasons.Idle, to).ConfigureAwait(false);
                    return;
                }
            }
        }
        catch (Exception exception) when (exception is WebSocketException or ObjectDisposedException or OperationCanceledException)
        {
            // The connection broke or was cut (the close grace ran out): the other end hears "closed".
            await EndAsync(TunnelCloseReasons.Closed, from).ConfigureAwait(false);
        }
    }

    private bool TryAccount(int count)
    {
        if (Interlocked.Add(ref _bytes, count) > _broker.Options.MaxBytesPerTunnel)
        {
            return false;
        }

        return _broker.TryAccount(ServerId, count);
    }
}
