// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.Sockets;
using Stratos.Relay.Configuration;

namespace Stratos.Relay.StunServer;

/// <summary>
/// The STUN Binding responder on the relay's UDP port (SMRS-02.2): one dual-stack socket, one receive loop, the per-source
/// limit, then <see cref="StunBindingResponder"/>. It logs its port when it starts and nothing about any request (D-25).
/// </summary>
internal sealed partial class StunResponder : BackgroundService
{
    private readonly RelayOptions _options;
    private readonly StunRateLimiter _limiter;
    private readonly ILogger<StunResponder> _logger;
    private Socket? _socket;

    /// <summary>Creates the responder; the socket opens when the host starts.</summary>
    /// <param name="options">The relay options (<see cref="RelayOptions.StunPort"/>, the per-source rate).</param>
    /// <param name="timeProvider">The clock of the rate limit.</param>
    /// <param name="logger">The logger.</param>
    public StunResponder(RelayOptions options, TimeProvider timeProvider, ILogger<StunResponder> logger)
    {
        _options = options;
        _limiter = new StunRateLimiter(options.StunRequestsPerSecondPerAddress, timeProvider);
        _logger = logger;
    }

    /// <summary>Gets the UDP port the responder listens on, once started; 0 before.</summary>
    public int LocalPort => (_socket?.LocalEndPoint as IPEndPoint)?.Port ?? 0;

    /// <summary>Opens the socket before the host reports started, so a taken port stops the start-up.</summary>
    /// <param name="cancellationToken">Token to cancel the start.</param>
    /// <returns>A task that completes when the socket is bound.</returns>
    /// <exception cref="SocketException">Thrown when the port cannot be bound.</exception>
    public override Task StartAsync(CancellationToken cancellationToken)
    {
        var socket = Socket.OSSupportsIPv6
            ? new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp) { DualMode = true }
            : new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            socket.Bind(new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, _options.StunPort));
        }
        catch (SocketException)
        {
            socket.Dispose();
            throw;
        }

        _socket = socket;
        LogListening(LocalPort);
        return base.StartAsync(cancellationToken);
    }

    /// <inheritdoc/>
    public override void Dispose()
    {
        _socket?.Dispose();
        base.Dispose();
    }

    /// <inheritdoc/>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var socket = _socket!;
        var buffer = new byte[Protocol.Stun.Stun.MaxDatagramBytes + 1];
        EndPoint any = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!stoppingToken.IsCancellationRequested)
        {
            SocketReceiveFromResult received;
            try
            {
                received = await socket.ReceiveFromAsync(buffer, SocketFlags.None, any, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (SocketException)
            {
                // An ICMP error for an earlier answer (some systems report it on the next receive); the socket still works.
                continue;
            }

            if (received.RemoteEndPoint is not IPEndPoint source
                || received.ReceivedBytes > Protocol.Stun.Stun.MaxDatagramBytes
                || !_limiter.TryAcquire(source.Address))
            {
                continue;
            }

            var mapped = source.Address.IsIPv4MappedToIPv6 ? new IPEndPoint(source.Address.MapToIPv4(), source.Port) : source;
            if (StunBindingResponder.Respond(buffer.AsSpan(0, received.ReceivedBytes), mapped) is not { } answer)
            {
                continue;
            }

            try
            {
                await socket.SendToAsync(answer, SocketFlags.None, source, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (SocketException)
            {
                // The source cannot be reached (a forged address, a closed port): nothing to do.
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "The STUN responder listens on UDP port {Port}.")]
    private partial void LogListening(int port);
}
