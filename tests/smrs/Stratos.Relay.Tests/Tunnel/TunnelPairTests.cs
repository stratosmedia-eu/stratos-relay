// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using Stratos.Relay.Signaling;
using Stratos.Relay.Tunnel;

namespace Stratos.Relay.Tests.Tunnel;

/// <summary>Tests <see cref="TunnelPair"/> on its own, over loopback WebSockets (SEC-AUDIT-POC L3).</summary>
public sealed class TunnelPairTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// Verifies that a tunnel whose server end joined, but whose device left before the pumps started, is aborted: the joined
    /// end is closed and <see cref="TunnelPair.Completed"/> finishes, so the server's data connection does not wait.
    /// </summary>
    [Fact]
    public async Task AbortAsync_ServerJoinedPumpsNeverRan_ClosesServerEndAndCompletes()
    {
        // Arrange
        using var broker = new TunnelBroker(new MediaRelayOptions { Enabled = true }, TimeProvider.System);
        var (deviceSocket, deviceFar) = await ConnectAsync();
        var (serverSocket, serverFar) = await ConnectAsync();
        using var device = new TunnelEnd(deviceSocket, TimeProvider.System);
        using var server = new TunnelEnd(serverSocket, TimeProvider.System);
        using var link = new PeerLink(deviceSocket, TimeProvider.System);
        var tunnel = new TunnelPair(broker, new ServerLink(Guid.CreateVersion7(), link), "device", device, TimeProvider.System);
        tunnel.TryJoin(server).Should().BeTrue();
        tunnel.TryAbandon().Should().BeFalse("the join already won");

        // Act
        await tunnel.AbortAsync();

        // Assert
        tunnel.Completed.IsCompletedSuccessfully.Should().BeTrue();
        var buffer = new byte[4096];
        WebSocketReceiveResult result;
        do
        {
            result = await serverFar.ReceiveAsync(buffer, Ct);
        }
        while (result.MessageType != WebSocketMessageType.Close);
        result.CloseStatus.Should().Be(WebSocketCloseStatus.NormalClosure);
        deviceFar.Dispose();
        serverFar.Dispose();
    }

    private static async Task<(WebSocket Near, WebSocket Far)> ConnectAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var client = new TcpClient();
        var connecting = client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, Ct).AsTask();
        var accepted = await listener.AcceptTcpClientAsync(Ct);
        await connecting;
        var near = WebSocket.CreateFromStream(accepted.GetStream(), isServer: true, subProtocol: null, TimeSpan.FromSeconds(30));
        var far = WebSocket.CreateFromStream(client.GetStream(), isServer: false, subProtocol: null, TimeSpan.FromSeconds(30));
        return (near, far);
    }
}
