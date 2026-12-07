// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net;
using System.Net.WebSockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using NSec.Cryptography;
using Stratos.Relay.Protocol;
using Stratos.Relay.Signaling;
using Stratos.Relay.Tests.Database;

namespace Stratos.Relay.Tests.Signaling;

/// <summary>Tests the relay's WebSocket endpoint end to end with the server's signer, on the SQLite default.</summary>
public sealed class RelaySignalingEndpointTests : IAsyncLifetime
{
    private const string RelayId = "relay.test.example.org";
    private readonly string _dataDir = Path.Combine(Path.GetTempPath(), "stratos-tests", $"relay-signaling-{Guid.CreateVersion7():N}");
    private readonly Key _serverKey = Key.Create(SignatureAlgorithm.Ed25519);
    private readonly Guid _serverId = Guid.CreateVersion7();
    private readonly List<WebApplication> _apps = [];
    private Uri? _relayUri;

    /// <inheritdoc/>
    public async ValueTask InitializeAsync() => _relayUri = await StartAsync();

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        _serverKey.Dispose();
        foreach (var app in _apps)
        {
            await app.DisposeAsync();
        }

        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        if (Directory.Exists(_dataDir))
        {
            Directory.Delete(_dataDir, recursive: true);
        }
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private async Task<Uri> StartAsync(Action<WebApplicationBuilder>? configure = null, params string[] settings)
    {
        var app = RelayHosts.Build("sqlite", connectionString: null, Path.Combine(_dataDir, _apps.Count.ToString(System.Globalization.CultureInfo.InvariantCulture)), RelayId, configure, settings);
        _apps.Add(app);
        await RelayHost.MigrateAsync(app, Ct);
        await app.StartAsync(Ct);
        return new Uri(app.Urls.First().Replace("http://", "ws://", StringComparison.Ordinal) + RelaySignalingEndpoint.Path);
    }

    private async Task<ClientWebSocket> ConnectAsync(Uri? uri = null)
    {
        var socket = new ClientWebSocket();
        socket.Options.AddSubProtocol(RelayProtocol.SubProtocol);
        await socket.ConnectAsync(uri ?? _relayUri!, Ct);
        return socket;
    }

    private RelayRegistrationSigner Signer(Key? key = null, string relayId = RelayId) => new(key ?? _serverKey, _serverId, relayId, TimeProvider.System);

    private static async Task<byte[]?> ReceiveAsync(ClientWebSocket socket)
    {
        var buffer = new byte[RelayProtocol.MaxMessageBytes];
        var count = 0;
        while (true)
        {
            var result = await socket.ReceiveAsync(buffer.AsMemory(count), Ct);
            if (result.MessageType == WebSocketMessageType.Close)
            {
                return null;
            }

            count += result.Count;
            if (result.EndOfMessage)
            {
                return buffer[..count];
            }
        }
    }

    private static Task SendAsync(ClientWebSocket socket, byte[] message, WebSocketMessageType type = WebSocketMessageType.Text) =>
        socket.SendAsync(message, type, endOfMessage: true, Ct);

    private static async Task<RelayHello> ReceiveHelloAsync(ClientWebSocket socket)
    {
        RelayMessageReader.TryReadHello(await ReceiveAsync(socket), out var hello, out var error).Should().BeTrue(error?.Message);
        return hello!;
    }

    private static async Task<(string Code, WebSocketCloseStatus? Status)> ReceiveRefusalAsync(ClientWebSocket socket)
    {
        RelayMessageReader.TryReadError(await ReceiveAsync(socket), out var refusal, out var error).Should().BeTrue(error?.Message);
        (await ReceiveAsync(socket)).Should().BeNull("the relay closes the connection after an error");
        return (refusal!.Code, socket.CloseStatus);
    }

    private static async Task<byte[]?> RegisterAsync(ClientWebSocket socket, RelayRegistrationSigner signer)
    {
        var hello = await ReceiveHelloAsync(socket);
        signer.TryAnswer(hello, out var answer, out var error, TestContext.Current.CancellationToken).Should().BeTrue(error?.Message);
        await SendAsync(socket, RelayMessageWriter.Write(answer!));
        return await ReceiveAsync(socket);
    }

    /// <summary>
    /// Verifies the whole handshake: hello with this relay's ID, the signed registration, then a welcome that offers
    /// connection help only (the official set, D-32).
    /// </summary>
    [Fact]
    public async Task Register_ValidAnswer_GetsWelcomeWithConnectionHelpOnly()
    {
        // Arrange
        using var socket = await ConnectAsync();

        // Act
        var reply = await RegisterAsync(socket, Signer());

        // Assert
        socket.SubProtocol.Should().Be(RelayProtocol.SubProtocol);
        RelayMessageReader.TryReadWelcome(reply, out var welcome, out _).Should().BeTrue();
        welcome!.Capabilities.Should().Equal(RelayCapabilities.ConnectionHelp);
    }

    /// <summary>
    /// Verifies that the same server ID with another key is refused as a key mismatch with a policy-violation close, and
    /// accepted again after the operator resets the pin.
    /// </summary>
    [Fact]
    public async Task Register_SameServerOtherKey_KeyMismatchUntilReset()
    {
        // Arrange
        using (var first = await ConnectAsync())
        {
            await RegisterAsync(first, Signer());
        }

        using var otherKey = Key.Create(SignatureAlgorithm.Ed25519);
        using var second = await ConnectAsync();
        var hello = await ReceiveHelloAsync(second);
        Signer(otherKey).TryAnswer(hello, out var answer, out _, TestContext.Current.CancellationToken).Should().BeTrue();

        // Act
        await SendAsync(second, RelayMessageWriter.Write(answer!));
        var (code, status) = await ReceiveRefusalAsync(second);
        await _apps[0].Services.GetRequiredService<ServerKeyPinStore>().ResetAsync(_serverId, Ct);
        using var third = await ConnectAsync();
        var afterReset = await RegisterAsync(third, Signer(otherKey));

        // Assert
        code.Should().Be(RelayErrorCodes.KeyMismatch);
        status.Should().Be(WebSocketCloseStatus.PolicyViolation);
        RelayMessageReader.TryReadWelcome(afterReset, out _, out _).Should().BeTrue();
    }

    /// <summary>
    /// Verifies that an answer captured on one connection is refused when replayed on another (each has its own nonce): by the
    /// proof of work, which is bound to the nonce, before any signature check; and by the signature when proof of work is off.
    /// </summary>
    /// <param name="powBits">The relay's proof-of-work difficulty (base and maximum); 0 turns it off.</param>
    /// <param name="expected">The refusal expected.</param>
    [Theory]
    [InlineData(0, RelayErrorCodes.RegistrationRefused)]
    [InlineData(8, RelayErrorCodes.PowRefused)]
    public async Task Register_AnswerReplayedOnOtherConnection_IsRefused(int powBits, string expected)
    {
        // Arrange
        var relayUri = await StartAsync(null, $"--Relay:PowBaseBits={powBits}", $"--Relay:PowMaxBits={powBits}");
        using var first = await ConnectAsync(relayUri);
        var hello = await ReceiveHelloAsync(first);
        Signer().TryAnswer(hello, out var captured, out _, TestContext.Current.CancellationToken).Should().BeTrue();
        using var second = await ConnectAsync(relayUri);
        await ReceiveHelloAsync(second);

        // Act
        await SendAsync(second, RelayMessageWriter.Write(captured!));
        var (code, status) = await ReceiveRefusalAsync(second);

        // Assert
        code.Should().Be(expected);
        status.Should().Be(WebSocketCloseStatus.PolicyViolation);
    }

    /// <summary>
    /// Verifies that a registration made for another relay ID, over this relay's nonce, is refused: by the proof of work,
    /// which is bound to the relay ID, and by the signature when proof of work is off.
    /// </summary>
    /// <param name="powBits">The relay's proof-of-work difficulty (base and maximum); 0 turns it off.</param>
    /// <param name="expected">The refusal expected.</param>
    [Theory]
    [InlineData(0, RelayErrorCodes.RegistrationRefused)]
    [InlineData(8, RelayErrorCodes.PowRefused)]
    public async Task Register_SignedForOtherRelay_IsRefused(int powBits, string expected)
    {
        // Arrange
        var relayUri = await StartAsync(null, $"--Relay:PowBaseBits={powBits}", $"--Relay:PowMaxBits={powBits}");
        using var socket = await ConnectAsync(relayUri);
        var hello = await ReceiveHelloAsync(socket);
        const string otherRelay = "other.relay.example.org";
        Signer(relayId: otherRelay).TryAnswer(hello with { RelayId = otherRelay }, out var answer, out _, TestContext.Current.CancellationToken).Should().BeTrue();

        // Act
        await SendAsync(socket, RelayMessageWriter.Write(answer!));
        var (code, _) = await ReceiveRefusalAsync(socket);

        // Assert
        code.Should().Be(expected);
    }

    /// <summary>
    /// Verifies that a first answer of another type is refused as unexpected, with a protocol-error close.
    /// </summary>
    [Fact]
    public async Task FirstMessage_NotARegistration_IsUnexpected()
    {
        // Arrange
        using var socket = await ConnectAsync();
        await ReceiveHelloAsync(socket);

        // Act
        await SendAsync(socket, RelayMessageWriter.Write(new ServerClients([RelayEncoding.Encode(new byte[32])])));
        var (code, status) = await ReceiveRefusalAsync(socket);

        // Assert
        code.Should().Be(RelayErrorCodes.UnexpectedMessage);
        status.Should().Be(WebSocketCloseStatus.ProtocolError);
    }

    /// <summary>
    /// Verifies that a message over the size cap, sent in pieces, is refused as too large with a message-too-big close.
    /// </summary>
    [Fact]
    public async Task Message_OverSizeCap_IsTooLarge()
    {
        // Arrange
        using var socket = await ConnectAsync();
        await ReceiveHelloAsync(socket);
        var chunk = new byte[1024];
        Array.Fill(chunk, (byte)' ');

        // Act
        for (var part = 0; part < 3; part++)
        {
            await socket.SendAsync(chunk, WebSocketMessageType.Text, endOfMessage: part == 2, Ct);
        }

        var (code, status) = await ReceiveRefusalAsync(socket);

        // Assert
        code.Should().Be(RelayErrorCodes.TooLarge);
        status.Should().Be(WebSocketCloseStatus.MessageTooBig);
    }

    /// <summary>
    /// Verifies that a binary frame is refused: the protocol uses text frames only.
    /// </summary>
    [Fact]
    public async Task Message_BinaryFrame_IsMalformed()
    {
        // Arrange
        using var socket = await ConnectAsync();
        var hello = await ReceiveHelloAsync(socket);
        Signer().TryAnswer(hello, out var answer, out _, TestContext.Current.CancellationToken).Should().BeTrue();

        // Act
        await SendAsync(socket, RelayMessageWriter.Write(answer!), WebSocketMessageType.Binary);
        var (code, _) = await ReceiveRefusalAsync(socket);

        // Assert
        code.Should().Be(RelayErrorCodes.Malformed);
    }

    /// <summary>
    /// Verifies that a peer that does not answer within the challenge lifetime is dropped without a welcome.
    /// </summary>
    [Fact]
    public async Task Register_NoAnswerInTime_ConnectionIsDropped()
    {
        // Arrange
        var uri = await StartAsync(builder => builder.Services.AddSingleton(provider =>
            new RelayRegistrationVerifier(RelayId, TimeProvider.System, TimeSpan.FromMilliseconds(300))));
        using var socket = await ConnectAsync(uri);
        await ReceiveHelloAsync(socket);

        // Act
        var act = async () => await ReceiveAsync(socket);

        // Assert
        (await act.Should().ThrowAsync<WebSocketException>()).Which.Should().NotBeNull();
    }

    /// <summary>
    /// Verifies that after the welcome a server may change its allowed client keys, and that a change past the per-message
    /// limit is refused.
    /// </summary>
    [Fact]
    public async Task Clients_AfterWelcome_AcceptsChangesWithinLimit()
    {
        // Arrange
        using var socket = await ConnectAsync();
        await RegisterAsync(socket, Signer());
        var keys = Enumerable.Range(0, RelayProtocol.MaxClientKeysPerMessage + 1)
            .Select(index => RelayEncoding.Encode(Enumerable.Repeat((byte)index, 32).ToArray()))
            .ToArray();

        // Act
        await SendAsync(socket, RelayMessageWriter.Write(new ServerClients(keys[..2])));
        await SendAsync(socket, RelayMessageWriter.Write(new ServerClients(keys)));
        var (code, _) = await ReceiveRefusalAsync(socket);

        // Assert
        code.Should().Be(RelayErrorCodes.LimitExceeded);
    }

    /// <summary>
    /// Verifies that an upgrade that offers no protocol version the relay speaks is refused with 400 before any message.
    /// </summary>
    [Fact]
    public async Task Upgrade_WithoutSubProtocol_Answers400()
    {
        // Arrange
        using var socket = new ClientWebSocket();
        socket.Options.CollectHttpResponseDetails = true;
        socket.Options.AddSubProtocol("stratos-relay.v99");

        // Act
        var act = () => socket.ConnectAsync(_relayUri!, Ct);

        // Assert
        await act.Should().ThrowAsync<WebSocketException>();
        socket.HttpStatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    /// <summary>
    /// Verifies that a plain request to the endpoint gets the plain 404 and names nothing.
    /// </summary>
    [Fact]
    public async Task Get_NotAWebSocket_AnswersPlain404()
    {
        // Arrange
        using var client = new HttpClient();
        var uri = new Uri(_relayUri!.ToString().Replace("ws://", "http://", StringComparison.Ordinal));

        // Act
        var response = await client.GetAsync(uri, Ct);

        // Assert
        response.StatusCode.Should().Be(HttpStatusCode.NotFound);
        (await response.Content.ReadAsStringAsync(Ct)).Should().Be("Not Found");
    }

    /// <summary>
    /// Verifies that a relay ID that is set but not a lowercase host name stops the start-up.
    /// </summary>
    [Fact]
    public void CreateBuilder_InvalidRelayId_Throws()
    {
        // Act
        var act = () => RelayHost.CreateBuilder(["--Relay:RelayId=Not A Host"]);

        // Assert
        act.Should().Throw<InvalidOperationException>();
    }
}
