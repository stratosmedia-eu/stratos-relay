// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Net.Sockets;
using System.Threading.Channels;
using NATS.Client.Core;

namespace Stratos.Relay.Cluster;

/// <summary>
/// The cluster bus on a NATS server (<c>NATS.Client.Core</c>, Apache-2.0). It connects lazily and reconnects by itself; every
/// failure to reach the server becomes a <see cref="ClusterBusException"/>, so the relay's own signaling never waits for it.
/// </summary>
internal sealed class NatsClusterBus : IClusterBus
{
    private readonly NatsConnection _connection;

    /// <summary>Creates the bus; nothing connects until the first use.</summary>
    /// <param name="url">The NATS URL, <c>tls://host:4222</c> or <c>nats://host:4222</c>.</param>
    /// <param name="credsFile">The path of a NATS credentials file, or empty for none.</param>
    /// <param name="name">The client name the server shows for this connection.</param>
    public NatsClusterBus(string url, string credsFile, string name)
    {
        var options = NatsOpts.Default with
        {
            Url = url,
            Name = name,
            AuthOpts = string.IsNullOrEmpty(credsFile) ? NatsAuthOpts.Default : NatsAuthOpts.Default with { CredsFile = credsFile },
        };
        _connection = new NatsConnection(options);
    }

    /// <inheritdoc/>
    public async ValueTask PublishAsync(string subject, byte[] data, string? replyTo, CancellationToken cancellationToken)
    {
        try
        {
            await _connection.PublishAsync(subject, data, headers: null, replyTo, NatsRawSerializer<byte[]>.Default, opts: null, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (IsBusFailure(exception, cancellationToken))
        {
            throw new ClusterBusException("The cluster bus did not take a message.", exception);
        }
    }

    /// <inheritdoc/>
    public async ValueTask<IAsyncDisposable> SubscribeAsync(string subject, string? queueGroup, Func<ClusterMessage, ValueTask> handler, CancellationToken cancellationToken)
    {
        try
        {
            await _connection.ConnectAsync().ConfigureAwait(false);
            var subscription = await _connection.SubscribeCoreAsync(subject, queueGroup, NatsRawSerializer<byte[]>.Default, opts: null, cancellationToken).ConfigureAwait(false);

            // A PING after the SUB: the server's PONG means it knows the subscription, so a request published next finds it.
            await _connection.PingAsync(cancellationToken).ConfigureAwait(false);
            return new Subscription(subscription, handler);
        }
        catch (Exception exception) when (IsBusFailure(exception, cancellationToken))
        {
            throw new ClusterBusException("The cluster bus did not take a subscription.", exception);
        }
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => _connection.DisposeAsync();

    private static bool IsBusFailure(Exception exception, CancellationToken cancellationToken) =>
        exception is NatsException or SocketException or IOException or TimeoutException or InvalidOperationException
        || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested);

    private sealed class Subscription : IAsyncDisposable
    {
        private readonly INatsSub<byte[]> _subscription;
        private readonly Task _loop;

        public Subscription(INatsSub<byte[]> subscription, Func<ClusterMessage, ValueTask> handler)
        {
            _subscription = subscription;
            _loop = RunAsync(handler);
        }

        public async ValueTask DisposeAsync()
        {
            await _subscription.DisposeAsync().ConfigureAwait(false);
            await _loop.ConfigureAwait(false);
        }

        private async Task RunAsync(Func<ClusterMessage, ValueTask> handler)
        {
            await Task.Yield();
            try
            {
                await foreach (var message in _subscription.Msgs.ReadAllAsync().ConfigureAwait(false))
                {
                    await handler(new ClusterMessage(message.Subject, message.Data ?? [], message.ReplyTo)).ConfigureAwait(false);
                }
            }
            catch (ChannelClosedException)
            {
                // The subscription ended.
            }
        }
    }
}
