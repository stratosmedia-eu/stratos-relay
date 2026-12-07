// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Threading.Channels;

namespace Stratos.Relay.Cluster;

/// <summary>
/// The messages of one session on this node, handled one at a time in the order they arrived, apart from every other session:
/// a slow peer holds up its own session only, never the node's bus subscription. A stream that falls too far behind is dropped.
/// </summary>
internal sealed class ClusterStream
{
    /// <summary>How many messages may wait for the handler before the stream is dropped.</summary>
    public const int Capacity = 64;

    private readonly Channel<ClusterMessage> _queue = Channel.CreateBounded<ClusterMessage>(new BoundedChannelOptions(Capacity)
    {
        SingleReader = true,
        FullMode = BoundedChannelFullMode.Wait,
    });

    /// <summary>Starts the stream's handler loop.</summary>
    /// <param name="handler">What to do with a message. It must not throw.</param>
    public ClusterStream(Func<ClusterMessage, ValueTask> handler) => Completion = RunAsync(handler);

    /// <summary>Gets a task that completes after <see cref="Complete"/> and the last message was handled.</summary>
    public Task Completion { get; }

    /// <summary>Queues a message.</summary>
    /// <param name="message">The message.</param>
    /// <returns><c>false</c> when the stream is full or complete: the caller drops the stream.</returns>
    public bool TryPost(ClusterMessage message) => _queue.Writer.TryWrite(message);

    /// <summary>Ends the stream; messages already queued are still handled.</summary>
    public void Complete() => _queue.Writer.TryComplete();

    private async Task RunAsync(Func<ClusterMessage, ValueTask> handler)
    {
        await Task.Yield();
        await foreach (var message in _queue.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            await handler(message).ConfigureAwait(false);
        }
    }
}
