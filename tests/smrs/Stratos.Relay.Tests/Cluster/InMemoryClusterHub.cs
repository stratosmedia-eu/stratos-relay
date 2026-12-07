// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Threading.Channels;
using Stratos.Relay.Cluster;

namespace Stratos.Relay.Tests.Cluster;

/// <summary>
/// A message bus in memory with the parts of NATS the relay uses: subjects with a last-token <c>*</c>, queue groups (one member per
/// message), per-subscription in-order delivery, and the "no responders" answer (an empty message on the reply subject). Each
/// <see cref="Connect"/> is one node's connection; <see cref="InMemoryClusterBus.Cut"/> takes one node off the bus like a killed process.
/// </summary>
internal sealed class InMemoryClusterHub
{
    private readonly Lock _gate = new();
    private readonly List<Subscription> _subscriptions = [];
    private int _round;

    /// <summary>Opens a connection to the bus.</summary>
    /// <returns>The node's bus.</returns>
    public InMemoryClusterBus Connect() => new(this);

    /// <summary>Gets how many messages were published on subjects that start with a prefix (what the cluster put on the bus).</summary>
    /// <param name="prefix">The subject prefix.</param>
    /// <returns>The count.</returns>
    public int PublishedWith(string prefix)
    {
        lock (_gate)
        {
            return _published.Count(subject => subject.StartsWith(prefix, StringComparison.Ordinal));
        }
    }

    private readonly List<string> _published = [];

    internal Subscription Add(InMemoryClusterBus owner, string subject, string? queueGroup, Func<ClusterMessage, ValueTask> handler)
    {
        var subscription = new Subscription(this, owner, subject, queueGroup, handler);
        lock (_gate)
        {
            _subscriptions.Add(subscription);
        }

        return subscription;
    }

    internal void Remove(Subscription subscription)
    {
        lock (_gate)
        {
            _subscriptions.Remove(subscription);
        }
    }

    internal void Publish(string subject, byte[] data, string? replyTo)
    {
        List<Subscription> targets = [];
        lock (_gate)
        {
            _published.Add(subject);
            var groups = new Dictionary<string, List<Subscription>>(StringComparer.Ordinal);
            foreach (var subscription in _subscriptions.Where(s => !s.Owner.IsCut && Matches(s.Subject, subject)))
            {
                if (subscription.QueueGroup is null)
                {
                    targets.Add(subscription);
                }
                else
                {
                    if (!groups.TryGetValue(subscription.QueueGroup, out var members))
                    {
                        groups[subscription.QueueGroup] = members = [];
                    }

                    members.Add(subscription);
                }
            }

            foreach (var members in groups.Values)
            {
                targets.Add(members[_round++ % members.Count]);
            }
        }

        if (targets.Count == 0 && replyTo is not null)
        {
            // NATS's "no responders": an empty message on the reply subject, at once.
            Publish(replyTo, [], replyTo: null);
            return;
        }

        foreach (var target in targets)
        {
            target.Post(new ClusterMessage(subject, data, replyTo));
        }
    }

    private static bool Matches(string pattern, string subject)
    {
        if (pattern.EndsWith(".*", StringComparison.Ordinal))
        {
            var prefix = pattern[..^1];
            return subject.StartsWith(prefix, StringComparison.Ordinal) && subject.IndexOf('.', prefix.Length) < 0;
        }

        return pattern == subject;
    }

    internal sealed class Subscription : IAsyncDisposable
    {
        private readonly InMemoryClusterHub _hub;
        private readonly Channel<ClusterMessage> _queue = Channel.CreateUnbounded<ClusterMessage>();
        private readonly Task _loop;

        public Subscription(InMemoryClusterHub hub, InMemoryClusterBus owner, string subject, string? queueGroup, Func<ClusterMessage, ValueTask> handler)
        {
            _hub = hub;
            Owner = owner;
            Subject = subject;
            QueueGroup = queueGroup;
            _loop = Task.Run(async () =>
            {
                await foreach (var message in _queue.Reader.ReadAllAsync())
                {
                    await handler(message);
                }
            });
        }

        public InMemoryClusterBus Owner { get; }

        public string Subject { get; }

        public string? QueueGroup { get; }

        public void Post(ClusterMessage message) => _queue.Writer.TryWrite(message);

        public async ValueTask DisposeAsync()
        {
            _hub.Remove(this);
            _queue.Writer.TryComplete();
            await _loop;
        }
    }
}

/// <summary>One node's connection to an <see cref="InMemoryClusterHub"/>.</summary>
internal sealed class InMemoryClusterBus : IClusterBus
{
    private readonly InMemoryClusterHub _hub;
    private readonly List<InMemoryClusterHub.Subscription> _mine = [];
    private volatile bool _cut;

    internal bool IsCut => _cut;

    internal InMemoryClusterBus(InMemoryClusterHub hub) => _hub = hub;

    /// <summary>Gets how many subscriptions this connection holds.</summary>
    public int SubscriptionCount
    {
        get
        {
            lock (_mine)
            {
                return _mine.Count;
            }
        }
    }

    /// <summary>A network cut: publishing and subscribing fail, nothing reaches this node's subscriptions, which stay (as after a NATS reconnect).</summary>
    public void Cut() => _cut = true;

    /// <summary>Ends the cut.</summary>
    public void Restore() => _cut = false;

    /// <inheritdoc/>
    public ValueTask PublishAsync(string subject, byte[] data, string? replyTo, CancellationToken cancellationToken)
    {
        if (_cut)
        {
            throw new ClusterBusException("The bus is cut.");
        }

        _hub.Publish(subject, data, replyTo);
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc/>
    public ValueTask<IAsyncDisposable> SubscribeAsync(string subject, string? queueGroup, Func<ClusterMessage, ValueTask> handler, CancellationToken cancellationToken)
    {
        if (_cut)
        {
            throw new ClusterBusException("The bus is cut.");
        }

        var subscription = _hub.Add(this, subject, queueGroup, handler);
        lock (_mine)
        {
            _mine.Add(subscription);
        }

        return ValueTask.FromResult<IAsyncDisposable>(subscription);
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        Cut();
        InMemoryClusterHub.Subscription[] subscriptions;
        lock (_mine)
        {
            subscriptions = [.. _mine];
            _mine.Clear();
        }

        foreach (var subscription in subscriptions)
        {
            await subscription.DisposeAsync();
        }
    }
}
