// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Cluster;

/// <summary>
/// The message bus the relay nodes of one cluster share (SMRS-05): publish and subscribe on subjects, with queue groups
/// (one member of a group gets each message). The production bus is NATS (<see cref="NatsClusterBus"/>); tests use an in-memory
/// one. The bus is a trusted, operator-run network: it carries session messages, signed lists and the device keys of clients, and
/// nothing a node could not already see, but anyone who can publish on it can speak for a node (see <c>PROTOCOL.md</c>, section 14).
/// </summary>
internal interface IClusterBus : IAsyncDisposable
{
    /// <summary>Publishes one message.</summary>
    /// <param name="subject">The subject.</param>
    /// <param name="data">The payload.</param>
    /// <param name="replyTo">The subject an answer should go to, or <c>null</c>.</param>
    /// <param name="cancellationToken">Token to cancel the publish.</param>
    /// <returns>A task that completes when the bus took the message.</returns>
    /// <exception cref="ClusterBusException">Thrown when the bus cannot be reached.</exception>
    ValueTask PublishAsync(string subject, byte[] data, string? replyTo, CancellationToken cancellationToken);

    /// <summary>Subscribes to a subject; the handler runs for each message, one at a time and in order.</summary>
    /// <param name="subject">The subject; a last token <c>*</c> matches any one token.</param>
    /// <param name="queueGroup">The queue group, or <c>null</c> for every subscriber to get every message.</param>
    /// <param name="handler">What to do with a message. It must not throw.</param>
    /// <param name="cancellationToken">Token to cancel the subscribe.</param>
    /// <returns>The subscription; disposing it ends it.</returns>
    /// <exception cref="ClusterBusException">Thrown when the bus cannot be reached.</exception>
    ValueTask<IAsyncDisposable> SubscribeAsync(string subject, string? queueGroup, Func<ClusterMessage, ValueTask> handler, CancellationToken cancellationToken);
}
