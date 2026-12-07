// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.Protocol;

namespace Stratos.Relay.Tests.Cluster;

/// <summary>A server's session handler that records what it hears and answers offers unless a hook takes over.</summary>
internal sealed class RecordingSessions : IRelayServerSessions
{
    /// <summary>Gets or sets the connection to answer through; set by the test base.</summary>
    public RelayServerConnection? Connection { get; set; }

    /// <summary>Gets or sets what runs instead of the answer when an offer arrives (to kill a node at that moment), or <c>null</c>.</summary>
    public Func<Task>? OnOffer { get; init; }

    /// <summary>Gets the first session open.</summary>
    public TaskCompletionSource<SessionOpen> Opened { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Gets the first offer.</summary>
    public TaskCompletionSource<SignalOffer> Offered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Gets the first start signal.</summary>
    public TaskCompletionSource<PunchStart> Punched { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Gets the first session close.</summary>
    public TaskCompletionSource<SessionClose> Closed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <inheritdoc/>
    public ValueTask OnSessionOpenAsync(SessionOpen open, CancellationToken cancellationToken)
    {
        Opened.TrySetResult(open);
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc/>
    public async ValueTask OnOfferAsync(SignalOffer offer, CancellationToken cancellationToken)
    {
        Offered.TrySetResult(offer);
        if (OnOffer is not null)
        {
            await OnOffer();
            return;
        }

        await Connection!.SendAsync(new SignalAnswer(offer.Session, [new(RelayCandidateKinds.Host, "127.0.0.1", 40001)]), cancellationToken);
    }

    /// <inheritdoc/>
    public ValueTask OnCandidatesAsync(SignalCandidates candidates, CancellationToken cancellationToken) => ValueTask.CompletedTask;

    /// <inheritdoc/>
    public ValueTask OnPunchStartAsync(PunchStart start, CancellationToken cancellationToken)
    {
        Punched.TrySetResult(start);
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc/>
    public ValueTask OnSessionClosedAsync(SessionClose close, CancellationToken cancellationToken)
    {
        Closed.TrySetResult(close);
        return ValueTask.CompletedTask;
    }
}
