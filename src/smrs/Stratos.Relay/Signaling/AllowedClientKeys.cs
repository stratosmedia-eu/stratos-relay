// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Diagnostics.CodeAnalysis;
using Stratos.Relay.Protocol;

namespace Stratos.Relay.Signaling;

/// <summary>
/// The client public keys a registered server allows to ask for it (SMRS-01.2). Public keys only; the list lives in
/// memory with the server's connection and starts empty on each one.
/// </summary>
/// <param name="budget">The relay-wide key budget the keys are counted against, or <c>null</c> for none (unit tests).</param>
internal sealed class AllowedClientKeys(ClientKeyBudget? budget = null)
{
    /// <summary>The most keys one server may allow on one relay.</summary>
    public const int MaxKeys = RelayProtocol.MaxClientKeys;

    private readonly HashSet<string> _keys = new(StringComparer.Ordinal);

    /// <summary>Gets the number of allowed keys.</summary>
    public int Count => _keys.Count;

    /// <summary>Checks whether a client key is allowed.</summary>
    /// <param name="publicKey">The client's Ed25519 public key, 32 bytes.</param>
    /// <returns><c>true</c> when the server allows it.</returns>
    public bool Contains(ReadOnlySpan<byte> publicKey) =>
        publicKey.Length == RelayRegistrationTranscript.PublicKeyBytes && _keys.Contains(RelayEncoding.Encode(publicKey));

    /// <summary>Applies a change: removals first, then additions. Nothing changes when the message is refused.</summary>
    /// <param name="change">The server's message.</param>
    /// <param name="error">The reason when refused; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> when the change was applied.</returns>
    public bool TryApply(ServerClients change, [NotNullWhen(false)] out RelayError? error)
    {
        ArgumentNullException.ThrowIfNull(change);
        var add = change.Add ?? [];
        var remove = change.Remove ?? [];
        if (add.Count + remove.Count > RelayProtocol.MaxClientKeysPerMessage)
        {
            error = new(RelayErrorCodes.LimitExceeded, "The message changes more client keys than the protocol allows.");
            return false;
        }

        if (add.Concat(remove).Any(key => !RelayEncoding.TryDecodeExact(key, RelayRegistrationTranscript.PublicKeyBytes, out _)))
        {
            error = new(RelayErrorCodes.Malformed, "A client key is not valid.");
            return false;
        }

        var after = new HashSet<string>(_keys, StringComparer.Ordinal);
        after.ExceptWith(remove);
        after.UnionWith(add);
        if (after.Count > MaxKeys)
        {
            error = new(RelayErrorCodes.LimitExceeded, "The server allows more client keys than this relay keeps.");
            return false;
        }

        var growth = budget is null ? 0 : budget.Charged(after.Count) - budget.Charged(_keys.Count);
        if (growth > 0 && !budget!.TryReserve(growth))
        {
            error = new(RelayErrorCodes.LimitExceeded, "The relay keeps no more client keys now.");
            return false;
        }

        if (growth < 0)
        {
            budget!.Release(-growth);
        }

        _keys.Clear();
        _keys.UnionWith(after);
        error = null;
        return true;
    }

    /// <summary>Forgets every key and gives them back to the budget: the server left the relay.</summary>
    public void Clear()
    {
        budget?.Release(budget.Charged(_keys.Count));
        _keys.Clear();
    }
}
