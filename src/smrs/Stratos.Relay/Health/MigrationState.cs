// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Health;

/// <summary>Records that the schema is current, for <c>/health/ready</c>.</summary>
internal sealed class MigrationState
{
    private volatile bool _completed;

    /// <summary>Gets a value indicating whether the migrations have run.</summary>
    public bool IsCompleted => _completed;

    /// <summary>Records that the migrations have run.</summary>
    public void MarkCompleted() => _completed = true;
}
