// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.Tests.Database;

namespace Stratos.Relay.Tests.Authority;

/// <summary>Runs the authority's data contract on PostgreSQL.</summary>
/// <param name="fixture">The assembly fixture.</param>
public sealed class PostgresAuthorityStoreTests(PostgresRelayFixture fixture) : AuthorityStoreContract(fixture);
