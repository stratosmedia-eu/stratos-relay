// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

namespace Stratos.Relay.Tests.Database;

/// <summary>Runs the relay's database contract on PostgreSQL.</summary>
/// <param name="fixture">The assembly fixture.</param>
public sealed class PostgresRelayDatabaseTests(PostgresRelayFixture fixture) : RelayDatabaseContract(fixture);
