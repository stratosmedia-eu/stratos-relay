// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Microsoft.AspNetCore.Builder;

namespace Stratos.Relay.Tests.Database;

/// <summary>Builds the relay host the way the program does, over one test database.</summary>
internal static class RelayHosts
{
    /// <summary>Builds the host without starting it. The caller disposes it.</summary>
    /// <param name="provider">The value of <c>Database:Provider</c>.</param>
    /// <param name="connectionString">The connection string of the test database, or <c>null</c> for the SQLite default below <paramref name="dataDir"/>.</param>
    /// <param name="dataDir">The data directory of this host.</param>
    /// <param name="relayId">The relay ID, which turns the signaling endpoint on; <c>null</c> leaves it off.</param>
    /// <param name="configure">Changes to the services before the host is built, or <c>null</c>.</param>
    /// <param name="settings">More command-line settings such as <c>--Relay:MaxConnections=2</c>, or <c>null</c>.</param>
    /// <returns>The built host.</returns>
    public static WebApplication Build(string provider, string? connectionString, string dataDir, string? relayId = null, Action<WebApplicationBuilder>? configure = null, IReadOnlyList<string>? settings = null)
    {
        List<string> args = ["--urls=http://127.0.0.1:0", $"--Relay:DataDir={dataDir}", $"--Database:Provider={provider}"];
        if (connectionString is not null)
        {
            args.Add($"--Database:ConnectionString={connectionString}");
        }

        if (relayId is not null)
        {
            // Any free UDP port for the STUN responder, so test hosts never fight over 3478; a setting below may override it.
            args.Add($"--Relay:RelayId={relayId}");
            args.Add("--Relay:StunPort=0");
        }

        if (settings is not null)
        {
            args.AddRange(settings);
        }

        var builder = RelayHost.CreateBuilder([.. args]);
        configure?.Invoke(builder);
        return RelayHost.Build(builder);
    }
}
