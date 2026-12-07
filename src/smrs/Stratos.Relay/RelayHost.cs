// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Microsoft.Extensions.Options;
using Stratos.Core.Database.Migrations;
using Stratos.Relay.Authority;
using Stratos.Relay.Cluster;
using Stratos.Relay.Configuration;
using Stratos.Relay.Database;
using Stratos.Relay.Health;
using Stratos.Relay.Protocol;
using Stratos.Relay.Signaling;
using Stratos.Relay.Tunnel;

namespace Stratos.Relay;

/// <summary>Everything the relay host is made of, so tests build the same host the program runs.</summary>
internal static class RelayHost
{
    /// <summary>Creates the builder with the relay's services registered.</summary>
    /// <param name="args">The command-line arguments.</param>
    /// <returns>The builder; tests add or replace services on it before <see cref="Build"/>.</returns>
    public static WebApplicationBuilder CreateBuilder(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);

        // A missing registration stops the start-up, not the first request that needs it.
        builder.Host.UseDefaultServiceProvider(options => options.ValidateScopes = true);

        // The request lines quote the whole URL, so they stay at Warning whatever is configured (D-25).
        builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);

        // Read by key, not bound: binding is reflection, which trimming and AOT cannot follow (D-43).
        var options = new RelayOptions
        {
            DataDir = builder.Configuration[$"{RelayOptions.SectionName}:{nameof(RelayOptions.DataDir)}"] ?? string.Empty,
            RelayId = builder.Configuration[$"{RelayOptions.SectionName}:{nameof(RelayOptions.RelayId)}"] ?? string.Empty,
            MaxConnections = ReadInt(builder.Configuration, nameof(RelayOptions.MaxConnections), RelayOptions.DefaultMaxConnections),
            UpgradesPerMinutePerAddress = ReadInt(builder.Configuration, nameof(RelayOptions.UpgradesPerMinutePerAddress), RelayOptions.DefaultUpgradesPerMinutePerAddress),
            NewPinsPerAddressPerHour = ReadInt(builder.Configuration, nameof(RelayOptions.NewPinsPerAddressPerHour), RelayOptions.DefaultNewPinsPerAddressPerHour),
            MaxSessionsPerServer = ReadInt(builder.Configuration, nameof(RelayOptions.MaxSessionsPerServer), RelayOptions.DefaultMaxSessionsPerServer),
            MessagesPerMinutePerConnection = ReadInt(builder.Configuration, nameof(RelayOptions.MessagesPerMinutePerConnection), RelayOptions.DefaultMessagesPerMinutePerConnection),
            KeepAliveIntervalSeconds = ReadInt(builder.Configuration, nameof(RelayOptions.KeepAliveIntervalSeconds), RelayProtocol.KeepAliveIntervalSeconds),
            KeepAliveTimeoutSeconds = ReadInt(builder.Configuration, nameof(RelayOptions.KeepAliveTimeoutSeconds), RelayProtocol.KeepAliveTimeoutSeconds),
            StunPort = ReadPort(builder.Configuration, nameof(RelayOptions.StunPort), Protocol.Stun.Stun.DefaultPort),
            StunRequestsPerSecondPerAddress = ReadInt(builder.Configuration, nameof(RelayOptions.StunRequestsPerSecondPerAddress), RelayOptions.DefaultStunRequestsPerSecondPerAddress),
            RegistrationsPerMinutePerServer = ReadInt(builder.Configuration, nameof(RelayOptions.RegistrationsPerMinutePerServer), RelayOptions.DefaultRegistrationsPerMinutePerServer),
            SessionsPerMinutePerServer = ReadInt(builder.Configuration, nameof(RelayOptions.SessionsPerMinutePerServer), RelayOptions.DefaultSessionsPerMinutePerServer),
            MaxClientKeysTotal = ReadInt(builder.Configuration, nameof(RelayOptions.MaxClientKeysTotal), RelayOptions.DefaultMaxClientKeysTotal),
            ClientKeysPerServerFloor = ReadInt(builder.Configuration, nameof(RelayOptions.ClientKeysPerServerFloor), RelayOptions.DefaultClientKeysPerServerFloor),
            PowBaseBits = ReadInt(builder.Configuration, nameof(RelayOptions.PowBaseBits), RelayOptions.DefaultPowBaseBits),
            PowMaxBits = ReadInt(builder.Configuration, nameof(RelayOptions.PowMaxBits), RelayOptions.DefaultPowMaxBits),
            PowLoadThreshold = ReadInt(builder.Configuration, nameof(RelayOptions.PowLoadThreshold), RelayOptions.DefaultPowLoadThreshold),
            AccessSecret = builder.Configuration[$"{RelayOptions.SectionName}:{nameof(RelayOptions.AccessSecret)}"] ?? string.Empty,
            AccessSecretFile = builder.Configuration[$"{RelayOptions.SectionName}:{nameof(RelayOptions.AccessSecretFile)}"] ?? string.Empty,
            AuthorityKeys = builder.Configuration[$"{RelayOptions.SectionName}:{nameof(RelayOptions.AuthorityKeys)}"] ?? string.Empty,
            AuthorityUrl = builder.Configuration[$"{RelayOptions.SectionName}:{nameof(RelayOptions.AuthorityUrl)}"] ?? string.Empty,
            AuthorityRefreshMinutes = ReadInt(builder.Configuration, nameof(RelayOptions.AuthorityRefreshMinutes), RelayOptions.DefaultAuthorityRefreshMinutes),
            RequireCurrentRevocations = ReadBool(builder.Configuration, nameof(RelayOptions.RequireCurrentRevocations)),
            ClusterNatsUrl = builder.Configuration[$"{RelayOptions.SectionName}:{nameof(RelayOptions.ClusterNatsUrl)}"] ?? string.Empty,
            ClusterNatsCredsFile = builder.Configuration[$"{RelayOptions.SectionName}:{nameof(RelayOptions.ClusterNatsCredsFile)}"] ?? string.Empty,
            ClusterOpenTimeoutMs = ReadInt(builder.Configuration, nameof(RelayOptions.ClusterOpenTimeoutMs), RelayOptions.DefaultClusterOpenTimeoutMs),
        };

        // No "Server: Kestrel" header (SEC-08.1). The upgraded-connection cap is the backstop of the endpoint's own count, which
        // answers 503 first; the margin keeps the two from racing on a connection that is closing.
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxConcurrentUpgradedConnections = options.MaxConnections + UpgradedConnectionMargin;
        });
        builder.Services.AddSingleton(Options.Create(options));
        builder.Services
            .AddRelayDatabase(builder.Configuration, options)
            .AddRelayHealth()
            .AddRelayAuthorityTrust(options)
            .AddRelaySignaling(options)
            .AddRelayCluster(options)
            .AddRelayTunnels(builder.Configuration, options);
        return builder;
    }

    private const int UpgradedConnectionMargin = 64;

    private static int ReadInt(ConfigurationManager configuration, string name, int fallback)
    {
        var text = configuration[$"{RelayOptions.SectionName}:{name}"];
        if (string.IsNullOrEmpty(text))
        {
            return fallback;
        }

        return int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var value)
            ? value
            : throw new InvalidOperationException($"Relay:{name} must be a whole number.");
    }

    private static bool ReadBool(ConfigurationManager configuration, string name)
    {
        var text = configuration[$"{RelayOptions.SectionName}:{name}"];
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        return bool.TryParse(text, out var value) ? value : throw new InvalidOperationException($"Relay:{name} must be true or false.");
    }

    private static int ReadPort(ConfigurationManager configuration, string name, int fallback)
    {
        var text = configuration[$"{RelayOptions.SectionName}:{name}"];
        if (string.IsNullOrEmpty(text))
        {
            return fallback;
        }

        return int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var value) && value <= System.Net.IPEndPoint.MaxPort
            ? value
            : throw new InvalidOperationException($"Relay:{name} must be a port number from 0 to 65535.");
    }

    /// <summary>Builds the host, creates the data directory, and maps the endpoints.</summary>
    /// <param name="builder">A builder from <see cref="CreateBuilder"/>.</param>
    /// <returns>The host, ready to run.</returns>
    public static WebApplication Build(WebApplicationBuilder builder)
    {
        var app = builder.Build();
        Directory.CreateDirectory(app.Services.GetRequiredService<IOptions<RelayOptions>>().Value.GetDataDir());

        app.MapRelayHealth();
        app.MapRelaySignaling();
        app.MapRelayTunnels();

        // A path no route answers gets one plain 404 and names nothing (SEC-08.1).
        app.MapFallback(context =>
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            context.Response.ContentType = "text/plain";
            return context.Response.WriteAsync("Not Found", context.RequestAborted);
        });
        return app;
    }

    /// <summary>
    /// Applies the pending database migrations and records that for <c>/health/ready</c>. Call it after
    /// <see cref="Build"/> and before the host starts listening.
    /// </summary>
    /// <param name="app">The built host.</param>
    /// <param name="cancellationToken">Token to cancel the migrations.</param>
    /// <returns>A task that completes when the schema is current.</returns>
    /// <exception cref="MigrationFailedException">Thrown when a script fails; the relay must not run on a half-migrated schema.</exception>
    public static async Task MigrateAsync(WebApplication app, CancellationToken cancellationToken = default)
    {
        await app.Services.MigrateStratosDatabaseAsync(cancellationToken).ConfigureAwait(false);
        app.Services.GetRequiredService<MigrationState>().MarkCompleted();
    }

    /// <summary>Runs the relay until it is stopped.</summary>
    /// <param name="args">The command-line arguments.</param>
    /// <param name="error">Where a start-up failure is written.</param>
    /// <returns>0 after a clean stop, 1 when the relay could not start.</returns>
    public static async Task<int> RunAsync(string[] args, TextWriter error)
    {
        try
        {
            var app = Build(CreateBuilder(args));
            await MigrateAsync(app).ConfigureAwait(false);
            await app.RunAsync().ConfigureAwait(false);
            return 0;
        }
        catch (System.Net.Sockets.SocketException exception)
        {
            // The STUN port is taken or not allowed; the message names the socket error, never an address of a peer.
            await error.WriteLineAsync($"The relay cannot open its STUN port: {exception.Message}").ConfigureAwait(false);
            return 1;
        }
        catch (Exception exception) when (exception is MigrationFailedException or OptionsValidationException or InvalidOperationException)
        {
            // The message names the cause (a script, an option) and never a connection string.
            await error.WriteLineAsync($"The relay cannot start: {exception.Message}").ConfigureAwait(false);
            return 1;
        }
    }
}
