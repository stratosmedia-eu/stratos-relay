// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.Configuration;
using Stratos.Relay.Protocol.Tunnel;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Tunnel;

/// <summary>Registers and maps the media relay (<c>TUNNEL.md</c>, D-32).</summary>
internal static class TunnelExtensions
{
    /// <summary>
    /// Reads <c>Relay:MediaRelay</c> and registers the tunnel broker (the signaling endpoint asks it what to announce) and, when
    /// the signaling endpoint is on, the data-connection endpoint. An invalid value stops the start-up.
    /// </summary>
    /// <param name="services">The service collection to add to.</param>
    /// <param name="configuration">The configuration.</param>
    /// <param name="options">The relay options.</param>
    /// <returns><paramref name="services"/>, for chaining.</returns>
    /// <exception cref="InvalidOperationException">Thrown when a media relay setting is not valid.</exception>
    public static IServiceCollection AddRelayTunnels(this IServiceCollection services, IConfiguration configuration, RelayOptions options)
    {
        services.AddSingleton(MediaRelayOptions.Read(configuration));
        services.AddSingleton(provider => new TunnelBroker(provider.GetRequiredService<MediaRelayOptions>(), provider.GetRequiredService<TimeProvider>()));
        if (!string.IsNullOrEmpty(options.RelayId))
        {
            services.AddSingleton<RelayTunnelEndpoint>();
        }

        return services;
    }

    /// <summary>
    /// Maps <c>/relay/tunnel</c> only when the operator switched the media relay on and the signaling endpoint runs; otherwise
    /// the path stays a plain 404 like every unknown path.
    /// </summary>
    /// <param name="app">The host, after <see cref="SignalingExtensions.MapRelaySignaling"/>.</param>
    /// <returns><paramref name="app"/>, for chaining.</returns>
    public static WebApplication MapRelayTunnels(this WebApplication app)
    {
        var broker = app.Services.GetRequiredService<TunnelBroker>();
        if (!broker.Options.Enabled || app.Services.GetService<RelayTunnelEndpoint>() is not { } endpoint)
        {
            return app;
        }

        app.Map(TunnelProtocol.Path, endpoint.HandleAsync);
        app.Lifetime.ApplicationStopping.Register(broker.CloseAll);
        return app;
    }
}
