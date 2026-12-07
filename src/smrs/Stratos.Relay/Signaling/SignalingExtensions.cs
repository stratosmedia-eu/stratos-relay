// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Microsoft.Extensions.Options;
using Stratos.Relay.Configuration;
using Stratos.Relay.Protocol;
using Stratos.Relay.StunServer;

namespace Stratos.Relay.Signaling;

/// <summary>Registers and maps the signaling endpoint.</summary>
internal static class SignalingExtensions
{
    /// <summary>
    /// Registers the endpoint's services when <see cref="RelayOptions.RelayId"/> is set. A set but invalid relay ID stops
    /// the start-up: servers would sign for a name no one can check.
    /// </summary>
    /// <param name="services">The service collection to add to.</param>
    /// <param name="options">The relay options.</param>
    /// <returns><paramref name="services"/>, for chaining.</returns>
    /// <exception cref="InvalidOperationException">Thrown when the relay ID is set but not valid.</exception>
    public static IServiceCollection AddRelaySignaling(this IServiceCollection services, RelayOptions options)
    {
        services.AddSingleton(TimeProvider.System);
        if (string.IsNullOrEmpty(options.RelayId))
        {
            return services;
        }

        if (!RelayIds.IsValid(options.RelayId))
        {
            throw new InvalidOperationException("Relay:RelayId must be the relay's host name in lowercase (letters, digits, hyphens and dots).");
        }

        // Read once at start-up: a missing file or a short secret stops the relay instead of running it public by mistake.
        var accessSecret = ReadAccessSecret(options);
        services.AddSingleton(provider => new RelayRegistrationVerifier(options.RelayId, provider.GetRequiredService<TimeProvider>(), accessSecret: accessSecret));
        services.AddSingleton(_ => new RelayLimits(options));
        services.AddSingleton(provider => new ProofOfWorkDifficulty(options.PowBaseBits, options.PowMaxBits, options.PowLoadThreshold, provider.GetRequiredService<TimeProvider>()));
        services.AddSingleton(_ => new ClientKeyBudget(options.MaxClientKeysTotal, options.ClientKeysPerServerFloor));
        services.AddSingleton(provider => new SignalingRegistry(provider.GetRequiredService<TimeProvider>(), options.MaxSessionsPerServer));
        services.AddSingleton<ServerKeyPinStore>();
        services.AddSingleton<RelaySignalingEndpoint>();

        // Connection help is signaling plus STUN (D-23): the responder runs with the endpoint.
        services.AddSingleton(provider => new StunResponder(options, provider.GetRequiredService<TimeProvider>(), provider.GetRequiredService<ILogger<StunResponder>>()));
        services.AddHostedService(provider => provider.GetRequiredService<StunResponder>());
        return services;
    }

    /// <summary>
    /// Reads the private relay's shared secret from <see cref="RelayOptions.AccessSecret"/> or, when that is empty, from
    /// <see cref="RelayOptions.AccessSecretFile"/>. No error message contains the secret.
    /// </summary>
    /// <param name="options">The relay options.</param>
    /// <returns>The secret, or <c>null</c> for a public relay.</returns>
    /// <exception cref="InvalidOperationException">Thrown when the file cannot be read or the secret is too short.</exception>
    internal static RelayAccessSecret? ReadAccessSecret(RelayOptions options)
    {
        // Trimmed like the file's text (audit A10 L1): an environment value filled from a file keeps its trailing newline, and the
        // two forms of one secret must agree. A value of only white space is a mistake, not "no secret": it stops the start.
        var text = options.AccessSecret?.Trim();
        if (!string.IsNullOrEmpty(options.AccessSecret) && string.IsNullOrEmpty(text))
        {
            throw new InvalidOperationException($"Relay:AccessSecret must have at least {RelayProtocol.MinAccessSecretBytes} bytes.");
        }

        if (string.IsNullOrEmpty(text) && !string.IsNullOrEmpty(options.AccessSecretFile))
        {
            try
            {
                text = File.ReadAllText(options.AccessSecretFile).Trim();
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                throw new InvalidOperationException("Relay:AccessSecretFile cannot be read.", exception);
            }

            if (text.Length == 0)
            {
                throw new InvalidOperationException("Relay:AccessSecretFile is empty.");
            }
        }

        if (string.IsNullOrEmpty(text))
        {
            return null;
        }

        try
        {
            return new RelayAccessSecret(text);
        }
        catch (ArgumentException)
        {
            throw new InvalidOperationException($"Relay:AccessSecret must have at least {RelayProtocol.MinAccessSecretBytes} bytes.");
        }
    }

    /// <summary>Maps the endpoint when its services are registered; otherwise its path stays a plain 404.</summary>
    /// <param name="app">The host.</param>
    /// <returns><paramref name="app"/>, for chaining.</returns>
    public static WebApplication MapRelaySignaling(this WebApplication app)
    {
        if (app.Services.GetService<RelaySignalingEndpoint>() is not { } endpoint)
        {
            return app;
        }

        var options = app.Services.GetRequiredService<IOptions<RelayOptions>>().Value;
        app.UseWebSockets(new WebSocketOptions
        {
            KeepAliveInterval = TimeSpan.FromSeconds(options.KeepAliveIntervalSeconds),
            KeepAliveTimeout = TimeSpan.FromSeconds(options.KeepAliveTimeoutSeconds),
        });
        app.Map(RelaySignalingEndpoint.Path, endpoint.HandleAsync);
        app.Lifetime.ApplicationStopping.Register(endpoint.CloseAll);
        return app;
    }
}
