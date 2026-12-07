// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.Configuration;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Authority;

/// <summary>Registers the node's trust in a registration authority (SMRS-03.2).</summary>
internal static class AuthorityTrustExtensions
{
    /// <summary>
    /// Registers <see cref="AuthorityTrust"/> always (disabled without <c>Relay:AuthorityKeys</c>) and, with keys, the list refresher.
    /// </summary>
    /// <param name="services">The service collection to add to.</param>
    /// <param name="options">The relay options.</param>
    /// <returns><paramref name="services"/>, for chaining.</returns>
    /// <exception cref="InvalidOperationException">Thrown when the authority settings are not valid.</exception>
    public static IServiceCollection AddRelayAuthorityTrust(this IServiceCollection services, RelayOptions options)
    {
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(provider => new AuthorityTrust(options, provider.GetRequiredService<TimeProvider>(), provider.GetRequiredService<ILogger<AuthorityTrust>>()));
        if (string.IsNullOrWhiteSpace(options.AuthorityKeys))
        {
            if (!string.IsNullOrWhiteSpace(options.AuthorityUrl))
            {
                throw new InvalidOperationException("Relay:AuthorityUrl needs Relay:AuthorityKeys: the relay checks the authority's lists against them.");
            }

            return services;
        }

        if (options.AuthorityRefreshMinutes < 1)
        {
            throw new InvalidOperationException("Relay:AuthorityRefreshMinutes must be at least 1.");
        }

        Uri? baseAddress = null;
        if (!string.IsNullOrWhiteSpace(options.AuthorityUrl))
        {
            if (!Uri.TryCreate(options.AuthorityUrl.TrimEnd('/') + "/", UriKind.Absolute, out baseAddress)
                || (baseAddress.Scheme != Uri.UriSchemeHttps && baseAddress.Scheme != Uri.UriSchemeHttp))
            {
                throw new InvalidOperationException("Relay:AuthorityUrl must be an absolute https:// (or http://) address.");
            }
        }

        services.AddSingleton(provider => new AuthorityListRefresher(
            provider.GetRequiredService<AuthorityTrust>(),
            provider.GetService<SignalingRegistry>(),
            baseAddress is null ? null : new HttpClient { BaseAddress = baseAddress, Timeout = TimeSpan.FromSeconds(30) },
            options,
            provider.GetRequiredService<TimeProvider>(),
            provider.GetRequiredService<ILogger<AuthorityListRefresher>>()));
        services.AddHostedService(provider => provider.GetRequiredService<AuthorityListRefresher>());
        return services;
    }
}
