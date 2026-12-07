// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.Authority;
using Stratos.Relay.Configuration;
using Stratos.Relay.Signaling;

namespace Stratos.Relay.Cluster;

/// <summary>Registers the relay's cluster part (SMRS-05).</summary>
internal static class ClusterExtensions
{
    /// <summary>
    /// Registers the cluster bus and <see cref="ClusterNode"/> when <see cref="RelayOptions.ClusterNatsUrl"/> is set; a relay without it
    /// is a node on its own and nothing changes.
    /// </summary>
    /// <param name="services">The service collection to add to.</param>
    /// <param name="options">The relay options.</param>
    /// <returns><paramref name="services"/>, for chaining.</returns>
    /// <exception cref="InvalidOperationException">Thrown when the cluster settings are not valid.</exception>
    public static IServiceCollection AddRelayCluster(this IServiceCollection services, RelayOptions options)
    {
        if (string.IsNullOrWhiteSpace(options.ClusterNatsUrl))
        {
            if (!string.IsNullOrWhiteSpace(options.ClusterNatsCredsFile))
            {
                throw new InvalidOperationException("Relay:ClusterNatsCredsFile needs Relay:ClusterNatsUrl.");
            }

            return services;
        }

        if (string.IsNullOrEmpty(options.RelayId))
        {
            throw new InvalidOperationException("Relay:ClusterNatsUrl needs Relay:RelayId: a cluster node is a relay with signaling.");
        }

        if (!Uri.TryCreate(options.ClusterNatsUrl, UriKind.Absolute, out var url) || (url.Scheme != "nats" && url.Scheme != "tls"))
        {
            throw new InvalidOperationException("Relay:ClusterNatsUrl must be an absolute nats:// or tls:// address.");
        }

        if (options.ClusterOpenTimeoutMs is < 100 or > 30_000)
        {
            throw new InvalidOperationException("Relay:ClusterOpenTimeoutMs must be from 100 to 30000.");
        }

        if (!string.IsNullOrWhiteSpace(options.ClusterNatsCredsFile) && !File.Exists(options.ClusterNatsCredsFile))
        {
            throw new InvalidOperationException("Relay:ClusterNatsCredsFile cannot be read.");
        }

        services.AddSingleton<IClusterBus>(_ => new NatsClusterBus(options.ClusterNatsUrl, options.ClusterNatsCredsFile, "stratos-relay"));
        services.AddSingleton(provider => new ClusterNode(
            provider.GetRequiredService<IClusterBus>(),
            provider.GetRequiredService<SignalingRegistry>(),
            provider.GetRequiredService<RelayLimits>(),
            provider.GetService<AuthorityListRefresher>(),
            provider.GetRequiredService<TimeProvider>(),
            TimeSpan.FromMilliseconds(options.ClusterOpenTimeoutMs),
            provider.GetRequiredService<ILogger<ClusterNode>>(),
            plainBus: url.Scheme != "tls" || string.IsNullOrWhiteSpace(options.ClusterNatsCredsFile)));
        services.AddHostedService(provider => provider.GetRequiredService<ClusterNode>());
        return services;
    }
}
