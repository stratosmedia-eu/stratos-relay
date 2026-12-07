// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;

namespace Stratos.Relay.Tests.Cluster;

/// <summary>
/// One NATS server in a container for the tests of a class (testing.md: Testcontainers; one container only). Without Docker the
/// tests that need it are skipped with a message; in CI (<c>CI=true</c>) a missing Docker daemon fails the run instead.
/// </summary>
public sealed class NatsFixture : IAsyncLifetime
{
    private const string Image = "nats:2-alpine";
    private const int NatsPort = 4222;
    private IContainer? _container;
    private string _unavailableReason = "The NATS test server did not start.";

    /// <summary>Gets the URL of the server, <c>nats://127.0.0.1:port</c>.</summary>
    public string Url => $"nats://127.0.0.1:{_container!.GetMappedPublicPort(NatsPort)}";

    /// <inheritdoc/>
    public async ValueTask InitializeAsync()
    {
        try
        {
            _container = new ContainerBuilder(Image)
                .WithPortBinding(NatsPort, assignRandomHostPort: true)
                .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("Server is ready"))
                .Build();
            await _container.StartAsync();
        }
        catch (DockerUnavailableException) when (!string.Equals(Environment.GetEnvironmentVariable("CI"), "true", StringComparison.OrdinalIgnoreCase))
        {
            _container = null;
            _unavailableReason = "Needs Docker (Testcontainers) for a NATS server; this machine has none. CI runs these tests.";
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (_container is not null)
        {
            await _container.DisposeAsync();
        }
    }

    /// <summary>Skips the calling test when the server is not available.</summary>
    public void SkipWhenUnavailable() => Assert.SkipWhen(_container is null, _unavailableReason);
}
