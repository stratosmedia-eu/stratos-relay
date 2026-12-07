// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Stratos.Relay.RegistrationAuthority;
using Stratos.Relay.RegistrationAuthority.Email;
using Stratos.Relay.RegistrationAuthority.Keys;

namespace Stratos.Relay.Tests.Authority;

/// <summary>Builds registration authority hosts for the tests: keys created, e-mail captured, optionally a manual clock.</summary>
internal static class AuthorityHosts
{
    /// <summary>The authority ID of the test hosts.</summary>
    public const string AuthorityId = "ca.test.example.org";

    /// <summary>Builds, migrates and starts an authority.</summary>
    /// <param name="provider">The database provider.</param>
    /// <param name="connectionString">The connection string, or <c>null</c> for the SQLite default.</param>
    /// <param name="dataDir">The data folder.</param>
    /// <param name="email">The e-mail capture.</param>
    /// <param name="time">The clock, or <c>null</c> for the system clock.</param>
    /// <param name="settings">More configuration arguments.</param>
    /// <returns>The running host.</returns>
    public static async Task<WebApplication> StartAsync(string provider, string? connectionString, string dataDir, CapturingEmailSender email, TimeProvider? time = null, params string[] settings)
    {
        if (!File.Exists(Path.Combine(dataDir, "identity", AuthorityKeyFiles.SigningKeyFile)))
        {
            AuthorityKeyFiles.Create(dataDir);
        }

        List<string> args = ["--urls=http://127.0.0.1:0", $"--Authority:DataDir={dataDir}", $"--Authority:AuthorityId={AuthorityId}", $"--Database:Provider={provider}"];
        if (connectionString is not null)
        {
            args.Add($"--Database:ConnectionString={connectionString}");
        }

        args.AddRange(settings);
        var builder = AuthorityHost.CreateBuilder([.. args]);
        builder.Services.Replace(ServiceDescriptor.Singleton<IEmailSender>(email));
        if (time is not null)
        {
            builder.Services.Replace(ServiceDescriptor.Singleton(time));
        }

        var app = AuthorityHost.Build(builder);
        await AuthorityHost.MigrateAsync(app, TestContext.Current.CancellationToken);
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }
}
