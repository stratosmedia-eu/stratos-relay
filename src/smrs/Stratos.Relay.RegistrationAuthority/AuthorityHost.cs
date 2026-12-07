// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Globalization;
using System.Net;
using System.Threading.RateLimiting;
using ForwardedHeaders = Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders;
using Microsoft.Extensions.Options;
using Stratos.Core.Database.Migrations;
using Stratos.Relay.Protocol;
using Stratos.Relay.RegistrationAuthority.Configuration;
using Stratos.Relay.RegistrationAuthority.Data;
using Stratos.Relay.RegistrationAuthority.Email;
using Stratos.Relay.RegistrationAuthority.Endpoints;
using Stratos.Relay.RegistrationAuthority.Keys;
using Stratos.Relay.RegistrationAuthority.Registration;

namespace Stratos.Relay.RegistrationAuthority;

/// <summary>Everything the authority host is made of, so tests build the same host the program runs.</summary>
internal static class AuthorityHost
{
    /// <summary>How many times wider than the request limit the per-address flood guard of renewals is.</summary>
    private const int RenewalAddressFactor = 20;

    /// <summary>The commands of the command line (D-32: administered on the machine, no web interface).</summary>
    public static readonly IReadOnlyList<string> Commands = ["init", "show-key", "admit-relay", "remove-relay", "revoke-server", "release-server"];

    /// <summary>Creates the builder with the authority's services registered.</summary>
    /// <param name="args">The configuration arguments.</param>
    /// <returns>The builder; tests replace services (the e-mail sender, the clock) before <see cref="Build"/>.</returns>
    /// <exception cref="InvalidOperationException">Thrown when a setting is missing or not valid.</exception>
    public static WebApplicationBuilder CreateBuilder(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        builder.Host.UseDefaultServiceProvider(options => options.ValidateScopes = true);
        builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
        var options = ReadOptions(builder.Configuration);
        var dataDir = options.GetDataDir();
        Directory.CreateDirectory(dataDir);

        builder.WebHost.ConfigureKestrel(kestrel => kestrel.AddServerHeader = false);
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddAuthorityDatabase(builder.Configuration, dataDir);
        builder.Services.AddSingleton(_ => AuthorityKeyFiles.Load(dataDir));
        builder.Services.AddSingleton<IEmailSender>(_ => new SmtpEmailSender(options));
        builder.Services.AddSingleton<EmailOutbox>();
        builder.Services.AddHostedService(provider => provider.GetRequiredService<EmailOutbox>());
        builder.Services.AddSingleton<AuthorityService>();
        builder.Services.AddHostedService(provider => new ExpiredRequestSweeper(
            provider.GetRequiredService<AuthorityService>().DeleteExpiredRequestsAsync,
            TimeSpan.FromMinutes(5),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetRequiredService<ILogger<ExpiredRequestSweeper>>()));
        var proxies = ParseTrustedProxies(options.TrustedProxies);
        builder.Services.Configure<ForwardedHeadersOptions>(forwarded =>
        {
            // One hop, from a configured proxy only: the loopback defaults are dropped, so a direct client cannot name its own address.
            forwarded.ForwardedHeaders = ForwardedHeaders.XForwardedFor;
            forwarded.ForwardLimit = 1;
            forwarded.KnownProxies.Clear();
            forwarded.KnownIPNetworks.Clear();
            foreach (var network in proxies)
            {
                forwarded.KnownIPNetworks.Add(network);
            }
        });
        builder.Services.AddRateLimiter(limiter =>
        {
            limiter.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            limiter.AddPolicy(AuthorityEndpoints.RequestPolicy, context => RateLimitPartition.GetFixedWindowLimiter(
                PartitionKey(context.Connection.RemoteIpAddress),
                _ => new FixedWindowRateLimiterOptions { PermitLimit = Math.Max(1, options.RequestsPerHourPerAddress), Window = TimeSpan.FromHours(1), QueueLimit = 0 }));

            // Renewals are signed by the server's key, and the per-server limit after the signature check is their real limit; this
            // is only a flood guard for the work before it, wide enough that a busy shared address cannot starve renewals.
            limiter.AddPolicy(AuthorityEndpoints.RenewalPolicy, context => RateLimitPartition.GetFixedWindowLimiter(
                "renew:" + PartitionKey(context.Connection.RemoteIpAddress),
                _ => new FixedWindowRateLimiterOptions { PermitLimit = Math.Max(1, options.RequestsPerHourPerAddress) * RenewalAddressFactor, Window = TimeSpan.FromHours(1), QueueLimit = 0 }));
        });
        return builder;
    }

    /// <summary>Builds the host and maps the endpoints.</summary>
    /// <param name="builder">A builder from <see cref="CreateBuilder"/>.</param>
    /// <returns>The host.</returns>
    public static WebApplication Build(WebApplicationBuilder builder)
    {
        var app = builder.Build();

        // Before the limiter, so it counts the client behind a trusted proxy and not the proxy. Only with a proxy configured: the
        // middleware treats two empty trust lists as "trust every sender", which would let any client pick its own rate-limit bucket.
        if (!string.IsNullOrWhiteSpace(app.Services.GetRequiredService<AuthorityOptions>().TrustedProxies))
        {
            app.UseForwardedHeaders();
        }

        app.UseRateLimiter();
        app.MapGet("/health/live", context => context.Response.WriteAsync("Healthy", context.RequestAborted));
        app.MapAuthority();
        app.MapFallback(context =>
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            context.Response.ContentType = "text/plain";
            return context.Response.WriteAsync("Not Found", context.RequestAborted);
        });
        return app;
    }

    /// <summary>Applies the pending migrations.</summary>
    /// <param name="app">The built host.</param>
    /// <param name="cancellationToken">Token to cancel the migrations.</param>
    /// <returns>A task that completes when the schema is current.</returns>
    public static Task MigrateAsync(WebApplication app, CancellationToken cancellationToken = default) =>
        app.Services.MigrateStratosDatabaseAsync(cancellationToken);

    /// <summary>Runs a command, or the service until it is stopped.</summary>
    /// <param name="args">A command and its operands, then the configuration arguments; or only configuration arguments.</param>
    /// <param name="output">Where a command writes its result.</param>
    /// <param name="error">Where a failure is written.</param>
    /// <returns>0 on success, 1 on failure, 2 for a wrong command line.</returns>
    public static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error)
    {
        try
        {
            if (args.Length > 0 && !args[0].StartsWith('-'))
            {
                return await RunCommandAsync(args, output, error).ConfigureAwait(false);
            }

            var app = Build(CreateBuilder(args));
            await MigrateAsync(app).ConfigureAwait(false);
            await app.RunAsync().ConfigureAwait(false);
            return 0;
        }
        catch (Exception exception) when (exception is MigrationFailedException or OptionsValidationException or InvalidOperationException)
        {
            await error.WriteLineAsync($"The authority cannot run: {exception.Message}").ConfigureAwait(false);
            return 1;
        }
    }

    private static async Task<int> RunCommandAsync(string[] args, TextWriter output, TextWriter error)
    {
        var command = args[0];
        var operands = args.Skip(1).TakeWhile(arg => !arg.StartsWith('-')).ToArray();
        var settings = args.Skip(1 + operands.Length).ToArray();
        int? expected = command switch
        {
            "init" or "show-key" => 0,
            "admit-relay" => 2,
            "remove-relay" or "revoke-server" or "release-server" => 1,
            _ => null,
        };
        if (expected is null || operands.Length != expected)
        {
            await error.WriteLineAsync("Usage: init | show-key | admit-relay <relay-id> <key> | remove-relay <relay-id> | revoke-server <server-id> | release-server <server-id>  [--Authority:DataDir=…]").ConfigureAwait(false);
            return 2;
        }

        if (command == "init")
        {
            var dataDir = ReadOptions(new ConfigurationBuilder().AddEnvironmentVariables().AddCommandLine(settings).Build()).GetDataDir();
            await output.WriteLineAsync(AuthorityKeyFiles.Create(dataDir)).ConfigureAwait(false);
            return 0;
        }

        // The other commands need the database, and the e-mail settings of the service are not needed for them.
        var builder = CreateBuilder(settings);
        builder.Services.AddSingleton<IEmailSender, NoEmailSender>();
        await using var app = Build(builder);
        await MigrateAsync(app).ConfigureAwait(false);
        var service = app.Services.GetRequiredService<AuthorityService>();
        switch (command)
        {
            case "show-key":
                await output.WriteLineAsync(app.Services.GetRequiredService<AuthorityKeyFiles>().PublicKeyText).ConfigureAwait(false);
                return 0;
            case "admit-relay":
                var admitted = await service.AdmitRelayAsync(operands[0], operands[1], CancellationToken.None).ConfigureAwait(false);
                await (admitted.IsSuccess ? output.WriteLineAsync("Admitted.") : error.WriteLineAsync(admitted.Error.Message)).ConfigureAwait(false);
                return admitted.IsSuccess ? 0 : 1;
            case "remove-relay":
                await output.WriteLineAsync(await service.RemoveRelayAsync(operands[0], CancellationToken.None).ConfigureAwait(false) ? "Removed." : "Not admitted.").ConfigureAwait(false);
                return 0;
            default:
                if (!RelayServerIds.TryParse(operands[0], out var serverId))
                {
                    await error.WriteLineAsync("The server ID must be a lowercase UUID.").ConfigureAwait(false);
                    return 2;
                }

                if (command == "release-server")
                {
                    var released = await service.ReleaseServerAsync(serverId, CancellationToken.None).ConfigureAwait(false);
                    await (released is { } revoked
                        ? output.WriteLineAsync($"{revoked.ToString(CultureInfo.InvariantCulture)} certificates revoked; the server ID is free to register again.")
                        : error.WriteLineAsync("This server ID was never registered.")).ConfigureAwait(false);
                    return released is null ? 1 : 0;
                }

                var count = await service.RevokeServerAsync(serverId, CancellationToken.None).ConfigureAwait(false);
                await output.WriteLineAsync($"{count.ToString(CultureInfo.InvariantCulture)} certificates revoked.").ConfigureAwait(false);
                return 0;
        }
    }

    private static AuthorityOptions ReadOptions(IConfiguration configuration)
    {
        string Text(string name) => configuration[$"{AuthorityOptions.SectionName}:{name}"] ?? string.Empty;
        int Number(string name, int fallback)
        {
            var text = Text(name);
            return text.Length == 0 ? fallback
                : int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var value) && value > 0 ? value
                : throw new InvalidOperationException($"Authority:{name} must be a positive whole number.");
        }

        var defaults = new AuthorityOptions();
        var options = new AuthorityOptions
        {
            DataDir = Text(nameof(AuthorityOptions.DataDir)),
            AuthorityId = Text(nameof(AuthorityOptions.AuthorityId)),
            CertificateLifetimeDays = Number(nameof(AuthorityOptions.CertificateLifetimeDays), defaults.CertificateLifetimeDays),
            RenewalWindowDays = Number(nameof(AuthorityOptions.RenewalWindowDays), defaults.RenewalWindowDays),
            ListLifetimeHours = Number(nameof(AuthorityOptions.ListLifetimeHours), defaults.ListLifetimeHours),
            CodeLifetimeMinutes = Number(nameof(AuthorityOptions.CodeLifetimeMinutes), defaults.CodeLifetimeMinutes),
            RequestsPerHourPerAddress = Number(nameof(AuthorityOptions.RequestsPerHourPerAddress), defaults.RequestsPerHourPerAddress),
            CodesPerDayPerEmail = Number(nameof(AuthorityOptions.CodesPerDayPerEmail), defaults.CodesPerDayPerEmail),
            EmailsPerHour = Number(nameof(AuthorityOptions.EmailsPerHour), defaults.EmailsPerHour),
            RevocationEmailsPerHour = Number(nameof(AuthorityOptions.RevocationEmailsPerHour), defaults.RevocationEmailsPerHour),
            RenewalsPerDayPerServer = Number(nameof(AuthorityOptions.RenewalsPerDayPerServer), defaults.RenewalsPerDayPerServer),
            RegistrationsPerServerPer30Days = Number(nameof(AuthorityOptions.RegistrationsPerServerPer30Days), defaults.RegistrationsPerServerPer30Days),
            TrustedProxies = Text(nameof(AuthorityOptions.TrustedProxies)),
            SmtpHost = Text(nameof(AuthorityOptions.SmtpHost)),
            SmtpPort = Number(nameof(AuthorityOptions.SmtpPort), defaults.SmtpPort),
            SmtpUserName = Text(nameof(AuthorityOptions.SmtpUserName)),
            SmtpPassword = Text(nameof(AuthorityOptions.SmtpPassword)),
            SmtpFrom = Text(nameof(AuthorityOptions.SmtpFrom)),
            SmtpStartTls = Text(nameof(AuthorityOptions.SmtpStartTls)) is not { Length: > 0 } tls
                || (bool.TryParse(tls, out var startTls) ? startTls : throw new InvalidOperationException("Authority:SmtpStartTls must be true or false.")),
        };

        if (!RelayIds.IsValid(options.AuthorityId))
        {
            throw new InvalidOperationException("Authority:AuthorityId must be the authority's host name in lowercase.");
        }

        if (options.CertificateLifetimeDays > 397 || options.RenewalWindowDays > options.CertificateLifetimeDays)
        {
            throw new InvalidOperationException("Authority:CertificateLifetimeDays must be at most 397, and at least Authority:RenewalWindowDays.");
        }

        _ = ParseTrustedProxies(options.TrustedProxies);
        if (options.ListLifetimeHours > 24 * 31)
        {
            throw new InvalidOperationException("Authority:ListLifetimeHours must be at most 744 (31 days).");
        }

        return options;
    }

    /// <summary>Reads <c>Authority:TrustedProxies</c>: addresses and networks (CIDR) separated by commas.</summary>
    /// <param name="text">The setting.</param>
    /// <returns>The networks; an address is a network of one.</returns>
    /// <exception cref="InvalidOperationException">Thrown when an entry is neither an address nor a network.</exception>
    internal static IReadOnlyList<IPNetwork> ParseTrustedProxies(string text)
    {
        var networks = new List<IPNetwork>();
        foreach (var entry in text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (IPAddress.TryParse(entry, out var address))
            {
                address = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
                networks.Add(new IPNetwork(address, address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128));
            }
            else if (IPNetwork.TryParse(entry, out var network))
            {
                networks.Add(network);
            }
            else
            {
                throw new InvalidOperationException("Authority:TrustedProxies must be IP addresses or networks (CIDR) separated by commas.");
            }
        }

        return networks;
    }

    private static string PartitionKey(IPAddress? address)
    {
        if (address is null)
        {
            return "-";
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            return address.ToString();
        }

        // An IPv6 address counts as its /64, like the relay's limits (section 12.3).
        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out _);
        bytes[8..].Clear();
        return new IPAddress(bytes).ToString();
    }

    /// <summary>The sender of the command line, which sends nothing (commands never e-mail).</summary>
    private sealed class NoEmailSender : IEmailSender
    {
        public Task SendAsync(EmailMessage message, CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
