// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using System.Globalization;

namespace Stratos.Relay.Tunnel;

/// <summary>
/// The <c>Relay:MediaRelay</c> configuration section (<c>TUNNEL.md</c> section 5.1, D-32): the operator's switch for the media
/// relay and its limits. Off by default; on with an empty <see cref="Servers"/> list it carries nothing. Official relays keep
/// it off.
/// </summary>
public sealed class MediaRelayOptions
{
    /// <summary>The name of the configuration section.</summary>
    public const string SectionName = "Relay:MediaRelay";

    /// <summary>The value of <see cref="Servers"/> that offers the media relay to every registered server.</summary>
    public const string AllServers = "*";

    private const long GiB = 1L << 30;

    /// <summary>Gets or sets whether the media relay is on: only then is <c>/relay/tunnel</c> mapped and <c>media-relay</c> announced.</summary>
    public bool Enabled { get; set; }

    /// <summary>Gets or sets the server IDs (lowercase UUIDs) the media relay is offered to, or <see cref="AllServers"/>. Empty means none.</summary>
    public IReadOnlyList<string> Servers { get; set; } = [];

    /// <summary>Gets or sets the most tunnels open on the relay at once.</summary>
    public int MaxTunnels { get; set; } = 256;

    /// <summary>Gets or sets the most tunnels of one server open at once.</summary>
    public int MaxTunnelsPerServer { get; set; } = 32;

    /// <summary>Gets or sets the most tunnels of one device key with one server open at once.</summary>
    public int MaxTunnelsPerClient { get; set; } = 8;

    /// <summary>Gets or sets how many new tunnels one server may get per minute (counted only for keys it allows).</summary>
    public int TunnelsPerMinutePerServer { get; set; } = 120;

    /// <summary>Gets or sets how many upgrades on <c>/relay/tunnel</c> one address may start per minute (IPv6: per /64).</summary>
    public int UpgradesPerMinutePerAddress { get; set; } = 120;

    /// <summary>Gets or sets the seconds from <c>tunnel.open</c> to the server's <c>server.join</c>.</summary>
    public int JoinTimeoutSeconds { get; set; } = 10;

    /// <summary>Gets or sets the seconds without a payload byte in either direction, or with one send blocked, before the tunnel ends.</summary>
    public int IdleSeconds { get; set; } = 120;

    /// <summary>Gets or sets the lifetime of one tunnel in minutes.</summary>
    public int MaxTunnelMinutes { get; set; } = 360;

    /// <summary>Gets or sets the payload bytes one tunnel may carry, both directions together.</summary>
    public long MaxBytesPerTunnel { get; set; } = 32 * GiB;

    /// <summary>Gets or sets the payload bytes of one server's tunnels per UTC day; 0 means no cap.</summary>
    public long BytesPerDayPerServer { get; set; }

    /// <summary>Gets or sets the payload bytes of all tunnels per UTC day; 0 means no cap.</summary>
    public long BytesPerDay { get; set; } = 50 * GiB;

    /// <summary>Gets or sets the rate cap of one tunnel in Mbit/s (a token bucket; the pump waits); 0 means no cap.</summary>
    public int MbitPerSecondPerTunnel { get; set; }

    /// <summary>Gets or sets the rate cap of all tunnels together in Mbit/s; 0 means no cap.</summary>
    public int MbitPerSecondTotal { get; set; }

    /// <summary>Gets or sets a shorter lifetime than <see cref="MaxTunnelMinutes"/>, for tests only.</summary>
    internal TimeSpan? LifetimeOverride { get; set; }

    /// <summary>Gets the lifetime of one tunnel.</summary>
    internal TimeSpan Lifetime => LifetimeOverride ?? TimeSpan.FromMinutes(MaxTunnelMinutes);

    /// <summary>Checks whether the operator offers the media relay to a server.</summary>
    /// <param name="serverId">The registered server.</param>
    /// <returns><c>true</c> when the switch is on and the server is listed (or every server is).</returns>
    public bool Offers(Guid serverId)
    {
        if (!Enabled)
        {
            return false;
        }

        var id = serverId.ToString("D");
        foreach (var entry in Servers)
        {
            if (string.Equals(entry, AllServers, StringComparison.Ordinal) || string.Equals(entry, id, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Reads the section by key (no binding: binding is reflection, which trimming and AOT cannot follow, D-43).</summary>
    /// <param name="configuration">The configuration.</param>
    /// <returns>The options, checked.</returns>
    /// <exception cref="InvalidOperationException">Thrown when a value is not valid; the relay must not start with it.</exception>
    public static MediaRelayOptions Read(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var section = configuration.GetSection(SectionName);
        var defaults = new MediaRelayOptions();
        var options = new MediaRelayOptions
        {
            Enabled = ReadBool(section, nameof(Enabled)),
            Servers = ReadServers(section),
            MaxTunnels = ReadInt(section, nameof(MaxTunnels), defaults.MaxTunnels),
            MaxTunnelsPerServer = ReadInt(section, nameof(MaxTunnelsPerServer), defaults.MaxTunnelsPerServer),
            MaxTunnelsPerClient = ReadInt(section, nameof(MaxTunnelsPerClient), defaults.MaxTunnelsPerClient),
            TunnelsPerMinutePerServer = ReadInt(section, nameof(TunnelsPerMinutePerServer), defaults.TunnelsPerMinutePerServer),
            UpgradesPerMinutePerAddress = ReadInt(section, nameof(UpgradesPerMinutePerAddress), defaults.UpgradesPerMinutePerAddress),
            JoinTimeoutSeconds = ReadInt(section, nameof(JoinTimeoutSeconds), defaults.JoinTimeoutSeconds),
            IdleSeconds = ReadInt(section, nameof(IdleSeconds), defaults.IdleSeconds),
            MaxTunnelMinutes = ReadInt(section, nameof(MaxTunnelMinutes), defaults.MaxTunnelMinutes),
            MaxBytesPerTunnel = ReadLong(section, nameof(MaxBytesPerTunnel), defaults.MaxBytesPerTunnel),
            BytesPerDayPerServer = ReadLong(section, nameof(BytesPerDayPerServer), defaults.BytesPerDayPerServer),
            BytesPerDay = ReadLong(section, nameof(BytesPerDay), defaults.BytesPerDay),
            MbitPerSecondPerTunnel = ReadInt(section, nameof(MbitPerSecondPerTunnel), defaults.MbitPerSecondPerTunnel),
            MbitPerSecondTotal = ReadInt(section, nameof(MbitPerSecondTotal), defaults.MbitPerSecondTotal),
        };
        options.Validate();
        return options;
    }

    /// <summary>Checks the values: counts and times at least 1, budgets and rates not negative, servers in their one spelling.</summary>
    /// <exception cref="InvalidOperationException">Thrown when a value is not valid.</exception>
    public void Validate()
    {
        if (MaxTunnels < 1 || MaxTunnelsPerServer < 1 || MaxTunnelsPerClient < 1 || TunnelsPerMinutePerServer < 1
            || UpgradesPerMinutePerAddress < 1 || JoinTimeoutSeconds < 1 || IdleSeconds < 1 || MaxTunnelMinutes < 1 || MaxBytesPerTunnel < 1)
        {
            throw new InvalidOperationException("Relay:MediaRelay: the tunnel counts, rates, times and Relay:MediaRelay:MaxBytesPerTunnel must each be at least 1.");
        }

        if (BytesPerDayPerServer < 0 || BytesPerDay < 0 || MbitPerSecondPerTunnel < 0 || MbitPerSecondTotal < 0)
        {
            throw new InvalidOperationException("Relay:MediaRelay: the day budgets and rate caps must not be negative (0 means no cap).");
        }

        foreach (var entry in Servers)
        {
            if (!string.Equals(entry, AllServers, StringComparison.Ordinal) && !IsServerId(entry))
            {
                throw new InvalidOperationException("Relay:MediaRelay:Servers must hold server IDs (lowercase UUIDs) or \"*\".");
            }
        }
    }

    private static bool IsServerId(string text) =>
        Guid.TryParseExact(text, "D", out var id) && id != Guid.Empty && string.Equals(id.ToString("D"), text, StringComparison.Ordinal);

    private static IReadOnlyList<string> ReadServers(IConfigurationSection section)
    {
        var servers = section.GetSection(nameof(Servers));
        var children = servers.GetChildren().Select(child => child.Value).Where(value => value is not null).ToArray();
        var list = children.Length > 0 ? children! : (servers.Value ?? string.Empty).Split(',');
        return [.. list.Select(value => value!.Trim()).Where(value => value.Length > 0).Distinct(StringComparer.Ordinal)];
    }

    private static bool ReadBool(IConfigurationSection section, string name)
    {
        var text = section[name];
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        return bool.TryParse(text, out var value) ? value : throw new InvalidOperationException($"Relay:MediaRelay:{name} must be true or false.");
    }

    private static int ReadInt(IConfigurationSection section, string name, int fallback)
    {
        var text = section[name];
        if (string.IsNullOrEmpty(text))
        {
            return fallback;
        }

        return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
            ? value
            : throw new InvalidOperationException($"Relay:MediaRelay:{name} must be a whole number.");
    }

    private static long ReadLong(IConfigurationSection section, string name, long fallback)
    {
        var text = section[name];
        if (string.IsNullOrEmpty(text))
        {
            return fallback;
        }

        return long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
            ? value
            : throw new InvalidOperationException($"Relay:MediaRelay:{name} must be a whole number of bytes.");
    }
}
