// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Stratos Contributors. See LICENSE in the project root.

using Stratos.Relay.Protocol;

namespace Stratos.Relay.Configuration;

/// <summary>The <c>Relay</c> configuration section.</summary>
public sealed class RelayOptions
{
    /// <summary>The name of the configuration section.</summary>
    public const string SectionName = "Relay";

    /// <summary>
    /// Gets or sets the folder for everything the relay keeps on disk: the SQLite file, and later its keys.
    /// Empty means the per-user application data folder, <c>Stratos/relay</c> below it.
    /// </summary>
    public string DataDir { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the relay's ID: its public host name in lowercase (for example <c>eu-fra-1.relay.stratosmedia.eu</c>),
    /// the name servers connect to. Servers sign registrations for this name only (SMRS-01). Empty means the signaling
    /// endpoint is off.
    /// </summary>
    public string RelayId { get; set; } = string.Empty;

    /// <summary>The default for <see cref="MaxConnections"/>.</summary>
    public const int DefaultMaxConnections = 10_000;

    /// <summary>The default for <see cref="UpgradesPerMinutePerAddress"/>.</summary>
    public const int DefaultUpgradesPerMinutePerAddress = 10;

    /// <summary>The default for <see cref="NewPinsPerAddressPerHour"/>.</summary>
    public const int DefaultNewPinsPerAddressPerHour = 20;

    /// <summary>
    /// Gets or sets how many signaling WebSockets the relay holds open at once, registered or not (audit A4, M1). A new
    /// upgrade past it is answered 503. Must be at least 1.
    /// </summary>
    public int MaxConnections { get; set; } = DefaultMaxConnections;

    /// <summary>
    /// Gets or sets how many WebSocket upgrades one remote address may start per minute (IPv6: per /64). More are answered
    /// 429. Must be at least 1. Behind a proxy every client shares the proxy's address: raise it there, or limit at the proxy.
    /// </summary>
    public int UpgradesPerMinutePerAddress { get; set; } = DefaultUpgradesPerMinutePerAddress;

    /// <summary>
    /// Gets or sets how many server IDs one remote address may newly pin per hour (IPv6: per /64). A registration for an
    /// already pinned ID is not counted. Must be at least 1.
    /// </summary>
    public int NewPinsPerAddressPerHour { get; set; } = DefaultNewPinsPerAddressPerHour;

    /// <summary>The default for <see cref="MaxSessionsPerServer"/>.</summary>
    public const int DefaultMaxSessionsPerServer = RelayProtocol.MaxSessionsPerServer;

    /// <summary>The default for <see cref="MessagesPerMinutePerConnection"/>.</summary>
    public const int DefaultMessagesPerMinutePerConnection = 600;

    /// <summary>The default for <see cref="StunRequestsPerSecondPerAddress"/>.</summary>
    public const int DefaultStunRequestsPerSecondPerAddress = 10;

    /// <summary>
    /// Gets or sets how many sessions (clients trying to reach it) one server may have open at once (SMRS-02.1). A client
    /// past it is refused with <c>limit_exceeded</c>. Must be at least 1.
    /// </summary>
    public int MaxSessionsPerServer { get; set; } = DefaultMaxSessionsPerServer;

    /// <summary>
    /// Gets or sets how many messages one signaling connection may send per minute (D-32: per-connection rate limits). Past
    /// it the connection is closed with <c>limit_exceeded</c>. Must be at least 1.
    /// </summary>
    public int MessagesPerMinutePerConnection { get; set; } = DefaultMessagesPerMinutePerConnection;

    /// <summary>
    /// Gets or sets the UDP port of the STUN Binding responder (SMRS-02.2), which runs when <see cref="RelayId"/> is set.
    /// <c>0</c> means any free port (tests). The default is 3478.
    /// </summary>
    public int StunPort { get; set; } = Protocol.Stun.Stun.DefaultPort;

    /// <summary>
    /// Gets or sets how many STUN requests one source address may have answered per second (IPv6: per /64). More are dropped
    /// without an answer. Must be at least 1.
    /// </summary>
    public int StunRequestsPerSecondPerAddress { get; set; } = DefaultStunRequestsPerSecondPerAddress;

    /// <summary>
    /// Gets or sets the seconds between keep-alive pings on every signaling WebSocket. Must be at least 1.
    /// </summary>
    public int KeepAliveIntervalSeconds { get; set; } = RelayProtocol.KeepAliveIntervalSeconds;

    /// <summary>
    /// Gets or sets the seconds a signaling WebSocket may stay silent before the relay drops it and its server leaves the
    /// registry (audit A7, M2). Must be at least 1.
    /// </summary>
    public int KeepAliveTimeoutSeconds { get; set; } = RelayProtocol.KeepAliveTimeoutSeconds;

    /// <summary>The default for <see cref="RegistrationsPerMinutePerServer"/>.</summary>
    public const int DefaultRegistrationsPerMinutePerServer = 6;

    /// <summary>The default for <see cref="SessionsPerMinutePerServer"/>.</summary>
    public const int DefaultSessionsPerMinutePerServer = 60;

    /// <summary>The default for <see cref="MaxClientKeysTotal"/>.</summary>
    public const int DefaultMaxClientKeysTotal = 1_000_000;

    /// <summary>The default for <see cref="ClientKeysPerServerFloor"/>.</summary>
    public const int DefaultClientKeysPerServerFloor = 64;

    /// <summary>The default for <see cref="PowBaseBits"/>.</summary>
    public const int DefaultPowBaseBits = 10;

    /// <summary>The default for <see cref="PowMaxBits"/>.</summary>
    public const int DefaultPowMaxBits = 18;

    /// <summary>The default for <see cref="PowLoadThreshold"/>.</summary>
    public const int DefaultPowLoadThreshold = 200;

    /// <summary>
    /// Gets or sets how many times one server ID may register per minute, from any address (SMRS-04). Counted only for a
    /// registration that would be welcomed (signature and key pin checked), so nobody but the key holder can use up a server's
    /// allowance. Past it the registration gets <c>limit_exceeded</c>. Must be at least 1.
    /// </summary>
    public int RegistrationsPerMinutePerServer { get; set; } = DefaultRegistrationsPerMinutePerServer;

    /// <summary>
    /// Gets or sets how many sessions clients may open with one server per minute, from any address (SMRS-04). Counted only
    /// for a client whose key the server allows, so a stranger cannot use up a server's allowance. Past it the client gets
    /// <c>limit_exceeded</c>. Must be at least 1.
    /// </summary>
    public int SessionsPerMinutePerServer { get; set; } = DefaultSessionsPerMinutePerServer;

    /// <summary>
    /// Gets or sets how many allowed client keys the relay keeps for all registered servers together (SMRS-04): about 140 bytes
    /// each, so the default needs about 140 MB. A <c>server.clients</c> change past it gets <c>limit_exceeded</c>. Must be at least 1.
    /// </summary>
    public int MaxClientKeysTotal { get; set; } = DefaultMaxClientKeysTotal;

    /// <summary>
    /// Gets or sets how many allowed client keys each server may hold without drawing on <see cref="MaxClientKeysTotal"/>
    /// (SMRS-04, audit A10 M1), so an attacker who fills the shared pool cannot cut off an honest server: a household needs
    /// far fewer. The floors are bounded by the connection cap: <c>MaxConnections</c> × floor × about 140 bytes (10,000 × 64
    /// ≈ 90 MB at the defaults). From 1 to <see cref="Protocol.RelayProtocol.MaxClientKeys"/>.
    /// </summary>
    public int ClientKeysPerServerFloor { get; set; } = DefaultClientKeysPerServerFloor;

    /// <summary>
    /// Gets or sets the proof-of-work difficulty, in leading zero bits, every hello asks for while the relay is calm (SMRS-04);
    /// 0 turns proof of work off. 0 to <see cref="Protocol.RelayProtocol.MaxPowBits"/>.
    /// </summary>
    public int PowBaseBits { get; set; } = DefaultPowBaseBits;

    /// <summary>
    /// Gets or sets the highest difficulty the relay asks for under load: from <see cref="PowBaseBits"/> to
    /// <see cref="Protocol.RelayProtocol.MaxPowBits"/>. Each bit doubles a peer's work; 18 bits are about 260,000 hashes.
    /// </summary>
    public int PowMaxBits { get; set; } = DefaultPowMaxBits;

    /// <summary>
    /// Gets or sets the handshakes per second, relay-wide, above which the difficulty rises: one bit per doubling of the rate
    /// above it, up to <see cref="PowMaxBits"/>. Must be at least 1.
    /// </summary>
    public int PowLoadThreshold { get; set; } = DefaultPowLoadThreshold;

    /// <summary>
    /// Gets or sets the shared secret that makes this relay private (SMRS-04): only peers that prove they know it get any
    /// service. Empty means a public relay. At least <see cref="Protocol.RelayProtocol.MinAccessSecretBytes"/> bytes. Give it
    /// as the environment variable <c>Relay__AccessSecret</c> or through <see cref="AccessSecretFile"/>, never in a checked-in
    /// file; the relay never logs it.
    /// </summary>
    public string AccessSecret { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets a file whose content (trimmed of surrounding white space) is the shared secret, for example a mounted
    /// container secret. Used when <see cref="AccessSecret"/> is empty.
    /// </summary>
    public string AccessSecretFile { get; set; } = string.Empty;

    /// <summary>The default for <see cref="AuthorityRefreshMinutes"/>.</summary>
    public const int DefaultAuthorityRefreshMinutes = 15;

    /// <summary>
    /// Gets or sets the Ed25519 public keys of the registration authority this relay trusts (SMRS-03), unpadded base64url separated
    /// by commas. When set, every server must register with a valid certificate of that authority (section 13.6) and the relay
    /// pins no keys itself; the federation allowlist of the same authority decides which relays get federation service. Empty
    /// means no authority: trust on first use (section 4.3).
    /// </summary>
    public string AuthorityKeys { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the authority's base address (for example <c>https://authority.stratosmedia.eu</c>), where the relay fetches
    /// the signed revocation list and federation allowlist. Empty means offline: the operator places the signed files in
    /// <c>{DataDir}/authority</c> and the relay reads them again at every refresh.
    /// </summary>
    public string AuthorityUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets how often the relay refreshes the signed lists, in minutes (1 or more).</summary>
    public int AuthorityRefreshMinutes { get; set; } = DefaultAuthorityRefreshMinutes;

    /// <summary>
    /// Gets or sets whether the relay refuses every certificate while it has no revocation list that is still current. Off by default:
    /// the newest list the relay has keeps applying when the authority cannot be reached, so an outage of the authority never stops
    /// registrations (section 13.6).
    /// </summary>
    public bool RequireCurrentRevocations { get; set; }

    /// <summary>The default time an open request to another node may take before the server counts as not available.</summary>
    public const int DefaultClusterOpenTimeoutMs = 3000;

    /// <summary>
    /// Gets or sets the NATS URL of the relay cluster's bus (SMRS-05), for example <c>tls://nats.internal:4222</c>. Empty means a node
    /// on its own. Use <c>tls://</c> and credentials: the bus carries the device keys of connecting clients and the session messages.
    /// </summary>
    public string ClusterNatsUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the path of the NATS credentials file the node signs in with; empty for a bus without sign-in (only on a private network).</summary>
    public string ClusterNatsCredsFile { get; set; } = string.Empty;

    /// <summary>Gets or sets how long, in milliseconds, an open request to the other nodes may take (100 to 30000).</summary>
    public int ClusterOpenTimeoutMs { get; set; } = DefaultClusterOpenTimeoutMs;

    /// <summary>Gets the data directory with the default applied.</summary>
    /// <returns>An absolute path.</returns>
    public string GetDataDir() =>
        Path.GetFullPath(string.IsNullOrWhiteSpace(DataDir)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Stratos", "relay")
            : DataDir);
}
