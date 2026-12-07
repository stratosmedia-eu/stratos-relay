<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (c) Stratos Contributors. See LICENSE in the project root. -->

# Stratos Media Relay Server (SMRS)

> **Status (2026-10-25):** Planned / Host shell (Phase 3). Optional, federated relay server for Stratos.
> - Architecture (D-23, D-32): federated OIDC identity for Stratos IDs and connection assistance (STUN, hole-punch signaling, TURN).
> - Privacy & security: official relays never carry media streams; end-to-end encrypted media relaying is strictly opt-in on private/self-hosted instances.
> - Current code (2026-10-31): the host (health, database on both providers), server registration with key pins (SMRS-01), and the
>   connection-help node (SMRS-02): in-memory registry, client sessions and signaling over `/relay`, the STUN Binding
>   responder on UDP 3478, and abuse protection (SMRS-04): proof of work, private-relay secret, per-address and per-server
>   limits. Protocol: `src/shared/Stratos.Relay.Protocol/PROTOCOL.md`. TLS by ACME, the registration authority and
>   clustering are the next cards.

## Sizing and keep-alive

- **RAM:** a registered server may allow 1024 client keys, about 140 KB per registration. Plan about
  `Relay:MaxConnections` × 150 KB in the worst case (the default of 10,000 connections: 1.5 GB), or lower
  `Relay:MaxConnections` on a small host (PROTOCOL.md section 8).
- **Dead connections:** the relay pings every `Relay:KeepAliveIntervalSeconds` (default 30) and drops a connection after
  `Relay:KeepAliveTimeoutSeconds` (default 60) without an answer, so a server that vanished leaves the registry in about
  a minute.

## Abuse protection and private relays

- **Limits:** every limit, its setting and its default are in PROTOCOL.md section 12.3. Behind a proxy all clients share the
  proxy's address: raise `Relay:UpgradesPerMinutePerAddress` there, or limit at the proxy.
- **Proof of work:** `Relay:PowBaseBits` (10), `Relay:PowMaxBits` (18), `Relay:PowLoadThreshold` (200 handshakes per second);
  PROTOCOL.md section 12.1. Keep the maximum low when TV web clients use the relay.
- **Private relay:** set a random secret (at least 16 bytes, for example `openssl rand -base64 32`; white space around it is trimmed) as `Relay__AccessSecret` in the environment or as a file named by
  `Relay:AccessSecretFile` (a mounted container secret), never in a checked-in file. Servers set it in
  `RelayServerSettings.AccessSecret`, clients pass it to `RelayClientConnection.ConnectAsync`. Peers without it get
  `access_refused` before the relay does any other work for them.

- **Cluster (SMRS-05):** several nodes of one operator share a NATS server: `Relay:ClusterNatsUrl` (`tls://…`),
  `Relay:ClusterNatsCredsFile`, `Relay:ClusterOpenTimeoutMs` (3000). A client on one node then reaches a server registered on
  another, and a revocation one node fetched reaches all. Servers register on several relays with `RelayServerSet`, clients try a
  failover list with `RelayFailover`. Use TLS and a NATS account that may publish only `stratos.relay.v1.>`; PROTOCOL.md section 14.

## Architecture

```
src/smrs/
  Stratos.Relay/  .NET 10 host shell for relay and federated identity services
```
