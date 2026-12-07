<p align="center"><img src=".github/assets/stratos-banner.png" alt="Stratos Media Platform" width="900"></p>

# Stratos Media Relay Server

An optional, **federated** relay for [Stratos Media Server](https://github.com/stratosmedia-eu/stratos-server):

- **Stratos ID:** federated sign-in (OpenID Connect) for people who use more than one server.
- **Connection help:** lets apps reach a home server from outside (STUN, hole-punch signalling).
- **No media through official relays.** A relay that carries media (end to end encrypted) exists only
  on self-hosted or third-party relays, switched on by hand per relay.

Anyone can run a relay, and relays federate.

> **Status: early development.** Not ready for general use yet.

## Build and test

```bash
dotnet build Stratos.Smrs.slnx
dotnet test --solution Stratos.Smrs.slnx
```

The relay shares its data layer (SQLite or PostgreSQL) with the server; those projects are included here
under `src/sms`.

## Licence

**AGPL-3.0-only**; the relay protocol package is **MIT**. "Stratos" and its logo are covered by
[TRADEMARK.md](TRADEMARK.md).
