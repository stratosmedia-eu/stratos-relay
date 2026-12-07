<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (c) Stratos Contributors. See LICENSE in the project root. -->
# Stratos relay registration authority (SMRS-03)

The service that issues the servers' one-year certificates after an e-mail check, renews and revokes them, and signs the
revocation list and the federation allowlist that relay nodes check offline. Formats and API: `PROTOCOL.md` section 13 in
`src/shared/Stratos.Relay.Protocol`. Headless (D-32): an HTTPS API behind the operator's TLS proxy, and a command line.

## First start

```sh
Stratos.Relay.RegistrationAuthority init --Authority:DataDir=/srv/authority --Authority:AuthorityId=authority.example.org
```

`init` creates `identity/authority.key` (the Ed25519 signing key) and `identity/hash.key` (the key of the e-mail and code
hashes), both 32 random bytes, mode 0600, and prints the **public key**. Put that key into every node's `Relay:AuthorityKeys`.
The service never creates keys itself and `init` never replaces them: a lost volume must not turn silently into a new
authority. Back both files up offline; losing `authority.key` means every node needs a new key and every server a new
certificate, losing `hash.key` means owners can no longer revoke by e-mail. The keys are plain 0600 files, so keep `DataDir` on an
encrypted volume and the backup offline (one more copy of the signing key anywhere online is one more way to lose the authority).

## Settings (`Authority:` section, environment `Authority__…`)

| Setting | Default | |
|---|---|---|
| `AuthorityId` | (required) | The public host name; servers sign their requests for it. |
| `DataDir` | per-user data folder | SQLite file and the two key files. |
| `SmtpHost`, `SmtpPort`, `SmtpFrom` | (required), 587 | The operator's own mail server (D-25: no third-party mail API). |
| `SmtpUserName`, `SmtpPassword` | empty | From the environment or a secret; never logged. |
| `SmtpStartTls` | true | May be off only for an SMTP server on the same machine. |
| `CertificateLifetimeDays`, `RenewalWindowDays` | 365, 45 | Lifetime at most 397 days. |
| `ListLifetimeHours` | 24 | Validity of each signed list. |
| `CodeLifetimeMinutes` | 15 | |
| `TrustedProxies` | empty | The TLS proxy in front of the authority (addresses or networks, comma-separated). **Set it when behind a proxy**: without it every client shares the proxy's rate-limit bucket. Only that proxy's `X-Forwarded-For` is believed, one hop. |
| `RequestsPerHourPerAddress`, `CodesPerDayPerEmail`, `EmailsPerHour` | 30, 5, 500 | Abuse limits of the request routes and registration e-mails. |
| `RevocationEmailsPerHour` | 100 | A budget of its own, so registration traffic cannot block the owner's revocation. |
| `RenewalsPerDayPerServer` | 10 | After the signatures verify. |
| `RegistrationsPerServerPer30Days` | 3 | First certificates one server ID may get; cycling an ID is slow. |

New registrations are refused (`authority.at_capacity`, an error log line with the count) while 90,000 certificates are unexpired,
so the signed revocation list (at most 100,000 entries) can always be signed.

The database is SQLite by default or PostgreSQL (`Database:Provider`, `Database:ConnectionString`), with the authority's own
migrations (journal `authority_schema_versions`).

## Commands

| Command | Does |
|---|---|
| `init` | Creates the keys (once) and prints the public key. |
| `show-key` | Prints the public key. |
| `admit-relay <relay-id> <key>` | Admits a relay to the federation (after the human admission process, D-32), or replaces its key. |
| `remove-relay <relay-id>` | Removes it: from the next allowlist on, nodes, servers and clients stop trusting it. |
| `revoke-server <server-id>` | Revokes every live certificate of a server (for example on the owner's written request). |
| `release-server <server-id>` | Squatting or a lost address: revokes the live certificates and erases the address binding, so the real owner can register the ID. Check the claim outside the software first. |

Each command takes the same `--Authority:…` and `--Database:…` settings as the service.

## Privacy (D-25)

Kept: the server ID and an HMAC of the owner's e-mail address (never the address), and the issued certificates (public).
Unconfirmed requests are deleted when their code expires. Rate limits keep addresses in memory only. Nothing logs an
e-mail address, a code or a key. The note for the privacy review (LEG-04) is in the A12 report.
