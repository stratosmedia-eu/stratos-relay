-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) Stratos Contributors. See LICENSE in the project root.
--
-- The registration authority (SMRS-03). Personal data: the owner's e-mail address, kept only as a keyed hash (HMAC-SHA256 with
-- the authority's hash key, which is not in the database), and the server ID. Times are milliseconds since the Unix epoch, UTC.
-- IDs are the lowercase 36-character UUID text (PostgreSQL: uuid).

-- One row per registered server ID: who may revoke it (the hash of the owner's address).
CREATE TABLE authority_servers (
    server_id        TEXT    NOT NULL PRIMARY KEY,
    email_hash       BLOB    NOT NULL,
    registered_at_ms INTEGER NOT NULL,
    CONSTRAINT authority_servers_server_id_form CHECK (length(server_id) = 36 AND server_id = lower(server_id)),
    CONSTRAINT authority_servers_email_hash_length CHECK (length(email_hash) = 32)
) STRICT;

-- Every certificate issued (public data). renewed_to names the successor, so one certificate is renewed once.
CREATE TABLE authority_certificates (
    serial        BLOB    NOT NULL PRIMARY KEY,
    server_id     TEXT    NOT NULL REFERENCES authority_servers (server_id),
    public_key    BLOB    NOT NULL,
    not_before_ms INTEGER NOT NULL,
    not_after_ms  INTEGER NOT NULL,
    certificate   TEXT    NOT NULL,
    revoked_at_ms INTEGER,
    renewed_to    BLOB    UNIQUE,
    CONSTRAINT authority_certificates_serial_length CHECK (length(serial) = 16),
    CONSTRAINT authority_certificates_public_key_length CHECK (length(public_key) = 32)
) STRICT;

CREATE INDEX authority_certificates_server_id ON authority_certificates (server_id);

-- Requests waiting for the e-mailed code; deleted when confirmed, used up or expired.
CREATE TABLE authority_requests (
    request_id    TEXT    NOT NULL PRIMARY KEY,
    kind          TEXT    NOT NULL,
    server_id     TEXT    NOT NULL,
    public_key    BLOB,
    email_hash    BLOB    NOT NULL,
    code_hash     BLOB    NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT authority_requests_kind CHECK (kind IN ('register', 'revoke'))
) STRICT;

-- Relays admitted to the federation (SMRS-03.3); removing the row revokes the admission.
CREATE TABLE authority_relays (
    relay_id       TEXT    NOT NULL PRIMARY KEY,
    public_key     BLOB    NOT NULL,
    admitted_at_ms INTEGER NOT NULL,
    CONSTRAINT authority_relays_public_key_length CHECK (length(public_key) = 32)
) STRICT;
