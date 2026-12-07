-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) Stratos Contributors. See LICENSE in the project root.
--
-- The registration authority (SMRS-03). Personal data: the owner's e-mail address, kept only as a keyed hash (HMAC-SHA256 with
-- the authority's hash key, which is not in the database), and the server ID. Times are milliseconds since the Unix epoch, UTC.

-- One row per registered server ID: who may revoke it (the hash of the owner's address).
CREATE TABLE authority_servers (
    server_id        uuid   PRIMARY KEY,
    email_hash       bytea  NOT NULL,
    registered_at_ms bigint NOT NULL,
    CONSTRAINT authority_servers_email_hash_length CHECK (octet_length(email_hash) = 32)
);

-- Every certificate issued (public data). renewed_to names the successor, so one certificate is renewed once.
CREATE TABLE authority_certificates (
    serial        bytea  PRIMARY KEY,
    server_id     uuid   NOT NULL REFERENCES authority_servers (server_id),
    public_key    bytea  NOT NULL,
    not_before_ms bigint NOT NULL,
    not_after_ms  bigint NOT NULL,
    certificate   text   NOT NULL,
    revoked_at_ms bigint,
    renewed_to    bytea  UNIQUE,
    CONSTRAINT authority_certificates_serial_length CHECK (octet_length(serial) = 16),
    CONSTRAINT authority_certificates_public_key_length CHECK (octet_length(public_key) = 32)
);

CREATE INDEX authority_certificates_server_id ON authority_certificates (server_id);

-- Requests waiting for the e-mailed code; deleted when confirmed, used up or expired.
CREATE TABLE authority_requests (
    request_id    uuid    PRIMARY KEY,
    kind          text    NOT NULL,
    server_id     uuid    NOT NULL,
    public_key    bytea,
    email_hash    bytea   NOT NULL,
    code_hash     bytea   NOT NULL,
    expires_at_ms bigint  NOT NULL,
    attempts      integer NOT NULL DEFAULT 0,
    CONSTRAINT authority_requests_kind CHECK (kind IN ('register', 'revoke'))
);

-- Relays admitted to the federation (SMRS-03.3); removing the row revokes the admission.
CREATE TABLE authority_relays (
    relay_id       text   PRIMARY KEY,
    public_key     bytea  NOT NULL,
    admitted_at_ms bigint NOT NULL,
    CONSTRAINT authority_relays_public_key_length CHECK (octet_length(public_key) = 32)
);
