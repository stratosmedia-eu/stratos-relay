-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) Stratos Contributors. See LICENSE in the project root.
--
-- The Ed25519 public key each server ID registered with first (SMRS-01.2). A later registration with another key for the
-- same server ID is refused until the operator removes the row. Public keys only: nothing here is secret.
-- server_id is the lowercase 36-character UUID text (PostgreSQL: uuid).

CREATE TABLE server_keys (
    server_id  TEXT NOT NULL PRIMARY KEY,
    public_key BLOB NOT NULL,
    pinned_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    CONSTRAINT server_keys_server_id_form CHECK (length(server_id) = 36 AND server_id = lower(server_id)),
    CONSTRAINT server_keys_public_key_length CHECK (length(public_key) = 32)
) STRICT;
