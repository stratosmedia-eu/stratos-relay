-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) Stratos Contributors. See LICENSE in the project root.
--
-- The Ed25519 public key each server ID registered with first (SMRS-01.2). A later registration with another key for the
-- same server ID is refused until the operator removes the row. Public keys only: nothing here is secret.

CREATE TABLE server_keys (
    server_id  uuid        PRIMARY KEY,
    public_key bytea       NOT NULL,
    pinned_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT server_keys_public_key_length CHECK (octet_length(public_key) = 32)
);
