-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (c) Stratos Contributors. See LICENSE in the project root.
--
-- Relay-wide settings as key and JSON value (SMRS skeleton). Secrets do not belong here (security.md).

CREATE TABLE relay_settings (
    key        text        PRIMARY KEY,
    value      jsonb       NOT NULL,
    updated_at timestamptz NOT NULL,
    CONSTRAINT relay_settings_key_not_empty CHECK (key <> '')
);
