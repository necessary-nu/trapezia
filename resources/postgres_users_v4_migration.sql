-- Split identity from authentication credentials and add passkey persistence.
-- Run this migration before deploying Trapezia 0.4.
BEGIN;

CREATE TABLE user_passwords (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL
);

INSERT INTO user_passwords (user_id, password_hash, changed_at)
SELECT id, password_hash, now()
FROM users;

ALTER TABLE users DROP COLUMN password_hash;

CREATE TABLE passkey_accounts (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    user_handle UUID UNIQUE NOT NULL
);

CREATE TABLE passkeys (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BYTEA UNIQUE NOT NULL CHECK (octet_length(credential_id) BETWEEN 1 AND 1024),
    credential_format SMALLINT NOT NULL CHECK (credential_format = 1),
    credential BYTEA NOT NULL CHECK (octet_length(credential) BETWEEN 1 AND 131072),
    label TEXT CHECK (octet_length(label) BETWEEN 1 AND 128),
    created_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    row_version BIGINT NOT NULL DEFAULT 0 CHECK (row_version >= 0),
    CHECK (last_used_at IS NULL OR last_used_at >= created_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX idx_passkeys__user_id ON passkeys (user_id);

CREATE TABLE auth_ceremonies (
    token_hash BYTEA PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    kind TEXT NOT NULL CHECK (kind IN ('registration', 'authentication')),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    binding_hash BYTEA NOT NULL CHECK (octet_length(binding_hash) = 32),
    state_format SMALLINT NOT NULL CHECK (state_format = 1),
    state BYTEA NOT NULL CHECK (octet_length(state) BETWEEN 1 AND 131072),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    CHECK (expires_at > created_at)
);

CREATE INDEX idx_auth_ceremonies__expires_at ON auth_ceremonies (expires_at);

COMMIT;
