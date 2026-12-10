CREATE EXTENSION citext;

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username CITEXT UNIQUE NOT NULL,
    meta JSONB NOT NULL DEFAULT '{}'
);

CREATE TABLE user_passwords (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL
);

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

CREATE TABLE github_identities (
    github_user_id BIGINT PRIMARY KEY CHECK (github_user_id > 0),
    user_id UUID UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    login TEXT NOT NULL CHECK (octet_length(login) BETWEEN 1 AND 100),
    linked_at TIMESTAMPTZ NOT NULL,
    last_login_at TIMESTAMPTZ NOT NULL,
    CHECK (last_login_at >= linked_at)
);

CREATE TABLE github_login_flows (
    state_hash BYTEA PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    binding_hash BYTEA NOT NULL CHECK (octet_length(binding_hash) = 32),
    pkce_verifier TEXT NOT NULL CHECK (octet_length(pkce_verifier) BETWEEN 43 AND 128),
    context TEXT CHECK (octet_length(context) <= 2048),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    CHECK (expires_at > created_at)
);

CREATE INDEX idx_github_login_flows__expires_at ON github_login_flows (expires_at);

CREATE TABLE sessions (
    id_digest BYTEA PRIMARY KEY CHECK (octet_length(id_digest) = 32),
    data JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    CHECK (expires_at > created_at),
    CHECK (octet_length(data::text) <= 65536)
);

CREATE INDEX idx_sessions__expires_at ON sessions (expires_at);

CREATE TABLE appauth (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT UNIQUE NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 128),
    description TEXT CHECK (octet_length(description) <= 1024),
    meta JSONB NOT NULL DEFAULT '{}',
    audience TEXT NOT NULL CHECK (octet_length(audience) BETWEEN 1 AND 256),
    tenant_id TEXT CHECK (octet_length(tenant_id) BETWEEN 1 AND 256),
    scopes TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL,
    disabled_at TIMESTAMPTZ,
    CHECK (cardinality(scopes) <= 64),
    CHECK (octet_length(meta::text) <= 16384)
);

CREATE TABLE appauth_credentials (
    id UUID PRIMARY KEY,
    app_id UUID NOT NULL REFERENCES appauth(id),
    token_digest BYTEA UNIQUE NOT NULL CHECK (octet_length(token_digest) = 32),
    digest_algorithm TEXT NOT NULL CHECK (digest_algorithm = 'sha256-v1'),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at IS NULL OR expires_at > created_at)
);

CREATE INDEX idx_appauth_credentials__app_id ON appauth_credentials (app_id);
