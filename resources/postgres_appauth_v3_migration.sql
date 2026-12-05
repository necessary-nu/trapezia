BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM appauth LIMIT 1) THEN
        RAISE EXCEPTION
            'appauth contains legacy credentials; rotate them before applying this migration';
    END IF;
END;
$$;

DROP TABLE appauth;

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

COMMIT;
