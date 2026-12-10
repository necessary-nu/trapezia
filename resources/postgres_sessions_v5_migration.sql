-- Replaces the 0.4 sessions table, which keyed rows by the session id itself, with one keyed by
-- the id's SHA-256 digest. Refuses to run while the old table holds sessions, because their ids
-- cannot be converted without exposing them; expire them first.
BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM sessions LIMIT 1) THEN
        RAISE EXCEPTION
            'sessions contains 0.4 sessions; expire them before applying this migration';
    END IF;
END;
$$;

DROP TABLE sessions;

CREATE TABLE sessions (
    id_digest BYTEA PRIMARY KEY CHECK (octet_length(id_digest) = 32),
    data JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    CHECK (expires_at > created_at),
    CHECK (octet_length(data::text) <= 65536)
);

CREATE INDEX idx_sessions__expires_at ON sessions (expires_at);

COMMIT;
