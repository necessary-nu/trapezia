---
id [dec:trapezia:postgres-session-digests]
epitome "Store PostgreSQL sessions under the SHA-256 digest of the session id, so that reading the table yields no usable session ids."
state @decided
decided_at "2026-12-10T12:00:00Z"
category @property
scope {
    elements ([arch:trapezia:session])
    rules (
        [spec:trapezia:def:session.postgres]
        [spec:trapezia:req:session.postgres.digest-storage]
        [spec:trapezia:req:session.postgres.lifecycle]
    )
}
author "brendan@necessary.nu"
alternatives (
    {
        option "Use the session UUID as the primary key, as the unused 0.4 sessions table did."
        rejected_because "A database read, a replica, or a backup would hand out live sessions."
    }
)
consequences {
    accepted (
        "The 0.4 sessions table is replaced. resources/postgres_sessions_v5_migration.sql refuses to run when that table holds rows."
        "The trapezia_session_runtime role may read, insert, and delete sessions, and update only expires_at."
        "Session data is capped at 16 KiB of JSON."
    )
    deferred (
        "PgSessions does not record when a session was created for callers. Applications that need an absolute session lifetime keep the issue time in session data."
    )
}
codifies (
    [spec:trapezia:req:session.postgres.digest-storage]
)
establishes ([arch:trapezia:session])
---

## Rationale

A session id is a bearer credential. `PgSessions` keys every row by the SHA-256 digest of the id's 16 bytes, so the table, its replicas, and its backups contain nothing a client could present. This matches how trapezia stores application credentials and passkey ceremony selectors.

Session ids are random UUIDv4 values with 122 random bits, enough to resist guessing without a slow hash. Expiry is enforced in every query rather than left to a cleanup job, and `clear_stale_sessions` only reclaims space.
