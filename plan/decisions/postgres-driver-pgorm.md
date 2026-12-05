---
id [dec:trapezia:postgres-driver-pgorm]
epitome "Replace sqlx with pgorm (jiff 1.1, ReadOnlyPool for PgVerifier, DatabasePool for writers, closure transactions, pgorm ValueType/ToSql/FromSql on newtypes)."
state @decided
decided_at "2026-12-05T03:10:00Z"
category @executive
scope {
    elements (
        [arch:trapezia:foundation]
        [arch:trapezia:identity]
        [arch:trapezia:appauth]
        [arch:trapezia:passkey]
        [arch:trapezia:session]
    )
    rules (
        [spec:trapezia:def:session.backend]
        [spec:trapezia:def:user.identity]
        [spec:trapezia:req:user.identity.pg-persistence]
        [spec:trapezia:req:password.store.verify]
        [spec:trapezia:def:appauth.postgres]
        [spec:trapezia:def:passkey.store.backends]
    )
}
author "brendan@necessary.nu"
alternatives (
    {
        option "Stay on sqlx 0.9 with tls-rustls-ring-webpki."
        rejected_because "Keeps ring-only TLS (blocking aws-lc-rs hybrid ML-KEM KEX), lacks compile-time ReadOnlyPool separation for PgVerifier, and diverges from the necessary-nu pgorm ecosystem."
    }
    {
        option "Migrate all of trapezia's public API from chrono to jiff simultaneously."
        rejected_because "Broader public API break across session, strategy, appauth, and passkey than needed for the PostgreSQL driver port; converting chrono::DateTime<Utc> <-> jiff::Timestamp at the PG boundary contains the churn while tracking chrono retirement separately."
    }
)
consequences {
    accepted (
        "PgVerifier takes pgorm::ReadOnlyPool for compile-time read-only enforcement; PgUsers, PgPasswords, PgManager, and PgPasskeys take pgorm::DatabasePool."
        "Transactions use pgorm closure-scoped Transact::transaction(&mut conn, async |tx| ...) with DatabaseTransaction<'a> passed into transactional store methods."
        "Timestamps convert cleanly between chrono::DateTime<Utc> and jiff 1.1 Timestamp at the PostgreSQL store boundary."
        "Newtypes (UserId, AppAuthId, CredentialId, PasskeyId, SessionId, PasswordResetId, AsciiUsername, EmailUsername) drop sqlx derives and implement pgorm ValueType + ToSql/FromSql (validating FromSql on usernames)."
        "pgorm is pinned by git rev and allowlisted in deny.toml alongside its transitive necessary-nu git crates (pgsql-rs, prql) and licenses."
    )
    deferred (
        "Replacing chrono across trapezia's non-Postgres public API can follow as a dedicated breaking release."
    )
}
edges {
    requires (
        [dec:trapezia:identity-credential-split]
        [dec:trapezia:appauth-postgres-authority]
        [dec:trapezia:passkey-server-side-ceremonies]
    )
    enables ([dec:trapezia:pqc-transition-strategy])
}
codifies (
    [spec:trapezia:def:session.backend]
    [spec:trapezia:def:user.identity]
    [spec:trapezia:req:user.identity.pg-persistence]
    [spec:trapezia:req:password.store.verify]
    [spec:trapezia:def:appauth.postgres]
    [spec:trapezia:def:passkey.store.backends]
)
establishes (
    [arch:trapezia:foundation]
    [arch:trapezia:identity]
    [arch:trapezia:appauth]
    [arch:trapezia:passkey]
    [arch:trapezia:session]
)
---

## Rationale

`trapezia` replaces `sqlx` with `pgorm` (pinned to `https://github.com/necessary-nu/pgorm` with `jiff` 1.1) for all PostgreSQL storage (`PgUsers`, `PgPasswords`, `PgVerifier`, `PgManager`, `PgPasskeys`).

Key properties of this architecture:
1. **Compile-time read-only separation**: `appauth::postgres::Verifier` (`PgVerifier`) accepts `pgorm::ReadOnlyPool` rather than a writable pool, reinforcing `dec:trapezia:appauth-postgres-authority` at the Rust type level as well as the PostgreSQL role level.
2. **Closure-scoped transactions**: `pgorm` forbids imperative `begin()`/`commit()` handles; internal multi-statement operations use `conn.transaction(async |tx| ...)` so rollback on error is guaranteed, while `UserStoreTransactional` and `PasswordStoreTransactional` accept `&mut DatabaseTransaction<'a>` from a caller's transaction closure.
3. **Jiff 1.1 boundary conversion**: `pgorm` uses `jiff` 1.1 (`postgres-types/with-jiff-1`). `trapezia` converts `chrono::DateTime<Utc>` <-> `jiff::Timestamp` at the PostgreSQL boundary to keep the public API stable across non-Postgres modules.
4. **PostgreSQL newtype ergonomics**: `UserId`, `AppAuthId`, `CredentialId`, `PasskeyId`, `SessionId`, `PasswordResetId`, `AsciiUsername`, and `EmailUsername` drop `sqlx` derives and provide `pgorm::ValueType` + `pgorm::types::{ToSql, FromSql}` (with `FromStr` validation preserved in `FromSql` for `AsciiUsername` and `EmailUsername`).
5. **PQC TLS readiness**: `pgorm-driver-rustls` provides `aws-lc-rs` support so PostgreSQL connections can negotiate hybrid `X25519MLKEM768` key exchange under `dec:trapezia:pqc-transition-strategy`.
