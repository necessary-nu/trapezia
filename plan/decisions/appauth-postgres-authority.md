---
id [dec:trapezia:appauth-postgres-authority]
epitome "Enforce PostgreSQL as the sole sealed authority for application credentials, split into read-only PgVerifier and write-only PgManager."
state @decided
decided_at "2026-12-05T03:00:00Z"
category @existence
scope {
    elements ([arch:trapezia:appauth])
    rules (
        [spec:trapezia:def:appauth.postgres]
        [spec:trapezia:req:appauth.postgres.verifier-lookup]
        [spec:trapezia:req:appauth.postgres.manager-writes]
        [spec:trapezia:def:appauth.policy.manager]
    )
}
author "brendan@necessary.nu"
alternatives (
    {
        option "Cache or fall back to Redis (legacy postgres_redis backend) or allow downstream-pluggable credential authorities."
        rejected_because "Redis TTLs are unsuitable as application-credential policy and a pluggable authority weakens the read/write separation and audit guarantees."
    }
)
consequences {
    accepted (
        "Request-serving processes hold only read-only PgVerifier privileges (trapezia_appauth_verifier), isolated from administrative PgManager privileges (trapezia_appauth_manager)."
        "AuthenticatedApp proofs are request-scoped and never cached; every request verifies against authoritative PostgreSQL state."
        "Legacy non-empty appauth tables fail closed during resources/postgres_appauth_v3_migration.sql so credentials are explicitly rotated rather than silently copied."
    )
    deferred (
        "Callers must configure pool-acquisition timeouts, PostgreSQL TLS verification, Authorization header caps, and service-boundary rate limiting."
    )
}
codifies (
    [spec:trapezia:def:appauth.postgres]
    [spec:trapezia:req:appauth.postgres.verifier-lookup]
    [spec:trapezia:req:appauth.postgres.manager-writes]
)
establishes ([arch:trapezia:appauth])
---

## Rationale

Application credentials have one sealed authority: PostgreSQL. Redis is not consulted and there is no compatibility fallback or downstream-pluggable authority. `PgVerifier` is read-only and used by request-serving processes; `PgManager` creates, rotates, revokes, and disables credentials using a separate administrative pool.

Applications and credentials are separate records. An application can have multiple overlapping credentials during rotation, and each credential can be revoked independently. Tokens use the versioned, fixed-size form `trapezia_app.v1.<credential UUID>.<256-bit secret>`. The complete token is returned only when a credential is created; PostgreSQL stores only its SHA-256 digest.

`Authenticator` is the only type that evaluates the digest, application state, credential expiry, revocation, audience, tenant, and required scopes or constructs an `AuthenticatedApp`. That result is request-scoped and must not be cached. Lifecycle operations and authentication decisions emit structured events under the `trapezia::audit` tracing target without tokens or digests.

Redis TTLs remain appropriate for Redis-authoritative sessions and magic links, not for application-credential policy. The migration in `resources/postgres_appauth_v3_migration.sql` succeeds only when the legacy table is empty; it fails closed if credentials exist so they can be explicitly rotated rather than silently copied.
