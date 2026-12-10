# Session Specification

This document specifies the `session` module (`src/session.rs`, `src/session/memory.rs`, `src/session/redis.rs`, and `src/session/postgres.rs`), covering the backend trait, identifier types, and the in-memory, Redis, and PostgreSQL session store implementations.

## Core Session Backend and Identifiers

> [spec:trapezia:def:session.backend+1]
> The `session` module defines the `Send + Sync` asynchronous trait
> `SessionBackend` with associated types `Error`, `Session`, and
> `SessionData`, and four lifecycle operations: `new_session`, `session`,
> `clear_stale_sessions`, and `expire`. It also defines the `uuid::Uuid`
> newtypes `SessionId` and `PasswordResetId` (with `Copy`, `serde`, and
> `pgorm` `ValueType`/`ToSql`/`FromSql` support).

> [spec:trapezia:sem:session.backend.identifiers]
> `SessionId::new` and `PasswordResetId::new` (as well as their `Default`
> implementations) allocate random UUIDv4 values. `SessionId` formats via
> `Display` using its inner `Uuid` representation, converts infallibly
> from `uuid::Uuid`, and parses `&str` and `String` values via
> `uuid::Uuid::parse_str`, returning `uuid::Error` when the input is not a
> valid UUID.

## In-Memory Session Backend

> [spec:trapezia:def:session.memory]
> The `session::memory` module defines an in-memory `SessionBackend`
> implementation `Backend<U>` backed by `RwLock<HashMap<SessionId,
> Session<U>>>` (with `Default` creating an empty store), the cloneable
> `Session<D>` record (`id`, `data`, `expires_at`), and the `Error` enum
> with variants `NotFound` and `LockPoisoned`.

> [spec:trapezia:req:session.memory.lifecycle]
> `session::memory::Session<D>`'s `Debug` implementation MUST redact `id`
> and `data` as `"[REDACTED]"` while printing `expires_at`.
>
> `Backend::new_session` MUST allocate a new `SessionId` and insert the
> resulting session into the map. `Backend::session` MUST return
> `Error::NotFound` when the session ID is absent or when `Utc::now() >=
> session.expires_at` (removing expired entries on lookup). When
> `extend_expiry` is `Some(next)`, `Backend::session` MUST remove the
> session and return `Error::NotFound` if `next <= now`, and MUST update
> `expires_at` to `next` and persist the modified session in the map if
> `next > now`.
>
> `Backend::clear_stale_sessions` MUST remove all entries with
> `Utc::now() >= expires_at`, `Backend::expire` MUST remove the target
> session ID, and any poisoned `RwLock` access MUST return
> `Error::LockPoisoned`.

## Redis Session Backend

> [spec:trapezia:def:session.redis]
> Under the `redis` Cargo feature, the `session::redis` module defines
> `Backend<D>` wrapping a `deadpool_redis::Pool` (constructible via
> `Backend::new` using the Tokio runtime or `Backend::with_pool`), the
> serializable `Session<D>` record (`id`, `data`, `expires_at`), the `Ttl`
> enum (`Seconds(u64)`, `NoExpiry`, `NotFound`, `Invalid`) decoded from
> Redis integer TTL responses (`>= 0`, `-1`, `-2`, and `< -2`), and the
> `Error` enum (`Pool`, `Redis`, `Json`, `KeyNotFound`, `MissingTtl`,
> `InvalidTtl`).

> [spec:trapezia:req:session.redis.persistence]
> `session::redis::Session<D>`'s `Debug` implementation MUST redact `id`
> and `data` as `"[REDACTED]"` while printing `expires_at`.
>
> `Backend::new_session` MUST store JSON-serialized `SessionData` under
> the Redis key `trapezia/session/<SessionId>` with Unix-timestamp
> expiration via `SET ... EXAT <expires_at.timestamp()>`.
> `Backend::session` MUST fetch the value and remaining TTL in an atomic
> Redis pipeline (`GETEX <key> EXAT <expiry.timestamp()>` plus `TTL` when
> `extend_expiry` is `Some`, or `GET <key>` plus `TTL` when `None`), MUST
> map `Ttl::NoExpiry` to `Error::MissingTtl`, `Ttl::NotFound` or an absent
> value to `Error::KeyNotFound`, and `Ttl::Invalid` or TTL conversion
> overflow to `Error::InvalidTtl`, and MUST deserialize the JSON payload
> with `expires_at` derived from `Utc::now() + Duration::seconds(ttl)`.
>
> `Backend::expire` MUST delete `trapezia/session/<SessionId>` via `DEL`,
> and `Backend::clear_stale_sessions` MUST return `Ok(())` as a no-op
> because Redis handles key expiration.

## PostgreSQL Session Backend

> [spec:trapezia:def:session.postgres]
> The `session::postgres` module defines `Backend<D>`, re-exported as `session::PgSessions<D>`: a `SessionBackend` over a `pgorm::DatabasePool` and a table name quoted with `crate::postgres::quote_identifier` (`Backend::new(pool, table_name)`). It also defines the `Session<D>` record (`id`, `data`, `expires_at`) and the `Error` enum (`Pgorm`, `Json`, `NotFound`, `InvalidExpiry`, `DataTooLarge`).

> [spec:trapezia:req:session.postgres.digest-storage]
> `PgSessions` MUST NOT store a `SessionId`. It MUST key each row by `id_digest`, the SHA-256 digest of the id's 16 UUID bytes, and MUST read, extend, and delete sessions only by that digest. The `Debug` output of `session::postgres::Session<D>` MUST show `id` and `data` as `[REDACTED]` and print `expires_at`.

> [spec:trapezia:req:session.postgres.lifecycle]
> `Backend::new_session(data, expires_at)` MUST return `Error::InvalidExpiry` when `expires_at <= now`, and `Error::DataTooLarge` when `data` serializes to more than 16,384 bytes of JSON. Otherwise it MUST insert `id_digest`, `data`, `created_at = now`, and `expires_at` for a fresh `SessionId::new()`.
>
> `Backend::session(id, None)` MUST return the session only when `expires_at > now`, else `Error::NotFound`. `Backend::session(id, Some(next))` MUST delete the session and return `Error::NotFound` when `next <= now`. Otherwise it MUST set `expires_at = next` in one `UPDATE ... WHERE id_digest = $1 AND expires_at > $3 RETURNING data, expires_at`, and return `Error::NotFound` when no row matched.
>
> `Backend::expire(id)` MUST delete the session with the id's digest. `Backend::clear_stale_sessions` MUST delete every session with `expires_at <= now`.
