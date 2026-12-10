# WebAuthn Passkeys

This specification defines the phishing-resistant WebAuthn passkey ceremony engine (`passkey.ceremony`) and the passkey ceremony and credential storage layer (`passkey.storage`) implemented in `src/passkey.rs`.

## Ceremony Engine (`passkey.ceremony`)

> [spec:trapezia:def:passkey.ceremony]
> `PasskeyService<C, P, K = SystemClock>` orchestrates WebAuthn registration, authentication, and passkey management over a `CeremonyStore` (`C`), a `PasskeyStore` (`P`), and a `Clock` (`K`, defaulting to `SystemClock` returning `Utc::now()`).
> `PasskeyConfig` carries the Relying Party identifier (`rp_id`), display name (`rp_name`), primary origin (`primary_origin`), optional `additional_origins`, `ceremony_ttl` (default 5 minutes), and `authenticator_timeout` (default 300 seconds), with builder methods `add_allowed_origin`, `ceremony_ttl`, and `authenticator_timeout`.
> `PasskeyId` is a `uuid::Uuid` newtype identifying a stored passkey, and `CeremonyKind` distinguishes `Registration` (`"registration"`) from `Authentication` (`"authentication"`).

> [spec:trapezia:def:passkey.ceremony.artifacts]
> The ceremony engine defines the following boundary types:
> - `CeremonyBinding`: an opaque 32-byte SHA-256 digest of a server-authenticated browser or session binding value.
> - `CeremonyToken`: a `secrecy::Secret<String>` wrapper exposing the encoded bearer token only via `expose_secret()`.
> - `RegistrationStart` and `AuthenticationStart`: ceremony start outputs containing `ceremony_token`, WebAuthn challenge `options` (`CreationChallengeResponse` / `RequestChallengeResponse`), and `expires_at`.
> - `PasskeySummary`: non-secret credential metadata (`id`, `label`, `created_at`, `last_used_at`).
> - `AuthenticatedUser`: verified authentication result exposing `user_id()`, `passkey_id()`, and `authenticated_at()`.
> - `Error`: the module error enum with variants `InvalidConfiguration`, `InvalidBinding`, `InvalidLabel`, `RegistrationFailed`, `AuthenticationFailed`, `LastPasskey`, `InvalidState`, and `Store`.

> [spec:trapezia:req:passkey.ceremony.config]
> `PasskeyConfig::build` (invoked by `PasskeyService::new` and `PasskeyService::with_clock`) MUST reject invalid configurations with `Error::InvalidConfiguration` when any of the following holds:
> - `ceremony_ttl.num_seconds()` is outside the inclusive range `60..=900` (1 to 15 minutes);
> - `rp_name` is empty or exceeds 256 UTF-8 bytes;
> - `primary_origin` or any entry in `additional_origins` is not an exact HTTPS origin (`scheme == "https"`, host present, empty username, no password, path equal to `"/"`, no query, and no fragment);
> - `WebauthnBuilder` rejects the RP ID, primary origin, or any appended allowed origin.

> [spec:trapezia:syn:passkey.ceremony.inputs]
> Ceremony inputs follow these well-formedness and length bounds:
> - A ceremony bearer token accepted by `token_hash` is an ASCII string of exactly 43 characters that decodes under URL-safe unpadded Base64 (`URL_SAFE_NO_PAD`) to exactly 32 raw bytes, producing the 32-byte SHA-256 digest of those raw bytes.
> - A raw binding passed to `CeremonyBinding::new` is between 16 and 1,024 bytes inclusive; inputs outside that range yield `Error::InvalidBinding`.
> - A passkey label passed to `validate_label` is either `None` or `Some(s)` with `1 <= s.len() <= 128` UTF-8 bytes; empty or longer labels yield `Error::InvalidLabel`.
> - Registration `username` and `display_name` values passed to `validate_account_name` are `1..=256` UTF-8 bytes; empty or longer values yield `Error::RegistrationFailed`.

> [spec:trapezia:req:passkey.ceremony.secrets+1]
> When starting a ceremony, `PasskeyService` MUST generate 32 random token bytes from the operating system's random number generator (`rand::rngs::SysRng`), encode them with `URL_SAFE_NO_PAD` inside `CeremonyToken`, and persist only the SHA-256 digests (`token_hash` of the 32 raw token bytes and `binding_hash` from `CeremonyBinding`) to the `CeremonyStore`.
> `Debug` implementations for `CeremonyBinding`, `CeremonyToken`, `RegistrationStart`, and `AuthenticationStart` MUST NOT expose raw bindings, bearer tokens, or WebAuthn challenge options (`CeremonyBinding` formats as `CeremonyBinding([REDACTED])`; `RegistrationStart` and `AuthenticationStart` format `ceremony_token` and `options` as `"[REDACTED]"`).

> [spec:trapezia:req:passkey.ceremony.state-codec]
> Serialized ceremony state and persisted WebAuthn `Passkey` credentials MUST be JSON-encoded at `SERIALIZATION_FORMAT = 1` and MUST NOT exceed 131,072 bytes (`128 * 1024`).
> `encode_state`, `decode_state`, and `decode_passkey` MUST return `Error::InvalidState` on format-version mismatch, payload sizes over 131,072 bytes, or JSON serialization/deserialization errors.
> `decode_passkey` MUST additionally verify that the decoded `Passkey::cred_id()` bytes match `StoredPasskey::credential_id`, returning `Error::InvalidState` on mismatch.

> [spec:trapezia:req:passkey.ceremony.registration]
> `PasskeyService::start_registration` MUST validate `username` and `display_name`, provision or fetch the user's WebAuthn handle via `PasskeyStore::ensure_user_handle`, decode all active passkeys for `user_id` to build WebAuthn `exclude_credentials` (`None` if the user has no active passkeys), start WebAuthn registration, and store a `CeremonyKind::Registration` ceremony expiring at `clock.now() + ceremony_ttl`.
> `PasskeyService::finish_registration` MUST validate `label` before consuming the ceremony token, atomically consume the `CeremonyKind::Registration` ceremony matching `(token_hash, binding, now)`, verify the `RegisterPublicKeyCredential` against the stored `PasskeyRegistration` state (enforcing RP ID, configured HTTPS origins, and challenge), persist the new credential under `ceremony.user_id` with a fresh UUIDv4 `PasskeyId` and `created_at = now`, and emit a `tracing::info!` audit event on target `"trapezia::audit"` with `event = "passkey_registered"`, `user_id`, and `passkey_id`.
> Malformed tokens, missing/expired/replayed/mismatched ceremonies, and WebAuthn registration verification failures MUST collapse to `Error::RegistrationFailed`, while `Error::InvalidLabel`, `Error::InvalidState`, and `Error::Store` propagate unchanged.

> [spec:trapezia:req:passkey.ceremony.authentication]
> `PasskeyService::start_authentication` MUST load `active_passkeys(user_id)` and return `Error::AuthenticationFailed` when the user has no active passkeys; otherwise it MUST decode all active passkeys, start WebAuthn authentication, and store a `CeremonyKind::Authentication` ceremony expiring at `clock.now() + ceremony_ttl`.
> `PasskeyService::finish_authentication` MUST atomically consume the `CeremonyKind::Authentication` ceremony matching `(token_hash, binding, now)`, verify the `PublicKeyCredential` against the stored `PasskeyAuthentication` state, and update the matching active credential in up to 3 optimistic-concurrency attempts (`CREDENTIAL_UPDATE_ATTEMPTS = 3`): in each attempt it MUST reload `active_passkey(ceremony.user_id, result.cred_id())`, apply `passkey.update_credential(&result)` (failing with `Error::AuthenticationFailed` if `None` or if `result.needs_update()` is true without a change), and persist via `PasskeyStore::update_passkey` using `record.row_version`.
> `finish_authentication` MUST return `AuthenticatedUser` and emit a `tracing::info!` audit event on target `"trapezia::audit"` with `event = "passkey_authenticated"`, `user_id`, and `passkey_id` only after `update_passkey` succeeds; exhausted retries, missing/expired/replayed/mismatched ceremonies, and WebAuthn verification failures MUST return `Error::AuthenticationFailed`, while `Error::InvalidState` and `Error::Store` propagate unchanged.

## Ceremony & Credential Storage (`passkey.storage`)

> [spec:trapezia:def:passkey.store]
> Storage is abstracted by two async traits:
> - `CeremonyStore` (`insert_ceremony`, `take_ceremony`, `clear_expired_ceremonies`) for short-lived, single-use ceremony state.
> - `PasskeyStore` (`ensure_user_handle`, `active_passkeys`, `active_passkey`, `insert_passkey`, `update_passkey`, `list_passkeys`, `rename_passkey`, `revoke_passkey`) for durable user handles and WebAuthn credentials.
> `RevocationOutcome` enumerates the outcomes of `PasskeyStore::revoke_passkey`: `Revoked`, `NotFound`, and `LastPasskey`.

> [spec:trapezia:def:passkey.store.records]
> Storage records carry ceremony and credential payloads across trait boundaries:
> - `NewCeremony` (`token_hash`, `kind`, `user_id`, `binding_hash`, `state_format`, `state`, `created_at`, `expires_at`) and `StoredCeremony` (`user_id`, `state_format`, `state`).
> - `NewPasskey` (`id`, `user_id`, `credential_id`, `credential_format`, `credential`, `label`, `created_at`) and `StoredPasskey` (adding `last_used_at` and `row_version`).

> [spec:trapezia:req:passkey.store.redaction]
> Custom `Debug` implementations on `NewCeremony`, `StoredCeremony`, `StoredPasskey`, and `NewPasskey` MUST redact sensitive ceremony and credential payloads as `"[REDACTED]"`: `token_hash`, `binding_hash`, and `state` on `NewCeremony`; `state` on `StoredCeremony`; and `credential_id` and `credential` on `StoredPasskey` and `NewPasskey`.

> [spec:trapezia:def:passkey.store.backends+1]
> Two built-in store implementations are provided:
> - `MemoryCeremonyStore`, an in-process `Arc<Mutex<HashMap<[u8; 32], NewCeremony>>>` implementing `CeremonyStore` with error type `MemoryCeremonyError` (`Poisoned`, `Duplicate`).
> - `PgPasskeys`, a PostgreSQL store wrapping `pgorm::DatabasePool` and implementing both `CeremonyStore` and `PasskeyStore` with error type `PgError(pgorm::Error)`.

> [spec:trapezia:req:passkey.store.ceremony-single-use]
> `CeremonyStore::take_ceremony(token_hash, kind, binding, now)` MUST atomically consume and return a stored ceremony at most once, succeeding only when `token_hash`, `kind`, `binding_hash`, and `expires_at > now` all match, and returning `Ok(None)` without removing a live ceremony whose `kind` or `binding_hash` does not match.
> `MemoryCeremonyStore` MUST reject duplicate `token_hash` inserts with `MemoryCeremonyError::Duplicate` and compare `binding_hash` in constant time via `subtle::ConstantTimeEq::ct_eq`.
> `PgPasskeys::take_ceremony` MUST perform atomic single-use consumption in a single SQL statement (`DELETE FROM <ceremonies_table> WHERE token_hash = $1 AND kind = $2 AND binding_hash = $3 AND expires_at > $4 RETURNING user_id, state_format, state`).
> `clear_expired_ceremonies(now)` MUST remove all ceremonies with `expires_at <= now` and return the number of rows removed.

> [spec:trapezia:req:passkey.store.credential-persistence]
> `PgPasskeys::new` MUST quote `accounts_table`, `passkeys_table`, and `ceremonies_table` using `crate::postgres::quote_identifier`.
> `PgPasskeys::ensure_user_handle` MUST idempotently provision a UUIDv4 `user_handle` per `user_id` inside a transaction (`INSERT ... ON CONFLICT (user_id) DO NOTHING` followed by `SELECT user_handle`) so existing handles are never overwritten.
> `PgPasskeys::insert_passkey` MUST initialize `row_version` to `0`, and `active_passkeys` / `active_passkey` MUST exclude rows with non-null `revoked_at` (with `active_passkeys` ordered by `created_at, id`).
> `PgPasskeys::update_passkey(id, expected_version, credential, used_at)` MUST update `credential`, `last_used_at`, and increment `row_version = row_version + 1` only when `id`, `row_version = expected_version`, and `revoked_at IS NULL` all match, returning `true` if and only if exactly one row was updated.

> [spec:trapezia:sem:passkey.store.listing-and-renaming]
> `PgPasskeys::list_passkeys(user_id)` returns `PasskeySummary` rows for `user_id` where `revoked_at IS NULL`, ordered by `created_at, id`, and `PasskeyService::list_passkeys` delegates directly to the store.
> `PgPasskeys::rename_passkey(user_id, id, label)` updates `label` only where `id`, `user_id`, and `revoked_at IS NULL` match, returning `true` when one row is updated and `false` otherwise; `PasskeyService::rename_passkey` validates `label` via `validate_label` before delegating to the store.

> [spec:trapezia:req:passkey.store.revocation]
> `PgPasskeys::revoke_passkey(user_id, id, revoked_at, allow_last)` MUST execute within a transaction serialized per user with `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))` on `user_id`.
> Under that lock, `PgPasskeys::revoke_passkey` MUST return `RevocationOutcome::NotFound` if the account does not exist or no active (`revoked_at IS NULL`) passkey matches `(id, user_id)`; when `allow_last` is `false`, it MUST count active passkeys for `user_id` and return `RevocationOutcome::LastPasskey` without modifying any row if the count is `<= 1`; otherwise it MUST soft-revoke the row by setting `revoked_at = $1` and incrementing `row_version = row_version + 1`, commit, and return `RevocationOutcome::Revoked` if one row was updated.
> `PasskeyService::revoke_passkey` MUST pass `allow_last = false` and `PasskeyService::revoke_passkey_after_recovery` MUST pass `allow_last = true`; on `RevocationOutcome::LastPasskey` the service MUST return `Err(Error::LastPasskey)`, on `NotFound` it MUST return `Ok(false)`, and on `Revoked` it MUST emit a `tracing::info!` audit event on target `"trapezia::audit"` with `event = "passkey_revoked"`, `user_id`, `passkey_id`, and `recovery_authorized = allow_last` and return `Ok(true)`.
