# Application Authentication (`appauth`)

This specification defines machine-to-machine application authentication, typed authorization policies, credential lifecycle management, and the role-separated PostgreSQL authority implemented in `src/appauth/mod.rs` and `src/appauth/postgres.rs`.

## Tokens and Verification

> [spec:trapezia:def:appauth.token]
> An application authentication credential consists of an `AppAuth` record (identified by `AppAuthId` with `name`, optional `description`, JSON `meta`, `Authorization`, `created_at`, and optional `disabled_at`), one or more `AppCredential` records (identified by `CredentialId` with `app_id`, `created_at`, `Expiry`, and optional `revoked_at`), an opaque `AppAuthToken` wrapping a `Secret<String>`, and a 32-byte `TokenDigest`. `Authenticator<V, C>` verifies presented tokens against a `CredentialVerifier` and `Clock` (defaulting to `SystemClock`), returning either a `#[must_use]` request-scoped `AuthenticatedApp` proof (`id`, `credential_id`, `authenticated_at`, `valid_until`, `authorization`) or an `AuthenticationError` (`Authority`, `InvalidCredential`, `AccessDenied`).

> [spec:trapezia:syn:appauth.token.wire-format+1]
> A well-formed v1 application token is an ASCII string of exactly 96 bytes (`TOKEN_BYTES`) with four dot-separated segments `trapezia_app.v1.<credential_id>.<secret>`, where `<credential_id>` is a 36-byte hyphenated UUID and `<secret>` is the canonical 43-character unpadded URL-safe Base64 encoding of 32 cryptographically random bytes from the operating system's random number generator (`rand::rngs::SysRng`).

> [spec:trapezia:req:appauth.token.bounded-parse]
> `AppAuthToken::parse` MUST reject any input whose byte length does not equal `TOKEN_BYTES` (96) or that contains non-ASCII bytes before performing UUID parsing, Base64 decoding, or verifier lookup. It MUST also verify the 36-byte UUID segment length, the 43-byte secret segment length with no trailing segments, and canonical Base64 encoding (re-encoding the decoded 32 bytes with `URL_SAFE_NO_PAD` equals the supplied `<secret>` segment).

> [spec:trapezia:req:appauth.token.digest-verify]
> Presented credential secrets MUST be verified by computing the SHA-256 digest of the decoded 32-byte secret (`TokenDigest::from_secret`) and comparing it to the stored `TokenDigest` in constant time (`ConstantTimeEq::ct_eq`). Malformed tokens, unknown credential identifiers, and mismatched secrets MUST all return the single public error variant `AuthenticationError::InvalidCredential`.

> [spec:trapezia:req:appauth.token.secret-redaction]
> `AppAuthToken` MUST wrap the plaintext token string in `secrecy::Secret<String>` and require an explicit `expose_secret()` call to read it. `Debug` implementations for `AppAuthToken`, `TokenDigest`, and `StoredCredential` MUST redact token and digest material as `[REDACTED]`, and `Debug` implementations for `AppAuth` and `NewAppAuth` MUST redact `description` (when present) and `meta` as `[REDACTED]`.

> [spec:trapezia:req:appauth.token.active-state]
> `Authenticator::authenticate` MUST deny authentication with `AuthenticationError::InvalidCredential` when the credential is expired at the current `Clock::now()` instant (`Expiry::At(t)` with `t <= now`), when `credential.revoked_at` is `Some`, or when `app_auth.disabled_at` is `Some`. `StoredCredential::authenticate` MUST evaluate the constant-time digest comparison together with these active-state checks before succeeding.

## Access Policy and Credential Lifecycle

> [spec:trapezia:def:appauth.policy]
> Application authorization is modeled by validated `Audience`, `TenantId`, and `Scope` wrapper types composed into `Authorization` (an application's granted `audience`, optional `tenant`, and ordered `BTreeSet<Scope>`) and `AccessPolicy` (a resource's required `audience`, optional `tenant`, and ordered `required_scopes`). Validation failures across authorization components and application creation inputs are represented by `ValidationError` (`InvalidName`, `DescriptionTooLong`, `MetadataTooLarge`, `InvalidAuthorizationComponent`, `TooManyScopes`).

> [spec:trapezia:req:appauth.policy.evaluation]
> After credential authentication succeeds, `Authenticator::authenticate` MUST evaluate `Authorization::permits(policy)`, permitting access only when `authorization.audience == policy.audience`, `authorization.tenant == policy.tenant` (exact `Option<TenantId>` equality), and every scope in `policy.required_scopes` is contained in `authorization.scopes`. Any policy mismatch MUST fail with `AuthenticationError::AccessDenied` rather than `AuthenticationError::InvalidCredential`.

> [spec:trapezia:req:appauth.policy.input-bounds]
> Input constructors MUST enforce byte-length, cardinality, and character bounds before persistence: `Audience::new`, `TenantId::new`, and `Scope::new` MUST reject empty strings, strings exceeding 256 bytes, or strings containing Unicode control characters (`InvalidAuthorizationComponent`); `Authorization::add_scope` and `AccessPolicy::require_scope` MUST reject sets exceeding 64 distinct scopes (`TooManyScopes`); `NewAppAuth::new` MUST reject empty names, names exceeding 128 bytes, or names containing control characters (`InvalidName`); `NewAppAuth::with_description` MUST reject descriptions exceeding 1,024 bytes (`DescriptionTooLong`); and `NewAppAuth::with_meta` MUST reject JSON values whose serialized byte length exceeds 16,384 bytes (`MetadataTooLarge`).

> [spec:trapezia:def:appauth.policy.manager]
> Credential lifecycle management is provided by `CredentialManager<M, C>` over a sealed `CredentialManagerAuthority` and `Clock` (defaulting to `SystemClock`), exposing `create` (taking `NewAppAuth` and returning `CreatedAppAuth`), `rotate` (returning `CreatedCredential`), `revoke`, and `disable_application`, with failures reported through `ManagementError` (`Authority`, `InvalidExpiry`, `ApplicationUnavailable`, `Entropy`). The `CredentialVerifier` and `CredentialManagerAuthority` traits are sealed under `sealed::Verifier` and `sealed::Manager` to enforce role separation.

> [spec:trapezia:req:appauth.policy.future-expiry]
> `CredentialManager::create` and `CredentialManager::rotate` MUST reject any `Expiry::At(t)` where `t <= self.clock.now()` with `ManagementError::InvalidExpiry` before generating token material or invoking the backing authority. `Expiry::Never` and timestamps strictly greater than `now` are accepted.

> [spec:trapezia:sem:appauth.policy.lifecycle]
> `CredentialManager::create` generates UUIDv4 identifiers for the application and initial credential, persists only the SHA-256 `TokenDigest`, and returns the plaintext `AppAuthToken` once in `CreatedAppAuth`. `CredentialManager::rotate` inserts an additional active credential for the target application without revoking existing credentials so old and new tokens overlap until explicitly revoked, returning `ManagementError::ApplicationUnavailable` when the backing authority reports the application is missing or disabled. `CredentialManager::revoke` records revocation for a single credential at `clock.now()`, and `CredentialManager::disable_application` records disablement for the application at `clock.now()`, invalidating every credential owned by that application.

## PostgreSQL Authority

> [spec:trapezia:def:appauth.postgres+1]
> The PostgreSQL authority separates database capabilities into two role-scoped handles over `quote_identifier`-escaped table names: `postgres::Verifier` (re-exported as `PgVerifier`) over `pgorm::ReadOnlyPool`, implementing only `CredentialVerifier` for read-only request-serving processes, and `postgres::Manager` (re-exported as `PgManager`) over `pgorm::DatabasePool`, implementing only `CredentialManagerAuthority` for administrative lifecycle processes. Storage and row-decoding errors are represented by `postgres::Error` (`Pgorm`, `InvalidTokenDigest`, `InvalidDigestAlgorithm`, `InvalidAuthorization`, `InvalidTimestamp`).

> [spec:trapezia:req:appauth.postgres.verifier-lookup]
> `Verifier::find` MUST execute a read-only `INNER JOIN` query across the quoted credentials and applications tables filtered by `c.id = $1` with `LIMIT 1`, issuing no database writes. When decoding a returned row, `stored_credential_from_row` MUST reject any `digest_algorithm` other than `"sha256-v1"` (`Error::InvalidDigestAlgorithm`), any `token_digest` whose length is not 32 bytes (`Error::InvalidTokenDigest`), and any stored `audience`, `tenant_id`, or `scopes` failing `Authorization::from_stored` (`Error::InvalidAuthorization`).

> [spec:trapezia:req:appauth.postgres.manager-writes]
> `Manager::insert_application` MUST insert the application row and its initial credential row atomically within a single PostgreSQL transaction, persisting only the 32-byte `token_digest` with `digest_algorithm = 'sha256-v1'` and never storing plaintext tokens. `Manager::insert_credential` MUST insert a rotated credential with `digest_algorithm = 'sha256-v1'` only when the application exists and `disabled_at IS NULL`, returning `Ok(true)` if and only if one row is inserted. `Manager::revoke_credential` and `Manager::disable_application` MUST preserve any existing `revoked_at` or `disabled_at` timestamp via `COALESCE` and return `Ok(true)` if and only if one row is affected.
