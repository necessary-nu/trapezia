# Authentication Strategies Specification

This document specifies the `strategy` module (`src/strategy/mod.rs`, `src/strategy/password.rs`, `src/strategy/magic_link.rs`, and `src/strategy/bankid.rs`), covering password hashing, keyed HMAC magic links, and BankID authentication and signing.

## Password Hashing Strategy

> [spec:trapezia:def:password.strategy]
> The `strategy::password` module defines the `Send + Sync` trait
> `Strategy` with methods `generate_password_hash` and `verify_password`,
> its `Argon2idStrategy` implementation configured with a
> `Secret<Vec<u8>>` pepper and Argon2id cost parameters (`memory_mib`,
> `iteration_count`, `parallelism_degree`), the `strategy::password::Error`
> enum (`PepperTooWeak`, `MemoryUseTooWeak`, `MemoryUseTooLarge`,
> `IterationTooWeak`, `ParallelismTooWeak`, `PasswordTooShort`,
> `PasswordTooLong`, `Strategy`), and `argon2id::Error::Argon2PasswordHash`.

> [spec:trapezia:req:password.strategy.parameters]
> `Argon2idStrategy::new` MUST enforce minimum parameter floors and reject
> a pepper shorter than 32 bytes with `Error::PepperTooWeak`, `memory_mib
> < 19` with `Error::MemoryUseTooWeak`, `iteration_count < 2` with
> `Error::IterationTooWeak`, and `parallelism_degree < 1` with
> `Error::ParallelismTooWeak`.
>
> When constructing the Argon2id instance, converting `memory_mib` to KiB
> via `checked_mul(1024)` MUST fail with `Error::MemoryUseTooLarge` on
> `u32` overflow. `Argon2idStrategy`'s `Debug` implementation MUST redact
> `pepper` as `"[REDACTED]"` while exposing `memory_mib`,
> `iteration_count`, and `parallelism_degree`.

> [spec:trapezia:req:password.strategy.input-bounds]
> Both `generate_password_hash` and `verify_password` MUST reject password
> inputs exceeding `1_024` UTF-8 bytes (`MAX_PASSWORD_BYTES`) with
> `Error::PasswordTooLong` before parsing any hash or invoking Argon2.
> `generate_password_hash` MUST additionally reject inputs containing
> fewer than 8 Unicode scalar values (`input.chars().count() < 8`) with
> `Error::PasswordTooShort`, counting characters rather than UTF-8 byte
> length.

> [spec:trapezia:req:password.strategy.hashing]
> `Argon2idStrategy::generate_password_hash` MUST generate a fresh random
> `SaltString` using `rand::thread_rng()`, hash `input.as_bytes()` with an
> Argon2id instance keyed by the configured pepper via
> `Argon2::new_with_secret`, and return the PHC string wrapped in
> `Secret<String>`.
>
> `Argon2idStrategy::verify_password` MUST parse `hash` with
> `PasswordHash::new` (mapping parse failures to `Error::Strategy`) and
> verify `input.as_bytes()` with the same peppered Argon2id instance,
> returning `Ok(true)` on match, `Ok(false)` specifically on
> `argon2::password_hash::Error::Password`, and `Err(Error::Strategy)` on
> any other verification error.

## Magic-Link Strategy

> [spec:trapezia:def:magic-link.strategy]
> The `strategy::magic_link` module defines `MagicLinkStrategy<S, G>` and
> its `Config<S, G>`, the `MagicLink` token pair (`identity_key`,
> `identity_secret`) with `expose_secret` and `identity_key` accessors,
> the `MagicLinkVerificationKey` newtype and `ConfigurationError`, the
> `MagicLinkGenerator` trait with `UuidSecret` and `NumericSecret`
> implementations, the `MagicLinkSession: SessionBackend` trait
> (`store_magic_link`, `verify_magic_link`, `consume_magic_link`), and the
> `MagicLinkPayload<D>` storage envelope.

> [spec:trapezia:req:magic-link.strategy.key-and-redaction]
> `MagicLinkVerificationKey::new` MUST reject verification keys shorter
> than 32 bytes (`MIN_HMAC_KEY_BYTES`) with
> `ConfigurationError::VerificationKeyTooShort`.
> `MagicLinkVerificationKey`'s `Debug` implementation MUST render as
> `MagicLinkVerificationKey([REDACTED])`, and `MagicLink`'s `Debug`
> implementation MUST redact both `identity_secret` and `identity_key` as
> `"[REDACTED]"`.

> [spec:trapezia:req:magic-link.strategy.hmac-storage]
> `MagicLinkStrategy` MUST compute the verification tag as HMAC-SHA256
> keyed by `MagicLinkVerificationKey` over `identity_secret.as_bytes()`
> encoded with URL-safe unpadded base64 (`URL_SAFE_NO_PAD`), and MUST pass
> only this `identity_secret_mac` — never the plaintext `identity_secret`
> — to `MagicLinkSession` storage, verification, and consumption methods.
>
> Under the `redis` feature, `session::redis::Backend::store_magic_link`
> MUST persist the JSON-serialized `MagicLinkPayload` under Redis key
> `trapezia/magic-link/<identity_key>` with `SET ... EXAT
> <expires_at.timestamp()>`, and `verify_magic_link` MUST compare both
> `identity_secret_mac` and `identity_key` against the stored payload
> using constant-time byte equality (`subtle::ConstantTimeEq`).

> [spec:trapezia:req:magic-link.strategy.consumption-and-lockout]
> Under the `redis` feature, when `verify_magic_link` finds an existing
> payload whose `identity_secret_mac` or `identity_key` fails constant-time
> comparison, it MUST invoke a Redis Lua script that increments
> `trapezia/magic-link/<identity_key>/failed-attempts`, sets the counter
> TTL on the first failure to the token key's remaining TTL (or 60 seconds
> if non-positive), and deletes both the token key and the counter key
> once failed attempts reach 5 (`MAX_FAILED_ATTEMPTS`), returning
> `Ok(None)`.
>
> `consume_magic_link` MUST first verify the MAC (returning `Ok(None)` if
> unverified), MUST atomically claim and remove the token via Redis
> `GETDEL trapezia/magic-link/<identity_key>` (returning
> `Err(session::redis::Error::KeyNotFound)` if already removed or
> expired), and MUST then create and return a session via `new_session`
> expiring at `session_expires_at`.

> [spec:trapezia:sem:magic-link.strategy.generators-and-payload]
> `UuidSecret::random` generates 32 random bytes from `rand::thread_rng()`
> encoded as URL-safe unpadded base64 for `identity_secret` paired with a
> hyphenless UUIDv4 `identity_key`. `NumericSecret::random` samples 8
> uniform decimal digits (`0..=9`) for `identity_secret` paired with a
> hyphenless UUIDv4 `identity_key`.
>
> `MagicLinkStrategy::generate_magic_link` sets link expiry to
> `Utc::now() + link_expiry` and returns the generated `MagicLink`;
> `verify_magic_link` yields `true` iff the backend returns `Some(_)`;
> `create_session` sets session expiry to `Utc::now() + session_expiry`
> and delegates to `consume_magic_link`. `MagicLinkPayload<D>` exposes
> `identity_secret_mac`, `identity_key`, and consuming `into_data`.

## BankID Strategy

> [spec:trapezia:def:bankid.strategy]
> Under the `bankid` Cargo feature, the `strategy::bankid` module defines
> `BankIdStrategy<S>` (constructed from a `BankIdSession` backend and PEM
> identity data using BankID's production `Config::prod`), the `Pn`
> personal-number newtype (`String`), the `BankIdSession: SessionBackend`
> trait (`store_auth_payload`, `auth_payload`, `delete_auth_payload`),
> `BankIdAuthPayload`, `AuthError`, `StartAuthResponse`, the
> `camelCase`-tagged `PollCollectResponse` enum (`Pending`, `Complete`,
> `Failed`, `Error`), and `strategy::bankid::Error`.

> [spec:trapezia:syn:bankid.strategy.qr-code]
> A BankID animated QR payload produced by `BankIdStrategy::qr_code` (via
> `generate_bankid_hmac`) has the dot-delimited form
> `bankid.<qr_start_token>.<qr_time>.<hmac>`, where `qr_time` is the
> non-negative whole seconds elapsed since `BankIdAuthPayload::start_time`
> (`Utc::now().signed_duration_since(start_time).num_seconds()`) formatted
> in base 10, and `hmac` is the 64-character lowercase hexadecimal
> HMAC-SHA256 digest of the decimal `qr_time` bytes keyed by
> `qr_start_secret`. Negative elapsed seconds yield
> `Error::QrCodeTimeDrift`, an invalid HMAC key yields
> `Error::InvalidQrSecret`, and a missing stored payload yields
> `Error::NoAuthPayload`.

> [spec:trapezia:req:bankid.strategy.lifecycle]
> `BankIdStrategy::start_authentication` MUST submit an
> `AuthenticatePayload` with `end_user_ip`, convert
> `AuthenticateResponse::Success` into a `BankIdAuthPayload` stamped with
> `start_time = Utc::now()` (mapping error responses to `Error::Failed`),
> store it via `BankIdSession::store_auth_payload` (mapping backend
> failures to `Error::StorePayloadFailed`), and return
> `StartAuthResponse`. `BankIdStrategy::start_signing` MUST perform the
> same flow after standard-base64-encoding `user_visible_data` (with
> `UserVisibleDataFormat::SimpleMarkdownV1`) and `non_user_visible_data`.
>
> Under the `redis` feature, `session::redis::Backend` MUST store
> `BankIdAuthPayload` JSON at `trapezia/bankid/<order_ref>` with a
> 60-second `EXAT` expiry, load it via `GET` (returning `KeyNotFound` if
> absent), and delete it via `DEL`.
>
> `BankIdStrategy::poll_authentication` MUST confirm the payload exists in
> `BankIdSession` (`Error::NoAuthPayload` if missing) before calling
> BankID `collect`. On `CollectResponse::Failed`, it MUST cancel the order
> via BankID `cancel` and delete the stored payload
> (`Error::DeletePayloadFailed` on deletion failure); on
> `CollectResponse::Complete`, it MUST delete the stored payload before
> returning `PollCollectResponse::Complete`; on `Pending` and `Error`, it
> MUST leave the stored payload intact.
>
> `Debug` implementations MUST redact sensitive fields as `"[REDACTED]"`:
> `auto_start_token`, `order_ref`, `qr_start_token`, and `qr_start_secret`
> on `BankIdAuthPayload`; `order_ref` and `auto_start_token` on
> `StartAuthResponse`; and `completion_data` and `details` on
> `PollCollectResponse`. `Error`'s `Debug` implementation MUST delegate to
> `Display`.
