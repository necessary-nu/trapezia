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

> [spec:trapezia:req:password.strategy.hashing+1]
> `Argon2idStrategy::generate_password_hash` MUST hash `input.as_bytes()`
> with `PasswordHasher::hash_password`, which draws a fresh random salt from
> the operating system's random number generator, using an Argon2id
> instance keyed by the configured pepper via `Argon2::new_with_secret`,
> and return the PHC string wrapped in `Secret<String>`.
>
> `Argon2idStrategy::verify_password` MUST parse `hash` with
> `PasswordHash::new` (mapping parse failures to `Error::Strategy`) and
> verify `input.as_bytes()` with the same peppered Argon2id instance,
> returning `Ok(true)` on match, `Ok(false)` specifically on
> `argon2::password_hash::Error::PasswordInvalid`, and `Err(Error::Strategy)` on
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

> [spec:trapezia:sem:magic-link.strategy.generators-and-payload+1]
> `UuidSecret::random` generates 32 random bytes from `rand::rng()`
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

> [spec:trapezia:def:bankid.strategy+1]
> Under the `bankid` Cargo feature, the `strategy::bankid` module defines
> caller-held `BankIdStrategy` (constructed from a `bankid::config::Config`
> via `BankIdStrategy::new` or an existing `BankID` client via
> `BankIdStrategy::from_client`), `BankIdOrder`, `StartMode` (`SameDevice`,
> `QrCode`), `OrderOptions`, `CollectOutcome` (`Pending`, `Failed`,
> `Complete`), `strategy::bankid::Error`, the `Pn` personal-number newtype
> (`String`), and the `BankIdSession: SessionBackend` trait
> (`store_auth_payload`, `auth_payload`, `delete_auth_payload`) for
> optional server-side order storage.

> [spec:trapezia:syn:bankid.strategy.qr-code+1]
> A BankID animated QR payload produced by `BankIdOrder::qr_data(now)` has
> the dot-delimited form `bankid.<qr_start_token>.<qr_time>.<hmac>`, where
> `qr_time` is the non-negative whole seconds elapsed since
> `BankIdOrder::start_time`
> (`now.signed_duration_since(start_time).num_seconds()`) formatted in base
> 10, and `hmac` is the 64-character lowercase hexadecimal HMAC-SHA256
> digest of the decimal `qr_time` bytes keyed by the private
> `qr_start_secret`. Negative elapsed seconds yield
> `Error::QrCodeTimeDrift`.

> [spec:trapezia:req:bankid.strategy.lifecycle+1]
> `BankIdStrategy::new` MUST install the `aws-lc-rs` rustls `CryptoProvider`
> (preferring hybrid post-quantum key exchange) as the process default when
> none is installed yet before constructing `BankID`.
>
> `BankIdStrategy::start_authentication` MUST submit an
> `AuthenticatePayload` with `end_user_ip`, `return_risk: Some(true)`, and
> standard-base64-encoded optional `user_visible_data` and
> `user_non_visible_data`, returning a `BankIdOrder` stamped with
> `end_user_ip` and `start_time = Utc::now()`.
> `BankIdStrategy::start_signing` MUST require
> `OrderOptions::user_visible_data` (returning
> `Error::MissingUserVisibleData` when absent) and submit a `SignPayload`
> with `return_risk: Some(true)` and standard-base64-encoded data.
>
> `BankIdStrategy::collect(&order, mode)` MUST verify that the returned
> `orderRef` matches `order.order_ref` (`Error::OrderRefMismatch`). For
> completed orders, it MUST refuse `Risk::High` with `Error::HighRisk`, and
> when `mode == StartMode::SameDevice` it MUST refuse completions whose
> `device.ip_address` fails to parse or differs canonically from
> `order.end_user_ip` (`Error::DeviceIpMismatch`, canonicalizing
> IPv4-mapped IPv6 addresses). `BankIdStrategy::cancel(&order)` MUST send a
> BankID `cancel` request for `order.order_ref`.
>
> `BankIdOrder` MUST keep `qr_start_secret` private and redact it as
> `"[REDACTED]"` in its `Debug` implementation. Under the `redis` feature,
> `session::redis::Backend` MUST implement `BankIdSession` by storing
> `BankIdOrder` JSON at `trapezia/bankid/<order_ref>` with a 60-second
> `EXAT` expiry, loading it via `GET` (returning `KeyNotFound` if absent),
> and deleting it via `DEL`.
