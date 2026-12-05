# Post-Quantum Cryptography (PQC) Transition & Agility

This specification defines the cryptographic-agility and post-quantum transition requirements for `trapezia`, addressing Harvest-Now-Decrypt-Later (HNDL) exposure on transport links and long-term asymmetric signature migration for WebAuthn passkeys and credential verification.

## Hybrid Post-Quantum TLS Transport

> [spec:trapezia:req:pqc.tls-hybrid-kex+1]
> PostgreSQL TLS client configuration provided by `trapezia` MUST be unconditionally compiled (never gated behind an opt-in Cargo feature) and MUST use a post-quantum-capable `rustls` crypto provider (`aws-lc-rs` via `pgorm-driver-rustls`) that advertises and prefers hybrid ML-KEM key exchange (`X25519MLKEM768` per NIST FIPS 203 / IETF TLS 1.3 hybrid KEX) by default rather than restricting callers to classical-only `ring` key exchange. When constructing a `rustls::ClientConfig` or PostgreSQL TLS connector, it MUST configure TLS 1.3 with `aws-lc-rs` hybrid key exchange enabled and certificate verification intact (never disabling server certificate verification).

## WebAuthn Passkey Algorithm Agility

> [spec:trapezia:req:pqc.passkey-agility]
> `PasskeyConfig` MUST support enforcing an explicit credential algorithm policy (such as rejecting legacy RSA COSE algorithms in favor of modern elliptic-curve and future NIST FIPS 204 ML-DSA / composite COSE algorithms as `webauthn-rs` adds support) and `PasskeyService` MUST preserve multi-credential enrollment and versioned `credential_format` serialization (`SERIALIZATION_FORMAT`) so users can enroll post-quantum or hybrid passkeys alongside classical passkeys before revoking classical credentials.

## Versioned Digest & Symmetric Primitive Agility

> [spec:trapezia:req:pqc.hash-agility]
> Symmetric and hash-based authentication primitives (`Argon2idStrategy` ≥256-bit pepper, `MagicLinkVerificationKey` ≥256-bit HMAC-SHA256 key, `PasskeyService` 256-bit ceremony tokens/bindings, and `AppAuthToken` 256-bit random secrets) MUST maintain at least 256 bits of secret entropy (≥128-bit post-quantum security against Grover search). `appauth` credential storage MUST validate and dispatch on its persisted `digest_algorithm` tag (`"sha256-v1"` today) and versioned token prefix (`"trapezia_app.v1"`) so migrating to wider or post-quantum-profile digests (e.g., SHA-384/SHA-512 for CNSA 2.0) requires only adding a new algorithm tag and version without invalidating active v1 credentials during overlap.
