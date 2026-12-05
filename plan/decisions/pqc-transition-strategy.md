---
id [dec:trapezia:pqc-transition-strategy]
epitome "Prioritize immediate hybrid ML-KEM TLS via aws-lc-rs for HNDL defense, preserve 256-bit PQ-safe symmetric primitives, and build COSE/format agility for WebAuthn ML-DSA migration."
state @decided
decided_at "2026-12-05T03:08:00Z"
category @property
scope {
    elements (
        [arch:trapezia:foundation]
        [arch:trapezia:appauth]
        [arch:trapezia:passkey]
        [arch:trapezia:session]
        [arch:trapezia:strategy]
    )
    rules (
        [spec:trapezia:req:pqc.tls-hybrid-kex]
        [spec:trapezia:req:pqc.passkey-agility]
        [spec:trapezia:req:pqc.hash-agility]
    )
}
author "brendan@necessary.nu"
alternatives (
    {
        option "Wait until FIDO2/WebAuthn ML-DSA authenticators are universal before starting any PQC work."
        rejected_because "Leaves PostgreSQL, Redis, and upstream TLS traffic exposed to Harvest-Now-Decrypt-Later (HNDL) attacks today even though rustls 0.23 + aws-lc-rs already ships FIPS 203 X25519MLKEM768."
    }
    {
        option "Replace Argon2id, HMAC-SHA256, and SHA-256 token digests immediately with custom PQ constructions."
        rejected_because "256-bit keys and digests already provide >=128-bit post-quantum security under Grover's algorithm; bespoke crypto increases risk without improving urgent HNDL posture."
    }
)
consequences {
    accepted (
        "Phase 1 (Immediate — HNDL defense): switch TLS crypto provider guidance and helpers to rustls + aws-lc-rs (X25519MLKEM768 hybrid ML-KEM-768 KEX) on PostgreSQL via pgorm-driver-rustls, and document aws-lc-rs alignment for Redis and BankID TLS."
        "Phase 2 (Near-term — Crypto-agility): expose explicit WebAuthn COSE algorithm policy on PasskeyConfig (allowing deployments to reject legacy RSA and adopt FIPS 204 ML-DSA / composite COSE algorithms as webauthn-rs and authenticators ship them) and keep multi-passkey dual-enrollment + versioned credential_format intact."
        "Phase 3 (CNSA 2.0 headroom): retain versioned appauth token prefixes (trapezia_app.v1) and persisted digest_algorithm tags (sha256-v1) so SHA-384/SHA-512 upgrades roll out with overlapping credential rotation."
    )
    deferred (
        "Full PQ WebAuthn assertion verification depends on upstream FIDO2/WebAuthn Level 3 + CTAP PQ COSE algorithm finalization and webauthn-rs support."
        "BankID server/client mTLS certificate migration is externally governed by Finansiell ID-Teknik BID AB; trapezia controls only the client-side TLS KEX stack via bankid-rs."
    )
}
edges {
    requires ([dec:trapezia:optional-features-and-deny-policy])
    bound_to (
        "NIST FIPS 203 (ML-KEM)"
        "NIST FIPS 204 (ML-DSA)"
        "CNSA 2.0"
        "Finansiell ID-Teknik BankID mTLS roadmap"
    )
}
codifies (
    [spec:trapezia:req:pqc.tls-hybrid-kex]
    [spec:trapezia:req:pqc.passkey-agility]
    [spec:trapezia:req:pqc.hash-agility]
)
establishes (
    [arch:trapezia:foundation]
    [arch:trapezia:appauth]
    [arch:trapezia:passkey]
    [arch:trapezia:session]
    [arch:trapezia:strategy]
)
---

## Rationale

`trapezia` protects long-lived authentication secrets, session tokens, passkey credentials, and database traffic. Under a cryptographically relevant quantum computer (CRQC) threat model, cryptographic surfaces divide into two distinct risk tiers:

### 1. Symmetric & Hash Primitives (Already >=128-bit PQ Security)
Grover's algorithm provides at most a quadratic speedup, halving effective brute-force security. Every symmetric and hash primitive in `trapezia` already enforces at least 256 bits of secret entropy or digest width:
- **Argon2id passwords (`src/strategy/password.rs`)**: >=256-bit server pepper + random salt + memory-hard KDF.
- **AppAuth tokens (`src/appauth/mod.rs`)**: 256-bit `OsRng` secret hashed with SHA-256 (`digest_algorithm = 'sha256-v1'`, token prefix `trapezia_app.v1`).
- **Magic-link MACs (`src/strategy/magic_link.rs`)**: >=256-bit `MagicLinkVerificationKey` + HMAC-SHA256 (`UuidSecret` 256-bit; `NumericSecret` online-only with 5-strike lockout).
- **Passkey ceremonies (`src/passkey.rs`)**: 256-bit `OsRng` bearer selector + SHA-256 digest + 256-bit `CeremonyBinding` hash.
- **BankID QR HMAC (`src/strategy/bankid.rs`)**: HMAC-SHA256 over ephemeral 60-second `qr_start_secret`.

If CNSA 2.0 compliance requires 384-bit or 512-bit digests (192–256 bits post-quantum), `appauth`'s persisted `digest_algorithm` and versioned token prefix (`v1`) provide a zero-downtime migration seam via overlapping credential rotation.

### 2. Asymmetric & Transport Primitives (Urgent HNDL + Phased Signature Transition)
Shor's algorithm breaks classical ECDHE, ECDSA, Ed25519, and RSA in polynomial time:
- **Transport TLS (Immediate — Harvest Now, Decrypt Later)**: Recorded database/Redis/IdP traffic captured today can be decrypted retroactively once a CRQC exists. Moving from `ring` to `rustls` + `aws-lc-rs` (enabled in `pgorm-driver-rustls` via the `aws-lc-rs` feature) immediately negotiates hybrid **X25519MLKEM768** (FIPS 203 ML-KEM-768 + X25519) key exchange over TLS 1.3 while retaining classical security.
- **WebAuthn Passkeys (`webauthn-rs`)**: Authenticator signatures today use classical ECDSA P-256 / Ed25519 / RSA (and `webauthn-rs 0.6.2` pulls in `rsa`, which also triggers `RUSTSEC-2023-0071`). Because authentication signatures are online-verified (not retroactively decryptable like TLS traffic), immediate action is **algorithm agility**: allow deployments to restrict allowed COSE algorithms (e.g., disallowing legacy RSA), preserve `credential_format` versioning (`i16 = 1`), and rely on multi-passkey dual-enrollment + safe revocation so users can enroll PQ/hybrid COSE ML-DSA (FIPS 204) passkeys as authenticators and `webauthn-rs` support land.
- **BankID (`necessary-nu/bankid-rs`)**: Server and mTLS certificates are controlled by BankID; `trapezia` tracks upstream `bankid-rs` TLS provider migration to `aws-lc-rs` for hybrid KEX.
