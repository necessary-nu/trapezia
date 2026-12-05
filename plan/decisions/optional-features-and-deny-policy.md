---
id [dec:trapezia:optional-features-and-deny-policy]
epitome "Keep integrations opt-in via empty default Cargo features and enforce strict cargo-deny policy with a narrow RUSTSEC-2023-0071 verify-only exception."
state @decided
decided_at "2026-12-05T03:00:00Z"
category @executive
scope {
    elements (
        [arch:trapezia:passkey]
        [arch:trapezia:session]
        [arch:trapezia:strategy]
    )
    rules (
        [spec:trapezia:def:session.redis]
        [spec:trapezia:def:bankid.strategy]
        [spec:trapezia:def:passkey.ceremony]
    )
}
author "brendan@necessary.nu"
alternatives (
    {
        option "Enable redis, bankid, and passkey by default or suppress dependency advisories broadly."
        rejected_because "Default-enabled optional integrations inflate the compiled attack surface and dependency graph for consumers that do not use them."
    }
)
consequences {
    accepted (
        "Default Cargo features remain empty; consumers opt into redis, bankid, and passkey explicitly."
        "CI tests both --all-features and --no-default-features and enforces cargo-deny license, source, and advisory policies."
        "The narrow RUSTSEC-2023-0071 ignore in deny.toml remains explicit and removable once webauthn-rs drops or patches rsa."
    )
    deferred (
        "Revisit and remove the RUSTSEC-2023-0071 ignore when webauthn-rs upgrades past the affected rsa crate."
    )
}
codifies (
    [spec:trapezia:def:session.redis]
    [spec:trapezia:def:bankid.strategy]
)
establishes (
    [arch:trapezia:passkey]
    [arch:trapezia:session]
    [arch:trapezia:strategy]
)
---

## Rationale

The default feature set is empty. Enable `redis` for the Redis session and magic-link adapter, `bankid` for BankID, and `passkey` for WebAuthn passkeys. Keeping unused integrations disabled reduces the compiled dependency surface.

`deny.toml` defines the accepted licenses and the single pinned Git dependency (`bankid`). CI tests maximal and minimal feature sets, runs strict Clippy, exercises the live PostgreSQL contract and database permissions, and enforces the complete cargo-deny policy.

`webauthn-rs` 0.6.2 transitively contains the RustCrypto `rsa` implementation covered by RUSTSEC-2023-0071. Trapezia's relying-party path uses RSA public-key signature verification only and performs no affected RSA private-key operation. `deny.toml` records that narrow exception so it is visible and removable when the dependency drops `rsa` or a patched release exists.
