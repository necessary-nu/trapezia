---
id [dec:trapezia:magic-link-hmac-key-separation]
epitome "Store only keyed HMAC-SHA256 MACs of magic-link secrets in Redis, keeping the verification key outside Redis."
state @decided
decided_at "2026-12-05T03:00:00Z"
category @property
scope {
    elements ([arch:trapezia:strategy])
    rules (
        [spec:trapezia:req:magic-link.strategy.key-and-redaction]
        [spec:trapezia:req:magic-link.strategy.hmac-storage]
        [spec:trapezia:req:magic-link.strategy.consumption-and-lockout]
    )
}
author "brendan@necessary.nu"
alternatives (
    {
        option "Store plaintext numeric/UUID magic-link secrets or unkeyed hashes in Redis."
        rejected_because "A Redis snapshot would expose plaintext codes or allow offline brute-force of 8-digit numeric codes."
    }
)
consequences {
    accepted (
        "A Redis snapshot cannot recover or offline-check magic-link secrets without the separate ≥32-byte server-side HMAC key."
        "Failed verification attempts are tracked in Redis via an atomic Lua script and lock out the token after 5 failures."
    )
    deferred (
        "Operators must keep MagicLinkVerificationKey outside Redis and rotate outstanding links when changing it."
    )
}
codifies (
    [spec:trapezia:req:magic-link.strategy.key-and-redaction]
    [spec:trapezia:req:magic-link.strategy.hmac-storage]
)
establishes ([arch:trapezia:strategy])
---

## Rationale

Magic-link secrets are HMAC-SHA-256 authenticated with a required server-side key of at least 32 bytes (`MagicLinkVerificationKey`). Redis stores only the MAC (`identity_secret_mac`), so a Redis snapshot cannot be used to recover or offline-check the numeric code. Keep that key outside Redis and rotate outstanding links when changing it.
