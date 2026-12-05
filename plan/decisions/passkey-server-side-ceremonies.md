---
id [dec:trapezia:passkey-server-side-ceremonies]
epitome "Keep WebAuthn ceremony state server-side with digest selectors, atomic single-use consumption, exact HTTPS origins, and safe last-passkey revocation."
state @decided
decided_at "2026-12-05T03:00:00Z"
category @property
scope {
    elements ([arch:trapezia:passkey])
    rules (
        [spec:trapezia:req:passkey.ceremony.config]
        [spec:trapezia:req:passkey.ceremony.secrets]
        [spec:trapezia:req:passkey.store.ceremony-single-use]
        [spec:trapezia:req:passkey.store.revocation]
    )
}
author "brendan@necessary.nu"
alternatives (
    {
        option "Store WebAuthn challenge state in signed browser cookies or allow soft-deleting the last active passkey unconditionally."
        rejected_because "Browser-held state cannot enforce atomic single-use replay protection across concurrent completions, and unconditional revocation risks account lockout without recovery."
    }
)
consequences {
    accepted (
        "The browser receives only a random 256-bit selector while PostgreSQL stores its SHA-256 digest and consumes state once via DELETE ... RETURNING."
        "RP ID is permanent credential scope and origins must be exact HTTPS origins with subdomain/path/port wildcards rejected."
        "Passkey revocation is serialized per user with pg_advisory_xact_lock and refuses to revoke the final passkey unless the caller uses revoke_passkey_after_recovery."
    )
    deferred (
        "Username lookup, username-enumeration normalization, HTTP rate limiting, and post-authentication account-disabled checks remain at the application boundary."
    )
}
edges {
    requires ([dec:trapezia:identity-credential-split])
}
codifies (
    [spec:trapezia:req:passkey.ceremony.config]
    [spec:trapezia:req:passkey.ceremony.secrets]
    [spec:trapezia:req:passkey.store.ceremony-single-use]
    [spec:trapezia:req:passkey.store.revocation]
)
establishes ([arch:trapezia:passkey])
---

## Rationale

`PasskeyService` implements phishing-resistant WebAuthn registration, username-first authentication, listing, renaming, and revocation backed by `webauthn-rs`. Successful authentication returns an `AuthenticatedUser` only after current credential state has been committed; the application then creates a fresh session through `SessionBackend`.

The RP ID is permanent credential scope. Exact HTTPS origins are enforced with subdomain and arbitrary port matching disabled, and an RP ID change is treated as a credential migration. Every ceremony is bound to a server-authenticated session or login-flow cookie via `CeremonyBinding`.

`PgPasskeys` is the sole PostgreSQL implementation for passkey credentials and ceremony state. Ceremony state never enters a browser cookie: the browser receives a random 256-bit selector while PostgreSQL stores only its digest. Completion atomically consumes state with `DELETE ... RETURNING`, so concurrent replay has one winner and a wrong binding or purpose cannot consume the ceremony. The `trapezia_passkey_runtime` role can read and enroll credentials, update only lifecycle columns, and consume ceremonies; it cannot delete passkeys or rewrite their owner or credential ID.

Credential IDs are globally unique, credentials are versioned during authentication updates, and revocation is soft. The safe revocation API refuses to remove the final passkey; the explicitly named recovery variant may remove it only after the caller has independently authorized recovery or confirmed another usable authentication method.
