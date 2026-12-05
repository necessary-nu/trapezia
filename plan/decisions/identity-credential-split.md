---
id [dec:trapezia:identity-credential-split]
epitome "Separate account identity (PgUsers) from optional password credentials (PgPasswords)."
state @decided
decided_at "2026-12-05T03:00:00Z"
category @existence
scope {
    elements ([arch:trapezia:identity])
    rules (
        [spec:trapezia:def:user.identity]
        [spec:trapezia:def:password.store]
        [spec:trapezia:req:password.store.lifecycle]
    )
}
author "brendan@necessary.nu"
alternatives (
    {
        option "Store password_hash directly on the users table and User struct."
        rejected_because "Forces every authentication method and passwordless account to carry password assumptions and mixes identity reads with credential material."
    }
)
consequences {
    accepted (
        "Passwordless accounts (e.g. passkey-only or magic-link-only users) work cleanly without nullable password fields on User."
        "Creating an identity with an initial password uses transactional methods across PgUsers and PgPasswords on one database transaction."
    )
    deferred (
        "Existing v0.3 databases must run resources/postgres_users_v4_migration.sql before upgrading."
    )
}
codifies (
    [spec:trapezia:def:user.identity]
    [spec:trapezia:def:password.store]
)
establishes ([arch:trapezia:identity])
---

## Rationale

Version 0.4 separates account identity from authentication credentials. `User` and `NewUser` contain no password material. `PgUsers` owns identity records, while `PgPasswords` owns the optional password credential for an identity. This permits passwordless users and prevents every future authentication method from inheriting password assumptions. Use their transactional methods with one database transaction when creating an identity and its initial password together.

Apply `resources/postgres_users_v4_migration.sql` before upgrading an existing 0.3 database. It copies every existing password hash into `user_passwords` before removing `users.password_hash`.
