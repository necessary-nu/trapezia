# Trapezia

Let the crab guard you.

## User and credential architecture

Version 0.4 separates account identity from authentication credentials. `User` and `NewUser`
contain no password material. `PgUsers` owns identity records, while `PgPasswords` owns the optional
password credential for an identity. This permits passwordless users and prevents every future
authentication method from inheriting password assumptions. Use their transactional methods with
one `pgorm` transaction when creating an identity and its initial password together.

Apply `resources/postgres_users_v4_migration.sql` before upgrading an existing 0.3 database. It
copies every existing password hash into `user_passwords` before removing `users.password_hash`.

## Sessions

`SessionBackend` has in-memory, Redis, and PostgreSQL implementations. `PgSessions` stores each
session under the SHA-256 digest of its id, so the table, its replicas, and its backups contain
nothing a client could present. Every read checks expiry; call `clear_stale_sessions` periodically
to reclaim space. Session data is capped at 16 KiB of JSON.

Apply `resources/postgres_session_roles.sql` and grant `trapezia_session_runtime` to the deployment
login. It can create, read, and delete sessions, and update only their expiry. Version 0.5 replaces
the unused 0.4 `sessions` table: apply `resources/postgres_sessions_v5_migration.sql`, which refuses
to run while the old table holds rows.

## Poem middleware

Enable the `poem` feature for `trapezia::web`. `SessionMiddleware` resolves the session for each
request from a `__Host-trapezia-session` cookie (or, with `accept_bearer`, from
`Authorization: Bearer trapezia_session.v1.<uuid>` for command-line clients) and puts it in the
request as `CurrentSession`. Handlers take `OptionalSession<S>` or `RequiredSession<S>`; the latter
answers 401 without a session. A session the store does not know is treated as no session and its
cookie is cleared. A failing store answers 503 rather than logging the user out. With
`idle_timeout`, sessions that are past half their idle window are extended.

After login, send `set_cookie_header(&config.cookie, &session.id.to_string())`, or give a
command-line client `SessionToken::new(session.id)`. Every cookie is `Secure`, `HttpOnly`,
`Path=/`, and `SameSite=Lax` unless configured `Strict`; `Lax` is what lets the cookie arrive on
the redirect back from GitHub. Protect state-changing form posts against CSRF separately.

For services called by other programs, `AppAuthMiddleware` authenticates a
`trapezia_app.v1.` bearer token against one `AccessPolicy` on every request and gives handlers
`CurrentApp`. A bad token answers 401 (`error="invalid_token"`), a token without the policy's
audience, tenant, or scopes answers 403 (`error="insufficient_scope"`), and an unreachable store
answers 503. When the policy depends on the request, such as a tenant in the path, take
`AppBearer` instead and call `Authenticator::authenticate` with the policy you build.

## Passkeys

Enable the `passkey` feature for phishing-resistant WebAuthn authentication backed by the safe
high-level `webauthn-rs` API. `PasskeyService` implements registration, username-first
authentication, listing, renaming, and revocation. Successful authentication returns an
`AuthenticatedUser` only after current credential state has been committed; the application then
creates a fresh session through `SessionBackend`.

The RP ID is permanent credential scope. Configure exact HTTPS origins, keep subdomain and arbitrary
port matching disabled, and treat an RP ID change as a credential migration. Registration must be
started from a recently authenticated session or an independently authorized enrollment grant.
Bind every ceremony to that session or login-flow cookie with `CeremonyBinding`.

The service accepts a server-resolved `UserId`; username lookup and HTTP rate limiting remain at the
application boundary. It deliberately returns the same authentication failure for an account with
no passkeys as for an invalid ceremony. Applications that require username-enumeration resistance
must also normalize unknown-user handling at the preceding lookup step. Check account-disabled
policy after `finish_authentication` and before minting the new session.

`PgPasskeys` is the sole PostgreSQL implementation for passkey credentials and ceremony state.
Ceremony state never enters a browser cookie: the browser receives a random 256-bit selector while
PostgreSQL stores only its digest. Completion atomically consumes state with `DELETE ... RETURNING`,
so concurrent replay has one winner. A wrong binding or purpose cannot consume the ceremony.

Apply `resources/postgres_passkey_roles.sql` and grant `trapezia_passkey_runtime` to the deployment
login. It can read and enroll credentials, update only lifecycle columns, and consume ceremonies;
it cannot delete passkeys or rewrite their owner or credential ID.

Credential IDs are globally unique, credentials are versioned during authentication updates, and
revocation is soft. The safe revocation API refuses to remove the final passkey. The explicitly
named recovery variant may remove it only after the caller has independently authorized recovery or
confirmed another usable authentication method. Do not log ceremony tokens, browser responses, or
serialized passkeys.

## GitHub login

Enable the `github` feature to sign users in with GitHub. Register a GitHub App (or an OAuth app)
and give `GitHubConfig` its client ID, client secret, and callback URL.

Browser logins use the authorization-code flow with PKCE. `GitHubOAuth::start_login` returns the
URL to send the browser to. The flow's state stays on the server in a `LoginFlowStore`:
`PgLoginFlows` in production, `MemoryLoginFlowStore` for tests and single-process deployments. The
browser carries only the random `state`, and the server keeps its SHA-256 digest. Bind each flow to
a random value you put in a `__Host-` cookie at the start (`LoginBinding`). `finish_login` consumes
the flow once, and only in the browser that started it, then exchanges the code and returns the
GitHub user and token.

Command-line clients can use the device flow, either through `start_device_login` and
`poll_device_login` on the server, or on their own. A server that receives a token a client
obtained itself must call `verify_access_token`, which asks GitHub whether the token was issued to
this app. Do not identify a user from `GET /user` with a token you did not obtain, because any
other app holding that user's token could then sign in as them.

Apply `resources/postgres_github_roles.sql` and grant `trapezia_github_runtime` to the deployment
login. It can create, read, and consume login flows, and cannot change them. Call
`clear_expired_flows` periodically to reclaim space; expired flows are never accepted.

### Linking GitHub accounts to users

`PgGitHubIdentities` links a GitHub account to a trapezia user by GitHub's numeric user id, never
by login, because logins can be renamed and later reused by someone else. Call `record_login` on
each sign-in to keep the stored login current. `provision_user` creates a user named after the
GitHub login and links it in one transaction. It never adopts an existing user with the same
username, and answers `UsernameTaken` instead. Use `link` only after the user has proven they own
both accounts.

The `trapezia_github_runtime` role may insert identities and update only their login and
last-login time. Because `provision_user` creates users, it may also read and insert users, but
not change or delete them.

### Organization lookups

`GitHubApp` acts as one installation of a GitHub App, on the app's own credentials. Use it to
check team membership (`team_membership`) and to resolve a GitHub user id to the account's login
(`user`), which matters because logins can change. It signs RS256 app JWTs with the app's private
key (PKCS#1 as GitHub issues it, or PKCS#8) through `aws-lc-rs`, and caches the installation token
until five minutes before it expires. Only an `Active` membership counts; a `Pending` one is an
unaccepted invitation.

## App authentication architecture

Application credentials have one sealed authority: PostgreSQL. Redis is not consulted and there is
no compatibility fallback or downstream-pluggable authority. `PgVerifier` is read-only and used by
request-serving processes; `PgManager` creates, rotates, revokes, and disables credentials using a
separate administrative pool.

Applications and credentials are separate records. An application can have multiple overlapping
credentials during rotation, and each credential can be revoked independently. Tokens use the
versioned, fixed-size form `trapezia_app.v1.<credential UUID>.<256-bit secret>`. The complete token
is returned only when a credential is created; PostgreSQL stores only its SHA-256 digest. Deliver
the returned token once and do not log it.

`Authenticator` is the only type that evaluates the digest, application state, credential expiry,
revocation, audience, tenant, and required scopes or constructs an `AuthenticatedApp`. That result
is request-scoped: do not cache it. Reauthenticate every request and reauthenticate long-lived
connections before the credential expiry or on a shorter application-defined interval.

Apply `resources/postgres_appauth_roles.sql`, then grant `trapezia_appauth_verifier` to the runtime
login and `trapezia_appauth_manager` to a separate management login. Apply the conservative
timeouts and fixed search path from `resources/postgres_appauth_login_settings.sql` to those login
roles; PostgreSQL does not inherit settings from `NOLOGIN` group roles. Configure a finite `pgorm`
pool-acquisition timeout, require PostgreSQL TLS certificate verification in production, cap the
`Authorization` header, and rate-limit failed authentication attempts at the service boundary. The
token parser itself accepts exactly 96 ASCII bytes before performing any decoding. Deploy into a
schema where application roles cannot create objects; do not leave `CREATE` on that schema granted
through PostgreSQL's `PUBLIC` role.

Lifecycle operations and authentication decisions emit structured events under the
`trapezia::audit` tracing target without tokens or digests. Route management events to durable,
access-controlled audit storage and expose aggregate authentication-failure metrics.

Redis TTLs remain appropriate for Redis-authoritative sessions and magic links. They are not used
as application-credential policy.

The app-auth schema in `resources/postgres_setup.sql` is intentionally incompatible with the old,
unused `postgres_redis` compatibility backend. The migration in
`resources/postgres_appauth_v3_migration.sql` succeeds only when the legacy table is empty; it fails
closed if credentials exist so they can be explicitly rotated rather than silently copied.

## Magic links and optional features

Magic-link secrets are HMAC-SHA-256 authenticated with a required server-side key of at least 32
bytes. Redis stores only the MAC, so a Redis snapshot cannot be used to recover or offline-check
the numeric code. Keep that key outside Redis and rotate outstanding links when changing it.

The default feature set enables only optional integration backends on demand: enable `redis` for
the Redis session and magic-link adapter, `bankid` for BankID, `passkey` for WebAuthn
passkeys, `github` for GitHub login, and `poem` for the Poem middleware. Baseline hybrid post-quantum (`X25519MLKEM768`, TLS 1.3, `aws-lc-rs`) PostgreSQL TLS
connectors in `trapezia::postgres` are always included. Keeping unused third-party integrations
disabled reduces the compiled dependency surface.

## Dependency policy

`deny.toml` defines the accepted licenses and the single pinned Git dependency. CI tests maximal
and minimal feature sets, runs strict Clippy, exercises the live PostgreSQL contract and database
permissions, and enforces the complete cargo-deny policy. The identity/credential split and passkey
schema are versioned as 0.4; the digest-keyed sessions table as 0.5.

`webauthn-rs` 0.6.2 transitively contains the RustCrypto `rsa` implementation covered by
RUSTSEC-2023-0071. Trapezia's relying-party path uses that crate for RSA public-key signature
verification only, and performs no affected RSA private-key operation with it. The RSA signing that
`GitHubApp` does goes through `aws-lc-rs`, not the `rsa` crate. `deny.toml` records that narrow exception so it is
visible and removable when the dependency drops `rsa` or a patched release exists.

## Testing

Run the complete PostgreSQL contract suite with:

```console
bash scripts/test_postgres_docker.sh
```

The runner requires Docker but does not require PostgreSQL client tools on the host. It starts an
isolated PostgreSQL 19 container on a random loopback port, applies the production schemas and
least-privilege roles, runs the application-auth and passkey integration tests, exercises both
database migrations, and removes the container on success or failure. Set
`TRAPEZIA_POSTGRES_IMAGE` to test against another PostgreSQL image.

## License

Licensed under either of these:

- Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or
  https://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  https://opensource.org/licenses/MIT)

### Contributing

Unless you explicitly state otherwise, any contribution you intentionally submit
for inclusion in the work, as defined in the Apache-2.0 license, shall be
dual-licensed as above, without any additional terms or conditions.
