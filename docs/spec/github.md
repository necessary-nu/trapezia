# GitHub Login and Organization Authorization

This document specifies the `github` module (`src/github/`), enabled by the `github` Cargo feature. It covers GitHub's browser and device login flows, verification of GitHub tokens that clients present, durable links between GitHub accounts and trapezia identities, and GitHub App lookups used for organization-based authorization.

## Configuration and Transport

> [spec:trapezia:def:github.config]
> Under the `github` Cargo feature, the `github` module defines:
> - `GitHubConfig`: the OAuth `client_id`, a `secrecy::Secret<String>` `client_secret`, the `redirect_uri`, the requested `scopes`, `flow_ttl` (default 10 minutes), and `endpoints`.
> - `GitHubEndpoints`: the `web` base URL (default `https://github.com/`) and the `api` base URL (default `https://api.github.com/`).
> - `GitHubUserId`: a newtype over a positive `i64`.
> - `GitHubUser`: `id`, `login`, and optional `name`.
> - `AccessToken`: a GitHub token held as a `Secret<String>` and exposed only through `expose_secret()`.
> - `Error`: the module error enum.

> [spec:trapezia:req:github.config.validation]
> Every constructor that takes a `GitHubConfig` MUST return `Error::InvalidConfiguration` when:
> - `client_id` is empty, longer than 128 bytes, or contains a character other than an ASCII alphanumeric, `.`, `_`, or `-`;
> - `client_secret` is empty;
> - `redirect_uri` is not an `https` URL with a host and without username, password, or fragment;
> - either endpoint is not an `https` URL with a host and without username, password, query, or fragment, or its path does not end in `/`;
> - `flow_ttl` is outside 60 to 900 seconds.

> [spec:trapezia:req:github.transport]
> Every request to GitHub MUST use HTTPS with a `rustls` configuration built by `postgres::pqc_client_config`, verifying certificates against Mozilla's `webpki-roots` unless the caller supplies a `RootCertStore`. The client MUST NOT follow redirects, MUST time out a request after 30 seconds, and MUST send `User-Agent: trapezia/<crate version>`. Requests to the `api` endpoint MUST send `Accept: application/vnd.github+json` and `X-GitHub-Api-Version: 2022-11-28`. An unexpected HTTP status MUST become `Error::Api { status }`, and error values MUST NOT include response bodies.

## Browser Login

> [spec:trapezia:def:github.login]
> `GitHubOAuth<S, C = SystemClock>` runs GitHub's web application flow over a `LoginFlowStore` (`S`) and an `appauth::Clock` (`C`). It also defines:
> - `LoginBinding`: the 32-byte SHA-256 digest of a server-issued browser binding value of 16 to 1,024 bytes. Other lengths yield `Error::InvalidBinding`.
> - `LoginStart`: the `authorize_url` to send the browser to, and the flow's `expires_at`.
> - `GitHubLogin`: the authenticated `GitHubUser`, the user's `AccessToken`, and the flow's optional `context`.

> [spec:trapezia:def:github.login.store]
> `LoginFlowStore` is an async trait with `insert_flow(NewLoginFlow)`, `take_flow(state_hash, binding, now)` returning `Option<StoredLoginFlow>`, and `clear_expired_flows(now)` returning the number removed.
> - `NewLoginFlow` carries `state_hash`, `binding_hash`, `pkce_verifier`, `context`, `created_at`, and `expires_at`.
> - `StoredLoginFlow` carries `pkce_verifier` and `context`.
>
> `MemoryLoginFlowStore` (error `MemoryLoginFlowError`: `Poisoned`, `Duplicate`) and `PgLoginFlows` (error `PgLoginFlowError`) implement it.

> [spec:trapezia:req:github.login.secrets+1]
> `GitHubOAuth::start_login(binding, context)` MUST take the OAuth `state` and the PKCE `code_verifier` each from 32 bytes of the operating system's random number generator (`rand::rngs::SysRng`), encoded as unpadded URL-safe Base64. It MUST refuse a `context` longer than 2,048 bytes with `Error::InvalidContext`. It MUST store only:
> - the SHA-256 digest of the raw state bytes;
> - the binding digest;
> - the verifier and `context`;
> - an `expires_at` of `now + flow_ttl`.
>
> The authorize URL MUST be `<web>login/oauth/authorize` with `client_id`, `redirect_uri`, `state`, `code_challenge` (the unpadded URL-safe Base64 SHA-256 of the verifier), `code_challenge_method=S256`, and, when scopes are configured, `scope`.
>
> The `Debug` output of `GitHubConfig`, `LoginBinding`, `NewLoginFlow`, `StoredLoginFlow`, and `AccessToken` MUST show the client secret, state and binding digests, verifiers, and tokens only as `[REDACTED]`.

> [spec:trapezia:req:github.login.single-use]
> `take_flow` MUST consume a flow at most once. It MUST succeed only when `state_hash`, `binding_hash`, and `expires_at > now` all match, and MUST leave a live flow in place when only the binding differs.
> - `MemoryLoginFlowStore` MUST reject a duplicate `state_hash` with `Duplicate`, and MUST compare binding digests in constant time.
> - `PgLoginFlows::take_flow` MUST consume the flow in one statement: `DELETE ... WHERE state_hash = $1 AND binding_hash = $2 AND expires_at > $3 RETURNING pkce_verifier, context`.
> - `clear_expired_flows(now)` MUST remove every flow with `expires_at <= now`.

> [spec:trapezia:req:github.login.finish]
> `GitHubOAuth::finish_login(state, code, binding)` MUST accept only a `state` of 43 unpadded URL-safe Base64 characters that decode to 32 bytes, and a `code` of 1 to 256 bytes. It MUST consume the matching flow before contacting GitHub. It MUST then exchange the code at `<web>login/oauth/access_token`, sending `client_id`, `client_secret`, `code`, `redirect_uri`, and `code_verifier`, and fetch `<api>user` with the token it receives.
>
> All of the following MUST yield `Error::LoginFailed`: a malformed state or code; a missing, expired, replayed, or mismatched flow; and an OAuth error in the token response.
>
> On success it MUST emit a `tracing::info!` event on target `"trapezia::audit"` with `event = "github_login"` and `github_user_id`.

## Device Login and Token Verification

> [spec:trapezia:req:github.device-flow]
> `GitHubOAuth::start_device_login()` MUST request `<web>login/device/code` with `client_id` and any configured scopes. It returns a `DeviceLogin` holding a `Secret` `device_code`, the `user_code`, the `verification_uri`, `expires_at`, and the polling `interval`.
>
> `GitHubOAuth::poll_device_login(&device_code)` MUST request `<web>login/oauth/access_token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`. It MUST map GitHub's errors as follows:
> - `authorization_pending` → `DevicePoll::Pending`;
> - `slow_down` → `DevicePoll::SlowDown { interval }`;
> - `expired_token` → `DevicePoll::Expired`;
> - `access_denied` → `DevicePoll::Denied`;
> - any other error → `Error::LoginFailed`.
>
> When GitHub grants a token, it MUST fetch `<api>user` with it and return `DevicePoll::Complete(GitHubLogin)` without a context.

> [spec:trapezia:req:github.token-verification]
> `GitHubOAuth::verify_access_token(token)` MUST refuse a token that is empty or longer than 255 bytes with `Error::InvalidToken`, without contacting GitHub. Otherwise it MUST send `POST <api>applications/<client_id>/token` with HTTP Basic authentication as `client_id:client_secret`. It MUST return the response's `user` only when the response's `app.client_id` equals the configured `client_id`. A `404` or `422` response, a token issued to a different app, and a response without a user MUST yield `Error::InvalidToken`.

## Identity Links

> [spec:trapezia:def:github.identity]
> `GitHubIdentity` links one `GitHubUserId` to one `UserId`, and records the last seen `login`, `linked_at`, and `last_login_at`.
> - `GitHubIdentityStore` is an async trait with `find_by_github_id`, `find_by_user`, `link`, and `record_login`.
> - `PgGitHubIdentities` implements it over a `pgorm::DatabasePool` and a quoted table name, and adds `provision_user`.
> - `IdentityError` has the variants `AlreadyLinked`, `UsernameTaken`, `InvalidUsername`, and `Pgorm`.

> [spec:trapezia:req:github.identity.persistence]
> Identities MUST be keyed by `GitHubUserId`, never by login. `link` MUST insert a new identity, and MUST return `IdentityError::AlreadyLinked` when either the GitHub user or the `UserId` is already linked. `record_login(github_user_id, login, at)` MUST update `login` and `last_login_at` for that GitHub user only, and return whether a row matched. A renamed GitHub account therefore keeps its link.

> [spec:trapezia:req:github.identity.provisioning]
> `PgGitHubIdentities::provision_user(users, github_user, now)` MUST create the user, with the GitHub login as username, and link the identity in one database transaction, rolling both back on failure. It MUST return:
> - `IdentityError::InvalidUsername` when the login does not parse as the store's username type;
> - `IdentityError::UsernameTaken` when the username already exists;
> - `IdentityError::AlreadyLinked` when the GitHub user is already linked.
>
> It MUST NOT link a GitHub identity to a user that already exists. On success it MUST emit a `tracing::info!` event on target `"trapezia::audit"` with `event = "github_user_provisioned"`, `user_id`, and `github_user_id`.

## GitHub App Lookups

> [spec:trapezia:def:github.app]
> `GitHubApp<C = SystemClock>` acts as one installation of a GitHub App. `GitHubAppConfig` carries:
> - the app's `client_id`, used as the JWT issuer;
> - the app's RSA private key as PEM (PKCS#1 or PKCS#8), held as a `Secret<String>`;
> - the `installation_id`;
> - `endpoints`.
>
> `TeamMembership` carries a `TeamRole` (`Member`, `Maintainer`) and a `MembershipState` (`Active`, `Pending`). `TeamMembership::is_active()` is true only for `Active`.

> [spec:trapezia:req:github.app.jwt]
> `GitHubApp::new` MUST parse the private key with `aws-lc-rs`, and MUST return `Error::InvalidConfiguration` for a key it cannot read or one shorter than 2,048 bits. An app JWT MUST be signed with RS256 (RSASSA-PKCS1-v1_5 with SHA-256), with header `{"alg":"RS256","typ":"JWT"}` and claims `iat = now - 60`, `exp = now + 540`, and `iss = client_id`. Neither the private key nor a JWT may appear in `Debug` output.

> [spec:trapezia:req:github.app.installation-token]
> `GitHubApp` MUST obtain an installation token with `POST <api>app/installations/<installation_id>/access_tokens`, authenticated by an app JWT. It MUST cache the token with its `expires_at` and reuse it until five minutes before `expires_at`. After that, the next lookup MUST fetch a new token.

> [spec:trapezia:req:github.app.lookups+1]
> `GitHubApp::team_membership(org, team_slug, login)` MUST call `GET <api>orgs/<org>/teams/<team_slug>/memberships/<login>` with the installation token, and return `Ok(None)` on `404`. `GitHubApp::user(github_user_id)` MUST call `GET <api>user/<id>`, and return `Ok(None)` on `404`. `org`, `team_slug`, and `login` MUST each be 1 to 100 bytes of ASCII alphanumerics, `-`, `_`, or `.`, and not consist only of `.`, else `Error::InvalidArgument`. Each MUST be added to the URL as a single path segment.
