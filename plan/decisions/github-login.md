---
id [dec:trapezia:github-login]
epitome "Authenticate GitHub users through a GitHub App's OAuth flows with server-side single-use flow state, key identities on GitHub's numeric user id, and check with GitHub which app issued any token a client presents."
state @decided
decided_at "2026-12-10T12:00:00Z"
category @existence
scope {
    elements ([arch:trapezia:github])
    rules (
        [spec:trapezia:req:github.login.secrets]
        [spec:trapezia:req:github.login.single-use]
        [spec:trapezia:req:github.login.finish]
        [spec:trapezia:req:github.token-verification]
        [spec:trapezia:req:github.identity.persistence]
        [spec:trapezia:req:github.identity.provisioning]
        [spec:trapezia:req:github.app.jwt]
        [spec:trapezia:req:github.app.lookups]
    )
}
author "brendan@necessary.nu"
alternatives (
    {
        option "Keep the OAuth state and PKCE verifier in a signed browser cookie."
        rejected_because "A cookie cannot be consumed once across concurrent callbacks, and the verifier would leave the server."
    }
    {
        option "Accept any GitHub token a client presents and read its user from GET /user."
        rejected_because "Any other application holding a user's token could then sign in to this one as that user."
    }
    {
        option "Key linked identities on the GitHub login."
        rejected_because "GitHub logins can be renamed, and a released login can be claimed by someone else."
    }
    {
        option "Link a GitHub identity to an existing account with the same username on first login."
        rejected_because "Whoever registers a matching GitHub login would take over the existing account."
    }
)
consequences {
    accepted (
        "Browser logins follow the passkey ceremony pattern: the browser holds a random 256-bit state, the server stores its SHA-256 digest, and the flow is consumed once and only with the binding cookie it was started under."
        "Command-line clients may run GitHub's device flow themselves and hand the token to the server, which verifies the issuing app before trusting it."
        "GitHub App installation tokens let a server check organization team membership on every authorization decision, without holding user tokens."
        "Trapezia now signs GitHub App JWTs with RSA private keys through aws-lc-rs. The RUSTSEC-2023-0071 exception still covers only webauthn-rs's verify-only use of the rsa crate."
    )
    deferred (
        "Applications decide who may be provisioned and which teams grant which access; trapezia provides the lookups, not the policy."
        "HTTP rate limiting of login and token-verification endpoints stays at the application boundary."
    )
}
edges {
    requires ([dec:trapezia:identity-credential-split])
}
codifies (
    [spec:trapezia:req:github.login.single-use]
    [spec:trapezia:req:github.token-verification]
    [spec:trapezia:req:github.identity.persistence]
    [spec:trapezia:req:github.identity.provisioning]
)
establishes ([arch:trapezia:github])
---

## Rationale

GitHub is the identity provider for services whose users already work in GitHub organizations, such as the speech-data store for Divvun. A GitHub App supports both browser logins and the device flow for command-line clients. Installed on an organization, it can also read team membership on the server's own credentials, so access can be withdrawn by removing someone from a team.

Browser logins reuse the passkey ceremony design. The `state` parameter is the selector: the browser carries it through GitHub and back, while the server keeps only its digest, the PKCE verifier, and the digest of a login binding cookie. A callback consumes the flow in one statement, so a replayed or concurrent callback fails, and a callback in a browser that did not start the flow fails too.

A token that a client obtained on its own is checked with GitHub's `POST /applications/{client_id}/token` endpoint. Only tokens issued to this app's client id are accepted.

Identities are keyed on GitHub's numeric user id. Provisioning creates the user and the link in one transaction and never adopts an existing account.
