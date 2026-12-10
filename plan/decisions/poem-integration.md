---
id [dec:trapezia:poem-integration]
epitome "Ship optional Poem middleware for sessions and application credentials, with __Host- cookies that are Secure, HttpOnly, and SameSite=Lax by default."
state @decided
decided_at "2026-12-10T12:00:00Z"
category @executive
scope {
    elements ([arch:trapezia:web])
    rules (
        [spec:trapezia:req:web.cookie.attributes]
        [spec:trapezia:req:web.session.resolution]
        [spec:trapezia:req:web.appauth.middleware]
    )
}
author "brendan@necessary.nu"
alternatives (
    {
        option "Leave HTTP integration to each application."
        rejected_because "Each application would re-implement cookie attributes, Authorization header caps, and the difference between a missing session and a failing session store."
    }
    {
        option "Default session cookies to SameSite=Strict."
        rejected_because "The return from an OAuth provider is a cross-site navigation, and a Strict cookie is not sent on it."
    }
)
consequences {
    accepted (
        "The poem feature is off by default, like every other integration."
        "A session store outage answers 503 instead of treating the user as logged out."
        "Session ids can also travel as Authorization: Bearer trapezia_session.v1.<uuid> for command-line clients."
    )
    deferred (
        "CSRF protection for state-changing form posts stays with the application or framework."
    )
}
edges {
    requires ([dec:trapezia:optional-features-and-deny-policy])
}
codifies (
    [spec:trapezia:req:web.cookie.attributes]
)
establishes ([arch:trapezia:web])
---

## Rationale

Trapezia's consumers, such as frosh-based services, run on Poem. Middleware in trapezia keeps cookie and header handling consistent with the stores it fronts.

Cookies use the `__Host-` prefix, so browsers require `Secure` and `Path=/` and refuse a `Domain`. That stops a sibling subdomain from planting a session cookie. `HttpOnly` keeps scripts from reading them. `SameSite=Lax` still sends them on the top-level navigation back from GitHub, which `Strict` would not.
