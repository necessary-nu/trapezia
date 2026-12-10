# Poem Integration

This document specifies the `web` module (`src/web/`), enabled by the `poem` Cargo feature. It covers secure cookies, session middleware over any `SessionBackend`, and bearer authentication with application credentials.

## Cookies

> [spec:trapezia:def:web.cookie]
> Under the `poem` Cargo feature, `web::cookie` defines:
> - `CookieConfig`: a cookie `name`, `same_site` (`SameSite::Lax` or `SameSite::Strict`), and an optional `max_age`;
> - `CookieError`, for invalid names and values;
> - `read_cookie(request, name)`, `set_cookie_header(config, value)`, and `clear_cookie_header(config)`.

> [spec:trapezia:req:web.cookie.attributes]
> A cookie name MUST be 1 to 64 bytes of RFC 6265 token characters, and a value MUST be 1 to 4,096 bytes of RFC 6265 cookie-octets. Anything else MUST be rejected with `CookieError`.
>
> Every `Set-Cookie` value MUST carry `Path=/`, `Secure`, `HttpOnly`, and the configured `SameSite`. It MUST NOT carry `Domain`, and MUST carry `Max-Age` when one is configured. Clearing a cookie MUST send an empty value with `Max-Age=0`.
>
> `read_cookie` MUST return the value of the first cookie in the request's `Cookie` headers whose name matches exactly.

## Sessions

> [spec:trapezia:def:web.session]
> `web::session` defines:
> - `SessionMiddleware<B>`: a `poem::Middleware` over a `SessionBackend` `B`.
> - `SessionMiddlewareConfig`: `cookie` (a `CookieConfig` named `__Host-trapezia-session` by default), `accept_bearer`, and an optional `idle_timeout`.
> - The `SessionRecord` and `SessionLookupError` traits, implemented for the memory, Redis, and PostgreSQL backends.
> - `CurrentSession<S>`, which the middleware inserts into request extensions.
> - The extractors `OptionalSession<S>` and `RequiredSession<S>`.
> - `SessionToken`, the bearer form of a session id.

> [spec:trapezia:syn:web.session.bearer]
> A `SessionToken` is `trapezia_session.v1.` followed by a lowercase, hyphenated UUID (8-4-4-4-12 hexadecimal digits), 56 bytes in all. `SessionToken::parse` MUST reject every other input, including uppercase hexadecimal, braces, and surrounding whitespace.

> [spec:trapezia:req:web.session.resolution]
> For each request, `SessionMiddleware` MUST read the session id from the configured cookie. When `accept_bearer` is set and the request has no such cookie, it MUST read it from an `Authorization: Bearer` header of at most 1,024 bytes that holds a `SessionToken`.
> - An id whose session the backend does not find MUST be treated as no session. When that id came from the cookie, the response MUST clear the cookie.
> - Any other backend error MUST end the request with `503 Service Unavailable`.
> - A found session MUST be inserted as `CurrentSession<S>`.
>
> `RequiredSession<S>` MUST reject a request without a `CurrentSession<S>` with `401 Unauthorized`.

> [spec:trapezia:req:web.session.sliding]
> When `idle_timeout` is set and a found session expires before `now + idle_timeout / 2`, `SessionMiddleware` MUST extend it to `now + idle_timeout` through `SessionBackend::session(id, Some(..))`. When the id came from the cookie and a `max_age` is configured, the response MUST send the cookie again.

## Application Credentials

> [spec:trapezia:def:web.appauth]
> `web::appauth` defines:
> - `AppBearer`: an extractor holding the raw `trapezia_app.v1.` token from `Authorization` as a `Secret<String>`.
> - `AppAuthMiddleware<V, C>`: a `poem::Middleware` that authenticates every request against one `AccessPolicy` with an `appauth::Authenticator`.
> - `CurrentApp`: an `Arc<AuthenticatedApp>` that the middleware inserts into request extensions.

> [spec:trapezia:req:web.appauth.bearer]
> `AppBearer` MUST reject the request with `401 Unauthorized` and `WWW-Authenticate: Bearer` when:
> - the `Authorization` header is missing or longer than 1,024 bytes;
> - the scheme is not `Bearer`, compared case-insensitively;
> - the token does not start with `trapezia_app.v1.`.

> [spec:trapezia:req:web.appauth.middleware]
> `AppAuthMiddleware` MUST authenticate every request and MUST NOT cache a result.
> - `AuthenticationError::InvalidCredential` MUST yield `401` with `WWW-Authenticate: Bearer error="invalid_token"`.
> - `AuthenticationError::AccessDenied` MUST yield `403` with `WWW-Authenticate: Bearer error="insufficient_scope"`.
> - `AuthenticationError::Authority` MUST yield `503`.
>
> On success it MUST insert `CurrentApp` before calling the inner endpoint.
