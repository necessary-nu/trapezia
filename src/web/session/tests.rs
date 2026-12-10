use std::time::Duration as StdDuration;

use async_trait::async_trait;
use poem::{handler, EndpointExt};

use super::*;
use crate::{session::memory, web::cookie::CookieConfig};

type MemorySession = memory::Session<String>;
type MemoryBackend = memory::Backend<String>;

/// Session tokens that `SessionToken::parse` must accept.
// [spec:trapezia:syn:web.session.bearer/test]
const ACCEPTED_TOKENS: &[&str] = &[
    "trapezia_session.v1.0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e",
    "trapezia_session.v1.00000000-0000-0000-0000-000000000000",
    "trapezia_session.v1.ffffffff-ffff-ffff-ffff-ffffffffffff",
];

/// Near misses that `SessionToken::parse` must reject.
// [spec:trapezia:syn:web.session.bearer/test]
const REJECTED_TOKENS: &[&str] = &[
    "",
    "trapezia_session.v1.",
    "0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e",
    "trapezia_session.v2.0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e",
    "trapezia_app.v1.0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e",
    "TRAPEZIA_SESSION.v1.0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e",
    "trapezia_session.v1.0E3C8A1E-7B2D-4F7E-9C51-1D2A3B4C5D6E",
    "trapezia_session.v1.{0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e}",
    "trapezia_session.v1.0e3c8a1e7b2d4f7e9c511d2a3b4c5d6e",
    "trapezia_session.v1.urn:uuid:0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e",
    " trapezia_session.v1.0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e",
    "trapezia_session.v1.0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e ",
    "trapezia_session.v1.0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6",
    "trapezia_session.v1.0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e0",
    "trapezia_session.v1.0e3c8a1e7-b2d-4f7e-9c51-1d2a3b4c5d6e",
    "trapezia_session.v1.0e3c8a1g-7b2d-4f7e-9c51-1d2a3b4c5d6e",
];

// [spec:trapezia:syn:web.session.bearer/test]
#[test]
fn token_corpus_accepts_only_the_canonical_form() {
    for token in ACCEPTED_TOKENS {
        assert_eq!(token.len(), 56);
        let id = SessionToken::parse(token).expect(token);
        assert_eq!(SessionToken::new(id).expose_secret(), *token);
    }
    for token in REJECTED_TOKENS {
        assert_eq!(SessionToken::parse(token), None, "{token:?}");
    }
}

// [spec:trapezia:syn:web.session.bearer/test]
#[test]
fn tokens_round_trip_for_random_ids() {
    for _ in 0..1000 {
        let id = SessionId::new();
        let token = SessionToken::new(id);
        assert_eq!(token.expose_secret().len(), 56);
        assert_eq!(SessionToken::parse(token.expose_secret()), Some(id));
        assert_eq!(
            SessionToken::parse(&token.expose_secret().to_uppercase()),
            None
        );
    }
    assert_eq!(
        format!("{:?}", SessionToken::new(SessionId::new())),
        "SessionToken([REDACTED])"
    );
}

#[handler]
fn whoami(OptionalSession(session): OptionalSession<MemorySession>) -> String {
    session.map_or_else(|| "anonymous".to_string(), |session| session.data)
}

#[handler]
fn private(RequiredSession(session): RequiredSession<MemorySession>) -> String {
    session.data
}

#[handler]
fn login() -> Response {
    Response::builder()
        .header(header::SET_COOKIE, "__Host-trapezia-session=fresh; Path=/")
        .body("logged in")
}

fn middleware(
    backend: &Arc<MemoryBackend>,
    config: SessionMiddlewareConfig,
) -> SessionMiddleware<MemoryBackend> {
    SessionMiddleware::new(backend.clone(), config)
}

fn with_cookie(value: &str) -> Request {
    Request::builder()
        .header(header::COOKIE, format!("{DEFAULT_COOKIE_NAME}={value}"))
        .finish()
}

fn with_bearer(token: &str) -> Request {
    Request::builder()
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .finish()
}

fn set_cookies(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_string())
        .collect()
}

async fn new_session(backend: &MemoryBackend, expires_in: Duration) -> MemorySession {
    backend
        .new_session("alice".to_string(), Utc::now() + expires_in)
        .await
        .unwrap()
}

// [spec:trapezia:def:web.session/test]
// [spec:trapezia:req:web.session.resolution/test]
#[tokio::test]
async fn cookie_sessions_reach_handlers() {
    let backend = Arc::new(MemoryBackend::default());
    let session = new_session(&backend, Duration::hours(1)).await;
    let app = whoami.with(middleware(&backend, SessionMiddlewareConfig::default()));

    let response = app.get_response(with_cookie(&session.id.to_string())).await;
    assert!(set_cookies(&response).is_empty());
    assert_eq!(response.into_body().into_string().await.unwrap(), "alice");
}

// [spec:trapezia:req:web.session.resolution/test]
#[tokio::test]
async fn missing_sessions_are_anonymous_or_unauthorized() {
    let backend = Arc::new(MemoryBackend::default());
    let open = whoami.with(middleware(&backend, SessionMiddlewareConfig::default()));
    let closed = private.with(middleware(&backend, SessionMiddlewareConfig::default()));

    let response = open.get_response(Request::default()).await;
    assert_eq!(
        response.into_body().into_string().await.unwrap(),
        "anonymous"
    );
    let response = closed.get_response(Request::default()).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// [spec:trapezia:req:web.session.resolution/test]
#[tokio::test]
async fn unknown_and_malformed_cookies_are_cleared() {
    let backend = Arc::new(MemoryBackend::default());
    let app = whoami.with(middleware(&backend, SessionMiddlewareConfig::default()));
    let unknown = SessionId::new().to_string();
    let uppercase = SessionId::new().to_string().to_uppercase();

    for value in [unknown.as_str(), uppercase.as_str(), "not-a-session"] {
        let response = app.get_response(with_cookie(value)).await;
        assert_eq!(
            set_cookies(&response),
            [format!(
                "{DEFAULT_COOKIE_NAME}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
            )]
        );
        assert_eq!(
            response.into_body().into_string().await.unwrap(),
            "anonymous"
        );
    }
}

// [spec:trapezia:req:web.session.resolution/test]
#[tokio::test]
async fn a_handlers_own_cookie_is_not_overridden() {
    let backend = Arc::new(MemoryBackend::default());
    let app = login.with(middleware(&backend, SessionMiddlewareConfig::default()));
    let response = app
        .get_response(with_cookie(&SessionId::new().to_string()))
        .await;
    assert_eq!(
        set_cookies(&response),
        ["__Host-trapezia-session=fresh; Path=/"]
    );
}

// [spec:trapezia:req:web.session.resolution/test]
#[tokio::test]
async fn bearer_tokens_are_read_only_when_enabled() {
    let backend = Arc::new(MemoryBackend::default());
    let session = new_session(&backend, Duration::hours(1)).await;
    let token = SessionToken::new(session.id);
    let enabled = SessionMiddlewareConfig {
        accept_bearer: true,
        ..SessionMiddlewareConfig::default()
    };
    let without = whoami.with(middleware(&backend, SessionMiddlewareConfig::default()));
    let with = whoami.with(middleware(&backend, enabled));

    let response = without
        .get_response(with_bearer(token.expose_secret()))
        .await;
    assert_eq!(
        response.into_body().into_string().await.unwrap(),
        "anonymous"
    );
    let response = with.get_response(with_bearer(token.expose_secret())).await;
    assert_eq!(response.into_body().into_string().await.unwrap(), "alice");

    let padded = format!("{}{}", token.expose_secret(), " ".repeat(1024));
    let expired = SessionToken::new(SessionId::new());
    for header in [
        padded.as_str(),
        "trapezia_app.v1.not-a-session-token",
        expired.expose_secret(),
    ] {
        let response = with.get_response(with_bearer(header)).await;
        assert!(set_cookies(&response).is_empty());
        assert_eq!(
            response.into_body().into_string().await.unwrap(),
            "anonymous"
        );
    }
}

#[derive(Debug, thiserror::Error)]
#[error("session store is down")]
struct StoreDown;

impl SessionLookupError for StoreDown {
    fn is_not_found(&self) -> bool {
        false
    }
}

struct FailingBackend;

#[async_trait]
impl SessionBackend for FailingBackend {
    type Error = StoreDown;
    type Session = MemorySession;
    type SessionData = String;

    async fn new_session(&self, _: String, _: DateTime<Utc>) -> Result<MemorySession, StoreDown> {
        Err(StoreDown)
    }

    async fn session(
        &self,
        _: SessionId,
        _: Option<DateTime<Utc>>,
    ) -> Result<MemorySession, StoreDown> {
        Err(StoreDown)
    }

    async fn clear_stale_sessions(&self) -> Result<(), StoreDown> {
        Err(StoreDown)
    }

    async fn expire(&self, _: SessionId) -> Result<(), StoreDown> {
        Err(StoreDown)
    }
}

// [spec:trapezia:req:web.session.resolution/test]
#[tokio::test]
async fn store_failures_answer_service_unavailable() {
    let app = whoami.with(SessionMiddleware::new(
        Arc::new(FailingBackend),
        SessionMiddlewareConfig::default(),
    ));
    let response = app
        .get_response(with_cookie(&SessionId::new().to_string()))
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(set_cookies(&response).is_empty());
}

fn sliding(max_age: Option<StdDuration>) -> SessionMiddlewareConfig {
    let mut cookie = CookieConfig::new(DEFAULT_COOKIE_NAME).unwrap();
    if let Some(max_age) = max_age {
        cookie = cookie.max_age(max_age);
    }
    SessionMiddlewareConfig {
        cookie,
        accept_bearer: true,
        idle_timeout: Some(Duration::hours(1)),
    }
}

// [spec:trapezia:req:web.session.sliding/test]
#[tokio::test]
async fn sessions_near_expiry_slide_and_resend_the_cookie() {
    let backend = Arc::new(MemoryBackend::default());
    let app = whoami.with(middleware(
        &backend,
        sliding(Some(StdDuration::from_secs(3600))),
    ));

    let session = new_session(&backend, Duration::minutes(10)).await;
    let response = app.get_response(with_cookie(&session.id.to_string())).await;
    assert_eq!(
        set_cookies(&response),
        [format!(
            "{DEFAULT_COOKIE_NAME}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600",
            session.id
        )]
    );
    let extended = backend.session(session.id, None).await.unwrap().expires_at;
    assert!(extended > Utc::now() + Duration::minutes(59));

    let fresh = new_session(&backend, Duration::minutes(50)).await;
    let response = app.get_response(with_cookie(&fresh.id.to_string())).await;
    assert!(set_cookies(&response).is_empty());
    assert_eq!(
        backend.session(fresh.id, None).await.unwrap().expires_at,
        fresh.expires_at
    );
}

// [spec:trapezia:req:web.session.sliding/test]
#[tokio::test]
async fn sliding_resends_cookies_only_when_persistent() {
    let backend = Arc::new(MemoryBackend::default());
    let browser_session = whoami.with(middleware(&backend, sliding(None)));
    let persistent = whoami.with(middleware(
        &backend,
        sliding(Some(StdDuration::from_secs(3600))),
    ));

    let session = new_session(&backend, Duration::minutes(10)).await;
    let response = browser_session
        .get_response(with_cookie(&session.id.to_string()))
        .await;
    assert!(set_cookies(&response).is_empty());

    let session = new_session(&backend, Duration::minutes(10)).await;
    let token = SessionToken::new(session.id);
    let response = persistent
        .get_response(with_bearer(token.expose_secret()))
        .await;
    assert!(set_cookies(&response).is_empty());
    assert!(
        backend.session(session.id, None).await.unwrap().expires_at
            > Utc::now() + Duration::minutes(59)
    );
}
