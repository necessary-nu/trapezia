use std::{fmt, sync::Arc};

use chrono::{DateTime, Duration, Utc};
use poem::{
    http::{header, StatusCode},
    Endpoint, FromRequest, IntoResponse, Middleware, Request, RequestBody, Response, Result,
};
use secrecy::{ExposeSecret, SecretString};

use super::cookie::{clear_cookie_header, read_cookie, set_cookie_header, CookieConfig};
use crate::session::{self, SessionBackend, SessionId};

pub const DEFAULT_COOKIE_NAME: &str = "__Host-trapezia-session";
const TOKEN_PREFIX: &str = "trapezia_session.v1.";
const MAX_AUTHORIZATION_BYTES: usize = 1024;

/// What the middleware needs from a backend's session record.
// [spec:trapezia:def:web.session]
pub trait SessionRecord: Clone + Send + Sync + 'static {
    fn id(&self) -> SessionId;
    fn expires_at(&self) -> DateTime<Utc>;
}

/// Separates "no such session" from a failing store, which must not look like a logout.
// [spec:trapezia:def:web.session]
pub trait SessionLookupError {
    fn is_not_found(&self) -> bool;
}

macro_rules! impl_session_record {
    ($session:ty) => {
        impl<D: Clone + Send + Sync + 'static> SessionRecord for $session {
            fn id(&self) -> SessionId {
                self.id
            }

            fn expires_at(&self) -> DateTime<Utc> {
                self.expires_at
            }
        }
    };
}

impl_session_record!(session::memory::Session<D>);
#[cfg(feature = "fdb")]
impl_session_record!(session::fdb::Session<D>);
#[cfg(feature = "postgres")]
impl_session_record!(session::postgres::Session<D>);
#[cfg(feature = "redis")]
impl_session_record!(session::redis::Session<D>);

// [spec:trapezia:def:web.session]
impl SessionLookupError for session::memory::Error {
    fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound)
    }
}

#[cfg(feature = "fdb")]
impl SessionLookupError for session::fdb::Error {
    fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound)
    }
}

// [spec:trapezia:def:web.session]
#[cfg(feature = "postgres")]
impl SessionLookupError for session::postgres::Error {
    fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound)
    }
}

// [spec:trapezia:def:web.session]
#[cfg(feature = "redis")]
impl SessionLookupError for session::redis::Error {
    fn is_not_found(&self) -> bool {
        matches!(self, Self::KeyNotFound)
    }
}

/// A session id in the form command-line clients send as `Authorization: Bearer`.
// [spec:trapezia:def:web.session]
pub struct SessionToken(SecretString);

impl SessionToken {
    // [spec:trapezia:syn:web.session.bearer]
    pub fn new(id: SessionId) -> Self {
        let mut token = String::with_capacity(TOKEN_PREFIX.len() + 36);
        token.push_str(TOKEN_PREFIX);
        token.push_str(&id.to_string());
        Self(SecretString::from(token))
    }

    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }

    // [spec:trapezia:syn:web.session.bearer]
    pub fn parse(token: &str) -> Option<SessionId> {
        parse_session_id(token.strip_prefix(TOKEN_PREFIX)?)
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken([REDACTED])")
    }
}

/// Accepts only the lowercase hyphenated form, so each session id has exactly one spelling.
// [spec:trapezia:syn:web.session.bearer]
fn parse_session_id(value: &str) -> Option<SessionId> {
    let well_formed = value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        });
    if !well_formed {
        return None;
    }
    uuid::Uuid::parse_str(value).ok().map(SessionId::from)
}

// [spec:trapezia:def:web.session]
#[derive(Clone, Debug)]
pub struct SessionMiddlewareConfig {
    pub cookie: CookieConfig,
    pub accept_bearer: bool,
    pub idle_timeout: Option<Duration>,
}

impl Default for SessionMiddlewareConfig {
    fn default() -> Self {
        Self {
            cookie: CookieConfig::new(DEFAULT_COOKIE_NAME).expect("the default name is valid"),
            accept_bearer: false,
            idle_timeout: None,
        }
    }
}

// [spec:trapezia:def:web.session]
#[derive(Clone, Debug)]
pub struct CurrentSession<S>(pub S);

// [spec:trapezia:def:web.session]
pub struct OptionalSession<S>(pub Option<S>);

// [spec:trapezia:def:web.session]
pub struct RequiredSession<S>(pub S);

impl<'a, S: SessionRecord> FromRequest<'a> for OptionalSession<S> {
    async fn from_request(request: &'a Request, _body: &mut RequestBody) -> Result<Self> {
        Ok(Self(
            request
                .extensions()
                .get::<CurrentSession<S>>()
                .map(|current| current.0.clone()),
        ))
    }
}

// [spec:trapezia:req:web.session.resolution]
impl<'a, S: SessionRecord> FromRequest<'a> for RequiredSession<S> {
    async fn from_request(request: &'a Request, _body: &mut RequestBody) -> Result<Self> {
        request
            .extensions()
            .get::<CurrentSession<S>>()
            .map(|current| Self(current.0.clone()))
            .ok_or_else(|| poem::Error::from_status(StatusCode::UNAUTHORIZED))
    }
}

// [spec:trapezia:def:web.session]
pub struct SessionMiddleware<B> {
    backend: Arc<B>,
    config: Arc<SessionMiddlewareConfig>,
}

impl<B> SessionMiddleware<B> {
    pub fn new(backend: Arc<B>, config: SessionMiddlewareConfig) -> Self {
        Self {
            backend,
            config: Arc::new(config),
        }
    }
}

impl<E, B> Middleware<E> for SessionMiddleware<B>
where
    E: Endpoint,
    B: SessionBackend + 'static,
    B::Session: SessionRecord,
    B::Error: SessionLookupError,
{
    type Output = SessionEndpoint<E, B>;

    fn transform(&self, inner: E) -> Self::Output {
        SessionEndpoint {
            inner,
            backend: self.backend.clone(),
            config: self.config.clone(),
        }
    }
}

pub struct SessionEndpoint<E, B> {
    inner: E,
    backend: Arc<B>,
    config: Arc<SessionMiddlewareConfig>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Cookie,
    Bearer,
}

enum Presented {
    Nothing,
    MalformedCookie,
    Id(SessionId, Source),
}

enum Resolution<S> {
    Missing,
    Found(S),
    Extended(S),
}

impl<E, B> SessionEndpoint<E, B>
where
    B: SessionBackend,
    B::Session: SessionRecord,
    B::Error: SessionLookupError,
{
    // [spec:trapezia:req:web.session.resolution]
    fn presented(&self, request: &Request) -> Presented {
        if let Some(value) = read_cookie(request, self.config.cookie.name()) {
            return parse_session_id(value).map_or(Presented::MalformedCookie, |id| {
                Presented::Id(id, Source::Cookie)
            });
        }
        if !self.config.accept_bearer {
            return Presented::Nothing;
        }
        request
            .headers()
            .get(header::AUTHORIZATION)
            .filter(|value| value.len() <= MAX_AUTHORIZATION_BYTES)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .and_then(|(_, token)| SessionToken::parse(token))
            .map_or(Presented::Nothing, |id| Presented::Id(id, Source::Bearer))
    }

    // [spec:trapezia:req:web.session.resolution]
    // [spec:trapezia:req:web.session.sliding]
    async fn resolve(&self, id: SessionId) -> Result<Resolution<B::Session>> {
        let session = match self.backend.session(id, None).await {
            Ok(session) => session,
            Err(error) if error.is_not_found() => return Ok(Resolution::Missing),
            Err(error) => return Err(store_unavailable(&error)),
        };
        let Some(idle_timeout) = self.config.idle_timeout else {
            return Ok(Resolution::Found(session));
        };
        let now = Utc::now();
        if session.expires_at() >= now + idle_timeout / 2 {
            return Ok(Resolution::Found(session));
        }
        match self.backend.session(id, Some(now + idle_timeout)).await {
            Ok(session) => Ok(Resolution::Extended(session)),
            Err(error) if error.is_not_found() => Ok(Resolution::Missing),
            Err(error) => Err(store_unavailable(&error)),
        }
    }
}

fn store_unavailable(error: &dyn std::error::Error) -> poem::Error {
    tracing::warn!(target: "trapezia::session", error = %error, "session store unavailable");
    poem::Error::from_status(StatusCode::SERVICE_UNAVAILABLE)
}

impl<E, B> Endpoint for SessionEndpoint<E, B>
where
    E: Endpoint,
    B: SessionBackend + 'static,
    B::Session: SessionRecord,
    B::Error: SessionLookupError,
{
    type Output = Response;

    // [spec:trapezia:req:web.session.resolution]
    // [spec:trapezia:req:web.session.sliding]
    async fn call(&self, mut request: Request) -> Result<Self::Output> {
        let cookie = &self.config.cookie;
        let mut set_cookie = None;
        match self.presented(&request) {
            Presented::Nothing => {}
            Presented::MalformedCookie => set_cookie = Some(clear_cookie_header(cookie)),
            Presented::Id(id, source) => {
                let session = match self.resolve(id).await? {
                    Resolution::Missing => {
                        if source == Source::Cookie {
                            set_cookie = Some(clear_cookie_header(cookie));
                        }
                        None
                    }
                    Resolution::Found(session) => Some(session),
                    Resolution::Extended(session) => {
                        if source == Source::Cookie && cookie.max_age.is_some() {
                            set_cookie = set_cookie_header(cookie, &id.to_string()).ok();
                        }
                        Some(session)
                    }
                };
                if let Some(session) = session {
                    request.extensions_mut().insert(CurrentSession(session));
                }
            }
        }

        let mut response = self.inner.call(request).await?.into_response();
        if let Some(value) = set_cookie {
            // A handler that set this cookie itself (a login or logout) has the last word.
            let prefix = format!("{}=", cookie.name());
            let handler_set_it = response
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|existing| existing.as_bytes().starts_with(prefix.as_bytes()));
            if !handler_set_it {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests;
