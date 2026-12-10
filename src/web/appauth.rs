use std::{fmt, sync::Arc};

use poem::{
    http::{header, StatusCode},
    Endpoint, FromRequest, IntoResponse, Middleware, Request, RequestBody, Response, Result,
};
use secrecy::{ExposeSecret, SecretString};

use crate::appauth::{
    AccessPolicy, AuthenticatedApp, AuthenticationError, Authenticator, Clock, CredentialVerifier,
    SystemClock,
};

const APP_TOKEN_PREFIX: &str = "trapezia_app.v1.";
const MAX_AUTHORIZATION_BYTES: usize = 1024;

/// The application token from `Authorization: Bearer`, for handlers that build their
/// `AccessPolicy` from the request and call `Authenticator::authenticate` themselves.
// [spec:trapezia:def:web.appauth+1]
pub struct AppBearer(SecretString);

impl AppBearer {
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for AppBearer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppBearer([REDACTED])")
    }
}

// [spec:trapezia:req:web.appauth.bearer]
fn app_token(request: &Request) -> Option<&str> {
    let value = request.headers().get(header::AUTHORIZATION)?;
    if value.len() > MAX_AUTHORIZATION_BYTES {
        return None;
    }
    let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && token.starts_with(APP_TOKEN_PREFIX)).then_some(token)
}

/// An RFC 6750 challenge: no `error` when no credential was sent, as the RFC asks.
// [spec:trapezia:req:web.appauth.bearer]
// [spec:trapezia:req:web.appauth.middleware]
fn challenge(status: StatusCode, error: Option<&str>) -> poem::Error {
    let value = match error {
        Some(error) => format!("Bearer error=\"{error}\""),
        None => "Bearer".to_string(),
    };
    poem::Error::from_response(
        Response::builder()
            .status(status)
            .header(header::WWW_AUTHENTICATE, value)
            .finish(),
    )
}

// [spec:trapezia:req:web.appauth.bearer]
impl<'a> FromRequest<'a> for AppBearer {
    async fn from_request(request: &'a Request, _body: &mut RequestBody) -> Result<Self> {
        app_token(request)
            .map(|token| Self(SecretString::from(token.to_string())))
            .ok_or_else(|| challenge(StatusCode::UNAUTHORIZED, None))
    }
}

/// The application `AppAuthMiddleware` authenticated for this request. It is valid for this
/// request only.
// [spec:trapezia:def:web.appauth+1]
#[derive(Clone, Debug)]
pub struct CurrentApp(pub Arc<AuthenticatedApp>);

impl<'a> FromRequest<'a> for CurrentApp {
    async fn from_request(request: &'a Request, _body: &mut RequestBody) -> Result<Self> {
        request
            .extensions()
            .get::<CurrentApp>()
            .cloned()
            .ok_or_else(|| challenge(StatusCode::UNAUTHORIZED, None))
    }
}

// [spec:trapezia:def:web.appauth+1]
pub struct AppAuthMiddleware<V, C = SystemClock> {
    authenticator: Arc<Authenticator<V, C>>,
    policy: Arc<AccessPolicy>,
}

impl<V, C> AppAuthMiddleware<V, C> {
    pub fn new(authenticator: Arc<Authenticator<V, C>>, policy: AccessPolicy) -> Self {
        Self {
            authenticator,
            policy: Arc::new(policy),
        }
    }
}

impl<E, V, C> Middleware<E> for AppAuthMiddleware<V, C>
where
    E: Endpoint,
    V: CredentialVerifier + 'static,
    C: Clock + 'static,
{
    type Output = AppAuthEndpoint<E, V, C>;

    fn transform(&self, inner: E) -> Self::Output {
        AppAuthEndpoint {
            inner,
            authenticator: self.authenticator.clone(),
            policy: self.policy.clone(),
        }
    }
}

pub struct AppAuthEndpoint<E, V, C> {
    inner: E,
    authenticator: Arc<Authenticator<V, C>>,
    policy: Arc<AccessPolicy>,
}

impl<E, V, C> Endpoint for AppAuthEndpoint<E, V, C>
where
    E: Endpoint,
    V: CredentialVerifier + 'static,
    C: Clock + 'static,
{
    type Output = Response;

    // [spec:trapezia:req:web.appauth.middleware]
    async fn call(&self, mut request: Request) -> Result<Self::Output> {
        let token = app_token(&request)
            .map(|token| SecretString::from(token.to_string()))
            .ok_or_else(|| challenge(StatusCode::UNAUTHORIZED, None))?;
        let app = self
            .authenticator
            .authenticate(token.expose_secret(), &self.policy)
            .await
            .map_err(|error| match error {
                AuthenticationError::InvalidCredential => {
                    challenge(StatusCode::UNAUTHORIZED, Some("invalid_token"))
                }
                AuthenticationError::AccessDenied => {
                    challenge(StatusCode::FORBIDDEN, Some("insufficient_scope"))
                }
                AuthenticationError::Authority(error) => {
                    tracing::warn!(target: "trapezia::appauth", error = %error, "credential store unavailable");
                    poem::Error::from_status(StatusCode::SERVICE_UNAVAILABLE)
                }
            })?;
        request.extensions_mut().insert(CurrentApp(Arc::new(app)));
        Ok(self.inner.call(request).await?.into_response())
    }
}

#[cfg(test)]
mod tests {
    use poem::{handler, EndpointExt};

    use super::*;
    use crate::appauth::{
        testing::MemoryAuthority, Audience, Authorization, CredentialManager, Expiry, NewAppAuth,
        Scope,
    };

    #[handler]
    fn whoami(CurrentApp(app): CurrentApp) -> String {
        app.id().to_string()
    }

    #[handler]
    fn echo(token: AppBearer) -> String {
        token.expose_secret().len().to_string()
    }

    fn policy(scope: &str) -> AccessPolicy {
        AccessPolicy::new(Audience::new("blobby").unwrap())
            .require_scope(Scope::new(scope).unwrap())
            .unwrap()
    }

    async fn issue(authority: &MemoryAuthority) -> (String, String) {
        let authorization = Authorization::new(Audience::new("blobby").unwrap())
            .add_scope(Scope::new("read").unwrap())
            .unwrap();
        let created = CredentialManager::new(authority.clone())
            .create(NewAppAuth::new("training-job", authorization, Expiry::Never).unwrap())
            .await
            .unwrap();
        (
            created.token.expose_secret().to_string(),
            created.app_auth.id.to_string(),
        )
    }

    fn bearer(token: &str) -> Request {
        Request::builder()
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .finish()
    }

    fn www_authenticate(response: &Response) -> Option<&str> {
        response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .map(|value| value.to_str().unwrap())
    }

    // [spec:trapezia:def:web.appauth+1/test]
    // [spec:trapezia:req:web.appauth.middleware/test]
    #[tokio::test]
    async fn valid_credentials_reach_the_handler() {
        let authority = MemoryAuthority::default();
        let (token, app_id) = issue(&authority).await;
        let app = whoami.with(AppAuthMiddleware::new(
            Arc::new(Authenticator::new(authority)),
            policy("read"),
        ));
        let response = app.get_response(bearer(&token)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.into_body().into_string().await.unwrap(), app_id);
    }

    // [spec:trapezia:req:web.appauth.middleware/test]
    #[tokio::test]
    async fn failures_map_to_bearer_challenges() {
        let authority = MemoryAuthority::default();
        let (token, _) = issue(&authority).await;
        let authenticator = Arc::new(Authenticator::new(authority));
        let reader = whoami.with(AppAuthMiddleware::new(
            authenticator.clone(),
            policy("read"),
        ));
        let writer = whoami.with(AppAuthMiddleware::new(authenticator, policy("write")));

        let response = writer.get_response(bearer(&token)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            www_authenticate(&response),
            Some("Bearer error=\"insufficient_scope\"")
        );

        let forged = format!("{}x", &token[..token.len() - 1]);
        let response = reader.get_response(bearer(&forged)).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            www_authenticate(&response),
            Some("Bearer error=\"invalid_token\"")
        );

        let response = reader.get_response(Request::default()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(www_authenticate(&response), Some("Bearer"));
    }

    // [spec:trapezia:req:web.appauth.middleware/test]
    #[tokio::test]
    async fn an_unreachable_store_answers_service_unavailable() {
        let app = whoami.with(AppAuthMiddleware::new(
            Arc::new(Authenticator::new(MemoryAuthority {
                unreachable: true,
                ..MemoryAuthority::default()
            })),
            policy("read"),
        ));
        let (token, _) = issue(&MemoryAuthority::default()).await;
        let response = app.get_response(bearer(&token)).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    // [spec:trapezia:req:web.appauth.middleware/test]
    #[tokio::test]
    async fn revocation_takes_effect_on_the_next_request() {
        let authority = MemoryAuthority::default();
        let created = CredentialManager::new(authority.clone())
            .create(
                NewAppAuth::new(
                    "training-job",
                    Authorization::new(Audience::new("blobby").unwrap())
                        .add_scope(Scope::new("read").unwrap())
                        .unwrap(),
                    Expiry::Never,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        let app = whoami.with(AppAuthMiddleware::new(
            Arc::new(Authenticator::new(authority.clone())),
            policy("read"),
        ));
        let token = created.token.expose_secret().to_string();
        assert_eq!(
            app.get_response(bearer(&token)).await.status(),
            StatusCode::OK
        );

        CredentialManager::new(authority)
            .revoke(created.credential.id)
            .await
            .unwrap();
        assert_eq!(
            app.get_response(bearer(&token)).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    // [spec:trapezia:req:web.appauth.bearer/test]
    #[tokio::test]
    async fn the_extractor_takes_only_bounded_app_tokens() {
        let app = echo;
        let valid = format!("{APP_TOKEN_PREFIX}{}", "a".repeat(80));
        let response = app.get_response(bearer(&valid)).await;
        assert_eq!(response.into_body().into_string().await.unwrap(), "96");

        let lowercase_scheme = Request::builder()
            .header(header::AUTHORIZATION, format!("bearer {valid}"))
            .finish();
        assert_eq!(
            app.get_response(lowercase_scheme).await.status(),
            StatusCode::OK
        );

        let oversized = format!("{APP_TOKEN_PREFIX}{}", "a".repeat(1024));
        let basic = Request::builder()
            .header(header::AUTHORIZATION, format!("Basic {valid}"))
            .finish();
        for request in [
            Request::default(),
            bearer(&oversized),
            bearer("trapezia_session.v1.0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e"),
            basic,
        ] {
            let response = app.get_response(request).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(www_authenticate(&response), Some("Bearer"));
        }
        assert_eq!(
            format!("{:?}", AppBearer(SecretString::from(valid))),
            "AppBearer([REDACTED])"
        );
    }
}
