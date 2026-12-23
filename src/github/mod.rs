//! GitHub login, identity links, and GitHub App lookups.
//!
//! [`GitHubOAuth`] runs GitHub's browser and device login flows and verifies tokens that clients
//! obtained on their own. Browser flows keep their state on the server in a [`LoginFlowStore`];
//! the browser carries only a random selector.

mod app;
#[cfg(feature = "fdb")]
pub mod fdb;
mod flow;
mod identity;
mod oauth;

use std::{fmt, time::Duration as StdDuration};

use chrono::Duration;
pub use reqwest::Url;
use reqwest::{header, Method, RequestBuilder, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};

pub use app::{GitHubApp, GitHubAppConfig, MembershipState, TeamMembership, TeamRole};
#[cfg(feature = "fdb")]
pub use fdb::{FdbGitHubIdentities, FdbLoginFlowError, FdbLoginFlows};
pub use flow::{
    LoginFlowStore, MemoryLoginFlowError, MemoryLoginFlowStore, NewLoginFlow, StoredLoginFlow,
};
#[cfg(feature = "postgres")]
pub use flow::{PgLoginFlowError, PgLoginFlows};
#[cfg(feature = "postgres")]
pub use identity::PgGitHubIdentities;
pub use identity::{GitHubIdentity, GitHubIdentityStore, IdentityError};
pub use oauth::{DeviceLogin, DevicePoll, GitHubLogin, GitHubOAuth, LoginBinding, LoginStart};
pub use rustls::RootCertStore;

const USER_AGENT: &str = concat!("trapezia/", env!("CARGO_PKG_VERSION"));
const API_VERSION: &str = "2022-11-28";
const REQUEST_TIMEOUT: StdDuration = StdDuration::from_secs(30);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_CLIENT_ID_BYTES: usize = 128;
const MAX_NAME_SEGMENT_BYTES: usize = 100;
const MIN_FLOW_TTL_SECONDS: i64 = 60;
const MAX_FLOW_TTL_SECONDS: i64 = 900;

/// Base URLs of the GitHub instance to talk to. Both must end in `/`.
// [spec:trapezia:def:github.config+1]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitHubEndpoints {
    pub web: Url,
    pub api: Url,
}

impl Default for GitHubEndpoints {
    fn default() -> Self {
        Self {
            web: Url::parse("https://github.com/").expect("static URL parses"),
            api: Url::parse("https://api.github.com/").expect("static URL parses"),
        }
    }
}

// [spec:trapezia:def:github.config+1]
pub struct GitHubConfig {
    pub client_id: String,
    pub client_secret: SecretString,
    pub redirect_uri: Url,
    pub scopes: Vec<String>,
    pub flow_ttl: Duration,
    pub endpoints: GitHubEndpoints,
}

impl GitHubConfig {
    pub fn new(
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: Url,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret,
            redirect_uri,
            scopes: Vec::new(),
            flow_ttl: Duration::minutes(10),
            endpoints: GitHubEndpoints::default(),
        }
    }

    pub fn scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    pub fn flow_ttl(mut self, flow_ttl: Duration) -> Self {
        self.flow_ttl = flow_ttl;
        self
    }

    pub fn endpoints(mut self, endpoints: GitHubEndpoints) -> Self {
        self.endpoints = endpoints;
        self
    }

    // [spec:trapezia:req:github.config.validation]
    pub fn validate(&self) -> Result<(), Error> {
        if !is_valid_client_id(&self.client_id) {
            return Err(Error::InvalidConfiguration("client_id"));
        }
        if self.client_secret.expose_secret().is_empty() {
            return Err(Error::InvalidConfiguration("client_secret"));
        }
        if !is_https_url(&self.redirect_uri) {
            return Err(Error::InvalidConfiguration("redirect_uri"));
        }
        validate_endpoints(&self.endpoints)?;
        let ttl = self.flow_ttl.num_seconds();
        if !(MIN_FLOW_TTL_SECONDS..=MAX_FLOW_TTL_SECONDS).contains(&ttl) {
            return Err(Error::InvalidConfiguration("flow_ttl"));
        }
        Ok(())
    }
}

// [spec:trapezia:req:github.login.secrets+1]
impl fmt::Debug for GitHubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .field("flow_ttl", &self.flow_ttl)
            .field("endpoints", &self.endpoints)
            .finish()
    }
}

// [spec:trapezia:req:github.config.validation]
pub(crate) fn is_valid_client_id(client_id: &str) -> bool {
    !client_id.is_empty()
        && client_id.len() <= MAX_CLIENT_ID_BYTES
        && client_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

// [spec:trapezia:req:github.config.validation]
fn is_https_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

// [spec:trapezia:req:github.config.validation]
pub(crate) fn validate_endpoints(endpoints: &GitHubEndpoints) -> Result<(), Error> {
    for (name, url) in [("web", &endpoints.web), ("api", &endpoints.api)] {
        if !is_https_url(url) || url.query().is_some() || !url.path().ends_with('/') {
            return Err(Error::InvalidConfiguration(name));
        }
    }
    Ok(())
}

/// Whether `value` is safe to place in a URL path as a GitHub login, organization, or team slug.
pub(crate) fn is_valid_name_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_NAME_SEGMENT_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && value.bytes().any(|b| b != b'.')
}

/// GitHub's numeric account id. Unlike a login, it never changes and is never reused.
// [spec:trapezia:def:github.config+1]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct GitHubUserId(i64);

impl GitHubUserId {
    pub fn new(id: i64) -> Option<Self> {
        (id > 0).then_some(Self(id))
    }

    pub fn get(self) -> i64 {
        self.0
    }
}

impl fmt::Display for GitHubUserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl<'de> Deserialize<'de> for GitHubUserId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = i64::deserialize(deserializer)?;
        Self::new(id).ok_or_else(|| serde::de::Error::custom("GitHub user id must be positive"))
    }
}

// [spec:trapezia:def:github.config+1]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawGitHubUser")]
pub struct GitHubUser {
    pub id: GitHubUserId,
    pub login: String,
    pub name: Option<String>,
}

#[derive(Deserialize)]
struct RawGitHubUser {
    id: GitHubUserId,
    login: String,
    #[serde(default)]
    name: Option<String>,
}

impl TryFrom<RawGitHubUser> for GitHubUser {
    type Error = &'static str;

    fn try_from(raw: RawGitHubUser) -> Result<Self, Self::Error> {
        if !is_valid_name_segment(&raw.login) {
            return Err("GitHub login is not well-formed");
        }
        Ok(Self {
            id: raw.id,
            login: raw.login,
            name: raw.name,
        })
    }
}

// [spec:trapezia:def:github.config+1]
pub struct AccessToken(SecretString);

impl AccessToken {
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

// [spec:trapezia:req:github.login.secrets+1]
impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken([REDACTED])")
    }
}

// [spec:trapezia:def:github.config+1]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid GitHub configuration: {0}")]
    InvalidConfiguration(&'static str),

    #[error("login binding must be between 16 and 1024 bytes")]
    InvalidBinding,

    #[error("login context must be at most 2048 bytes")]
    InvalidContext,

    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),

    #[error("GitHub login failed")]
    LoginFailed,

    #[error("token was not issued to this GitHub application")]
    InvalidToken,

    #[error("GitHub answered with HTTP status {status}")]
    Api { status: u16 },

    #[error("GitHub sent a response this client cannot use")]
    InvalidResponse,

    #[error("could not complete the request to GitHub")]
    Transport(#[source] reqwest::Error),

    #[error("secure random generation failed")]
    Entropy,

    #[error("could not sign the GitHub App JWT")]
    Signing,

    #[error("login flow store failed")]
    Store(#[source] Box<dyn std::error::Error + Send + Sync>),
}

// [spec:trapezia:req:github.transport]
#[derive(Clone)]
pub(crate) struct Transport {
    client: reqwest::Client,
}

impl Transport {
    // [spec:trapezia:req:github.transport]
    pub(crate) fn new(roots: Option<RootCertStore>) -> Result<Self, Error> {
        let roots = roots.unwrap_or_else(|| RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        });
        let tls = crate::pqc_client_config(roots)
            .map_err(|_| Error::InvalidConfiguration("TLS client"))?;
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|_| Error::InvalidConfiguration("HTTP client"))?;
        Ok(Self { client })
    }

    pub(crate) fn web_post(&self, url: Url) -> RequestBuilder {
        self.client
            .post(url)
            .header(header::ACCEPT, "application/json")
    }

    // [spec:trapezia:req:github.transport]
    pub(crate) fn api(&self, method: Method, url: Url) -> RequestBuilder {
        self.client
            .request(method, url)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION)
    }

    /// Sends `request` and reads at most [`MAX_RESPONSE_BYTES`] of its body.
    pub(crate) async fn send(&self, request: RequestBuilder) -> Result<Reply, Error> {
        let mut response = request.send().await.map_err(Error::Transport)?;
        let status = response.status();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(Error::Transport)? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(Error::InvalidResponse);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Reply { status, body })
    }
}

pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    body: Vec<u8>,
}

impl Reply {
    // [spec:trapezia:req:github.transport]
    pub(crate) fn expect(self, status: StatusCode) -> Result<Self, Error> {
        if self.status == status {
            Ok(self)
        } else {
            Err(Error::Api {
                status: self.status.as_u16(),
            })
        }
    }

    /// Decoding errors are dropped because serde may quote the body in them.
    // [spec:trapezia:req:github.transport]
    pub(crate) fn json<T: DeserializeOwned>(&self) -> Result<T, Error> {
        serde_json::from_slice(&self.body).map_err(|_| Error::InvalidResponse)
    }
}

/// Appends `segments` to `base`, percent-encoding each one as a single path segment.
pub(crate) fn endpoint_url(base: &Url, segments: &[&str]) -> Result<Url, Error> {
    let mut url = base.clone();
    url.path_segments_mut()
        .map_err(|_| Error::InvalidConfiguration("endpoint"))?
        .pop_if_empty()
        .extend(segments);
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> GitHubConfig {
        GitHubConfig::new(
            "Iv23liExample",
            SecretString::from("shh".to_string()),
            Url::parse("https://app.example/auth/github/callback").unwrap(),
        )
    }

    // [spec:trapezia:req:github.config.validation/test]
    #[test]
    fn accepts_a_well_formed_configuration() {
        config().validate().unwrap();
    }

    // [spec:trapezia:req:github.config.validation/test]
    #[test]
    fn rejects_malformed_client_ids_and_secrets() {
        for client_id in ["", "has space", "slash/id", &"a".repeat(129)] {
            let mut cfg = config();
            cfg.client_id = client_id.to_string();
            assert!(matches!(
                cfg.validate(),
                Err(Error::InvalidConfiguration("client_id"))
            ));
        }
        let mut cfg = config();
        cfg.client_secret = SecretString::from(String::new());
        assert!(matches!(
            cfg.validate(),
            Err(Error::InvalidConfiguration("client_secret"))
        ));
    }

    // [spec:trapezia:req:github.config.validation/test]
    #[test]
    fn rejects_insecure_or_ambiguous_urls() {
        for redirect in [
            "http://app.example/callback",
            "https://user@app.example/callback",
            "https://app.example/callback#frag",
        ] {
            let mut cfg = config();
            cfg.redirect_uri = Url::parse(redirect).unwrap();
            assert!(matches!(
                cfg.validate(),
                Err(Error::InvalidConfiguration("redirect_uri"))
            ));
        }
        for api in [
            "http://api.github.com/",
            "https://api.github.com/v3",
            "https://api.github.com/?x=1",
            "https://user:pass@api.github.com/",
        ] {
            let cfg = config().endpoints(GitHubEndpoints {
                api: Url::parse(api).unwrap(),
                ..GitHubEndpoints::default()
            });
            assert!(matches!(
                cfg.validate(),
                Err(Error::InvalidConfiguration("api"))
            ));
        }
        let cfg = config().endpoints(GitHubEndpoints {
            web: Url::parse("https://github.example/sub").unwrap(),
            ..GitHubEndpoints::default()
        });
        assert!(matches!(
            cfg.validate(),
            Err(Error::InvalidConfiguration("web"))
        ));
    }

    // [spec:trapezia:req:github.config.validation/test]
    #[test]
    fn bounds_the_flow_lifetime() {
        for ttl in [Duration::seconds(59), Duration::seconds(901)] {
            assert!(matches!(
                config().flow_ttl(ttl).validate(),
                Err(Error::InvalidConfiguration("flow_ttl"))
            ));
        }
        for ttl in [Duration::seconds(60), Duration::seconds(900)] {
            config().flow_ttl(ttl).validate().unwrap();
        }
    }

    // [spec:trapezia:req:github.login.secrets+1/test]
    #[test]
    fn debug_output_redacts_client_secret_and_tokens() {
        let rendered = format!("{:?}", config());
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("shh"));
        let token = AccessToken(SecretString::from("gho_secret".to_string()));
        assert_eq!(format!("{token:?}"), "AccessToken([REDACTED])");
        assert_eq!(token.expose_secret(), "gho_secret");
    }

    // [spec:trapezia:def:github.config+1/test]
    #[test]
    fn users_require_positive_ids_and_safe_logins() {
        let user: GitHubUser =
            serde_json::from_str(r#"{"id": 42, "login": "octo-cat", "name": null}"#).unwrap();
        assert_eq!(user.id.get(), 42);
        assert!(serde_json::from_str::<GitHubUser>(r#"{"id": 0, "login": "octocat"}"#).is_err());
        assert!(serde_json::from_str::<GitHubUser>(r#"{"id": 1, "login": "../x"}"#).is_err());
        assert!(serde_json::from_str::<GitHubUser>(r#"{"id": 1, "login": ".."}"#).is_err());
    }

    // [spec:trapezia:def:github.config+1/test]
    #[test]
    fn defaults_point_at_github_com() {
        let cfg = config();
        assert_eq!(cfg.endpoints.web.as_str(), "https://github.com/");
        assert_eq!(cfg.endpoints.api.as_str(), "https://api.github.com/");
        assert_eq!(cfg.flow_ttl, Duration::minutes(10));
        assert!(cfg.scopes.is_empty());
    }

    #[test]
    fn endpoint_urls_encode_each_segment() {
        let base = Url::parse("https://ghe.example/api/v3/").unwrap();
        let url = endpoint_url(&base, &["applications", "a/b", "token"]).unwrap();
        assert_eq!(
            url.as_str(),
            "https://ghe.example/api/v3/applications/a%2Fb/token"
        );
    }
}
