use std::{fmt, time::Duration as StdDuration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
use rand::{rngs::SysRng, TryRng};
use reqwest::{header, Method, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{
    endpoint_url,
    flow::{LoginFlowStore, NewLoginFlow},
    AccessToken, Error, GitHubConfig, GitHubUser, RootCertStore, Transport, Url,
};
use crate::appauth::{Clock, SystemClock};

const MIN_BINDING_BYTES: usize = 16;
const MAX_BINDING_BYTES: usize = 1024;
const MAX_CONTEXT_BYTES: usize = 2048;
const STATE_CHARS: usize = 43;
const MAX_CODE_BYTES: usize = 256;
const MAX_TOKEN_BYTES: usize = 255;
const MAX_ISSUED_TOKEN_BYTES: usize = 1024;
const MAX_DEVICE_CODE_BYTES: usize = 1024;
const MAX_USER_CODE_BYTES: usize = 64;
const MAX_DEVICE_EXPIRY_SECONDS: u64 = 3600;
const DEFAULT_DEVICE_INTERVAL_SECONDS: u64 = 5;
const DEFAULT_SLOW_DOWN_INTERVAL_SECONDS: u64 = 10;
const MAX_DEVICE_INTERVAL_SECONDS: u64 = 300;
const DEVICE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Ties a login flow to the browser that started it. Derive it from a random value the server
/// put in a cookie, so that a callback in any other browser cannot complete the flow.
// [spec:trapezia:def:github.login]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LoginBinding([u8; 32]);

impl LoginBinding {
    // [spec:trapezia:def:github.login]
    pub fn new(value: &[u8]) -> Result<Self, Error> {
        if !(MIN_BINDING_BYTES..=MAX_BINDING_BYTES).contains(&value.len()) {
            return Err(Error::InvalidBinding);
        }
        Ok(Self(Sha256::digest(value).into()))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

// [spec:trapezia:req:github.login.secrets+1]
impl fmt::Debug for LoginBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginBinding([REDACTED])")
    }
}

// [spec:trapezia:def:github.login]
#[derive(Clone)]
pub struct LoginStart {
    pub authorize_url: Url,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for LoginStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginStart")
            .field("authorize_url", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

// [spec:trapezia:def:github.login]
#[derive(Debug)]
pub struct GitHubLogin {
    pub user: GitHubUser,
    pub access_token: AccessToken,
    pub context: Option<String>,
}

// [spec:trapezia:req:github.device-flow]
#[derive(Debug)]
pub struct DeviceLogin {
    pub device_code: SecretString,
    pub user_code: String,
    pub verification_uri: Url,
    pub expires_at: DateTime<Utc>,
    pub interval: StdDuration,
}

// [spec:trapezia:req:github.device-flow]
#[derive(Debug)]
pub enum DevicePoll {
    Pending,
    SlowDown { interval: StdDuration },
    Expired,
    Denied,
    Complete(GitHubLogin),
}

// [spec:trapezia:def:github.login]
pub struct GitHubOAuth<S, C = SystemClock> {
    config: GitHubConfig,
    transport: Transport,
    flows: S,
    clock: C,
}

impl<S: LoginFlowStore> GitHubOAuth<S, SystemClock> {
    // [spec:trapezia:req:github.config.validation]
    // [spec:trapezia:req:github.transport]
    pub fn new(config: GitHubConfig, flows: S) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self {
            transport: Transport::new(None)?,
            config,
            flows,
            clock: SystemClock,
        })
    }
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: Option<String>,
    error: Option<String>,
    interval: Option<u64>,
}

enum TokenOutcome {
    Granted(AccessToken),
    Refused {
        error: String,
        interval: Option<u64>,
    },
}

impl TokenReply {
    fn outcome(self) -> Result<TokenOutcome, Error> {
        if let Some(error) = self.error {
            return Ok(TokenOutcome::Refused {
                error,
                interval: self.interval,
            });
        }
        match self.access_token {
            Some(token) if !token.is_empty() && token.len() <= MAX_ISSUED_TOKEN_BYTES => Ok(
                TokenOutcome::Granted(AccessToken(SecretString::from(token))),
            ),
            _ => Err(Error::InvalidResponse),
        }
    }
}

#[derive(Deserialize)]
struct DeviceCodeReply {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    interval: Option<u64>,
}

#[derive(Deserialize)]
struct TokenCheck {
    app: TokenCheckApp,
    user: Option<GitHubUser>,
}

#[derive(Deserialize)]
struct TokenCheckApp {
    client_id: String,
}

impl<S, C> GitHubOAuth<S, C>
where
    S: LoginFlowStore,
    C: Clock,
{
    /// Trusts `roots` in place of Mozilla's root store, for GitHub Enterprise Server behind a
    /// private CA.
    // [spec:trapezia:req:github.transport]
    pub fn with_roots(mut self, roots: RootCertStore) -> Result<Self, Error> {
        self.transport = Transport::new(Some(roots))?;
        Ok(self)
    }

    pub fn with_clock<K: Clock>(self, clock: K) -> GitHubOAuth<S, K> {
        GitHubOAuth {
            config: self.config,
            transport: self.transport,
            flows: self.flows,
            clock,
        }
    }

    pub fn config(&self) -> &GitHubConfig {
        &self.config
    }

    pub fn flows(&self) -> &S {
        &self.flows
    }

    // [spec:trapezia:req:github.login.secrets+1]
    pub async fn start_login(
        &self,
        binding: &LoginBinding,
        context: Option<String>,
    ) -> Result<LoginStart, Error> {
        if context
            .as_ref()
            .is_some_and(|context| context.len() > MAX_CONTEXT_BYTES)
        {
            return Err(Error::InvalidContext);
        }
        let state = random_bytes()?;
        let verifier = URL_SAFE_NO_PAD.encode(random_bytes()?);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let now = self.clock.now();
        let expires_at = now
            .checked_add_signed(self.config.flow_ttl)
            .ok_or(Error::InvalidConfiguration("flow_ttl"))?;

        let mut authorize_url =
            endpoint_url(&self.config.endpoints.web, &["login", "oauth", "authorize"])?;
        {
            let mut query = authorize_url.query_pairs_mut();
            query
                .append_pair("client_id", &self.config.client_id)
                .append_pair("redirect_uri", self.config.redirect_uri.as_str())
                .append_pair("state", &URL_SAFE_NO_PAD.encode(state))
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256");
            if !self.config.scopes.is_empty() {
                query.append_pair("scope", &self.config.scopes.join(" "));
            }
        }

        self.flows
            .insert_flow(NewLoginFlow {
                state_hash: Sha256::digest(state).into(),
                binding_hash: *binding.as_bytes(),
                pkce_verifier: SecretString::from(verifier),
                context,
                created_at: now,
                expires_at,
            })
            .await
            .map_err(|error| Error::Store(Box::new(error)))?;

        Ok(LoginStart {
            authorize_url,
            expires_at,
        })
    }

    // [spec:trapezia:req:github.login.finish]
    pub async fn finish_login(
        &self,
        state: &str,
        code: &str,
        binding: &LoginBinding,
    ) -> Result<GitHubLogin, Error> {
        let state_hash = state_hash(state).ok_or(Error::LoginFailed)?;
        if code.is_empty() || code.len() > MAX_CODE_BYTES {
            return Err(Error::LoginFailed);
        }
        let flow = self
            .flows
            .take_flow(&state_hash, binding, self.clock.now())
            .await
            .map_err(|error| Error::Store(Box::new(error)))?
            .ok_or(Error::LoginFailed)?;

        let url = endpoint_url(
            &self.config.endpoints.web,
            &["login", "oauth", "access_token"],
        )?;
        let request = self.transport.web_post(url).form(&[
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.expose_secret()),
            ("code", code),
            ("redirect_uri", self.config.redirect_uri.as_str()),
            ("code_verifier", flow.pkce_verifier.expose_secret()),
        ]);
        let reply = self.transport.send(request).await?.expect(StatusCode::OK)?;
        let access_token = match reply.json::<TokenReply>()?.outcome()? {
            TokenOutcome::Granted(token) => token,
            TokenOutcome::Refused { .. } => return Err(Error::LoginFailed),
        };

        let user = self.fetch_user(&access_token).await?;
        tracing::info!(target: "trapezia::audit", event = "github_login", github_user_id = user.id.get());
        Ok(GitHubLogin {
            user,
            access_token,
            context: flow.context,
        })
    }

    // [spec:trapezia:req:github.device-flow]
    pub async fn start_device_login(&self) -> Result<DeviceLogin, Error> {
        let url = endpoint_url(&self.config.endpoints.web, &["login", "device", "code"])?;
        let scope = self.config.scopes.join(" ");
        let mut form = vec![("client_id", self.config.client_id.as_str())];
        if !scope.is_empty() {
            form.push(("scope", scope.as_str()));
        }
        let reply = self
            .transport
            .send(self.transport.web_post(url).form(&form))
            .await?
            .expect(StatusCode::OK)?;
        let reply: DeviceCodeReply = reply.json()?;

        let verification_uri =
            Url::parse(&reply.verification_uri).map_err(|_| Error::InvalidResponse)?;
        let interval = reply.interval.unwrap_or(DEFAULT_DEVICE_INTERVAL_SECONDS);
        if reply.device_code.is_empty()
            || reply.device_code.len() > MAX_DEVICE_CODE_BYTES
            || reply.user_code.is_empty()
            || reply.user_code.len() > MAX_USER_CODE_BYTES
            || verification_uri.scheme() != "https"
            || !(1..=MAX_DEVICE_EXPIRY_SECONDS).contains(&reply.expires_in)
            || !(1..=MAX_DEVICE_INTERVAL_SECONDS).contains(&interval)
        {
            return Err(Error::InvalidResponse);
        }
        let expires_in =
            Duration::try_seconds(reply.expires_in as i64).ok_or(Error::InvalidResponse)?;

        Ok(DeviceLogin {
            device_code: SecretString::from(reply.device_code),
            user_code: reply.user_code,
            verification_uri,
            expires_at: self.clock.now() + expires_in,
            interval: StdDuration::from_secs(interval),
        })
    }

    // [spec:trapezia:req:github.device-flow]
    pub async fn poll_device_login(&self, device_code: &str) -> Result<DevicePoll, Error> {
        if device_code.is_empty() || device_code.len() > MAX_DEVICE_CODE_BYTES {
            return Err(Error::LoginFailed);
        }
        let url = endpoint_url(
            &self.config.endpoints.web,
            &["login", "oauth", "access_token"],
        )?;
        let request = self.transport.web_post(url).form(&[
            ("client_id", self.config.client_id.as_str()),
            ("device_code", device_code),
            ("grant_type", DEVICE_GRANT_TYPE),
        ]);
        let reply = self.transport.send(request).await?.expect(StatusCode::OK)?;
        let access_token = match reply.json::<TokenReply>()?.outcome()? {
            TokenOutcome::Granted(token) => token,
            TokenOutcome::Refused { error, interval } => {
                return match error.as_str() {
                    "authorization_pending" => Ok(DevicePoll::Pending),
                    "slow_down" => Ok(DevicePoll::SlowDown {
                        interval: StdDuration::from_secs(
                            interval
                                .unwrap_or(DEFAULT_SLOW_DOWN_INTERVAL_SECONDS)
                                .clamp(1, MAX_DEVICE_INTERVAL_SECONDS),
                        ),
                    }),
                    "expired_token" => Ok(DevicePoll::Expired),
                    "access_denied" => Ok(DevicePoll::Denied),
                    _ => Err(Error::LoginFailed),
                };
            }
        };

        let user = self.fetch_user(&access_token).await?;
        tracing::info!(target: "trapezia::audit", event = "github_login", github_user_id = user.id.get());
        Ok(DevicePoll::Complete(GitHubLogin {
            user,
            access_token,
            context: None,
        }))
    }

    /// Returns the token's user only when GitHub confirms the token was issued to this app.
    // [spec:trapezia:req:github.token-verification]
    pub async fn verify_access_token(&self, token: &str) -> Result<GitHubUser, Error> {
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(Error::InvalidToken);
        }
        let url = endpoint_url(
            &self.config.endpoints.api,
            &["applications", &self.config.client_id, "token"],
        )?;
        let body = serde_json::json!({ "access_token": token }).to_string();
        let request = self
            .transport
            .api(Method::POST, url)
            .basic_auth(
                &self.config.client_id,
                Some(self.config.client_secret.expose_secret()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
        let reply = self.transport.send(request).await?;
        match reply.status {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND | StatusCode::UNPROCESSABLE_ENTITY => {
                return Err(Error::InvalidToken)
            }
            status => {
                return Err(Error::Api {
                    status: status.as_u16(),
                })
            }
        }
        let check: TokenCheck = reply.json()?;
        if check.app.client_id != self.config.client_id {
            return Err(Error::InvalidToken);
        }
        check.user.ok_or(Error::InvalidToken)
    }

    async fn fetch_user(&self, token: &AccessToken) -> Result<GitHubUser, Error> {
        let url = endpoint_url(&self.config.endpoints.api, &["user"])?;
        let request = self
            .transport
            .api(Method::GET, url)
            .bearer_auth(token.expose_secret());
        self.transport
            .send(request)
            .await?
            .expect(StatusCode::OK)?
            .json()
    }
}

// [spec:trapezia:req:github.login.secrets+1]
fn random_bytes() -> Result<[u8; 32], Error> {
    let mut bytes = [0_u8; 32];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::Entropy)?;
    Ok(bytes)
}

// [spec:trapezia:req:github.login.finish]
fn state_hash(state: &str) -> Option<[u8; 32]> {
    if state.len() != STATE_CHARS {
        return None;
    }
    let raw: [u8; 32] = URL_SAFE_NO_PAD.decode(state).ok()?.try_into().ok()?;
    Some(Sha256::digest(raw).into())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use chrono::TimeZone;

    use super::*;
    use crate::github::MemoryLoginFlowStore;

    #[derive(Clone, Copy)]
    struct FixedClock(DateTime<Utc>);

    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }

    fn oauth(scopes: &[&str]) -> GitHubOAuth<MemoryLoginFlowStore, FixedClock> {
        let config = GitHubConfig::new(
            "Iv23liExample",
            SecretString::from("shh".to_string()),
            Url::parse("https://app.example/auth/github/callback").unwrap(),
        )
        .scopes(scopes.iter().copied());
        let now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        GitHubOAuth::new(config, MemoryLoginFlowStore::default())
            .unwrap()
            .with_clock(FixedClock(now))
    }

    // [spec:trapezia:def:github.login/test]
    #[test]
    fn bindings_are_bounded_digests() {
        assert!(matches!(
            LoginBinding::new(&[0; 15]),
            Err(Error::InvalidBinding)
        ));
        assert!(matches!(
            LoginBinding::new(&[0; 1025]),
            Err(Error::InvalidBinding)
        ));
        let binding = LoginBinding::new(&[7; 16]).unwrap();
        assert_eq!(
            binding.as_bytes(),
            &<[u8; 32]>::from(Sha256::digest([7; 16]))
        );
        assert_eq!(format!("{binding:?}"), "LoginBinding([REDACTED])");
    }

    // [spec:trapezia:req:github.login.secrets+1/test]
    #[tokio::test]
    async fn start_login_stores_digests_and_sends_pkce_challenge() {
        let oauth = oauth(&["read:user"]);
        let binding = LoginBinding::new(b"browser-binding-cookie").unwrap();
        let start = oauth
            .start_login(&binding, Some("/datasets/sme".to_string()))
            .await
            .unwrap();

        assert_eq!(
            start.authorize_url.as_str().split('?').next().unwrap(),
            "https://github.com/login/oauth/authorize"
        );
        let query: HashMap<_, _> = start.authorize_url.query_pairs().into_owned().collect();
        assert_eq!(query["client_id"], "Iv23liExample");
        assert_eq!(
            query["redirect_uri"],
            "https://app.example/auth/github/callback"
        );
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["scope"], "read:user");
        assert_eq!(query["state"].len(), STATE_CHARS);
        assert_eq!(start.expires_at, oauth.clock.now() + Duration::minutes(10));

        let expected_hash = state_hash(&query["state"]).unwrap();
        let flows = oauth.flows.flows_for_test();
        let stored = flows
            .get(&expected_hash)
            .expect("flow stored under the state digest");
        assert_eq!(&stored.binding_hash, binding.as_bytes());
        assert_eq!(stored.context.as_deref(), Some("/datasets/sme"));
        let verifier = stored.pkce_verifier.expose_secret();
        assert_eq!(verifier.len(), 43);
        assert_eq!(
            query["code_challenge"],
            URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
        );
        assert!(!start.authorize_url.as_str().contains(verifier));
    }

    // [spec:trapezia:req:github.login.secrets+1/test]
    #[tokio::test]
    async fn start_login_omits_empty_scopes_and_bounds_context() {
        let oauth = oauth(&[]);
        let binding = LoginBinding::new(b"browser-binding-cookie").unwrap();
        let start = oauth.start_login(&binding, None).await.unwrap();
        assert!(!start
            .authorize_url
            .query_pairs()
            .any(|(name, _)| name == "scope"));
        assert!(matches!(
            oauth.start_login(&binding, Some("x".repeat(2049))).await,
            Err(Error::InvalidContext)
        ));
    }

    // [spec:trapezia:req:github.login.finish/test]
    #[tokio::test]
    async fn finish_login_rejects_malformed_input_without_consuming() {
        let oauth = oauth(&[]);
        let binding = LoginBinding::new(b"browser-binding-cookie").unwrap();
        oauth.start_login(&binding, None).await.unwrap();
        for (state, code) in [
            ("short", "code"),
            (&*"!".repeat(43), "code"),
            (&*"A".repeat(44), "code"),
            (&*"A".repeat(43), ""),
            (&*"A".repeat(43), &*"c".repeat(257)),
        ] {
            assert!(matches!(
                oauth.finish_login(state, code, &binding).await,
                Err(Error::LoginFailed)
            ));
        }
        assert_eq!(oauth.flows.flows_for_test().len(), 1);
    }

    // [spec:trapezia:req:github.token-verification/test]
    #[tokio::test]
    async fn verify_access_token_refuses_oversized_tokens_locally() {
        let oauth = oauth(&[]);
        assert!(matches!(
            oauth.verify_access_token("").await,
            Err(Error::InvalidToken)
        ));
        assert!(matches!(
            oauth.verify_access_token(&"t".repeat(256)).await,
            Err(Error::InvalidToken)
        ));
    }
}
