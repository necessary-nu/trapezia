use std::{fmt, sync::Mutex};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{RsaKeyPair, RSA_PKCS1_SHA256},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
use reqwest::{Method, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;

use super::{
    endpoint_url, is_valid_client_id, is_valid_name_segment, validate_endpoints, Error,
    GitHubEndpoints, GitHubUser, GitHubUserId, Reply, RootCertStore, Transport, Url,
};
use crate::{
    appauth::{Clock, SystemClock},
    postgres::rustls::pki_types::{pem::PemObject, PrivateKeyDer},
};

const MIN_KEY_BITS: usize = 2048;
const JWT_BACKDATE_SECONDS: i64 = 60;
const JWT_LIFETIME_SECONDS: i64 = 540;
const MAX_INSTALLATION_TOKEN_BYTES: usize = 1024;

// [spec:trapezia:def:github.app+1]
pub struct GitHubAppConfig {
    pub client_id: String,
    pub private_key_pem: SecretString,
    pub installation_id: u64,
    pub endpoints: GitHubEndpoints,
}

impl GitHubAppConfig {
    pub fn new(
        client_id: impl Into<String>,
        private_key_pem: SecretString,
        installation_id: u64,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            private_key_pem,
            installation_id,
            endpoints: GitHubEndpoints::default(),
        }
    }

    pub fn endpoints(mut self, endpoints: GitHubEndpoints) -> Self {
        self.endpoints = endpoints;
        self
    }
}

// [spec:trapezia:req:github.app.jwt]
impl fmt::Debug for GitHubAppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubAppConfig")
            .field("client_id", &self.client_id)
            .field("private_key_pem", &"[REDACTED]")
            .field("installation_id", &self.installation_id)
            .field("endpoints", &self.endpoints)
            .finish()
    }
}

// [spec:trapezia:def:github.app+1]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TeamRole {
    Member,
    Maintainer,
}

// [spec:trapezia:def:github.app+1]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MembershipState {
    Active,
    Pending,
}

// [spec:trapezia:def:github.app+1]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub struct TeamMembership {
    pub role: TeamRole,
    pub state: MembershipState,
}

impl TeamMembership {
    /// A pending membership is an invitation the user has not accepted, and grants nothing.
    // [spec:trapezia:def:github.app+1]
    pub fn is_active(&self) -> bool {
        self.state == MembershipState::Active
    }
}

struct CachedToken {
    token: SecretString,
    expires_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct InstallationTokenReply {
    token: String,
    expires_at: DateTime<Utc>,
}

/// Looks things up in GitHub as one installation of a GitHub App, on the app's own credentials.
// [spec:trapezia:def:github.app+1]
pub struct GitHubApp<C = SystemClock> {
    client_id: String,
    installation_id: u64,
    endpoints: GitHubEndpoints,
    key: RsaKeyPair,
    rng: SystemRandom,
    transport: Transport,
    token: Mutex<Option<CachedToken>>,
    clock: C,
}

// [spec:trapezia:req:github.app.jwt]
impl<C> fmt::Debug for GitHubApp<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubApp")
            .field("client_id", &self.client_id)
            .field("installation_id", &self.installation_id)
            .field("endpoints", &self.endpoints)
            .field("key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl GitHubApp<SystemClock> {
    // [spec:trapezia:req:github.app.jwt]
    pub fn new(config: GitHubAppConfig) -> Result<Self, Error> {
        if !is_valid_client_id(&config.client_id) {
            return Err(Error::InvalidConfiguration("client_id"));
        }
        if config.installation_id == 0 {
            return Err(Error::InvalidConfiguration("installation_id"));
        }
        validate_endpoints(&config.endpoints)?;
        Ok(Self {
            key: parse_private_key(config.private_key_pem.expose_secret())?,
            client_id: config.client_id,
            installation_id: config.installation_id,
            endpoints: config.endpoints,
            rng: SystemRandom::new(),
            transport: Transport::new(None)?,
            token: Mutex::new(None),
            clock: SystemClock,
        })
    }
}

impl<C: Clock> GitHubApp<C> {
    /// Trusts `roots` in place of Mozilla's root store, for GitHub Enterprise Server behind a
    /// private CA.
    // [spec:trapezia:req:github.transport]
    pub fn with_roots(mut self, roots: RootCertStore) -> Result<Self, Error> {
        self.transport = Transport::new(Some(roots))?;
        Ok(self)
    }

    pub fn with_clock<K: Clock>(self, clock: K) -> GitHubApp<K> {
        GitHubApp {
            client_id: self.client_id,
            installation_id: self.installation_id,
            endpoints: self.endpoints,
            key: self.key,
            rng: self.rng,
            transport: self.transport,
            token: self.token,
            clock,
        }
    }

    /// The user's membership of `team_slug` in `org`, or `None` when they are not a member.
    // [spec:trapezia:req:github.app.lookups+1]
    pub async fn team_membership(
        &self,
        org: &str,
        team_slug: &str,
        login: &str,
    ) -> Result<Option<TeamMembership>, Error> {
        for (name, value) in [("org", org), ("team_slug", team_slug), ("login", login)] {
            if !is_valid_name_segment(value) {
                return Err(Error::InvalidArgument(name));
            }
        }
        let url = endpoint_url(
            &self.endpoints.api,
            &["orgs", org, "teams", team_slug, "memberships", login],
        )?;
        let reply = self.get(url).await?;
        match reply.status {
            StatusCode::OK => Ok(Some(reply.json()?)),
            StatusCode::NOT_FOUND => Ok(None),
            status => Err(Error::Api {
                status: status.as_u16(),
            }),
        }
    }

    /// The account's login and name, which can change, or `None` when the account was deleted.
    // [spec:trapezia:req:github.app.lookups+1]
    pub async fn user(&self, id: GitHubUserId) -> Result<Option<GitHubUser>, Error> {
        let url = endpoint_url(&self.endpoints.api, &["user", &id.get().to_string()])?;
        let reply = self.get(url).await?;
        match reply.status {
            StatusCode::OK => Ok(Some(reply.json()?)),
            StatusCode::NOT_FOUND => Ok(None),
            status => Err(Error::Api {
                status: status.as_u16(),
            }),
        }
    }

    async fn get(&self, url: Url) -> Result<Reply, Error> {
        let token = self.installation_token().await?;
        let request = self
            .transport
            .api(Method::GET, url)
            .bearer_auth(token.expose_secret());
        let reply = self.transport.send(request).await?;
        if reply.status == StatusCode::UNAUTHORIZED {
            // GitHub revoked the token early, for example after the app's permissions changed.
            *self
                .token
                .lock()
                .unwrap_or_else(|poison| poison.into_inner()) = None;
        }
        Ok(reply)
    }

    // [spec:trapezia:req:github.app.installation-token]
    async fn installation_token(&self) -> Result<SecretString, Error> {
        let now = self.clock.now();
        if let Some(cached) = self
            .token
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .as_ref()
            .filter(|cached| cached.expires_at - Duration::minutes(5) > now)
        {
            return Ok(cached.token.clone());
        }

        let url = endpoint_url(
            &self.endpoints.api,
            &[
                "app",
                "installations",
                &self.installation_id.to_string(),
                "access_tokens",
            ],
        )?;
        let jwt = self.app_jwt()?;
        let request = self
            .transport
            .api(Method::POST, url)
            .bearer_auth(jwt.expose_secret());
        let reply: InstallationTokenReply = self
            .transport
            .send(request)
            .await?
            .expect(StatusCode::CREATED)?
            .json()?;
        if reply.token.is_empty()
            || reply.token.len() > MAX_INSTALLATION_TOKEN_BYTES
            || reply.expires_at <= now
        {
            return Err(Error::InvalidResponse);
        }

        let token = SecretString::from(reply.token);
        *self
            .token
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(CachedToken {
            token: token.clone(),
            expires_at: reply.expires_at,
        });
        Ok(token)
    }

    // [spec:trapezia:req:github.app.jwt]
    fn app_jwt(&self) -> Result<SecretString, Error> {
        let now = self.clock.now().timestamp();
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = serde_json::json!({
            "iat": now - JWT_BACKDATE_SECONDS,
            "exp": now + JWT_LIFETIME_SECONDS,
            "iss": self.client_id,
        });
        let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signing_input = format!("{header}.{claims}");
        let mut signature = vec![0; self.key.public_modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &self.rng,
                signing_input.as_bytes(),
                &mut signature,
            )
            .map_err(|_| Error::Signing)?;
        Ok(SecretString::from(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature)
        )))
    }
}

// [spec:trapezia:req:github.app.jwt]
fn parse_private_key(pem: &str) -> Result<RsaKeyPair, Error> {
    let invalid = || Error::InvalidConfiguration("private_key");
    let key = match PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|_| invalid())? {
        PrivateKeyDer::Pkcs1(key) => RsaKeyPair::from_der(key.secret_pkcs1_der()),
        PrivateKeyDer::Pkcs8(key) => RsaKeyPair::from_pkcs8(key.secret_pkcs8_der()),
        _ => return Err(invalid()),
    }
    .map_err(|_| invalid())?;
    if key.public_modulus_len() * 8 < MIN_KEY_BITS {
        return Err(invalid());
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::{
        encoding::AsDer,
        rsa::{KeyPair as GeneratedKey, KeySize},
        signature::{KeyPair, UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256},
    };
    use base64::engine::general_purpose::STANDARD;
    use chrono::TimeZone;

    use super::*;

    #[derive(Clone, Copy)]
    struct FixedClock(DateTime<Utc>);

    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }

    fn pem(label: &str, der: &[u8]) -> String {
        let body = STANDARD.encode(der);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    /// Reads one DER element, returning its tag, contents, and the bytes after it.
    fn der_element(input: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = input[0];
        let (len, header) = match input[1] {
            len @ 0..=0x7f => (len as usize, 2),
            long => {
                let count = (long & 0x7f) as usize;
                let len = input[2..2 + count]
                    .iter()
                    .fold(0_usize, |acc, byte| (acc << 8) | *byte as usize);
                (len, 2 + count)
            }
        };
        (tag, &input[header..header + len], &input[header + len..])
    }

    /// The PKCS#1 `RSAPrivateKey` inside a PKCS#8 `PrivateKeyInfo`, which is what GitHub issues.
    fn pkcs1_from_pkcs8(pkcs8: &[u8]) -> Vec<u8> {
        let (_, info, _) = der_element(pkcs8);
        let (_, _, rest) = der_element(info);
        let (_, _, rest) = der_element(rest);
        let (tag, private_key, _) = der_element(rest);
        assert_eq!(tag, 0x04, "privateKey is an OCTET STRING");
        private_key.to_vec()
    }

    struct TestKey {
        pkcs8_pem: String,
        pkcs1_pem: String,
        public_key: Vec<u8>,
    }

    fn test_key() -> TestKey {
        let key = GeneratedKey::generate(KeySize::Rsa2048).unwrap();
        let pkcs8 = AsDer::as_der(&key).unwrap();
        TestKey {
            pkcs8_pem: pem("PRIVATE KEY", pkcs8.as_ref()),
            pkcs1_pem: pem("RSA PRIVATE KEY", &pkcs1_from_pkcs8(pkcs8.as_ref())),
            public_key: key.public_key().as_ref().to_vec(),
        }
    }

    fn app(private_key_pem: &str, now: DateTime<Utc>) -> GitHubApp<FixedClock> {
        GitHubApp::new(GitHubAppConfig::new(
            "Iv23liExample",
            SecretString::from(private_key_pem.to_string()),
            12345,
        ))
        .unwrap()
        .with_clock(FixedClock(now))
    }

    // [spec:trapezia:req:github.app.jwt/test]
    #[test]
    fn app_jwts_are_rs256_signed_with_github_claims() {
        let key = test_key();
        let now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        let jwt = app(&key.pkcs8_pem, now).app_jwt().unwrap();
        let parts: Vec<&str> = jwt.expose_secret().split('.').collect();
        assert_eq!(parts.len(), 3);

        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header, serde_json::json!({ "alg": "RS256", "typ": "JWT" }));
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iat"], now.timestamp() - 60);
        assert_eq!(claims["exp"], now.timestamp() + 540);
        assert_eq!(claims["iss"], "Iv23liExample");

        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &key.public_key)
            .verify(
                format!("{}.{}", parts[0], parts[1]).as_bytes(),
                &URL_SAFE_NO_PAD.decode(parts[2]).unwrap(),
            )
            .expect("signature verifies with the app's public key");
    }

    // [spec:trapezia:req:github.app.jwt/test]
    #[test]
    fn accepts_pkcs1_keys_as_github_issues_them() {
        let key = test_key();
        let now = Utc::now();
        let jwt = app(&key.pkcs1_pem, now).app_jwt().unwrap();
        let (signed, signature) = jwt.expose_secret().rsplit_once('.').unwrap();
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &key.public_key)
            .verify(
                signed.as_bytes(),
                &URL_SAFE_NO_PAD.decode(signature).unwrap(),
            )
            .unwrap();
    }

    // [spec:trapezia:req:github.app.jwt/test]
    #[test]
    fn rejects_unreadable_keys_and_hides_them_from_debug() {
        for pem in [
            "",
            "not a key",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        ] {
            let result = GitHubApp::new(GitHubAppConfig::new(
                "Iv23liExample",
                SecretString::from(pem.to_string()),
                1,
            ));
            assert!(matches!(
                result,
                Err(Error::InvalidConfiguration("private_key"))
            ));
        }
        let key = test_key();
        let config = GitHubAppConfig::new(
            "Iv23liExample",
            SecretString::from(key.pkcs8_pem.clone()),
            1,
        );
        assert!(!format!("{config:?}").contains("BEGIN"));
        let app = GitHubApp::new(config).unwrap();
        assert!(format!("{app:?}").contains("[REDACTED]"));
    }

    // [spec:trapezia:def:github.app+1/test]
    #[test]
    fn only_active_memberships_count() {
        let active: TeamMembership =
            serde_json::from_str(r#"{"role": "maintainer", "state": "active"}"#).unwrap();
        assert_eq!(active.role, TeamRole::Maintainer);
        assert!(active.is_active());
        let pending: TeamMembership =
            serde_json::from_str(r#"{"role": "member", "state": "pending", "url": "x"}"#).unwrap();
        assert!(!pending.is_active());
    }

    // [spec:trapezia:req:github.app.lookups+1/test]
    #[tokio::test]
    async fn refuses_unsafe_path_segments_without_a_request() {
        let key = test_key();
        let app = app(&key.pkcs8_pem, Utc::now());
        for (org, team, login, field) in [
            ("", "team", "user", "org"),
            ("org", "a/b", "user", "team_slug"),
            ("org", "team", "..", "login"),
            ("org", "team", &*"u".repeat(101), "login"),
            ("org", "team", "user name", "login"),
        ] {
            assert!(matches!(
                app.team_membership(org, team, login).await,
                Err(Error::InvalidArgument(name)) if name == field
            ));
        }
    }
}
