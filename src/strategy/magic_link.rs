use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use rand::{
    distr::{Distribution, Uniform},
    Rng,
};
use secrecy::{ExposeSecret, SecretSlice, SecretString};
#[cfg(feature = "redis")]
use serde::de::DeserializeOwned;
use sha2::Sha256;
#[cfg(feature = "redis")]
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::session::SessionBackend;
#[cfg(feature = "redis")]
use crate::{session, PREFIX};

// [spec:trapezia:req:magic-link.strategy.consumption-and-lockout]
#[cfg(feature = "redis")]
const MAX_FAILED_ATTEMPTS: u8 = 5;
// [spec:trapezia:req:magic-link.strategy.key-and-redaction]
// [spec:trapezia:req:pqc.hash-agility]
const MIN_HMAC_KEY_BYTES: usize = 32;

// [spec:trapezia:def:magic-link.strategy]
pub struct Config<S: MagicLinkSession, G: MagicLinkGenerator> {
    pub session_backend: S,
    pub link_generator: G,
    pub verification_key: MagicLinkVerificationKey,
    pub link_expiry: Duration,
    pub session_expiry: Duration,
}

// [spec:trapezia:def:magic-link.strategy]
pub struct MagicLinkStrategy<S: MagicLinkSession, G: MagicLinkGenerator> {
    session_backend: S,
    link_generator: G,
    verification_key: MagicLinkVerificationKey,
    link_expiry: Duration,
    session_expiry: Duration,
}

impl<S: MagicLinkSession, G: MagicLinkGenerator> MagicLinkStrategy<S, G> {
    pub fn new(config: Config<S, G>) -> Self {
        let Config {
            session_backend,
            link_generator,
            verification_key,
            link_expiry,
            session_expiry,
        } = config;

        Self {
            session_backend,
            link_generator,
            verification_key,
            link_expiry,
            session_expiry,
        }
    }

    // [spec:trapezia:req:magic-link.strategy.hmac-storage]
    // [spec:trapezia:sem:magic-link.strategy.generators-and-payload+1]
    pub async fn generate_magic_link(
        &self,
        data: &S::MagicLinkData,
    ) -> Result<MagicLink, S::Error> {
        let link_expires_at = Utc::now() + self.link_expiry;
        let magic_link = self.link_generator.random();
        let secret_mac = self
            .verification_key
            .mac(magic_link.identity_secret.expose_secret());
        self.session_backend
            .store_magic_link(&magic_link.identity_key, &secret_mac, data, link_expires_at)
            .await?;
        Ok(magic_link)
    }

    // [spec:trapezia:req:magic-link.strategy.hmac-storage]
    // [spec:trapezia:sem:magic-link.strategy.generators-and-payload+1]
    pub async fn verify_magic_link(
        &self,
        identity_key: &str,
        identity_secret: &str,
    ) -> Result<bool, S::Error> {
        let secret_mac = self.verification_key.mac(identity_secret);
        let result = self
            .session_backend
            .verify_magic_link(identity_key, &secret_mac)
            .await?;
        Ok(result.is_some())
    }

    // [spec:trapezia:req:magic-link.strategy.hmac-storage]
    // [spec:trapezia:sem:magic-link.strategy.generators-and-payload+1]
    pub async fn create_session(
        &self,
        identity_key: &str,
        identity_secret: &str,
    ) -> Result<Option<S::Session>, S::Error> {
        let session_expires_at = Utc::now() + self.session_expiry;
        let secret_mac = self.verification_key.mac(identity_secret);
        self.session_backend
            .consume_magic_link(identity_key, &secret_mac, session_expires_at)
            .await
    }
}

// [spec:trapezia:def:magic-link.strategy]
pub struct MagicLinkVerificationKey(SecretSlice<u8>);

impl MagicLinkVerificationKey {
    // [spec:trapezia:req:magic-link.strategy.key-and-redaction]
    pub fn new(key: Vec<u8>) -> Result<Self, ConfigurationError> {
        if key.len() < MIN_HMAC_KEY_BYTES {
            return Err(ConfigurationError::VerificationKeyTooShort);
        }
        Ok(Self(SecretSlice::from(key)))
    }

    // [spec:trapezia:req:magic-link.strategy.hmac-storage]
    fn mac(&self, identity_secret: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.0.expose_secret())
            .expect("HMAC-SHA256 accepts keys of every size");
        mac.update(identity_secret.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }
}

// [spec:trapezia:req:magic-link.strategy.key-and-redaction]
impl std::fmt::Debug for MagicLinkVerificationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MagicLinkVerificationKey([REDACTED])")
    }
}

// [spec:trapezia:def:magic-link.strategy]
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigurationError {
    #[error("magic-link verification keys must contain at least {MIN_HMAC_KEY_BYTES} bytes")]
    VerificationKeyTooShort,
}

// [spec:trapezia:def:magic-link.strategy]
pub struct MagicLink {
    identity_secret: SecretString,
    identity_key: String,
}

// [spec:trapezia:def:magic-link.strategy]
impl MagicLink {
    pub fn expose_secret(&self) -> &str {
        self.identity_secret.expose_secret()
    }

    pub fn identity_key(&self) -> &str {
        &self.identity_key
    }
}

// [spec:trapezia:req:magic-link.strategy.key-and-redaction]
impl std::fmt::Debug for MagicLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MagicLink")
            .field("identity_secret", &"[REDACTED]")
            .field("identity_key", &"[REDACTED]")
            .finish()
    }
}

// [spec:trapezia:def:magic-link.strategy]
pub trait MagicLinkGenerator {
    fn random(&self) -> MagicLink;
}

// [spec:trapezia:def:magic-link.strategy]
pub struct UuidSecret;

// [spec:trapezia:sem:magic-link.strategy.generators-and-payload+1]
impl MagicLinkGenerator for UuidSecret {
    fn random(&self) -> MagicLink {
        let mut secret = [0_u8; 32];
        rand::rng().fill_bytes(&mut secret);
        MagicLink {
            identity_secret: SecretString::from(URL_SAFE_NO_PAD.encode(secret)),
            identity_key: Uuid::new_v4().as_simple().to_string(),
        }
    }
}

// [spec:trapezia:def:magic-link.strategy]
pub struct NumericSecret;

// [spec:trapezia:sem:magic-link.strategy.generators-and-payload+1]
impl MagicLinkGenerator for NumericSecret {
    fn random(&self) -> MagicLink {
        let between = Uniform::new_inclusive(0_u8, 9).expect("0..=9 is a valid range");
        let mut rng = rand::rng();
        let mut secret = String::with_capacity(8);
        for _ in 0..8 {
            let v = between.sample(&mut rng);
            secret.push_str(&v.to_string());
        }

        MagicLink {
            identity_secret: SecretString::from(secret),
            identity_key: Uuid::new_v4().as_simple().to_string(),
        }
    }
}

// [spec:trapezia:def:magic-link.strategy]
#[async_trait]
pub trait MagicLinkSession: SessionBackend {
    type MagicLinkData;

    async fn store_magic_link(
        &self,
        identity_key: &str,
        identity_secret_mac: &str,
        data: &Self::MagicLinkData,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Self::Error>;

    async fn verify_magic_link(
        &self,
        identity_key: &str,
        identity_secret_mac: &str,
    ) -> Result<Option<MagicLinkPayload<Self::MagicLinkData>>, Self::Error>;

    async fn consume_magic_link(
        &self,
        identity_key: &str,
        identity_secret_mac: &str,
        session_expires_at: DateTime<Utc>,
    ) -> Result<Option<Self::Session>, Self::Error>;
}

// [spec:trapezia:def:magic-link.strategy]
#[cfg_attr(feature = "redis", derive(serde::Serialize, serde::Deserialize))]
pub struct MagicLinkPayload<D> {
    identity_secret_mac: String,
    identity_key: String,
    data: D,
}

// [spec:trapezia:sem:magic-link.strategy.generators-and-payload+1]
impl<D> MagicLinkPayload<D> {
    pub fn new(identity_secret_mac: String, identity_key: String, data: D) -> Self {
        Self {
            identity_secret_mac,
            identity_key,
            data,
        }
    }

    pub fn identity_secret_mac(&self) -> &str {
        &self.identity_secret_mac
    }

    pub fn identity_key(&self) -> &str {
        &self.identity_key
    }

    pub fn into_data(self) -> D {
        self.data
    }
}

#[async_trait]
#[cfg(feature = "redis")]
impl<U> MagicLinkSession for session::redis::Backend<U>
where
    U: Clone + serde::Serialize + DeserializeOwned + Send + Sync,
{
    type MagicLinkData = Self::SessionData;

    // [spec:trapezia:req:magic-link.strategy.hmac-storage]
    async fn store_magic_link(
        &self,
        identity_key: &str,
        identity_secret_mac: &str,
        data: &Self::MagicLinkData,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Self::Error> {
        let mut conn = self.pool.get().await?;

        redis::cmd("SET")
            .arg(format!("{PREFIX}/magic-link/{identity_key}"))
            .arg(serde_json::to_string(&MagicLinkPayload {
                identity_secret_mac: identity_secret_mac.to_owned(),
                identity_key: identity_key.to_owned(),
                data: data.clone(),
            })?)
            .arg("EXAT")
            .arg(expires_at.timestamp())
            .query_async::<_, ()>(&mut conn)
            .await?;

        Ok(())
    }

    // [spec:trapezia:req:magic-link.strategy.hmac-storage]
    // [spec:trapezia:req:magic-link.strategy.consumption-and-lockout]
    async fn verify_magic_link(
        &self,
        identity_key: &str,
        identity_secret_mac: &str,
    ) -> Result<Option<MagicLinkPayload<Self::MagicLinkData>>, Self::Error> {
        let mut conn = self.pool.get().await?;
        let id_token_key = format!("{PREFIX}/magic-link/{identity_key}");
        let result: Option<String> = redis::cmd("GET")
            .arg(&id_token_key)
            .query_async(&mut conn)
            .await?;
        let Some(result) = result else {
            return Ok(None);
        };

        let magic_link_data: MagicLinkPayload<Self::MagicLinkData> = serde_json::from_str(&result)?;

        let secret_matches = bool::from(
            magic_link_data
                .identity_secret_mac
                .as_bytes()
                .ct_eq(identity_secret_mac.as_bytes()),
        );
        let key_matches = bool::from(
            magic_link_data
                .identity_key
                .as_bytes()
                .ct_eq(identity_key.as_bytes()),
        );
        if !(secret_matches && key_matches) {
            let attempts_key = format!("{id_token_key}/failed-attempts");
            redis::Script::new(
                r#"
                    local attempts = redis.call('INCR', KEYS[2])
                    if attempts == 1 then
                        local ttl = redis.call('TTL', KEYS[1])
                        if ttl > 0 then
                            redis.call('EXPIRE', KEYS[2], ttl)
                        else
                            redis.call('EXPIRE', KEYS[2], 60)
                        end
                    end
                    if attempts >= tonumber(ARGV[1]) then
                        redis.call('DEL', KEYS[1])
                        redis.call('DEL', KEYS[2])
                    end
                    return attempts
                "#,
            )
            .key(&id_token_key)
            .key(attempts_key)
            .arg(MAX_FAILED_ATTEMPTS)
            .invoke_async::<_, u64>(&mut conn)
            .await?;
            return Ok(None);
        }

        Ok(Some(magic_link_data))
    }

    // [spec:trapezia:req:magic-link.strategy.consumption-and-lockout]
    async fn consume_magic_link(
        &self,
        identity_key: &str,
        identity_secret_mac: &str,
        session_expires_at: DateTime<Utc>,
    ) -> Result<Option<Self::Session>, Self::Error> {
        let magic_link_data = match self
            .verify_magic_link(identity_key, identity_secret_mac)
            .await?
        {
            Some(v) => v,
            None => return Ok(None),
        };

        let key = format!("{PREFIX}/magic-link/{identity_key}");
        let mut conn = self.pool.get().await?;

        let result: Option<String> = redis::cmd("GETDEL")
            .arg(&key)
            .query_async(&mut conn)
            .await?;

        if result.is_none() {
            return Err(session::redis::Error::KeyNotFound);
        }
        drop(conn);

        Ok(Some(
            self.new_session(magic_link_data.data, session_expires_at)
                .await?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // [spec:trapezia:req:magic-link.strategy.hmac-storage/test]
    #[test]
    fn hmac_is_stable_and_keyed() {
        let first = MagicLinkVerificationKey::new(vec![1; 32]).unwrap();
        let second = MagicLinkVerificationKey::new(vec![2; 32]).unwrap();

        assert_eq!(first.mac("12345678"), first.mac("12345678"));
        assert_ne!(first.mac("12345678"), first.mac("12345679"));
        assert_ne!(first.mac("12345678"), second.mac("12345678"));
    }

    // [spec:trapezia:req:magic-link.strategy.key-and-redaction/test]
    // [spec:trapezia:req:pqc.hash-agility/test]
    #[test]
    fn secrets_are_redacted_and_keys_are_validated() {
        let link = NumericSecret.random();
        assert!(!format!("{link:?}").contains(link.expose_secret()));
        assert_eq!(
            MagicLinkVerificationKey::new(vec![0; 31]).unwrap_err(),
            ConfigurationError::VerificationKeyTooShort
        );
        assert!(MagicLinkVerificationKey::new(vec![0; MIN_HMAC_KEY_BYTES]).is_ok());
    }

    // [spec:trapezia:req:magic-link.strategy.hmac-storage/test]
    #[cfg(feature = "redis")]
    #[test]
    fn serialized_redis_payload_contains_a_mac_not_the_numeric_secret() {
        let secret = "12345678";
        let key = MagicLinkVerificationKey::new(vec![7; 32]).unwrap();
        let payload = MagicLinkPayload::new(key.mac(secret), "public-id".into(), ());
        let serialized = serde_json::to_string(&payload).unwrap();

        assert!(!serialized.contains(secret));
        assert!(serialized.contains("identity_secret_mac"));
    }
}
