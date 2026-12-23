//! Phishing-resistant WebAuthn passkeys.
//!
//! Ceremony state is authoritative, server-side, short-lived, and consumed exactly once. The
//! browser receives only a random bearer token that selects that state.

#[cfg(feature = "fdb")]
pub mod fdb;

#[cfg(feature = "fdb")]
pub use fdb::{FdbPasskeyError, FdbPasskeys};

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
#[cfg(feature = "postgres")]
use pgorm::{Connection, DatabasePool, Row, Transact};
use rand::{rand_core::UnwrapErr, rngs::SysRng, Rng};
use secrecy::{ExposeSecret, SecretString};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
pub use webauthn_rs::prelude::COSEAlgorithm;
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Url, Webauthn,
    WebauthnBuilder,
};

#[cfg(feature = "postgres")]
use crate::postgres::{
    chrono_to_jiff, jiff_to_chrono, map_tx_error, option_jiff_to_chrono, quote_identifier,
    TimestampConversionError,
};
use crate::user::UserId;

// [spec:trapezia:req:pqc.passkey-agility]
const SERIALIZATION_FORMAT: i16 = 1;
// [spec:trapezia:req:pqc.hash-agility]
const TOKEN_BYTES: usize = 32;
const TOKEN_ENCODED_LEN: usize = 43;
const MAX_BINDING_BYTES: usize = 1024;
const MAX_LABEL_BYTES: usize = 128;
const MAX_ACCOUNT_NAME_BYTES: usize = 256;
const MAX_STATE_BYTES: usize = 128 * 1024;
const MIN_CEREMONY_SECONDS: i64 = 60;
const MAX_CEREMONY_SECONDS: i64 = 15 * 60;
const CREDENTIAL_UPDATE_ATTEMPTS: usize = 3;

type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

// [spec:trapezia:def:passkey.ceremony]
#[nova::newtype(serde, copy, new)]
pub type PasskeyId = uuid::Uuid;

#[cfg(feature = "postgres")]
crate::postgres::impl_pgorm_uuid_newtype!(PasskeyId);

// [spec:trapezia:def:passkey.ceremony]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CeremonyKind {
    Registration,
    Authentication,
}

#[cfg(feature = "postgres")]
impl CeremonyKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Registration => "registration",
            Self::Authentication => "authentication",
        }
    }
}

/// A hash of a high-entropy, server-authenticated browser or session binding.
// [spec:trapezia:def:passkey.ceremony.artifacts+1]
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CeremonyBinding([u8; 32]);

impl CeremonyBinding {
    // [spec:trapezia:syn:passkey.ceremony.inputs]
    pub fn new(value: &[u8]) -> Result<Self, Error> {
        if value.len() < 16 || value.len() > MAX_BINDING_BYTES {
            return Err(Error::InvalidBinding);
        }
        Ok(Self(Sha256::digest(value).into()))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

// [spec:trapezia:req:passkey.ceremony.secrets+1]
impl fmt::Debug for CeremonyBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CeremonyBinding([REDACTED])")
    }
}

// [spec:trapezia:def:passkey.ceremony.artifacts+1]
// [spec:trapezia:req:passkey.ceremony.secrets+1]
#[derive(Debug)]
pub struct CeremonyToken(SecretString);

impl CeremonyToken {
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

/// Policy controlling which COSE credential signature algorithms may be enrolled.
// [spec:trapezia:req:pqc.passkey-agility]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum AlgorithmPolicy {
    /// Permit any non-deprecated algorithm accepted by `webauthn-rs`.
    #[default]
    AllowAnySecure,
    /// Reject legacy RSA COSE algorithms (`RS*`, `PS*`, `INSECURE_RS1`), permitting modern
    /// elliptic-curve and future post-quantum (e.g. ML-DSA / composite) COSE algorithms.
    DisallowRsa,
    /// Permit only the explicitly listed COSE algorithms.
    Allowed(Vec<COSEAlgorithm>),
}

impl AlgorithmPolicy {
    // [spec:trapezia:req:pqc.passkey-agility]
    pub fn allows(&self, algorithm: COSEAlgorithm) -> bool {
        match self {
            Self::AllowAnySecure => !matches!(
                algorithm,
                COSEAlgorithm::INSECURE_RS1 | COSEAlgorithm::PinUvProtocol
            ),
            Self::DisallowRsa => !matches!(
                algorithm,
                COSEAlgorithm::RS256
                    | COSEAlgorithm::RS384
                    | COSEAlgorithm::RS512
                    | COSEAlgorithm::PS256
                    | COSEAlgorithm::PS384
                    | COSEAlgorithm::PS512
                    | COSEAlgorithm::INSECURE_RS1
                    | COSEAlgorithm::PinUvProtocol
            ),
            Self::Allowed(allowed) => allowed.contains(&algorithm),
        }
    }
}

// [spec:trapezia:def:passkey.ceremony]
// [spec:trapezia:req:pqc.passkey-agility]
#[derive(Clone, Debug)]
pub struct PasskeyConfig {
    rp_id: String,
    rp_name: String,
    primary_origin: Url,
    additional_origins: Vec<Url>,
    ceremony_ttl: Duration,
    authenticator_timeout: StdDuration,
    algorithm_policy: AlgorithmPolicy,
}

impl PasskeyConfig {
    pub fn new(rp_id: impl Into<String>, rp_name: impl Into<String>, primary_origin: Url) -> Self {
        Self {
            rp_id: rp_id.into(),
            rp_name: rp_name.into(),
            primary_origin,
            additional_origins: Vec::new(),
            ceremony_ttl: Duration::minutes(5),
            authenticator_timeout: StdDuration::from_secs(300),
            algorithm_policy: AlgorithmPolicy::AllowAnySecure,
        }
    }

    pub fn add_allowed_origin(mut self, origin: Url) -> Self {
        self.additional_origins.push(origin);
        self
    }

    pub fn ceremony_ttl(mut self, ttl: Duration) -> Self {
        self.ceremony_ttl = ttl;
        self
    }

    pub fn authenticator_timeout(mut self, timeout: StdDuration) -> Self {
        self.authenticator_timeout = timeout;
        self
    }

    // [spec:trapezia:req:pqc.passkey-agility]
    pub fn algorithm_policy(mut self, policy: AlgorithmPolicy) -> Self {
        self.algorithm_policy = policy;
        self
    }

    // [spec:trapezia:req:passkey.ceremony.config]
    // [spec:trapezia:req:pqc.passkey-agility]
    fn build(&self) -> Result<Webauthn, Error> {
        let ttl_seconds = self.ceremony_ttl.num_seconds();
        let policy_invalid = match &self.algorithm_policy {
            AlgorithmPolicy::Allowed(algs) => {
                algs.is_empty()
                    || algs.iter().any(|alg| {
                        matches!(
                            alg,
                            COSEAlgorithm::INSECURE_RS1 | COSEAlgorithm::PinUvProtocol
                        )
                    })
            }
            AlgorithmPolicy::AllowAnySecure | AlgorithmPolicy::DisallowRsa => false,
        };
        let invalid_origin = std::iter::once(&self.primary_origin)
            .chain(self.additional_origins.iter())
            .any(|origin| {
                origin.scheme() != "https"
                    || origin.host_str().is_none()
                    || !origin.username().is_empty()
                    || origin.password().is_some()
                    || origin.path() != "/"
                    || origin.query().is_some()
                    || origin.fragment().is_some()
            });
        if !(MIN_CEREMONY_SECONDS..=MAX_CEREMONY_SECONDS).contains(&ttl_seconds)
            || self.rp_name.is_empty()
            || self.rp_name.len() > MAX_ACCOUNT_NAME_BYTES
            || invalid_origin
            || policy_invalid
        {
            return Err(Error::InvalidConfiguration);
        }

        let mut builder = WebauthnBuilder::new(&self.rp_id, &self.primary_origin)
            .map_err(|_| Error::InvalidConfiguration)?
            .rp_name(&self.rp_name)
            .timeout(self.authenticator_timeout);
        for origin in &self.additional_origins {
            builder = builder.append_allowed_origin(origin);
        }
        builder.build().map_err(|_| Error::InvalidConfiguration)
    }
}

// [spec:trapezia:def:passkey.ceremony]
pub trait Clock: Clone + Send + Sync + 'static {
    fn now(&self) -> DateTime<Utc>;
}

// [spec:trapezia:def:passkey.ceremony]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

// [spec:trapezia:def:passkey.ceremony.artifacts+1]
pub struct RegistrationStart {
    pub ceremony_token: CeremonyToken,
    pub options: CreationChallengeResponse,
    pub expires_at: DateTime<Utc>,
}

// [spec:trapezia:req:passkey.ceremony.secrets+1]
impl fmt::Debug for RegistrationStart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RegistrationStart")
            .field("ceremony_token", &"[REDACTED]")
            .field("options", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

// [spec:trapezia:def:passkey.ceremony.artifacts+1]
pub struct AuthenticationStart {
    pub ceremony_token: CeremonyToken,
    pub options: RequestChallengeResponse,
    pub expires_at: DateTime<Utc>,
}

// [spec:trapezia:req:passkey.ceremony.secrets+1]
impl fmt::Debug for AuthenticationStart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthenticationStart")
            .field("ceremony_token", &"[REDACTED]")
            .field("options", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

// [spec:trapezia:def:passkey.ceremony.artifacts+1]
#[derive(Clone, Debug)]
pub struct PasskeySummary {
    pub id: PasskeyId,
    pub label: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

// [spec:trapezia:def:passkey.ceremony.artifacts+1]
#[derive(Clone, Debug)]
pub struct AuthenticatedUser {
    user_id: UserId,
    passkey_id: PasskeyId,
    authenticated_at: DateTime<Utc>,
}

impl AuthenticatedUser {
    pub fn user_id(&self) -> UserId {
        self.user_id
    }

    pub fn passkey_id(&self) -> PasskeyId {
        self.passkey_id
    }

    pub fn authenticated_at(&self) -> DateTime<Utc> {
        self.authenticated_at
    }
}

// [spec:trapezia:def:passkey.ceremony.artifacts+1]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid passkey configuration")]
    InvalidConfiguration,
    #[error("invalid ceremony binding")]
    InvalidBinding,
    #[error("invalid passkey label")]
    InvalidLabel,
    #[error("passkey registration failed")]
    RegistrationFailed,
    #[error("passkey authentication failed")]
    AuthenticationFailed,
    #[error("the final passkey requires an explicitly authorized recovery path")]
    LastPasskey,
    #[error("passkey state is invalid")]
    InvalidState,
    #[error("passkey store error")]
    Store(#[source] BoxError),
}

fn store_error(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Store(Box::new(error))
}

// [spec:trapezia:def:passkey.store.records]
#[derive(Clone)]
pub struct NewCeremony {
    pub token_hash: [u8; 32],
    pub kind: CeremonyKind,
    pub user_id: UserId,
    pub binding_hash: [u8; 32],
    pub state_format: i16,
    pub state: Vec<u8>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

// [spec:trapezia:req:passkey.store.redaction]
impl fmt::Debug for NewCeremony {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewCeremony")
            .field("token_hash", &"[REDACTED]")
            .field("kind", &self.kind)
            .field("user_id", &self.user_id)
            .field("binding_hash", &"[REDACTED]")
            .field("state_format", &self.state_format)
            .field("state", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

// [spec:trapezia:def:passkey.store.records]
#[derive(Clone)]
pub struct StoredCeremony {
    pub user_id: UserId,
    pub state_format: i16,
    pub state: Vec<u8>,
}

// [spec:trapezia:req:passkey.store.redaction]
impl fmt::Debug for StoredCeremony {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredCeremony")
            .field("user_id", &self.user_id)
            .field("state_format", &self.state_format)
            .field("state", &"[REDACTED]")
            .finish()
    }
}

// [spec:trapezia:def:passkey.store]
#[async_trait]
pub trait CeremonyStore: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn insert_ceremony(&self, ceremony: NewCeremony) -> Result<(), Self::Error>;
    async fn take_ceremony(
        &self,
        token_hash: &[u8; 32],
        kind: CeremonyKind,
        binding: &CeremonyBinding,
        now: DateTime<Utc>,
    ) -> Result<Option<StoredCeremony>, Self::Error>;
    async fn clear_expired_ceremonies(&self, now: DateTime<Utc>) -> Result<u64, Self::Error>;
}

/// Single-process ceremony storage for tests and deliberately single-instance deployments.
// [spec:trapezia:def:passkey.store.backends+1]
#[derive(Clone, Default)]
pub struct MemoryCeremonyStore {
    ceremonies: Arc<Mutex<HashMap<[u8; 32], NewCeremony>>>,
}

// [spec:trapezia:def:passkey.store.backends+1]
#[derive(Debug, thiserror::Error)]
pub enum MemoryCeremonyError {
    #[error("ceremony store lock poisoned")]
    Poisoned,
    #[error("duplicate ceremony token")]
    Duplicate,
}

// [spec:trapezia:req:passkey.store.ceremony-single-use]
#[async_trait]
impl CeremonyStore for MemoryCeremonyStore {
    type Error = MemoryCeremonyError;

    async fn insert_ceremony(&self, ceremony: NewCeremony) -> Result<(), Self::Error> {
        let mut ceremonies = self
            .ceremonies
            .lock()
            .map_err(|_| MemoryCeremonyError::Poisoned)?;
        if ceremonies.contains_key(&ceremony.token_hash) {
            return Err(MemoryCeremonyError::Duplicate);
        }
        ceremonies.insert(ceremony.token_hash, ceremony);
        Ok(())
    }

    async fn take_ceremony(
        &self,
        token_hash: &[u8; 32],
        kind: CeremonyKind,
        binding: &CeremonyBinding,
        now: DateTime<Utc>,
    ) -> Result<Option<StoredCeremony>, Self::Error> {
        let mut ceremonies = self
            .ceremonies
            .lock()
            .map_err(|_| MemoryCeremonyError::Poisoned)?;
        let matches = ceremonies.get(token_hash).is_some_and(|ceremony| {
            ceremony.kind == kind
                && ceremony.expires_at > now
                && bool::from(ceremony.binding_hash.ct_eq(binding.as_bytes()))
        });
        if !matches {
            return Ok(None);
        }
        Ok(ceremonies
            .remove(token_hash)
            .map(|ceremony| StoredCeremony {
                user_id: ceremony.user_id,
                state_format: ceremony.state_format,
                state: ceremony.state,
            }))
    }

    async fn clear_expired_ceremonies(&self, now: DateTime<Utc>) -> Result<u64, Self::Error> {
        let mut ceremonies = self
            .ceremonies
            .lock()
            .map_err(|_| MemoryCeremonyError::Poisoned)?;
        let before = ceremonies.len();
        ceremonies.retain(|_, ceremony| ceremony.expires_at > now);
        Ok((before - ceremonies.len()) as u64)
    }
}

// [spec:trapezia:def:passkey.store.records]
#[derive(Clone)]
pub struct StoredPasskey {
    pub id: PasskeyId,
    pub user_id: UserId,
    pub credential_id: Vec<u8>,
    pub credential_format: i16,
    pub credential: Vec<u8>,
    pub label: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub row_version: i64,
}

// [spec:trapezia:req:passkey.store.redaction]
impl fmt::Debug for StoredPasskey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredPasskey")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("credential_id", &"[REDACTED]")
            .field("credential_format", &self.credential_format)
            .field("credential", &"[REDACTED]")
            .field("label", &self.label)
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .field("row_version", &self.row_version)
            .finish()
    }
}

// [spec:trapezia:def:passkey.store.records]
#[derive(Clone)]
pub struct NewPasskey {
    pub id: PasskeyId,
    pub user_id: UserId,
    pub credential_id: Vec<u8>,
    pub credential_format: i16,
    pub credential: Vec<u8>,
    pub label: Option<String>,
    pub created_at: DateTime<Utc>,
}

// [spec:trapezia:req:passkey.store.redaction]
impl fmt::Debug for NewPasskey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewPasskey")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("credential_id", &"[REDACTED]")
            .field("credential_format", &self.credential_format)
            .field("credential", &"[REDACTED]")
            .field("label", &self.label)
            .field("created_at", &self.created_at)
            .finish()
    }
}

// [spec:trapezia:def:passkey.store]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationOutcome {
    Revoked,
    NotFound,
    LastPasskey,
}

// [spec:trapezia:def:passkey.store]
#[async_trait]
pub trait PasskeyStore: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn ensure_user_handle(&self, user_id: UserId) -> Result<uuid::Uuid, Self::Error>;
    async fn active_passkeys(&self, user_id: UserId) -> Result<Vec<StoredPasskey>, Self::Error>;
    async fn active_passkey(
        &self,
        user_id: UserId,
        credential_id: &[u8],
    ) -> Result<Option<StoredPasskey>, Self::Error>;
    async fn insert_passkey(&self, passkey: NewPasskey) -> Result<(), Self::Error>;
    async fn update_passkey(
        &self,
        id: PasskeyId,
        expected_version: i64,
        credential: &[u8],
        used_at: DateTime<Utc>,
    ) -> Result<bool, Self::Error>;
    async fn list_passkeys(&self, user_id: UserId) -> Result<Vec<PasskeySummary>, Self::Error>;
    async fn rename_passkey(
        &self,
        user_id: UserId,
        id: PasskeyId,
        label: Option<&str>,
    ) -> Result<bool, Self::Error>;
    async fn revoke_passkey(
        &self,
        user_id: UserId,
        id: PasskeyId,
        revoked_at: DateTime<Utc>,
        allow_last: bool,
    ) -> Result<RevocationOutcome, Self::Error>;
}

// [spec:trapezia:def:passkey.ceremony]
pub struct PasskeyService<C, P, K = SystemClock> {
    webauthn: Arc<Webauthn>,
    ceremonies: C,
    passkeys: P,
    clock: K,
    ceremony_ttl: Duration,
    algorithm_policy: AlgorithmPolicy,
}

impl<C, P> PasskeyService<C, P, SystemClock>
where
    C: CeremonyStore,
    P: PasskeyStore,
{
    pub fn new(config: PasskeyConfig, ceremonies: C, passkeys: P) -> Result<Self, Error> {
        Self::with_clock(config, ceremonies, passkeys, SystemClock)
    }
}

impl<C, P, K> PasskeyService<C, P, K>
where
    C: CeremonyStore,
    P: PasskeyStore,
    K: Clock,
{
    pub fn with_clock(
        config: PasskeyConfig,
        ceremonies: C,
        passkeys: P,
        clock: K,
    ) -> Result<Self, Error> {
        let webauthn = config.build()?;
        Ok(Self {
            webauthn: Arc::new(webauthn),
            ceremonies,
            passkeys,
            clock,
            ceremony_ttl: config.ceremony_ttl,
            algorithm_policy: config.algorithm_policy,
        })
    }

    /// Begin enrollment for a server-authorized identity. `user_id` must come from a recently
    /// authenticated session or an independently verified enrollment grant, never a client-owned
    /// route or form field.
    // [spec:trapezia:req:passkey.ceremony.registration]
    // [spec:trapezia:syn:passkey.ceremony.inputs]
    pub async fn start_registration(
        &self,
        user_id: UserId,
        username: &str,
        display_name: &str,
        binding: CeremonyBinding,
    ) -> Result<RegistrationStart, Error> {
        if username.is_empty()
            || username.len() > MAX_ACCOUNT_NAME_BYTES
            || display_name.is_empty()
            || display_name.len() > MAX_ACCOUNT_NAME_BYTES
        {
            return Err(Error::RegistrationFailed);
        }
        let handle = self
            .passkeys
            .ensure_user_handle(user_id)
            .await
            .map_err(store_error)?;
        let records = self
            .passkeys
            .active_passkeys(user_id)
            .await
            .map_err(store_error)?;
        let exclude_credentials = records
            .iter()
            .map(decode_passkey)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|passkey| passkey.cred_id().clone())
            .collect::<Vec<CredentialID>>();
        let exclude_credentials = (!exclude_credentials.is_empty()).then_some(exclude_credentials);
        let (options, state) = self
            .webauthn
            .start_passkey_registration(handle, username, display_name, exclude_credentials)
            .map_err(|_| Error::RegistrationFailed)?;
        let now = self.clock.now();
        let expires_at = now + self.ceremony_ttl;
        let ceremony_token = self
            .store_ceremony(
                CeremonyKind::Registration,
                user_id,
                binding,
                &state,
                now,
                expires_at,
            )
            .await?;
        Ok(RegistrationStart {
            ceremony_token,
            options,
            expires_at,
        })
    }

    // [spec:trapezia:req:passkey.ceremony.registration]
    // [spec:trapezia:req:pqc.passkey-agility]
    pub async fn finish_registration(
        &self,
        ceremony_token: &str,
        binding: CeremonyBinding,
        response: &RegisterPublicKeyCredential,
        label: Option<&str>,
    ) -> Result<PasskeySummary, Error> {
        let label = validate_label(label)?;
        let now = self.clock.now();
        let ceremony = self
            .take_ceremony(ceremony_token, CeremonyKind::Registration, &binding, now)
            .await
            .map_err(|error| match error {
                Error::Store(_) | Error::InvalidState => error,
                _ => Error::RegistrationFailed,
            })?;
        let state: PasskeyRegistration = decode_state(&ceremony)?;
        let passkey = self
            .webauthn
            .finish_passkey_registration(response, &state)
            .map_err(|_| Error::RegistrationFailed)?;
        if !self.algorithm_policy.allows(*passkey.cred_algorithm()) {
            return Err(Error::RegistrationFailed);
        }
        let id = PasskeyId::new(uuid::Uuid::new_v4());
        let credential_id = passkey.cred_id().as_slice().to_vec();
        let credential = encode_state(&passkey)?;
        self.passkeys
            .insert_passkey(NewPasskey {
                id,
                user_id: ceremony.user_id,
                credential_id,
                credential_format: SERIALIZATION_FORMAT,
                credential,
                label: label.clone(),
                created_at: now,
            })
            .await
            .map_err(store_error)?;
        tracing::info!(
            target: "trapezia::audit",
            event = "passkey_registered",
            user_id = %*ceremony.user_id,
            passkey_id = %*id
        );
        Ok(PasskeySummary {
            id,
            label,
            created_at: now,
            last_used_at: None,
        })
    }

    /// Begin username-first authentication for a server-resolved identity.
    ///
    /// No-credential accounts return the same public error as other authentication failures. The
    /// username lookup occurs outside this transport-agnostic crate, so callers must also normalize
    /// unknown-user handling and rate-limit starts at their HTTP boundary.
    // [spec:trapezia:req:passkey.ceremony.authentication]
    pub async fn start_authentication(
        &self,
        user_id: UserId,
        binding: CeremonyBinding,
    ) -> Result<AuthenticationStart, Error> {
        let records = self
            .passkeys
            .active_passkeys(user_id)
            .await
            .map_err(store_error)?;
        if records.is_empty() {
            return Err(Error::AuthenticationFailed);
        }
        let credentials = records
            .iter()
            .map(decode_passkey)
            .collect::<Result<Vec<_>, _>>()?;
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&credentials)
            .map_err(|_| Error::AuthenticationFailed)?;
        let now = self.clock.now();
        let expires_at = now + self.ceremony_ttl;
        let ceremony_token = self
            .store_ceremony(
                CeremonyKind::Authentication,
                user_id,
                binding,
                &state,
                now,
                expires_at,
            )
            .await?;
        Ok(AuthenticationStart {
            ceremony_token,
            options,
            expires_at,
        })
    }

    // [spec:trapezia:req:passkey.ceremony.authentication]
    pub async fn finish_authentication(
        &self,
        ceremony_token: &str,
        binding: CeremonyBinding,
        response: &PublicKeyCredential,
    ) -> Result<AuthenticatedUser, Error> {
        let now = self.clock.now();
        let ceremony = self
            .take_ceremony(ceremony_token, CeremonyKind::Authentication, &binding, now)
            .await
            .map_err(|error| match error {
                Error::Store(_) | Error::InvalidState => error,
                _ => Error::AuthenticationFailed,
            })?;
        let state: PasskeyAuthentication = decode_state(&ceremony)?;
        let result = self
            .webauthn
            .finish_passkey_authentication(response, &state)
            .map_err(|_| Error::AuthenticationFailed)?;

        for _ in 0..CREDENTIAL_UPDATE_ATTEMPTS {
            let record = self
                .passkeys
                .active_passkey(ceremony.user_id, result.cred_id().as_slice())
                .await
                .map_err(store_error)?
                .ok_or(Error::AuthenticationFailed)?;
            let mut passkey = decode_passkey(&record)?;
            let changed = passkey
                .update_credential(&result)
                .ok_or(Error::AuthenticationFailed)?;
            if result.needs_update() && !changed {
                return Err(Error::AuthenticationFailed);
            }
            let credential = encode_state(&passkey)?;
            if self
                .passkeys
                .update_passkey(record.id, record.row_version, &credential, now)
                .await
                .map_err(store_error)?
            {
                tracing::info!(
                    target: "trapezia::audit",
                    event = "passkey_authenticated",
                    user_id = %*ceremony.user_id,
                    passkey_id = %*record.id
                );
                return Ok(AuthenticatedUser {
                    user_id: ceremony.user_id,
                    passkey_id: record.id,
                    authenticated_at: now,
                });
            }
        }
        Err(Error::AuthenticationFailed)
    }

    /// List credentials after the caller has authorized passkey management for this identity.
    // [spec:trapezia:sem:passkey.store.listing-and-renaming]
    pub async fn list_passkeys(&self, user_id: UserId) -> Result<Vec<PasskeySummary>, Error> {
        self.passkeys
            .list_passkeys(user_id)
            .await
            .map_err(store_error)
    }

    /// Rename a credential after recent-authentication enforcement by the caller.
    // [spec:trapezia:sem:passkey.store.listing-and-renaming]
    pub async fn rename_passkey(
        &self,
        user_id: UserId,
        passkey_id: PasskeyId,
        label: Option<&str>,
    ) -> Result<bool, Error> {
        let label = validate_label(label)?;
        self.passkeys
            .rename_passkey(user_id, passkey_id, label.as_deref())
            .await
            .map_err(store_error)
    }

    /// Revoke a passkey after recent-authentication enforcement by the caller. The safe default
    /// refuses to revoke the final active passkey.
    // [spec:trapezia:req:passkey.store.revocation]
    pub async fn revoke_passkey(
        &self,
        user_id: UserId,
        passkey_id: PasskeyId,
    ) -> Result<bool, Error> {
        self.revoke(user_id, passkey_id, false).await
    }

    /// Revoke a passkey after the caller has independently authorized account recovery or
    /// confirmed another authentication method. This explicit method may revoke the final passkey.
    // [spec:trapezia:req:passkey.store.revocation]
    pub async fn revoke_passkey_after_recovery(
        &self,
        user_id: UserId,
        passkey_id: PasskeyId,
    ) -> Result<bool, Error> {
        self.revoke(user_id, passkey_id, true).await
    }

    // [spec:trapezia:req:passkey.store.revocation]
    async fn revoke(
        &self,
        user_id: UserId,
        passkey_id: PasskeyId,
        allow_last: bool,
    ) -> Result<bool, Error> {
        let outcome = self
            .passkeys
            .revoke_passkey(user_id, passkey_id, self.clock.now(), allow_last)
            .await
            .map_err(store_error)?;
        match outcome {
            RevocationOutcome::Revoked => {
                tracing::info!(
                    target: "trapezia::audit",
                    event = "passkey_revoked",
                    user_id = %*user_id,
                    passkey_id = %*passkey_id,
                    recovery_authorized = allow_last
                );
                Ok(true)
            }
            RevocationOutcome::NotFound => Ok(false),
            RevocationOutcome::LastPasskey => Err(Error::LastPasskey),
        }
    }

    // [spec:trapezia:req:passkey.ceremony.secrets+1]
    async fn store_ceremony<S: Serialize>(
        &self,
        kind: CeremonyKind,
        user_id: UserId,
        binding: CeremonyBinding,
        state: &S,
        created_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<CeremonyToken, Error> {
        let mut raw_token = [0_u8; TOKEN_BYTES];
        UnwrapErr(SysRng).fill_bytes(&mut raw_token);
        let token = URL_SAFE_NO_PAD.encode(raw_token);
        let token_hash = Sha256::digest(raw_token).into();
        let state = encode_state(state)?;
        self.ceremonies
            .insert_ceremony(NewCeremony {
                token_hash,
                kind,
                user_id,
                binding_hash: *binding.as_bytes(),
                state_format: SERIALIZATION_FORMAT,
                state,
                created_at,
                expires_at,
            })
            .await
            .map_err(store_error)?;
        Ok(CeremonyToken(SecretString::from(token)))
    }

    // [spec:trapezia:req:passkey.ceremony.registration]
    // [spec:trapezia:req:passkey.ceremony.authentication]
    async fn take_ceremony(
        &self,
        token: &str,
        kind: CeremonyKind,
        binding: &CeremonyBinding,
        now: DateTime<Utc>,
    ) -> Result<StoredCeremony, Error> {
        let token_hash = token_hash(token).ok_or(match kind {
            CeremonyKind::Registration => Error::RegistrationFailed,
            CeremonyKind::Authentication => Error::AuthenticationFailed,
        })?;
        self.ceremonies
            .take_ceremony(&token_hash, kind, binding, now)
            .await
            .map_err(store_error)?
            .ok_or(match kind {
                CeremonyKind::Registration => Error::RegistrationFailed,
                CeremonyKind::Authentication => Error::AuthenticationFailed,
            })
    }
}

// [spec:trapezia:syn:passkey.ceremony.inputs]
fn validate_label(label: Option<&str>) -> Result<Option<String>, Error> {
    match label {
        Some(label) if label.is_empty() || label.len() > MAX_LABEL_BYTES => {
            Err(Error::InvalidLabel)
        }
        Some(label) => Ok(Some(label.to_owned())),
        None => Ok(None),
    }
}

// [spec:trapezia:syn:passkey.ceremony.inputs]
fn token_hash(token: &str) -> Option<[u8; 32]> {
    if token.len() != TOKEN_ENCODED_LEN || !token.is_ascii() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(token).ok()?;
    if decoded.len() != TOKEN_BYTES {
        return None;
    }
    Some(Sha256::digest(decoded).into())
}

// [spec:trapezia:req:passkey.ceremony.state-codec]
fn encode_state<T: Serialize>(state: &T) -> Result<Vec<u8>, Error> {
    let encoded = serde_json::to_vec(state).map_err(|_| Error::InvalidState)?;
    if encoded.len() > MAX_STATE_BYTES {
        return Err(Error::InvalidState);
    }
    Ok(encoded)
}

// [spec:trapezia:req:passkey.ceremony.state-codec]
fn decode_state<T: DeserializeOwned>(ceremony: &StoredCeremony) -> Result<T, Error> {
    if ceremony.state_format != SERIALIZATION_FORMAT || ceremony.state.len() > MAX_STATE_BYTES {
        return Err(Error::InvalidState);
    }
    serde_json::from_slice(&ceremony.state).map_err(|_| Error::InvalidState)
}

// [spec:trapezia:req:passkey.ceremony.state-codec]
// [spec:trapezia:req:pqc.passkey-agility]
fn decode_passkey(record: &StoredPasskey) -> Result<Passkey, Error> {
    if record.credential_format != SERIALIZATION_FORMAT || record.credential.len() > MAX_STATE_BYTES
    {
        return Err(Error::InvalidState);
    }
    let passkey: Passkey =
        serde_json::from_slice(&record.credential).map_err(|_| Error::InvalidState)?;
    if passkey.cred_id().as_slice() != record.credential_id.as_slice() {
        return Err(Error::InvalidState);
    }
    Ok(passkey)
}

/// PostgreSQL implementation for both durable credentials and single-use ceremony state.
// [spec:trapezia:def:passkey.store.backends+1]
#[cfg(feature = "postgres")]
#[derive(Clone)]
pub struct PgPasskeys {
    pool: DatabasePool,
    accounts_table: String,
    passkeys_table: String,
    ceremonies_table: String,
}

#[cfg(feature = "postgres")]
impl PgPasskeys {
    // [spec:trapezia:req:passkey.store.credential-persistence]
    pub fn new(
        pool: DatabasePool,
        accounts_table: &str,
        passkeys_table: &str,
        ceremonies_table: &str,
    ) -> Self {
        Self {
            pool,
            accounts_table: quote_identifier(accounts_table),
            passkeys_table: quote_identifier(passkeys_table),
            ceremonies_table: quote_identifier(ceremonies_table),
        }
    }
}

// [spec:trapezia:def:passkey.store.backends+1]
#[cfg(feature = "postgres")]
#[derive(Debug, thiserror::Error)]
#[error("postgres passkey store error")]
pub struct PgError(#[from] pgorm::Error);

#[cfg(feature = "postgres")]
impl From<pgorm::PostgresError> for PgError {
    fn from(error: pgorm::PostgresError) -> Self {
        Self(error.into())
    }
}

// [spec:trapezia:req:passkey.store.ceremony-single-use]
#[cfg(feature = "postgres")]
#[async_trait]
impl CeremonyStore for PgPasskeys {
    type Error = PgError;

    async fn insert_ceremony(&self, ceremony: NewCeremony) -> Result<(), Self::Error> {
        let created_at =
            chrono_to_jiff(ceremony.created_at).map_err(TimestampConversionError::into_pgorm)?;
        let expires_at =
            chrono_to_jiff(ceremony.expires_at).map_err(TimestampConversionError::into_pgorm)?;
        let token_hash = ceremony.token_hash.as_slice();
        let kind = ceremony.kind.as_str();
        let binding_hash = ceremony.binding_hash.as_slice();
        let conn = self.pool.get().await?;
        let sql = format!(
            "INSERT INTO {}(token_hash, kind, user_id, binding_hash, state_format, state, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            self.ceremonies_table
        );
        conn.execute(
            &sql,
            &[
                &token_hash,
                &kind,
                &*ceremony.user_id,
                &binding_hash,
                &ceremony.state_format,
                &ceremony.state,
                &created_at,
                &expires_at,
            ],
        )
        .await?;
        Ok(())
    }

    async fn take_ceremony(
        &self,
        token_hash: &[u8; 32],
        kind: CeremonyKind,
        binding: &CeremonyBinding,
        now: DateTime<Utc>,
    ) -> Result<Option<StoredCeremony>, Self::Error> {
        let now = chrono_to_jiff(now).map_err(TimestampConversionError::into_pgorm)?;
        let token_hash = token_hash.as_slice();
        let kind = kind.as_str();
        let binding_hash = binding.as_bytes().as_slice();
        let conn = self.pool.get().await?;
        let sql = format!(
            "DELETE FROM {} WHERE token_hash = $1 AND kind = $2 AND binding_hash = $3 AND expires_at > $4 RETURNING user_id, state_format, state",
            self.ceremonies_table
        );
        let row = conn
            .query_opt(&sql, &[&token_hash, &kind, &binding_hash, &now])
            .await?;
        row.map(|row| -> Result<StoredCeremony, PgError> {
            Ok(StoredCeremony {
                user_id: UserId::new(row.try_get(0)?),
                state_format: row.try_get(1)?,
                state: row.try_get(2)?,
            })
        })
        .transpose()
    }

    async fn clear_expired_ceremonies(&self, now: DateTime<Utc>) -> Result<u64, Self::Error> {
        let now = chrono_to_jiff(now).map_err(TimestampConversionError::into_pgorm)?;
        let conn = self.pool.get().await?;
        let sql = format!(
            "DELETE FROM {} WHERE expires_at <= $1",
            self.ceremonies_table
        );
        let affected = conn.execute(&sql, &[&now]).await?;
        Ok(affected)
    }
}

// [spec:trapezia:req:passkey.store.credential-persistence]
#[cfg(feature = "postgres")]
fn decode_stored_passkey(row: &Row) -> Result<StoredPasskey, PgError> {
    let created_at = jiff_to_chrono(row.try_get::<_, jiff::Timestamp>("created_at")?)
        .map_err(TimestampConversionError::into_pgorm)?;
    let last_used_at =
        option_jiff_to_chrono(row.try_get::<_, Option<jiff::Timestamp>>("last_used_at")?)
            .map_err(TimestampConversionError::into_pgorm)?;
    Ok(StoredPasskey {
        id: PasskeyId::new(row.try_get("id")?),
        user_id: UserId::new(row.try_get("user_id")?),
        credential_id: row.try_get("credential_id")?,
        credential_format: row.try_get("credential_format")?,
        credential: row.try_get("credential")?,
        label: row.try_get("label")?,
        created_at,
        last_used_at,
        row_version: row.try_get("row_version")?,
    })
}

#[cfg(feature = "postgres")]
#[async_trait]
impl PasskeyStore for PgPasskeys {
    type Error = PgError;

    // [spec:trapezia:req:passkey.store.credential-persistence]
    async fn ensure_user_handle(&self, user_id: UserId) -> Result<uuid::Uuid, Self::Error> {
        let handle = uuid::Uuid::new_v4();
        let accounts_table = &self.accounts_table;
        let mut conn = self.pool.get().await?;
        match conn
            .transaction(async move |tx| -> Result<uuid::Uuid, PgError> {
                let insert_sql = format!(
                    "INSERT INTO {accounts_table}(user_id, user_handle) VALUES ($1, $2) ON CONFLICT (user_id) DO NOTHING"
                );
                tx.execute(&insert_sql, &[&*user_id, &handle]).await?;
                let select_sql =
                    format!("SELECT user_handle FROM {accounts_table} WHERE user_id = $1");
                let row = tx.query_one(&select_sql, &[&*user_id]).await?;
                Ok(row.try_get(0)?)
            })
            .await
        {
            Ok(result) => Ok(result),
            Err(error) => Err(map_tx_error(conn, error)),
        }
    }

    // [spec:trapezia:req:passkey.store.credential-persistence]
    async fn active_passkeys(&self, user_id: UserId) -> Result<Vec<StoredPasskey>, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!(
            "SELECT id, user_id, credential_id, credential_format, credential, label, created_at, last_used_at, row_version FROM {} WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at, id",
            self.passkeys_table
        );
        let rows = conn.query_all(&sql, &[&*user_id]).await?;
        rows.iter().map(decode_stored_passkey).collect()
    }

    // [spec:trapezia:req:passkey.store.credential-persistence]
    async fn active_passkey(
        &self,
        user_id: UserId,
        credential_id: &[u8],
    ) -> Result<Option<StoredPasskey>, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!(
            "SELECT id, user_id, credential_id, credential_format, credential, label, created_at, last_used_at, row_version FROM {} WHERE user_id = $1 AND credential_id = $2 AND revoked_at IS NULL",
            self.passkeys_table
        );
        let row = conn.query_opt(&sql, &[&*user_id, &credential_id]).await?;
        row.as_ref().map(decode_stored_passkey).transpose()
    }

    // [spec:trapezia:req:passkey.store.credential-persistence]
    async fn insert_passkey(&self, passkey: NewPasskey) -> Result<(), Self::Error> {
        let created_at =
            chrono_to_jiff(passkey.created_at).map_err(TimestampConversionError::into_pgorm)?;
        let conn = self.pool.get().await?;
        let sql = format!(
            "INSERT INTO {}(id, user_id, credential_id, credential_format, credential, label, created_at, row_version) VALUES ($1, $2, $3, $4, $5, $6, $7, 0)",
            self.passkeys_table
        );
        conn.execute(
            &sql,
            &[
                &*passkey.id,
                &*passkey.user_id,
                &passkey.credential_id,
                &passkey.credential_format,
                &passkey.credential,
                &passkey.label,
                &created_at,
            ],
        )
        .await?;
        Ok(())
    }

    // [spec:trapezia:req:passkey.store.credential-persistence]
    async fn update_passkey(
        &self,
        id: PasskeyId,
        expected_version: i64,
        credential: &[u8],
        used_at: DateTime<Utc>,
    ) -> Result<bool, Self::Error> {
        let used_at = chrono_to_jiff(used_at).map_err(TimestampConversionError::into_pgorm)?;
        let conn = self.pool.get().await?;
        let sql = format!(
            "UPDATE {} SET credential = $1, last_used_at = $2, row_version = row_version + 1 WHERE id = $3 AND row_version = $4 AND revoked_at IS NULL",
            self.passkeys_table
        );
        let affected = conn
            .execute(&sql, &[&credential, &used_at, &*id, &expected_version])
            .await?;
        Ok(affected == 1)
    }

    // [spec:trapezia:sem:passkey.store.listing-and-renaming]
    async fn list_passkeys(&self, user_id: UserId) -> Result<Vec<PasskeySummary>, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!(
            "SELECT id, label, created_at, last_used_at FROM {} WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at, id",
            self.passkeys_table
        );
        let rows = conn.query_all(&sql, &[&*user_id]).await?;
        rows.iter()
            .map(|row| -> Result<PasskeySummary, PgError> {
                Ok(PasskeySummary {
                    id: PasskeyId::new(row.try_get(0)?),
                    label: row.try_get(1)?,
                    created_at: jiff_to_chrono(row.try_get::<_, jiff::Timestamp>(2)?)
                        .map_err(TimestampConversionError::into_pgorm)?,
                    last_used_at: option_jiff_to_chrono(
                        row.try_get::<_, Option<jiff::Timestamp>>(3)?,
                    )
                    .map_err(TimestampConversionError::into_pgorm)?,
                })
            })
            .collect()
    }

    // [spec:trapezia:sem:passkey.store.listing-and-renaming]
    async fn rename_passkey(
        &self,
        user_id: UserId,
        id: PasskeyId,
        label: Option<&str>,
    ) -> Result<bool, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!(
            "UPDATE {} SET label = $1 WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL",
            self.passkeys_table
        );
        let affected = conn.execute(&sql, &[&label, &*id, &*user_id]).await?;
        Ok(affected == 1)
    }

    // [spec:trapezia:req:passkey.store.revocation]
    async fn revoke_passkey(
        &self,
        user_id: UserId,
        id: PasskeyId,
        revoked_at: DateTime<Utc>,
        allow_last: bool,
    ) -> Result<RevocationOutcome, Self::Error> {
        let revoked_at =
            chrono_to_jiff(revoked_at).map_err(TimestampConversionError::into_pgorm)?;
        let accounts_table = &self.accounts_table;
        let passkeys_table = &self.passkeys_table;
        let mut conn = self.pool.get().await?;
        match conn
            .transaction(async move |tx| -> Result<RevocationOutcome, PgError> {
                tx.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 0))",
                    &[&*user_id],
                )
                .await?;
                let account_sql =
                    format!("SELECT user_id FROM {accounts_table} WHERE user_id = $1");
                let account = tx.query_opt(&account_sql, &[&*user_id]).await?;
                if account.is_none() {
                    return Ok(RevocationOutcome::NotFound);
                }
                let exists_sql = format!(
                    "SELECT EXISTS(SELECT 1 FROM {passkeys_table} WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL)"
                );
                let target_exists: bool = tx
                    .query_one(&exists_sql, &[&*id, &*user_id])
                    .await?
                    .try_get(0)?;
                if !target_exists {
                    return Ok(RevocationOutcome::NotFound);
                }
                if !allow_last {
                    let count_sql = format!(
                        "SELECT count(*) FROM {passkeys_table} WHERE user_id = $1 AND revoked_at IS NULL"
                    );
                    let count: i64 = tx.query_one(&count_sql, &[&*user_id]).await?.try_get(0)?;
                    if count <= 1 {
                        return Ok(RevocationOutcome::LastPasskey);
                    }
                }
                let update_sql = format!(
                    "UPDATE {passkeys_table} SET revoked_at = $1, row_version = row_version + 1 WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL"
                );
                let affected = tx
                    .execute(&update_sql, &[&revoked_at, &*id, &*user_id])
                    .await?;
                Ok(if affected == 1 {
                    RevocationOutcome::Revoked
                } else {
                    RevocationOutcome::NotFound
                })
            })
            .await
        {
            Ok(outcome) => Ok(outcome),
            Err(error) => Err(map_tx_error(conn, error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webauthn_authenticator_rs::{prelude::WebauthnAuthenticator, softpasskey::SoftPasskey};

    #[derive(Clone, Default)]
    struct TestPasskeyStore {
        handles: Arc<Mutex<HashMap<UserId, uuid::Uuid>>>,
        passkeys: Arc<Mutex<Vec<StoredPasskey>>>,
    }

    #[async_trait]
    impl PasskeyStore for TestPasskeyStore {
        type Error = MemoryCeremonyError;

        async fn ensure_user_handle(&self, user_id: UserId) -> Result<uuid::Uuid, Self::Error> {
            let mut handles = self
                .handles
                .lock()
                .map_err(|_| MemoryCeremonyError::Poisoned)?;
            Ok(*handles.entry(user_id).or_insert_with(uuid::Uuid::new_v4))
        }

        async fn active_passkeys(
            &self,
            user_id: UserId,
        ) -> Result<Vec<StoredPasskey>, Self::Error> {
            let passkeys = self
                .passkeys
                .lock()
                .map_err(|_| MemoryCeremonyError::Poisoned)?;
            Ok(passkeys
                .iter()
                .filter(|passkey| passkey.user_id == user_id)
                .cloned()
                .collect())
        }

        async fn active_passkey(
            &self,
            user_id: UserId,
            credential_id: &[u8],
        ) -> Result<Option<StoredPasskey>, Self::Error> {
            let passkeys = self
                .passkeys
                .lock()
                .map_err(|_| MemoryCeremonyError::Poisoned)?;
            Ok(passkeys
                .iter()
                .find(|passkey| {
                    passkey.user_id == user_id && passkey.credential_id == credential_id
                })
                .cloned())
        }

        async fn insert_passkey(&self, passkey: NewPasskey) -> Result<(), Self::Error> {
            let mut passkeys = self
                .passkeys
                .lock()
                .map_err(|_| MemoryCeremonyError::Poisoned)?;
            if passkeys
                .iter()
                .any(|stored| stored.credential_id == passkey.credential_id)
            {
                return Err(MemoryCeremonyError::Duplicate);
            }
            passkeys.push(StoredPasskey {
                id: passkey.id,
                user_id: passkey.user_id,
                credential_id: passkey.credential_id,
                credential_format: passkey.credential_format,
                credential: passkey.credential,
                label: passkey.label,
                created_at: passkey.created_at,
                last_used_at: None,
                row_version: 0,
            });
            Ok(())
        }

        async fn update_passkey(
            &self,
            id: PasskeyId,
            expected_version: i64,
            credential: &[u8],
            used_at: DateTime<Utc>,
        ) -> Result<bool, Self::Error> {
            let mut passkeys = self
                .passkeys
                .lock()
                .map_err(|_| MemoryCeremonyError::Poisoned)?;
            let Some(passkey) = passkeys
                .iter_mut()
                .find(|passkey| passkey.id == id && passkey.row_version == expected_version)
            else {
                return Ok(false);
            };
            passkey.credential = credential.to_vec();
            passkey.last_used_at = Some(used_at);
            passkey.row_version += 1;
            Ok(true)
        }

        async fn list_passkeys(&self, user_id: UserId) -> Result<Vec<PasskeySummary>, Self::Error> {
            Ok(self
                .active_passkeys(user_id)
                .await?
                .into_iter()
                .map(|passkey| PasskeySummary {
                    id: passkey.id,
                    label: passkey.label,
                    created_at: passkey.created_at,
                    last_used_at: passkey.last_used_at,
                })
                .collect())
        }

        async fn rename_passkey(
            &self,
            user_id: UserId,
            id: PasskeyId,
            label: Option<&str>,
        ) -> Result<bool, Self::Error> {
            let mut passkeys = self
                .passkeys
                .lock()
                .map_err(|_| MemoryCeremonyError::Poisoned)?;
            let Some(passkey) = passkeys
                .iter_mut()
                .find(|passkey| passkey.user_id == user_id && passkey.id == id)
            else {
                return Ok(false);
            };
            passkey.label = label.map(str::to_owned);
            Ok(true)
        }

        async fn revoke_passkey(
            &self,
            user_id: UserId,
            id: PasskeyId,
            _revoked_at: DateTime<Utc>,
            allow_last: bool,
        ) -> Result<RevocationOutcome, Self::Error> {
            let mut passkeys = self
                .passkeys
                .lock()
                .map_err(|_| MemoryCeremonyError::Poisoned)?;
            if !passkeys
                .iter()
                .any(|passkey| passkey.user_id == user_id && passkey.id == id)
            {
                return Ok(RevocationOutcome::NotFound);
            }
            if !allow_last
                && passkeys
                    .iter()
                    .filter(|passkey| passkey.user_id == user_id)
                    .count()
                    <= 1
            {
                return Ok(RevocationOutcome::LastPasskey);
            }
            let before = passkeys.len();
            passkeys.retain(|passkey| !(passkey.user_id == user_id && passkey.id == id));
            if passkeys.len() != before {
                Ok(RevocationOutcome::Revoked)
            } else {
                Ok(RevocationOutcome::NotFound)
            }
        }
    }

    // [spec:trapezia:syn:passkey.ceremony.inputs/test]
    // [spec:trapezia:req:passkey.ceremony.secrets+1/test]
    // [spec:trapezia:req:pqc.hash-agility/test]
    #[test]
    fn bindings_and_tokens_are_redacted_and_bounded() {
        const { assert!(TOKEN_BYTES >= 32) };
        assert!(CeremonyBinding::new(b"too short").is_err());
        let binding = CeremonyBinding::new(b"0123456789abcdef").unwrap();
        assert_eq!(format!("{binding:?}"), "CeremonyBinding([REDACTED])");

        let mut token = [0_u8; TOKEN_BYTES];
        UnwrapErr(SysRng).fill_bytes(&mut token);
        let encoded = URL_SAFE_NO_PAD.encode(token);
        assert!(token_hash(&encoded).is_some());
        assert!(token_hash("not-a-token").is_none());
    }

    // [spec:trapezia:req:passkey.ceremony.config/test]
    // [spec:trapezia:req:pqc.passkey-agility/test]
    #[test]
    fn configuration_rejects_dangerous_or_impractical_values() {
        let origin = Url::parse("https://login.example.com").unwrap();
        let too_short = PasskeyConfig::new("example.com", "Example", origin.clone())
            .ceremony_ttl(Duration::seconds(30));
        assert!(matches!(
            too_short.build(),
            Err(Error::InvalidConfiguration)
        ));

        let valid = PasskeyConfig::new("example.com", "Example", origin.clone())
            .algorithm_policy(AlgorithmPolicy::DisallowRsa);
        assert!(valid.build().is_ok());

        assert!(AlgorithmPolicy::AllowAnySecure.allows(COSEAlgorithm::RS256));
        assert!(!AlgorithmPolicy::AllowAnySecure.allows(COSEAlgorithm::INSECURE_RS1));
        assert!(AlgorithmPolicy::DisallowRsa.allows(COSEAlgorithm::ES256));
        assert!(AlgorithmPolicy::DisallowRsa.allows(COSEAlgorithm::EDDSA));
        assert!(!AlgorithmPolicy::DisallowRsa.allows(COSEAlgorithm::RS256));
        assert!(!AlgorithmPolicy::DisallowRsa.allows(COSEAlgorithm::PS256));
        assert!(!AlgorithmPolicy::DisallowRsa.allows(COSEAlgorithm::INSECURE_RS1));
        assert!(AlgorithmPolicy::Allowed(vec![COSEAlgorithm::EDDSA]).allows(COSEAlgorithm::EDDSA));
        assert!(!AlgorithmPolicy::Allowed(vec![COSEAlgorithm::EDDSA]).allows(COSEAlgorithm::ES256));

        let empty_policy = PasskeyConfig::new("example.com", "Example", origin.clone())
            .algorithm_policy(AlgorithmPolicy::Allowed(Vec::new()));
        assert!(matches!(
            empty_policy.build(),
            Err(Error::InvalidConfiguration)
        ));
        let insecure_policy = PasskeyConfig::new("example.com", "Example", origin)
            .algorithm_policy(AlgorithmPolicy::Allowed(vec![COSEAlgorithm::INSECURE_RS1]));
        assert!(matches!(
            insecure_policy.build(),
            Err(Error::InvalidConfiguration)
        ));

        let insecure = PasskeyConfig::new(
            "example.com",
            "Example",
            Url::parse("http://login.example.com").unwrap(),
        );
        assert!(matches!(insecure.build(), Err(Error::InvalidConfiguration)));
        let path_origin = PasskeyConfig::new(
            "example.com",
            "Example",
            Url::parse("https://login.example.com/auth").unwrap(),
        );
        assert!(matches!(
            path_origin.build(),
            Err(Error::InvalidConfiguration)
        ));
    }

    // [spec:trapezia:syn:passkey.ceremony.inputs/test]
    #[test]
    fn labels_are_bounded() {
        assert!(validate_label(Some("")).is_err());
        assert!(validate_label(Some(&"x".repeat(MAX_LABEL_BYTES + 1))).is_err());
        assert_eq!(
            validate_label(Some("Laptop")).unwrap().as_deref(),
            Some("Laptop")
        );
    }

    // [spec:trapezia:req:passkey.store.ceremony-single-use/test]
    // [spec:trapezia:req:passkey.ceremony.state-codec/test]
    #[tokio::test]
    async fn ceremonies_are_bound_expiring_and_single_use() {
        let store = MemoryCeremonyStore::default();
        let now = Utc::now();
        let correct_binding = CeremonyBinding::new(b"correct-session-binding").unwrap();
        let wrong_binding = CeremonyBinding::new(b"incorrect-session-bind").unwrap();
        let token_hash = [7_u8; 32];
        store
            .insert_ceremony(NewCeremony {
                token_hash,
                kind: CeremonyKind::Authentication,
                user_id: UserId::new(uuid::Uuid::new_v4()),
                binding_hash: *correct_binding.as_bytes(),
                state_format: SERIALIZATION_FORMAT,
                state: vec![1, 2, 3],
                created_at: now,
                expires_at: now + Duration::minutes(5),
            })
            .await
            .unwrap();

        assert!(store
            .take_ceremony(
                &token_hash,
                CeremonyKind::Registration,
                &correct_binding,
                now,
            )
            .await
            .unwrap()
            .is_none());
        assert!(store
            .take_ceremony(
                &token_hash,
                CeremonyKind::Authentication,
                &wrong_binding,
                now,
            )
            .await
            .unwrap()
            .is_none());
        assert!(store
            .take_ceremony(
                &token_hash,
                CeremonyKind::Authentication,
                &correct_binding,
                now,
            )
            .await
            .unwrap()
            .is_some());
        assert!(store
            .take_ceremony(
                &token_hash,
                CeremonyKind::Authentication,
                &correct_binding,
                now,
            )
            .await
            .unwrap()
            .is_none());

        let ceremony = |state_format: i16, state: Vec<u8>| StoredCeremony {
            user_id: UserId::new(uuid::Uuid::new_v4()),
            state_format,
            state,
        };
        assert!(
            decode_state::<serde_json::Value>(&ceremony(SERIALIZATION_FORMAT, b"{}".to_vec()))
                .is_ok()
        );
        for record in [
            ceremony(SERIALIZATION_FORMAT + 1, b"{}".to_vec()),
            ceremony(SERIALIZATION_FORMAT, vec![b' '; MAX_STATE_BYTES + 1]),
            ceremony(SERIALIZATION_FORMAT, b"{not json".to_vec()),
        ] {
            assert!(matches!(
                decode_state::<serde_json::Value>(&record),
                Err(Error::InvalidState)
            ));
        }
        assert!(matches!(
            encode_state(&"x".repeat(MAX_STATE_BYTES)),
            Err(Error::InvalidState)
        ));
    }

    // [spec:trapezia:req:passkey.ceremony.secrets+1/test]
    // [spec:trapezia:req:passkey.ceremony.registration/test]
    // [spec:trapezia:req:passkey.ceremony.authentication/test]
    // [spec:trapezia:req:passkey.store.revocation/test]
    // [spec:trapezia:req:pqc.passkey-agility/test]
    // [spec:trapezia:def:passkey.ceremony/test]
    // [spec:trapezia:def:passkey.ceremony.artifacts+1/test]
    // [spec:trapezia:req:passkey.ceremony.state-codec/test]
    #[tokio::test]
    async fn software_passkey_completes_registration_and_authentication_once() {
        let origin = Url::parse("https://login.example.com").unwrap();
        let ceremonies = MemoryCeremonyStore::default();
        let passkeys = TestPasskeyStore::default();
        let stored_passkeys = passkeys.clone();
        let service = PasskeyService::new(
            PasskeyConfig::new("example.com", "Example", origin.clone())
                .algorithm_policy(AlgorithmPolicy::DisallowRsa),
            ceremonies,
            passkeys,
        )
        .unwrap();
        let user_id = UserId::new(uuid::Uuid::new_v4());
        let binding = CeremonyBinding::new(b"authenticated-session-binding").unwrap();
        let mut authenticator = SoftPasskey::new(true);

        let registration = service
            .start_registration(user_id, "alice@example.com", "Alice", binding)
            .await
            .unwrap();
        let registration_token = registration.ceremony_token.expose_secret().to_owned();
        let registration_debug = format!("{registration:?}");
        assert!(!registration_debug.contains(&registration_token));
        let registration_response = authenticator
            .do_registration(origin.clone(), registration.options)
            .unwrap();
        let wrong_binding = CeremonyBinding::new(b"different-session-binding").unwrap();
        assert!(matches!(
            service
                .finish_registration(
                    &registration_token,
                    wrong_binding,
                    &registration_response,
                    Some("Test passkey"),
                )
                .await,
            Err(Error::RegistrationFailed)
        ));
        let passkey = service
            .finish_registration(
                &registration_token,
                binding,
                &registration_response,
                Some("Test passkey"),
            )
            .await
            .unwrap();

        let stored = stored_passkeys.passkeys.lock().unwrap()[0].clone();
        assert!(decode_passkey(&stored).is_ok());
        let mut foreign = stored.clone();
        foreign.credential_id = vec![0; 16];
        let mut future_format = stored.clone();
        future_format.credential_format = SERIALIZATION_FORMAT + 1;
        let mut oversized = stored.clone();
        oversized.credential = vec![b' '; MAX_STATE_BYTES + 1];
        let mut garbled = stored;
        garbled.credential = b"{not json".to_vec();
        for record in [foreign, future_format, oversized, garbled] {
            assert!(matches!(decode_passkey(&record), Err(Error::InvalidState)));
        }

        assert!(matches!(
            service
                .finish_registration(
                    &registration_token,
                    binding,
                    &registration_response,
                    Some("Test passkey"),
                )
                .await,
            Err(Error::RegistrationFailed)
        ));

        let authentication = service
            .start_authentication(user_id, binding)
            .await
            .unwrap();
        let authentication_token = authentication.ceremony_token.expose_secret().to_owned();
        let authentication_response = authenticator
            .do_authentication(origin.clone(), authentication.options)
            .unwrap();
        let authenticated = service
            .finish_authentication(&authentication_token, binding, &authentication_response)
            .await
            .unwrap();
        assert_eq!(authenticated.user_id(), user_id);
        assert_eq!(authenticated.passkey_id(), passkey.id);
        assert!(matches!(
            service
                .finish_authentication(&authentication_token, binding, &authentication_response,)
                .await,
            Err(Error::AuthenticationFailed)
        ));
        assert!(matches!(
            service.revoke_passkey(user_id, passkey.id).await,
            Err(Error::LastPasskey)
        ));

        let mut second_authenticator = SoftPasskey::new(true);
        let second_registration = service
            .start_registration(user_id, "alice@example.com", "Alice", binding)
            .await
            .unwrap();
        let second_response = second_authenticator
            .do_registration(origin.clone(), second_registration.options)
            .unwrap();
        let second_passkey = service
            .finish_registration(
                second_registration.ceremony_token.expose_secret(),
                binding,
                &second_response,
                Some("Migration passkey"),
            )
            .await
            .unwrap();
        assert_eq!(service.list_passkeys(user_id).await.unwrap().len(), 2);
        assert!(service.revoke_passkey(user_id, passkey.id).await.unwrap());
        assert!(matches!(
            service.revoke_passkey(user_id, second_passkey.id).await,
            Err(Error::LastPasskey)
        ));
        assert!(service
            .revoke_passkey_after_recovery(user_id, second_passkey.id)
            .await
            .unwrap());
        assert!(matches!(
            service.start_authentication(user_id, binding).await,
            Err(Error::AuthenticationFailed)
        ));

        let strict_service = PasskeyService::new(
            PasskeyConfig::new("example.com", "Example", origin.clone())
                .algorithm_policy(AlgorithmPolicy::Allowed(vec![COSEAlgorithm::EDDSA])),
            MemoryCeremonyStore::default(),
            TestPasskeyStore::default(),
        )
        .unwrap();
        let mut es256_authenticator = SoftPasskey::new(true);
        let strict_start = strict_service
            .start_registration(user_id, "alice@example.com", "Alice", binding)
            .await
            .unwrap();
        let strict_response = es256_authenticator
            .do_registration(origin, strict_start.options)
            .unwrap();
        assert!(matches!(
            strict_service
                .finish_registration(
                    strict_start.ceremony_token.expose_secret(),
                    binding,
                    &strict_response,
                    None,
                )
                .await,
            Err(Error::RegistrationFailed)
        ));
        assert!(strict_service
            .list_passkeys(user_id)
            .await
            .unwrap()
            .is_empty());
    }

    // [spec:trapezia:req:passkey.ceremony.config/test]
    // [spec:trapezia:req:passkey.ceremony.registration/test]
    #[tokio::test]
    async fn server_rejects_an_unconfigured_origin_with_a_valid_rp_id() {
        let configured_origin = Url::parse("https://login.example.com").unwrap();
        let unconfigured_origin = Url::parse("https://evil.example.com").unwrap();
        let service = PasskeyService::new(
            PasskeyConfig::new("example.com", "Example", configured_origin),
            MemoryCeremonyStore::default(),
            TestPasskeyStore::default(),
        )
        .unwrap();
        let user_id = UserId::new(uuid::Uuid::new_v4());
        let binding = CeremonyBinding::new(b"authenticated-session-binding").unwrap();
        let registration = service
            .start_registration(user_id, "alice@example.com", "Alice", binding)
            .await
            .unwrap();
        let token = registration.ceremony_token.expose_secret().to_owned();
        let mut authenticator = SoftPasskey::new(true);
        let response = authenticator
            .do_registration(unconfigured_origin, registration.options)
            .unwrap();

        assert!(matches!(
            service
                .finish_registration(&token, binding, &response, None)
                .await,
            Err(Error::RegistrationFailed)
        ));
    }
}
