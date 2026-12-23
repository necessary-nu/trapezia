#[cfg(feature = "postgres")]
pub mod postgres;

use std::collections::BTreeSet;

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use rand::{
    rngs::{SysError, SysRng},
    TryRng,
};
use secrecy::{ExposeSecret, SecretBox, SecretSlice, SecretString};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

// [spec:trapezia:def:appauth.postgres+1]
#[cfg(feature = "postgres")]
pub use postgres::{Manager as PgManager, Verifier as PgVerifier};

// [spec:trapezia:req:pqc.hash-agility]
const TOKEN_PREFIX: &str = "trapezia_app";
// [spec:trapezia:req:pqc.hash-agility]
const TOKEN_VERSION: &str = "v1";
// [spec:trapezia:req:pqc.hash-agility]
#[cfg(feature = "postgres")]
pub(crate) const DIGEST_ALGORITHM_SHA256_V1: &str = "sha256-v1";
// [spec:trapezia:req:pqc.hash-agility]
const TOKEN_SECRET_BYTES: usize = 32;
const TOKEN_SECRET_ENCODED_BYTES: usize = 43;
const UUID_HYPHENATED_BYTES: usize = 36;
// [spec:trapezia:syn:appauth.token.wire-format+1]
const TOKEN_BYTES: usize = TOKEN_PREFIX.len()
    + 1
    + TOKEN_VERSION.len()
    + 1
    + UUID_HYPHENATED_BYTES
    + 1
    + TOKEN_SECRET_ENCODED_BYTES;
const MAX_NAME_BYTES: usize = 128;
const MAX_DESCRIPTION_BYTES: usize = 1_024;
const MAX_METADATA_BYTES: usize = 16 * 1_024;
const MAX_AUTHORIZATION_COMPONENT_BYTES: usize = 256;
const MAX_SCOPES: usize = 64;

// [spec:trapezia:def:appauth.token+1]
#[nova::newtype(serde, copy, new)]
pub type AppAuthId = uuid::Uuid;

#[cfg(feature = "postgres")]
crate::postgres::impl_pgorm_uuid_newtype!(AppAuthId);

// [spec:trapezia:def:appauth.token+1]
#[nova::newtype(serde, copy, new)]
pub type CredentialId = uuid::Uuid;

#[cfg(feature = "postgres")]
crate::postgres::impl_pgorm_uuid_newtype!(CredentialId);

// [spec:trapezia:def:appauth.token+1]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    Never,
    At(DateTime<Utc>),
}

impl Expiry {
    pub fn from_optional_date_time(expires_at: Option<DateTime<Utc>>) -> Self {
        match expires_at {
            Some(expires_at) => Self::At(expires_at),
            None => Self::Never,
        }
    }

    pub fn as_optional_date_time(self) -> Option<DateTime<Utc>> {
        match self {
            Self::Never => None,
            Self::At(expires_at) => Some(expires_at),
        }
    }

    // [spec:trapezia:req:appauth.token.active-state]
    pub fn is_expired_at(self, now: DateTime<Utc>) -> bool {
        matches!(self, Self::At(expires_at) if expires_at <= now)
    }
}

// [spec:trapezia:def:appauth.policy]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Scope(String);

impl Scope {
    // [spec:trapezia:req:appauth.policy.input-bounds]
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let value = value.into();
        validate_authorization_component("scope", &value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// [spec:trapezia:def:appauth.policy]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audience(String);

impl Audience {
    // [spec:trapezia:req:appauth.policy.input-bounds]
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let value = value.into();
        validate_authorization_component("audience", &value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// [spec:trapezia:def:appauth.policy]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantId(String);

impl TenantId {
    // [spec:trapezia:req:appauth.policy.input-bounds]
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let value = value.into();
        validate_authorization_component("tenant", &value)?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// [spec:trapezia:def:appauth.policy]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    audience: Audience,
    tenant: Option<TenantId>,
    scopes: BTreeSet<Scope>,
}

impl Authorization {
    pub fn new(audience: Audience) -> Self {
        Self {
            audience,
            tenant: None,
            scopes: BTreeSet::new(),
        }
    }

    pub fn with_tenant(mut self, tenant: TenantId) -> Self {
        self.tenant = Some(tenant);
        self
    }

    // [spec:trapezia:req:appauth.policy.input-bounds]
    pub fn add_scope(mut self, scope: Scope) -> Result<Self, ValidationError> {
        self.scopes.insert(scope);
        if self.scopes.len() > MAX_SCOPES {
            return Err(ValidationError::TooManyScopes);
        }
        Ok(self)
    }

    pub fn audience(&self) -> &Audience {
        &self.audience
    }

    pub fn tenant(&self) -> Option<&TenantId> {
        self.tenant.as_ref()
    }

    pub fn scopes(&self) -> impl ExactSizeIterator<Item = &Scope> {
        self.scopes.iter()
    }

    // [spec:trapezia:req:appauth.policy.evaluation]
    fn permits(&self, policy: &AccessPolicy) -> bool {
        self.audience == policy.audience
            && self.tenant == policy.tenant
            && policy
                .required_scopes
                .iter()
                .all(|scope| self.scopes.contains(scope))
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn from_stored(
        audience: String,
        tenant: Option<String>,
        scopes: Vec<String>,
    ) -> Result<Self, ValidationError> {
        let mut authorization = Self::new(Audience::new(audience)?);
        if let Some(tenant) = tenant {
            authorization = authorization.with_tenant(TenantId::new(tenant)?);
        }
        for scope in scopes {
            authorization = authorization.add_scope(Scope::new(scope)?)?;
        }
        Ok(authorization)
    }
}

// [spec:trapezia:def:appauth.policy]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessPolicy {
    audience: Audience,
    tenant: Option<TenantId>,
    required_scopes: BTreeSet<Scope>,
}

impl AccessPolicy {
    pub fn new(audience: Audience) -> Self {
        Self {
            audience,
            tenant: None,
            required_scopes: BTreeSet::new(),
        }
    }

    pub fn with_tenant(mut self, tenant: TenantId) -> Self {
        self.tenant = Some(tenant);
        self
    }

    // [spec:trapezia:req:appauth.policy.input-bounds]
    pub fn require_scope(mut self, scope: Scope) -> Result<Self, ValidationError> {
        self.required_scopes.insert(scope);
        if self.required_scopes.len() > MAX_SCOPES {
            return Err(ValidationError::TooManyScopes);
        }
        Ok(self)
    }
}

// [spec:trapezia:def:appauth.policy]
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("application name must contain between 1 and {MAX_NAME_BYTES} bytes")]
    InvalidName,

    #[error("application description must contain at most {MAX_DESCRIPTION_BYTES} bytes")]
    DescriptionTooLong,

    #[error("application metadata must contain at most {MAX_METADATA_BYTES} encoded bytes")]
    MetadataTooLarge,

    #[error("{field} must contain printable text between 1 and {MAX_AUTHORIZATION_COMPONENT_BYTES} bytes")]
    InvalidAuthorizationComponent { field: &'static str },

    #[error("an application may have at most {MAX_SCOPES} scopes")]
    TooManyScopes,
}

// [spec:trapezia:req:appauth.policy.input-bounds]
fn validate_authorization_component(
    field: &'static str,
    value: &str,
) -> Result<(), ValidationError> {
    if value.is_empty()
        || value.len() > MAX_AUTHORIZATION_COMPONENT_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(ValidationError::InvalidAuthorizationComponent { field });
    }
    Ok(())
}

// [spec:trapezia:def:appauth.policy.manager]
#[derive(Clone)]
pub struct NewAppAuth {
    name: String,
    description: Option<String>,
    meta: serde_json::Value,
    authorization: Authorization,
    credential_expiry: Expiry,
}

// [spec:trapezia:req:appauth.token.secret-redaction+1]
impl std::fmt::Debug for NewAppAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAppAuth")
            .field("name", &self.name)
            .field(
                "description",
                &self.description.as_ref().map(|_| "[REDACTED]"),
            )
            .field("meta", &"[REDACTED]")
            .field("authorization", &self.authorization)
            .field("credential_expiry", &self.credential_expiry)
            .finish()
    }
}

impl NewAppAuth {
    // [spec:trapezia:req:appauth.policy.input-bounds]
    pub fn new(
        name: impl Into<String>,
        authorization: Authorization,
        credential_expiry: Expiry,
    ) -> Result<Self, ValidationError> {
        let name = name.into();
        if name.is_empty() || name.len() > MAX_NAME_BYTES || name.chars().any(char::is_control) {
            return Err(ValidationError::InvalidName);
        }

        Ok(Self {
            name,
            description: None,
            meta: serde_json::json!({}),
            authorization,
            credential_expiry,
        })
    }

    // [spec:trapezia:req:appauth.policy.input-bounds]
    pub fn with_description(
        mut self,
        description: impl Into<String>,
    ) -> Result<Self, ValidationError> {
        let description = description.into();
        if description.len() > MAX_DESCRIPTION_BYTES {
            return Err(ValidationError::DescriptionTooLong);
        }
        self.description = Some(description);
        Ok(self)
    }

    // [spec:trapezia:req:appauth.policy.input-bounds]
    pub fn with_meta(mut self, meta: serde_json::Value) -> Result<Self, ValidationError> {
        if serde_json::to_vec(&meta)
            .map(|encoded| encoded.len() > MAX_METADATA_BYTES)
            .unwrap_or(true)
        {
            return Err(ValidationError::MetadataTooLarge);
        }
        self.meta = meta;
        Ok(self)
    }
}

// [spec:trapezia:def:appauth.token+1]
#[derive(Clone)]
pub struct AppAuth {
    pub id: AppAuthId,
    pub name: String,
    pub description: Option<String>,
    pub meta: serde_json::Value,
    pub authorization: Authorization,
    pub created_at: DateTime<Utc>,
    pub disabled_at: Option<DateTime<Utc>>,
}

// [spec:trapezia:req:appauth.token.secret-redaction+1]
impl std::fmt::Debug for AppAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppAuth")
            .field("id", &self.id)
            .field("name", &self.name)
            .field(
                "description",
                &self.description.as_ref().map(|_| "[REDACTED]"),
            )
            .field("meta", &"[REDACTED]")
            .field("authorization", &self.authorization)
            .field("created_at", &self.created_at)
            .field("disabled_at", &self.disabled_at)
            .finish()
    }
}

// [spec:trapezia:def:appauth.token+1]
#[derive(Debug, Clone)]
pub struct AppCredential {
    pub id: CredentialId,
    pub app_id: AppAuthId,
    pub created_at: DateTime<Utc>,
    pub expiry: Expiry,
    pub revoked_at: Option<DateTime<Utc>>,
}

// [spec:trapezia:def:appauth.token+1]
// [spec:trapezia:req:appauth.token.secret-redaction+1]
pub struct AppAuthToken(SecretString);

impl AppAuthToken {
    // [spec:trapezia:req:appauth.token.secret-redaction+1]
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }

    // [spec:trapezia:syn:appauth.token.wire-format+1]
    fn generate(id: CredentialId) -> Result<(Self, SecretBox<[u8; TOKEN_SECRET_BYTES]>), SysError> {
        let mut secret = [0_u8; TOKEN_SECRET_BYTES];
        SysRng.try_fill_bytes(&mut secret)?;
        let secret = SecretBox::new(Box::new(secret));
        let encoded_secret = SecretString::from(URL_SAFE_NO_PAD.encode(secret.expose_secret()));
        let token = format!(
            "{TOKEN_PREFIX}.{TOKEN_VERSION}.{}.{encoded_secret}",
            *id,
            encoded_secret = encoded_secret.expose_secret()
        );
        debug_assert_eq!(token.len(), TOKEN_BYTES);
        Ok((Self(SecretString::from(token)), secret))
    }

    // [spec:trapezia:req:appauth.token.bounded-parse]
    fn parse(value: &str) -> Option<(CredentialId, SecretBox<[u8; TOKEN_SECRET_BYTES]>)> {
        if value.len() != TOKEN_BYTES || !value.is_ascii() {
            return None;
        }

        let mut parts = value.split('.');
        if parts.next()? != TOKEN_PREFIX || parts.next()? != TOKEN_VERSION {
            return None;
        }

        let encoded_id = parts.next()?;
        if encoded_id.len() != UUID_HYPHENATED_BYTES {
            return None;
        }
        let id = uuid::Uuid::parse_str(encoded_id).ok()?;

        let encoded_secret = parts.next()?;
        if encoded_secret.len() != TOKEN_SECRET_ENCODED_BYTES || parts.next().is_some() {
            return None;
        }

        let decoded_secret = SecretSlice::from(URL_SAFE_NO_PAD.decode(encoded_secret).ok()?);
        if URL_SAFE_NO_PAD.encode(decoded_secret.expose_secret()) != encoded_secret {
            return None;
        }
        let secret: [u8; TOKEN_SECRET_BYTES] = decoded_secret.expose_secret().try_into().ok()?;
        Some((CredentialId::new(id), SecretBox::new(Box::new(secret))))
    }
}

// [spec:trapezia:req:appauth.token.secret-redaction+1]
impl std::fmt::Debug for AppAuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppAuthToken([REDACTED])")
    }
}

// [spec:trapezia:def:appauth.policy.manager]
#[derive(Debug)]
pub struct CreatedAppAuth {
    pub app_auth: AppAuth,
    pub credential: AppCredential,
    pub token: AppAuthToken,
}

// [spec:trapezia:def:appauth.policy.manager]
#[derive(Debug)]
pub struct CreatedCredential {
    pub credential: AppCredential,
    pub token: AppAuthToken,
}

// [spec:trapezia:def:appauth.token+1]
#[doc(hidden)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TokenDigest([u8; 32]);

impl TokenDigest {
    #[cfg(feature = "postgres")]
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    // [spec:trapezia:req:appauth.token.digest-verify]
    fn from_secret(secret: &[u8]) -> Self {
        let hash = Sha256::digest(secret);
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&hash);
        Self(digest)
    }

    // [spec:trapezia:req:appauth.token.digest-verify]
    fn matches_secret(&self, secret: &[u8]) -> bool {
        let supplied = Self::from_secret(secret);
        bool::from(self.0.ct_eq(&supplied.0))
    }
}

// [spec:trapezia:req:appauth.token.secret-redaction+1]
impl std::fmt::Debug for TokenDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenDigest([REDACTED])")
    }
}

#[doc(hidden)]
#[derive(Clone)]
pub struct StoredApplication {
    pub app_auth: AppAuth,
}

#[doc(hidden)]
#[derive(Clone)]
pub struct StoredCredentialInput {
    pub credential: AppCredential,
    pub token_digest: TokenDigest,
}

#[doc(hidden)]
#[derive(Clone)]
pub struct StoredCredential {
    pub(crate) app_auth: AppAuth,
    pub(crate) credential: AppCredential,
    pub(crate) token_digest: TokenDigest,
}

impl StoredCredential {
    // [spec:trapezia:req:appauth.token.active-state]
    // [spec:trapezia:req:appauth.token.digest-verify]
    fn authenticate(&self, now: DateTime<Utc>, secret: &[u8]) -> Result<(), InvalidCredential> {
        let token_matches = self.token_digest.matches_secret(secret);
        let is_active = self.app_auth.disabled_at.is_none()
            && self.credential.revoked_at.is_none()
            && !self.credential.expiry.is_expired_at(now);

        if token_matches && is_active {
            Ok(())
        } else {
            Err(InvalidCredential)
        }
    }
}

// [spec:trapezia:req:appauth.token.secret-redaction+1]
impl std::fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCredential")
            .field("app_auth", &self.app_auth)
            .field("credential", &self.credential)
            .field("token_digest", &"[REDACTED]")
            .finish()
    }
}

// [spec:trapezia:def:appauth.policy.manager]
mod sealed {
    pub trait Verifier {}
    pub trait Manager {}
}

// [spec:trapezia:def:appauth.token+1]
// [spec:trapezia:def:appauth.policy.manager]
#[doc(hidden)]
#[async_trait]
pub trait CredentialVerifier: sealed::Verifier + Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn find(&self, id: CredentialId) -> Result<Option<StoredCredential>, Self::Error>;
}

// [spec:trapezia:def:appauth.policy.manager]
#[doc(hidden)]
#[async_trait]
pub trait CredentialManagerAuthority: sealed::Manager + Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn insert_application(
        &self,
        application: StoredApplication,
        credential: StoredCredentialInput,
    ) -> Result<(), Self::Error>;
    async fn insert_credential(
        &self,
        credential: StoredCredentialInput,
    ) -> Result<bool, Self::Error>;
    async fn revoke_credential(
        &self,
        id: CredentialId,
        revoked_at: DateTime<Utc>,
    ) -> Result<bool, Self::Error>;
    async fn disable_application(
        &self,
        id: AppAuthId,
        disabled_at: DateTime<Utc>,
    ) -> Result<bool, Self::Error>;
}

// [spec:trapezia:def:appauth.token+1]
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

// [spec:trapezia:def:appauth.token+1]
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

// [spec:trapezia:def:appauth.token+1]
pub struct Authenticator<V, C = SystemClock> {
    verifier: V,
    clock: C,
}

impl<V> Authenticator<V, SystemClock> {
    pub fn new(verifier: V) -> Self {
        Self {
            verifier,
            clock: SystemClock,
        }
    }
}

impl<V, C> Authenticator<V, C> {
    pub fn with_clock(verifier: V, clock: C) -> Self {
        Self { verifier, clock }
    }
}

// [spec:trapezia:def:appauth.policy.manager]
pub struct CredentialManager<M, C = SystemClock> {
    manager: M,
    clock: C,
}

impl<M> CredentialManager<M, SystemClock> {
    pub fn new(manager: M) -> Self {
        Self {
            manager,
            clock: SystemClock,
        }
    }
}

impl<M, C> CredentialManager<M, C> {
    pub fn with_clock(manager: M, clock: C) -> Self {
        Self { manager, clock }
    }
}

// [spec:trapezia:def:appauth.token+1]
#[derive(Debug, thiserror::Error)]
pub enum AuthenticationError<E: std::error::Error + 'static> {
    #[error("credential verifier failed")]
    Authority(#[source] E),

    #[error("invalid credential")]
    InvalidCredential,

    #[error("credential is not authorized for this resource")]
    AccessDenied,
}

// [spec:trapezia:def:appauth.policy.manager]
#[derive(Debug, thiserror::Error)]
pub enum ManagementError<E: std::error::Error + 'static> {
    #[error("credential manager failed")]
    Authority(#[source] E),

    #[error("credential expiry must be in the future")]
    InvalidExpiry,

    #[error("application is missing or disabled")]
    ApplicationUnavailable,

    #[error("secure token generation failed")]
    Entropy(#[source] SysError),
}

#[derive(Debug)]
struct InvalidCredential;

/// A request-scoped proof produced by [`Authenticator`].
///
/// Do not cache this value or use it to authorize a long-lived connection. Reauthenticate when a
/// new request begins and before `valid_until` for any connection that remains open.
// [spec:trapezia:def:appauth.token+1]
#[derive(Debug)]
#[must_use = "authenticated identities are request-scoped and should be consumed immediately"]
pub struct AuthenticatedApp {
    id: AppAuthId,
    credential_id: CredentialId,
    authenticated_at: DateTime<Utc>,
    valid_until: Option<DateTime<Utc>>,
    authorization: Authorization,
}

impl AuthenticatedApp {
    pub fn id(&self) -> AppAuthId {
        self.id
    }

    pub fn credential_id(&self) -> CredentialId {
        self.credential_id
    }

    pub fn authenticated_at(&self) -> DateTime<Utc> {
        self.authenticated_at
    }

    pub fn valid_until(&self) -> Option<DateTime<Utc>> {
        self.valid_until
    }

    pub fn authorization(&self) -> &Authorization {
        &self.authorization
    }
}

impl<V, C> Authenticator<V, C>
where
    V: CredentialVerifier,
    C: Clock,
{
    // [spec:trapezia:req:appauth.token.digest-verify]
    // [spec:trapezia:req:appauth.token.active-state]
    // [spec:trapezia:req:appauth.policy.evaluation]
    pub async fn authenticate(
        &self,
        token: &str,
        policy: &AccessPolicy,
    ) -> Result<AuthenticatedApp, AuthenticationError<V::Error>> {
        let Some((id, secret)) = AppAuthToken::parse(token) else {
            tracing::debug!(target: "trapezia::audit", event = "app_auth_failed", reason = "malformed");
            return Err(AuthenticationError::InvalidCredential);
        };
        let Some(stored) = self
            .verifier
            .find(id)
            .await
            .map_err(AuthenticationError::Authority)?
        else {
            tracing::debug!(target: "trapezia::audit", event = "app_auth_failed", reason = "missing", credential_id = %*id);
            return Err(AuthenticationError::InvalidCredential);
        };

        let now = self.clock.now();
        if stored.authenticate(now, secret.expose_secret()).is_err() {
            tracing::debug!(target: "trapezia::audit", event = "app_auth_failed", reason = "invalid", credential_id = %*id);
            return Err(AuthenticationError::InvalidCredential);
        }
        if !stored.app_auth.authorization.permits(policy) {
            tracing::debug!(target: "trapezia::audit", event = "app_auth_denied", credential_id = %*id, app_id = %*stored.app_auth.id);
            return Err(AuthenticationError::AccessDenied);
        }

        tracing::trace!(target: "trapezia::audit", event = "app_auth_succeeded", credential_id = %*id, app_id = %*stored.app_auth.id);
        Ok(AuthenticatedApp {
            id: stored.app_auth.id,
            credential_id: stored.credential.id,
            authenticated_at: now,
            valid_until: stored.credential.expiry.as_optional_date_time(),
            authorization: stored.app_auth.authorization,
        })
    }
}

impl<M, C> CredentialManager<M, C>
where
    M: CredentialManagerAuthority,
    C: Clock,
{
    // [spec:trapezia:req:appauth.policy.future-expiry]
    // [spec:trapezia:sem:appauth.policy.lifecycle]
    pub async fn create(
        &self,
        new_app_auth: NewAppAuth,
    ) -> Result<CreatedAppAuth, ManagementError<M::Error>> {
        let now = self.clock.now();
        validate_expiry(new_app_auth.credential_expiry, now)?;

        let app_id = AppAuthId::new(uuid::Uuid::new_v4());
        let credential_id = CredentialId::new(uuid::Uuid::new_v4());
        let (token, secret) =
            AppAuthToken::generate(credential_id).map_err(ManagementError::Entropy)?;
        let app_auth = AppAuth {
            id: app_id,
            name: new_app_auth.name,
            description: new_app_auth.description,
            meta: new_app_auth.meta,
            authorization: new_app_auth.authorization,
            created_at: now,
            disabled_at: None,
        };
        let credential = AppCredential {
            id: credential_id,
            app_id,
            created_at: now,
            expiry: new_app_auth.credential_expiry,
            revoked_at: None,
        };

        self.manager
            .insert_application(
                StoredApplication {
                    app_auth: app_auth.clone(),
                },
                StoredCredentialInput {
                    credential: credential.clone(),
                    token_digest: TokenDigest::from_secret(secret.expose_secret()),
                },
            )
            .await
            .map_err(ManagementError::Authority)?;

        tracing::info!(target: "trapezia::audit", event = "app_created", app_id = %*app_id, credential_id = %*credential_id);
        Ok(CreatedAppAuth {
            app_auth,
            credential,
            token,
        })
    }

    // [spec:trapezia:req:appauth.policy.future-expiry]
    // [spec:trapezia:sem:appauth.policy.lifecycle]
    pub async fn rotate(
        &self,
        app_id: AppAuthId,
        expiry: Expiry,
    ) -> Result<CreatedCredential, ManagementError<M::Error>> {
        let now = self.clock.now();
        validate_expiry(expiry, now)?;

        let credential_id = CredentialId::new(uuid::Uuid::new_v4());
        let (token, secret) =
            AppAuthToken::generate(credential_id).map_err(ManagementError::Entropy)?;
        let credential = AppCredential {
            id: credential_id,
            app_id,
            created_at: now,
            expiry,
            revoked_at: None,
        };
        let inserted = self
            .manager
            .insert_credential(StoredCredentialInput {
                credential: credential.clone(),
                token_digest: TokenDigest::from_secret(secret.expose_secret()),
            })
            .await
            .map_err(ManagementError::Authority)?;
        if !inserted {
            return Err(ManagementError::ApplicationUnavailable);
        }

        tracing::info!(target: "trapezia::audit", event = "app_credential_rotated", app_id = %*app_id, credential_id = %*credential_id);
        Ok(CreatedCredential { credential, token })
    }

    // [spec:trapezia:sem:appauth.policy.lifecycle]
    pub async fn revoke(&self, id: CredentialId) -> Result<bool, ManagementError<M::Error>> {
        let revoked = self
            .manager
            .revoke_credential(id, self.clock.now())
            .await
            .map_err(ManagementError::Authority)?;
        if revoked {
            tracing::info!(target: "trapezia::audit", event = "app_credential_revoked", credential_id = %*id);
        }
        Ok(revoked)
    }

    // [spec:trapezia:sem:appauth.policy.lifecycle]
    pub async fn disable_application(
        &self,
        id: AppAuthId,
    ) -> Result<bool, ManagementError<M::Error>> {
        let disabled = self
            .manager
            .disable_application(id, self.clock.now())
            .await
            .map_err(ManagementError::Authority)?;
        if disabled {
            tracing::info!(target: "trapezia::audit", event = "app_disabled", app_id = %*id);
        }
        Ok(disabled)
    }
}

// [spec:trapezia:req:appauth.policy.future-expiry]
fn validate_expiry<E: std::error::Error + 'static>(
    expiry: Expiry,
    now: DateTime<Utc>,
) -> Result<(), ManagementError<E>> {
    if expiry.is_expired_at(now) {
        Err(ManagementError::InvalidExpiry)
    } else {
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::{
        collections::HashMap,
        convert::Infallible,
        sync::{Arc, RwLock},
    };

    use super::*;

    #[derive(Clone, Default)]
    pub(crate) struct MemoryAuthority {
        pub(crate) applications: Arc<RwLock<HashMap<AppAuthId, AppAuth>>>,
        pub(crate) credentials: Arc<RwLock<HashMap<CredentialId, StoredCredentialInput>>>,
        /// Makes every lookup fail, as an unreachable store would.
        pub(crate) unreachable: bool,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("credential store is unreachable")]
    pub(crate) struct Unreachable;

    impl sealed::Verifier for MemoryAuthority {}
    impl sealed::Manager for MemoryAuthority {}

    #[async_trait]
    impl CredentialVerifier for MemoryAuthority {
        type Error = Unreachable;

        async fn find(&self, id: CredentialId) -> Result<Option<StoredCredential>, Self::Error> {
            if self.unreachable {
                return Err(Unreachable);
            }
            let credentials = self.credentials.read().expect("test lock poisoned");
            let Some(stored) = credentials.get(&id) else {
                return Ok(None);
            };
            let applications = self.applications.read().expect("test lock poisoned");
            Ok(applications
                .get(&stored.credential.app_id)
                .map(|app_auth| StoredCredential {
                    app_auth: app_auth.clone(),
                    credential: stored.credential.clone(),
                    token_digest: stored.token_digest,
                }))
        }
    }

    #[async_trait]
    impl CredentialManagerAuthority for MemoryAuthority {
        type Error = Infallible;

        async fn insert_application(
            &self,
            application: StoredApplication,
            credential: StoredCredentialInput,
        ) -> Result<(), Self::Error> {
            self.applications
                .write()
                .expect("test lock poisoned")
                .insert(application.app_auth.id, application.app_auth);
            self.credentials
                .write()
                .expect("test lock poisoned")
                .insert(credential.credential.id, credential);
            Ok(())
        }

        async fn insert_credential(
            &self,
            credential: StoredCredentialInput,
        ) -> Result<bool, Self::Error> {
            let applications = self.applications.read().expect("test lock poisoned");
            let available = applications
                .get(&credential.credential.app_id)
                .is_some_and(|app| app.disabled_at.is_none());
            drop(applications);
            if available {
                self.credentials
                    .write()
                    .expect("test lock poisoned")
                    .insert(credential.credential.id, credential);
            }
            Ok(available)
        }

        async fn revoke_credential(
            &self,
            id: CredentialId,
            revoked_at: DateTime<Utc>,
        ) -> Result<bool, Self::Error> {
            let mut credentials = self.credentials.write().expect("test lock poisoned");
            let Some(credential) = credentials.get_mut(&id) else {
                return Ok(false);
            };
            credential.credential.revoked_at.get_or_insert(revoked_at);
            Ok(true)
        }

        async fn disable_application(
            &self,
            id: AppAuthId,
            disabled_at: DateTime<Utc>,
        ) -> Result<bool, Self::Error> {
            let mut applications = self.applications.write().expect("test lock poisoned");
            let Some(application) = applications.get_mut(&id) else {
                return Ok(false);
            };
            application.disabled_at.get_or_insert(disabled_at);
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::{testing::MemoryAuthority, *};

    #[derive(Clone, Copy)]
    struct FixedClock(DateTime<Utc>);

    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }

    fn authorization() -> Authorization {
        Authorization::new(Audience::new("payments-api").unwrap())
            .with_tenant(TenantId::new("tenant-1").unwrap())
            .add_scope(Scope::new("invoices:read").unwrap())
            .unwrap()
    }

    fn policy() -> AccessPolicy {
        AccessPolicy::new(Audience::new("payments-api").unwrap())
            .with_tenant(TenantId::new("tenant-1").unwrap())
            .require_scope(Scope::new("invoices:read").unwrap())
            .unwrap()
    }

    fn new_app_auth(expiry: Expiry) -> NewAppAuth {
        NewAppAuth::new("integration-test", authorization(), expiry).unwrap()
    }

    async fn create(
        authority: &MemoryAuthority,
        now: DateTime<Utc>,
        expiry: Expiry,
    ) -> CreatedAppAuth {
        CredentialManager::with_clock(authority.clone(), FixedClock(now))
            .create(new_app_auth(expiry))
            .await
            .unwrap()
    }

    // [spec:trapezia:def:appauth.token+1/test]
    // [spec:trapezia:syn:appauth.token.wire-format+1/test]
    // [spec:trapezia:req:appauth.token.secret-redaction+1/test]
    // [spec:trapezia:req:pqc.hash-agility/test]
    #[tokio::test]
    async fn generated_token_is_versioned_bounded_and_authenticates() {
        let now = Utc::now();
        let authority = MemoryAuthority::default();
        let created = create(&authority, now, Expiry::At(now + Duration::hours(1))).await;
        let authenticated = Authenticator::with_clock(authority.clone(), FixedClock(now))
            .authenticate(created.token.expose_secret(), &policy())
            .await
            .unwrap();
        let stored = authority
            .find(created.credential.id)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(created.token.expose_secret().len(), TOKEN_BYTES);
        const { assert!(TOKEN_SECRET_BYTES >= 32) };
        assert!(created
            .token
            .expose_secret()
            .starts_with("trapezia_app.v1."));
        let v2_token = created.token.expose_secret().replacen(".v1.", ".v2.", 1);
        assert!(matches!(
            Authenticator::with_clock(authority.clone(), FixedClock(now))
                .authenticate(&v2_token, &policy())
                .await,
            Err(AuthenticationError::InvalidCredential)
        ));
        assert_eq!(authenticated.id(), created.app_auth.id);
        assert_eq!(authenticated.credential_id(), created.credential.id);
        assert!(!format!("{stored:?}").contains(created.token.expose_secret()));
        assert!(!format!("{created:?}").contains(created.token.expose_secret()));
    }

    // [spec:trapezia:req:appauth.token.bounded-parse/test]
    #[tokio::test]
    async fn oversized_tokens_are_rejected_before_decoding() {
        let authority = MemoryAuthority::default();
        let token = format!(
            "trapezia_app.v1.{}.{}",
            uuid::Uuid::new_v4(),
            "A".repeat(100_000)
        );
        assert!(matches!(
            Authenticator::with_clock(authority, FixedClock(Utc::now()))
                .authenticate(&token, &policy())
                .await,
            Err(AuthenticationError::InvalidCredential)
        ));
    }

    // [spec:trapezia:req:appauth.token.digest-verify/test]
    #[tokio::test]
    async fn malformed_missing_and_wrong_tokens_have_one_public_error() {
        let now = Utc::now();
        let authority = MemoryAuthority::default();
        let created = create(&authority, now, Expiry::Never).await;
        let authenticator = Authenticator::with_clock(authority, FixedClock(now));

        let mut wrong_token = created.token.expose_secret().to_owned();
        let last = wrong_token.pop().unwrap();
        wrong_token.push(if last == 'A' { 'B' } else { 'A' });
        let (missing_token, _) =
            AppAuthToken::generate(CredentialId::new(uuid::Uuid::new_v4())).unwrap();

        for token in [
            "malformed",
            wrong_token.as_str(),
            missing_token.expose_secret(),
        ] {
            assert!(matches!(
                authenticator.authenticate(token, &policy()).await,
                Err(AuthenticationError::InvalidCredential)
            ));
        }
    }

    // [spec:trapezia:req:appauth.token.active-state/test]
    // [spec:trapezia:sem:appauth.policy.lifecycle/test]
    #[tokio::test]
    async fn expiry_revocation_and_application_disable_are_all_denied() {
        let now = Utc::now();

        let expired_authority = MemoryAuthority::default();
        let expired_id = CredentialId::new(uuid::Uuid::new_v4());
        let (expired_token, expired_secret) = AppAuthToken::generate(expired_id).unwrap();
        let app_id = AppAuthId::new(uuid::Uuid::new_v4());
        expired_authority
            .insert_application(
                StoredApplication {
                    app_auth: AppAuth {
                        id: app_id,
                        name: "expired".into(),
                        description: None,
                        meta: serde_json::json!({}),
                        authorization: authorization(),
                        created_at: now - Duration::hours(2),
                        disabled_at: None,
                    },
                },
                StoredCredentialInput {
                    credential: AppCredential {
                        id: expired_id,
                        app_id,
                        created_at: now - Duration::hours(2),
                        expiry: Expiry::At(now - Duration::seconds(1)),
                        revoked_at: None,
                    },
                    token_digest: TokenDigest::from_secret(expired_secret.expose_secret()),
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            Authenticator::with_clock(expired_authority, FixedClock(now))
                .authenticate(expired_token.expose_secret(), &policy())
                .await,
            Err(AuthenticationError::InvalidCredential)
        ));

        let authority = MemoryAuthority::default();
        let created = create(&authority, now, Expiry::Never).await;
        let manager = CredentialManager::with_clock(authority.clone(), FixedClock(now));
        manager.revoke(created.credential.id).await.unwrap();
        assert!(matches!(
            Authenticator::with_clock(authority.clone(), FixedClock(now))
                .authenticate(created.token.expose_secret(), &policy())
                .await,
            Err(AuthenticationError::InvalidCredential)
        ));

        let second = manager
            .rotate(created.app_auth.id, Expiry::Never)
            .await
            .unwrap();
        manager
            .disable_application(created.app_auth.id)
            .await
            .unwrap();
        assert!(matches!(
            Authenticator::with_clock(authority, FixedClock(now))
                .authenticate(second.token.expose_secret(), &policy())
                .await,
            Err(AuthenticationError::InvalidCredential)
        ));
    }

    // [spec:trapezia:def:appauth.policy/test]
    // [spec:trapezia:req:appauth.policy.evaluation/test]
    #[tokio::test]
    async fn typed_policy_denies_wrong_audience_tenant_and_scope() {
        let now = Utc::now();
        let authority = MemoryAuthority::default();
        let created = create(&authority, now, Expiry::Never).await;
        let authenticator = Authenticator::with_clock(authority, FixedClock(now));
        let wrong_policies = [
            AccessPolicy::new(Audience::new("admin-api").unwrap()),
            AccessPolicy::new(Audience::new("payments-api").unwrap())
                .with_tenant(TenantId::new("tenant-2").unwrap()),
            AccessPolicy::new(Audience::new("payments-api").unwrap())
                .with_tenant(TenantId::new("tenant-1").unwrap())
                .require_scope(Scope::new("invoices:write").unwrap())
                .unwrap(),
        ];

        for wrong_policy in wrong_policies {
            assert!(matches!(
                authenticator
                    .authenticate(created.token.expose_secret(), &wrong_policy)
                    .await,
                Err(AuthenticationError::AccessDenied)
            ));
        }
    }

    // [spec:trapezia:def:appauth.policy.manager/test]
    // [spec:trapezia:sem:appauth.policy.lifecycle/test]
    #[tokio::test]
    async fn rotation_overlaps_then_old_credential_can_be_revoked() {
        let now = Utc::now();
        let authority = MemoryAuthority::default();
        let first = create(&authority, now, Expiry::Never).await;
        let manager = CredentialManager::with_clock(authority.clone(), FixedClock(now));
        let second = manager
            .rotate(first.app_auth.id, Expiry::Never)
            .await
            .unwrap();
        let authenticator = Authenticator::with_clock(authority, FixedClock(now));

        assert!(authenticator
            .authenticate(first.token.expose_secret(), &policy())
            .await
            .is_ok());
        assert!(authenticator
            .authenticate(second.token.expose_secret(), &policy())
            .await
            .is_ok());

        manager.revoke(first.credential.id).await.unwrap();
        assert!(authenticator
            .authenticate(first.token.expose_secret(), &policy())
            .await
            .is_err());
        assert!(authenticator
            .authenticate(second.token.expose_secret(), &policy())
            .await
            .is_ok());
    }

    // [spec:trapezia:req:appauth.policy.future-expiry/test]
    #[tokio::test]
    async fn already_expired_credentials_cannot_be_created_or_rotated() {
        let now = Utc::now();
        let authority = MemoryAuthority::default();
        let manager = CredentialManager::with_clock(authority.clone(), FixedClock(now));

        assert!(matches!(
            manager.create(new_app_auth(Expiry::At(now))).await,
            Err(ManagementError::InvalidExpiry)
        ));

        let created = create(&authority, now, Expiry::Never).await;
        assert!(matches!(
            manager.rotate(created.app_auth.id, Expiry::At(now)).await,
            Err(ManagementError::InvalidExpiry)
        ));
    }

    // [spec:trapezia:def:appauth.policy/test]
    // [spec:trapezia:req:appauth.policy.input-bounds/test]
    #[test]
    fn management_input_sizes_are_bounded() {
        assert!(matches!(
            NewAppAuth::new("", authorization(), Expiry::Never),
            Err(ValidationError::InvalidName)
        ));
        assert!(matches!(
            NewAppAuth::new("valid", authorization(), Expiry::Never)
                .unwrap()
                .with_description("x".repeat(MAX_DESCRIPTION_BYTES + 1)),
            Err(ValidationError::DescriptionTooLong)
        ));
        assert!(matches!(
            NewAppAuth::new("valid", authorization(), Expiry::Never)
                .unwrap()
                .with_meta(serde_json::json!({"large": "x".repeat(MAX_METADATA_BYTES)})),
            Err(ValidationError::MetadataTooLarge)
        ));
        assert!(matches!(
            Scope::new("bad\nscope"),
            Err(ValidationError::InvalidAuthorizationComponent { field: "scope" })
        ));

        #[cfg(feature = "postgres")]
        {
            let app_id = AppAuthId::new(uuid::Uuid::new_v4());
            let mut buf = pgorm::types::private::BytesMut::new();
            pgorm::types::ToSql::to_sql(&app_id, &pgorm::types::Type::UUID, &mut buf).unwrap();
            assert_eq!(
                <AppAuthId as pgorm::types::FromSql>::from_sql(&pgorm::types::Type::UUID, &buf)
                    .unwrap(),
                app_id
            );
            assert_eq!(
                <AppAuthId as pgorm::pgorm_query::ValueType>::from_value(app_id.into()).unwrap(),
                app_id
            );

            let cred_id = CredentialId::new(uuid::Uuid::new_v4());
            buf.clear();
            pgorm::types::ToSql::to_sql(&cred_id, &pgorm::types::Type::UUID, &mut buf).unwrap();
            assert_eq!(
                <CredentialId as pgorm::types::FromSql>::from_sql(&pgorm::types::Type::UUID, &buf)
                    .unwrap(),
                cred_id
            );
            assert_eq!(
                <CredentialId as pgorm::pgorm_query::ValueType>::from_value(cred_id.into())
                    .unwrap(),
                cred_id
            );
        }
    }
}
