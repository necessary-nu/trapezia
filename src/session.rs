use std::{convert::TryFrom, fmt::Display};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

#[cfg(feature = "fdb")]
pub mod fdb;
pub mod memory;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "redis")]
pub mod redis;

#[cfg(feature = "fdb")]
pub type FdbSessions<D> = fdb::Backend<D>;

// [spec:trapezia:def:session.postgres]
#[cfg(feature = "postgres")]
pub type PgSessions<D> = postgres::Backend<D>;

// [spec:trapezia:def:session.backend+1]
#[nova::newtype(serde, copy)]
pub type PasswordResetId = uuid::Uuid;

#[cfg(feature = "postgres")]
crate::postgres::impl_pgorm_uuid_newtype!(PasswordResetId);

// [spec:trapezia:sem:session.backend.identifiers]
impl PasswordResetId {
    pub fn new() -> Self {
        PasswordResetId(uuid::Uuid::new_v4())
    }
}

// [spec:trapezia:sem:session.backend.identifiers]
impl Default for PasswordResetId {
    fn default() -> Self {
        Self::new()
    }
}

// [spec:trapezia:def:session.backend+1]
#[async_trait]
pub trait SessionBackend: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;
    type Session;
    type SessionData;

    async fn new_session(
        &self,
        data: Self::SessionData,
        expires_at: DateTime<Utc>,
    ) -> Result<Self::Session, Self::Error>;
    async fn session(
        &self,
        id: SessionId,
        extend_expiry: Option<DateTime<Utc>>,
    ) -> Result<Self::Session, Self::Error>;
    async fn clear_stale_sessions(&self) -> Result<(), Self::Error>;
    async fn expire(&self, session: SessionId) -> Result<(), Self::Error>;
}

// [spec:trapezia:def:session.backend+1]
#[nova::newtype(serde, copy)]
pub type SessionId = uuid::Uuid;

#[cfg(feature = "postgres")]
crate::postgres::impl_pgorm_uuid_newtype!(SessionId);

// [spec:trapezia:sem:session.backend.identifiers]
impl SessionId {
    pub fn new() -> Self {
        SessionId(uuid::Uuid::new_v4())
    }
}

// [spec:trapezia:sem:session.backend.identifiers]
impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

// [spec:trapezia:sem:session.backend.identifiers]
impl Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&**self, f)
    }
}

// [spec:trapezia:sem:session.backend.identifiers]
impl TryFrom<&str> for SessionId {
    type Error = uuid::Error;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let uuid = uuid::Uuid::parse_str(value)?;
        Ok(Self(uuid))
    }
}

// [spec:trapezia:sem:session.backend.identifiers]
impl From<Uuid> for SessionId {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}

// [spec:trapezia:sem:session.backend.identifiers]
impl TryFrom<String> for SessionId {
    type Error = uuid::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        <SessionId as TryFrom<&str>>::try_from(&value)
    }
}
