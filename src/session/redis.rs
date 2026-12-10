use std::marker::PhantomData;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use deadpool_redis::{Config, Runtime};
use redis::FromRedisValue;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::SessionId;
use crate::PREFIX;

// [spec:trapezia:def:session.redis]
#[derive(Clone, Serialize, Deserialize)]
pub struct Session<D: Clone> {
    pub id: SessionId,
    pub data: D,
    pub expires_at: DateTime<Utc>,
}

// [spec:trapezia:req:session.redis.persistence]
impl<D: Clone> std::fmt::Debug for Session<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &"[REDACTED]")
            .field("data", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

// [spec:trapezia:def:session.redis]
pub struct Backend<D: Clone> {
    pub(crate) pool: deadpool_redis::Pool,
    _data: PhantomData<D>,
}

// [spec:trapezia:def:session.redis]
impl<U: Clone> Backend<U> {
    pub fn new(url: &str) -> Result<Self, deadpool_redis::CreatePoolError> {
        let config = Config::from_url(url);
        let pool = config.create_pool(Some(Runtime::Tokio1))?;
        Ok(Self {
            pool,
            _data: PhantomData,
        })
    }

    pub fn with_pool(pool: deadpool_redis::Pool) -> Self {
        Self {
            pool,
            _data: PhantomData,
        }
    }
}

// [spec:trapezia:def:session.redis]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Error establishing connection to Redis pool")]
    Pool(#[from] deadpool_redis::PoolError),

    #[error("Redis error")]
    Redis(#[from] redis::RedisError),

    #[error("Json parsing error")]
    Json(#[from] serde_json::Error),

    #[error("Key not found")]
    KeyNotFound,

    #[error("Key has missing TTL")]
    MissingTtl,

    #[error("Key has invalid TTL")]
    InvalidTtl,
}

// [spec:trapezia:def:session.redis]
#[derive(Debug, Clone, Copy)]
pub enum Ttl {
    Seconds(u64),
    NoExpiry,
    NotFound,
    Invalid,
}

// [spec:trapezia:def:session.redis]
impl From<i64> for Ttl {
    fn from(value: i64) -> Self {
        match value {
            -2 => Ttl::NotFound,
            -1 => Ttl::NoExpiry,
            0.. => Ttl::Seconds(value as u64),
            _ => Ttl::Invalid,
        }
    }
}

// [spec:trapezia:def:session.redis]
impl FromRedisValue for Ttl {
    fn from_redis_value(v: redis::Value) -> Result<Self, redis::ParsingError> {
        i64::from_redis_value(v).map(Ttl::from)
    }
}

// [spec:trapezia:req:session.redis.persistence]
#[async_trait]
impl<D> super::SessionBackend for Backend<D>
where
    D: Clone + Serialize + DeserializeOwned + Send + Sync,
{
    type Error = Error;
    type Session = Session<D>;
    type SessionData = D;

    async fn new_session(
        &self,
        data: Self::SessionData,
        expires_at: DateTime<Utc>,
    ) -> Result<Self::Session, Self::Error> {
        let mut conn = self.pool.get().await?;
        let session_id = SessionId::new();
        let session = Session {
            id: session_id,
            data,
            expires_at,
        };
        redis::cmd("SET")
            .arg(format!("{PREFIX}/session/{}", session_id))
            .arg(serde_json::to_string(&session.data)?)
            .arg("EXAT")
            .arg(expires_at.timestamp())
            .query_async::<()>(&mut conn)
            .await?;
        Ok(session)
    }

    async fn session(
        &self,
        id: SessionId,
        extend_expiry: Option<DateTime<Utc>>,
    ) -> Result<Self::Session, Self::Error> {
        let mut conn = self.pool.get().await?;
        let session_key = format!("{PREFIX}/session/{}", id);

        let (session_data, ttl): (Option<String>, Ttl) = match extend_expiry {
            Some(expiry) => {
                redis::pipe()
                    .atomic()
                    .cmd("GETEX")
                    .arg(&session_key)
                    .arg("EXAT")
                    .arg(expiry.timestamp())
                    .cmd("TTL")
                    .arg(&session_key)
                    .query_async(&mut conn)
                    .await?
            }
            None => {
                redis::pipe()
                    .atomic()
                    .cmd("GET")
                    .arg(&session_key)
                    .cmd("TTL")
                    .arg(&session_key)
                    .query_async(&mut conn)
                    .await?
            }
        };

        let ttl = match ttl {
            Ttl::Seconds(ttl) => ttl,
            Ttl::NoExpiry => return Err(Error::MissingTtl),
            Ttl::NotFound => return Err(Error::KeyNotFound),
            Ttl::Invalid => return Err(Error::InvalidTtl),
        };

        let Some(session_data) = session_data else {
            return Err(Error::KeyNotFound);
        };
        let ttl = i64::try_from(ttl).map_err(|_| Error::InvalidTtl)?;

        let data = serde_json::from_str(&session_data)?;

        let expires_at = Utc::now()
            .checked_add_signed(Duration::seconds(ttl))
            .ok_or(Error::InvalidTtl)?;
        let session = Session {
            id,
            data,
            expires_at,
        };

        Ok(session)
    }

    async fn clear_stale_sessions(&self) -> Result<(), Self::Error> {
        // Not really supported by Redis, does it itself.
        Ok(())
    }

    async fn expire(&self, session: SessionId) -> Result<(), Self::Error> {
        let mut conn = self.pool.get().await?;
        redis::cmd("DEL")
            .arg(format!("{PREFIX}/session/{}", session))
            .query_async::<()>(&mut conn)
            .await?;
        Ok(())
    }
}
