use std::marker::PhantomData;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use pgorm::{Connection, DatabasePool, Row};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};

use super::SessionId;
use crate::postgres::{chrono_to_jiff, jiff_to_chrono, quote_identifier, TimestampConversionError};

const MAX_DATA_BYTES: usize = 16 * 1024;

// [spec:trapezia:def:session.postgres]
#[derive(Clone)]
pub struct Session<D: Clone> {
    pub id: SessionId,
    pub data: D,
    pub expires_at: DateTime<Utc>,
}

// [spec:trapezia:req:session.postgres.digest-storage]
impl<D: Clone> std::fmt::Debug for Session<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &"[REDACTED]")
            .field("data", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Sessions in PostgreSQL, keyed by a digest of the session id so that the table holds nothing a
/// client could present.
// [spec:trapezia:def:session.postgres]
pub struct Backend<D> {
    pool: DatabasePool,
    table: String,
    _data: PhantomData<fn() -> D>,
}

impl<D> Clone for Backend<D> {
    fn clone(&self) -> Self {
        Self {
            pool: self.pool.clone(),
            table: self.table.clone(),
            _data: PhantomData,
        }
    }
}

impl<D> Backend<D> {
    // [spec:trapezia:def:session.postgres]
    pub fn new(pool: DatabasePool, table_name: &str) -> Self {
        Self {
            pool,
            table: quote_identifier(table_name),
            _data: PhantomData,
        }
    }
}

// [spec:trapezia:def:session.postgres]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("pgorm error")]
    Pgorm(#[from] pgorm::Error),

    #[error("session data could not be encoded or decoded as JSON")]
    Json(#[from] serde_json::Error),

    #[error("Session not found")]
    NotFound,

    #[error("session expiry must be in the future")]
    InvalidExpiry,

    #[error("session data exceeds 16 KiB of JSON")]
    DataTooLarge,
}

impl From<pgorm::PostgresError> for Error {
    fn from(error: pgorm::PostgresError) -> Self {
        Self::Pgorm(error.into())
    }
}

impl From<TimestampConversionError> for Error {
    fn from(error: TimestampConversionError) -> Self {
        Self::Pgorm(error.into_pgorm())
    }
}

// [spec:trapezia:req:session.postgres.lifecycle]
fn decode_session<D: Clone + DeserializeOwned>(
    id: SessionId,
    row: &Row,
) -> Result<Session<D>, Error> {
    let data: serde_json::Value = row.try_get(0)?;
    Ok(Session {
        id,
        data: serde_json::from_value(data)?,
        expires_at: jiff_to_chrono(row.try_get::<_, jiff::Timestamp>(1)?)?,
    })
}

#[async_trait]
impl<D> super::SessionBackend for Backend<D>
where
    D: Clone + Serialize + DeserializeOwned + Send + Sync,
{
    type Error = Error;
    type Session = Session<D>;
    type SessionData = D;

    // [spec:trapezia:req:session.postgres.digest-storage]
    // [spec:trapezia:req:session.postgres.lifecycle]
    async fn new_session(
        &self,
        data: Self::SessionData,
        expires_at: DateTime<Utc>,
    ) -> Result<Self::Session, Self::Error> {
        let now = Utc::now();
        if expires_at <= now {
            return Err(Error::InvalidExpiry);
        }
        let json = serde_json::to_value(&data)?;
        if serde_json::to_vec(&json)?.len() > MAX_DATA_BYTES {
            return Err(Error::DataTooLarge);
        }

        let id = SessionId::new();
        let digest = Sha256::digest(id.as_bytes());
        let conn = self.pool.get().await?;
        let sql = format!(
            "INSERT INTO {}(id_digest, data, created_at, expires_at) VALUES ($1, $2, $3, $4)",
            self.table
        );
        conn.execute(
            &sql,
            &[
                &digest.as_slice(),
                &json,
                &chrono_to_jiff(now)?,
                &chrono_to_jiff(expires_at)?,
            ],
        )
        .await?;
        Ok(Session {
            id,
            data,
            expires_at,
        })
    }

    // [spec:trapezia:req:session.postgres.digest-storage]
    // [spec:trapezia:req:session.postgres.lifecycle]
    async fn session(
        &self,
        id: SessionId,
        extend_expiry: Option<DateTime<Utc>>,
    ) -> Result<Self::Session, Self::Error> {
        let now = Utc::now();
        let digest = Sha256::digest(id.as_bytes());
        let conn = self.pool.get().await?;
        let row = match extend_expiry {
            Some(next) if next <= now => {
                let sql = format!("DELETE FROM {} WHERE id_digest = $1", self.table);
                conn.execute(&sql, &[&digest.as_slice()]).await?;
                return Err(Error::NotFound);
            }
            Some(next) => {
                let sql = format!(
                    "UPDATE {} SET expires_at = $2 WHERE id_digest = $1 AND expires_at > $3 RETURNING data, expires_at",
                    self.table
                );
                conn.query_opt(
                    &sql,
                    &[
                        &digest.as_slice(),
                        &chrono_to_jiff(next)?,
                        &chrono_to_jiff(now)?,
                    ],
                )
                .await?
            }
            None => {
                let sql = format!(
                    "SELECT data, expires_at FROM {} WHERE id_digest = $1 AND expires_at > $2",
                    self.table
                );
                conn.query_opt(&sql, &[&digest.as_slice(), &chrono_to_jiff(now)?])
                    .await?
            }
        };
        decode_session(id, &row.ok_or(Error::NotFound)?)
    }

    // [spec:trapezia:req:session.postgres.lifecycle]
    async fn clear_stale_sessions(&self) -> Result<(), Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!("DELETE FROM {} WHERE expires_at <= $1", self.table);
        conn.execute(&sql, &[&chrono_to_jiff(Utc::now())?]).await?;
        Ok(())
    }

    // [spec:trapezia:req:session.postgres.digest-storage]
    // [spec:trapezia:req:session.postgres.lifecycle]
    async fn expire(&self, session: SessionId) -> Result<(), Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!("DELETE FROM {} WHERE id_digest = $1", self.table);
        conn.execute(&sql, &[&Sha256::digest(session.as_bytes()).as_slice()])
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;
    use crate::session::SessionBackend;

    /// A pool that is never connected: every path exercised here returns before acquiring one.
    fn backend() -> Backend<serde_json::Value> {
        let config = "postgresql://nobody@127.0.0.1:1/none"
            .parse::<pgorm::Config>()
            .unwrap();
        Backend::new(pgorm::connect(config), "public.sessions")
    }

    // [spec:trapezia:def:session.postgres/test]
    #[test]
    fn quotes_the_table_name() {
        assert_eq!(backend().table, r#""public"."sessions""#);
        assert_eq!(backend().clone().table, r#""public"."sessions""#);
    }

    // [spec:trapezia:req:session.postgres.digest-storage/test]
    #[test]
    fn debug_output_hides_the_id_and_data() {
        let id = SessionId::new();
        let session = Session {
            id,
            data: "secret-data".to_string(),
            expires_at: Utc::now(),
        };
        let rendered = format!("{session:?}");
        assert!(!rendered.contains(&id.to_string()));
        assert!(!rendered.contains("secret-data"));
        assert!(rendered.contains("expires_at"));
    }

    // [spec:trapezia:req:session.postgres.lifecycle/test]
    #[tokio::test]
    async fn new_session_rejects_past_expiry_before_storing() {
        let backend = backend();
        for expires_at in [Utc::now(), Utc::now() - Duration::hours(1)] {
            assert!(matches!(
                backend.new_session(serde_json::json!({}), expires_at).await,
                Err(Error::InvalidExpiry)
            ));
        }
    }

    // [spec:trapezia:req:session.postgres.lifecycle/test]
    #[tokio::test]
    async fn new_session_rejects_data_over_sixteen_kib() {
        let backend = backend();
        let expires_at = Utc::now() + Duration::hours(1);
        let oversized = serde_json::Value::String("x".repeat(MAX_DATA_BYTES));
        assert!(matches!(
            backend.new_session(oversized, expires_at).await,
            Err(Error::DataTooLarge)
        ));
    }

    #[test]
    fn timestamp_errors_become_pgorm_errors() {
        let error = Error::from(TimestampConversionError);
        assert!(matches!(
            error,
            Error::Pgorm(pgorm::Error::Conversion { .. })
        ));
        assert_eq!(Error::NotFound.to_string(), "Session not found");
    }
}
