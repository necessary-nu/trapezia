use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
#[cfg(feature = "postgres")]
use pgorm::{Connection, DatabasePool};
#[cfg(feature = "postgres")]
use secrecy::ExposeSecret;
use secrecy::SecretString;
use subtle::ConstantTimeEq;

use super::LoginBinding;
#[cfg(feature = "postgres")]
use crate::postgres::{chrono_to_jiff, quote_identifier, TimestampConversionError};

// [spec:trapezia:def:github.login.store]
#[async_trait]
pub trait LoginFlowStore: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn insert_flow(&self, flow: NewLoginFlow) -> Result<(), Self::Error>;

    /// Consumes the flow when its state, binding, and expiry all match.
    async fn take_flow(
        &self,
        state_hash: &[u8; 32],
        binding: &LoginBinding,
        now: DateTime<Utc>,
    ) -> Result<Option<StoredLoginFlow>, Self::Error>;

    async fn clear_expired_flows(&self, now: DateTime<Utc>) -> Result<u64, Self::Error>;
}

// [spec:trapezia:def:github.login.store]
pub struct NewLoginFlow {
    pub state_hash: [u8; 32],
    pub binding_hash: [u8; 32],
    pub pkce_verifier: SecretString,
    pub context: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

// [spec:trapezia:req:github.login.secrets+1]
impl fmt::Debug for NewLoginFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewLoginFlow")
            .field("state_hash", &"[REDACTED]")
            .field("binding_hash", &"[REDACTED]")
            .field("pkce_verifier", &"[REDACTED]")
            .field("context", &self.context)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

// [spec:trapezia:def:github.login.store]
pub struct StoredLoginFlow {
    pub pkce_verifier: SecretString,
    pub context: Option<String>,
}

// [spec:trapezia:req:github.login.secrets+1]
impl fmt::Debug for StoredLoginFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredLoginFlow")
            .field("pkce_verifier", &"[REDACTED]")
            .field("context", &self.context)
            .finish()
    }
}

/// Single-process flow storage for tests and deliberately single-instance deployments.
// [spec:trapezia:def:github.login.store]
#[derive(Clone, Default)]
pub struct MemoryLoginFlowStore {
    flows: Arc<Mutex<HashMap<[u8; 32], NewLoginFlow>>>,
}

#[cfg(test)]
impl MemoryLoginFlowStore {
    pub(crate) fn flows_for_test(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], NewLoginFlow>> {
        self.flows.lock().unwrap()
    }
}

// [spec:trapezia:def:github.login.store]
#[derive(Debug, thiserror::Error)]
pub enum MemoryLoginFlowError {
    #[error("login flow store lock poisoned")]
    Poisoned,
    #[error("duplicate login flow state")]
    Duplicate,
}

// [spec:trapezia:req:github.login.single-use]
#[async_trait]
impl LoginFlowStore for MemoryLoginFlowStore {
    type Error = MemoryLoginFlowError;

    async fn insert_flow(&self, flow: NewLoginFlow) -> Result<(), Self::Error> {
        let mut flows = self
            .flows
            .lock()
            .map_err(|_| MemoryLoginFlowError::Poisoned)?;
        if flows.contains_key(&flow.state_hash) {
            return Err(MemoryLoginFlowError::Duplicate);
        }
        flows.insert(flow.state_hash, flow);
        Ok(())
    }

    async fn take_flow(
        &self,
        state_hash: &[u8; 32],
        binding: &LoginBinding,
        now: DateTime<Utc>,
    ) -> Result<Option<StoredLoginFlow>, Self::Error> {
        let mut flows = self
            .flows
            .lock()
            .map_err(|_| MemoryLoginFlowError::Poisoned)?;
        let matches = flows.get(state_hash).is_some_and(|flow| {
            flow.expires_at > now && bool::from(flow.binding_hash.ct_eq(binding.as_bytes()))
        });
        if !matches {
            return Ok(None);
        }
        Ok(flows.remove(state_hash).map(|flow| StoredLoginFlow {
            pkce_verifier: flow.pkce_verifier,
            context: flow.context,
        }))
    }

    async fn clear_expired_flows(&self, now: DateTime<Utc>) -> Result<u64, Self::Error> {
        let mut flows = self
            .flows
            .lock()
            .map_err(|_| MemoryLoginFlowError::Poisoned)?;
        let before = flows.len();
        flows.retain(|_, flow| flow.expires_at > now);
        Ok((before - flows.len()) as u64)
    }
}

// [spec:trapezia:def:github.login.store]
#[cfg(feature = "postgres")]
#[derive(Clone)]
pub struct PgLoginFlows {
    pool: DatabasePool,
    table: String,
}

#[cfg(feature = "postgres")]
impl PgLoginFlows {
    pub fn new(pool: DatabasePool, table_name: &str) -> Self {
        Self {
            pool,
            table: quote_identifier(table_name),
        }
    }
}

// [spec:trapezia:def:github.login.store]
#[cfg(feature = "postgres")]
#[derive(Debug, thiserror::Error)]
#[error("postgres login flow store error")]
pub struct PgLoginFlowError(#[from] pgorm::Error);

#[cfg(feature = "postgres")]
impl From<pgorm::PostgresError> for PgLoginFlowError {
    fn from(error: pgorm::PostgresError) -> Self {
        Self(error.into())
    }
}

// [spec:trapezia:req:github.login.single-use]
#[cfg(feature = "postgres")]
#[async_trait]
impl LoginFlowStore for PgLoginFlows {
    type Error = PgLoginFlowError;

    async fn insert_flow(&self, flow: NewLoginFlow) -> Result<(), Self::Error> {
        let created_at =
            chrono_to_jiff(flow.created_at).map_err(TimestampConversionError::into_pgorm)?;
        let expires_at =
            chrono_to_jiff(flow.expires_at).map_err(TimestampConversionError::into_pgorm)?;
        let state_hash = flow.state_hash.as_slice();
        let binding_hash = flow.binding_hash.as_slice();
        let verifier = flow.pkce_verifier.expose_secret();
        let context = flow.context.as_deref();
        let conn = self.pool.get().await?;
        let sql = format!(
            "INSERT INTO {}(state_hash, binding_hash, pkce_verifier, context, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6)",
            self.table
        );
        conn.execute(
            &sql,
            &[
                &state_hash,
                &binding_hash,
                &verifier,
                &context,
                &created_at,
                &expires_at,
            ],
        )
        .await?;
        Ok(())
    }

    async fn take_flow(
        &self,
        state_hash: &[u8; 32],
        binding: &LoginBinding,
        now: DateTime<Utc>,
    ) -> Result<Option<StoredLoginFlow>, Self::Error> {
        let now = chrono_to_jiff(now).map_err(TimestampConversionError::into_pgorm)?;
        let state_hash = state_hash.as_slice();
        let binding_hash = binding.as_bytes().as_slice();
        let conn = self.pool.get().await?;
        let sql = format!(
            "DELETE FROM {} WHERE state_hash = $1 AND binding_hash = $2 AND expires_at > $3 RETURNING pkce_verifier, context",
            self.table
        );
        let row = conn
            .query_opt(&sql, &[&state_hash, &binding_hash, &now])
            .await?;
        row.map(|row| -> Result<StoredLoginFlow, PgLoginFlowError> {
            Ok(StoredLoginFlow {
                pkce_verifier: SecretString::from(row.try_get::<_, String>(0)?),
                context: row.try_get(1)?,
            })
        })
        .transpose()
    }

    async fn clear_expired_flows(&self, now: DateTime<Utc>) -> Result<u64, Self::Error> {
        let now = chrono_to_jiff(now).map_err(TimestampConversionError::into_pgorm)?;
        let conn = self.pool.get().await?;
        let sql = format!("DELETE FROM {} WHERE expires_at <= $1", self.table);
        Ok(conn.execute(&sql, &[&now]).await?)
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    fn flow(state: u8, binding: &LoginBinding, expires_at: DateTime<Utc>) -> NewLoginFlow {
        NewLoginFlow {
            state_hash: [state; 32],
            binding_hash: *binding.as_bytes(),
            pkce_verifier: SecretString::from("v".repeat(43)),
            context: Some("/after".to_string()),
            created_at: expires_at - Duration::minutes(10),
            expires_at,
        }
    }

    // [spec:trapezia:def:github.login.store/test]
    // [spec:trapezia:req:github.login.single-use/test]
    #[tokio::test]
    async fn memory_flows_are_bound_and_consumed_once() {
        let store = MemoryLoginFlowStore::default();
        let binding = LoginBinding::new(b"browser-binding-cookie").unwrap();
        let other = LoginBinding::new(b"someone-elses-browser").unwrap();
        let now = Utc::now();
        store
            .insert_flow(flow(1, &binding, now + Duration::minutes(5)))
            .await
            .unwrap();

        assert!(store
            .take_flow(&[1; 32], &other, now)
            .await
            .unwrap()
            .is_none());
        let taken = store
            .take_flow(&[1; 32], &binding, now)
            .await
            .unwrap()
            .expect("the bound browser consumes the flow");
        assert_eq!(taken.context.as_deref(), Some("/after"));
        assert!(store
            .take_flow(&[1; 32], &binding, now)
            .await
            .unwrap()
            .is_none());
    }

    // [spec:trapezia:def:github.login.store/test]
    // [spec:trapezia:req:github.login.single-use/test]
    #[tokio::test]
    async fn memory_flows_expire_and_reject_duplicates() {
        let store = MemoryLoginFlowStore::default();
        let binding = LoginBinding::new(b"browser-binding-cookie").unwrap();
        let now = Utc::now();
        store
            .insert_flow(flow(2, &binding, now + Duration::minutes(5)))
            .await
            .unwrap();
        assert!(matches!(
            store
                .insert_flow(flow(2, &binding, now + Duration::minutes(5)))
                .await,
            Err(MemoryLoginFlowError::Duplicate)
        ));
        store
            .insert_flow(flow(3, &binding, now + Duration::seconds(1)))
            .await
            .unwrap();

        let later = now + Duration::seconds(1);
        assert!(store
            .take_flow(&[3; 32], &binding, later)
            .await
            .unwrap()
            .is_none());
        assert_eq!(store.clear_expired_flows(later).await.unwrap(), 1);
        assert!(store
            .take_flow(&[2; 32], &binding, later)
            .await
            .unwrap()
            .is_some());
    }

    // [spec:trapezia:req:github.login.secrets+1/test]
    #[test]
    fn flow_records_redact_secrets_in_debug_output() {
        let binding = LoginBinding::new(b"browser-binding-cookie").unwrap();
        let rendered = format!("{:?}", flow(4, &binding, Utc::now()));
        assert!(!rendered.contains(&"v".repeat(43)));
        assert!(!rendered.contains("[4, 4"));
        let stored = StoredLoginFlow {
            pkce_verifier: SecretString::from("verifier-value".to_string()),
            context: None,
        };
        assert!(!format!("{stored:?}").contains("verifier-value"));
    }
}
