//! FoundationDB session backend keyed by SHA-256 digest with a chronological expiry index.

use std::{fmt, marker::PhantomData};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use foundationdb::{FdbBindingError, RangeOption};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::SessionId;
use crate::fdb::{sha256_digest, FdbError, FdbStore, SubspaceKind};

const MAX_DATA_BYTES: usize = 16 * 1024;
const SWEEP_BATCH_LIMIT: usize = 500;

#[derive(Clone)]
pub struct Session<D: Clone> {
    pub id: SessionId,
    pub data: D,
    pub expires_at: DateTime<Utc>,
}

impl<D: Clone> fmt::Debug for Session<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &"[REDACTED]")
            .field("data", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// FoundationDB session backend storing records under `(prefix, "sessions", sha256(id))`
/// and a secondary expiry index under `(prefix, "sessions_exp", expires_at_millis_be, sha256(id))`.
pub struct Backend<D> {
    store: FdbStore,
    _data: PhantomData<fn() -> D>,
}

impl<D> Clone for Backend<D> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            _data: PhantomData,
        }
    }
}

impl<D> fmt::Debug for Backend<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FdbSessions")
            .field("store", &self.store)
            .finish()
    }
}

impl<D> Backend<D> {
    pub fn new(store: FdbStore) -> Self {
        Self {
            store,
            _data: PhantomData,
        }
    }

    pub fn store(&self) -> &FdbStore {
        &self.store
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("FoundationDB session store error: {0}")]
    Fdb(#[from] FdbError),

    #[error("session data could not be encoded or decoded as JSON")]
    Json(#[from] serde_json::Error),

    #[error("Session not found")]
    NotFound,

    #[error("session expiry must be in the future")]
    InvalidExpiry,

    #[error("session data exceeds 16 KiB of JSON")]
    DataTooLarge,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredSession {
    data: serde_json::Value,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

fn validate_new_session<D: Serialize>(
    data: &D,
    now: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> Result<Vec<u8>, Error> {
    if expires_at <= now {
        return Err(Error::InvalidExpiry);
    }
    let json = serde_json::to_value(data)?;
    if serde_json::to_vec(&json)?.len() > MAX_DATA_BYTES {
        return Err(Error::DataTooLarge);
    }
    let record = StoredSession {
        data: json,
        created_at: now,
        expires_at,
    };
    Ok(serde_json::to_vec(&record)?)
}

#[async_trait]
impl<D> super::SessionBackend for Backend<D>
where
    D: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    type Error = Error;
    type Session = Session<D>;
    type SessionData = D;

    async fn new_session(
        &self,
        data: Self::SessionData,
        expires_at: DateTime<Utc>,
    ) -> Result<Self::Session, Self::Error> {
        let now = Utc::now();
        let encoded = validate_new_session(&data, now, expires_at)?;

        let id = SessionId::new();
        let digest = sha256_digest(id.as_bytes());
        let session_key = self.store.keys().session_key(&digest);
        let expiry_key = self.store.keys().session_expiry_key(expires_at, &digest);

        self.store
            .transact::<_, _, (), Error>(move |trx, _mc| {
                let session_key = session_key.clone();
                let expiry_key = expiry_key.clone();
                let encoded = encoded.clone();
                async move {
                    trx.set(&session_key, &encoded);
                    trx.set(&expiry_key, &[]);
                    Ok(())
                }
            })
            .await?;

        Ok(Session {
            id,
            data,
            expires_at,
        })
    }

    async fn session(
        &self,
        id: SessionId,
        extend_expiry: Option<DateTime<Utc>>,
    ) -> Result<Self::Session, Self::Error> {
        let now = Utc::now();
        let digest = sha256_digest(id.as_bytes());
        let keys = self.store.keys().clone();
        let session_key = keys.session_key(&digest);

        let found: Option<(D, DateTime<Utc>)> = self
            .store
            .transact::<_, _, Option<(D, DateTime<Utc>)>, Error>(move |trx, _mc| {
                let keys = keys.clone();
                let session_key = session_key.clone();
                async move {
                    let Some(raw) = trx.get(&session_key, false).await? else {
                        return Ok(None);
                    };
                    let mut record: StoredSession =
                        serde_json::from_slice(&raw).map_err(|err| {
                            FdbBindingError::new_custom_error(Box::new(Error::from(err)))
                        })?;
                    let old_expiry_key = keys.session_expiry_key(record.expires_at, &digest);

                    // Commit deletions via Ok(None) because returning Err aborts the FDB transaction.
                    if record.expires_at <= now {
                        trx.clear(&session_key);
                        trx.clear(&old_expiry_key);
                        return Ok(None);
                    }

                    if let Some(next_expiry) = extend_expiry {
                        if next_expiry <= now {
                            trx.clear(&session_key);
                            trx.clear(&old_expiry_key);
                            return Ok(None);
                        }
                        if next_expiry != record.expires_at {
                            trx.clear(&old_expiry_key);
                            let new_expiry_key = keys.session_expiry_key(next_expiry, &digest);
                            trx.set(&new_expiry_key, &[]);
                            record.expires_at = next_expiry;
                            let updated = serde_json::to_vec(&record).map_err(|err| {
                                FdbBindingError::new_custom_error(Box::new(Error::from(err)))
                            })?;
                            trx.set(&session_key, &updated);
                        }
                    }

                    let data: D = serde_json::from_value(record.data).map_err(|err| {
                        FdbBindingError::new_custom_error(Box::new(Error::from(err)))
                    })?;
                    Ok(Some((data, record.expires_at)))
                }
            })
            .await?;

        let (data, expires_at) = found.ok_or(Error::NotFound)?;
        Ok(Session {
            id,
            data,
            expires_at,
        })
    }

    async fn clear_stale_sessions(&self) -> Result<(), Self::Error> {
        let now = Utc::now();
        let (mut cursor, end) = self
            .store
            .keys()
            .expiry_range_through(SubspaceKind::SessionsByExpiry, now);

        loop {
            let keys = self.store.keys().clone();
            let batch_begin = cursor.clone();
            let batch_end = end.clone();

            let next_cursor: Option<Vec<u8>> = self
                .store
                .transact::<_, _, Option<Vec<u8>>, Error>(move |trx, _mc| {
                    let keys = keys.clone();
                    let batch_begin = batch_begin.clone();
                    let batch_end = batch_end.clone();
                    async move {
                        let mut opt =
                            RangeOption::from((batch_begin.as_slice(), batch_end.as_slice()));
                        opt.limit = Some(SWEEP_BATCH_LIMIT);
                        let page = trx.get_range(&opt, 1, false).await?;
                        if page.is_empty() {
                            return Ok(None);
                        }
                        let has_more = page.more();
                        let exp_keys: Vec<Vec<u8>> =
                            page.iter().map(|kv| kv.key().to_vec()).collect();
                        drop(page);

                        let mut last_key = Vec::new();
                        for exp_key in exp_keys {
                            last_key = exp_key.clone();
                            let Ok((_millis, digest)) =
                                keys.unpack_expiry_key(SubspaceKind::SessionsByExpiry, &exp_key)
                            else {
                                trx.clear(&exp_key);
                                continue;
                            };
                            let session_key = keys.session_key(&digest);
                            match trx.get(&session_key, false).await? {
                                None => trx.clear(&exp_key),
                                Some(raw) => match serde_json::from_slice::<StoredSession>(&raw) {
                                    Ok(record) if record.expires_at <= now => {
                                        trx.clear(&exp_key);
                                        trx.clear(&session_key);
                                        let canonical =
                                            keys.session_expiry_key(record.expires_at, &digest);
                                        if canonical != exp_key {
                                            trx.clear(&canonical);
                                        }
                                    }
                                    Ok(record) => {
                                        let canonical =
                                            keys.session_expiry_key(record.expires_at, &digest);
                                        if canonical != exp_key {
                                            trx.clear(&exp_key);
                                        }
                                    }
                                    Err(_) => {
                                        trx.clear(&exp_key);
                                        trx.clear(&session_key);
                                    }
                                },
                            }
                        }

                        if has_more && !last_key.is_empty() {
                            last_key.push(0x00);
                            Ok(Some(last_key))
                        } else {
                            Ok(None)
                        }
                    }
                })
                .await?;

            match next_cursor {
                Some(next) => cursor = next,
                None => return Ok(()),
            }
        }
    }

    async fn expire(&self, session: SessionId) -> Result<(), Self::Error> {
        let digest = sha256_digest(session.as_bytes());
        let keys = self.store.keys().clone();
        let session_key = keys.session_key(&digest);

        self.store
            .transact::<_, _, (), Error>(move |trx, _mc| {
                let keys = keys.clone();
                let session_key = session_key.clone();
                async move {
                    if let Some(raw) = trx.get(&session_key, false).await? {
                        if let Ok(record) = serde_json::from_slice::<StoredSession>(&raw) {
                            let expiry_key = keys.session_expiry_key(record.expires_at, &digest);
                            trx.clear(&expiry_key);
                        }
                    }
                    trx.clear(&session_key);
                    Ok(())
                }
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    #[test]
    fn debug_output_redacts_id_and_data() {
        let id = SessionId::new();
        let session = Session {
            id,
            data: "top-secret-payload".to_string(),
            expires_at: Utc::now() + Duration::hours(1),
        };
        let rendered = format!("{session:?}");
        assert!(!rendered.contains(&id.to_string()));
        assert!(!rendered.contains("top-secret-payload"));
        assert!(rendered.contains("expires_at"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn validation_rejects_non_future_expiry_and_oversized_payloads() {
        let now = Utc::now();
        for expires_at in [now, now - Duration::seconds(10)] {
            assert!(matches!(
                validate_new_session(&serde_json::json!({}), now, expires_at),
                Err(Error::InvalidExpiry)
            ));
        }

        let oversized = serde_json::Value::String("x".repeat(MAX_DATA_BYTES));
        assert!(matches!(
            validate_new_session(&oversized, now, now + Duration::hours(1)),
            Err(Error::DataTooLarge)
        ));
    }

    #[test]
    fn stored_record_round_trips_without_raw_id() {
        let id = SessionId::new();
        let now = Utc::now();
        let expires_at = now + Duration::hours(1);
        let payload = serde_json::json!({ "role": "maintainer" });

        let encoded = validate_new_session(&payload, now, expires_at).unwrap();
        let as_text = std::str::from_utf8(&encoded).unwrap();
        assert!(!as_text.contains(&id.to_string()));

        let record: StoredSession = serde_json::from_slice(&encoded).unwrap();
        let decoded: serde_json::Value = serde_json::from_value(record.data).unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(record.expires_at, expires_at);
    }

    #[cfg(feature = "poem")]
    #[test]
    fn integrates_with_poem_session_middleware() {
        use crate::web::session::{SessionLookupError, SessionRecord};

        let id = SessionId::new();
        let expires_at = Utc::now() + Duration::hours(1);
        let session = Session {
            id,
            data: "alice".to_string(),
            expires_at,
        };
        assert_eq!(session.id(), id);
        assert_eq!(session.expires_at(), expires_at);
        assert!(Error::NotFound.is_not_found());
        assert!(!Error::InvalidExpiry.is_not_found());
        assert!(!Error::DataTooLarge.is_not_found());
        assert!(!Error::Fdb(FdbError::CorruptData("boom")).is_not_found());
    }
}
