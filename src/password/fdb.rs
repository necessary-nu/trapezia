//! FoundationDB password credential store backed by a pluggable password hashing strategy.

use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use foundationdb::RetryableTransaction;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use super::{Error, PasswordCredential, PasswordStore, PasswordStoreTransactional};
use crate::{
    fdb::{FdbError, FdbStore},
    strategy::password::Strategy,
    user::UserId,
};

#[derive(Serialize, Deserialize)]
struct StoredPassword {
    password_hash: String,
    changed_at: DateTime<Utc>,
}

impl fmt::Debug for StoredPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPassword")
            .field("password_hash", &"[REDACTED]")
            .field("changed_at", &self.changed_at)
            .finish()
    }
}

fn encode_password_record(
    hash: &SecretString,
    changed_at: DateTime<Utc>,
) -> Result<Vec<u8>, Error> {
    let record = StoredPassword {
        password_hash: hash.expose_secret().to_owned(),
        changed_at,
    };
    serde_json::to_vec(&record).map_err(|err| Error::Fdb(FdbError::Json(err)))
}

fn decode_password_record(user_id: UserId, bytes: &[u8]) -> Result<PasswordCredential, Error> {
    let record: StoredPassword =
        serde_json::from_slice(bytes).map_err(|err| Error::Fdb(FdbError::Json(err)))?;
    Ok(PasswordCredential::new(
        user_id,
        SecretString::from(record.password_hash),
    ))
}

#[derive(Clone)]
pub struct Backend<S: Strategy> {
    store: FdbStore,
    strategy: S,
}

impl<S: Strategy + fmt::Debug> fmt::Debug for Backend<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FdbPasswords")
            .field("store", &self.store)
            .field("strategy", &self.strategy)
            .finish()
    }
}

impl<S: Strategy> Backend<S> {
    pub fn new(store: FdbStore, strategy: S) -> Self {
        Self { store, strategy }
    }

    pub fn store(&self) -> &FdbStore {
        &self.store
    }

    fn write_password_on_tx(&self, trx: &RetryableTransaction, user_id: UserId, encoded: &[u8]) {
        let key = self.store.keys().password_key(user_id);
        trx.set(&key, encoded);
    }
}

#[async_trait]
impl<'a, S: Strategy> PasswordStoreTransactional<'a> for Backend<S> {
    type Tx = RetryableTransaction;

    async fn set_password_transaction(
        &self,
        tx: &mut Self::Tx,
        user_id: UserId,
        password: &str,
    ) -> Result<(), Self::Error> {
        let hash = self.strategy.generate_password_hash(password)?;
        let encoded = encode_password_record(&hash, Utc::now())?;
        self.write_password_on_tx(tx, user_id, &encoded);
        Ok(())
    }
}

#[async_trait]
impl<S: Strategy> PasswordStore for Backend<S> {
    type Error = Error;

    async fn has_password(&self, user_id: UserId) -> Result<bool, Self::Error> {
        let key = self.store.keys().password_key(user_id);
        self.store
            .transact::<_, _, bool, Error>(move |trx, _mc| {
                let key = key.clone();
                async move { Ok(trx.get(&key, false).await?.is_some()) }
            })
            .await
    }

    async fn verify_password(&self, user_id: UserId, password: &str) -> Result<(), Self::Error> {
        let key = self.store.keys().password_key(user_id);
        let raw: Option<Vec<u8>> = self
            .store
            .transact::<_, _, Option<Vec<u8>>, Error>(move |trx, _mc| {
                let key = key.clone();
                async move { Ok(trx.get(&key, false).await?.map(|v| v.to_vec())) }
            })
            .await?;

        let Some(bytes) = raw else {
            return Err(Error::InvalidPassword);
        };
        let credential = decode_password_record(user_id, &bytes)?;
        if credential.verify_with(&self.strategy, password)? {
            Ok(())
        } else {
            Err(Error::InvalidPassword)
        }
    }

    async fn set_password(&self, user_id: UserId, password: &str) -> Result<(), Self::Error> {
        // Compute Argon2id hash before opening the FDB transaction so CPU work never runs inside a retry loop.
        let hash = self.strategy.generate_password_hash(password)?;
        let encoded = encode_password_record(&hash, Utc::now())?;
        let key = self.store.keys().password_key(user_id);

        self.store
            .transact::<_, _, (), Error>(move |trx, _mc| {
                let key = key.clone();
                let encoded = encoded.clone();
                async move {
                    trx.set(&key, &encoded);
                    Ok(())
                }
            })
            .await
    }

    async fn remove_password(&self, user_id: UserId) -> Result<bool, Self::Error> {
        let key = self.store.keys().password_key(user_id);
        self.store
            .transact::<_, _, bool, Error>(move |trx, _mc| {
                let key = key.clone();
                async move {
                    let existed = trx.get(&key, false).await?.is_some();
                    if existed {
                        trx.clear(&key);
                    }
                    Ok(existed)
                }
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::password::Argon2idStrategy;

    #[test]
    fn password_record_codec_round_trips_and_redacts() {
        let strategy =
            Argon2idStrategy::new(b"test-pepper-0123456789abcdef0123".to_vec(), 19, 2, 1).unwrap();
        let hash = strategy.generate_password_hash("correct horse").unwrap();
        let now = Utc::now();
        let encoded = encode_password_record(&hash, now).unwrap();

        let stored: StoredPassword = serde_json::from_slice(&encoded).unwrap();
        let rendered = format!("{stored:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains(hash.expose_secret()));

        let user_id = UserId::new(uuid::Uuid::new_v4());
        let cred = decode_password_record(user_id, &encoded).unwrap();
        assert!(cred.verify_with(&strategy, "correct horse").unwrap());
        assert!(!cred.verify_with(&strategy, "wrong password").unwrap());
    }

    #[test]
    fn corrupt_password_record_maps_to_fdb_json_error() {
        let user_id = UserId::new(uuid::Uuid::new_v4());
        let err = decode_password_record(user_id, b"not-valid-json").unwrap_err();
        assert!(matches!(err, Error::Fdb(FdbError::Json(_))));

        let missing_fields = decode_password_record(user_id, b"{}").unwrap_err();
        assert!(matches!(missing_fields, Error::Fdb(FdbError::Json(_))));
        assert!(Error::InvalidPassword.to_string().contains("invalid"));
    }
}
