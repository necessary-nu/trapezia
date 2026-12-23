//! FoundationDB user identity store with atomic case-insensitive username uniqueness.

use std::{fmt, marker::PhantomData};

use async_trait::async_trait;
use foundationdb::{FdbBindingError, RetryableTransaction};
use serde::{Deserialize, Serialize};

use super::{NewUser, User, UserId, UserStore, UserStoreTransactional};
use crate::{
    fdb::{collect_range, fdb_error_to_binding, FdbError, FdbStore, SubspaceKind},
    username::UsernameType,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("FoundationDB user store error: {0}")]
    Fdb(#[from] FdbError),

    #[error("user not found")]
    NotFound,

    #[error("a user with this username already exists")]
    UsernameTaken,

    #[error("a user with this id already exists")]
    DuplicateId,

    #[error("stored username is invalid: {0}")]
    InvalidUsername(String),
}

impl Error {
    pub(crate) fn into_binding(self) -> FdbBindingError {
        match self {
            Self::Fdb(fdb) => fdb_error_to_binding(fdb),
            other => FdbBindingError::new_custom_error(Box::new(other)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredUser {
    id: UserId,
    username: String,
    meta: serde_json::Value,
}

fn encode_user<U: UsernameType>(id: UserId, user: &NewUser<U>) -> Result<Vec<u8>, Error> {
    let record = StoredUser {
        id,
        username: (*user.username).to_owned(),
        meta: user.meta.clone(),
    };
    serde_json::to_vec(&record).map_err(|err| Error::Fdb(FdbError::Json(err)))
}

fn decode_user<U: UsernameType>(bytes: &[u8]) -> Result<User<U>, Error> {
    let record: StoredUser =
        serde_json::from_slice(bytes).map_err(|err| Error::Fdb(FdbError::Json(err)))?;
    let username = record
        .username
        .parse()
        .map_err(|err: U::Err| Error::InvalidUsername(err.to_string()))?;
    Ok(User {
        id: record.id,
        username,
        meta: record.meta,
    })
}

pub struct Backend<U: UsernameType> {
    store: FdbStore,
    _username: PhantomData<fn() -> U>,
}

impl<U: UsernameType> Clone for Backend<U> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            _username: PhantomData,
        }
    }
}

impl<U: UsernameType> fmt::Debug for Backend<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FdbUsers")
            .field("store", &self.store)
            .finish()
    }
}

impl<U: UsernameType> Backend<U> {
    pub fn new(store: FdbStore) -> Self {
        Self {
            store,
            _username: PhantomData,
        }
    }

    pub fn store(&self) -> &FdbStore {
        &self.store
    }

    async fn insert_user_on_tx(
        &self,
        trx: &RetryableTransaction,
        user: NewUser<U>,
    ) -> Result<User<U>, Error> {
        let name_key = self.store.keys().user_by_username_key(&user.username);
        if trx
            .get(&name_key, false)
            .await
            .map_err(|err| Error::Fdb(FdbError::Fdb(err)))?
            .is_some()
        {
            return Err(Error::UsernameTaken);
        }

        let id = user.id.unwrap_or_else(|| UserId::new(uuid::Uuid::new_v4()));
        let user_key = self.store.keys().user_key(id);
        if trx
            .get(&user_key, false)
            .await
            .map_err(|err| Error::Fdb(FdbError::Fdb(err)))?
            .is_some()
        {
            return Err(Error::DuplicateId);
        }

        let encoded = encode_user(id, &user)?;
        trx.set(&user_key, &encoded);
        trx.set(&name_key, id.as_bytes());

        Ok(User {
            id,
            username: user.username,
            meta: user.meta,
        })
    }
}

#[async_trait]
impl<'a, U: UsernameType> UserStoreTransactional<'a, U> for Backend<U> {
    type Tx = RetryableTransaction;

    async fn create_user_transaction(
        &self,
        tx: &mut Self::Tx,
        user: NewUser<U>,
    ) -> Result<User<U>, Self::Error> {
        self.insert_user_on_tx(tx, user).await
    }
}

#[async_trait]
impl<U: UsernameType> UserStore<U> for Backend<U> {
    type Error = Error;

    async fn create_user(&self, user: NewUser<U>) -> Result<User<U>, Self::Error> {
        let backend = self.clone();
        let NewUser { username, meta, id } = user;
        self.store
            .transact::<_, _, User<U>, Error>(move |trx, _mc| {
                let backend = backend.clone();
                let candidate = NewUser {
                    username: username.clone(),
                    meta: meta.clone(),
                    id,
                };
                async move {
                    backend
                        .insert_user_on_tx(&trx, candidate)
                        .await
                        .map_err(Error::into_binding)
                }
            })
            .await
    }

    async fn find_user_by_id(&self, id: UserId) -> Result<User<U>, Self::Error> {
        let user_key = self.store.keys().user_key(id);
        let raw: Option<Vec<u8>> = self
            .store
            .transact::<_, _, Option<Vec<u8>>, Error>(move |trx, _mc| {
                let user_key = user_key.clone();
                async move { Ok(trx.get(&user_key, false).await?.map(|v| v.to_vec())) }
            })
            .await?;
        decode_user(&raw.ok_or(Error::NotFound)?)
    }

    async fn find_user_by_username(&self, name: &str) -> Result<User<U>, Self::Error> {
        let keys = self.store.keys().clone();
        let name_key = keys.user_by_username_key(name);
        let raw: Option<Vec<u8>> = self
            .store
            .transact::<_, _, Option<Vec<u8>>, Error>(move |trx, _mc| {
                let keys = keys.clone();
                let name_key = name_key.clone();
                async move {
                    let Some(id_bytes) = trx.get(&name_key, false).await? else {
                        return Ok(None);
                    };
                    let uuid = uuid::Uuid::from_slice(&id_bytes).map_err(|_| {
                        FdbBindingError::new_custom_error(Box::new(Error::Fdb(
                            FdbError::CorruptData("invalid user id in username index"),
                        )))
                    })?;
                    let user_key = keys.user_key(UserId::new(uuid));
                    Ok(trx.get(&user_key, false).await?.map(|v| v.to_vec()))
                }
            })
            .await?;
        decode_user(&raw.ok_or(Error::NotFound)?)
    }

    async fn list_users(&self) -> Result<Vec<User<U>>, Self::Error> {
        let (begin, end) = self.store.keys().subspace(SubspaceKind::Users).range();
        let raw_entries: Vec<Vec<u8>> = self
            .store
            .transact::<_, _, Vec<Vec<u8>>, Error>(move |trx, _mc| {
                let begin = begin.clone();
                let end = end.clone();
                async move {
                    let kvs = collect_range(&trx, &begin, &end).await?;
                    Ok(kvs.into_iter().map(|(_, v)| v).collect())
                }
            })
            .await?;
        raw_entries.iter().map(|raw| decode_user(raw)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::username::ascii::AsciiUsername;

    #[test]
    fn user_record_codec_round_trips_and_validates() {
        let id = UserId::new(uuid::Uuid::new_v4());
        let mut new_user = NewUser::<AsciiUsername>::with_id(id, "Alice_01").unwrap();
        new_user.meta = serde_json::json!({ "tier": "pro" });

        let encoded = encode_user(id, &new_user).unwrap();
        let decoded: User<AsciiUsername> = decode_user(&encoded).unwrap();
        assert_eq!(decoded.id, id);
        assert_eq!(&*decoded.username, "Alice_01");
        assert_eq!(decoded.meta, serde_json::json!({ "tier": "pro" }));

        let corrupt = serde_json::to_vec(&StoredUser {
            id,
            username: "not valid".to_string(),
            meta: serde_json::Value::Null,
        })
        .unwrap();
        assert!(matches!(
            decode_user::<AsciiUsername>(&corrupt),
            Err(Error::InvalidUsername(_))
        ));
    }
}
