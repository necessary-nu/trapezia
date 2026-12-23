#[cfg(feature = "fdb")]
pub mod fdb;
#[cfg(feature = "postgres")]
pub(crate) mod postgres;

use async_trait::async_trait;

use crate::username::{Username, UsernameType};

// [spec:trapezia:def:user.identity+1]
#[nova::newtype(serde, copy, new)]
pub type UserId = uuid::Uuid;

#[cfg(feature = "postgres")]
crate::postgres::impl_pgorm_uuid_newtype!(UserId);

#[cfg(feature = "fdb")]
pub type FdbUsers<U> = fdb::Backend<U>;

// [spec:trapezia:def:user.identity+1]
#[cfg(feature = "postgres")]
pub type PgUsers<U> = postgres::Backend<U>;

/// A new identity. Authentication credentials are enrolled separately.
// [spec:trapezia:def:user.identity+1]
#[derive(Debug)]
pub struct NewUser<U: UsernameType> {
    pub username: Username<U>,
    pub meta: serde_json::Value,
    pub id: Option<UserId>,
}

impl<U: UsernameType> NewUser<U> {
    pub fn new(username: &str) -> Result<Self, U::Err> {
        Ok(Self {
            username: username.parse()?,
            meta: Default::default(),
            id: None,
        })
    }

    pub fn with_id(id: UserId, username: &str) -> Result<Self, U::Err> {
        Ok(Self {
            username: username.parse()?,
            meta: Default::default(),
            id: Some(id),
        })
    }
}

/// An account identity. Passwords, passkeys, and other credentials do not live here.
// [spec:trapezia:def:user.identity+1]
#[derive(Debug)]
pub struct User<U: UsernameType> {
    pub id: UserId,
    pub username: Username<U>,
    pub meta: serde_json::Value,
}

impl<U: UsernameType> User<U> {
    pub fn new(
        id: UserId,
        username: &str,
        meta: Option<serde_json::Value>,
    ) -> Result<Self, U::TryIntoError> {
        Ok(Self {
            id,
            username: username.parse()?,
            meta: meta.unwrap_or(serde_json::Value::Null),
        })
    }
}

// [spec:trapezia:def:user.identity+1]
#[async_trait]
pub trait UserStore<U: UsernameType>: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn create_user(&self, user: NewUser<U>) -> Result<User<U>, Self::Error>;
    async fn find_user_by_id(&self, id: UserId) -> Result<User<U>, Self::Error>;
    async fn find_user_by_username(&self, name: &str) -> Result<User<U>, Self::Error>;
    async fn list_users(&self) -> Result<Vec<User<U>>, Self::Error>;
}

// [spec:trapezia:def:user.identity+1]
#[async_trait]
pub trait UserStoreTransactional<'a, U: UsernameType>: UserStore<U> {
    type Tx: 'a;

    async fn create_user_transaction(
        &self,
        tx: &mut Self::Tx,
        user: NewUser<U>,
    ) -> Result<User<U>, Self::Error>;
}
