//! Password credentials, deliberately separate from user identities.

#[cfg(feature = "fdb")]
pub mod fdb;

use async_trait::async_trait;
#[cfg(feature = "postgres")]
use pgorm::{Connection, ConnectionMut, DatabasePool, DatabaseTransaction, Transact};
use secrecy::{ExposeSecret, SecretString};

use crate::user::UserId;
#[cfg(feature = "postgres")]
use crate::{
    postgres::{map_tx_error, quote_identifier},
    strategy::password::Strategy,
};

// [spec:trapezia:def:password.store+1]
#[derive(Debug)]
pub struct PasswordCredential {
    pub user_id: UserId,
    password_hash: SecretString,
}

impl PasswordCredential {
    pub fn new(user_id: UserId, password_hash: SecretString) -> Self {
        Self {
            user_id,
            password_hash,
        }
    }

    pub fn verify_with<S: crate::strategy::password::Strategy>(
        &self,
        strategy: &S,
        password: &str,
    ) -> Result<bool, crate::strategy::password::Error> {
        strategy.verify_password(self.password_hash.expose_secret(), password)
    }
}

// [spec:trapezia:def:password.store+1]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid password")]
    InvalidPassword,
    #[error("password error")]
    Password(#[from] crate::strategy::password::Error),
    #[cfg(feature = "postgres")]
    #[error("pgorm error")]
    Pgorm(#[from] pgorm::Error),
    #[cfg(feature = "fdb")]
    #[error("FoundationDB error: {0}")]
    Fdb(#[from] crate::fdb::FdbError),
}

#[cfg(feature = "fdb")]
pub type FdbPasswords<S> = fdb::Backend<S>;

#[cfg(feature = "postgres")]
impl From<pgorm::PostgresError> for Error {
    fn from(error: pgorm::PostgresError) -> Self {
        Self::Pgorm(error.into())
    }
}

// [spec:trapezia:def:password.store+1]
#[async_trait]
pub trait PasswordStore: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn has_password(&self, user_id: UserId) -> Result<bool, Self::Error>;
    async fn verify_password(&self, user_id: UserId, password: &str) -> Result<(), Self::Error>;
    async fn set_password(&self, user_id: UserId, password: &str) -> Result<(), Self::Error>;
    async fn remove_password(&self, user_id: UserId) -> Result<bool, Self::Error>;
}

// [spec:trapezia:def:password.store+1]
#[async_trait]
pub trait PasswordStoreTransactional<'a>: PasswordStore {
    type Tx: 'a;

    async fn set_password_transaction(
        &self,
        tx: &mut Self::Tx,
        user_id: UserId,
        password: &str,
    ) -> Result<(), Self::Error>;
}

// [spec:trapezia:def:password.store+1]
#[cfg(feature = "postgres")]
pub struct PgPasswords<S: Strategy> {
    pool: DatabasePool,
    table_name: String,
    strategy: S,
}

#[cfg(feature = "postgres")]
impl<S: Strategy> PgPasswords<S> {
    // [spec:trapezia:req:password.store.lifecycle]
    pub fn new(pool: DatabasePool, table_name: &str, strategy: S) -> Self {
        Self {
            pool,
            table_name: quote_identifier(table_name),
            strategy,
        }
    }

    // [spec:trapezia:req:password.store.verify+2]
    async fn credential(
        &self,
        conn: &impl ConnectionMut,
        user_id: UserId,
    ) -> Result<Option<PasswordCredential>, Error> {
        let sql = format!(
            "SELECT user_id, password_hash FROM {} WHERE user_id = $1",
            self.table_name
        );
        let Some(row) = conn.query_opt(&sql, &[&*user_id]).await? else {
            return Ok(None);
        };
        Ok(Some(PasswordCredential {
            user_id: UserId::new(row.try_get(0)?),
            password_hash: SecretString::from(row.try_get::<_, String>(1)?),
        }))
    }

    // [spec:trapezia:req:password.store.lifecycle]
    async fn set_password_on(
        &self,
        conn: &impl ConnectionMut,
        user_id: UserId,
        password: &str,
    ) -> Result<(), Error> {
        let hash = self.strategy.generate_password_hash(password)?;
        let hash_str = hash.expose_secret();
        let sql = format!(
            "INSERT INTO {}(user_id, password_hash, changed_at) VALUES ($1, $2, now()) ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash, changed_at = EXCLUDED.changed_at",
            self.table_name
        );
        conn.execute(&sql, &[&*user_id, &hash_str]).await?;
        Ok(())
    }
}

#[cfg(feature = "postgres")]
#[async_trait]
impl<'a, S: Strategy> PasswordStoreTransactional<'a> for PgPasswords<S> {
    type Tx = DatabaseTransaction<'a>;

    // [spec:trapezia:req:password.store.lifecycle]
    async fn set_password_transaction(
        &self,
        tx: &mut Self::Tx,
        user_id: UserId,
        password: &str,
    ) -> Result<(), Self::Error> {
        self.set_password_on(tx, user_id, password).await
    }
}

#[cfg(feature = "postgres")]
#[async_trait]
impl<S: Strategy> PasswordStore for PgPasswords<S> {
    type Error = Error;

    // [spec:trapezia:req:password.store.lifecycle]
    async fn has_password(&self, user_id: UserId) -> Result<bool, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!(
            "SELECT EXISTS(SELECT 1 FROM {} WHERE user_id = $1)",
            self.table_name
        );
        let row = conn.query_one(&sql, &[&*user_id]).await?;
        Ok(row.try_get(0)?)
    }

    // [spec:trapezia:req:password.store.verify+2]
    async fn verify_password(&self, user_id: UserId, password: &str) -> Result<(), Self::Error> {
        let conn = self.pool.get().await?;
        let Some(credential) = self.credential(&conn, user_id).await? else {
            return Err(Error::InvalidPassword);
        };
        if self
            .strategy
            .verify_password(credential.password_hash.expose_secret(), password)?
        {
            Ok(())
        } else {
            Err(Error::InvalidPassword)
        }
    }

    // [spec:trapezia:req:password.store.lifecycle]
    async fn set_password(&self, user_id: UserId, password: &str) -> Result<(), Self::Error> {
        let mut conn = self.pool.get().await?;
        match conn
            .transaction(async move |tx| self.set_password_on(tx, user_id, password).await)
            .await
        {
            Ok(()) => Ok(()),
            Err(error) => Err(map_tx_error(conn, error)),
        }
    }

    // [spec:trapezia:req:password.store.lifecycle]
    async fn remove_password(&self, user_id: UserId) -> Result<bool, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!("DELETE FROM {} WHERE user_id = $1", self.table_name);
        let affected = conn.execute(&sql, &[&*user_id]).await?;
        Ok(affected == 1)
    }
}
