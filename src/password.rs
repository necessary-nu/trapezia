//! Password credentials, deliberately separate from user identities.

use async_trait::async_trait;
use secrecy::{ExposeSecret, Secret};
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};

use crate::{postgres::quote_identifier, strategy::password::Strategy, user::UserId};

// [spec:trapezia:def:password.store]
#[derive(Debug)]
pub struct PasswordCredential {
    pub user_id: UserId,
    password_hash: Secret<String>,
}

// [spec:trapezia:def:password.store]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid password")]
    InvalidPassword,
    #[error("password error")]
    Password(#[from] crate::strategy::password::Error),
    #[error("sqlx error")]
    Sqlx(#[from] sqlx::Error),
}

// [spec:trapezia:def:password.store]
#[async_trait]
pub trait PasswordStore: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn has_password(&self, user_id: UserId) -> Result<bool, Self::Error>;
    async fn verify_password(&self, user_id: UserId, password: &str) -> Result<(), Self::Error>;
    async fn set_password(&self, user_id: UserId, password: &str) -> Result<(), Self::Error>;
    async fn remove_password(&self, user_id: UserId) -> Result<bool, Self::Error>;
}

// [spec:trapezia:def:password.store]
#[async_trait]
pub trait PasswordStoreTransactional<'a>: PasswordStore {
    type Tx: 'a;

    async fn set_password_transaction(
        &'a self,
        tx: &mut Self::Tx,
        user_id: UserId,
        password: &str,
    ) -> Result<(), Self::Error>;
}

// [spec:trapezia:def:password.store]
pub struct PgPasswords<S: Strategy> {
    pool: PgPool,
    table_name: String,
    strategy: S,
}

impl<S: Strategy> PgPasswords<S> {
    // [spec:trapezia:req:password.store.lifecycle]
    pub fn new(pool: PgPool, table_name: &str, strategy: S) -> Self {
        Self {
            pool,
            table_name: quote_identifier(table_name),
            strategy,
        }
    }

    // [spec:trapezia:req:password.store.verify]
    async fn credential(
        &self,
        conn: &mut PgConnection,
        user_id: UserId,
    ) -> Result<PasswordCredential, Error> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT user_id, password_hash FROM {} WHERE user_id = $1",
            self.table_name
        )))
        .bind(*user_id)
        .fetch_one(conn)
        .await?;
        Ok(PasswordCredential {
            user_id: UserId::new(row.try_get(0)?),
            password_hash: Secret::new(row.try_get(1)?),
        })
    }

    // [spec:trapezia:req:password.store.lifecycle]
    async fn set_password_on(
        &self,
        conn: &mut PgConnection,
        user_id: UserId,
        password: &str,
    ) -> Result<(), Error> {
        let hash = self.strategy.generate_password_hash(password)?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {}(user_id, password_hash, changed_at) VALUES ($1, $2, now()) ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash, changed_at = EXCLUDED.changed_at",
            self.table_name
        )))
        .bind(*user_id)
        .bind(hash.expose_secret())
        .execute(conn)
        .await?;
        Ok(())
    }
}

#[async_trait]
impl<'a, S: Strategy> PasswordStoreTransactional<'a> for PgPasswords<S> {
    type Tx = Transaction<'a, Postgres>;

    // [spec:trapezia:req:password.store.lifecycle]
    async fn set_password_transaction(
        &'a self,
        tx: &mut Self::Tx,
        user_id: UserId,
        password: &str,
    ) -> Result<(), Self::Error> {
        self.set_password_on(tx, user_id, password).await
    }
}

#[async_trait]
impl<S: Strategy> PasswordStore for PgPasswords<S> {
    type Error = Error;

    // [spec:trapezia:req:password.store.lifecycle]
    async fn has_password(&self, user_id: UserId) -> Result<bool, Self::Error> {
        let exists = sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
            "SELECT EXISTS(SELECT 1 FROM {} WHERE user_id = $1)",
            self.table_name
        )))
        .bind(*user_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(exists)
    }

    // [spec:trapezia:req:password.store.verify]
    async fn verify_password(&self, user_id: UserId, password: &str) -> Result<(), Self::Error> {
        let mut conn = self.pool.acquire().await?;
        let credential = match self.credential(&mut conn, user_id).await {
            Ok(credential) => credential,
            Err(Error::Sqlx(sqlx::Error::RowNotFound)) => return Err(Error::InvalidPassword),
            Err(error) => return Err(error),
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
        let mut tx = self.pool.begin().await?;
        self.set_password_on(&mut tx, user_id, password).await?;
        tx.commit().await?;
        Ok(())
    }

    // [spec:trapezia:req:password.store.lifecycle]
    async fn remove_password(&self, user_id: UserId) -> Result<bool, Self::Error> {
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {} WHERE user_id = $1",
            self.table_name
        )))
        .bind(*user_id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }
}
