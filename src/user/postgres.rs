use std::marker::PhantomData;

use async_trait::async_trait;
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};

use crate::{postgres::quote_identifier, username::UsernameType};

use super::{NewUser, User, UserId, UserStore, UserStoreTransactional};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("sqlx error")]
    Sqlx(#[from] sqlx::Error),
}

// [spec:trapezia:def:user.identity]
pub struct Backend<U: UsernameType> {
    pool: PgPool,
    table_name: String,
    _username: PhantomData<U>,
}

impl<U: UsernameType> Backend<U> {
    // [spec:trapezia:req:user.identity.pg-persistence]
    pub fn new(pool: PgPool, table_name: &str) -> Self {
        Self {
            pool,
            table_name: quote_identifier(table_name),
            _username: PhantomData,
        }
    }
}

// [spec:trapezia:req:user.identity.pg-persistence]
async fn create_user<U: UsernameType>(
    conn: &mut PgConnection,
    table_name: &str,
    user: NewUser<U>,
) -> Result<User<U>, Error> {
    let row = match user.id {
        Some(id) => {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO {table_name}(id, username, meta) VALUES ($1, $2::text, $3) RETURNING id, username::text, meta"
            )))
            .bind(*id)
            .bind(&*user.username)
            .bind(user.meta)
            .fetch_one(conn)
            .await?
        }
        None => {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO {table_name}(username, meta) VALUES ($1::text, $2) RETURNING id, username::text, meta"
            )))
            .bind(&*user.username)
            .bind(user.meta)
            .fetch_one(conn)
            .await?
        }
    };
    decode_user(&row)
}

// [spec:trapezia:req:user.identity.pg-persistence]
fn decode_user<U: UsernameType>(row: &sqlx::postgres::PgRow) -> Result<User<U>, Error> {
    let raw_username: String = row.try_get(1)?;
    let username = raw_username
        .parse()
        .map_err(|error| sqlx::Error::Decode(Box::new(error)))?;
    Ok(User {
        id: UserId(row.try_get(0)?),
        username,
        meta: row.try_get(2)?,
    })
}

#[async_trait]
impl<'a, U: UsernameType> UserStoreTransactional<'a, U> for Backend<U> {
    type Tx = Transaction<'a, Postgres>;

    // [spec:trapezia:req:user.identity.pg-persistence]
    async fn create_user_transaction(
        &'a self,
        tx: &mut Self::Tx,
        user: NewUser<U>,
    ) -> Result<User<U>, Self::Error> {
        create_user(tx, &self.table_name, user).await
    }
}

#[async_trait]
impl<U: UsernameType> UserStore<U> for Backend<U> {
    type Error = Error;

    // [spec:trapezia:req:user.identity.pg-persistence]
    async fn create_user(&self, user: NewUser<U>) -> Result<User<U>, Self::Error> {
        let mut tx = self.pool.begin().await?;
        let user = create_user(&mut tx, &self.table_name, user).await?;
        tx.commit().await?;
        Ok(user)
    }

    // [spec:trapezia:req:user.identity.lookup]
    async fn find_user_by_id(&self, id: UserId) -> Result<User<U>, Self::Error> {
        let mut conn = self.pool.acquire().await?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT id, username::text, meta FROM {} WHERE id = $1 LIMIT 1",
            self.table_name
        )))
        .bind(*id)
        .fetch_one(&mut *conn)
        .await?;
        decode_user(&row)
    }

    // [spec:trapezia:req:user.identity.lookup]
    async fn find_user_by_username(&self, username: &str) -> Result<User<U>, Self::Error> {
        let mut conn = self.pool.acquire().await?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT id, username::text, meta FROM {} WHERE LOWER(username) = $1 LIMIT 1",
            self.table_name
        )))
        .bind(username.to_lowercase())
        .fetch_one(&mut *conn)
        .await?;
        decode_user(&row)
    }

    // [spec:trapezia:req:user.identity.lookup]
    async fn list_users(&self) -> Result<Vec<User<U>>, Self::Error> {
        let mut conn = self.pool.acquire().await?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT id, username::text, meta FROM {}",
            self.table_name
        )))
        .fetch_all(&mut *conn)
        .await?;
        rows.iter().map(decode_user).collect()
    }
}
