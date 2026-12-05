use std::marker::PhantomData;

use async_trait::async_trait;
use pgorm::{Connection, ConnectionMut, DatabasePool, DatabaseTransaction, Row, Transact};

use crate::{
    postgres::{map_tx_error, quote_identifier},
    username::UsernameType,
};

use super::{NewUser, User, UserId, UserStore, UserStoreTransactional};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("pgorm error")]
    Pgorm(#[from] pgorm::Error),
}

impl From<pgorm::PostgresError> for Error {
    fn from(error: pgorm::PostgresError) -> Self {
        Self::Pgorm(error.into())
    }
}

// [spec:trapezia:def:user.identity+1]
pub struct Backend<U: UsernameType> {
    pool: DatabasePool,
    table_name: String,
    _username: PhantomData<U>,
}

impl<U: UsernameType> Backend<U> {
    // [spec:trapezia:req:user.identity.pg-persistence+1]
    pub fn new(pool: DatabasePool, table_name: &str) -> Self {
        Self {
            pool,
            table_name: quote_identifier(table_name),
            _username: PhantomData,
        }
    }
}

// [spec:trapezia:req:user.identity.pg-persistence+1]
async fn create_user<U: UsernameType>(
    conn: &impl ConnectionMut,
    table_name: &str,
    user: NewUser<U>,
) -> Result<User<U>, Error> {
    let username: &str = &user.username;
    let row = match user.id {
        Some(id) => {
            let sql = format!(
                "INSERT INTO {table_name}(id, username, meta) VALUES ($1, $2::text, $3) RETURNING id, username::text, meta"
            );
            conn.query_one(&sql, &[&*id, &username, &user.meta]).await?
        }
        None => {
            let sql = format!(
                "INSERT INTO {table_name}(username, meta) VALUES ($1::text, $2) RETURNING id, username::text, meta"
            );
            conn.query_one(&sql, &[&username, &user.meta]).await?
        }
    };
    decode_user(&row)
}

// [spec:trapezia:req:user.identity.pg-persistence+1]
fn decode_user<U: UsernameType>(row: &Row) -> Result<User<U>, Error> {
    let raw_username: String = row.try_get(1)?;
    let username = raw_username
        .parse()
        .map_err(|error| pgorm::Error::Conversion {
            from: "text",
            into: "Username",
            source: Box::new(error),
        })?;
    Ok(User {
        id: UserId(row.try_get(0)?),
        username,
        meta: row.try_get(2)?,
    })
}

#[async_trait]
impl<'a, U: UsernameType> UserStoreTransactional<'a, U> for Backend<U> {
    type Tx = DatabaseTransaction<'a>;

    // [spec:trapezia:req:user.identity.pg-persistence+1]
    async fn create_user_transaction(
        &self,
        tx: &mut Self::Tx,
        user: NewUser<U>,
    ) -> Result<User<U>, Self::Error> {
        create_user(tx, &self.table_name, user).await
    }
}

#[async_trait]
impl<U: UsernameType> UserStore<U> for Backend<U> {
    type Error = Error;

    // [spec:trapezia:req:user.identity.pg-persistence+1]
    async fn create_user(&self, user: NewUser<U>) -> Result<User<U>, Self::Error> {
        let mut conn = self.pool.get().await?;
        let table_name = &self.table_name;
        match conn
            .transaction(async move |tx| create_user(tx, table_name, user).await)
            .await
        {
            Ok(user) => Ok(user),
            Err(error) => Err(map_tx_error(conn, error)),
        }
    }

    // [spec:trapezia:req:user.identity.lookup]
    async fn find_user_by_id(&self, id: UserId) -> Result<User<U>, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!(
            "SELECT id, username::text, meta FROM {} WHERE id = $1 LIMIT 1",
            self.table_name
        );
        let row = conn.query_one(&sql, &[&*id]).await?;
        decode_user(&row)
    }

    // [spec:trapezia:req:user.identity.lookup]
    async fn find_user_by_username(&self, username: &str) -> Result<User<U>, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!(
            "SELECT id, username::text, meta FROM {} WHERE LOWER(username) = $1 LIMIT 1",
            self.table_name
        );
        let lowered = username.to_lowercase();
        let row = conn.query_one(&sql, &[&lowered]).await?;
        decode_user(&row)
    }

    // [spec:trapezia:req:user.identity.lookup]
    async fn list_users(&self) -> Result<Vec<User<U>>, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!("SELECT id, username::text, meta FROM {}", self.table_name);
        let rows = conn.query_all(&sql, &[]).await?;
        rows.iter().map(decode_user).collect()
    }
}
