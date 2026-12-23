use async_trait::async_trait;
use chrono::{DateTime, Utc};
#[cfg(feature = "postgres")]
use pgorm::{Connection, ConnectionMut, DatabasePool, Row, SqlError, Transact};

use super::{GitHubUser, GitHubUserId};
use crate::user::UserId;
#[cfg(feature = "postgres")]
use crate::{
    postgres::{
        chrono_to_jiff, jiff_to_chrono, map_tx_error, quote_identifier, TimestampConversionError,
    },
    user::{NewUser, PgUsers, User, UserStoreTransactional},
    username::UsernameType,
};

#[cfg(feature = "postgres")]
const COLUMNS: &str = "github_user_id, user_id, login, linked_at, last_login_at";

/// The link between a GitHub account and a trapezia user. `login` is only the last one seen:
/// GitHub accounts can be renamed, so the link is keyed by `github_user_id`.
// [spec:trapezia:def:github.identity]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitHubIdentity {
    pub github_user_id: GitHubUserId,
    pub user_id: UserId,
    pub login: String,
    pub linked_at: DateTime<Utc>,
    pub last_login_at: DateTime<Utc>,
}

// [spec:trapezia:def:github.identity]
#[async_trait]
pub trait GitHubIdentityStore: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    async fn find_by_github_id(
        &self,
        github_user_id: GitHubUserId,
    ) -> Result<Option<GitHubIdentity>, Self::Error>;

    async fn find_by_user(&self, user_id: UserId) -> Result<Option<GitHubIdentity>, Self::Error>;

    /// Links `github_user` to an existing user. Only call this once the user has proven they own
    /// both accounts; signing in with GitHub alone never justifies it.
    async fn link(
        &self,
        user_id: UserId,
        github_user: &GitHubUser,
        at: DateTime<Utc>,
    ) -> Result<GitHubIdentity, Self::Error>;

    async fn record_login(
        &self,
        github_user_id: GitHubUserId,
        login: &str,
        at: DateTime<Utc>,
    ) -> Result<bool, Self::Error>;
}

// [spec:trapezia:def:github.identity]
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("the GitHub account or the user is already linked")]
    AlreadyLinked,

    #[error("a user with this username already exists")]
    UsernameTaken,

    #[error("the GitHub login is not a valid username")]
    InvalidUsername,

    #[cfg(feature = "postgres")]
    #[error("pgorm error")]
    Pgorm(#[from] pgorm::Error),

    #[cfg(feature = "fdb")]
    #[error("FoundationDB error: {0}")]
    Fdb(#[from] crate::fdb::FdbError),
}

#[cfg(feature = "postgres")]
impl From<pgorm::PostgresError> for IdentityError {
    fn from(error: pgorm::PostgresError) -> Self {
        Self::Pgorm(error.into())
    }
}

#[cfg(feature = "postgres")]
impl From<TimestampConversionError> for IdentityError {
    fn from(error: TimestampConversionError) -> Self {
        Self::Pgorm(error.into_pgorm())
    }
}

/// A unique violation means the GitHub account or the user already has a link.
// [spec:trapezia:req:github.identity.persistence]
#[cfg(feature = "postgres")]
impl From<pgorm::Error> for LinkFailure {
    fn from(error: pgorm::Error) -> Self {
        match error.sql_error() {
            Some(SqlError::UniqueConstraintViolation(_)) => Self(IdentityError::AlreadyLinked),
            _ => Self(IdentityError::Pgorm(error)),
        }
    }
}

#[cfg(feature = "postgres")]
struct LinkFailure(IdentityError);

#[cfg(feature = "postgres")]
impl From<pgorm::PostgresError> for LinkFailure {
    fn from(error: pgorm::PostgresError) -> Self {
        pgorm::Error::from(error).into()
    }
}

// [spec:trapezia:def:github.identity]
#[cfg(feature = "postgres")]
#[derive(Clone)]
pub struct PgGitHubIdentities {
    pool: DatabasePool,
    table: String,
}

#[cfg(feature = "postgres")]
impl PgGitHubIdentities {
    // [spec:trapezia:def:github.identity]
    pub fn new(pool: DatabasePool, table_name: &str) -> Self {
        Self {
            pool,
            table: quote_identifier(table_name),
        }
    }

    /// Creates a user named after the GitHub login and links it, in one transaction. It never
    /// adopts an existing user, so a matching GitHub login cannot take over someone's account.
    // [spec:trapezia:req:github.identity.provisioning]
    pub async fn provision_user<U: UsernameType>(
        &self,
        users: &PgUsers<U>,
        github_user: &GitHubUser,
        now: DateTime<Utc>,
    ) -> Result<User<U>, IdentityError> {
        let new_user =
            NewUser::<U>::new(&github_user.login).map_err(|_| IdentityError::InvalidUsername)?;
        let mut conn = self.pool.get().await?;
        let table = self.table.as_str();
        let result = conn
            .transaction(async move |tx| -> Result<User<U>, IdentityError> {
                let sql = format!("SELECT 1 FROM {table} WHERE github_user_id = $1");
                if tx
                    .query_opt(&sql, &[&github_user.id.get()])
                    .await?
                    .is_some()
                {
                    return Err(IdentityError::AlreadyLinked);
                }
                let user = users
                    .create_user_transaction(tx, new_user)
                    .await
                    .map_err(|error| match error {
                        crate::user::postgres::Error::Pgorm(error)
                            if matches!(
                                error.sql_error(),
                                Some(SqlError::UniqueConstraintViolation(_))
                            ) =>
                        {
                            IdentityError::UsernameTaken
                        }
                        crate::user::postgres::Error::Pgorm(error) => IdentityError::Pgorm(error),
                    })?;
                insert_identity(tx, table, user.id, github_user, now)
                    .await
                    .map_err(|failure| failure.0)?;
                Ok(user)
            })
            .await;
        match result {
            Ok(user) => {
                tracing::info!(
                    target: "trapezia::audit",
                    event = "github_user_provisioned",
                    user_id = %*user.id,
                    github_user_id = github_user.id.get(),
                );
                Ok(user)
            }
            Err(error) => Err(map_tx_error(conn, error)),
        }
    }
}

// [spec:trapezia:req:github.identity.persistence]
#[cfg(feature = "postgres")]
async fn insert_identity(
    conn: &impl ConnectionMut,
    table: &str,
    user_id: UserId,
    github_user: &GitHubUser,
    at: DateTime<Utc>,
) -> Result<GitHubIdentity, LinkFailure> {
    let at = chrono_to_jiff(at).map_err(|error| LinkFailure(error.into()))?;
    let sql =
        format!("INSERT INTO {table}({COLUMNS}) VALUES ($1, $2, $3, $4, $4) RETURNING {COLUMNS}");
    let row = conn
        .query_one(
            &sql,
            &[&github_user.id.get(), &*user_id, &github_user.login, &at],
        )
        .await?;
    decode_identity(&row).map_err(LinkFailure)
}

// [spec:trapezia:def:github.identity]
#[cfg(feature = "postgres")]
fn decode_identity(row: &Row) -> Result<GitHubIdentity, IdentityError> {
    let github_user_id = GitHubUserId::new(row.try_get(0)?).ok_or_else(|| {
        IdentityError::Pgorm(pgorm::Error::Conversion {
            from: "bigint",
            into: "GitHubUserId",
            source: "GitHub user ids are positive".into(),
        })
    })?;
    Ok(GitHubIdentity {
        github_user_id,
        user_id: UserId::new(row.try_get(1)?),
        login: row.try_get(2)?,
        linked_at: jiff_to_chrono(row.try_get::<_, jiff::Timestamp>(3)?)?,
        last_login_at: jiff_to_chrono(row.try_get::<_, jiff::Timestamp>(4)?)?,
    })
}

#[cfg(feature = "postgres")]
#[async_trait]
impl GitHubIdentityStore for PgGitHubIdentities {
    type Error = IdentityError;

    // [spec:trapezia:req:github.identity.persistence]
    async fn find_by_github_id(
        &self,
        github_user_id: GitHubUserId,
    ) -> Result<Option<GitHubIdentity>, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!(
            "SELECT {COLUMNS} FROM {} WHERE github_user_id = $1",
            self.table
        );
        conn.query_opt(&sql, &[&github_user_id.get()])
            .await?
            .as_ref()
            .map(decode_identity)
            .transpose()
    }

    // [spec:trapezia:req:github.identity.persistence]
    async fn find_by_user(&self, user_id: UserId) -> Result<Option<GitHubIdentity>, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!("SELECT {COLUMNS} FROM {} WHERE user_id = $1", self.table);
        conn.query_opt(&sql, &[&*user_id])
            .await?
            .as_ref()
            .map(decode_identity)
            .transpose()
    }

    // [spec:trapezia:req:github.identity.persistence]
    async fn link(
        &self,
        user_id: UserId,
        github_user: &GitHubUser,
        at: DateTime<Utc>,
    ) -> Result<GitHubIdentity, Self::Error> {
        let mut conn = self.pool.get().await?;
        let table = self.table.as_str();
        match conn
            .transaction(async move |tx| {
                insert_identity(tx, table, user_id, github_user, at)
                    .await
                    .map_err(|failure| failure.0)
            })
            .await
        {
            Ok(identity) => Ok(identity),
            Err(error) => Err(map_tx_error(conn, error)),
        }
    }

    // [spec:trapezia:req:github.identity.persistence]
    async fn record_login(
        &self,
        github_user_id: GitHubUserId,
        login: &str,
        at: DateTime<Utc>,
    ) -> Result<bool, Self::Error> {
        let conn = self.pool.get().await?;
        let sql = format!(
            "UPDATE {} SET login = $2, last_login_at = $3 WHERE github_user_id = $1",
            self.table
        );
        let affected = conn
            .execute(&sql, &[&github_user_id.get(), &login, &chrono_to_jiff(at)?])
            .await?;
        Ok(affected == 1)
    }
}

#[cfg(all(test, feature = "postgres"))]
mod tests {
    use super::*;
    use crate::username::{ascii::AsciiUsername, email::EmailUsername};

    /// A pool that is never connected: the paths exercised here return before acquiring one.
    fn pool() -> DatabasePool {
        let config = "postgresql://nobody@127.0.0.1:1/none"
            .parse::<pgorm::Config>()
            .unwrap();
        pgorm::connect(config)
    }

    fn octocat() -> GitHubUser {
        GitHubUser {
            id: GitHubUserId::new(583231).unwrap(),
            login: "octocat".to_string(),
            name: None,
        }
    }

    // [spec:trapezia:req:github.identity.provisioning/test]
    #[tokio::test]
    async fn logins_that_are_not_usernames_are_refused_first() {
        let identities = PgGitHubIdentities::new(pool(), "github_identities");
        let users = PgUsers::<EmailUsername>::new(pool(), "users");
        assert!(matches!(
            identities
                .provision_user(&users, &octocat(), Utc::now())
                .await,
            Err(IdentityError::InvalidUsername)
        ));
    }

    // [spec:trapezia:def:github.identity/test]
    #[test]
    fn quotes_the_table_and_reports_errors_plainly() {
        let identities = PgGitHubIdentities::new(pool(), "auth.github_identities");
        assert_eq!(identities.table, r#""auth"."github_identities""#);
        let _users = PgUsers::<AsciiUsername>::new(pool(), "users");
        assert_eq!(
            IdentityError::AlreadyLinked.to_string(),
            "the GitHub account or the user is already linked"
        );
        assert!(matches!(
            IdentityError::from(TimestampConversionError),
            IdentityError::Pgorm(pgorm::Error::Conversion { .. })
        ));
    }

    // [spec:trapezia:req:github.identity.persistence/test]
    #[test]
    fn non_constraint_errors_are_not_mistaken_for_links() {
        let failure = LinkFailure::from(pgorm::Error::Type("boom".to_string()));
        assert!(matches!(failure.0, IdentityError::Pgorm(_)));
    }
}
