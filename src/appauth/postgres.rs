use async_trait::async_trait;
use sqlx::{PgPool, Row};

use super::{
    sealed, AppAuth, AppAuthId, AppCredential, Authorization, CredentialId,
    CredentialManagerAuthority, CredentialVerifier, Expiry, StoredApplication, StoredCredential,
    StoredCredentialInput, TokenDigest,
};
use crate::postgres::quote_identifier;

// [spec:trapezia:def:appauth.postgres]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database operation failed")]
    Sqlx(#[from] sqlx::Error),

    #[error("stored token digest is invalid")]
    InvalidTokenDigest,

    #[error("stored token digest algorithm is unsupported")]
    InvalidDigestAlgorithm,

    #[error("stored authorization data is invalid")]
    InvalidAuthorization(#[from] super::ValidationError),
}

// [spec:trapezia:def:appauth.postgres]
#[derive(Clone)]
struct Tables {
    applications: String,
    credentials: String,
}

impl Tables {
    fn new(applications: &'static str, credentials: &'static str) -> Self {
        Self {
            applications: quote_identifier(applications),
            credentials: quote_identifier(credentials),
        }
    }
}

/// Read-only application-credential access for request-serving processes.
// [spec:trapezia:def:appauth.postgres]
#[derive(Clone)]
pub struct Verifier {
    pool: PgPool,
    tables: Tables,
}

impl Verifier {
    pub fn new(
        pool: PgPool,
        applications_table: &'static str,
        credentials_table: &'static str,
    ) -> Self {
        Self {
            pool,
            tables: Tables::new(applications_table, credentials_table),
        }
    }
}

impl sealed::Verifier for Verifier {}

#[async_trait]
impl CredentialVerifier for Verifier {
    type Error = Error;

    // [spec:trapezia:req:appauth.postgres.verifier-lookup]
    async fn find(&self, id: CredentialId) -> Result<Option<StoredCredential>, Self::Error> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"
                SELECT
                    a.id AS app_id,
                    a.name,
                    a.description,
                    a.meta,
                    a.audience,
                    a.tenant_id,
                    a.scopes,
                    a.created_at AS app_created_at,
                    a.disabled_at,
                    c.id AS credential_id,
                    c.token_digest,
                    c.digest_algorithm,
                    c.created_at AS credential_created_at,
                    c.expires_at,
                    c.revoked_at
                FROM {} AS c
                INNER JOIN {} AS a ON a.id = c.app_id
                WHERE c.id = $1
                LIMIT 1
            "#,
            self.tables.credentials, self.tables.applications
        )))
        .bind(*id)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref().map(stored_credential_from_row).transpose()
    }
}

/// Write-only credential lifecycle access for administrative processes.
// [spec:trapezia:def:appauth.postgres]
#[derive(Clone)]
pub struct Manager {
    pool: PgPool,
    tables: Tables,
}

impl Manager {
    pub fn new(
        pool: PgPool,
        applications_table: &'static str,
        credentials_table: &'static str,
    ) -> Self {
        Self {
            pool,
            tables: Tables::new(applications_table, credentials_table),
        }
    }
}

impl sealed::Manager for Manager {}

#[async_trait]
impl CredentialManagerAuthority for Manager {
    type Error = Error;

    // [spec:trapezia:req:appauth.postgres.manager-writes]
    async fn insert_application(
        &self,
        application: StoredApplication,
        credential: StoredCredentialInput,
    ) -> Result<(), Self::Error> {
        let mut transaction = self.pool.begin().await?;
        let scopes: Vec<&str> = application
            .app_auth
            .authorization
            .scopes()
            .map(super::Scope::as_str)
            .collect();

        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"
                INSERT INTO {}(
                    id, name, description, meta, audience, tenant_id, scopes, created_at,
                    disabled_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            "#,
            self.tables.applications
        )))
        .bind(*application.app_auth.id)
        .bind(&application.app_auth.name)
        .bind(&application.app_auth.description)
        .bind(&application.app_auth.meta)
        .bind(application.app_auth.authorization.audience().as_str())
        .bind(
            application
                .app_auth
                .authorization
                .tenant()
                .map(super::TenantId::as_str),
        )
        .bind(scopes)
        .bind(application.app_auth.created_at)
        .bind(application.app_auth.disabled_at)
        .execute(&mut *transaction)
        .await?;

        insert_credential(&mut transaction, &self.tables.credentials, &credential).await?;
        transaction.commit().await?;
        Ok(())
    }

    // [spec:trapezia:req:appauth.postgres.manager-writes]
    async fn insert_credential(
        &self,
        credential: StoredCredentialInput,
    ) -> Result<bool, Self::Error> {
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"
                INSERT INTO {}(
                    id, app_id, token_digest, digest_algorithm, created_at, expires_at, revoked_at
                )
                SELECT $1, a.id, $3, 'sha256-v1', $4, $5, $6
                FROM {} AS a
                WHERE a.id = $2 AND a.disabled_at IS NULL
            "#,
            self.tables.credentials, self.tables.applications
        )))
        .bind(*credential.credential.id)
        .bind(*credential.credential.app_id)
        .bind(credential.token_digest.as_bytes().as_slice())
        .bind(credential.credential.created_at)
        .bind(credential.credential.expiry.as_optional_date_time())
        .bind(credential.credential.revoked_at)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() == 1)
    }

    // [spec:trapezia:req:appauth.postgres.manager-writes]
    async fn revoke_credential(
        &self,
        id: CredentialId,
        revoked_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, Self::Error> {
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"
                UPDATE {}
                SET revoked_at = COALESCE(revoked_at, $2)
                WHERE id = $1
            "#,
            self.tables.credentials
        )))
        .bind(*id)
        .bind(revoked_at)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() == 1)
    }

    // [spec:trapezia:req:appauth.postgres.manager-writes]
    async fn disable_application(
        &self,
        id: AppAuthId,
        disabled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, Self::Error> {
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"
                UPDATE {}
                SET disabled_at = COALESCE(disabled_at, $2)
                WHERE id = $1
            "#,
            self.tables.applications
        )))
        .bind(*id)
        .bind(disabled_at)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() == 1)
    }
}

// [spec:trapezia:req:appauth.postgres.manager-writes]
async fn insert_credential(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    credentials_table: &str,
    credential: &StoredCredentialInput,
) -> Result<(), sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        r#"
            INSERT INTO {}(
                id, app_id, token_digest, digest_algorithm, created_at, expires_at, revoked_at
            )
            VALUES ($1, $2, $3, 'sha256-v1', $4, $5, $6)
        "#,
        credentials_table
    )))
    .bind(*credential.credential.id)
    .bind(*credential.credential.app_id)
    .bind(credential.token_digest.as_bytes().as_slice())
    .bind(credential.credential.created_at)
    .bind(credential.credential.expiry.as_optional_date_time())
    .bind(credential.credential.revoked_at)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

// [spec:trapezia:req:appauth.postgres.verifier-lookup]
fn stored_credential_from_row(row: &sqlx::postgres::PgRow) -> Result<StoredCredential, Error> {
    let digest_algorithm: String = row.try_get("digest_algorithm")?;
    if digest_algorithm != "sha256-v1" {
        return Err(Error::InvalidDigestAlgorithm);
    }
    let raw_digest: Vec<u8> = row.try_get("token_digest")?;
    let digest = raw_digest
        .try_into()
        .map_err(|_| Error::InvalidTokenDigest)?;
    let authorization = Authorization::from_stored(
        row.try_get("audience")?,
        row.try_get("tenant_id")?,
        row.try_get("scopes")?,
    )?;
    let app_id = AppAuthId::new(row.try_get("app_id")?);

    Ok(StoredCredential {
        app_auth: AppAuth {
            id: app_id,
            name: row.try_get("name")?,
            description: row.try_get("description")?,
            meta: row.try_get("meta")?,
            authorization,
            created_at: row.try_get("app_created_at")?,
            disabled_at: row.try_get("disabled_at")?,
        },
        credential: AppCredential {
            id: CredentialId::new(row.try_get("credential_id")?),
            app_id,
            created_at: row.try_get("credential_created_at")?,
            expiry: Expiry::from_optional_date_time(row.try_get("expires_at")?),
            revoked_at: row.try_get("revoked_at")?,
        },
        token_digest: TokenDigest::from_bytes(digest),
    })
}
