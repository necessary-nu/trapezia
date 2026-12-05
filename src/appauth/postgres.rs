use async_trait::async_trait;
use pgorm::{Connection, ConnectionMut, DatabasePool, ReadOnlyPool, Row, Transact};

use super::{
    sealed, AppAuth, AppAuthId, AppCredential, Authorization, CredentialId,
    CredentialManagerAuthority, CredentialVerifier, Expiry, StoredApplication, StoredCredential,
    StoredCredentialInput, TokenDigest, DIGEST_ALGORITHM_SHA256_V1,
};
use crate::postgres::{
    chrono_to_jiff, jiff_to_chrono, map_tx_error, option_chrono_to_jiff, option_jiff_to_chrono,
    quote_identifier, TimestampConversionError,
};

// [spec:trapezia:def:appauth.postgres+1]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("database operation failed")]
    Pgorm(#[from] pgorm::Error),

    #[error("stored token digest is invalid")]
    InvalidTokenDigest,

    #[error("stored token digest algorithm is unsupported")]
    InvalidDigestAlgorithm,

    #[error("stored authorization data is invalid")]
    InvalidAuthorization(#[from] super::ValidationError),

    #[error("timestamp conversion failed")]
    InvalidTimestamp,
}

impl From<TimestampConversionError> for Error {
    fn from(_: TimestampConversionError) -> Self {
        Self::InvalidTimestamp
    }
}

impl From<pgorm::PostgresError> for Error {
    fn from(error: pgorm::PostgresError) -> Self {
        Self::Pgorm(error.into())
    }
}

// [spec:trapezia:def:appauth.postgres+1]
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
// [spec:trapezia:def:appauth.postgres+1]
#[derive(Clone)]
pub struct Verifier {
    pool: ReadOnlyPool,
    tables: Tables,
}

impl Verifier {
    pub fn new(
        pool: ReadOnlyPool,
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
        let conn = self.pool.get().await?;
        let sql = format!(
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
        );
        let row = conn.unchecked().query_opt(&sql, &[&*id]).await?;

        row.as_ref().map(stored_credential_from_row).transpose()
    }
}

/// Write-only credential lifecycle access for administrative processes.
// [spec:trapezia:def:appauth.postgres+1]
#[derive(Clone)]
pub struct Manager {
    pool: DatabasePool,
    tables: Tables,
}

impl Manager {
    pub fn new(
        pool: DatabasePool,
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
        let app_created_at = chrono_to_jiff(application.app_auth.created_at)?;
        let app_disabled_at = option_chrono_to_jiff(application.app_auth.disabled_at)?;
        let cred_created_at = chrono_to_jiff(credential.credential.created_at)?;
        let cred_expires_at =
            option_chrono_to_jiff(credential.credential.expiry.as_optional_date_time())?;
        let cred_revoked_at = option_chrono_to_jiff(credential.credential.revoked_at)?;
        let scopes: Vec<&str> = application
            .app_auth
            .authorization
            .scopes()
            .map(super::Scope::as_str)
            .collect();
        let audience = application.app_auth.authorization.audience().as_str();
        let tenant = application
            .app_auth
            .authorization
            .tenant()
            .map(super::TenantId::as_str);

        let app_sql = format!(
            r#"
                INSERT INTO {}(
                    id, name, description, meta, audience, tenant_id, scopes, created_at,
                    disabled_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            "#,
            self.tables.applications
        );
        let credentials_table = &self.tables.credentials;

        let mut conn = self.pool.get().await?;
        match conn
            .transaction(async move |tx| -> Result<(), Error> {
                tx.execute(
                    &app_sql,
                    &[
                        &*application.app_auth.id,
                        &application.app_auth.name,
                        &application.app_auth.description,
                        &application.app_auth.meta,
                        &audience,
                        &tenant,
                        &scopes,
                        &app_created_at,
                        &app_disabled_at,
                    ],
                )
                .await?;
                insert_credential(
                    tx,
                    credentials_table,
                    &credential,
                    cred_created_at,
                    cred_expires_at,
                    cred_revoked_at,
                )
                .await?;
                Ok(())
            })
            .await
        {
            Ok(()) => Ok(()),
            Err(error) => Err(map_tx_error(conn, error)),
        }
    }

    // [spec:trapezia:req:appauth.postgres.manager-writes]
    async fn insert_credential(
        &self,
        credential: StoredCredentialInput,
    ) -> Result<bool, Self::Error> {
        let created_at = chrono_to_jiff(credential.credential.created_at)?;
        let expires_at =
            option_chrono_to_jiff(credential.credential.expiry.as_optional_date_time())?;
        let revoked_at = option_chrono_to_jiff(credential.credential.revoked_at)?;
        let digest = credential.token_digest.as_bytes().as_slice();
        let conn = self.pool.get().await?;
        let sql = format!(
            r#"
                INSERT INTO {}(
                    id, app_id, token_digest, digest_algorithm, created_at, expires_at, revoked_at
                )
                SELECT $1, a.id, $3, 'sha256-v1', $4, $5, $6
                FROM {} AS a
                WHERE a.id = $2 AND a.disabled_at IS NULL
            "#,
            self.tables.credentials, self.tables.applications
        );
        let affected = conn
            .execute(
                &sql,
                &[
                    &*credential.credential.id,
                    &*credential.credential.app_id,
                    &digest,
                    &created_at,
                    &expires_at,
                    &revoked_at,
                ],
            )
            .await?;

        Ok(affected == 1)
    }

    // [spec:trapezia:req:appauth.postgres.manager-writes]
    async fn revoke_credential(
        &self,
        id: CredentialId,
        revoked_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, Self::Error> {
        let revoked_at = chrono_to_jiff(revoked_at)?;
        let conn = self.pool.get().await?;
        let sql = format!(
            r#"
                UPDATE {}
                SET revoked_at = COALESCE(revoked_at, $2)
                WHERE id = $1
            "#,
            self.tables.credentials
        );
        let affected = conn.execute(&sql, &[&*id, &revoked_at]).await?;

        Ok(affected == 1)
    }

    // [spec:trapezia:req:appauth.postgres.manager-writes]
    async fn disable_application(
        &self,
        id: AppAuthId,
        disabled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, Self::Error> {
        let disabled_at = chrono_to_jiff(disabled_at)?;
        let conn = self.pool.get().await?;
        let sql = format!(
            r#"
                UPDATE {}
                SET disabled_at = COALESCE(disabled_at, $2)
                WHERE id = $1
            "#,
            self.tables.applications
        );
        let affected = conn.execute(&sql, &[&*id, &disabled_at]).await?;

        Ok(affected == 1)
    }
}

// [spec:trapezia:req:appauth.postgres.manager-writes]
async fn insert_credential(
    conn: &impl ConnectionMut,
    credentials_table: &str,
    credential: &StoredCredentialInput,
    created_at: jiff::Timestamp,
    expires_at: Option<jiff::Timestamp>,
    revoked_at: Option<jiff::Timestamp>,
) -> Result<(), pgorm::Error> {
    let digest = credential.token_digest.as_bytes().as_slice();
    let sql = format!(
        r#"
            INSERT INTO {}(
                id, app_id, token_digest, digest_algorithm, created_at, expires_at, revoked_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
        credentials_table
    );
    conn.execute(
        &sql,
        &[
            &*credential.credential.id,
            &*credential.credential.app_id,
            &digest,
            &DIGEST_ALGORITHM_SHA256_V1,
            &created_at,
            &expires_at,
            &revoked_at,
        ],
    )
    .await?;
    Ok(())
}

// [spec:trapezia:req:pqc.hash-agility]
fn decode_token_digest(digest_algorithm: &str, raw_digest: &[u8]) -> Result<TokenDigest, Error> {
    match digest_algorithm {
        DIGEST_ALGORITHM_SHA256_V1 => {
            let digest: [u8; 32] = raw_digest
                .try_into()
                .map_err(|_| Error::InvalidTokenDigest)?;
            Ok(TokenDigest::from_bytes(digest))
        }
        _ => Err(Error::InvalidDigestAlgorithm),
    }
}

// [spec:trapezia:req:appauth.postgres.verifier-lookup]
// [spec:trapezia:req:pqc.hash-agility]
fn stored_credential_from_row(row: &Row) -> Result<StoredCredential, Error> {
    let digest_algorithm: String = row.try_get("digest_algorithm")?;
    let raw_digest: Vec<u8> = row.try_get("token_digest")?;
    let token_digest = decode_token_digest(&digest_algorithm, &raw_digest)?;
    let authorization = Authorization::from_stored(
        row.try_get("audience")?,
        row.try_get("tenant_id")?,
        row.try_get("scopes")?,
    )?;
    let app_id = AppAuthId::new(row.try_get("app_id")?);
    let app_created_at = jiff_to_chrono(row.try_get::<_, jiff::Timestamp>("app_created_at")?)?;
    let disabled_at =
        option_jiff_to_chrono(row.try_get::<_, Option<jiff::Timestamp>>("disabled_at")?)?;
    let credential_created_at =
        jiff_to_chrono(row.try_get::<_, jiff::Timestamp>("credential_created_at")?)?;
    let expires_at =
        option_jiff_to_chrono(row.try_get::<_, Option<jiff::Timestamp>>("expires_at")?)?;
    let revoked_at =
        option_jiff_to_chrono(row.try_get::<_, Option<jiff::Timestamp>>("revoked_at")?)?;

    Ok(StoredCredential {
        app_auth: AppAuth {
            id: app_id,
            name: row.try_get("name")?,
            description: row.try_get("description")?,
            meta: row.try_get("meta")?,
            authorization,
            created_at: app_created_at,
            disabled_at,
        },
        credential: AppCredential {
            id: CredentialId::new(row.try_get("credential_id")?),
            app_id,
            created_at: credential_created_at,
            expiry: Expiry::from_optional_date_time(expires_at),
            revoked_at,
        },
        token_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::{decode_token_digest, Error, DIGEST_ALGORITHM_SHA256_V1};

    // [spec:trapezia:req:pqc.hash-agility/test]
    #[test]
    fn digest_algorithm_dispatch_validates_tag_and_length() {
        let valid = decode_token_digest(DIGEST_ALGORITHM_SHA256_V1, &[0xAB; 32]).unwrap();
        assert_eq!(valid.as_bytes(), &[0xAB; 32]);
        assert!(matches!(
            decode_token_digest(DIGEST_ALGORITHM_SHA256_V1, &[0xAB; 31]),
            Err(Error::InvalidTokenDigest)
        ));
        assert!(matches!(
            decode_token_digest("sha384-v2", &[0xAB; 48]),
            Err(Error::InvalidDigestAlgorithm)
        ));
        assert!(matches!(
            decode_token_digest("md5-v0", &[0xAB; 16]),
            Err(Error::InvalidDigestAlgorithm)
        ));
    }
}
