#![cfg(feature = "postgres")]

use chrono::{DateTime, Duration, Utc};
use pgorm::Connection;
use trapezia::appauth::{
    AccessPolicy, Audience, AuthenticationError, Authenticator, Authorization, Clock,
    CredentialManager, Expiry, NewAppAuth, PgManager, PgVerifier, Scope, TenantId,
};

#[derive(Clone, Copy)]
struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

fn authorization() -> Authorization {
    Authorization::new(Audience::new("payments-api").unwrap())
        .with_tenant(TenantId::new("tenant-1").unwrap())
        .add_scope(Scope::new("invoices:read").unwrap())
        .unwrap()
}

fn policy() -> AccessPolicy {
    AccessPolicy::new(Audience::new("payments-api").unwrap())
        .with_tenant(TenantId::new("tenant-1").unwrap())
        .require_scope(Scope::new("invoices:read").unwrap())
        .unwrap()
}

// [spec:trapezia:def:appauth.postgres+1/test]
// [spec:trapezia:req:appauth.postgres.verifier-lookup/test]
// [spec:trapezia:req:appauth.postgres.manager-writes/test]
// [spec:trapezia:req:appauth.token.active-state/test]
// [spec:trapezia:sem:appauth.policy.lifecycle/test]
#[tokio::test]
#[ignore = "run with scripts/test_postgres_docker.sh"]
async fn postgres_authority_contract() {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let verifier_database_url =
        std::env::var("TEST_VERIFIER_DATABASE_URL").unwrap_or_else(|_| database_url.clone());
    let manager_database_url =
        std::env::var("TEST_MANAGER_DATABASE_URL").unwrap_or_else(|_| database_url.clone());
    let admin_pool = pgorm::connect(database_url.parse::<pgorm::Config>().unwrap());
    let verifier_pool =
        pgorm::connect_read_only(verifier_database_url.parse::<pgorm::Config>().unwrap()).unwrap();
    let manager_pool = pgorm::connect(manager_database_url.parse::<pgorm::Config>().unwrap());
    let admin_conn = admin_pool.get().await.unwrap();
    admin_conn
        .execute("TRUNCATE appauth_credentials, appauth", &[])
        .await
        .unwrap();
    let plaintext_token_columns: i64 = admin_conn
        .query_one(
            r#"
                SELECT count(*)
                FROM information_schema.columns
                WHERE table_schema = current_schema()
                  AND table_name IN ('appauth', 'appauth_credentials')
                  AND column_name = 'token'
            "#,
            &[],
        )
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(plaintext_token_columns, 0);

    let now = Utc::now();
    let manager = CredentialManager::with_clock(
        PgManager::new(manager_pool, "appauth", "appauth_credentials"),
        FixedClock(now),
    );
    let authenticator = Authenticator::with_clock(
        PgVerifier::new(verifier_pool.clone(), "appauth", "appauth_credentials"),
        FixedClock(now),
    );
    let created = manager
        .create(
            NewAppAuth::new(
                "contract-test",
                authorization(),
                Expiry::At(now + Duration::hours(1)),
            )
            .unwrap()
            .with_description("PostgreSQL authority contract")
            .unwrap()
            .with_meta(serde_json::json!({"owner": "security"}))
            .unwrap(),
        )
        .await
        .unwrap();

    let row = admin_conn
        .query_one(
            "SELECT token_digest, octet_length(token_digest), digest_algorithm FROM appauth_credentials WHERE id = $1",
            &[&*created.credential.id],
        )
        .await
        .unwrap();
    let digest: Vec<u8> = row.try_get("token_digest").unwrap();
    let digest_len: i32 = row.try_get("octet_length").unwrap();
    let digest_algorithm: String = row.try_get("digest_algorithm").unwrap();
    assert_eq!(digest_len, 32);
    assert_eq!(digest_algorithm, "sha256-v1");
    assert!(!created
        .token
        .expose_secret()
        .as_bytes()
        .windows(digest.len())
        .any(|window| window == digest));

    assert_eq!(
        authenticator
            .authenticate(created.token.expose_secret(), &policy())
            .await
            .unwrap()
            .id(),
        created.app_auth.id
    );

    let rotated = manager
        .rotate(created.app_auth.id, Expiry::Never)
        .await
        .unwrap();
    assert!(authenticator
        .authenticate(rotated.token.expose_secret(), &policy())
        .await
        .is_ok());
    assert!(manager.revoke(created.credential.id).await.unwrap());
    assert!(matches!(
        authenticator
            .authenticate(created.token.expose_secret(), &policy())
            .await,
        Err(AuthenticationError::InvalidCredential)
    ));

    let after_expiry = Authenticator::with_clock(
        PgVerifier::new(verifier_pool, "appauth", "appauth_credentials"),
        FixedClock(now + Duration::hours(2)),
    );
    let short_lived = manager
        .rotate(created.app_auth.id, Expiry::At(now + Duration::minutes(30)))
        .await
        .unwrap();
    assert!(matches!(
        after_expiry
            .authenticate(short_lived.token.expose_secret(), &policy())
            .await,
        Err(AuthenticationError::InvalidCredential)
    ));

    assert!(manager
        .disable_application(created.app_auth.id)
        .await
        .unwrap());
    assert!(matches!(
        authenticator
            .authenticate(rotated.token.expose_secret(), &policy())
            .await,
        Err(AuthenticationError::InvalidCredential)
    ));
}
