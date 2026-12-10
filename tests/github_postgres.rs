#![cfg(feature = "github")]

use chrono::{Duration, Utc};
use pgorm::Connection;
use secrecy::{ExposeSecret, Secret};
use trapezia::github::{LoginBinding, LoginFlowStore, NewLoginFlow, PgLoginFlows};

fn flow(state: u8, binding: &LoginBinding, expires_in: Duration) -> NewLoginFlow {
    let now = Utc::now();
    NewLoginFlow {
        state_hash: [state; 32],
        binding_hash: *binding.as_bytes(),
        pkce_verifier: Secret::new(format!("{state:043}")),
        context: Some("/datasets/sme".to_string()),
        created_at: now - Duration::minutes(1),
        expires_at: now + expires_in,
    }
}

// [spec:trapezia:def:github.login.store/test]
// [spec:trapezia:req:github.login.single-use/test]
#[tokio::test]
#[ignore = "run with scripts/test_postgres_docker.sh"]
async fn postgres_flows_are_bound_and_consumed_once() {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = pgorm::connect(database_url.parse::<pgorm::Config>().unwrap());
    let conn = pool.get().await.unwrap();
    conn.execute("TRUNCATE github_login_flows", &[])
        .await
        .unwrap();

    let store = PgLoginFlows::new(pool, "github_login_flows");
    let binding = LoginBinding::new(b"login-cookie-value-0001").unwrap();
    let other_browser = LoginBinding::new(b"login-cookie-value-9999").unwrap();
    let now = Utc::now();

    store
        .insert_flow(flow(1, &binding, Duration::minutes(5)))
        .await
        .unwrap();
    assert!(store
        .take_flow(&[1; 32], &other_browser, now)
        .await
        .unwrap()
        .is_none());
    let taken = store
        .take_flow(&[1; 32], &binding, now)
        .await
        .unwrap()
        .expect("the browser that started the flow consumes it");
    assert_eq!(taken.pkce_verifier.expose_secret(), &format!("{:043}", 1));
    assert_eq!(taken.context.as_deref(), Some("/datasets/sme"));
    assert!(store
        .take_flow(&[1; 32], &binding, now)
        .await
        .unwrap()
        .is_none());

    store
        .insert_flow(flow(2, &binding, Duration::seconds(1)))
        .await
        .unwrap();
    store
        .insert_flow(flow(3, &binding, Duration::minutes(5)))
        .await
        .unwrap();
    let later = now + Duration::seconds(2);
    assert!(store
        .take_flow(&[2; 32], &binding, later)
        .await
        .unwrap()
        .is_none());
    assert_eq!(store.clear_expired_flows(later).await.unwrap(), 1);
    assert!(store
        .take_flow(&[3; 32], &binding, later)
        .await
        .unwrap()
        .is_some());
}
