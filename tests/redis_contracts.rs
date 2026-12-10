#![cfg(feature = "redis")]

use std::time::Duration as StdDuration;

use chrono::{Duration, Utc};
use trapezia::{
    session::{
        redis::{Backend, Error},
        SessionBackend, SessionId,
    },
    strategy::magic_link::{
        Config, MagicLinkStrategy, MagicLinkVerificationKey, NumericSecret, UuidSecret,
    },
};

fn backend() -> Backend<String> {
    let url = std::env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL must be set");
    Backend::new(&url).unwrap()
}

// [spec:trapezia:def:session.redis/test]
// [spec:trapezia:req:session.redis.persistence/test]
#[tokio::test]
#[ignore = "run with scripts/test_postgres_docker.sh"]
async fn redis_sessions_extend_expire_and_delete() {
    let sessions = backend();
    let session = sessions
        .new_session("alice".to_string(), Utc::now() + Duration::seconds(60))
        .await
        .unwrap();

    let loaded = sessions.session(session.id, None).await.unwrap();
    assert_eq!(loaded.data, "alice");
    assert!(loaded.expires_at <= Utc::now() + Duration::seconds(61));

    let extended = sessions
        .session(session.id, Some(Utc::now() + Duration::hours(1)))
        .await
        .unwrap();
    assert!(extended.expires_at > Utc::now() + Duration::minutes(59));

    sessions.expire(session.id).await.unwrap();
    assert!(matches!(
        sessions.session(session.id, None).await,
        Err(Error::KeyNotFound)
    ));
    assert!(matches!(
        sessions.session(SessionId::new(), None).await,
        Err(Error::KeyNotFound)
    ));

    let short = sessions
        .new_session("bob".to_string(), Utc::now() + Duration::seconds(1))
        .await
        .unwrap();
    tokio::time::sleep(StdDuration::from_millis(2100)).await;
    assert!(matches!(
        sessions.session(short.id, None).await,
        Err(Error::KeyNotFound)
    ));
}

fn strategy() -> MagicLinkStrategy<Backend<String>, NumericSecret> {
    MagicLinkStrategy::new(Config {
        session_backend: backend(),
        link_generator: NumericSecret,
        verification_key: MagicLinkVerificationKey::new(vec![7; 32]).unwrap(),
        link_expiry: Duration::minutes(5),
        session_expiry: Duration::hours(1),
    })
}

// [spec:trapezia:def:magic-link.strategy/test]
// [spec:trapezia:req:magic-link.strategy.hmac-storage/test]
// [spec:trapezia:req:magic-link.strategy.consumption-and-lockout/test]
// [spec:trapezia:sem:magic-link.strategy.generators-and-payload+1/test]
#[tokio::test]
#[ignore = "run with scripts/test_postgres_docker.sh"]
async fn magic_links_are_consumed_once() {
    let strategy = strategy();
    let link = strategy
        .generate_magic_link(&"alice".to_string())
        .await
        .unwrap();
    let secret = link.expose_secret().to_string();
    assert_eq!(secret.len(), 8);
    assert!(secret.bytes().all(|byte| byte.is_ascii_digit()));
    let wrong = if secret == "00000000" {
        "11111111"
    } else {
        "00000000"
    };

    assert!(strategy
        .verify_magic_link(link.identity_key(), &secret)
        .await
        .unwrap());
    assert!(!strategy
        .verify_magic_link(link.identity_key(), wrong)
        .await
        .unwrap());
    assert!(strategy
        .create_session(link.identity_key(), wrong)
        .await
        .unwrap()
        .is_none());

    let session = strategy
        .create_session(link.identity_key(), &secret)
        .await
        .unwrap()
        .expect("the right secret creates a session");
    assert_eq!(session.data, "alice");
    assert!(strategy
        .create_session(link.identity_key(), &secret)
        .await
        .unwrap()
        .is_none());
}

// [spec:trapezia:req:magic-link.strategy.consumption-and-lockout/test]
#[tokio::test]
#[ignore = "run with scripts/test_postgres_docker.sh"]
async fn five_wrong_secrets_destroy_the_link() {
    let strategy = MagicLinkStrategy::new(Config {
        session_backend: backend(),
        link_generator: UuidSecret,
        verification_key: MagicLinkVerificationKey::new(vec![9; 32]).unwrap(),
        link_expiry: Duration::minutes(5),
        session_expiry: Duration::hours(1),
    });
    let link = strategy
        .generate_magic_link(&"carol".to_string())
        .await
        .unwrap();
    let secret = link.expose_secret().to_string();

    for _ in 0..4 {
        assert!(!strategy
            .verify_magic_link(link.identity_key(), "wrong-secret")
            .await
            .unwrap());
    }
    assert!(strategy
        .verify_magic_link(link.identity_key(), &secret)
        .await
        .unwrap());
    assert!(!strategy
        .verify_magic_link(link.identity_key(), "wrong-secret")
        .await
        .unwrap());
    assert!(!strategy
        .verify_magic_link(link.identity_key(), &secret)
        .await
        .unwrap());
}

#[cfg(feature = "bankid")]
mod bankid {
    use trapezia::strategy::bankid::{BankIdOrder, BankIdSession};

    use super::*;

    // [spec:trapezia:req:bankid.strategy.lifecycle+1/test]
    #[tokio::test]
    #[ignore = "run with scripts/test_postgres_docker.sh"]
    async fn bankid_orders_are_stored_and_deleted() {
        let sessions = backend();
        let order_ref = uuid::Uuid::new_v4().to_string();
        let order: BankIdOrder = serde_json::from_value(serde_json::json!({
            "order_ref": order_ref,
            "auto_start_token": "7c40b5c9-fa74-49cf-b98c-bfe651f9a7c6",
            "qr_start_token": "67df3917-fa0d-44e5-b327-edcc928297f8",
            "qr_start_secret": "d28db9a7-4cde-429e-a983-359be676944c",
            "start_time": Utc::now(),
            "end_user_ip": "192.0.2.10",
        }))
        .unwrap();

        sessions.store_auth_payload(&order).await.unwrap();
        let loaded = sessions.auth_payload(&order_ref).await.unwrap();
        assert_eq!(loaded.order_ref, order.order_ref);
        assert_eq!(loaded.qr_start_token, order.qr_start_token);

        sessions.delete_auth_payload(&order_ref).await.unwrap();
        assert!(matches!(
            sessions.auth_payload(&order_ref).await,
            Err(Error::KeyNotFound)
        ));
    }
}
