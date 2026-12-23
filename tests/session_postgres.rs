#![cfg(feature = "postgres")]

use chrono::{Duration, Utc};
use pgorm::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use trapezia::session::{postgres::Error, PgSessions, SessionBackend};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Data {
    user: String,
}

fn data() -> Data {
    Data {
        user: "octocat".to_string(),
    }
}

// [spec:trapezia:def:session.postgres/test]
// [spec:trapezia:req:session.postgres.digest-storage/test]
// [spec:trapezia:req:session.postgres.lifecycle/test]
#[tokio::test]
#[ignore = "run with scripts/test_postgres_docker.sh"]
async fn postgres_sessions_are_stored_by_digest_and_expire() {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = pgorm::connect(database_url.parse::<pgorm::Config>().unwrap());
    let conn = pool.get().await.unwrap();
    conn.execute("TRUNCATE sessions", &[]).await.unwrap();
    let sessions: PgSessions<Data> = PgSessions::new(pool, "sessions");

    let session = sessions
        .new_session(data(), Utc::now() + Duration::hours(1))
        .await
        .unwrap();
    let row = conn
        .query_one("SELECT id_digest, data::text FROM sessions", &[])
        .await
        .unwrap();
    let stored_digest: Vec<u8> = row.try_get(0).unwrap();
    assert_eq!(
        stored_digest,
        Sha256::digest(session.id.as_bytes()).to_vec()
    );
    let stored_data: String = row.try_get(1).unwrap();
    assert!(!stored_data.contains(&session.id.to_string()));

    let loaded = sessions.session(session.id, None).await.unwrap();
    assert_eq!(loaded.data, data());

    let extended = Utc::now() + Duration::hours(2);
    let loaded = sessions.session(session.id, Some(extended)).await.unwrap();
    assert!((loaded.expires_at - extended).num_milliseconds().abs() < 1);

    assert!(matches!(
        sessions
            .session(session.id, Some(Utc::now() - Duration::seconds(1)))
            .await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        sessions.session(session.id, None).await,
        Err(Error::NotFound)
    ));

    let short = sessions
        .new_session(data(), Utc::now() + Duration::milliseconds(300))
        .await
        .unwrap();
    let kept = sessions
        .new_session(data(), Utc::now() + Duration::hours(1))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert!(matches!(
        sessions.session(short.id, None).await,
        Err(Error::NotFound)
    ));
    assert!(matches!(
        sessions
            .session(short.id, Some(Utc::now() + Duration::hours(1)))
            .await,
        Err(Error::NotFound)
    ));
    sessions.clear_stale_sessions().await.unwrap();
    let remaining: i64 = conn
        .query_one("SELECT count(*) FROM sessions", &[])
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(remaining, 1);

    sessions.expire(kept.id).await.unwrap();
    assert!(matches!(
        sessions.session(kept.id, None).await,
        Err(Error::NotFound)
    ));
}

// [spec:trapezia:req:session.postgres.lifecycle/test]
#[tokio::test]
#[ignore = "run with scripts/test_postgres_docker.sh"]
async fn postgres_sessions_reject_past_expiry_and_oversized_data() {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = pgorm::connect(database_url.parse::<pgorm::Config>().unwrap());
    let sessions: PgSessions<Data> = PgSessions::new(pool, "sessions");

    assert!(matches!(
        sessions.new_session(data(), Utc::now()).await,
        Err(Error::InvalidExpiry)
    ));
    let oversized = Data {
        user: "x".repeat(16 * 1024),
    };
    assert!(matches!(
        sessions
            .new_session(oversized, Utc::now() + Duration::hours(1))
            .await,
        Err(Error::DataTooLarge)
    ));
}
