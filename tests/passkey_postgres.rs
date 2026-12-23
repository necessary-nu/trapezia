#![cfg(all(feature = "passkey", feature = "postgres"))]

use chrono::{Duration, Utc};
use pgorm::Connection;
use trapezia::{
    passkey::{
        CeremonyBinding, CeremonyKind, CeremonyStore, NewCeremony, NewPasskey, PasskeyId,
        PasskeyStore, PgPasskeys, RevocationOutcome,
    },
    user::UserId,
};

// [spec:trapezia:req:passkey.store.ceremony-single-use/test]
// [spec:trapezia:req:passkey.store.revocation/test]
#[tokio::test]
#[ignore = "run with scripts/test_postgres_docker.sh"]
async fn postgres_ceremonies_are_bound_and_consumed_once() {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = pgorm::connect(database_url.parse::<pgorm::Config>().unwrap());
    let conn = pool.get().await.unwrap();
    conn.execute(
        "TRUNCATE auth_ceremonies, passkeys, passkey_accounts, user_passwords, users CASCADE",
        &[],
    )
    .await
    .unwrap();

    let user_id = UserId::new(uuid::Uuid::new_v4());
    conn.execute(
        "INSERT INTO users(id, username) VALUES ($1, 'passkey-contract')",
        &[&*user_id],
    )
    .await
    .unwrap();

    let store = PgPasskeys::new(pool, "passkey_accounts", "passkeys", "auth_ceremonies");
    let correct_binding = CeremonyBinding::new(b"correct-session-binding").unwrap();
    let wrong_binding = CeremonyBinding::new(b"incorrect-session-bind").unwrap();
    let now = Utc::now();
    let token_hash = [9_u8; 32];
    store
        .insert_ceremony(NewCeremony {
            token_hash,
            kind: CeremonyKind::Authentication,
            user_id,
            binding_hash: *correct_binding.as_bytes(),
            state_format: 1,
            state: vec![1, 2, 3],
            created_at: now,
            expires_at: now + Duration::minutes(5),
        })
        .await
        .unwrap();

    assert!(store
        .take_ceremony(
            &token_hash,
            CeremonyKind::Authentication,
            &wrong_binding,
            now,
        )
        .await
        .unwrap()
        .is_none());
    assert!(store
        .take_ceremony(
            &token_hash,
            CeremonyKind::Authentication,
            &correct_binding,
            now,
        )
        .await
        .unwrap()
        .is_some());
    assert!(store
        .take_ceremony(
            &token_hash,
            CeremonyKind::Authentication,
            &correct_binding,
            now,
        )
        .await
        .unwrap()
        .is_none());

    store.ensure_user_handle(user_id).await.unwrap();
    let first_id = PasskeyId::new(uuid::Uuid::new_v4());
    let second_id = PasskeyId::new(uuid::Uuid::new_v4());
    for (id, credential_id) in [(first_id, vec![1]), (second_id, vec![2])] {
        store
            .insert_passkey(NewPasskey {
                id,
                user_id,
                credential_id,
                credential_format: 1,
                credential: vec![1],
                label: None,
                created_at: now,
            })
            .await
            .unwrap();
    }
    let first = store.revoke_passkey(user_id, first_id, now, false);
    let second = store.revoke_passkey(user_id, second_id, now, false);
    let (first, second) = tokio::join!(first, second);
    let outcomes = [first.unwrap(), second.unwrap()];
    assert!(outcomes.contains(&RevocationOutcome::Revoked));
    assert!(outcomes.contains(&RevocationOutcome::LastPasskey));
}
