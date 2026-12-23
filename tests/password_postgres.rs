#![cfg(feature = "postgres")]

use pgorm::{Connection, Transact};
use trapezia::{
    password::{Error, PasswordStore, PasswordStoreTransactional, PgPasswords},
    strategy::password::Argon2idStrategy,
    user::{NewUser, PgUsers, UserStore, UserStoreTransactional},
    username::ascii::AsciiUsername,
};

fn strategy() -> Argon2idStrategy {
    Argon2idStrategy::new(b"contract-pepper-0123456789abcdef".to_vec(), 19, 2, 1).unwrap()
}

// [spec:trapezia:def:password.store+1/test]
// [spec:trapezia:req:password.store.verify+2/test]
// [spec:trapezia:req:password.store.lifecycle/test]
#[tokio::test]
#[ignore = "run with scripts/test_postgres_docker.sh"]
async fn postgres_passwords_set_verify_replace_and_remove() {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = pgorm::connect(database_url.parse::<pgorm::Config>().unwrap());
    let conn = pool.get().await.unwrap();
    conn.execute("TRUNCATE user_passwords, users CASCADE", &[])
        .await
        .unwrap();
    let users = PgUsers::<AsciiUsername>::new(pool.clone(), "users");
    let passwords = PgPasswords::new(pool.clone(), "user_passwords", strategy());
    let alice = users
        .create_user(NewUser::new("alice").unwrap())
        .await
        .unwrap();

    assert!(!passwords.has_password(alice.id).await.unwrap());
    assert!(matches!(
        passwords.verify_password(alice.id, "first password").await,
        Err(Error::InvalidPassword)
    ));

    passwords
        .set_password(alice.id, "first password")
        .await
        .unwrap();
    assert!(passwords.has_password(alice.id).await.unwrap());
    passwords
        .verify_password(alice.id, "first password")
        .await
        .unwrap();
    assert!(matches!(
        passwords.verify_password(alice.id, "wrong password").await,
        Err(Error::InvalidPassword)
    ));

    passwords
        .set_password(alice.id, "second password")
        .await
        .unwrap();
    passwords
        .verify_password(alice.id, "second password")
        .await
        .unwrap();
    assert!(matches!(
        passwords.verify_password(alice.id, "first password").await,
        Err(Error::InvalidPassword)
    ));
    let rows: i64 = conn
        .query_one("SELECT count(*) FROM user_passwords", &[])
        .await
        .unwrap()
        .try_get(0)
        .unwrap();
    assert_eq!(rows, 1);

    assert!(passwords.remove_password(alice.id).await.unwrap());
    assert!(!passwords.remove_password(alice.id).await.unwrap());
    assert!(!passwords.has_password(alice.id).await.unwrap());

    let mut tx_conn = pool.get().await.unwrap();
    let bob = tx_conn
        .transaction(
            async |tx| -> Result<_, Box<dyn std::error::Error + Send + Sync>> {
                let bob = users
                    .create_user_transaction(tx, NewUser::new("bob").unwrap())
                    .await?;
                passwords
                    .set_password_transaction(tx, bob.id, "bob's password")
                    .await?;
                Ok(bob)
            },
        )
        .await
        .unwrap();
    passwords
        .verify_password(bob.id, "bob's password")
        .await
        .unwrap();
}
