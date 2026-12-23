#![cfg(all(feature = "github", feature = "postgres"))]

use chrono::{Duration, Utc};
use pgorm::Connection;
use secrecy::{ExposeSecret, SecretString};
use trapezia::{
    github::{
        GitHubIdentityStore, GitHubUser, GitHubUserId, IdentityError, LoginBinding, LoginFlowStore,
        NewLoginFlow, PgGitHubIdentities, PgLoginFlows,
    },
    user::{NewUser, PgUsers, UserStore},
    username::ascii::AsciiUsername,
};

fn flow(state: u8, binding: &LoginBinding, expires_in: Duration) -> NewLoginFlow {
    let now = Utc::now();
    NewLoginFlow {
        state_hash: [state; 32],
        binding_hash: *binding.as_bytes(),
        pkce_verifier: SecretString::from(format!("{state:043}")),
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

fn github_user(id: i64, login: &str) -> GitHubUser {
    GitHubUser {
        id: GitHubUserId::new(id).unwrap(),
        login: login.to_string(),
        name: None,
    }
}

// [spec:trapezia:def:github.identity/test]
// [spec:trapezia:req:github.identity.persistence/test]
// [spec:trapezia:req:github.identity.provisioning/test]
#[tokio::test]
#[ignore = "run with scripts/test_postgres_docker.sh"]
async fn postgres_identities_link_rename_and_provision() {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = pgorm::connect(database_url.parse::<pgorm::Config>().unwrap());
    let conn = pool.get().await.unwrap();
    conn.execute("TRUNCATE github_identities, users CASCADE", &[])
        .await
        .unwrap();
    let users = PgUsers::<AsciiUsername>::new(pool.clone(), "users");
    let identities = PgGitHubIdentities::new(pool.clone(), "github_identities");
    let now = Utc::now();
    let count = |table: &'static str| {
        let pool = pool.clone();
        async move {
            let conn = pool.get().await.unwrap();
            conn.query_one(&format!("SELECT count(*) FROM {table}"), &[])
                .await
                .unwrap()
                .try_get::<_, i64>(0)
                .unwrap()
        }
    };

    let user = identities
        .provision_user(&users, &github_user(583231, "octocat"), now)
        .await
        .unwrap();
    assert_eq!(&*user.username, "octocat");
    let identity = identities
        .find_by_github_id(GitHubUserId::new(583231).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(identity.user_id, user.id);
    assert_eq!(
        identities.find_by_user(user.id).await.unwrap(),
        Some(identity)
    );

    assert!(matches!(
        identities
            .provision_user(&users, &github_user(583231, "octocat-renamed"), now)
            .await,
        Err(IdentityError::AlreadyLinked)
    ));
    assert!(matches!(
        identities
            .provision_user(&users, &github_user(2, "OctoCat"), now)
            .await,
        Err(IdentityError::UsernameTaken)
    ));
    assert_eq!(count("users").await, 1);
    assert_eq!(count("github_identities").await, 1);

    let later = now + Duration::days(1);
    assert!(identities
        .record_login(GitHubUserId::new(583231).unwrap(), "octocat-renamed", later)
        .await
        .unwrap());
    let renamed = identities
        .find_by_github_id(GitHubUserId::new(583231).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(renamed.login, "octocat-renamed");
    assert_eq!(renamed.user_id, user.id);
    assert!(!identities
        .record_login(GitHubUserId::new(999).unwrap(), "nobody", later)
        .await
        .unwrap());

    let bob = users
        .create_user(NewUser::new("bob").unwrap())
        .await
        .unwrap();
    identities
        .link(bob.id, &github_user(3, "bobby"), now)
        .await
        .unwrap();
    assert!(matches!(
        identities
            .link(user.id, &github_user(3, "bobby"), now)
            .await,
        Err(IdentityError::AlreadyLinked)
    ));
    assert!(matches!(
        identities
            .link(bob.id, &github_user(4, "bob-two"), now)
            .await,
        Err(IdentityError::AlreadyLinked)
    ));
}
