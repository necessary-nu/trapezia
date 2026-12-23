#![cfg(feature = "fdb")]

use std::sync::{Arc, OnceLock};

use chrono::{Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use trapezia::{
    fdb::{
        encode_i64_be_ordered, foundationdb, sha256_digest, FdbClient, FdbStore, KeySpace,
        SubspaceKind,
    },
    password::{Error as PasswordError, FdbPasswords, PasswordStore, PasswordStoreTransactional},
    session::{fdb::Error as FdbSessionError, FdbSessions, SessionBackend, SessionId},
    strategy::password::Argon2idStrategy,
    user::{
        fdb::Error as FdbUserError, FdbUsers, NewUser, UserId, UserStore, UserStoreTransactional,
    },
    username::ascii::AsciiUsername,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SessionPayload {
    user: String,
    scope: String,
}

fn live_db() -> Option<Arc<foundationdb::Database>> {
    let cluster_file = std::env::var("FDB_CLUSTER_FILE").ok()?;
    if cluster_file.trim().is_empty() {
        return None;
    }

    static NETWORK_BOOTED: OnceLock<()> = OnceLock::new();
    NETWORK_BOOTED.get_or_init(|| {
        // Safety: initialized once per test binary; process exit tears down the FDB network thread.
        let network = unsafe { foundationdb::boot() };
        std::mem::forget(network);
    });

    let db = foundationdb::Database::from_path(&cluster_file)
        .expect("FDB_CLUSTER_FILE should point to a reachable FoundationDB cluster");
    Some(Arc::new(db))
}

fn isolated_store(db: Arc<foundationdb::Database>, label: &str) -> FdbStore {
    let prefix = format!("trapezia-test-{label}-{}", uuid::Uuid::new_v4());
    FdbClient::new(db, prefix)
}

async fn clear_store(store: &FdbStore) {
    let (begin, end) = store.subspace().range();
    let _: Result<(), trapezia::fdb::FdbError> = store
        .transact(move |trx, _mc| {
            let begin = begin.clone();
            let end = end.clone();
            async move {
                trx.clear_range(&begin, &end);
                Ok(())
            }
        })
        .await;
}

#[test]
fn subspace_prefixes_and_kinds_are_disjoint() {
    let ks_a = KeySpace::new("tenant-alpha");
    let ks_b = KeySpace::new("tenant-beta");
    let digest = sha256_digest(SessionId::new().as_bytes());
    let user_id = UserId::new(uuid::Uuid::new_v4());

    assert_ne!(ks_a.session_key(&digest), ks_b.session_key(&digest));
    assert!(ks_a.root().is_start_of(&ks_a.session_key(&digest)));
    assert!(!ks_a.root().is_start_of(&ks_b.session_key(&digest)));
    assert_ne!(ks_a.user_key(user_id), ks_a.password_key(user_id));
    assert_ne!(
        ks_a.passkey_ceremony_key(&digest),
        ks_a.github_flow_key(&digest)
    );
}

#[test]
fn expiry_index_orders_all_kinds_chronologically() {
    let keys = KeySpace::new("conformance-exp");
    let digest = sha256_digest(b"sample-bearer-id");
    let timestamps = [
        Utc.timestamp_millis_opt(-1_000_000).unwrap(),
        Utc.timestamp_millis_opt(0).unwrap(),
        Utc.timestamp_millis_opt(1_700_000_000_000).unwrap(),
        Utc.timestamp_millis_opt(1_700_000_000_256).unwrap(),
        Utc.timestamp_millis_opt(1_700_000_001_000).unwrap(),
    ];

    for kind in [
        SubspaceKind::SessionsByExpiry,
        SubspaceKind::PasskeyCeremoniesByExpiry,
        SubspaceKind::GitHubFlowsByExpiry,
    ] {
        let packed: Vec<Vec<u8>> = timestamps
            .iter()
            .map(|&ts| keys.expiry_key(kind, ts, &digest))
            .collect();
        for pair in packed.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        let cutoff = timestamps[3];
        let (begin, end) = keys.expiry_range_through(kind, cutoff);
        for key in &packed[..=3] {
            assert!(key.as_slice() >= begin.as_slice() && key.as_slice() < end.as_slice());
        }
        assert!(packed[4].as_slice() >= end.as_slice());
    }

    assert!(encode_i64_be_ordered(i64::MIN) < encode_i64_be_ordered(-1));
    assert!(encode_i64_be_ordered(-1) < encode_i64_be_ordered(0));
    assert!(encode_i64_be_ordered(0) < encode_i64_be_ordered(i64::MAX));
}

#[test]
fn fdb_session_redacts_secrets_and_hashes_id() {
    let id = SessionId::new();
    let digest = sha256_digest(id.as_bytes());
    let key = KeySpace::new("trapezia").session_key(&digest);
    assert!(!key.windows(16).any(|window| window == id.as_bytes()));

    let session = trapezia::session::fdb::Session {
        id,
        data: SessionPayload {
            user: "alice".to_string(),
            scope: "admin".to_string(),
        },
        expires_at: Utc::now() + Duration::hours(1),
    };
    let rendered = format!("{session:?}");
    assert!(!rendered.contains(&id.to_string()));
    assert!(!rendered.contains("alice"));
    assert!(!rendered.contains("admin"));
    assert!(rendered.contains("[REDACTED]"));
}

#[cfg(feature = "poem")]
#[test]
fn poem_session_middleware_accepts_fdb_sessions() {
    use poem::{handler, EndpointExt};
    use trapezia::web::session::{
        OptionalSession, RequiredSession, SessionLookupError, SessionMiddleware,
        SessionMiddlewareConfig, SessionRecord,
    };

    type FdbSession = trapezia::session::fdb::Session<SessionPayload>;

    #[handler]
    fn open_route(OptionalSession(session): OptionalSession<FdbSession>) -> String {
        session.map_or_else(|| "anon".to_string(), |s| s.data.user)
    }

    #[handler]
    fn closed_route(RequiredSession(session): RequiredSession<FdbSession>) -> String {
        session.data.user
    }

    // Compile-time verification that SessionMiddleware composes directly with FdbSessions.
    fn _wire_endpoints(backend: Arc<FdbSessions<SessionPayload>>) {
        let _open = open_route.with(SessionMiddleware::new(
            backend.clone(),
            SessionMiddlewareConfig::default(),
        ));
        let _closed = closed_route.with(SessionMiddleware::new(
            backend,
            SessionMiddlewareConfig::default(),
        ));
    }

    let id = SessionId::new();
    let exp = Utc::now() + Duration::minutes(30);
    let rec = FdbSession {
        id,
        data: SessionPayload {
            user: "bob".to_string(),
            scope: "read".to_string(),
        },
        expires_at: exp,
    };
    assert_eq!(rec.id(), id);
    assert_eq!(rec.expires_at(), exp);
    assert!(FdbSessionError::NotFound.is_not_found());
    assert!(!FdbSessionError::InvalidExpiry.is_not_found());
}

#[tokio::test]
async fn live_fdb_sessions_round_trip() {
    let Some(db) = live_db() else {
        eprintln!("skipping live_fdb_sessions_round_trip: FDB_CLUSTER_FILE is not set");
        return;
    };
    let store = isolated_store(db, "sessions");
    let sessions: FdbSessions<SessionPayload> = FdbSessions::new(store.clone());
    let payload = SessionPayload {
        user: "octocat".to_string(),
        scope: "repo".to_string(),
    };

    assert!(matches!(
        sessions.new_session(payload.clone(), Utc::now()).await,
        Err(FdbSessionError::InvalidExpiry)
    ));
    let oversized = SessionPayload {
        user: "x".repeat(16 * 1024),
        scope: "repo".to_string(),
    };
    assert!(matches!(
        sessions
            .new_session(oversized, Utc::now() + Duration::hours(1))
            .await,
        Err(FdbSessionError::DataTooLarge)
    ));

    let created = sessions
        .new_session(payload.clone(), Utc::now() + Duration::hours(1))
        .await
        .unwrap();
    let loaded = sessions.session(created.id, None).await.unwrap();
    assert_eq!(loaded.data, payload);

    let extended = Utc::now() + Duration::hours(2);
    let updated = sessions.session(created.id, Some(extended)).await.unwrap();
    assert_eq!(updated.expires_at, extended);

    assert!(matches!(
        sessions
            .session(created.id, Some(Utc::now() - Duration::seconds(1)))
            .await,
        Err(FdbSessionError::NotFound)
    ));
    assert!(matches!(
        sessions.session(created.id, None).await,
        Err(FdbSessionError::NotFound)
    ));

    let short = sessions
        .new_session(payload.clone(), Utc::now() + Duration::milliseconds(200))
        .await
        .unwrap();
    let kept = sessions
        .new_session(payload.clone(), Utc::now() + Duration::hours(1))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(matches!(
        sessions.session(short.id, None).await,
        Err(FdbSessionError::NotFound)
    ));
    sessions.clear_stale_sessions().await.unwrap();
    assert_eq!(sessions.session(kept.id, None).await.unwrap().data, payload);

    #[cfg(feature = "poem")]
    {
        use poem::{
            handler,
            http::{header, StatusCode},
            Endpoint, EndpointExt, Request,
        };
        use trapezia::web::session::{
            RequiredSession, SessionMiddleware, SessionMiddlewareConfig, SessionToken,
            DEFAULT_COOKIE_NAME,
        };

        type FdbSession = trapezia::session::fdb::Session<SessionPayload>;

        #[handler]
        fn whoami(RequiredSession(session): RequiredSession<FdbSession>) -> String {
            session.data.user
        }

        let app = whoami.with(SessionMiddleware::new(
            Arc::new(sessions.clone()),
            SessionMiddlewareConfig {
                accept_bearer: true,
                ..SessionMiddlewareConfig::default()
            },
        ));
        let cookie_req = Request::builder()
            .header(header::COOKIE, format!("{DEFAULT_COOKIE_NAME}={}", kept.id))
            .finish();
        let resp = app.get_response(cookie_req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.into_body().into_string().await.unwrap(), "octocat");

        let bearer_token = SessionToken::new(kept.id);
        let bearer_req = Request::builder()
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", bearer_token.expose_secret()),
            )
            .finish();
        let resp = app.get_response(bearer_req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    sessions.expire(kept.id).await.unwrap();
    assert!(matches!(
        sessions.session(kept.id, None).await,
        Err(FdbSessionError::NotFound)
    ));
    clear_store(&store).await;
}

#[tokio::test]
async fn live_fdb_users_and_passwords_round_trip() {
    let Some(db) = live_db() else {
        eprintln!("skipping live_fdb_users_and_passwords_round_trip: FDB_CLUSTER_FILE is not set");
        return;
    };
    let store = isolated_store(db, "identity");
    let users = FdbUsers::<AsciiUsername>::new(store.clone());
    let strategy =
        Argon2idStrategy::new(b"contract-pepper-0123456789abcdef".to_vec(), 19, 2, 1).unwrap();
    let passwords = FdbPasswords::new(store.clone(), strategy);

    let alice = users
        .create_user(NewUser::new("Alice").unwrap())
        .await
        .unwrap();
    assert!(matches!(
        users.create_user(NewUser::new("alice").unwrap()).await,
        Err(FdbUserError::UsernameTaken)
    ));
    assert_eq!(users.find_user_by_id(alice.id).await.unwrap().id, alice.id);
    assert_eq!(
        users.find_user_by_username("ALICE").await.unwrap().id,
        alice.id
    );
    assert_eq!(users.list_users().await.unwrap().len(), 1);

    assert!(!passwords.has_password(alice.id).await.unwrap());
    assert!(matches!(
        passwords.verify_password(alice.id, "first password").await,
        Err(PasswordError::InvalidPassword)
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
        Err(PasswordError::InvalidPassword)
    ));
    assert!(passwords.remove_password(alice.id).await.unwrap());
    assert!(!passwords.remove_password(alice.id).await.unwrap());

    let users_tx = users.clone();
    let passwords_tx = passwords.clone();
    let bob: trapezia::user::User<AsciiUsername> = store
        .transact::<_, _, trapezia::user::User<AsciiUsername>, trapezia::fdb::FdbError>(
            move |mut tx, _mc| {
                let users_tx = users_tx.clone();
                let passwords_tx = passwords_tx.clone();
                async move {
                    let bob = users_tx
                        .create_user_transaction(&mut tx, NewUser::new("bob").unwrap())
                        .await
                        .map_err(|err| {
                            foundationdb::FdbBindingError::new_custom_error(Box::new(err))
                        })?;
                    passwords_tx
                        .set_password_transaction(&mut tx, bob.id, "bob's password")
                        .await
                        .map_err(|err| {
                            foundationdb::FdbBindingError::new_custom_error(Box::new(err))
                        })?;
                    Ok(bob)
                }
            },
        )
        .await
        .unwrap();
    passwords
        .verify_password(bob.id, "bob's password")
        .await
        .unwrap();
    clear_store(&store).await;
}

#[cfg(feature = "passkey")]
#[tokio::test]
async fn live_fdb_passkeys_round_trip() {
    use trapezia::passkey::{
        CeremonyBinding, CeremonyKind, CeremonyStore, FdbPasskeyError, FdbPasskeys, NewCeremony,
        NewPasskey, PasskeyId, PasskeyStore, RevocationOutcome,
    };

    let Some(db) = live_db() else {
        eprintln!("skipping live_fdb_passkeys_round_trip: FDB_CLUSTER_FILE is not set");
        return;
    };
    let store = isolated_store(db, "passkeys");
    let passkeys = FdbPasskeys::new(store.clone());
    let user_id = UserId::new(uuid::Uuid::new_v4());
    let binding = CeremonyBinding::new(b"correct-session-binding").unwrap();
    let wrong = CeremonyBinding::new(b"incorrect-session-bind").unwrap();
    let now = Utc::now();
    let token_hash = [7_u8; 32];

    passkeys
        .insert_ceremony(NewCeremony {
            token_hash,
            kind: CeremonyKind::Authentication,
            user_id,
            binding_hash: *binding.as_bytes(),
            state_format: 1,
            state: vec![1, 2, 3],
            created_at: now,
            expires_at: now + Duration::minutes(5),
        })
        .await
        .unwrap();
    assert!(matches!(
        passkeys
            .insert_ceremony(NewCeremony {
                token_hash,
                kind: CeremonyKind::Authentication,
                user_id,
                binding_hash: *binding.as_bytes(),
                state_format: 1,
                state: vec![1, 2, 3],
                created_at: now,
                expires_at: now + Duration::minutes(5),
            })
            .await,
        Err(FdbPasskeyError::DuplicateCeremony)
    ));
    assert!(passkeys
        .take_ceremony(&token_hash, CeremonyKind::Authentication, &wrong, now)
        .await
        .unwrap()
        .is_none());
    assert!(passkeys
        .take_ceremony(&token_hash, CeremonyKind::Authentication, &binding, now)
        .await
        .unwrap()
        .is_some());
    assert!(passkeys
        .take_ceremony(&token_hash, CeremonyKind::Authentication, &binding, now)
        .await
        .unwrap()
        .is_none());

    let handle_a = passkeys.ensure_user_handle(user_id).await.unwrap();
    let handle_b = passkeys.ensure_user_handle(user_id).await.unwrap();
    assert_eq!(handle_a, handle_b);

    let first_id = PasskeyId::new(uuid::Uuid::new_v4());
    let second_id = PasskeyId::new(uuid::Uuid::new_v4());
    for (id, cred) in [(first_id, vec![1]), (second_id, vec![2])] {
        passkeys
            .insert_passkey(NewPasskey {
                id,
                user_id,
                credential_id: cred,
                credential_format: 1,
                credential: vec![9],
                label: Some("Key".to_string()),
                created_at: now,
            })
            .await
            .unwrap();
    }
    assert_eq!(passkeys.list_passkeys(user_id).await.unwrap().len(), 2);
    assert!(passkeys
        .update_passkey(first_id, 0, &[10], now)
        .await
        .unwrap());
    assert!(!passkeys
        .update_passkey(first_id, 0, &[11], now)
        .await
        .unwrap());
    assert!(passkeys
        .rename_passkey(user_id, first_id, Some("Renamed"))
        .await
        .unwrap());

    let (r1, r2) = tokio::join!(
        passkeys.revoke_passkey(user_id, first_id, now, false),
        passkeys.revoke_passkey(user_id, second_id, now, false)
    );
    let outcomes = [r1.unwrap(), r2.unwrap()];
    assert!(outcomes.contains(&RevocationOutcome::Revoked));
    assert!(outcomes.contains(&RevocationOutcome::LastPasskey));
    clear_store(&store).await;
}

#[cfg(feature = "github")]
#[tokio::test]
async fn live_fdb_github_round_trip() {
    use secrecy::{ExposeSecret, SecretString};
    use trapezia::github::{
        FdbGitHubIdentities, FdbLoginFlowError, FdbLoginFlows, GitHubIdentityStore, GitHubUser,
        GitHubUserId, IdentityError, LoginBinding, LoginFlowStore, NewLoginFlow,
    };

    let Some(db) = live_db() else {
        eprintln!("skipping live_fdb_github_round_trip: FDB_CLUSTER_FILE is not set");
        return;
    };
    let store = isolated_store(db, "github");
    let flows = FdbLoginFlows::new(store.clone());
    let users = FdbUsers::<AsciiUsername>::new(store.clone());
    let identities = FdbGitHubIdentities::new(store.clone());
    let binding = LoginBinding::new(b"login-cookie-value-0001").unwrap();
    let other = LoginBinding::new(b"login-cookie-value-9999").unwrap();
    let now = Utc::now();

    let mk_flow = |state: u8, expires_at| NewLoginFlow {
        state_hash: [state; 32],
        binding_hash: *binding.as_bytes(),
        pkce_verifier: SecretString::from(format!("{state:043}")),
        context: Some("/home".to_string()),
        created_at: now,
        expires_at,
    };

    flows
        .insert_flow(mk_flow(1, now + Duration::minutes(5)))
        .await
        .unwrap();
    assert!(matches!(
        flows
            .insert_flow(mk_flow(1, now + Duration::minutes(5)))
            .await,
        Err(FdbLoginFlowError::Duplicate)
    ));
    assert!(flows
        .take_flow(&[1; 32], &other, now)
        .await
        .unwrap()
        .is_none());
    let taken = flows
        .take_flow(&[1; 32], &binding, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(taken.pkce_verifier.expose_secret(), &format!("{:043}", 1));
    assert!(flows
        .take_flow(&[1; 32], &binding, now)
        .await
        .unwrap()
        .is_none());

    flows
        .insert_flow(mk_flow(2, now + Duration::seconds(1)))
        .await
        .unwrap();
    assert_eq!(
        flows
            .clear_expired_flows(now + Duration::seconds(2))
            .await
            .unwrap(),
        1
    );

    let octocat = GitHubUser {
        id: GitHubUserId::new(583231).unwrap(),
        login: "octocat".to_string(),
        name: None,
    };
    let user = identities
        .provision_user(&users, &octocat, now)
        .await
        .unwrap();
    assert_eq!(&*user.username, "octocat");
    assert_eq!(
        identities
            .find_by_github_id(octocat.id)
            .await
            .unwrap()
            .unwrap()
            .user_id,
        user.id
    );
    assert_eq!(
        identities
            .find_by_user(user.id)
            .await
            .unwrap()
            .unwrap()
            .github_user_id,
        octocat.id
    );
    assert!(matches!(
        identities.provision_user(&users, &octocat, now).await,
        Err(IdentityError::AlreadyLinked)
    ));
    let clash = GitHubUser {
        id: GitHubUserId::new(999999).unwrap(),
        login: "OctoCat".to_string(),
        name: None,
    };
    assert!(matches!(
        identities.provision_user(&users, &clash, now).await,
        Err(IdentityError::UsernameTaken)
    ));
    assert_eq!(users.list_users().await.unwrap().len(), 1);

    assert!(identities
        .record_login(octocat.id, "octocat-renamed", now + Duration::days(1))
        .await
        .unwrap());
    assert_eq!(
        identities
            .find_by_github_id(octocat.id)
            .await
            .unwrap()
            .unwrap()
            .login,
        "octocat-renamed"
    );
    clear_store(&store).await;
}
