#![cfg(feature = "github")]

mod github_support;

use std::sync::{Arc, Mutex};

use aws_lc_rs::{
    encoding::AsDer,
    rsa::{KeyPair as GeneratedKey, KeySize},
    signature::{KeyPair, UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256},
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use chrono::{DateTime, Duration, TimeZone, Utc};
use github_support::{FakeGitHub, Reply};
use secrecy::SecretString;
use serde_json::json;
use trapezia::{
    appauth::Clock,
    github::{Error, GitHubApp, GitHubAppConfig, GitHubUserId, MembershipState, TeamRole},
};

const CLIENT_ID: &str = "Iv23liExample";
const INSTALLATION: u64 = 12345;

#[derive(Clone)]
struct TestClock(Arc<Mutex<DateTime<Utc>>>);

impl TestClock {
    fn set(&self, now: DateTime<Utc>) {
        *self.0.lock().unwrap() = now;
    }
}

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

fn private_key() -> (String, Vec<u8>) {
    let key = GeneratedKey::generate(KeySize::Rsa2048).unwrap();
    let der = AsDer::as_der(&key).unwrap();
    let body = STANDARD.encode(der.as_ref());
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        lines.join("\n")
    );
    (pem, key.public_key().as_ref().to_vec())
}

fn verify_app_jwt(public_key: &[u8], authorization: Option<&str>) {
    let jwt = authorization
        .and_then(|value| value.strip_prefix("Bearer "))
        .expect("app JWT bearer");
    let (signed, signature) = jwt.rsplit_once('.').unwrap();
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public_key)
        .verify(
            signed.as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature).unwrap(),
        )
        .expect("JWT signed by the app key");
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(signed.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["iss"], CLIENT_ID);
}

async fn app(github: &FakeGitHub, pem: String, clock: TestClock) -> GitHubApp<TestClock> {
    GitHubApp::new(
        GitHubAppConfig::new(CLIENT_ID, SecretString::from(pem), INSTALLATION)
            .endpoints(github.endpoints()),
    )
    .unwrap()
    .with_roots(github.roots())
    .unwrap()
    .with_clock(clock)
}

// [spec:trapezia:req:github.app.installation-token/test]
// [spec:trapezia:req:github.app.jwt/test]
#[tokio::test]
async fn installation_tokens_are_reused_until_near_expiry() {
    let (pem, public_key) = private_key();
    let start = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let issued = Arc::new(Mutex::new(0_u32));
    let counter = issued.clone();
    let github = FakeGitHub::start(move |request| {
        if request.path == format!("/api/app/installations/{INSTALLATION}/access_tokens") {
            assert_eq!(request.method, "POST");
            verify_app_jwt(&public_key, request.header("authorization"));
            let mut issued = counter.lock().unwrap();
            *issued += 1;
            return Reply::status(
                201,
                json!({
                    "token": format!("ghs_{issued}"),
                    "expires_at": (start + Duration::hours(1)).to_rfc3339(),
                }),
            );
        }
        assert_eq!(
            request.path,
            "/api/orgs/giellalt/teams/speech-sme/memberships/octocat"
        );
        Reply::json(json!({ "role": "member", "state": "active", "url": "https://x/" }))
    })
    .await;
    let clock = TestClock(Arc::new(Mutex::new(start)));
    let app = app(&github, pem, clock.clone()).await;

    for minutes in [0, 54, 55] {
        clock.set(start + Duration::minutes(minutes));
        let membership = app
            .team_membership("giellalt", "speech-sme", "octocat")
            .await
            .unwrap()
            .expect("a member");
        assert_eq!(membership.role, TeamRole::Member);
        assert_eq!(membership.state, MembershipState::Active);
    }

    let bearers: Vec<String> = github
        .requests()
        .iter()
        .filter(|request| request.method == "GET")
        .map(|request| request.header("authorization").unwrap().to_string())
        .collect();
    assert_eq!(bearers, ["Bearer ghs_1", "Bearer ghs_1", "Bearer ghs_2"]);
    assert_eq!(*issued.lock().unwrap(), 2);
}

// [spec:trapezia:req:github.app.lookups+1/test]
#[tokio::test]
async fn lookups_answer_none_for_missing_members_and_accounts() {
    let (pem, _) = private_key();
    let github = FakeGitHub::start(|request| match request.path.as_str() {
        "/api/app/installations/12345/access_tokens" => Reply::status(
            201,
            json!({ "token": "ghs_x", "expires_at": (Utc::now() + Duration::hours(1)).to_rfc3339() }),
        ),
        "/api/orgs/giellalt/teams/speech-sme/memberships/stranger" => {
            Reply::status(404, json!({ "message": "Not Found" }))
        }
        "/api/orgs/giellalt/teams/speech-sme/memberships/invitee" => {
            Reply::json(json!({ "role": "maintainer", "state": "pending" }))
        }
        "/api/user/583231" => {
            Reply::json(json!({ "id": 583231, "login": "octocat-renamed", "name": null }))
        }
        "/api/user/999" => Reply::status(404, json!({ "message": "Not Found" })),
        _ => Reply::text(500, "unexpected"),
    })
    .await;
    let app = app(&github, pem, TestClock(Arc::new(Mutex::new(Utc::now())))).await;

    assert!(app
        .team_membership("giellalt", "speech-sme", "stranger")
        .await
        .unwrap()
        .is_none());
    assert!(!app
        .team_membership("giellalt", "speech-sme", "invitee")
        .await
        .unwrap()
        .unwrap()
        .is_active());
    assert_eq!(
        app.user(GitHubUserId::new(583231).unwrap())
            .await
            .unwrap()
            .unwrap()
            .login,
        "octocat-renamed"
    );
    assert!(app
        .user(GitHubUserId::new(999).unwrap())
        .await
        .unwrap()
        .is_none());
    assert!(matches!(
        app.team_membership("giellalt", "other", "octocat").await,
        Err(Error::Api { status: 500 })
    ));
}

// [spec:trapezia:req:github.app.installation-token/test]
#[tokio::test]
async fn a_rejected_installation_token_is_fetched_again() {
    let (pem, _) = private_key();
    let issued = Arc::new(Mutex::new(0_u32));
    let counter = issued.clone();
    let github = FakeGitHub::start(move |request| {
        if request.path.ends_with("/access_tokens") {
            let mut issued = counter.lock().unwrap();
            *issued += 1;
            return Reply::status(
                201,
                json!({ "token": format!("ghs_{issued}"), "expires_at": (Utc::now() + Duration::hours(1)).to_rfc3339() }),
            );
        }
        if request.header("authorization") == Some("Bearer ghs_1") {
            Reply::status(401, json!({ "message": "Bad credentials" }))
        } else {
            Reply::json(json!({ "role": "member", "state": "active" }))
        }
    })
    .await;
    let app = app(&github, pem, TestClock(Arc::new(Mutex::new(Utc::now())))).await;

    assert!(matches!(
        app.team_membership("giellalt", "speech-sme", "octocat")
            .await,
        Err(Error::Api { status: 401 })
    ));
    assert!(app
        .team_membership("giellalt", "speech-sme", "octocat")
        .await
        .unwrap()
        .is_some());
    assert_eq!(*issued.lock().unwrap(), 2);
}
