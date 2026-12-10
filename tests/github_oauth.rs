#![cfg(feature = "github")]

mod github_support;

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use github_support::{FakeGitHub, Reply};
use secrecy::SecretString;
use serde_json::json;
use sha2::{Digest, Sha256};
use trapezia::github::{
    DevicePoll, Error, GitHubConfig, GitHubOAuth, LoginBinding, MemoryLoginFlowStore, Url,
};

const CLIENT_ID: &str = "Iv23liExample";
const CLIENT_SECRET: &str = "client-secret-value";
const REDIRECT: &str = "https://app.example/auth/github/callback";

fn oauth(github: &FakeGitHub) -> GitHubOAuth<MemoryLoginFlowStore> {
    let config = GitHubConfig::new(
        CLIENT_ID,
        SecretString::from(CLIENT_SECRET.to_string()),
        Url::parse(REDIRECT).unwrap(),
    )
    .scopes(["read:org"])
    .endpoints(github.endpoints());
    GitHubOAuth::new(config, MemoryLoginFlowStore::default())
        .unwrap()
        .with_roots(github.roots())
        .unwrap()
}

fn octocat() -> serde_json::Value {
    json!({ "id": 583231, "login": "octocat", "name": "The Octocat", "email": null })
}

fn user_endpoint(request: &github_support::Request, token: &str) -> Option<Reply> {
    (request.method == "GET" && request.path == "/api/user").then(|| {
        if request.header("authorization") == Some(&format!("Bearer {token}")) {
            Reply::json(octocat())
        } else {
            Reply::status(401, json!({ "message": "Bad credentials" }))
        }
    })
}

// [spec:trapezia:req:github.login.finish/test]
// [spec:trapezia:req:github.login.secrets+1/test]
// [spec:trapezia:req:github.transport/test]
#[tokio::test]
async fn browser_login_exchanges_code_with_pkce_verifier() {
    let github = FakeGitHub::start(|request| {
        if let Some(reply) = user_endpoint(request, "gho_issued") {
            return reply;
        }
        assert_eq!(request.path, "/web/login/oauth/access_token");
        assert_eq!(request.header("accept"), Some("application/json"));
        Reply::json(
            json!({ "access_token": "gho_issued", "token_type": "bearer", "scope": "read:org" }),
        )
    })
    .await;
    let oauth = oauth(&github);
    let binding = LoginBinding::new(b"login-cookie-value-0001").unwrap();

    let start = oauth
        .start_login(&binding, Some("/datasets".to_string()))
        .await
        .unwrap();
    let query: HashMap<_, _> = start.authorize_url.query_pairs().into_owned().collect();
    assert!(start
        .authorize_url
        .as_str()
        .starts_with(&format!("{}login/oauth/authorize?", github.endpoints().web)));

    let login = oauth
        .finish_login(&query["state"], "the-code", &binding)
        .await
        .unwrap();
    assert_eq!(login.user.id.get(), 583231);
    assert_eq!(login.user.login, "octocat");
    assert_eq!(login.user.name.as_deref(), Some("The Octocat"));
    assert_eq!(login.access_token.expose_secret(), "gho_issued");
    assert_eq!(login.context.as_deref(), Some("/datasets"));

    let requests = github.requests();
    assert_eq!(requests.len(), 2);
    let form = requests[0].form();
    assert_eq!(form["client_id"], CLIENT_ID);
    assert_eq!(form["client_secret"], CLIENT_SECRET);
    assert_eq!(form["code"], "the-code");
    assert_eq!(form["redirect_uri"], REDIRECT);
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(form["code_verifier"].as_bytes())),
        query["code_challenge"]
    );

    let user_request = &requests[1];
    assert_eq!(
        user_request.header("accept"),
        Some("application/vnd.github+json")
    );
    assert_eq!(
        user_request.header("x-github-api-version"),
        Some("2022-11-28")
    );
    assert!(user_request
        .header("user-agent")
        .unwrap()
        .starts_with("trapezia/"));

    assert!(matches!(
        oauth
            .finish_login(&query["state"], "the-code", &binding)
            .await,
        Err(Error::LoginFailed)
    ));
    assert_eq!(github.requests().len(), 2);
}

// [spec:trapezia:req:github.login.finish/test]
// [spec:trapezia:req:github.login.single-use/test]
#[tokio::test]
async fn foreign_browsers_and_oauth_errors_fail_login() {
    let github = FakeGitHub::start(|_| {
        Reply::json(json!({
            "error": "bad_verification_code",
            "error_description": "The code passed is incorrect or expired."
        }))
    })
    .await;
    let oauth = oauth(&github);
    let binding = LoginBinding::new(b"login-cookie-value-0002").unwrap();
    let other_browser = LoginBinding::new(b"login-cookie-value-9999").unwrap();
    let start = oauth.start_login(&binding, None).await.unwrap();
    let query: HashMap<_, _> = start.authorize_url.query_pairs().into_owned().collect();

    assert!(matches!(
        oauth
            .finish_login(&query["state"], "code", &other_browser)
            .await,
        Err(Error::LoginFailed)
    ));
    assert!(github.requests().is_empty());

    assert!(matches!(
        oauth.finish_login(&query["state"], "code", &binding).await,
        Err(Error::LoginFailed)
    ));
    assert_eq!(github.requests().len(), 1);
}

// [spec:trapezia:req:github.device-flow/test]
#[tokio::test]
async fn device_login_maps_each_github_answer() {
    let polls = Arc::new(AtomicUsize::new(0));
    let counter = polls.clone();
    let github = FakeGitHub::start(move |request| {
        if let Some(reply) = user_endpoint(request, "ghu_device") {
            return reply;
        }
        let form = request.form();
        assert_eq!(form["client_id"], CLIENT_ID);
        if request.path == "/web/login/device/code" {
            assert_eq!(form["scope"], "read:org");
            return Reply::json(json!({
                "device_code": "3584d83530557fdd1f46af8289938c8ef79f9dc5",
                "user_code": "WDJB-MJHT",
                "verification_uri": "https://github.com/login/device",
                "expires_in": 900,
                "interval": 5
            }));
        }
        assert_eq!(request.path, "/web/login/oauth/access_token");
        assert_eq!(
            form["grant_type"],
            "urn:ietf:params:oauth:grant-type:device_code"
        );
        assert_eq!(
            form["device_code"],
            "3584d83530557fdd1f46af8289938c8ef79f9dc5"
        );
        assert!(!form.contains_key("client_secret"));
        let reply = match counter.fetch_add(1, Ordering::SeqCst) {
            0 => json!({ "error": "authorization_pending" }),
            1 => json!({ "error": "slow_down", "interval": 15 }),
            2 => json!({ "error": "expired_token" }),
            3 => json!({ "error": "access_denied" }),
            4 => json!({ "error": "incorrect_device_code" }),
            _ => json!({ "access_token": "ghu_device", "token_type": "bearer" }),
        };
        Reply::json(reply)
    })
    .await;
    let oauth = oauth(&github);

    let device = oauth.start_device_login().await.unwrap();
    assert_eq!(device.user_code, "WDJB-MJHT");
    assert_eq!(
        device.verification_uri.as_str(),
        "https://github.com/login/device"
    );
    assert_eq!(device.interval, Duration::from_secs(5));
    assert!(!format!("{device:?}").contains("3584d835"));
    let code = secrecy::ExposeSecret::expose_secret(&device.device_code).to_string();

    assert!(matches!(
        oauth.poll_device_login(&code).await.unwrap(),
        DevicePoll::Pending
    ));
    assert!(matches!(
        oauth.poll_device_login(&code).await.unwrap(),
        DevicePoll::SlowDown { interval } if interval == Duration::from_secs(15)
    ));
    assert!(matches!(
        oauth.poll_device_login(&code).await.unwrap(),
        DevicePoll::Expired
    ));
    assert!(matches!(
        oauth.poll_device_login(&code).await.unwrap(),
        DevicePoll::Denied
    ));
    assert!(matches!(
        oauth.poll_device_login(&code).await,
        Err(Error::LoginFailed)
    ));
    match oauth.poll_device_login(&code).await.unwrap() {
        DevicePoll::Complete(login) => {
            assert_eq!(login.user.login, "octocat");
            assert_eq!(login.access_token.expose_secret(), "ghu_device");
            assert!(login.context.is_none());
        }
        other => panic!("expected a completed login, got {other:?}"),
    }
}

// [spec:trapezia:req:github.token-verification/test]
#[tokio::test]
async fn token_verification_requires_this_apps_tokens() {
    let github = FakeGitHub::start(|request| {
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, format!("/api/applications/{CLIENT_ID}/token"));
        assert_eq!(
            request.header("authorization").unwrap(),
            format!(
                "Basic {}",
                STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
            )
        );
        let token = request.json()["access_token"].as_str().unwrap().to_string();
        match token.as_str() {
            "gho_ours" => {
                Reply::json(json!({ "app": { "client_id": CLIENT_ID }, "user": octocat() }))
            }
            "gho_theirs" => {
                Reply::json(json!({ "app": { "client_id": "Iv1.another" }, "user": octocat() }))
            }
            "gho_userless" => {
                Reply::json(json!({ "app": { "client_id": CLIENT_ID }, "user": null }))
            }
            "gho_unknown" => Reply::status(404, json!({ "message": "Not Found" })),
            "gho_invalid" => Reply::status(422, json!({ "message": "Validation Failed" })),
            "gho_redirect" => Reply::text(302, "").header("location", "https://evil.example/"),
            _ => Reply::text(500, "server body that must not leak"),
        }
    })
    .await;
    let oauth = oauth(&github);

    let user = oauth.verify_access_token("gho_ours").await.unwrap();
    assert_eq!(user.login, "octocat");
    for token in ["gho_theirs", "gho_userless", "gho_unknown", "gho_invalid"] {
        assert!(
            matches!(
                oauth.verify_access_token(token).await,
                Err(Error::InvalidToken)
            ),
            "{token}"
        );
    }

    let requests_before = github.requests().len();
    assert!(matches!(
        oauth.verify_access_token("gho_redirect").await,
        Err(Error::Api { status: 302 })
    ));
    assert_eq!(github.requests().len(), requests_before + 1);

    let error = oauth.verify_access_token("gho_boom").await.unwrap_err();
    assert!(matches!(error, Error::Api { status: 500 }));
    assert!(!format!("{error} {error:?}").contains("must not leak"));
}
