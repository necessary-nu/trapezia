mod support;

use std::net::IpAddr;

use hyper::StatusCode;
use serde_json::{json, Value};
use support::{FakeRpApi, Reply};
use trapezia::strategy::bankid::{
    BankIdError, BankIdStrategy, CollectOutcome, Error, OrderOptions, Risk, StartMode,
    UserVisibleDataFormat,
};

const ORDER: &str = "131daac9-16c6-4618-beb0-365768f37288";

fn order_response() -> Value {
    json!({
        "orderRef": ORDER,
        "autoStartToken": "7c40b5c9-fa74-49cf-b98c-bfe651f9a7c6",
        "qrStartToken": "67df3917-fa0d-44e5-b327-edcc928297f8",
        "qrStartSecret": "d28db9a7-4cde-429e-a983-359be676944c"
    })
}

fn complete(device_ip: &str, risk: Option<&str>) -> Value {
    let mut completion = json!({
        "user": {
            "personalNumber": "200001012384",
            "name": "Alex Johnson",
            "givenName": "Alex",
            "surname": "Johnson"
        },
        "device": { "ipAddress": device_ip, "uhi": "OZvYM9VvyiAmG7NA5jU5zqGcVpo=" },
        "bankIdIssueDate": "2023-04-01Z",
        "signature": "PHNpZ25hdHVyZT4=",
        "ocspResponse": "MIIB"
    });
    if let Some(risk) = risk {
        completion["risk"] = json!(risk);
    }
    json!({ "orderRef": ORDER, "status": "complete", "completionData": completion })
}

async fn rp_api(collect: Value) -> FakeRpApi {
    FakeRpApi::start(move |path, _| match path {
        "auth" | "sign" => Reply::json(order_response()),
        "collect" => Reply::json(collect.clone()),
        "cancel" => Reply::json(json!({})),
        _ => Reply::status(StatusCode::NOT_FOUND, json!({})),
    })
    .await
}

fn client_ip() -> IpAddr {
    "192.168.1.2".parse().unwrap()
}

// [spec:trapezia:def:bankid.strategy+1/test]
// [spec:trapezia:req:bankid.strategy.lifecycle+1/test]
// [spec:trapezia:syn:bankid.strategy.qr-code+1/test]
#[tokio::test]
async fn auth_requests_risk_and_builds_qr() {
    let api = rp_api(json!(null)).await;
    let strategy = BankIdStrategy::new(api.config()).unwrap();

    let order = strategy
        .start_authentication(
            client_ip(),
            OrderOptions {
                user_visible_data: Some("Logga in på Exempel".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert_eq!(order.order_ref, ORDER);
    assert_eq!(order.end_user_ip, client_ip());
    assert!(order
        .qr_data(order.start_time)
        .unwrap()
        .starts_with("bankid.67df3917-fa0d-44e5-b327-edcc928297f8.0."));
    assert_eq!(
        api.requests(),
        vec![(
            "auth".to_string(),
            json!({
                "endUserIp": "192.168.1.2",
                "returnRisk": true,
                "userVisibleData": "TG9nZ2EgaW4gcMOlIEV4ZW1wZWw="
            })
        )]
    );
}

// [spec:trapezia:req:bankid.strategy.lifecycle+1/test]
#[tokio::test]
async fn signing_requires_and_encodes_visible_data() {
    let api = rp_api(json!(null)).await;
    let strategy = BankIdStrategy::new(api.config()).unwrap();

    assert!(matches!(
        strategy
            .start_signing(client_ip(), OrderOptions::default())
            .await,
        Err(Error::MissingUserVisibleData)
    ));

    strategy
        .start_signing(
            client_ip(),
            OrderOptions {
                user_visible_data: Some("# Godkänn".into()),
                user_visible_data_format: Some(UserVisibleDataFormat::SimpleMarkdownV1),
                user_non_visible_data: Some(b"digest".to_vec()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        api.requests(),
        vec![(
            "sign".to_string(),
            json!({
                "endUserIp": "192.168.1.2",
                "returnRisk": true,
                "userVisibleData": "IyBHb2Rrw6Rubg==",
                "userVisibleDataFormat": "simpleMarkdownV1",
                "userNonVisibleData": "ZGlnZXN0"
            })
        )]
    );
}

// [spec:trapezia:req:bankid.strategy.lifecycle+1/test]
#[tokio::test]
async fn pending_and_failed_report_hint_code() {
    let pending =
        rp_api(json!({ "orderRef": ORDER, "status": "pending", "hintCode": "userSign" })).await;
    let strategy = BankIdStrategy::new(pending.config()).unwrap();
    let order = strategy
        .start_authentication(client_ip(), OrderOptions::default())
        .await
        .unwrap();
    match strategy.collect(&order, StartMode::QrCode).await.unwrap() {
        CollectOutcome::Pending { hint_code } => assert_eq!(hint_code, "userSign"),
        other => panic!("expected a pending order, got {other:?}"),
    }

    let failed =
        rp_api(json!({ "orderRef": ORDER, "status": "failed", "hintCode": "userCancel" })).await;
    let strategy = BankIdStrategy::new(failed.config()).unwrap();
    match strategy.collect(&order, StartMode::QrCode).await.unwrap() {
        CollectOutcome::Failed { hint_code } => assert_eq!(hint_code, "userCancel"),
        other => panic!("expected a failed order, got {other:?}"),
    }
    assert_eq!(
        failed.requests(),
        vec![("collect".to_string(), json!({ "orderRef": ORDER }))]
    );
}

// [spec:trapezia:req:bankid.strategy.lifecycle+1/test]
#[tokio::test]
async fn completed_order_returns_completion_data() {
    let api = rp_api(complete("203.0.113.9", Some("moderate"))).await;
    let strategy = BankIdStrategy::new(api.config()).unwrap();
    let order = strategy
        .start_authentication(client_ip(), OrderOptions::default())
        .await
        .unwrap();

    match strategy.collect(&order, StartMode::QrCode).await.unwrap() {
        CollectOutcome::Complete(completion) => {
            assert_eq!(completion.user.personal_number, "200001012384");
            assert_eq!(completion.user.name, "Alex Johnson");
            assert_eq!(completion.risk, Some(Risk::Moderate));
        }
        other => panic!("expected a complete order, got {other:?}"),
    }
}

// [spec:trapezia:req:bankid.strategy.lifecycle+1/test]
#[tokio::test]
async fn high_risk_order_is_refused() {
    let api = rp_api(complete("192.168.1.2", Some("high"))).await;
    let strategy = BankIdStrategy::new(api.config()).unwrap();
    let order = strategy
        .start_authentication(client_ip(), OrderOptions::default())
        .await
        .unwrap();

    for mode in [StartMode::QrCode, StartMode::SameDevice] {
        assert!(matches!(
            strategy.collect(&order, mode).await,
            Err(Error::HighRisk)
        ));
    }
}

// [spec:trapezia:req:bankid.strategy.lifecycle+1/test]
#[tokio::test]
async fn same_device_order_requires_starting_ip() {
    let elsewhere = rp_api(complete("203.0.113.9", Some("low"))).await;
    let strategy = BankIdStrategy::new(elsewhere.config()).unwrap();
    let order = strategy
        .start_authentication(client_ip(), OrderOptions::default())
        .await
        .unwrap();
    assert!(matches!(
        strategy.collect(&order, StartMode::SameDevice).await,
        Err(Error::DeviceIpMismatch)
    ));
    assert!(matches!(
        strategy.collect(&order, StartMode::QrCode).await,
        Ok(CollectOutcome::Complete(_))
    ));

    let unparsable = rp_api(complete("not-an-address", Some("low"))).await;
    let strategy = BankIdStrategy::new(unparsable.config()).unwrap();
    assert!(matches!(
        strategy.collect(&order, StartMode::SameDevice).await,
        Err(Error::DeviceIpMismatch)
    ));

    let here = rp_api(complete("192.168.1.2", None)).await;
    let strategy = BankIdStrategy::new(here.config()).unwrap();
    assert!(matches!(
        strategy.collect(&order, StartMode::SameDevice).await,
        Ok(CollectOutcome::Complete(_))
    ));
    let mapped = strategy
        .start_authentication(
            "::ffff:192.168.1.2".parse().unwrap(),
            OrderOptions::default(),
        )
        .await
        .unwrap();
    assert!(matches!(
        strategy.collect(&mapped, StartMode::SameDevice).await,
        Ok(CollectOutcome::Complete(_))
    ));
}

// [spec:trapezia:req:bankid.strategy.lifecycle+1/test]
#[tokio::test]
async fn mismatched_order_ref_is_refused() {
    let mut other = complete("192.168.1.2", Some("low"));
    other["orderRef"] = json!("00000000-0000-0000-0000-000000000000");
    let api = rp_api(other).await;
    let strategy = BankIdStrategy::new(api.config()).unwrap();
    let order = strategy
        .start_authentication(client_ip(), OrderOptions::default())
        .await
        .unwrap();
    assert!(matches!(
        strategy.collect(&order, StartMode::QrCode).await,
        Err(Error::OrderRefMismatch)
    ));
}

// [spec:trapezia:req:bankid.strategy.lifecycle+1/test]
#[tokio::test]
async fn bankid_errors_are_typed() {
    let api = FakeRpApi::start(|path, _| match path {
        "auth" => Reply::json(order_response()),
        _ => Reply::status(
            StatusCode::BAD_REQUEST,
            json!({ "errorCode": "invalidParameters", "details": "No such order" }),
        ),
    })
    .await;
    let strategy = BankIdStrategy::new(api.config()).unwrap();
    let order = strategy
        .start_authentication(client_ip(), OrderOptions::default())
        .await
        .unwrap();

    match strategy.collect(&order, StartMode::QrCode).await {
        Err(Error::BankId(error @ BankIdError::Api { .. })) => {
            assert_eq!(error.api_error().unwrap().error_code, "invalidParameters");
        }
        other => panic!("expected a BankID API error, got {other:?}"),
    }
    assert!(matches!(
        strategy.cancel(&order).await,
        Err(Error::BankId(BankIdError::Api { .. }))
    ));
}

// [spec:trapezia:req:bankid.strategy.lifecycle+1/test]
#[tokio::test]
async fn cancel_names_the_order() {
    let api = rp_api(json!(null)).await;
    let strategy = BankIdStrategy::new(api.config()).unwrap();
    let order = strategy
        .start_authentication(client_ip(), OrderOptions::default())
        .await
        .unwrap();
    strategy.cancel(&order).await.unwrap();
    assert_eq!(
        api.requests()[1],
        ("cancel".to_string(), json!({ "orderRef": ORDER }))
    );
}
