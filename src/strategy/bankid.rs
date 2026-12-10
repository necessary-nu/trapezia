//! BankID authentication and signing over the Relying Party API v6.0.
//!
//! The strategy keeps no order state of its own. Starting an order returns a [`BankIdOrder`], which
//! the caller keeps on the server and hands back to compute QR codes, collect, and cancel.
//! `qrStartSecret` must never reach the client; [`BankIdOrder`] keeps it private and out of its
//! `Debug` output.
//!
//! Order checks applied per the BankID RP API v6.0 OpenAPI specification:
//!
//! - Every order requests `returnRisk` and refuses completed orders rated [`Risk::High`].
//! - Completed orders started via [`StartMode::SameDevice`] are refused when `device.ipAddress`
//!   cannot be parsed or differs canonically from the starting `end_user_ip` (mitigating session
//!   fixation).

use std::net::IpAddr;

use async_trait::async_trait;
use bankid::model::{
    AuthenticatePayload, CancelPayload, CollectPayload, CollectResponse, OrderResponse, SignPayload,
};
pub use bankid::{
    client::{BankID, Error as BankIdError, InitError},
    config::{Config, HeaderName, Identity, Url},
    model::{
        App, CardReader, CompletionData, Device, Requirement, Risk, StepUp, StepUpCompletion, User,
        UserVisibleDataFormat, Web,
    },
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::session::SessionBackend;

// [spec:trapezia:def:bankid.strategy+1]
#[nova::newtype(serde)]
pub type Pn = String;

// [spec:trapezia:def:bankid.strategy+1]
pub struct BankIdStrategy {
    client: BankID,
}

/// The state of one BankID order, held by the caller between calls.
// [spec:trapezia:def:bankid.strategy+1]
#[derive(Clone, Serialize, Deserialize)]
pub struct BankIdOrder {
    pub order_ref: String,
    pub auto_start_token: String,
    pub qr_start_token: String,
    qr_start_secret: String,
    /// When BankID's response to the start of the order was received; the animated QR code counts
    /// from here.
    pub start_time: DateTime<Utc>,
    pub end_user_ip: IpAddr,
}

// [spec:trapezia:req:bankid.strategy.lifecycle+1]
impl std::fmt::Debug for BankIdOrder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BankIdOrder")
            .field("order_ref", &self.order_ref)
            .field("auto_start_token", &self.auto_start_token)
            .field("qr_start_token", &self.qr_start_token)
            .field("qr_start_secret", &"[REDACTED]")
            .field("start_time", &self.start_time)
            .field("end_user_ip", &self.end_user_ip)
            .finish()
    }
}

impl BankIdOrder {
    // [spec:trapezia:def:bankid.strategy+1]
    pub fn new(response: OrderResponse, end_user_ip: IpAddr, start_time: DateTime<Utc>) -> Self {
        let OrderResponse {
            order_ref,
            auto_start_token,
            qr_start_token,
            qr_start_secret,
        } = response;
        Self {
            order_ref,
            auto_start_token,
            qr_start_token,
            qr_start_secret,
            start_time,
            end_user_ip,
        }
    }

    /// The animated QR code's content at `now`: `bankid.<qrStartToken>.<time>.<qrAuthCode>`, where
    /// `qrAuthCode` is HMAC-SHA256 keyed with `qrStartSecret` over the whole seconds since the
    /// order started. BankID asks that the code is regenerated every second rather than in advance.
    // [spec:trapezia:syn:bankid.strategy.qr-code+1]
    pub fn qr_data(&self, now: DateTime<Utc>) -> Result<String, Error> {
        use std::fmt::Write;

        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;

        let qr_time = now.signed_duration_since(self.start_time).num_seconds();
        if qr_time < 0 {
            return Err(Error::QrCodeTimeDrift);
        }
        let qr_time = qr_time.to_string();

        let mut hmac = Hmac::<Sha256>::new_from_slice(self.qr_start_secret.as_bytes())
            .expect("HMAC accepts keys of any length");
        hmac.update(qr_time.as_bytes());
        let mut code = String::with_capacity(64);
        for byte in hmac.finalize().into_bytes() {
            write!(code, "{byte:02x}").expect("writing to a String");
        }

        Ok(format!("bankid.{}.{qr_time}.{code}", self.qr_start_token))
    }
}

/// How the user's BankID app was reached for an order.
// [spec:trapezia:def:bankid.strategy+1]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StartMode {
    /// The app was launched on the device the order was started from, with the autostart token.
    SameDevice,
    /// The app scanned the animated QR code, typically on another device.
    QrCode,
}

/// Optional parts of an order. `user_visible_data` is plain text, encoded by the strategy; a
/// signing order requires it.
// [spec:trapezia:def:bankid.strategy+1]
#[derive(Clone, Debug, Default)]
pub struct OrderOptions {
    pub user_visible_data: Option<String>,
    pub user_visible_data_format: Option<UserVisibleDataFormat>,
    pub user_non_visible_data: Option<Vec<u8>>,
    pub requirement: Option<Requirement>,
    pub return_url: Option<String>,
    pub app: Option<App>,
    pub web: Option<Web>,
}

// [spec:trapezia:def:bankid.strategy+1]
#[derive(Debug, Clone)]
pub enum CollectOutcome {
    /// Collect again in two seconds; `hint_code` tells the user what is happening.
    Pending { hint_code: String },
    /// The order failed. This is final: do not collect it again.
    Failed { hint_code: String },
    /// The order completed and passed risk and device IP verification.
    Complete(Box<CompletionData>),
}

// [spec:trapezia:def:bankid.strategy+1]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Could not build the BankID client")]
    Init(#[from] InitError),

    #[error("An error occurred with BankID: {0}")]
    BankId(#[from] BankIdError),

    #[error("A signing order needs user visible data")]
    MissingUserVisibleData,

    #[error("BankID answered collect for a different order")]
    OrderRefMismatch,

    #[error("BankID rated the order's risk high")]
    HighRisk,

    #[error("The order was started on this device but completed from another address")]
    DeviceIpMismatch,

    #[error("Time has drifted, invalidating the QR code.")]
    QrCodeTimeDrift,
}

// [spec:trapezia:def:bankid.strategy+1]
#[async_trait]
pub trait BankIdSession: SessionBackend {
    async fn store_auth_payload(&self, payload: &BankIdOrder) -> Result<(), Self::Error>;
    async fn auth_payload(&self, order_ref: &str) -> Result<BankIdOrder, Self::Error>;
    async fn delete_auth_payload(&self, order_ref: &str) -> Result<(), Self::Error>;
}

// [spec:trapezia:req:bankid.strategy.lifecycle+1]
#[cfg(feature = "redis")]
#[async_trait]
impl<U> BankIdSession for crate::session::redis::Backend<U>
where
    U: Clone + Serialize + serde::de::DeserializeOwned + Send + Sync,
{
    async fn store_auth_payload(&self, payload: &BankIdOrder) -> Result<(), Self::Error> {
        let mut conn = self.pool.get().await?;
        let expires_at = Utc::now() + chrono::Duration::seconds(60);

        redis::cmd("SET")
            .arg(format!("{}/bankid/{}", crate::PREFIX, payload.order_ref))
            .arg(serde_json::to_string(&payload)?)
            .arg("EXAT")
            .arg(expires_at.timestamp())
            .query_async::<_, ()>(&mut conn)
            .await?;
        Ok(())
    }

    async fn auth_payload(&self, order_ref: &str) -> Result<BankIdOrder, Self::Error> {
        let mut conn = self.pool.get().await?;
        let order_ref_key = format!("{}/bankid/{order_ref}", crate::PREFIX);
        let result: Option<String> = redis::cmd("GET")
            .arg(&order_ref_key)
            .query_async(&mut conn)
            .await?;
        let Some(result) = result else {
            return Err(crate::session::redis::Error::KeyNotFound);
        };
        Ok(serde_json::from_str(&result)?)
    }

    async fn delete_auth_payload(&self, order_ref: &str) -> Result<(), Self::Error> {
        let mut conn = self.pool.get().await?;
        redis::cmd("DEL")
            .arg(format!("{}/bankid/{order_ref}", crate::PREFIX))
            .query_async::<_, ()>(&mut conn)
            .await?;
        Ok(())
    }
}

impl BankIdStrategy {
    /// Builds the strategy from the RP API endpoint, its trust anchor, and the relying party's
    /// client identity in `config`. [`Config::prod`] and [`Config::test`] hold BankID's published
    /// environments.
    ///
    /// Installs `rustls::crypto::aws_lc_rs::default_provider()` (with hybrid post-quantum key
    /// exchange preferred) as the process default when no rustls `CryptoProvider` is installed yet.
    // [spec:trapezia:def:bankid.strategy+1]
    // [spec:trapezia:req:bankid.strategy.lifecycle+1]
    pub fn new(config: Config) -> Result<Self, Error> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        Ok(Self::from_client(BankID::new(config)?))
    }

    // [spec:trapezia:def:bankid.strategy+1]
    pub fn from_client(client: BankID) -> Self {
        Self { client }
    }

    // [spec:trapezia:req:bankid.strategy.lifecycle+1]
    pub async fn start_authentication(
        &self,
        end_user_ip: IpAddr,
        options: OrderOptions,
    ) -> Result<BankIdOrder, Error> {
        let payload = AuthenticatePayload {
            end_user_ip: end_user_ip.to_string(),
            requirement: options.requirement,
            user_visible_data: options.user_visible_data.map(|text| STANDARD.encode(text)),
            user_non_visible_data: options
                .user_non_visible_data
                .map(|data| STANDARD.encode(data)),
            user_visible_data_format: options.user_visible_data_format,
            return_url: options.return_url,
            return_risk: Some(true),
            app: options.app,
            web: options.web,
        };

        let response = self.client.authenticate(payload).await?;
        Ok(BankIdOrder::new(response, end_user_ip, Utc::now()))
    }

    // [spec:trapezia:req:bankid.strategy.lifecycle+1]
    pub async fn start_signing(
        &self,
        end_user_ip: IpAddr,
        options: OrderOptions,
    ) -> Result<BankIdOrder, Error> {
        let user_visible_data = options
            .user_visible_data
            .ok_or(Error::MissingUserVisibleData)?;
        let payload = SignPayload {
            end_user_ip: end_user_ip.to_string(),
            user_visible_data: STANDARD.encode(user_visible_data),
            user_non_visible_data: options
                .user_non_visible_data
                .map(|data| STANDARD.encode(data)),
            user_visible_data_format: options.user_visible_data_format,
            requirement: options.requirement,
            return_url: options.return_url,
            return_risk: Some(true),
            app: options.app,
            web: options.web,
        };

        let response = self.client.sign(payload).await?;
        Ok(BankIdOrder::new(response, end_user_ip, Utc::now()))
    }

    /// Collects the order. A completed order is returned only when it passes the risk and
    /// same-device address checks; otherwise the refusal is returned as an error.
    // [spec:trapezia:req:bankid.strategy.lifecycle+1]
    pub async fn collect(
        &self,
        order: &BankIdOrder,
        mode: StartMode,
    ) -> Result<CollectOutcome, Error> {
        let response = self
            .client
            .collect(CollectPayload {
                order_ref: order.order_ref.clone(),
            })
            .await?;

        let (order_ref, outcome) = match response {
            CollectResponse::Pending {
                order_ref,
                hint_code,
            } => (order_ref, CollectOutcome::Pending { hint_code }),
            CollectResponse::Failed {
                order_ref,
                hint_code,
            } => (order_ref, CollectOutcome::Failed { hint_code }),
            CollectResponse::Complete {
                order_ref,
                completion_data,
            } => {
                check_completion(order, mode, &completion_data)?;
                (
                    order_ref,
                    CollectOutcome::Complete(Box::new(completion_data)),
                )
            }
        };

        if order_ref != order.order_ref {
            return Err(Error::OrderRefMismatch);
        }
        Ok(outcome)
    }

    // [spec:trapezia:req:bankid.strategy.lifecycle+1]
    pub async fn cancel(&self, order: &BankIdOrder) -> Result<(), Error> {
        self.client
            .cancel(CancelPayload {
                order_ref: order.order_ref.clone(),
            })
            .await?;
        Ok(())
    }
}

// [spec:trapezia:req:bankid.strategy.lifecycle+1]
fn check_completion(
    order: &BankIdOrder,
    mode: StartMode,
    completion: &CompletionData,
) -> Result<(), Error> {
    if completion.risk == Some(Risk::High) {
        return Err(Error::HighRisk);
    }

    if mode == StartMode::SameDevice {
        let device_ip = completion
            .device
            .ip_address
            .parse::<IpAddr>()
            .map(|ip| ip.to_canonical());
        if device_ip != Ok(order.end_user_ip.to_canonical()) {
            return Err(Error::DeviceIpMismatch);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(start_time: DateTime<Utc>) -> BankIdOrder {
        BankIdOrder::new(
            OrderResponse {
                order_ref: "131daac9-16c6-4618-beb0-365768f37288".into(),
                auto_start_token: "7c40b5c9-fa74-49cf-b98c-bfe651f9a7c6".into(),
                qr_start_token: "67df3917-fa0d-44e5-b327-edcc928297f8".into(),
                qr_start_secret: "d28db9a7-4cde-429e-a983-359be676944c".into(),
            },
            "192.168.1.2".parse().unwrap(),
            start_time,
        )
    }

    // Official BankID QR test vector from https://developers.bankid.com/how-to-guides/qr-code
    // [spec:trapezia:syn:bankid.strategy.qr-code+1/test]
    #[test]
    fn qr_data_matches_bankids_published_example() {
        let start = DateTime::parse_from_rfc3339("2026-11-22T12:00:00Z")
            .unwrap()
            .to_utc();
        let order = order(start);
        let at = |ms| {
            order
                .qr_data(start + chrono::Duration::milliseconds(ms))
                .unwrap()
        };

        assert_eq!(
            at(0),
            "bankid.67df3917-fa0d-44e5-b327-edcc928297f8.0.dc69358e712458a66a7525beef148ae8526b1c71610eff2c16cdffb4cdac9bf8"
        );
        assert_eq!(at(999), at(0));
        assert_eq!(
            at(1_000),
            "bankid.67df3917-fa0d-44e5-b327-edcc928297f8.1.949d559bf23403952a94d103e67743126381eda00f0b3cbddbf7c96b1adcbce2"
        );
        assert_eq!(
            at(2_500),
            "bankid.67df3917-fa0d-44e5-b327-edcc928297f8.2.a9e5ec59cb4eee4ef4117150abc58fad7a85439a6a96ccbecc3668b41795b3f3"
        );
        assert!(matches!(
            order.qr_data(start - chrono::Duration::seconds(1)),
            Err(Error::QrCodeTimeDrift)
        ));
    }

    // [spec:trapezia:req:bankid.strategy.lifecycle+1/test]
    #[test]
    fn qr_secret_redacted_in_debug() {
        let order = order(Utc::now());
        let rendered = format!("{order:?}");
        assert!(!rendered.contains("d28db9a7"));
        assert!(rendered.contains("[REDACTED]"));
    }
}
