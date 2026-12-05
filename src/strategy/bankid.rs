use async_trait::async_trait;
use bankid::config::Config;
use bankid::model::{
    AuthenticatePayload, AuthenticateResponse, CancelPayload, CollectResponse, SignPayload,
    SignResponse, UserVisibleDataFormat,
};
pub use bankid::{
    client::BankID,
    client::Error as BankIdError,
    model::{CollectPayload, CompletionData},
};
use chrono::{DateTime, Duration, Utc};
#[cfg(feature = "redis")]
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[cfg(feature = "redis")]
use crate::PREFIX;

// [spec:trapezia:def:bankid.strategy]
#[nova::newtype(serde)]
pub type Pn = String;

use crate::session::SessionBackend;

// [spec:trapezia:def:bankid.strategy]
pub struct BankIdStrategy<S: BankIdSession> {
    client: BankID,
    session_backend: S,
}

// [spec:trapezia:def:bankid.strategy]
#[async_trait]
pub trait BankIdSession: SessionBackend {
    async fn store_auth_payload(&self, payload: &BankIdAuthPayload) -> Result<(), Self::Error>;
    async fn auth_payload(&self, order_ref: &str) -> Result<BankIdAuthPayload, Self::Error>;
    async fn delete_auth_payload(&self, order_ref: &str) -> Result<(), Self::Error>;
}

// [spec:trapezia:def:bankid.strategy]
#[derive(Clone, Serialize, Deserialize)]
pub struct BankIdAuthPayload {
    pub auto_start_token: String,
    pub order_ref: String,
    pub qr_start_token: String,
    pub qr_start_secret: String,
    pub start_time: DateTime<Utc>,
}

// [spec:trapezia:req:bankid.strategy.lifecycle]
impl std::fmt::Debug for BankIdAuthPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BankIdAuthPayload")
            .field("auto_start_token", &"[REDACTED]")
            .field("order_ref", &"[REDACTED]")
            .field("qr_start_token", &"[REDACTED]")
            .field("qr_start_secret", &"[REDACTED]")
            .field("start_time", &self.start_time)
            .finish()
    }
}

// [spec:trapezia:def:bankid.strategy]
pub struct AuthError {
    pub error_code: String,
    pub details: String,
}

// [spec:trapezia:req:bankid.strategy.lifecycle]
impl TryFrom<AuthenticateResponse> for BankIdAuthPayload {
    type Error = AuthError;

    fn try_from(value: AuthenticateResponse) -> Result<Self, Self::Error> {
        match value {
            AuthenticateResponse::Success {
                auto_start_token,
                order_ref,
                qr_start_token,
                qr_start_secret,
            } => Ok(Self {
                auto_start_token,
                order_ref,
                qr_start_token,
                qr_start_secret,
                start_time: Utc::now(),
            }),
            AuthenticateResponse::Error {
                error_code,
                details,
            } => Err(AuthError {
                error_code,
                details,
            }),
        }
    }
}

// [spec:trapezia:req:bankid.strategy.lifecycle]
impl TryFrom<SignResponse> for BankIdAuthPayload {
    type Error = AuthError;

    fn try_from(value: SignResponse) -> Result<Self, Self::Error> {
        match value {
            SignResponse::Success {
                auto_start_token,
                order_ref,
                qr_start_token,
                qr_start_secret,
            } => Ok(Self {
                auto_start_token,
                order_ref,
                qr_start_token,
                qr_start_secret,
                start_time: Utc::now(),
            }),
            SignResponse::Error {
                error_code,
                details,
            } => Err(AuthError {
                error_code,
                details,
            }),
        }
    }
}

// [spec:trapezia:req:bankid.strategy.lifecycle]
#[async_trait]
#[cfg(feature = "redis")]
impl<U> BankIdSession for crate::session::redis::Backend<U>
where
    U: Clone + Serialize + DeserializeOwned + Send + Sync,
{
    async fn store_auth_payload(&self, payload: &BankIdAuthPayload) -> Result<(), Self::Error> {
        let mut conn = self.pool.get().await?;
        let start_time = Utc::now();
        let expires_at = start_time + Duration::seconds(60);

        redis::cmd("SET")
            .arg(format!("{PREFIX}/bankid/{}", payload.order_ref))
            .arg(serde_json::to_string(&payload)?)
            .arg("EXAT")
            .arg(expires_at.timestamp())
            .query_async::<_, ()>(&mut conn)
            .await?;
        Ok(())
    }

    async fn auth_payload(&self, order_ref: &str) -> Result<BankIdAuthPayload, Self::Error> {
        let mut conn = self.pool.get().await?;
        let order_ref_key = format!("{PREFIX}/bankid/{order_ref}");
        let result: Option<String> = redis::cmd("GET")
            .arg(&order_ref_key)
            .query_async(&mut conn)
            .await?;
        let Some(result) = result else {
            return Err(crate::session::redis::Error::KeyNotFound);
        };
        let payload: BankIdAuthPayload = serde_json::from_str(&result)?;
        Ok(payload)
    }

    async fn delete_auth_payload(&self, order_ref: &str) -> Result<(), Self::Error> {
        let mut conn = self.pool.get().await?;
        redis::cmd("DEL")
            .arg(format!("{PREFIX}/bankid/{order_ref}"))
            .query_async::<_, ()>(&mut conn)
            .await?;
        Ok(())
    }
}

// [spec:trapezia:syn:bankid.strategy.qr-code]
fn generate_bankid_hmac(payload: &BankIdAuthPayload) -> Result<String, Error> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let BankIdAuthPayload {
        qr_start_token,
        qr_start_secret,
        start_time,
        ..
    } = payload;

    let qr_time: chrono::Duration = Utc::now().signed_duration_since(*start_time);
    let qr_time = qr_time.num_seconds();
    if qr_time < 0 {
        // TODO: this is problematic and indicates the computer time changed.
        return Err(Error::QrCodeTimeDrift);
    }
    let qr_time = qr_time.to_string();

    let mut hmac = HmacSha256::new_from_slice(qr_start_secret.as_bytes())
        .map_err(|_| Error::InvalidQrSecret)?;
    hmac.update(qr_time.as_bytes());
    let hmac = hmac.finalize();
    let hmac = hmac.into_bytes();

    Ok(format!("bankid.{qr_start_token}.{qr_time}.{hmac:064x}"))
}

// [spec:trapezia:def:bankid.strategy]
#[derive(thiserror::Error)]
pub enum Error {
    #[error("An invalid person number was provider")]
    InvalidPn,

    #[error("BankID request failed")]
    BankIdHttp(#[source] bankid::error::Error),

    #[error("BankID returned an invalid response")]
    BankIdResponse(#[source] serde_json::Error),

    #[error("Authentication failed")]
    Failed,

    #[error("Authentication timed out")]
    TimedOut,

    #[error("Hint code is missing")]
    MissingHintCode,

    #[error("The authentication succeeded but the completion data is missing")]
    MissingData,

    #[error("No authentication payload found in session store")]
    NoAuthPayload,

    #[error("Storing payload in session store failed")]
    StorePayloadFailed,

    #[error("Time has drifted, invalidating the QR code.")]
    QrCodeTimeDrift,

    #[error("The QR secret is invalid")]
    InvalidQrSecret,

    #[error("Removing the authentication payload from the session store failed")]
    DeletePayloadFailed,
}

// [spec:trapezia:req:bankid.strategy.lifecycle]
impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl From<bankid::client::Error> for Error {
    fn from(value: bankid::client::Error) -> Self {
        match value {
            bankid::client::Error::InvalidJson(error, _) => Self::BankIdResponse(error),
            bankid::client::Error::Http(error) => Self::BankIdHttp(error),
        }
    }
}

// [spec:trapezia:def:bankid.strategy]
#[derive(Clone, Serialize)]
pub struct StartAuthResponse {
    pub order_ref: String,
    pub auto_start_token: String,
}

// [spec:trapezia:req:bankid.strategy.lifecycle]
impl std::fmt::Debug for StartAuthResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartAuthResponse")
            .field("order_ref", &"[REDACTED]")
            .field("auto_start_token", &"[REDACTED]")
            .finish()
    }
}

// [spec:trapezia:def:bankid.strategy]
#[derive(serde::Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum PollCollectResponse {
    Pending { hint_code: String },
    Complete { completion_data: CompletionData },
    Failed { hint_code: String },
    Error { code: String, details: String },
}

// [spec:trapezia:req:bankid.strategy.lifecycle]
impl std::fmt::Debug for PollCollectResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending { hint_code } => f
                .debug_struct("Pending")
                .field("hint_code", hint_code)
                .finish(),
            Self::Complete { .. } => f
                .debug_struct("Complete")
                .field("completion_data", &"[REDACTED]")
                .finish(),
            Self::Failed { hint_code } => f
                .debug_struct("Failed")
                .field("hint_code", hint_code)
                .finish(),
            Self::Error { code, .. } => f
                .debug_struct("Error")
                .field("code", code)
                .field("details", &"[REDACTED]")
                .finish(),
        }
    }
}

impl<S> BankIdStrategy<S>
where
    S: BankIdSession,
{
    // [spec:trapezia:def:bankid.strategy]
    pub fn new(session_backend: S, pem_data: &[u8]) -> Result<Self, bankid::client::InitError> {
        let identity = bankid::config::Identity::from_pem(pem_data)?;
        let config = Config::prod(identity);

        Ok(Self {
            client: BankID::new(config)?,
            session_backend,
        })
    }

    // [spec:trapezia:req:bankid.strategy.lifecycle]
    pub async fn start_signing(
        &self,
        user_visible_data: &str,
        non_user_visible_data: &str,
        ip_addr: std::net::IpAddr,
    ) -> Result<StartAuthResponse, Error> {
        use base64::{engine::general_purpose::STANDARD, Engine};

        let user_visible_data = STANDARD.encode(user_visible_data);
        let non_user_visible_data = STANDARD.encode(non_user_visible_data);

        let payload = SignPayload {
            end_user_ip: ip_addr.to_string(),
            user_visible_data,
            user_non_visible_data: Some(non_user_visible_data),
            user_visible_data_format: Some(UserVisibleDataFormat::SimpleMarkdownV1),
            requirement: None,
        };

        let response: SignResponse = self.client.sign(payload).await?;
        let response: BankIdAuthPayload =
            response.try_into().map_err(|_: AuthError| Error::Failed)?;
        self.session_backend
            .store_auth_payload(&response)
            .await
            .map_err(|_| Error::StorePayloadFailed)?;

        Ok(StartAuthResponse {
            order_ref: response.order_ref,
            auto_start_token: response.auto_start_token,
        })
    }

    // [spec:trapezia:req:bankid.strategy.lifecycle]
    pub async fn start_authentication(
        &self,
        ip_addr: std::net::IpAddr,
    ) -> Result<StartAuthResponse, Error> {
        let payload = AuthenticatePayload {
            end_user_ip: ip_addr.to_string(),
            requirement: None,
        };

        let response: AuthenticateResponse = self.client.authenticate(payload).await?;
        let response: BankIdAuthPayload =
            response.try_into().map_err(|_: AuthError| Error::Failed)?;
        self.session_backend
            .store_auth_payload(&response)
            .await
            .map_err(|_| Error::StorePayloadFailed)?;

        Ok(StartAuthResponse {
            order_ref: response.order_ref,
            auto_start_token: response.auto_start_token,
        })
    }

    // [spec:trapezia:syn:bankid.strategy.qr-code]
    pub async fn qr_code(&self, order_ref: &str) -> Result<String, Error> {
        let payload = self
            .session_backend
            .auth_payload(order_ref)
            .await
            .map_err(|_| Error::NoAuthPayload)?;
        generate_bankid_hmac(&payload)
    }

    // [spec:trapezia:req:bankid.strategy.lifecycle]
    pub async fn poll_authentication(&self, order_ref: &str) -> Result<PollCollectResponse, Error> {
        self.session_backend
            .auth_payload(order_ref)
            .await
            .map_err(|_| Error::NoAuthPayload)?;

        let result = self
            .client
            .collect(CollectPayload {
                order_ref: order_ref.to_string(),
            })
            .await;

        let collect = match result {
            Ok(x) => x,
            Err(e) => {
                match &e {
                    bankid::client::Error::InvalidJson(e, _) => {
                        tracing::error!(error=%e, "error parsing collect payload");
                    }
                    bankid::client::Error::Http(e) => {
                        tracing::error!(error=%e, "error parsing collect payload");
                    }
                }
                return Err(e.into());
            }
        };

        match collect {
            CollectResponse::Pending { hint_code, .. } => {
                Ok(PollCollectResponse::Pending { hint_code })
            }
            CollectResponse::Failed { hint_code, .. } => {
                self.client
                    .cancel(CancelPayload {
                        order_ref: order_ref.to_string(),
                    })
                    .await?;
                self.session_backend
                    .delete_auth_payload(order_ref)
                    .await
                    .map_err(|_| Error::DeletePayloadFailed)?;

                Ok(PollCollectResponse::Failed { hint_code })
            }
            CollectResponse::Complete {
                completion_data, ..
            } => {
                self.session_backend
                    .delete_auth_payload(order_ref)
                    .await
                    .map_err(|_| Error::DeletePayloadFailed)?;
                Ok(PollCollectResponse::Complete { completion_data })
            }
            CollectResponse::Error {
                error_code,
                details,
            } => Ok(PollCollectResponse::Error {
                code: error_code,
                details,
            }),
        }
    }
}
