pub mod appauth;
#[cfg(feature = "github")]
pub mod github;
#[cfg(feature = "passkey")]
pub mod passkey;
pub mod password;
pub mod postgres;
pub mod session;
pub mod strategy;
pub mod user;
pub mod username;
#[cfg(feature = "poem")]
pub mod web;

#[cfg(feature = "redis")]
pub(crate) const PREFIX: &str = "trapezia";
