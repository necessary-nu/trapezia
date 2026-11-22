#[cfg(feature = "appauth")]
pub mod appauth;
#[cfg(feature = "session")]
pub mod session;
pub mod strategy;
#[cfg(feature = "password")]
pub mod user;
#[cfg(feature = "password")]
pub mod username;

#[cfg(feature = "redis")]
pub(crate) const PREFIX: &str = "trapezia";
