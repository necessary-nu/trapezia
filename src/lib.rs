pub mod appauth;
#[cfg(feature = "fdb")]
pub mod fdb;
#[cfg(feature = "github")]
pub mod github;
#[cfg(feature = "passkey")]
pub mod passkey;
pub mod password;
#[cfg(feature = "postgres")]
pub mod postgres;
pub mod session;
pub mod strategy;
pub mod user;
pub mod username;
#[cfg(feature = "poem")]
pub mod web;

#[cfg(feature = "redis")]
pub(crate) const PREFIX: &str = "trapezia";

/// Builds a TLS 1.3 `rustls::ClientConfig` backed by `aws-lc-rs` hybrid ML-KEM key exchange
/// (`X25519MLKEM768`) with server certificate verification against `roots`.
// [spec:trapezia:req:pqc.tls-hybrid-kex+1]
#[cfg(any(feature = "postgres", feature = "github"))]
pub(crate) fn pqc_client_config(
    roots: rustls::RootCertStore,
) -> Result<rustls::ClientConfig, rustls::Error> {
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth())
}
