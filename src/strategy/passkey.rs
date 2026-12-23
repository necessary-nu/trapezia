//! Passkey registration and authentication over WebAuthn, through webauthn-rs.
//!
//! The strategy keeps no ceremony state. Each `start_*` returns the options for the client together
//! with the ceremony's state, which the caller keeps on the server and hands to the matching
//! `finish_*`, which consumes it. webauthn-rs makes that state impossible to serialise, because a
//! client holding it could replay a ceremony.
//!
//! Every credential is registered as discoverable with user verification required, and every
//! assertion must carry user verification. Origins are matched exactly: no subdomain or any-port
//! matching. An Android app is matched by the key it is signed with, and only when it is named.

use std::time::Duration;

use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
pub use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, CredentialID, DiscoverableAuthentication,
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse, Url, Uuid, WebauthnError,
};
use webauthn_rs::prelude::{Credential, Webauthn, WebauthnBuilder};
pub use webauthn_rs_proto::AuthenticatorTransport;
use webauthn_rs_proto::ResidentKeyRequirement;

/// The relying party.
#[derive(Debug, Clone)]
pub struct PasskeyConfig {
    /// The RP ID that credentials are bound to. Changing it orphans every credential registered
    /// under it.
    pub rp_id: String,
    /// Shown to the user by some authenticators. Defaults to the RP ID.
    pub rp_name: Option<String>,
    /// Every origin a client may make a ceremony from. Each must be `https` (or `http` on
    /// `localhost`), with a host that is the RP ID or a subdomain of it.
    pub origins: Vec<Url>,
    /// Every Android app that may make a ceremony, each by the SHA-256 digest of the certificate it
    /// is signed with. Such an app states [`android_app_origin`] and no web origin. `origins` takes
    /// none of these.
    pub android_apps: Vec<[u8; 32]>,
    /// How long the client and the authenticator have to complete a ceremony. Defaults to
    /// webauthn-rs's five minutes.
    pub timeout: Option<Duration>,
}

/// The origin Android's Credential Manager states for an app: `android:apk-key-hash:` and the
/// SHA-256 digest of its signing certificate, in base64url without padding
/// (https://developer.android.com/identity/passkeys/create-passkeys, retrieved 2026-12-23).
pub fn android_app_origin(certificate: &[u8; 32]) -> Url {
    let digest = BASE64_URL_SAFE_NO_PAD.encode(certificate);
    Url::parse(&format!("android:apk-key-hash:{digest}"))
        .expect("a scheme and characters a path takes as they are")
}

/// The account a passkey is registered for. `id` becomes the credential's user handle, which a
/// discoverable credential returns at every authentication; `name` and `display_name` may be stored
/// by the authenticator and shown when the user picks a passkey.
#[derive(Debug, Clone, Copy)]
pub struct PasskeyUser<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub display_name: &'a str,
}

/// The properties of a stored passkey that change over its life.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyProperties {
    pub counter: u32,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub transports: Option<Vec<AuthenticatorTransport>>,
}

impl PasskeyProperties {
    pub fn of(passkey: &Passkey) -> Self {
        let credential = Credential::from(passkey.clone());
        Self {
            counter: credential.counter,
            backup_eligible: credential.backup_eligible,
            backup_state: credential.backup_state,
            transports: credential.transports,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RegisteredPasskey {
    pub passkey: Passkey,
    pub properties: PasskeyProperties,
    /// The accepted origin the registration was made from.
    pub origin: Url,
    /// Whether the client reported creating a discoverable credential (the `credProps` extension).
    /// `None` when it did not say; a client that reports a non-discoverable credential is refused.
    pub discoverable: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct Authenticated {
    /// The sign counter, user verification and backup state of the assertion. Apply it to the
    /// stored passkey with [`Passkey::update_credential`].
    pub result: AuthenticationResult,
    /// The accepted origin the assertion was made from.
    pub origin: Url,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("No origin was configured")]
    NoOrigins,

    #[error("The origin {origin} is not accepted: {reason}")]
    InvalidOrigin { origin: Url, reason: &'static str },

    #[error("The client's origin is not one of the accepted origins")]
    OriginNotAccepted,

    #[error("The response does not answer this ceremony's challenge")]
    ChallengeMismatch,

    #[error("The authenticator did not verify the user")]
    UserNotVerified,

    #[error("The client reported creating a credential that is not discoverable")]
    NotDiscoverable,

    #[error("The credential is not one of the passkeys given")]
    UnknownCredential,

    #[error("The assertion carries no usable user handle")]
    MissingUserHandle,

    #[error("The assertion's user handle names another account")]
    UserHandleMismatch,

    #[error("The sign counter did not increase, which may mean the credential was cloned")]
    CounterRegression,

    #[error("The client data could not be read")]
    MalformedClientData,

    #[error("WebAuthn verification failed: {0}")]
    Webauthn(WebauthnError),
}

impl From<WebauthnError> for Error {
    fn from(error: WebauthnError) -> Self {
        match error {
            WebauthnError::InvalidRPOrigin => Error::OriginNotAccepted,
            WebauthnError::MismatchedChallenge => Error::ChallengeMismatch,
            WebauthnError::UserNotVerified => Error::UserNotVerified,
            WebauthnError::CredentialNotFound => Error::UnknownCredential,
            WebauthnError::InvalidUserUniqueId => Error::MissingUserHandle,
            WebauthnError::CredentialPossibleCompromise => Error::CounterRegression,
            other => Error::Webauthn(other),
        }
    }
}

pub struct PasskeyStrategy {
    webauthn: Webauthn,
    rp_id: String,
    origins: Vec<Url>,
}

impl PasskeyStrategy {
    pub fn new(config: PasskeyConfig) -> Result<Self, Error> {
        let PasskeyConfig {
            rp_id,
            rp_name,
            mut origins,
            android_apps,
            timeout,
        } = config;

        let (first, rest) = origins.split_first().ok_or(Error::NoOrigins)?;
        for origin in &origins {
            check_origin(&rp_id, origin)?;
        }
        let apps: Vec<Url> = android_apps.iter().map(android_app_origin).collect();

        let mut builder = WebauthnBuilder::new(&rp_id, first)?
            .allow_subdomains(false)
            .allow_any_port(false);
        for origin in rest.iter().chain(&apps) {
            builder = builder.append_allowed_origin(origin);
        }
        if let Some(rp_name) = rp_name.as_deref() {
            builder = builder.rp_name(rp_name);
        }
        if let Some(timeout) = timeout {
            builder = builder.timeout(timeout);
        }
        let webauthn = builder.build()?;
        origins.extend(apps);

        Ok(Self {
            webauthn,
            rp_id,
            origins,
        })
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Every accepted origin, the web's first and then the Android apps'.
    pub fn origins(&self) -> &[Url] {
        &self.origins
    }

    /// Starts registering a discoverable passkey for `user`, excluding the credentials in
    /// `exclude`, which should be every credential the account already holds.
    pub fn start_registration(
        &self,
        user: PasskeyUser<'_>,
        exclude: &[CredentialID],
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), Error> {
        let exclude = (!exclude.is_empty()).then(|| exclude.to_vec());
        let (mut options, state) = self.webauthn.start_passkey_registration(
            user.id,
            user.name,
            user.display_name,
            exclude,
        )?;

        // webauthn-rs's passkey registration discourages resident keys, to spare the storage of
        // older security keys. A usernameless login needs the credential to be discoverable, so it
        // is required here. The registration state does not depend on this choice.
        let selection = options
            .public_key
            .authenticator_selection
            .get_or_insert_default();
        selection.resident_key = Some(ResidentKeyRequirement::Required);
        selection.require_resident_key = true;

        Ok((options, state))
    }

    pub fn finish_registration(
        &self,
        credential: &RegisterPublicKeyCredential,
        state: PasskeyRegistration,
    ) -> Result<RegisteredPasskey, Error> {
        let passkey = self
            .webauthn
            .finish_passkey_registration(credential, &state)?;
        let origin = self.accepted_origin(&credential.response.client_data_json)?;

        let discoverable = credential
            .extensions
            .cred_props
            .as_ref()
            .and_then(|props| props.rk);
        if discoverable == Some(false) {
            return Err(Error::NotDiscoverable);
        }

        Ok(RegisteredPasskey {
            properties: PasskeyProperties::of(&passkey),
            passkey,
            origin,
            discoverable,
        })
    }

    /// Starts a usernameless login: the request names no credential, and the authenticator offers
    /// the user the discoverable credentials it holds for the RP ID. With `conditional`, the
    /// request asks a browser for conditional mediation (passkey autofill); without it, the request
    /// is an ordinary one, as a CTAP2 client or a modal browser prompt makes it.
    pub fn start_discoverable_authentication(
        &self,
        conditional: bool,
    ) -> Result<(RequestChallengeResponse, DiscoverableAuthentication), Error> {
        let (mut options, state) = self.webauthn.start_discoverable_authentication()?;
        if !conditional {
            options.mediation = None;
        }
        Ok((options, state))
    }

    /// The user handle and credential id a discoverable assertion names, so the caller can find the
    /// passkey to finish with. Nothing here is verified yet.
    pub fn identify(
        &self,
        credential: &PublicKeyCredential,
    ) -> Result<(Uuid, CredentialID), Error> {
        let (user_id, credential_id) = self
            .webauthn
            .identify_discoverable_authentication(credential)?;
        Ok((user_id, credential_id.to_vec()))
    }

    /// Finishes a usernameless login against `passkey`, the stored passkey of the account `user_id`
    /// whose credential id the assertion names. The sign counter is checked against `passkey`'s.
    pub fn finish_discoverable_authentication(
        &self,
        credential: &PublicKeyCredential,
        state: DiscoverableAuthentication,
        user_id: Uuid,
        passkey: &Passkey,
    ) -> Result<Authenticated, Error> {
        let (handle, credential_id) = self.identify(credential)?;
        if handle != user_id {
            return Err(Error::UserHandleMismatch);
        }
        if credential_id != *passkey.cred_id() {
            return Err(Error::UnknownCredential);
        }

        let result = self
            .webauthn
            .finish_discoverable_authentication_v2(credential, state, passkey)?;
        self.authenticated(credential, result)
    }

    /// Starts an authentication limited to `passkeys`, such as a step-up by an account that is
    /// already known.
    pub fn start_authentication(
        &self,
        passkeys: &[Passkey],
    ) -> Result<(RequestChallengeResponse, PasskeyAuthentication), Error> {
        Ok(self.webauthn.start_passkey_authentication(passkeys)?)
    }

    /// Finishes an authentication started with
    /// [`start_authentication`](Self::start_authentication). `passkeys` are the account's passkeys
    /// as stored now: the credential must still be among them, and the sign counter is checked
    /// against its current value, not the one captured when the ceremony started.
    pub fn finish_authentication(
        &self,
        credential: &PublicKeyCredential,
        state: PasskeyAuthentication,
        passkeys: &[Passkey],
    ) -> Result<Authenticated, Error> {
        let result = self
            .webauthn
            .finish_passkey_authentication(credential, &state)?;

        let current = passkeys
            .iter()
            .find(|passkey| passkey.cred_id() == result.cred_id())
            .ok_or(Error::UnknownCredential)?;
        let stored = PasskeyProperties::of(current).counter;
        if (result.counter() > 0 || stored > 0) && result.counter() <= stored {
            return Err(Error::CounterRegression);
        }

        self.authenticated(credential, result)
    }

    fn authenticated(
        &self,
        credential: &PublicKeyCredential,
        result: AuthenticationResult,
    ) -> Result<Authenticated, Error> {
        if !result.user_verified() {
            return Err(Error::UserNotVerified);
        }
        let origin = self.accepted_origin(&credential.response.client_data_json)?;
        Ok(Authenticated { result, origin })
    }

    fn accepted_origin(&self, client_data_json: &[u8]) -> Result<Url, Error> {
        #[derive(Deserialize)]
        struct ClientData {
            origin: Url,
        }

        let client_data: ClientData =
            serde_json::from_slice(client_data_json).map_err(|_| Error::MalformedClientData)?;
        self.origins
            .iter()
            .find(|accepted| {
                // `Url::origin` of an app's is opaque, which equals nothing, itself included.
                **accepted == client_data.origin || accepted.origin() == client_data.origin.origin()
            })
            .cloned()
            .ok_or(Error::OriginNotAccepted)
    }
}

fn check_origin(rp_id: &str, origin: &Url) -> Result<(), Error> {
    let invalid = |reason| {
        Err(Error::InvalidOrigin {
            origin: origin.clone(),
            reason,
        })
    };

    if !origin.username().is_empty()
        || origin.password().is_some()
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
    {
        return invalid("an origin is a scheme, a host and a port only");
    }

    let Some(host) = origin.domain() else {
        return invalid("the host must be a domain name");
    };
    let secure = match origin.scheme() {
        "https" => true,
        "http" => host == "localhost",
        _ => false,
    };
    if !secure {
        return invalid("the scheme must be https, or http on localhost");
    }
    if host != rp_id && !host.ends_with(&format!(".{rp_id}")) {
        return invalid("the host must be the RP ID or a subdomain of it");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(origins: &[&str]) -> PasskeyConfig {
        PasskeyConfig {
            rp_id: "gumba.se".into(),
            rp_name: Some("Gumba".into()),
            origins: origins
                .iter()
                .map(|origin| Url::parse(origin).unwrap())
                .collect(),
            android_apps: Vec::new(),
            timeout: None,
        }
    }

    #[test]
    fn accepts_the_shell_and_cli_origins() {
        let strategy =
            PasskeyStrategy::new(config(&["https://app.gumba.se", "https://cli.gumba.se"]))
                .unwrap();
        assert_eq!(strategy.rp_id(), "gumba.se");
        assert_eq!(strategy.origins().len(), 2);
    }

    #[test]
    fn refuses_origins_outside_the_rp_id() {
        for origin in [
            "https://gumba.example",
            "https://notgumba.se",
            "http://app.gumba.se",
            "https://app.gumba.se/login",
            "https://user@app.gumba.se",
            "android:apk-key-hash:FG3pg8VzBlDY7rmVLzT8ZBagg0LmHb6oigSWsj_PROU",
        ] {
            let result = PasskeyStrategy::new(config(&["https://app.gumba.se", origin]));
            assert!(
                matches!(result, Err(Error::InvalidOrigin { .. })),
                "{origin} was accepted"
            );
        }
        assert!(matches!(
            PasskeyStrategy::new(config(&[])),
            Err(Error::NoOrigins)
        ));
    }

    #[test]
    fn allows_http_on_localhost_only() {
        let localhost = PasskeyConfig {
            rp_id: "localhost".into(),
            rp_name: None,
            origins: vec![Url::parse("http://localhost:8080").unwrap()],
            android_apps: Vec::new(),
            timeout: None,
        };
        PasskeyStrategy::new(localhost).unwrap();
    }
}
