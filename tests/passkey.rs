//! Passkey ceremonies against webauthn-authenticator-rs's software authenticator.
//!
//! `SoftPasskey` cannot hold resident keys: it refuses `requireResidentKey`, finds its credentials
//! only through the request's allow list, and returns no user handle. Where a test plays a
//! discoverable credential, it hands the authenticator the credential id the way a resident-key
//! authenticator would find it, and sets the user handle such an authenticator returns. The user
//! handle is not covered by the assertion's signature, so this changes nothing the relying party
//! verifies.

use trapezia::strategy::passkey::{
    android_app_origin, Error, Passkey, PasskeyConfig, PasskeyProperties, PasskeyStrategy,
    PasskeyUser, PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Url,
    Uuid,
};
use webauthn_authenticator_rs::{
    prelude::WebauthnAuthenticator, softpasskey::SoftPasskey, AuthenticatorBackend,
};
use webauthn_rs_proto::{
    AllowCredentials, CredProps, Mediation, ResidentKeyRequirement, UserVerificationPolicy,
};

const APP: &str = "https://app.gumba.se";
const CLI: &str = "https://cli.gumba.se";

fn url(origin: &str) -> Url {
    Url::parse(origin).unwrap()
}

fn strategy() -> PasskeyStrategy {
    PasskeyStrategy::new(PasskeyConfig {
        rp_id: "gumba.se".into(),
        rp_name: Some("Gumba".into()),
        origins: vec![url(APP), url(CLI)],
        android_apps: Vec::new(),
        timeout: None,
    })
    .unwrap()
}

fn user() -> PasskeyUser<'static> {
    PasskeyUser {
        id: Uuid::new_v4(),
        name: "alex",
        display_name: "Alex Johnson",
    }
}

fn register_credential(
    strategy: &PasskeyStrategy,
    authenticator: &mut SoftPasskey,
    user: PasskeyUser<'_>,
    origin: &str,
) -> (
    RegisterPublicKeyCredential,
    trapezia::strategy::passkey::PasskeyRegistration,
) {
    let (mut options, state) = strategy.start_registration(user, &[]).unwrap();
    options
        .public_key
        .authenticator_selection
        .as_mut()
        .unwrap()
        .require_resident_key = false;
    let credential = authenticator.do_registration(url(origin), options).unwrap();
    (credential, state)
}

fn register(
    strategy: &PasskeyStrategy,
    authenticator: &mut SoftPasskey,
    user: PasskeyUser<'_>,
) -> Passkey {
    let (credential, state) = register_credential(strategy, authenticator, user, APP);
    strategy
        .finish_registration(&credential, state)
        .unwrap()
        .passkey
}

/// Asserts as a resident-key authenticator holding `passkey` for `user_id` would.
fn assert_discoverable(
    authenticator: &mut SoftPasskey,
    mut options: RequestChallengeResponse,
    origin: &str,
    passkey: &Passkey,
    user_id: Uuid,
) -> PublicKeyCredential {
    options.public_key.allow_credentials = vec![AllowCredentials {
        type_: "public-key".into(),
        id: passkey.cred_id().clone(),
        transports: None,
    }];
    let mut assertion = authenticator
        .do_authentication(url(origin), options)
        .unwrap();
    assertion.response.user_handle = Some(user_id.as_bytes().to_vec());
    assertion
}

#[test]
fn registration_asks_for_a_discoverable_user_verified_credential() {
    let strategy = strategy();
    let existing = vec![7u8; 16];
    let (options, _) = strategy
        .start_registration(user(), std::slice::from_ref(&existing))
        .unwrap();

    let selection = options.public_key.authenticator_selection.as_ref().unwrap();
    assert_eq!(
        selection.resident_key,
        Some(ResidentKeyRequirement::Required)
    );
    assert!(selection.require_resident_key);
    assert_eq!(
        selection.user_verification,
        UserVerificationPolicy::Required
    );
    assert_eq!(options.public_key.rp.id, "gumba.se");
    assert_eq!(options.public_key.rp.name, "Gumba");
    let excluded = options.public_key.exclude_credentials.as_ref().unwrap();
    assert_eq!(excluded.len(), 1);
    assert_eq!(excluded[0].id, existing);
}

#[test]
fn register_then_log_in_without_a_username() {
    let strategy = strategy();
    let mut authenticator = SoftPasskey::new(true);
    let user = user();

    let (credential, state) = register_credential(&strategy, &mut authenticator, user, APP);
    let registered = strategy.finish_registration(&credential, state).unwrap();
    assert_eq!(registered.origin, url(APP));
    assert_eq!(registered.discoverable, None);
    assert_eq!(registered.properties.counter, 0);
    let mut passkey = registered.passkey;

    let (options, state) = strategy.start_discoverable_authentication(false).unwrap();
    assert!(options.public_key.allow_credentials.is_empty());
    assert_eq!(
        options.public_key.user_verification,
        UserVerificationPolicy::Required
    );
    assert!(options.mediation.is_none());

    let assertion = assert_discoverable(&mut authenticator, options, CLI, &passkey, user.id);
    assert_eq!(
        strategy.identify(&assertion).unwrap(),
        (user.id, passkey.cred_id().clone())
    );

    let authenticated = strategy
        .finish_discoverable_authentication(&assertion, state, user.id, &passkey)
        .unwrap();
    assert_eq!(authenticated.origin, url(CLI));
    assert!(authenticated.result.user_verified());
    assert_eq!(authenticated.result.cred_id(), passkey.cred_id());
    assert_eq!(authenticated.result.counter(), 1);
    assert!(authenticated.result.needs_update());
    assert!(!authenticated.result.backup_state());

    assert_eq!(passkey.update_credential(&authenticated.result), Some(true));
    assert_eq!(PasskeyProperties::of(&passkey).counter, 1);
}

#[test]
fn conditional_mediation_is_requested_only_when_asked_for() {
    let strategy = strategy();
    let (conditional, _) = strategy.start_discoverable_authentication(true).unwrap();
    assert!(matches!(
        conditional.mediation,
        Some(Mediation::Conditional)
    ));
    let (modal, _) = strategy.start_discoverable_authentication(false).unwrap();
    assert!(modal.mediation.is_none());
}

#[test]
fn authenticate_a_known_account() {
    let strategy = strategy();
    let mut authenticator = SoftPasskey::new(true);
    let mut passkey = register(&strategy, &mut authenticator, user());

    let (options, state) = strategy
        .start_authentication(std::slice::from_ref(&passkey))
        .unwrap();
    assert_eq!(options.public_key.allow_credentials.len(), 1);
    let assertion = authenticator.do_authentication(url(APP), options).unwrap();
    let authenticated = strategy
        .finish_authentication(&assertion, state, std::slice::from_ref(&passkey))
        .unwrap();
    assert_eq!(authenticated.origin, url(APP));
    assert_eq!(authenticated.result.counter(), 1);
    passkey.update_credential(&authenticated.result);

    let (options, state) = strategy
        .start_authentication(std::slice::from_ref(&passkey))
        .unwrap();
    let assertion = authenticator.do_authentication(url(APP), options).unwrap();
    let authenticated = strategy
        .finish_authentication(&assertion, state, std::slice::from_ref(&passkey))
        .unwrap();
    assert_eq!(authenticated.result.counter(), 2);
}

#[test]
fn origins_outside_the_accepted_set_are_refused() {
    let strategy = strategy();
    let mut authenticator = SoftPasskey::new(true);
    let user = user();

    for origin in ["https://evil.gumba.se", "https://app.gumba.se:8443"] {
        let (credential, state) = register_credential(&strategy, &mut authenticator, user, origin);
        assert!(
            matches!(
                strategy.finish_registration(&credential, state),
                Err(Error::OriginNotAccepted)
            ),
            "registration from {origin} was accepted"
        );
    }

    let passkey = register(&strategy, &mut authenticator, user);
    for origin in ["https://evil.gumba.se", "https://gumba.se"] {
        let (options, state) = strategy.start_discoverable_authentication(false).unwrap();
        let assertion = assert_discoverable(&mut authenticator, options, origin, &passkey, user.id);
        assert!(
            matches!(
                strategy.finish_discoverable_authentication(&assertion, state, user.id, &passkey),
                Err(Error::OriginNotAccepted)
            ),
            "authentication from {origin} was accepted"
        );

        let (options, state) = strategy
            .start_authentication(std::slice::from_ref(&passkey))
            .unwrap();
        let assertion = authenticator
            .do_authentication(url(origin), options)
            .unwrap();
        assert!(matches!(
            strategy.finish_authentication(&assertion, state, std::slice::from_ref(&passkey)),
            Err(Error::OriginNotAccepted)
        ));
    }
}

/// The certificate digest in Google's own example of an assetlinks.json, 14:6D:E9:83:…:44:E5
/// (https://developer.android.com/training/app-links/configure-assetlinks).
const CERTIFICATE: [u8; 32] = [
    0x14, 0x6D, 0xE9, 0x83, 0xC5, 0x73, 0x06, 0x50, 0xD8, 0xEE, 0xB9, 0x95, 0x2F, 0x34, 0xFC, 0x64,
    0x16, 0xA0, 0x83, 0x42, 0xE6, 0x1D, 0xBE, 0xA8, 0x8A, 0x04, 0x96, 0xB2, 0x3F, 0xCF, 0x44, 0xE5,
];
const ANDROID: &str = "android:apk-key-hash:FG3pg8VzBlDY7rmVLzT8ZBagg0LmHb6oigSWsj_PROU";

fn strategy_naming(android_apps: Vec<[u8; 32]>) -> PasskeyStrategy {
    PasskeyStrategy::new(PasskeyConfig {
        rp_id: "gumba.se".into(),
        rp_name: None,
        origins: vec![url(APP)],
        android_apps,
        timeout: None,
    })
    .unwrap()
}

/// Asserts from an app on a phone. An app is no browser, so none of a browser's checks of the
/// origin stand before the authenticator.
fn assert_in_app(
    authenticator: &mut SoftPasskey,
    mut options: RequestChallengeResponse,
    origin: &str,
    passkey: &Passkey,
    user_id: Uuid,
) -> PublicKeyCredential {
    options.public_key.allow_credentials = vec![AllowCredentials {
        type_: "public-key".into(),
        id: passkey.cred_id().clone(),
        transports: None,
    }];
    let mut assertion =
        AuthenticatorBackend::perform_auth(authenticator, url(origin), options.public_key, 60_000)
            .unwrap();
    assertion.response.user_handle = Some(user_id.as_bytes().to_vec());
    assertion
}

#[test]
fn an_android_app_is_accepted_by_the_key_it_is_signed_with() {
    assert_eq!(android_app_origin(&CERTIFICATE).as_str(), ANDROID);
    let strategy = strategy_naming(vec![CERTIFICATE]);
    assert_eq!(strategy.origins(), [url(APP), url(ANDROID)]);
    let user = user();
    let mut authenticator = SoftPasskey::new(true);

    let (mut options, state) = strategy.start_registration(user, &[]).unwrap();
    options
        .public_key
        .authenticator_selection
        .as_mut()
        .unwrap()
        .require_resident_key = false;
    let credential = AuthenticatorBackend::perform_register(
        &mut authenticator,
        url(ANDROID),
        options.public_key,
        60_000,
    )
    .unwrap();
    let registered = strategy.finish_registration(&credential, state).unwrap();
    assert_eq!(registered.origin, url(ANDROID));
    let mut passkey = registered.passkey;

    let (options, state) = strategy.start_discoverable_authentication(false).unwrap();
    let assertion = assert_in_app(&mut authenticator, options, ANDROID, &passkey, user.id);
    let login = strategy
        .finish_discoverable_authentication(&assertion, state, user.id, &passkey)
        .unwrap();
    assert_eq!(login.origin, url(ANDROID));
    passkey.update_credential(&login.result);

    let known = std::slice::from_ref(&passkey);
    let (options, state) = strategy.start_authentication(known).unwrap();
    let assertion = assert_in_app(&mut authenticator, options, ANDROID, &passkey, user.id);
    let step_up = strategy
        .finish_authentication(&assertion, state, known)
        .unwrap();
    assert_eq!(step_up.origin, url(ANDROID));
}

#[test]
fn an_android_app_that_is_not_named_is_refused() {
    let refused = |strategy: &PasskeyStrategy, origin: &str| {
        let user = user();
        let mut authenticator = SoftPasskey::new(true);
        let passkey = register(strategy, &mut authenticator, user);
        let (options, state) = strategy.start_discoverable_authentication(false).unwrap();
        let assertion = assert_in_app(&mut authenticator, options, origin, &passkey, user.id);
        matches!(
            strategy.finish_discoverable_authentication(&assertion, state, user.id, &passkey),
            Err(Error::OriginNotAccepted)
        )
    };

    assert!(
        refused(&strategy_naming(Vec::new()), ANDROID),
        "no app is named"
    );
    let named = strategy_naming(vec![CERTIFICATE]);
    let mut neighbour = CERTIFICATE;
    neighbour[31] ^= 1;
    for stray in [
        android_app_origin(&neighbour).as_str(),
        &ANDROID.to_ascii_lowercase(),
        &format!("{ANDROID}="),
        &ANDROID[..ANDROID.len() - 1],
        &ANDROID.replace("key-hash", "key-hash-sha256"),
    ] {
        assert!(refused(&named, stray), "{stray} was accepted");
    }
}

#[test]
fn user_verification_is_required() {
    let strategy = strategy();
    let mut authenticator = SoftPasskey::new(true);
    let user = user();

    let (mut options, state) = strategy.start_registration(user, &[]).unwrap();
    let selection = options.public_key.authenticator_selection.as_mut().unwrap();
    selection.require_resident_key = false;
    selection.user_verification = UserVerificationPolicy::Discouraged_DO_NOT_USE;
    let credential = authenticator.do_registration(url(APP), options).unwrap();
    assert!(matches!(
        strategy.finish_registration(&credential, state),
        Err(Error::UserNotVerified)
    ));

    let passkey = register(&strategy, &mut authenticator, user);
    let (mut options, state) = strategy.start_discoverable_authentication(false).unwrap();
    options.public_key.user_verification = UserVerificationPolicy::Discouraged_DO_NOT_USE;
    let assertion = assert_discoverable(&mut authenticator, options, APP, &passkey, user.id);
    assert!(matches!(
        strategy.finish_discoverable_authentication(&assertion, state, user.id, &passkey),
        Err(Error::UserNotVerified)
    ));
}

#[test]
fn a_regressed_sign_counter_is_refused() {
    let strategy = strategy();
    let mut authenticator = SoftPasskey::new(true);
    let user = user();
    let mut passkey = register(&strategy, &mut authenticator, user);

    // Two ceremonies in flight; the authenticator signs the second one first, so its counter is the
    // lower.
    let (first_options, first_state) = strategy.start_discoverable_authentication(false).unwrap();
    let (second_options, second_state) = strategy.start_discoverable_authentication(false).unwrap();
    let second = assert_discoverable(&mut authenticator, second_options, APP, &passkey, user.id);
    let first = assert_discoverable(&mut authenticator, first_options, APP, &passkey, user.id);

    let authenticated = strategy
        .finish_discoverable_authentication(&first, first_state, user.id, &passkey)
        .unwrap();
    passkey.update_credential(&authenticated.result);
    assert!(matches!(
        strategy.finish_discoverable_authentication(&second, second_state, user.id, &passkey),
        Err(Error::CounterRegression)
    ));

    // webauthn-rs checks a known-account ceremony against the counter captured at its start; the
    // strategy checks it against the passkey as stored at the finish.
    let (first_options, first_state) = strategy
        .start_authentication(std::slice::from_ref(&passkey))
        .unwrap();
    let (second_options, second_state) = strategy
        .start_authentication(std::slice::from_ref(&passkey))
        .unwrap();
    let second = authenticator
        .do_authentication(url(APP), second_options)
        .unwrap();
    let first = authenticator
        .do_authentication(url(APP), first_options)
        .unwrap();

    let authenticated = strategy
        .finish_authentication(&first, first_state, std::slice::from_ref(&passkey))
        .unwrap();
    passkey.update_credential(&authenticated.result);
    assert!(matches!(
        strategy.finish_authentication(&second, second_state, std::slice::from_ref(&passkey)),
        Err(Error::CounterRegression)
    ));
}

#[test]
fn the_assertion_must_name_the_given_account_and_passkey() {
    let strategy = strategy();
    let mut authenticator = SoftPasskey::new(true);
    let user = user();
    let passkey = register(&strategy, &mut authenticator, user);
    let other = register(
        &strategy,
        &mut authenticator,
        PasskeyUser {
            id: Uuid::new_v4(),
            ..user
        },
    );

    let (options, state) = strategy.start_discoverable_authentication(false).unwrap();
    let assertion = assert_discoverable(&mut authenticator, options, APP, &passkey, user.id);
    assert!(matches!(
        strategy.finish_discoverable_authentication(
            &assertion,
            state.clone(),
            Uuid::new_v4(),
            &passkey
        ),
        Err(Error::UserHandleMismatch)
    ));
    assert!(matches!(
        strategy.finish_discoverable_authentication(&assertion, state.clone(), user.id, &other),
        Err(Error::UnknownCredential)
    ));

    let mut anonymous = assertion.clone();
    anonymous.response.user_handle = None;
    assert!(matches!(
        strategy.finish_discoverable_authentication(&anonymous, state, user.id, &passkey),
        Err(Error::MissingUserHandle)
    ));

    let (options, state) = strategy
        .start_authentication(std::slice::from_ref(&passkey))
        .unwrap();
    let assertion = authenticator.do_authentication(url(APP), options).unwrap();
    assert!(matches!(
        strategy.finish_authentication(&assertion, state, std::slice::from_ref(&other)),
        Err(Error::UnknownCredential)
    ));
}

#[test]
fn an_assertion_answers_only_its_own_challenge() {
    let strategy = strategy();
    let mut authenticator = SoftPasskey::new(true);
    let user = user();
    let passkey = register(&strategy, &mut authenticator, user);

    let (options, _) = strategy.start_discoverable_authentication(false).unwrap();
    let (_, other_state) = strategy.start_discoverable_authentication(false).unwrap();
    let assertion = assert_discoverable(&mut authenticator, options, APP, &passkey, user.id);
    assert!(matches!(
        strategy.finish_discoverable_authentication(&assertion, other_state, user.id, &passkey),
        Err(Error::ChallengeMismatch)
    ));
}

#[test]
fn a_credential_reported_as_not_discoverable_is_refused() {
    let strategy = strategy();
    let mut authenticator = SoftPasskey::new(true);

    let (mut credential, state) = register_credential(&strategy, &mut authenticator, user(), APP);
    credential.extensions.cred_props = Some(CredProps { rk: Some(false) });
    assert!(matches!(
        strategy.finish_registration(&credential, state),
        Err(Error::NotDiscoverable)
    ));

    let (mut credential, state) = register_credential(&strategy, &mut authenticator, user(), APP);
    credential.extensions.cred_props = Some(CredProps { rk: Some(true) });
    assert_eq!(
        strategy
            .finish_registration(&credential, state)
            .unwrap()
            .discoverable,
        Some(true)
    );
}
