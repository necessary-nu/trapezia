//! FoundationDB GitHub OAuth login flow and identity link stores.

use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use foundationdb::{FdbBindingError, RangeOption};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::{
    GitHubIdentity, GitHubIdentityStore, GitHubUser, GitHubUserId, IdentityError, LoginBinding,
    LoginFlowStore, NewLoginFlow, StoredLoginFlow,
};
use crate::{
    fdb::{fdb_error_to_binding, FdbError, FdbStore, SubspaceKind},
    user::{FdbUsers, NewUser, User, UserId, UserStoreTransactional},
    username::UsernameType,
};

const SWEEP_BATCH_LIMIT: usize = 500;

#[derive(Debug, thiserror::Error)]
pub enum FdbLoginFlowError {
    #[error("FoundationDB login flow store error: {0}")]
    Fdb(#[from] FdbError),

    #[error("duplicate login flow state")]
    Duplicate,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredFlowRecord {
    binding_hash: [u8; 32],
    pkce_verifier: String,
    context: Option<String>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

impl fmt::Debug for StoredFlowRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredFlowRecord")
            .field("binding_hash", &"[REDACTED]")
            .field("pkce_verifier", &"[REDACTED]")
            .field("context", &self.context)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

fn decode_flow(bytes: &[u8]) -> Result<StoredFlowRecord, FdbLoginFlowError> {
    serde_json::from_slice(bytes).map_err(|err| FdbLoginFlowError::Fdb(FdbError::Json(err)))
}

#[derive(Clone, Debug)]
pub struct FdbLoginFlows {
    store: FdbStore,
}

impl FdbLoginFlows {
    pub fn new(store: FdbStore) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &FdbStore {
        &self.store
    }
}

#[async_trait]
impl LoginFlowStore for FdbLoginFlows {
    type Error = FdbLoginFlowError;

    async fn insert_flow(&self, flow: NewLoginFlow) -> Result<(), Self::Error> {
        let keys = self.store.keys().clone();
        let primary_key = keys.github_flow_key(&flow.state_hash);
        let expiry_key = keys.expiry_key(
            SubspaceKind::GitHubFlowsByExpiry,
            flow.expires_at,
            &flow.state_hash,
        );
        let record = StoredFlowRecord {
            binding_hash: flow.binding_hash,
            pkce_verifier: flow.pkce_verifier.expose_secret().to_owned(),
            context: flow.context,
            created_at: flow.created_at,
            expires_at: flow.expires_at,
        };
        let encoded = serde_json::to_vec(&record)
            .map_err(|err| FdbLoginFlowError::Fdb(FdbError::Json(err)))?;

        self.store
            .transact::<_, _, (), FdbLoginFlowError>(move |trx, _mc| {
                let primary_key = primary_key.clone();
                let expiry_key = expiry_key.clone();
                let encoded = encoded.clone();
                async move {
                    if trx.get(&primary_key, false).await?.is_some() {
                        return Err(FdbBindingError::new_custom_error(Box::new(
                            FdbLoginFlowError::Duplicate,
                        )));
                    }
                    trx.set(&primary_key, &encoded);
                    trx.set(&expiry_key, &[]);
                    Ok(())
                }
            })
            .await
    }

    async fn take_flow(
        &self,
        state_hash: &[u8; 32],
        binding: &LoginBinding,
        now: DateTime<Utc>,
    ) -> Result<Option<StoredLoginFlow>, Self::Error> {
        let keys = self.store.keys().clone();
        let state_hash = *state_hash;
        let expected_binding = *binding.as_bytes();

        self.store
            .transact::<_, _, Option<StoredLoginFlow>, FdbLoginFlowError>(move |trx, _mc| {
                let keys = keys.clone();
                async move {
                    let primary_key = keys.github_flow_key(&state_hash);
                    let Some(raw) = trx.get(&primary_key, false).await? else {
                        return Ok(None);
                    };
                    let record = decode_flow(&raw)
                        .map_err(|err| FdbBindingError::new_custom_error(Box::new(err)))?;
                    let matches = record.expires_at > now
                        && bool::from(record.binding_hash.ct_eq(&expected_binding));
                    if !matches {
                        return Ok(None);
                    }
                    let expiry_key = keys.expiry_key(
                        SubspaceKind::GitHubFlowsByExpiry,
                        record.expires_at,
                        &state_hash,
                    );
                    trx.clear(&primary_key);
                    trx.clear(&expiry_key);
                    Ok(Some(StoredLoginFlow {
                        pkce_verifier: SecretString::from(record.pkce_verifier),
                        context: record.context,
                    }))
                }
            })
            .await
    }

    async fn clear_expired_flows(&self, now: DateTime<Utc>) -> Result<u64, Self::Error> {
        let (mut cursor, end) = self
            .store
            .keys()
            .expiry_range_through(SubspaceKind::GitHubFlowsByExpiry, now);
        let mut total_removed = 0_u64;

        loop {
            let keys = self.store.keys().clone();
            let batch_begin = cursor.clone();
            let batch_end = end.clone();

            let (removed, next_cursor) = self
                .store
                .transact::<_, _, (u64, Option<Vec<u8>>), FdbLoginFlowError>(move |trx, _mc| {
                    let keys = keys.clone();
                    let batch_begin = batch_begin.clone();
                    let batch_end = batch_end.clone();
                    async move {
                        let mut opt =
                            RangeOption::from((batch_begin.as_slice(), batch_end.as_slice()));
                        opt.limit = Some(SWEEP_BATCH_LIMIT);
                        let page = trx.get_range(&opt, 1, false).await?;
                        if page.is_empty() {
                            return Ok((0, None));
                        }
                        let has_more = page.more();
                        let exp_keys: Vec<Vec<u8>> =
                            page.iter().map(|kv| kv.key().to_vec()).collect();
                        drop(page);

                        let mut removed = 0_u64;
                        let mut last_key = Vec::new();
                        for exp_key in exp_keys {
                            last_key = exp_key.clone();
                            let Ok((_millis, state_hash)) =
                                keys.unpack_expiry_key(SubspaceKind::GitHubFlowsByExpiry, &exp_key)
                            else {
                                trx.clear(&exp_key);
                                continue;
                            };
                            let primary_key = keys.github_flow_key(&state_hash);
                            match trx.get(&primary_key, false).await? {
                                None => trx.clear(&exp_key),
                                Some(raw) => match decode_flow(&raw) {
                                    Ok(record) if record.expires_at <= now => {
                                        trx.clear(&exp_key);
                                        trx.clear(&primary_key);
                                        removed += 1;
                                    }
                                    Ok(_) => {}
                                    Err(_) => {
                                        trx.clear(&exp_key);
                                        trx.clear(&primary_key);
                                        removed += 1;
                                    }
                                },
                            }
                        }

                        let next = if has_more && !last_key.is_empty() {
                            last_key.push(0x00);
                            Some(last_key)
                        } else {
                            None
                        };
                        Ok((removed, next))
                    }
                })
                .await?;

            total_removed += removed;
            match next_cursor {
                Some(next) => cursor = next,
                None => return Ok(total_removed),
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StoredIdentityRecord {
    github_user_id: GitHubUserId,
    user_id: UserId,
    login: String,
    linked_at: DateTime<Utc>,
    last_login_at: DateTime<Utc>,
}

impl From<StoredIdentityRecord> for GitHubIdentity {
    fn from(record: StoredIdentityRecord) -> Self {
        Self {
            github_user_id: record.github_user_id,
            user_id: record.user_id,
            login: record.login,
            linked_at: record.linked_at,
            last_login_at: record.last_login_at,
        }
    }
}

fn decode_identity(bytes: &[u8]) -> Result<GitHubIdentity, IdentityError> {
    let record: StoredIdentityRecord =
        serde_json::from_slice(bytes).map_err(|err| IdentityError::Fdb(FdbError::Json(err)))?;
    Ok(record.into())
}

#[derive(Clone, Debug)]
pub struct FdbGitHubIdentities {
    store: FdbStore,
}

impl FdbGitHubIdentities {
    pub fn new(store: FdbStore) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &FdbStore {
        &self.store
    }

    /// Creates a user named after the GitHub login and links it in one FoundationDB transaction.
    /// Never adopts an existing user account.
    pub async fn provision_user<U: UsernameType>(
        &self,
        users: &FdbUsers<U>,
        github_user: &GitHubUser,
        now: DateTime<Utc>,
    ) -> Result<User<U>, IdentityError> {
        let parsed_new_user =
            NewUser::<U>::new(&github_user.login).map_err(|_| IdentityError::InvalidUsername)?;
        let keys = self.store.keys().clone();
        let users = users.clone();
        let github_user_id = github_user.id;
        let github_user = github_user.clone();

        let user: User<U> = self
            .store
            .transact::<_, _, User<U>, IdentityError>(move |mut trx, _mc| {
                let keys = keys.clone();
                let users = users.clone();
                let github_user = github_user.clone();
                let candidate = NewUser {
                    username: parsed_new_user.username.clone(),
                    meta: parsed_new_user.meta.clone(),
                    id: parsed_new_user.id,
                };
                async move {
                    let gh_key = keys.github_identity_key(github_user.id.get());
                    if trx.get(&gh_key, false).await?.is_some() {
                        return Err(FdbBindingError::new_custom_error(Box::new(
                            IdentityError::AlreadyLinked,
                        )));
                    }

                    let user = users
                        .create_user_transaction(&mut trx, candidate)
                        .await
                        .map_err(|err| match err {
                            crate::user::fdb::Error::UsernameTaken => {
                                FdbBindingError::new_custom_error(Box::new(
                                    IdentityError::UsernameTaken,
                                ))
                            }
                            crate::user::fdb::Error::Fdb(fdb) => fdb_error_to_binding(fdb),
                            _ => FdbBindingError::new_custom_error(Box::new(IdentityError::Fdb(
                                FdbError::CorruptData("unexpected user provisioning failure"),
                            ))),
                        })?;

                    let user_idx_key = keys.github_identity_by_user_key(user.id);
                    if trx.get(&user_idx_key, false).await?.is_some() {
                        return Err(FdbBindingError::new_custom_error(Box::new(
                            IdentityError::AlreadyLinked,
                        )));
                    }

                    let record = StoredIdentityRecord {
                        github_user_id: github_user.id,
                        user_id: user.id,
                        login: github_user.login.clone(),
                        linked_at: now,
                        last_login_at: now,
                    };
                    let encoded = serde_json::to_vec(&record).map_err(|err| {
                        FdbBindingError::new_custom_error(Box::new(IdentityError::Fdb(
                            FdbError::Json(err),
                        )))
                    })?;
                    trx.set(&gh_key, &encoded);
                    trx.set(&user_idx_key, &github_user.id.get().to_be_bytes());
                    Ok(user)
                }
            })
            .await?;

        tracing::info!(
            target: "trapezia::audit",
            event = "github_user_provisioned",
            user_id = %*user.id,
            github_user_id = github_user_id.get(),
        );
        Ok(user)
    }
}

#[async_trait]
impl GitHubIdentityStore for FdbGitHubIdentities {
    type Error = IdentityError;

    async fn find_by_github_id(
        &self,
        github_user_id: GitHubUserId,
    ) -> Result<Option<GitHubIdentity>, Self::Error> {
        let key = self.store.keys().github_identity_key(github_user_id.get());
        let raw: Option<Vec<u8>> = self
            .store
            .transact::<_, _, Option<Vec<u8>>, IdentityError>(move |trx, _mc| {
                let key = key.clone();
                async move { Ok(trx.get(&key, false).await?.map(|v| v.to_vec())) }
            })
            .await?;
        raw.as_deref().map(decode_identity).transpose()
    }

    async fn find_by_user(&self, user_id: UserId) -> Result<Option<GitHubIdentity>, Self::Error> {
        let keys = self.store.keys().clone();
        let idx_key = keys.github_identity_by_user_key(user_id);

        let raw: Option<Vec<u8>> = self
            .store
            .transact::<_, _, Option<Vec<u8>>, IdentityError>(move |trx, _mc| {
                let keys = keys.clone();
                let idx_key = idx_key.clone();
                async move {
                    let Some(id_bytes) = trx.get(&idx_key, false).await? else {
                        return Ok(None);
                    };
                    let id_arr: [u8; 8] = id_bytes.as_ref().try_into().map_err(|_| {
                        FdbBindingError::new_custom_error(Box::new(IdentityError::Fdb(
                            FdbError::CorruptData("invalid github user id in reverse index"),
                        )))
                    })?;
                    let gh_id = i64::from_be_bytes(id_arr);
                    let primary_key = keys.github_identity_key(gh_id);
                    Ok(trx.get(&primary_key, false).await?.map(|v| v.to_vec()))
                }
            })
            .await?;
        raw.as_deref().map(decode_identity).transpose()
    }

    async fn link(
        &self,
        user_id: UserId,
        github_user: &GitHubUser,
        at: DateTime<Utc>,
    ) -> Result<GitHubIdentity, Self::Error> {
        let keys = self.store.keys().clone();
        let github_user = github_user.clone();

        self.store
            .transact::<_, _, GitHubIdentity, IdentityError>(move |trx, _mc| {
                let keys = keys.clone();
                let github_user = github_user.clone();
                async move {
                    let gh_key = keys.github_identity_key(github_user.id.get());
                    let user_idx_key = keys.github_identity_by_user_key(user_id);
                    if trx.get(&gh_key, false).await?.is_some()
                        || trx.get(&user_idx_key, false).await?.is_some()
                    {
                        return Err(FdbBindingError::new_custom_error(Box::new(
                            IdentityError::AlreadyLinked,
                        )));
                    }

                    let record = StoredIdentityRecord {
                        github_user_id: github_user.id,
                        user_id,
                        login: github_user.login.clone(),
                        linked_at: at,
                        last_login_at: at,
                    };
                    let encoded = serde_json::to_vec(&record).map_err(|err| {
                        FdbBindingError::new_custom_error(Box::new(IdentityError::Fdb(
                            FdbError::Json(err),
                        )))
                    })?;
                    trx.set(&gh_key, &encoded);
                    trx.set(&user_idx_key, &github_user.id.get().to_be_bytes());
                    Ok(record.into())
                }
            })
            .await
    }

    async fn record_login(
        &self,
        github_user_id: GitHubUserId,
        login: &str,
        at: DateTime<Utc>,
    ) -> Result<bool, Self::Error> {
        let key = self.store.keys().github_identity_key(github_user_id.get());
        let login = login.to_owned();

        self.store
            .transact::<_, _, bool, IdentityError>(move |trx, _mc| {
                let key = key.clone();
                let login = login.clone();
                async move {
                    let Some(raw) = trx.get(&key, false).await? else {
                        return Ok(false);
                    };
                    let mut record: StoredIdentityRecord =
                        serde_json::from_slice(&raw).map_err(|err| {
                            FdbBindingError::new_custom_error(Box::new(IdentityError::Fdb(
                                FdbError::Json(err),
                            )))
                        })?;
                    record.login = login;
                    record.last_login_at = at;
                    let encoded = serde_json::to_vec(&record).map_err(|err| {
                        FdbBindingError::new_custom_error(Box::new(IdentityError::Fdb(
                            FdbError::Json(err),
                        )))
                    })?;
                    trx.set(&key, &encoded);
                    Ok(true)
                }
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    #[test]
    fn flow_record_redacts_secrets_and_round_trips() {
        let now = Utc::now();
        let record = StoredFlowRecord {
            binding_hash: [0x3c; 32],
            pkce_verifier: "super-secret-pkce-verifier-value".to_string(),
            context: Some("/dashboard".to_string()),
            created_at: now,
            expires_at: now + Duration::minutes(10),
        };
        let rendered = format!("{record:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("super-secret-pkce-verifier-value"));
        assert!(!rendered.contains("60, 60"));
        assert!(rendered.contains("/dashboard"));

        let encoded = serde_json::to_vec(&record).unwrap();
        let decoded = decode_flow(&encoded).unwrap();
        assert_eq!(decoded.pkce_verifier, "super-secret-pkce-verifier-value");
        assert_eq!(decoded.context.as_deref(), Some("/dashboard"));
    }

    #[test]
    fn identity_record_codec_round_trips() {
        let now = Utc::now();
        let gh_id = GitHubUserId::new(583231).unwrap();
        let user_id = UserId::new(uuid::Uuid::new_v4());
        let record = StoredIdentityRecord {
            github_user_id: gh_id,
            user_id,
            login: "octocat".to_string(),
            linked_at: now,
            last_login_at: now,
        };
        let encoded = serde_json::to_vec(&record).unwrap();
        let decoded = decode_identity(&encoded).unwrap();
        assert_eq!(decoded.github_user_id, gh_id);
        assert_eq!(decoded.user_id, user_id);
        assert_eq!(decoded.login, "octocat");
        assert_eq!(decoded.linked_at, now);
    }

    #[test]
    fn corrupt_github_fdb_records_return_json_error() {
        assert!(matches!(
            decode_flow(b"not-json"),
            Err(FdbLoginFlowError::Fdb(FdbError::Json(_)))
        ));
        assert!(matches!(
            decode_identity(b"not-json"),
            Err(IdentityError::Fdb(FdbError::Json(_)))
        ));
        assert_eq!(
            FdbLoginFlowError::Duplicate.to_string(),
            "duplicate login flow state"
        );
    }
}
