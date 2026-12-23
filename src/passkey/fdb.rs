//! FoundationDB passkey ceremony and credential storage.

use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use foundationdb::{FdbBindingError, RangeOption};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::{
    CeremonyBinding, CeremonyKind, CeremonyStore, NewCeremony, NewPasskey, PasskeyId, PasskeyStore,
    PasskeySummary, RevocationOutcome, StoredCeremony, StoredPasskey,
};
use crate::{
    fdb::{collect_range, FdbError, FdbStore, SubspaceKind},
    user::UserId,
};

const SWEEP_BATCH_LIMIT: usize = 500;

#[derive(Debug, thiserror::Error)]
pub enum FdbPasskeyError {
    #[error("FoundationDB passkey store error: {0}")]
    Fdb(#[from] FdbError),

    #[error("duplicate ceremony token")]
    DuplicateCeremony,

    #[error("duplicate passkey id")]
    DuplicatePasskey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoredCeremonyKind {
    Registration,
    Authentication,
}

impl From<CeremonyKind> for StoredCeremonyKind {
    fn from(kind: CeremonyKind) -> Self {
        match kind {
            CeremonyKind::Registration => Self::Registration,
            CeremonyKind::Authentication => Self::Authentication,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredCeremonyRecord {
    kind: StoredCeremonyKind,
    user_id: UserId,
    binding_hash: [u8; 32],
    state_format: i16,
    state: Vec<u8>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

impl fmt::Debug for StoredCeremonyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredCeremonyRecord")
            .field("kind", &self.kind)
            .field("user_id", &self.user_id)
            .field("binding_hash", &"[REDACTED]")
            .field("state_format", &self.state_format)
            .field("state", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredPasskeyRecord {
    id: PasskeyId,
    user_id: UserId,
    credential_id: Vec<u8>,
    credential_format: i16,
    credential: Vec<u8>,
    label: Option<String>,
    created_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    row_version: i64,
}

impl fmt::Debug for StoredPasskeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPasskeyRecord")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("credential_id", &"[REDACTED]")
            .field("credential_format", &self.credential_format)
            .field("credential", &"[REDACTED]")
            .field("label", &self.label)
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .field("revoked_at", &self.revoked_at)
            .field("row_version", &self.row_version)
            .finish()
    }
}

impl StoredPasskeyRecord {
    fn from_new(passkey: NewPasskey) -> Self {
        Self {
            id: passkey.id,
            user_id: passkey.user_id,
            credential_id: passkey.credential_id,
            credential_format: passkey.credential_format,
            credential: passkey.credential,
            label: passkey.label,
            created_at: passkey.created_at,
            last_used_at: None,
            revoked_at: None,
            row_version: 0,
        }
    }

    fn into_stored(self) -> StoredPasskey {
        StoredPasskey {
            id: self.id,
            user_id: self.user_id,
            credential_id: self.credential_id,
            credential_format: self.credential_format,
            credential: self.credential,
            label: self.label,
            created_at: self.created_at,
            last_used_at: self.last_used_at,
            row_version: self.row_version,
        }
    }

    fn into_summary(self) -> PasskeySummary {
        PasskeySummary {
            id: self.id,
            label: self.label,
            created_at: self.created_at,
            last_used_at: self.last_used_at,
        }
    }
}

fn decode_ceremony(bytes: &[u8]) -> Result<StoredCeremonyRecord, FdbPasskeyError> {
    serde_json::from_slice(bytes).map_err(|err| FdbPasskeyError::Fdb(FdbError::Json(err)))
}

fn decode_passkey_record(bytes: &[u8]) -> Result<StoredPasskeyRecord, FdbPasskeyError> {
    serde_json::from_slice(bytes).map_err(|err| FdbPasskeyError::Fdb(FdbError::Json(err)))
}

#[derive(Clone, Debug)]
pub struct FdbPasskeys {
    store: FdbStore,
}

impl FdbPasskeys {
    pub fn new(store: FdbStore) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &FdbStore {
        &self.store
    }

    async fn load_user_records(
        &self,
        user_id: UserId,
    ) -> Result<Vec<StoredPasskeyRecord>, FdbPasskeyError> {
        let keys = self.store.keys().clone();
        let (begin, end) = keys.passkeys_by_user_range(user_id);

        let mut records: Vec<StoredPasskeyRecord> = self
            .store
            .transact::<_, _, Vec<StoredPasskeyRecord>, FdbPasskeyError>(move |trx, _mc| {
                let keys = keys.clone();
                let begin = begin.clone();
                let end = end.clone();
                async move {
                    let index_rows = collect_range(&trx, &begin, &end).await?;
                    let mut out = Vec::with_capacity(index_rows.len());
                    for (idx_key, _) in index_rows {
                        let (_uid, passkey_uuid) =
                            keys.unpack_passkey_by_user_key(&idx_key).map_err(|err| {
                                FdbBindingError::new_custom_error(Box::new(FdbPasskeyError::Fdb(
                                    err,
                                )))
                            })?;
                        let pk_key = keys.passkey_key(passkey_uuid);
                        if let Some(raw) = trx.get(&pk_key, false).await? {
                            let record = decode_passkey_record(&raw)
                                .map_err(|err| FdbBindingError::new_custom_error(Box::new(err)))?;
                            if record.revoked_at.is_none() && record.user_id == user_id {
                                out.push(record);
                            }
                        }
                    }
                    Ok(out)
                }
            })
            .await?;

        records.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(records)
    }
}

#[async_trait]
impl CeremonyStore for FdbPasskeys {
    type Error = FdbPasskeyError;

    async fn insert_ceremony(&self, ceremony: NewCeremony) -> Result<(), Self::Error> {
        let keys = self.store.keys().clone();
        let key = keys.passkey_ceremony_key(&ceremony.token_hash);
        let expiry_key = keys.expiry_key(
            SubspaceKind::PasskeyCeremoniesByExpiry,
            ceremony.expires_at,
            &ceremony.token_hash,
        );
        let record = StoredCeremonyRecord {
            kind: ceremony.kind.into(),
            user_id: ceremony.user_id,
            binding_hash: ceremony.binding_hash,
            state_format: ceremony.state_format,
            state: ceremony.state,
            created_at: ceremony.created_at,
            expires_at: ceremony.expires_at,
        };
        let encoded =
            serde_json::to_vec(&record).map_err(|err| FdbPasskeyError::Fdb(FdbError::Json(err)))?;

        self.store
            .transact::<_, _, (), FdbPasskeyError>(move |trx, _mc| {
                let key = key.clone();
                let expiry_key = expiry_key.clone();
                let encoded = encoded.clone();
                async move {
                    if trx.get(&key, false).await?.is_some() {
                        return Err(FdbBindingError::new_custom_error(Box::new(
                            FdbPasskeyError::DuplicateCeremony,
                        )));
                    }
                    trx.set(&key, &encoded);
                    trx.set(&expiry_key, &[]);
                    Ok(())
                }
            })
            .await
    }

    async fn take_ceremony(
        &self,
        token_hash: &[u8; 32],
        kind: CeremonyKind,
        binding: &CeremonyBinding,
        now: DateTime<Utc>,
    ) -> Result<Option<StoredCeremony>, Self::Error> {
        let keys = self.store.keys().clone();
        let token_hash = *token_hash;
        let expected_kind: StoredCeremonyKind = kind.into();
        let expected_binding = *binding.as_bytes();

        self.store
            .transact::<_, _, Option<StoredCeremony>, FdbPasskeyError>(move |trx, _mc| {
                let keys = keys.clone();
                async move {
                    let key = keys.passkey_ceremony_key(&token_hash);
                    let Some(raw) = trx.get(&key, false).await? else {
                        return Ok(None);
                    };
                    let record = decode_ceremony(&raw)
                        .map_err(|err| FdbBindingError::new_custom_error(Box::new(err)))?;
                    let matches = record.kind == expected_kind
                        && record.expires_at > now
                        && bool::from(record.binding_hash.ct_eq(&expected_binding));
                    if !matches {
                        return Ok(None);
                    }
                    let exp_key = keys.expiry_key(
                        SubspaceKind::PasskeyCeremoniesByExpiry,
                        record.expires_at,
                        &token_hash,
                    );
                    trx.clear(&key);
                    trx.clear(&exp_key);
                    Ok(Some(StoredCeremony {
                        user_id: record.user_id,
                        state_format: record.state_format,
                        state: record.state,
                    }))
                }
            })
            .await
    }

    async fn clear_expired_ceremonies(&self, now: DateTime<Utc>) -> Result<u64, Self::Error> {
        let (mut cursor, end) = self
            .store
            .keys()
            .expiry_range_through(SubspaceKind::PasskeyCeremoniesByExpiry, now);
        let mut total_removed = 0_u64;

        loop {
            let keys = self.store.keys().clone();
            let batch_begin = cursor.clone();
            let batch_end = end.clone();

            let (removed, next_cursor) = self
                .store
                .transact::<_, _, (u64, Option<Vec<u8>>), FdbPasskeyError>(move |trx, _mc| {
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
                            let Ok((_millis, token_hash)) = keys.unpack_expiry_key(
                                SubspaceKind::PasskeyCeremoniesByExpiry,
                                &exp_key,
                            ) else {
                                trx.clear(&exp_key);
                                continue;
                            };
                            let primary_key = keys.passkey_ceremony_key(&token_hash);
                            match trx.get(&primary_key, false).await? {
                                None => trx.clear(&exp_key),
                                Some(raw) => match decode_ceremony(&raw) {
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

#[async_trait]
impl PasskeyStore for FdbPasskeys {
    type Error = FdbPasskeyError;

    async fn ensure_user_handle(&self, user_id: UserId) -> Result<uuid::Uuid, Self::Error> {
        let account_key = self.store.keys().passkey_account_key(user_id);
        let candidate = uuid::Uuid::new_v4();

        self.store
            .transact::<_, _, uuid::Uuid, FdbPasskeyError>(move |trx, _mc| {
                let account_key = account_key.clone();
                async move {
                    if let Some(existing) = trx.get(&account_key, false).await? {
                        let parsed = uuid::Uuid::from_slice(&existing).map_err(|_| {
                            FdbBindingError::new_custom_error(Box::new(FdbPasskeyError::Fdb(
                                FdbError::CorruptData("invalid passkey user handle"),
                            )))
                        })?;
                        return Ok(parsed);
                    }
                    trx.set(&account_key, candidate.as_bytes());
                    Ok(candidate)
                }
            })
            .await
    }

    async fn active_passkeys(&self, user_id: UserId) -> Result<Vec<StoredPasskey>, Self::Error> {
        let records = self.load_user_records(user_id).await?;
        Ok(records
            .into_iter()
            .map(StoredPasskeyRecord::into_stored)
            .collect())
    }

    async fn active_passkey(
        &self,
        user_id: UserId,
        credential_id: &[u8],
    ) -> Result<Option<StoredPasskey>, Self::Error> {
        let records = self.load_user_records(user_id).await?;
        Ok(records
            .into_iter()
            .find(|rec| rec.credential_id.as_slice() == credential_id)
            .map(StoredPasskeyRecord::into_stored))
    }

    async fn insert_passkey(&self, passkey: NewPasskey) -> Result<(), Self::Error> {
        let pk_key = self.store.keys().passkey_key(*passkey.id);
        let idx_key = self
            .store
            .keys()
            .passkey_by_user_key(passkey.user_id, *passkey.id);
        let record = StoredPasskeyRecord::from_new(passkey);
        let encoded =
            serde_json::to_vec(&record).map_err(|err| FdbPasskeyError::Fdb(FdbError::Json(err)))?;

        self.store
            .transact::<_, _, (), FdbPasskeyError>(move |trx, _mc| {
                let pk_key = pk_key.clone();
                let idx_key = idx_key.clone();
                let encoded = encoded.clone();
                async move {
                    if trx.get(&pk_key, false).await?.is_some() {
                        return Err(FdbBindingError::new_custom_error(Box::new(
                            FdbPasskeyError::DuplicatePasskey,
                        )));
                    }
                    trx.set(&pk_key, &encoded);
                    trx.set(&idx_key, &[]);
                    Ok(())
                }
            })
            .await
    }

    async fn update_passkey(
        &self,
        id: PasskeyId,
        expected_version: i64,
        credential: &[u8],
        used_at: DateTime<Utc>,
    ) -> Result<bool, Self::Error> {
        let pk_key = self.store.keys().passkey_key(*id);
        let credential = credential.to_vec();

        self.store
            .transact::<_, _, bool, FdbPasskeyError>(move |trx, _mc| {
                let pk_key = pk_key.clone();
                let credential = credential.clone();
                async move {
                    let Some(raw) = trx.get(&pk_key, false).await? else {
                        return Ok(false);
                    };
                    let mut record = decode_passkey_record(&raw)
                        .map_err(|err| FdbBindingError::new_custom_error(Box::new(err)))?;
                    if record.revoked_at.is_some() || record.row_version != expected_version {
                        return Ok(false);
                    }
                    record.credential = credential;
                    record.last_used_at = Some(used_at);
                    record.row_version += 1;
                    let updated = serde_json::to_vec(&record).map_err(|err| {
                        FdbBindingError::new_custom_error(Box::new(FdbPasskeyError::Fdb(
                            FdbError::Json(err),
                        )))
                    })?;
                    trx.set(&pk_key, &updated);
                    Ok(true)
                }
            })
            .await
    }

    async fn list_passkeys(&self, user_id: UserId) -> Result<Vec<PasskeySummary>, Self::Error> {
        let records = self.load_user_records(user_id).await?;
        Ok(records
            .into_iter()
            .map(StoredPasskeyRecord::into_summary)
            .collect())
    }

    async fn rename_passkey(
        &self,
        user_id: UserId,
        id: PasskeyId,
        label: Option<&str>,
    ) -> Result<bool, Self::Error> {
        let pk_key = self.store.keys().passkey_key(*id);
        let label = label.map(str::to_owned);

        self.store
            .transact::<_, _, bool, FdbPasskeyError>(move |trx, _mc| {
                let pk_key = pk_key.clone();
                let label = label.clone();
                async move {
                    let Some(raw) = trx.get(&pk_key, false).await? else {
                        return Ok(false);
                    };
                    let mut record = decode_passkey_record(&raw)
                        .map_err(|err| FdbBindingError::new_custom_error(Box::new(err)))?;
                    if record.user_id != user_id || record.revoked_at.is_some() {
                        return Ok(false);
                    }
                    record.label = label;
                    let updated = serde_json::to_vec(&record).map_err(|err| {
                        FdbBindingError::new_custom_error(Box::new(FdbPasskeyError::Fdb(
                            FdbError::Json(err),
                        )))
                    })?;
                    trx.set(&pk_key, &updated);
                    Ok(true)
                }
            })
            .await
    }

    async fn revoke_passkey(
        &self,
        user_id: UserId,
        id: PasskeyId,
        revoked_at: DateTime<Utc>,
        allow_last: bool,
    ) -> Result<RevocationOutcome, Self::Error> {
        let keys = self.store.keys().clone();
        let account_key = keys.passkey_account_key(user_id);
        let (begin, end) = keys.passkeys_by_user_range(user_id);

        self.store
            .transact::<_, _, RevocationOutcome, FdbPasskeyError>(move |trx, _mc| {
                let keys = keys.clone();
                let account_key = account_key.clone();
                let begin = begin.clone();
                let end = end.clone();
                async move {
                    if trx.get(&account_key, false).await?.is_none() {
                        return Ok(RevocationOutcome::NotFound);
                    }

                    // Reading all user passkeys adds every sibling key to the FDB read conflict range,
                    // serializing concurrent revocations without needing an external lock.
                    let index_rows = collect_range(&trx, &begin, &end).await?;
                    let mut active_count = 0_usize;
                    let mut target: Option<(Vec<u8>, StoredPasskeyRecord)> = None;

                    for (idx_key, _) in index_rows {
                        let (_uid, passkey_uuid) =
                            keys.unpack_passkey_by_user_key(&idx_key).map_err(|err| {
                                FdbBindingError::new_custom_error(Box::new(FdbPasskeyError::Fdb(
                                    err,
                                )))
                            })?;
                        let pk_key = keys.passkey_key(passkey_uuid);
                        let Some(raw) = trx.get(&pk_key, false).await? else {
                            continue;
                        };
                        let record = decode_passkey_record(&raw)
                            .map_err(|err| FdbBindingError::new_custom_error(Box::new(err)))?;
                        if record.user_id == user_id && record.revoked_at.is_none() {
                            active_count += 1;
                            if record.id == id {
                                target = Some((pk_key, record));
                            }
                        }
                    }

                    let Some((target_key, mut target_record)) = target else {
                        return Ok(RevocationOutcome::NotFound);
                    };
                    if !allow_last && active_count <= 1 {
                        return Ok(RevocationOutcome::LastPasskey);
                    }

                    target_record.revoked_at = Some(revoked_at);
                    target_record.row_version += 1;
                    let updated = serde_json::to_vec(&target_record).map_err(|err| {
                        FdbBindingError::new_custom_error(Box::new(FdbPasskeyError::Fdb(
                            FdbError::Json(err),
                        )))
                    })?;
                    trx.set(&target_key, &updated);
                    Ok(RevocationOutcome::Revoked)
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
    fn ceremony_record_codec_redacts_secrets_and_round_trips() {
        let now = Utc::now();
        let record = StoredCeremonyRecord {
            kind: CeremonyKind::Registration.into(),
            user_id: UserId::new(uuid::Uuid::new_v4()),
            binding_hash: [0x5a; 32],
            state_format: 1,
            state: b"secret-webauthn-state".to_vec(),
            created_at: now,
            expires_at: now + Duration::minutes(5),
        };
        let rendered = format!("{record:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("secret-webauthn-state"));
        assert!(!rendered.contains("90, 90"));

        let encoded = serde_json::to_vec(&record).unwrap();
        let decoded = decode_ceremony(&encoded).unwrap();
        assert_eq!(decoded.kind, StoredCeremonyKind::Registration);
        assert_eq!(decoded.user_id, record.user_id);
        assert_eq!(decoded.state, b"secret-webauthn-state");
    }

    #[test]
    fn passkey_record_codec_redacts_credentials_and_converts() {
        let now = Utc::now();
        let id = PasskeyId::new(uuid::Uuid::new_v4());
        let user_id = UserId::new(uuid::Uuid::new_v4());
        let record = StoredPasskeyRecord::from_new(NewPasskey {
            id,
            user_id,
            credential_id: b"raw-cred-id".to_vec(),
            credential_format: 1,
            credential: b"raw-cred-material".to_vec(),
            label: Some("YubiKey".to_string()),
            created_at: now,
        });

        let rendered = format!("{record:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("raw-cred-id"));
        assert!(!rendered.contains("raw-cred-material"));
        assert!(rendered.contains("YubiKey"));

        let encoded = serde_json::to_vec(&record).unwrap();
        let decoded = decode_passkey_record(&encoded).unwrap();
        assert_eq!(decoded.row_version, 0);
        assert!(decoded.revoked_at.is_none());

        let stored = decoded.clone().into_stored();
        assert_eq!(stored.id, id);
        assert_eq!(stored.user_id, user_id);
        assert_eq!(stored.credential_id, b"raw-cred-id");

        let summary = decoded.into_summary();
        assert_eq!(summary.id, id);
        assert_eq!(summary.label.as_deref(), Some("YubiKey"));
        assert_eq!(summary.last_used_at, None);
    }

    #[test]
    fn invalid_passkey_json_returns_fdb_json_error() {
        assert!(matches!(
            decode_ceremony(b"corrupt"),
            Err(FdbPasskeyError::Fdb(FdbError::Json(_)))
        ));
        assert!(matches!(
            decode_passkey_record(b"corrupt"),
            Err(FdbPasskeyError::Fdb(FdbError::Json(_)))
        ));
        assert_eq!(
            FdbPasskeyError::DuplicateCeremony.to_string(),
            "duplicate ceremony token"
        );
        assert_eq!(
            FdbPasskeyError::DuplicatePasskey.to_string(),
            "duplicate passkey id"
        );
    }

    #[test]
    fn ceremony_kind_round_trips_through_serde() {
        for (kind, expected_json) in [
            (CeremonyKind::Registration, "\"registration\""),
            (CeremonyKind::Authentication, "\"authentication\""),
        ] {
            let stored = StoredCeremonyKind::from(kind);
            let json = serde_json::to_string(&stored).unwrap();
            assert_eq!(json, expected_json);
            let decoded: StoredCeremonyKind = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, stored);
        }
    }

    #[test]
    fn passkey_records_preserve_revocation_and_version_fields() {
        let now = Utc::now();
        let user_id = UserId::new(uuid::Uuid::new_v4());
        let first_id = PasskeyId::new(uuid::Uuid::from_u128(1));
        let second_id = PasskeyId::new(uuid::Uuid::from_u128(2));

        let mut first = StoredPasskeyRecord::from_new(NewPasskey {
            id: first_id,
            user_id,
            credential_id: vec![1, 2],
            credential_format: 1,
            credential: vec![3, 4],
            label: Some("Primary".to_string()),
            created_at: now,
        });
        first.last_used_at = Some(now + Duration::minutes(1));
        first.row_version = 2;

        let mut second = StoredPasskeyRecord::from_new(NewPasskey {
            id: second_id,
            user_id,
            credential_id: vec![5, 6],
            credential_format: 1,
            credential: vec![7, 8],
            label: None,
            created_at: now,
        });
        second.revoked_at = Some(now + Duration::minutes(2));

        let mut list = [second.clone(), first.clone()];
        list.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        assert_eq!(list[0].id, first_id);
        assert_eq!(list[1].id, second_id);

        let decoded_first = decode_passkey_record(&serde_json::to_vec(&first).unwrap()).unwrap();
        assert_eq!(decoded_first.row_version, 2);
        assert_eq!(decoded_first.last_used_at, Some(now + Duration::minutes(1)));
        assert!(decoded_first.revoked_at.is_none());

        let decoded_second = decode_passkey_record(&serde_json::to_vec(&second).unwrap()).unwrap();
        assert_eq!(decoded_second.revoked_at, Some(now + Duration::minutes(2)));
    }
}
