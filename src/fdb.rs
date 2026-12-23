//! FoundationDB subspace layout, tuple encoding, and transactional store wrapper.

use std::{fmt, future::Future, sync::Arc};

use chrono::{DateTime, Utc};
pub use foundationdb;
pub use foundationdb::tuple::Subspace;
use foundationdb::{Database, FdbBindingError, MaybeCommitted, RangeOption, RetryableTransaction};
use sha2::{Digest, Sha256};

use crate::user::UserId;

pub const DEFAULT_PREFIX: &str = "trapezia";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SubspaceKind {
    Sessions,
    SessionsByExpiry,
    Users,
    UsersByUsername,
    Passwords,
    PasskeyAccounts,
    Passkeys,
    PasskeysByUser,
    PasskeyCeremonies,
    PasskeyCeremoniesByExpiry,
    GitHubFlows,
    GitHubFlowsByExpiry,
    GitHubIdentities,
    GitHubIdentitiesByUser,
}

impl SubspaceKind {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Sessions => "sessions",
            Self::SessionsByExpiry => "sessions_exp",
            Self::Users => "users",
            Self::UsersByUsername => "users_by_name",
            Self::Passwords => "passwords",
            Self::PasskeyAccounts => "passkey_accounts",
            Self::Passkeys => "passkeys",
            Self::PasskeysByUser => "passkeys_by_user",
            Self::PasskeyCeremonies => "passkey_ceremonies",
            Self::PasskeyCeremoniesByExpiry => "passkey_ceremonies_exp",
            Self::GitHubFlows => "github_flows",
            Self::GitHubFlowsByExpiry => "github_flows_exp",
            Self::GitHubIdentities => "github_identities",
            Self::GitHubIdentitiesByUser => "github_identities_by_user",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FdbError {
    #[error("FoundationDB error: {0}")]
    Fdb(#[from] foundationdb::FdbError),

    #[error("FoundationDB binding error: {0}")]
    Binding(#[from] FdbBindingError),

    #[error("FoundationDB tuple decoding error: {0}")]
    Tuple(#[from] foundationdb::tuple::PackError),

    #[error("JSON encoding or decoding failed: {0}")]
    Json(#[from] serde_json::Error),

    #[error("corrupt stored record: {0}")]
    CorruptData(&'static str),
}

/// Computes the 32-byte SHA-256 digest used to key bearer secrets without storing raw tokens.
pub fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// Flipping the sign bit preserves signed chronological order under unsigned bytewise comparison.
pub fn encode_i64_be_ordered(value: i64) -> [u8; 8] {
    let flipped = (value as u64) ^ (1_u64 << 63);
    flipped.to_be_bytes()
}

pub fn decode_i64_be_ordered(bytes: &[u8; 8]) -> i64 {
    let raw = u64::from_be_bytes(*bytes);
    (raw ^ (1_u64 << 63)) as i64
}

#[derive(Clone)]
pub struct KeySpace {
    root: Subspace,
}

impl fmt::Debug for KeySpace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySpace")
            .field("prefix_len", &self.root.bytes().len())
            .finish()
    }
}

impl KeySpace {
    pub fn new(prefix: impl AsRef<str>) -> Self {
        let root = Subspace::all().subspace(&(prefix.as_ref(),));
        Self { root }
    }

    pub fn from_subspace(root: Subspace) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Subspace {
        &self.root
    }

    pub fn subspace(&self, kind: SubspaceKind) -> Subspace {
        self.root.subspace(&(kind.tag(),))
    }

    pub fn session_key(&self, id_digest: &[u8; 32]) -> Vec<u8> {
        self.subspace(SubspaceKind::Sessions)
            .pack(&(id_digest.as_slice(),))
    }

    pub fn session_expiry_key(&self, expires_at: DateTime<Utc>, id_digest: &[u8; 32]) -> Vec<u8> {
        self.expiry_key(SubspaceKind::SessionsByExpiry, expires_at, id_digest)
    }

    pub fn expiry_key(
        &self,
        kind: SubspaceKind,
        expires_at: DateTime<Utc>,
        digest: &[u8; 32],
    ) -> Vec<u8> {
        let millis_be = encode_i64_be_ordered(expires_at.timestamp_millis());
        self.subspace(kind)
            .pack(&(millis_be.as_slice(), digest.as_slice()))
    }

    pub fn expiry_range_through(
        &self,
        kind: SubspaceKind,
        now: DateTime<Utc>,
    ) -> (Vec<u8>, Vec<u8>) {
        let subspace = self.subspace(kind);
        let (begin, subspace_end) = subspace.range();
        let end = match now.timestamp_millis().checked_add(1) {
            Some(next_ms) => {
                let next_be = encode_i64_be_ordered(next_ms);
                subspace.pack(&(next_be.as_slice(),))
            }
            None => subspace_end,
        };
        (begin, end)
    }

    pub fn unpack_expiry_key(
        &self,
        kind: SubspaceKind,
        key: &[u8],
    ) -> Result<(i64, [u8; 32]), FdbError> {
        let (millis_bytes, digest_bytes): (Vec<u8>, Vec<u8>) = self.subspace(kind).unpack(key)?;
        let millis_arr: [u8; 8] = millis_bytes
            .try_into()
            .map_err(|_| FdbError::CorruptData("invalid timestamp bytes in expiry index key"))?;
        let digest_arr: [u8; 32] = digest_bytes
            .try_into()
            .map_err(|_| FdbError::CorruptData("invalid digest bytes in expiry index key"))?;
        Ok((decode_i64_be_ordered(&millis_arr), digest_arr))
    }

    pub fn user_key(&self, user_id: UserId) -> Vec<u8> {
        self.subspace(SubspaceKind::Users)
            .pack(&(user_id.as_bytes().as_slice(),))
    }

    pub fn user_by_username_key(&self, username: &str) -> Vec<u8> {
        let normalized = username.to_lowercase();
        self.subspace(SubspaceKind::UsersByUsername)
            .pack(&(normalized,))
    }

    pub fn password_key(&self, user_id: UserId) -> Vec<u8> {
        self.subspace(SubspaceKind::Passwords)
            .pack(&(user_id.as_bytes().as_slice(),))
    }

    pub fn passkey_account_key(&self, user_id: UserId) -> Vec<u8> {
        self.subspace(SubspaceKind::PasskeyAccounts)
            .pack(&(user_id.as_bytes().as_slice(),))
    }

    pub fn passkey_key(&self, passkey_id: uuid::Uuid) -> Vec<u8> {
        self.subspace(SubspaceKind::Passkeys)
            .pack(&(passkey_id.as_bytes().as_slice(),))
    }

    pub fn passkey_by_user_key(&self, user_id: UserId, passkey_id: uuid::Uuid) -> Vec<u8> {
        self.subspace(SubspaceKind::PasskeysByUser).pack(&(
            user_id.as_bytes().as_slice(),
            passkey_id.as_bytes().as_slice(),
        ))
    }

    pub fn passkeys_by_user_range(&self, user_id: UserId) -> (Vec<u8>, Vec<u8>) {
        self.subspace(SubspaceKind::PasskeysByUser)
            .subspace(&(user_id.as_bytes().as_slice(),))
            .range()
    }

    pub fn unpack_passkey_by_user_key(&self, key: &[u8]) -> Result<(UserId, uuid::Uuid), FdbError> {
        let (user_bytes, passkey_bytes): (Vec<u8>, Vec<u8>) =
            self.subspace(SubspaceKind::PasskeysByUser).unpack(key)?;
        let user_uuid = uuid::Uuid::from_slice(&user_bytes)
            .map_err(|_| FdbError::CorruptData("invalid user id in passkey index key"))?;
        let passkey_uuid = uuid::Uuid::from_slice(&passkey_bytes)
            .map_err(|_| FdbError::CorruptData("invalid passkey id in passkey index key"))?;
        Ok((UserId::new(user_uuid), passkey_uuid))
    }

    pub fn passkey_ceremony_key(&self, token_hash: &[u8; 32]) -> Vec<u8> {
        self.subspace(SubspaceKind::PasskeyCeremonies)
            .pack(&(token_hash.as_slice(),))
    }

    pub fn github_flow_key(&self, state_hash: &[u8; 32]) -> Vec<u8> {
        self.subspace(SubspaceKind::GitHubFlows)
            .pack(&(state_hash.as_slice(),))
    }

    pub fn github_identity_key(&self, github_user_id: i64) -> Vec<u8> {
        self.subspace(SubspaceKind::GitHubIdentities)
            .pack(&(github_user_id,))
    }

    pub fn github_identity_by_user_key(&self, user_id: UserId) -> Vec<u8> {
        self.subspace(SubspaceKind::GitHubIdentitiesByUser)
            .pack(&(user_id.as_bytes().as_slice(),))
    }
}

#[derive(Clone)]
pub struct FdbStore {
    db: Arc<Database>,
    keys: KeySpace,
}

pub type FdbClient = FdbStore;

impl fmt::Debug for FdbStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FdbStore")
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

impl FdbStore {
    pub fn new(db: Arc<Database>, prefix: impl AsRef<str>) -> Self {
        Self {
            db,
            keys: KeySpace::new(prefix),
        }
    }

    pub fn with_default_prefix(db: Arc<Database>) -> Self {
        Self::new(db, DEFAULT_PREFIX)
    }

    pub fn from_subspace(db: Arc<Database>, subspace: Subspace) -> Self {
        Self {
            db,
            keys: KeySpace::from_subspace(subspace),
        }
    }

    pub fn db(&self) -> &Arc<Database> {
        &self.db
    }

    pub fn subspace(&self) -> &Subspace {
        self.keys.root()
    }

    pub fn keys(&self) -> &KeySpace {
        &self.keys
    }

    /// Runs `closure` inside a FoundationDB retry loop. Transient FDB errors propagate as
    /// [`FdbBindingError`] for automatic retry; domain errors wrapped via [`FdbBindingError::CustomError`]
    /// abort retries and are returned directly as `E`.
    pub async fn transact<F, Fut, T, E>(&self, closure: F) -> Result<T, E>
    where
        F: Fn(RetryableTransaction, MaybeCommitted) -> Fut,
        Fut: Future<Output = Result<T, FdbBindingError>>,
        E: From<FdbError> + std::error::Error + Send + Sync + 'static,
    {
        match self.db.run(closure).await {
            Ok(value) => Ok(value),
            Err(FdbBindingError::CustomError(error)) => match error.downcast::<E>() {
                Ok(domain) => Err(*domain),
                Err(other) => Err(E::from(FdbError::Binding(FdbBindingError::CustomError(
                    other,
                )))),
            },
            Err(error) => Err(E::from(FdbError::Binding(error))),
        }
    }
}

/// Paginates through an entire FDB range inside a transaction without requiring `futures::StreamExt`.
pub async fn collect_range(
    trx: &RetryableTransaction,
    begin: &[u8],
    end: &[u8],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, FdbBindingError> {
    let mut entries = Vec::new();
    let mut next_opt = Some(RangeOption::from((begin, end)));
    let mut iteration = 1_usize;
    while let Some(opt) = next_opt {
        let values = trx.get_range(&opt, iteration, false).await?;
        for kv in &values {
            entries.push((kv.key().to_vec(), kv.value().to_vec()));
        }
        next_opt = opt.next_range(&values);
        iteration += 1;
    }
    Ok(entries)
}

/// Maps `FdbError` back into a retryable `FdbBindingError` when an inner helper fails inside
/// a composite FDB transaction closure.
pub fn fdb_error_to_binding(error: FdbError) -> FdbBindingError {
    match error {
        FdbError::Fdb(fdb) => FdbBindingError::NonRetryableFdbError(fdb),
        FdbError::Binding(binding) => binding,
        other => FdbBindingError::new_custom_error(Box::new(other)),
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn ordered_i64_encoding_preserves_chronological_byte_order() {
        let samples = [
            i64::MIN,
            i64::MIN + 1,
            -1_000_000_000_000,
            -256,
            -1,
            0,
            1,
            255,
            256,
            65_536,
            1_700_000_000_000,
            i64::MAX - 1,
            i64::MAX,
        ];
        let encoded: Vec<[u8; 8]> = samples.iter().map(|&v| encode_i64_be_ordered(v)).collect();
        for (&original, enc) in samples.iter().zip(&encoded) {
            assert_eq!(decode_i64_be_ordered(enc), original);
        }
        for pair in encoded.windows(2) {
            assert!(
                pair[0] < pair[1],
                "{:?} must sort before {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn expiry_keys_sort_chronologically_and_respect_range_bounds() {
        let keys = KeySpace::new("trapezia-test");
        let t_pre_epoch = Utc.timestamp_millis_opt(-5_000).unwrap();
        let t_epoch = Utc.timestamp_millis_opt(0).unwrap();
        let t_past = Utc.timestamp_millis_opt(1_700_000_000_000).unwrap();
        let t_zero_byte = Utc.timestamp_millis_opt(1_700_000_000_256).unwrap();
        let t_now = Utc.timestamp_millis_opt(1_700_000_000_500).unwrap();
        let t_future = Utc.timestamp_millis_opt(1_700_000_000_501).unwrap();

        let digest_a = sha256_digest(b"session-a");
        let digest_b = sha256_digest(b"session-b");

        let ordered_times = [t_pre_epoch, t_epoch, t_past, t_zero_byte, t_now, t_future];
        let expiry_keys: Vec<Vec<u8>> = ordered_times
            .iter()
            .map(|&t| keys.session_expiry_key(t, &digest_a))
            .collect();

        for pair in expiry_keys.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for (&ts, key) in ordered_times.iter().zip(&expiry_keys) {
            let (decoded_ms, decoded_digest) = keys
                .unpack_expiry_key(SubspaceKind::SessionsByExpiry, key)
                .unwrap();
            assert_eq!(decoded_ms, ts.timestamp_millis());
            assert_eq!(decoded_digest, digest_a);
        }

        let (begin, end) = keys.expiry_range_through(SubspaceKind::SessionsByExpiry, t_now);
        for key in &expiry_keys[..5] {
            assert!(key.as_slice() >= begin.as_slice() && key.as_slice() < end.as_slice());
        }
        assert!(expiry_keys[5].as_slice() >= end.as_slice());

        let key_at_now_b = keys.session_expiry_key(t_now, &digest_b);
        assert!(
            key_at_now_b.as_slice() >= begin.as_slice() && key_at_now_b.as_slice() < end.as_slice()
        );
    }

    #[test]
    fn distinct_prefixes_and_subspaces_are_disjoint() {
        let tenant_a = KeySpace::new("app-a");
        let tenant_b = KeySpace::new("app-b");
        let digest = sha256_digest(b"same-id");

        let key_a = tenant_a.session_key(&digest);
        let key_b = tenant_b.session_key(&digest);
        assert_ne!(key_a, key_b);
        assert!(tenant_a.root().is_start_of(&key_a));
        assert!(!tenant_a.root().is_start_of(&key_b));
        assert!(tenant_b.root().is_start_of(&key_b));

        let user_id = UserId::new(uuid::Uuid::new_v4());
        let passkey_id = uuid::Uuid::new_v4();
        let now = Utc::now();
        let all_keys = [
            tenant_a.session_key(&digest),
            tenant_a.session_expiry_key(now, &digest),
            tenant_a.user_key(user_id),
            tenant_a.user_by_username_key("Alice"),
            tenant_a.password_key(user_id),
            tenant_a.passkey_account_key(user_id),
            tenant_a.passkey_key(passkey_id),
            tenant_a.passkey_by_user_key(user_id, passkey_id),
            tenant_a.passkey_ceremony_key(&digest),
            tenant_a.expiry_key(SubspaceKind::PasskeyCeremoniesByExpiry, now, &digest),
            tenant_a.github_flow_key(&digest),
            tenant_a.expiry_key(SubspaceKind::GitHubFlowsByExpiry, now, &digest),
            tenant_a.github_identity_key(42),
            tenant_a.github_identity_by_user_key(user_id),
        ];
        let unique: std::collections::BTreeSet<&Vec<u8>> = all_keys.iter().collect();
        assert_eq!(unique.len(), all_keys.len());
    }

    #[test]
    fn username_and_passkey_index_keys_round_trip() {
        let keys = KeySpace::new(DEFAULT_PREFIX);
        assert_eq!(
            keys.user_by_username_key("Alice"),
            keys.user_by_username_key("alice")
        );
        assert_ne!(
            keys.user_by_username_key("alice"),
            keys.user_by_username_key("bob")
        );

        let user_id = UserId::new(uuid::Uuid::new_v4());
        let passkey_id = uuid::Uuid::new_v4();
        let idx_key = keys.passkey_by_user_key(user_id, passkey_id);
        let (begin, end) = keys.passkeys_by_user_range(user_id);
        assert!(idx_key.as_slice() >= begin.as_slice() && idx_key.as_slice() < end.as_slice());
        assert_eq!(
            keys.unpack_passkey_by_user_key(&idx_key).unwrap(),
            (user_id, passkey_id)
        );
    }

    #[test]
    fn sha256_digest_is_deterministic_and_32_bytes() {
        let a = sha256_digest(b"hello");
        let b = sha256_digest(b"hello");
        let c = sha256_digest(b"world");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
