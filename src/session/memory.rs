use std::{collections::HashMap, sync::RwLock};

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use super::SessionId;

// [spec:trapezia:def:session.memory]
#[derive(Clone)]
pub struct Session<D: Clone> {
    pub id: SessionId,
    pub data: D,
    pub expires_at: DateTime<Utc>,
}

// [spec:trapezia:req:session.memory.lifecycle]
impl<D: Clone> std::fmt::Debug for Session<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &"[REDACTED]")
            .field("data", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

// [spec:trapezia:def:session.memory]
#[derive(Debug)]
pub struct Backend<U: Clone> {
    sessions: RwLock<HashMap<SessionId, Session<U>>>,
}

// [spec:trapezia:def:session.memory]
impl<U: Clone> Default for Backend<U> {
    fn default() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
        }
    }
}

// [spec:trapezia:def:session.memory]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Session not found")]
    NotFound,

    #[error("Session lock was poisoned")]
    LockPoisoned,
}

// [spec:trapezia:req:session.memory.lifecycle]
#[async_trait]
impl<D: Clone + Send + Sync> super::SessionBackend for Backend<D> {
    type Error = Error;
    type Session = Session<D>;
    type SessionData = D;

    async fn new_session(
        &self,
        data: Self::SessionData,
        expires_at: DateTime<Utc>,
    ) -> Result<Self::Session, Self::Error> {
        let mut guard = self.sessions.write().map_err(|_| Error::LockPoisoned)?;
        let id = SessionId::new();
        let session = Session {
            id,
            data,
            expires_at,
        };
        guard.insert(id, session.clone());
        Ok(session)
    }

    async fn session(
        &self,
        id: SessionId,
        extend_expiry: Option<DateTime<Utc>>,
    ) -> Result<Self::Session, Self::Error> {
        let mut guard = self.sessions.write().map_err(|_| Error::LockPoisoned)?;
        let now = Utc::now();
        Ok(match guard.get(&id).cloned() {
            Some(mut v) => {
                if now < v.expires_at {
                    if let Some(expires_at) = extend_expiry {
                        if expires_at <= now {
                            guard.remove(&id);
                            return Err(Error::NotFound);
                        }
                        v.expires_at = expires_at;
                        guard.insert(id, v.clone());
                    }
                    v
                } else {
                    // Remove because expired.
                    guard.remove(&id);
                    return Err(Error::NotFound);
                }
            }
            None => return Err(Error::NotFound),
        })
    }

    async fn clear_stale_sessions(&self) -> Result<(), Self::Error> {
        let keys = {
            let guard = self.sessions.read().map_err(|_| Error::LockPoisoned)?;
            guard
                .iter()
                .filter(|(_, v)| Utc::now() >= v.expires_at)
                .map(|(k, _)| k)
                .copied()
                .collect::<Vec<_>>()
        };

        let mut guard = self.sessions.write().map_err(|_| Error::LockPoisoned)?;
        for key in keys {
            guard.remove(&key);
        }

        Ok(())
    }

    async fn expire(&self, session: SessionId) -> Result<(), Self::Error> {
        let mut guard = self.sessions.write().map_err(|_| Error::LockPoisoned)?;
        guard.remove(&session);
        Ok(())
    }

    // async fn generate_password_reset_id(
    //     &self,
    //     _id: Self::UserId,
    //     _expires_at: DateTime<Utc>,
    // ) -> Result<PasswordResetId, Self::Error> {
    //     todo!()
    // }

    // async fn verify_password_reset_id(
    //     &self,
    //     _id: PasswordResetId,
    // ) -> Result<Self::UserId, Self::Error> {
    //     todo!()
    // }

    // async fn consume_password_reset_id(
    //     &self,
    //     _id: PasswordResetId,
    // ) -> Result<Self::UserId, Self::Error> {
    //     todo!()
    // }
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, Utc};

    use super::Backend;
    use crate::session::SessionBackend;

    // [spec:trapezia:req:session.memory.lifecycle/test]
    #[tokio::test]
    async fn extension_is_persisted() {
        let backend = Backend::default();
        let session = backend
            .new_session((), Utc::now() + Duration::minutes(1))
            .await
            .unwrap();
        let extended_expiry = Utc::now() + Duration::hours(1);

        backend
            .session(session.id, Some(extended_expiry))
            .await
            .unwrap();
        let loaded = backend.session(session.id, None).await.unwrap();

        assert_eq!(loaded.expires_at, extended_expiry);
    }

    // [spec:trapezia:req:session.memory.lifecycle/test]
    #[tokio::test]
    async fn extension_into_the_past_revokes_the_session() {
        let backend = Backend::default();
        let session = backend
            .new_session((), Utc::now() + Duration::minutes(1))
            .await
            .unwrap();

        assert!(backend
            .session(session.id, Some(Utc::now() - Duration::seconds(1)))
            .await
            .is_err());
        assert!(backend.session(session.id, None).await.is_err());
    }
}
