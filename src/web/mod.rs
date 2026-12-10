//! Poem integration: secure cookies, session middleware over any [`SessionBackend`], and
//! bearer authentication with application credentials.
//!
//! [`SessionBackend`]: crate::session::SessionBackend

pub mod appauth;
pub mod cookie;
pub mod session;
