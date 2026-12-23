use std::{convert::TryFrom, fmt::Display, hash::Hash, ops::Deref, str::FromStr};

use validator::ValidateEmail;

use super::{Username, UsernameType};

// [spec:trapezia:syn:username.type.validation]
#[derive(Debug, thiserror::Error)]
pub enum TryIntoEmailUsernameError {
    #[error("Username must not be empty string.")]
    Empty,

    #[error("Username is not a valid email")]
    NotValidEmail,

    #[error("Username too long.")]
    UsernameTooLong,
}

// [spec:trapezia:def:username.type]
// [spec:trapezia:syn:username.type.validation]
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(try_from = "String")]
pub struct EmailUsername(String);

#[cfg(feature = "postgres")]
crate::postgres::impl_pgorm_validated_str_newtype!(EmailUsername);

// [spec:trapezia:def:username.type]
impl UsernameType for EmailUsername {
    type TryIntoError = TryIntoEmailUsernameError;

    fn into_inner(self) -> String {
        self.0
    }
}

impl From<EmailUsername> for Username<EmailUsername> {
    fn from(x: EmailUsername) -> Self {
        Self(x)
    }
}

// [spec:trapezia:syn:username.type.validation]
impl FromStr for EmailUsername {
    type Err = TryIntoEmailUsernameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();

        if value.is_empty() {
            return Err(TryIntoEmailUsernameError::Empty);
        }

        if value.len() > 64 {
            return Err(TryIntoEmailUsernameError::UsernameTooLong);
        }

        if !value.validate_email() {
            return Err(TryIntoEmailUsernameError::NotValidEmail);
        }

        Ok(Self(value.to_string()))
    }
}

// [spec:trapezia:sem:username.type.case-insensitive]
impl Deref for EmailUsername {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

// [spec:trapezia:sem:username.type.case-insensitive]
impl Display for EmailUsername {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.0, f)
    }
}

// [spec:trapezia:sem:username.type.case-insensitive]
impl PartialEq for EmailUsername {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0
            .to_ascii_lowercase()
            .eq(&other.0.to_ascii_lowercase())
    }
}

// [spec:trapezia:sem:username.type.case-insensitive]
impl Eq for EmailUsername {}

// [spec:trapezia:sem:username.type.case-insensitive]
impl PartialOrd for EmailUsername {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

// [spec:trapezia:sem:username.type.case-insensitive]
impl Ord for EmailUsername {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0
            .to_ascii_lowercase()
            .cmp(&other.0.to_ascii_lowercase())
    }
}

// [spec:trapezia:sem:username.type.case-insensitive]
impl Hash for EmailUsername {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.to_ascii_lowercase().hash(state)
    }
}

// [spec:trapezia:syn:username.type.validation]
impl TryFrom<String> for EmailUsername {
    type Error = <Self as FromStr>::Err;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
