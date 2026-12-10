use std::{fmt::Write, time::Duration};

use poem::{
    http::{header, HeaderValue},
    Request,
};

const MAX_NAME_BYTES: usize = 64;
const MAX_VALUE_BYTES: usize = 4096;
const SEPARATORS: &[u8] = b"()<>@,;:\\\"/[]?={}";

// [spec:trapezia:def:web.cookie]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SameSite {
    Lax,
    Strict,
}

/// How a cookie is set. Every cookie is `Secure`, `HttpOnly`, and scoped to `Path=/` with no
/// `Domain`, which is also what a `__Host-` name requires.
// [spec:trapezia:def:web.cookie]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CookieConfig {
    name: String,
    pub(crate) same_site: SameSite,
    pub(crate) max_age: Option<Duration>,
}

impl CookieConfig {
    // [spec:trapezia:req:web.cookie.attributes]
    pub fn new(name: impl Into<String>) -> Result<Self, CookieError> {
        let name = name.into();
        if !is_token(&name) {
            return Err(CookieError::InvalidName);
        }
        Ok(Self {
            name,
            same_site: SameSite::Lax,
            max_age: None,
        })
    }

    pub fn same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = same_site;
        self
    }

    /// Without a `max_age` the cookie lasts until the browser session ends.
    pub fn max_age(mut self, max_age: Duration) -> Self {
        self.max_age = Some(max_age);
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

// [spec:trapezia:def:web.cookie]
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CookieError {
    #[error("cookie names must be 1 to 64 RFC 6265 token characters")]
    InvalidName,
    #[error("cookie values must be 1 to 4096 RFC 6265 cookie-octets")]
    InvalidValue,
}

// [spec:trapezia:req:web.cookie.attributes]
fn is_token(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !SEPARATORS.contains(&b))
}

// [spec:trapezia:req:web.cookie.attributes]
fn is_cookie_value(value: &str) -> bool {
    (1..=MAX_VALUE_BYTES).contains(&value.len())
        && value
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
}

// [spec:trapezia:req:web.cookie.attributes]
fn attributes(config: &CookieConfig, max_age: Option<Duration>) -> String {
    let same_site = match config.same_site {
        SameSite::Lax => "Lax",
        SameSite::Strict => "Strict",
    };
    let mut attributes = format!("; Path=/; Secure; HttpOnly; SameSite={same_site}");
    if let Some(max_age) = max_age {
        write!(attributes, "; Max-Age={}", max_age.as_secs()).expect("writing to a String");
    }
    attributes
}

// [spec:trapezia:req:web.cookie.attributes]
pub fn set_cookie_header(config: &CookieConfig, value: &str) -> Result<HeaderValue, CookieError> {
    if !is_cookie_value(value) {
        return Err(CookieError::InvalidValue);
    }
    let cookie = format!(
        "{}={value}{}",
        config.name,
        attributes(config, config.max_age)
    );
    HeaderValue::from_str(&cookie).map_err(|_| CookieError::InvalidValue)
}

// [spec:trapezia:req:web.cookie.attributes]
pub fn clear_cookie_header(config: &CookieConfig) -> HeaderValue {
    let cookie = format!(
        "{}={}",
        config.name,
        attributes(config, Some(Duration::ZERO))
    );
    HeaderValue::from_str(&cookie).expect("a validated cookie name forms a valid header")
}

// [spec:trapezia:req:web.cookie.attributes]
pub fn read_cookie<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(candidate, value)| (candidate == name).then_some(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> CookieConfig {
        CookieConfig::new("__Host-trapezia-session").unwrap()
    }

    // [spec:trapezia:def:web.cookie/test]
    // [spec:trapezia:req:web.cookie.attributes/test]
    #[test]
    fn names_must_be_short_rfc6265_tokens() {
        for name in ["__Host-session", "a", &"n".repeat(64), "x.y_z~!#$%&'*+^`|"] {
            assert!(CookieConfig::new(name).is_ok(), "{name}");
        }
        for name in [
            "",
            &"n".repeat(65),
            "has space",
            "semi;colon",
            "eq=",
            "quote\"",
            "é",
        ] {
            assert_eq!(
                CookieConfig::new(name),
                Err(CookieError::InvalidName),
                "{name}"
            );
        }
    }

    // [spec:trapezia:req:web.cookie.attributes/test]
    #[test]
    fn values_must_be_rfc6265_cookie_octets() {
        let cfg = config();
        for value in [
            "abc",
            "0e3c8a1e-7b2d-4f7e-9c51-1d2a3b4c5d6e",
            &"v".repeat(4096),
        ] {
            assert!(set_cookie_header(&cfg, value).is_ok(), "{value}");
        }
        for value in ["", &"v".repeat(4097), "a b", "a;b", "a,b", "a\\b", "\"q\""] {
            assert_eq!(
                set_cookie_header(&cfg, value),
                Err(CookieError::InvalidValue),
                "{value}"
            );
        }
    }

    // [spec:trapezia:req:web.cookie.attributes/test]
    #[test]
    fn set_and_clear_carry_the_secure_attributes() {
        assert_eq!(
            set_cookie_header(&config(), "abc").unwrap(),
            "__Host-trapezia-session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"
        );
        let persistent = config()
            .same_site(SameSite::Strict)
            .max_age(Duration::from_secs(3600));
        assert_eq!(
            set_cookie_header(&persistent, "abc").unwrap(),
            "__Host-trapezia-session=abc; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600"
        );
        assert_eq!(
            clear_cookie_header(&persistent),
            "__Host-trapezia-session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
        );
        assert!(!clear_cookie_header(&config())
            .to_str()
            .unwrap()
            .contains("Domain"));
    }

    // [spec:trapezia:req:web.cookie.attributes/test]
    #[test]
    fn reads_the_first_exact_name_across_headers() {
        let request = Request::builder()
            .header(header::COOKIE, "session-extra=no; other=1")
            .header(header::COOKIE, "session=first; session=second")
            .finish();
        assert_eq!(read_cookie(&request, "session"), Some("first"));
        assert_eq!(read_cookie(&request, "other"), Some("1"));
        assert_eq!(read_cookie(&request, "sess"), None);
        assert_eq!(read_cookie(&Request::default(), "session"), None);
    }
}
