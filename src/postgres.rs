use chrono::{DateTime, Utc};
#[cfg(feature = "pqc-tls")]
pub use pgorm_driver_rustls::MakeRustlsConnect;
#[cfg(feature = "pqc-tls")]
pub use rustls;

/// Builds a TLS 1.3 `rustls::ClientConfig` backed by `aws-lc-rs` hybrid ML-KEM key exchange
/// (`X25519MLKEM768`) with server certificate verification against `roots`.
// [spec:trapezia:req:pqc.tls-hybrid-kex]
#[cfg(feature = "pqc-tls")]
pub fn pqc_client_config(
    roots: rustls::RootCertStore,
) -> Result<rustls::ClientConfig, rustls::Error> {
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Builds a `pgorm`-compatible TLS connector enforcing TLS 1.3 with `aws-lc-rs` hybrid ML-KEM
/// key exchange (`X25519MLKEM768`). Pass `Some(roots)` for custom trust anchors or `None` to
/// verify server certificates against Mozilla's `webpki-roots` bundle.
// [spec:trapezia:req:pqc.tls-hybrid-kex]
#[cfg(feature = "pqc-tls")]
pub fn pqc_tls_connector(
    roots: Option<rustls::RootCertStore>,
) -> Result<MakeRustlsConnect, rustls::Error> {
    let roots = roots.unwrap_or_else(|| rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    });
    Ok(MakeRustlsConnect::new(pqc_client_config(roots)?))
}

// [spec:trapezia:req:postgres.identifier]
// [spec:trapezia:req:postgres.identifier.quote-escaping]
pub(crate) fn quote_identifier(identifier: &str) -> String {
    identifier
        .split('.')
        .map(|part| format!(r#""{}""#, part.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(".")
}

#[derive(Debug, thiserror::Error)]
#[error("timestamp is outside supported range")]
pub(crate) struct TimestampConversionError;

impl TimestampConversionError {
    #[cfg(any(feature = "passkey", test))]
    pub(crate) fn into_pgorm(self) -> pgorm::Error {
        pgorm::Error::Conversion {
            from: "timestamp",
            into: "DateTime<Utc>",
            source: Box::new(self),
        }
    }
}

pub(crate) fn chrono_to_jiff(
    value: DateTime<Utc>,
) -> Result<jiff::Timestamp, TimestampConversionError> {
    let subsec_nanos =
        i32::try_from(value.timestamp_subsec_nanos()).map_err(|_| TimestampConversionError)?;
    jiff::Timestamp::new(value.timestamp(), subsec_nanos).map_err(|_| TimestampConversionError)
}

pub(crate) fn option_chrono_to_jiff(
    value: Option<DateTime<Utc>>,
) -> Result<Option<jiff::Timestamp>, TimestampConversionError> {
    value.map(chrono_to_jiff).transpose()
}

pub(crate) fn jiff_to_chrono(
    value: jiff::Timestamp,
) -> Result<DateTime<Utc>, TimestampConversionError> {
    let subsec_nanos =
        u32::try_from(value.subsec_nanosecond()).map_err(|_| TimestampConversionError)?;
    DateTime::from_timestamp(value.as_second(), subsec_nanos).ok_or(TimestampConversionError)
}

pub(crate) fn option_jiff_to_chrono(
    value: Option<jiff::Timestamp>,
) -> Result<Option<DateTime<Utc>>, TimestampConversionError> {
    value.map(jiff_to_chrono).transpose()
}

pub(crate) fn map_tx_error<E>(
    conn: pgorm::DatabaseConnection,
    error: pgorm::TransactionError<E>,
) -> E
where
    E: From<pgorm::Error> + std::error::Error + Send + Sync + 'static,
{
    match error {
        pgorm::TransactionError::Connection(err) => err.into(),
        pgorm::TransactionError::Transaction(err) => err,
        pgorm::TransactionError::RollbackFailed { cause, .. } => {
            conn.discard();
            cause
        }
        other => {
            conn.discard();
            pgorm::Error::Conversion {
                from: "transaction",
                into: "result",
                source: Box::new(other),
            }
            .into()
        }
    }
}

macro_rules! impl_pgorm_uuid_newtype {
    ($ty:ident) => {
        impl pgorm::IntoActiveValue<$ty> for $ty {
            fn into_active_value(self) -> pgorm::ActiveValue<$ty> {
                pgorm::ActiveValue::Set(self)
            }
        }

        impl pgorm::pgorm_query::Nullable for $ty {
            fn null() -> pgorm::Value {
                <uuid::Uuid as pgorm::pgorm_query::Nullable>::null()
            }
        }

        impl From<$ty> for pgorm::Value {
            fn from(source: $ty) -> Self {
                source.0.into()
            }
        }

        impl pgorm::TryGetable for $ty {
            fn try_get_by<I: pgorm::RowIndex + std::fmt::Display>(
                res: &pgorm::QueryResult,
                idx: I,
            ) -> Result<Self, pgorm::TryGetError> {
                <uuid::Uuid as pgorm::TryGetable>::try_get_by(res, idx).map(Self)
            }
        }

        impl pgorm::pgorm_query::ValueType for $ty {
            fn from_value(v: pgorm::Value) -> Result<Self, pgorm::pgorm_query::ValueTypeError> {
                <uuid::Uuid as pgorm::pgorm_query::ValueType>::from_value(v).map(Self)
            }

            fn type_name() -> String {
                stringify!($ty).to_owned()
            }

            fn array_type() -> pgorm::pgorm_query::ArrayType {
                pgorm::pgorm_query::ArrayType::Uuid
            }

            fn column_type() -> pgorm::pgorm_query::ColumnType {
                pgorm::pgorm_query::ColumnType::Uuid
            }
        }

        impl pgorm::types::ToSql for $ty {
            fn to_sql(
                &self,
                ty: &pgorm::types::Type,
                out: &mut pgorm::types::private::BytesMut,
            ) -> Result<pgorm::types::IsNull, Box<dyn std::error::Error + Sync + Send>> {
                self.0.to_sql(ty, out)
            }

            fn accepts(ty: &pgorm::types::Type) -> bool {
                <uuid::Uuid as pgorm::types::ToSql>::accepts(ty)
            }

            pgorm::types::to_sql_checked!();
        }

        impl<'a> pgorm::types::FromSql<'a> for $ty {
            fn from_sql(
                ty: &pgorm::types::Type,
                raw: &'a [u8],
            ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
                <uuid::Uuid as pgorm::types::FromSql<'a>>::from_sql(ty, raw).map(Self)
            }

            fn accepts(ty: &pgorm::types::Type) -> bool {
                <uuid::Uuid as pgorm::types::FromSql<'a>>::accepts(ty)
            }
        }
    };
}

macro_rules! impl_pgorm_validated_str_newtype {
    ($ty:ident) => {
        impl pgorm::IntoActiveValue<$ty> for $ty {
            fn into_active_value(self) -> pgorm::ActiveValue<$ty> {
                pgorm::ActiveValue::Set(self)
            }
        }

        impl pgorm::pgorm_query::Nullable for $ty {
            fn null() -> pgorm::Value {
                <String as pgorm::pgorm_query::Nullable>::null()
            }
        }

        impl From<$ty> for pgorm::Value {
            fn from(source: $ty) -> Self {
                source.0.into()
            }
        }

        impl pgorm::TryGetable for $ty {
            fn try_get_by<I: pgorm::RowIndex + std::fmt::Display>(
                res: &pgorm::QueryResult,
                idx: I,
            ) -> Result<Self, pgorm::TryGetError> {
                let raw = <String as pgorm::TryGetable>::try_get_by(res, idx)?;
                raw.parse::<Self>().map_err(|error| {
                    pgorm::TryGetError::Db(pgorm::Error::Conversion {
                        from: "text",
                        into: stringify!($ty),
                        source: Box::new(error),
                    })
                })
            }
        }

        impl pgorm::pgorm_query::ValueType for $ty {
            fn from_value(v: pgorm::Value) -> Result<Self, pgorm::pgorm_query::ValueTypeError> {
                let raw = <String as pgorm::pgorm_query::ValueType>::from_value(v)?;
                raw.parse::<Self>()
                    .map_err(|_| pgorm::pgorm_query::ValueTypeError)
            }

            fn type_name() -> String {
                stringify!($ty).to_owned()
            }

            fn array_type() -> pgorm::pgorm_query::ArrayType {
                pgorm::pgorm_query::ArrayType::String
            }

            fn column_type() -> pgorm::pgorm_query::ColumnType {
                pgorm::pgorm_query::ColumnType::String(pgorm::pgorm_query::StringLen::None)
            }
        }

        impl pgorm::types::ToSql for $ty {
            fn to_sql(
                &self,
                ty: &pgorm::types::Type,
                out: &mut pgorm::types::private::BytesMut,
            ) -> Result<pgorm::types::IsNull, Box<dyn std::error::Error + Sync + Send>> {
                self.0.to_sql(ty, out)
            }

            fn accepts(ty: &pgorm::types::Type) -> bool {
                <String as pgorm::types::ToSql>::accepts(ty) || ty.name() == "citext"
            }

            pgorm::types::to_sql_checked!();
        }

        impl<'a> pgorm::types::FromSql<'a> for $ty {
            fn from_sql(
                ty: &pgorm::types::Type,
                raw: &'a [u8],
            ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
                let text = <String as pgorm::types::FromSql<'a>>::from_sql(ty, raw)?;
                text.parse::<Self>().map_err(Into::into)
            }

            fn accepts(ty: &pgorm::types::Type) -> bool {
                <String as pgorm::types::FromSql<'a>>::accepts(ty) || ty.name() == "citext"
            }
        }
    };
}

pub(crate) use impl_pgorm_uuid_newtype;
pub(crate) use impl_pgorm_validated_str_newtype;

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use pgorm::{
        pgorm_query::ValueType,
        types::{FromSql, ToSql, Type},
    };

    use super::{
        chrono_to_jiff, jiff_to_chrono, option_chrono_to_jiff, option_jiff_to_chrono,
        quote_identifier, TimestampConversionError,
    };
    #[cfg(feature = "passkey")]
    use crate::passkey::PasskeyId;
    use crate::{
        session::{PasswordResetId, SessionId},
        user::UserId,
        username::{ascii::AsciiUsername, email::EmailUsername},
    };

    // [spec:trapezia:req:postgres.identifier/test]
    #[test]
    fn quotes_simple_and_qualified_identifiers() {
        assert_eq!(quote_identifier("users"), r#""users""#);
        assert_eq!(quote_identifier("public.users"), r#""public"."users""#);
    }

    // [spec:trapezia:req:postgres.identifier.quote-escaping/test]
    #[test]
    fn escapes_embedded_quotes_instead_of_interpreting_sql() {
        assert_eq!(
            quote_identifier(r#"users"; DROP TABLE users; --"#),
            r#""users""; DROP TABLE users; --""#
        );
    }

    #[test]
    fn chrono_and_jiff_timestamps_round_trip() {
        let dt = chrono::Utc
            .with_ymd_and_hms(2026, 12, 5, 3, 15, 42)
            .single()
            .unwrap()
            + chrono::Duration::microseconds(123_456);
        let ts = chrono_to_jiff(dt).unwrap();
        assert_eq!(jiff_to_chrono(ts).unwrap(), dt);
        assert_eq!(option_chrono_to_jiff(None).unwrap(), None);
        assert_eq!(option_chrono_to_jiff(Some(dt)).unwrap(), Some(ts));
        assert_eq!(option_jiff_to_chrono(None).unwrap(), None);
        assert_eq!(option_jiff_to_chrono(Some(ts)).unwrap(), Some(dt));

        let out_of_range = chrono::Utc
            .with_ymd_and_hms(10_000, 1, 1, 0, 0, 0)
            .single()
            .unwrap();
        let err = chrono_to_jiff(out_of_range).unwrap_err();
        let pg_err = err.into_pgorm();
        assert!(matches!(pg_err, pgorm::Error::Conversion { .. }));
        assert!(option_chrono_to_jiff(Some(out_of_range)).is_err());
        assert_eq!(
            TimestampConversionError.to_string(),
            "timestamp is outside supported range"
        );
    }

    // [spec:trapezia:def:session.backend+1/test]
    // [spec:trapezia:def:user.identity+1/test]
    #[test]
    fn uuid_newtypes_round_trip_through_pgorm_traits() {
        let uuid = uuid::Uuid::new_v4();
        let user_id = UserId::new(uuid);
        let mut buf = pgorm::types::private::BytesMut::new();
        user_id.to_sql(&Type::UUID, &mut buf).unwrap();
        let decoded = UserId::from_sql(&Type::UUID, &buf).unwrap();
        assert_eq!(decoded, user_id);
        assert_eq!(UserId::from_value(user_id.into()).unwrap(), user_id);

        let session_id = SessionId::from(uuid);
        buf.clear();
        session_id.to_sql(&Type::UUID, &mut buf).unwrap();
        let decoded_session = SessionId::from_sql(&Type::UUID, &buf).unwrap();
        assert_eq!(decoded_session, session_id);
        assert_eq!(
            SessionId::from_value(session_id.into()).unwrap(),
            session_id
        );

        let reset_id = PasswordResetId::new();
        buf.clear();
        reset_id.to_sql(&Type::UUID, &mut buf).unwrap();
        assert_eq!(
            PasswordResetId::from_sql(&Type::UUID, &buf).unwrap(),
            reset_id
        );
        assert_eq!(
            PasswordResetId::from_value(reset_id.into()).unwrap(),
            reset_id
        );

        #[cfg(feature = "passkey")]
        {
            let passkey_id = PasskeyId::new(uuid);
            buf.clear();
            passkey_id.to_sql(&Type::UUID, &mut buf).unwrap();
            assert_eq!(PasskeyId::from_sql(&Type::UUID, &buf).unwrap(), passkey_id);
            assert_eq!(
                PasskeyId::from_value(passkey_id.into()).unwrap(),
                passkey_id
            );
        }
    }

    #[test]
    fn username_newtypes_validate_on_pgorm_decode() {
        let ascii: AsciiUsername = "Alice_01".parse().unwrap();
        let mut buf = pgorm::types::private::BytesMut::new();
        ascii.to_sql(&Type::TEXT, &mut buf).unwrap();
        assert_eq!(AsciiUsername::from_sql(&Type::TEXT, &buf).unwrap(), ascii);
        assert!(AsciiUsername::from_sql(&Type::TEXT, b"").is_err());
        assert!(AsciiUsername::from_value(pgorm::Value::from("bad name")).is_err());

        let email: EmailUsername = "Alice@Example.com".parse().unwrap();
        buf.clear();
        email.to_sql(&Type::TEXT, &mut buf).unwrap();
        assert_eq!(EmailUsername::from_sql(&Type::TEXT, &buf).unwrap(), email);
        assert!(EmailUsername::from_sql(&Type::TEXT, b"not-an-email").is_err());
        assert!(EmailUsername::from_value(pgorm::Value::from("not-an-email")).is_err());
    }

    // [spec:trapezia:req:pqc.tls-hybrid-kex/test]
    #[cfg(feature = "pqc-tls")]
    #[test]
    fn pqc_tls_config_enables_hybrid_mlkem_key_exchange() {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let config = super::pqc_client_config(roots).expect("valid TLS 1.3 pqc config");
        let kx_groups = &config.crypto_provider().kx_groups;
        assert!(
            kx_groups
                .iter()
                .any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768),
            "aws-lc-rs provider must advertise X25519MLKEM768 hybrid key exchange"
        );
        assert_eq!(
            kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
            "hybrid X25519MLKEM768 should be preferred first"
        );

        let _default_connector =
            super::pqc_tls_connector(None).expect("valid pgorm hybrid PQ TLS connector");
        let _custom_connector = super::pqc_tls_connector(Some(rustls::RootCertStore::empty()))
            .expect("custom root store connector builds cleanly");
    }
}
