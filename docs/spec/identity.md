# Identity

Validated usernames, identity-only user records, and separate password credential storage.

## Usernames

> [spec:trapezia:def:username.type]
> `UsernameType` defines the contract for validated username representations
> implementing `Deref<Target = str>`, `FromStr<Err = Self::TryIntoError>`,
> `Clone`, `Send`, `Sync`, and `into_inner(self) -> String`. `Username<T>` is
> a `#[repr(transparent)]` newtype over any `T: UsernameType` that forwards
> `FromStr`, `Deref<Target = str>`, `Debug`, ordering, equality, and hashing,
> with built-in implementations `AsciiUsername` and `EmailUsername`.

> [spec:trapezia:syn:username.type.validation]
> Parsing (`FromStr`, `TryFrom<String>`) or Serde deserialization of
> `AsciiUsername` or `EmailUsername` trims leading and trailing whitespace
> and rejects empty inputs (`Empty`) and values exceeding 64 bytes
> (`UsernameTooLong`). `AsciiUsername` accepts only ASCII graphic characters
> (`char::is_ascii` and `char::is_ascii_graphic`), rejecting non-ASCII
> characters with `NonAscii` and non-graphic ASCII characters with
> `NonPrintable`; `EmailUsername` accepts values validated by
> `validator::ValidateEmail`, rejecting invalid addresses with
> `NotValidEmail`. Both types store the trimmed string with its original
> casing preserved.

> [spec:trapezia:sem:username.type.case-insensitive]
> `AsciiUsername`, `EmailUsername`, and `Username<T>` wrapping either type
> perform equality (`PartialEq`, `Eq`), ordering (`PartialOrd`, `Ord`), and
> hashing (`Hash`) on the ASCII-lowercased value (`str::to_ascii_lowercase`),
> and expose the stored casing verbatim through `Deref<Target = str>`.
> `AsciiUsername` and `EmailUsername` likewise expose the stored casing
> verbatim through `Display`, `into_inner`, and serialization.

## User Identities

> [spec:trapezia:def:user.identity+1]
> User identity is modeled by `UserId` (a `Copy` `uuid::Uuid` newtype with
> Serde and `pgorm` `ValueType`/`ToSql`/`FromSql` support), `NewUser<U>` (`username: Username<U>`, `meta:
> serde_json::Value`, optional `id: Option<UserId>`), and `User<U>` (`id:
> UserId`, `username: Username<U>`, `meta: serde_json::Value`), deliberately
> excluding authentication credentials. Persistence is defined by the
> `UserStore<U>` and `UserStoreTransactional<'a, U>` traits, with PostgreSQL
> implementation `PgUsers<U>` (`user::postgres::Backend<U>`).

> [spec:trapezia:req:user.identity.pg-persistence+1]
> `PgUsers` MUST quote its configured table name via `quote_identifier` and
> persist new users either inside its own transaction (`create_user`) or on a
> caller-supplied PostgreSQL transaction (`create_user_transaction`). When
> `NewUser.id` is `Some(id)`, insertion MUST write that explicit `id`; when
> `None`, insertion MUST omit the `id` column so PostgreSQL assigns the
> default. Every returned row MUST decode `username::text` through
> `Username<U>::from_str`, mapping parse failures to `pgorm::Error::Conversion`.

> [spec:trapezia:req:user.identity.lookup]
> `PgUsers::find_user_by_username` MUST resolve users case-insensitively by
> querying `WHERE LOWER(username) = $1 LIMIT 1` with `username.to_lowercase()`,
> `PgUsers::find_user_by_id` MUST query `WHERE id = $1 LIMIT 1`, and
> `PgUsers::list_users` MUST return all rows in the configured table decoded
> into `User<U>`.

## Password Credential Store

> [spec:trapezia:def:password.store]
> Password credentials are stored independently of `User` identities via
> `PasswordCredential` (pairing `user_id: UserId` with a private
> `secrecy::Secret<String>` hash), the `PasswordStore` and
> `PasswordStoreTransactional<'a>` traits, `password::Error`, and the
> PostgreSQL store `PgPasswords<S>` parameterized over a
> `strategy::password::Strategy`.

> [spec:trapezia:req:password.store.verify+1]
> `PgPasswords::verify_password` MUST load the stored hash for `user_id` into
> a `Secret<String>`, delegate comparison to `Strategy::verify_password`, and
> return `Ok(())` only when the strategy returns `true`. Both a missing
> credential row (`None` from `query_opt`) and a `false` verification
> result MUST return `Error::InvalidPassword`, while other `pgorm` or strategy
> errors MUST propagate.

> [spec:trapezia:req:password.store.lifecycle]
> `PgPasswords` MUST quote its table name via `quote_identifier`. Setting a
> password (`set_password` in its own transaction or `set_password_transaction`
> on a caller-supplied transaction) MUST hash the plaintext with
> `Strategy::generate_password_hash` and upsert `(user_id, password_hash,
> changed_at)` using `now()` on `ON CONFLICT (user_id)`. `has_password` MUST
> report row existence via `SELECT EXISTS(...)`, and `remove_password` MUST
> delete the row for `user_id` and return `true` if and only if exactly one
> row was affected.
