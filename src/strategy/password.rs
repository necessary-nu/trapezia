use argon2::{Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier};
use secrecy::{ExposeSecret, SecretSlice, SecretString};

// [spec:trapezia:req:password.strategy.input-bounds]
const MAX_PASSWORD_BYTES: usize = 1_024;

// [spec:trapezia:def:password.strategy+1]
pub trait Strategy: Send + Sync {
    fn generate_password_hash(&self, input: &str) -> Result<SecretString, Error>;
    fn verify_password(&self, hash: &str, input: &str) -> Result<bool, Error>;
}

// [spec:trapezia:def:password.strategy+1]
pub struct Argon2idStrategy {
    /// Goes with a salt. A shared salt that is mixed into all password hashing to ensure that if
    /// the database is leaked, without this extra piece, brute forcing is going to be
    /// effectively impossible.
    ///
    pepper: SecretSlice<u8>,

    /// Memory to use in mebibytes. Minimum is 19 MiB.
    memory_mib: u32,

    /// Iteration count. Minimum is 2.
    iteration_count: u32,

    /// Parallelism level. Minimum is 1.
    parallelism_degree: u32,
}

impl Clone for Argon2idStrategy {
    fn clone(&self) -> Self {
        Self {
            pepper: SecretSlice::from(self.pepper.expose_secret().to_vec()),
            memory_mib: self.memory_mib,
            iteration_count: self.iteration_count,
            parallelism_degree: self.parallelism_degree,
        }
    }
}

// [spec:trapezia:req:password.strategy.parameters]
impl std::fmt::Debug for Argon2idStrategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Argon2idStrategy")
            .field("pepper", &"[REDACTED]")
            .field("memory_mib", &self.memory_mib)
            .field("iteration_count", &self.iteration_count)
            .field("parallelism_degree", &self.parallelism_degree)
            .finish()
    }
}

// [spec:trapezia:def:password.strategy+1]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Provided pepper is too weak. Minimum size: 32 bytes")]
    PepperTooWeak,

    #[error("Memory use is too weak. Minimum size: 19 MiB")]
    MemoryUseTooWeak,

    #[error("Memory use is too large")]
    MemoryUseTooLarge,

    #[error("Too few iterations. Minimum: 2")]
    IterationTooWeak,

    #[error("Parallelism must be at least 1.")]
    ParallelismTooWeak,

    #[error("Password must be at least 8 characters.")]
    PasswordTooShort,

    #[error("Password must contain at most {MAX_PASSWORD_BYTES} encoded bytes.")]
    PasswordTooLong,

    #[error("A strategy function has been misused")]
    Strategy(#[from] Box<dyn std::error::Error + Send + Sync>),
}

impl Argon2idStrategy {
    // [spec:trapezia:req:password.strategy.parameters]
    // [spec:trapezia:req:pqc.hash-agility]
    pub fn new(
        pepper: Vec<u8>,
        memory_mib: u32,
        iteration_count: u32,
        parallelism_degree: u32,
    ) -> Result<Self, Error> {
        if pepper.len() < 32 {
            return Err(Error::PepperTooWeak);
        }

        if memory_mib < 19 {
            return Err(Error::MemoryUseTooWeak);
        }

        if iteration_count < 2 {
            return Err(Error::IterationTooWeak);
        }

        if parallelism_degree < 1 {
            return Err(Error::ParallelismTooWeak);
        }

        Ok(Self {
            pepper: SecretSlice::from(pepper),
            memory_mib,
            iteration_count,
            parallelism_degree,
        })
    }
}

impl Argon2idStrategy {
    // [spec:trapezia:req:password.strategy.parameters]
    // [spec:trapezia:req:password.strategy.hashing+2]
    fn argon2_instance(&self) -> Result<Argon2<'_>, Error> {
        let memory_kib = self
            .memory_mib
            .checked_mul(1024)
            .ok_or(Error::MemoryUseTooLarge)?;
        let params = Params::new(
            memory_kib,
            self.iteration_count,
            self.parallelism_degree,
            None,
        )
        .map_err(|e| Error::Strategy(Box::new(e)))?;

        Argon2::new_with_secret(
            self.pepper.expose_secret(),
            Default::default(),
            Default::default(),
            params,
        )
        .map_err(|e| Error::Strategy(Box::new(e)))
    }
}

pub mod argon2id {
    // [spec:trapezia:def:password.strategy+1]
    #[derive(Debug, thiserror::Error)]
    pub enum Error {
        #[error("Error handling argon2id hashing.")]
        Argon2PasswordHash(#[from] argon2::password_hash::Error),
    }
}

impl Strategy for Argon2idStrategy {
    // [spec:trapezia:req:password.strategy.input-bounds]
    // [spec:trapezia:req:password.strategy.hashing+2]
    fn generate_password_hash(&self, input: &str) -> Result<SecretString, Error> {
        if input.len() > MAX_PASSWORD_BYTES {
            return Err(Error::PasswordTooLong);
        }
        if input.chars().count() < 8 {
            return Err(Error::PasswordTooShort);
        }

        let argon2 = self.argon2_instance()?;

        let result = argon2
            .hash_password(input.as_bytes())
            .map_err(|e| Error::Strategy(Box::new(e)))?
            .to_string();

        Ok(SecretString::from(result))
    }

    // [spec:trapezia:req:password.strategy.input-bounds]
    // [spec:trapezia:req:password.strategy.hashing+2]
    fn verify_password(&self, hash: &str, input: &str) -> Result<bool, Error> {
        if input.len() > MAX_PASSWORD_BYTES {
            return Err(Error::PasswordTooLong);
        }
        let argon2 = self.argon2_instance()?;

        let hash = PasswordHash::new(hash).map_err(|e| Error::Strategy(Box::new(e)))?;
        match argon2.verify_password(input.as_bytes(), &hash) {
            Ok(_) => Ok(true),
            Err(e) => match e {
                argon2::password_hash::Error::PasswordInvalid => Ok(false),
                _ => Err(Error::Strategy(Box::new(e))),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::{Argon2idStrategy, Strategy};

    // [spec:trapezia:def:password.strategy+1/test]
    // [spec:trapezia:req:password.strategy.hashing+2/test]
    #[test]
    fn generate_password() {
        let strat =
            Argon2idStrategy::new("hello pepper is my friend and yours".into(), 19, 4, 1).unwrap();
        let result = strat.generate_password_hash("this is my password").unwrap();

        assert!(strat
            .verify_password(result.expose_secret(), "this is my password")
            .unwrap());
        assert!(!strat
            .verify_password(result.expose_secret(), "this is not my password")
            .unwrap());
    }

    // [spec:trapezia:req:password.strategy.parameters/test]
    // [spec:trapezia:req:pqc.hash-agility/test]
    #[test]
    fn debug_does_not_expose_pepper() {
        assert!(matches!(
            Argon2idStrategy::new(vec![0; 31], 19, 4, 1),
            Err(super::Error::PepperTooWeak)
        ));
        let pepper = "hello pepper is my friend and yours";
        let strat = Argon2idStrategy::new(pepper.into(), 19, 4, 1).unwrap();

        assert!(!format!("{strat:?}").contains(pepper));
    }

    // [spec:trapezia:req:password.strategy.input-bounds/test]
    #[test]
    fn password_minimum_counts_characters_not_utf8_bytes() {
        let strat =
            Argon2idStrategy::new("hello pepper is my friend and yours".into(), 19, 2, 1).unwrap();

        assert!(strat.generate_password_hash("åååå").is_err());
    }

    // [spec:trapezia:req:password.strategy.input-bounds/test]
    #[test]
    fn password_input_is_bounded_before_hashing() {
        let strat =
            Argon2idStrategy::new("hello pepper is my friend and yours".into(), 19, 2, 1).unwrap();
        let oversized = "x".repeat(super::MAX_PASSWORD_BYTES + 1);

        assert!(matches!(
            strat.generate_password_hash(&oversized),
            Err(super::Error::PasswordTooLong)
        ));
        assert!(matches!(
            strat.verify_password("not parsed", &oversized),
            Err(super::Error::PasswordTooLong)
        ));
    }

    /// Produced by trapezia 0.5 with argon2 0.5, so stored hashes keep verifying across upgrades.
    const ARGON2_05_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$lYPaGRKqOaf3NuGYJ4ZxCA$nazDQ12R8BKlST89Q/zf/q+8iD2u09f9ImVn9lvBo5Y";

    // [spec:trapezia:req:password.strategy.hashing+2/test]
    #[test]
    fn verifies_hashes_from_earlier_argon2_releases() {
        let strategy =
            Argon2idStrategy::new(b"fixture-pepper-0123456789abcdef!".to_vec(), 19, 2, 1).unwrap();
        assert!(strategy
            .verify_password(ARGON2_05_HASH, "correct horse battery staple")
            .unwrap());
        assert!(!strategy
            .verify_password(ARGON2_05_HASH, "incorrect horse battery staple")
            .unwrap());
    }
}
