use std::sync::Arc;

use argon2::Argon2;
use argon2::password_hash::{
    PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng,
};
use time::OffsetDateTime;

use super::AuthService;
use crate::AuthResult;
use crate::clock::Clock;
use crate::errors::AuthError;
use crate::stores::{RefreshTokenStore, UserStore};

pub(super) const DUMMY_PASSWORD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$YWdxbC1hdXRoLWR1bW15LXNsdA$8ClNuSX6M3l/dalOcz8a117s1wLv/AbzbJiKA7dS4Ak";

impl<U, R> AuthService<U, R>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
{
    /// Whether a stored hash should be replaced with one made under the
    /// current [`crate::PasswordHashingConfig`].
    ///
    /// True for a hash that is not Argon2id version 19 with exactly the
    /// configured memory, iterations and lanes, or that cannot be parsed. Call
    /// it after a successful login, while the password is at hand, and store
    /// `hash_password(password)` in place of the old hash. It reads only the
    /// hash's parameters and never verifies a password.
    pub fn password_hash_needs_rehash(&self, password_hash: &str) -> bool {
        let Ok(parsed) = PasswordHash::new(password_hash) else {
            return true;
        };
        let Ok(params) = argon2::Params::try_from(&parsed) else {
            return true;
        };
        let current = self.argon2.params();
        parsed.algorithm != argon2::Algorithm::Argon2id.ident()
            || parsed.version != Some(argon2::Version::V0x13.into())
            || params.m_cost() != current.m_cost()
            || params.t_cost() != current.t_cost()
            || params.p_cost() != current.p_cost()
    }

    fn password_too_long(&self, password: &str) -> bool {
        password.len() > self.config.password_hashing.max_password_bytes
    }

    /// Hashes a password synchronously with Argon2. This blocks the caller;
    /// async service entry points use the bounded worker pool.
    ///
    /// Returns [`AuthError::PasswordTooLong`] for a password longer than
    /// [`crate::PasswordHashingConfig::max_password_bytes`].
    pub fn hash_password(&self, password: &str) -> AuthResult<String> {
        if self.password_too_long(password) {
            return Err(AuthError::PasswordTooLong);
        }
        let salt = SaltString::generate(&mut OsRng);
        self.argon2
            .hash_password(password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|err| AuthError::PasswordHashing(err.to_string()))
    }

    /// Verifies a password synchronously against an Argon2 hash. This blocks
    /// the caller; async service entry points use the bounded worker pool.
    ///
    /// A password longer than
    /// [`crate::PasswordHashingConfig::max_password_bytes`] is
    /// [`AuthError::InvalidCredentials`] without Argon2 work.
    pub fn verify_password(&self, password: &str, password_hash: &str) -> AuthResult<()> {
        if self.password_too_long(password) {
            return Err(AuthError::InvalidCredentials);
        }
        let parsed_hash = PasswordHash::new(password_hash)
            .map_err(|err| AuthError::PasswordHashing(err.to_string()))?;
        let result = self
            .argon2
            .verify_password(password.as_bytes(), &parsed_hash)
            .map_err(|_| AuthError::InvalidCredentials);
        #[cfg(test)]
        self.password_work
            .lock()
            .unwrap()
            .push(password_hash.to_owned());
        result
    }

    pub(super) async fn hash_password_async(&self, password: &str) -> AuthResult<String> {
        if self.password_too_long(password) {
            return Err(AuthError::PasswordTooLong);
        }
        let password = zeroize::Zeroizing::new(password.to_owned());
        let argon2 = self.argon2.clone();
        self.password_executor
            .execute(move || {
                let salt = SaltString::generate(&mut OsRng);
                argon2
                    .hash_password(password.as_bytes(), &salt)
                    .map(|hash| hash.to_string())
                    .map_err(|err| AuthError::PasswordHashing(err.to_string()))
            })
            .await
    }

    pub(super) async fn verify_password_async(
        &self,
        password: &str,
        password_hash: &str,
    ) -> AuthResult<()> {
        self.verify_password_async_before(password, password_hash, None)
            .await
    }

    pub(super) async fn verify_password_async_before(
        &self,
        password: &str,
        password_hash: &str,
        deadline: Option<(Arc<dyn Clock>, OffsetDateTime)>,
    ) -> AuthResult<()> {
        // An over-long password can never match: a wrong password, without
        // queueing or Argon2 work. The check does not depend on the account.
        if self.password_too_long(password) {
            return Err(AuthError::InvalidCredentials);
        }
        let password = zeroize::Zeroizing::new(password.to_owned());
        // The fixed dummy hash stands for the configured parameters.
        let password_hash = if password_hash == DUMMY_PASSWORD_HASH {
            self.dummy_password_hash.to_string()
        } else {
            password_hash.to_owned()
        };
        let argon2 = self.argon2.clone();
        #[cfg(test)]
        let password_work = self.password_work.clone();
        self.password_executor
            .execute(move || {
                if deadline.is_some_and(|(clock, expiry)| clock.now() >= expiry) {
                    return Err(AuthError::LoginChallengeExpired);
                }
                let parsed = PasswordHash::new(&password_hash)
                    .map_err(|err| AuthError::PasswordHashing(err.to_string()))?;
                let result = argon2
                    .verify_password(password.as_bytes(), &parsed)
                    .map_err(|_| AuthError::InvalidCredentials);
                #[cfg(test)]
                password_work.lock().unwrap().push(password_hash);
                result
            })
            .await
    }
}

/// Whether Argon2 verification of `hash` performs real work. Anything else
/// (unparsable, another algorithm, invalid parameters or salt) would fail
/// fast and reveal the stored state, so login verifies the dummy hash instead.
pub(super) fn is_verifiable_password_hash(hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    let mut salt = [0u8; 64];
    argon2::Algorithm::try_from(parsed.algorithm).is_ok()
        && parsed
            .version
            .is_none_or(|version| argon2::Version::try_from(version).is_ok())
        && argon2::Params::try_from(&parsed).is_ok()
        && parsed.hash.is_some()
        && parsed.salt.is_some_and(|value| {
            value
                .decode_b64(&mut salt)
                .is_ok_and(|bytes| bytes.len() >= argon2::MIN_SALT_LEN)
        })
}

/// The dummy hash under `config`'s parameters. The defaults reuse the fixed
/// constant; other parameters hash a fixed input once, at construction.
pub(super) fn dummy_password_hash(
    config: &crate::PasswordHashingConfig,
    argon2: &Argon2<'static>,
) -> AuthResult<Arc<str>> {
    let defaults = crate::PasswordHashingConfig::default();
    if (config.memory_kib, config.iterations, config.parallelism)
        == (
            defaults.memory_kib,
            defaults.iterations,
            defaults.parallelism,
        )
    {
        return Ok(DUMMY_PASSWORD_HASH.into());
    }
    let salt = SaltString::encode_b64(b"agql-auth-dummy-salt")
        .map_err(|err| AuthError::PasswordHashing(err.to_string()))?;
    argon2
        .hash_password(b"agql-auth-dummy-password", &salt)
        .map(|hash| hash.to_string().into())
        .map_err(|err| AuthError::PasswordHashing(err.to_string()))
}
