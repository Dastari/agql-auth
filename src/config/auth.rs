use std::fmt;

use serde::{Deserialize, Serialize};
use time::Duration;
use zeroize::Zeroize;

use super::AuthRateLimitConfig;
use crate::errors::AuthError;

/// Default absolute session lifetime: [`AuthConfig::max_session_lifetime`].
pub const DEFAULT_MAX_SESSION_LIFETIME: Duration = Duration::days(90);

/// Runtime configuration for [`crate::AuthService`].
///
/// `AuthConfig::new(secret)` and [`AuthConfig::with_hs256_secret`] configure
/// HS256 signing with a minimum 32-byte secret. Use
/// [`AuthConfig::with_rs256_pem`] when local
/// `agql-auth` tokens need to be validated by routers or services that should
/// only receive public key material.
///
/// Dropping `AuthConfig` zeroizes signing secrets through [`JwtSigningConfig`].
#[derive(Clone)]
#[non_exhaustive]
pub struct AuthConfig {
    /// Expected issuer for locally issued JWTs.
    pub issuer: String,
    /// Expected audience for locally issued JWTs.
    pub audience: String,
    /// Configured local JWT signing mode.
    pub jwt_signing: JwtSigningConfig,
    /// Verification-only RS256 public keys from earlier signing keys.
    ///
    /// They are published by [`crate::AuthService::jwks`] and accepted by the
    /// service's own validation when a token's `kid` names them, but are never
    /// used to sign. Keep a key here until every token it signed has expired;
    /// see `docs/key-rotation.md`. Requires RS256 signing.
    pub previous_verification_keys: Vec<JwtVerificationKey>,
    /// Ordinary session access-token lifetime.
    ///
    /// Must not exceed [`Self::max_access_token_ttl`].
    pub access_token_ttl: Duration,
    /// Maximum allowed access-token lifetime for custom TTLs.
    ///
    /// Used by access-token-only and delegated grants. Ordinary refreshable
    /// sessions use `access_token_ttl` independently; hosts must configure that
    /// lifetime separately.
    pub max_access_token_ttl: Duration,
    /// Maximum lifetime of an existing-session-bound delegated access token.
    ///
    /// Delegated expiry is also clamped to the requested TTL and the remaining
    /// authoritative session lifetime. Defaults to 15 minutes.
    pub max_session_bound_delegation_ttl: Duration,
    /// Refresh-token lifetime.
    pub refresh_token_ttl: Duration,
    /// Absolute session lifetime, measured from the session's first issuance.
    ///
    /// Refresh rotation never extends a session family past it: each
    /// replacement expires at the earlier of `refresh_token_ttl` from rotation
    /// and the deadline recorded at issuance in
    /// [`StoredRefreshToken::session_expires_at`](crate::StoredRefreshToken::session_expires_at).
    /// A record without a recorded deadline is never extended past its own
    /// expiry. `None` lets rotation slide indefinitely. Defaults to 90 days.
    pub max_session_lifetime: Option<Duration>,
    /// Claim shape used for newly issued access-token scopes.
    ///
    /// Version 0.14 defaults to [`AccessTokenScopeClaimFormat::Standard`]. Use
    /// [`AccessTokenScopeClaimFormat::LegacyArray`] only during a staged
    /// migration for consumers that cannot yet read the OAuth `scope` claim.
    pub access_token_scope_claim_format: AccessTokenScopeClaimFormat,
    /// Whether access-token validation accepts the pre-0.14 `scopes` array.
    ///
    /// Defaults to [`LegacyScopeClaims::Reject`]. Select
    /// [`LegacyScopeClaims::Accept`] only while tokens in the pre-0.14 format
    /// are still in circulation, for example when issuing with
    /// [`AccessTokenScopeClaimFormat::LegacyArray`]. A token containing
    /// conflicting `scope` and `scopes` values is rejected in either mode.
    pub legacy_scope_claims: LegacyScopeClaims,
    /// Abuse-protection settings for credential and request flows.
    pub rate_limits: AuthRateLimitConfig,
    /// Argon2id parameters and the password length cap.
    #[cfg(feature = "password")]
    pub password_hashing: PasswordHashingConfig,
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("AuthConfig");
        debug
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("jwt_signing", &self.jwt_signing)
            .field(
                "previous_verification_keys",
                &self.previous_verification_keys,
            )
            .field("access_token_ttl", &self.access_token_ttl)
            .field("max_access_token_ttl", &self.max_access_token_ttl)
            .field(
                "max_session_bound_delegation_ttl",
                &self.max_session_bound_delegation_ttl,
            )
            .field("refresh_token_ttl", &self.refresh_token_ttl)
            .field("max_session_lifetime", &self.max_session_lifetime)
            .field(
                "access_token_scope_claim_format",
                &self.access_token_scope_claim_format,
            )
            .field("legacy_scope_claims", &self.legacy_scope_claims)
            .field("rate_limits", &self.rate_limits);
        #[cfg(feature = "password")]
        debug.field("password_hashing", &self.password_hashing);
        debug.finish()
    }
}

impl AuthConfig {
    /// Creates a legacy HS256 configuration from a symmetric secret.
    ///
    /// The secret is validated by [`AuthConfig::validate`] and
    /// [`crate::AuthService::new`] and must be at least 32 bytes.
    pub fn new(jwt_secret: impl Into<String>) -> Self {
        Self::with_hs256_secret(jwt_secret)
    }

    /// Creates an explicit HS256 configuration from a symmetric secret.
    ///
    /// The secret is validated by [`AuthConfig::validate`] and
    /// [`crate::AuthService::new`] and must be at least 32 bytes.
    pub fn with_hs256_secret(secret: impl Into<String>) -> Self {
        Self {
            issuer: "agql-auth".to_string(),
            audience: "agql-auth-clients".to_string(),
            jwt_signing: JwtSigningConfig::Hs256 {
                secret: secret.into(),
            },
            previous_verification_keys: Vec::new(),
            access_token_ttl: Duration::minutes(15),
            max_access_token_ttl: Duration::hours(24),
            max_session_bound_delegation_ttl: Duration::minutes(15),
            refresh_token_ttl: Duration::days(30),
            max_session_lifetime: Some(DEFAULT_MAX_SESSION_LIFETIME),
            access_token_scope_claim_format: AccessTokenScopeClaimFormat::Standard,
            legacy_scope_claims: LegacyScopeClaims::Reject,
            rate_limits: AuthRateLimitConfig::default(),
            #[cfg(feature = "password")]
            password_hashing: PasswordHashingConfig::default(),
        }
    }

    /// Creates an RS256 configuration from PEM-encoded key material.
    ///
    /// The private key is used only for signing. The public key is used for
    /// local validation and JWKS export. `key_id` must be non-empty.
    pub fn with_rs256_pem(
        private_key_pem: impl Into<String>,
        public_key_pem: impl Into<String>,
        key_id: impl Into<String>,
    ) -> Self {
        Self {
            issuer: "agql-auth".to_string(),
            audience: "agql-auth-clients".to_string(),
            jwt_signing: JwtSigningConfig::Rs256 {
                private_key_pem: private_key_pem.into(),
                public_key_pem: public_key_pem.into(),
                key_id: key_id.into(),
            },
            previous_verification_keys: Vec::new(),
            access_token_ttl: Duration::minutes(15),
            max_access_token_ttl: Duration::hours(24),
            max_session_bound_delegation_ttl: Duration::minutes(15),
            refresh_token_ttl: Duration::days(30),
            max_session_lifetime: Some(DEFAULT_MAX_SESSION_LIFETIME),
            access_token_scope_claim_format: AccessTokenScopeClaimFormat::Standard,
            legacy_scope_claims: LegacyScopeClaims::Reject,
            rate_limits: AuthRateLimitConfig::default(),
            #[cfg(feature = "password")]
            password_hashing: PasswordHashingConfig::default(),
        }
    }

    /// Replaces the local JWT signing configuration.
    ///
    /// The previous signing configuration is dropped and its secret material
    /// is zeroized.
    pub fn set_jwt_signing(&mut self, signing: JwtSigningConfig) {
        self.jwt_signing = signing;
    }

    /// Sets the expected issuer for locally issued JWTs.
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = issuer.into();
        self
    }

    /// Sets the expected audience for locally issued JWTs.
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = audience.into();
        self
    }

    /// Replaces the local JWT signing configuration.
    #[must_use]
    pub fn with_jwt_signing(mut self, signing: JwtSigningConfig) -> Self {
        self.set_jwt_signing(signing);
        self
    }

    /// Adds a verification-only public key from an earlier RS256 signing key.
    ///
    /// See [`Self::previous_verification_keys`].
    #[must_use]
    pub fn with_previous_verification_key(
        mut self,
        key_id: impl Into<String>,
        public_key_pem: impl Into<String>,
    ) -> Self {
        self.previous_verification_keys
            .push(JwtVerificationKey::rs256_pem(key_id, public_key_pem));
        self
    }

    /// Replaces the list of verification-only public keys from earlier RS256 signing keys.
    #[must_use]
    pub fn with_previous_verification_keys<I>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = JwtVerificationKey>,
    {
        self.previous_verification_keys = keys.into_iter().collect();
        self
    }

    /// Sets the ordinary session access-token lifetime.
    #[must_use]
    pub fn with_access_token_ttl(mut self, ttl: Duration) -> Self {
        self.access_token_ttl = ttl;
        self
    }

    /// Sets the maximum allowed access-token lifetime for custom TTLs.
    #[must_use]
    pub fn with_max_access_token_ttl(mut self, ttl: Duration) -> Self {
        self.max_access_token_ttl = ttl;
        self
    }

    /// Sets the maximum lifetime for existing-session-bound delegations.
    #[must_use]
    pub fn with_max_session_bound_delegation_ttl(mut self, ttl: Duration) -> Self {
        self.max_session_bound_delegation_ttl = ttl;
        self
    }

    /// Sets the refresh-token lifetime.
    #[must_use]
    pub fn with_refresh_token_ttl(mut self, ttl: Duration) -> Self {
        self.refresh_token_ttl = ttl;
        self
    }

    /// Sets the absolute session lifetime, or `None` to allow indefinite sliding rotation.
    #[must_use]
    pub fn with_max_session_lifetime(mut self, lifetime: Option<Duration>) -> Self {
        self.max_session_lifetime = lifetime;
        self
    }

    /// Selects the claim shape used for newly issued access-token scopes.
    #[must_use]
    pub fn with_access_token_scope_claim_format(
        mut self,
        format: AccessTokenScopeClaimFormat,
    ) -> Self {
        self.access_token_scope_claim_format = format;
        self
    }

    /// Selects whether validation accepts the pre-0.14 `scopes` array.
    #[must_use]
    pub fn with_legacy_scope_claims(mut self, policy: LegacyScopeClaims) -> Self {
        self.legacy_scope_claims = policy;
        self
    }

    /// Sets abuse-protection rate-limit configuration.
    #[must_use]
    pub fn with_rate_limits(mut self, rate_limits: AuthRateLimitConfig) -> Self {
        self.rate_limits = rate_limits;
        self
    }

    /// Sets Argon2id password-hashing configuration and password length cap.
    #[cfg(feature = "password")]
    #[must_use]
    pub fn with_password_hashing(mut self, password_hashing: PasswordHashingConfig) -> Self {
        self.password_hashing = password_hashing;
        self
    }

    /// Validates the authentication configuration, including JWT signing and
    /// verification keys, lifetimes, password hashing, and rate-limit policies.
    ///
    /// Hosts can call this at startup to fail fast before constructing
    /// [`crate::AuthService`], without computing the service's dummy Argon2id
    /// hash.
    pub fn validate(&self) -> crate::AuthResult<()> {
        self.validate_at(time::OffsetDateTime::now_utc())
    }

    pub(crate) fn validate_at(&self, now: time::OffsetDateTime) -> crate::AuthResult<()> {
        self.validate_settings_at(now)?;
        crate::service::JwtKeyMaterial::from_config(self)?;
        Ok(())
    }

    pub(crate) fn validate_settings_at(&self, now: time::OffsetDateTime) -> crate::AuthResult<()> {
        self.rate_limits.validate_at(now)?;
        #[cfg(feature = "password")]
        self.password_hashing.argon2()?;
        if self.issuer.trim().is_empty() || self.audience.trim().is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "issuer and audience must not be empty".to_string(),
            ));
        }
        if self.access_token_ttl < Duration::seconds(1) {
            return Err(AuthError::InvalidConfiguration(
                "access-token ttl must be at least 1 second".to_string(),
            ));
        }
        if self.max_access_token_ttl < Duration::seconds(1) {
            return Err(AuthError::InvalidConfiguration(
                "access-token maximum ttl must be at least 1 second".to_string(),
            ));
        }
        crate::util::checked_expiry(now, self.access_token_ttl, "access-token ttl")?;
        crate::util::checked_expiry(now, self.max_access_token_ttl, "access-token maximum ttl")?;
        crate::util::checked_expiry(now, self.refresh_token_ttl, "refresh-token ttl")?;
        if self.access_token_ttl > self.max_access_token_ttl {
            return Err(AuthError::InvalidConfiguration(
                "access-token ttl must not exceed the access-token maximum".to_string(),
            ));
        }
        if let Some(lifetime) = self.max_session_lifetime {
            if lifetime < Duration::seconds(1) {
                return Err(AuthError::InvalidConfiguration(
                    "maximum session lifetime must be at least 1 second".to_string(),
                ));
            }
            crate::util::checked_expiry(now, lifetime, "maximum session lifetime")?;
        }

        if self.max_session_bound_delegation_ttl < Duration::seconds(1)
            || self.max_session_bound_delegation_ttl > self.max_access_token_ttl
        {
            return Err(AuthError::InvalidConfiguration(
                "session-bound delegation ttl ceiling must be at least 1 second and not exceed the access-token maximum"
                    .to_string(),
            ));
        }
        if self.access_token_scope_claim_format == AccessTokenScopeClaimFormat::LegacyArray
            && self.legacy_scope_claims == LegacyScopeClaims::Reject
        {
            return Err(AuthError::InvalidConfiguration(
                "legacy scope issuance requires legacy scope validation during migration"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Default for [`PasswordHashingConfig::max_password_bytes`].
#[cfg(feature = "password")]
pub const DEFAULT_MAX_PASSWORD_BYTES: usize = 1024;
/// Upper bound for [`PasswordHashingConfig::max_password_bytes`].
#[cfg(feature = "password")]
pub const MAX_PASSWORD_BYTES_LIMIT: usize = 4096;

/// Argon2id parameters for new password hashes, and the password length cap.
///
/// Verification reads the parameters stored in each hash, so changing these
/// affects new hashes only. After a successful login, use
/// [`crate::AuthService::password_hash_needs_rehash`] to find hashes made with
/// other parameters and replace them. The defaults match the `argon2` crate's
/// defaults (19 MiB, 2 iterations, 1 lane), the OWASP minimum for Argon2id.
#[cfg(feature = "password")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PasswordHashingConfig {
    /// Longest password accepted, in UTF-8 bytes. Defaults to
    /// [`DEFAULT_MAX_PASSWORD_BYTES`]; at most [`MAX_PASSWORD_BYTES_LIMIT`].
    ///
    /// A longer password is never hashed. Hashing returns
    /// [`AuthError::PasswordTooLong`]; verification treats it as a wrong
    /// password, `InvalidCredentials`, so login counts it as a credential
    /// failure without queueing Argon2 work.
    pub max_password_bytes: usize,
    /// Argon2 memory cost in KiB.
    pub memory_kib: u32,
    /// Argon2 iterations (time cost).
    pub iterations: u32,
    /// Argon2 lanes (parallelism).
    pub parallelism: u32,
}

#[cfg(feature = "password")]
impl Default for PasswordHashingConfig {
    fn default() -> Self {
        Self {
            max_password_bytes: DEFAULT_MAX_PASSWORD_BYTES,
            memory_kib: argon2::Params::DEFAULT_M_COST,
            iterations: argon2::Params::DEFAULT_T_COST,
            parallelism: argon2::Params::DEFAULT_P_COST,
        }
    }
}

#[cfg(feature = "password")]
impl PasswordHashingConfig {
    /// Creates the default Argon2id password-hashing configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum accepted password length in UTF-8 bytes.
    #[must_use]
    pub fn with_max_password_bytes(mut self, max_password_bytes: usize) -> Self {
        self.max_password_bytes = max_password_bytes;
        self
    }

    /// Sets the Argon2id memory cost in KiB.
    #[must_use]
    pub fn with_memory_kib(mut self, memory_kib: u32) -> Self {
        self.memory_kib = memory_kib;
        self
    }

    /// Sets the Argon2id iteration (time) cost.
    #[must_use]
    pub fn with_iterations(mut self, iterations: u32) -> Self {
        self.iterations = iterations;
        self
    }

    /// Sets the Argon2id lane count (parallelism).
    #[must_use]
    pub fn with_parallelism(mut self, parallelism: u32) -> Self {
        self.parallelism = parallelism;
        self
    }

    pub(crate) fn argon2(&self) -> crate::AuthResult<argon2::Argon2<'static>> {
        if !(1..=MAX_PASSWORD_BYTES_LIMIT).contains(&self.max_password_bytes) {
            return Err(AuthError::InvalidConfiguration(format!(
                "maximum password length must be 1..={MAX_PASSWORD_BYTES_LIMIT} bytes"
            )));
        }
        let params = argon2::Params::new(self.memory_kib, self.iterations, self.parallelism, None)
            .map_err(|error| {
                AuthError::InvalidConfiguration(format!("invalid argon2 parameters: {error}"))
            })?;
        Ok(argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            params,
        ))
    }
}

/// Claim shape used when issuing access-token scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessTokenScopeClaimFormat {
    /// Emit the OAuth space-delimited `scope` string.
    #[default]
    Standard,
    /// Emit the pre-0.14 `scopes` string array.
    ///
    /// This exists only for staged migration and should not be selected for a
    /// new deployment.
    LegacyArray,
}

/// Policy for validating the pre-0.14 access-token `scopes` array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LegacyScopeClaims {
    /// Migration opt-in: accept a legacy array when no conflicting standard
    /// claim is present.
    Accept,
    /// Reject every token containing the legacy array, including an empty one.
    /// The default since 0.27.
    #[default]
    Reject,
}

/// Signing configuration for locally issued `agql-auth` JWTs.
///
/// `Debug` redacts key material, and `Drop` zeroizes the HS256 secret or RS256
/// private key PEM.
#[derive(Clone)]
pub enum JwtSigningConfig {
    /// HS256 signing with a shared symmetric secret.
    Hs256 {
        /// Shared signing and validation secret. Must be at least 32 bytes.
        secret: String,
    },
    /// RS256 signing with private key material and public-key validation.
    Rs256 {
        /// PEM-encoded RSA private key used only for signing.
        private_key_pem: String,
        /// PEM-encoded RSA public key used for local validation and JWKS export.
        public_key_pem: String,
        /// Key identifier placed in JWT headers and JWKS output.
        key_id: String,
    },
}

impl JwtSigningConfig {
    pub(crate) fn zeroize_secrets(&mut self) {
        match self {
            JwtSigningConfig::Hs256 { secret } => secret.zeroize(),
            JwtSigningConfig::Rs256 {
                private_key_pem, ..
            } => private_key_pem.zeroize(),
        }
    }
}

impl Drop for JwtSigningConfig {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl fmt::Debug for JwtSigningConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JwtSigningConfig::Hs256 { .. } => f
                .debug_struct("Hs256")
                .field("secret", &"[redacted]")
                .finish(),
            JwtSigningConfig::Rs256 { key_id, .. } => f
                .debug_struct("Rs256")
                .field("private_key_pem", &"[redacted]")
                .field("public_key_pem", &"[redacted]")
                .field("key_id", key_id)
                .finish(),
        }
    }
}

/// Maximum number of verification-only previous signing keys.
pub const MAX_PREVIOUS_VERIFICATION_KEYS: usize = 8;

/// Verification-only public key of an earlier local signing key.
///
/// Configure it through [`AuthConfig::previous_verification_keys`]. Public key
/// material is not secret, so `Debug` shows the key id only for brevity.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JwtVerificationKey {
    key_id: String,
    public_key_pem: String,
}

impl JwtVerificationKey {
    /// Creates an RS256 verification key from a PEM-encoded public key.
    pub fn rs256_pem(key_id: impl Into<String>, public_key_pem: impl Into<String>) -> Self {
        Self {
            key_id: key_id.into(),
            public_key_pem: public_key_pem.into(),
        }
    }

    /// Key identifier the earlier key placed in JWT headers.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// PEM-encoded RSA public key.
    pub fn public_key_pem(&self) -> &str {
        &self.public_key_pem
    }
}

impl fmt::Debug for JwtVerificationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtVerificationKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// Metadata captured when issuing or rotating a local session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClientMetadata {
    /// Client IP address, if the host chooses to record it.
    pub ip_address: Option<String>,
    /// Client user-agent, if the host chooses to record it.
    pub user_agent: Option<String>,
}

impl ClientMetadata {
    /// Creates empty client metadata.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the client IP address.
    #[must_use]
    pub fn with_ip_address(mut self, ip_address: impl Into<String>) -> Self {
        self.ip_address = Some(ip_address.into());
        self
    }

    /// Sets the client user-agent string.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }
}
