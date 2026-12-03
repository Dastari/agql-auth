use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// Authentication flow tracked by the abuse-protection store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuthRateLimitFlow {
    /// Username/password login.
    PasswordLogin,
    /// One-time login code verification.
    LoginCodeVerification,
    /// TOTP code verification.
    TotpVerification,
    /// Password-reset token consumption.
    PasswordResetTokenConsumption,
    /// Password-reset email request.
    PasswordResetRequest,
    /// Login-code email request.
    LoginCodeRequest,
}

impl AuthRateLimitFlow {
    /// Stable store value for this flow.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PasswordLogin => "password_login",
            Self::LoginCodeVerification => "login_code_verification",
            Self::TotpVerification => "totp_verification",
            Self::PasswordResetTokenConsumption => "password_reset_token_consumption",
            Self::PasswordResetRequest => "password_reset_request",
            Self::LoginCodeRequest => "login_code_request",
        }
    }
}

/// Abuse-protection bucket type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuthRateLimitBucket {
    /// Bucket keyed by normalized principal or local user ID.
    Principal,
    /// Bucket keyed by client IP address.
    Client,
}

impl AuthRateLimitBucket {
    /// Stable store value for this bucket.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Principal => "principal",
            Self::Client => "client",
        }
    }
}

/// Opaque key for a persisted abuse-protection bucket.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AuthRateLimitKey {
    /// Flow being protected.
    pub flow: AuthRateLimitFlow,
    /// Bucket type being protected.
    pub bucket: AuthRateLimitBucket,
    /// SHA-256 hash of the normalized bucket value.
    pub value_hash: String,
}

impl AuthRateLimitKey {
    /// Creates an abuse-protection bucket key.
    pub fn new(
        flow: AuthRateLimitFlow,
        bucket: AuthRateLimitBucket,
        value_hash: impl Into<String>,
    ) -> Self {
        Self {
            flow,
            bucket,
            value_hash: value_hash.into(),
        }
    }
}

impl fmt::Debug for AuthRateLimitKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRateLimitKey")
            .field("flow", &self.flow)
            .field("bucket", &self.bucket)
            .field("value_hash", &"[redacted]")
            .finish()
    }
}

/// Persisted abuse-protection state for one flow/bucket key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthRateLimitState {
    /// Store key.
    pub key: AuthRateLimitKey,
    /// Attempts recorded in the current rolling window.
    pub attempts: u32,
    /// First attempt in the current rolling window.
    pub first_attempt_at: OffsetDateTime,
    /// Latest recorded attempt.
    pub last_attempt_at: OffsetDateTime,
    /// Backoff expiry, if exponential backoff is active.
    pub backoff_until: Option<OffsetDateTime>,
    /// Lockout expiry, if temporary lockout is active.
    pub locked_until: Option<OffsetDateTime>,
    /// Time after which stores may delete this state.
    pub expires_at: OffsetDateTime,
}

impl AuthRateLimitState {
    /// Creates a rate-limit state record with no active backoff or lockout.
    pub fn new(
        key: AuthRateLimitKey,
        attempts: u32,
        first_attempt_at: OffsetDateTime,
        last_attempt_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Self {
        Self {
            key,
            attempts,
            first_attempt_at,
            last_attempt_at,
            backoff_until: None,
            locked_until: None,
            expires_at,
        }
    }

    /// Sets the active backoff expiry timestamp.
    #[must_use]
    pub fn with_backoff_until(mut self, backoff_until: Option<OffsetDateTime>) -> Self {
        self.backoff_until = backoff_until;
        self
    }

    /// Sets the active lockout expiry timestamp.
    #[must_use]
    pub fn with_locked_until(mut self, locked_until: Option<OffsetDateTime>) -> Self {
        self.locked_until = locked_until;
        self
    }
}

/// Versioned snapshot used for atomic abuse-state compare-and-swap.
///
/// Every committed replacement receives a fresh random revision. Revisions
/// must never be reused for the same key, including after clear and reinsert,
/// so a stale operation cannot succeed through an ABA cycle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthRateLimitSnapshot {
    /// Persisted rate-limit state.
    pub state: AuthRateLimitState,
    /// Opaque, non-secret concurrency revision.
    pub revision: Uuid,
}

impl AuthRateLimitSnapshot {
    /// Creates a versioned snapshot for compare-and-swap updates.
    pub fn new(state: AuthRateLimitState, revision: Uuid) -> Self {
        Self { state, revision }
    }
}
