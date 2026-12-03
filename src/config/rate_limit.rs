use time::Duration;

use crate::errors::AuthError;

/// Maximum duration accepted for an enabled [`AuthRateLimitPolicy`] window,
/// backoff, lockout, or state TTL.
pub const MAX_RATE_LIMIT_DURATION: Duration = Duration::days(365);

/// Abuse-protection configuration for authentication flows.
#[derive(Debug, Clone)]
pub struct AuthRateLimitConfig {
    /// Policy for credential verification failures.
    pub credential: AuthRateLimitPolicy,
    /// Policy for email/request initiation flows.
    pub request: AuthRateLimitPolicy,
}

impl Default for AuthRateLimitConfig {
    fn default() -> Self {
        Self {
            credential: AuthRateLimitPolicy {
                enabled: true,
                window: Duration::minutes(15),
                backoff_after_attempts: 3,
                max_attempts_before_lockout: 10,
                base_backoff: Duration::seconds(1),
                max_backoff: Duration::minutes(5),
                lockout_duration: Duration::minutes(15),
                state_ttl: Duration::hours(1),
            },
            request: AuthRateLimitPolicy {
                enabled: true,
                window: Duration::hours(1),
                backoff_after_attempts: 1,
                max_attempts_before_lockout: 5,
                base_backoff: Duration::minutes(1),
                max_backoff: Duration::hours(1),
                lockout_duration: Duration::hours(1),
                state_ttl: Duration::hours(6),
            },
        }
    }
}

impl AuthRateLimitConfig {
    pub(crate) fn validate_at(&self, now: time::OffsetDateTime) -> crate::AuthResult<()> {
        self.credential.validate_at("credential rate limit", now)?;
        self.request.validate_at("request rate limit", now)
    }
}

/// Exponential-backoff and lockout policy for a family of auth flows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRateLimitPolicy {
    /// Disables checks and recording when `false`.
    pub enabled: bool,
    /// Rolling window used to count attempts.
    pub window: Duration,
    /// First attempt count that starts exponential backoff.
    pub backoff_after_attempts: u32,
    /// First attempt count that starts a temporary lockout.
    pub max_attempts_before_lockout: u32,
    /// Initial backoff duration.
    pub base_backoff: Duration,
    /// Maximum exponential-backoff duration.
    pub max_backoff: Duration,
    /// Lockout duration once `max_attempts_before_lockout` is reached.
    pub lockout_duration: Duration,
    /// Expiry for persisted state after the latest recorded attempt.
    pub state_ttl: Duration,
}

impl AuthRateLimitPolicy {
    /// Returns a disabled policy.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            window: Duration::minutes(1),
            backoff_after_attempts: 1,
            max_attempts_before_lockout: 1,
            base_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
            lockout_duration: Duration::ZERO,
            state_ttl: Duration::minutes(1),
        }
    }

    fn validate_at(&self, name: &str, now: time::OffsetDateTime) -> crate::AuthResult<()> {
        if !self.enabled {
            return Ok(());
        }

        if self.window <= Duration::ZERO {
            return Err(AuthError::InvalidConfiguration(format!(
                "{name} window must be greater than zero"
            )));
        }
        if self.backoff_after_attempts == 0 {
            return Err(AuthError::InvalidConfiguration(format!(
                "{name} backoff_after_attempts must be greater than zero"
            )));
        }
        if self.max_attempts_before_lockout == 0 {
            return Err(AuthError::InvalidConfiguration(format!(
                "{name} max_attempts_before_lockout must be greater than zero"
            )));
        }
        if self.backoff_after_attempts > self.max_attempts_before_lockout {
            return Err(AuthError::InvalidConfiguration(format!(
                "{name} backoff_after_attempts must not exceed max_attempts_before_lockout"
            )));
        }
        if self.base_backoff < Duration::ZERO
            || self.max_backoff < Duration::ZERO
            || self.lockout_duration < Duration::ZERO
        {
            return Err(AuthError::InvalidConfiguration(format!(
                "{name} durations must not be negative"
            )));
        }
        if self.max_backoff < self.base_backoff {
            return Err(AuthError::InvalidConfiguration(format!(
                "{name} max_backoff must not be less than base_backoff"
            )));
        }
        if self.state_ttl <= Duration::ZERO {
            return Err(AuthError::InvalidConfiguration(format!(
                "{name} state_ttl must be greater than zero"
            )));
        }

        for (field, duration) in [
            ("window", self.window),
            ("base_backoff", self.base_backoff),
            ("max_backoff", self.max_backoff),
            ("lockout_duration", self.lockout_duration),
            ("state_ttl", self.state_ttl),
        ] {
            if duration > MAX_RATE_LIMIT_DURATION || now.checked_add(duration).is_none() {
                return Err(AuthError::InvalidConfiguration(format!(
                    "{name} {field} exceeds the supported maximum"
                )));
            }
        }

        Ok(())
    }
}
