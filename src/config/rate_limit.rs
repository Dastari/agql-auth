use time::Duration;

use crate::errors::AuthError;

/// Maximum duration accepted for an enabled [`AuthRateLimitPolicy`] window,
/// backoff, lockout, or state TTL.
pub const MAX_RATE_LIMIT_DURATION: Duration = Duration::days(365);

/// Abuse-protection configuration for authentication flows.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AuthRateLimitConfig {
    /// Policy for credential verification failures.
    pub credential: AuthRateLimitPolicy,
    /// Policy for email/request initiation flows.
    pub request: AuthRateLimitPolicy,
}

impl Default for AuthRateLimitConfig {
    fn default() -> Self {
        Self {
            credential: AuthRateLimitPolicy::credential_default(),
            request: AuthRateLimitPolicy::request_default(),
        }
    }
}

impl AuthRateLimitConfig {
    /// Creates the default abuse-protection configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a configuration with both credential and request rate limits disabled.
    pub fn disabled() -> Self {
        Self {
            credential: AuthRateLimitPolicy::disabled(),
            request: AuthRateLimitPolicy::disabled(),
        }
    }

    /// Sets the credential verification rate-limit policy.
    #[must_use]
    pub fn with_credential(mut self, policy: AuthRateLimitPolicy) -> Self {
        self.credential = policy;
        self
    }

    /// Sets the request initiation rate-limit policy.
    #[must_use]
    pub fn with_request(mut self, policy: AuthRateLimitPolicy) -> Self {
        self.request = policy;
        self
    }

    pub(crate) fn validate_at(&self, now: time::OffsetDateTime) -> crate::AuthResult<()> {
        self.credential.validate_at("credential rate limit", now)?;
        self.request.validate_at("request rate limit", now)
    }
}

/// Exponential-backoff and lockout policy for a family of auth flows.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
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

impl Default for AuthRateLimitPolicy {
    fn default() -> Self {
        Self::credential_default()
    }
}

impl AuthRateLimitPolicy {
    /// Returns the default policy for credential verification flows.
    pub fn credential_default() -> Self {
        Self {
            enabled: true,
            window: Duration::minutes(15),
            backoff_after_attempts: 3,
            max_attempts_before_lockout: 10,
            base_backoff: Duration::seconds(1),
            max_backoff: Duration::minutes(5),
            lockout_duration: Duration::minutes(15),
            state_ttl: Duration::hours(1),
        }
    }

    /// Returns the default policy for request initiation flows.
    pub fn request_default() -> Self {
        Self {
            enabled: true,
            window: Duration::hours(1),
            backoff_after_attempts: 1,
            max_attempts_before_lockout: 5,
            base_backoff: Duration::minutes(1),
            max_backoff: Duration::hours(1),
            lockout_duration: Duration::hours(1),
            state_ttl: Duration::hours(6),
        }
    }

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

    /// Enables or disables this policy.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Sets the rolling attempt-counting window.
    #[must_use]
    pub fn with_window(mut self, window: Duration) -> Self {
        self.window = window;
        self
    }

    /// Sets the first attempt count that starts exponential backoff.
    #[must_use]
    pub fn with_backoff_after_attempts(mut self, attempts: u32) -> Self {
        self.backoff_after_attempts = attempts;
        self
    }

    /// Sets the first attempt count that starts a temporary lockout.
    #[must_use]
    pub fn with_max_attempts_before_lockout(mut self, attempts: u32) -> Self {
        self.max_attempts_before_lockout = attempts;
        self
    }

    /// Sets the initial exponential-backoff duration.
    #[must_use]
    pub fn with_base_backoff(mut self, backoff: Duration) -> Self {
        self.base_backoff = backoff;
        self
    }

    /// Sets the maximum exponential-backoff duration.
    #[must_use]
    pub fn with_max_backoff(mut self, backoff: Duration) -> Self {
        self.max_backoff = backoff;
        self
    }

    /// Sets the temporary lockout duration.
    #[must_use]
    pub fn with_lockout_duration(mut self, lockout_duration: Duration) -> Self {
        self.lockout_duration = lockout_duration;
        self
    }

    /// Sets the persisted state expiry after the latest recorded attempt.
    #[must_use]
    pub fn with_state_ttl(mut self, state_ttl: Duration) -> Self {
        self.state_ttl = state_ttl;
        self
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
