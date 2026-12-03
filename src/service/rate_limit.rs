use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::AuthService;
use crate::AuthResult;
use crate::config::{AuthRateLimitPolicy, ClientMetadata};
use crate::errors::AuthError;
use crate::models::{
    AuthRateLimitBucket, AuthRateLimitFlow, AuthRateLimitKey, AuthRateLimitSnapshot,
    AuthRateLimitState,
};
use crate::stores::{RefreshTokenStore, UserStore};
use crate::util::{hash_rate_limit_segments, hash_rate_limit_segments_ascii_lower_last};

const MAX_RATE_LIMIT_CAS_RETRIES: usize = 256;

impl<U, R> AuthService<U, R>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
{
    /// Records a password-reset request and returns whether the host should
    /// process it.
    ///
    /// `Ok(false)` means the request was throttled or locked and the host
    /// should preserve silent-success semantics without sending email. The
    /// request is recorded only when the principal and client buckets both
    /// admit it, so a throttled client leaves the principal untouched.
    pub async fn should_process_password_reset_request(
        &self,
        principal: &str,
        metadata: ClientMetadata,
    ) -> AuthResult<bool> {
        self.record_request_rate_limit(AuthRateLimitFlow::PasswordResetRequest, principal, metadata)
            .await
    }

    /// Records a login-code request and returns whether the host should process it.
    ///
    /// `Ok(false)` means the request was throttled or locked and the host
    /// should preserve silent-success semantics without sending email. The
    /// request is recorded only when the principal and client buckets both
    /// admit it, so a throttled client leaves the principal untouched.
    pub async fn should_process_login_code_request(
        &self,
        principal: &str,
        metadata: ClientMetadata,
    ) -> AuthResult<bool> {
        self.record_request_rate_limit(AuthRateLimitFlow::LoginCodeRequest, principal, metadata)
            .await
    }

    async fn record_request_rate_limit(
        &self,
        flow: AuthRateLimitFlow,
        principal: &str,
        metadata: ClientMetadata,
    ) -> AuthResult<bool> {
        if principal.trim().is_empty() {
            return Ok(false);
        }
        let rate_limit_keys = self.rate_limit_keys(flow, Some(principal), &metadata);
        self.record_rate_limit_request_if_allowed(
            &self.config.rate_limits.request,
            &rate_limit_keys,
        )
        .await
    }

    pub(super) fn principal_rate_limit_keys(
        &self,
        flow: AuthRateLimitFlow,
        principal: &str,
    ) -> Vec<AuthRateLimitKey> {
        normalize_principal_bucket(principal)
            .map(|trimmed| vec![principal_rate_limit_key(flow, trimmed)])
            .unwrap_or_default()
    }

    pub(crate) fn rate_limit_keys(
        &self,
        flow: AuthRateLimitFlow,
        principal: Option<&str>,
        metadata: &ClientMetadata,
    ) -> Vec<AuthRateLimitKey> {
        let mut keys = Vec::with_capacity(2);
        if let Some(principal) = principal.and_then(normalize_principal_bucket) {
            keys.push(principal_rate_limit_key(flow.clone(), principal));
        }
        if let Some(client) = metadata
            .ip_address
            .as_deref()
            .and_then(normalize_client_bucket)
        {
            keys.push(rate_limit_key(flow, AuthRateLimitBucket::Client, &client));
        }
        keys
    }

    /// Password-login keys. A resolved account is counted by its stable local
    /// user ID, so every spelling or alias the user store accepts shares one
    /// budget; an unknown principal is counted by its normalized input.
    #[cfg(all(test, feature = "password"))]
    pub(crate) fn password_login_rate_limit_keys(
        &self,
        principal: &str,
        user_id: Option<&str>,
        metadata: &ClientMetadata,
    ) -> Vec<AuthRateLimitKey> {
        let flow = AuthRateLimitFlow::PasswordLogin;
        let Some(user_id) = user_id else {
            return self.rate_limit_keys(flow, Some(principal), metadata);
        };
        let mut keys = self.rate_limit_keys(flow.clone(), None, metadata);
        keys.insert(0, account_rate_limit_key(flow, user_id));
        keys
    }

    pub(crate) async fn reject_if_rate_limited(
        &self,
        policy: &AuthRateLimitPolicy,
        keys: &[AuthRateLimitKey],
    ) -> AuthResult<RateLimitPermit> {
        if !policy.enabled || keys.is_empty() {
            return Ok(RateLimitPermit::default());
        }

        let now = self.rate_limit_clock.now();
        let mut locked_until = None;
        let mut backoff_until = None;
        let mut observations = Vec::with_capacity(keys.len());

        for key in keys {
            let snapshot = self
                .rate_limit_store
                .find_auth_rate_limit_state(key)
                .await?;
            if let Some(ref snapshot) = snapshot
                && snapshot.state.expires_at > now
            {
                if let Some(until) = snapshot.state.locked_until.filter(|until| *until > now) {
                    locked_until = Some(max_time(locked_until, until));
                } else if let Some(until) =
                    snapshot.state.backoff_until.filter(|until| *until > now)
                {
                    backoff_until = Some(max_time(backoff_until, until));
                }
            }
            observations.push(RateLimitObservation {
                key: key.clone(),
                snapshot,
            });
        }

        if let Some(until) = locked_until {
            return Err(AuthError::AuthLocked {
                retry_after_seconds: retry_after_seconds(now, until),
            });
        }
        if let Some(until) = backoff_until {
            return Err(AuthError::AuthThrottled {
                retry_after_seconds: retry_after_seconds(now, until),
            });
        }

        Ok(RateLimitPermit { observations })
    }

    pub(super) async fn record_rate_limit_attempt_with_permit(
        &self,
        policy: &AuthRateLimitPolicy,
        permit: RateLimitPermit,
    ) -> AuthResult<()> {
        if !policy.enabled || permit.observations.is_empty() {
            return Ok(());
        }

        for observation in permit.observations {
            match self
                .record_rate_limit_attempt_for_key(
                    policy,
                    &observation.key,
                    false,
                    Some(observation.snapshot),
                )
                .await?
            {
                RateLimitRecordOutcome::Recorded(_) => {}
                RateLimitRecordOutcome::Denied(_) => {
                    return Err(AuthError::Store(
                        "credential failure recording was unexpectedly denied".to_string(),
                    ));
                }
            }
        }

        Ok(())
    }

    /// Counts one attempt against every key before the caller verifies anything.
    ///
    /// Every key is evaluated before any is recorded. Each record is an atomic
    /// compare-and-swap that rechecks backoff and lockout against the state it
    /// replaces, so concurrent callers cannot share the last admitted attempt.
    /// If a key denies or cannot be recorded, keys this call already recorded
    /// are refunded and the denial or store error is returned. The reservation
    /// stays counted as a failure unless the caller settles or refunds it.
    pub(crate) async fn reserve_rate_limit_attempt(
        &self,
        policy: &AuthRateLimitPolicy,
        keys: &[AuthRateLimitKey],
    ) -> AuthResult<RateLimitReservation> {
        self.reserve_rate_limit_keys(policy, keys, false).await
    }

    /// Reserves a credential check: the principal bucket is counted before
    /// verification as [`Self::reserve_rate_limit_attempt`] does, while shared
    /// client buckets are only checked for active backoff or lockout. They are
    /// recorded by [`Self::settle_rate_limit_failure`], so concurrent correct
    /// checks from one address (shared NAT) never throttle each other. The
    /// principal reservation alone bounds guesses and fails closed when the
    /// store cannot record.
    #[cfg(feature = "totp")]
    pub(super) async fn reserve_credential_attempt(
        &self,
        policy: &AuthRateLimitPolicy,
        keys: &[AuthRateLimitKey],
    ) -> AuthResult<RateLimitReservation> {
        self.reserve_rate_limit_keys(policy, keys, true).await
    }

    pub(super) async fn reserve_credential_attempt_with_permit(
        &self,
        policy: &AuthRateLimitPolicy,
        permit: RateLimitPermit,
    ) -> AuthResult<RateLimitReservation> {
        self.reserve_rate_limit_observations(policy, permit.observations, true)
            .await
    }

    async fn reserve_rate_limit_keys(
        &self,
        policy: &AuthRateLimitPolicy,
        keys: &[AuthRateLimitKey],
        defer_client: bool,
    ) -> AuthResult<RateLimitReservation> {
        if !policy.enabled || keys.is_empty() {
            return Ok(RateLimitReservation::default());
        }
        let permit = self.reject_if_rate_limited(policy, keys).await?;
        self.reserve_rate_limit_observations(policy, permit.observations, defer_client)
            .await
    }

    async fn reserve_rate_limit_observations(
        &self,
        policy: &AuthRateLimitPolicy,
        observations: Vec<RateLimitObservation>,
        defer_client: bool,
    ) -> AuthResult<RateLimitReservation> {
        let mut reservation = RateLimitReservation::default();
        if !policy.enabled || observations.is_empty() {
            return Ok(reservation);
        }

        for observation in observations {
            if defer_client && observation.key.bucket == AuthRateLimitBucket::Client {
                reservation.deferred_client_observations.push(observation);
                continue;
            }
            let denial = match self
                .record_rate_limit_attempt_for_key(
                    policy,
                    &observation.key,
                    true,
                    Some(observation.snapshot),
                )
                .await
            {
                Ok(RateLimitRecordOutcome::Recorded(record)) => {
                    reservation.records.push(*record);
                    continue;
                }
                Ok(RateLimitRecordOutcome::Denied(denial)) => denial,
                Err(error) => error,
            };
            // The denial or store error is the outcome; a failed refund only
            // leaves a safe over-count.
            let _ = self
                .refund_rate_limit_reservation(policy, reservation)
                .await;
            return Err(denial);
        }
        Ok(reservation)
    }

    /// Completes a successful reserved attempt.
    ///
    /// Principal buckets are cleared when nothing else was recorded since the
    /// reservation, otherwise only this attempt is refunded. Client buckets
    /// are shared by every principal behind one address, so a success only
    /// refunds its own attempt and leaves other failures counted.
    pub(super) async fn settle_rate_limit_success(
        &self,
        policy: &AuthRateLimitPolicy,
        reservation: RateLimitReservation,
    ) -> AuthResult<()> {
        for record in &reservation.records {
            if record.key.bucket == AuthRateLimitBucket::Principal
                && self
                    .rate_limit_store
                    .clear_auth_rate_limit_state(&record.key, Some(record.written.revision))
                    .await?
            {
                continue;
            }
            self.refund_rate_limit_record(policy, record).await?;
        }
        Ok(())
    }

    /// Completes a reserved credential check that failed: the principal
    /// attempt stays counted and each deferred client bucket records one
    /// failure. Call it on every failed check, before returning its error.
    pub(super) async fn settle_rate_limit_failure(
        &self,
        policy: &AuthRateLimitPolicy,
        reservation: RateLimitReservation,
    ) -> AuthResult<()> {
        self.record_rate_limit_attempt_with_permit(
            policy,
            RateLimitPermit {
                observations: reservation.deferred_client_observations,
            },
        )
        .await
    }

    /// Removes a reserved attempt that verified nothing, such as when password
    /// work could not be admitted or host input was invalid.
    pub(crate) async fn refund_rate_limit_reservation(
        &self,
        policy: &AuthRateLimitPolicy,
        reservation: RateLimitReservation,
    ) -> AuthResult<()> {
        let mut result = Ok(());
        for record in reservation.records.iter().rev() {
            if let Err(error) = self.refund_rate_limit_record(policy, record).await {
                result = result.and(Err(error));
            }
        }
        result
    }

    async fn refund_rate_limit_record(
        &self,
        policy: &AuthRateLimitPolicy,
        record: &RateLimitRecord,
    ) -> AuthResult<()> {
        for _ in 0..MAX_RATE_LIMIT_CAS_RETRIES {
            let Some(current) = self
                .rate_limit_store
                .find_auth_rate_limit_state(&record.key)
                .await?
            else {
                return Ok(());
            };
            let now = self.rate_limit_clock.now();
            let replacement = if current.revision == record.written.revision {
                // Nothing was recorded since this attempt: restore what it replaced.
                record
                    .previous
                    .clone()
                    .filter(|previous| previous.expires_at > now)
            } else if current.state.expires_at <= now
                || current.state.first_attempt_at != record.written.state.first_attempt_at
            {
                // The window this attempt was counted in has ended.
                return Ok(());
            } else {
                refunded_rate_limit_state(&current.state, policy)?
            };
            let applied = match replacement {
                Some(state) => {
                    self.rate_limit_store
                        .compare_exchange_auth_rate_limit_state(
                            &record.key,
                            Some(current.revision),
                            AuthRateLimitSnapshot {
                                state,
                                revision: Uuid::new_v4(),
                            },
                        )
                        .await?
                }
                None => {
                    self.rate_limit_store
                        .clear_auth_rate_limit_state(&record.key, Some(current.revision))
                        .await?
                }
            };
            if applied {
                return Ok(());
            }
        }

        Err(AuthError::Store(
            "rate-limit refund compare-and-swap retry limit exceeded".to_string(),
        ))
    }

    /// Admits a request only when every key allows it, then records it
    /// against every key.
    async fn record_rate_limit_request_if_allowed(
        &self,
        policy: &AuthRateLimitPolicy,
        keys: &[AuthRateLimitKey],
    ) -> AuthResult<bool> {
        match self.reserve_rate_limit_attempt(policy, keys).await {
            Ok(_) => Ok(true),
            Err(AuthError::AuthLocked { .. } | AuthError::AuthThrottled { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn record_rate_limit_attempt_for_key(
        &self,
        policy: &AuthRateLimitPolicy,
        key: &AuthRateLimitKey,
        enforce_before_record: bool,
        mut initial_snapshot: Option<Option<AuthRateLimitSnapshot>>,
    ) -> AuthResult<RateLimitRecordOutcome> {
        for _ in 0..MAX_RATE_LIMIT_CAS_RETRIES {
            let current = match initial_snapshot.take() {
                Some(snapshot) => snapshot,
                None => {
                    self.rate_limit_store
                        .find_auth_rate_limit_state(key)
                        .await?
                }
            };
            let now = self.rate_limit_clock.now();

            if enforce_before_record
                && let Some(denial) = current
                    .as_ref()
                    .and_then(|snapshot| active_rate_limit_error(&snapshot.state, now))
            {
                return Ok(RateLimitRecordOutcome::Denied(denial));
            }

            let expected_revision = current.as_ref().map(|snapshot| snapshot.revision);
            let current_state = current.map(|snapshot| snapshot.state);
            let previous = current_state.clone().filter(|state| state.expires_at > now);
            let next = next_rate_limit_state(key.clone(), current_state, policy, now)?;
            let replacement = AuthRateLimitSnapshot {
                state: next,
                revision: Uuid::new_v4(),
            };
            if self
                .rate_limit_store
                .compare_exchange_auth_rate_limit_state(key, expected_revision, replacement.clone())
                .await?
            {
                return Ok(RateLimitRecordOutcome::Recorded(Box::new(
                    RateLimitRecord {
                        key: key.clone(),
                        previous,
                        written: replacement,
                    },
                )));
            }
        }

        Err(AuthError::Store(
            "rate-limit compare-and-swap retry limit exceeded".to_string(),
        ))
    }
}

#[derive(Default)]
pub(crate) struct RateLimitPermit {
    observations: Vec<RateLimitObservation>,
}

impl RateLimitPermit {
    pub(super) fn extend(&mut self, other: Self) {
        self.observations.extend(other.observations);
    }
}

struct RateLimitObservation {
    key: AuthRateLimitKey,
    snapshot: Option<AuthRateLimitSnapshot>,
}

/// Attempts counted before verification. Settle it on success, settle it as a
/// failure when the check fails, or refund it when nothing was verified.
/// Dropping it keeps the principal attempt counted but records nothing on the
/// shared client bucket.
#[derive(Default)]
#[must_use = "a reservation is settled on success or refunded when nothing was verified"]
pub(crate) struct RateLimitReservation {
    records: Vec<RateLimitRecord>,
    /// Shared client buckets of a credential check: checked before the work,
    /// recorded only when the check fails (see [`AuthService::settle_rate_limit_failure`]).
    deferred_client_observations: Vec<RateLimitObservation>,
}

struct RateLimitRecord {
    key: AuthRateLimitKey,
    /// Unexpired state this attempt replaced.
    previous: Option<AuthRateLimitState>,
    written: AuthRateLimitSnapshot,
}

enum RateLimitRecordOutcome {
    Recorded(Box<RateLimitRecord>),
    Denied(AuthError),
}

/// One attempt fewer in the same window, with thresholds recomputed downward.
/// Backoff or lockout set by a later attempt stays while its count holds;
/// dropping below lockout restores backoff when still at or above the backoff
/// threshold.
fn refunded_rate_limit_state(
    state: &AuthRateLimitState,
    policy: &AuthRateLimitPolicy,
) -> AuthResult<Option<AuthRateLimitState>> {
    let attempts = state.attempts.saturating_sub(1);
    if attempts == 0 {
        return Ok(None);
    }
    let mut state = state.clone();
    state.attempts = attempts;
    if attempts < policy.max_attempts_before_lockout {
        let cleared_lockout = state.locked_until.take().is_some();
        if cleared_lockout
            && attempts >= policy.backoff_after_attempts
            && state.backoff_until.is_none()
        {
            let backoff_until = checked_rate_limit_time_add(
                state.last_attempt_at,
                backoff_duration(policy, attempts),
                "rate-limit backoff end",
            )?;
            state.backoff_until = Some(backoff_until);
            state.expires_at = max_time(Some(state.expires_at), backoff_until);
        }
    }
    if attempts < policy.backoff_after_attempts {
        state.backoff_until = None;
    }
    Ok(Some(state))
}

fn active_rate_limit_error(state: &AuthRateLimitState, now: OffsetDateTime) -> Option<AuthError> {
    if state.expires_at <= now {
        return None;
    }
    if let Some(until) = state.locked_until.filter(|until| *until > now) {
        return Some(AuthError::AuthLocked {
            retry_after_seconds: retry_after_seconds(now, until),
        });
    }
    state
        .backoff_until
        .filter(|until| *until > now)
        .map(|until| AuthError::AuthThrottled {
            retry_after_seconds: retry_after_seconds(now, until),
        })
}

fn normalize_principal_bucket(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn normalize_client_bucket(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = match trimmed.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.to_string(),
        Ok(std::net::IpAddr::V6(v6)) => v6
            .to_ipv4_mapped()
            .map_or_else(|| v6.to_string(), |v4| v4.to_string()),
        Err(_) => trimmed.to_ascii_lowercase(),
    };
    Some(normalized)
}

/// Account keys hash an `account` segment that the `principal` form never
/// produces, so no submitted principal collides with a user ID.
#[cfg(feature = "password")]
pub(super) fn account_rate_limit_key(flow: AuthRateLimitFlow, user_id: &str) -> AuthRateLimitKey {
    AuthRateLimitKey {
        value_hash: hash_rate_limit_segments(&[flow.as_str(), "account", user_id]),
        flow,
        bucket: AuthRateLimitBucket::Principal,
    }
}

pub(super) fn principal_rate_limit_key(
    flow: AuthRateLimitFlow,
    trimmed_value: &str,
) -> AuthRateLimitKey {
    AuthRateLimitKey {
        value_hash: hash_rate_limit_segments_ascii_lower_last(
            &[flow.as_str(), AuthRateLimitBucket::Principal.as_str()],
            trimmed_value,
        ),
        flow,
        bucket: AuthRateLimitBucket::Principal,
    }
}

fn rate_limit_key(
    flow: AuthRateLimitFlow,
    bucket: AuthRateLimitBucket,
    normalized_value: &str,
) -> AuthRateLimitKey {
    AuthRateLimitKey {
        value_hash: hash_rate_limit_segments(&[flow.as_str(), bucket.as_str(), normalized_value]),
        flow,
        bucket,
    }
}

fn next_rate_limit_state(
    key: AuthRateLimitKey,
    current: Option<AuthRateLimitState>,
    policy: &AuthRateLimitPolicy,
    now: OffsetDateTime,
) -> AuthResult<AuthRateLimitState> {
    let reset_window = match current.as_ref() {
        None => true,
        Some(state) => {
            if state.expires_at <= now {
                true
            } else {
                checked_rate_limit_time_add(
                    state.first_attempt_at,
                    policy.window,
                    "rate-limit window end",
                )? <= now
            }
        }
    };
    let (attempts, first_attempt_at) = if reset_window {
        (1, now)
    } else {
        let state = current.as_ref().expect("checked above");
        (state.attempts.saturating_add(1), state.first_attempt_at)
    };

    let (backoff_until, locked_until) = if attempts >= policy.max_attempts_before_lockout {
        (
            None,
            Some(checked_rate_limit_time_add(
                now,
                policy.lockout_duration,
                "rate-limit lockout end",
            )?),
        )
    } else if attempts >= policy.backoff_after_attempts {
        (
            Some(checked_rate_limit_time_add(
                now,
                backoff_duration(policy, attempts),
                "rate-limit backoff end",
            )?),
            None,
        )
    } else {
        (None, None)
    };

    let mut expires_at =
        checked_rate_limit_time_add(now, policy.state_ttl, "rate-limit state expiry")?;
    expires_at = max_time(
        Some(expires_at),
        checked_rate_limit_time_add(first_attempt_at, policy.window, "rate-limit window end")?,
    );
    if let Some(until) = backoff_until {
        expires_at = max_time(Some(expires_at), until);
    }
    if let Some(until) = locked_until {
        expires_at = max_time(Some(expires_at), until);
    }

    Ok(AuthRateLimitState {
        key,
        attempts,
        first_attempt_at,
        last_attempt_at: now,
        backoff_until,
        locked_until,
        expires_at,
    })
}

fn checked_rate_limit_time_add(
    value: OffsetDateTime,
    duration: Duration,
    operation: &'static str,
) -> AuthResult<OffsetDateTime> {
    value.checked_add(duration).ok_or_else(|| {
        AuthError::InvalidConfiguration(format!("{operation} arithmetic overflowed"))
    })
}

fn backoff_duration(policy: &AuthRateLimitPolicy, attempts: u32) -> Duration {
    if policy.base_backoff == Duration::ZERO {
        return Duration::ZERO;
    }

    let exponent = attempts.saturating_sub(policy.backoff_after_attempts);
    let mut multiplier = 1_i32;
    for _ in 0..exponent.min(30) {
        multiplier = multiplier.saturating_mul(2);
        let Some(candidate) = policy.base_backoff.checked_mul(multiplier) else {
            return policy.max_backoff;
        };
        if candidate >= policy.max_backoff {
            return policy.max_backoff;
        }
    }

    policy
        .base_backoff
        .checked_mul(multiplier)
        .unwrap_or(policy.max_backoff)
        .min(policy.max_backoff)
}

fn max_time(current: Option<OffsetDateTime>, candidate: OffsetDateTime) -> OffsetDateTime {
    match current {
        Some(current) if current >= candidate => current,
        _ => candidate,
    }
}

fn retry_after_seconds(now: OffsetDateTime, until: OffsetDateTime) -> i64 {
    until
        .unix_timestamp()
        .checked_sub(now.unix_timestamp())
        .unwrap_or(i64::MAX)
        .max(1)
}
