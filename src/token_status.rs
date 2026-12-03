//! Generic token/session status checks for request and long-lived connection paths.

use async_trait::async_trait;
use time::{Duration, OffsetDateTime};

use crate::AuthResult;
use crate::claims::AccessTokenMetadata;
use crate::errors::AuthError;
use crate::models::AuthPrincipal;

/// Status of an authenticated principal relative to revocation/expiry policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenStatus {
    /// Principal remains valid.
    Active,
    /// Principal or token has been revoked.
    Revoked,
    /// Principal or token has expired under policy.
    Expired,
}

/// Failure mode when a status checker cannot complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatusCheckFailureMode {
    /// Treat checker failures as authentication failures (security default).
    #[default]
    FailClosed,
    /// Treat checker failures as active. Hosts must opt in deliberately.
    FailOpen,
}

/// Input for a status check.
#[derive(Debug, Clone)]
pub struct TokenStatusRequest<'a> {
    /// Authenticated principal.
    pub principal: &'a AuthPrincipal,
    /// Token identifier (`jti` or opaque token id).
    pub token_id: Option<&'a str>,
    /// Session identifier.
    pub session_id: Option<&'a str>,
    /// Session-family identifier.
    pub session_family_id: Option<&'a str>,
    /// Tenant identifier when present.
    pub tenant_id: Option<&'a str>,
}

/// Host-provided revocation and session-status checker.
#[async_trait]
pub trait TokenStatusChecker: Send + Sync {
    /// Checks whether a principal/token/session remains valid.
    async fn check(&self, request: TokenStatusRequest<'_>) -> AuthResult<TokenStatus>;
}

/// Always-active checker used when hosts have no revocation store.
#[derive(Debug, Default, Clone, Copy)]
pub struct AlwaysActiveTokenStatus;

#[async_trait]
impl TokenStatusChecker for AlwaysActiveTokenStatus {
    async fn check(&self, _request: TokenStatusRequest<'_>) -> AuthResult<TokenStatus> {
        Ok(TokenStatus::Active)
    }
}

/// Policy for periodic reauthorization of long-lived connections.
#[derive(Debug, Clone, PartialEq)]
pub struct ReauthorizationPolicy {
    /// Minimum interval between periodic reauthorization checks.
    ///
    /// Floors the [`Self::lifetime_fraction`] schedule so checks do not shrink
    /// into a tight loop near token expiry. Never extends a deadline past
    /// `metadata.expires_at` or [`Self::max_connection_ttl`].
    pub min_interval: Duration,
    /// Maximum interval between periodic reauthorization checks.
    ///
    /// Must be positive and at least [`Self::min_interval`].
    pub max_interval: Duration,
    /// Fraction of remaining token lifetime after which reauthorization is due.
    ///
    /// For example `0.5` reauthorizes halfway to expiry. Must be finite and
    /// strictly positive (`> 0.0`); values above `1.0` are clamped to `1.0`.
    /// Non-finite or non-positive values fail closed by returning `now`.
    pub lifetime_fraction: f64,
    /// Absolute maximum connection lifetime without reauthorization.
    pub max_connection_ttl: Option<Duration>,
    /// Failure mode for status-checker errors.
    pub failure_mode: StatusCheckFailureMode,
}

impl Default for ReauthorizationPolicy {
    fn default() -> Self {
        Self {
            min_interval: Duration::seconds(10),
            max_interval: Duration::minutes(1),
            lifetime_fraction: 0.5,
            max_connection_ttl: None,
            failure_mode: StatusCheckFailureMode::FailClosed,
        }
    }
}

impl ReauthorizationPolicy {
    /// Computes the next reauthorization deadline from token metadata and `now`.
    ///
    /// The periodic cadence is `remaining * lifetime_fraction`, clamped to
    /// `[min_interval, max_interval]`, and then hard-capped by
    /// `metadata.expires_at` and `connection_started_at + max_connection_ttl`
    /// so a connection never outlives its token or connection limit.
    ///
    /// Fails closed by returning `now` when the policy is invalid, arithmetic
    /// overflows, `metadata.expires_at` is absent or already elapsed, or the
    /// connection has already reached `max_connection_ttl`.
    pub fn next_deadline(
        &self,
        now: OffsetDateTime,
        metadata: &AccessTokenMetadata,
        connection_started_at: OffsetDateTime,
    ) -> OffsetDateTime {
        // Invalid or unrepresentable scheduling configuration must force an
        // immediate check, never panic or postpone authorization indefinitely.
        if self.min_interval <= Duration::ZERO
            || self.max_interval <= Duration::ZERO
            || self.min_interval > self.max_interval
            || !self.lifetime_fraction.is_finite()
            || self.lifetime_fraction <= 0.0
            || self
                .max_connection_ttl
                .is_some_and(|ttl| ttl <= Duration::ZERO)
        {
            return now;
        }
        let Some(min_deadline) = now.checked_add(self.min_interval) else {
            return now;
        };
        let Some(max_deadline) = now.checked_add(self.max_interval) else {
            return now;
        };
        let connection_deadline = match self.max_connection_ttl {
            Some(max_ttl) => match connection_started_at.checked_add(max_ttl) {
                Some(deadline) => Some(deadline),
                None => return now,
            },
            None => None,
        };
        let Some(expires_at) = metadata.expires_at else {
            return now;
        };
        let remaining = expires_at - now;
        if remaining <= Duration::ZERO {
            return now;
        }

        let fraction = self.lifetime_fraction.min(1.0);
        let target_secs = (remaining.as_seconds_f64() * fraction).ceil();
        let candidate = if !target_secs.is_finite() || target_secs <= 0.0 {
            return now;
        } else if target_secs >= self.max_interval.as_seconds_f64() {
            max_deadline
        } else {
            let Some(deadline) = now.checked_add(Duration::seconds(target_secs as i64)) else {
                return now;
            };
            deadline
        };

        let mut deadline = candidate.clamp(min_deadline, max_deadline);
        if expires_at < deadline {
            deadline = expires_at;
        }
        if let Some(connection_deadline) = connection_deadline
            && connection_deadline < deadline
        {
            deadline = connection_deadline;
        }
        if deadline < now {
            deadline = now;
        }

        deadline
    }

    /// Applies failure-mode policy to a checker result.
    pub fn map_checker_result(&self, result: AuthResult<TokenStatus>) -> AuthResult<TokenStatus> {
        match result {
            Ok(status) => Ok(status),
            Err(err) => match self.failure_mode {
                StatusCheckFailureMode::FailClosed => Err(err),
                StatusCheckFailureMode::FailOpen => Ok(TokenStatus::Active),
            },
        }
    }

    /// Converts a terminal status into an [`AuthError`].
    pub fn status_to_error(status: TokenStatus) -> AuthResult<()> {
        match status {
            TokenStatus::Active => Ok(()),
            TokenStatus::Revoked => Err(AuthError::TokenRevoked),
            TokenStatus::Expired => Err(AuthError::AccessTokenExpired),
        }
    }
}

/// Revalidates an accepted credential immediately before a sensitive operation.
///
/// `now` must come from the host's trusted evaluation clock immediately before
/// this call, using the same time basis as token expiry. Never cache or reuse a
/// successful result across operations/events. Asynchronous store reads observe
/// their state during this evaluation, not an atomic cross-store snapshot.
///
/// Both dependencies are mandatory. The checker must perform an authoritative
/// online check for this principal kind (including account, token, session and
/// family revocation where applicable); an always-active placeholder does not
/// meet this contract. The resolver must reject disabled/deleted principals and
/// read current grants. Errors propagate without fail-open or periodic caching.
///
/// The result preserves the accepted credential's bindings and assurance while
/// intersecting its roles/scopes with current authority. Resolvers must retain
/// the exact credential reference for this operation, including token identity;
/// a replacement credential is not proof that the accepted token is active.
/// For ordinary sessions, [`crate::ResolvedPrincipal::from_current_session`]
/// explicitly permits a separately verified current session projection, retaining
/// the exact original reference and independent current expiry. The legacy
/// [`crate::ResolvedPrincipal::new`] path still requires exact token identity.
/// Session-bound delegation is the explicit exception: the resolver supplies
/// its authoritative parent session using the existing reference contract,
/// which [`crate::ResolvedPrincipal::new`] narrows to the delegated token's
/// persisted grant ceiling and bindings, while the checker must independently
/// check the original delegated token's status.
///
/// The decision observes authoritative state at evaluation. Hosts needing an
/// atomic relationship to a subsequent write must supply transaction/version
/// fencing; revocation after evaluation cannot undo an external write.
pub async fn revalidate_sensitive_principal(
    accepted: &AuthPrincipal,
    resolver: &dyn crate::CurrentPrincipalResolver,
    checker: &dyn TokenStatusChecker,
    now: OffsetDateTime,
) -> AuthResult<AuthPrincipal> {
    let reference = accepted.reference();
    if reference.subject.trim().is_empty()
        || reference
            .token_id
            .as_ref()
            .is_none_or(|id| id.trim().is_empty())
    {
        return Err(AuthError::Forbidden);
    }
    if reference.expires_at.is_none_or(|expiry| expiry <= now) {
        return Err(AuthError::AccessTokenExpired);
    }
    let status = checker
        .check(TokenStatusRequest {
            principal: accepted,
            token_id: reference.token_id.as_deref(),
            session_id: reference.session_id.as_deref(),
            session_family_id: reference.session_family_id.as_deref(),
            tenant_id: reference.tenant_id.as_deref(),
        })
        .await?;
    ReauthorizationPolicy::status_to_error(status)?;
    let resolved = resolver.resolve(&reference).await?;
    let delegation =
        reference.grant_kind == Some(crate::AccessTokenGrantKind::SessionBoundDelegation);
    if !resolved.matches_sensitive_reference(&reference) {
        return Err(AuthError::Forbidden);
    }
    let current = resolved.principal();
    if current
        .reference()
        .expires_at
        .is_none_or(|expiry| expiry <= now)
    {
        return Err(AuthError::AccessTokenExpired);
    }
    let mut narrowed = accepted.clone();
    match (&mut narrowed, current) {
        (AuthPrincipal::User(accepted), AuthPrincipal::User(current)) => {
            if delegation
                && (reference
                    .session_version
                    .as_ref()
                    .is_none_or(|v| v.trim().is_empty())
                    || reference
                        .session_family_id
                        .as_ref()
                        .is_none_or(|v| v.trim().is_empty()))
            {
                return Err(AuthError::Forbidden);
            }
            if accepted.session.active_scope != current.session.active_scope {
                return Err(AuthError::Forbidden);
            }
            accepted.roles.retain(|role| current.roles.contains(role));
            accepted
                .scopes
                .retain(|scope| current.scopes.contains(scope));
            accepted
                .token_claims
                .authorization_roles
                .retain(|role| current.token_claims.authorization_roles.contains(role));
        }
        (AuthPrincipal::ApiToken(accepted), AuthPrincipal::ApiToken(current)) => {
            accepted
                .scopes
                .retain(|scope| current.scopes.contains(scope));
        }
        _ => return Err(AuthError::Forbidden),
    }
    Ok(narrowed)
}
