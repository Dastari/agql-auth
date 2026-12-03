mod challenge;
mod external_login;
mod fixed_audience;
mod password_reset;
mod totp;

pub use fixed_audience::FixedAudienceDelegation;

use std::collections::BTreeMap;
use std::sync::Arc;

use argon2::Argon2;
use argon2::password_hash::{
    PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng,
};
use async_graphql::Data;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::AuthResult;
use crate::assurance::{
    MfaAcceptance, RefreshableTokenMetadata, SessionAssurance, StepUpAuthentication,
};
use crate::claims::{
    AccessTokenGrantKind, AccessTokenMetadata, ClaimRequirements, PresentedConfirmation,
};
use crate::clock::{Clock, SystemClock};
use crate::config::{
    AuthConfig, AuthRateLimitPolicy, ClientMetadata, JwtSigningConfig,
    MAX_PREVIOUS_VERIFICATION_KEYS,
};
use crate::errors::AuthError;
use crate::grant::{
    AccessTokenOnlyGrant, AccessTokenOnlyRequest, SessionBoundAccessTokenOnlyRequest,
    SessionBoundDelegationBinding,
};
use crate::models::{
    AuthPayload, AuthPrincipal, AuthRateLimitBucket, AuthRateLimitFlow, AuthRateLimitKey,
    AuthRateLimitSnapshot, AuthRateLimitState, AuthUser, IssuedPurposeToken,
    PurposeTokenIssueRequest, PurposeTokenValidation, RefreshTokenRevocationReason,
    StoredRefreshToken, VerifiedPurposeToken,
};
use crate::principal_reference::{
    PrincipalReferenceKind, ResolvedPrincipal, VerifiedActiveUserSessionResolver,
};
use crate::refresh_reuse_grace::{
    MAX_REFRESH_REUSE_GRACE, RefreshReuseGraceEvent, RefreshReuseGraceObserver, can_replace_newest,
    superseded_within,
};
use crate::scope_match::{AuthRuntime, ExactScopeMatch, ScopeMatch};
use crate::session::{AuthMethod, SessionContext};
use crate::stores::{
    AdditionalTokenRolesProvider, AuthRateLimitStore, MemoryAuthRateLimitStore,
    PurposeTokenReplayStore, RefreshTokenStore, UserStore,
};
use crate::token_decode::{
    ACCESS_TOKEN_PURPOSE, ACCESS_TOKEN_TYPE, AccessTokenClaims, AccessTokenDecodeConfig,
    PurposePolicy, access_token_claims_to_user, audience_claim, decode_access_token_claims,
    issued_scope_claims,
};
use crate::util::{
    dedupe_stable, extract_connection_init_token, generate_opaque_token, hash_rate_limit_segments,
    hash_rate_limit_segments_ascii_lower_last, hash_refresh_token, map_purpose_token_decode_error,
    strip_bearer_prefix,
};

const PASSWORD_RESET_TOKEN_TYPE: &str = "password_reset";
const PASSWORD_RESET_TOKEN_PURPOSE: &str = "password_reset";
const PURPOSE_TOKEN_TYPE: &str = "purpose_token";
const MAX_RATE_LIMIT_CAS_RETRIES: usize = 256;
const MAX_REFRESH_REUSE_GRACE_RETRIES: usize = 32;
const DUMMY_PASSWORD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$YWdxbC1hdXRoLWR1bW15LXNsdA$8ClNuSX6M3l/dalOcz8a117s1wLv/AbzbJiKA7dS4Ak";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct PasswordResetTokenClaims {
    pub(super) sub: String,
    pub(super) jti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) typ: Option<String>,
    pub(super) purpose: String,
    pub(super) iss: String,
    pub(super) aud: String,
    pub(super) exp: i64,
    pub(super) iat: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PurposeTokenClaims {
    typ: String,
    // Optional on decode so purpose tokens minted before 0.27 still pass
    // plain validation; consumption requires it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jti: Option<String>,
    sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sid: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    purpose: String,
    iss: String,
    aud: String,
    exp: i64,
    iat: i64,
    #[serde(flatten)]
    custom: BTreeMap<String, JsonValue>,
}

/// Main authentication service.
///
/// `AuthService` owns password hashing, local JWT issuance and validation,
/// refresh-token rotation, optional JWKS export, GraphQL request injection,
/// password reset tokens, login challenges, and TOTP helpers. Persistence is
/// supplied by host implementations of [`crate::UserStore`] and
/// [`crate::RefreshTokenStore`].
pub struct AuthService<U, R> {
    pub(super) config: AuthConfig,
    pub(super) user_store: Arc<U>,
    pub(super) refresh_store: Arc<R>,
    pub(super) rate_limit_store: Arc<dyn AuthRateLimitStore>,
    pub(super) rate_limit_clock: Arc<dyn Clock>,
    pub(super) login_challenge_clock: Arc<dyn Clock>,
    pub(super) argon2: Argon2<'static>,
    /// Hash verified for unknown and disabled users: same parameters as new
    /// hashes, so its cost matches a current user's.
    dummy_password_hash: Arc<str>,
    pub(super) password_executor: Arc<crate::password_work::PasswordWorkPool>,
    pub(super) encoding_key: EncodingKey,
    pub(super) decoding_key: DecodingKey,
    pub(super) validation: Validation,
    signing_algorithm: Algorithm,
    signing_key_id: Option<String>,
    previous_decoding_keys: Vec<(String, DecodingKey)>,
    jwks: Option<JsonValue>,
    scope_matcher: Arc<dyn ScopeMatch>,
    active_user_session_resolver: Option<Arc<dyn VerifiedActiveUserSessionResolver>>,
    additional_token_roles_provider: Option<Arc<dyn AdditionalTokenRolesProvider>>,
    refresh_grant_authority: Option<Arc<dyn crate::RefreshGrantAuthority>>,
    session_clock: Arc<dyn Clock>,
    refresh_reuse_grace: Option<Duration>,
    refresh_reuse_grace_observer: Option<Arc<dyn RefreshReuseGraceObserver>>,
    fixed_delegation_audience: Option<String>,
    #[cfg(test)]
    pub(super) password_work: Arc<std::sync::Mutex<Vec<String>>>,
    #[cfg(test)]
    pub(super) token_work: std::sync::atomic::AtomicUsize,
}

impl<U, R> AuthService<U, R>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
{
    /// Creates an authentication service and validates local JWT key material.
    ///
    /// RS256 PEM keys are parsed and checked during construction.
    pub fn new(config: AuthConfig, user_store: Arc<U>, refresh_store: Arc<R>) -> AuthResult<Self> {
        Self::new_with_rate_limit_store(
            config,
            user_store,
            refresh_store,
            Arc::new(MemoryAuthRateLimitStore::default()),
        )
    }

    /// Creates an authentication service with a durable abuse-protection store.
    ///
    /// Use this in multi-process or multi-instance applications so throttling
    /// and lockout state survives restarts and is shared by all instances.
    pub fn new_with_rate_limit_store<S>(
        config: AuthConfig,
        user_store: Arc<U>,
        refresh_store: Arc<R>,
        rate_limit_store: Arc<S>,
    ) -> AuthResult<Self>
    where
        S: AuthRateLimitStore + 'static,
    {
        Self::new_with_rate_limit_store_and_clock(
            config,
            user_store,
            refresh_store,
            rate_limit_store,
            Arc::new(SystemClock),
        )
    }

    /// Creates an authentication service with a durable atomic
    /// abuse-protection store and an injected rate-limit clock.
    ///
    /// The store must implement the compare-and-swap and conditional-clear
    /// contract of [`AuthRateLimitStore`]. The clock controls only rate-limit
    /// windows, backoff, lockout, expiry, and retry-after calculations.
    pub fn new_with_rate_limit_store_and_clock<S>(
        mut config: AuthConfig,
        user_store: Arc<U>,
        refresh_store: Arc<R>,
        rate_limit_store: Arc<S>,
        rate_limit_clock: Arc<dyn Clock>,
    ) -> AuthResult<Self>
    where
        S: AuthRateLimitStore + 'static,
    {
        let session_clock: Arc<dyn Clock> = Arc::new(SystemClock);
        config.validate_settings_at(session_clock.now())?;
        let jwt_keys = JwtKeyMaterial::from_config(&config)?;
        // Parsed encoding/decoding keys are stored separately; scrub the raw
        // secret/PEM copy from the retained config immediately.
        config.jwt_signing.zeroize_secrets();
        let argon2 = config.password_hashing.argon2()?;
        let dummy_password_hash = dummy_password_hash(&config.password_hashing, &argon2)?;
        let rate_limit_store: Arc<dyn AuthRateLimitStore> = rate_limit_store;

        Ok(Self {
            encoding_key: jwt_keys.encoding_key,
            decoding_key: jwt_keys.decoding_key,
            validation: jwt_keys.validation,
            signing_algorithm: jwt_keys.algorithm,
            signing_key_id: jwt_keys.key_id,
            previous_decoding_keys: jwt_keys.previous_decoding_keys,
            jwks: jwt_keys.jwks,
            scope_matcher: Arc::new(ExactScopeMatch),
            active_user_session_resolver: None,
            additional_token_roles_provider: None,
            refresh_grant_authority: None,
            session_clock,
            refresh_reuse_grace: None,
            refresh_reuse_grace_observer: None,
            fixed_delegation_audience: None,
            config,
            user_store,
            refresh_store,
            rate_limit_store,
            rate_limit_clock,
            login_challenge_clock: Arc::new(SystemClock),
            argon2,
            dummy_password_hash,
            password_executor: crate::password_work::PasswordWorkPool::shared(),
            #[cfg(test)]
            password_work: Arc::default(),
            #[cfg(test)]
            token_work: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Sets the trusted clock for login-challenge issuance and verification.
    ///
    /// Use the same time basis in the durable challenge store. This is separate
    /// from the rate-limit clock and does not alter JWT or other token clocks.
    pub fn with_login_challenge_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.login_challenge_clock = clock;
        self
    }

    /// Installs current grant authority for host-issued and OIDC sessions.
    /// Password grants always use current StoredUser authority.
    pub fn with_refresh_grant_authority(
        mut self,
        authority: Arc<dyn crate::RefreshGrantAuthority>,
    ) -> Self {
        self.refresh_grant_authority = Some(authority);
        self
    }

    /// Accepts reuse of a just-rotated refresh token for `window`. Off by default.
    ///
    /// Without this, any reuse of a superseded token counts as theft and revokes
    /// its session family, including when the server committed a rotation but
    /// the client never received the response. With it, a token superseded by
    /// rotation less than `window` ago receives a new token, and the family's
    /// newest token is rotated out in the same store transaction, so the family
    /// keeps exactly one live token. Grants and assurance are never wider than
    /// ordinary rotation would give.
    ///
    /// The store must override
    /// [`RefreshTokenStore::find_live_refresh_tokens_in_family`]; otherwise
    /// reuse stays replay. Refresh and step-up on this service both follow this
    /// setting, so use a separate service for credentials that should stay
    /// strict. See `docs/refresh-reuse-grace.md` for the theft cost.
    ///
    /// Use a few seconds: the window only has to cover a lost response and the
    /// client's next attempt, and each extra second is time in which a reuse of
    /// a stolen token goes unnoticed.
    ///
    /// Returns [`AuthError::InvalidConfiguration`] unless `window` is positive,
    /// at most [`MAX_REFRESH_REUSE_GRACE`] and shorter than the refresh-token
    /// lifetime.
    pub fn with_refresh_reuse_grace(mut self, window: Duration) -> AuthResult<Self> {
        if window <= Duration::ZERO
            || window > MAX_REFRESH_REUSE_GRACE
            || window >= self.config.refresh_token_ttl
        {
            return Err(AuthError::InvalidConfiguration(
                "refresh reuse grace must be positive, at most 30 seconds and shorter than the refresh-token ttl"
                    .to_string(),
            ));
        }
        self.refresh_reuse_grace = Some(window);
        Ok(self)
    }

    /// Installs the observer for accepted grace reuses.
    ///
    /// It is called only for a reuse accepted under
    /// [`Self::with_refresh_reuse_grace`], never for ordinary rotation.
    pub fn with_refresh_reuse_grace_observer(
        mut self,
        observer: Arc<dyn RefreshReuseGraceObserver>,
    ) -> Self {
        self.refresh_reuse_grace_observer = Some(observer);
        self
    }

    /// Sets the trusted clock for local tokens and refresh sessions.
    ///
    /// It stamps login, refresh, step-up and verified-session issuance, decides
    /// refresh-token expiry, the absolute session lifetime and the reuse grace,
    /// stamps logout and user revocation, and checks expiry when this service
    /// validates its own access, purpose and password-reset tokens. Defaults to
    /// the system clock. Rate-limit and login-challenge time keep their own
    /// clocks; [`Self::with_clock`] sets this one and the challenge clock.
    pub fn with_session_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.session_clock = clock;
        self
    }

    /// Former name of [`Self::with_session_clock`]. Since 0.27 the clock also
    /// covers issuance, logout and service-side validation, not only rotation.
    pub fn with_refresh_rotation_clock(self, clock: Arc<dyn Clock>) -> Self {
        self.with_session_clock(clock)
    }

    /// Uses one trusted clock for tokens and sessions
    /// ([`Self::with_session_clock`]) and login challenges
    /// ([`Self::with_login_challenge_clock`]).
    ///
    /// Abuse-control time is not changed: it must agree with the rate-limit
    /// store's own expiry clock, so it is chosen together with the store in
    /// [`Self::new_with_rate_limit_store_and_clock`].
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.login_challenge_clock = clock.clone();
        self.session_clock = clock;
        self
    }

    /// Runs this service's password work on `pool` instead of
    /// [`PasswordWorkPool::shared`](crate::PasswordWorkPool::shared).
    ///
    /// Pass the same pool to several services to share one budget, or a
    /// separate pool to isolate them.
    pub fn with_password_work_pool(mut self, pool: Arc<crate::PasswordWorkPool>) -> Self {
        self.password_executor = pool;
        self
    }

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

    /// Returns a clone of the configured request-time scope matcher.
    pub fn scope_matcher(&self) -> Arc<dyn ScopeMatch> {
        self.scope_matcher.clone()
    }

    /// Sets the request-time scope matcher used by GraphQL auth injection.
    ///
    /// Direct [`AuthUser::has_scope`](crate::AuthUser::has_scope) calls remain
    /// exact; guards use this matcher when [`AuthRuntime`] is injected.
    pub fn with_scope_matcher(mut self, scope_matcher: Arc<dyn ScopeMatch>) -> Self {
        self.scope_matcher = scope_matcher;
        self
    }

    /// Installs the trusted read-only active-session resolver used exclusively
    /// by existing-session-bound delegated issuance.
    ///
    /// Configure this once during application startup. Ordinary issuance
    /// callers cannot supply or replace the verifier per request.
    pub fn with_active_user_session_resolver<S>(mut self, resolver: Arc<S>) -> Self
    where
        S: VerifiedActiveUserSessionResolver + 'static,
    {
        self.active_user_session_resolver = Some(resolver);
        self
    }

    /// Installs the host-owned provider for refreshable-session authorization
    /// roles. Values are re-read for login and every refresh, carried in the
    /// distinct `authorization_roles` claim, and never mixed into application
    /// roles.
    pub fn with_additional_token_roles_provider<S>(mut self, provider: Arc<S>) -> Self
    where
        S: AdditionalTokenRolesProvider + 'static,
    {
        self.additional_token_roles_provider = Some(provider);
        self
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

    /// Performs password login and issues a local session.
    /// Password work awaits the bounded pool; saturation returns
    /// `AuthServiceUnavailable` and refunds the reserved attempt, so throttle
    /// the login route at the edge as well (see
    /// [`PasswordWorkPool`](crate::PasswordWorkPool)).
    ///
    /// The returned [`AuthPayload`] contains a short-lived local JWT access
    /// token and an opaque refresh token.
    ///
    /// Every admitted attempt is counted against the principal bucket as a
    /// credential failure before any password work. The principal bucket is the
    /// resolved local user ID when the store finds an account, otherwise the
    /// normalized submitted principal. A store that cannot record the attempt
    /// fails closed with `AuthServiceUnavailable` before verification, so no
    /// outcome depends on the password. The client bucket (the IP address) is
    /// checked before the work and records only failed attempts, so concurrent
    /// correct logins behind one address never throttle each other. Success
    /// clears the principal bucket and leaves the client bucket unchanged.
    ///
    /// Unknown principals and stored hashes this crate cannot verify perform
    /// one dummy Argon2 verification and return
    /// [`AuthError::InvalidCredentials`]. Disabled accounts verify their stored
    /// hash and return [`AuthError::UserDisabled`] only for the correct
    /// password; that attempt stays counted, never clears counters and never
    /// issues a session. Password work awaits the process-wide bounded pool;
    /// saturation returns `AuthServiceUnavailable` and refunds the attempt,
    /// because no password was checked.
    pub async fn login(
        &self,
        principal: &str,
        password: &str,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        if principal.trim().is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        let policy = &self.config.rate_limits.credential;
        let client_keys = self.rate_limit_keys(AuthRateLimitFlow::PasswordLogin, None, &metadata);
        let client_permit = self.reject_if_rate_limited(policy, &client_keys).await?;

        let user = self.user_store.find_user_by_principal(principal).await?;
        if user.as_ref().is_some_and(|user| user.id.trim().is_empty()) {
            return Err(AuthError::AuthServiceUnavailable);
        }
        let principal_key = user.as_ref().map_or_else(
            || principal_rate_limit_key(AuthRateLimitFlow::PasswordLogin, principal.trim()),
            |user| account_rate_limit_key(AuthRateLimitFlow::PasswordLogin, &user.id),
        );
        let mut permit = self
            .reject_if_rate_limited(policy, &[principal_key])
            .await?;
        permit.extend(client_permit);
        let reservation = self
            .reserve_credential_attempt_with_permit(policy, permit)
            .await?;

        // Unknown accounts and unverifiable stored hashes use the same fixed
        // dummy work as a real verification, independent of the password.
        let user = user.filter(|user| is_verifiable_password_hash(&user.password_hash));
        let verified = self
            .verify_password_async(
                password,
                user.as_ref()
                    .map_or(DUMMY_PASSWORD_HASH, |user| user.password_hash.as_str()),
            )
            .await;
        match verified {
            Ok(()) => {}
            Err(AuthError::AuthServiceUnavailable) => {
                self.refund_rate_limit_reservation(policy, reservation)
                    .await?;
                return Err(AuthError::AuthServiceUnavailable);
            }
            Err(_) => {
                self.settle_rate_limit_failure(policy, reservation).await?;
                return Err(AuthError::InvalidCredentials);
            }
        }
        let Some(user) = user else {
            self.settle_rate_limit_failure(policy, reservation).await?;
            return Err(AuthError::InvalidCredentials);
        };
        if user.disabled {
            // Proven password, still a counted failure: never clear or issue.
            self.settle_rate_limit_failure(policy, reservation).await?;
            return Err(AuthError::UserDisabled);
        }

        // Queueing and counter-store awaits can outlive the original user
        // snapshot. Observe current authority immediately before settling
        // success and creating a session.
        let current = match self
            .load_enabled_user(&user.id, || AuthError::InvalidCredentials)
            .await
        {
            Ok(current) => current,
            Err(err @ (AuthError::InvalidCredentials | AuthError::UserDisabled)) => {
                self.settle_rate_limit_failure(policy, reservation).await?;
                return Err(err);
            }
            Err(err @ AuthError::AuthServiceUnavailable) => {
                self.refund_rate_limit_reservation(policy, reservation)
                    .await?;
                return Err(err);
            }
            Err(err) => {
                let _ = self
                    .refund_rate_limit_reservation(policy, reservation)
                    .await;
                return Err(err);
            }
        };
        if current.password_hash != user.password_hash {
            self.settle_rate_limit_failure(policy, reservation).await?;
            return Err(AuthError::InvalidCredentials);
        }
        self.settle_rate_limit_success(policy, reservation).await?;
        let user = current;

        let session_id = Uuid::new_v4();
        let session_family_id = Uuid::new_v4();
        let auth_user = AuthUser {
            user_id: user.id.clone(),
            session_id,
            roles: dedupe_stable(user.roles.clone()),
            scopes: dedupe_stable(user.scopes.clone()),
            session: SessionContext::for_auth_method(AuthMethod::Password),
            token_claims: AccessTokenMetadata {
                session_family_id: Some(session_family_id.to_string()),
                ..AccessTokenMetadata::default()
            },
        };

        self.issue_auth_payload(
            auth_user,
            session_family_id,
            metadata,
            crate::RefreshGrantSource::StoredUser,
        )
        .await
    }

    /// Rotates a refresh token and returns a new local session payload.
    ///
    /// Reuse of a revoked refresh token is treated as replay and revokes the
    /// token family through the configured store. Roles/scopes are intersected
    /// with current authority and never widen. Host-issued grants require an
    /// installed [`crate::RefreshGrantAuthority`]; legacy records require login.
    /// The authority read precedes atomic store rotation; cross-store fencing
    /// for concurrent permission changes remains the host's responsibility.
    pub async fn refresh(
        &self,
        refresh_token: &str,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.rotate_session(refresh_token, metadata, None).await
    }

    /// Rotates one refreshable session after a successful host-verified step-up.
    ///
    /// The injected clock supplies the genuine step-up time. Only the session
    /// identified by `refresh_token` is changed; unrelated sessions and token
    /// families are untouched. Calling this method is the host's assertion that
    /// the supplied methods/ACR satisfy its MFA policy. A step-up without at
    /// least one method is refused with [`AuthError::InvalidConfiguration`] and
    /// rotates nothing.
    pub async fn step_up_session(
        &self,
        refresh_token: &str,
        step_up: StepUpAuthentication,
        metadata: ClientMetadata,
        clock: &dyn Clock,
    ) -> AuthResult<AuthPayload> {
        if step_up.methods.is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "step-up requires at least one authentication method".to_string(),
            ));
        }
        let assurance = SessionAssurance::new(
            clock.now(),
            step_up.methods,
            step_up.acr,
            step_up.context,
            MfaAcceptance::Satisfied,
        )
        .map_err(|error| AuthError::InvalidConfiguration(error.to_string()))?;
        self.rotate_session(refresh_token, metadata, Some(assurance))
            .await
    }

    async fn rotate_session(
        &self,
        refresh_token: &str,
        metadata: ClientMetadata,
        assurance_override: Option<SessionAssurance>,
    ) -> AuthResult<AuthPayload> {
        let now = self.session_clock.now();
        let token_hash = hash_refresh_token(refresh_token);
        let existing = self
            .refresh_store
            .find_refresh_token_by_hash(&token_hash)
            .await?
            .ok_or(AuthError::InvalidRefreshToken)?;

        if existing.is_revoked() {
            if let Some(payload) = self
                .reissue_within_reuse_grace(&existing, &metadata, &assurance_override)
                .await?
            {
                return Ok(payload);
            }
            self.refresh_store
                .revoke_refresh_token_family(
                    existing.session_family_id,
                    now,
                    RefreshTokenRevocationReason::ReplayDetected,
                )
                .await?;
            return Err(AuthError::RefreshTokenReplayDetected);
        }

        if existing.is_expired(now) {
            self.refresh_store
                .revoke_refresh_token(
                    existing.id,
                    now,
                    None,
                    RefreshTokenRevocationReason::Expired,
                )
                .await?;
            return Err(AuthError::RefreshTokenExpired);
        }

        let (new_raw_refresh_token, new_record, access_token, access_token_expires_at, user) = self
            .prepare_rotation(
                &existing,
                None,
                metadata.clone(),
                assurance_override.clone(),
                now,
            )
            .await?;

        let new_record_expires_at = new_record.expires_at;
        let rotated = self
            .refresh_store
            .rotate_refresh_token(
                existing.id,
                new_record,
                now,
                metadata.ip_address.clone(),
                metadata.user_agent.clone(),
            )
            .await?;

        if !rotated {
            if self.refresh_reuse_grace.is_some() {
                // The record read above is stale: re-read why this call lost.
                let current = self
                    .refresh_store
                    .find_refresh_token_by_hash(&token_hash)
                    .await?;
                if let Some(current) = current
                    && let Some(payload) = self
                        .reissue_within_reuse_grace(&current, &metadata, &assurance_override)
                        .await?
                {
                    return Ok(payload);
                }
            }
            self.refresh_store
                .revoke_refresh_token_family(
                    existing.session_family_id,
                    now,
                    RefreshTokenRevocationReason::ReplayDetected,
                )
                .await?;
            return Err(AuthError::RefreshTokenReplayDetected);
        }

        Ok(AuthPayload {
            user,
            access_token,
            access_token_expires_at,
            refresh_token: new_raw_refresh_token,
            refresh_token_expires_at: new_record_expires_at,
        })
    }

    /// Issues the next token for `presented` if the reuse grace covers it.
    ///
    /// `Ok(None)` means the reuse is replay. The family's newest token is read
    /// and then replaced through [`RefreshTokenStore::rotate_refresh_token`],
    /// which is a compare-and-swap on that token. If another call replaced it
    /// first, this reads the new one and rebuilds the replacement, so each commit
    /// moves the one live token and no caller can branch the family. A reuse only
    /// ever writes the newest token: the presented token's `revoked_at`, and so
    /// its window, cannot move.
    async fn reissue_within_reuse_grace(
        &self,
        presented: &StoredRefreshToken,
        metadata: &ClientMetadata,
        assurance_override: &Option<SessionAssurance>,
    ) -> AuthResult<Option<AuthPayload>> {
        let Some(window) = self.refresh_reuse_grace else {
            return Ok(None);
        };

        for _ in 0..MAX_REFRESH_REUSE_GRACE_RETRIES {
            let now = self.session_clock.now();
            if !superseded_within(presented, now, window) {
                return Ok(None);
            }
            // None: the store has no support. Empty: the family has been revoked.
            // More than one: the store has broken its contract.
            let Some(live) = self
                .refresh_store
                .find_live_refresh_tokens_in_family(presented.session_family_id)
                .await?
            else {
                return Ok(None);
            };
            let [newest] = live.as_slice() else {
                return Ok(None);
            };
            if !can_replace_newest(presented, newest, now) {
                return Ok(None);
            }

            let (new_raw_refresh_token, new_record, access_token, access_token_expires_at, user) =
                self.prepare_rotation(
                    presented,
                    Some(newest),
                    metadata.clone(),
                    assurance_override.clone(),
                    now,
                )
                .await?;

            let new_record_id = new_record.id;
            let new_record_expires_at = new_record.expires_at;
            let replaced = self
                .refresh_store
                .rotate_refresh_token(
                    newest.id,
                    new_record,
                    now,
                    metadata.ip_address.clone(),
                    metadata.user_agent.clone(),
                )
                .await?;
            if !replaced {
                continue;
            }

            if let (Some(observer), Some(presented_revoked_at)) =
                (&self.refresh_reuse_grace_observer, presented.revoked_at)
            {
                observer
                    .refresh_reuse_granted(&RefreshReuseGraceEvent {
                        session_family_id: presented.session_family_id,
                        session_id: presented.session_id,
                        user_id: presented.user_id.clone(),
                        presented_token_id: presented.id,
                        presented_revoked_at,
                        superseded_token_id: newest.id,
                        replacement_token_id: new_record_id,
                        occurred_at: now,
                        ip_address: metadata.ip_address.clone(),
                        user_agent: metadata.user_agent.clone(),
                    })
                    .await;
            }

            return Ok(Some(AuthPayload {
                user,
                access_token,
                access_token_expires_at,
                refresh_token: new_raw_refresh_token,
                refresh_token_expires_at: new_record_expires_at,
            }));
        }

        // Contention, not evidence of theft: leave the family alone. The caller
        // can retry while the window lasts.
        Err(AuthError::Store(
            "refresh reuse grace retry limit exceeded".to_string(),
        ))
    }

    /// Builds the replacement for `source` under current authority.
    ///
    /// On a grace reuse `newest` is the family's live token. Session, assurance
    /// and metadata still come from `source`, and every grant must also be in
    /// `newest`, so a reuse never exceeds what either token would rotate to.
    async fn prepare_rotation(
        &self,
        source: &StoredRefreshToken,
        newest: Option<&StoredRefreshToken>,
        metadata: ClientMetadata,
        assurance_override: Option<SessionAssurance>,
        now: OffsetDateTime,
    ) -> AuthResult<(String, StoredRefreshToken, String, OffsetDateTime, AuthUser)> {
        let user = self
            .load_enabled_user(&source.user_id, || AuthError::InvalidRefreshToken)
            .await?;

        let current_grant = match source.grant_source {
            crate::RefreshGrantSource::StoredUser => crate::CurrentRefreshGrant {
                roles: user.roles.clone(),
                scopes: user.scopes.clone(),
            },
            crate::RefreshGrantSource::Host => {
                self.refresh_grant_authority
                    .as_ref()
                    .ok_or(AuthError::Forbidden)?
                    .current_grant(newest.unwrap_or(source), &user)
                    .await?
            }
            crate::RefreshGrantSource::Legacy => return Err(AuthError::Forbidden),
        };
        let roles = source
            .roles
            .iter()
            .filter(|role| current_grant.roles.contains(role))
            .filter(|role| newest.is_none_or(|newest| newest.roles.contains(role)))
            .cloned()
            .collect();
        let scopes = source
            .scopes
            .iter()
            .filter(|scope| current_grant.scopes.contains(scope))
            .filter(|scope| newest.is_none_or(|newest| newest.scopes.contains(scope)))
            .cloned()
            .collect();
        let authorization_role_ceiling: Vec<String> = source
            .authorization_roles
            .iter()
            .filter(|role| newest.is_none_or(|newest| newest.authorization_roles.contains(role)))
            .cloned()
            .collect();

        let mut session = source.session.clone();
        if let Some(assurance) = assurance_override {
            session = session.with_assurance(assurance);
        }
        let refreshable_metadata = source.refreshable_metadata.clone().unwrap_or_default();
        let auth_time = session.assurance.as_ref().map(SessionAssurance::auth_time);
        let amr = session
            .assurance
            .as_ref()
            .map(|value| value.methods.clone());
        let acr = session
            .assurance
            .as_ref()
            .and_then(|value| value.acr.clone());
        let auth_user = AuthUser {
            user_id: user.id.clone(),
            session_id: source.session_id,
            roles: dedupe_stable(roles),
            scopes: dedupe_stable(scopes),
            session,
            token_claims: AccessTokenMetadata {
                session_family_id: Some(source.session_family_id.to_string()),
                tenant_id: refreshable_metadata.tenant_id,
                organization_id: refreshable_metadata.organization_id,
                actor: refreshable_metadata.actor,
                auth_time,
                amr,
                acr,
                correlation_id: refreshable_metadata.correlation_id,
                ..AccessTokenMetadata::default()
            },
        };

        let session_expires_at = [Some(source), newest]
            .into_iter()
            .flatten()
            .filter_map(|record| self.session_deadline(record))
            .min();
        self.issue_tokens_only(
            auth_user,
            source.session_family_id,
            metadata,
            now,
            source.grant_source,
            Some(&authorization_role_ceiling),
            session_expires_at,
        )
        .await
    }

    /// The absolute deadline a replacement for `record` inherits.
    ///
    /// A record without one, from before the setting or from a store that does
    /// not persist it, is not extended past its own expiry while a maximum
    /// lifetime is configured.
    fn session_deadline(&self, record: &StoredRefreshToken) -> Option<OffsetDateTime> {
        record
            .session_expires_at
            .or(self.config.max_session_lifetime.map(|_| record.expires_at))
    }

    /// Revokes every refresh token of a user, in every session family.
    ///
    /// Call this when disabling a user, after a password change or reset, and
    /// for "sign out everywhere". Returns the number of tokens revoked. Access
    /// tokens already issued stay valid until they expire, so pair it with
    /// short access-token lifetimes or a status check. Store errors are
    /// returned; nothing is reported as revoked unless the store did it.
    pub async fn revoke_user_sessions(
        &self,
        user_id: &str,
        reason: RefreshTokenRevocationReason,
    ) -> AuthResult<u64> {
        self.refresh_store
            .revoke_refresh_tokens_for_user(user_id, self.session_clock.now(), reason)
            .await
    }

    /// Ends the session that `refresh_token` belongs to.
    ///
    /// Use `revoke_family = true` for sign-out. It revokes every token in the
    /// session family.
    ///
    /// With `false`, only the presented token is revoked while it is the
    /// family's live token. A token that rotation has superseded, before or
    /// during this call, is a reuse signal: its successor may be held by
    /// someone else, so the whole family is revoked, with
    /// [`RefreshTokenRevocationReason::ReplayDetected`] when it was already
    /// superseded. Either way no token of the family stays live. A token
    /// revoked for another reason, or an unknown token, changes nothing.
    pub async fn logout(&self, refresh_token: &str, revoke_family: bool) -> AuthResult<()> {
        let now = self.session_clock.now();
        let token_hash = hash_refresh_token(refresh_token);
        let Some(existing) = self
            .refresh_store
            .find_refresh_token_by_hash(&token_hash)
            .await?
        else {
            return Ok(());
        };

        if revoke_family {
            return self
                .refresh_store
                .revoke_refresh_token_family(
                    existing.session_family_id,
                    now,
                    RefreshTokenRevocationReason::Logout,
                )
                .await;
        }
        if existing.is_revoked() {
            if existing.replaced_by_token_id.is_none() {
                // Already ended by sign-out, expiry or revocation. A second
                // revocation could only move `revoked_at`.
                return Ok(());
            }
            return self
                .refresh_store
                .revoke_refresh_token_family(
                    existing.session_family_id,
                    now,
                    RefreshTokenRevocationReason::ReplayDetected,
                )
                .await;
        }

        self.refresh_store
            .revoke_refresh_token(existing.id, now, None, RefreshTokenRevocationReason::Logout)
            .await?;
        // The store leaves a token that a concurrent rotation revoked first
        // unchanged, so read again: a successor must not outlive the sign-out.
        let rotated = self
            .refresh_store
            .find_refresh_token_by_hash(&token_hash)
            .await?
            .is_none_or(|current| current.replaced_by_token_id.is_some());
        if rotated {
            self.refresh_store
                .revoke_refresh_token_family(
                    existing.session_family_id,
                    now,
                    RefreshTokenRevocationReason::Logout,
                )
                .await?;
        }
        Ok(())
    }

    /// Validates a local JWT access token and returns the authenticated user.
    ///
    /// Tokens carrying a `cnf` binding always fail closed here; use
    /// [`Self::authenticate_access_token_with_confirmation`].
    pub fn authenticate_access_token(&self, token: &str) -> AuthResult<AuthUser> {
        self.authenticate_access_token_internal(token, None)
    }

    /// Validates a local JWT access token and checks its `cnf` binding against
    /// the key or certificate thumbprint the host verified for this request.
    ///
    /// A token carrying `cnf` must match `presented` (constant-time compare).
    /// A token without `cnf` is accepted.
    pub fn authenticate_access_token_with_confirmation(
        &self,
        token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        self.authenticate_access_token_internal(token, Some(presented))
    }

    fn authenticate_access_token_internal(
        &self,
        token: &str,
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<AuthUser> {
        let header =
            jsonwebtoken::decode_header(token).map_err(|_| AuthError::InvalidAccessToken)?;
        let requirements = ClaimRequirements::default();
        let mut config = self.access_token_decode_config_for_header(&header, &requirements)?;
        config.presented_confirmation = presented;
        let claims = decode_access_token_claims(token, &header, &config)?;
        access_token_claims_to_user(claims)
    }

    fn authenticate_fixed_audience_access_token(
        &self,
        token: &str,
        audience: &str,
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<AuthUser> {
        let header =
            jsonwebtoken::decode_header(token).map_err(|_| AuthError::InvalidAccessToken)?;
        let validation = self.validation_for_audience(audience);
        let requirements = ClaimRequirements {
            require_jti: true,
            require_purpose: true,
            require_actor: true,
            require_resource_binding: true,
            require_correlation_id: true,
            required_grant_kind: Some(AccessTokenGrantKind::SessionBoundDelegation),
            require_session_version: true,
            require_operation_binding: true,
            ..ClaimRequirements::default()
        };
        let mut config = self.access_token_decode_config_for_header(&header, &requirements)?;
        config.validation = &validation;
        config.purpose_policy = PurposePolicy::RequireAccessToken;
        config.presented_confirmation = presented;
        access_token_claims_to_user(decode_access_token_claims(token, &header, &config)?)
    }

    /// Validates an `Authorization` value, which must use the `Bearer` scheme.
    /// Use [`Self::authenticate_access_token`] for a bare token.
    ///
    /// Tokens carrying a `cnf` binding always fail closed here; use
    /// [`Self::authenticate_bearer_with_confirmation`].
    pub fn authenticate_bearer(&self, bearer_or_token: &str) -> AuthResult<AuthUser> {
        let token = strip_bearer_prefix(bearer_or_token)?;
        self.authenticate_access_token(token)
    }

    /// Validates an `Authorization` value (`Bearer` scheme) and verifies any
    /// `cnf` binding against `presented`.
    pub fn authenticate_bearer_with_confirmation(
        &self,
        bearer_or_token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        let token = strip_bearer_prefix(bearer_or_token)?;
        self.authenticate_access_token_with_confirmation(token, presented)
    }

    /// Validates a bearer for a login/session-management endpoint and rejects
    /// sessionless, delegated, or actor-bearing impersonation credentials.
    pub fn authenticate_session_management_bearer(
        &self,
        bearer_or_token: &str,
    ) -> AuthResult<AuthUser> {
        let user = self.authenticate_bearer(bearer_or_token)?;
        user.require_session_management_eligible()?;
        Ok(user)
    }

    /// Returns the public JWKS document for asymmetric signing.
    ///
    /// The current signing key comes first, followed by every
    /// [`AuthConfig::previous_verification_keys`] entry, each with its own
    /// `kid`. Previous keys verify but never sign. HS256 configurations return
    /// [`AuthError::JwksUnsupported`].
    pub fn jwks(&self) -> AuthResult<JsonValue> {
        self.jwks.clone().ok_or(AuthError::JwksUnsupported)
    }

    /// Issues a short-lived JWT for a specific non-session purpose.
    ///
    /// Purpose tokens are signed with the same configured local key material as
    /// access tokens but carry a distinct `typ`, exact `purpose`, and caller
    /// supplied `aud` claim. Validate them with
    /// [`AuthService::authenticate_purpose_token`], not
    /// [`AuthService::authenticate_access_token`]. An audience reserved by
    /// [`Self::into_shared_with_fixed_audience_delegation`] is refused.
    ///
    /// Every token carries a random `jti` ([`IssuedPurposeToken::token_id`]).
    /// The token is a bearer credential: [`Self::authenticate_purpose_token`]
    /// accepts it repeatedly until `exp`. Use
    /// [`Self::consume_purpose_token`] where a grant must be single-use.
    pub fn issue_purpose_token(
        &self,
        request: PurposeTokenIssueRequest,
    ) -> AuthResult<IssuedPurposeToken> {
        validate_purpose_token_issue_request(&request)?;
        if self
            .fixed_delegation_audience
            .as_deref()
            .is_some_and(|reserved| reserved.eq_ignore_ascii_case(&request.audience))
        {
            return Err(AuthError::Forbidden);
        }
        let issued_at = self.session_clock.now();
        let expires_at =
            crate::util::checked_jwt_expiry(issued_at, request.ttl, "purpose-token ttl")?;
        let token_id = Uuid::new_v4();
        let claims = PurposeTokenClaims {
            typ: PURPOSE_TOKEN_TYPE.to_string(),
            jti: Some(token_id.to_string()),
            sub: request.subject.clone(),
            sid: request.session_id.map(|session_id| session_id.to_string()),
            scopes: request.scopes.clone(),
            purpose: request.purpose.clone(),
            iss: self.config.issuer.clone(),
            aud: request.audience.clone(),
            exp: expires_at.unix_timestamp(),
            iat: issued_at.unix_timestamp(),
            custom: request.claims.clone(),
        };
        let token = self.encode_local_jwt(&claims)?;

        Ok(IssuedPurposeToken {
            token,
            token_id,
            subject: request.subject,
            purpose: request.purpose,
            audience: request.audience,
            session_id: request.session_id,
            scopes: request.scopes,
            claims: request.claims,
            expires_at,
        })
    }

    /// Validates a short-lived purpose token with exact purpose and audience.
    ///
    /// Validation is stateless and repeatable: the same token passes again
    /// until it expires. For a single-use grant call
    /// [`Self::consume_purpose_token`] instead.
    pub fn authenticate_purpose_token(
        &self,
        token: &str,
        expected: PurposeTokenValidation,
    ) -> AuthResult<VerifiedPurposeToken> {
        if expected.purpose.trim().is_empty() || expected.audience.trim().is_empty() {
            return Err(AuthError::InvalidPurposeToken);
        }

        let decoding_key = self
            .local_jwt_decoding_key(token)
            .map_err(|_| AuthError::InvalidPurposeToken)?;
        let validation = self.validation_for_audience(&expected.audience);
        let token_data = decode::<PurposeTokenClaims>(token, decoding_key, &validation)
            .map_err(map_purpose_token_decode_error)?;
        let claims = token_data.claims;
        if claims.typ != PURPOSE_TOKEN_TYPE
            || claims.purpose != expected.purpose
            || claims.aud != expected.audience
            || claims.sub.trim().is_empty()
        {
            return Err(AuthError::InvalidPurposeToken);
        }
        if claims.exp <= self.session_clock.now().unix_timestamp() {
            return Err(AuthError::PurposeTokenExpired);
        }

        let session_id = claims
            .sid
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| AuthError::InvalidPurposeToken)?;
        let token_id = claims
            .jti
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| AuthError::InvalidPurposeToken)?;
        let issued_at = OffsetDateTime::from_unix_timestamp(claims.iat)
            .map_err(|_| AuthError::InvalidPurposeToken)?;
        let expires_at = OffsetDateTime::from_unix_timestamp(claims.exp)
            .map_err(|_| AuthError::InvalidPurposeToken)?;

        Ok(VerifiedPurposeToken {
            token_id,
            subject: claims.sub,
            purpose: claims.purpose,
            audience: claims.aud,
            session_id,
            scopes: claims.scopes,
            claims: claims.custom,
            issued_at,
            expires_at,
        })
    }

    /// Validates a purpose token like [`Self::authenticate_purpose_token`] and
    /// consumes its `jti` in `store`, so the token succeeds at most once.
    ///
    /// The store must record the id atomically (insert-if-absent) and keep it
    /// until the token's expiry. A replay returns
    /// [`AuthError::PurposeTokenReplayed`]. Tokens without a `jti` (minted
    /// before 0.27) cannot be consumed and return
    /// [`AuthError::InvalidPurposeToken`]. A store failure fails closed.
    pub async fn consume_purpose_token<S>(
        &self,
        token: &str,
        expected: PurposeTokenValidation,
        store: &S,
    ) -> AuthResult<VerifiedPurposeToken>
    where
        S: PurposeTokenReplayStore + ?Sized,
    {
        let verified = self.authenticate_purpose_token(token, expected)?;
        let token_id = verified.token_id.ok_or(AuthError::InvalidPurposeToken)?;
        if store
            .consume_purpose_token(token_id, verified.expires_at)
            .await?
        {
            Ok(verified)
        } else {
            Err(AuthError::PurposeTokenReplayed)
        }
    }

    /// Issues a local session for a user already verified by the trusted host.
    ///
    /// This is an issuance primitive, not a credential verifier: it does not
    /// load the user, check disabled/deleted state, validate a code/assertion,
    /// or authorize caller-supplied roles. Resolve current identity/grants and
    /// verify evidence first. The auth-method label does not establish MFA.
    /// Host-issued refresh requires [`Self::with_refresh_grant_authority`].
    /// See [`Self::issue_verified_user_session_with_scopes`] for a complete
    /// challenge-to-session example and the
    /// [complete host-flow guide](https://github.com/Dastari/agql-auth/blob/main/docs/secure-primitive-flows.md).
    pub async fn issue_verified_user_session(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        auth_method: AuthMethod,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.issue_verified_user_session_with_scopes(
            user_id,
            roles,
            Vec::new(),
            auth_method,
            metadata,
        )
        .await
    }

    /// Issues a local session with grants already authorized by the trusted host.
    ///
    /// Does not independently verify identity, current user state, grant ownership
    /// or authentication evidence. Never pass request-selected roles/scopes here.
    /// Configure [`Self::with_refresh_grant_authority`] for subsequent refresh.
    /// This example consumes a bound challenge and reads current user authority;
    /// delivery, channel/CSRF controls and cross-store transaction fencing remain
    /// host responsibilities. Failed lookup/issuance leaves the challenge consumed.
    ///
    /// ```no_run
    /// # use agql_auth::*;
    /// # async fn email_code_login<U: UserStore + 'static, R: RefreshTokenStore + 'static, C: LoginChallengeStore>(
    /// # auth: &AuthService<U, R>, users: &U, challenges: &C, challenge_id: uuid::Uuid,
    /// # submitted_code: &str, metadata: ClientMetadata) -> AuthResult<AuthPayload> {
    /// let verified = auth.verify_login_challenge_with_metadata(
    ///     challenges, challenge_id, submitted_code, metadata.clone(),
    /// ).await?;
    /// let user = users.find_user_by_principal(&verified.principal).await?
    ///     .ok_or(AuthError::InvalidCredentials)?;
    /// if user.disabled { return Err(AuthError::UserDisabled); }
    /// auth.issue_verified_user_session_with_scopes(
    ///     user.id.clone(),
    ///     user.roles.clone(),
    ///     user.scopes.clone(),
    ///     AuthMethod::EmailCode,
    ///     metadata,
    /// ).await
    /// # }
    /// ```
    pub async fn issue_verified_user_session_with_scopes(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
        auth_method: AuthMethod,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.issue_session_for_user_with_scopes(
            user_id,
            roles,
            scopes,
            SessionContext::for_auth_method(auth_method),
            metadata,
        )
        .await
    }

    /// Issues a local session from host-verified identity and context.
    ///
    /// Shares the trusted-caller contract of [`Self::issue_verified_user_session`];
    /// an explicit context is a host assertion, not verification of its contents.
    pub async fn issue_session_for_user(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        session: SessionContext,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.issue_session_for_user_with_scopes(user_id, roles, Vec::new(), session, metadata)
            .await
    }

    /// Issues a local session from host-authorized grants and context.
    ///
    /// Shares the trusted-caller contract of
    /// [`Self::issue_verified_user_session_with_scopes`]. It does not read user
    /// state or validate external authentication evidence.
    pub async fn issue_session_for_user_with_scopes(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
        session: SessionContext,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.issue_session_for_user_with_metadata(
            user_id,
            roles,
            scopes,
            session,
            RefreshableTokenMetadata::default(),
            metadata,
        )
        .await
    }

    /// Issues a refreshable session with host-validated assurance and an
    /// explicitly refresh-safe subset of standard access-token metadata.
    ///
    /// Existing issuance methods call this with no assurance or refreshable
    /// metadata. Sender/resource bindings and arbitrary custom claims are not
    /// accepted here because their validity may be per-token. This records host
    /// grant provenance; refresh requires [`Self::with_refresh_grant_authority`],
    /// including when the host verified a password itself. Structural assurance
    /// validation cannot establish that evidence happened: current identity,
    /// enabled state, grant ownership and MFA acceptance are host assertions.
    pub async fn issue_session_for_user_with_metadata(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
        mut session: SessionContext,
        refreshable_metadata: RefreshableTokenMetadata,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        let user_id = user_id.into();
        if user_id.trim().is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "session user_id must not be empty".to_string(),
            ));
        }
        if let Some(assurance) = session.assurance.as_ref() {
            assurance
                .validate()
                .map_err(|error| AuthError::InvalidConfiguration(error.to_string()))?;
            session.mfa = assurance.mfa_state();
        }
        let session_family_id = Uuid::new_v4();
        let assurance_auth_time = session.assurance.as_ref().map(SessionAssurance::auth_time);
        let assurance_amr = session
            .assurance
            .as_ref()
            .map(|value| value.methods.clone());
        let assurance_acr = session
            .assurance
            .as_ref()
            .and_then(|value| value.acr.clone());
        let auth_user = AuthUser {
            user_id,
            session_id: Uuid::new_v4(),
            roles: dedupe_stable(roles),
            scopes: dedupe_stable(scopes),
            session,
            token_claims: AccessTokenMetadata {
                session_family_id: Some(session_family_id.to_string()),
                tenant_id: refreshable_metadata.tenant_id.clone(),
                organization_id: refreshable_metadata.organization_id.clone(),
                actor: refreshable_metadata.actor.clone(),
                auth_time: assurance_auth_time,
                amr: assurance_amr,
                acr: assurance_acr,
                correlation_id: refreshable_metadata.correlation_id.clone(),
                ..AccessTokenMetadata::default()
            },
        };
        self.issue_auth_payload(
            auth_user,
            session_family_id,
            metadata,
            crate::RefreshGrantSource::Host,
        )
        .await
    }

    /// Issues a refreshable session from host-accepted authentication facts.
    ///
    /// This is the direct typed entry point for password, passkey, OIDC, or
    /// other host flows that have already established authoritative assurance.
    /// It validates assurance structure, not the external proof or its meaning.
    /// The host must bind that proof to this user/session and authorize grants.
    #[allow(clippy::too_many_arguments)]
    pub async fn issue_assured_user_session(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
        auth_method: AuthMethod,
        assurance: SessionAssurance,
        refreshable_metadata: RefreshableTokenMetadata,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.issue_session_for_user_with_metadata(
            user_id,
            roles,
            scopes,
            SessionContext::for_auth_method(auth_method).with_assurance(assurance),
            refreshable_metadata,
            metadata,
        )
        .await
    }

    /// Issues a short-lived access token without writing a refresh-token row.
    ///
    /// This is intended for host-verified service, device, or one-shot grants
    /// that should validate like normal user-shaped access tokens but must not
    /// create a refreshable session. This does not authenticate the supplied
    /// subject, validate external evidence, or establish an active browser
    /// session. The host authorizes all grants and bindings before calling it;
    /// resource servers must enforce those bindings during use. For delegation
    /// from a real active session use [`Self::issue_session_bound_access_token_only`].
    pub async fn issue_access_token_only(
        &self,
        request: AccessTokenOnlyRequest,
    ) -> AuthResult<AccessTokenOnlyGrant> {
        validate_access_token_only_request(&request, &self.config)?;
        let now = self.session_clock.now();
        let ttl = request.ttl.unwrap_or(self.config.access_token_ttl);
        if ttl <= Duration::ZERO {
            return Err(AuthError::InvalidConfiguration(
                "access-token-only ttl must be greater than zero".to_string(),
            ));
        }
        if ttl > self.config.max_access_token_ttl {
            return Err(AuthError::InvalidConfiguration(
                "access-token-only ttl exceeds configured maximum".to_string(),
            ));
        }

        let mut session = request.session;
        let (auth_time, amr, acr) = if let Some(assurance) = session.assurance.as_ref() {
            assurance
                .validate()
                .map_err(|error| AuthError::InvalidConfiguration(error.to_string()))?;
            session.mfa = assurance.mfa_state();
            (
                Some(assurance.auth_time()),
                Some(assurance.methods.clone()),
                assurance.acr.clone(),
            )
        } else {
            (request.auth_time, request.amr, request.acr)
        };

        let jti = Uuid::new_v4().to_string();
        let auth_user = AuthUser {
            user_id: request.user_id,
            session_id: Uuid::new_v4(),
            roles: dedupe_stable(request.roles),
            scopes: dedupe_stable(request.scopes),
            session,
            token_claims: AccessTokenMetadata {
                issuer: Some(self.config.issuer.clone()),
                audience: Some(self.config.audience.clone()),
                jti: Some(jti),
                tenant_id: request.tenant_id,
                organization_id: request.organization_id,
                session_family_id: request.session_family_id,
                grant_kind: Some(AccessTokenGrantKind::Sessionless),
                session_version: None,
                actor: request.actor,
                auth_time,
                amr,
                acr,
                cnf: request.cnf,
                resource_type: request.resource_type,
                resource_id: request.resource_id,
                correlation_id: request.correlation_id,
                operation: None,
                authorization_roles: Vec::new(),
                purpose: Some(ACCESS_TOKEN_PURPOSE.to_string()),
                expires_at: None,
                additional: request.additional_claims,
            },
        };
        let access_token_expires_at =
            crate::util::checked_jwt_expiry(now, ttl, "access-token-only ttl")?;
        let access_token_expires_at =
            OffsetDateTime::from_unix_timestamp(access_token_expires_at.unix_timestamp())
                .map_err(|_| AuthError::TokenCreation("invalid access-token expiry".to_string()))?;
        let (access_token, user) =
            self.issue_access_token_with_user(auth_user, now, access_token_expires_at)?;

        Ok(AccessTokenOnlyGrant {
            access_token,
            access_token_expires_at,
            user,
        })
    }

    /// Prepares an opaque request for delegation from an initially resolved
    /// user session.
    ///
    /// This performs the first read through the trusted active-session resolver
    /// and stamps the request with the authoritative session/security version.
    /// The issuance method performs a second read, so revocation, expiry,
    /// identity, version, or authority changes after preparation fail closed.
    /// Both reads also require a current, enabled parent user in the
    /// [`UserStore`]: a missing user fails with [`AuthError::Forbidden`] and a
    /// disabled one with [`AuthError::UserDisabled`].
    /// Legacy source access tokens may omit a session version because this
    /// method obtains it from the authoritative record.
    pub async fn prepare_session_bound_access_token_only(
        &self,
        resolved: &ResolvedPrincipal,
        roles: Vec<String>,
        scopes: Vec<String>,
        binding: SessionBoundDelegationBinding,
    ) -> AuthResult<SessionBoundAccessTokenOnlyRequest> {
        let AuthPrincipal::User(source_user) = resolved.principal() else {
            return Err(AuthError::Forbidden);
        };
        let source_reference = resolved.reference();
        if source_reference.kind != PrincipalReferenceKind::UserSession
            || source_reference.actor_subject.is_some()
            || source_user.require_session_management_eligible().is_err()
            || matches!(
                source_reference.grant_kind,
                Some(
                    AccessTokenGrantKind::Sessionless
                        | AccessTokenGrantKind::SessionBoundDelegation
                )
            )
        {
            return Err(AuthError::Forbidden);
        }

        let resolver = self.active_user_session_resolver.as_ref().ok_or_else(|| {
            AuthError::InvalidConfiguration(
                "session-bound delegation requires an active-user-session resolver".to_string(),
            )
        })?;
        let verified = resolver
            .resolve_active_user_session(source_reference)
            .await?;
        if verified.reference() != source_reference {
            return Err(AuthError::Forbidden);
        }

        let mut prepared_reference = source_reference.clone();
        prepared_reference.grant_kind = Some(AccessTokenGrantKind::UserSession);
        prepared_reference.session_version = Some(verified.session_version().to_string());
        let request = SessionBoundAccessTokenOnlyRequest::from_prepared_reference(
            prepared_reference,
            roles,
            scopes,
            binding,
        );
        validate_session_bound_access_token_only_request(&request, &self.config)?;
        self.validate_session_bound_current_authority(verified.user(), &request)?;
        self.require_enabled_delegation_parent(&request.reference.subject)
            .await?;
        Ok(request)
    }

    /// Issues a short-lived access token bound to an existing verified session.
    ///
    /// The service re-reads authoritative session state through its configured
    /// resolver after request construction, preserves its exact
    /// subject/session/version, and validates current role and scope authority.
    /// The resolver contract is read-only: issuance must not extend idle expiry
    /// or last-active state. The parent user must still exist and be enabled in
    /// the [`UserStore`].
    /// No refresh token, refresh-store row, session family, or new login session
    /// is created. A request prepared by a [`FixedAudienceDelegation`] is refused.
    pub async fn issue_session_bound_access_token_only(
        &self,
        request: SessionBoundAccessTokenOnlyRequest,
    ) -> AuthResult<AccessTokenOnlyGrant> {
        if request.fixed_audience.is_some() {
            return Err(AuthError::Forbidden);
        }
        self.issue_session_bound_access_token_only_for_audience(request, &self.config.audience)
            .await
    }

    async fn issue_session_bound_access_token_only_for_audience(
        &self,
        request: SessionBoundAccessTokenOnlyRequest,
        audience: &str,
    ) -> AuthResult<AccessTokenOnlyGrant> {
        validate_session_bound_access_token_only_request(&request, &self.config)?;
        let resolver = self.active_user_session_resolver.as_ref().ok_or_else(|| {
            AuthError::InvalidConfiguration(
                "session-bound delegation requires an active-user-session resolver".to_string(),
            )
        })?;
        let verified = resolver
            .resolve_active_user_session(&request.reference)
            .await?;
        if verified.reference() != &request.reference {
            return Err(AuthError::Forbidden);
        }
        let current = verified.user();
        self.validate_session_bound_current_authority(current, &request)?;
        self.require_enabled_delegation_parent(&current.user_id)
            .await?;

        let now = self.session_clock.now();
        let ttl = request.ttl.unwrap_or(self.config.access_token_ttl);
        let requested_expires_at = now.checked_add(ttl).ok_or_else(|| {
            AuthError::InvalidConfiguration(
                "session-bound delegation ttl calculation overflowed".to_string(),
            )
        })?;
        let delegation_ceiling = now
            .checked_add(self.config.max_session_bound_delegation_ttl)
            .ok_or_else(|| {
                AuthError::InvalidConfiguration(
                    "session-bound delegation ceiling calculation overflowed".to_string(),
                )
            })?;
        let access_token_expires_at = requested_expires_at
            .min(delegation_ceiling)
            .min(verified.effective_expires_at());
        if access_token_expires_at.unix_timestamp() <= now.unix_timestamp() {
            return Err(AuthError::AccessTokenExpired);
        }
        let access_token_expires_at =
            OffsetDateTime::from_unix_timestamp(access_token_expires_at.unix_timestamp())
                .map_err(|_| AuthError::TokenCreation("invalid access-token expiry".to_string()))?;

        let jti = Uuid::new_v4().to_string();
        let mut session = current.session.clone();
        if let Some(assurance) = session.assurance.as_ref() {
            assurance
                .validate()
                .map_err(|error| AuthError::InvalidConfiguration(error.to_string()))?;
            if assurance.mfa != crate::MfaAcceptance::Satisfied {
                session.mfa = crate::MfaState::default();
            }
        }
        let assurance = session.assurance.as_ref();
        let auth_time = assurance.map(SessionAssurance::auth_time);
        let amr = assurance.map(|value| value.methods.clone());
        let acr = assurance.and_then(|value| value.acr.clone());
        let auth_user = AuthUser {
            user_id: current.user_id.clone(),
            session_id: current.session_id,
            roles: request.roles,
            scopes: request.scopes,
            session,
            token_claims: AccessTokenMetadata {
                issuer: Some(self.config.issuer.clone()),
                audience: Some(audience.to_string()),
                jti: Some(jti),
                tenant_id: current.token_claims.tenant_id.clone(),
                organization_id: current.token_claims.organization_id.clone(),
                session_family_id: current.token_claims.session_family_id.clone(),
                grant_kind: Some(AccessTokenGrantKind::SessionBoundDelegation),
                session_version: Some(verified.session_version().to_string()),
                actor: Some(request.binding.actor),
                auth_time,
                amr,
                acr,
                cnf: request.cnf,
                resource_type: Some(request.binding.resource_type),
                resource_id: Some(request.binding.resource_id),
                correlation_id: Some(request.binding.correlation_id),
                operation: Some(request.binding.operation),
                authorization_roles: Vec::new(),
                purpose: Some(ACCESS_TOKEN_PURPOSE.to_string()),
                expires_at: None,
                additional: request.additional_claims,
            },
        };
        let (access_token, user) = self.issue_access_token_with_user_for_audience(
            auth_user,
            now,
            access_token_expires_at,
            audience,
        )?;

        Ok(AccessTokenOnlyGrant {
            access_token,
            access_token_expires_at,
            user,
        })
    }

    async fn require_enabled_delegation_parent(&self, subject: &str) -> AuthResult<()> {
        self.load_enabled_user(subject, || AuthError::Forbidden)
            .await?;
        Ok(())
    }

    pub(super) async fn load_enabled_user(
        &self,
        user_id: &str,
        missing_error: impl FnOnce() -> AuthError,
    ) -> AuthResult<crate::StoredUser> {
        let user = self
            .user_store
            .find_user_by_id(user_id)
            .await?
            .ok_or_else(missing_error)?;
        if user.id != user_id {
            return Err(AuthError::AuthServiceUnavailable);
        }
        if user.disabled {
            return Err(AuthError::UserDisabled);
        }
        Ok(user)
    }

    fn validate_session_bound_current_authority(
        &self,
        current: &AuthUser,
        request: &SessionBoundAccessTokenOnlyRequest,
    ) -> AuthResult<()> {
        if current.require_session_management_eligible().is_err()
            || request
                .roles
                .iter()
                .any(|role| !current.roles.contains(role))
            || request
                .scopes
                .iter()
                .any(|scope| !self.scope_matcher.has_scope(&current.scopes, scope))
            || current
                .token_claims
                .cnf
                .as_ref()
                .is_some_and(|confirmation| request.cnf.as_ref() != Some(confirmation))
            || current
                .token_claims
                .resource_type
                .as_ref()
                .is_some_and(|resource_type| resource_type != &request.binding.resource_type)
            || current
                .token_claims
                .resource_id
                .as_ref()
                .is_some_and(|resource_id| resource_id != &request.binding.resource_id)
            || current
                .token_claims
                .operation
                .as_ref()
                .is_some_and(|operation| operation != &request.binding.operation)
        {
            return Err(AuthError::Forbidden);
        }
        Ok(())
    }

    /// Injects `AuthUser`, `AuthPrincipal`, and `AuthRuntime` into an
    /// `async-graphql` request when a token is present.
    ///
    /// Passing `None` leaves the request unauthenticated. Tokens carrying a
    /// `cnf` binding always fail closed here; use
    /// [`Self::inject_http_auth_with_confirmation`].
    pub async fn inject_http_auth(
        &self,
        request: async_graphql::Request,
        bearer_or_token: Option<&str>,
    ) -> AuthResult<async_graphql::Request> {
        self.inject_http_auth_with_confirmation(request, bearer_or_token, None)
            .await
    }

    /// Like [`Self::inject_http_auth`], also checking any `cnf` binding against
    /// `presented` when the host verified a client certificate or
    /// proof-of-possession key for this request.
    ///
    /// Tokens carrying `cnf` always fail closed when `presented` is `None`.
    pub async fn inject_http_auth_with_confirmation(
        &self,
        mut request: async_graphql::Request,
        bearer_or_token: Option<&str>,
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<async_graphql::Request> {
        if let Some(raw) = bearer_or_token {
            let token = strip_bearer_prefix(raw)?;
            let auth_user = self.authenticate_access_token_internal(token, presented)?;
            request = request
                .data(AuthRuntime::new(self.scope_matcher()))
                .data(AuthPrincipal::User(Box::new(auth_user.clone())))
                .data(auth_user);
        }

        Ok(request)
    }

    /// Authenticates an `async-graphql` WebSocket connection-init payload and
    /// populates `AuthUser`, `AuthPrincipal`, and `AuthRuntime`.
    ///
    /// Tokens carrying a `cnf` binding always fail closed here; use
    /// [`Self::authenticate_connection_init_value_with_confirmation`].
    pub async fn authenticate_connection_init_value(&self, value: JsonValue) -> AuthResult<Data> {
        self.authenticate_connection_init_value_with_confirmation(value, None)
            .await
    }

    /// Authenticates an `async-graphql` WebSocket connection-init payload and
    /// checks any `cnf` binding against `presented`.
    pub async fn authenticate_connection_init_value_with_confirmation(
        &self,
        value: JsonValue,
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<Data> {
        let token = extract_connection_init_token(&value, crate::BearerParseMode::RequireBearer)?;
        let auth_user = self.authenticate_access_token_internal(token, presented)?;
        let mut data = Data::default();
        data.insert(AuthRuntime::new(self.scope_matcher()));
        data.insert(AuthPrincipal::User(Box::new(auth_user.clone())));
        data.insert(auth_user);
        Ok(data)
    }

    async fn issue_auth_payload(
        &self,
        auth_user: AuthUser,
        session_family_id: Uuid,
        metadata: ClientMetadata,
        grant_source: crate::RefreshGrantSource,
    ) -> AuthResult<AuthPayload> {
        let now = self.session_clock.now();
        let session_expires_at = self
            .config
            .max_session_lifetime
            .map(|lifetime| crate::util::checked_expiry(now, lifetime, "maximum session lifetime"))
            .transpose()?;
        let (refresh_token, record, access_token, access_token_expires_at, user) = self
            .issue_tokens_only(
                auth_user,
                session_family_id,
                metadata,
                now,
                grant_source,
                None,
                session_expires_at,
            )
            .await?;

        let refresh_token_expires_at = record.expires_at;
        self.refresh_store.insert_refresh_token(record).await?;

        Ok(AuthPayload {
            user,
            access_token,
            access_token_expires_at,
            refresh_token,
            refresh_token_expires_at,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn issue_tokens_only(
        &self,
        mut auth_user: AuthUser,
        session_family_id: Uuid,
        metadata: ClientMetadata,
        now: OffsetDateTime,
        grant_source: crate::RefreshGrantSource,
        authorization_role_ceiling: Option<&[String]>,
        session_expires_at: Option<OffsetDateTime>,
    ) -> AuthResult<(String, StoredRefreshToken, String, OffsetDateTime, AuthUser)> {
        #[cfg(test)]
        self.token_work
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        auth_user.token_claims.grant_kind = Some(AccessTokenGrantKind::UserSession);
        if let Some(provider) = &self.additional_token_roles_provider {
            let additional = provider.additional_token_roles(&auth_user).await?;
            auth_user.token_claims.authorization_roles = dedupe_stable(additional);
        }
        if let Some(ceiling) = authorization_role_ceiling {
            auth_user
                .token_claims
                .authorization_roles
                .retain(|role| ceiling.contains(role));
        }
        if session_expires_at.is_some_and(|deadline| deadline <= now) {
            return Err(AuthError::RefreshTokenExpired);
        }
        let access_token_expires_at =
            crate::util::checked_jwt_expiry(now, self.config.access_token_ttl, "access-token ttl")?;
        // No token outlives the session's absolute deadline.
        let access_token_expires_at = session_expires_at
            .map_or(access_token_expires_at, |deadline| {
                access_token_expires_at.min(deadline)
            });
        if access_token_expires_at.unix_timestamp() <= now.unix_timestamp() {
            return Err(AuthError::RefreshTokenExpired);
        }
        let access_token_expires_at =
            OffsetDateTime::from_unix_timestamp(access_token_expires_at.unix_timestamp())
                .map_err(|_| AuthError::TokenCreation("invalid access-token expiry".to_string()))?;
        let (access_token, user) =
            self.issue_access_token_with_user(auth_user, now, access_token_expires_at)?;

        let raw_refresh_token = generate_opaque_token();
        let refresh_token_expires_at =
            crate::util::checked_expiry(now, self.config.refresh_token_ttl, "refresh-token ttl")?;
        // Rotation never extends a session past its absolute deadline.
        let refresh_token_expires_at = session_expires_at
            .map_or(refresh_token_expires_at, |deadline| {
                refresh_token_expires_at.min(deadline)
            });
        let refreshable_metadata = RefreshableTokenMetadata {
            tenant_id: user.token_claims.tenant_id.clone(),
            organization_id: user.token_claims.organization_id.clone(),
            actor: user.token_claims.actor.clone(),
            correlation_id: user.token_claims.correlation_id.clone(),
        };
        let refreshable_metadata = (refreshable_metadata != RefreshableTokenMetadata::default())
            .then_some(refreshable_metadata);
        let refresh_record = StoredRefreshToken {
            id: Uuid::new_v4(),
            user_id: user.user_id.clone(),
            session_id: user.session_id,
            session_family_id,
            scopes: user.scopes.clone(),
            roles: user.roles.clone(),
            authorization_roles: user.token_claims.authorization_roles.clone(),
            grant_source,
            session: user.session.clone(),
            refreshable_metadata,
            token_hash: hash_refresh_token(&raw_refresh_token),
            created_at: now,
            expires_at: refresh_token_expires_at,
            session_expires_at,
            last_used_at: None,
            revoked_at: None,
            replaced_by_token_id: None,
            user_agent: metadata.user_agent,
            ip_address: metadata.ip_address,
        };

        Ok((
            raw_refresh_token,
            refresh_record,
            access_token,
            access_token_expires_at,
            user,
        ))
    }

    fn issue_access_token_with_user(
        &self,
        auth_user: AuthUser,
        issued_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> AuthResult<(String, AuthUser)> {
        self.issue_access_token_with_user_for_audience(
            auth_user,
            issued_at,
            expires_at,
            &self.config.audience,
        )
    }

    fn issue_access_token_with_user_for_audience(
        &self,
        mut auth_user: AuthUser,
        issued_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        audience: &str,
    ) -> AuthResult<(String, AuthUser)> {
        let jti = auth_user
            .token_claims
            .jti
            .clone()
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        auth_user.token_claims.issuer = Some(self.config.issuer.clone());
        auth_user.token_claims.audience = Some(audience.to_string());
        auth_user.token_claims.jti = Some(jti.clone());
        auth_user.token_claims.purpose = Some(ACCESS_TOKEN_PURPOSE.to_string());
        // JWT exp is second-precision; keep principal metadata aligned with claims.
        auth_user.token_claims.expires_at =
            OffsetDateTime::from_unix_timestamp(expires_at.unix_timestamp()).ok();

        let (scope, legacy_scopes) = issued_scope_claims(
            &auth_user.scopes,
            self.config.access_token_scope_claim_format,
        )?;
        if !crate::token_decode::valid_authorization_role_set(
            &auth_user.token_claims.authorization_roles,
        ) {
            return Err(AuthError::TokenCreation(
                "access-token authorization roles cannot be represented safely".to_string(),
            ));
        }
        let claims = AccessTokenClaims {
            typ: Some(ACCESS_TOKEN_TYPE.to_string()),
            sub: auth_user.user_id.clone(),
            sid: auth_user.session_id.to_string(),
            roles: auth_user.roles.clone(),
            authorization_roles: auth_user.token_claims.authorization_roles.clone(),
            scope,
            legacy_scopes,
            ctx: auth_user.session.clone(),
            iss: self.config.issuer.clone(),
            aud: audience_claim(audience),
            exp: expires_at.unix_timestamp(),
            iat: issued_at.unix_timestamp(),
            nbf: None,
            purpose: Some(ACCESS_TOKEN_PURPOSE.to_string()),
            jti: Some(jti),
            tenant_id: auth_user.token_claims.tenant_id.clone(),
            organization_id: auth_user.token_claims.organization_id.clone(),
            session_family_id: auth_user.token_claims.session_family_id.clone(),
            grant_kind: auth_user.token_claims.grant_kind,
            session_version: auth_user.token_claims.session_version.clone(),
            actor: auth_user.token_claims.actor.clone(),
            auth_time: auth_user.token_claims.auth_time,
            amr: auth_user.token_claims.amr.clone(),
            acr: auth_user.token_claims.acr.clone(),
            cnf: auth_user.token_claims.cnf.clone(),
            resource_type: auth_user.token_claims.resource_type.clone(),
            resource_id: auth_user.token_claims.resource_id.clone(),
            correlation_id: auth_user.token_claims.correlation_id.clone(),
            operation: auth_user.token_claims.operation.clone(),
            additional: auth_user.token_claims.additional.clone(),
        };

        let token = self.encode_local_jwt(&claims)?;
        Ok((token, auth_user))
    }

    pub(super) fn encode_local_jwt<T>(&self, claims: &T) -> AuthResult<String>
    where
        T: Serialize,
    {
        let mut header = Header::new(self.signing_algorithm);
        header.kid = self.signing_key_id.clone();
        encode(&header, claims, &self.encoding_key)
            .map_err(|err| AuthError::TokenCreation(err.to_string()))
    }

    /// Selects the verification key for a locally issued JWT by header `alg`
    /// and `kid`: the current signing key or a verification-only previous key.
    pub(super) fn local_jwt_decoding_key(&self, token: &str) -> AuthResult<&DecodingKey> {
        let header =
            jsonwebtoken::decode_header(token).map_err(|_| AuthError::InvalidAccessToken)?;
        self.local_jwt_decoding_key_for_header(&header)
    }

    pub(super) fn local_jwt_decoding_key_for_header(
        &self,
        header: &Header,
    ) -> AuthResult<&DecodingKey> {
        if header.alg != self.signing_algorithm {
            return Err(AuthError::InvalidAccessToken);
        }

        let Some(signing_kid) = &self.signing_key_id else {
            return Ok(&self.decoding_key);
        };
        let kid = header.kid.as_deref().ok_or(AuthError::InvalidAccessToken)?;
        if kid == signing_kid {
            return Ok(&self.decoding_key);
        }
        self.previous_decoding_keys
            .iter()
            .find(|(previous_kid, _)| previous_kid == kid)
            .map(|(_, key)| key)
            .ok_or(AuthError::InvalidAccessToken)
    }

    pub(super) fn access_token_decode_config_for_header<'a>(
        &'a self,
        header: &Header,
        claim_requirements: &'a ClaimRequirements,
    ) -> AuthResult<AccessTokenDecodeConfig<'a>> {
        // The key was selected by kid above, so the decode core does not pin
        // one kid again.
        Ok(AccessTokenDecodeConfig::for_service(
            self.local_jwt_decoding_key_for_header(header)?,
            &self.validation,
            claim_requirements,
            self.config.legacy_scope_claims,
            self.session_clock.as_ref(),
        ))
    }

    fn validation_for_audience(&self, audience: &str) -> Validation {
        let mut validation = Validation::new(self.signing_algorithm);
        // Expiry and nbf are checked against the service's session clock by each caller.
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.set_issuer(std::slice::from_ref(&self.config.issuer));
        validation.set_audience(&[audience]);
        validation.required_spec_claims.extend(
            ["exp", "iat", "iss", "aud", "sub"]
                .into_iter()
                .map(str::to_string),
        );
        validation
    }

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

    pub(super) fn rate_limit_keys(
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
    #[cfg(test)]
    pub(super) fn password_login_rate_limit_keys(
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

    pub(super) async fn reject_if_rate_limited(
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
    pub(super) async fn reserve_rate_limit_attempt(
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
    pub(super) async fn refund_rate_limit_reservation(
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
pub(super) struct RateLimitPermit {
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
pub(super) struct RateLimitReservation {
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

/// Whether Argon2 verification of `hash` performs real work. Anything else
/// (unparsable, another algorithm, invalid parameters or salt) would fail
/// fast and reveal the stored state, so login verifies the dummy hash instead.
fn is_verifiable_password_hash(hash: &str) -> bool {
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
fn account_rate_limit_key(flow: AuthRateLimitFlow, user_id: &str) -> AuthRateLimitKey {
    AuthRateLimitKey {
        value_hash: hash_rate_limit_segments(&[flow.as_str(), "account", user_id]),
        flow,
        bucket: AuthRateLimitBucket::Principal,
    }
}

fn principal_rate_limit_key(flow: AuthRateLimitFlow, trimmed_value: &str) -> AuthRateLimitKey {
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

fn validate_purpose_token_issue_request(request: &PurposeTokenIssueRequest) -> AuthResult<()> {
    if request.subject.trim().is_empty() {
        return Err(AuthError::InvalidConfiguration(
            "purpose token subject must not be empty".to_string(),
        ));
    }
    if request.purpose.trim().is_empty() {
        return Err(AuthError::InvalidConfiguration(
            "purpose token purpose must not be empty".to_string(),
        ));
    }
    if request.audience.trim().is_empty() {
        return Err(AuthError::InvalidConfiguration(
            "purpose token audience must not be empty".to_string(),
        ));
    }
    if request.ttl <= Duration::ZERO {
        return Err(AuthError::InvalidConfiguration(
            "purpose token ttl must be greater than zero".to_string(),
        ));
    }

    for key in request.claims.keys() {
        if key.trim().is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "purpose token custom claim name must not be empty".to_string(),
            ));
        }
        if is_reserved_purpose_token_claim(key) {
            return Err(AuthError::InvalidConfiguration(format!(
                "purpose token custom claim '{key}' is reserved"
            )));
        }
    }

    Ok(())
}

fn validate_access_token_only_request(
    request: &AccessTokenOnlyRequest,
    config: &AuthConfig,
) -> AuthResult<()> {
    validate_access_token_only_common(
        &request.user_id,
        request.ttl,
        &request.additional_claims,
        config,
    )?;
    if request
        .cnf
        .as_ref()
        .is_some_and(|confirmation| !confirmation.is_valid())
    {
        return Err(AuthError::InvalidConfiguration(
            "access-token-only confirmation must contain a valid non-empty binding".to_string(),
        ));
    }
    Ok(())
}

fn validate_session_bound_access_token_only_request(
    request: &SessionBoundAccessTokenOnlyRequest,
    config: &AuthConfig,
) -> AuthResult<()> {
    validate_access_token_ttl_and_claims(request.ttl, &request.additional_claims, config)?;
    if request.reference.kind != crate::PrincipalReferenceKind::UserSession
        || request.reference.actor_subject.is_some()
        || matches!(
            request.reference.grant_kind,
            Some(AccessTokenGrantKind::Sessionless | AccessTokenGrantKind::SessionBoundDelegation)
        )
    {
        return Err(AuthError::Forbidden);
    }
    if !valid_delegation_binding_value(&request.binding.actor.sub) {
        return Err(AuthError::InvalidConfiguration(
            "session-bound access-token-only actor subject must not be empty".to_string(),
        ));
    }
    if request
        .cnf
        .as_ref()
        .is_some_and(|confirmation| !confirmation.is_valid())
    {
        return Err(AuthError::InvalidConfiguration(
            "session-bound access-token-only confirmation must contain a valid non-empty binding"
                .to_string(),
        ));
    }
    if !valid_delegation_binding_value(&request.binding.resource_type)
        || !valid_delegation_binding_value(&request.binding.resource_id)
    {
        return Err(AuthError::InvalidConfiguration(
            "session-bound access-token-only resource binding must contain a bounded type and id"
                .to_string(),
        ));
    }
    if !valid_delegation_binding_value(&request.binding.correlation_id) {
        return Err(AuthError::InvalidConfiguration(
            "session-bound access-token-only correlation_id must not be empty".to_string(),
        ));
    }
    if !valid_delegation_binding_value(&request.binding.operation.operation_name)
        || !valid_delegation_binding_value(&request.binding.operation.document_sha256)
    {
        return Err(AuthError::InvalidConfiguration(
            "session-bound access-token-only exact operation binding is invalid".to_string(),
        ));
    }
    Ok(())
}

fn validate_access_token_only_common(
    user_id: &str,
    ttl: Option<Duration>,
    additional_claims: &BTreeMap<String, JsonValue>,
    config: &AuthConfig,
) -> AuthResult<()> {
    if user_id.trim().is_empty() {
        return Err(AuthError::InvalidConfiguration(
            "access-token-only user_id must not be empty".to_string(),
        ));
    }
    validate_access_token_ttl_and_claims(ttl, additional_claims, config)
}

fn validate_access_token_ttl_and_claims(
    ttl: Option<Duration>,
    additional_claims: &BTreeMap<String, JsonValue>,
    config: &AuthConfig,
) -> AuthResult<()> {
    if let Some(ttl) = ttl {
        if ttl <= Duration::ZERO {
            return Err(AuthError::InvalidConfiguration(
                "access-token-only ttl must be greater than zero".to_string(),
            ));
        }
        if ttl > config.max_access_token_ttl {
            return Err(AuthError::InvalidConfiguration(
                "access-token-only ttl exceeds configured maximum".to_string(),
            ));
        }
    }
    for key in additional_claims.keys() {
        if key.trim().is_empty() || is_reserved_access_token_claim(key) {
            return Err(AuthError::InvalidConfiguration(format!(
                "access-token-only custom claim '{key}' is reserved"
            )));
        }
    }
    Ok(())
}

fn valid_delegation_binding_value(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 1024
}

fn is_reserved_access_token_claim(key: &str) -> bool {
    RESERVED_ACCESS_TOKEN_CLAIMS
        .iter()
        .any(|reserved| key.eq_ignore_ascii_case(reserved))
}

fn is_reserved_purpose_token_claim(key: &str) -> bool {
    RESERVED_PURPOSE_TOKEN_CLAIMS
        .iter()
        .any(|reserved| key.eq_ignore_ascii_case(reserved))
}

/// The dummy hash under `config`'s parameters. The defaults reuse the fixed
/// constant; other parameters hash a fixed input once, at construction.
fn dummy_password_hash(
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

const RESERVED_ACCESS_TOKEN_CLAIMS: &[&str] = &[
    "typ",
    "token_type",
    "token_kind",
    "grant_kind",
    "sub",
    "subject",
    "subject_id",
    "user_id",
    "sid",
    "session_id",
    "session_version",
    "security_version",
    "roles",
    "role",
    "authorization_roles",
    "scope",
    "scopes",
    "ctx",
    "purpose",
    "iss",
    "aud",
    "audience",
    "exp",
    "expires_at",
    "iat",
    "issued_at",
    "nbf",
    "jti",
    "token_id",
    "tenant_id",
    "tenant",
    "tenantid",
    "organization_id",
    "session_family_id",
    "actor",
    "act",
    "azp",
    "authorized_party",
    "auth_time",
    "authentication_time",
    "amr",
    "acr",
    "cnf",
    "resource",
    "resource_type",
    "resource_id",
    "correlation_id",
    "correlationid",
    "operation",
    "operation_name",
    "operation_hash",
    "document_sha256",
];

const RESERVED_PURPOSE_TOKEN_CLAIMS: &[&str] = &[
    "typ", "jti", "sub", "sid", "scope", "scopes", "purpose", "iss", "aud", "exp", "iat", "nbf",
];

pub(crate) struct JwtKeyMaterial {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    validation: Validation,
    algorithm: Algorithm,
    key_id: Option<String>,
    previous_decoding_keys: Vec<(String, DecodingKey)>,
    jwks: Option<JsonValue>,
}

impl JwtKeyMaterial {
    pub(crate) fn from_config(config: &AuthConfig) -> AuthResult<Self> {
        let algorithm = match &config.jwt_signing {
            JwtSigningConfig::Hs256 { .. } => Algorithm::HS256,
            JwtSigningConfig::Rs256 { .. } => Algorithm::RS256,
        };
        let mut previous_decoding_keys = Vec::new();
        let (encoding_key, decoding_key, key_id, jwks) = match &config.jwt_signing {
            JwtSigningConfig::Hs256 { secret } => {
                crate::keys::validate_hs256_secret(secret)?;
                if !config.previous_verification_keys.is_empty() {
                    return Err(AuthError::InvalidConfiguration(
                        "previous verification keys require RS256 signing".to_string(),
                    ));
                }

                (
                    EncodingKey::from_secret(secret.as_bytes()),
                    DecodingKey::from_secret(secret.as_bytes()),
                    None,
                    None,
                )
            }
            JwtSigningConfig::Rs256 {
                private_key_pem,
                public_key_pem,
                key_id,
            } => {
                if key_id.trim().is_empty() {
                    return Err(AuthError::InvalidConfiguration(
                        "RS256 key_id must not be empty".to_string(),
                    ));
                }

                let encoding_key =
                    EncodingKey::from_rsa_pem(private_key_pem.as_bytes()).map_err(|_| {
                        AuthError::InvalidConfiguration("invalid RS256 private key PEM".to_string())
                    })?;
                let decoding_key =
                    DecodingKey::from_rsa_pem(public_key_pem.as_bytes()).map_err(|_| {
                        AuthError::InvalidConfiguration("invalid RS256 public key PEM".to_string())
                    })?;
                let current_jwk = rs256_jwk(&decoding_key, key_id)?;
                validate_rs256_key_pair(&encoding_key, &decoding_key)?;
                if config.previous_verification_keys.len() > MAX_PREVIOUS_VERIFICATION_KEYS {
                    return Err(AuthError::InvalidConfiguration(format!(
                        "at most {MAX_PREVIOUS_VERIFICATION_KEYS} previous verification keys are allowed"
                    )));
                }
                let mut jwk_entries = vec![current_jwk];
                for previous in &config.previous_verification_keys {
                    let previous_kid = previous.key_id();
                    if previous_kid.trim().is_empty()
                        || previous_kid == key_id
                        || previous_decoding_keys
                            .iter()
                            .any(|(kid, _): &(String, DecodingKey)| kid == previous_kid)
                    {
                        return Err(AuthError::InvalidConfiguration(
                            "previous verification key ids must be non-empty and unique"
                                .to_string(),
                        ));
                    }
                    let previous_key = DecodingKey::from_rsa_pem(
                        previous.public_key_pem().as_bytes(),
                    )
                    .map_err(|_| {
                        AuthError::InvalidConfiguration(
                            "invalid previous verification key PEM".to_string(),
                        )
                    })?;
                    jwk_entries.push(rs256_jwk(&previous_key, previous_kid)?);
                    previous_decoding_keys.push((previous_kid.to_string(), previous_key));
                }
                let jwks = json!({ "keys": jwk_entries });

                (
                    encoding_key,
                    decoding_key,
                    Some(key_id.to_string()),
                    Some(jwks),
                )
            }
        };

        let mut validation = Validation::new(algorithm);
        // Expiry and nbf are checked against the service's session clock by each caller.
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.set_issuer(std::slice::from_ref(&config.issuer));
        validation.set_audience(std::slice::from_ref(&config.audience));
        validation.required_spec_claims.extend(
            ["exp", "iat", "iss", "aud", "sub"]
                .into_iter()
                .map(str::to_string),
        );

        Ok(Self {
            encoding_key,
            decoding_key,
            validation,
            algorithm,
            key_id,
            previous_decoding_keys,
            jwks,
        })
    }
}

fn validate_rs256_key_pair(
    encoding_key: &EncodingKey,
    decoding_key: &DecodingKey,
) -> AuthResult<()> {
    let probe = json!({
        "sub": "agql-auth-key-validation",
    });
    let token = encode(&Header::new(Algorithm::RS256), &probe, encoding_key).map_err(|_| {
        AuthError::InvalidConfiguration("invalid RS256 private key PEM".to_string())
    })?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;
    decode::<JsonValue>(&token, decoding_key, &validation).map_err(|_| {
        AuthError::InvalidConfiguration(
            "RS256 private and public keys do not form a valid key pair".to_string(),
        )
    })?;
    Ok(())
}

fn rs256_jwk(decoding_key: &DecodingKey, key_id: &str) -> AuthResult<JsonValue> {
    let invalid = || AuthError::InvalidConfiguration("invalid RS256 public key PEM".to_string());
    let jwk = jsonwebtoken::jwk::Jwk::from_decoding_key(decoding_key, Some(Algorithm::RS256))
        .map_err(|_| invalid())?;
    let jsonwebtoken::jwk::AlgorithmParameters::RSA(rsa) = jwk.algorithm else {
        return Err(invalid());
    };
    crate::keys::validate_rsa_modulus_b64(&rsa.n)?;
    Ok(json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": key_id,
        "n": rsa.n,
        "e": rsa.e,
    }))
}
