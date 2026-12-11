#[cfg(feature = "password")]
mod challenge;
mod delegation;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
mod external_login;
mod fixed_audience;
mod jwt_keys;
#[cfg(feature = "password")]
mod password;
mod password_reset;
mod purpose_token;
mod rate_limit;
mod refresh;
#[cfg(feature = "totp")]
mod totp;

pub use fixed_audience::{FixedAudienceDelegation, FixedAudienceDelegations};
pub(crate) use jwt_keys::JwtKeyMaterial;
pub use refresh::SessionIssueRequest;
#[cfg(feature = "totp")]
pub use totp::TotpVerificationRequest;

use std::sync::Arc;

#[cfg(feature = "password")]
use argon2::Argon2;
#[cfg(feature = "graphql")]
use async_graphql::Data;
use serde::Serialize;
use serde_json::Value as JsonValue;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

#[cfg(feature = "password")]
use self::password::dummy_password_hash;
use crate::AuthResult;
use crate::claims::{AccessTokenGrantKind, ClaimRequirements, PresentedConfirmation};
use crate::clock::{Clock, SystemClock};
use crate::config::AuthConfig;
use crate::errors::AuthError;
use crate::jws::{JwsAlgorithm, JwtValidation};
use crate::keys::ResolvedKey;
use crate::models::AuthUser;
use crate::principal_reference::VerifiedActiveUserSessionResolver;
use crate::refresh_reuse_grace::{MAX_REFRESH_REUSE_GRACE, RefreshReuseGraceObserver};
use crate::scope_match::{ExactScopeMatch, ScopeMatch};
use crate::stores::{
    AdditionalTokenRolesProvider, AuthRateLimitStore, MemoryAuthRateLimitStore, RefreshTokenStore,
    UserStore,
};
use crate::token_decode::{
    ACCESS_TOKEN_PURPOSE, ACCESS_TOKEN_TYPE, AccessTokenClaims, BearerParseMode, PurposePolicy,
    audience_claim, build_jwt_validation, issued_scope_claims,
};
use crate::validator::AccessTokenValidator;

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
    #[cfg_attr(not(feature = "password"), allow(dead_code))]
    pub(super) login_challenge_clock: Arc<dyn Clock>,
    #[cfg(feature = "password")]
    pub(super) argon2: Argon2<'static>,
    /// Hash verified for unknown and disabled users: same parameters as new
    /// hashes, so its cost matches a current user's.
    #[cfg(feature = "password")]
    pub(super) dummy_password_hash: Arc<str>,
    #[cfg(feature = "password")]
    pub(super) password_executor: Arc<crate::password_work::PasswordWorkPool>,
    pub(super) jwt_keys: JwtKeyMaterial,
    access_token_validator: AccessTokenValidator,
    pub(super) scope_matcher: Arc<dyn ScopeMatch>,
    pub(super) active_user_session_resolver: Option<Arc<dyn VerifiedActiveUserSessionResolver>>,
    pub(super) additional_token_roles_provider: Option<Arc<dyn AdditionalTokenRolesProvider>>,
    pub(super) refresh_grant_authority: Option<Arc<dyn crate::RefreshGrantAuthority>>,
    pub(super) session_clock: Arc<dyn Clock>,
    pub(super) refresh_reuse_grace: Option<Duration>,
    pub(super) refresh_reuse_grace_observer: Option<Arc<dyn RefreshReuseGraceObserver>>,
    pub(super) fixed_delegation_audiences: Vec<String>,
    #[cfg(all(test, feature = "password"))]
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
        let scope_matcher: Arc<dyn ScopeMatch> = Arc::new(ExactScopeMatch);
        let mut validator_builder = AccessTokenValidator::builder()
            .issuer(config.issuer.clone())
            .audience(config.audience.clone())
            .key_resolver(jwt_keys.key_resolver())
            .allowed_algorithms(jwt_keys.verification_algorithms())
            .legacy_scope_claims(config.legacy_scope_claims)
            .purpose_policy(PurposePolicy::RequireAccessToken)
            .bearer_parse_mode(BearerParseMode::RequireBearer)
            .clock(session_clock.clone())
            .scope_matcher(scope_matcher.clone());
        if jwt_keys.algorithm().is_hmac() {
            validator_builder = validator_builder.accept_hmac(true);
        }
        let access_token_validator = validator_builder.build()?;
        #[cfg(feature = "password")]
        let argon2 = config.password_hashing.argon2()?;
        #[cfg(feature = "password")]
        let dummy_password_hash = dummy_password_hash(&config.password_hashing, &argon2)?;
        let rate_limit_store: Arc<dyn AuthRateLimitStore> = rate_limit_store;

        Ok(Self {
            jwt_keys,
            access_token_validator,
            scope_matcher,
            active_user_session_resolver: None,
            additional_token_roles_provider: None,
            refresh_grant_authority: None,
            session_clock,
            refresh_reuse_grace: None,
            refresh_reuse_grace_observer: None,
            fixed_delegation_audiences: Vec::new(),
            config,
            user_store,
            refresh_store,
            rate_limit_store,
            rate_limit_clock,
            login_challenge_clock: Arc::new(SystemClock),
            #[cfg(feature = "password")]
            argon2,
            #[cfg(feature = "password")]
            dummy_password_hash,
            #[cfg(feature = "password")]
            password_executor: crate::password_work::PasswordWorkPool::shared(),
            #[cfg(all(test, feature = "password"))]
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
        self.session_clock = clock.clone();
        self.access_token_validator.set_clock(clock);
        self
    }

    /// Former name of [`Self::with_session_clock`]. Since 0.27 the clock also
    /// covers issuance, logout and service-side validation, not only rotation.
    #[deprecated(note = "use `with_session_clock` instead")]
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
        self.session_clock = clock.clone();
        self.access_token_validator.set_clock(clock);
        self
    }

    /// Runs this service's password work on `pool` instead of
    /// [`PasswordWorkPool::shared`](crate::PasswordWorkPool::shared).
    ///
    /// Pass the same pool to several services to share one budget, or a
    /// separate pool to isolate them.
    #[cfg(feature = "password")]
    pub fn with_password_work_pool(mut self, pool: Arc<crate::PasswordWorkPool>) -> Self {
        self.password_executor = pool;
        self
    }

    /// Returns a clone of the configured request-time scope matcher.
    pub fn scope_matcher(&self) -> Arc<dyn ScopeMatch> {
        self.scope_matcher.clone()
    }

    /// Sets the request-time scope matcher used by GraphQL auth injection.
    ///
    /// Direct [`AuthUser::has_scope`](crate::AuthUser::has_scope) calls remain
    /// exact; guards use this matcher when [`crate::AuthRuntime`] is injected.
    pub fn with_scope_matcher(mut self, scope_matcher: Arc<dyn ScopeMatch>) -> Self {
        self.scope_matcher = scope_matcher.clone();
        self.access_token_validator.set_scope_matcher(scope_matcher);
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

    /// Validates a local JWT access token and returns the authenticated user.
    ///
    /// Tokens carrying a `cnf` binding always fail closed here; use
    /// [`Self::authenticate_access_token_with_confirmation`].
    pub fn authenticate_access_token(&self, token: &str) -> AuthResult<AuthUser> {
        self.access_token_validator.authenticate_access_token(token)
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
        self.access_token_validator
            .authenticate_access_token_with_confirmation(token, presented)
    }

    pub(super) fn authenticate_fixed_audience_access_token(
        &self,
        token: &str,
        audience: &str,
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<AuthUser> {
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
        self.access_token_validator
            .authenticate_for_audience_with_requirements(token, audience, &requirements, presented)
    }

    /// Validates an `Authorization` value, which must use the `Bearer` scheme.
    /// Use [`Self::authenticate_access_token`] for a bare token.
    ///
    /// Tokens carrying a `cnf` binding always fail closed here; use
    /// [`Self::authenticate_bearer_with_confirmation`].
    pub fn authenticate_bearer(&self, bearer_or_token: &str) -> AuthResult<AuthUser> {
        self.access_token_validator
            .authenticate_bearer(bearer_or_token)
    }

    /// Validates an `Authorization` value (`Bearer` scheme) and verifies any
    /// `cnf` binding against `presented`.
    pub fn authenticate_bearer_with_confirmation(
        &self,
        bearer_or_token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        self.access_token_validator
            .authenticate_bearer_with_confirmation(bearer_or_token, presented)
    }

    /// Validates a bearer for a login/session-management endpoint and rejects
    /// sessionless, delegated, or actor-bearing impersonation credentials.
    pub fn authenticate_session_management_bearer(
        &self,
        bearer_or_token: &str,
    ) -> AuthResult<AuthUser> {
        self.access_token_validator
            .authenticate_session_management_bearer(bearer_or_token)
    }

    /// Returns the public JWKS document for asymmetric signing.
    ///
    /// The current signing key comes first, followed by every
    /// [`AuthConfig::previous_verification_keys`] entry, each with its own
    /// `kid` and algorithm. RS256 keys are published as `kty: "RSA"` and
    /// ML-DSA keys (with the `pqc` feature) as RFC 9964 `kty: "AKP"`. Previous
    /// keys verify but never sign. HMAC configurations return
    /// [`AuthError::JwksUnsupported`].
    pub fn jwks(&self) -> AuthResult<JsonValue> {
        self.jwt_keys.jwks()
    }

    /// Injects `AuthUser`, `AuthPrincipal`, and `AuthRuntime` into an
    /// `async-graphql` request when a token is present.
    ///
    /// Passing `None` leaves the request unauthenticated. Tokens carrying a
    /// `cnf` binding always fail closed here; use
    /// [`Self::inject_http_auth_with_confirmation`].
    #[cfg(feature = "graphql")]
    pub fn inject_http_auth(
        &self,
        request: async_graphql::Request,
        bearer_or_token: Option<&str>,
    ) -> AuthResult<async_graphql::Request> {
        self.access_token_validator
            .inject_http_auth(request, bearer_or_token)
    }

    /// Like [`Self::inject_http_auth`], also checking any `cnf` binding against
    /// `presented` when the host verified a client certificate or
    /// proof-of-possession key for this request.
    ///
    /// Tokens carrying `cnf` always fail closed when `presented` is `None`.
    #[cfg(feature = "graphql")]
    pub fn inject_http_auth_with_confirmation(
        &self,
        request: async_graphql::Request,
        bearer_or_token: Option<&str>,
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<async_graphql::Request> {
        self.access_token_validator
            .inject_http_auth_with_confirmation(request, bearer_or_token, presented)
    }

    /// Authenticates an `async-graphql` WebSocket connection-init payload and
    /// populates `AuthUser`, `AuthPrincipal`, and `AuthRuntime`.
    ///
    /// With no `authorization_keys`, an `authorization` / `Authorization` value
    /// requires the `Bearer` scheme and an `access_token` / `accessToken` value
    /// carries the bare token. Custom keys require the `Bearer` scheme.
    ///
    /// Tokens carrying a `cnf` binding always fail closed here; use
    /// [`Self::authenticate_connection_init_value_with_confirmation`].
    #[cfg(feature = "graphql")]
    pub fn authenticate_connection_init_value(
        &self,
        value: &JsonValue,
        authorization_keys: &[&str],
    ) -> AuthResult<Data> {
        self.access_token_validator
            .authenticate_connection_init_data_with_confirmation(value, authorization_keys, None)
    }

    /// Authenticates an `async-graphql` WebSocket connection-init payload and
    /// checks any `cnf` binding against `presented`.
    ///
    /// With no `authorization_keys`, an `authorization` / `Authorization` value
    /// requires the `Bearer` scheme and an `access_token` / `accessToken` value
    /// carries the bare token. Custom keys require the `Bearer` scheme.
    #[cfg(feature = "graphql")]
    pub fn authenticate_connection_init_value_with_confirmation(
        &self,
        value: &JsonValue,
        authorization_keys: &[&str],
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<Data> {
        self.access_token_validator
            .authenticate_connection_init_data_with_confirmation(
                value,
                authorization_keys,
                presented,
            )
    }

    pub(super) fn issue_access_token_with_user(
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

    pub(super) fn issue_access_token_with_user_for_audience(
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
        self.jwt_keys.encode_local_jwt(claims)
    }

    /// Selects the verification key for a locally issued JWT by header `alg`
    /// and `kid`: the current signing key or a verification-only previous key.
    pub(super) fn local_jwt_key(&self, token: &str) -> AuthResult<ResolvedKey> {
        self.jwt_keys.key_for_token(token)
    }

    pub(super) fn validation_for_audience(
        &self,
        algorithm: JwsAlgorithm,
        audience: &str,
    ) -> JwtValidation {
        build_jwt_validation(algorithm, &self.config.issuer, &[audience.to_string()], 0)
    }
}
