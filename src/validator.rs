use std::sync::Arc;

#[cfg(feature = "graphql")]
use async_graphql::{Data, Request};
#[cfg(feature = "graphql")]
use serde_json::Value as JsonValue;
use zeroize::Zeroizing;

use crate::claims::{ClaimRequirements, PresentedConfirmation};
use crate::clock::{Clock, SystemClock};
use crate::config::LegacyScopeClaims;
use crate::jws::{JwsAlgorithm, JwsHeader, JwtValidation, decode_header};
use crate::keys::{
    AccessTokenKeyResolver, StaticHs256Key, StaticHs384Key, StaticHs512Key, StaticJwksKeySet,
    StaticRs256Key, validate_hs256_secret, validate_hs384_secret, validate_hs512_secret,
};
#[cfg(feature = "graphql")]
use crate::scope_match::AuthRuntime;
use crate::scope_match::{ExactScopeMatch, ScopeMatch};
use crate::token_decode::{
    AccessTokenDecodeConfig, BearerParseMode, PurposePolicy, access_token_claims_to_user,
    build_jwt_validation, decode_access_token_claims,
};
use crate::util::strip_bearer_prefix_with_mode;
use crate::{AuthError, AuthPrincipal, AuthResult, AuthUser};

const DEFAULT_MAX_LEEWAY_SECONDS: u64 = 300;

/// Store-free validator for local `agql-auth` access tokens.
///
/// Resource servers can use this with issuer, audience, and static public key
/// material without implementing [`crate::UserStore`] or
/// [`crate::RefreshTokenStore`].
pub struct AccessTokenValidator {
    issuer: String,
    leeway_seconds: u64,
    validations: Vec<JwtValidation>,
    purpose_policy: PurposePolicy,
    legacy_scope_claims: LegacyScopeClaims,
    claim_requirements: ClaimRequirements,
    key_resolver: Arc<dyn AccessTokenKeyResolver>,
    expected_kids: Vec<String>,
    accept_hs256: bool,
    clock: Arc<dyn Clock>,
    scope_matcher: Arc<dyn ScopeMatch>,
    bearer_parse_mode: BearerParseMode,
}

/// Builder for [`AccessTokenValidator`].
pub struct AccessTokenValidatorBuilder {
    issuer: Option<String>,
    audiences: Vec<String>,
    leeway_seconds: Option<u64>,
    key_ids: Vec<String>,
    key_material: Option<ValidatorKeyMaterial>,
    key_resolver: Option<Arc<dyn AccessTokenKeyResolver>>,
    accept_hs256: bool,
    allowed_algorithms: Option<Vec<JwsAlgorithm>>,
    purpose_policy: PurposePolicy,
    legacy_scope_claims: LegacyScopeClaims,
    claim_requirements: ClaimRequirements,
    bearer_parse_mode: BearerParseMode,
    clock: Arc<dyn Clock>,
    scope_matcher: Arc<dyn ScopeMatch>,
}

enum ValidatorKeyMaterial {
    Rs256PublicPem(String),
    JwksJson(String),
    Hs256Secret(Zeroizing<String>),
    Hs384Secret(Zeroizing<String>),
    Hs512Secret(Zeroizing<String>),
}

impl AccessTokenValidatorBuilder {
    /// Creates a validator builder.
    pub fn new() -> Self {
        Self {
            issuer: None,
            audiences: Vec::new(),
            leeway_seconds: None,
            key_ids: Vec::new(),
            key_material: None,
            key_resolver: None,
            accept_hs256: false,
            allowed_algorithms: None,
            purpose_policy: PurposePolicy::RequireAccessToken,
            legacy_scope_claims: LegacyScopeClaims::Reject,
            claim_requirements: ClaimRequirements::default(),
            bearer_parse_mode: BearerParseMode::RequireBearer,
            clock: Arc::new(SystemClock),
            scope_matcher: Arc::new(ExactScopeMatch),
        }
    }

    /// Sets the expected issuer.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Sets a single expected audience.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audiences = vec![audience.into()];
        self
    }

    /// Sets one or more expected audiences.
    ///
    /// A token is accepted when any of its audiences matches any configured
    /// audience (exact string match via `jsonwebtoken` validation).
    pub fn audiences<I, S>(mut self, audiences: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.audiences = audiences.into_iter().map(Into::into).collect();
        self
    }

    /// Sets clock skew in seconds for JWT validation.
    ///
    /// Values above 300 seconds are rejected as excessive.
    pub fn leeway_seconds(mut self, seconds: u64) -> Self {
        self.leeway_seconds = Some(seconds);
        self
    }

    /// Uses an RS256 public key PEM.
    pub fn rs256_public_pem(mut self, pem: impl Into<String>) -> Self {
        self.key_material = Some(ValidatorKeyMaterial::Rs256PublicPem(pem.into()));
        self
    }

    /// Uses a static JWKS JSON document.
    ///
    /// Tokens select their key by header `kid`, so a document holding the
    /// outgoing and incoming keys accepts both during a rotation overlap. See
    /// [`StaticJwksKeySet`] for the parsing and `kid` rules. When
    /// [`Self::allowed_algorithms`] is not set, the allowlist defaults to the
    /// asymmetric algorithms present in the parsed document (or pinned by
    /// [`Self::key_id`] / [`Self::key_ids`]).
    pub fn jwks_json(mut self, jwks_json: impl Into<String>) -> Self {
        self.key_material = Some(ValidatorKeyMaterial::JwksJson(jwks_json.into()));
        self
    }

    /// Pins the accepted JWT header `kid` to this one key id.
    ///
    /// Replaces any earlier [`Self::key_id`] or [`Self::key_ids`] pin. Every
    /// accepted token must carry a pinned `kid`; the key set must contain it.
    pub fn key_id(mut self, key_id: impl Into<String>) -> Self {
        self.key_ids = vec![key_id.into()];
        self
    }

    /// Pins the accepted JWT header `kid` to a set of key ids, for example
    /// the previous and the current key during a rotation overlap.
    ///
    /// Replaces any earlier pin. An empty set removes the pin.
    pub fn key_ids<I, S>(mut self, key_ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.key_ids = key_ids.into_iter().map(Into::into).collect();
        self
    }

    /// Uses an HS256 secret (minimum 32 bytes / 256 bits). HS256 remains
    /// disabled unless [`Self::accept_hmac`] (or [`Self::accept_hs256`]) is
    /// also set to `true`.
    pub fn hs256_secret(mut self, secret: impl Into<String>) -> Self {
        self.key_material = Some(ValidatorKeyMaterial::Hs256Secret(Zeroizing::new(
            secret.into(),
        )));
        self
    }

    /// Uses an HS384 secret (minimum 48 bytes / 384 bits). HS384 remains
    /// disabled unless [`Self::accept_hmac`] (or [`Self::accept_hs256`]) is
    /// also set to `true`.
    pub fn hs384_secret(mut self, secret: impl Into<String>) -> Self {
        self.key_material = Some(ValidatorKeyMaterial::Hs384Secret(Zeroizing::new(
            secret.into(),
        )));
        self
    }

    /// Uses an HS512 secret (minimum 64 bytes / 512 bits). HS512 remains
    /// disabled unless [`Self::accept_hmac`] (or [`Self::accept_hs256`]) is
    /// also set to `true`.
    pub fn hs512_secret(mut self, secret: impl Into<String>) -> Self {
        self.key_material = Some(ValidatorKeyMaterial::Hs512Secret(Zeroizing::new(
            secret.into(),
        )));
        self
    }

    /// Explicitly enables or disables HMAC (HS256, HS384, HS512) validation.
    ///
    /// Without it, every HMAC key is refused: from [`Self::hs256_secret`],
    /// [`Self::hs384_secret`], [`Self::hs512_secret`], from a
    /// [`Self::key_resolver`] at build time or per request, and in
    /// [`Self::allowed_algorithms`]. See also [`Self::accept_hmac`].
    pub fn accept_hs256(mut self, yes: bool) -> Self {
        self.accept_hs256 = yes;
        self
    }

    /// Explicitly enables or disables HMAC (HS256, HS384, HS512) validation.
    ///
    /// Alias for [`Self::accept_hs256`]. Without it, every HMAC key is refused:
    /// from [`Self::hs256_secret`], [`Self::hs384_secret`],
    /// [`Self::hs512_secret`], from a [`Self::key_resolver`] at build time or
    /// per request, and in [`Self::allowed_algorithms`].
    pub fn accept_hmac(mut self, yes: bool) -> Self {
        self.accept_hs256 = yes;
        self
    }

    /// Restricts accepted signature algorithms.
    ///
    /// Algorithms are never inferred solely from untrusted token headers without
    /// comparison to this configured policy. ML-DSA algorithms are available
    /// with the `pqc` feature.
    pub fn allowed_algorithms(
        mut self,
        algorithms: impl IntoIterator<Item = JwsAlgorithm>,
    ) -> Self {
        self.allowed_algorithms = Some(algorithms.into_iter().collect());
        self
    }

    /// Installs a custom key resolver (static multi-key JWKS, rotating set, etc.).
    pub fn key_resolver(mut self, resolver: Arc<dyn AccessTokenKeyResolver>) -> Self {
        self.key_resolver = Some(resolver);
        self
    }

    /// Sets the `typ`/`purpose` validation policy.
    ///
    /// The default [`PurposePolicy::RequireAccessToken`] requires
    /// `typ = "access"` and `purpose = "access_token"`, which every token
    /// issued since 0.6.0 carries. [`PurposePolicy::AccessTokenOrLegacy`] is
    /// the opt-in for older tokens.
    pub fn purpose_policy(mut self, policy: PurposePolicy) -> Self {
        self.purpose_policy = policy;
        self
    }

    /// Controls whether the pre-0.14 access-token `scopes` array is accepted.
    ///
    /// The default is [`LegacyScopeClaims::Reject`]. Select
    /// [`LegacyScopeClaims::Accept`] only while an issuer still emits
    /// [`crate::AccessTokenScopeClaimFormat::LegacyArray`] tokens. Conflicting
    /// standard and legacy claims always fail closed.
    pub fn legacy_scope_claims(mut self, policy: LegacyScopeClaims) -> Self {
        self.legacy_scope_claims = policy;
        self
    }

    /// Sets optional multi-tenant / binding claim requirements.
    pub fn claim_requirements(mut self, requirements: ClaimRequirements) -> Self {
        self.claim_requirements = requirements;
        self
    }

    /// Controls whether raw tokens without a `Bearer` scheme are accepted.
    ///
    /// The default is [`BearerParseMode::RequireBearer`];
    /// [`BearerParseMode::BearerOrRaw`] is the legacy opt-in. The mode also
    /// applies to WebSocket `connection_init` values.
    pub fn bearer_parse_mode(mut self, mode: BearerParseMode) -> Self {
        self.bearer_parse_mode = mode;
        self
    }

    /// Installs an injectable clock (useful for deterministic tests).
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the request-time scope matcher injected into GraphQL data.
    pub fn scope_matcher(mut self, matcher: Arc<dyn ScopeMatch>) -> Self {
        self.scope_matcher = matcher;
        self
    }

    /// Builds the validator.
    pub fn build(self) -> AuthResult<AccessTokenValidator> {
        let issuer = required_non_empty(self.issuer, "issuer")?;
        if self.audiences.is_empty()
            || self
                .audiences
                .iter()
                .any(|audience| audience.trim().is_empty())
        {
            return Err(AuthError::InvalidConfiguration(
                "validator audience is required".to_string(),
            ));
        }
        let leeway = self.leeway_seconds.unwrap_or(0);
        if leeway > DEFAULT_MAX_LEEWAY_SECONDS {
            return Err(AuthError::InvalidConfiguration(format!(
                "validator leeway_seconds must be <= {DEFAULT_MAX_LEEWAY_SECONDS}"
            )));
        }

        if self.key_ids.iter().any(|kid| kid.trim().is_empty()) {
            return Err(AuthError::InvalidConfiguration(
                "validator key ids must not be empty".to_string(),
            ));
        }
        if let Some(algorithms) = &self.allowed_algorithms
            && algorithms.is_empty()
        {
            return Err(AuthError::InvalidConfiguration(
                "validator allowed_algorithms must not be empty".to_string(),
            ));
        }
        let BuiltKeyResolver {
            default_algorithms,
            resolver: key_resolver,
        } = build_key_resolver(
            self.key_material,
            self.key_resolver,
            &self.key_ids,
            self.accept_hs256,
            self.allowed_algorithms.is_some(),
        )?;

        let allowed_algorithms = match self.allowed_algorithms {
            Some(algorithms) => algorithms,
            None => default_algorithms.ok_or_else(|| {
                AuthError::InvalidConfiguration(
                    "validator requires allowed_algorithms when key_resolver cannot determine a default algorithm"
                        .to_string(),
                )
            })?,
        };
        if !self.accept_hs256 && allowed_algorithms.iter().any(|alg| alg.is_hmac()) {
            return Err(AuthError::InvalidConfiguration(
                "HMAC algorithms must be enabled with accept_hs256(true)".to_string(),
            ));
        }

        let mut validations = Vec::with_capacity(allowed_algorithms.len());
        for algorithm in allowed_algorithms {
            if validations
                .iter()
                .any(|existing: &JwtValidation| existing.algorithm == algorithm)
            {
                continue;
            }
            validations.push(build_jwt_validation(
                algorithm,
                &issuer,
                &self.audiences,
                leeway,
            ));
        }

        Ok(AccessTokenValidator {
            issuer,
            leeway_seconds: leeway,
            validations,
            purpose_policy: self.purpose_policy,
            legacy_scope_claims: self.legacy_scope_claims,
            claim_requirements: self.claim_requirements,
            key_resolver,
            expected_kids: self.key_ids,
            accept_hs256: self.accept_hs256,
            clock: self.clock,
            scope_matcher: self.scope_matcher,
            bearer_parse_mode: self.bearer_parse_mode,
        })
    }
}

impl Default for AccessTokenValidatorBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl AccessTokenValidator {
    /// Creates a validator builder.
    pub fn builder() -> AccessTokenValidatorBuilder {
        AccessTokenValidatorBuilder::new()
    }

    /// Returns the current time from the clock used for token validation.
    ///
    /// Transport adapters can use this observation to schedule credential expiry
    /// on the same time basis. Each call reads the retained clock; this does not
    /// validate a credential or check current account/session revocation.
    pub fn current_time(&self) -> time::OffsetDateTime {
        self.clock.now()
    }

    /// Returns a clone of the configured request-time scope matcher.
    pub fn scope_matcher(&self) -> Arc<dyn ScopeMatch> {
        self.scope_matcher.clone()
    }

    /// Returns the configured bearer-header parse mode.
    pub fn bearer_parse_mode(&self) -> BearerParseMode {
        self.bearer_parse_mode
    }

    pub(crate) fn set_clock(&mut self, clock: Arc<dyn Clock>) {
        self.clock = clock;
    }

    pub(crate) fn set_scope_matcher(&mut self, scope_matcher: Arc<dyn ScopeMatch>) {
        self.scope_matcher = scope_matcher;
    }

    pub(crate) fn authenticate_for_audience_with_requirements(
        &self,
        token: &str,
        audience: &str,
        claim_requirements: &ClaimRequirements,
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<AuthUser> {
        let (header, resolved) = self.resolve_key_for_token(token)?;
        let validation = build_jwt_validation(
            resolved.algorithm,
            &self.issuer,
            &[audience.to_string()],
            self.leeway_seconds,
        );
        let decode_config = AccessTokenDecodeConfig {
            key: &resolved.key,
            validation: &validation,
            leeway_seconds: self.leeway_seconds,
            purpose_policy: self.purpose_policy,
            legacy_scope_claims: self.legacy_scope_claims,
            claim_requirements,
            presented_confirmation: presented,
            clock: self.clock.as_ref(),
        };
        let claims = decode_access_token_claims(token, &header, &decode_config)?;
        access_token_claims_to_user(claims)
    }

    #[cfg(feature = "graphql")]
    pub(crate) fn authenticate_connection_init_data_with_confirmation(
        &self,
        value: &JsonValue,
        authorization_keys: &[&str],
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<Data> {
        let auth_user = self.authenticate_connection_init_value_with_confirmation(
            value,
            authorization_keys,
            presented,
        )?;
        let mut data = Data::default();
        data.insert(AuthRuntime::new(self.scope_matcher()));
        data.insert(AuthPrincipal::User(Box::new(auth_user.clone())));
        data.insert(auth_user);
        Ok(data)
    }

    /// Validates a raw access token and returns the authenticated user.
    ///
    /// Tokens carrying a `cnf` binding (or any validator with
    /// [`ClaimRequirements::require_cnf`] set) always fail closed here; use
    /// [`Self::authenticate_access_token_with_confirmation`].
    pub fn authenticate_access_token(&self, token: &str) -> AuthResult<AuthUser> {
        self.authenticate(token, None)
    }

    /// Validates a raw access token and checks its `cnf` binding against the
    /// key or certificate thumbprint the host verified for this request.
    ///
    /// A token carrying `cnf` must match `presented` (constant-time compare).
    /// A token without `cnf` is accepted unless
    /// [`ClaimRequirements::require_cnf`] is set.
    pub fn authenticate_access_token_with_confirmation(
        &self,
        token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        self.authenticate(token, Some(presented))
    }

    /// Validates a bearer value according to the configured parse mode.
    pub fn authenticate_bearer(&self, bearer_or_token: &str) -> AuthResult<AuthUser> {
        let token = strip_bearer_prefix_with_mode(bearer_or_token, self.bearer_parse_mode)?;
        self.authenticate_access_token(token)
    }

    /// Validates a bearer value and its `cnf` binding; see
    /// [`Self::authenticate_access_token_with_confirmation`].
    pub fn authenticate_bearer_with_confirmation(
        &self,
        bearer_or_token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        let token = strip_bearer_prefix_with_mode(bearer_or_token, self.bearer_parse_mode)?;
        self.authenticate_access_token_with_confirmation(token, presented)
    }

    fn resolve_key_for_token(
        &self,
        token: &str,
    ) -> AuthResult<(JwsHeader, crate::keys::ResolvedKey)> {
        let header = decode_header(token).map_err(|_| AuthError::InvalidAccessToken)?;
        if !self.algorithm_permitted(header.alg) {
            return Err(AuthError::InvalidAccessToken);
        }
        if !self.expected_kids.is_empty()
            && !header
                .kid
                .as_deref()
                .is_some_and(|actual| self.expected_kids.iter().any(|kid| kid == actual))
        {
            return Err(AuthError::InvalidAccessToken);
        }

        let resolved = self.key_resolver.resolve(header.kid.as_deref())?;
        // A key verifies only its own algorithm, and a resolver cannot hand out
        // an HMAC key unless HMAC was explicitly enabled.
        if resolved.algorithm != header.alg
            || !resolved.key.supports(resolved.algorithm)
            || !self.algorithm_permitted(resolved.algorithm)
        {
            return Err(AuthError::InvalidAccessToken);
        }
        Ok((header, resolved))
    }

    fn authenticate(
        &self,
        token: &str,
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<AuthUser> {
        let (header, resolved) = self.resolve_key_for_token(token)?;
        let validation = self
            .validation_for_algorithm(resolved.algorithm)
            .ok_or(AuthError::InvalidAccessToken)?;

        let decode_config = AccessTokenDecodeConfig {
            key: &resolved.key,
            validation,
            leeway_seconds: self.leeway_seconds,
            purpose_policy: self.purpose_policy,
            legacy_scope_claims: self.legacy_scope_claims,
            claim_requirements: &self.claim_requirements,
            presented_confirmation: presented,
            clock: self.clock.as_ref(),
        };
        let claims = decode_access_token_claims(token, &header, &decode_config)?;
        access_token_claims_to_user(claims)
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

    /// Validates an optional bearer value.
    pub fn authenticate_bearer_opt(
        &self,
        bearer_or_token: Option<&str>,
    ) -> AuthResult<Option<AuthUser>> {
        bearer_or_token
            .map(|token| self.authenticate_bearer(token).map(Some))
            .unwrap_or(Ok(None))
    }

    /// Validates a bearer value and wraps the result as an [`AuthPrincipal`].
    pub fn authenticate_principal(&self, bearer_or_token: &str) -> AuthResult<AuthPrincipal> {
        self.authenticate_bearer(bearer_or_token)
            .map(AuthPrincipal::from)
    }

    /// Injects `AuthUser`, `AuthPrincipal`, and `AuthRuntime` when a token is present.
    ///
    /// Missing auth leaves the request unchanged. Invalid auth returns an error.
    #[cfg(feature = "graphql")]
    pub fn inject_http_auth(
        &self,
        mut request: Request,
        bearer_or_token: Option<&str>,
    ) -> AuthResult<Request> {
        if let Some(raw) = bearer_or_token {
            let auth_user = self.authenticate_bearer(raw)?;
            request = inject_user(request, self.scope_matcher(), auth_user);
        }

        Ok(request)
    }

    /// Like [`Self::inject_http_auth`], also checking the token's `cnf`
    /// binding against `presented` when the host verified a client
    /// certificate or proof-of-possession key for this request.
    #[cfg(feature = "graphql")]
    pub fn inject_http_auth_with_confirmation(
        &self,
        mut request: Request,
        bearer_or_token: Option<&str>,
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<Request> {
        if let Some(raw) = bearer_or_token {
            let token = strip_bearer_prefix_with_mode(raw, self.bearer_parse_mode)?;
            let auth_user = self.authenticate(token, presented)?;
            request = inject_user(request, self.scope_matcher(), auth_user);
        }

        Ok(request)
    }

    /// Authenticates a GraphQL WebSocket `connection_init` payload.
    ///
    /// With no `authorization_keys`, an `authorization` / `Authorization` value
    /// follows the configured [`BearerParseMode`] and an
    /// `access_token` / `accessToken` value carries the bare token. Custom keys
    /// follow the configured parse mode.
    ///
    /// Tokens carrying a `cnf` binding always fail closed here; use
    /// [`Self::authenticate_connection_init_value_with_confirmation`].
    #[cfg(feature = "graphql")]
    pub fn authenticate_connection_init_value(
        &self,
        value: &JsonValue,
        authorization_keys: &[&str],
    ) -> AuthResult<AuthUser> {
        self.authenticate_connection_init_value_with_confirmation(value, authorization_keys, None)
    }

    /// Authenticates a GraphQL WebSocket `connection_init` payload and verifies
    /// any `cnf` binding against `presented`.
    ///
    /// Pass `Some(&presented)` when the host verified a client certificate or
    /// proof-of-possession key for the connection, or `None` when none was
    /// presented (tokens carrying `cnf` always fail closed).
    #[cfg(feature = "graphql")]
    pub fn authenticate_connection_init_value_with_confirmation(
        &self,
        value: &JsonValue,
        authorization_keys: &[&str],
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<AuthUser> {
        let object = value
            .as_object()
            .ok_or(AuthError::MissingConnectionInitAuth)?;
        if authorization_keys.is_empty() {
            let token = crate::util::extract_connection_init_token(value, self.bearer_parse_mode)?;
            return self.authenticate(token, presented);
        }

        let raw = authorization_keys
            .iter()
            .find_map(|key| object.get(*key).and_then(JsonValue::as_str))
            .ok_or(AuthError::MissingConnectionInitAuth)?;
        let token = strip_bearer_prefix_with_mode(raw, self.bearer_parse_mode)?;
        self.authenticate(token, presented)
    }

    fn validation_for_algorithm(&self, algorithm: JwsAlgorithm) -> Option<&JwtValidation> {
        self.validations
            .iter()
            .find(|validation| validation.algorithm == algorithm)
    }

    fn algorithm_permitted(&self, algorithm: JwsAlgorithm) -> bool {
        self.validation_for_algorithm(algorithm).is_some()
            && (self.accept_hs256 || !algorithm.is_hmac())
    }
}

#[cfg(feature = "graphql")]
fn inject_user(
    request: Request,
    scope_matcher: Arc<dyn ScopeMatch>,
    auth_user: AuthUser,
) -> Request {
    request
        .data(AuthRuntime::new(scope_matcher))
        .data(AuthPrincipal::User(Box::new(auth_user.clone())))
        .data(auth_user)
}

fn required_non_empty(value: Option<String>, name: &str) -> AuthResult<String> {
    let value = value
        .ok_or_else(|| AuthError::InvalidConfiguration(format!("validator {name} is required")))?;
    if value.trim().is_empty() {
        return Err(AuthError::InvalidConfiguration(format!(
            "validator {name} must not be empty"
        )));
    }
    Ok(value)
}

struct BuiltKeyResolver {
    default_algorithms: Option<Vec<JwsAlgorithm>>,
    resolver: Arc<dyn AccessTokenKeyResolver>,
}

fn build_key_resolver(
    key_material: Option<ValidatorKeyMaterial>,
    key_resolver: Option<Arc<dyn AccessTokenKeyResolver>>,
    key_ids: &[String],
    accept_hs256: bool,
    has_explicit_allowed_algorithms: bool,
) -> AuthResult<BuiltKeyResolver> {
    if key_resolver.is_some() && key_material.is_some() {
        return Err(AuthError::InvalidConfiguration(
            "validator cannot configure both key_resolver and static key material".to_string(),
        ));
    }
    let single_kid = || match key_ids {
        [] => Ok(None),
        [kid] => Ok(Some(kid.clone())),
        _ => Err(AuthError::InvalidConfiguration(
            "a single-key validator accepts one key id".to_string(),
        )),
    };
    let hmac_refused = || {
        AuthError::InvalidConfiguration("HMAC validation requires accept_hs256(true)".to_string())
    };

    if let Some(resolver) = key_resolver {
        if let Some(algorithms) = resolver.known_algorithms() {
            if !accept_hs256 && algorithms.iter().any(|alg| alg.is_hmac()) {
                return Err(hmac_refused());
            }
            return Ok(BuiltKeyResolver {
                default_algorithms: Some(algorithms),
                resolver,
            });
        }

        // Probe the resolver when it cannot enumerate algorithms upfront;
        // never guess a default algorithm if probing fails.
        match resolver.resolve(key_ids.first().map(String::as_str)) {
            Ok(key) => {
                if key.algorithm.is_hmac() && !accept_hs256 {
                    return Err(hmac_refused());
                }
                return Ok(BuiltKeyResolver {
                    default_algorithms: Some(vec![key.algorithm]),
                    resolver,
                });
            }
            Err(_) if has_explicit_allowed_algorithms => {
                return Ok(BuiltKeyResolver {
                    default_algorithms: None,
                    resolver,
                });
            }
            Err(_) => {
                return Err(AuthError::InvalidConfiguration(
                    "validator requires allowed_algorithms when key_resolver cannot determine a default algorithm"
                        .to_string(),
                ));
            }
        }
    }

    match key_material {
        Some(ValidatorKeyMaterial::Rs256PublicPem(public_key_pem)) => {
            let resolver = Arc::new(StaticRs256Key::from_pem(&public_key_pem, single_kid()?)?)
                as Arc<dyn AccessTokenKeyResolver>;
            Ok(BuiltKeyResolver {
                default_algorithms: Some(vec![JwsAlgorithm::Rs256]),
                resolver,
            })
        }
        Some(ValidatorKeyMaterial::JwksJson(jwks_json)) => {
            let key_set = StaticJwksKeySet::from_jwks_json(&jwks_json)?;
            if let Some(missing) = key_ids.iter().find(|kid| !key_set.has_key_id(kid)) {
                return Err(AuthError::InvalidConfiguration(format!(
                    "validator key id {missing:?} is not in the JWKS document"
                )));
            }
            let algorithms = key_set.algorithms_for_kids(key_ids);
            Ok(BuiltKeyResolver {
                default_algorithms: Some(algorithms),
                resolver: Arc::new(key_set) as Arc<dyn AccessTokenKeyResolver>,
            })
        }
        Some(ValidatorKeyMaterial::Hs256Secret(secret)) => {
            if !accept_hs256 {
                return Err(hmac_refused());
            }
            validate_hs256_secret(&secret)?;
            let resolver = Arc::new(StaticHs256Key::from_secret(&secret, single_kid()?)?)
                as Arc<dyn AccessTokenKeyResolver>;
            Ok(BuiltKeyResolver {
                default_algorithms: Some(vec![JwsAlgorithm::Hs256]),
                resolver,
            })
        }
        Some(ValidatorKeyMaterial::Hs384Secret(secret)) => {
            if !accept_hs256 {
                return Err(hmac_refused());
            }
            validate_hs384_secret(&secret)?;
            let resolver = Arc::new(StaticHs384Key::from_secret(&secret, single_kid()?)?)
                as Arc<dyn AccessTokenKeyResolver>;
            Ok(BuiltKeyResolver {
                default_algorithms: Some(vec![JwsAlgorithm::Hs384]),
                resolver,
            })
        }
        Some(ValidatorKeyMaterial::Hs512Secret(secret)) => {
            if !accept_hs256 {
                return Err(hmac_refused());
            }
            validate_hs512_secret(&secret)?;
            let resolver = Arc::new(StaticHs512Key::from_secret(&secret, single_kid()?)?)
                as Arc<dyn AccessTokenKeyResolver>;
            Ok(BuiltKeyResolver {
                default_algorithms: Some(vec![JwsAlgorithm::Hs512]),
                resolver,
            })
        }
        None => Err(AuthError::InvalidConfiguration(
            "validator key material is required".to_string(),
        )),
    }
}
