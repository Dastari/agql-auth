#[cfg(feature = "oidc")]
use std::fmt;
#[cfg(feature = "oidc")]
use std::str::FromStr;

use serde::{Deserialize, Serialize};
#[cfg(feature = "oidc")]
use time::Duration;

#[cfg(feature = "oidc")]
use super::entra::{MICROSOFT_LOGIN_ORIGIN, MICROSOFT_TENANT_TEMPLATE, microsoft_v2_issuer};
#[cfg(feature = "oidc")]
use super::zeroize_secret;
#[cfg(feature = "oidc")]
use crate::client_auth::{
    ClientJwtSigner, TokenEndpointAuthMethod, validate_client_authentication,
};
#[cfg(feature = "oidc")]
use crate::errors::AuthError;
#[cfg(feature = "oidc")]
use crate::oauth_flow::{is_secure_endpoint_url, is_valid_redirect_uri, validate_oauth_scopes};

/// Maximum clock skew accepted by [`OidcProviderConfig::clock_skew`].
#[cfg(feature = "oidc")]
pub const MAX_OIDC_CLOCK_SKEW: Duration = Duration::minutes(5);
/// Maximum cache TTL accepted by [`OidcProviderConfig::jwks_cache_ttl`] and
/// [`OidcProviderConfig::discovery_cache_ttl`].
#[cfg(feature = "oidc")]
pub const MAX_OIDC_CACHE_TTL: Duration = Duration::days(7);
/// Maximum forced-refresh cooldown accepted by
/// [`OidcProviderConfig::jwks_forced_refresh_cooldown`].
#[cfg(feature = "oidc")]
pub const MAX_OIDC_JWKS_FORCED_REFRESH_COOLDOWN: Duration = Duration::hours(24);

/// Built-in provider behavior for OIDC validation.
#[cfg(feature = "oidc")]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum OidcProviderKind {
    /// Standards-based OIDC validation without Microsoft-specific tenant rules.
    Generic,
    /// Microsoft Entra ID validation with tenant and consumer-account checks.
    MicrosoftEntra,
}

/// OAuth 2.0 authorization response mode.
///
/// The mode is sent as `response_mode` and bound into the one-time state, so a
/// callback delivered in a different mode is refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OAuthResponseMode {
    /// Parameters arrive in the redirect URI query string (`GET`).
    #[default]
    Query,
    /// Parameters arrive as an `application/x-www-form-urlencoded` body in a
    /// cross-site `POST` (OAuth 2.0 Form Post Response Mode).
    FormPost,
}

impl OAuthResponseMode {
    /// Protocol value for the `response_mode` parameter.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::FormPost => "form_post",
        }
    }

    /// Whether this is the default query mode.
    pub fn is_query(&self) -> bool {
        matches!(self, Self::Query)
    }
}

/// How a callback proves it returns to the browser that started the flow.
///
/// With [`Self::Required`] (the default) every authorization request returns a
/// random `browser_binding` secret that the host stores in a cookie on the
/// initiating browser. Only its SHA-256 hash is kept in the one-time state, and
/// the callback must present the raw value. A callback without it, or with a
/// different value, is refused with `AuthError::InvalidOAuthState` after the
/// state is consumed. This stops login CSRF: an attacker cannot make a victim's
/// browser complete a flow the attacker started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OAuthBrowserBinding {
    /// Issue a per-request binding secret and require it at the callback.
    #[default]
    Required,
    /// Opt out: no binding secret is issued or checked. Use this only when the
    /// host already ties `state` to the initiating browser itself, for example
    /// by keeping the raw state in its own server-side session and comparing it
    /// before calling the provider.
    NotRequiredHostBindsState,
}

impl OAuthBrowserBinding {
    /// Whether the binding secret is issued and required.
    pub fn is_required(&self) -> bool {
        matches!(self, Self::Required)
    }
}

/// Provider-agnostic OIDC configuration.
///
/// `Debug` redacts `client_secret` and `client_jwt`.
#[cfg(feature = "oidc")]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct OidcProviderConfig {
    /// Stable provider name used in state and external-identity storage. It
    /// must not be shared with an `OAuth2Provider` or another provider.
    pub provider_name: String,
    /// Provider-specific validation behavior.
    pub provider_kind: OidcProviderKind,
    /// URL of the provider's `.well-known/openid-configuration` document. It
    /// must be an `https://` URL (`http://` only for loopback hosts).
    pub discovery_url: String,
    /// Expected issuer identifier. The discovery document's `issuer` must be
    /// identical to it (OIDC Discovery section 4.3). `None` derives it from
    /// `discovery_url`, which must then end in
    /// `/.well-known/openid-configuration`: the expected issuer is the prefix,
    /// with or without one trailing `/`. Microsoft Entra `common` and
    /// `organizations` expect the literal `{tenantid}` template, which is
    /// substituted only when validating ID tokens.
    #[serde(default)]
    pub issuer: Option<String>,
    /// OAuth2 client ID.
    pub client_id: String,
    /// Optional client secret for confidential clients. Deserialized but
    /// never serialized; `Debug` redacts it.
    #[serde(skip_serializing)]
    pub client_secret: Option<String>,
    /// Redirect URI registered with the provider: an absolute `https://` URL
    /// (`http://` only for loopback hosts) without a fragment. Give every
    /// provider its own redirect URI, so a callback can only reach the
    /// provider that started it.
    pub redirect_uri: String,
    /// Requested OAuth/OIDC scopes before optional `offline_access` is appended.
    pub requested_scopes: Vec<String>,
    /// Whether to request `offline_access`.
    pub request_offline_access: bool,
    /// Allowed tenant IDs for providers that expose tenant claims.
    pub allowed_tenants: Vec<String>,
    /// Allowed issuer strings. Microsoft templates may include `{tenantid}`.
    /// When non-empty, this list is authoritative and the discovery document's
    /// `issuer` is not implicitly appended; when empty, `discovery.issuer` is
    /// used.
    pub allowed_issuers: Vec<String>,
    /// Whether Microsoft consumer accounts are allowed.
    pub allow_consumer_accounts: bool,
    /// Time to keep fetched JWKS documents in memory, at most
    /// [`MAX_OIDC_CACHE_TTL`].
    pub jwks_cache_ttl: Duration,
    /// Time to keep fetched discovery documents in memory, at most
    /// [`MAX_OIDC_CACHE_TTL`].
    pub discovery_cache_ttl: Duration,
    /// Minimum delay between forced JWKS refreshes for unknown key IDs, at most
    /// [`MAX_OIDC_JWKS_FORCED_REFRESH_COOLDOWN`].
    pub jwks_forced_refresh_cooldown: Duration,
    /// Extra trusted audiences accepted in multi-audience ID tokens.
    pub allowed_additional_audiences: Vec<String>,
    /// Permitted clock skew for token validation, at most
    /// [`MAX_OIDC_CLOCK_SKEW`].
    pub clock_skew: Duration,
    /// Lifetime for OAuth state records, at most
    /// [`crate::MAX_OAUTH_STATE_TTL_SECONDS`].
    pub state_ttl: Duration,
    /// Allowed ID-token signature algorithms. Classical algorithms must
    /// belong to one key family (RSA `RS*`/`PS*`, EC `ES256`/`ES384`, or
    /// `EdDSA`); symmetric `HS*` algorithms are refused. With the `pqc`
    /// feature, `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` may be added
    /// alongside them for a provider's post-quantum rollout.
    pub allowed_id_token_algs: Vec<String>,
    /// Authorization response mode. Defaults to [`OAuthResponseMode::Query`].
    #[serde(default)]
    pub response_mode: OAuthResponseMode,
    /// Browser binding of the one-time state. Defaults to
    /// [`OAuthBrowserBinding::Required`].
    #[serde(default)]
    pub browser_binding: OAuthBrowserBinding,
    /// Token-endpoint client authentication. Defaults to
    /// [`TokenEndpointAuthMethod::ClientSecretPost`].
    #[serde(default)]
    pub token_endpoint_auth_method: TokenEndpointAuthMethod,
    /// Host-supplied signer for `private_key_jwt` assertions or a signed
    /// `client_secret`. Mutually exclusive with `client_secret`. Never
    /// serialized; a deserialized configuration must be given its signer again.
    #[serde(skip)]
    pub client_jwt: Option<ClientJwtSigner>,
}

#[cfg(feature = "oidc")]
impl fmt::Debug for OidcProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcProviderConfig")
            .field("provider_name", &self.provider_name)
            .field("provider_kind", &self.provider_kind)
            .field("discovery_url", &self.discovery_url)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("requested_scopes", &self.requested_scopes)
            .field("request_offline_access", &self.request_offline_access)
            .field("allowed_tenants", &self.allowed_tenants)
            .field("allowed_issuers", &self.allowed_issuers)
            .field("allow_consumer_accounts", &self.allow_consumer_accounts)
            .field("jwks_cache_ttl", &self.jwks_cache_ttl)
            .field("discovery_cache_ttl", &self.discovery_cache_ttl)
            .field(
                "jwks_forced_refresh_cooldown",
                &self.jwks_forced_refresh_cooldown,
            )
            .field(
                "allowed_additional_audiences",
                &self.allowed_additional_audiences,
            )
            .field("clock_skew", &self.clock_skew)
            .field("state_ttl", &self.state_ttl)
            .field("allowed_id_token_algs", &self.allowed_id_token_algs)
            .field("response_mode", &self.response_mode)
            .field("browser_binding", &self.browser_binding)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("client_jwt", &self.client_jwt)
            .finish()
    }
}

#[cfg(feature = "oidc")]
impl Drop for OidcProviderConfig {
    fn drop(&mut self) {
        zeroize_secret(&mut self.client_secret);
    }
}

#[cfg(feature = "oidc")]
impl OidcProviderConfig {
    /// Creates a generic OIDC provider config with `openid profile email`.
    pub fn new(
        provider_name: impl Into<String>,
        discovery_url: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            provider_name: provider_name.into(),
            provider_kind: OidcProviderKind::Generic,
            discovery_url: discovery_url.into(),
            issuer: None,
            client_id: client_id.into(),
            client_secret: None,
            redirect_uri: redirect_uri.into(),
            requested_scopes: vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
            ],
            request_offline_access: false,
            allowed_tenants: Vec::new(),
            allowed_issuers: Vec::new(),
            allow_consumer_accounts: false,
            jwks_cache_ttl: Duration::hours(1),
            discovery_cache_ttl: Duration::hours(1),
            jwks_forced_refresh_cooldown: Duration::seconds(60),
            allowed_additional_audiences: Vec::new(),
            clock_skew: Duration::seconds(60),
            state_ttl: Duration::minutes(10),
            allowed_id_token_algs: default_rs256_algs(),
            response_mode: OAuthResponseMode::Query,
            browser_binding: OAuthBrowserBinding::Required,
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretPost,
            client_jwt: None,
        }
    }

    /// Sets the provider-specific validation behavior.
    #[must_use]
    pub fn with_provider_kind(mut self, provider_kind: OidcProviderKind) -> Self {
        self.provider_kind = provider_kind;
        self
    }

    /// Sets the expected discovery issuer identifier.
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Sets the confidential client secret.
    #[must_use]
    pub fn with_client_secret(mut self, client_secret: impl Into<String>) -> Self {
        self.client_secret = Some(client_secret.into());
        self
    }

    /// Replaces the requested OAuth/OIDC scopes.
    #[must_use]
    pub fn with_requested_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.requested_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets whether to request the `offline_access` scope.
    #[must_use]
    pub fn with_request_offline_access(mut self, request_offline_access: bool) -> Self {
        self.request_offline_access = request_offline_access;
        self
    }

    /// Sets allowed tenant IDs for providers that expose tenant claims.
    #[must_use]
    pub fn with_allowed_tenants<I, S>(mut self, tenants: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_tenants = tenants.into_iter().map(Into::into).collect();
        self
    }

    /// Sets allowed issuer strings (templates may include `{tenantid}`).
    #[must_use]
    pub fn with_allowed_issuers<I, S>(mut self, issuers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_issuers = issuers.into_iter().map(Into::into).collect();
        self
    }

    /// Sets whether Microsoft consumer accounts are allowed.
    #[must_use]
    pub fn with_allow_consumer_accounts(mut self, allow: bool) -> Self {
        self.allow_consumer_accounts = allow;
        self
    }

    /// Sets the in-memory JWKS cache TTL.
    #[must_use]
    pub fn with_jwks_cache_ttl(mut self, ttl: Duration) -> Self {
        self.jwks_cache_ttl = ttl;
        self
    }

    /// Sets the in-memory discovery document cache TTL.
    #[must_use]
    pub fn with_discovery_cache_ttl(mut self, ttl: Duration) -> Self {
        self.discovery_cache_ttl = ttl;
        self
    }

    /// Sets the minimum delay between forced JWKS refreshes for unknown key IDs.
    #[must_use]
    pub fn with_jwks_forced_refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.jwks_forced_refresh_cooldown = cooldown;
        self
    }

    /// Sets extra trusted audiences accepted in multi-audience ID tokens.
    #[must_use]
    pub fn with_allowed_additional_audiences<I, S>(mut self, audiences: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_additional_audiences = audiences.into_iter().map(Into::into).collect();
        self
    }

    /// Sets permitted clock skew for ID-token validation.
    #[must_use]
    pub fn with_clock_skew(mut self, clock_skew: Duration) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Sets the lifetime for one-time OAuth state records.
    #[must_use]
    pub fn with_state_ttl(mut self, state_ttl: Duration) -> Self {
        self.state_ttl = state_ttl;
        self
    }

    /// Sets the allowed asymmetric ID-token signature algorithms.
    #[must_use]
    pub fn with_allowed_id_token_algs<I, S>(mut self, algs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_id_token_algs = algs.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the OAuth 2.0 authorization response mode.
    #[must_use]
    pub fn with_response_mode(mut self, response_mode: OAuthResponseMode) -> Self {
        self.response_mode = response_mode;
        self
    }

    /// Sets the browser-binding mode for one-time OAuth state.
    #[must_use]
    pub fn with_browser_binding(mut self, browser_binding: OAuthBrowserBinding) -> Self {
        self.browser_binding = browser_binding;
        self
    }

    /// Sets the token-endpoint client authentication method.
    #[must_use]
    pub fn with_token_endpoint_auth_method(mut self, method: TokenEndpointAuthMethod) -> Self {
        self.token_endpoint_auth_method = method;
        self
    }

    /// Sets the host-supplied JWT signer for `private_key_jwt` or signed client secrets.
    #[must_use]
    pub fn with_client_jwt(mut self, client_jwt: ClientJwtSigner) -> Self {
        self.client_jwt = Some(client_jwt);
        self
    }

    /// Validates required provider configuration.
    pub fn validate(&self) -> crate::AuthResult<()> {
        self.validate_at(time::OffsetDateTime::now_utc())
    }

    pub(crate) fn validate_at(&self, now: time::OffsetDateTime) -> crate::AuthResult<()> {
        if self.provider_name.trim().is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "OIDC provider_name must not be empty".to_string(),
            ));
        }

        if !is_secure_endpoint_url(&self.discovery_url) {
            return Err(AuthError::InvalidConfiguration(
                "OIDC discovery_url must be an https URL (http only for loopback hosts)"
                    .to_string(),
            ));
        }

        if self
            .issuer
            .as_deref()
            .is_some_and(|issuer| !is_secure_endpoint_url(issuer))
        {
            return Err(AuthError::InvalidConfiguration(
                "OIDC issuer must be an https URL (http only for loopback hosts)".to_string(),
            ));
        }

        if self.expected_discovery_issuers().is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "OIDC issuer must be set when discovery_url does not end in /.well-known/openid-configuration"
                    .to_string(),
            ));
        }

        if self.client_id.trim().is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "OIDC client_id must not be empty".to_string(),
            ));
        }

        if !is_valid_redirect_uri(&self.redirect_uri) {
            return Err(AuthError::InvalidConfiguration(
                "OIDC redirect_uri must be an absolute https URL without a fragment (http only for loopback hosts)"
                    .to_string(),
            ));
        }

        validate_oauth_scopes("OIDC", "requested_scopes", &self.requested_scopes)?;
        if !self.requested_scopes.iter().any(|scope| scope == "openid") {
            return Err(AuthError::InvalidConfiguration(
                "OIDC requested_scopes must include openid".to_string(),
            ));
        }

        if self
            .allowed_tenants
            .iter()
            .any(|tenant| is_invalid_oidc_token_element(tenant))
        {
            return Err(AuthError::InvalidConfiguration(
                "OIDC allowed_tenants must be non-empty tokens without whitespace or control characters"
                    .to_string(),
            ));
        }

        if self
            .allowed_issuers
            .iter()
            .any(|issuer| is_invalid_oidc_token_element(issuer))
        {
            return Err(AuthError::InvalidConfiguration(
                "OIDC allowed_issuers must be non-empty tokens without whitespace or control characters"
                    .to_string(),
            ));
        }

        if self.jwks_cache_ttl <= Duration::ZERO
            || self.jwks_cache_ttl > MAX_OIDC_CACHE_TTL
            || now.checked_add(self.jwks_cache_ttl).is_none()
        {
            return Err(AuthError::InvalidConfiguration(
                "OIDC jwks_cache_ttl must be greater than zero and at most the supported maximum"
                    .to_string(),
            ));
        }

        if self.discovery_cache_ttl <= Duration::ZERO
            || self.discovery_cache_ttl > MAX_OIDC_CACHE_TTL
            || now.checked_add(self.discovery_cache_ttl).is_none()
        {
            return Err(AuthError::InvalidConfiguration(
                "OIDC discovery_cache_ttl must be greater than zero and at most the supported maximum"
                    .to_string(),
            ));
        }

        if self.jwks_forced_refresh_cooldown < Duration::ZERO
            || self.jwks_forced_refresh_cooldown > MAX_OIDC_JWKS_FORCED_REFRESH_COOLDOWN
            || now.checked_add(self.jwks_forced_refresh_cooldown).is_none()
        {
            return Err(AuthError::InvalidConfiguration(
                "OIDC jwks_forced_refresh_cooldown must be non-negative and at most the supported maximum"
                    .to_string(),
            ));
        }

        if self
            .allowed_additional_audiences
            .iter()
            .any(|audience| is_invalid_oidc_token_element(audience))
        {
            return Err(AuthError::InvalidConfiguration(
                "OIDC allowed_additional_audiences must be non-empty tokens without whitespace or control characters"
                    .to_string(),
            ));
        }

        if self.clock_skew < Duration::ZERO
            || self.clock_skew > MAX_OIDC_CLOCK_SKEW
            || now.checked_add(self.clock_skew).is_none()
            || now.checked_sub(self.clock_skew).is_none()
        {
            return Err(AuthError::InvalidConfiguration(
                "OIDC clock_skew must be non-negative and at most the supported maximum"
                    .to_string(),
            ));
        }

        if self.state_ttl <= Duration::ZERO
            || self.state_ttl > Duration::seconds(crate::MAX_OAUTH_STATE_TTL_SECONDS)
            || now.checked_add(self.state_ttl).is_none()
        {
            return Err(AuthError::InvalidConfiguration(
                "OIDC state_ttl must be greater than zero and at most the supported maximum"
                    .to_string(),
            ));
        }

        self.id_token_algorithms()?;

        validate_client_authentication(
            "OIDC",
            self.token_endpoint_auth_method,
            &self.client_id,
            self.client_secret.as_deref(),
            self.client_jwt.as_ref(),
        )?;

        Ok(())
    }

    /// Parses `allowed_id_token_algs`, requiring one classical asymmetric key
    /// family. ML-DSA algorithms (with the `pqc` feature) may be combined with
    /// it for a provider's classical-to-post-quantum rollout: an RFC 9964 key
    /// verifies only its own parameter set, so mixing cannot confuse keys.
    pub(crate) fn id_token_algorithms(&self) -> crate::AuthResult<Vec<crate::JwsAlgorithm>> {
        let invalid = |message: &str| AuthError::InvalidConfiguration(message.to_string());
        let mut family = None;
        let mut algorithms = Vec::with_capacity(self.allowed_id_token_algs.len());
        for name in &self.allowed_id_token_algs {
            let algorithm = crate::JwsAlgorithm::from_str(name).map_err(|_| {
                invalid("OIDC allowed_id_token_algs contains an unsupported algorithm")
            })?;
            if algorithm.is_hmac() {
                return Err(invalid(
                    "OIDC allowed_id_token_algs must not contain symmetric HS algorithms",
                ));
            }
            if algorithm.is_post_quantum() {
                if !algorithms.contains(&algorithm) {
                    algorithms.push(algorithm);
                }
                continue;
            }
            let algorithm_family = algorithm.family();
            if family.is_some_and(|family| family != algorithm_family) {
                return Err(invalid(
                    "OIDC allowed_id_token_algs must all belong to one key family",
                ));
            }
            family = Some(algorithm_family);
            if !algorithms.contains(&algorithm) {
                algorithms.push(algorithm);
            }
        }
        if algorithms.is_empty() {
            return Err(invalid("OIDC allowed_id_token_algs must not be empty"));
        }
        Ok(algorithms)
    }

    /// Issuer values the discovery document may state, compared exactly.
    ///
    /// Empty when no issuer is configured and none can be derived.
    pub(crate) fn expected_discovery_issuers(&self) -> Vec<String> {
        if let Some(issuer) = &self.issuer {
            return vec![issuer.clone()];
        }
        let Some(prefix) = self
            .discovery_url
            .strip_suffix("/.well-known/openid-configuration")
            .filter(|prefix| is_secure_endpoint_url(prefix))
        else {
            return Vec::new();
        };
        if self.provider_kind == OidcProviderKind::MicrosoftEntra
            && let Some(tenant) = prefix
                .strip_prefix(MICROSOFT_LOGIN_ORIGIN)
                .and_then(|path| path.strip_suffix("/v2.0"))
        {
            match tenant {
                "common" | "organizations" => {
                    return vec![microsoft_v2_issuer(MICROSOFT_TENANT_TEMPLATE)];
                }
                "consumers" => {
                    return vec![microsoft_v2_issuer(
                        crate::oidc::MICROSOFT_CONSUMER_TENANT_ID,
                    )];
                }
                _ => {}
            }
        }
        vec![prefix.to_string(), format!("{prefix}/")]
    }

    /// Returns requested scopes with `offline_access` appended when configured.
    pub fn scopes(&self) -> Vec<String> {
        let mut scopes = self.requested_scopes.clone();
        if self.request_offline_access && !scopes.iter().any(|scope| scope == "offline_access") {
            scopes.push("offline_access".to_string());
        }
        scopes
    }
}

#[cfg(feature = "oidc")]
pub(super) fn default_rs256_algs() -> Vec<String> {
    vec!["RS256".to_string()]
}

#[cfg(feature = "oidc")]
fn is_invalid_oidc_token_element(value: &str) -> bool {
    value.is_empty()
        || value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}
