use std::fmt;

use serde::{Deserialize, Serialize};
use time::Duration;

use super::oidc::{
    OAuthBrowserBinding, OAuthResponseMode, OidcProviderConfig, OidcProviderKind,
    default_rs256_algs,
};
use super::zeroize_secret;
use crate::client_auth::{ClientJwtSigner, TokenEndpointAuthMethod};
use crate::errors::AuthError;

#[cfg(doc)]
use super::oidc::{MAX_OIDC_CACHE_TTL, MAX_OIDC_CLOCK_SKEW, MAX_OIDC_JWKS_FORCED_REFRESH_COOLDOWN};

pub(super) const MICROSOFT_LOGIN_ORIGIN: &str = "https://login.microsoftonline.com/";
pub(super) const MICROSOFT_TENANT_TEMPLATE: &str = "{tenantid}";

pub(super) fn microsoft_v2_issuer(tenant_id: &str) -> String {
    format!("{MICROSOFT_LOGIN_ORIGIN}{tenant_id}/v2.0")
}

/// Microsoft Entra tenant mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MicrosoftEntraTenant {
    /// A single tenant by tenant ID.
    TenantId(String),
    /// Work or school accounts from any organization.
    Organizations,
    /// Both organization and consumer accounts, subject to account policy.
    Common,
    /// Consumer accounts only. Disabled unless explicitly selected.
    Consumers,
}

impl MicrosoftEntraTenant {
    /// Returns the path segment used in Microsoft discovery URLs.
    pub fn as_path_segment(&self) -> &str {
        match self {
            MicrosoftEntraTenant::TenantId(tenant_id) => tenant_id.as_str(),
            MicrosoftEntraTenant::Organizations => "organizations",
            MicrosoftEntraTenant::Common => "common",
            MicrosoftEntraTenant::Consumers => "consumers",
        }
    }
}

/// Microsoft Entra ID OIDC configuration helper.
///
/// `Debug` redacts `client_secret` and `client_jwt`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct MicrosoftEntraConfig {
    /// Stable provider name used in state and external-identity storage.
    pub provider_name: String,
    /// Tenant mode for Microsoft endpoints.
    pub tenant: MicrosoftEntraTenant,
    /// Microsoft application client ID.
    pub client_id: String,
    /// Optional client secret for confidential clients. Deserialized but
    /// never serialized; `Debug` redacts it.
    #[serde(skip_serializing)]
    pub client_secret: Option<String>,
    /// Registered redirect URI.
    pub redirect_uri: String,
    /// Allowed tenant IDs. Empty means any tenant accepted by the tenant mode.
    pub allowed_tenants: Vec<String>,
    /// Allowed issuer strings. Templates may include `{tenantid}`.
    pub allowed_issuers: Vec<String>,
    /// Requested OAuth/OIDC scopes before optional `offline_access` is appended.
    pub requested_scopes: Vec<String>,
    /// Whether to request `offline_access`.
    pub request_offline_access: bool,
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
    /// Lifetime for OAuth state records.
    pub state_ttl: Duration,
    /// Whether Microsoft consumer accounts are allowed.
    pub allow_consumer_accounts: bool,
    /// Allowed ID-token signature algorithms. Defaults to `["RS256"]`.
    #[serde(default = "default_rs256_algs")]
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

impl fmt::Debug for MicrosoftEntraConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MicrosoftEntraConfig")
            .field("provider_name", &self.provider_name)
            .field("tenant", &self.tenant)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[redacted]"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("allowed_tenants", &self.allowed_tenants)
            .field("allowed_issuers", &self.allowed_issuers)
            .field("requested_scopes", &self.requested_scopes)
            .field("request_offline_access", &self.request_offline_access)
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
            .field("allow_consumer_accounts", &self.allow_consumer_accounts)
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

impl Drop for MicrosoftEntraConfig {
    fn drop(&mut self) {
        zeroize_secret(&mut self.client_secret);
    }
}

impl MicrosoftEntraConfig {
    /// Creates a single-tenant Microsoft Entra configuration.
    pub fn single_tenant(
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        let tenant_id = tenant_id.into();
        Self {
            provider_name: "microsoft".to_string(),
            tenant: MicrosoftEntraTenant::TenantId(tenant_id.clone()),
            client_id: client_id.into(),
            client_secret: None,
            redirect_uri: redirect_uri.into(),
            allowed_tenants: vec![tenant_id.clone()],
            allowed_issuers: vec![microsoft_v2_issuer(&tenant_id)],
            requested_scopes: vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
            ],
            request_offline_access: false,
            jwks_cache_ttl: Duration::hours(1),
            discovery_cache_ttl: Duration::hours(1),
            jwks_forced_refresh_cooldown: Duration::seconds(60),
            allowed_additional_audiences: Vec::new(),
            clock_skew: Duration::seconds(60),
            state_ttl: Duration::minutes(10),
            allow_consumer_accounts: false,
            allowed_id_token_algs: default_rs256_algs(),
            response_mode: OAuthResponseMode::Query,
            browser_binding: OAuthBrowserBinding::Required,
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretPost,
            client_jwt: None,
        }
    }

    /// Creates a multi-tenant work/school configuration.
    pub fn organizations(client_id: impl Into<String>, redirect_uri: impl Into<String>) -> Self {
        Self::multi_tenant(MicrosoftEntraTenant::Organizations, client_id, redirect_uri)
    }

    /// Creates a Microsoft `common` configuration.
    pub fn common(client_id: impl Into<String>, redirect_uri: impl Into<String>) -> Self {
        Self::multi_tenant(MicrosoftEntraTenant::Common, client_id, redirect_uri)
    }

    /// Creates a consumer-account configuration and explicitly enables consumers.
    pub fn consumers(client_id: impl Into<String>, redirect_uri: impl Into<String>) -> Self {
        let mut config =
            Self::multi_tenant(MicrosoftEntraTenant::Consumers, client_id, redirect_uri);
        config.allow_consumer_accounts = true;
        config
    }

    fn multi_tenant(
        tenant: MicrosoftEntraTenant,
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            provider_name: "microsoft".to_string(),
            tenant,
            client_id: client_id.into(),
            client_secret: None,
            redirect_uri: redirect_uri.into(),
            allowed_tenants: Vec::new(),
            allowed_issuers: vec![microsoft_v2_issuer(MICROSOFT_TENANT_TEMPLATE)],
            requested_scopes: vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
            ],
            request_offline_access: false,
            jwks_cache_ttl: Duration::hours(1),
            discovery_cache_ttl: Duration::hours(1),
            jwks_forced_refresh_cooldown: Duration::seconds(60),
            allowed_additional_audiences: Vec::new(),
            clock_skew: Duration::seconds(60),
            state_ttl: Duration::minutes(10),
            allow_consumer_accounts: false,
            allowed_id_token_algs: default_rs256_algs(),
            response_mode: OAuthResponseMode::Query,
            browser_binding: OAuthBrowserBinding::Required,
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretPost,
            client_jwt: None,
        }
    }

    /// Sets the stable provider name used in state and external-identity storage.
    #[must_use]
    pub fn with_provider_name(mut self, provider_name: impl Into<String>) -> Self {
        self.provider_name = provider_name.into();
        self
    }

    /// Sets the confidential client secret.
    #[must_use]
    pub fn with_client_secret(mut self, client_secret: impl Into<String>) -> Self {
        self.client_secret = Some(client_secret.into());
        self
    }

    /// Sets allowed tenant IDs.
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

    /// Sets whether Microsoft consumer accounts are allowed.
    #[must_use]
    pub fn with_allow_consumer_accounts(mut self, allow_consumer_accounts: bool) -> Self {
        self.allow_consumer_accounts = allow_consumer_accounts;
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

    /// Converts the Microsoft helper into provider-agnostic OIDC configuration.
    ///
    /// The expected discovery issuer is the tenant's v2.0 issuer, the
    /// `{tenantid}` template for `organizations` and `common`, or the Microsoft
    /// consumer tenant's issuer for `consumers`.
    pub fn into_oidc_provider_config(mut self) -> crate::AuthResult<OidcProviderConfig> {
        if let MicrosoftEntraTenant::TenantId(tenant_id) = &self.tenant
            && !is_valid_entra_tenant_id(tenant_id)
        {
            return Err(AuthError::InvalidConfiguration(
                "Microsoft Entra tenant_id must be a valid single-tenant identifier".to_string(),
            ));
        }

        if matches!(self.tenant, MicrosoftEntraTenant::Consumers) && !self.allow_consumer_accounts {
            return Err(AuthError::InvalidConfiguration(
                "Microsoft consumers tenant mode must be explicitly enabled".to_string(),
            ));
        }

        let issuer = match &self.tenant {
            MicrosoftEntraTenant::TenantId(tenant_id) => microsoft_v2_issuer(tenant_id),
            MicrosoftEntraTenant::Organizations | MicrosoftEntraTenant::Common => {
                microsoft_v2_issuer(MICROSOFT_TENANT_TEMPLATE)
            }
            MicrosoftEntraTenant::Consumers => {
                microsoft_v2_issuer(crate::oidc::MICROSOFT_CONSUMER_TENANT_ID)
            }
        };
        let mut config = OidcProviderConfig::new(
            std::mem::take(&mut self.provider_name),
            format!(
                "{MICROSOFT_LOGIN_ORIGIN}{}/v2.0/.well-known/openid-configuration",
                self.tenant.as_path_segment()
            ),
            std::mem::take(&mut self.client_id),
            std::mem::take(&mut self.redirect_uri),
        );
        config.provider_kind = OidcProviderKind::MicrosoftEntra;
        config.issuer = Some(issuer);
        config.client_secret = self.client_secret.take();
        config.allowed_tenants = std::mem::take(&mut self.allowed_tenants);
        config.allowed_issuers = std::mem::take(&mut self.allowed_issuers);
        config.allow_consumer_accounts = self.allow_consumer_accounts;
        config.requested_scopes = std::mem::take(&mut self.requested_scopes);
        config.request_offline_access = self.request_offline_access;
        config.jwks_cache_ttl = self.jwks_cache_ttl;
        config.discovery_cache_ttl = self.discovery_cache_ttl;
        config.jwks_forced_refresh_cooldown = self.jwks_forced_refresh_cooldown;
        config.allowed_additional_audiences =
            std::mem::take(&mut self.allowed_additional_audiences);
        config.clock_skew = self.clock_skew;
        config.state_ttl = self.state_ttl;
        config.allowed_id_token_algs = std::mem::take(&mut self.allowed_id_token_algs);
        config.response_mode = self.response_mode;
        config.browser_binding = self.browser_binding;
        config.token_endpoint_auth_method = self.token_endpoint_auth_method;
        config.client_jwt = self.client_jwt.take();
        config.validate()?;
        Ok(config)
    }
}

fn is_valid_entra_tenant_id(tenant_id: &str) -> bool {
    !tenant_id.is_empty()
        && tenant_id.len() <= crate::oauth_flow::MAX_OAUTH2_SUBJECT_LENGTH
        && tenant_id != "."
        && tenant_id != ".."
        && !tenant_id.eq_ignore_ascii_case("common")
        && !tenant_id.eq_ignore_ascii_case("organizations")
        && !tenant_id.eq_ignore_ascii_case("consumers")
        && tenant_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}
