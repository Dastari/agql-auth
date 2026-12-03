use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{JwkSet, KeyOperations, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

use crate::client_auth::{
    ClientJwtAudiences, TokenEndpointAuthMethod, ZeroizingPairs, client_authentication,
};
use crate::clock::{Clock, SystemClock};
use crate::config::{
    ClientMetadata, OAuthBrowserBinding, OAuthResponseMode, OidcProviderConfig, OidcProviderKind,
};
use crate::models::{
    ExternalIdentity, OAuthLoginState, OidcAuthorizationRequest, OidcCallbackInput,
    OidcLoginResult, OidcTokenResponse, ValidatedOidcClaims,
};
use crate::service::AuthService;
use crate::session::{AuthMethod, SessionContext};
use crate::stores::{ExternalIdentityStore, OAuthStateStore, RefreshTokenStore, UserStore};
use crate::util::fill_os_random;
use crate::{AuthError, AuthResult};
use crate::{OidcAuthorizationOptions, OidcAuthorizationOutcome, OidcAuthorizationPolicy};

const QUERY_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'!')
    .add(b'"')
    .add(b'#')
    .add(b'$')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'(')
    .add(b')')
    .add(b'*')
    .add(b'+')
    .add(b',')
    .add(b'/')
    .add(b':')
    .add(b';')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');
pub(crate) const MICROSOFT_CONSUMER_TENANT_ID: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const FORCED_JWKS_REFRESH_FAILURE_BACKOFF: time::Duration = time::Duration::seconds(5);

#[async_trait]
/// Minimal HTTP abstraction used by [`OidcProvider`] and [`crate::OAuth2Provider`].
///
/// Host applications implement this with their preferred HTTP client. Every
/// method must request JSON (`Accept: application/json`), return `Err` for a
/// non-success status or a body that is not JSON, bound response sizes and
/// timeouts, and never log request headers, form values or response bodies:
/// they carry client secrets, authorization codes and provider tokens.
///
/// Implementations must not follow redirects. Return `Err` for any 3xx
/// response instead: a client that follows a 307 or 308 re-sends the client
/// secret, authorization code, PKCE verifier or bearer token to the redirect
/// target, and a followed GET can replace a validated endpoint with another
/// origin.
pub trait OidcHttpClient: Send + Sync {
    /// Performs a JSON GET request.
    async fn get_json(&self, url: &str) -> AuthResult<JsonValue>;

    /// Performs a form-encoded POST request and returns JSON.
    async fn post_form_json(&self, url: &str, form: &[(String, String)]) -> AuthResult<JsonValue>;

    /// Whether [`Self::get_json_with_headers`] and
    /// [`Self::post_form_json_with_headers`] send every supplied header.
    ///
    /// Providers that must send an `Authorization` header (HTTP Basic client
    /// authentication, bearer userinfo requests) refuse construction when this
    /// is `false`. Override it together with both header-aware methods.
    fn supports_request_headers(&self) -> bool {
        false
    }

    /// Performs a JSON GET request with additional request headers.
    ///
    /// The default delegates to [`Self::get_json`] when the only headers are
    /// `Accept`, and otherwise fails closed rather than dropping a header.
    async fn get_json_with_headers(
        &self,
        url: &str,
        headers: &[(String, String)],
    ) -> AuthResult<JsonValue> {
        ensure_only_accept_headers(headers)?;
        self.get_json(url).await
    }

    /// Performs a form-encoded POST request with additional request headers.
    ///
    /// The default delegates to [`Self::post_form_json`] when the only headers
    /// are `Accept`, and otherwise fails closed rather than dropping a header.
    async fn post_form_json_with_headers(
        &self,
        url: &str,
        headers: &[(String, String)],
        form: &[(String, String)],
    ) -> AuthResult<JsonValue> {
        ensure_only_accept_headers(headers)?;
        self.post_form_json(url, form).await
    }
}

fn ensure_only_accept_headers(headers: &[(String, String)]) -> AuthResult<()> {
    if headers
        .iter()
        .all(|(name, _)| name.eq_ignore_ascii_case("accept"))
    {
        Ok(())
    } else {
        Err(AuthError::InvalidConfiguration(
            "HTTP client does not support request headers".to_string(),
        ))
    }
}

pub(crate) const ACCEPT_JSON: (&str, &str) = ("Accept", "application/json");

/// OIDC discovery document fields used by `agql-auth`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcDiscoveryDocument {
    /// Provider issuer.
    pub issuer: String,
    /// Authorization endpoint.
    pub authorization_endpoint: String,
    /// Token endpoint.
    pub token_endpoint: String,
    /// JWKS URI.
    pub jwks_uri: String,
    /// Raw discovery response.
    #[serde(default)]
    pub raw: JsonValue,
}

/// PKCE verifier and S256 challenge pair.
#[derive(Clone)]
pub struct PkcePair {
    /// Random PKCE code verifier.
    pub code_verifier: String,
    /// Base64url-encoded SHA-256 challenge.
    pub code_challenge: String,
}

impl fmt::Debug for PkcePair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkcePair")
            .field("code_verifier", &"[redacted]")
            .field("code_challenge", &"[redacted]")
            .finish()
    }
}

/// Result of validating an OIDC callback before local user resolution.
#[derive(Debug, Clone)]
pub struct OidcCallbackOutcome {
    /// Consumed state record.
    pub state: OAuthLoginState,
    /// Provider token endpoint response.
    pub token_response: OidcTokenResponse,
    /// Validated ID-token claims.
    pub claims: ValidatedOidcClaims,
    /// Result of enforcing authorization options bound to the consumed state.
    pub authorization: OidcAuthorizationOutcome,
}

/// Local roles, scopes, and optional host-accepted assurance derived from provider claims.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MappedClaims {
    /// Local roles to assign.
    pub roles: Vec<String>,
    /// Local scopes to assign.
    pub scopes: Vec<String>,
    /// Host-accepted assurance. `None` leaves local MFA unsatisfied.
    pub assurance: Option<crate::SessionAssurance>,
}

/// Local user resolution returned by an [`ExternalUserProvisioner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedExternalUser {
    /// Local user ID.
    pub user_id: String,
    /// Local roles for the issued session.
    pub roles: Vec<String>,
    /// Local scopes for the issued session.
    pub scopes: Vec<String>,
    /// Whether to link this external identity when no link exists yet.
    pub link_external_identity: bool,
}

impl ProvisionedExternalUser {
    /// Creates a provisioned external-user result that links by default.
    pub fn new(user_id: impl Into<String>, roles: Vec<String>, scopes: Vec<String>) -> Self {
        Self {
            user_id: user_id.into(),
            roles,
            scopes,
            link_external_identity: true,
        }
    }

    /// Creates a provisioned user using mapped local roles and scopes.
    pub fn from_mapped_claims(user_id: impl Into<String>, mapped_claims: &MappedClaims) -> Self {
        Self::new(
            user_id,
            mapped_claims.roles.clone(),
            mapped_claims.scopes.clone(),
        )
    }
}

#[async_trait]
/// Maps validated provider claims into local roles, scopes, and assurance.
pub trait ClaimsMapper: Send + Sync {
    /// Returns local roles, scopes, and optional host-accepted assurance.
    async fn map_claims(&self, claims: &ValidatedOidcClaims) -> AuthResult<MappedClaims>;
}

/// Claims mapper that assigns no roles or scopes.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopClaimsMapper;

#[async_trait]
impl ClaimsMapper for NoopClaimsMapper {
    async fn map_claims(&self, _claims: &ValidatedOidcClaims) -> AuthResult<MappedClaims> {
        Ok(MappedClaims::default())
    }
}

#[async_trait]
/// Host extension point for external user provisioning and account linking.
///
/// [`OidcProvider::login_with_callback`] re-reads the returned user from the
/// [`AuthService`] user store before linking or issuing a session, and refuses
/// a missing user ([`AuthError::ExternalLoginRejected`]) or a disabled one
/// ([`AuthError::UserDisabled`]). The returned user ID must therefore name a
/// stored user. Implementations need not check `disabled` themselves, but must
/// apply any other account policy (deletion, lockout, email trust).
pub trait ExternalUserProvisioner: Send + Sync {
    /// Resolves a validated external identity to a local user.
    ///
    /// Implementations may create a user, link to an existing user, or reject
    /// the login by returning an error.
    async fn resolve_external_user(
        &self,
        claims: &ValidatedOidcClaims,
        existing_identity: Option<&ExternalIdentity>,
        mapped_claims: &MappedClaims,
    ) -> AuthResult<ProvisionedExternalUser>;
}

/// Claims mapper for common Microsoft Entra role, group, tenant, and object-ID mappings.
#[derive(Debug, Clone, Default)]
pub struct MicrosoftClaimsMapper {
    /// Microsoft app role to local roles.
    pub role_to_roles: HashMap<String, Vec<String>>,
    /// Microsoft app role to local scopes.
    pub role_to_scopes: HashMap<String, Vec<String>>,
    /// Microsoft group ID to local roles.
    pub group_to_roles: HashMap<String, Vec<String>>,
    /// Microsoft group ID to local scopes.
    pub group_to_scopes: HashMap<String, Vec<String>>,
    /// Microsoft tenant ID to local roles.
    pub tenant_to_roles: HashMap<String, Vec<String>>,
    /// Microsoft tenant ID to local scopes.
    pub tenant_to_scopes: HashMap<String, Vec<String>>,
    /// Microsoft object ID to local roles.
    pub object_id_to_roles: HashMap<String, Vec<String>>,
    /// Microsoft object ID to local scopes.
    pub object_id_to_scopes: HashMap<String, Vec<String>>,
}

impl MicrosoftClaimsMapper {
    /// Creates an empty Microsoft claims mapper.
    pub fn new() -> Self {
        Self::default()
    }

    /// Maps a Microsoft role claim to a local role.
    pub fn map_role_to_role(
        mut self,
        microsoft_role: impl Into<String>,
        local_role: impl Into<String>,
    ) -> Self {
        self.role_to_roles
            .entry(microsoft_role.into())
            .or_default()
            .push(local_role.into());
        self
    }

    /// Maps a Microsoft role claim to a local scope.
    pub fn map_role_to_scope(
        mut self,
        microsoft_role: impl Into<String>,
        local_scope: impl Into<String>,
    ) -> Self {
        self.role_to_scopes
            .entry(microsoft_role.into())
            .or_default()
            .push(local_scope.into());
        self
    }

    /// Maps a Microsoft group ID to a local role.
    pub fn map_group_to_role(
        mut self,
        microsoft_group: impl Into<String>,
        local_role: impl Into<String>,
    ) -> Self {
        self.group_to_roles
            .entry(microsoft_group.into())
            .or_default()
            .push(local_role.into());
        self
    }

    /// Maps a Microsoft group ID to a local scope.
    pub fn map_group_to_scope(
        mut self,
        microsoft_group: impl Into<String>,
        local_scope: impl Into<String>,
    ) -> Self {
        self.group_to_scopes
            .entry(microsoft_group.into())
            .or_default()
            .push(local_scope.into());
        self
    }

    /// Maps a Microsoft tenant ID to a local role.
    pub fn map_tenant_to_role(
        mut self,
        tenant_id: impl Into<String>,
        local_role: impl Into<String>,
    ) -> Self {
        self.tenant_to_roles
            .entry(tenant_id.into())
            .or_default()
            .push(local_role.into());
        self
    }

    /// Maps a Microsoft tenant ID to a local scope.
    pub fn map_tenant_to_scope(
        mut self,
        tenant_id: impl Into<String>,
        local_scope: impl Into<String>,
    ) -> Self {
        self.tenant_to_scopes
            .entry(tenant_id.into())
            .or_default()
            .push(local_scope.into());
        self
    }

    /// Maps a Microsoft object ID to a local role.
    pub fn map_object_id_to_role(
        mut self,
        object_id: impl Into<String>,
        local_role: impl Into<String>,
    ) -> Self {
        self.object_id_to_roles
            .entry(object_id.into())
            .or_default()
            .push(local_role.into());
        self
    }

    /// Maps a Microsoft object ID to a local scope.
    pub fn map_object_id_to_scope(
        mut self,
        object_id: impl Into<String>,
        local_scope: impl Into<String>,
    ) -> Self {
        self.object_id_to_scopes
            .entry(object_id.into())
            .or_default()
            .push(local_scope.into());
        self
    }
}

#[async_trait]
impl ClaimsMapper for MicrosoftClaimsMapper {
    async fn map_claims(&self, claims: &ValidatedOidcClaims) -> AuthResult<MappedClaims> {
        let mut roles = Vec::new();
        let mut scopes = Vec::new();
        let mut seen_roles = HashSet::new();
        let mut seen_scopes = HashSet::new();

        for remote_role in &claims.roles {
            push_mapped(
                self.role_to_roles.get(remote_role),
                &mut roles,
                &mut seen_roles,
            );
            push_mapped(
                self.role_to_scopes.get(remote_role),
                &mut scopes,
                &mut seen_scopes,
            );
        }

        for group in &claims.groups {
            push_mapped(self.group_to_roles.get(group), &mut roles, &mut seen_roles);
            push_mapped(
                self.group_to_scopes.get(group),
                &mut scopes,
                &mut seen_scopes,
            );
        }

        if let Some(tenant_id) = &claims.tenant_id {
            push_mapped(
                self.tenant_to_roles.get(tenant_id),
                &mut roles,
                &mut seen_roles,
            );
            push_mapped(
                self.tenant_to_scopes.get(tenant_id),
                &mut scopes,
                &mut seen_scopes,
            );
        }

        if let Some(object_id) = &claims.object_id {
            push_mapped(
                self.object_id_to_roles.get(object_id),
                &mut roles,
                &mut seen_roles,
            );
            push_mapped(
                self.object_id_to_scopes.get(object_id),
                &mut scopes,
                &mut seen_scopes,
            );
        }

        Ok(MappedClaims {
            roles,
            scopes,
            assurance: None,
        })
    }
}

fn push_mapped<'a>(
    values: Option<&'a Vec<String>>,
    output: &mut Vec<String>,
    seen: &mut HashSet<&'a str>,
) {
    if let Some(values) = values {
        for value in values {
            if seen.insert(value.as_str()) {
                output.push(value.clone());
            }
        }
    }
}

/// OIDC provider client for discovery, authorization, token exchange, and validation.
#[derive(Clone)]
pub struct OidcProvider {
    config: OidcProviderConfig,
    allowed_id_token_algs: Vec<Algorithm>,
    http_client: Arc<dyn OidcHttpClient>,
    discovery_cache: Arc<Mutex<Option<CachedDiscovery>>>,
    jwks_cache: Arc<Mutex<Option<Arc<CachedJwks>>>>,
    forced_jwks_refresh: Arc<Mutex<ForcedJwksRefreshState>>,
    clock: Arc<dyn Clock>,
}

impl OidcProvider {
    /// Creates a provider from validated OIDC configuration and a host HTTP client.
    pub fn new(
        config: OidcProviderConfig,
        http_client: Arc<dyn OidcHttpClient>,
    ) -> AuthResult<Self> {
        Self::new_with_clock(config, http_client, Arc::new(SystemClock))
    }

    /// Creates a provider with an injected clock for deterministic state,
    /// `auth_time`, max-age, skew, and cache-boundary behavior.
    pub fn new_with_clock(
        config: OidcProviderConfig,
        http_client: Arc<dyn OidcHttpClient>,
        clock: Arc<dyn Clock>,
    ) -> AuthResult<Self> {
        config.validate_at(clock.now())?;
        let allowed_id_token_algs = config.id_token_algorithms()?;
        if config.token_endpoint_auth_method == TokenEndpointAuthMethod::ClientSecretBasic
            && !http_client.supports_request_headers()
        {
            return Err(AuthError::InvalidConfiguration(
                "OIDC client_secret_basic requires an HTTP client that supports request headers"
                    .to_string(),
            ));
        }
        Ok(Self {
            config,
            allowed_id_token_algs,
            http_client,
            discovery_cache: Arc::new(Mutex::new(None)),
            jwks_cache: Arc::new(Mutex::new(None)),
            forced_jwks_refresh: Arc::new(Mutex::new(ForcedJwksRefreshState::default())),
            clock,
        })
    }

    /// Returns provider configuration.
    pub fn config(&self) -> &OidcProviderConfig {
        &self.config
    }

    /// Fetches and caches the OIDC discovery document.
    pub async fn discover(&self) -> AuthResult<OidcDiscoveryDocument> {
        Ok((*self.discover_cached().await?).clone())
    }

    async fn discover_cached(&self) -> AuthResult<Arc<OidcDiscoveryDocument>> {
        let now = self.clock.now();
        if let Some(cache) = self
            .discovery_cache
            .lock()
            .map_err(|_| AuthError::OidcDiscovery("discovery cache lock poisoned".to_string()))?
            .as_ref()
            .cloned()
            && cache.expires_at > now
        {
            return Ok(cache.document);
        }

        let raw = self
            .http_client
            .get_json(&self.config.discovery_url)
            .await
            .map_err(|_| {
                AuthError::OidcDiscovery("provider discovery request failed".to_string())
            })?;
        let mut document = OidcDiscoveryDocument::deserialize(&raw).map_err(|_| {
            AuthError::OidcDiscovery("provider discovery response was invalid".to_string())
        })?;
        document.raw = raw;
        self.validate_discovery_document(&document)?;
        let expires_at = now
            .checked_add(self.config.discovery_cache_ttl)
            .ok_or_else(|| {
                AuthError::OidcDiscovery("discovery cache expiry overflowed".to_string())
            })?;
        let document = Arc::new(document);

        *self
            .discovery_cache
            .lock()
            .map_err(|_| AuthError::OidcDiscovery("discovery cache lock poisoned".to_string()))? =
            Some(CachedDiscovery {
                document: Arc::clone(&document),
                expires_at,
            });

        Ok(document)
    }

    /// Requires the configured issuer and secure endpoints in a fetched
    /// discovery document.
    fn validate_discovery_document(&self, document: &OidcDiscoveryDocument) -> AuthResult<()> {
        if !self
            .config
            .expected_discovery_issuers()
            .iter()
            .any(|expected| expected == &document.issuer)
        {
            return Err(AuthError::OidcDiscovery(
                "provider discovery issuer does not match the configured issuer".to_string(),
            ));
        }
        let userinfo_endpoint = match document.raw.get("userinfo_endpoint") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(endpoint)) => Some(endpoint.as_str()),
            Some(_) => {
                return Err(AuthError::OidcDiscovery(
                    "provider discovery response was invalid".to_string(),
                ));
            }
        };
        let endpoint_allowed = if is_https_endpoint_url(&self.config.discovery_url) {
            is_https_endpoint_url
        } else {
            is_secure_endpoint_url
        };
        if ![
            document.authorization_endpoint.as_str(),
            document.token_endpoint.as_str(),
            document.jwks_uri.as_str(),
        ]
        .into_iter()
        .chain(userinfo_endpoint)
        .all(endpoint_allowed)
        {
            return Err(AuthError::OidcDiscovery(
                "provider discovery endpoint is not an https URL".to_string(),
            ));
        }
        match document
            .raw
            .get("authorization_response_iss_parameter_supported")
        {
            None | Some(JsonValue::Null | JsonValue::Bool(_)) => Ok(()),
            Some(_) => Err(AuthError::OidcDiscovery(
                "provider discovery response was invalid".to_string(),
            )),
        }
    }

    /// Creates an authorization URL and stores one-time state.
    ///
    /// The generated request always includes PKCE and nonce. With the default
    /// [`OAuthBrowserBinding::Required`], set
    /// [`OidcAuthorizationRequest::browser_binding`] as a cookie on the
    /// browser before redirecting it, and pass it back with
    /// [`OidcCallbackInput::with_browser_binding`].
    pub async fn create_authorization_request<S>(
        &self,
        state_store: &S,
    ) -> AuthResult<OidcAuthorizationRequest>
    where
        S: OAuthStateStore,
    {
        self.create_authorization_request_inner(state_store, None)
            .await
    }

    /// Creates an authorization URL with validated options bound to the exact
    /// one-time OAuth state consumed by the callback.
    pub async fn create_authorization_request_with_options<S>(
        &self,
        state_store: &S,
        options: OidcAuthorizationOptions,
    ) -> AuthResult<OidcAuthorizationRequest>
    where
        S: OAuthStateStore,
    {
        let policy = options.validate()?;
        self.create_authorization_request_inner(state_store, Some(policy))
            .await
    }

    async fn create_authorization_request_inner<S>(
        &self,
        state_store: &S,
        authorization_policy: Option<OidcAuthorizationPolicy>,
    ) -> AuthResult<OidcAuthorizationRequest>
    where
        S: OAuthStateStore,
    {
        let discovery = self.discover_cached().await?;
        ensure_no_reserved_authorization_parameters(&discovery.authorization_endpoint)?;
        let state = generate_oauth_state();
        let nonce = generate_oidc_nonce();
        let pkce = generate_pkce_pair();
        let now = self.clock.now();
        let expires_at = now.checked_add(self.config.state_ttl).ok_or_else(|| {
            AuthError::InvalidConfiguration("OIDC state expiry overflowed".to_string())
        })?;
        let scopes = self.config.scopes();
        let scope = scopes.join(" ");
        let (browser_binding, browser_binding_hash) =
            new_browser_binding(self.config.browser_binding);
        let state_record = OAuthLoginState {
            provider_name: self.config.provider_name.clone(),
            state_hash: hash_oauth_state(&state),
            nonce: nonce.clone(),
            code_verifier: pkce.code_verifier.clone(),
            redirect_uri: self.config.redirect_uri.clone(),
            scopes: scopes.clone(),
            authorization_policy: authorization_policy.clone(),
            response_mode: self.config.response_mode,
            browser_binding_hash,
            created_at: now,
            expires_at,
            consumed_at: None,
        };

        state_store.insert_oauth_state(state_record).await?;

        let mut params = vec![
            ("client_id".to_string(), self.config.client_id.clone()),
            ("redirect_uri".to_string(), self.config.redirect_uri.clone()),
            ("response_type".to_string(), "code".to_string()),
            (
                "response_mode".to_string(),
                self.config.response_mode.as_str().to_string(),
            ),
            ("scope".to_string(), scope),
            ("state".to_string(), state.clone()),
            ("nonce".to_string(), nonce.clone()),
            ("code_challenge".to_string(), pkce.code_challenge.clone()),
            ("code_challenge_method".to_string(), "S256".to_string()),
        ];
        if let Some(policy) = &authorization_policy {
            if let Some(prompt) = policy.prompt_parameter() {
                params.push(("prompt".to_string(), prompt));
            }
            if let Some(max_age) = policy.max_age_seconds() {
                params.push(("max_age".to_string(), max_age.to_string()));
            }
            if let Some(acr_values) = policy.acr_values_parameter() {
                params.push(("acr_values".to_string(), acr_values));
            }
            if let Some(claims) = policy.claims_parameter()? {
                params.push(("claims".to_string(), claims));
            }
        }
        let authorization_url = append_query(&discovery.authorization_endpoint, &params);

        Ok(OidcAuthorizationRequest {
            authorization_url,
            provider_name: self.config.provider_name.clone(),
            state,
            nonce,
            code_challenge: pkce.code_challenge.clone(),
            browser_binding,
            authorization_policy,
            expires_at,
        })
    }

    /// Handles a query-mode callback through state consumption, token
    /// exchange, and ID-token validation.
    ///
    /// Equivalent to [`Self::handle_callback_in_mode`] with
    /// [`OAuthResponseMode::Query`]; a provider configured for `form_post`
    /// refuses it.
    pub async fn handle_callback<S>(
        &self,
        state_store: &S,
        input: OidcCallbackInput,
    ) -> AuthResult<OidcCallbackOutcome>
    where
        S: OAuthStateStore,
    {
        self.handle_callback_in_mode(state_store, input, OAuthResponseMode::Query)
            .await
    }

    /// Handles a callback delivered in `delivered_mode`.
    ///
    /// For [`OAuthResponseMode::FormPost`], the host parses `code`, `state`,
    /// `iss`, `error` and `error_description` from the `POST` form body into
    /// [`OidcCallbackInput`]. A delivery mode other than the configured mode is
    /// refused before the state is consumed; a consumed state bound to another
    /// mode is refused too.
    ///
    /// After consumption the state must match the browser binding
    /// ([`AuthError::InvalidOAuthState`] otherwise). When `iss` is present, or
    /// the discovery document sets
    /// `authorization_response_iss_parameter_supported`, it must equal the
    /// provider issuer before the code is exchanged (RFC 9207), and must also
    /// equal the validated ID token `iss`.
    pub async fn handle_callback_in_mode<S>(
        &self,
        state_store: &S,
        input: OidcCallbackInput,
        delivered_mode: OAuthResponseMode,
    ) -> AuthResult<OidcCallbackOutcome>
    where
        S: OAuthStateStore,
    {
        if delivered_mode != self.config.response_mode {
            return Err(AuthError::OidcCallback(
                "authorization response was delivered in an unexpected response mode".to_string(),
            ));
        }

        if let Some(error) = input.error.as_deref() {
            let _ = (error, input.error_description.as_deref());
            return Err(AuthError::OidcCallback(
                "provider returned an authorization error".to_string(),
            ));
        }

        let code = input
            .code
            .as_deref()
            .filter(|code| !code.is_empty())
            .ok_or_else(|| {
                AuthError::OidcCallback("authorization callback is missing code".to_string())
            })?;
        let raw_state = input
            .state
            .as_deref()
            .filter(|state| !state.is_empty())
            .ok_or(AuthError::InvalidOAuthState)?;
        let state_hash = hash_oauth_state(raw_state);
        let now = self.clock.now();
        let state = state_store
            .consume_oauth_state(&self.config.provider_name, &state_hash, now)
            .await?
            .ok_or(AuthError::InvalidOAuthState)?;

        if state.is_consumed() {
            return Err(AuthError::OAuthStateReplayed);
        }

        if state.is_expired(now) {
            return Err(AuthError::OAuthStateExpired);
        }

        if state.nonce.is_empty() {
            return Err(AuthError::InvalidOAuthState);
        }

        verify_browser_binding(
            self.config.browser_binding,
            state.browser_binding_hash.as_deref(),
            input.browser_binding.as_deref(),
        )?;

        if state.response_mode != delivered_mode {
            return Err(AuthError::OidcCallback(
                "authorization response mode does not match state".to_string(),
            ));
        }

        if let Some(policy) = &state.authorization_policy {
            policy.validate_stored().map_err(|_| {
                AuthError::OidcTokenValidation("stored authorization policy is invalid".to_string())
            })?;
        }

        let discovery = self.discover_cached().await?;
        let advertised = discovery
            .raw
            .get("authorization_response_iss_parameter_supported")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        match input.iss.as_deref() {
            None if advertised => {
                return Err(AuthError::OidcCallback(
                    "authorization response is missing iss".to_string(),
                ));
            }
            Some(iss) if !issuer_template_matches(&discovery.issuer, iss) => {
                return Err(AuthError::OidcCallback(
                    "authorization response iss does not match the provider".to_string(),
                ));
            }
            _ => {}
        }

        let token_response = self
            .exchange_code_with_discovery(code, &state, &discovery)
            .await?;
        let claims = self
            .validate_id_token_with_discovery(&token_response.id_token, &state.nonce, &discovery)
            .await?;
        if input.iss.as_deref().is_some_and(|iss| iss != claims.issuer) {
            return Err(AuthError::OidcCallback(
                "authorization response iss does not match the ID token".to_string(),
            ));
        }
        let authorization = self.enforce_authorization_policy(
            state.authorization_policy.as_ref(),
            &claims,
            self.clock.now(),
        )?;

        Ok(OidcCallbackOutcome {
            state,
            token_response,
            claims,
            authorization,
        })
    }

    /// Completes an OIDC login from a query-mode callback and issues a local
    /// `agql-auth` session.
    ///
    /// This method validates the provider callback, resolves or links a local
    /// user through host extension points, and returns an [`OidcLoginResult`].
    /// Use [`Self::login_with_callback_in_mode`] for `form_post`.
    ///
    /// After provisioning, the local user is re-read from the
    /// [`AuthService`]'s [`UserStore`]: a disabled user is refused with
    /// [`AuthError::UserDisabled`] and a missing user with
    /// [`AuthError::ExternalLoginRejected`], before any identity is linked or
    /// updated and before a session is issued.
    #[allow(clippy::too_many_arguments)]
    pub async fn login_with_callback<U, R, S, E, P, M>(
        &self,
        auth_service: &AuthService<U, R>,
        state_store: &S,
        external_identity_store: &E,
        provisioner: &P,
        claims_mapper: &M,
        input: OidcCallbackInput,
        metadata: ClientMetadata,
    ) -> AuthResult<OidcLoginResult>
    where
        U: UserStore + 'static,
        R: RefreshTokenStore + 'static,
        S: OAuthStateStore,
        E: ExternalIdentityStore,
        P: ExternalUserProvisioner,
        M: ClaimsMapper,
    {
        self.login_with_callback_in_mode(
            auth_service,
            state_store,
            external_identity_store,
            provisioner,
            claims_mapper,
            input,
            OAuthResponseMode::Query,
            metadata,
        )
        .await
    }

    /// Completes an OIDC login from a callback delivered in `delivered_mode`
    /// and issues a local `agql-auth` session.
    ///
    /// See [`Self::handle_callback_in_mode`] for response-mode binding.
    #[allow(clippy::too_many_arguments)]
    pub async fn login_with_callback_in_mode<U, R, S, E, P, M>(
        &self,
        auth_service: &AuthService<U, R>,
        state_store: &S,
        external_identity_store: &E,
        provisioner: &P,
        claims_mapper: &M,
        input: OidcCallbackInput,
        delivered_mode: OAuthResponseMode,
        metadata: ClientMetadata,
    ) -> AuthResult<OidcLoginResult>
    where
        U: UserStore + 'static,
        R: RefreshTokenStore + 'static,
        S: OAuthStateStore,
        E: ExternalIdentityStore,
        P: ExternalUserProvisioner,
        M: ClaimsMapper,
    {
        let outcome = self
            .handle_callback_in_mode(state_store, input, delivered_mode)
            .await?;
        let now = self.clock.now();
        let existing_identity = external_identity_store
            .find_external_identity(
                &outcome.claims.provider_name,
                &outcome.claims.external_subject,
            )
            .await?;
        let mapped_claims = claims_mapper.map_claims(&outcome.claims).await?;
        let provisioned_user = provisioner
            .resolve_external_user(&outcome.claims, existing_identity.as_ref(), &mapped_claims)
            .await?;

        if let Some(existing) = existing_identity.as_ref()
            && existing.user_id != provisioned_user.user_id
        {
            return Err(AuthError::ExternalLoginRejected(
                "provisioner returned a different user for an existing external identity"
                    .to_string(),
            ));
        }
        auth_service
            .require_enabled_external_user(&provisioned_user.user_id)
            .await?;

        let claims_snapshot = outcome.claims.raw.clone();
        let external_identity = if let Some(mut identity) = existing_identity {
            identity.claims_snapshot = claims_snapshot.clone();
            identity.updated_at = now;
            external_identity_store
                .update_external_identity_claims_snapshot(
                    &identity.provider_name,
                    &identity.external_subject,
                    claims_snapshot,
                    now,
                )
                .await?;
            identity
        } else {
            let identity = ExternalIdentity {
                provider_name: outcome.claims.provider_name.clone(),
                external_subject: outcome.claims.external_subject.clone(),
                user_id: provisioned_user.user_id.clone(),
                issuer: outcome.claims.issuer.clone(),
                tenant_id: outcome.claims.tenant_id.clone(),
                provider_user_id: outcome
                    .claims
                    .object_id
                    .clone()
                    .or_else(|| Some(outcome.claims.subject.clone())),
                claims_snapshot,
                created_at: now,
                updated_at: now,
            };

            if provisioned_user.link_external_identity {
                external_identity_store
                    .link_external_identity(identity.clone())
                    .await?;
            }

            identity
        };

        let auth_method = match self.config.provider_kind {
            OidcProviderKind::MicrosoftEntra => AuthMethod::MicrosoftOidc,
            OidcProviderKind::Generic => AuthMethod::Oidc,
        };
        let session = if let Some(assurance) = mapped_claims.assurance {
            SessionContext::for_auth_method(auth_method).with_assurance(assurance)
        } else {
            SessionContext::for_auth_method(auth_method)
        };

        let auth = auth_service
            .issue_session_for_user_with_metadata(
                provisioned_user.user_id,
                provisioned_user.roles,
                provisioned_user.scopes,
                session,
                crate::RefreshableTokenMetadata::default(),
                metadata,
            )
            .await?;

        Ok(OidcLoginResult {
            auth,
            claims: outcome.claims,
            external_identity,
            token_response: outcome.token_response,
            authorization: outcome.authorization,
        })
    }

    /// Exchanges an authorization code using the stored PKCE verifier.
    ///
    /// Client authentication follows
    /// [`OidcProviderConfig::token_endpoint_auth_method`]. A configured
    /// [`crate::ClientJwtSigner`] mints a fresh JWT for this request only.
    #[cfg(test)]
    pub(crate) async fn exchange_code(
        &self,
        code: &str,
        state: &OAuthLoginState,
    ) -> AuthResult<OidcTokenResponse> {
        let discovery = self.discover().await?;
        self.exchange_code_with_discovery(code, state, &discovery)
            .await
    }

    /// Only the callback path calls this, after it consumed the state.
    async fn exchange_code_with_discovery(
        &self,
        code: &str,
        state: &OAuthLoginState,
        discovery: &OidcDiscoveryDocument,
    ) -> AuthResult<OidcTokenResponse> {
        let assertion_audience = match self.config.provider_kind {
            OidcProviderKind::MicrosoftEntra => discovery.token_endpoint.as_str(),
            OidcProviderKind::Generic => discovery.issuer.as_str(),
        };
        let authentication = client_authentication(
            self.config.token_endpoint_auth_method,
            &self.config.client_id,
            self.config.client_secret.as_deref(),
            self.config.client_jwt.as_ref(),
            ClientJwtAudiences {
                assertion: assertion_audience,
                signed_secret: &discovery.token_endpoint,
            },
            self.clock.now(),
        )
        .map_err(|_| {
            AuthError::OidcTokenExchange("client authentication could not be prepared".to_string())
        })?;
        let mut form = ZeroizingPairs::new(vec![
            ("grant_type".to_string(), "authorization_code".to_string()),
            ("code".to_string(), code.to_string()),
            ("redirect_uri".to_string(), state.redirect_uri.clone()),
            ("code_verifier".to_string(), state.code_verifier.clone()),
        ]);
        form.extend_from(authentication.form);

        let response = if authentication.headers.is_empty() {
            self.http_client
                .post_form_json(&discovery.token_endpoint, &form)
                .await
        } else {
            let mut headers = authentication.headers;
            headers.push((ACCEPT_JSON.0.to_string(), ACCEPT_JSON.1.to_string()));
            self.http_client
                .post_form_json_with_headers(&discovery.token_endpoint, &headers, &form)
                .await
        };
        drop(form);
        let mut raw = response.map_err(|_| {
            AuthError::OidcTokenExchange("provider token endpoint request failed".to_string())
        })?;

        if raw.get("error").is_some() {
            zeroize_json(&mut raw);
            return Err(AuthError::OidcTokenExchange(
                "provider token endpoint returned an error".to_string(),
            ));
        }

        let mut token_response = match OidcTokenResponse::deserialize(&raw) {
            Ok(token_response) => token_response,
            Err(_) => {
                zeroize_json(&mut raw);
                return Err(AuthError::OidcTokenExchange(
                    "provider token response was invalid".to_string(),
                ));
            }
        };
        zeroize_json(&mut token_response.raw);
        token_response.raw = raw;
        if token_response
            .expires_in
            .is_some_and(|expires_in| expires_in < 0)
        {
            return Err(AuthError::OidcTokenExchange(
                "provider token response expires_in is invalid".to_string(),
            ));
        }

        Ok(token_response)
    }

    /// Validates an OIDC ID token against discovery, JWKS, audience, issuer, and nonce.
    ///
    /// `exp`, `nbf`, `iat` and `auth_time` are checked against the provider's
    /// clock (see [`Self::new_with_clock`]) with
    /// [`OidcProviderConfig::clock_skew`]. For Microsoft Entra, a signing key
    /// that carries JWKS `issuer` metadata must match the token `iss`, with
    /// `{tenantid}` substituted by the token `tid`.
    pub async fn validate_id_token(
        &self,
        id_token: &str,
        expected_nonce: &str,
    ) -> AuthResult<ValidatedOidcClaims> {
        let discovery = self.discover_cached().await?;
        self.validate_id_token_with_discovery(id_token, expected_nonce, &discovery)
            .await
    }

    async fn validate_id_token_with_discovery(
        &self,
        id_token: &str,
        expected_nonce: &str,
        discovery: &OidcDiscoveryDocument,
    ) -> AuthResult<ValidatedOidcClaims> {
        let header = decode_header(id_token).map_err(|_| {
            AuthError::OidcTokenValidation("ID token header is invalid".to_string())
        })?;
        let kid = header.kid.as_deref().ok_or_else(|| {
            AuthError::OidcTokenValidation("ID token header is missing kid".to_string())
        })?;

        if !self.allowed_id_token_algs.contains(&header.alg) {
            return Err(AuthError::OidcTokenValidation(format!(
                "ID token alg {:?} is not allowed",
                header.alg
            )));
        }

        let jwks = self.jwks_with_uri(&discovery.jwks_uri, false).await?;
        let jwks = if jwks.keys.contains_key(kid) {
            jwks
        } else if let Some(refresh_guard) = self.try_begin_forced_jwks_refresh()? {
            match self.jwks_with_uri(&discovery.jwks_uri, true).await {
                Ok(refreshed) => {
                    refresh_guard.record_success(self.clock.now());
                    refreshed
                }
                Err(error) => {
                    refresh_guard.record_failure(self.clock.now());
                    return Err(error);
                }
            }
        } else {
            return Err(AuthError::OidcTokenValidation("unknown key ID".to_string()));
        };

        let entry = jwks
            .keys
            .get(kid)
            .ok_or_else(|| AuthError::OidcTokenValidation("unknown key ID".to_string()))?;

        validate_cached_jwk_for_header(entry, header.alg)?;

        let decoding_key = entry.decoding_key.as_deref().ok_or_else(|| {
            AuthError::OidcTokenValidation("ID token verification key is invalid".to_string())
        })?;
        let mut validation = Validation::new(header.alg);
        validation.set_audience(std::slice::from_ref(&self.config.client_id));
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub", "iat"]);
        // `exp` and `nbf` are checked in `validate_claims` against the
        // injected clock rather than the system clock.
        validation.validate_exp = false;
        validation.validate_nbf = false;

        let token_data = decode::<RawOidcIdTokenClaims>(id_token, decoding_key, &validation)
            .map_err(|_| {
                AuthError::OidcTokenValidation(
                    "ID token signature, time, or claim types are invalid".to_string(),
                )
            })?;

        self.validate_claims(
            token_data.claims,
            expected_nonce,
            discovery,
            entry.issuer.as_deref(),
        )
    }

    async fn jwks_with_uri(
        &self,
        jwks_uri: &str,
        force_refresh: bool,
    ) -> AuthResult<Arc<CachedJwks>> {
        let now = self.clock.now();
        if !force_refresh
            && let Some(cache) = self
                .jwks_cache
                .lock()
                .map_err(|_| AuthError::OidcDiscovery("JWKS cache lock poisoned".to_string()))?
                .as_ref()
                .cloned()
            && cache.jwks_uri == jwks_uri
            && cache.expires_at > now
        {
            return Ok(cache);
        }

        let raw =
            self.http_client.get_json(jwks_uri).await.map_err(|_| {
                AuthError::OidcDiscovery("provider JWKS request failed".to_string())
            })?;
        let mut key_issuers = jwks_key_issuers(&raw);
        let jwks: JwkSet = serde_json::from_value(raw).map_err(|_| {
            AuthError::OidcDiscovery("provider JWKS response was invalid".to_string())
        })?;
        let mut keys = HashMap::with_capacity(jwks.keys.len());
        for jwk in jwks.keys {
            let Some(kid) = jwk.common.key_id.clone() else {
                continue;
            };
            if let Entry::Vacant(slot) = keys.entry(kid) {
                let issuer = key_issuers.remove(slot.key());
                let decoding_key = DecodingKey::from_jwk(&jwk).ok().map(Arc::new);
                slot.insert(CachedJwkEntry {
                    public_key_use: jwk.common.public_key_use,
                    key_operations: jwk.common.key_operations,
                    key_algorithm: jwk.common.key_algorithm.map(|alg| alg.to_string()),
                    decoding_key,
                    issuer,
                });
            }
        }
        let expires_at = now
            .checked_add(self.config.jwks_cache_ttl)
            .ok_or_else(|| AuthError::OidcDiscovery("JWKS cache expiry overflowed".to_string()))?;
        let cache = Arc::new(CachedJwks {
            jwks_uri: jwks_uri.to_string(),
            keys,
            expires_at,
        });

        *self
            .jwks_cache
            .lock()
            .map_err(|_| AuthError::OidcDiscovery("JWKS cache lock poisoned".to_string()))? =
            Some(Arc::clone(&cache));

        Ok(cache)
    }

    fn try_begin_forced_jwks_refresh(&self) -> AuthResult<Option<ForcedJwksRefreshGuard<'_>>> {
        let now = self.clock.now();
        let mut state = self.forced_jwks_refresh.lock().map_err(|_| {
            AuthError::OidcDiscovery("forced JWKS refresh lock poisoned".to_string())
        })?;
        if state.in_flight {
            return Ok(None);
        }
        if self.config.jwks_forced_refresh_cooldown > time::Duration::ZERO {
            if let Some(last_succeeded) = state.last_succeeded {
                let next = last_succeeded
                    .checked_add(self.config.jwks_forced_refresh_cooldown)
                    .ok_or_else(|| {
                        AuthError::OidcDiscovery(
                            "forced JWKS refresh time arithmetic overflowed".to_string(),
                        )
                    })?;
                if now < next {
                    return Ok(None);
                }
            }
            if let Some(last_failed) = state.last_failed {
                let failure_backoff = FORCED_JWKS_REFRESH_FAILURE_BACKOFF
                    .min(self.config.jwks_forced_refresh_cooldown);
                let next = last_failed.checked_add(failure_backoff).ok_or_else(|| {
                    AuthError::OidcDiscovery(
                        "forced JWKS refresh time arithmetic overflowed".to_string(),
                    )
                })?;
                if now < next {
                    return Ok(None);
                }
            }
        }
        state.in_flight = true;
        Ok(Some(ForcedJwksRefreshGuard {
            state: &self.forced_jwks_refresh,
            completed: false,
        }))
    }

    fn validate_claims(
        &self,
        claims: RawOidcIdTokenClaims,
        expected_nonce: &str,
        discovery: &OidcDiscoveryDocument,
        key_issuer: Option<&str>,
    ) -> AuthResult<ValidatedOidcClaims> {
        let nonce = claims.nonce.clone().ok_or_else(|| {
            AuthError::OidcTokenValidation("ID token is missing nonce".to_string())
        })?;
        if nonce != expected_nonce {
            return Err(AuthError::OidcTokenValidation(
                "ID token nonce does not match authorization state".to_string(),
            ));
        }

        let audiences = claims.aud.clone().into_vec();
        self.validate_audiences(&audiences, claims.azp.as_deref())?;

        if !is_valid_oidc_subject(&claims.sub) {
            return Err(AuthError::OidcTokenValidation(
                "ID token sub is invalid".to_string(),
            ));
        }
        if let Some(tid) = claims.tid.as_deref()
            && !is_valid_tenant_id_claim(tid)
        {
            return Err(AuthError::OidcTokenValidation(
                "ID token tid is invalid".to_string(),
            ));
        }
        if let Some(oid) = claims.oid.as_deref()
            && !is_valid_object_id_claim(oid)
        {
            return Err(AuthError::OidcTokenValidation(
                "ID token oid is invalid".to_string(),
            ));
        }

        let tenant_id = claims.tid.clone();
        if !self.issuer_allowed(&claims.iss, tenant_id.as_deref(), discovery) {
            return Err(AuthError::OidcTokenValidation(
                "ID token issuer is not allowed".to_string(),
            ));
        }

        if matches!(self.config.provider_kind, OidcProviderKind::MicrosoftEntra) {
            let tid = tenant_id.as_deref().ok_or_else(|| {
                AuthError::OidcTokenValidation(
                    "Microsoft Entra ID token is missing tid".to_string(),
                )
            })?;

            if !self.config.allowed_tenants.is_empty()
                && !self
                    .config
                    .allowed_tenants
                    .iter()
                    .any(|allowed| allowed == tid)
            {
                return Err(AuthError::OidcTokenValidation(
                    "Microsoft Entra tenant is not allowed".to_string(),
                ));
            }

            if tid == MICROSOFT_CONSUMER_TENANT_ID && !self.config.allow_consumer_accounts {
                return Err(AuthError::OidcTokenValidation(
                    "Microsoft consumer accounts are not enabled".to_string(),
                ));
            }

            if key_issuer.is_some_and(|key_issuer| {
                !issuer_pattern_matches(key_issuer, &claims.iss, Some(tid))
            }) {
                return Err(AuthError::OidcTokenValidation(
                    "ID token issuer does not match the signing key issuer".to_string(),
                ));
            }
        }

        let now_datetime = self.clock.now();
        let latest = now_datetime
            .checked_add(self.config.clock_skew)
            .ok_or_else(|| {
                AuthError::OidcTokenValidation("OIDC clock-skew arithmetic overflowed".to_string())
            })?;
        let earliest = now_datetime
            .checked_sub(self.config.clock_skew)
            .ok_or_else(|| {
                AuthError::OidcTokenValidation("OIDC clock-skew arithmetic overflowed".to_string())
            })?;
        if claims.exp <= earliest.unix_timestamp() {
            return Err(AuthError::OidcTokenValidation(
                "ID token signature, time, or claim types are invalid".to_string(),
            ));
        }
        if claims.nbf.is_some_and(|nbf| nbf > latest.unix_timestamp()) {
            return Err(AuthError::OidcTokenValidation(
                "ID token signature, time, or claim types are invalid".to_string(),
            ));
        }
        if claims.iat > latest.unix_timestamp() {
            return Err(AuthError::OidcTokenValidation(
                "ID token iat is in the future".to_string(),
            ));
        }

        if claims.auth_time.is_some_and(|auth_time| auth_time < 0) {
            return Err(AuthError::OidcTokenValidation(
                "ID token auth_time must be a non-negative timestamp".to_string(),
            ));
        }
        if claims
            .auth_time
            .is_some_and(|auth_time| auth_time > latest.unix_timestamp())
        {
            return Err(AuthError::OidcTokenValidation(
                "ID token auth_time is in the future".to_string(),
            ));
        }
        let normalized_assurance = crate::SessionAssurance::new(
            unix_timestamp_to_datetime(claims.auth_time.unwrap_or(claims.iat))?,
            claims.amr.clone().unwrap_or_default(),
            claims.acr.clone(),
            None,
            crate::MfaAcceptance::Unsatisfied,
        )
        .map_err(|error| AuthError::OidcTokenValidation(error.to_string()))?;
        let normalized_amr = claims.amr.as_ref().map(|_| normalized_assurance.methods);
        if let Some(acrs) = &claims.acrs {
            crate::oidc_authorization::validate_acrs(acrs)?;
        }

        let external_subject = stable_external_subject(
            &self.config.provider_kind,
            &claims.iss,
            &claims.sub,
            tenant_id.as_deref(),
            claims.oid.as_deref(),
        );

        let raw = serde_json::to_value(&claims).map_err(|_| {
            AuthError::OidcTokenValidation("validated ID token claims were invalid".to_string())
        })?;
        Ok(ValidatedOidcClaims {
            provider_name: self.config.provider_name.clone(),
            issuer: claims.iss,
            audiences,
            subject: claims.sub,
            external_subject,
            expires_at: unix_timestamp_to_datetime(claims.exp)?,
            not_before: claims.nbf.map(unix_timestamp_to_datetime).transpose()?,
            issued_at: unix_timestamp_to_datetime(claims.iat)?,
            auth_time: claims
                .auth_time
                .map(unix_timestamp_to_datetime)
                .transpose()?,
            amr: normalized_amr,
            acr: normalized_assurance.acr,
            acrs: claims.acrs,
            nonce,
            tenant_id,
            object_id: claims.oid,
            email_verified: claims
                .extra
                .get("email_verified")
                .and_then(parse_email_verified),
            email: claims
                .email
                .filter(|email| email.len() <= crate::MAX_OAUTH2_EMAIL_LENGTH),
            name: claims
                .name
                .filter(|name| name.len() <= crate::MAX_OAUTH2_NAME_LENGTH),
            preferred_username: claims
                .preferred_username
                .filter(|username| username.len() <= crate::MAX_OAUTH2_NAME_LENGTH),
            roles: claims.roles,
            groups: claims.groups,
            raw,
        })
    }

    fn enforce_authorization_policy(
        &self,
        policy: Option<&OidcAuthorizationPolicy>,
        claims: &ValidatedOidcClaims,
        now: OffsetDateTime,
    ) -> AuthResult<OidcAuthorizationOutcome> {
        let Some(policy) = policy else {
            return Ok(OidcAuthorizationOutcome {
                policy: None,
                enforced_auth_time: None,
                matched_acr: None,
                matched_acrs: None,
            });
        };

        let requires_auth_time = policy.max_age_seconds().is_some() || policy.essential_auth_time();
        let enforced_auth_time = if requires_auth_time {
            let auth_time = claims.auth_time.ok_or_else(|| {
                AuthError::OidcTokenValidation(
                    "bound authorization requires ID token auth_time".to_string(),
                )
            })?;
            let latest = now.checked_add(self.config.clock_skew).ok_or_else(|| {
                AuthError::OidcTokenValidation(
                    "bound authorization future-skew arithmetic overflowed".to_string(),
                )
            })?;
            if auth_time.unix_timestamp() > latest.unix_timestamp() {
                return Err(AuthError::OidcTokenValidation(
                    "bound authorization auth_time is in the future".to_string(),
                ));
            }
            if let Some(max_age) = policy.max_age_seconds() {
                let max_age = i64::try_from(max_age).map_err(|_| {
                    AuthError::OidcTokenValidation(
                        "bound authorization max_age is invalid".to_string(),
                    )
                })?;
                let oldest = now
                    .checked_sub(time::Duration::seconds(max_age))
                    .and_then(|value| value.checked_sub(self.config.clock_skew))
                    .ok_or_else(|| {
                        AuthError::OidcTokenValidation(
                            "bound authorization max-age arithmetic overflowed".to_string(),
                        )
                    })?;
                if auth_time.unix_timestamp() < oldest.unix_timestamp() {
                    return Err(AuthError::OidcTokenValidation(
                        "bound authorization auth_time is too old".to_string(),
                    ));
                }
            }
            Some(auth_time)
        } else {
            None
        };

        let matched_acr = if policy.essential_acr_values().is_empty() {
            None
        } else {
            let acr = claims.acr.as_ref().ok_or_else(|| {
                AuthError::OidcTokenValidation(
                    "bound authorization requires the standard acr claim".to_string(),
                )
            })?;
            if !policy
                .essential_acr_values()
                .iter()
                .any(|allowed| allowed == acr)
            {
                return Err(AuthError::OidcTokenValidation(
                    "bound authorization standard acr did not match".to_string(),
                ));
            }
            Some(acr.clone())
        };

        let matched_acrs = if let Some(required) = policy.essential_acrs_value() {
            let acrs = claims.acrs.as_ref().ok_or_else(|| {
                AuthError::OidcTokenValidation(
                    "bound authorization requires the acrs claim".to_string(),
                )
            })?;
            if !acrs.iter().any(|returned| returned == required) {
                return Err(AuthError::OidcTokenValidation(
                    "bound authorization acrs did not match".to_string(),
                ));
            }
            Some(required.to_string())
        } else {
            None
        };

        Ok(OidcAuthorizationOutcome {
            policy: Some(policy.clone()),
            enforced_auth_time,
            matched_acr,
            matched_acrs,
        })
    }

    fn validate_audiences(&self, audiences: &[String], azp: Option<&str>) -> AuthResult<()> {
        if let Some(authorized_party) = azp
            && authorized_party != self.config.client_id
        {
            return Err(AuthError::OidcTokenValidation(
                "ID token azp does not match client_id".to_string(),
            ));
        }

        if audiences.len() <= 1 {
            return Ok(());
        }

        if azp != Some(self.config.client_id.as_str()) {
            return Err(AuthError::OidcTokenValidation(
                "multi-audience ID token is missing matching azp".to_string(),
            ));
        }

        if audiences.iter().any(|audience| {
            audience != &self.config.client_id
                && !self
                    .config
                    .allowed_additional_audiences
                    .iter()
                    .any(|allowed| allowed == audience)
        }) {
            return Err(AuthError::OidcTokenValidation(
                "ID token contains an untrusted audience".to_string(),
            ));
        }

        Ok(())
    }

    fn issuer_allowed(
        &self,
        issuer: &str,
        tenant_id: Option<&str>,
        discovery: &OidcDiscoveryDocument,
    ) -> bool {
        if !self.config.allowed_issuers.is_empty() {
            return self
                .config
                .allowed_issuers
                .iter()
                .any(|allowed| issuer_pattern_matches(allowed, issuer, tenant_id));
        }

        !discovery.issuer.is_empty() && issuer_pattern_matches(&discovery.issuer, issuer, tenant_id)
    }
}

#[derive(Clone)]
struct CachedDiscovery {
    document: Arc<OidcDiscoveryDocument>,
    expires_at: OffsetDateTime,
}

struct CachedJwkEntry {
    public_key_use: Option<PublicKeyUse>,
    key_operations: Option<Vec<KeyOperations>>,
    key_algorithm: Option<String>,
    decoding_key: Option<Arc<DecodingKey>>,
    /// Per-key `issuer` metadata (Microsoft Entra), keyed by the first key
    /// with each `kid`, matching [`JwkSet::find`].
    issuer: Option<String>,
}

struct CachedJwks {
    jwks_uri: String,
    keys: HashMap<String, CachedJwkEntry>,
    expires_at: OffsetDateTime,
}

#[derive(Default)]
struct ForcedJwksRefreshState {
    in_flight: bool,
    last_succeeded: Option<OffsetDateTime>,
    last_failed: Option<OffsetDateTime>,
}

struct ForcedJwksRefreshGuard<'a> {
    state: &'a Mutex<ForcedJwksRefreshState>,
    completed: bool,
}

impl ForcedJwksRefreshGuard<'_> {
    fn record_success(mut self, now: OffsetDateTime) {
        self.completed = true;
        if let Ok(mut state) = self.state.lock() {
            state.in_flight = false;
            state.last_succeeded = Some(now);
            state.last_failed = None;
        }
    }

    fn record_failure(mut self, now: OffsetDateTime) {
        self.completed = true;
        if let Ok(mut state) = self.state.lock() {
            state.in_flight = false;
            state.last_failed = Some(now);
        }
    }
}

impl Drop for ForcedJwksRefreshGuard<'_> {
    fn drop(&mut self) {
        if !self.completed
            && let Ok(mut state) = self.state.lock()
        {
            state.in_flight = false;
        }
    }
}

fn jwks_key_issuers(raw: &JsonValue) -> HashMap<String, String> {
    let mut issuers = HashMap::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for key in raw
        .get("keys")
        .and_then(JsonValue::as_array)
        .into_iter()
        .flatten()
    {
        let Some(kid) = key.get("kid").and_then(JsonValue::as_str) else {
            continue;
        };
        if !seen.insert(kid) {
            continue;
        }
        if let Some(issuer) = key.get("issuer").and_then(JsonValue::as_str) {
            issuers.insert(kid.to_string(), issuer.to_string());
        }
    }
    issuers
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawOidcIdTokenClaims {
    iss: String,
    aud: OneOrMany,
    sub: String,
    exp: i64,
    nbf: Option<i64>,
    iat: i64,
    auth_time: Option<i64>,
    amr: Option<Vec<String>>,
    acr: Option<String>,
    acrs: Option<Vec<String>>,
    nonce: Option<String>,
    azp: Option<String>,
    tid: Option<String>,
    oid: Option<String>,
    email: Option<String>,
    name: Option<String>,
    preferred_username: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    roles: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    groups: Vec<String>,
    #[serde(flatten)]
    extra: HashMap<String, JsonValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn into_vec(self) -> Vec<String> {
        match self {
            OneOrMany::One(value) => vec![value],
            OneOrMany::Many(values) => values,
        }
    }
}

/// Generates a random PKCE verifier and S256 challenge.
pub fn generate_pkce_pair() -> PkcePair {
    let mut bytes = Zeroizing::new([0u8; 32]);
    fill_os_random(bytes.as_mut_slice());
    let code_verifier = URL_SAFE_NO_PAD.encode(bytes.as_slice());
    let code_challenge = pkce_s256_challenge(&code_verifier);
    PkcePair {
        code_verifier,
        code_challenge,
    }
}

/// Computes the PKCE S256 challenge for a verifier.
pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Generates a random OAuth state value.
pub fn generate_oauth_state() -> String {
    generate_urlsafe_secret()
}

/// Generates a random OIDC nonce value.
pub fn generate_oidc_nonce() -> String {
    generate_urlsafe_secret()
}

/// Hashes an OAuth state value for storage.
pub fn hash_oauth_state(state: &str) -> String {
    let digest = Sha256::digest(state.as_bytes());
    crate::util::encode_hex(digest)
}

/// Selects the stable external subject used for account linking.
///
/// Microsoft Entra work/school accounts prefer `tenant_id:object_id`. Generic
/// OIDC and Microsoft tokens without an object ID fall back to `issuer:subject`.
pub fn stable_external_subject(
    provider_kind: &OidcProviderKind,
    issuer: &str,
    subject: &str,
    tenant_id: Option<&str>,
    object_id: Option<&str>,
) -> String {
    match provider_kind {
        OidcProviderKind::MicrosoftEntra => {
            if let (Some(tenant_id), Some(object_id)) = (
                tenant_id.filter(|value| !value.trim().is_empty()),
                object_id.filter(|value| !value.trim().is_empty()),
            ) {
                return format!("{tenant_id}:{object_id}");
            }
            format!("{issuer}:{subject}")
        }
        OidcProviderKind::Generic => format!("{issuer}:{subject}"),
    }
}

fn validate_cached_jwk_for_header(entry: &CachedJwkEntry, alg: Algorithm) -> AuthResult<()> {
    if let Some(public_key_use) = &entry.public_key_use
        && public_key_use != &PublicKeyUse::Signature
    {
        return Err(AuthError::OidcTokenValidation(
            "JWK is not marked for signature verification".to_string(),
        ));
    }

    if let Some(key_operations) = &entry.key_operations
        && !key_operations.iter().any(|op| op == &KeyOperations::Verify)
    {
        return Err(AuthError::OidcTokenValidation(
            "JWK is not marked for verify operations".to_string(),
        ));
    }

    if let Some(key_alg) = &entry.key_algorithm
        && !algorithm_matches(key_alg, alg)
    {
        return Err(AuthError::OidcTokenValidation(
            "JWK alg does not match ID token header alg".to_string(),
        ));
    }

    Ok(())
}

fn algorithm_matches(key_alg: &str, alg: Algorithm) -> bool {
    match alg {
        Algorithm::HS256 => key_alg == "HS256",
        Algorithm::HS384 => key_alg == "HS384",
        Algorithm::HS512 => key_alg == "HS512",
        Algorithm::ES256 => key_alg == "ES256",
        Algorithm::ES384 => key_alg == "ES384",
        Algorithm::RS256 => key_alg == "RS256",
        Algorithm::RS384 => key_alg == "RS384",
        Algorithm::RS512 => key_alg == "RS512",
        Algorithm::PS256 => key_alg == "PS256",
        Algorithm::PS384 => key_alg == "PS384",
        Algorithm::PS512 => key_alg == "PS512",
        Algorithm::EdDSA => key_alg == "EdDSA",
        _ => key_alg == format!("{alg:?}"),
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn is_valid_oidc_subject(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= crate::MAX_OAUTH2_SUBJECT_LENGTH
        && !value.chars().any(char::is_control)
}

fn is_valid_tenant_id_claim(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= crate::MAX_OAUTH2_SUBJECT_LENGTH
        && value != "."
        && value != ".."
        && !value.chars().any(|character| {
            character.is_whitespace()
                || character.is_control()
                || matches!(character, '/' | '?' | '#' | '{' | '}' | ':')
        })
}

fn is_valid_object_id_claim(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= crate::MAX_OAUTH2_SUBJECT_LENGTH
        && !value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}

fn issuer_pattern_matches(pattern: &str, issuer: &str, tenant_id: Option<&str>) -> bool {
    let has_placeholder = pattern.contains("{tenantid}") || pattern.contains("{tid}");
    if !has_placeholder {
        return !pattern.is_empty() && pattern == issuer;
    }

    let Some(tenant_id) = tenant_id.filter(|tid| is_valid_tenant_id_claim(tid)) else {
        return false;
    };
    let Some((prefix, suffix)) = pattern
        .split_once("{tenantid}")
        .or_else(|| pattern.split_once("{tid}"))
    else {
        return false;
    };
    if prefix.contains("{tenantid}")
        || prefix.contains("{tid}")
        || suffix.contains("{tenantid}")
        || suffix.contains("{tid}")
    {
        return false;
    }

    issuer.len() == prefix.len() + tenant_id.len() + suffix.len()
        && issuer.starts_with(prefix)
        && issuer.ends_with(suffix)
        && &issuer[prefix.len()..prefix.len() + tenant_id.len()] == tenant_id
}

/// Whether `value` equals `pattern`, where a `{tenantid}` placeholder in
/// `pattern` stands for one non-empty path segment.
fn issuer_template_matches(pattern: &str, value: &str) -> bool {
    let Some((prefix, suffix)) = pattern.split_once("{tenantid}") else {
        return !pattern.is_empty() && pattern == value;
    };
    if suffix.contains("{tenantid}") {
        return false;
    }
    value.len() > prefix.len() + suffix.len()
        && value.starts_with(prefix)
        && value.ends_with(suffix)
        && is_valid_tenant_id_claim(&value[prefix.len()..value.len() - suffix.len()])
}

/// Creates the browser-binding secret and its stored hash.
pub(crate) fn new_browser_binding(mode: OAuthBrowserBinding) -> (Option<String>, Option<String>) {
    if !mode.is_required() {
        return (None, None);
    }
    let binding = generate_urlsafe_secret();
    let hash = hash_oauth_state(&binding);
    (Some(binding), Some(hash))
}

/// Checks a callback's browser binding against its consumed state.
///
/// A state that carries a hash always requires the matching value. A state
/// without one is accepted only when the provider opted out.
pub(crate) fn verify_browser_binding(
    mode: OAuthBrowserBinding,
    stored_hash: Option<&str>,
    presented: Option<&str>,
) -> AuthResult<()> {
    match (stored_hash, presented) {
        (Some(stored_hash), Some(presented)) => {
            let presented_hash = hash_oauth_state(presented);
            if bool::from(presented_hash.as_bytes().ct_eq(stored_hash.as_bytes())) {
                Ok(())
            } else {
                Err(AuthError::InvalidOAuthState)
            }
        }
        (Some(_), None) => Err(AuthError::InvalidOAuthState),
        (None, _) if mode.is_required() => Err(AuthError::InvalidOAuthState),
        (None, _) => Ok(()),
    }
}

/// Overwrites provider tokens and every string in their raw response.
pub(crate) fn zeroize_provider_tokens<'a>(
    tokens: impl IntoIterator<Item = Option<&'a mut String>>,
    raw: &mut JsonValue,
) {
    for token in tokens.into_iter().flatten() {
        token.zeroize();
    }
    zeroize_json(raw);
}

/// Overwrites every string (keys and values) in a JSON value.
pub(crate) fn zeroize_json(value: &mut JsonValue) {
    match value {
        JsonValue::String(text) => text.zeroize(),
        JsonValue::Array(values) => values.iter_mut().for_each(zeroize_json),
        JsonValue::Object(map) => {
            for (_, value) in map.iter_mut() {
                zeroize_json(value);
            }
            let entries = std::mem::take(map);
            for (mut key, _) in entries {
                key.zeroize();
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
    }
}

fn unix_timestamp_to_datetime(timestamp: i64) -> AuthResult<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(timestamp).map_err(|_| {
        AuthError::OidcTokenValidation("ID token timestamp is outside supported bounds".to_string())
    })
}

/// Parses an `email_verified` value: a JSON boolean or the exact strings
/// `"true"` / `"false"`. Anything else is `None`.
pub(crate) fn parse_email_verified(value: &JsonValue) -> Option<bool> {
    match value {
        JsonValue::Bool(verified) => Some(*verified),
        JsonValue::String(verified) if verified == "true" => Some(true),
        JsonValue::String(verified) if verified == "false" => Some(false),
        _ => None,
    }
}

fn generate_urlsafe_secret() -> String {
    let mut bytes = Zeroizing::new([0u8; 48]);
    fill_os_random(bytes.as_mut_slice());
    URL_SAFE_NO_PAD.encode(bytes.as_slice())
}

/// Longest accepted OAuth state lifetime (one hour) for
/// [`OidcProviderConfig::state_ttl`] and [`crate::OAuth2ProviderConfig::state_ttl`].
pub const MAX_OAUTH_STATE_TTL_SECONDS: i64 = 3_600;

#[derive(Clone, Copy, PartialEq, Eq)]
enum EndpointScheme {
    Https,
    LoopbackHttp,
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

fn classify_secure_endpoint_url(value: &str) -> Option<EndpointScheme> {
    if value.chars().any(|character| {
        character.is_whitespace() || character.is_control() || matches!(character, '\\' | '#')
    }) {
        return None;
    }
    let (scheme, remainder) = value.split_once("://")?;
    let authority = remainder
        .split(['/', '?'])
        .next()
        .filter(|authority| !authority.is_empty() && !authority.contains('@'))?;
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, rest) = bracketed.split_once(']')?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if !rest.is_empty() && !rest.strip_prefix(':').is_some_and(is_valid_port) {
            return None;
        }
        host
    } else {
        let host = if let Some((host, port)) = authority.split_once(':') {
            if !is_valid_port(port) {
                return None;
            }
            host
        } else {
            authority
        };
        if host.is_empty() || host.contains(['[', ']']) {
            return None;
        }
        host
    };
    if scheme.eq_ignore_ascii_case("https") {
        return Some(EndpointScheme::Https);
    }
    if scheme.eq_ignore_ascii_case("http")
        && (host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1")
    {
        return Some(EndpointScheme::LoopbackHttp);
    }
    None
}

/// Whether `value` is an absolute `https://` URL, or an `http://` URL on a
/// loopback host (`localhost`, `127.0.0.1`, `[::1]`) for development and tests.
/// User information in the authority, fragments, backslashes, whitespace and
/// control characters are refused.
pub(crate) fn is_secure_endpoint_url(value: &str) -> bool {
    classify_secure_endpoint_url(value).is_some()
}

/// Whether `value` is an absolute `https://` endpoint URL without user
/// information, fragments, backslashes, whitespace or control characters.
pub(crate) fn is_https_endpoint_url(value: &str) -> bool {
    classify_secure_endpoint_url(value) == Some(EndpointScheme::Https)
}

/// Whether `value` is an acceptable redirect URI: a secure endpoint URL
/// without a fragment (RFC 6749 section 3.1.2).
pub(crate) fn is_valid_redirect_uri(value: &str) -> bool {
    is_secure_endpoint_url(value) && !value.contains('#')
}

/// Validates OAuth/OIDC scope tokens, rejecting empty, whitespace, or
/// control-character-bearing elements.
pub(crate) fn validate_oauth_scopes(
    prefix: &str,
    field: &str,
    scopes: &[String],
) -> AuthResult<()> {
    if scopes.iter().any(|scope| {
        scope.is_empty()
            || scope
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
    }) {
        return Err(AuthError::InvalidConfiguration(format!(
            "{prefix} {field} must be non-empty tokens without whitespace or control characters"
        )));
    }
    Ok(())
}

pub(crate) fn ensure_no_reserved_authorization_parameters(endpoint: &str) -> AuthResult<()> {
    const RESERVED: &[&str] = &[
        "client_id",
        "redirect_uri",
        "response_type",
        "response_mode",
        "scope",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
        "prompt",
        "max_age",
        "acr_values",
        "claims",
    ];

    let query = endpoint
        .split_once('?')
        .map(|(_, remainder)| remainder.split('#').next().unwrap_or_default());
    if query.is_some_and(|query| {
        query.split('&').any(|pair| {
            let encoded_key = pair.split_once('=').map_or(pair, |(key, _)| key);
            let key = percent_decode_str(encoded_key).decode_utf8_lossy();
            RESERVED.contains(&key.as_ref())
        })
    }) {
        return Err(AuthError::InvalidOidcAuthorizationOptions(
            "authorization endpoint contains a reserved query parameter".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn append_query(base_url: &str, params: &[(String, String)]) -> String {
    let separator = if base_url.contains('?') { '&' } else { '?' };
    let query = params
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                utf8_percent_encode(key, QUERY_ENCODE_SET),
                utf8_percent_encode(value, QUERY_ENCODE_SET)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    format!("{base_url}{separator}{query}")
}
