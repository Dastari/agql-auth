mod claims;
mod discovery;
mod entra;
mod jwks;

use std::fmt;
use std::sync::{Arc, Mutex};

use jsonwebtoken::Algorithm;
use serde::Deserialize;
use serde_json::Value as JsonValue;

use crate::client_auth::{ClientJwtAudiences, TokenEndpointAuthMethod};
use crate::clock::{Clock, SystemClock};
use crate::config::{ClientMetadata, OAuthResponseMode, OidcProviderConfig, OidcProviderKind};
use crate::models::{
    OAuthCallbackInput, OAuthLoginState, OidcAuthorizationRequest, OidcLoginResult,
    OidcTokenResponse, ValidatedOidcClaims,
};
use crate::oauth_flow::{
    CallbackFlowKind, ExternalIdentitySpec, TokenExchangeParams, append_query,
    complete_external_login, consume_and_validate_callback_state, create_and_store_oauth_state,
    ensure_no_reserved_authorization_parameters, exchange_authorization_code, zeroize_json,
};
use crate::service::AuthService;
use crate::session::AuthMethod;
use crate::stores::{ExternalIdentityStore, OAuthStateStore, RefreshTokenStore, UserStore};
use crate::{AuthError, AuthResult};
use crate::{OidcAuthorizationOptions, OidcAuthorizationOutcome, OidcAuthorizationPolicy};

use self::discovery::{CachedDiscovery, issuer_template_matches};
use self::jwks::{CachedJwks, ForcedJwksRefreshState};

pub use self::claims::{
    ClaimsMapper, ExternalUserProvisioner, MappedClaims, NoopClaimsMapper, ProvisionedExternalUser,
};
pub use self::discovery::OidcDiscoveryDocument;
pub(crate) use self::entra::MICROSOFT_CONSUMER_TENANT_ID;
pub use self::entra::{MicrosoftClaimsMapper, stable_external_subject};
pub use crate::oauth_flow::{
    MAX_OAUTH_STATE_TTL_SECONDS, OAuthHttpClient, PkcePair, generate_oauth_state,
    generate_oidc_nonce, generate_pkce_pair, hash_oauth_state, pkce_s256_challenge,
};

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

/// Host dependencies and request context for [`OidcProvider::login_with_callback`].
#[non_exhaustive]
pub struct OidcLoginCallbackContext<'a, U, R> {
    /// Local authentication service used to verify the local user and issue a session.
    pub auth_service: &'a AuthService<U, R>,
    /// One-time OAuth state store.
    pub state_store: &'a dyn OAuthStateStore,
    /// Store for stable external-identity links.
    pub external_identity_store: &'a dyn ExternalIdentityStore,
    /// Host provisioner resolving or linking the local user.
    pub provisioner: &'a dyn ExternalUserProvisioner,
    /// Mapper deriving local roles, scopes, and optional assurance from ID-token claims.
    pub claims_mapper: &'a dyn ClaimsMapper,
    /// Authorization response mode in which the callback was delivered.
    /// Defaults to [`OAuthResponseMode::Query`].
    pub delivered_mode: OAuthResponseMode,
    /// Client IP and user-agent metadata for the issued session.
    pub client_metadata: ClientMetadata,
}

impl<'a, U, R> OidcLoginCallbackContext<'a, U, R> {
    /// Creates an OIDC callback login context with [`OAuthResponseMode::Query`]
    /// and empty client metadata.
    pub fn new(
        auth_service: &'a AuthService<U, R>,
        state_store: &'a dyn OAuthStateStore,
        external_identity_store: &'a dyn ExternalIdentityStore,
        provisioner: &'a dyn ExternalUserProvisioner,
        claims_mapper: &'a dyn ClaimsMapper,
    ) -> Self {
        Self {
            auth_service,
            state_store,
            external_identity_store,
            provisioner,
            claims_mapper,
            delivered_mode: OAuthResponseMode::Query,
            client_metadata: ClientMetadata::default(),
        }
    }

    /// Sets the HTTP response mode in which the callback was delivered
    /// (for example [`OAuthResponseMode::FormPost`]).
    #[must_use]
    pub fn with_delivered_mode(mut self, delivered_mode: OAuthResponseMode) -> Self {
        self.delivered_mode = delivered_mode;
        self
    }

    /// Sets client IP and user-agent metadata for the issued session.
    #[must_use]
    pub fn with_client_metadata(mut self, client_metadata: ClientMetadata) -> Self {
        self.client_metadata = client_metadata;
        self
    }
}

impl<U, R> fmt::Debug for OidcLoginCallbackContext<'_, U, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcLoginCallbackContext")
            .field("delivered_mode", &self.delivered_mode)
            .field("client_metadata", &self.client_metadata)
            .finish_non_exhaustive()
    }
}

/// OIDC provider client for discovery, authorization, token exchange, and validation.
#[derive(Clone)]
pub struct OidcProvider {
    config: OidcProviderConfig,
    allowed_id_token_algs: Vec<Algorithm>,
    http_client: Arc<dyn OAuthHttpClient>,
    discovery_cache: Arc<Mutex<Option<CachedDiscovery>>>,
    jwks_cache: Arc<Mutex<Option<Arc<CachedJwks>>>>,
    forced_jwks_refresh: Arc<Mutex<ForcedJwksRefreshState>>,
    clock: Arc<dyn Clock>,
}

impl OidcProvider {
    /// Creates a provider from validated OIDC configuration and a host HTTP client.
    pub fn new(
        config: OidcProviderConfig,
        http_client: Arc<dyn OAuthHttpClient>,
    ) -> AuthResult<Self> {
        Self::new_with_clock(config, http_client, Arc::new(SystemClock))
    }

    /// Creates a provider with an injected clock for deterministic state,
    /// `auth_time`, max-age, skew, and cache-boundary behavior.
    pub fn new_with_clock(
        config: OidcProviderConfig,
        http_client: Arc<dyn OAuthHttpClient>,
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

    /// Creates an authorization URL and stores one-time state.
    ///
    /// The generated request always includes PKCE and nonce. With the default
    /// [`crate::OAuthBrowserBinding::Required`], set
    /// [`OidcAuthorizationRequest::browser_binding`] as a cookie on the
    /// browser before redirecting it, and pass it back with
    /// [`OAuthCallbackInput::with_browser_binding`].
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
        let nonce = generate_oidc_nonce();
        let scopes = self.config.scopes();
        let scope = scopes.join(" ");
        let created = create_and_store_oauth_state(
            state_store,
            &self.config.provider_name,
            nonce.clone(),
            &self.config.redirect_uri,
            scopes,
            authorization_policy.clone(),
            self.config.response_mode,
            self.config.browser_binding,
            self.clock.now(),
            self.config.state_ttl,
            "OIDC state expiry overflowed",
        )
        .await?;

        let mut params = vec![
            ("client_id".to_string(), self.config.client_id.clone()),
            ("redirect_uri".to_string(), self.config.redirect_uri.clone()),
            ("response_type".to_string(), "code".to_string()),
            (
                "response_mode".to_string(),
                self.config.response_mode.as_str().to_string(),
            ),
            ("scope".to_string(), scope),
            ("state".to_string(), created.state.clone()),
            ("nonce".to_string(), nonce.clone()),
            (
                "code_challenge".to_string(),
                created.pkce.code_challenge.clone(),
            ),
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
            state: created.state,
            nonce,
            code_challenge: created.pkce.code_challenge,
            browser_binding: created.browser_binding,
            authorization_policy,
            expires_at: created.expires_at,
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
        input: OAuthCallbackInput,
    ) -> AuthResult<OidcCallbackOutcome>
    where
        S: OAuthStateStore + ?Sized,
    {
        self.handle_callback_in_mode(state_store, input, OAuthResponseMode::Query)
            .await
    }

    /// Handles a callback delivered in `delivered_mode`.
    ///
    /// For [`OAuthResponseMode::FormPost`], the host parses `code`, `state`,
    /// `iss`, `error` and `error_description` from the `POST` form body into
    /// [`OAuthCallbackInput`]. A delivery mode other than the configured mode is
    /// refused before the state is consumed; a consumed state bound to another
    /// mode is refused too.
    ///
    /// An error callback (`input.error.is_some()`) returns
    /// [`AuthError::OAuthProviderError`] without consuming state.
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
        input: OAuthCallbackInput,
        delivered_mode: OAuthResponseMode,
    ) -> AuthResult<OidcCallbackOutcome>
    where
        S: OAuthStateStore + ?Sized,
    {
        let consumed = consume_and_validate_callback_state(
            state_store,
            CallbackFlowKind::Oidc,
            &self.config.provider_name,
            self.config.response_mode,
            delivered_mode,
            self.config.browser_binding,
            self.clock.now(),
            input,
        )
        .await?;

        if let Some(policy) = &consumed.state.authorization_policy {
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
        match consumed.iss.as_deref() {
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
            .exchange_code_with_discovery(&consumed.code, &consumed.state, &discovery)
            .await?;
        let claims = self
            .validate_id_token_with_discovery(
                &token_response.id_token,
                &consumed.state.nonce,
                &discovery,
            )
            .await?;
        if consumed
            .iss
            .as_deref()
            .is_some_and(|iss| iss != claims.issuer)
        {
            return Err(AuthError::OidcCallback(
                "authorization response iss does not match the ID token".to_string(),
            ));
        }
        let authorization = self.enforce_authorization_policy(
            consumed.state.authorization_policy.as_ref(),
            &claims,
            self.clock.now(),
        )?;

        Ok(OidcCallbackOutcome {
            state: consumed.state,
            token_response,
            claims,
            authorization,
        })
    }

    /// Completes an OIDC login from a provider callback and issues a local
    /// `agql-auth` session.
    ///
    /// This method validates the provider callback (respecting
    /// [`OidcLoginCallbackContext::delivered_mode`], which defaults to
    /// [`OAuthResponseMode::Query`]), resolves or links a local user through
    /// host extension points, and returns an [`OidcLoginResult`].
    ///
    /// After provisioning, the local user is re-read from the
    /// [`AuthService`]'s [`UserStore`]: a disabled user is refused with
    /// [`AuthError::UserDisabled`] and a missing user with
    /// [`AuthError::ExternalLoginRejected`], before any identity is linked or
    /// updated and before a session is issued.
    pub async fn login_with_callback<U, R>(
        &self,
        context: OidcLoginCallbackContext<'_, U, R>,
        input: OAuthCallbackInput,
    ) -> AuthResult<OidcLoginResult>
    where
        U: UserStore + 'static,
        R: RefreshTokenStore + 'static,
    {
        let OidcLoginCallbackContext {
            auth_service,
            state_store,
            external_identity_store,
            provisioner,
            claims_mapper,
            delivered_mode,
            client_metadata,
        } = context;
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

        let auth_method = match self.config.provider_kind {
            OidcProviderKind::MicrosoftEntra => AuthMethod::MicrosoftOidc,
            OidcProviderKind::Generic => AuthMethod::Oidc,
        };
        let identity_spec = ExternalIdentitySpec {
            provider_name: outcome.claims.provider_name.clone(),
            external_subject: outcome.claims.external_subject.clone(),
            issuer: outcome.claims.issuer.clone(),
            tenant_id: outcome.claims.tenant_id.clone(),
            provider_user_id: outcome
                .claims
                .object_id
                .clone()
                .or_else(|| Some(outcome.claims.subject.clone())),
            claims_snapshot: outcome.claims.raw.clone(),
        };
        let (auth, external_identity) = complete_external_login(
            auth_service,
            external_identity_store,
            existing_identity,
            provisioned_user,
            identity_spec,
            auth_method,
            mapped_claims.assurance,
            client_metadata,
            now,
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
        let mut raw = exchange_authorization_code(
            self.http_client.as_ref(),
            TokenExchangeParams {
                token_endpoint: &discovery.token_endpoint,
                auth_method: self.config.token_endpoint_auth_method,
                client_id: &self.config.client_id,
                client_secret: self.config.client_secret.as_deref(),
                client_jwt: self.config.client_jwt.as_ref(),
                jwt_audiences: ClientJwtAudiences {
                    assertion: assertion_audience,
                    signed_secret: &discovery.token_endpoint,
                },
                code,
                state,
                now: self.clock.now(),
                always_send_accept_header: false,
            },
            AuthError::OidcTokenExchange,
        )
        .await?;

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
}
