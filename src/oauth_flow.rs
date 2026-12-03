//! Shared OAuth 2.0 / OIDC authorization-code, PKCE, state, token-exchange,
//! and external-identity linking primitives.

use std::fmt;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};
use zeroize::{Zeroize, Zeroizing};

use crate::assurance::SessionAssurance;
use crate::client_auth::{
    ClientJwtAudiences, ClientJwtSigner, TokenEndpointAuthMethod, ZeroizingPairs,
    client_authentication,
};
use crate::config::{ClientMetadata, OAuthBrowserBinding, OAuthResponseMode};
use crate::models::{AuthPayload, ExternalIdentity, OAuthCallbackInput, OAuthLoginState};
use crate::oidc_authorization::OidcAuthorizationPolicy;
use crate::service::{AuthService, SessionIssueRequest};
use crate::session::{AuthMethod, SessionContext};
use crate::stores::{ExternalIdentityStore, OAuthStateStore, RefreshTokenStore, UserStore};
use crate::util::{encode_hex, fill_os_random};
use crate::{AuthError, AuthResult};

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

pub(crate) const ACCEPT_JSON: (&str, &str) = ("Accept", "application/json");

/// Longest accepted provider subject, in bytes.
pub const MAX_OAUTH2_SUBJECT_LENGTH: usize = 255;

/// Longest kept profile email, in bytes. Longer values are treated as absent
/// (also for OIDC `email`).
pub const MAX_OAUTH2_EMAIL_LENGTH: usize = 320;

/// Longest kept profile display name, in bytes. Longer values are treated as
/// absent (also for OIDC `name` and `preferred_username`).
pub const MAX_OAUTH2_NAME_LENGTH: usize = 512;

/// Local user resolution returned by an external user provisioner.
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
}

/// Longest accepted OAuth state lifetime (one hour) for
/// `OidcProviderConfig::state_ttl` and `OAuth2ProviderConfig::state_ttl`.
pub const MAX_OAUTH_STATE_TTL_SECONDS: i64 = 3_600;

#[async_trait]
/// Minimal HTTP abstraction used by `OidcProvider` and `OAuth2Provider`.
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
pub trait OAuthHttpClient: Send + Sync {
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
#[cfg(feature = "oidc")]
pub fn generate_oidc_nonce() -> String {
    generate_urlsafe_secret()
}

/// Hashes an OAuth state value for storage.
pub fn hash_oauth_state(state: &str) -> String {
    let digest = Sha256::digest(state.as_bytes());
    encode_hex(digest)
}

pub(crate) struct CreatedOAuthState {
    pub(crate) state: String,
    pub(crate) pkce: PkcePair,
    pub(crate) browser_binding: Option<String>,
    pub(crate) expires_at: OffsetDateTime,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn create_and_store_oauth_state<S: OAuthStateStore>(
    state_store: &S,
    provider_name: &str,
    nonce: String,
    redirect_uri: &str,
    scopes: Vec<String>,
    authorization_policy: Option<OidcAuthorizationPolicy>,
    response_mode: OAuthResponseMode,
    browser_binding_mode: OAuthBrowserBinding,
    now: OffsetDateTime,
    state_ttl: Duration,
    ttl_overflow_message: &str,
) -> AuthResult<CreatedOAuthState> {
    let state = generate_oauth_state();
    let pkce = generate_pkce_pair();
    let expires_at = now
        .checked_add(state_ttl)
        .ok_or_else(|| AuthError::InvalidConfiguration(ttl_overflow_message.to_string()))?;
    let (browser_binding, browser_binding_hash) = new_browser_binding(browser_binding_mode);
    let state_record = OAuthLoginState {
        provider_name: provider_name.to_string(),
        state_hash: hash_oauth_state(&state),
        nonce,
        code_verifier: pkce.code_verifier.clone(),
        redirect_uri: redirect_uri.to_string(),
        scopes,
        authorization_policy,
        response_mode,
        browser_binding_hash,
        created_at: now,
        expires_at,
        consumed_at: None,
    };
    state_store.insert_oauth_state(state_record).await?;
    Ok(CreatedOAuthState {
        state,
        pkce,
        browser_binding,
        expires_at,
    })
}

#[derive(Clone, Copy)]
pub(crate) enum CallbackFlowKind {
    #[cfg(feature = "oidc")]
    Oidc,
    #[cfg(feature = "oauth2")]
    OAuth2,
}

impl CallbackFlowKind {
    fn callback_error(self, message: &str) -> AuthError {
        match self {
            #[cfg(feature = "oidc")]
            Self::Oidc => AuthError::OidcCallback(message.to_string()),
            #[cfg(feature = "oauth2")]
            Self::OAuth2 => AuthError::OAuthCallback(message.to_string()),
        }
    }
}

pub(crate) struct ConsumedCallback {
    pub(crate) code: Zeroizing<String>,
    pub(crate) state: OAuthLoginState,
    pub(crate) iss: Option<String>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn consume_and_validate_callback_state<S: OAuthStateStore + ?Sized>(
    state_store: &S,
    flow: CallbackFlowKind,
    provider_name: &str,
    configured_response_mode: OAuthResponseMode,
    delivered_mode: OAuthResponseMode,
    browser_binding_mode: OAuthBrowserBinding,
    now: OffsetDateTime,
    mut input: OAuthCallbackInput,
) -> AuthResult<ConsumedCallback> {
    if delivered_mode != configured_response_mode {
        return Err(flow.callback_error(
            "authorization response was delivered in an unexpected response mode",
        ));
    }

    if input.error.is_some() {
        return Err(AuthError::OAuthProviderError);
    }

    let code = Zeroizing::new(
        input
            .code
            .take()
            .filter(|code| !code.is_empty())
            .ok_or_else(|| flow.callback_error("authorization callback is missing code"))?,
    );
    let raw_state = Zeroizing::new(
        input
            .state
            .take()
            .filter(|state| !state.is_empty())
            .ok_or(AuthError::InvalidOAuthState)?,
    );

    let state = state_store
        .consume_oauth_state(provider_name, &hash_oauth_state(&raw_state), now)
        .await?
        .ok_or(AuthError::InvalidOAuthState)?;

    if state.is_consumed() {
        return Err(AuthError::OAuthStateReplayed);
    }

    if state.is_expired(now) {
        return Err(AuthError::OAuthStateExpired);
    }

    match flow {
        #[cfg(feature = "oidc")]
        CallbackFlowKind::Oidc => {
            if state.nonce.is_empty() {
                return Err(AuthError::InvalidOAuthState);
            }
        }
        #[cfg(feature = "oauth2")]
        CallbackFlowKind::OAuth2 => {
            if !state.nonce.is_empty()
                || state.authorization_policy.is_some()
                || state.response_mode != OAuthResponseMode::Query
            {
                return Err(AuthError::InvalidOAuthState);
            }
        }
    }

    verify_browser_binding(
        browser_binding_mode,
        state.browser_binding_hash.as_deref(),
        input.browser_binding.as_deref(),
    )?;

    if state.response_mode != delivered_mode {
        return Err(flow.callback_error("authorization response mode does not match state"));
    }

    Ok(ConsumedCallback {
        code,
        state,
        iss: input.iss.take(),
    })
}

pub(crate) struct TokenExchangeParams<'a> {
    pub(crate) token_endpoint: &'a str,
    pub(crate) auth_method: TokenEndpointAuthMethod,
    pub(crate) client_id: &'a str,
    pub(crate) client_secret: Option<&'a str>,
    pub(crate) client_jwt: Option<&'a ClientJwtSigner>,
    pub(crate) jwt_audiences: ClientJwtAudiences<'a>,
    pub(crate) code: &'a str,
    pub(crate) state: &'a OAuthLoginState,
    pub(crate) now: OffsetDateTime,
    pub(crate) always_send_accept_header: bool,
}

pub(crate) async fn exchange_authorization_code(
    http_client: &dyn OAuthHttpClient,
    params: TokenExchangeParams<'_>,
    map_err: fn(String) -> AuthError,
) -> AuthResult<JsonValue> {
    let authentication = client_authentication(
        params.auth_method,
        params.client_id,
        params.client_secret,
        params.client_jwt,
        params.jwt_audiences,
        params.now,
    )
    .map_err(|_| map_err("client authentication could not be prepared".to_string()))?;

    let mut form = ZeroizingPairs::new(vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), params.code.to_string()),
        (
            "redirect_uri".to_string(),
            params.state.redirect_uri.clone(),
        ),
        (
            "code_verifier".to_string(),
            params.state.code_verifier.clone(),
        ),
    ]);
    form.extend_from(authentication.form);

    let response = if authentication.headers.is_empty() && !params.always_send_accept_header {
        http_client
            .post_form_json(params.token_endpoint, &form)
            .await
    } else {
        let mut headers = authentication.headers;
        headers.push((ACCEPT_JSON.0.to_string(), ACCEPT_JSON.1.to_string()));
        http_client
            .post_form_json_with_headers(params.token_endpoint, &headers, &form)
            .await
    };
    drop(form);
    response.map_err(|_| map_err("provider token endpoint request failed".to_string()))
}

pub(crate) struct ExternalIdentitySpec {
    pub(crate) provider_name: String,
    pub(crate) external_subject: String,
    pub(crate) issuer: String,
    pub(crate) tenant_id: Option<String>,
    pub(crate) provider_user_id: Option<String>,
    pub(crate) claims_snapshot: JsonValue,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn complete_external_login<U, R, E>(
    auth_service: &AuthService<U, R>,
    external_identity_store: &E,
    existing_identity: Option<ExternalIdentity>,
    provisioned_user: ProvisionedExternalUser,
    identity_spec: ExternalIdentitySpec,
    auth_method: AuthMethod,
    assurance: Option<SessionAssurance>,
    metadata: ClientMetadata,
    now: OffsetDateTime,
) -> AuthResult<(AuthPayload, Option<ExternalIdentity>)>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
    E: ExternalIdentityStore + ?Sized,
{
    if let Some(existing) = existing_identity.as_ref()
        && existing.user_id != provisioned_user.user_id
    {
        return Err(AuthError::ExternalLoginRejected(
            "provisioner returned a different user for an existing external identity".to_string(),
        ));
    }
    auth_service
        .require_enabled_external_user(&provisioned_user.user_id)
        .await?;

    let external_identity = if let Some(mut identity) = existing_identity {
        identity.claims_snapshot = identity_spec.claims_snapshot.clone();
        identity.updated_at = now;
        external_identity_store
            .update_external_identity_claims_snapshot(
                &identity.provider_name,
                &identity.external_subject,
                identity_spec.claims_snapshot,
                now,
            )
            .await?;
        Some(identity)
    } else if provisioned_user.link_external_identity {
        let identity = ExternalIdentity {
            provider_name: identity_spec.provider_name,
            external_subject: identity_spec.external_subject,
            user_id: provisioned_user.user_id.clone(),
            issuer: identity_spec.issuer,
            tenant_id: identity_spec.tenant_id,
            provider_user_id: identity_spec.provider_user_id,
            claims_snapshot: identity_spec.claims_snapshot,
            created_at: now,
            updated_at: now,
        };
        external_identity_store
            .link_external_identity(identity.clone())
            .await?;
        Some(identity)
    } else {
        None
    };

    let session = if let Some(assurance) = assurance {
        SessionContext::for_auth_method(auth_method).with_assurance(assurance)
    } else {
        SessionContext::for_auth_method(auth_method)
    };

    let auth = auth_service
        .issue_session(
            SessionIssueRequest::for_session_context(provisioned_user.user_id, session)
                .with_roles(provisioned_user.roles)
                .with_scopes(provisioned_user.scopes)
                .with_client_metadata(metadata),
        )
        .await?;

    Ok((auth, external_identity))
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
#[cfg(feature = "oidc")]
pub(crate) fn is_https_endpoint_url(value: &str) -> bool {
    classify_secure_endpoint_url(value) == Some(EndpointScheme::Https)
}

/// Whether `value` is an acceptable redirect URI: a secure endpoint URL
/// without a fragment (RFC 6749 section 3.1.2).
pub(crate) fn is_valid_redirect_uri(value: &str) -> bool {
    is_secure_endpoint_url(value) && !value.contains('#')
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

fn generate_urlsafe_secret() -> String {
    let mut bytes = Zeroizing::new([0u8; 48]);
    fill_os_random(bytes.as_mut_slice());
    URL_SAFE_NO_PAD.encode(bytes.as_slice())
}
