use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use time::OffsetDateTime;
use zeroize::Zeroize;

use super::AuthPayload;
use crate::config::zeroize_secret;

/// Authorization redirect information returned by [`crate::OidcProvider`].
///
/// The PKCE verifier stays in the stored [`OAuthLoginState`] only.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcAuthorizationRequest {
    /// Fully built provider authorization URL.
    pub authorization_url: String,
    /// Provider name.
    pub provider_name: String,
    /// Raw OAuth state sent to the browser.
    pub state: String,
    /// Raw OIDC nonce.
    pub nonce: String,
    /// PKCE S256 challenge sent to the provider.
    pub code_challenge: String,
    /// Raw browser-binding secret. Store it in a cookie on the initiating
    /// browser (`HttpOnly`, `Secure`, expiring with the state) and pass it back
    /// as [`OAuthCallbackInput::browser_binding`]. `None` only when the provider
    /// is configured with [`crate::OAuthBrowserBinding::NotRequiredHostBindsState`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_binding: Option<String>,
    /// Normalized options bound to the stored one-time state. `None` identifies
    /// the compatibility/default authorization flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_policy: Option<crate::OidcAuthorizationPolicy>,
    /// State expiry time.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for OidcAuthorizationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcAuthorizationRequest")
            .field("authorization_url", &"[redacted]")
            .field("provider_name", &self.provider_name)
            .field("state", &"[redacted]")
            .field("nonce", &"[redacted]")
            .field("code_challenge", &"[redacted]")
            .field(
                "browser_binding",
                &self.browser_binding.as_ref().map(|_| "[redacted]"),
            )
            .field("authorization_policy", &self.authorization_policy)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl OidcAuthorizationRequest {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.authorization_url.zeroize();
        self.state.zeroize();
        self.nonce.zeroize();
        zeroize_secret(&mut self.browser_binding);
    }
}

impl Drop for OidcAuthorizationRequest {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Host-provided OIDC or OAuth 2.0 callback data.
///
/// `code`, `state`, `iss`, `error` and `error_description` come from the
/// provider callback (the query string, or the `POST` body for `form_post`).
/// `browser_binding` comes from the host's own cookie, never from the callback
/// parameters.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthCallbackInput {
    /// Authorization code from the provider callback.
    pub code: Option<String>,
    /// Raw state from the provider callback.
    pub state: Option<String>,
    /// RFC 9207 `iss` authorization-response parameter, when the provider
    /// returned one. It must equal the provider's issuer identifier.
    #[serde(default)]
    pub iss: Option<String>,
    /// Browser-binding secret read from the host cookie set when the
    /// authorization request was created.
    #[serde(default)]
    pub browser_binding: Option<String>,
    /// Provider error code.
    pub error: Option<String>,
    /// Provider error description.
    pub error_description: Option<String>,
}

/// Deprecated alias for [`OAuthCallbackInput`].
#[deprecated(note = "use `OAuthCallbackInput` instead")]
pub type OidcCallbackInput = OAuthCallbackInput;

impl fmt::Debug for OAuthCallbackInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthCallbackInput")
            .field("code", &self.code.as_ref().map(|_| "[redacted]"))
            .field("state", &self.state.as_ref().map(|_| "[redacted]"))
            .field("iss", &self.iss.as_ref().map(|_| "[redacted]"))
            .field(
                "browser_binding",
                &self.browser_binding.as_ref().map(|_| "[redacted]"),
            )
            .field("error", &self.error.as_ref().map(|_| "[redacted]"))
            .field(
                "error_description",
                &self.error_description.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

impl Drop for OAuthCallbackInput {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl OAuthCallbackInput {
    pub(crate) fn zeroize_secrets(&mut self) {
        zeroize_secret(&mut self.code);
        zeroize_secret(&mut self.state);
        zeroize_secret(&mut self.browser_binding);
    }

    /// Creates callback input for a successful authorization-code callback.
    pub fn code_and_state(code: impl Into<String>, state: impl Into<String>) -> Self {
        Self {
            code: Some(code.into()),
            state: Some(state.into()),
            iss: None,
            browser_binding: None,
            error: None,
            error_description: None,
        }
    }

    /// Sets the browser-binding secret read from the host cookie.
    pub fn with_browser_binding(mut self, browser_binding: impl Into<String>) -> Self {
        self.browser_binding = Some(browser_binding.into());
        self
    }

    /// Sets the RFC 9207 `iss` authorization-response parameter.
    pub fn with_issuer(mut self, iss: impl Into<String>) -> Self {
        self.iss = Some(iss.into());
        self
    }
}

/// OIDC token endpoint response.
///
/// `Debug` redacts every token and the raw body, and dropping the response
/// overwrites the tokens and the raw body.
#[derive(Clone, Serialize, Deserialize)]
pub struct OidcTokenResponse {
    /// Provider access token, if returned.
    pub access_token: Option<String>,
    /// Provider refresh token, if returned and requested.
    pub refresh_token: Option<String>,
    /// Provider ID token.
    pub id_token: String,
    /// Token type.
    pub token_type: Option<String>,
    /// Access-token lifetime in seconds. Never negative.
    pub expires_in: Option<i64>,
    /// Provider-returned scope string.
    pub scope: Option<String>,
    /// Raw token response.
    #[serde(default)]
    pub raw: JsonValue,
}

impl fmt::Debug for OidcTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcTokenResponse")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[redacted]"),
            )
            .field("id_token", &"[redacted]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .field("raw", &"[redacted]")
            .finish()
    }
}

impl Drop for OidcTokenResponse {
    fn drop(&mut self) {
        crate::oauth_flow::zeroize_provider_tokens(
            [
                self.access_token.as_mut(),
                self.refresh_token.as_mut(),
                Some(&mut self.id_token),
            ],
            &mut self.raw,
        );
    }
}

/// Claims accepted after OIDC ID-token validation.
#[derive(Clone, Serialize, Deserialize)]
pub struct ValidatedOidcClaims {
    /// Provider name.
    pub provider_name: String,
    /// Token issuer.
    pub issuer: String,
    /// Token audiences.
    pub audiences: Vec<String>,
    /// OIDC subject.
    pub subject: String,
    /// Stable external subject used for linking.
    pub external_subject: String,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
    /// Not-before time, when the provider supplied one.
    pub not_before: Option<OffsetDateTime>,
    /// Issued-at time.
    pub issued_at: OffsetDateTime,
    /// Provider-reported authentication time. This is not local MFA acceptance.
    #[serde(default)]
    pub auth_time: Option<OffsetDateTime>,
    /// Normalized provider-reported authentication methods.
    #[serde(default)]
    pub amr: Option<Vec<String>>,
    /// Provider-reported authentication context class.
    #[serde(default)]
    pub acr: Option<String>,
    /// Provider-returned `acrs` string list, validated independently from the
    /// standard scalar `acr`. This is provider evidence, not local MFA.
    #[serde(default)]
    pub acrs: Option<Vec<String>>,
    /// Validated nonce.
    pub nonce: String,
    /// Provider tenant ID, when present.
    pub tenant_id: Option<String>,
    /// Provider object ID, when present.
    pub object_id: Option<String>,
    /// Email claim, when present and at most [`crate::MAX_OAUTH2_EMAIL_LENGTH`]
    /// bytes.
    pub email: Option<String>,
    /// `email_verified` claim: a JSON boolean or the exact strings `"true"` /
    /// `"false"` (as Sign in with Apple sends). Any other type or value is
    /// `None`. Only `Some(true)` asserts a verified address; whether to trust
    /// it remains host policy.
    #[serde(default)]
    pub email_verified: Option<bool>,
    /// Display name, when present and at most [`crate::MAX_OAUTH2_NAME_LENGTH`]
    /// bytes.
    pub name: Option<String>,
    /// Preferred username, when present and at most
    /// [`crate::MAX_OAUTH2_NAME_LENGTH`] bytes.
    pub preferred_username: Option<String>,
    /// Provider roles claim.
    pub roles: Vec<String>,
    /// Provider groups claim.
    pub groups: Vec<String>,
    /// Raw accepted claims.
    #[serde(default)]
    pub raw: JsonValue,
}

impl fmt::Debug for ValidatedOidcClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedOidcClaims")
            .field("provider_name", &self.provider_name)
            .field("issuer", &self.issuer)
            .field("audiences", &self.audiences)
            .field("subject", &self.subject)
            .field("external_subject", &self.external_subject)
            .field("expires_at", &self.expires_at)
            .field("not_before", &self.not_before)
            .field("issued_at", &self.issued_at)
            .field("auth_time", &self.auth_time)
            .field("amr_count", &self.amr.as_ref().map(Vec::len))
            .field("acr", &self.acr.as_ref().map(|_| "[redacted]"))
            .field("acrs_count", &self.acrs.as_ref().map(Vec::len))
            .field("nonce", &"[redacted]")
            .field("tenant_id", &self.tenant_id)
            .field("object_id", &self.object_id)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("name", &self.name)
            .field("preferred_username", &self.preferred_username)
            .field("role_count", &self.roles.len())
            .field("group_count", &self.groups.len())
            .field("raw", &"[redacted]")
            .finish()
    }
}

/// Link between a provider identity and a local user.
#[derive(Clone, Serialize, Deserialize)]
pub struct ExternalIdentity {
    /// Provider name.
    pub provider_name: String,
    /// Stable provider subject selected by `agql-auth`.
    pub external_subject: String,
    /// Local user ID.
    pub user_id: String,
    /// Issuer associated with the link.
    pub issuer: String,
    /// Tenant ID, when present.
    pub tenant_id: Option<String>,
    /// Provider-specific user ID, when present.
    pub provider_user_id: Option<String>,
    /// Raw claims snapshot from the latest successful login.
    #[serde(default)]
    pub claims_snapshot: JsonValue,
    /// Link creation time.
    pub created_at: OffsetDateTime,
    /// Last update time.
    pub updated_at: OffsetDateTime,
}

impl fmt::Debug for ExternalIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalIdentity")
            .field("provider_name", &self.provider_name)
            .field("external_subject", &self.external_subject)
            .field("user_id", &self.user_id)
            .field("issuer", &self.issuer)
            .field("tenant_id", &self.tenant_id)
            .field("provider_user_id", &self.provider_user_id)
            .field("claims_snapshot", &"[redacted]")
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Stored OIDC authorization state.
#[derive(Clone, Serialize, Deserialize)]
pub struct OAuthLoginState {
    /// Provider name.
    pub provider_name: String,
    /// Hash of the raw state value.
    pub state_hash: String,
    /// OIDC nonce bound to this authorization request. Empty for plain
    /// OAuth 2.0 requests from [`crate::OAuth2Provider`]; [`crate::OidcProvider`]
    /// refuses a state with an empty nonce.
    pub nonce: String,
    /// PKCE code verifier.
    pub code_verifier: String,
    /// Redirect URI used during authorization.
    pub redirect_uri: String,
    /// Requested scopes.
    pub scopes: Vec<String>,
    /// Versioned normalized request policy. Legacy records omit this field and
    /// therefore carry no step-up requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_policy: Option<crate::OidcAuthorizationPolicy>,
    /// Authorization response mode bound to this request. Legacy records omit
    /// this field and therefore mean [`crate::OAuthResponseMode::Query`]. Stores
    /// must persist it: a `form_post` state reloaded as `query` refuses its
    /// callback.
    #[serde(default, skip_serializing_if = "crate::OAuthResponseMode::is_query")]
    pub response_mode: crate::OAuthResponseMode,
    /// Hex SHA-256 of the browser-binding secret returned with the
    /// authorization request. Stores must persist it: a state reloaded
    /// without it is refused unless the provider opted out of browser binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_binding_hash: Option<String>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
    /// Consumption time, if consumed.
    pub consumed_at: Option<OffsetDateTime>,
}

impl fmt::Debug for OAuthLoginState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthLoginState")
            .field("provider_name", &self.provider_name)
            .field("state_hash", &"[redacted]")
            .field("nonce", &"[redacted]")
            .field("code_verifier", &"[redacted]")
            .field("redirect_uri", &self.redirect_uri)
            .field("scope_count", &self.scopes.len())
            .field("authorization_policy", &self.authorization_policy)
            .field("response_mode", &self.response_mode)
            .field(
                "browser_binding_hash",
                &self.browser_binding_hash.as_ref().map(|_| "[redacted]"),
            )
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("consumed_at", &self.consumed_at)
            .finish()
    }
}

impl Drop for OAuthLoginState {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl OAuthLoginState {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.code_verifier.zeroize();
        self.nonce.zeroize();
        self.state_hash.zeroize();
        zeroize_secret(&mut self.browser_binding_hash);
    }

    /// Returns `true` when the state has expired.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at <= now
    }

    /// Returns `true` when the state has already been consumed.
    pub fn is_consumed(&self) -> bool {
        self.consumed_at.is_some()
    }
}

/// Microsoft-specific view of validated OIDC claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MicrosoftEntraClaims {
    /// Token issuer.
    pub issuer: String,
    /// Token audiences.
    pub audience: Vec<String>,
    /// OIDC subject.
    pub subject: String,
    /// Microsoft tenant ID.
    pub tenant_id: String,
    /// Microsoft object ID.
    pub object_id: Option<String>,
    /// Email claim, when present.
    pub email: Option<String>,
    /// Display name, when present.
    pub name: Option<String>,
    /// Preferred username, when present.
    pub preferred_username: Option<String>,
    /// Microsoft roles claim.
    pub roles: Vec<String>,
    /// Microsoft groups claim.
    pub groups: Vec<String>,
}

impl TryFrom<&ValidatedOidcClaims> for MicrosoftEntraClaims {
    type Error = crate::AuthError;

    fn try_from(claims: &ValidatedOidcClaims) -> Result<Self, Self::Error> {
        let tenant_id = claims.tenant_id.clone().ok_or_else(|| {
            crate::AuthError::OidcTokenValidation(
                "Microsoft Entra ID token is missing tid".to_string(),
            )
        })?;

        Ok(Self {
            issuer: claims.issuer.clone(),
            audience: claims.audiences.clone(),
            subject: claims.subject.clone(),
            tenant_id,
            object_id: claims.object_id.clone(),
            email: claims.email.clone(),
            name: claims.name.clone(),
            preferred_username: claims.preferred_username.clone(),
            roles: claims.roles.clone(),
            groups: claims.groups.clone(),
        })
    }
}

/// Result of a completed OIDC login and local session issuance.
#[derive(Clone, Serialize, Deserialize)]
pub struct OidcLoginResult {
    /// Local `agql-auth` session payload.
    pub auth: AuthPayload,
    /// Validated OIDC claims.
    pub claims: ValidatedOidcClaims,
    /// External identity that was linked or updated, or `None` when the
    /// provisioner opted out of linking and no existing identity was present.
    pub external_identity: Option<ExternalIdentity>,
    /// Provider token endpoint response.
    pub token_response: OidcTokenResponse,
    /// Result of enforcing typed options bound to the one-time state.
    pub authorization: crate::OidcAuthorizationOutcome,
}

impl fmt::Debug for OidcLoginResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcLoginResult")
            .field("auth", &self.auth)
            .field("claims", &self.claims)
            .field("external_identity", &self.external_identity)
            .field("token_response", &self.token_response)
            .field("authorization", &self.authorization)
            .finish()
    }
}
