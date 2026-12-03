use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::assurance::{MfaAcceptance, SessionAssurance};
use crate::claims::{AccessTokenGrantKind, AccessTokenMetadata};
use crate::config::zeroize_secret;
use crate::scope_match::ScopeMatch;
use crate::scopes::{
    has_all_scopes as scopes_include_all, has_any_scope as scopes_include_any,
    has_scope as scope_exists,
};
use crate::session::SessionContext;

/// Authenticated local user attached to `async-graphql` request data.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthUser {
    /// Stable local user ID.
    pub user_id: String,
    /// Local session ID.
    pub session_id: Uuid,
    /// Local roles assigned to the session.
    pub roles: Vec<String>,
    /// Local scopes assigned to the session.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Typed session context embedded in the access-token `ctx` claim.
    #[serde(default)]
    pub session: SessionContext,
    /// Optional standard access-token metadata (`jti`, tenant, `cnf`, etc.).
    #[serde(default)]
    pub token_claims: AccessTokenMetadata,
}

impl AuthUser {
    /// Returns whether this access token is a session-bound delegation.
    pub fn is_session_bound_delegation(&self) -> bool {
        self.token_claims.grant_kind == Some(AccessTokenGrantKind::SessionBoundDelegation)
    }

    /// Rejects credentials that must not manage, refresh, or further delegate
    /// an interactive user session.
    ///
    /// Legacy tokens without a classification remain eligible for migration
    /// compatibility unless they carry an impersonation/delegation `actor`
    /// claim. Sessionless, delegated, and actor-bearing grants fail.
    pub fn require_session_management_eligible(&self) -> crate::AuthResult<()> {
        if self.token_claims.is_delegated() {
            return Err(crate::AuthError::Forbidden);
        }
        match self.token_claims.grant_kind {
            None | Some(AccessTokenGrantKind::UserSession) => Ok(()),
            Some(
                AccessTokenGrantKind::Sessionless | AccessTokenGrantKind::SessionBoundDelegation,
            ) => Err(crate::AuthError::Forbidden),
        }
    }

    /// Returns the session assurance only when it is structurally valid and
    /// consistent with the session MFA flag and top-level JWT assurance claims
    /// (`auth_time`, `amr`, `acr`).
    ///
    /// Prefer this over reading `self.session.assurance` directly whenever
    /// bridging into an authorization engine (such as `graphql-orm`) so
    /// tampered, malformed, or partially rewritten credentials fail closed.
    pub fn verified_assurance(&self) -> Option<&SessionAssurance> {
        self.session.assurance.as_ref().filter(|assurance| {
            assurance.validate().is_ok()
                && self.session.mfa.satisfied == (assurance.mfa == MfaAcceptance::Satisfied)
                && self.token_claims.auth_time == Some(assurance.auth_time())
                && self.token_claims.amr.as_deref() == Some(assurance.methods.as_slice())
                && self.token_claims.acr.as_deref() == assurance.acr.as_deref()
        })
    }

    /// Returns `true` when the exact required scope is present.
    pub fn has_scope(&self, required: &str) -> bool {
        scope_exists(&self.scopes, required)
    }

    /// Returns `true` when any required scope is present.
    pub fn has_any_scope<S>(&self, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        scopes_include_any(&self.scopes, required)
    }

    /// Returns `true` when all required scopes are present.
    pub fn has_all_scopes<S>(&self, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        scopes_include_all(&self.scopes, required)
    }

    /// Returns `true` when the configured matcher satisfies the required scope.
    pub fn has_scope_with(&self, matcher: &dyn ScopeMatch, required: &str) -> bool {
        matcher.has_scope(&self.scopes, required)
    }

    /// Returns `true` when the configured matcher satisfies any required scope.
    pub fn has_any_scope_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        required
            .iter()
            .any(|scope| self.has_scope_with(matcher, scope.as_ref()))
    }

    /// Returns `true` when the configured matcher satisfies all required scopes.
    /// An empty requirement list returns `false`.
    pub fn has_all_scopes_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        !required.is_empty()
            && required
                .iter()
                .all(|scope| self.has_scope_with(matcher, scope.as_ref()))
    }
}

/// Extensible kind for API-token principals.
///
/// This is string-backed so host applications can use their own principal
/// categories while still having common constructors for service, integration,
/// and machine tokens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(transparent)]
pub struct ApiTokenPrincipalKind(String);

impl ApiTokenPrincipalKind {
    /// Creates a custom principal kind.
    pub fn new(kind: impl Into<String>) -> Self {
        Self(kind.into())
    }

    /// Principal kind for service-to-service callers.
    pub fn service() -> Self {
        Self("service".to_string())
    }

    /// Principal kind for external integrations.
    pub fn integration() -> Self {
        Self("integration".to_string())
    }

    /// Principal kind for machine callers.
    pub fn machine() -> Self {
        Self("machine".to_string())
    }

    /// Returns the string value.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ApiTokenPrincipalKind {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for ApiTokenPrincipalKind {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

/// Authenticated API-token principal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiTokenPrincipal {
    /// API token ID.
    pub token_id: Uuid,
    /// Principal subject, such as a service ID or integration ID.
    pub subject: String,
    /// Principal kind.
    pub principal_kind: ApiTokenPrincipalKind,
    /// Local scopes granted to this token.
    pub scopes: Vec<String>,
    /// Optional intended audience.
    pub audience: Option<String>,
    /// Optional generic resource type bound to this token.
    pub resource_type: Option<String>,
    /// Optional generic resource ID bound to this token.
    pub resource_id: Option<String>,
    /// Token expiry time.
    pub expires_at: OffsetDateTime,
}

impl ApiTokenPrincipal {
    /// Returns `true` when the exact required scope is present.
    pub fn has_scope(&self, required: &str) -> bool {
        scope_exists(&self.scopes, required)
    }

    /// Returns `true` when any required scope is present.
    pub fn has_any_scope<S>(&self, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        scopes_include_any(&self.scopes, required)
    }

    /// Returns `true` when all required scopes are present.
    pub fn has_all_scopes<S>(&self, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        scopes_include_all(&self.scopes, required)
    }

    /// Returns `true` when the configured matcher satisfies the required scope.
    pub fn has_scope_with(&self, matcher: &dyn ScopeMatch, required: &str) -> bool {
        matcher.has_scope(&self.scopes, required)
    }

    /// Returns `true` when the configured matcher satisfies any required scope.
    pub fn has_any_scope_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        required
            .iter()
            .any(|scope| self.has_scope_with(matcher, scope.as_ref()))
    }

    /// Returns `true` when the configured matcher satisfies all required scopes.
    /// An empty requirement list returns `false`.
    pub fn has_all_scopes_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        !required.is_empty()
            && required
                .iter()
                .all(|scope| self.has_scope_with(matcher, scope.as_ref()))
    }
}

/// Authenticated principal that can represent a user session or an API token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuthPrincipal {
    /// Existing local user-session principal.
    User(Box<AuthUser>),
    /// Opaque API/service-token principal.
    ApiToken(ApiTokenPrincipal),
}

/// Borrowed view of an authenticated principal without cloning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPrincipalRef<'a> {
    /// Borrowed local user-session principal.
    User(&'a AuthUser),
    /// Borrowed opaque API/service-token principal.
    ApiToken(&'a ApiTokenPrincipal),
}

impl<'a> AuthPrincipalRef<'a> {
    /// Returns the principal subject.
    pub fn subject(&self) -> &'a str {
        match self {
            Self::User(user) => &user.user_id,
            Self::ApiToken(token) => &token.subject,
        }
    }

    /// Returns local roles. API-token principals have no roles by default.
    pub fn roles(&self) -> &'a [String] {
        match self {
            Self::User(user) => &user.roles,
            Self::ApiToken(_) => &[],
        }
    }

    /// Returns local scopes.
    pub fn scopes(&self) -> &'a [String] {
        match self {
            Self::User(user) => &user.scopes,
            Self::ApiToken(token) => &token.scopes,
        }
    }

    /// Returns `true` when the exact required scope is present.
    pub fn has_scope(&self, required: &str) -> bool {
        scope_exists(self.scopes(), required)
    }

    /// Returns `true` when any required scope is present.
    pub fn has_any_scope<S>(&self, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        scopes_include_any(self.scopes(), required)
    }

    /// Returns `true` when all required scopes are present.
    pub fn has_all_scopes<S>(&self, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        scopes_include_all(self.scopes(), required)
    }

    /// Returns `true` when the configured matcher satisfies the required scope.
    pub fn has_scope_with(&self, matcher: &dyn ScopeMatch, required: &str) -> bool {
        match self {
            Self::User(user) => user.has_scope_with(matcher, required),
            Self::ApiToken(token) => token.has_scope_with(matcher, required),
        }
    }

    /// Returns `true` when the configured matcher satisfies any required scope.
    pub fn has_any_scope_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        required
            .iter()
            .any(|scope| self.has_scope_with(matcher, scope.as_ref()))
    }

    /// Returns `true` when the configured matcher satisfies all required scopes.
    /// An empty requirement list returns `false`.
    pub fn has_all_scopes_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        !required.is_empty()
            && required
                .iter()
                .all(|scope| self.has_scope_with(matcher, scope.as_ref()))
    }

    /// Returns the verified audience for this principal, when present.
    pub fn audience(&self) -> Option<&'a str> {
        match self {
            Self::User(user) => user.token_claims.audience.as_deref(),
            Self::ApiToken(token) => token.audience.as_deref(),
        }
    }

    /// Returns the verified JWT issuer for a user principal, when present.
    pub fn issuer(&self) -> Option<&'a str> {
        match self {
            Self::User(user) => user.token_claims.issuer.as_deref(),
            Self::ApiToken(_) => None,
        }
    }

    /// Returns the principal's resource type binding, if present.
    pub fn resource_type(&self) -> Option<&'a str> {
        match self {
            Self::User(user) => user.token_claims.resource_type.as_deref(),
            Self::ApiToken(token) => token.resource_type.as_deref(),
        }
    }

    /// Returns the principal's resource ID binding, if present.
    pub fn resource_id(&self) -> Option<&'a str> {
        match self {
            Self::User(user) => user.token_claims.resource_id.as_deref(),
            Self::ApiToken(token) => token.resource_id.as_deref(),
        }
    }

    /// Returns the API token ID, if this is an API-token principal.
    pub fn token_id(&self) -> Option<Uuid> {
        match self {
            Self::User(_) => None,
            Self::ApiToken(token) => Some(token.token_id),
        }
    }

    /// Returns the credential expiry: the access-token `exp` for a user
    /// principal (when known) or the API-token expiry.
    pub fn expires_at(&self) -> Option<OffsetDateTime> {
        match self {
            Self::User(user) => user.token_claims.expires_at,
            Self::ApiToken(token) => Some(token.expires_at),
        }
    }

    /// Returns the API-token principal kind, if this is an API-token principal.
    pub fn principal_kind(&self) -> Option<&'a ApiTokenPrincipalKind> {
        match self {
            Self::User(_) => None,
            Self::ApiToken(token) => Some(&token.principal_kind),
        }
    }

    /// Returns the contained user principal, if present.
    pub fn as_user(&self) -> Option<&'a AuthUser> {
        match self {
            Self::User(user) => Some(user),
            Self::ApiToken(_) => None,
        }
    }

    /// Returns the contained API-token principal, if present.
    pub fn as_api_token(&self) -> Option<&'a ApiTokenPrincipal> {
        match self {
            Self::User(_) => None,
            Self::ApiToken(token) => Some(token),
        }
    }

    /// Returns tenant ID from a user principal's token claims, if present.
    pub fn tenant_id(&self) -> Option<&'a str> {
        match self {
            Self::User(user) => user.token_claims.tenant_id.as_deref(),
            Self::ApiToken(_) => None,
        }
    }

    /// Returns safe claim metadata for bridge layers such as `graphql-orm`.
    pub fn access_token_metadata(&self) -> Option<&'a AccessTokenMetadata> {
        match self {
            Self::User(user) => Some(&user.token_claims),
            Self::ApiToken(_) => None,
        }
    }

    /// Clones the underlying principal into an owned [`AuthPrincipal`].
    pub fn to_owned_principal(self) -> AuthPrincipal {
        match self {
            Self::User(user) => AuthPrincipal::User(Box::new(user.clone())),
            Self::ApiToken(token) => AuthPrincipal::ApiToken(token.clone()),
        }
    }
}

impl<'a> From<&'a AuthPrincipal> for AuthPrincipalRef<'a> {
    fn from(value: &'a AuthPrincipal) -> Self {
        value.as_ref()
    }
}

impl From<AuthPrincipalRef<'_>> for AuthPrincipal {
    fn from(value: AuthPrincipalRef<'_>) -> Self {
        value.to_owned_principal()
    }
}

impl AuthPrincipal {
    /// Returns the principal subject.
    pub fn subject(&self) -> &str {
        match self {
            Self::User(user) => &user.user_id,
            Self::ApiToken(token) => &token.subject,
        }
    }

    /// Returns local roles. API-token principals have no roles by default.
    pub fn roles(&self) -> &[String] {
        match self {
            Self::User(user) => &user.roles,
            Self::ApiToken(_) => &[],
        }
    }

    /// Returns local scopes.
    pub fn scopes(&self) -> &[String] {
        match self {
            Self::User(user) => &user.scopes,
            Self::ApiToken(token) => &token.scopes,
        }
    }

    /// Returns `true` when the exact required scope is present.
    pub fn has_scope(&self, required: &str) -> bool {
        scope_exists(self.scopes(), required)
    }

    /// Returns `true` when any required scope is present.
    pub fn has_any_scope<S>(&self, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        scopes_include_any(self.scopes(), required)
    }

    /// Returns `true` when all required scopes are present.
    pub fn has_all_scopes<S>(&self, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        scopes_include_all(self.scopes(), required)
    }

    /// Returns `true` when the configured matcher satisfies the required scope.
    pub fn has_scope_with(&self, matcher: &dyn ScopeMatch, required: &str) -> bool {
        match self {
            Self::User(user) => user.has_scope_with(matcher, required),
            Self::ApiToken(token) => token.has_scope_with(matcher, required),
        }
    }

    /// Returns `true` when the configured matcher satisfies any required scope.
    pub fn has_any_scope_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        required
            .iter()
            .any(|scope| self.has_scope_with(matcher, scope.as_ref()))
    }

    /// Returns `true` when the configured matcher satisfies all required scopes.
    /// An empty requirement list returns `false`.
    pub fn has_all_scopes_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        !required.is_empty()
            && required
                .iter()
                .all(|scope| self.has_scope_with(matcher, scope.as_ref()))
    }

    /// Returns the verified audience for this principal, when present.
    pub fn audience(&self) -> Option<&str> {
        match self {
            Self::User(user) => user.token_claims.audience.as_deref(),
            Self::ApiToken(token) => token.audience.as_deref(),
        }
    }

    /// Returns the verified JWT issuer for a user principal, when present.
    pub fn issuer(&self) -> Option<&str> {
        match self {
            Self::User(user) => user.token_claims.issuer.as_deref(),
            Self::ApiToken(_) => None,
        }
    }

    /// Returns the principal's resource type binding, if present.
    pub fn resource_type(&self) -> Option<&str> {
        match self {
            Self::User(user) => user.token_claims.resource_type.as_deref(),
            Self::ApiToken(token) => token.resource_type.as_deref(),
        }
    }

    /// Returns the principal's resource ID binding, if present.
    pub fn resource_id(&self) -> Option<&str> {
        match self {
            Self::User(user) => user.token_claims.resource_id.as_deref(),
            Self::ApiToken(token) => token.resource_id.as_deref(),
        }
    }

    /// Returns the API token ID, if this is an API-token principal.
    pub fn token_id(&self) -> Option<Uuid> {
        match self {
            Self::User(_) => None,
            Self::ApiToken(token) => Some(token.token_id),
        }
    }

    /// Returns the credential expiry: the access-token `exp` for a user
    /// principal (when known) or the API-token expiry.
    pub fn expires_at(&self) -> Option<OffsetDateTime> {
        match self {
            Self::User(user) => user.token_claims.expires_at,
            Self::ApiToken(token) => Some(token.expires_at),
        }
    }

    /// Returns the API-token principal kind, if this is an API-token principal.
    pub fn principal_kind(&self) -> Option<&ApiTokenPrincipalKind> {
        match self {
            Self::User(_) => None,
            Self::ApiToken(token) => Some(&token.principal_kind),
        }
    }

    /// Returns the contained user principal, if present.
    pub fn as_user(&self) -> Option<&AuthUser> {
        match self {
            Self::User(user) => Some(user),
            Self::ApiToken(_) => None,
        }
    }

    /// Returns the contained API-token principal, if present.
    pub fn as_api_token(&self) -> Option<&ApiTokenPrincipal> {
        match self {
            Self::User(_) => None,
            Self::ApiToken(token) => Some(token),
        }
    }

    /// Returns tenant ID from a user principal's token claims, if present.
    pub fn tenant_id(&self) -> Option<&str> {
        match self {
            Self::User(user) => user.token_claims.tenant_id.as_deref(),
            Self::ApiToken(_) => None,
        }
    }

    /// Returns `jti` / token reference suitable for audits (never a raw token).
    pub fn token_ref(&self) -> Option<String> {
        match self {
            Self::User(user) => user
                .token_claims
                .jti
                .clone()
                .or_else(|| Some(user.session_id.to_string())),
            Self::ApiToken(token) => Some(token.token_id.to_string()),
        }
    }

    /// Returns a zero-clone borrowed view of this principal.
    pub fn as_ref(&self) -> AuthPrincipalRef<'_> {
        match self {
            Self::User(user) => AuthPrincipalRef::User(user),
            Self::ApiToken(token) => AuthPrincipalRef::ApiToken(token),
        }
    }

    /// Returns safe claim metadata for bridge layers such as `graphql-orm`.
    pub fn access_token_metadata(&self) -> Option<&AccessTokenMetadata> {
        match self {
            Self::User(user) => Some(&user.token_claims),
            Self::ApiToken(_) => None,
        }
    }
}

impl From<AuthUser> for AuthPrincipal {
    fn from(value: AuthUser) -> Self {
        Self::User(Box::new(value))
    }
}

impl From<ApiTokenPrincipal> for AuthPrincipal {
    fn from(value: ApiTokenPrincipal) -> Self {
        Self::ApiToken(value)
    }
}

/// Authentication flow tracked by the abuse-protection store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AuthRateLimitFlow {
    /// Username/password login.
    PasswordLogin,
    /// One-time login code verification.
    LoginCodeVerification,
    /// TOTP code verification.
    TotpVerification,
    /// Password-reset token consumption.
    PasswordResetTokenConsumption,
    /// Password-reset email request.
    PasswordResetRequest,
    /// Login-code email request.
    LoginCodeRequest,
}

impl AuthRateLimitFlow {
    /// Stable store value for this flow.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PasswordLogin => "password_login",
            Self::LoginCodeVerification => "login_code_verification",
            Self::TotpVerification => "totp_verification",
            Self::PasswordResetTokenConsumption => "password_reset_token_consumption",
            Self::PasswordResetRequest => "password_reset_request",
            Self::LoginCodeRequest => "login_code_request",
        }
    }
}

/// Abuse-protection bucket type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AuthRateLimitBucket {
    /// Bucket keyed by normalized principal or local user ID.
    Principal,
    /// Bucket keyed by client IP address.
    Client,
}

impl AuthRateLimitBucket {
    /// Stable store value for this bucket.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Principal => "principal",
            Self::Client => "client",
        }
    }
}

/// Opaque key for a persisted abuse-protection bucket.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct AuthRateLimitKey {
    /// Flow being protected.
    pub flow: AuthRateLimitFlow,
    /// Bucket type being protected.
    pub bucket: AuthRateLimitBucket,
    /// SHA-256 hash of the normalized bucket value.
    pub value_hash: String,
}

impl fmt::Debug for AuthRateLimitKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRateLimitKey")
            .field("flow", &self.flow)
            .field("bucket", &self.bucket)
            .field("value_hash", &"[redacted]")
            .finish()
    }
}

/// Persisted abuse-protection state for one flow/bucket key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthRateLimitState {
    /// Store key.
    pub key: AuthRateLimitKey,
    /// Attempts recorded in the current rolling window.
    pub attempts: u32,
    /// First attempt in the current rolling window.
    pub first_attempt_at: OffsetDateTime,
    /// Latest recorded attempt.
    pub last_attempt_at: OffsetDateTime,
    /// Backoff expiry, if exponential backoff is active.
    pub backoff_until: Option<OffsetDateTime>,
    /// Lockout expiry, if temporary lockout is active.
    pub locked_until: Option<OffsetDateTime>,
    /// Time after which stores may delete this state.
    pub expires_at: OffsetDateTime,
}

/// Versioned snapshot used for atomic abuse-state compare-and-swap.
///
/// Every committed replacement receives a fresh random revision. Revisions
/// must never be reused for the same key, including after clear and reinsert,
/// so a stale operation cannot succeed through an ABA cycle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthRateLimitSnapshot {
    /// Persisted rate-limit state.
    pub state: AuthRateLimitState,
    /// Opaque, non-secret concurrency revision.
    pub revision: Uuid,
}

/// Reason an API token was revoked.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ApiTokenRevocationReason {
    /// Explicit manual revocation.
    Manual,
    /// Token expired and was marked revoked.
    Expired,
    /// All tokens for a principal were revoked.
    PrincipalRevoked,
    /// All tokens for a resource were revoked.
    ResourceRevoked,
}

/// Host-persisted API token record.
///
/// Stores should persist only `token_hash`; the raw token is returned once in
/// [`IssuedApiToken`]. `Debug` redacts `token_hash`.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredApiToken {
    /// API token ID.
    pub id: Uuid,
    /// Hash of the raw opaque token.
    pub token_hash: String,
    /// Human-readable token display name.
    pub display_name: String,
    /// Principal subject, such as a service ID or integration ID.
    pub subject: String,
    /// Principal kind.
    pub principal_kind: ApiTokenPrincipalKind,
    /// Local scopes granted to this token.
    pub scopes: Vec<String>,
    /// Optional intended audience.
    pub audience: Option<String>,
    /// Optional generic resource type bound to this token.
    pub resource_type: Option<String>,
    /// Optional generic resource ID bound to this token.
    pub resource_id: Option<String>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
    /// Last successful use time.
    pub last_used_at: Option<OffsetDateTime>,
    /// Revocation time, if revoked.
    pub revoked_at: Option<OffsetDateTime>,
    /// Last recorded user-agent metadata.
    pub user_agent: Option<String>,
    /// Last recorded IP metadata.
    pub ip_address: Option<String>,
}

impl fmt::Debug for StoredApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredApiToken")
            .field("id", &self.id)
            .field("token_hash", &"[redacted]")
            .field("display_name", &self.display_name)
            .field("subject", &self.subject)
            .field("principal_kind", &self.principal_kind)
            .field("scopes", &self.scopes)
            .field("audience", &self.audience)
            .field("resource_type", &self.resource_type)
            .field("resource_id", &self.resource_id)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("last_used_at", &self.last_used_at)
            .field("revoked_at", &self.revoked_at)
            .field("user_agent", &self.user_agent)
            .field("ip_address", &self.ip_address)
            .finish()
    }
}

impl Drop for StoredApiToken {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl StoredApiToken {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.token_hash.zeroize();
    }
    /// Returns `true` when the token has expired.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at <= now
    }

    /// Returns `true` when the token has been revoked.
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    /// Builds an authenticated principal from this stored token.
    pub fn to_principal(&self) -> ApiTokenPrincipal {
        ApiTokenPrincipal {
            token_id: self.id,
            subject: self.subject.clone(),
            principal_kind: self.principal_kind.clone(),
            scopes: self.scopes.clone(),
            audience: self.audience.clone(),
            resource_type: self.resource_type.clone(),
            resource_id: self.resource_id.clone(),
            expires_at: self.expires_at,
        }
    }
}

/// API token returned once at issuance time.
#[derive(Clone, Serialize, Deserialize)]
pub struct IssuedApiToken {
    /// API token ID.
    pub token_id: Uuid,
    /// Raw opaque token. Store this only in the caller's secret store.
    pub token: String,
    /// Human-readable token display name.
    pub display_name: String,
    /// Principal subject.
    pub subject: String,
    /// Principal kind.
    pub principal_kind: ApiTokenPrincipalKind,
    /// Local scopes granted to this token.
    pub scopes: Vec<String>,
    /// Optional intended audience.
    pub audience: Option<String>,
    /// Optional generic resource type bound to this token.
    pub resource_type: Option<String>,
    /// Optional generic resource ID bound to this token.
    pub resource_id: Option<String>,
    /// Token creation time.
    pub created_at: OffsetDateTime,
    /// Token expiry time.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for IssuedApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedApiToken")
            .field("token_id", &self.token_id)
            .field("token", &"[redacted]")
            .field("display_name", &self.display_name)
            .field("subject", &self.subject)
            .field("principal_kind", &self.principal_kind)
            .field("scopes", &self.scopes)
            .field("audience", &self.audience)
            .field("resource_type", &self.resource_type)
            .field("resource_id", &self.resource_id)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl IssuedApiToken {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.token.zeroize();
    }
}

impl Drop for IssuedApiToken {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Request used to issue an opaque API token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTokenIssueRequest {
    /// Human-readable token display name.
    pub display_name: String,
    /// Principal subject.
    pub subject: String,
    /// Principal kind.
    pub principal_kind: ApiTokenPrincipalKind,
    /// Local scopes granted to this token.
    pub scopes: Vec<String>,
    /// Token lifetime.
    pub ttl: Duration,
    /// Optional intended audience.
    pub audience: Option<String>,
    /// Optional generic resource type bound to this token.
    pub resource_type: Option<String>,
    /// Optional generic resource ID bound to this token.
    pub resource_id: Option<String>,
    /// Metadata to store on the initial token record.
    pub metadata: crate::ClientMetadata,
}

impl ApiTokenIssueRequest {
    /// Creates a token issue request with no scopes and no resource binding.
    pub fn new(
        display_name: impl Into<String>,
        subject: impl Into<String>,
        principal_kind: impl Into<ApiTokenPrincipalKind>,
        ttl: Duration,
    ) -> Self {
        Self {
            display_name: display_name.into(),
            subject: subject.into(),
            principal_kind: principal_kind.into(),
            scopes: Vec::new(),
            ttl,
            audience: None,
            resource_type: None,
            resource_id: None,
            metadata: crate::ClientMetadata::default(),
        }
    }

    /// Sets local scopes for the issued token.
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the intended audience for the issued token.
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Sets a generic resource binding for the issued token.
    pub fn with_resource(
        mut self,
        resource_type: impl Into<String>,
        resource_id: impl Into<String>,
    ) -> Self {
        self.resource_type = Some(resource_type.into());
        self.resource_id = Some(resource_id.into());
        self
    }

    /// Sets initial token metadata.
    pub fn with_metadata(mut self, metadata: crate::ClientMetadata) -> Self {
        self.metadata = metadata;
        self
    }
}

/// User record returned by the host's [`crate::UserStore`].
///
/// `Debug` redacts `password_hash`.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredUser {
    /// Stable local user ID.
    pub id: String,
    /// Login principal, such as email or username.
    pub principal: String,
    /// Argon2 password hash.
    pub password_hash: String,
    /// Local roles.
    pub roles: Vec<String>,
    /// Local scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Whether login and refresh should be rejected.
    pub disabled: bool,
}

impl fmt::Debug for StoredUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredUser")
            .field("id", &self.id)
            .field("principal", &self.principal)
            .field("password_hash", &"[redacted]")
            .field("roles", &self.roles)
            .field("scopes", &self.scopes)
            .field("disabled", &self.disabled)
            .finish()
    }
}

impl StoredUser {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.password_hash.zeroize();
    }
}

impl Drop for StoredUser {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Reason a refresh token was revoked.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RefreshTokenRevocationReason {
    /// User logged out.
    Logout,
    /// Token was replaced during refresh-token rotation.
    Rotation,
    /// A revoked token was reused.
    ReplayDetected,
    /// Administrative revocation.
    AdminRevoked,
    /// Token expired.
    Expired,
}

/// Host-persisted refresh-token record.
///
/// The raw refresh token is returned only once in [`AuthPayload`]. Stores should
/// persist `token_hash`, not the raw token. `Debug` redacts `token_hash`.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredRefreshToken {
    /// Refresh-token record ID.
    pub id: Uuid,
    /// Local user ID.
    pub user_id: String,
    /// Local session ID.
    pub session_id: Uuid,
    /// Session-family ID used for replay revocation.
    pub session_family_id: Uuid,
    /// Authority source. Legacy records fail closed until reauthentication.
    #[serde(default)]
    pub grant_source: crate::RefreshGrantSource,
    /// Typed authorization-role ceiling, narrowed monotonically on rotation.
    #[serde(default)]
    pub authorization_roles: Vec<String>,
    /// Role ceiling, narrowed monotonically on rotation.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Local scopes bound to refresh-token rotation.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Session context bound to refresh-token rotation.
    #[serde(default)]
    pub session: SessionContext,
    /// Explicitly allowlisted metadata that is safe to preserve on rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refreshable_metadata: Option<crate::RefreshableTokenMetadata>,
    /// Hash of the raw refresh token.
    pub token_hash: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
    /// Absolute expiry of the session family, set at issuance from
    /// [`AuthConfig::max_session_lifetime`](crate::AuthConfig::max_session_lifetime)
    /// and copied unchanged to every replacement.
    ///
    /// Persist it with the record. `None` means no recorded deadline: while a
    /// maximum lifetime is configured, rotation then never extends the session
    /// past this record's `expires_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_expires_at: Option<OffsetDateTime>,
    /// Last successful use time.
    pub last_used_at: Option<OffsetDateTime>,
    /// Revocation time, if revoked.
    pub revoked_at: Option<OffsetDateTime>,
    /// Replacement token ID after rotation.
    pub replaced_by_token_id: Option<Uuid>,
    /// Last recorded user-agent metadata.
    pub user_agent: Option<String>,
    /// Last recorded IP metadata.
    pub ip_address: Option<String>,
}

impl fmt::Debug for StoredRefreshToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredRefreshToken")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("session_family_id", &self.session_family_id)
            .field("grant_source", &self.grant_source)
            .field("authorization_roles", &self.authorization_roles)
            .field("roles", &self.roles)
            .field("scopes", &self.scopes)
            .field("session", &self.session)
            .field("refreshable_metadata", &self.refreshable_metadata)
            .field("token_hash", &"[redacted]")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("session_expires_at", &self.session_expires_at)
            .field("last_used_at", &self.last_used_at)
            .field("revoked_at", &self.revoked_at)
            .field("replaced_by_token_id", &self.replaced_by_token_id)
            .field("user_agent", &self.user_agent)
            .field("ip_address", &self.ip_address)
            .finish()
    }
}

impl Drop for StoredRefreshToken {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl StoredRefreshToken {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.token_hash.zeroize();
    }
    /// Returns `true` when the record has expired.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at <= now
    }

    /// Returns `true` when the record is revoked.
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

/// Local session payload returned after login, refresh, or verified-session issuance.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuthPayload {
    /// Authenticated local user.
    pub user: AuthUser,
    /// Short-lived local JWT access token.
    pub access_token: String,
    /// Access-token expiry time.
    pub access_token_expires_at: OffsetDateTime,
    /// Opaque refresh token returned once to the client.
    pub refresh_token: String,
    /// Refresh-token expiry time.
    pub refresh_token_expires_at: OffsetDateTime,
}

impl fmt::Debug for AuthPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthPayload")
            .field("user", &self.user)
            .field("access_token", &"[redacted]")
            .field("access_token_expires_at", &self.access_token_expires_at)
            .field("refresh_token", &"[redacted]")
            .field("refresh_token_expires_at", &self.refresh_token_expires_at)
            .finish()
    }
}

impl AuthPayload {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

impl Drop for AuthPayload {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Request used to issue a short-lived JWT for one narrow purpose.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurposeTokenIssueRequest {
    /// Token subject.
    pub subject: String,
    /// Purpose expected by validators, such as `mobile_capture`.
    pub purpose: String,
    /// Intended audience for this token.
    pub audience: String,
    /// Token lifetime.
    pub ttl: Duration,
    /// Optional local session ID bound to the token.
    pub session_id: Option<Uuid>,
    /// Optional scopes carried by the token.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Additional custom JWT claims.
    #[serde(default)]
    pub claims: BTreeMap<String, JsonValue>,
}

impl PurposeTokenIssueRequest {
    /// Creates a purpose-token issue request.
    pub fn new(
        subject: impl Into<String>,
        purpose: impl Into<String>,
        audience: impl Into<String>,
        ttl: Duration,
    ) -> Self {
        Self {
            subject: subject.into(),
            purpose: purpose.into(),
            audience: audience.into(),
            ttl,
            session_id: None,
            scopes: Vec::new(),
            claims: BTreeMap::new(),
        }
    }

    /// Binds the token to a local session ID.
    pub fn with_session_id(mut self, session_id: Uuid) -> Self {
        self.session_id = Some(session_id);
        self
    }

    /// Sets scopes carried by the token.
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Adds a custom JWT claim.
    pub fn with_claim(mut self, name: impl Into<String>, value: JsonValue) -> Self {
        self.claims.insert(name.into(), value);
        self
    }
}

/// Purpose-token validation requirements.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurposeTokenValidation {
    /// Required purpose claim.
    pub purpose: String,
    /// Required audience claim.
    pub audience: String,
}

impl PurposeTokenValidation {
    /// Creates purpose-token validation requirements.
    pub fn new(purpose: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            purpose: purpose.into(),
            audience: audience.into(),
        }
    }
}

/// Purpose token returned at issuance time.
#[derive(Clone, Serialize, Deserialize)]
pub struct IssuedPurposeToken {
    /// Raw signed JWT.
    pub token: String,
    /// Unique token id carried in the `jti` claim.
    pub token_id: Uuid,
    /// Token subject.
    pub subject: String,
    /// Purpose claim.
    pub purpose: String,
    /// Audience claim.
    pub audience: String,
    /// Optional bound local session ID.
    pub session_id: Option<Uuid>,
    /// Token scopes.
    pub scopes: Vec<String>,
    /// Custom claims.
    pub claims: BTreeMap<String, JsonValue>,
    /// Token expiry time.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for IssuedPurposeToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedPurposeToken")
            .field("token", &"[redacted]")
            .field("token_id", &self.token_id)
            .field("subject", &self.subject)
            .field("purpose", &self.purpose)
            .field("audience", &self.audience)
            .field("session_id", &self.session_id)
            .field("scopes", &self.scopes)
            .field("claims", &self.claims)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl IssuedPurposeToken {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.token.zeroize();
    }
}

impl Drop for IssuedPurposeToken {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Validated short-lived purpose token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VerifiedPurposeToken {
    /// Token id from the `jti` claim; `None` only for tokens minted before
    /// 0.27, which cannot be consumed.
    #[serde(default)]
    pub token_id: Option<Uuid>,
    /// Token subject.
    pub subject: String,
    /// Purpose claim.
    pub purpose: String,
    /// Audience claim.
    pub audience: String,
    /// Optional bound local session ID.
    pub session_id: Option<Uuid>,
    /// Token scopes.
    pub scopes: Vec<String>,
    /// Custom claims.
    pub claims: BTreeMap<String, JsonValue>,
    /// Issued-at time.
    pub issued_at: OffsetDateTime,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
}

/// Password-reset token issued by [`crate::AuthService`].
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordResetToken {
    /// Local user ID.
    pub user_id: String,
    /// Token ID used for one-time storage.
    pub token_id: Uuid,
    /// Signed reset token sent to the user.
    pub token: String,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for PasswordResetToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordResetToken")
            .field("user_id", &self.user_id)
            .field("token_id", &self.token_id)
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl PasswordResetToken {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.token.zeroize();
    }
}

impl Drop for PasswordResetToken {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Verified password-reset token claims.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedPasswordResetToken {
    /// Local user ID.
    pub user_id: String,
    /// Token ID used for one-time consume.
    pub token_id: Uuid,
    /// Token issued-at time.
    pub issued_at: OffsetDateTime,
    /// Token expiry time.
    pub expires_at: OffsetDateTime,
}

/// Host-persisted one-time login challenge.
///
/// `Debug` redacts `code_hash`.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredLoginChallenge {
    /// Challenge ID.
    pub id: Uuid,
    /// Principal being challenged.
    pub principal: String,
    /// Password hash of the one-time code.
    pub code_hash: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
    /// Atomically admitted verification attempts, including successful,
    /// cancelled, and interrupted work. Reservations are never refunded.
    pub attempts: u32,
    /// Maximum admitted verification attempts.
    pub max_attempts: u32,
    /// Consumption time, if consumed.
    pub consumed_at: Option<OffsetDateTime>,
    /// Optional delivery channel label.
    pub channel: Option<String>,
}

impl fmt::Debug for StoredLoginChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredLoginChallenge")
            .field("id", &self.id)
            .field("principal", &self.principal)
            .field("code_hash", &"[redacted]")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("attempts", &self.attempts)
            .field("max_attempts", &self.max_attempts)
            .field("consumed_at", &self.consumed_at)
            .field("channel", &self.channel)
            .finish()
    }
}

impl Drop for StoredLoginChallenge {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl StoredLoginChallenge {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.code_hash.zeroize();
    }
    /// Returns `true` when the challenge has expired.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at <= now
    }

    /// Returns `true` when the challenge has been consumed.
    pub fn is_consumed(&self) -> bool {
        self.consumed_at.is_some()
    }

    /// Returns `true` when no further verification attempt may be admitted.
    pub fn attempts_exhausted(&self) -> bool {
        self.attempts >= self.max_attempts
    }
}

/// Options for a one-time login challenge.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginChallengeOptions {
    /// Numeric code length, 6 to 12 digits.
    pub code_length: usize,
    /// Challenge lifetime.
    pub ttl: Duration,
    /// Maximum admitted verification attempts before rejecting further work,
    /// 1 to 10.
    pub max_attempts: u32,
    /// Optional delivery channel label.
    pub channel: Option<String>,
}

impl Default for LoginChallengeOptions {
    fn default() -> Self {
        Self {
            code_length: 6,
            ttl: Duration::minutes(10),
            max_attempts: 5,
            channel: None,
        }
    }
}

/// Principal and delivery channel a login-challenge verification requires.
///
/// Pass this to [`crate::AuthService::verify_login_challenge_for`] when the
/// host already knows who is completing the challenge, such as a second factor
/// after a password or a step-up for the current session, or when the flow
/// accepts only one delivery channel. Values are compared exactly with the
/// stored challenge, so normalize them the same way as at creation. Every
/// constructor sets at least one value; an unset value is not checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginChallengeExpectation {
    principal: Option<String>,
    channel: Option<String>,
}

impl LoginChallengeExpectation {
    /// Requires the challenge to have been created for exactly this principal.
    pub fn for_principal(principal: impl Into<String>) -> Self {
        Self {
            principal: Some(principal.into()),
            channel: None,
        }
    }

    /// Requires the challenge to carry exactly this delivery channel label.
    pub fn for_channel(channel: impl Into<String>) -> Self {
        Self {
            principal: None,
            channel: Some(channel.into()),
        }
    }

    /// Also requires exactly this principal.
    pub fn with_principal(mut self, principal: impl Into<String>) -> Self {
        self.principal = Some(principal.into());
        self
    }

    /// Also requires exactly this delivery channel label. A challenge created
    /// without a channel never matches.
    pub fn with_channel(mut self, channel: impl Into<String>) -> Self {
        self.channel = Some(channel.into());
        self
    }

    /// Returns the required principal, if any.
    pub fn principal(&self) -> Option<&str> {
        self.principal.as_deref()
    }

    /// Returns the required channel label, if any.
    pub fn channel(&self) -> Option<&str> {
        self.channel.as_deref()
    }

    /// Returns whether a stored challenge satisfies every set value.
    pub(crate) fn matches(&self, challenge: &StoredLoginChallenge) -> bool {
        self.principal
            .as_ref()
            .is_none_or(|principal| principal == &challenge.principal)
            && self
                .channel
                .as_ref()
                .is_none_or(|channel| challenge.channel.as_ref() == Some(channel))
    }
}

/// One-time login challenge returned to the host for delivery.
///
/// `Debug` redacts the raw `code`; serialization still contains it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssuedLoginChallenge {
    /// Challenge ID.
    pub challenge_id: Uuid,
    /// Principal being challenged.
    pub principal: String,
    /// Raw code to deliver to the user.
    pub code: String,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
    /// Maximum failed attempts.
    pub max_attempts: u32,
    /// Optional delivery channel label.
    pub channel: Option<String>,
}

impl fmt::Debug for IssuedLoginChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedLoginChallenge")
            .field("challenge_id", &self.challenge_id)
            .field("principal", &self.principal)
            .field("code", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("max_attempts", &self.max_attempts)
            .field("channel", &self.channel)
            .finish()
    }
}

impl IssuedLoginChallenge {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.code.zeroize();
    }
}

impl Drop for IssuedLoginChallenge {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Result of a successfully verified login challenge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedLoginChallenge {
    /// Challenge ID.
    pub challenge_id: Uuid,
    /// Principal that completed the challenge.
    pub principal: String,
    /// Verification time.
    pub verified_at: OffsetDateTime,
    /// Optional delivery channel label.
    pub channel: Option<String>,
}

/// Generated TOTP secret.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpSecret {
    /// Raw random secret bytes.
    pub raw_secret: Vec<u8>,
    /// Base32-encoded secret used in authenticator apps.
    pub base32_secret: String,
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpSecret")
            .field("raw_secret", &"[redacted]")
            .field("base32_secret", &"[redacted]")
            .finish()
    }
}

impl TotpSecret {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.raw_secret.zeroize();
        self.base32_secret.zeroize();
    }
}

impl Drop for TotpSecret {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// TOTP provisioning details for authenticator apps.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TotpProvisioning {
    /// Issuer displayed by authenticator apps.
    pub issuer: String,
    /// Account name displayed by authenticator apps.
    pub account_name: String,
    /// Base32 secret.
    pub secret: String,
    /// `otpauth://` provisioning URI.
    pub uri: String,
}

impl fmt::Debug for TotpProvisioning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpProvisioning")
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .field("secret", &"[redacted]")
            .field("uri", &"[redacted]")
            .finish()
    }
}

impl TotpProvisioning {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.secret.zeroize();
        self.uri.zeroize();
    }
}

impl Drop for TotpProvisioning {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// TOTP generation and validation options.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TotpOptions {
    /// Number of digits in generated codes, 6 to 8.
    pub digits: u32,
    /// TOTP period length, 15 to 300 seconds.
    pub period_seconds: u64,
    /// Allowed number of time steps before and after the current step, 0 to 2.
    pub allowed_skew: u64,
}

impl Default for TotpOptions {
    fn default() -> Self {
        Self {
            digits: 6,
            period_seconds: 30,
            allowed_skew: 1,
        }
    }
}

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
    /// as [`OidcCallbackInput::browser_binding`]. `None` only when the provider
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
pub struct OidcCallbackInput {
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

impl fmt::Debug for OidcCallbackInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcCallbackInput")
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

impl Drop for OidcCallbackInput {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl OidcCallbackInput {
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
        crate::oidc::zeroize_provider_tokens(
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
    /// External identity that was linked or updated.
    pub external_identity: ExternalIdentity,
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
