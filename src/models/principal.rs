use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::assurance::{MfaAcceptance, SessionAssurance};
use crate::claims::{AccessTokenGrantKind, AccessTokenMetadata};
use crate::scope_match::{
    ScopeMatch, has_all_scopes as scopes_include_all, has_all_scopes_with_matcher,
    has_any_scope as scopes_include_any, has_any_scope_with_matcher, has_scope as scope_exists,
};
use crate::session::SessionContext;

/// Authenticated local user attached to `async-graphql` request data.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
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
    /// Creates an authenticated user with empty roles, scopes, and default
    /// session context and token metadata.
    pub fn new(user_id: impl Into<String>, session_id: Uuid) -> Self {
        Self {
            user_id: user_id.into(),
            session_id,
            roles: Vec::new(),
            scopes: Vec::new(),
            session: SessionContext::default(),
            token_claims: AccessTokenMetadata::default(),
        }
    }

    /// Sets the local roles assigned to this user session.
    #[must_use]
    pub fn with_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.roles = roles.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the local scopes assigned to this user session.
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the typed session context.
    #[must_use]
    pub fn with_session(mut self, session: SessionContext) -> Self {
        self.session = session;
        self
    }

    /// Sets the access-token metadata claims.
    #[must_use]
    pub fn with_token_claims(mut self, token_claims: AccessTokenMetadata) -> Self {
        self.token_claims = token_claims;
        self
    }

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
        has_any_scope_with_matcher(matcher, &self.scopes, required)
    }

    /// Returns `true` when the configured matcher satisfies all required scopes.
    /// An empty requirement list returns `false`.
    pub fn has_all_scopes_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        has_all_scopes_with_matcher(matcher, &self.scopes, required)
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
#[non_exhaustive]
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
    /// Creates an authenticated API-token principal with empty scopes and no
    /// audience or resource binding.
    pub fn new(
        token_id: Uuid,
        subject: impl Into<String>,
        principal_kind: impl Into<ApiTokenPrincipalKind>,
        expires_at: OffsetDateTime,
    ) -> Self {
        Self {
            token_id,
            subject: subject.into(),
            principal_kind: principal_kind.into(),
            scopes: Vec::new(),
            audience: None,
            resource_type: None,
            resource_id: None,
            expires_at,
        }
    }

    /// Sets the local scopes granted to this token.
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the intended audience for this token.
    #[must_use]
    pub fn with_audience(mut self, audience: Option<String>) -> Self {
        self.audience = audience;
        self
    }

    /// Sets the generic resource binding for this token.
    #[must_use]
    pub fn with_resource(
        mut self,
        resource_type: Option<String>,
        resource_id: Option<String>,
    ) -> Self {
        self.resource_type = resource_type;
        self.resource_id = resource_id;
        self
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
        has_any_scope_with_matcher(matcher, &self.scopes, required)
    }

    /// Returns `true` when the configured matcher satisfies all required scopes.
    /// An empty requirement list returns `false`.
    pub fn has_all_scopes_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        has_all_scopes_with_matcher(matcher, &self.scopes, required)
    }
}

/// Authenticated principal that can represent a user session or an API token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthPrincipal {
    /// Existing local user-session principal.
    User(Box<AuthUser>),
    /// Opaque API/service-token principal.
    ApiToken(ApiTokenPrincipal),
}

/// Borrowed view of an authenticated principal without cloning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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
        has_any_scope_with_matcher(matcher, self.scopes(), required)
    }

    /// Returns `true` when the configured matcher satisfies all required scopes.
    /// An empty requirement list returns `false`.
    pub fn has_all_scopes_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        has_all_scopes_with_matcher(matcher, self.scopes(), required)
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
        has_any_scope_with_matcher(matcher, self.scopes(), required)
    }

    /// Returns `true` when the configured matcher satisfies all required scopes.
    /// An empty requirement list returns `false`.
    pub fn has_all_scopes_with<S>(&self, matcher: &dyn ScopeMatch, required: &[S]) -> bool
    where
        S: AsRef<str>,
    {
        has_all_scopes_with_matcher(matcher, self.scopes(), required)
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
