use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroize;

use super::AuthUser;
use crate::session::SessionContext;

/// User record returned by the host's [`crate::UserStore`].
///
/// `Debug` redacts `password_hash`.
#[derive(Clone, Serialize, Deserialize)]
#[non_exhaustive]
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
    /// Creates an enabled user record with empty roles and scopes.
    pub fn new(
        id: impl Into<String>,
        principal: impl Into<String>,
        password_hash: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            principal: principal.into(),
            password_hash: password_hash.into(),
            roles: Vec::new(),
            scopes: Vec::new(),
            disabled: false,
        }
    }

    /// Sets the user's local roles.
    #[must_use]
    pub fn with_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.roles = roles.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the user's local scopes.
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Marks the user enabled (`false`) or disabled (`true`).
    #[must_use]
    pub fn with_disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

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
#[non_exhaustive]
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
#[non_exhaustive]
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
    /// Creates a stored refresh-token record with default grant source, empty
    /// roles/scopes, and optional fields unset.
    pub fn new(
        id: Uuid,
        user_id: impl Into<String>,
        session_id: Uuid,
        session_family_id: Uuid,
        token_hash: impl Into<String>,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Self {
        Self {
            id,
            user_id: user_id.into(),
            session_id,
            session_family_id,
            grant_source: crate::RefreshGrantSource::default(),
            authorization_roles: Vec::new(),
            roles: Vec::new(),
            scopes: Vec::new(),
            session: SessionContext::default(),
            refreshable_metadata: None,
            token_hash: token_hash.into(),
            created_at,
            expires_at,
            session_expires_at: None,
            last_used_at: None,
            revoked_at: None,
            replaced_by_token_id: None,
            user_agent: None,
            ip_address: None,
        }
    }

    /// Sets the refresh grant authority source.
    #[must_use]
    pub fn with_grant_source(mut self, grant_source: crate::RefreshGrantSource) -> Self {
        self.grant_source = grant_source;
        self
    }

    /// Sets the typed authorization-role ceiling.
    #[must_use]
    pub fn with_authorization_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.authorization_roles = roles.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the application role ceiling.
    #[must_use]
    pub fn with_roles<I, S>(mut self, roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.roles = roles.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the local scopes bound to this refresh token.
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the session context bound to this refresh token.
    #[must_use]
    pub fn with_session(mut self, session: SessionContext) -> Self {
        self.session = session;
        self
    }

    /// Sets the refreshable token metadata preserved across rotation.
    #[must_use]
    pub fn with_refreshable_metadata(
        mut self,
        refreshable_metadata: Option<crate::RefreshableTokenMetadata>,
    ) -> Self {
        self.refreshable_metadata = refreshable_metadata;
        self
    }

    /// Sets the absolute expiry of the session family.
    #[must_use]
    pub fn with_session_expires_at(mut self, session_expires_at: Option<OffsetDateTime>) -> Self {
        self.session_expires_at = session_expires_at;
        self
    }

    /// Sets the last successful use timestamp.
    #[must_use]
    pub fn with_last_used_at(mut self, last_used_at: Option<OffsetDateTime>) -> Self {
        self.last_used_at = last_used_at;
        self
    }

    /// Sets the revocation timestamp.
    #[must_use]
    pub fn with_revoked_at(mut self, revoked_at: Option<OffsetDateTime>) -> Self {
        self.revoked_at = revoked_at;
        self
    }

    /// Sets the replacement token ID after rotation.
    #[must_use]
    pub fn with_replaced_by_token_id(mut self, replaced_by_token_id: Option<Uuid>) -> Self {
        self.replaced_by_token_id = replaced_by_token_id;
        self
    }

    /// Sets the last recorded user-agent metadata.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: Option<String>) -> Self {
        self.user_agent = user_agent;
        self
    }

    /// Sets the last recorded IP address metadata.
    #[must_use]
    pub fn with_ip_address(mut self, ip_address: Option<String>) -> Self {
        self.ip_address = ip_address;
        self
    }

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
#[non_exhaustive]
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
