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
