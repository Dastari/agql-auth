use std::fmt;

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroize;

use super::{ApiTokenPrincipal, ApiTokenPrincipalKind};

/// Reason an API token was revoked.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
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
#[non_exhaustive]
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
    /// Creates a stored API-token record with empty scopes and optional fields unset.
    pub fn new(
        id: Uuid,
        token_hash: impl Into<String>,
        display_name: impl Into<String>,
        subject: impl Into<String>,
        principal_kind: impl Into<ApiTokenPrincipalKind>,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Self {
        Self {
            id,
            token_hash: token_hash.into(),
            display_name: display_name.into(),
            subject: subject.into(),
            principal_kind: principal_kind.into(),
            scopes: Vec::new(),
            audience: None,
            resource_type: None,
            resource_id: None,
            created_at,
            expires_at,
            last_used_at: None,
            revoked_at: None,
            user_agent: None,
            ip_address: None,
        }
    }

    /// Sets the scopes granted to this stored token.
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the optional intended audience.
    #[must_use]
    pub fn with_audience(mut self, audience: Option<String>) -> Self {
        self.audience = audience;
        self
    }

    /// Sets the optional generic resource binding.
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
#[non_exhaustive]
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
#[non_exhaustive]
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
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the intended audience for the issued token.
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Sets a generic resource binding for the issued token.
    #[must_use]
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
    #[must_use]
    pub fn with_metadata(mut self, metadata: crate::ClientMetadata) -> Self {
        self.metadata = metadata;
        self
    }
}
