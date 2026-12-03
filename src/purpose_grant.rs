//! Generic, purpose-bound authorization grant references.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{AuthPrincipal, PrincipalReferenceKind};

/// Exact requested execution boundary evaluated against a
/// [`PurposeBoundGrantReference`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurposeGrantBoundary<'a> {
    /// Intended audience/destination class.
    pub audience: &'a str,
    /// Resource type.
    pub resource_type: &'a str,
    /// Resource identifier.
    pub resource_id: &'a str,
    /// Generic action being requested.
    pub action: &'a str,
    /// Purpose limitation being requested.
    pub purpose: &'a str,
}

/// A non-secret reference to a purpose-bound grant or consent.
///
/// Domain-specific policy and payload manifests remain in the consuming
/// crate. This type only binds who granted what generic action, for which
/// audience/resource/purpose, and for how long.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PurposeBoundGrantReference {
    /// Stable grant identifier.
    pub grant_id: Uuid,
    /// Principal kind that granted or received the authority.
    pub principal_kind: PrincipalReferenceKind,
    /// Subject that granted or received the authority.
    pub subject: String,
    /// Intended audience/destination class.
    pub audience: String,
    /// Resource type.
    pub resource_type: String,
    /// Resource identifier.
    pub resource_id: String,
    /// Generic action being granted.
    pub action: String,
    /// Purpose limitation.
    pub purpose: String,
    /// Grant time.
    pub granted_at: OffsetDateTime,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
    /// Revocation time, when revoked. Any `Some(_)` value is treated as
    /// unconditionally revoked regardless of clock skew.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<OffsetDateTime>,
    /// Optional assurance context reference, never an authentication secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_ref: Option<String>,
}

impl PurposeBoundGrantReference {
    /// Evaluates this reference against the current principal and exact
    /// requested boundary.
    pub fn evaluate(
        &self,
        principal: &AuthPrincipal,
        boundary: PurposeGrantBoundary<'_>,
        now: OffsetDateTime,
    ) -> PurposeGrantStatus {
        if self.revoked_at.is_some() {
            return PurposeGrantStatus::Revoked;
        }
        if self.granted_at >= self.expires_at || now < self.granted_at || now >= self.expires_at {
            return PurposeGrantStatus::Expired;
        }
        let kind_matches = match (&self.principal_kind, principal) {
            (PrincipalReferenceKind::UserSession, AuthPrincipal::User(_)) => true,
            (
                PrincipalReferenceKind::ApiToken { principal_kind },
                AuthPrincipal::ApiToken(token),
            ) => {
                !principal_kind.trim().is_empty() && principal_kind == token.principal_kind.as_str()
            }
            _ => false,
        };
        if !kind_matches
            || self.subject.trim().is_empty()
            || principal.subject().trim().is_empty()
            || principal.subject() != self.subject
        {
            return PurposeGrantStatus::SubjectMismatch;
        }
        if self.audience.trim().is_empty()
            || boundary.audience.trim().is_empty()
            || self.audience != boundary.audience
        {
            return PurposeGrantStatus::AudienceMismatch;
        }
        if self.resource_type.trim().is_empty()
            || boundary.resource_type.trim().is_empty()
            || self.resource_id.trim().is_empty()
            || boundary.resource_id.trim().is_empty()
            || self.resource_type != boundary.resource_type
            || self.resource_id != boundary.resource_id
        {
            return PurposeGrantStatus::ResourceMismatch;
        }
        if self.action.trim().is_empty()
            || boundary.action.trim().is_empty()
            || self.action != boundary.action
        {
            return PurposeGrantStatus::ActionMismatch;
        }
        if self.purpose.trim().is_empty()
            || boundary.purpose.trim().is_empty()
            || self.purpose != boundary.purpose
        {
            return PurposeGrantStatus::PurposeMismatch;
        }
        PurposeGrantStatus::Active
    }
}

/// Stable result of evaluating a purpose-bound grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurposeGrantStatus {
    /// Grant is currently valid for the exact boundary.
    Active,
    /// Grant has expired or is not active yet.
    Expired,
    /// Grant was revoked.
    Revoked,
    /// Current principal kind or subject differs from the grant.
    SubjectMismatch,
    /// Audience differs.
    AudienceMismatch,
    /// Resource differs.
    ResourceMismatch,
    /// Action differs.
    ActionMismatch,
    /// Purpose differs.
    PurposeMismatch,
}
