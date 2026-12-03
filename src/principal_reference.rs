//! Safe principal references and current-principal rehydration.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    AccessTokenGrantKind, ActorIdentity, AuthError, AuthPrincipal, AuthResult, AuthUser,
    ExactOperationBinding, ExactScopeMatch, MfaAcceptance, MfaState, ScopeMatch, SessionAssurance,
};

/// Maximum UTF-8 byte length of an authoritative session/security version.
pub const MAX_SESSION_VERSION_LENGTH: usize = 256;

/// Durable principal kind without any credential material.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PrincipalReferenceKind {
    /// A local user session.
    UserSession,
    /// An opaque API token. The value describes the host-defined token kind.
    ApiToken {
        /// Host-defined principal kind such as `service` or `integration`.
        principal_kind: String,
    },
}

/// Upper bound on the authority of a session-bound delegation, persisted with
/// its [`PrincipalReference`].
///
/// It records what the delegated token carried, not current authority:
/// [`ResolvedPrincipal::new`] intersects the resolved parent's grants and
/// assurance with it, so a resolved delegation never gains a grant, MFA
/// satisfaction, AMR/ACR, or assurance context the token did not have.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegationGrantCeiling {
    /// Roles the delegated token carried.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Scopes the delegated token carried.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Typed authorization roles the delegated token carried.
    #[serde(default)]
    pub authorization_roles: Vec<String>,
    /// `auth_time` of the delegated token. The parent's assurance is kept only
    /// while it is present, equals this timestamp, and stays within the
    /// persisted MFA/AMR/ACR/context ceiling below.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    /// Whether the delegated token carried satisfied MFA at issuance.
    ///
    /// Older persisted references without this field deserialize as `false`
    /// and fail closed with no inherited MFA satisfaction.
    #[serde(default)]
    pub mfa_satisfied: bool,
    /// Authentication method references (`amr`) carried by the delegated token.
    ///
    /// Older persisted references without this field deserialize as `None`
    /// and fail closed with no inherited AMR or [`SessionAssurance`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<String>>,
    /// Authentication context class reference (`acr`) carried by the delegated token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// Host/provider assurance context (`SessionAssurance::context`) carried
    /// by the delegated token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_context: Option<String>,
    /// Optional actor authentication method references (`actor.amr`) carried
    /// by the delegated token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actor_amr: Vec<String>,
}

/// Serializable, non-secret reference to an authenticated principal.
///
/// This type intentionally omits bearer tokens, cookies, token hashes and
/// current roles and scopes. Long-lived work must resolve current authority
/// through [`CurrentPrincipalResolver`] rather than trusting a stored
/// authorization snapshot. A session-bound delegation also records its
/// [`DelegationGrantCeiling`], which bounds what resolution can return.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrincipalReference {
    /// Principal kind.
    pub kind: PrincipalReferenceKind,
    /// Stable subject.
    pub subject: String,
    /// User session identifier when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// JWT ID or opaque API-token identifier, never the token itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    /// Session-family identifier when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_family_id: Option<String>,
    /// Closed classification of the source access-token grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_kind: Option<AccessTokenGrantKind>,
    /// Authoritative session/security version when present on the credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_version: Option<String>,
    /// Tenant binding when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Organization identifier when distinct from tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    /// Audience binding when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Resource type binding when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<String>,
    /// Resource identifier binding when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Original actor subject for on-behalf-of work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_subject: Option<String>,
    /// Known credential expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<OffsetDateTime>,
    /// Safe correlation reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Exact registered operation binding when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<ExactOperationBinding>,
    /// Grant ceiling of a session-bound delegation; `None` for other kinds.
    /// A delegation reference without one cannot be resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_ceiling: Option<DelegationGrantCeiling>,
}

impl PrincipalReference {
    /// Returns whether a resolved principal retains the immutable identity and
    /// binding represented by this reference.
    ///
    /// Roles and scopes are deliberately excluded: callers must use the fresh
    /// values on the resolved principal.
    pub fn matches(&self, principal: &AuthPrincipal) -> bool {
        match (&self.kind, principal) {
            (PrincipalReferenceKind::UserSession, AuthPrincipal::User(user)) => {
                let metadata = &user.token_claims;
                if self.grant_kind == Some(AccessTokenGrantKind::SessionBoundDelegation) {
                    return self.subject == user.user_id
                        && option_matches_uuid(self.session_id.as_deref(), user.session_id)
                        && self.session_family_id == metadata.session_family_id
                        && self.session_version == metadata.session_version
                        && self.tenant_id == metadata.tenant_id
                        && self.organization_id == metadata.organization_id
                        && metadata.actor.is_none()
                        && metadata
                            .resource_type
                            .as_ref()
                            .is_none_or(|rt| self.resource_type.as_ref() == Some(rt))
                        && metadata
                            .resource_id
                            .as_ref()
                            .is_none_or(|rid| self.resource_id.as_ref() == Some(rid))
                        && metadata
                            .operation
                            .as_ref()
                            .is_none_or(|op| self.operation.as_ref() == Some(op))
                        && !matches!(
                            metadata.grant_kind,
                            Some(
                                AccessTokenGrantKind::Sessionless
                                    | AccessTokenGrantKind::SessionBoundDelegation
                            )
                        );
                }
                self.subject == user.user_id
                    && option_matches_uuid(self.session_id.as_deref(), user.session_id)
                    && self.session_family_id == metadata.session_family_id
                    && !matches!(
                        self.grant_kind,
                        Some(
                            AccessTokenGrantKind::Sessionless
                                | AccessTokenGrantKind::SessionBoundDelegation
                        )
                    )
                    && !matches!(
                        metadata.grant_kind,
                        Some(
                            AccessTokenGrantKind::Sessionless
                                | AccessTokenGrantKind::SessionBoundDelegation
                        )
                    )
                    && self
                        .session_version
                        .as_ref()
                        .is_none_or(|version| metadata.session_version.as_ref() == Some(version))
                    && self.tenant_id == metadata.tenant_id
                    && self.audience == metadata.audience
                    && self.organization_id == metadata.organization_id
                    && self.resource_type == metadata.resource_type
                    && self.resource_id == metadata.resource_id
                    && self.actor_subject.as_deref()
                        == metadata.actor.as_ref().map(|actor| actor.sub.as_str())
                    && self.operation == metadata.operation
            }
            (
                PrincipalReferenceKind::ApiToken {
                    principal_kind: expected_kind,
                },
                AuthPrincipal::ApiToken(token),
            ) => {
                expected_kind == token.principal_kind.as_str()
                    && self.subject == token.subject
                    && option_matches_uuid(self.token_id.as_deref(), token.token_id)
                    && self.audience == token.audience
                    && self.resource_type == token.resource_type
                    && self.resource_id == token.resource_id
            }
            _ => false,
        }
    }

    fn exact_matches_ignoring_expiry(&self, principal: &AuthPrincipal) -> bool {
        match (&self.kind, principal) {
            (PrincipalReferenceKind::UserSession, AuthPrincipal::User(user)) => {
                let metadata = &user.token_claims;
                let ceiling_matches = if user.is_session_bound_delegation() {
                    self.grant_ceiling.as_ref() == Some(&delegation_grant_ceiling(user))
                } else {
                    self.grant_ceiling.is_none()
                };
                self.subject == user.user_id
                    && option_matches_uuid(self.session_id.as_deref(), user.session_id)
                    && self.token_id == metadata.jti
                    && self.session_family_id == metadata.session_family_id
                    && self.grant_kind == metadata.grant_kind
                    && self.session_version == metadata.session_version
                    && self.tenant_id == metadata.tenant_id
                    && self.organization_id == metadata.organization_id
                    && self.audience == metadata.audience
                    && self.resource_type == metadata.resource_type
                    && self.resource_id == metadata.resource_id
                    && self.actor_subject.as_deref()
                        == metadata.actor.as_ref().map(|actor| actor.sub.as_str())
                    && self.correlation_id == metadata.correlation_id
                    && self.operation == metadata.operation
                    && ceiling_matches
            }
            (
                PrincipalReferenceKind::ApiToken {
                    principal_kind: expected_kind,
                },
                AuthPrincipal::ApiToken(token),
            ) => {
                expected_kind == token.principal_kind.as_str()
                    && self.subject == token.subject
                    && self.session_id.is_none()
                    && option_matches_uuid(self.token_id.as_deref(), token.token_id)
                    && self.session_family_id.is_none()
                    && self.grant_kind.is_none()
                    && self.session_version.is_none()
                    && self.tenant_id.is_none()
                    && self.organization_id.is_none()
                    && self.audience == token.audience
                    && self.resource_type == token.resource_type
                    && self.resource_id == token.resource_id
                    && self.actor_subject.is_none()
                    && self.correlation_id.is_none()
                    && self.operation.is_none()
                    && self.grant_ceiling.is_none()
            }
            _ => false,
        }
    }
}

fn delegation_grant_ceiling(user: &AuthUser) -> DelegationGrantCeiling {
    let metadata = &user.token_claims;
    let assurance = user.session.assurance.as_ref();
    let auth_time = match (
        metadata.auth_time,
        assurance.map(SessionAssurance::auth_time),
    ) {
        (Some(claim_at), Some(assurance_at)) => (claim_at == assurance_at).then_some(claim_at),
        (Some(claim_at), None) => Some(claim_at),
        (None, _) => None,
    };
    let mfa_satisfied = match assurance {
        Some(a) => user.session.mfa.satisfied && a.mfa == MfaAcceptance::Satisfied,
        None => user.session.mfa.satisfied,
    };
    let amr = match (&metadata.amr, assurance) {
        (Some(claim_amr), Some(a)) => Some(
            claim_amr
                .iter()
                .filter(|method| a.methods.contains(method))
                .cloned()
                .collect(),
        ),
        (Some(claim_amr), None) => Some(claim_amr.clone()),
        (None, Some(a)) => Some(a.methods.clone()),
        (None, None) => None,
    };
    let acr = match (&metadata.acr, assurance.and_then(|a| a.acr.as_ref())) {
        (Some(claim_acr), Some(assurance_acr)) => {
            (claim_acr == assurance_acr).then(|| claim_acr.clone())
        }
        (Some(claim_acr), None) => Some(claim_acr.clone()),
        (None, Some(assurance_acr)) => Some(assurance_acr.clone()),
        (None, None) => None,
    };
    let assurance_context = assurance.and_then(|a| a.context.clone());
    DelegationGrantCeiling {
        roles: user.roles.clone(),
        scopes: user.scopes.clone(),
        authorization_roles: metadata.authorization_roles.clone(),
        auth_time,
        mfa_satisfied,
        amr,
        acr,
        assurance_context,
        actor_amr: metadata
            .actor
            .as_ref()
            .map(|actor| actor.amr.clone())
            .unwrap_or_default(),
    }
}

fn option_matches_uuid(expected: Option<&str>, actual: Uuid) -> bool {
    let mut buf = Uuid::encode_buffer();
    expected == Some(actual.hyphenated().encode_lower(&mut buf))
}

impl AuthPrincipal {
    /// Creates a durable, non-secret reference suitable for background work.
    pub fn reference(&self) -> PrincipalReference {
        match self {
            AuthPrincipal::User(user) => {
                let metadata = &user.token_claims;
                PrincipalReference {
                    kind: PrincipalReferenceKind::UserSession,
                    subject: user.user_id.clone(),
                    session_id: Some(user.session_id.to_string()),
                    token_id: metadata.jti.clone(),
                    session_family_id: metadata.session_family_id.clone(),
                    grant_kind: metadata.grant_kind,
                    session_version: metadata.session_version.clone(),
                    tenant_id: metadata.tenant_id.clone(),
                    organization_id: metadata.organization_id.clone(),
                    audience: metadata.audience.clone(),
                    resource_type: metadata.resource_type.clone(),
                    resource_id: metadata.resource_id.clone(),
                    actor_subject: metadata.actor.as_ref().map(|actor| actor.sub.clone()),
                    expires_at: metadata.expires_at,
                    correlation_id: metadata.correlation_id.clone(),
                    operation: metadata.operation.clone(),
                    grant_ceiling: user
                        .is_session_bound_delegation()
                        .then(|| delegation_grant_ceiling(user)),
                }
            }
            AuthPrincipal::ApiToken(token) => PrincipalReference {
                kind: PrincipalReferenceKind::ApiToken {
                    principal_kind: token.principal_kind.as_str().to_owned(),
                },
                subject: token.subject.clone(),
                session_id: None,
                token_id: Some(token.token_id.to_string()),
                session_family_id: None,
                grant_kind: None,
                session_version: None,
                tenant_id: None,
                organization_id: None,
                audience: token.audience.clone(),
                resource_type: token.resource_type.clone(),
                resource_id: token.resource_id.clone(),
                actor_subject: None,
                expires_at: Some(token.expires_at),
                correlation_id: None,
                operation: None,
                grant_ceiling: None,
            },
        }
    }
}

/// Freshly rehydrated principal paired with the reference used to resolve it.
///
/// For a session-bound delegation, [`Self::principal`] is never the parent
/// session itself: it is the delegated view described at [`Self::new`].
#[derive(Debug, Clone)]
pub struct ResolvedPrincipal {
    reference: PrincipalReference,
    principal: AuthPrincipal,
    resolved_at: OffsetDateTime,
    current_session_authority: bool,
    /// Resolved parent session of a delegation, kept only for matching.
    delegation_parent: Option<AuthPrincipal>,
}

impl ResolvedPrincipal {
    /// Creates a resolved principal after verifying immutable identity,
    /// resource bindings, and expiry using [`ExactScopeMatch`].
    ///
    /// For hierarchical scope matching during delegation resolution, use
    /// [`Self::new_with_scope_matcher`].
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Forbidden`] when the host resolved a different
    /// principal or binding than the requested reference, or when a delegation
    /// is missing a ceiling, session version, or session family, or resolves
    /// against an actor-bearing parent. Returns [`AuthError::AccessTokenExpired`]
    /// (or [`AuthError::ApiTokenExpired`] for API tokens) when the resolved
    /// principal or delegation reference has expired or carries no expiry.
    ///
    /// For a session-bound delegation the host resolves the underlying
    /// authoritative user session; subject, session, family, tenant,
    /// organization, and session version must match exactly, the parent must
    /// not carry an `actor` claim, and the reference must carry its
    /// [`DelegationGrantCeiling`] (references persisted before 0.27 do not and
    /// are refused). [`Self::principal`] is then a delegated view of that
    /// parent, never more than the delegated token had:
    ///
    /// - roles and authorization roles are the ceiling's values retained only
    ///   while the parent still holds them, and scopes are the ceiling's values
    ///   retained only while the parent satisfies them under the scope matcher;
    /// - the reference's token ID, audience, actor (including persisted
    ///   `actor_amr`), resource, operation and correlation replace the
    ///   parent's, parent `cnf` is cleared, and the grant kind stays
    ///   [`AccessTokenGrantKind::SessionBoundDelegation`];
    /// - expiry is the earlier of the delegated token's and the parent's; a
    ///   reference or parent that has expired at `resolved_at`, or carries no
    ///   expiry, is refused with [`AuthError::AccessTokenExpired`];
    /// - the parent's assurance is kept only when `ceiling.auth_time` and
    ///   `ceiling.amr` are present, match the parent's authentication, and are
    ///   narrowed to the ceiling's MFA/AMR/ACR/context bounds; custom
    ///   additional claims are dropped.
    ///
    /// The operation must still enforce the delegation bindings.
    pub fn new(
        reference: PrincipalReference,
        principal: AuthPrincipal,
        resolved_at: OffsetDateTime,
    ) -> AuthResult<Self> {
        Self::new_with_scope_matcher(reference, principal, resolved_at, &ExactScopeMatch)
    }

    /// Creates a resolved principal like [`Self::new`], intersecting delegated
    /// scopes against the parent's current scopes using `scope_matcher`.
    ///
    /// Use this when the host authorizes scopes with a hierarchical matcher
    /// (such as [`crate::HierarchicalScopeMatch`]) so a parent holding
    /// `records.*` retains a delegated `records.read` scope without widening it.
    pub fn new_with_scope_matcher(
        reference: PrincipalReference,
        principal: AuthPrincipal,
        resolved_at: OffsetDateTime,
        scope_matcher: &dyn ScopeMatch,
    ) -> AuthResult<Self> {
        if !reference.matches(&principal) {
            return Err(AuthError::Forbidden);
        }
        if reference.grant_kind == Some(AccessTokenGrantKind::SessionBoundDelegation) {
            let (AuthPrincipal::User(parent), Some(ceiling)) =
                (&principal, reference.grant_ceiling.as_ref())
            else {
                return Err(AuthError::Forbidden);
            };
            if parent.token_claims.actor.is_some()
                || reference.session_version.as_ref().is_none_or(|version| {
                    version.trim().is_empty() || version.len() > MAX_SESSION_VERSION_LENGTH
                })
                || reference
                    .session_family_id
                    .as_ref()
                    .is_none_or(|family| family.trim().is_empty())
            {
                return Err(AuthError::Forbidden);
            }
            // Both the delegation reference and the parent session must have
            // live deadlines; without one neither resolves.
            if reference
                .expires_at
                .is_none_or(|expiry| expiry <= resolved_at)
                || parent
                    .token_claims
                    .expires_at
                    .is_none_or(|expiry| expiry <= resolved_at)
            {
                return Err(AuthError::AccessTokenExpired);
            }
            let delegated = AuthPrincipal::User(Box::new(delegated_view(
                &reference,
                ceiling,
                parent,
                scope_matcher,
            )));
            return Ok(Self {
                reference,
                principal: delegated,
                resolved_at,
                current_session_authority: false,
                delegation_parent: Some(principal),
            });
        }

        if principal
            .expires_at()
            .is_none_or(|expiry| expiry <= resolved_at)
        {
            return Err(match principal {
                AuthPrincipal::User(_) => AuthError::AccessTokenExpired,
                AuthPrincipal::ApiToken(_) => AuthError::ApiTokenExpired,
            });
        }

        Ok(Self {
            reference,
            principal,
            resolved_at,
            current_session_authority: false,
            delegation_parent: None,
        })
    }

    /// Pairs an original ordinary user credential with current session authority.
    ///
    /// Use only after an authoritative read of an enabled, unrevoked ordinary
    /// session and its current grants. This does not authenticate the original
    /// credential or check its status: sensitive revalidation independently
    /// checks that exact original token through [`crate::TokenStatusChecker`].
    /// The current session need not have the access token's jti, correlation or
    /// expiry. Neither principal is rewritten. Subject, session, family, tenant,
    /// audience, organization, resource, actor, operation and any accepted
    /// session version must match; both grant kinds must explicitly be ordinary
    /// user sessions. A current security version and distinct, live current
    /// expiry are mandatory.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Forbidden`] for unsupported kinds or invalid identity,
    /// bindings or version proof, and [`AuthError::AccessTokenExpired`] for a
    /// missing/expired original or current deadline. Sessionless credentials,
    /// API tokens and delegation cannot use this constructor.
    pub fn from_current_session(
        reference: PrincipalReference,
        principal: AuthPrincipal,
        resolved_at: OffsetDateTime,
    ) -> AuthResult<Self> {
        let AuthPrincipal::User(user) = &principal else {
            return Err(AuthError::Forbidden);
        };
        let metadata = &user.token_claims;
        if reference.kind != PrincipalReferenceKind::UserSession
            || reference.grant_kind != Some(AccessTokenGrantKind::UserSession)
            || metadata.grant_kind != Some(AccessTokenGrantKind::UserSession)
            || reference.subject.trim().is_empty()
            || reference
                .token_id
                .as_ref()
                .is_none_or(|id| id.trim().is_empty())
            || reference.session_id.is_none()
            || reference
                .session_family_id
                .as_ref()
                .is_none_or(|id| id.trim().is_empty())
            || metadata.session_version.as_ref().is_none_or(|version| {
                version.trim().is_empty() || version.len() > MAX_SESSION_VERSION_LENGTH
            })
        {
            return Err(AuthError::Forbidden);
        }
        if reference
            .expires_at
            .is_none_or(|expiry| expiry <= resolved_at)
            || metadata
                .expires_at
                .is_none_or(|expiry| expiry <= resolved_at)
        {
            return Err(AuthError::AccessTokenExpired);
        }
        let mut resolved = Self::new(reference, principal, resolved_at)?;
        resolved.current_session_authority = true;
        Ok(resolved)
    }

    pub(crate) fn matches_sensitive_reference(&self, reference: &PrincipalReference) -> bool {
        self.reference() == reference
            && if self.current_session_authority
                || reference.grant_kind == Some(AccessTokenGrantKind::SessionBoundDelegation)
            {
                // Ordinary sessions opt in only through the validated constructor.
                // Both paths still require independent original-token status.
                reference.matches(self.delegation_parent.as_ref().unwrap_or(self.principal()))
            } else {
                // Current authoritative expiry may have been tightened (or differ)
                // relative to the accepted credential; sensitive revalidation
                // clamps the returned expiry to `min(accepted, current)`.
                reference.exact_matches_ignoring_expiry(self.principal())
            }
    }

    /// Returns the durable reference.
    pub fn reference(&self) -> &PrincipalReference {
        &self.reference
    }

    /// Returns the freshly resolved principal and its current authority.
    ///
    /// For a session-bound delegation this is the narrowed delegated view, not
    /// the parent session; see [`Self::new`].
    pub fn principal(&self) -> &AuthPrincipal {
        &self.principal
    }

    /// Returns when resolution completed.
    pub fn resolved_at(&self) -> OffsetDateTime {
        self.resolved_at
    }

    /// Consumes the wrapper and returns [`Self::principal`].
    pub fn into_principal(self) -> AuthPrincipal {
        self.principal
    }
}

/// Clears all authentication-time, AMR, ACR, structured assurance, and MFA
/// fields on a user principal.
pub(crate) fn clear_user_assurance(user: &mut AuthUser) {
    user.token_claims.auth_time = None;
    user.token_claims.amr = None;
    user.token_claims.acr = None;
    user.session.assurance = None;
    user.session.mfa = MfaState::default();
}

/// Projects a resolved parent session onto a delegation reference.
fn delegated_view(
    reference: &PrincipalReference,
    ceiling: &DelegationGrantCeiling,
    parent: &AuthUser,
    scope_matcher: &dyn ScopeMatch,
) -> AuthUser {
    let mut user = parent.clone();
    user.roles = ceiling
        .roles
        .iter()
        .filter(|role| parent.roles.contains(role))
        .cloned()
        .collect();
    user.scopes = ceiling
        .scopes
        .iter()
        .filter(|scope| scope_matcher.has_scope(&parent.scopes, scope))
        .cloned()
        .collect();
    let claims = &mut user.token_claims;
    claims.authorization_roles = ceiling
        .authorization_roles
        .iter()
        .filter(|role| parent.token_claims.authorization_roles.contains(role))
        .cloned()
        .collect();
    claims.jti = reference.token_id.clone();
    claims.audience = reference.audience.clone();
    claims.grant_kind = Some(AccessTokenGrantKind::SessionBoundDelegation);
    claims.session_version = reference.session_version.clone();
    claims.actor = reference.actor_subject.clone().map(|sub| ActorIdentity {
        sub,
        amr: ceiling.actor_amr.clone(),
    });
    // Never leak the parent session's confirmation (`cnf`) binding onto a
    // delegated view; `PrincipalReference` does not carry delegation `cnf`.
    claims.cnf = None;
    claims.resource_type = reference.resource_type.clone();
    claims.resource_id = reference.resource_id.clone();
    claims.correlation_id = reference.correlation_id.clone();
    claims.operation = reference.operation.clone();
    claims.expires_at = reference.expires_at.map(|delegated| {
        claims
            .expires_at
            .map_or(delegated, |parent| delegated.min(parent))
    });
    claims.additional.clear();
    reconcile_delegated_assurance(&mut user, ceiling);
    user
}

fn reconcile_delegated_assurance(user: &mut AuthUser, ceiling: &DelegationGrantCeiling) {
    let Some(expected_auth_time) = ceiling.auth_time else {
        clear_user_assurance(user);
        return;
    };
    let Some(ceiling_amr) = ceiling.amr.as_ref() else {
        // Older persisted ceilings without AMR/assurance ceiling fields fail
        // closed with no inherited MFA or assurance.
        clear_user_assurance(user);
        return;
    };
    if user.token_claims.auth_time != Some(expected_auth_time) {
        clear_user_assurance(user);
        return;
    }

    let narrowed_claim_amr: Option<Vec<String>> =
        user.token_claims.amr.as_ref().map(|parent_amr| {
            parent_amr
                .iter()
                .filter(|method| ceiling_amr.contains(method))
                .cloned()
                .collect()
        });
    let narrowed_claim_acr = if ceiling.acr.is_some() && user.token_claims.acr == ceiling.acr {
        ceiling.acr.clone()
    } else {
        None
    };

    if let Some(mut parent_assurance) = user.session.assurance.take() {
        let valid = parent_assurance.validate().is_ok()
            && parent_assurance.auth_time() == expected_auth_time
            && parent_assurance.context == ceiling.assurance_context;
        if !valid {
            clear_user_assurance(user);
            return;
        }
        parent_assurance.methods.retain(|method| {
            ceiling_amr.contains(method)
                && narrowed_claim_amr
                    .as_ref()
                    .is_none_or(|claim_amr| claim_amr.contains(method))
        });
        parent_assurance.acr = if ceiling.acr.is_some() && parent_assurance.acr == ceiling.acr {
            narrowed_claim_acr
        } else {
            None
        };
        let mfa_ok = ceiling.mfa_satisfied
            && parent_assurance.mfa == MfaAcceptance::Satisfied
            && user.session.mfa.satisfied;
        if mfa_ok {
            parent_assurance.mfa = MfaAcceptance::Satisfied;
            user.session.mfa = parent_assurance.mfa_state();
        } else {
            parent_assurance.mfa = MfaAcceptance::Unsatisfied;
            user.session.mfa = MfaState::default();
        }
        user.token_claims.amr = Some(parent_assurance.methods.clone());
        user.token_claims.acr = parent_assurance.acr.clone();
        user.session.assurance = Some(parent_assurance);
    } else {
        user.token_claims.amr = narrowed_claim_amr;
        user.token_claims.acr = narrowed_claim_acr;
        if !ceiling.mfa_satisfied || !user.session.mfa.satisfied {
            user.session.mfa = MfaState::default();
        } else {
            user.session.mfa.methods.clear();
        }
    }
}

/// Host implementation that resolves current principal authority from a safe
/// durable reference.
#[async_trait]
pub trait CurrentPrincipalResolver: Send + Sync {
    /// Rehydrates current identity, roles, scopes, membership, assurance, and
    /// token/session status.
    ///
    /// Implementations must fail closed on store/status errors and construct
    /// the result with [`ResolvedPrincipal::new`] (or
    /// [`ResolvedPrincipal::new_with_scope_matcher`] when hierarchical scopes
    /// are enabled).
    async fn resolve(&self, reference: &PrincipalReference) -> AuthResult<ResolvedPrincipal>;
}

/// Opaque result of a read-only authoritative active-session verification.
///
/// Hosts construct this only inside [`VerifiedActiveUserSessionResolver`]
/// after reading the active-session record without touching idle-expiry or
/// last-active state. The issuance API verifies the result is for the exact
/// requested subject/session and never accepts an `AuthUser` directly as
/// verification proof.
#[derive(Clone)]
pub struct VerifiedActiveUserSession {
    reference: PrincipalReference,
    user: AuthUser,
    session_version: String,
    absolute_expires_at: OffsetDateTime,
    idle_expires_at: Option<OffsetDateTime>,
    verified_at: OffsetDateTime,
}

impl VerifiedActiveUserSession {
    /// Creates a verified snapshot from one authoritative active-session read.
    ///
    /// Returns an error when identity, session, family, tenant, organization,
    /// grant kind, actor state, version, or lifetime does not match the
    /// requested reference or ordinary-session invariants. Revoked sessions
    /// must be rejected by the resolver before constructing this value.
    pub fn from_authoritative_record(
        reference: PrincipalReference,
        mut user: AuthUser,
        session_version: impl Into<String>,
        absolute_expires_at: OffsetDateTime,
        idle_expires_at: Option<OffsetDateTime>,
        verified_at: OffsetDateTime,
    ) -> AuthResult<Self> {
        if reference.kind != PrincipalReferenceKind::UserSession
            || reference.grant_kind == Some(AccessTokenGrantKind::Sessionless)
        {
            return Err(AuthError::Forbidden);
        }
        if user.require_session_management_eligible().is_err()
            || user.user_id.trim().is_empty()
            || user
                .token_claims
                .session_family_id
                .as_ref()
                .is_none_or(|family| family.trim().is_empty())
        {
            return Err(AuthError::Forbidden);
        }
        let session_version = session_version.into();
        if session_version.trim().is_empty() || session_version.len() > MAX_SESSION_VERSION_LENGTH {
            return Err(AuthError::InvalidConfiguration(
                "authoritative session version is invalid".to_string(),
            ));
        }
        if user
            .token_claims
            .session_version
            .as_ref()
            .is_some_and(|existing| existing != &session_version)
        {
            return Err(AuthError::Forbidden);
        }
        if reference
            .session_version
            .as_ref()
            .is_some_and(|expected| expected != &session_version)
        {
            return Err(AuthError::Forbidden);
        }
        if reference.subject != user.user_id
            || !option_matches_uuid(reference.session_id.as_deref(), user.session_id)
            || reference.session_family_id != user.token_claims.session_family_id
            || reference.tenant_id != user.token_claims.tenant_id
            || reference.organization_id != user.token_claims.organization_id
        {
            return Err(AuthError::Forbidden);
        }
        let effective_expires_at = idle_expires_at
            .map(|idle| idle.min(absolute_expires_at))
            .unwrap_or(absolute_expires_at);
        if effective_expires_at <= verified_at {
            return Err(AuthError::AccessTokenExpired);
        }
        if user
            .token_claims
            .expires_at
            .is_some_and(|token_exp| token_exp <= verified_at)
        {
            return Err(AuthError::AccessTokenExpired);
        }

        user.token_claims.session_version = Some(session_version.clone());
        user.token_claims.expires_at = Some(
            user.token_claims
                .expires_at
                .map_or(effective_expires_at, |token_exp| {
                    token_exp.min(effective_expires_at)
                }),
        );
        Ok(Self {
            reference,
            user,
            session_version,
            absolute_expires_at,
            idle_expires_at,
            verified_at,
        })
    }

    /// Returns the exact reference verified by the authoritative read.
    pub fn reference(&self) -> &PrincipalReference {
        &self.reference
    }

    /// Returns the current authoritative user/session projection.
    pub fn user(&self) -> &AuthUser {
        &self.user
    }

    /// Returns the authoritative session/security version.
    pub fn session_version(&self) -> &str {
        &self.session_version
    }

    /// Returns the absolute session expiry.
    pub fn absolute_expires_at(&self) -> OffsetDateTime {
        self.absolute_expires_at
    }

    /// Returns the idle expiry, when the host session uses one.
    pub fn idle_expires_at(&self) -> Option<OffsetDateTime> {
        self.idle_expires_at
    }

    /// Returns when the authoritative read completed.
    pub fn verified_at(&self) -> OffsetDateTime {
        self.verified_at
    }

    pub(crate) fn effective_expires_at(&self) -> OffsetDateTime {
        self.idle_expires_at
            .map(|idle| idle.min(self.absolute_expires_at))
            .unwrap_or(self.absolute_expires_at)
    }
}

impl std::fmt::Debug for VerifiedActiveUserSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedActiveUserSession")
            .field("reference", &self.reference)
            .field("user", &self.user)
            .field("session_version", &self.session_version)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .field("idle_expires_at", &self.idle_expires_at)
            .field("verified_at", &self.verified_at)
            .finish()
    }
}

/// Read-only host adapter used by delegated issuance to re-read the current
/// active session inside [`crate::AuthService`].
#[async_trait]
pub trait VerifiedActiveUserSessionResolver: Send + Sync {
    /// Re-reads one authoritative session without extending idle expiry or
    /// updating interactive last-active state.
    ///
    /// Implementations must reject revoked/expired records and return a value
    /// created with [`VerifiedActiveUserSession::from_authoritative_record`].
    async fn resolve_active_user_session(
        &self,
        reference: &PrincipalReference,
    ) -> AuthResult<VerifiedActiveUserSession>;
}
