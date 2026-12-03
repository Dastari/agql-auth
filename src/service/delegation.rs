use std::collections::BTreeMap;

use serde_json::Value as JsonValue;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::AuthService;
use crate::AuthResult;
use crate::assurance::SessionAssurance;
use crate::claims::{AccessTokenGrantKind, AccessTokenMetadata};
use crate::config::AuthConfig;
use crate::errors::AuthError;
use crate::grant::{
    AccessTokenOnlyGrant, AccessTokenOnlyRequest, SessionBoundAccessTokenOnlyRequest,
    SessionBoundDelegationBinding,
};
use crate::models::{AuthPrincipal, AuthUser};
use crate::principal_reference::{PrincipalReferenceKind, ResolvedPrincipal};
use crate::stores::{RefreshTokenStore, UserStore};
use crate::token_decode::ACCESS_TOKEN_PURPOSE;
use crate::util::dedupe_stable;

const RESERVED_ACCESS_TOKEN_CLAIMS: &[&str] = &[
    "typ",
    "token_type",
    "token_kind",
    "grant_kind",
    "sub",
    "subject",
    "subject_id",
    "user_id",
    "sid",
    "session_id",
    "session_version",
    "security_version",
    "roles",
    "role",
    "authorization_roles",
    "scope",
    "scopes",
    "ctx",
    "purpose",
    "iss",
    "aud",
    "audience",
    "exp",
    "expires_at",
    "iat",
    "issued_at",
    "nbf",
    "jti",
    "token_id",
    "tenant_id",
    "tenant",
    "tenantid",
    "organization_id",
    "session_family_id",
    "actor",
    "act",
    "azp",
    "authorized_party",
    "auth_time",
    "authentication_time",
    "amr",
    "acr",
    "cnf",
    "resource",
    "resource_type",
    "resource_id",
    "correlation_id",
    "correlationid",
    "operation",
    "operation_name",
    "operation_hash",
    "document_sha256",
];

impl<U, R> AuthService<U, R>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
{
    /// Issues a short-lived access token without writing a refresh-token row.
    ///
    /// This is intended for host-verified service, device, or one-shot grants
    /// that should validate like normal user-shaped access tokens but must not
    /// create a refreshable session. This does not authenticate the supplied
    /// subject, validate external evidence, or establish an active browser
    /// session. The host authorizes all grants and bindings before calling it;
    /// resource servers must enforce those bindings during use. For delegation
    /// from a real active session use [`Self::issue_session_bound_access_token_only`].
    pub fn issue_access_token_only(
        &self,
        request: AccessTokenOnlyRequest,
    ) -> AuthResult<AccessTokenOnlyGrant> {
        validate_access_token_only_request(&request, &self.config)?;
        let now = self.session_clock.now();
        let ttl = request.ttl.unwrap_or(self.config.access_token_ttl);

        let mut session = request.session;
        let (auth_time, amr, acr) = if let Some(assurance) = session.assurance.as_ref() {
            assurance
                .validate()
                .map_err(|error| AuthError::InvalidConfiguration(error.to_string()))?;
            session.mfa = assurance.mfa_state();
            (
                Some(assurance.auth_time()),
                Some(assurance.methods.clone()),
                assurance.acr.clone(),
            )
        } else {
            (request.auth_time, request.amr, request.acr)
        };

        let jti = Uuid::new_v4().to_string();
        let auth_user = AuthUser {
            user_id: request.user_id,
            session_id: Uuid::new_v4(),
            roles: dedupe_stable(request.roles),
            scopes: dedupe_stable(request.scopes),
            session,
            token_claims: AccessTokenMetadata {
                issuer: Some(self.config.issuer.clone()),
                audience: Some(self.config.audience.clone()),
                jti: Some(jti),
                tenant_id: request.tenant_id,
                organization_id: request.organization_id,
                session_family_id: request.session_family_id,
                grant_kind: Some(AccessTokenGrantKind::Sessionless),
                session_version: None,
                actor: request.actor,
                auth_time,
                amr,
                acr,
                cnf: request.cnf,
                resource_type: request.resource_type,
                resource_id: request.resource_id,
                correlation_id: request.correlation_id,
                operation: None,
                authorization_roles: Vec::new(),
                purpose: Some(ACCESS_TOKEN_PURPOSE.to_string()),
                expires_at: None,
                additional: request.additional_claims,
            },
        };
        let access_token_expires_at =
            crate::util::checked_jwt_expiry(now, ttl, "access-token-only ttl")?;
        let access_token_expires_at =
            OffsetDateTime::from_unix_timestamp(access_token_expires_at.unix_timestamp())
                .map_err(|_| AuthError::TokenCreation("invalid access-token expiry".to_string()))?;
        let (access_token, user) =
            self.issue_access_token_with_user(auth_user, now, access_token_expires_at)?;

        Ok(AccessTokenOnlyGrant {
            access_token,
            access_token_expires_at,
            user,
        })
    }

    /// Prepares an opaque request for delegation from an initially resolved
    /// user session.
    ///
    /// This performs the first read through the trusted active-session resolver
    /// and stamps the request with the authoritative session/security version.
    /// The issuance method performs a second read, so revocation, expiry,
    /// identity, version, or authority changes after preparation fail closed.
    /// Both reads also require a current, enabled parent user in the
    /// [`UserStore`]: a missing user fails with [`AuthError::Forbidden`] and a
    /// disabled one with [`AuthError::UserDisabled`].
    /// Legacy source access tokens may omit a session version because this
    /// method obtains it from the authoritative record.
    pub async fn prepare_session_bound_access_token_only(
        &self,
        resolved: &ResolvedPrincipal,
        roles: Vec<String>,
        scopes: Vec<String>,
        binding: SessionBoundDelegationBinding,
    ) -> AuthResult<SessionBoundAccessTokenOnlyRequest> {
        let AuthPrincipal::User(source_user) = resolved.principal() else {
            return Err(AuthError::Forbidden);
        };
        let source_reference = resolved.reference();
        if source_reference.kind != PrincipalReferenceKind::UserSession
            || source_reference.actor_subject.is_some()
            || source_user.require_session_management_eligible().is_err()
            || matches!(
                source_reference.grant_kind,
                Some(
                    AccessTokenGrantKind::Sessionless
                        | AccessTokenGrantKind::SessionBoundDelegation
                )
            )
        {
            return Err(AuthError::Forbidden);
        }

        let resolver = self.active_user_session_resolver.as_ref().ok_or_else(|| {
            AuthError::InvalidConfiguration(
                "session-bound delegation requires an active-user-session resolver".to_string(),
            )
        })?;
        let verified = resolver
            .resolve_active_user_session(source_reference)
            .await?;
        if verified.reference() != source_reference {
            return Err(AuthError::Forbidden);
        }

        let mut prepared_reference = source_reference.clone();
        prepared_reference.grant_kind = Some(AccessTokenGrantKind::UserSession);
        prepared_reference.session_version = Some(verified.session_version().to_string());
        let request = SessionBoundAccessTokenOnlyRequest::from_prepared_reference(
            prepared_reference,
            roles,
            scopes,
            binding,
        );
        validate_session_bound_access_token_only_request(&request, &self.config)?;
        self.validate_session_bound_current_authority(verified.user(), &request)?;
        self.require_enabled_delegation_parent(&request.reference.subject)
            .await?;
        Ok(request)
    }

    /// Issues a short-lived access token bound to an existing verified session.
    ///
    /// The service re-reads authoritative session state through its configured
    /// resolver after request construction, preserves its exact
    /// subject/session/version, and validates current role and scope authority.
    /// The resolver contract is read-only: issuance must not extend idle expiry
    /// or last-active state. The parent user must still exist and be enabled in
    /// the [`UserStore`].
    /// No refresh token, refresh-store row, session family, or new login session
    /// is created. A request prepared by a [`super::FixedAudienceDelegation`] is refused.
    pub async fn issue_session_bound_access_token_only(
        &self,
        request: SessionBoundAccessTokenOnlyRequest,
    ) -> AuthResult<AccessTokenOnlyGrant> {
        if request.fixed_audience.is_some() {
            return Err(AuthError::Forbidden);
        }
        self.issue_session_bound_access_token_only_for_audience(request, &self.config.audience)
            .await
    }

    pub(super) async fn issue_session_bound_access_token_only_for_audience(
        &self,
        request: SessionBoundAccessTokenOnlyRequest,
        audience: &str,
    ) -> AuthResult<AccessTokenOnlyGrant> {
        validate_session_bound_access_token_only_request(&request, &self.config)?;
        let resolver = self.active_user_session_resolver.as_ref().ok_or_else(|| {
            AuthError::InvalidConfiguration(
                "session-bound delegation requires an active-user-session resolver".to_string(),
            )
        })?;
        let verified = resolver
            .resolve_active_user_session(&request.reference)
            .await?;
        if verified.reference() != &request.reference {
            return Err(AuthError::Forbidden);
        }
        let current = verified.user();
        self.validate_session_bound_current_authority(current, &request)?;
        self.require_enabled_delegation_parent(&current.user_id)
            .await?;

        let now = self.session_clock.now();
        let ttl = request.ttl.unwrap_or(self.config.access_token_ttl);
        let requested_expires_at = now.checked_add(ttl).ok_or_else(|| {
            AuthError::InvalidConfiguration(
                "session-bound delegation ttl calculation overflowed".to_string(),
            )
        })?;
        let delegation_ceiling = now
            .checked_add(self.config.max_session_bound_delegation_ttl)
            .ok_or_else(|| {
                AuthError::InvalidConfiguration(
                    "session-bound delegation ceiling calculation overflowed".to_string(),
                )
            })?;
        let access_token_expires_at = requested_expires_at
            .min(delegation_ceiling)
            .min(verified.effective_expires_at());
        if access_token_expires_at.unix_timestamp() <= now.unix_timestamp() {
            return Err(AuthError::AccessTokenExpired);
        }
        let access_token_expires_at =
            OffsetDateTime::from_unix_timestamp(access_token_expires_at.unix_timestamp())
                .map_err(|_| AuthError::TokenCreation("invalid access-token expiry".to_string()))?;

        let jti = Uuid::new_v4().to_string();
        let mut session = current.session.clone();
        if let Some(assurance) = session.assurance.as_ref() {
            assurance
                .validate()
                .map_err(|error| AuthError::InvalidConfiguration(error.to_string()))?;
            if assurance.mfa != crate::MfaAcceptance::Satisfied {
                session.mfa = crate::MfaState::default();
            }
        }
        let assurance = session.assurance.as_ref();
        let auth_time = assurance.map(SessionAssurance::auth_time);
        let amr = assurance.map(|value| value.methods.clone());
        let acr = assurance.and_then(|value| value.acr.clone());
        let auth_user = AuthUser {
            user_id: current.user_id.clone(),
            session_id: current.session_id,
            roles: request.roles,
            scopes: request.scopes,
            session,
            token_claims: AccessTokenMetadata {
                issuer: Some(self.config.issuer.clone()),
                audience: Some(audience.to_string()),
                jti: Some(jti),
                tenant_id: current.token_claims.tenant_id.clone(),
                organization_id: current.token_claims.organization_id.clone(),
                session_family_id: current.token_claims.session_family_id.clone(),
                grant_kind: Some(AccessTokenGrantKind::SessionBoundDelegation),
                session_version: Some(verified.session_version().to_string()),
                actor: Some(request.binding.actor),
                auth_time,
                amr,
                acr,
                cnf: request.cnf,
                resource_type: Some(request.binding.resource_type),
                resource_id: Some(request.binding.resource_id),
                correlation_id: Some(request.binding.correlation_id),
                operation: Some(request.binding.operation),
                authorization_roles: Vec::new(),
                purpose: Some(ACCESS_TOKEN_PURPOSE.to_string()),
                expires_at: None,
                additional: request.additional_claims,
            },
        };
        let (access_token, user) = self.issue_access_token_with_user_for_audience(
            auth_user,
            now,
            access_token_expires_at,
            audience,
        )?;

        Ok(AccessTokenOnlyGrant {
            access_token,
            access_token_expires_at,
            user,
        })
    }

    async fn require_enabled_delegation_parent(&self, subject: &str) -> AuthResult<()> {
        self.load_enabled_user(subject, || AuthError::Forbidden)
            .await?;
        Ok(())
    }

    fn validate_session_bound_current_authority(
        &self,
        current: &AuthUser,
        request: &SessionBoundAccessTokenOnlyRequest,
    ) -> AuthResult<()> {
        if current.require_session_management_eligible().is_err()
            || request
                .roles
                .iter()
                .any(|role| !current.roles.contains(role))
            || request
                .scopes
                .iter()
                .any(|scope| !self.scope_matcher.has_scope(&current.scopes, scope))
            || current
                .token_claims
                .cnf
                .as_ref()
                .is_some_and(|confirmation| request.cnf.as_ref() != Some(confirmation))
            || current
                .token_claims
                .resource_type
                .as_ref()
                .is_some_and(|resource_type| resource_type != &request.binding.resource_type)
            || current
                .token_claims
                .resource_id
                .as_ref()
                .is_some_and(|resource_id| resource_id != &request.binding.resource_id)
            || current
                .token_claims
                .operation
                .as_ref()
                .is_some_and(|operation| operation != &request.binding.operation)
        {
            return Err(AuthError::Forbidden);
        }
        Ok(())
    }
}

fn validate_access_token_only_request(
    request: &AccessTokenOnlyRequest,
    config: &AuthConfig,
) -> AuthResult<()> {
    validate_access_token_only_common(
        &request.user_id,
        request.ttl,
        &request.additional_claims,
        config,
    )?;
    if request
        .cnf
        .as_ref()
        .is_some_and(|confirmation| !confirmation.is_valid())
    {
        return Err(AuthError::InvalidConfiguration(
            "access-token-only confirmation must contain a valid non-empty binding".to_string(),
        ));
    }
    Ok(())
}

fn validate_session_bound_access_token_only_request(
    request: &SessionBoundAccessTokenOnlyRequest,
    config: &AuthConfig,
) -> AuthResult<()> {
    validate_access_token_ttl_and_claims(request.ttl, &request.additional_claims, config)?;
    if request.reference.kind != crate::PrincipalReferenceKind::UserSession
        || request.reference.actor_subject.is_some()
        || matches!(
            request.reference.grant_kind,
            Some(AccessTokenGrantKind::Sessionless | AccessTokenGrantKind::SessionBoundDelegation)
        )
    {
        return Err(AuthError::Forbidden);
    }
    if !valid_delegation_binding_value(&request.binding.actor.sub) {
        return Err(AuthError::InvalidConfiguration(
            "session-bound access-token-only actor subject must not be empty".to_string(),
        ));
    }
    if request
        .cnf
        .as_ref()
        .is_some_and(|confirmation| !confirmation.is_valid())
    {
        return Err(AuthError::InvalidConfiguration(
            "session-bound access-token-only confirmation must contain a valid non-empty binding"
                .to_string(),
        ));
    }
    if !valid_delegation_binding_value(&request.binding.resource_type)
        || !valid_delegation_binding_value(&request.binding.resource_id)
    {
        return Err(AuthError::InvalidConfiguration(
            "session-bound access-token-only resource binding must contain a bounded type and id"
                .to_string(),
        ));
    }
    if !valid_delegation_binding_value(&request.binding.correlation_id) {
        return Err(AuthError::InvalidConfiguration(
            "session-bound access-token-only correlation_id must not be empty".to_string(),
        ));
    }
    if !valid_delegation_binding_value(&request.binding.operation.operation_name)
        || !valid_delegation_binding_value(&request.binding.operation.document_sha256)
    {
        return Err(AuthError::InvalidConfiguration(
            "session-bound access-token-only exact operation binding is invalid".to_string(),
        ));
    }
    Ok(())
}

fn validate_access_token_only_common(
    user_id: &str,
    ttl: Option<Duration>,
    additional_claims: &BTreeMap<String, JsonValue>,
    config: &AuthConfig,
) -> AuthResult<()> {
    if user_id.trim().is_empty() {
        return Err(AuthError::InvalidConfiguration(
            "access-token-only user_id must not be empty".to_string(),
        ));
    }
    validate_access_token_ttl_and_claims(ttl, additional_claims, config)
}

fn validate_access_token_ttl_and_claims(
    ttl: Option<Duration>,
    additional_claims: &BTreeMap<String, JsonValue>,
    config: &AuthConfig,
) -> AuthResult<()> {
    if let Some(ttl) = ttl {
        if ttl <= Duration::ZERO {
            return Err(AuthError::InvalidConfiguration(
                "access-token-only ttl must be greater than zero".to_string(),
            ));
        }
        if ttl > config.max_access_token_ttl {
            return Err(AuthError::InvalidConfiguration(
                "access-token-only ttl exceeds configured maximum".to_string(),
            ));
        }
    }
    for key in additional_claims.keys() {
        if key.trim().is_empty() || is_reserved_access_token_claim(key) {
            return Err(AuthError::InvalidConfiguration(format!(
                "access-token-only custom claim '{key}' is reserved"
            )));
        }
    }
    Ok(())
}

fn valid_delegation_binding_value(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 1024
}

fn is_reserved_access_token_claim(key: &str) -> bool {
    RESERVED_ACCESS_TOKEN_CLAIMS
        .iter()
        .any(|reserved| key.eq_ignore_ascii_case(reserved))
}
