use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::prelude::*;

fn parent() -> AuthUser {
    AuthUser {
        user_id: "user-1".into(),
        session_id: Uuid::from_u128(42),
        roles: vec!["Editor".into(), "Admin".into()],
        scopes: vec![
            "records.read".into(),
            "records.write".into(),
            "admin.all".into(),
        ],
        session: SessionContext::for_auth_method(AuthMethod::Oidc),
        token_claims: AccessTokenMetadata {
            jti: Some("parent-token".into()),
            tenant_id: Some("tenant-1".into()),
            session_family_id: Some(Uuid::from_u128(7).to_string()),
            grant_kind: Some(AccessTokenGrantKind::UserSession),
            session_version: Some("v1".into()),
            authorization_roles: vec!["catalog.editor".into(), "catalog.owner".into()],
            expires_at: Some(OffsetDateTime::now_utc() + Duration::hours(1)),
            ..AccessTokenMetadata::default()
        },
    }
}

fn delegated() -> AuthUser {
    let mut user = parent();
    user.roles = vec!["Editor".into()];
    user.scopes = vec!["records.read".into()];
    let claims = &mut user.token_claims;
    claims.jti = Some("delegated-token".into());
    claims.grant_kind = Some(AccessTokenGrantKind::SessionBoundDelegation);
    claims.authorization_roles = vec!["catalog.editor".into()];
    claims.actor = Some(ActorIdentity {
        sub: "tool-agent".into(),
        amr: vec!["service".into()],
    });
    claims.resource_type = Some("project".into());
    claims.resource_id = Some("project-1".into());
    claims.correlation_id = Some("call-1".into());
    claims.operation = Some(ExactOperationBinding::new("Approve", "sha256:op"));
    claims.expires_at = Some(OffsetDateTime::now_utc() + Duration::minutes(5));
    user
}

fn user_of(principal: &AuthPrincipal) -> &AuthUser {
    match principal {
        AuthPrincipal::User(user) => user,
        AuthPrincipal::ApiToken(_) => panic!("expected a user principal"),
    }
}

#[test]
fn resolved_delegation_never_exceeds_the_delegated_token() {
    let accepted = AuthPrincipal::User(delegated());
    // A job persists the reference and later resolves it to the parent session.
    let persisted = serde_json::to_string(&accepted.reference()).unwrap();
    let reference: PrincipalReference = serde_json::from_str(&persisted).unwrap();
    let resolved = ResolvedPrincipal::new(
        reference,
        AuthPrincipal::User(parent()),
        OffsetDateTime::now_utc(),
    )
    .unwrap();

    for principal in [resolved.principal().clone(), resolved.into_principal()] {
        let user = user_of(&principal);
        assert_eq!(user.roles, vec!["Editor".to_string()]);
        assert_eq!(user.scopes, vec!["records.read".to_string()]);
        assert_eq!(
            user.token_claims.authorization_roles,
            vec!["catalog.editor".to_string()]
        );
        assert!(user.is_session_bound_delegation());
        assert_eq!(user.token_claims.jti.as_deref(), Some("delegated-token"));
        assert_eq!(user.token_claims.resource_type.as_deref(), Some("project"));
        assert_eq!(user.token_claims.resource_id.as_deref(), Some("project-1"));
        assert_eq!(
            user.token_claims
                .actor
                .as_ref()
                .map(|actor| actor.sub.as_str()),
            Some("tool-agent")
        );
        assert_eq!(
            user.token_claims.operation,
            Some(ExactOperationBinding::new("Approve", "sha256:op"))
        );
        assert_eq!(
            user.token_claims.expires_at,
            accepted.reference().expires_at
        );
        assert!(user.require_session_management_eligible().is_err());
    }
}

#[test]
fn resolved_delegation_drops_grants_the_parent_lost() {
    let accepted = AuthPrincipal::User(delegated());
    let mut current = parent();
    current.scopes.retain(|scope| scope != "records.read");
    current.token_claims.authorization_roles.clear();
    let resolved = ResolvedPrincipal::new(
        accepted.reference(),
        AuthPrincipal::User(current),
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let user = user_of(resolved.principal());
    assert_eq!(user.roles, vec!["Editor".to_string()]);
    assert!(user.scopes.is_empty());
    assert!(user.token_claims.authorization_roles.is_empty());
}

#[test]
fn delegation_reference_without_a_ceiling_cannot_be_resolved() {
    let mut reference = AuthPrincipal::User(delegated()).reference();
    assert!(reference.grant_ceiling.is_some());
    reference.grant_ceiling = None;
    assert!(matches!(
        ResolvedPrincipal::new(
            reference,
            AuthPrincipal::User(parent()),
            OffsetDateTime::now_utc()
        ),
        Err(AuthError::Forbidden)
    ));
    // Other kinds carry no ceiling.
    assert!(
        AuthPrincipal::User(parent())
            .reference()
            .grant_ceiling
            .is_none()
    );
}

#[test]
fn resolved_delegation_keeps_assurance_only_for_the_same_authentication() {
    let authenticated_at =
        OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    let assured = |at: OffsetDateTime| {
        let mut user = parent();
        let assurance =
            SessionAssurance::new(at, ["pwd", "otp"], None, None, MfaAcceptance::Satisfied)
                .unwrap();
        user.token_claims.auth_time = Some(assurance.auth_time());
        user.token_claims.amr = Some(assurance.methods.clone());
        user.session.mfa.satisfied = true;
        user.session.assurance = Some(assurance);
        user
    };
    let mut token = delegated();
    let token_assurance = SessionAssurance::new(
        authenticated_at,
        ["pwd", "otp"],
        None,
        None,
        MfaAcceptance::Satisfied,
    )
    .unwrap();
    token.token_claims.auth_time = Some(token_assurance.auth_time());
    token.token_claims.amr = Some(token_assurance.methods.clone());
    token.session.mfa.satisfied = true;
    token.session.assurance = Some(token_assurance);
    let reference = AuthPrincipal::User(token).reference();

    let same = ResolvedPrincipal::new(
        reference.clone(),
        AuthPrincipal::User(assured(authenticated_at)),
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    assert!(user_of(same.principal()).session.assurance.is_some());

    // A later step-up on the parent is not authority the delegated token had.
    let stepped_up = ResolvedPrincipal::new(
        reference,
        AuthPrincipal::User(assured(authenticated_at + Duration::minutes(1))),
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let user = user_of(stepped_up.principal());
    assert!(user.session.assurance.is_none());
    assert!(!user.session.mfa.satisfied);
    assert_eq!(user.token_claims.auth_time, None);
    assert_eq!(user.token_claims.amr, None);
}

struct ParentResolver(AuthUser);

#[async_trait::async_trait]
impl CurrentPrincipalResolver for ParentResolver {
    async fn resolve(
        &self,
        reference: &PrincipalReference,
    ) -> crate::AuthResult<ResolvedPrincipal> {
        ResolvedPrincipal::new(
            reference.clone(),
            AuthPrincipal::User(self.0.clone()),
            OffsetDateTime::now_utc(),
        )
    }
}

struct Active;

#[async_trait::async_trait]
impl TokenStatusChecker for Active {
    async fn check(&self, _: TokenStatusRequest<'_>) -> crate::AuthResult<TokenStatus> {
        Ok(TokenStatus::Active)
    }
}

#[tokio::test]
async fn sensitive_revalidation_of_a_delegation_still_narrows_to_the_token() {
    let accepted = AuthPrincipal::User(delegated());
    let narrowed = revalidate_sensitive_principal(
        &accepted,
        &ParentResolver(parent()),
        &Active,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    assert_eq!(narrowed, accepted);
}

#[tokio::test]
async fn resolved_delegation_cannot_prepare_a_further_delegation() {
    let resolved = ResolvedPrincipal::new(
        AuthPrincipal::User(delegated()).reference(),
        AuthPrincipal::User(parent()),
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let auth = super::test_auth_service(Default::default(), Default::default());
    let binding = SessionBoundDelegationBinding::new(
        ActorIdentity {
            sub: "tool-agent".into(),
            amr: Vec::new(),
        },
        "project",
        "project-1",
        "call-2",
        ExactOperationBinding::new("Approve", "sha256:op"),
    );
    assert!(matches!(
        auth.prepare_session_bound_access_token_only(
            &resolved,
            vec!["Editor".into()],
            vec!["records.read".into()],
            binding,
        )
        .await,
        Err(AuthError::Forbidden)
    ));
}

#[test]
fn expired_or_expiry_less_delegation_references_are_refused() {
    let accepted = AuthPrincipal::User(delegated());
    let reference = accepted.reference();
    // Two hours after the five-minute delegation, while the parent lives on.
    let mut parent_session = parent();
    parent_session.token_claims.expires_at = Some(OffsetDateTime::now_utc() + Duration::days(1));
    assert!(matches!(
        ResolvedPrincipal::new(
            reference.clone(),
            AuthPrincipal::User(parent_session.clone()),
            OffsetDateTime::now_utc() + Duration::hours(2),
        ),
        Err(AuthError::AccessTokenExpired)
    ));

    // Removing the expiry from a stored reference must not inherit the
    // parent's lifetime.
    let mut stripped: serde_json::Value = serde_json::to_value(&reference).unwrap();
    stripped["expires_at"] = serde_json::Value::Null;
    let stripped: PrincipalReference = serde_json::from_value(stripped).unwrap();
    assert!(matches!(
        ResolvedPrincipal::new(
            stripped,
            AuthPrincipal::User(parent_session),
            OffsetDateTime::now_utc(),
        ),
        Err(AuthError::AccessTokenExpired)
    ));
}

#[test]
fn delegated_view_never_inherits_mfa_when_auth_time_is_none() {
    let mut parent_session = parent();
    parent_session.token_claims.auth_time = None;
    parent_session.token_claims.amr = Some(vec!["pwd".into(), "otp".into()]);
    parent_session.token_claims.acr = Some("urn:example:loa:2".into());
    parent_session.session.mfa = MfaState {
        satisfied: true,
        methods: vec![MfaFactor::Totp],
    };

    let mut token = delegated();
    token.token_claims.auth_time = None;
    let reference = AuthPrincipal::User(token).reference();
    assert_eq!(reference.grant_ceiling.as_ref().unwrap().auth_time, None);

    let resolved = ResolvedPrincipal::new(
        reference,
        AuthPrincipal::User(parent_session),
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let user = user_of(resolved.principal());
    assert!(!user.session.mfa.satisfied);
    assert!(user.session.mfa.methods.is_empty());
    assert!(user.session.assurance.is_none());
    assert_eq!(user.token_claims.auth_time, None);
    assert_eq!(user.token_claims.amr, None);
    assert_eq!(user.token_claims.acr, None);
}

#[test]
fn delegated_view_bounds_mfa_amr_acr_and_context_to_ceiling() {
    let authenticated_at =
        OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    let now = OffsetDateTime::now_utc();

    // 1. Legacy persisted DelegationGrantCeiling without MFA/AMR/ACR/context
    //    fields fails closed even when auth_time matches.
    let mut parent_full = parent();
    let parent_assurance = SessionAssurance::new(
        authenticated_at,
        ["pwd", "otp", "hwk"],
        Some("urn:example:loa:3".into()),
        Some("corp-idp".into()),
        MfaAcceptance::Satisfied,
    )
    .unwrap();
    parent_full.token_claims.auth_time = Some(parent_assurance.auth_time());
    parent_full.token_claims.amr = Some(parent_assurance.methods.clone());
    parent_full.token_claims.acr = parent_assurance.acr.clone();
    parent_full.session = parent_full.session.with_assurance(parent_assurance);

    let mut legacy_json =
        serde_json::to_value(AuthPrincipal::User(delegated()).reference()).unwrap();
    legacy_json["grant_ceiling"] = serde_json::json!({
        "roles": ["Editor"],
        "scopes": ["records.read"],
        "authorization_roles": ["catalog.editor"],
        "auth_time": authenticated_at.unix_timestamp(),
    });
    let legacy_ref: PrincipalReference = serde_json::from_value(legacy_json).unwrap();
    let legacy_resolved =
        ResolvedPrincipal::new(legacy_ref, AuthPrincipal::User(parent_full.clone()), now).unwrap();
    let legacy_user = user_of(legacy_resolved.principal());
    assert!(legacy_user.session.assurance.is_none());
    assert!(!legacy_user.session.mfa.satisfied);
    assert_eq!(legacy_user.token_claims.auth_time, None);
    assert_eq!(legacy_user.token_claims.amr, None);
    assert_eq!(legacy_user.token_claims.acr, None);

    // 2. Parent gains MFA, extra AMR ("hwk"), and stronger ACR at the same
    //    auth_time: delegated view stays within the persisted ceiling.
    let mut token = delegated();
    let token_assurance = SessionAssurance::new(
        authenticated_at,
        ["pwd"],
        Some("urn:example:loa:1".into()),
        Some("corp-idp".into()),
        MfaAcceptance::Unsatisfied,
    )
    .unwrap();
    token.token_claims.auth_time = Some(token_assurance.auth_time());
    token.token_claims.amr = Some(token_assurance.methods.clone());
    token.token_claims.acr = token_assurance.acr.clone();
    token.session = token.session.with_assurance(token_assurance);
    let reference = AuthPrincipal::User(token).reference();

    let resolved =
        ResolvedPrincipal::new(reference, AuthPrincipal::User(parent_full.clone()), now).unwrap();
    let view = user_of(resolved.principal());
    assert!(!view.session.mfa.satisfied);
    assert_eq!(view.token_claims.amr, Some(vec!["pwd".into()]));
    assert_eq!(view.token_claims.acr, None);
    let view_assurance = view.session.assurance.as_ref().unwrap();
    assert_eq!(view_assurance.mfa, MfaAcceptance::Unsatisfied);
    assert_eq!(view_assurance.methods, vec!["pwd".to_string()]);
    assert_eq!(view_assurance.acr, None);

    // 3. Parent changes assurance context at the same auth_time -> assurance dropped.
    let mut different_context_parent = parent_full;
    different_context_parent
        .session
        .assurance
        .as_mut()
        .unwrap()
        .context = Some("other-idp".into());
    let mut matching_token = delegated();
    let matching_assurance = SessionAssurance::new(
        authenticated_at,
        ["pwd", "otp"],
        Some("urn:example:loa:3".into()),
        Some("corp-idp".into()),
        MfaAcceptance::Satisfied,
    )
    .unwrap();
    matching_token.token_claims.auth_time = Some(matching_assurance.auth_time());
    matching_token.token_claims.amr = Some(matching_assurance.methods.clone());
    matching_token.token_claims.acr = matching_assurance.acr.clone();
    matching_token.session = matching_token.session.with_assurance(matching_assurance);
    let ctx_resolved = ResolvedPrincipal::new(
        AuthPrincipal::User(matching_token).reference(),
        AuthPrincipal::User(different_context_parent),
        now,
    )
    .unwrap();
    let ctx_user = user_of(ctx_resolved.principal());
    assert!(ctx_user.session.assurance.is_none());
    assert!(!ctx_user.session.mfa.satisfied);
    assert_eq!(ctx_user.token_claims.auth_time, None);
    assert_eq!(ctx_user.token_claims.amr, None);
    assert_eq!(ctx_user.token_claims.acr, None);
}

#[test]
fn delegated_view_clears_parent_cnf_and_preserves_actor_amr() {
    let mut parent_session = parent();
    parent_session.token_claims.cnf = Some(ConfirmationClaims {
        x5t_s256: Some("parent-cert-thumbprint".into()),
        jkt: Some("parent-jwk-thumbprint".into()),
    });

    let mut token = delegated();
    token.token_claims.actor = Some(ActorIdentity {
        sub: "tool-agent".into(),
        amr: vec!["service".into(), "mtls".into()],
    });
    let persisted = serde_json::to_string(&AuthPrincipal::User(token).reference()).unwrap();
    let reference: PrincipalReference = serde_json::from_str(&persisted).unwrap();

    let resolved = ResolvedPrincipal::new(
        reference,
        AuthPrincipal::User(parent_session),
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let user = user_of(resolved.principal());
    assert_eq!(user.token_claims.cnf, None);
    assert_eq!(
        user.token_claims.actor,
        Some(ActorIdentity {
            sub: "tool-agent".into(),
            amr: vec!["service".into(), "mtls".into()],
        })
    );
}

#[test]
fn resolved_delegation_rejects_expired_parent_versionless_familyless_and_actor_parent() {
    let now = OffsetDateTime::now_utc();
    let reference = AuthPrincipal::User(delegated()).reference();

    // Expired parent session.
    let mut expired_parent = parent();
    expired_parent.token_claims.expires_at = Some(now - Duration::seconds(1));
    assert!(matches!(
        ResolvedPrincipal::new(reference.clone(), AuthPrincipal::User(expired_parent), now),
        Err(AuthError::AccessTokenExpired)
    ));

    // Parent missing expires_at.
    let mut no_expiry_parent = parent();
    no_expiry_parent.token_claims.expires_at = None;
    assert!(matches!(
        ResolvedPrincipal::new(
            reference.clone(),
            AuthPrincipal::User(no_expiry_parent),
            now
        ),
        Err(AuthError::AccessTokenExpired)
    ));

    // Actor-bearing parent session.
    let mut actor_parent = parent();
    actor_parent.token_claims.actor = Some(ActorIdentity {
        sub: "impersonator".into(),
        amr: vec![],
    });
    assert!(matches!(
        ResolvedPrincipal::new(reference.clone(), AuthPrincipal::User(actor_parent), now),
        Err(AuthError::Forbidden)
    ));

    // Versionless delegation & parent.
    let mut versionless_parent = parent();
    versionless_parent.token_claims.session_version = None;
    let mut versionless_delegated = delegated();
    versionless_delegated.token_claims.session_version = None;
    assert!(matches!(
        ResolvedPrincipal::new(
            AuthPrincipal::User(versionless_delegated).reference(),
            AuthPrincipal::User(versionless_parent),
            now,
        ),
        Err(AuthError::Forbidden)
    ));

    // Empty-version delegation & parent.
    let mut empty_version_parent = parent();
    empty_version_parent.token_claims.session_version = Some("   ".into());
    let mut empty_version_delegated = delegated();
    empty_version_delegated.token_claims.session_version = Some("   ".into());
    assert!(matches!(
        ResolvedPrincipal::new(
            AuthPrincipal::User(empty_version_delegated).reference(),
            AuthPrincipal::User(empty_version_parent),
            now,
        ),
        Err(AuthError::Forbidden)
    ));

    // Familyless delegation & parent.
    let mut familyless_parent = parent();
    familyless_parent.token_claims.session_family_id = None;
    let mut familyless_delegated = delegated();
    familyless_delegated.token_claims.session_family_id = None;
    assert!(matches!(
        ResolvedPrincipal::new(
            AuthPrincipal::User(familyless_delegated).reference(),
            AuthPrincipal::User(familyless_parent),
            now,
        ),
        Err(AuthError::Forbidden)
    ));

    // Mismatched organization_id.
    let mut org_parent = parent();
    org_parent.token_claims.organization_id = Some("org-b".into());
    let mut org_delegated = delegated();
    org_delegated.token_claims.organization_id = Some("org-a".into());
    assert!(matches!(
        ResolvedPrincipal::new(
            AuthPrincipal::User(org_delegated).reference(),
            AuthPrincipal::User(org_parent),
            now,
        ),
        Err(AuthError::Forbidden)
    ));

    // Parent restricted to a different resource_id or operation.
    let mut restricted_parent = parent();
    restricted_parent.token_claims.resource_id = Some("project-2".into());
    assert!(matches!(
        ResolvedPrincipal::new(
            reference.clone(),
            AuthPrincipal::User(restricted_parent),
            now
        ),
        Err(AuthError::Forbidden)
    ));

    let mut op_parent = parent();
    op_parent.token_claims.operation = Some(ExactOperationBinding::new("OtherOp", "sha256:other"));
    assert!(matches!(
        ResolvedPrincipal::new(reference, AuthPrincipal::User(op_parent), now),
        Err(AuthError::Forbidden)
    ));
}

#[test]
fn resolved_delegation_supports_hierarchical_scope_matching() {
    let now = OffsetDateTime::now_utc();
    let mut wildcard_parent = parent();
    wildcard_parent.scopes = vec!["records.*".into()];

    let mut token = delegated();
    token.scopes = vec!["records.read".into(), "records.delete".into()];
    let reference = AuthPrincipal::User(token).reference();

    // Default exact matching drops wildcard-derived scopes.
    let exact = ResolvedPrincipal::new(
        reference.clone(),
        AuthPrincipal::User(wildcard_parent.clone()),
        now,
    )
    .unwrap();
    assert!(user_of(exact.principal()).scopes.is_empty());

    // Hierarchical matcher retains narrowed scopes without widening to wildcard,
    // while still honoring exact_only_scopes.
    let matcher = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default().with_exact_only_scopes(["records.delete"]),
    )
    .unwrap();
    let hierarchical = ResolvedPrincipal::new_with_scope_matcher(
        reference,
        AuthPrincipal::User(wildcard_parent),
        now,
        &matcher,
    )
    .unwrap();
    assert_eq!(
        user_of(hierarchical.principal()).scopes,
        vec!["records.read".to_string()]
    );
}
