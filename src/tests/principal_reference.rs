use async_trait::async_trait;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::prelude::*;

fn user_principal(jti: &str, scopes: &[&str]) -> AuthPrincipal {
    AuthPrincipal::from(AuthUser {
        user_id: "user-42".to_owned(),
        session_id: Uuid::from_u128(42),
        roles: vec!["editor".to_owned()],
        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        session: SessionContext::default(),
        token_claims: AccessTokenMetadata {
            jti: Some(jti.to_owned()),
            tenant_id: Some("tenant-a".to_owned()),
            session_family_id: Some("family-a".to_owned()),
            resource_type: Some("project".to_owned()),
            resource_id: Some("project-7".to_owned()),
            correlation_id: Some("correlation-1".to_owned()),
            expires_at: Some(OffsetDateTime::UNIX_EPOCH + Duration::hours(1)),
            ..AccessTokenMetadata::default()
        },
    })
}

#[test]
fn principal_reference_contains_no_authority_snapshot_or_credential() {
    let reference = user_principal("safe-jti", &["records:read", "records:write"]).reference();
    let json = serde_json::to_string(&reference).expect("reference should serialize");

    assert!(json.contains("safe-jti"));
    assert!(!json.contains("records:read"));
    assert!(!json.contains("records:write"));
    assert!(!json.contains("editor"));
    assert!(!json.contains("bearer"));
}

#[test]
fn refreshed_user_token_can_rehydrate_same_session_with_current_scopes() {
    let reference = user_principal("old-jti", &["records:write"]).reference();
    let current = user_principal("new-jti", &["records:read"]);

    let resolved = ResolvedPrincipal::new(reference, current, OffsetDateTime::UNIX_EPOCH)
        .expect("same session and bindings should resolve after token refresh");

    assert_eq!(resolved.principal().scopes(), &["records:read"]);
}

#[test]
fn rehydration_rejects_changed_resource_binding() {
    let reference = user_principal("jti", &["records:read"]).reference();
    let mut changed = user_principal("jti-2", &["records:read"]);
    if let AuthPrincipal::User(user) = &mut changed {
        user.token_claims.resource_id = Some("project-8".to_owned());
    }

    let result = ResolvedPrincipal::new(reference, changed, OffsetDateTime::UNIX_EPOCH);
    assert!(matches!(result, Err(crate::AuthError::Forbidden)));
}

#[test]
fn purpose_bound_grant_requires_exact_boundary() {
    let now = OffsetDateTime::UNIX_EPOCH + Duration::minutes(10);
    let principal = user_principal("jti", &["records:read"]);
    let grant = PurposeBoundGrantReference {
        grant_id: Uuid::from_u128(7),
        principal_kind: PrincipalReferenceKind::UserSession,
        subject: "user-42".to_owned(),
        audience: "external-model".to_owned(),
        resource_type: "project".to_owned(),
        resource_id: "project-7".to_owned(),
        action: "data_egress".to_owned(),
        purpose: "assistant_response".to_owned(),
        granted_at: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        revoked_at: None,
        assurance_ref: Some("recent-mfa".to_owned()),
    };

    assert_eq!(
        grant.evaluate(
            &principal,
            PurposeGrantBoundary {
                audience: "external-model",
                resource_type: "project",
                resource_id: "project-7",
                action: "data_egress",
                purpose: "assistant_response",
            },
            now,
        ),
        PurposeGrantStatus::Active
    );
    assert_eq!(
        grant.evaluate(
            &principal,
            PurposeGrantBoundary {
                audience: "external-model",
                resource_type: "project",
                resource_id: "project-7",
                action: "data_egress",
                purpose: "different-purpose",
            },
            now,
        ),
        PurposeGrantStatus::PurposeMismatch
    );
}

struct StaticResolver {
    principal: AuthPrincipal,
}

#[async_trait]
impl CurrentPrincipalResolver for StaticResolver {
    async fn resolve(
        &self,
        reference: &PrincipalReference,
    ) -> crate::AuthResult<ResolvedPrincipal> {
        ResolvedPrincipal::new(
            reference.clone(),
            self.principal.clone(),
            OffsetDateTime::UNIX_EPOCH,
        )
    }
}

#[tokio::test]
async fn resolver_returns_current_authority_not_stored_scopes() {
    let old = user_principal("old-jti", &["records:write"]);
    let resolver = StaticResolver {
        principal: user_principal("new-jti", &["records:read"]),
    };

    let resolved = resolver
        .resolve(&old.reference())
        .await
        .expect("same durable identity should resolve");

    assert!(resolved.principal().has_scope("records:read"));
    assert!(!resolved.principal().has_scope("records:write"));
}

#[test]
fn authorization_invocation_does_not_replace_actor() {
    let principal = user_principal("jti", &["records:read"]);
    let decision = AuthorizationDecision::from_principal(
        &principal,
        "records:read",
        AuthorizationOutcome::Allow,
        AuthorizationReasonCode::Allowed,
        OffsetDateTime::UNIX_EPOCH,
    )
    .with_invocation(
        AuthorizationInvocation::new("internal_service").with_causation_id("tool-call-1"),
    );

    assert_eq!(decision.decision.principal_ref, "user-42");
    assert_eq!(decision.decision.tenant_ref.as_deref(), Some("tenant-a"));
    assert_eq!(decision.decision.resource_type.as_deref(), Some("project"));
    assert_eq!(decision.decision.resource_ref.as_deref(), Some("project-7"));
    assert_eq!(
        decision.decision.token_or_session_ref.as_deref(),
        Some("jti")
    );
    assert_eq!(
        decision.decision.correlation_id.as_deref(),
        Some("correlation-1")
    );
    assert_eq!(decision.invocation.mechanism, "internal_service");
}

#[test]
fn principal_reference_binds_organization_id_and_rejects_expired_principals() {
    let now = OffsetDateTime::UNIX_EPOCH + Duration::minutes(10);
    let mut user = user_principal("jti-org", &["records:read"]);
    if let AuthPrincipal::User(u) = &mut user {
        u.token_claims.organization_id = Some("org-1".to_owned());
    }
    let reference = user.reference();
    assert_eq!(reference.organization_id.as_deref(), Some("org-1"));

    let mut other_org = user.clone();
    if let AuthPrincipal::User(u) = &mut other_org {
        u.token_claims.organization_id = Some("org-2".to_owned());
    }
    assert!(!reference.matches(&other_org));
    assert!(matches!(
        ResolvedPrincipal::new(reference.clone(), other_org, now),
        Err(AuthError::Forbidden)
    ));

    // Expired user principal.
    let mut expired_user = user.clone();
    if let AuthPrincipal::User(u) = &mut expired_user {
        u.token_claims.expires_at = Some(now);
    }
    assert!(matches!(
        ResolvedPrincipal::new(reference.clone(), expired_user, now),
        Err(AuthError::AccessTokenExpired)
    ));

    // Expiry-less user principal.
    let mut no_expiry_user = user;
    if let AuthPrincipal::User(u) = &mut no_expiry_user {
        u.token_claims.expires_at = None;
    }
    assert!(matches!(
        ResolvedPrincipal::new(reference, no_expiry_user, now),
        Err(AuthError::AccessTokenExpired)
    ));

    // Expired API token principal returns ApiTokenExpired.
    let api_token = AuthPrincipal::ApiToken(ApiTokenPrincipal {
        token_id: Uuid::from_u128(99),
        subject: "svc-1".to_owned(),
        principal_kind: ApiTokenPrincipalKind::service(),
        scopes: vec!["records:read".to_owned()],
        audience: Some("api".to_owned()),
        resource_type: None,
        resource_id: None,
        expires_at: now,
    });
    assert!(matches!(
        ResolvedPrincipal::new(api_token.reference(), api_token, now),
        Err(AuthError::ApiTokenExpired)
    ));
}

#[test]
fn verified_active_user_session_rejects_invalid_ordinary_session_records() {
    let now = OffsetDateTime::UNIX_EPOCH + Duration::minutes(10);
    let base_user = || AuthUser {
        user_id: "user-42".to_owned(),
        session_id: Uuid::from_u128(42),
        roles: vec!["editor".to_owned()],
        scopes: vec!["records:read".to_owned()],
        session: SessionContext::default(),
        token_claims: AccessTokenMetadata {
            tenant_id: Some("tenant-a".to_owned()),
            organization_id: Some("org-a".to_owned()),
            session_family_id: Some("family-a".to_owned()),
            grant_kind: Some(AccessTokenGrantKind::UserSession),
            expires_at: Some(now + Duration::hours(2)),
            ..AccessTokenMetadata::default()
        },
    };
    let valid_ref = AuthPrincipal::from(base_user()).reference();

    // Baseline succeeds and clamps user.token_claims.expires_at to idle expiry.
    let verified = VerifiedActiveUserSession::from_authoritative_record(
        valid_ref.clone(),
        base_user(),
        "v1",
        now + Duration::hours(1),
        Some(now + Duration::minutes(15)),
        now,
    )
    .unwrap();
    assert_eq!(
        verified.user().token_claims.expires_at,
        Some(now + Duration::minutes(15))
    );

    // Non-ordinary grant_kind rejected.
    for kind in [
        AccessTokenGrantKind::Sessionless,
        AccessTokenGrantKind::SessionBoundDelegation,
    ] {
        let mut bad = base_user();
        bad.token_claims.grant_kind = Some(kind);
        assert!(matches!(
            VerifiedActiveUserSession::from_authoritative_record(
                valid_ref.clone(),
                bad,
                "v1",
                now + Duration::hours(1),
                None,
                now,
            ),
            Err(AuthError::Forbidden)
        ));
    }

    // Actor-bearing user rejected.
    let mut actor_user = base_user();
    actor_user.token_claims.actor = Some(ActorIdentity {
        sub: "impersonator".to_owned(),
        amr: vec![],
    });
    assert!(matches!(
        VerifiedActiveUserSession::from_authoritative_record(
            valid_ref.clone(),
            actor_user,
            "v1",
            now + Duration::hours(1),
            None,
            now,
        ),
        Err(AuthError::Forbidden)
    ));

    // Empty subject rejected.
    let mut empty_sub = base_user();
    empty_sub.user_id = "  ".to_owned();
    assert!(matches!(
        VerifiedActiveUserSession::from_authoritative_record(
            AuthPrincipal::from(empty_sub.clone()).reference(),
            empty_sub,
            "v1",
            now + Duration::hours(1),
            None,
            now,
        ),
        Err(AuthError::Forbidden)
    ));

    // Missing or empty session_family_id rejected.
    for fam in [None, Some(" ".to_owned())] {
        let mut no_fam = base_user();
        no_fam.token_claims.session_family_id = fam;
        assert!(matches!(
            VerifiedActiveUserSession::from_authoritative_record(
                AuthPrincipal::from(no_fam.clone()).reference(),
                no_fam,
                "v1",
                now + Duration::hours(1),
                None,
                now,
            ),
            Err(AuthError::Forbidden)
        ));
    }

    // Conflicting user.token_claims.session_version rejected.
    let mut conflicting_ver = base_user();
    conflicting_ver.token_claims.session_version = Some("v-other".to_owned());
    assert!(matches!(
        VerifiedActiveUserSession::from_authoritative_record(
            valid_ref.clone(),
            conflicting_ver,
            "v1",
            now + Duration::hours(1),
            None,
            now,
        ),
        Err(AuthError::Forbidden)
    ));

    // Mismatched organization_id rejected.
    let mut wrong_org = base_user();
    wrong_org.token_claims.organization_id = Some("org-b".to_owned());
    assert!(matches!(
        VerifiedActiveUserSession::from_authoritative_record(
            valid_ref,
            wrong_org,
            "v1",
            now + Duration::hours(1),
            None,
            now,
        ),
        Err(AuthError::Forbidden)
    ));
}

#[test]
fn purpose_bound_grant_fails_closed_on_revocation_empty_boundaries_and_principal_kind() {
    let now = OffsetDateTime::UNIX_EPOCH + Duration::minutes(10);
    let user = user_principal("jti", &["records:read"]);
    let api_token_same_subject = AuthPrincipal::ApiToken(ApiTokenPrincipal {
        token_id: Uuid::from_u128(11),
        subject: "user-42".to_owned(),
        principal_kind: ApiTokenPrincipalKind::service(),
        scopes: vec!["records:read".to_owned()],
        audience: Some("external-model".to_owned()),
        resource_type: Some("project".to_owned()),
        resource_id: Some("project-7".to_owned()),
        expires_at: now + Duration::hours(1),
    });
    let boundary = PurposeGrantBoundary {
        audience: "external-model",
        resource_type: "project",
        resource_id: "project-7",
        action: "data_egress",
        purpose: "assistant_response",
    };
    let grant = PurposeBoundGrantReference {
        grant_id: Uuid::from_u128(7),
        principal_kind: PrincipalReferenceKind::UserSession,
        subject: "user-42".to_owned(),
        audience: "external-model".to_owned(),
        resource_type: "project".to_owned(),
        resource_id: "project-7".to_owned(),
        action: "data_egress".to_owned(),
        purpose: "assistant_response".to_owned(),
        granted_at: now - Duration::minutes(1),
        expires_at: now + Duration::minutes(1),
        revoked_at: None,
        assurance_ref: None,
    };

    // Revoked grant with future timestamp (clock skew) still fails closed.
    let mut revoked = grant.clone();
    revoked.revoked_at = Some(now + Duration::seconds(5));
    assert_eq!(
        revoked.evaluate(&user, boundary, now),
        PurposeGrantStatus::Revoked
    );

    // API token with matching subject string cannot satisfy a user's grant.
    assert_eq!(
        grant.evaluate(&api_token_same_subject, boundary, now),
        PurposeGrantStatus::SubjectMismatch
    );

    // API token grant requires matching ApiToken principal_kind.
    let mut api_grant = grant.clone();
    api_grant.principal_kind = PrincipalReferenceKind::ApiToken {
        principal_kind: "service".to_owned(),
    };
    assert_eq!(
        api_grant.evaluate(&api_token_same_subject, boundary, now),
        PurposeGrantStatus::Active
    );
    assert_eq!(
        api_grant.evaluate(&user, boundary, now),
        PurposeGrantStatus::SubjectMismatch
    );
    let mut other_kind_grant = api_grant.clone();
    other_kind_grant.principal_kind = PrincipalReferenceKind::ApiToken {
        principal_kind: "integration".to_owned(),
    };
    assert_eq!(
        other_kind_grant.evaluate(&api_token_same_subject, boundary, now),
        PurposeGrantStatus::SubjectMismatch
    );

    // Empty / whitespace boundary values fail closed even if both sides are blank.
    let mut blank_audience = grant.clone();
    blank_audience.audience = "  ".to_owned();
    assert_eq!(
        blank_audience.evaluate(
            &user,
            PurposeGrantBoundary {
                audience: "  ",
                ..boundary
            },
            now,
        ),
        PurposeGrantStatus::AudienceMismatch
    );

    let mut blank_resource = grant.clone();
    blank_resource.resource_id = String::new();
    assert_eq!(
        blank_resource.evaluate(
            &user,
            PurposeGrantBoundary {
                resource_id: "",
                ..boundary
            },
            now,
        ),
        PurposeGrantStatus::ResourceMismatch
    );

    let mut blank_action = grant.clone();
    blank_action.action = "\t".to_owned();
    assert_eq!(
        blank_action.evaluate(
            &user,
            PurposeGrantBoundary {
                action: "\t",
                ..boundary
            },
            now,
        ),
        PurposeGrantStatus::ActionMismatch
    );

    let mut blank_purpose = grant.clone();
    blank_purpose.purpose = String::new();
    assert_eq!(
        blank_purpose.evaluate(
            &user,
            PurposeGrantBoundary {
                purpose: "",
                ..boundary
            },
            now,
        ),
        PurposeGrantStatus::PurposeMismatch
    );
}

#[test]
fn authorization_decision_from_principal_populates_user_and_api_token_fields() {
    let user = user_principal("jti-delegated", &["records:read"]);
    assert_eq!(user.resource_type(), Some("project"));
    assert_eq!(user.resource_id(), Some("project-7"));

    let user_decision = AuthorizationDecision::from_principal(
        &user,
        "records:read",
        AuthorizationOutcome::Allow,
        AuthorizationReasonCode::Allowed,
        OffsetDateTime::UNIX_EPOCH,
    );
    assert_eq!(user_decision.principal_kind, "user");
    assert_eq!(user_decision.principal_ref, "user-42");
    assert_eq!(user_decision.tenant_ref.as_deref(), Some("tenant-a"));
    assert_eq!(user_decision.resource_type.as_deref(), Some("project"));
    assert_eq!(user_decision.resource_ref.as_deref(), Some("project-7"));
    assert_eq!(
        user_decision.token_or_session_ref.as_deref(),
        Some("jti-delegated")
    );
    assert_eq!(
        user_decision.correlation_id.as_deref(),
        Some("correlation-1")
    );

    // Without jti, token_or_session_ref falls back to session_id.
    let mut user_no_jti = user_principal("unused", &["records:read"]);
    if let AuthPrincipal::User(u) = &mut user_no_jti {
        u.token_claims.jti = None;
    }
    let no_jti_decision = AuthorizationDecision::from_principal(
        &user_no_jti,
        "records:read",
        AuthorizationOutcome::Deny,
        AuthorizationReasonCode::MissingScope,
        OffsetDateTime::UNIX_EPOCH,
    );
    assert_eq!(
        no_jti_decision.token_or_session_ref.as_deref(),
        Some(Uuid::from_u128(42).to_string().as_str())
    );

    // API-token principals populate token_id and resource binding, with None for tenant/correlation.
    let token_id = Uuid::from_u128(99);
    let api_principal = AuthPrincipal::ApiToken(ApiTokenPrincipal {
        token_id,
        subject: "svc-billing".to_owned(),
        principal_kind: ApiTokenPrincipalKind::service(),
        scopes: vec!["billing.read".to_owned()],
        audience: Some("graphql-api".to_owned()),
        resource_type: Some("account".to_owned()),
        resource_id: Some("acct-1".to_owned()),
        expires_at: OffsetDateTime::UNIX_EPOCH + Duration::hours(1),
    });
    let api_decision = AuthorizationDecision::from_principal(
        &api_principal,
        "billing.read",
        AuthorizationOutcome::Allow,
        AuthorizationReasonCode::Allowed,
        OffsetDateTime::UNIX_EPOCH,
    );
    assert_eq!(api_decision.principal_kind, "api_token");
    assert_eq!(api_decision.principal_ref, "svc-billing");
    assert_eq!(api_decision.tenant_ref, None);
    assert_eq!(api_decision.correlation_id, None);
    assert_eq!(api_decision.resource_type.as_deref(), Some("account"));
    assert_eq!(api_decision.resource_ref.as_deref(), Some("acct-1"));
    assert_eq!(
        api_decision.token_or_session_ref.as_deref(),
        Some(token_id.to_string().as_str())
    );
}
