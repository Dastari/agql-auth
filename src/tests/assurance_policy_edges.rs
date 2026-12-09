use std::sync::Arc;

use async_trait::async_trait;
use time::{Duration, OffsetDateTime};

use super::{MemoryRefreshTokenStore, MemoryUserStore, metadata, stored_user, test_auth_service};
use crate::*;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp()).unwrap()
}

fn assured_user_with(methods: &[&str], acr: Option<&str>, context: Option<&str>) -> AuthUser {
    let assurance = SessionAssurance::new(
        now(),
        methods.iter().copied(),
        acr.map(str::to_string),
        context.map(str::to_string),
        MfaAcceptance::Satisfied,
    )
    .unwrap();
    AuthUser {
        user_id: "user-1".to_string(),
        session_id: uuid::Uuid::new_v4(),
        roles: vec![],
        scopes: vec![],
        session: SessionContext::for_auth_method(AuthMethod::Oidc)
            .with_assurance(assurance.clone()),
        token_claims: AccessTokenMetadata {
            auth_time: Some(assurance.auth_time()),
            amr: Some(assurance.methods.clone()),
            acr: assurance.acr.clone(),
            ..AccessTokenMetadata::default()
        },
    }
}

fn assured_user(methods: &[&str], context: Option<&str>) -> AuthUser {
    assured_user_with(methods, Some("urn:example:loa:2"), context)
}

fn open_policy() -> RecentMfaPolicy {
    RecentMfaPolicy {
        maximum_age: Duration::minutes(5),
        clock_skew: Duration::seconds(30),
        allowed_amr: vec![],
        allowed_acr: vec![],
        match_mode: AssuranceMatchMode::All,
        required_amr: vec![],
        required_context: None,
    }
}

fn denial(policy: &RecentMfaPolicy, user: &AuthUser) -> Option<AssuranceDenialCode> {
    policy
        .evaluate(user, &FixedClock::new(now()))
        .err()
        .map(|denial| denial.code())
}

#[test]
fn accepted_mfa_without_any_evidence_never_satisfies_a_policy() {
    let completely_empty = assured_user_with(&[], None, None);
    assert_eq!(
        denial(&open_policy(), &completely_empty),
        Some(AssuranceDenialCode::AssuranceMethodNotAllowed)
    );
    assert_eq!(denial(&open_policy(), &assured_user(&["otp"], None)), None);
    assert_eq!(
        denial(
            &open_policy(),
            &assured_user_with(&[], Some("urn:example:loa:2"), None)
        ),
        None
    );
    assert_eq!(
        denial(
            &open_policy(),
            &assured_user_with(&[], None, Some("provider/acrs/c1"))
        ),
        None
    );
}

#[test]
fn amr_allowlists_are_normalized_like_session_methods() {
    let user = assured_user(&["otp"], None);
    let mut policy = open_policy();
    policy.allowed_amr = vec![" TOTP ".to_string(), "OTP".to_string()];
    assert_eq!(denial(&policy, &user), None);
    policy.allowed_amr = vec!["HWK".to_string()];
    assert_eq!(
        denial(&policy, &user),
        Some(AssuranceDenialCode::AssuranceMethodNotAllowed)
    );
    policy.allowed_amr = vec!["  ".to_string()];
    assert_eq!(
        denial(&policy, &user),
        Some(AssuranceDenialCode::AssurancePolicyError)
    );
}

struct CurrentGrant;

#[async_trait]
impl RefreshGrantAuthority for CurrentGrant {
    async fn current_grant(
        &self,
        token: &StoredRefreshToken,
        _: &StoredUser,
    ) -> crate::AuthResult<CurrentRefreshGrant> {
        Ok(CurrentRefreshGrant {
            roles: token.roles.clone(),
            scopes: token.scopes.clone(),
        })
    }
}

#[tokio::test]
async fn step_up_with_no_evidence_is_refused_without_rotating() {
    let refresh_store = MemoryRefreshTokenStore::default();
    let users = MemoryUserStore::default();
    let auth = test_auth_service(users.clone(), refresh_store.clone())
        .with_refresh_grant_authority(Arc::new(CurrentGrant));
    users.insert(stored_user(&auth, "user-1", "user@example.test", "pw-123"));
    let session = auth
        .issue_session(
            SessionIssueRequest::new("user-1", AuthMethod::Password)
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    let invalid_step_ups = [
        StepUpAuthentication {
            methods: vec![],
            acr: None,
            context: None,
        },
        StepUpAuthentication {
            methods: vec!["  ".to_string()],
            acr: None,
            context: None,
        },
        StepUpAuthentication {
            methods: vec![],
            acr: Some("  ".to_string()),
            context: None,
        },
        StepUpAuthentication {
            methods: vec![],
            acr: Some(String::new()),
            context: None,
        },
        StepUpAuthentication {
            methods: vec![],
            acr: None,
            context: Some("  ".to_string()),
        },
        StepUpAuthentication {
            methods: vec![],
            acr: None,
            context: Some(String::new()),
        },
        StepUpAuthentication {
            methods: vec![],
            acr: Some("  ".to_string()),
            context: Some("provider/acrs/c1".to_string()),
        },
        StepUpAuthentication {
            methods: vec![],
            acr: Some("urn:mace:incommon:iap:silver".to_string()),
            context: Some("  ".to_string()),
        },
    ];
    for step_up in invalid_step_ups {
        let error = auth
            .step_up_session(
                &session.refresh_token,
                step_up,
                metadata(),
                &FixedClock::new(now()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, AuthError::InvalidConfiguration(_)),
            "{error:?}"
        );
    }
    assert_eq!(*refresh_store.rotations.lock().unwrap(), 0);
    auth.refresh(&session.refresh_token, metadata())
        .await
        .unwrap();
}

#[tokio::test]
async fn context_backed_mfa_without_amr_works_end_to_end() {
    let refresh_store = MemoryRefreshTokenStore::default();
    let users = MemoryUserStore::default();
    let auth = test_auth_service(users.clone(), refresh_store)
        .with_refresh_grant_authority(Arc::new(CurrentGrant));
    users.insert(stored_user(&auth, "user-1", "user@example.test", "pw-123"));

    let auth_time = now();
    let clock = FixedClock::new(auth_time);
    let assurance = SessionAssurance::new(
        auth_time,
        Vec::<String>::new(),
        None,
        Some("provider/acrs/c1".to_string()),
        MfaAcceptance::Satisfied,
    )
    .unwrap();
    let session =
        SessionContext::for_auth_method(AuthMethod::Oidc).with_assurance(assurance.clone());

    let issued = auth
        .issue_session(
            SessionIssueRequest::for_session_context("user-1", session)
                .with_roles(["member"])
                .with_scopes(["records.read"])
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();

    let decoded = auth
        .authenticate_access_token(&issued.access_token)
        .unwrap();
    assert_eq!(decoded.token_claims.amr, Some(Vec::new()));
    assert_eq!(decoded.token_claims.acr, None);
    assert_eq!(decoded.verified_assurance(), Some(&assurance));
    assert!(SessionAssuranceStatus::from_user(Some(&decoded)).mfa_satisfied);

    // Passes open policy and matching required_context.
    assert_eq!(open_policy().evaluate(&decoded, &clock), Ok(()));
    let mut matching_ctx = open_policy();
    matching_ctx.required_context = Some("provider/acrs/c1".to_string());
    assert_eq!(matching_ctx.evaluate(&decoded, &clock), Ok(()));

    // Fails mismatched required_context, non-empty allowed_amr with All, non-empty required_amr, and non-empty allowed_acr.
    let mut wrong_ctx = open_policy();
    wrong_ctx.required_context = Some("provider/acrs/c2".to_string());
    assert_eq!(
        wrong_ctx.evaluate(&decoded, &clock).unwrap_err().code(),
        AssuranceDenialCode::AssuranceMethodNotAllowed
    );

    let mut amr_all = open_policy();
    amr_all.allowed_amr = vec!["otp".to_string()];
    amr_all.match_mode = AssuranceMatchMode::All;
    assert_eq!(
        amr_all.evaluate(&decoded, &clock).unwrap_err().code(),
        AssuranceDenialCode::AssuranceMethodNotAllowed
    );

    let mut req_amr = open_policy();
    req_amr.required_amr = vec!["otp".to_string()];
    assert_eq!(
        req_amr.evaluate(&decoded, &clock).unwrap_err().code(),
        AssuranceDenialCode::AssuranceMethodNotAllowed
    );

    let mut req_acr = open_policy();
    req_acr.allowed_acr = vec!["urn:mace:incommon:iap:silver".to_string()];
    assert_eq!(
        req_acr.evaluate(&decoded, &clock).unwrap_err().code(),
        AssuranceDenialCode::AssuranceMethodNotAllowed
    );

    // Claim parity is still enforced: stripping amr from token claims fails closed.
    let mut missing_amr_claim = decoded.clone();
    missing_amr_claim.token_claims.amr = None;
    assert_eq!(missing_amr_claim.verified_assurance(), None);
    assert_eq!(
        open_policy()
            .evaluate(&missing_amr_claim, &clock)
            .unwrap_err()
            .code(),
        AssuranceDenialCode::AssuranceRequired
    );
}

#[tokio::test]
async fn acr_backed_mfa_without_amr_works_end_to_end() {
    let refresh_store = MemoryRefreshTokenStore::default();
    let users = MemoryUserStore::default();
    let auth = test_auth_service(users.clone(), refresh_store)
        .with_refresh_grant_authority(Arc::new(CurrentGrant));
    users.insert(stored_user(&auth, "user-1", "user@example.test", "pw-123"));

    let auth_time = now();
    let clock = FixedClock::new(auth_time);
    let acr = "urn:mace:incommon:iap:silver";
    let assurance = SessionAssurance::new(
        auth_time,
        Vec::<String>::new(),
        Some(acr.to_string()),
        None,
        MfaAcceptance::Satisfied,
    )
    .unwrap();
    let session =
        SessionContext::for_auth_method(AuthMethod::Oidc).with_assurance(assurance.clone());

    let issued = auth
        .issue_session(
            SessionIssueRequest::for_session_context("user-1", session)
                .with_roles(["member"])
                .with_scopes(["records.read"])
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();

    let decoded = auth
        .authenticate_access_token(&issued.access_token)
        .unwrap();
    assert_eq!(decoded.token_claims.amr, Some(Vec::new()));
    assert_eq!(decoded.token_claims.acr.as_deref(), Some(acr));
    assert_eq!(decoded.verified_assurance(), Some(&assurance));
    assert!(SessionAssuranceStatus::from_user(Some(&decoded)).mfa_satisfied);

    // Passes open policy, matching allowed_acr, and Any with allowed_amr + matching allowed_acr.
    assert_eq!(open_policy().evaluate(&decoded, &clock), Ok(()));

    let mut matching_acr = open_policy();
    matching_acr.allowed_acr = vec![acr.to_string()];
    assert_eq!(matching_acr.evaluate(&decoded, &clock), Ok(()));

    let mut any_amr_or_acr = open_policy();
    any_amr_or_acr.allowed_amr = vec!["otp".to_string()];
    any_amr_or_acr.allowed_acr = vec![acr.to_string()];
    any_amr_or_acr.match_mode = AssuranceMatchMode::Any;
    assert_eq!(any_amr_or_acr.evaluate(&decoded, &clock), Ok(()));

    // Fails mismatched allowed_acr, All with allowed_amr, and required_amr even with Any.
    let mut wrong_acr = open_policy();
    wrong_acr.allowed_acr = vec!["urn:mace:incommon:iap:bronze".to_string()];
    assert_eq!(
        wrong_acr.evaluate(&decoded, &clock).unwrap_err().code(),
        AssuranceDenialCode::AssuranceMethodNotAllowed
    );

    let mut all_amr_and_acr = open_policy();
    all_amr_and_acr.allowed_amr = vec!["otp".to_string()];
    all_amr_and_acr.allowed_acr = vec![acr.to_string()];
    all_amr_and_acr.match_mode = AssuranceMatchMode::All;
    assert_eq!(
        all_amr_and_acr
            .evaluate(&decoded, &clock)
            .unwrap_err()
            .code(),
        AssuranceDenialCode::AssuranceMethodNotAllowed
    );

    let mut any_with_required_amr = any_amr_or_acr;
    any_with_required_amr.required_amr = vec!["otp".to_string()];
    assert_eq!(
        any_with_required_amr
            .evaluate(&decoded, &clock)
            .unwrap_err()
            .code(),
        AssuranceDenialCode::AssuranceMethodNotAllowed
    );
}

#[tokio::test]
async fn step_up_session_accepts_acr_only_and_context_only_evidence_without_amr() {
    let refresh_store = MemoryRefreshTokenStore::default();
    let users = MemoryUserStore::default();
    let auth = test_auth_service(users.clone(), refresh_store.clone())
        .with_refresh_grant_authority(Arc::new(CurrentGrant));
    users.insert(stored_user(&auth, "user-1", "user@example.test", "pw-123"));

    let step_time = now();
    let clock = FixedClock::new(step_time);

    // 1. Context-only step-up (e.g., Entra ID / provider `acrs` mapped into assurance context).
    let session_ctx = auth
        .issue_session(
            SessionIssueRequest::new("user-1", AuthMethod::Oidc)
                .with_roles(["member"])
                .with_scopes(["records.read"])
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    let stepped_ctx = auth
        .step_up_session(
            &session_ctx.refresh_token,
            StepUpAuthentication {
                methods: vec![],
                acr: None,
                context: Some("provider/acrs/c1".to_string()),
            },
            metadata(),
            &clock,
        )
        .await
        .unwrap();
    let decoded_ctx = auth
        .authenticate_access_token(&stepped_ctx.access_token)
        .unwrap();
    assert_eq!(decoded_ctx.token_claims.amr, Some(Vec::new()));
    assert_eq!(decoded_ctx.token_claims.acr, None);
    let verified_ctx = decoded_ctx
        .verified_assurance()
        .expect("context-only step-up must satisfy verified_assurance");
    assert!(verified_ctx.methods.is_empty());
    assert_eq!(verified_ctx.context.as_deref(), Some("provider/acrs/c1"));
    assert_eq!(open_policy().evaluate(&decoded_ctx, &clock), Ok(()));
    let mut ctx_policy = open_policy();
    ctx_policy.required_context = Some("provider/acrs/c1".to_string());
    assert_eq!(ctx_policy.evaluate(&decoded_ctx, &clock), Ok(()));

    // 2. ACR-only step-up (standard OIDC `acr` without `amr`).
    let session_acr = auth
        .issue_session(
            SessionIssueRequest::new("user-1", AuthMethod::Oidc)
                .with_roles(["member"])
                .with_scopes(["records.read"])
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    let acr = "urn:mace:incommon:iap:silver";
    let stepped_acr = auth
        .step_up_session(
            &session_acr.refresh_token,
            StepUpAuthentication {
                methods: vec![],
                acr: Some(acr.to_string()),
                context: None,
            },
            metadata(),
            &clock,
        )
        .await
        .unwrap();
    let decoded_acr = auth
        .authenticate_access_token(&stepped_acr.access_token)
        .unwrap();
    assert_eq!(decoded_acr.token_claims.amr, Some(Vec::new()));
    assert_eq!(decoded_acr.token_claims.acr.as_deref(), Some(acr));
    let verified_acr = decoded_acr
        .verified_assurance()
        .expect("ACR-only step-up must satisfy verified_assurance");
    assert!(verified_acr.methods.is_empty());
    assert_eq!(verified_acr.acr.as_deref(), Some(acr));
    assert_eq!(open_policy().evaluate(&decoded_acr, &clock), Ok(()));
    let mut acr_policy = open_policy();
    acr_policy.allowed_acr = vec![acr.to_string()];
    assert_eq!(acr_policy.evaluate(&decoded_acr, &clock), Ok(()));
    assert_eq!(*refresh_store.rotations.lock().unwrap(), 2);
}

struct StaticParentResolver(AuthUser);

#[async_trait]
impl CurrentPrincipalResolver for StaticParentResolver {
    async fn resolve(
        &self,
        reference: &PrincipalReference,
    ) -> crate::AuthResult<ResolvedPrincipal> {
        ResolvedPrincipal::new(
            reference.clone(),
            AuthPrincipal::from(self.0.clone()),
            now(),
        )
    }
}

#[tokio::test]
async fn delegation_ceiling_and_revalidation_preserve_acr_and_context_only_assurance() {
    let auth_time = now();
    let expires_at = auth_time + Duration::minutes(10);
    let clock = FixedClock::new(auth_time);
    let session_id = uuid::Uuid::new_v4();

    for (acr, context) in [
        (Some("urn:mace:incommon:iap:silver"), None),
        (None, Some("provider/acrs/c1")),
    ] {
        let assurance = SessionAssurance::new(
            auth_time,
            Vec::<String>::new(),
            acr.map(str::to_string),
            context.map(str::to_string),
            MfaAcceptance::Satisfied,
        )
        .unwrap();
        let make_user = |grant_kind: AccessTokenGrantKind| AuthUser {
            user_id: "user-1".to_string(),
            session_id,
            roles: vec!["member".to_string()],
            scopes: vec!["records.read".to_string()],
            session: SessionContext::for_auth_method(AuthMethod::Oidc)
                .with_assurance(assurance.clone()),
            token_claims: AccessTokenMetadata {
                issuer: Some("https://auth.example.test".to_string()),
                audience: Some("api".to_string()),
                jti: Some("jti-1".to_string()),
                session_family_id: Some("family-1".to_string()),
                grant_kind: Some(grant_kind),
                session_version: Some("v1".to_string()),
                actor: (grant_kind == AccessTokenGrantKind::SessionBoundDelegation).then(|| {
                    ActorIdentity {
                        sub: "agent-1".to_string(),
                        amr: Vec::new(),
                    }
                }),
                auth_time: Some(assurance.auth_time()),
                amr: Some(Vec::new()),
                acr: assurance.acr.clone(),
                resource_type: (grant_kind == AccessTokenGrantKind::SessionBoundDelegation)
                    .then(|| "project".to_string()),
                resource_id: (grant_kind == AccessTokenGrantKind::SessionBoundDelegation)
                    .then(|| "proj-1".to_string()),
                correlation_id: (grant_kind == AccessTokenGrantKind::SessionBoundDelegation)
                    .then(|| "corr-1".to_string()),
                operation: (grant_kind == AccessTokenGrantKind::SessionBoundDelegation)
                    .then(|| ExactOperationBinding::new("Approve", "sha256:op")),
                expires_at: Some(expires_at),
                ..AccessTokenMetadata::default()
            },
        };

        let parent = make_user(AccessTokenGrantKind::UserSession);
        let delegated = make_user(AccessTokenGrantKind::SessionBoundDelegation);
        let reference = AuthPrincipal::from(delegated.clone()).reference();
        let ceiling = reference.grant_ceiling.as_ref().unwrap();
        assert_eq!(ceiling.amr, Some(Vec::new()));
        assert_eq!(ceiling.acr.as_deref(), acr);
        assert_eq!(ceiling.assurance_context.as_deref(), context);
        assert!(ceiling.mfa_satisfied);

        let revalidated = revalidate_sensitive_principal(
            &AuthPrincipal::from(delegated),
            &StaticParentResolver(parent),
            &AlwaysActiveTokenStatus,
            auth_time,
        )
        .await
        .unwrap();
        let revalidated_user = revalidated.as_user().unwrap();
        assert_eq!(revalidated_user.verified_assurance(), Some(&assurance));
        assert_eq!(revalidated_user.token_claims.amr, Some(Vec::new()));
        assert_eq!(revalidated_user.token_claims.acr.as_deref(), acr);
        assert_eq!(open_policy().evaluate(revalidated_user, &clock), Ok(()));
    }
}

#[test]
fn required_amr_demands_every_listed_method() {
    let mut policy = RecentMfaPolicy::new(Duration::minutes(5));
    policy.required_amr = vec!["PWD".to_string(), "hwk".to_string()];
    assert_eq!(
        denial(&policy, &assured_user(&["pwd", "hwk", "otp"], None)),
        None
    );
    for methods in [&["pwd"][..], &["hwk"], &["otp"]] {
        assert_eq!(
            denial(&policy, &assured_user(methods, None)),
            Some(AssuranceDenialCode::AssuranceMethodNotAllowed)
        );
    }
    // Required methods apply even when an Any allowlist already matched.
    policy.allowed_amr = vec!["otp".to_string()];
    policy.match_mode = AssuranceMatchMode::Any;
    assert_eq!(
        denial(&policy, &assured_user(&["otp", "pwd"], None)),
        Some(AssuranceDenialCode::AssuranceMethodNotAllowed)
    );
    policy.required_amr = vec![String::new()];
    assert_eq!(
        denial(&policy, &assured_user(&["otp"], None)),
        Some(AssuranceDenialCode::AssurancePolicyError)
    );
}

#[test]
fn required_context_keeps_provider_namespaces_apart() {
    let mut policy = RecentMfaPolicy::new(Duration::minutes(5));
    policy.allowed_acr = vec!["urn:example:loa:2".to_string()];
    policy.required_context = Some("idp-a".to_string());
    assert_eq!(
        denial(&policy, &assured_user(&["otp"], Some("idp-a"))),
        None
    );
    for context in [Some("idp-b"), Some("IDP-A"), None] {
        assert_eq!(
            denial(&policy, &assured_user(&["otp"], context)),
            Some(AssuranceDenialCode::AssuranceMethodNotAllowed)
        );
    }
    // Without a required context, the same ACR from any namespace matches.
    policy.required_context = None;
    assert_eq!(
        denial(&policy, &assured_user(&["otp"], Some("idp-b"))),
        None
    );
}

#[test]
fn session_assurance_rejects_control_chars_padded_context_and_internal_method_whitespace() {
    let at = now();
    let oversized_context = "a".repeat(MAX_ASSURANCE_CONTEXT_LENGTH + 1);
    let oversized_method = "m".repeat(MAX_ASSURANCE_METHOD_LENGTH + 1);

    for bad_context in [
        "",
        "   ",
        " urn:example:loa:2",
        "urn:example:loa:2 ",
        "urn:example\nloa:2",
        "urn:example\rloa:2",
        "urn:example\0loa:2",
        "urn:example\tloa:2",
        "urn:example\x1floa:2",
        "urn:example\x7floa:2",
        oversized_context.as_str(),
    ] {
        assert_eq!(
            SessionAssurance::new(
                at,
                ["otp"],
                Some(bad_context.to_string()),
                None,
                MfaAcceptance::Satisfied,
            ),
            Err(AssuranceInputError::InvalidContext("acr")),
            "expected acr {bad_context:?} to be rejected by new"
        );
        let raw_acr = SessionAssurance {
            authenticated_at: at,
            methods: vec!["otp".to_string()],
            acr: Some(bad_context.to_string()),
            context: None,
            mfa: MfaAcceptance::Satisfied,
        };
        assert_eq!(
            raw_acr.validate(),
            Err(AssuranceInputError::InvalidContext("acr")),
            "expected acr {bad_context:?} to be rejected by validate"
        );

        assert_eq!(
            SessionAssurance::new(
                at,
                ["otp"],
                None,
                Some(bad_context.to_string()),
                MfaAcceptance::Satisfied,
            ),
            Err(AssuranceInputError::InvalidContext("context")),
            "expected context {bad_context:?} to be rejected by new"
        );
        let raw_context = SessionAssurance {
            authenticated_at: at,
            methods: vec!["otp".to_string()],
            acr: None,
            context: Some(bad_context.to_string()),
            mfa: MfaAcceptance::Satisfied,
        };
        assert_eq!(
            raw_context.validate(),
            Err(AssuranceInputError::InvalidContext("context")),
            "expected context {bad_context:?} to be rejected by validate"
        );
    }

    for bad_method in [
        "",
        "   ",
        "\notp",
        "otp\n",
        "otp\r",
        "otp\0",
        "o\ttp",
        "\totp",
        "otp\x1f",
        "otp\x7f",
        "otp pwd",
        "otp\u{00a0}pwd",
        oversized_method.as_str(),
    ] {
        assert_eq!(
            SessionAssurance::new(at, [bad_method], None, None, MfaAcceptance::Satisfied),
            Err(AssuranceInputError::InvalidMethod),
            "expected method {bad_method:?} to be rejected by new"
        );
        let raw_method = SessionAssurance {
            authenticated_at: at,
            methods: vec![bad_method.to_string()],
            acr: None,
            context: None,
            mfa: MfaAcceptance::Satisfied,
        };
        assert_eq!(
            raw_method.validate(),
            Err(AssuranceInputError::InvalidMethod),
            "expected method {bad_method:?} to be rejected by validate"
        );
    }

    // In-place SessionAssurance::validate checks normalization, duplicates, and bounds.
    for unnormalized in [
        vec!["OTP".to_string()],
        vec![" otp ".to_string()],
        vec!["otp".to_string(), "otp".to_string()],
        vec!["otp".to_string(), "OTP".to_string()],
    ] {
        let raw = SessionAssurance {
            authenticated_at: at,
            methods: unnormalized.clone(),
            acr: None,
            context: None,
            mfa: MfaAcceptance::Satisfied,
        };
        assert_eq!(
            raw.validate(),
            Err(AssuranceInputError::MethodsNotNormalized),
            "expected {unnormalized:?} to fail normalization check"
        );
    }

    // InvalidMethod takes precedence over MethodsNotNormalized even when preceded by unnormalized input.
    let mixed = SessionAssurance {
        authenticated_at: at,
        methods: vec!["OTP".to_string(), "bad method".to_string()],
        acr: None,
        context: None,
        mfa: MfaAcceptance::Satisfied,
    };
    assert_eq!(mixed.validate(), Err(AssuranceInputError::InvalidMethod));

    let too_many = SessionAssurance {
        authenticated_at: at,
        methods: (0..=MAX_ASSURANCE_METHODS)
            .map(|i| format!("m{i}"))
            .collect(),
        acr: None,
        context: None,
        mfa: MfaAcceptance::Satisfied,
    };
    assert_eq!(
        too_many.validate(),
        Err(AssuranceInputError::TooManyMethods)
    );
}

#[test]
fn invalid_policy_configuration_fails_closed_before_user_state_checks() {
    let clock = FixedClock::new(now());
    let unstepped_user = AuthUser {
        user_id: "user-1".to_string(),
        session_id: uuid::Uuid::new_v4(),
        roles: vec![],
        scopes: vec![],
        session: SessionContext::default(),
        token_claims: AccessTokenMetadata::default(),
    };
    let password_only =
        SessionAssurance::new(now(), ["pwd"], None, None, MfaAcceptance::Unsatisfied).unwrap();
    let unmfa_user = AuthUser {
        user_id: "user-1".to_string(),
        session_id: uuid::Uuid::new_v4(),
        roles: vec![],
        scopes: vec![],
        session: SessionContext::for_auth_method(AuthMethod::Password)
            .with_assurance(password_only.clone()),
        token_claims: AccessTokenMetadata {
            auth_time: Some(password_only.auth_time()),
            amr: Some(password_only.methods),
            acr: None,
            ..AccessTokenMetadata::default()
        },
    };
    let policy_id = AssurancePolicyId::new("invalid.policy").unwrap();
    let requirement = AssuranceRequirement::new(policy_id.clone());

    let oversized_method = "m".repeat(MAX_ASSURANCE_METHOD_LENGTH + 1);
    let oversized_context = "c".repeat(MAX_ASSURANCE_CONTEXT_LENGTH + 1);

    let mut invalid_policies: Vec<(&str, RecentMfaPolicy)> = vec![
        ("negative maximum_age", {
            let mut p = open_policy();
            p.maximum_age = Duration::seconds(-1);
            p
        }),
        ("negative clock_skew", {
            let mut p = open_policy();
            p.clock_skew = Duration::seconds(-1);
            p
        }),
    ];

    for bad_amr in [
        "",
        "   ",
        "otp\n",
        "\totp",
        "otp\0",
        "otp pwd",
        oversized_method.as_str(),
    ] {
        let mut p_allowed = open_policy();
        p_allowed.allowed_amr = vec![bad_amr.to_string()];
        invalid_policies.push(("invalid allowed_amr", p_allowed));

        let mut p_required = open_policy();
        p_required.required_amr = vec![bad_amr.to_string()];
        invalid_policies.push(("invalid required_amr", p_required));
    }

    for bad_ctx in [
        "",
        "   ",
        " urn:loa:2",
        "urn:loa:2 ",
        "urn:loa\n2",
        "urn:loa\0",
        "urn:loa\t2",
        oversized_context.as_str(),
    ] {
        let mut p_acr = open_policy();
        p_acr.allowed_acr = vec![bad_ctx.to_string()];
        invalid_policies.push(("invalid allowed_acr", p_acr));

        let mut p_ctx = open_policy();
        p_ctx.required_context = Some(bad_ctx.to_string());
        invalid_policies.push(("invalid required_context", p_ctx));
    }

    for (label, policy) in invalid_policies {
        for user in [&unstepped_user, &unmfa_user] {
            assert_eq!(
                policy.evaluate(user, &clock).unwrap_err().code(),
                AssuranceDenialCode::AssurancePolicyError,
                "{label}: evaluate must fail closed with AssurancePolicyError before user checks"
            );
            let eval = policy.evaluate_requirement(&requirement, Some(user), &clock);
            assert_eq!(
                eval.state,
                AssuranceEvaluationState::Forbidden {
                    denial_code: AssuranceDenialCode::AssurancePolicyError,
                },
                "{label}: evaluate_requirement must return Forbidden"
            );
            assert_eq!(eval.state.graphql_extension_code(), Some("FORBIDDEN"));
        }

        let mut set = AssurancePolicySet::new();
        set.insert(policy_id.clone(), policy);
        let unauth_eval = set.evaluate(&requirement, None, &clock);
        assert_eq!(
            unauth_eval.state,
            AssuranceEvaluationState::Forbidden {
                denial_code: AssuranceDenialCode::AssurancePolicyError,
            },
            "{label}: misconfigured policy must fail closed even without a user"
        );
    }
}
