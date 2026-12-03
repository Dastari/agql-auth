use std::sync::Arc;

use async_trait::async_trait;
use time::{Duration, OffsetDateTime};

use super::{MemoryRefreshTokenStore, MemoryUserStore, metadata, stored_user, test_auth_service};
use crate::*;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp()).unwrap()
}

fn assured_user(methods: &[&str], context: Option<&str>) -> AuthUser {
    let assurance = SessionAssurance::new(
        now(),
        methods.iter().copied(),
        Some("urn:example:loa:2".to_string()),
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
fn accepted_mfa_without_any_method_never_satisfies_a_policy() {
    let user = assured_user(&[], None);
    assert_eq!(
        denial(&open_policy(), &user),
        Some(AssuranceDenialCode::AssuranceMethodNotAllowed)
    );
    assert_eq!(denial(&open_policy(), &assured_user(&["otp"], None)), None);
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
async fn step_up_with_no_methods_is_refused_without_rotating() {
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
    for methods in [vec![], vec!["  ".to_string()]] {
        let error = auth
            .step_up_session(
                &session.refresh_token,
                StepUpAuthentication {
                    methods,
                    acr: None,
                    context: None,
                },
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
