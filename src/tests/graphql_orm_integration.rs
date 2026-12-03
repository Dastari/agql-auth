use std::sync::Arc;

use async_graphql::extensions::{Extension, ExtensionContext, ExtensionFactory, NextExecute};
use async_graphql::futures_util::StreamExt;
use async_graphql::{
    Context, Data, EmptyMutation, EmptySubscription, Object, Request, Response, Schema, Value,
};
use async_trait::async_trait;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{MemoryRefreshTokenStore, MemoryUserStore, TEST_HS256_SECRET};
#[cfg(feature = "password")]
use super::{metadata, stored_user, test_auth_service};
use crate::*;

fn make_user(user_id: &str) -> AuthUser {
    AuthUser {
        user_id: user_id.to_owned(),
        session_id: Uuid::from_u128(101),
        roles: vec!["Editor".to_owned()],
        scopes: vec!["records.read".to_owned()],
        session: SessionContext::for_auth_method(AuthMethod::Password),
        token_claims: AccessTokenMetadata {
            issuer: Some("https://issuer.test".to_owned()),
            audience: Some("api-a".to_owned()),
            jti: Some(format!("jti-{user_id}")),
            session_family_id: Some(Uuid::from_u128(202).to_string()),
            grant_kind: Some(AccessTokenGrantKind::UserSession),
            tenant_id: Some("tenant-1".to_owned()),
            expires_at: Some(OffsetDateTime::from_unix_timestamp(1_700_000_900).unwrap()),
            ..AccessTokenMetadata::default()
        },
    }
}

fn make_api_token(subject: &str) -> ApiTokenPrincipal {
    ApiTokenPrincipal {
        token_id: Uuid::from_u128(303),
        subject: subject.to_owned(),
        principal_kind: ApiTokenPrincipalKind::service(),
        scopes: vec!["records.read".to_owned()],
        audience: Some("api-a".to_owned()),
        resource_type: None,
        resource_id: None,
        expires_at: OffsetDateTime::from_unix_timestamp(1_700_000_900).unwrap(),
    }
}

// ---------------------------------------------------------------------------
// 1. Verified JWT issuer/audience on AccessTokenMetadata & PrincipalReference
// ---------------------------------------------------------------------------

#[cfg(feature = "password")]
#[tokio::test]
async fn local_issuance_and_jwt_decode_retain_verified_issuer_and_audience() {
    let users = MemoryUserStore::default();
    let refresh = MemoryRefreshTokenStore::default();
    let mut config = AuthConfig::new(TEST_HS256_SECRET);
    config.issuer = "https://auth.example.test".to_owned();
    config.audience = "graphql-orm-api".to_owned();
    let auth = AuthService::new(config, Arc::new(users.clone()), Arc::new(refresh)).unwrap();

    let user = stored_user(&auth, "user-1", "alice@example.test", "correct-password");
    users.insert(user);

    let payload = auth
        .login("alice@example.test", "correct-password", metadata())
        .await
        .unwrap();
    assert_eq!(
        payload.user.token_claims.issuer.as_deref(),
        Some("https://auth.example.test")
    );
    assert_eq!(
        payload.user.token_claims.audience.as_deref(),
        Some("graphql-orm-api")
    );

    let decoded = auth
        .authenticate_access_token(&payload.access_token)
        .unwrap();
    assert_eq!(decoded, payload.user);
    let principal = AuthPrincipal::from(decoded.clone());
    assert_eq!(principal.issuer(), Some("https://auth.example.test"));
    assert_eq!(principal.audience(), Some("graphql-orm-api"));
    assert_eq!(
        principal.reference().audience.as_deref(),
        Some("graphql-orm-api")
    );

    let refreshed = auth
        .refresh(&payload.refresh_token, metadata())
        .await
        .unwrap();
    assert_eq!(
        refreshed.user.token_claims.issuer.as_deref(),
        Some("https://auth.example.test")
    );
    assert_eq!(
        refreshed.user.token_claims.audience.as_deref(),
        Some("graphql-orm-api")
    );

    let sessionless = auth
        .issue_access_token_only(AccessTokenOnlyRequest::new(
            "svc-1",
            vec!["Worker".to_owned()],
            vec!["jobs.run".to_owned()],
            SessionContext::for_auth_method(AuthMethod::ServiceToken),
        ))
        .unwrap();
    assert_eq!(
        sessionless.user.token_claims.issuer.as_deref(),
        Some("https://auth.example.test")
    );
    assert_eq!(
        sessionless.user.token_claims.audience.as_deref(),
        Some("graphql-orm-api")
    );
}

#[test]
fn validator_resolves_matched_audience_from_multi_audience_jwt_array() {
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
    let claims = json!({
        "typ": "access",
        "purpose": "access_token",
        "sub": "user-42",
        "sid": Uuid::from_u128(42).to_string(),
        "roles": ["Editor"],
        "scope": "records.read",
        "iss": "https://issuer.test",
        "aud": ["unmatched-service", "target-service", "another-unmatched"],
        "iat": now.unix_timestamp(),
        "exp": now.unix_timestamp() + 300,
        "jti": "multi-aud-jti",
    });
    let token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(TEST_HS256_SECRET.as_bytes()).unwrap(),
    )
    .unwrap();

    let validator = AccessTokenValidator::builder()
        .issuer("https://issuer.test")
        .audiences(["secondary-service", "target-service"])
        .hs256_secret(TEST_HS256_SECRET)
        .accept_hs256(true)
        .clock(Arc::new(FixedClock::new(now)))
        .build()
        .unwrap();

    let user = validator.authenticate_access_token(&token).unwrap();
    assert_eq!(
        user.token_claims.issuer.as_deref(),
        Some("https://issuer.test")
    );
    assert_eq!(
        user.token_claims.audience.as_deref(),
        Some("target-service")
    );
    let principal = AuthPrincipal::from(user);
    assert_eq!(principal.audience(), Some("target-service"));
    assert_eq!(
        principal.reference().audience.as_deref(),
        Some("target-service")
    );
}

#[test]
fn principal_reference_verifies_user_audience_and_preserves_delegation_audience() {
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
    let user = make_user("user-1");
    let reference = AuthPrincipal::from(user.clone()).reference();
    assert_eq!(reference.audience.as_deref(), Some("api-a"));

    // Ordinary UserSession must match audience.
    let mut wrong_aud = user.clone();
    wrong_aud.token_claims.audience = Some("api-b".to_owned());
    assert!(!reference.matches(&AuthPrincipal::from(wrong_aud.clone())));
    assert!(matches!(
        ResolvedPrincipal::new(reference.clone(), AuthPrincipal::from(wrong_aud), now),
        Err(AuthError::Forbidden)
    ));

    // SessionBoundDelegation can target a fixed receiver audience distinct from the parent's,
    // and ResolvedPrincipal preserves the delegated audience on the resolved view.
    let mut parent = user;
    parent.token_claims.session_version = Some("v1".to_owned());
    let mut delegated = parent.clone();
    delegated.token_claims.jti = Some("delegated-jti".to_owned());
    delegated.token_claims.audience = Some("private-ai-receiver".to_owned());
    delegated.token_claims.grant_kind = Some(AccessTokenGrantKind::SessionBoundDelegation);
    delegated.token_claims.actor = Some(ActorIdentity {
        sub: "ai-agent".to_owned(),
        amr: vec![],
    });
    delegated.token_claims.resource_type = Some("project".to_owned());
    delegated.token_claims.resource_id = Some("proj-1".to_owned());
    delegated.token_claims.correlation_id = Some("corr-1".to_owned());
    delegated.token_claims.operation = Some(ExactOperationBinding::new("RunTool", "sha256:abc"));

    let delegated_ref = AuthPrincipal::from(delegated).reference();
    assert_eq!(
        delegated_ref.audience.as_deref(),
        Some("private-ai-receiver")
    );
    let resolved = ResolvedPrincipal::new(delegated_ref, AuthPrincipal::from(parent), now).unwrap();
    assert_eq!(resolved.principal().audience(), Some("private-ai-receiver"));
    assert_eq!(
        resolved.principal().reference().audience.as_deref(),
        Some("private-ai-receiver")
    );

    // Backward-compatible serde: legacy JSON without issuer/audience still deserializes.
    let legacy: AccessTokenMetadata = serde_json::from_str(r#"{"jti":"legacy-1"}"#).unwrap();
    assert_eq!(legacy.issuer, None);
    assert_eq!(legacy.audience, None);
    let serialized = serde_json::to_string(&legacy).unwrap();
    assert!(!serialized.contains("issuer"));
    assert!(!serialized.contains("audience"));
}

// ---------------------------------------------------------------------------
// 2. Authoritative effective expiry from revalidate_sensitive_principal
// ---------------------------------------------------------------------------

struct CurrentSessionExpiryResolver {
    current: AuthPrincipal,
    now: OffsetDateTime,
}

#[async_trait]
impl CurrentPrincipalResolver for CurrentSessionExpiryResolver {
    async fn resolve(
        &self,
        reference: &PrincipalReference,
    ) -> crate::AuthResult<ResolvedPrincipal> {
        ResolvedPrincipal::from_current_session(reference.clone(), self.current.clone(), self.now)
    }
}

struct DelegationParentExpiryResolver {
    parent: AuthPrincipal,
    now: OffsetDateTime,
}

#[async_trait]
impl CurrentPrincipalResolver for DelegationParentExpiryResolver {
    async fn resolve(
        &self,
        reference: &PrincipalReference,
    ) -> crate::AuthResult<ResolvedPrincipal> {
        ResolvedPrincipal::new(reference.clone(), self.parent.clone(), self.now)
    }
}

#[tokio::test]
async fn revalidate_sensitive_principal_clamps_effective_expiry_to_min_of_accepted_and_resolved() {
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();

    // Case A: current session expires sooner than the accepted JWT.
    let mut accepted_user = make_user("user-1");
    accepted_user.token_claims.expires_at = Some(now + Duration::minutes(15));
    let mut current_user = accepted_user.clone();
    current_user.token_claims.jti = None;
    current_user.token_claims.session_version = Some("v1".to_owned());
    current_user.token_claims.expires_at = Some(now + Duration::minutes(2));

    let accepted = AuthPrincipal::from(accepted_user);
    let resolver = CurrentSessionExpiryResolver {
        current: AuthPrincipal::from(current_user.clone()),
        now,
    };

    let revalidated = revalidate_sensitive_principal_with_deadline(
        &accepted,
        &resolver,
        &AlwaysActiveTokenStatus,
        now,
    )
    .await
    .unwrap();
    assert_eq!(revalidated.effective_expires_at, now + Duration::minutes(2));
    assert_eq!(
        revalidated.principal.expires_at(),
        Some(now + Duration::minutes(2))
    );

    let narrowed =
        revalidate_sensitive_principal(&accepted, &resolver, &AlwaysActiveTokenStatus, now)
            .await
            .unwrap();
    assert_eq!(narrowed.expires_at(), Some(now + Duration::minutes(2)));

    // Case B: accepted JWT expires sooner than the current session.
    let mut longer_current = current_user;
    longer_current.token_claims.expires_at = Some(now + Duration::hours(2));
    let longer_resolver = CurrentSessionExpiryResolver {
        current: AuthPrincipal::from(longer_current),
        now,
    };
    let revalidated = revalidate_sensitive_principal_with_deadline(
        &accepted,
        &longer_resolver,
        &AlwaysActiveTokenStatus,
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        revalidated.effective_expires_at,
        now + Duration::minutes(15)
    );
    assert_eq!(
        revalidated.principal.expires_at(),
        Some(now + Duration::minutes(15))
    );

    // Case C: session-bound delegation where parent session expires sooner than delegated token.
    let mut parent = make_user("user-1");
    parent.token_claims.session_version = Some("v1".to_owned());
    parent.token_claims.expires_at = Some(now + Duration::seconds(90));
    let mut delegated = parent.clone();
    delegated.token_claims.jti = Some("delegated-1".to_owned());
    delegated.token_claims.grant_kind = Some(AccessTokenGrantKind::SessionBoundDelegation);
    delegated.token_claims.expires_at = Some(now + Duration::minutes(5));

    let delegated_principal = AuthPrincipal::from(delegated);
    let parent_resolver = DelegationParentExpiryResolver {
        parent: AuthPrincipal::from(parent.clone()),
        now,
    };
    let revalidated = revalidate_sensitive_principal_with_deadline(
        &delegated_principal,
        &parent_resolver,
        &AlwaysActiveTokenStatus,
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        revalidated.effective_expires_at,
        now + Duration::seconds(90)
    );
    assert_eq!(
        revalidated.principal.expires_at(),
        Some(now + Duration::seconds(90))
    );

    // Case D: delegation whose parent has already expired fails with AccessTokenExpired.
    let mut expired_parent = parent;
    expired_parent.token_claims.expires_at = Some(now - Duration::seconds(1));
    let expired_resolver = DelegationParentExpiryResolver {
        parent: AuthPrincipal::from(expired_parent),
        now,
    };
    assert!(matches!(
        revalidate_sensitive_principal_with_deadline(
            &delegated_principal,
            &expired_resolver,
            &AlwaysActiveTokenStatus,
            now,
        )
        .await,
        Err(AuthError::AccessTokenExpired)
    ));
}

// ---------------------------------------------------------------------------
// 3. Canonical AuthUser::verified_assurance
// ---------------------------------------------------------------------------

#[test]
fn verified_assurance_accepts_consistent_states_and_rejects_drift_or_malformed_data() {
    let at = OffsetDateTime::from_unix_timestamp(1_700_000_123).unwrap();
    let satisfied = SessionAssurance::new(
        at,
        ["pwd", "otp"],
        Some("urn:loa:2".to_owned()),
        Some("local".to_owned()),
        MfaAcceptance::Satisfied,
    )
    .unwrap();

    let build_user = |assurance: SessionAssurance| -> AuthUser {
        let mut user = make_user("user-1");
        user.session =
            SessionContext::for_auth_method(AuthMethod::Oidc).with_assurance(assurance.clone());
        user.token_claims.auth_time = Some(assurance.auth_time());
        user.token_claims.amr = Some(assurance.methods.clone());
        user.token_claims.acr = assurance.acr.clone();
        user
    };

    // Valid Satisfied assurance.
    let valid = build_user(satisfied.clone());
    assert_eq!(valid.verified_assurance(), Some(&satisfied));

    // Valid Unsatisfied assurance (password only).
    let unsatisfied =
        SessionAssurance::new(at, ["pwd"], None, None, MfaAcceptance::Unsatisfied).unwrap();
    let valid_unsatisfied = build_user(unsatisfied.clone());
    assert_eq!(valid_unsatisfied.verified_assurance(), Some(&unsatisfied));

    // Missing assurance.
    let no_assurance = make_user("user-1");
    assert_eq!(no_assurance.verified_assurance(), None);

    // Mismatched session.mfa.satisfied in either direction.
    let mut mfa_false = valid.clone();
    mfa_false.session.mfa.satisfied = false;
    assert_eq!(mfa_false.verified_assurance(), None);
    let status = SessionAssuranceStatus::from_user(Some(&mfa_false));
    assert_eq!(status.authenticated_at, None);
    assert!(!status.mfa_satisfied);

    let mut mfa_true_on_unsatisfied = valid_unsatisfied;
    mfa_true_on_unsatisfied.session.mfa.satisfied = true;
    assert_eq!(mfa_true_on_unsatisfied.verified_assurance(), None);

    // Mismatched or missing auth_time, amr, acr.
    let mut bad_auth_time = valid.clone();
    bad_auth_time.token_claims.auth_time = Some(at.unix_timestamp() + 1);
    assert_eq!(bad_auth_time.verified_assurance(), None);

    let mut missing_auth_time = valid.clone();
    missing_auth_time.token_claims.auth_time = None;
    assert_eq!(missing_auth_time.verified_assurance(), None);

    let mut bad_amr = valid.clone();
    bad_amr.token_claims.amr = Some(vec!["pwd".to_owned()]);
    assert_eq!(bad_amr.verified_assurance(), None);

    let mut bad_acr = valid.clone();
    bad_acr.token_claims.acr = Some("urn:loa:1".to_owned());
    assert_eq!(bad_acr.verified_assurance(), None);

    // Malformed assurance (unnormalized methods or blank acr).
    let mut unnormalized = valid.clone();
    unnormalized.session.assurance.as_mut().unwrap().methods = vec!["OTP".to_owned()];
    unnormalized.token_claims.amr = Some(vec!["OTP".to_owned()]);
    assert_eq!(unnormalized.verified_assurance(), None);

    let mut blank_acr = valid;
    blank_acr.session.assurance.as_mut().unwrap().acr = Some("   ".to_owned());
    blank_acr.token_claims.acr = Some("   ".to_owned());
    assert_eq!(blank_acr.verified_assurance(), None);
}

// ---------------------------------------------------------------------------
// 4. Strict multi-layer async-graphql Context coherence
// ---------------------------------------------------------------------------

struct StrictContextQuery;

#[Object]
impl StrictContextQuery {
    async fn strict_principal_opt(
        &self,
        ctx: &Context<'_>,
    ) -> async_graphql::Result<Option<String>> {
        Ok(principal_from_ctx_strict_opt(ctx)?.map(|p| p.subject().to_owned()))
    }

    async fn strict_principal(&self, ctx: &Context<'_>) -> async_graphql::Result<String> {
        Ok(principal_from_ctx_strict(ctx)?.subject().to_owned())
    }

    async fn strict_user_opt(&self, ctx: &Context<'_>) -> async_graphql::Result<Option<String>> {
        Ok(auth_user_from_ctx_strict_opt(ctx)?.map(|u| u.user_id))
    }

    async fn strict_user(&self, ctx: &Context<'_>) -> async_graphql::Result<String> {
        Ok(auth_user_from_ctx_strict(ctx)?.user_id)
    }

    #[graphql(guard = "RequireAuth::new()")]
    async fn guarded_user(&self) -> bool {
        true
    }

    #[graphql(guard = "RequirePrincipal::new()")]
    async fn guarded_principal(&self) -> bool {
        true
    }
}

struct InjectExecuteData(Arc<dyn Fn() -> Data + Send + Sync>);

impl ExtensionFactory for InjectExecuteData {
    fn create(&self) -> Arc<dyn Extension> {
        Arc::new(InjectExecuteDataExt(self.0.clone()))
    }
}

struct InjectExecuteDataExt(Arc<dyn Fn() -> Data + Send + Sync>);

#[async_trait]
impl Extension for InjectExecuteDataExt {
    async fn execute(
        &self,
        ctx: &ExtensionContext<'_>,
        operation_name: Option<&str>,
        next: NextExecute<'_>,
    ) -> Response {
        next.run_with_data(ctx, operation_name, (self.0)()).await
    }
}

fn error_code(response: &Response) -> Option<String> {
    response.errors.first().and_then(|err| {
        err.extensions
            .as_ref()
            .and_then(|ext| ext.get("code"))
            .and_then(|value| match value {
                Value::String(code) => Some(code.clone()),
                _ => None,
            })
    })
}

#[tokio::test]
async fn strict_context_accepts_coherent_request_session_and_execute_layers() {
    let alice = make_user("alice");
    let svc = make_api_token("svc-billing");
    let schema = Schema::build(StrictContextQuery, EmptyMutation, EmptySubscription).finish();

    // Unauthenticated: _opt returns null, required returns UNAUTHENTICATED.
    let resp = schema
        .execute(Request::new("{ strictPrincipalOpt strictUserOpt }"))
        .await;
    assert!(resp.errors.is_empty(), "{:?}", resp.errors);
    assert_eq!(
        resp.data.into_json().unwrap(),
        json!({ "strictPrincipalOpt": null, "strictUserOpt": null })
    );
    let unauth = schema.execute(Request::new("{ strictPrincipal }")).await;
    assert_eq!(error_code(&unauth).as_deref(), Some("UNAUTHENTICATED"));
    let unauth_user = schema.execute(Request::new("{ strictUser }")).await;
    assert_eq!(error_code(&unauth_user).as_deref(), Some("UNAUTHENTICATED"));

    // Coherent AuthUser + AuthPrincipal::User in query_data.
    let resp = schema
        .execute(
            Request::new("{ strictPrincipal strictUser guardedUser guardedPrincipal }")
                .data(alice.clone())
                .data(AuthPrincipal::from(alice.clone())),
        )
        .await;
    assert!(resp.errors.is_empty(), "{:?}", resp.errors);
    assert_eq!(
        resp.data.into_json().unwrap(),
        json!({
            "strictPrincipal": "alice",
            "strictUser": "alice",
            "guardedUser": true,
            "guardedPrincipal": true,
        })
    );

    // Coherent ApiTokenPrincipal + AuthPrincipal::ApiToken: accepted by principal helpers,
    // rejected as FORBIDDEN by user-only strict helpers and RequireAuth.
    let resp = schema
        .execute(
            Request::new("{ strictPrincipal guardedPrincipal }")
                .data(svc.clone())
                .data(AuthPrincipal::ApiToken(svc.clone())),
        )
        .await;
    assert!(resp.errors.is_empty(), "{:?}", resp.errors);
    assert_eq!(
        resp.data.into_json().unwrap()["strictPrincipal"],
        "svc-billing"
    );
    for field in ["strictUser", "strictUserOpt", "guardedUser"] {
        let err = schema
            .execute(Request::new(format!("{{ {field} }}")).data(svc.clone()))
            .await;
        assert_eq!(
            error_code(&err).as_deref(),
            Some("FORBIDDEN"),
            "{field} should reject API token"
        );
    }

    // Coherent session_data (WebSocket connection_init).
    let mut session_data = Data::default();
    session_data.insert(alice.clone());
    let mut stream = schema.execute_stream_with_session_data(
        Request::new("{ strictPrincipal strictUser guardedUser }"),
        Arc::new(session_data),
    );
    let resp = stream.next().await.unwrap();
    assert!(resp.errors.is_empty(), "{:?}", resp.errors);
    assert_eq!(resp.data.into_json().unwrap()["strictUser"], "alice");

    // Coherent execute_data via extension.
    let alice_for_ext = alice.clone();
    let exec_schema = Schema::build(StrictContextQuery, EmptyMutation, EmptySubscription)
        .extension(InjectExecuteData(Arc::new(move || {
            let mut data = Data::default();
            data.insert(alice_for_ext.clone());
            data
        })))
        .finish();
    let resp = exec_schema
        .execute(Request::new("{ strictPrincipal strictUser guardedUser }"))
        .await;
    assert!(resp.errors.is_empty(), "{:?}", resp.errors);
    assert_eq!(resp.data.into_json().unwrap()["strictUser"], "alice");
}

#[tokio::test]
async fn strict_context_and_guards_reject_schema_only_identity() {
    let alice = make_user("alice");
    let svc = make_api_token("svc-billing");

    // Schema-only AuthUser, ApiTokenPrincipal, or AuthPrincipal must all fail closed with FORBIDDEN.
    let schema_user = Schema::build(StrictContextQuery, EmptyMutation, EmptySubscription)
        .data(alice.clone())
        .finish();
    let schema_api = Schema::build(StrictContextQuery, EmptyMutation, EmptySubscription)
        .data(svc)
        .finish();
    let schema_principal = Schema::build(StrictContextQuery, EmptyMutation, EmptySubscription)
        .data(AuthPrincipal::from(alice))
        .finish();

    for (label, schema) in [
        ("schema AuthUser", &schema_user),
        ("schema ApiTokenPrincipal", &schema_api),
        ("schema AuthPrincipal", &schema_principal),
    ] {
        for field in [
            "strictPrincipalOpt",
            "strictPrincipal",
            "strictUserOpt",
            "strictUser",
            "guardedUser",
            "guardedPrincipal",
        ] {
            let resp = schema.execute(Request::new(format!("{{ {field} }}"))).await;
            assert_eq!(
                error_code(&resp).as_deref(),
                Some("FORBIDDEN"),
                "{label}: {field} should reject schema-only identity"
            );
        }
    }
}

#[tokio::test]
async fn strict_context_and_guards_reject_conflicting_and_opposite_class_layers() {
    let alice = make_user("alice");
    let bob = make_user("bob");
    let svc = make_api_token("svc-billing");
    let schema = Schema::build(StrictContextQuery, EmptyMutation, EmptySubscription).finish();

    // 1. Same-layer AuthUser vs AuthPrincipal::User mismatch.
    let resp = schema
        .execute(
            Request::new("{ strictPrincipal }")
                .data(alice.clone())
                .data(AuthPrincipal::from(bob.clone())),
        )
        .await;
    assert_eq!(error_code(&resp).as_deref(), Some("FORBIDDEN"));

    // 2. Same-layer opposite-class AuthUser + ApiTokenPrincipal.
    for field in [
        "strictPrincipalOpt",
        "strictPrincipal",
        "strictUser",
        "guardedUser",
        "guardedPrincipal",
    ] {
        let resp = schema
            .execute(
                Request::new(format!("{{ {field} }}"))
                    .data(alice.clone())
                    .data(svc.clone()),
            )
            .await;
        assert_eq!(
            error_code(&resp).as_deref(),
            Some("FORBIDDEN"),
            "opposite-class same layer on {field}"
        );
    }

    // 3. Cross-layer conflict: session_data has alice, query_data has bob.
    let mut session_data = Data::default();
    session_data.insert(alice.clone());
    let mut stream = schema.execute_stream_with_session_data(
        Request::new("{ strictPrincipal }").data(bob.clone()),
        Arc::new(session_data),
    );
    let resp = stream.next().await.unwrap();
    assert_eq!(error_code(&resp).as_deref(), Some("FORBIDDEN"));

    // 4. Cross-layer opposite-class: session_data has alice, query_data has ApiTokenPrincipal.
    let mut session_data = Data::default();
    session_data.insert(alice.clone());
    let mut stream = schema.execute_stream_with_session_data(
        Request::new("{ guardedPrincipal }").data(svc.clone()),
        Arc::new(session_data),
    );
    let resp = stream.next().await.unwrap();
    assert_eq!(error_code(&resp).as_deref(), Some("FORBIDDEN"));

    // 5. Cross-layer conflict: execute_data has alice, query_data has bob.
    let alice_for_ext = alice.clone();
    let exec_schema = Schema::build(StrictContextQuery, EmptyMutation, EmptySubscription)
        .extension(InjectExecuteData(Arc::new(move || {
            let mut data = Data::default();
            data.insert(alice_for_ext.clone());
            data
        })))
        .finish();
    let resp = exec_schema
        .execute(Request::new("{ strictPrincipal }").data(bob.clone()))
        .await;
    assert_eq!(error_code(&resp).as_deref(), Some("FORBIDDEN"));

    // 6. Cross-layer conflict: schema_env.data has alice, query_data has bob.
    let schema_with_alice = Schema::build(StrictContextQuery, EmptyMutation, EmptySubscription)
        .data(alice)
        .finish();
    let resp = schema_with_alice
        .execute(Request::new("{ strictPrincipal }").data(bob))
        .await;
    assert_eq!(error_code(&resp).as_deref(), Some("FORBIDDEN"));
}

#[cfg(feature = "password")]
#[tokio::test]
async fn auth_service_helpers_produce_strict_context_compatible_principals() {
    let users = MemoryUserStore::default();
    let refresh = MemoryRefreshTokenStore::default();
    let auth = test_auth_service(users.clone(), refresh);
    let user = stored_user(&auth, "user-9", "u9@example.test", "secret-pass");
    users.insert(user);
    let payload = auth
        .login("u9@example.test", "secret-pass", metadata())
        .await
        .unwrap();
    let schema = Schema::build(StrictContextQuery, EmptyMutation, EmptySubscription).finish();

    let request = auth
        .inject_http_auth(
            Request::new("{ strictPrincipal strictUser guardedUser guardedPrincipal }"),
            Some(&format!("Bearer {}", payload.access_token)),
        )
        .unwrap();
    let response = schema.execute(request).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(response.data.into_json().unwrap()["strictUser"], "user-9");
}

// ---------------------------------------------------------------------------
// 5. SignedRoleScopeCatalogue::verify_with_key_resolver & role bounds
// ---------------------------------------------------------------------------

#[test]
fn signed_role_scope_catalogue_verify_with_key_resolver_covers_rs256_jwks_hs256_and_tampering() {
    use std::time::Duration as StdDuration;

    use super::jwt_signing::{
        RSA_PRIVATE_KEY_A, RSA_PRIVATE_KEY_B, RSA_PUBLIC_KEY_A, RSA_PUBLIC_KEY_B,
    };
    use crate::StaticHs256Key;

    assert_eq!(MAX_ACCESS_TOKEN_AUTHORIZATION_ROLES, 256);
    assert_eq!(MAX_ACCESS_TOKEN_AUTHORIZATION_ROLE_LENGTH, 512);

    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
    let catalogue = RoleScopeCatalogue::new(
        "revision-7",
        [
            RoleScopeDefinition::new("inventory.read"),
            RoleScopeDefinition::new("inventory.write").exact_only(),
            RoleScopeDefinition::new("billing.read"),
        ],
        [
            RoleScopeGrant::new("support", "Support", ["inventory.read", "billing.read"]),
            RoleScopeGrant::new("operator", "Operator", ["inventory.write"]),
        ],
    );
    let claims = RoleScopeCatalogueClaims::new(
        catalogue.clone(),
        "https://issuer.test",
        "resource-servers",
        now.unix_timestamp(),
        now.unix_timestamp() + 300,
    );
    let options = RoleScopeCatalogueValidationOptions::default()
        .with_maximum_lifetime_seconds(600)
        .with_clock_skew_leeway_seconds(5);

    let mut rs_header = Header::new(Algorithm::RS256);
    rs_header.kid = Some("cat-key-a".to_owned());
    let rs_sig = encode(
        &rs_header,
        &claims,
        &EncodingKey::from_rsa_pem(RSA_PRIVATE_KEY_A.as_bytes()).unwrap(),
    )
    .unwrap();
    let rs_envelope = SignedRoleScopeCatalogue::new(catalogue.clone(), rs_sig);

    // Static RS256 key with matching kid succeeds.
    let rs_resolver =
        StaticRs256Key::from_pem(RSA_PUBLIC_KEY_A, Some("cat-key-a".to_owned())).unwrap();
    let verified = rs_envelope
        .verify_with_key_resolver(
            &rs_resolver,
            "https://issuer.test",
            "resource-servers",
            now,
            options,
        )
        .unwrap();
    assert_eq!(
        verified.expires_at,
        OffsetDateTime::from_unix_timestamp(now.unix_timestamp() + 300).unwrap()
    );
    assert_eq!(verified.catalogue(), &catalogue);
    assert_eq!(verified.claims, claims);
    let expansion = verified
        .expansion
        .expand_roles(&["support".to_owned()])
        .unwrap();
    assert_eq!(expansion.catalogue_version, "revision-7");
    assert_eq!(expansion.scopes, ["billing.read", "inventory.read"]);

    // Wrong RS256 key fails.
    let wrong_rs_resolver =
        StaticRs256Key::from_pem(RSA_PUBLIC_KEY_B, Some("cat-key-a".to_owned())).unwrap();
    assert!(
        rs_envelope
            .verify_with_key_resolver(
                &wrong_rs_resolver,
                "https://issuer.test",
                "resource-servers",
                now,
                options,
            )
            .is_err()
    );

    // Wrong kid fails.
    let wrong_kid_resolver =
        StaticRs256Key::from_pem(RSA_PUBLIC_KEY_A, Some("other-kid".to_owned())).unwrap();
    assert!(
        rs_envelope
            .verify_with_key_resolver(
                &wrong_kid_resolver,
                "https://issuer.test",
                "resource-servers",
                now,
                options,
            )
            .is_err()
    );

    // Wrong issuer, wrong audience, blank issuer/audience fail.
    for (issuer, audience) in [
        ("https://other.test", "resource-servers"),
        ("https://issuer.test", "other-audience"),
        (" ", "resource-servers"),
        ("https://issuer.test", ""),
    ] {
        assert!(
            rs_envelope
                .verify_with_key_resolver(&rs_resolver, issuer, audience, now, options)
                .is_err()
        );
    }

    // Tampered clear-text envelope fails binding check.
    let mut tampered_envelope = rs_envelope.clone();
    tampered_envelope.catalogue.version = "revision-999".to_owned();
    assert!(
        tampered_envelope
            .verify_with_key_resolver(
                &rs_resolver,
                "https://issuer.test",
                "resource-servers",
                now,
                options,
            )
            .is_err()
    );

    // Wrong purpose claim fails.
    let mut wrong_purpose_claims = claims.clone();
    wrong_purpose_claims.purpose = "access_token".to_owned();
    let wrong_purpose_sig = encode(
        &rs_header,
        &wrong_purpose_claims,
        &EncodingKey::from_rsa_pem(RSA_PRIVATE_KEY_A.as_bytes()).unwrap(),
    )
    .unwrap();
    let wrong_purpose_env = SignedRoleScopeCatalogue::new(catalogue.clone(), wrong_purpose_sig);
    assert!(
        wrong_purpose_env
            .verify_with_key_resolver(
                &rs_resolver,
                "https://issuer.test",
                "resource-servers",
                now,
                options,
            )
            .is_err()
    );

    // Deterministic expiry & leeway checks against `now`.
    assert!(
        rs_envelope
            .verify_with_key_resolver(
                &rs_resolver,
                "https://issuer.test",
                "resource-servers",
                now + Duration::seconds(304),
                options,
            )
            .is_ok()
    );
    assert!(
        rs_envelope
            .verify_with_key_resolver(
                &rs_resolver,
                "https://issuer.test",
                "resource-servers",
                now + Duration::seconds(305),
                options,
            )
            .is_err()
    );
    // Too-long signed lifetime rejected.
    assert!(
        rs_envelope
            .verify_with_key_resolver(
                &rs_resolver,
                "https://issuer.test",
                "resource-servers",
                now,
                RoleScopeCatalogueValidationOptions::default().with_maximum_lifetime_seconds(60),
            )
            .is_err()
    );

    // Algorithm confusion: HS256 token presented to RS256 resolver fails.
    let hs_secret = "catalogue-hs256-test-secret-at-least-32-bytes";
    let mut hs_header = Header::new(Algorithm::HS256);
    hs_header.kid = Some("cat-key-a".to_owned());
    let hs_sig = encode(
        &hs_header,
        &claims,
        &EncodingKey::from_secret(hs_secret.as_bytes()).unwrap(),
    )
    .unwrap();
    let hs_envelope = SignedRoleScopeCatalogue::new(catalogue.clone(), hs_sig);
    assert!(
        hs_envelope
            .verify_with_key_resolver(
                &rs_resolver,
                "https://issuer.test",
                "resource-servers",
                now,
                options,
            )
            .is_err()
    );

    // StaticHs256Key accepts matching HS256 + kid, and rejects missing kid when pinned.
    let hs_resolver = StaticHs256Key::from_secret(hs_secret, Some("cat-key-a".to_owned())).unwrap();
    assert!(
        hs_envelope
            .verify_with_key_resolver(
                &hs_resolver,
                "https://issuer.test",
                "resource-servers",
                now,
                options,
            )
            .is_ok()
    );
    let hs_no_kid_sig = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(hs_secret.as_bytes()).unwrap(),
    )
    .unwrap();
    let hs_no_kid_env = SignedRoleScopeCatalogue::new(catalogue.clone(), hs_no_kid_sig);
    assert!(
        hs_no_kid_env
            .verify_with_key_resolver(
                &hs_resolver,
                "https://issuer.test",
                "resource-servers",
                now,
                options,
            )
            .is_err()
    );

    // Multi-key StaticJwksKeySet and RotatingJwksKeySet (including stale rejection).
    let mut config = AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "cat-key-a");
    config
        .previous_verification_keys
        .push(JwtVerificationKey::rs256_pem("cat-key-b", RSA_PUBLIC_KEY_B));
    let service = AuthService::new(
        config,
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .unwrap();
    let jwks_json = serde_json::to_string(&service.jwks().unwrap()).unwrap();
    let jwks = StaticJwksKeySet::from_jwks_json(&jwks_json).unwrap();
    assert!(
        rs_envelope
            .verify_with_key_resolver(
                &jwks,
                "https://issuer.test",
                "resource-servers",
                now,
                options,
            )
            .is_ok()
    );
    let mut rs_b_header = Header::new(Algorithm::RS256);
    rs_b_header.kid = Some("cat-key-b".to_owned());
    let rs_b_sig = encode(
        &rs_b_header,
        &claims,
        &EncodingKey::from_rsa_pem(RSA_PRIVATE_KEY_B.as_bytes()).unwrap(),
    )
    .unwrap();
    let rs_b_envelope = SignedRoleScopeCatalogue::new(catalogue, rs_b_sig);
    assert!(
        rs_b_envelope
            .verify_with_key_resolver(
                &jwks,
                "https://issuer.test",
                "resource-servers",
                now,
                options,
            )
            .is_ok()
    );

    // RotatingJwksKeySet fails closed once past cache_ttl under StaleKeyPolicy::Reject.
    let clock = Arc::new(FixedClock::new(now));
    let rotating = RotatingJwksKeySet::with_clock(
        &jwks_json,
        KeyRefreshPolicy {
            cache_ttl: StdDuration::from_secs(60),
            stale_policy: StaleKeyPolicy::Reject,
            ..KeyRefreshPolicy::default()
        },
        clock.clone(),
    )
    .unwrap();
    assert!(
        rs_envelope
            .verify_with_key_resolver(
                &rotating,
                "https://issuer.test",
                "resource-servers",
                now,
                options,
            )
            .is_ok()
    );
    clock.advance_seconds(61);
    assert!(
        rs_envelope
            .verify_with_key_resolver(
                &rotating,
                "https://issuer.test",
                "resource-servers",
                now + Duration::seconds(61),
                options,
            )
            .is_err()
    );
}
