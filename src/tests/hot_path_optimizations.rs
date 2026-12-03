use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread;

#[cfg(all(feature = "graphql", feature = "password"))]
use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Request, Schema};
#[cfg(feature = "graphql")]
use serde_json::Value as JsonValue;
use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::token_decode::AccessTokenClaims;
#[cfg(feature = "graphql")]
use crate::util::extract_connection_init_token;
use crate::util::{dedupe_stable, encode_hex, strip_bearer_prefix_with_mode};
use crate::*;

use super::validator::rs256_config;
use super::{MemoryRefreshTokenStore, MemoryUserStore};
#[cfg(all(feature = "graphql", feature = "password"))]
use super::{metadata, stored_user, test_auth_service};

fn rs256_jwks_json() -> String {
    AuthService::new(
        rs256_config(),
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .unwrap()
    .jwks()
    .unwrap()
    .to_string()
}

#[test]
fn rotating_jwks_guard_blocks_while_in_flight_and_clears_on_parse_failure_and_drop() {
    let jwks = rs256_jwks_json();
    let clock = Arc::new(FixedClock::new(OffsetDateTime::now_utc()));
    let set = RotatingJwksKeySet::with_clock(
        &jwks,
        KeyRefreshPolicy {
            cache_ttl: std::time::Duration::from_secs(60),
            unknown_kid_cooldown: std::time::Duration::from_secs(30),
            stale_policy: StaleKeyPolicy::UseStale,
            max_stale: std::time::Duration::from_secs(600),
        },
        clock.clone(),
    )
    .unwrap();

    // Acquire guard: should_force_refresh_for_unknown_kid must report false
    // even after cooldown elapses while the guard is still live.
    let guard = set
        .begin_forced_refresh()
        .expect("initial forced refresh should succeed");
    assert!(!set.should_force_refresh_for_unknown_kid());
    assert!(set.begin_forced_refresh().is_none());

    clock.advance_seconds(60);
    assert!(
        !set.should_force_refresh_for_unknown_kid(),
        "in-flight refresh must suppress new refresh checks even past cooldown"
    );
    assert!(set.begin_forced_refresh().is_none());

    // A failed JSON parse through the guard must NOT wedge refresh_in_flight = true.
    assert!(guard.replace_jwks("not valid json").is_err());
    assert!(
        set.should_force_refresh_for_unknown_kid(),
        "dropping guard on failed parse must clear in-flight flag"
    );

    // Next refresh succeeds; even if replace_jwks is called directly and fails
    // while a guard is in scope, dropping the guard unblocks later refreshes.
    {
        let _guard = set
            .begin_forced_refresh()
            .expect("refresh after failed parse should succeed");
        assert!(set.replace_jwks("{}").is_err());
        assert!(!set.should_force_refresh_for_unknown_kid());
    }
    clock.advance_seconds(31);
    assert!(set.should_force_refresh_for_unknown_kid());

    // Generation safety: dropping an older guard after replace_jwks committed
    // and a newer forced refresh started must not clear the newer refresh.
    let guard_one = set
        .begin_forced_refresh()
        .expect("guard_one should acquire");
    set.replace_jwks(&jwks).unwrap();
    clock.advance_seconds(31);
    let guard_two = set
        .begin_forced_refresh()
        .expect("guard_two should acquire after commit + cooldown");
    drop(guard_one);
    assert!(
        !set.should_force_refresh_for_unknown_kid(),
        "dropping stale guard must not clear a newer in-flight refresh"
    );
    assert!(set.begin_forced_refresh().is_none());
    guard_two.replace_jwks(&jwks).unwrap();
    assert!(set.resolve(Some("auth-key-1")).is_ok());
    assert_eq!(
        set.known_algorithms(),
        Some(vec![jsonwebtoken::Algorithm::RS256])
    );
}

#[test]
fn rotating_jwks_concurrent_reads_share_arc_decoding_key() {
    let jwks = rs256_jwks_json();
    let set = Arc::new(RotatingJwksKeySet::new(&jwks, KeyRefreshPolicy::default()).unwrap());
    let first = set.resolve(Some("auth-key-1")).unwrap();

    let handles = (0..8)
        .map(|_| {
            let set = Arc::clone(&set);
            let expected = Arc::clone(&first.decoding_key);
            thread::spawn(move || {
                for _ in 0..50 {
                    let resolved = set.resolve(Some("auth-key-1")).unwrap();
                    assert!(Arc::ptr_eq(&resolved.decoding_key, &expected));
                }
            })
        })
        .collect::<Vec<_>>();

    for handle in handles {
        handle.join().unwrap();
    }
}

#[test]
fn auth_principal_is_boxed_and_principal_ref_matches_owned() {
    assert!(
        std::mem::size_of::<AuthPrincipal>() < std::mem::size_of::<AuthUser>(),
        "AuthPrincipal ({}) should be smaller than inline AuthUser ({})",
        std::mem::size_of::<AuthPrincipal>(),
        std::mem::size_of::<AuthUser>()
    );

    let expires_at = OffsetDateTime::UNIX_EPOCH + Duration::hours(2);
    let user = AuthUser {
        user_id: "user-99".to_string(),
        session_id: Uuid::new_v4(),
        roles: vec!["Admin".to_string()],
        scopes: vec!["orders.read".to_string(), "orders.write".to_string()],
        session: SessionContext::for_auth_method(AuthMethod::Password),
        token_claims: AccessTokenMetadata {
            issuer: Some("https://issuer.test".to_string()),
            audience: Some("api-a".to_string()),
            jti: Some("jti-99".to_string()),
            tenant_id: Some("tenant-1".to_string()),
            resource_type: Some("project".to_string()),
            resource_id: Some("proj-99".to_string()),
            expires_at: Some(expires_at),
            ..AccessTokenMetadata::default()
        },
    };
    let principal = AuthPrincipal::from(user.clone());
    let borrowed = principal.as_ref();
    assert_eq!(borrowed.subject(), "user-99");
    assert_eq!(borrowed.roles(), &["Admin"]);
    assert_eq!(borrowed.scopes(), &["orders.read", "orders.write"]);
    assert!(borrowed.has_scope("orders.read"));
    assert!(borrowed.has_any_scope(&["missing", "orders.write"]));
    assert!(borrowed.has_all_scopes(&["orders.read", "orders.write"]));
    assert!(borrowed.has_scope_with(&ExactScopeMatch, "orders.read"));
    assert_eq!(borrowed.issuer(), Some("https://issuer.test"));
    assert_eq!(borrowed.audience(), Some("api-a"));
    assert_eq!(borrowed.resource_type(), Some("project"));
    assert_eq!(borrowed.resource_id(), Some("proj-99"));
    assert_eq!(borrowed.tenant_id(), Some("tenant-1"));
    assert_eq!(borrowed.expires_at(), Some(expires_at));
    assert_eq!(borrowed.as_user(), Some(&user));
    assert!(borrowed.as_api_token().is_none());
    assert_eq!(borrowed.to_owned_principal(), principal);

    let api_token = ApiTokenPrincipal {
        token_id: Uuid::new_v4(),
        subject: "svc-billing".to_string(),
        principal_kind: ApiTokenPrincipalKind::service(),
        scopes: vec!["billing.read".to_string()],
        audience: Some("billing-api".to_string()),
        resource_type: Some("account".to_string()),
        resource_id: Some("acct-1".to_string()),
        expires_at,
    };
    let api_principal = AuthPrincipal::ApiToken(api_token.clone());
    let api_ref = api_principal.as_ref();
    assert_eq!(api_ref.subject(), "svc-billing");
    assert!(api_ref.roles().is_empty());
    assert_eq!(api_ref.audience(), Some("billing-api"));
    assert_eq!(api_ref.resource_type(), Some("account"));
    assert_eq!(api_ref.resource_id(), Some("acct-1"));
    assert_eq!(api_ref.token_id(), Some(api_token.token_id));
    assert_eq!(api_ref.principal_kind(), Some(&api_token.principal_kind));
    assert_eq!(api_ref.as_api_token(), Some(&api_token));
    assert!(api_ref.as_user().is_none());
    assert!(api_ref.access_token_metadata().is_none());
    assert_eq!(api_ref.to_owned_principal(), api_principal);
}

#[cfg(all(feature = "graphql", feature = "password"))]
struct PrincipalRefQuery;

#[cfg(all(feature = "graphql", feature = "password"))]
#[Object]
impl PrincipalRefQuery {
    #[graphql(guard = "RequirePrincipal::new()")]
    async fn subject(&self, ctx: &Context<'_>) -> async_graphql::Result<String> {
        Ok(principal_ref_from_ctx_strict(ctx)?.subject().to_string())
    }

    async fn strict_subject_opt(&self, ctx: &Context<'_>) -> async_graphql::Result<Option<String>> {
        Ok(principal_ref_from_ctx_strict_opt(ctx)?.map(|p| p.subject().to_string()))
    }

    async fn has_injected_principal(&self, ctx: &Context<'_>) -> bool {
        ctx.data_opt::<AuthPrincipal>().is_some() && principal_ref_from_ctx_opt(ctx).is_some()
    }

    #[graphql(guard = "RequireAnyRole::from_static(&[\"Admin\", \"Editor\"])")]
    async fn static_any_role(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAllRoles::from_static(&[\"Admin\", \"Editor\"])")]
    async fn static_all_roles(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAnyScope::from_static(&[\"orders.read\", \"orders.write\"])")]
    async fn static_any_scope(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAllScopes::from_static(&[\"orders.read\", \"orders.write\"])")]
    async fn static_all_scopes(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAnyPrincipalScope::from_static(&[\"orders.read\", \"svc.read\"])")]
    async fn static_any_principal_scope(&self) -> bool {
        true
    }

    #[graphql(
        guard = "RequireAllPrincipalScopes::from_static(&[\"orders.read\", \"orders.write\"])"
    )]
    async fn static_all_principal_scopes(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAllPrincipalScopes::from_static(&[])")]
    async fn static_empty_denies(&self) -> bool {
        true
    }
}

#[cfg(all(feature = "graphql", feature = "password"))]
#[tokio::test]
async fn principal_ref_helpers_static_guards_and_auth_service_injection_work() {
    let schema = Schema::build(PrincipalRefQuery, EmptyMutation, EmptySubscription).finish();

    // Unauthenticated request returns None / UNAUTHENTICATED.
    let unauth = schema.execute(Request::new("{ subject }")).await;
    assert_eq!(unauth.errors.len(), 1);
    assert_eq!(
        unauth.errors[0].extensions.as_ref().unwrap().get("code"),
        Some(&async_graphql::Value::from("UNAUTHENTICATED"))
    );

    // AuthService::inject_http_auth and authenticate_connection_init_value both
    // inject AuthPrincipal::User alongside AuthUser.
    let users = MemoryUserStore::default();
    let auth = test_auth_service(users.clone(), MemoryRefreshTokenStore::default());
    let mut user = stored_user(&auth, "user-1", "u@example.invalid", "synthetic-password");
    user.roles = vec!["Admin".to_string(), "Editor".to_string()];
    user.scopes = vec!["orders.read".to_string(), "orders.write".to_string()];
    users.insert(user.clone());
    let payload = auth
        .login(&user.principal, "synthetic-password", metadata())
        .await
        .unwrap();
    let bearer = format!("Bearer {}", payload.access_token);

    let req = auth
        .inject_http_auth(
            Request::new(
                "{ subject hasInjectedPrincipal staticAnyRole staticAllRoles staticAnyScope staticAllScopes staticAnyPrincipalScope staticAllPrincipalScopes }",
            ),
            Some(&bearer),
        )
        .unwrap();
    let resp = schema.execute(req).await;
    assert!(resp.errors.is_empty(), "{:?}", resp.errors);
    let data = resp.data.into_json().unwrap();
    assert_eq!(data["subject"], "user-1");
    assert_eq!(data["hasInjectedPrincipal"], true);
    assert_eq!(data["staticAnyRole"], true);
    assert_eq!(data["staticAllRoles"], true);
    assert_eq!(data["staticAnyScope"], true);
    assert_eq!(data["staticAllScopes"], true);
    assert_eq!(data["staticAnyPrincipalScope"], true);
    assert_eq!(data["staticAllPrincipalScopes"], true);

    // Empty static slice still denies.
    let denied_req = auth
        .inject_http_auth(Request::new("{ staticEmptyDenies }"), Some(&bearer))
        .unwrap();
    let denied = schema.execute(denied_req).await;
    assert_eq!(denied.errors.len(), 1);
    assert_eq!(
        denied.errors[0].extensions.as_ref().unwrap().get("code"),
        Some(&async_graphql::Value::from("FORBIDDEN"))
    );

    // WebSocket connection_init also injects AuthPrincipal::User.
    let ws_data = auth
        .authenticate_connection_init_value(&json!({ "Authorization": bearer }), &[])
        .unwrap();
    let ws_principal = ws_data
        .get(&std::any::TypeId::of::<AuthPrincipal>())
        .and_then(|value| value.downcast_ref::<AuthPrincipal>())
        .expect("AuthPrincipal should be injected in connection_init data");
    assert_eq!(ws_principal.subject(), "user-1");
    assert!(
        ws_data
            .get(&std::any::TypeId::of::<AuthUser>())
            .and_then(|value| value.downcast_ref::<AuthUser>())
            .is_some()
    );

    // Fallback: principal_ref_from_ctx still works when only AuthUser or only
    // ApiTokenPrincipal is present in context without AuthPrincipal.
    let user_only_resp = schema
        .execute(Request::new("{ subject }").data(payload.user.clone()))
        .await;
    assert!(user_only_resp.errors.is_empty());
    assert_eq!(
        user_only_resp.data.into_json().unwrap()["subject"],
        "user-1"
    );

    let api_only = ApiTokenPrincipal {
        token_id: Uuid::new_v4(),
        subject: "svc-1".to_string(),
        principal_kind: ApiTokenPrincipalKind::service(),
        scopes: vec!["svc.read".to_string()],
        audience: None,
        resource_type: None,
        resource_id: None,
        expires_at: OffsetDateTime::now_utc() + Duration::hours(1),
    };
    let api_only_resp = schema
        .execute(
            Request::new("{ subject strictSubjectOpt staticAnyPrincipalScope }").data(api_only),
        )
        .await;
    assert!(api_only_resp.errors.is_empty());
    let api_data = api_only_resp.data.into_json().unwrap();
    assert_eq!(api_data["subject"], "svc-1");
    assert_eq!(api_data["strictSubjectOpt"], "svc-1");
    assert_eq!(api_data["staticAnyPrincipalScope"], true);

    // Schema-only identity must be rejected by principal_ref_from_ctx_strict_opt.
    let schema_only = Schema::build(PrincipalRefQuery, EmptyMutation, EmptySubscription)
        .data(payload.user.clone())
        .finish();
    let schema_only_resp = schema_only
        .execute(Request::new("{ strictSubjectOpt }"))
        .await;
    assert_eq!(schema_only_resp.errors.len(), 1);
    assert_eq!(
        schema_only_resp.errors[0]
            .extensions
            .as_ref()
            .unwrap()
            .get("code"),
        Some(&async_graphql::Value::from("FORBIDDEN"))
    );
}

#[test]
fn custom_access_token_claims_deserializer_roundtrips_and_validates() {
    let mut additional = BTreeMap::new();
    additional.insert("custom_str".to_string(), json!("hello"));
    additional.insert("custom_num".to_string(), json!(42));
    additional.insert("custom_obj".to_string(), json!({ "nested": [true, null] }));
    additional.insert("additional".to_string(), json!("kept-as-unknown-claim"));

    let original = AccessTokenClaims {
        typ: Some("access".to_string()),
        sub: "user-123".to_string(),
        sid: Uuid::new_v4().to_string(),
        roles: vec!["Admin".to_string()],
        authorization_roles: vec!["billing.editor".to_string(), "billing.viewer".to_string()],
        scope: Some("orders.read orders.write".to_string()),
        legacy_scopes: Some(vec!["orders.read".to_string(), "orders.write".to_string()]),
        ctx: SessionContext::for_auth_method(AuthMethod::Password),
        iss: "agql-auth".to_string(),
        aud: json!(["api-a", "api-b"]),
        exp: 1_900_000_000,
        iat: 1_899_999_000,
        nbf: Some(1_899_999_000),
        purpose: Some("access_token".to_string()),
        jti: Some("jti-123".to_string()),
        tenant_id: Some("tenant-1".to_string()),
        organization_id: Some("org-1".to_string()),
        session_family_id: Some("fam-1".to_string()),
        grant_kind: Some(AccessTokenGrantKind::SessionBoundDelegation),
        session_version: Some("v2".to_string()),
        actor: Some(ActorIdentity {
            sub: "agent-1".to_string(),
            amr: vec!["hwk".to_string()],
        }),
        auth_time: Some(1_899_998_000),
        amr: Some(vec!["pwd".to_string(), "otp".to_string()]),
        acr: Some("aal2".to_string()),
        cnf: Some(ConfirmationClaims {
            x5t_s256: Some("cert-thumb".to_string()),
            jkt: Some("jwk-thumb".to_string()),
        }),
        resource_type: Some("project".to_string()),
        resource_id: Some("proj-9".to_string()),
        correlation_id: Some("corr-9".to_string()),
        operation: Some(ExactOperationBinding::new("Approve", "sha256:abc")),
        additional,
    };

    let serialized = serde_json::to_vec(&original).unwrap();
    let decoded: AccessTokenClaims = serde_json::from_slice(&serialized).unwrap();

    assert_eq!(decoded.typ, original.typ);
    assert_eq!(decoded.sub, original.sub);
    assert_eq!(decoded.sid, original.sid);
    assert_eq!(decoded.roles, original.roles);
    assert_eq!(decoded.authorization_roles, original.authorization_roles);
    assert_eq!(decoded.scope, original.scope);
    assert_eq!(decoded.legacy_scopes, original.legacy_scopes);
    assert_eq!(decoded.ctx, original.ctx);
    assert_eq!(decoded.iss, original.iss);
    assert_eq!(decoded.aud, original.aud);
    assert_eq!(decoded.exp, original.exp);
    assert_eq!(decoded.iat, original.iat);
    assert_eq!(decoded.nbf, original.nbf);
    assert_eq!(decoded.purpose, original.purpose);
    assert_eq!(decoded.jti, original.jti);
    assert_eq!(decoded.tenant_id, original.tenant_id);
    assert_eq!(decoded.organization_id, original.organization_id);
    assert_eq!(decoded.session_family_id, original.session_family_id);
    assert_eq!(decoded.grant_kind, original.grant_kind);
    assert_eq!(decoded.session_version, original.session_version);
    assert_eq!(decoded.actor, original.actor);
    assert_eq!(decoded.auth_time, original.auth_time);
    assert_eq!(decoded.amr, original.amr);
    assert_eq!(decoded.acr, original.acr);
    assert_eq!(decoded.cnf, original.cnf);
    assert_eq!(decoded.resource_type, original.resource_type);
    assert_eq!(decoded.resource_id, original.resource_id);
    assert_eq!(decoded.correlation_id, original.correlation_id);
    assert_eq!(decoded.operation, original.operation);
    assert_eq!(decoded.additional, original.additional);

    // Minimal payload defaults omitted optional fields and deduplicates authorization_roles.
    let minimal_json = json!({
        "sub": "u1",
        "sid": Uuid::new_v4().to_string(),
        "roles": ["User"],
        "authorization_roles": ["r1", "r2", "r1"],
        "iss": "issuer",
        "aud": "api",
        "exp": 200,
        "iat": 100,
        "typ": null,
        "extra_flag": true
    });
    let minimal: AccessTokenClaims = serde_json::from_value(minimal_json).unwrap();
    assert_eq!(minimal.typ, None);
    assert_eq!(minimal.authorization_roles, vec!["r1", "r2"]);
    assert_eq!(minimal.ctx, SessionContext::default());
    assert_eq!(minimal.additional.get("extra_flag"), Some(&json!(true)));

    // Missing required fields fail.
    for required in ["sub", "sid", "roles", "iss", "aud", "exp", "iat"] {
        let mut obj = json!({
            "sub": "u1",
            "sid": Uuid::new_v4().to_string(),
            "roles": [],
            "iss": "issuer",
            "aud": "api",
            "exp": 200,
            "iat": 100
        });
        obj.as_object_mut().unwrap().remove(required);
        assert!(
            serde_json::from_value::<AccessTokenClaims>(obj).is_err(),
            "missing required field `{required}` must fail"
        );
    }

    // Duplicate known fields (including duplicate null optional fields) fail.
    let dup_raw = r#"{"sub":"u1","sub":"u2","sid":"00000000-0000-0000-0000-000000000000","roles":[],"iss":"i","aud":"a","exp":2,"iat":1}"#;
    assert!(serde_json::from_str::<AccessTokenClaims>(dup_raw).is_err());

    let dup_null_opt = r#"{"typ":null,"typ":null,"sub":"u1","sid":"00000000-0000-0000-0000-000000000000","roles":[],"iss":"i","aud":"a","exp":2,"iat":1}"#;
    assert!(serde_json::from_str::<AccessTokenClaims>(dup_null_opt).is_err());

    let dup_scopes = r#"{"scopes":["a"],"scopes":["b"],"sub":"u1","sid":"00000000-0000-0000-0000-000000000000","roles":[],"iss":"i","aud":"a","exp":2,"iat":1}"#;
    assert!(serde_json::from_str::<AccessTokenClaims>(dup_scopes).is_err());

    // Invalid authorization_roles (whitespace) fail during deserialization.
    let bad_roles = json!({
        "sub": "u1",
        "sid": Uuid::new_v4().to_string(),
        "roles": [],
        "authorization_roles": ["bad role"],
        "iss": "i",
        "aud": "a",
        "exp": 2,
        "iat": 1
    });
    assert!(serde_json::from_value::<AccessTokenClaims>(bad_roles).is_err());
}

#[test]
fn dedupe_stable_handles_empty_small_boundary_and_large_inputs() {
    assert_eq!(dedupe_stable(Vec::new()), Vec::<String>::new());
    assert_eq!(dedupe_stable(vec!["only".to_string()]), vec!["only"]);

    // Small in-place path (<= 16).
    let small: Vec<String> = ["b", "a", "b", "c", "a", "d", "d", "e"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(dedupe_stable(small), vec!["b", "a", "c", "d", "e"]);

    // Exact boundary = 16 with duplicates and unique items.
    let mut at_16: Vec<String> = (0..8).map(|i| format!("item-{i}")).collect();
    at_16.extend((0..8).rev().map(|i| format!("item-{i}")));
    assert_eq!(at_16.len(), 16);
    assert_eq!(
        dedupe_stable(at_16),
        (0..8).map(|i| format!("item-{i}")).collect::<Vec<_>>()
    );

    // Just above boundary = 17 (HashSet<&str> retain path).
    let mut at_17: Vec<String> = (0..16).map(|i| format!("k-{i}")).collect();
    at_17.push("k-3".to_string());
    assert_eq!(at_17.len(), 17);
    assert_eq!(
        dedupe_stable(at_17),
        (0..16).map(|i| format!("k-{i}")).collect::<Vec<_>>()
    );

    // Large input preserving first-seen order.
    let large: Vec<String> = (0..64).map(|i| format!("v-{}", (i * 7) % 19)).collect();
    let expected: Vec<String> = {
        let mut seen = std::collections::HashSet::new();
        large
            .iter()
            .filter(|v| seen.insert((*v).as_str()))
            .cloned()
            .collect()
    };
    assert_eq!(dedupe_stable(large), expected);
}

#[test]
fn encode_hex_matches_lowercase_hex_for_all_byte_values() {
    assert_eq!(encode_hex([]), "");
    assert_eq!(encode_hex([0x00, 0x0f, 0x10, 0xab, 0xff]), "000f10abff");

    let all_bytes: Vec<u8> = (0u8..=255u8).collect();
    let expected: String = all_bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(encode_hex(&all_bytes), expected);
}

#[test]
fn bearer_strip_and_connection_init_token_borrow_without_whitespace() {
    assert_eq!(
        strip_bearer_prefix_with_mode("  Bearer   tok.a.b  ", BearerParseMode::RequireBearer)
            .unwrap(),
        "tok.a.b"
    );
    assert!(matches!(
        strip_bearer_prefix_with_mode("Bearer tok extra", BearerParseMode::RequireBearer),
        Err(AuthError::InvalidBearerToken)
    ));
    assert!(matches!(
        strip_bearer_prefix_with_mode("Bearer tok\textra", BearerParseMode::RequireBearer),
        Err(AuthError::InvalidBearerToken)
    ));
    assert!(matches!(
        strip_bearer_prefix_with_mode("Bearer tok\nextra", BearerParseMode::RequireBearer),
        Err(AuthError::InvalidBearerToken)
    ));

    #[cfg(feature = "graphql")]
    {
        let payload: JsonValue = json!({ "authorization": "Bearer abc.def.ghi" });
        let extracted = extract_connection_init_token(&payload, BearerParseMode::RequireBearer)
            .expect("should extract borrowed token");
        assert_eq!(extracted, "abc.def.ghi");
    }
}
