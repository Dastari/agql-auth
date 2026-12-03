use std::sync::Arc;

use async_graphql::{EmptyMutation, EmptySubscription, Object, Request, Schema};

use crate::*;

fn user(roles: &[&str], scopes: &[&str], token_claims: AccessTokenMetadata) -> AuthUser {
    AuthUser {
        user_id: "user-1".to_string(),
        session_id: uuid::Uuid::new_v4(),
        roles: roles.iter().map(|role| role.to_string()).collect(),
        scopes: scopes.iter().map(|scope| scope.to_string()).collect(),
        session: SessionContext::for_auth_method(AuthMethod::Password),
        token_claims,
    }
}

fn request(query: &str, user: AuthUser) -> Request {
    Request::new(query)
        .data(AuthPrincipal::User(Box::new(user.clone())))
        .data(user)
}

struct EmptyListQuery;

#[Object]
impl EmptyListQuery {
    #[graphql(guard = "RequireAllRoles::new(Vec::<String>::new())")]
    async fn all_roles(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAllScopes::new(Vec::<String>::new())")]
    async fn all_scopes(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAllPrincipalScopes::new(Vec::<String>::new())")]
    async fn all_principal_scopes(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAnyRole::new(Vec::<String>::new())")]
    async fn any_role(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAnyScope::new(Vec::<String>::new())")]
    async fn any_scope(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAnyPrincipalScope::new(Vec::<String>::new())")]
    async fn any_principal_scope(&self) -> bool {
        true
    }
}

// an empty requirement list is a configuration mistake and must deny.
#[tokio::test]
async fn guards_with_empty_requirement_lists_deny() {
    let schema = Schema::build(EmptyListQuery, EmptyMutation, EmptySubscription).finish();
    let user = user(&["Admin"], &["orders.read"], AccessTokenMetadata::default());
    for field in [
        "allRoles",
        "allScopes",
        "allPrincipalScopes",
        "anyRole",
        "anyScope",
        "anyPrincipalScope",
    ] {
        let response = schema
            .execute(request(&format!("{{ {field} }}"), user.clone()))
            .await;
        assert_eq!(
            response.errors.len(),
            1,
            "{field} passed with an empty list"
        );
        assert_eq!(
            response.errors[0].extensions.as_ref().unwrap().get("code"),
            Some(&async_graphql::Value::from("FORBIDDEN")),
            "{field}"
        );
    }
}

#[test]
fn all_scope_helpers_deny_an_empty_requirement_list() {
    let granted = vec!["orders.read".to_string()];
    let none: [&str; 0] = [];
    assert!(!has_all_scopes(&granted, &none));
    assert!(!ExactScopeMatch.has_all_scopes(&granted, &none));
    assert!(!HierarchicalScopeMatch::with_defaults().has_all_scopes(&granted, &none));
    assert!(!ScopeMatcher::exact().has_all_scopes(&granted, &none));
    let user = user(&[], &["orders.read"], AccessTokenMetadata::default());
    assert!(!user.has_all_scopes(&none));
    assert!(!user.has_all_scopes_with(&ExactScopeMatch, &none));
    let principal = AuthPrincipal::from(user);
    assert!(!principal.has_all_scopes(&none));
    assert!(!principal.has_all_scopes_with(&ExactScopeMatch, &none));
}

// a trailing wildcard matches whole segments, never a raw prefix.
#[test]
fn trailing_wildcard_matches_whole_segments_only() {
    let multi = HierarchicalScopeMatch::with_defaults();
    let single = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default().with_wildcard_matches_multi_segment(false),
    )
    .unwrap();
    for matcher in [&multi, &single] {
        assert!(!matcher.matches("tenant.1*", "tenant.10.read"));
        assert!(!matcher.matches("tenant.1*", "tenant.1"));
        assert!(!matcher.matches("tenant.1*", "tenant.10"));
        assert!(!matcher.matches("a.b*", "a.bc"));
        assert!(matcher.matches("a.b*", "a.b*"));
        assert!(matcher.matches("tenant.1.*", "tenant.1.read"));
        assert!(!matcher.matches("tenant.1.*", "tenant.10.read"));
        assert!(!matcher.matches("tenant.1.*", "tenant.1"));
    }
    assert!(multi.matches("tenant.1.*", "tenant.1.orders.read"));
    assert!(!single.matches("tenant.1.*", "tenant.1.orders.read"));

    // Exact-only patterns follow the same segment rule.
    let guarded = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default()
            .with_super_scopes(["platform.admin"])
            .with_exact_only_scope_patterns(["payments.1*"]),
    )
    .unwrap();
    assert!(guarded.matches("platform.admin", "payments.10.release"));
    assert!(!guarded.matches("platform.admin", "payments.1*"));
}

struct DefaultGuardQuery;

#[Object]
impl DefaultGuardQuery {
    #[graphql(guard = "RequireAuth::new()")]
    async fn auth(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireScope::new(\"orders.read\")")]
    async fn scope(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAnyScope::new([\"orders.read\"])")]
    async fn any_scope(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAllScopes::new([\"orders.read\"])")]
    async fn all_scopes(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAnyRole::new([\"Editor\"])")]
    async fn any_role(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAllRoles::new([\"Editor\"])")]
    async fn all_roles(&self) -> bool {
        true
    }

    #[graphql(guard = "RequirePrincipal::new()")]
    async fn principal(&self) -> bool {
        true
    }

    #[graphql(guard = "RequirePrincipalScope::new(\"orders.read\")")]
    async fn principal_scope(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAnyPrincipalScope::new([\"orders.read\"])")]
    async fn any_principal_scope(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAllPrincipalScopes::new([\"orders.read\"])")]
    async fn all_principal_scopes(&self) -> bool {
        true
    }
}

const DEFAULT_GUARD_FIELDS: [&str; 10] = [
    "auth",
    "scope",
    "anyScope",
    "allScopes",
    "anyRole",
    "allRoles",
    "principal",
    "principalScope",
    "anyPrincipalScope",
    "allPrincipalScopes",
];

fn delegated_claims() -> Vec<(&'static str, AccessTokenMetadata)> {
    vec![
        (
            "session-bound delegation",
            AccessTokenMetadata {
                grant_kind: Some(AccessTokenGrantKind::SessionBoundDelegation),
                ..AccessTokenMetadata::default()
            },
        ),
        (
            "actor on a user session",
            AccessTokenMetadata {
                grant_kind: Some(AccessTokenGrantKind::UserSession),
                actor: Some(ActorIdentity {
                    sub: "support-agent".to_string(),
                    amr: Vec::new(),
                }),
                ..AccessTokenMetadata::default()
            },
        ),
        (
            "actor on a sessionless grant",
            AccessTokenMetadata {
                grant_kind: Some(AccessTokenGrantKind::Sessionless),
                actor: Some(ActorIdentity {
                    sub: "automation".to_string(),
                    amr: Vec::new(),
                }),
                ..AccessTokenMetadata::default()
            },
        ),
    ]
}

// delegated and actor tokens are not ordinary bearers.
#[tokio::test]
async fn default_guards_refuse_delegated_and_actor_tokens() {
    let schema = Schema::build(DefaultGuardQuery, EmptyMutation, EmptySubscription).finish();
    for (label, claims) in delegated_claims() {
        let user = user(&["Editor"], &["orders.read"], claims);
        for field in DEFAULT_GUARD_FIELDS {
            let response = schema
                .execute(request(&format!("{{ {field} }}"), user.clone()))
                .await;
            assert_eq!(response.errors.len(), 1, "{label}: {field} passed");
        }
    }

    // Ordinary user sessions, sessionless grants and legacy tokens still pass.
    for grant_kind in [
        None,
        Some(AccessTokenGrantKind::UserSession),
        Some(AccessTokenGrantKind::Sessionless),
    ] {
        let user = user(
            &["Editor"],
            &["orders.read"],
            AccessTokenMetadata {
                grant_kind,
                ..AccessTokenMetadata::default()
            },
        );
        for field in DEFAULT_GUARD_FIELDS {
            let response = schema
                .execute(
                    request(&format!("{{ {field} }}"), user.clone())
                        .data(AuthRuntime::new(Arc::new(ExactScopeMatch))),
                )
                .await;
            assert!(response.errors.is_empty(), "{grant_kind:?}: {field}");
        }
    }
}

#[tokio::test]
async fn user_only_guards_return_forbidden_for_authenticated_api_tokens() {
    let schema = Schema::build(DefaultGuardQuery, EmptyMutation, EmptySubscription).finish();
    let api_principal = ApiTokenPrincipal {
        token_id: uuid::Uuid::new_v4(),
        subject: "svc-sync".to_string(),
        principal_kind: ApiTokenPrincipalKind::service(),
        scopes: vec!["orders.read".to_string()],
        audience: None,
        resource_type: None,
        resource_id: None,
        expires_at: time::OffsetDateTime::now_utc() + time::Duration::hours(1),
    };

    let user_only_fields = [
        "auth",
        "scope",
        "anyScope",
        "allScopes",
        "anyRole",
        "allRoles",
    ];
    let principal_fields = [
        "principal",
        "principalScope",
        "anyPrincipalScope",
        "allPrincipalScopes",
    ];

    // Both AuthPrincipal + ApiTokenPrincipal (as injected by CombinedAuth / ApiTokenService),
    // as well as each one alone, must yield FORBIDDEN on user-only guards.
    for (label, inject_mode) in [
        ("combined/api-token-service", 0u8),
        ("auth-principal-only", 1u8),
        ("api-token-principal-only", 2u8),
    ] {
        for field in user_only_fields {
            let mut req = Request::new(format!("{{ {field} }}"));
            match inject_mode {
                0 => {
                    req = req
                        .data(api_principal.clone())
                        .data(AuthPrincipal::ApiToken(api_principal.clone()));
                }
                1 => {
                    req = req.data(AuthPrincipal::ApiToken(api_principal.clone()));
                }
                _ => {
                    req = req.data(api_principal.clone());
                }
            }
            let response = schema.execute(req).await;
            assert_eq!(response.errors.len(), 1, "{label}: {field} should fail");
            assert_eq!(
                response.errors[0].extensions.as_ref().unwrap().get("code"),
                Some(&async_graphql::Value::from("FORBIDDEN")),
                "{label}: {field} should return FORBIDDEN for valid API token"
            );
        }
    }

    // Principal guards continue to accept the API token.
    for field in principal_fields {
        let req = Request::new(format!("{{ {field} }}"))
            .data(api_principal.clone())
            .data(AuthPrincipal::ApiToken(api_principal.clone()));
        let response = schema.execute(req).await;
        assert!(response.errors.is_empty(), "{field}: {:?}", response.errors);
    }

    // Unauthenticated requests (no principal at all) still return UNAUTHENTICATED.
    for field in user_only_fields {
        let response = schema.execute(Request::new(format!("{{ {field} }}"))).await;
        assert_eq!(
            response.errors.len(),
            1,
            "unauthenticated {field} should fail"
        );
        assert_eq!(
            response.errors[0].extensions.as_ref().unwrap().get("code"),
            Some(&async_graphql::Value::from("UNAUTHENTICATED")),
            "unauthenticated {field} should return UNAUTHENTICATED"
        );
    }
}

struct RoleAndBindingQuery;

#[Object]
impl RoleAndBindingQuery {
    #[graphql(guard = "RequireRole::new(\"Editor\")")]
    async fn editor_role(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireRole::new(\"Editor\").allow_delegated()")]
    async fn delegated_editor_role(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireRole::new(\"\")")]
    async fn empty_role(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireOperation::new(\"ExportOrders\", \"sha256-deadbeef\")")]
    async fn bound_operation(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireOperation::new(\"\", \"sha256-deadbeef\")")]
    async fn empty_operation(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireResource::new(\"order\", \"ord-1\")")]
    async fn bound_resource(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireResource::resource_type(\"order\")")]
    async fn bound_resource_type(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireResource::new(\"order\", \"\")")]
    async fn empty_resource_id(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn require_role_operation_and_resource_guards_enforce_bindings_and_fail_closed() {
    let schema = Schema::build(RoleAndBindingQuery, EmptyMutation, EmptySubscription).finish();

    let ordinary = user(&["Editor"], &[], AccessTokenMetadata::default());
    assert!(
        schema
            .execute(request("{ editorRole }", ordinary.clone()))
            .await
            .errors
            .is_empty()
    );
    assert!(
        !schema
            .execute(request("{ emptyRole }", ordinary.clone()))
            .await
            .errors
            .is_empty()
    );
    assert!(
        !schema
            .execute(request("{ boundOperation }", ordinary.clone()))
            .await
            .errors
            .is_empty()
    );
    assert!(
        !schema
            .execute(request("{ boundResource }", ordinary))
            .await
            .errors
            .is_empty()
    );

    let delegated = user(
        &["Editor"],
        &["orders.read"],
        AccessTokenMetadata {
            grant_kind: Some(AccessTokenGrantKind::SessionBoundDelegation),
            operation: Some(ExactOperationBinding::new(
                "ExportOrders",
                "sha256-deadbeef",
            )),
            resource_type: Some("order".into()),
            resource_id: Some("ord-1".into()),
            ..AccessTokenMetadata::default()
        },
    );
    // RequireRole refuses delegated tokens unless opted in.
    assert!(
        !schema
            .execute(request("{ editorRole }", delegated.clone()))
            .await
            .errors
            .is_empty()
    );
    assert!(
        schema
            .execute(request(
                "{ delegatedEditorRole boundOperation boundResource boundResourceType }",
                delegated.clone(),
            ))
            .await
            .errors
            .is_empty()
    );
    // Empty guard configuration always fails closed.
    assert!(
        !schema
            .execute(request("{ emptyOperation }", delegated.clone()))
            .await
            .errors
            .is_empty()
    );
    assert!(
        !schema
            .execute(request("{ emptyResourceId }", delegated))
            .await
            .errors
            .is_empty()
    );

    // RequireResource also works on API-token principals, while RequireRole
    // and RequireOperation return FORBIDDEN for API-token principals.
    let api_token = ApiTokenPrincipal::new(
        uuid::Uuid::new_v4(),
        "svc-orders",
        ApiTokenPrincipalKind::service(),
        time::OffsetDateTime::UNIX_EPOCH,
    )
    .with_resource(Some("order".into()), Some("ord-1".into()));
    assert!(
        schema
            .execute(Request::new("{ boundResource boundResourceType }").data(api_token.clone()))
            .await
            .errors
            .is_empty()
    );
    let api_role_res = schema
        .execute(Request::new("{ editorRole }").data(api_token.clone()))
        .await;
    assert_eq!(
        api_role_res.errors[0]
            .extensions
            .as_ref()
            .unwrap()
            .get("code"),
        Some(&async_graphql::Value::from("FORBIDDEN"))
    );
    assert!(
        !schema
            .execute(Request::new("{ boundOperation }").data(api_token))
            .await
            .errors
            .is_empty()
    );
}
