use std::sync::Arc;

#[cfg(feature = "graphql")]
use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Request, Schema};
use time::{Duration, OffsetDateTime};

use super::{MemoryApiTokenStore, metadata};
use crate::util::hash_api_token;
use crate::*;

#[cfg(feature = "graphql")]
struct PrincipalQuery;

#[cfg(feature = "graphql")]
#[Object]
impl PrincipalQuery {
    #[graphql(guard = "RequirePrincipalScope::new(\"service.write\")")]
    async fn principal_subject(&self, ctx: &Context<'_>) -> async_graphql::Result<String> {
        Ok(principal_from_ctx(ctx)?.subject().to_string())
    }
}

fn issue_request() -> ApiTokenIssueRequest {
    ApiTokenIssueRequest::new(
        "inventory sync",
        "svc-inventory",
        ApiTokenPrincipalKind::service(),
        Duration::days(365),
    )
    .with_scopes(["service.read", "service.write"])
    .with_audience("graphql-api")
    .with_resource("integration", "inventory")
    .with_metadata(metadata())
}

#[tokio::test]
async fn issuing_api_token_stores_hash_and_returns_raw_token_once() {
    let store = MemoryApiTokenStore::default();
    let service = ApiTokenService::new(Arc::new(store.clone()))
        .with_expected_audience("graphql-api")
        .unwrap();

    let issued = service.issue_token(issue_request()).await.unwrap();

    assert_eq!(issued.display_name, "inventory sync");
    assert_eq!(issued.subject, "svc-inventory");
    assert_eq!(issued.principal_kind, ApiTokenPrincipalKind::service());
    assert!(issued.token.starts_with(DEFAULT_API_TOKEN_PREFIX));
    assert!(!issued.token.contains('.'));

    let stored = store.get_by_raw_token(&issued.token).unwrap();
    assert_eq!(stored.id, issued.token_id);
    assert_eq!(stored.token_hash, hash_api_token(&issued.token));
    assert_ne!(stored.token_hash, issued.token);
    assert_eq!(stored.subject, "svc-inventory");
    assert_eq!(stored.scopes, vec!["service.read", "service.write"]);
    assert_eq!(stored.audience.as_deref(), Some("graphql-api"));
    assert_eq!(stored.resource_type.as_deref(), Some("integration"));
    assert_eq!(stored.resource_id.as_deref(), Some("inventory"));
    assert!(stored.last_used_at.is_none());
    assert!(stored.revoked_at.is_none());

    let debug = format!("{issued:?}");
    assert!(!debug.contains(&issued.token));
    assert!(debug.contains("inventory sync"));
    assert!(debug.contains("svc-inventory"));
}

#[tokio::test]
async fn authenticating_api_token_returns_principal_and_updates_last_used() {
    let store = MemoryApiTokenStore::default();
    let service = ApiTokenService::new(Arc::new(store.clone()))
        .with_expected_audience("graphql-api")
        .unwrap();
    let issued = service.issue_token(issue_request()).await.unwrap();

    let principal = service
        .authenticate_bearer(
            &format!("Bearer {}", issued.token),
            ClientMetadata {
                ip_address: Some("10.0.0.10".to_string()),
                user_agent: Some("service-client".to_string()),
            },
        )
        .await
        .unwrap();

    assert_eq!(principal.token_id, issued.token_id);
    assert_eq!(principal.subject, "svc-inventory");
    assert_eq!(principal.principal_kind, ApiTokenPrincipalKind::service());
    assert_eq!(principal.scopes, vec!["service.read", "service.write"]);
    assert_eq!(principal.audience.as_deref(), Some("graphql-api"));
    assert_eq!(principal.resource_type.as_deref(), Some("integration"));
    assert_eq!(principal.resource_id.as_deref(), Some("inventory"));
    assert!(principal.has_scope("service.write"));
    assert!(principal.has_any_scope(&["service.delete", "service.read"]));
    assert!(principal.has_all_scopes(&["service.read", "service.write"]));

    let stored = store.get_by_raw_token(&issued.token).unwrap();
    assert!(stored.last_used_at.is_some());
    assert_eq!(stored.ip_address.as_deref(), Some("10.0.0.10"));
    assert_eq!(stored.user_agent.as_deref(), Some("service-client"));
}

#[tokio::test]
async fn expired_api_token_is_rejected() {
    let store = MemoryApiTokenStore::default();
    let service = ApiTokenService::new(Arc::new(store.clone()))
        .with_expected_audience("graphql-api")
        .unwrap();
    let issued = service.issue_token(issue_request()).await.unwrap();
    store
        .tokens_by_id
        .lock()
        .unwrap()
        .get_mut(&issued.token_id)
        .unwrap()
        .expires_at = OffsetDateTime::now_utc() - Duration::seconds(1);

    let err = service
        .authenticate_bearer(&format!("Bearer {}", issued.token), metadata())
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::ApiTokenExpired));
}

#[tokio::test]
async fn revoked_api_token_is_rejected() {
    let store = MemoryApiTokenStore::default();
    let service = ApiTokenService::new(Arc::new(store))
        .with_expected_audience("graphql-api")
        .unwrap();
    let issued = service.issue_token(issue_request()).await.unwrap();

    service
        .revoke_token(issued.token_id, ApiTokenRevocationReason::Manual)
        .await
        .unwrap();

    let err = service
        .authenticate_bearer(&format!("Bearer {}", issued.token), metadata())
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::ApiTokenRevoked));
}

#[tokio::test]
async fn auth_principal_helpers_support_user_and_api_token_principals() {
    let api = ApiTokenPrincipal {
        token_id: uuid::Uuid::new_v4(),
        subject: "svc-inventory".to_string(),
        principal_kind: ApiTokenPrincipalKind::integration(),
        scopes: vec!["service.read".to_string()],
        audience: Some("graphql-api".to_string()),
        resource_type: Some("integration".to_string()),
        resource_id: Some("inventory".to_string()),
        expires_at: OffsetDateTime::now_utc() + Duration::days(1),
    };

    let principal = AuthPrincipal::ApiToken(api.clone());
    assert_eq!(principal.subject(), "svc-inventory");
    assert!(principal.roles().is_empty());
    assert_eq!(principal.scopes(), &["service.read".to_string()]);
    assert!(principal.has_scope("service.read"));
    assert_eq!(principal.audience(), Some("graphql-api"));
    assert_eq!(principal.resource_type(), Some("integration"));
    assert_eq!(principal.resource_id(), Some("inventory"));
    assert_eq!(principal.token_id(), Some(api.token_id));
    assert_eq!(
        principal
            .principal_kind()
            .map(ApiTokenPrincipalKind::as_str),
        Some("integration")
    );
    assert!(principal.as_api_token().is_some());
    assert!(principal.as_user().is_none());
}

#[cfg(feature = "graphql")]
#[tokio::test]
async fn api_token_service_can_inject_principal_for_graphql_guards() {
    let store = MemoryApiTokenStore::default();
    let service = ApiTokenService::new(Arc::new(store))
        .with_expected_audience("graphql-api")
        .unwrap();
    let issued = service.issue_token(issue_request()).await.unwrap();
    let schema = Schema::build(PrincipalQuery, EmptyMutation, EmptySubscription).finish();
    let request = service
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some(&format!("Bearer {}", issued.token)),
            metadata(),
        )
        .await
        .unwrap();

    let response = schema.execute(request).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap()["principalSubject"],
        "svc-inventory"
    );
}

#[tokio::test]
async fn issuing_api_token_validates_and_deduplicates_scopes_and_fields() {
    let store = MemoryApiTokenStore::default();
    let service = ApiTokenService::new(Arc::new(store.clone()));

    // Valid duplicate scopes are deduplicated in first-seen order.
    let dedup_req = ApiTokenIssueRequest::new(
        "inventory sync",
        "svc-inventory",
        ApiTokenPrincipalKind::service(),
        Duration::days(1),
    )
    .with_scopes(["service.write", "service.read", "service.write"]);
    let issued = service.issue_token(dedup_req).await.unwrap();
    assert_eq!(issued.scopes, vec!["service.write", "service.read"]);
    let stored = store.get_by_raw_token(&issued.token).unwrap();
    assert_eq!(stored.scopes, vec!["service.write", "service.read"]);

    // Invalid scope values are rejected.
    for bad_scope in [
        "",
        " ",
        "service read",
        "service\tread",
        "service\nread",
        "service\"read",
        "service\\read",
        "servíce.read",
    ] {
        let req = ApiTokenIssueRequest::new(
            "inventory sync",
            "svc-inventory",
            ApiTokenPrincipalKind::service(),
            Duration::days(1),
        )
        .with_scopes([bad_scope]);
        assert!(
            matches!(
                service.issue_token(req).await,
                Err(AuthError::InvalidConfiguration(_))
            ),
            "scope {bad_scope:?} should be rejected"
        );
    }

    // Over-long scope and too many scopes are rejected.
    let too_long_scope = "a".repeat(MAX_ACCESS_TOKEN_SCOPE_LENGTH + 1);
    assert!(matches!(
        service
            .issue_token(
                ApiTokenIssueRequest::new(
                    "inventory sync",
                    "svc-inventory",
                    ApiTokenPrincipalKind::service(),
                    Duration::days(1),
                )
                .with_scopes([too_long_scope]),
            )
            .await,
        Err(AuthError::InvalidConfiguration(_))
    ));
    let too_many_scopes: Vec<String> = (0..=MAX_ACCESS_TOKEN_SCOPES)
        .map(|i| format!("s{i}"))
        .collect();
    assert!(matches!(
        service
            .issue_token(
                ApiTokenIssueRequest::new(
                    "inventory sync",
                    "svc-inventory",
                    ApiTokenPrincipalKind::service(),
                    Duration::days(1),
                )
                .with_scopes(too_many_scopes),
            )
            .await,
        Err(AuthError::InvalidConfiguration(_))
    ));

    // Control characters and surrounding whitespace in display_name, subject, and principal_kind are rejected.
    for bad in ["", "  ", " leading", "trailing ", "bad\nval", "bad\0val"] {
        let bad_name = ApiTokenIssueRequest::new(
            bad,
            "svc-inventory",
            ApiTokenPrincipalKind::service(),
            Duration::days(1),
        );
        let bad_subject = ApiTokenIssueRequest::new(
            "inventory sync",
            bad,
            ApiTokenPrincipalKind::service(),
            Duration::days(1),
        );
        let bad_kind = ApiTokenIssueRequest::new(
            "inventory sync",
            "svc-inventory",
            ApiTokenPrincipalKind::new(bad),
            Duration::days(1),
        );
        for req in [bad_name, bad_subject, bad_kind] {
            assert!(
                matches!(
                    service.issue_token(req).await,
                    Err(AuthError::InvalidConfiguration(_))
                ),
                "field value {bad:?} should be rejected"
            );
        }
    }
}

#[cfg(feature = "graphql")]
#[tokio::test]
async fn api_token_service_inject_http_auth_uses_configured_scope_matcher() {
    let store = MemoryApiTokenStore::default();
    let req_with_wildcard = ApiTokenIssueRequest::new(
        "wildcard service",
        "svc-wildcard",
        ApiTokenPrincipalKind::service(),
        Duration::days(1),
    )
    .with_scopes(["service.*"]);
    let exact_service = ApiTokenService::new(Arc::new(store.clone()));
    let issued = exact_service.issue_token(req_with_wildcard).await.unwrap();
    let schema = Schema::build(PrincipalQuery, EmptyMutation, EmptySubscription).finish();

    // Default ExactScopeMatch denies wildcard grant for `service.write`.
    let exact_req = exact_service
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some(&format!("Bearer {}", issued.token)),
            metadata(),
        )
        .await
        .unwrap();
    let exact_res = schema.execute(exact_req).await;
    assert_eq!(exact_res.errors.len(), 1);
    assert_eq!(
        exact_res.errors[0].extensions.as_ref().unwrap().get("code"),
        Some(&async_graphql::Value::from("FORBIDDEN"))
    );

    // Configured HierarchicalScopeMatch injects AuthRuntime and allows `service.*` -> `service.write`.
    let hierarchical_service = ApiTokenService::new(Arc::new(store))
        .with_scope_matcher(Arc::new(HierarchicalScopeMatch::with_defaults()));
    let hier_req = hierarchical_service
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some(&format!("Bearer {}", issued.token)),
            metadata(),
        )
        .await
        .unwrap();
    let hier_res = schema.execute(hier_req).await;
    assert!(hier_res.errors.is_empty(), "{:?}", hier_res.errors);
    assert_eq!(
        hier_res.data.into_json().unwrap()["principalSubject"],
        "svc-wildcard"
    );
}

#[tokio::test]
async fn authenticate_token_samples_clock_once() {
    #[derive(Debug)]
    struct SteppingClock {
        base: OffsetDateTime,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl Clock for SteppingClock {
        fn now(&self) -> OffsetDateTime {
            let step = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.base + Duration::seconds(10 * step as i64)
        }
    }

    let store = MemoryApiTokenStore::default();
    let base = OffsetDateTime::UNIX_EPOCH + Duration::hours(1);
    let issuer =
        ApiTokenService::new(Arc::new(store.clone())).with_clock(Arc::new(FixedClock::new(base)));
    let issued = issuer
        .issue_token(ApiTokenIssueRequest::new(
            "short token",
            "svc-short",
            ApiTokenPrincipalKind::service(),
            Duration::seconds(5),
        ))
        .await
        .unwrap();

    let clock = Arc::new(SteppingClock {
        base: base + Duration::seconds(2),
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let auth_service = ApiTokenService::new(Arc::new(store.clone())).with_clock(clock.clone());
    auth_service
        .authenticate_token(&issued.token, metadata())
        .await
        .unwrap();

    assert_eq!(clock.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let stored = store.get_by_raw_token(&issued.token).unwrap();
    assert_eq!(stored.last_used_at, Some(base + Duration::seconds(2)));
    assert!(stored.last_used_at.unwrap() < stored.expires_at);
}
