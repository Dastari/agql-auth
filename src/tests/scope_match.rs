#[cfg(feature = "graphql")]
use std::sync::Arc;

#[cfg(feature = "graphql")]
use async_graphql::{EmptyMutation, EmptySubscription, Object, Request, Schema};

use crate::*;

#[test]
fn hierarchical_matcher_satisfies_golden_vectors() {
    let matcher = HierarchicalScopeMatch::with_defaults();
    let vectors = [
        (1, "a.b.c.d", "a.b.c.d", true),
        (2, "a.b.c.read", "a.b.c.write", false),
        (3, "a.b.*", "a.b.c", true),
        (4, "a.b.*", "a.b.c.d", true),
        (5, "a.b.*", "a.bc.d", false),
        (6, "a.b.*", "a.b", false),
        // Bare "*" has no meaning unless allow_universal_wildcard is enabled.
        (7, "*", "anything.at.all", false),
        // Changed in 0.27: a partial-segment wildcard is literal.
        (8, "a.b*", "a.bc", false),
        (9, "a.*.d", "a.c.d", true),
        (10, "a.*.d", "a.c.x.d", false),
        (11, "a.*.d", "a.d", false),
        (12, "a.b.*.read", "a.b.c.write", false),
        (13, "a.b.*.read", "a.b.c.read", true),
        (14, "a.b.*", "a.b.*", true),
        (15, "a.b.*", "a.b.*.read", true),
        (16, "x.*", "y.b.c", false),
        (17, "a.b.c.read", "a.*.c.read", false),
        (18, "a.b.c.d", "a.b.c.d.e", false),
        (20, "a.b.c.read", "a.b.c.read.extra", false),
    ];

    for (id, granted, required, expected) in vectors {
        assert_eq!(
            matcher.matches(granted, required),
            expected,
            "golden matcher vector {id}"
        );
    }

    assert!(!matcher.has_scope(&[], "a.b.c"));
    assert!(matcher.has_scope(&["a.b.read".to_string(), "x.*".to_string()], "a.b.read"));
    assert!(matcher.has_scope(&["a.b.read".to_string(), "x.*".to_string()], "x.y.z"));
    assert!(!matcher.has_scope(&["platform.admin".to_string()], "a.b.c.read"));
}

#[test]
fn hierarchical_matcher_conforms_to_json_golden_file() {
    let raw = include_str!("../../testdata/scope_match_golden.json");
    let doc: serde_json::Value = serde_json::from_str(raw).unwrap();
    for vector in doc["matcher_vectors"].as_array().unwrap() {
        let id = vector["id"].as_u64().unwrap();
        let mut options = HierarchicalScopeOptions::default();
        if let Some(opts) = vector.get("options") {
            if let Some(multi) = opts.get("wildcard_matches_multi_segment") {
                options.wildcard_matches_multi_segment = multi.as_bool().unwrap();
            }
            if let Some(universal) = opts.get("allow_universal_wildcard") {
                options.allow_universal_wildcard = universal.as_bool().unwrap();
            }
            if let Some(supers) = opts.get("super_scopes").and_then(|v| v.as_array()) {
                options.super_scopes = supers
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
            }
            if let Some(allow) = opts.get("allow_super_scopes_for_exact_only") {
                options.allow_super_scopes_for_exact_only = allow.as_bool().unwrap();
            }
            if let Some(exact_only) = opts.get("exact_only_scopes").and_then(|v| v.as_array()) {
                options.exact_only_scopes = exact_only
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
            }
            if let Some(patterns) = opts
                .get("exact_only_scope_patterns")
                .and_then(|v| v.as_array())
            {
                options.exact_only_scope_patterns = patterns
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
            }
        }
        let matcher = HierarchicalScopeMatch::new(options).unwrap();
        let granted = vector["granted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        let required = vector["required"].as_str().unwrap();
        let expected = vector["expected"].as_bool().unwrap();
        assert_eq!(
            matcher.has_scope(&granted, required),
            expected,
            "json golden vector {id}"
        );
    }
}

#[test]
fn hierarchical_matcher_satisfies_guard_golden_vectors() {
    let matcher = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default().with_super_scopes(["platform.admin"]),
    )
    .unwrap();
    let vectors = [
        (
            "G1",
            "any",
            vec!["a.b.read", "a.b.write"],
            vec!["a.b.read"],
            true,
        ),
        (
            "G2",
            "any",
            vec!["a.b.read", "a.b.write"],
            vec!["a.b.*"],
            true,
        ),
        (
            "G3",
            "any",
            vec!["a.b.read", "a.b.write"],
            vec!["z.q.r"],
            false,
        ),
        (
            "G4",
            "all",
            vec!["a.b.read", "a.b.write"],
            vec!["a.b.read", "a.b.write"],
            true,
        ),
        (
            "G5",
            "all",
            vec!["a.b.read", "a.b.write"],
            vec!["a.b.*"],
            true,
        ),
        (
            "G6",
            "all",
            vec!["a.b.read", "a.b.write"],
            vec!["a.b.read"],
            false,
        ),
        (
            "G7",
            "any",
            vec!["a.b.read", "a.b.write"],
            vec!["platform.admin"],
            true,
        ),
        (
            "G8",
            "all",
            vec!["a.b.read", "a.b.write"],
            vec!["platform.admin"],
            true,
        ),
        (
            "G9",
            "require",
            vec!["platform.admin"],
            vec!["a.admin.users.read"],
            false,
        ),
        ("G10", "any", vec!["a.b.read"], vec![], false),
        ("G11", "all", vec![], vec!["a.b.read"], false),
    ];

    for (id, mode, required, granted, expected) in vectors {
        let granted = granted.into_iter().map(str::to_string).collect::<Vec<_>>();
        let actual = match mode {
            "any" => matcher.has_any_scope(&granted, &required),
            "all" | "require" => matcher.has_all_scopes(&granted, &required),
            _ => unreachable!("unknown guard mode"),
        };
        assert_eq!(actual, expected, "golden guard vector {id}");
    }

    assert!(matcher.has_scope(&["platform.admin".to_string()], "anything"));
}

#[test]
fn hierarchical_matcher_supports_appendix_b_options() {
    let multi = HierarchicalScopeMatch::with_defaults();
    let single = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default().with_wildcard_matches_multi_segment(false),
    )
    .unwrap();

    assert!(multi.matches("orders.read", "orders.read"));
    assert!(!multi.matches("orders.read", "orders.write"));
    assert!(multi.matches("orders.*", "orders.read"));
    assert!(multi.matches("orders.*", "orders.items.read"));
    assert!(!single.matches("orders.*", "orders.items.read"));
    assert!(single.matches("orders.*", "orders.read"));
    assert!(multi.matches("orders.items.*", "orders.items.read"));
    assert!(!multi.matches("orders.*", "billing.read"));
    assert!(!multi.matches("orders.read", "orders.read.extra"));
    assert!(!multi.matches("*", "orders.read"));
    let universal = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default().with_allow_universal_wildcard(true),
    )
    .unwrap();
    assert!(universal.matches("*", "orders.read"));

    let with_super = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default().with_super_scopes(["platform.admin"]),
    )
    .unwrap();
    assert!(with_super.matches("platform.admin", "orders.delete"));
    assert!(!multi.matches("platform.admin", "orders.delete"));
}

#[test]
fn exact_only_requirements_reject_super_and_wildcard_grants() {
    let matcher = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default()
            .with_super_scopes(["platform.admin"])
            .with_exact_only_scopes(["payments.credentials.release"]),
    )
    .unwrap();

    let matrix = [
        ("platform.admin", "orders.read", true),
        ("orders.*", "orders.read", true),
        ("orders.read", "orders.read", true),
        ("platform.admin", "payments.credentials.release", false),
        ("payments.*", "payments.credentials.release", false),
        (
            "payments.credentials.release",
            "payments.credentials.release",
            true,
        ),
    ];

    for (granted, required, expected) in matrix {
        assert_eq!(
            matcher.matches(granted, required),
            expected,
            "grant {granted:?} against requirement {required:?}"
        );
    }
}

#[test]
fn exact_only_super_scope_policy_has_an_explicit_compatibility_default() {
    let options = HierarchicalScopeOptions::default()
        .with_super_scopes(["root.admin", "operations.breakglass"])
        .with_exact_only_scopes(["payments.credentials.release"]);
    let compatibility_default = HierarchicalScopeMatch::new(options.clone()).unwrap();
    let enabled =
        HierarchicalScopeMatch::new(options.with_allow_super_scopes_for_exact_only(true)).unwrap();

    let ordinary = [
        ("orders.read", "orders.read", true),
        ("orders.*", "orders.items.read", true),
        ("orders.*.read", "orders.items.read", true),
        ("root.admin", "orders.delete", true),
        ("operations.breakglass", "orders.delete", true),
        ("root.admin.copy", "orders.delete", false),
        ("unrelated.scope", "orders.delete", false),
    ];
    for (granted, required, expected) in ordinary {
        assert_eq!(
            enabled.matches(granted, required),
            expected,
            "ordinary grant {granted:?} against requirement {required:?}"
        );
    }

    let exact_only = [
        ("payments.credentials.release", true),
        ("payments.*", false),
        ("payments.*.release", false),
        ("root.admin", true),
        ("operations.breakglass", true),
        ("root.admin.copy", false),
        ("unrelated.scope", false),
    ];
    for (granted, expected) in exact_only {
        assert_eq!(
            enabled.matches(granted, "payments.credentials.release"),
            expected,
            "enabled exact-only grant {granted:?}"
        );
    }

    assert!(!compatibility_default.matches("root.admin", "payments.credentials.release"));
    assert!(
        !compatibility_default.matches("operations.breakglass", "payments.credentials.release")
    );
    assert!(compatibility_default.matches(
        "payments.credentials.release",
        "payments.credentials.release"
    ));
}

#[test]
fn exact_only_patterns_cover_resource_qualified_scope_families() {
    let matcher = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default()
            .with_super_scopes(["platform.admin"])
            .with_exact_only_scope_patterns(["payments.account.*.credentials.release"]),
    )
    .unwrap();

    assert_eq!(
        matcher.validation_warnings(),
        &[
            HierarchicalScopeValidationWarning::WildcardExactOnlyPattern {
                pattern: "payments.account.*.credentials.release".to_string(),
            }
        ]
    );

    assert!(!matcher.matches("platform.admin", "payments.account.42.credentials.release"));
    assert!(!matcher.matches(
        "payments.account.*",
        "payments.account.42.credentials.release"
    ));
    assert!(matcher.matches(
        "payments.account.42.credentials.release",
        "payments.account.42.credentials.release"
    ));
    assert!(matcher.matches("platform.admin", "payments.account.42.read"));
}

#[test]
fn bare_wildcard_exact_only_pattern_is_rejected() {
    let error = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default()
            .with_allow_universal_wildcard(true)
            .with_exact_only_scope_patterns(["*"]),
    )
    .unwrap_err();

    assert_eq!(
        error,
        HierarchicalScopeValidationError::BareWildcardExactOnlyPattern {
            pattern: "*".to_string(),
        }
    );
}

#[test]
fn interior_and_trailing_wildcards_work_for_grants_and_exact_only_patterns() {
    let matcher = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default()
            .with_super_scopes(["platform.admin"])
            .with_exact_only_scope_patterns([
                "tenant.*.admin.*",
                "payments.account.*.credentials.*",
            ]),
    )
    .unwrap();

    assert_eq!(
        matcher.validation_warnings(),
        &[
            HierarchicalScopeValidationWarning::WildcardExactOnlyPattern {
                pattern: "tenant.*.admin.*".to_string(),
            },
            HierarchicalScopeValidationWarning::WildcardExactOnlyPattern {
                pattern: "payments.account.*.credentials.*".to_string(),
            },
        ]
    );

    // Exact-only patterns with interior + trailing wildcards must reject
    // wildcard grants and super-scopes, and accept exact grants.
    assert!(!matcher.matches("tenant.42.*", "tenant.42.admin.delete"));
    assert!(!matcher.matches("tenant.*.admin.*", "tenant.42.admin.delete"));
    assert!(!matcher.matches("platform.admin", "tenant.42.admin.delete"));
    assert!(!matcher.matches("platform.admin", "tenant.42.admin.users.delete"));
    assert!(matcher.matches("tenant.42.admin.delete", "tenant.42.admin.delete"));
    assert!(!matcher.matches(
        "payments.account.*",
        "payments.account.42.credentials.release"
    ));
    assert!(!matcher.matches(
        "platform.admin",
        "payments.account.42.credentials.rotate.key"
    ));
    assert!(matcher.matches(
        "payments.account.42.credentials.release",
        "payments.account.42.credentials.release"
    ));

    // Non-matching scopes remain governed by ordinary matching rules.
    assert!(matcher.matches("tenant.*.viewer.*", "tenant.42.viewer.read"));
    assert!(matcher.matches("tenant.*.viewer.*", "tenant.42.viewer.reports.read"));
    assert!(matcher.matches("platform.admin", "tenant.42.read"));
    assert!(!matcher.matches("tenant.*.viewer.*", "tenant..viewer.read"));
    assert!(!matcher.matches("tenant.*.viewer.*", "tenant.42.viewer."));

    let single_segment = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default().with_wildcard_matches_multi_segment(false),
    )
    .unwrap();
    assert!(single_segment.matches("tenant.*.admin.*", "tenant.42.admin.delete"));
    assert!(!single_segment.matches("tenant.*.admin.*", "tenant.42.admin.users.delete"));
}

#[test]
fn middle_wildcards_reject_empty_segments() {
    let matcher = HierarchicalScopeMatch::with_defaults();

    assert!(matcher.matches("inventory.item.*.delete", "inventory.item.42.delete"));
    assert!(!matcher.matches("inventory.item.*.delete", "inventory.item..delete"));
    assert!(matcher.matches("*.read", "orders.read"));
    assert!(!matcher.matches("*.read", ".read"));
    assert!(!matcher.matches("*.*", ".b"));
    assert!(!matcher.matches("*.*", "a."));
    assert!(matcher.matches("*.*", "a.b"));
}

#[test]
fn wildcard_containing_separator_is_rejected() {
    let default_sep_error =
        HierarchicalScopeMatch::new(HierarchicalScopeOptions::default().with_wildcard("a.b"))
            .unwrap_err();
    assert_eq!(
        default_sep_error,
        HierarchicalScopeValidationError::WildcardContainsSeparator {
            wildcard: "a.b".to_string(),
            separator: '.',
        }
    );

    let custom_sep_error = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default()
            .with_separator(':')
            .with_wildcard("any:scope"),
    )
    .unwrap_err();
    assert_eq!(
        custom_sep_error,
        HierarchicalScopeValidationError::WildcardContainsSeparator {
            wildcard: "any:scope".to_string(),
            separator: ':',
        }
    );
}

#[test]
fn partial_segment_wildcard_exact_only_pattern_does_not_emit_warning() {
    let matcher = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default().with_exact_only_scope_patterns(["a.b*", "payments.1*"]),
    )
    .unwrap();

    assert!(matcher.validation_warnings().is_empty());
}

#[cfg(feature = "graphql")]
#[tokio::test]
async fn graphql_guards_use_runtime_matcher_when_present() {
    let schema = Schema::build(MatcherQuery, EmptyMutation, EmptySubscription).finish();
    let user = AuthUser {
        user_id: "user-1".to_string(),
        session_id: uuid::Uuid::new_v4(),
        roles: Vec::new(),
        scopes: vec!["orders.*".to_string()],
        session: SessionContext::for_auth_method(AuthMethod::Password),
        token_claims: Default::default(),
    };

    let exact_response = schema
        .execute(Request::new("{ guarded }").data(user.clone()))
        .await;
    assert_eq!(exact_response.errors.len(), 1);

    let hierarchical_response = schema
        .execute(
            Request::new("{ guarded }")
                .data(user)
                .data(AuthRuntime::new(Arc::new(
                    HierarchicalScopeMatch::with_defaults(),
                ))),
        )
        .await;
    assert!(
        hierarchical_response.errors.is_empty(),
        "{:?}",
        hierarchical_response.errors
    );
}

#[cfg(feature = "graphql")]
struct MatcherQuery;

#[cfg(feature = "graphql")]
#[Object]
impl MatcherQuery {
    #[graphql(guard = "RequireScope::new(\"orders.items.read\")")]
    async fn guarded(&self) -> bool {
        true
    }
}

#[test]
fn principal_scope_helpers_delegate_to_custom_has_any_and_has_all_overrides() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Default)]
    struct TrackingMatcher {
        any_calls: AtomicUsize,
        all_calls: AtomicUsize,
    }

    impl ScopeMatch for TrackingMatcher {
        fn matches(&self, granted: &str, required: &str) -> bool {
            granted == required
        }

        fn has_any_scope(&self, granted: &[String], required: &[&str]) -> bool {
            self.any_calls.fetch_add(1, Ordering::SeqCst);
            required.iter().any(|scope| self.has_scope(granted, scope))
        }

        fn has_all_scopes(&self, granted: &[String], required: &[&str]) -> bool {
            self.all_calls.fetch_add(1, Ordering::SeqCst);
            !required.is_empty() && required.iter().all(|scope| self.has_scope(granted, scope))
        }
    }

    let matcher = TrackingMatcher::default();
    let user = AuthUser {
        user_id: "user-1".to_string(),
        session_id: uuid::Uuid::new_v4(),
        roles: Vec::new(),
        scopes: vec!["a".to_string(), "b".to_string()],
        session: SessionContext::for_auth_method(AuthMethod::Password),
        token_claims: Default::default(),
    };
    let api_token = ApiTokenPrincipal {
        token_id: uuid::Uuid::new_v4(),
        subject: "svc-1".to_string(),
        principal_kind: ApiTokenPrincipalKind::service(),
        scopes: vec!["a".to_string(), "b".to_string()],
        audience: None,
        resource_type: None,
        resource_id: None,
        expires_at: time::OffsetDateTime::now_utc() + time::Duration::hours(1),
    };
    let principal = AuthPrincipal::from(user.clone());
    let principal_ref = principal.as_ref();

    assert!(user.has_any_scope_with(&matcher, &["a", "c"]));
    assert!(user.has_all_scopes_with(&matcher, &["a", "b"]));
    assert!(api_token.has_any_scope_with(&matcher, &["a", "c"]));
    assert!(api_token.has_all_scopes_with(&matcher, &["a", "b"]));
    assert!(principal.has_any_scope_with(&matcher, &["a", "c"]));
    assert!(principal.has_all_scopes_with(&matcher, &["a", "b"]));
    assert!(principal_ref.has_any_scope_with(&matcher, &["a", "c"]));
    assert!(principal_ref.has_all_scopes_with(&matcher, &["a", "b"]));

    // Also exercise the >8 heap-fallback path.
    let many: Vec<String> = (0..10).map(|i| format!("scope-{i}")).collect();
    assert!(!user.has_any_scope_with(&matcher, &many));
    assert!(!user.has_all_scopes_with(&matcher, &many));

    assert_eq!(matcher.any_calls.load(Ordering::SeqCst), 5);
    assert_eq!(matcher.all_calls.load(Ordering::SeqCst), 5);
}
