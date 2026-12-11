//! Lightweight zero-dependency benchmarks for `agql-auth` hot paths.
//!
//! Run with `cargo bench` (or filter with `cargo bench -- <substring>`).

use std::hint::black_box;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Instant;

use agql_auth::AccessTokenOnlyRequest;
use agql_auth::DEFAULT_MEMORY_AUTH_RATE_LIMIT_CAPACITY;
use agql_auth::models::{
    AuthRateLimitBucket, AuthRateLimitFlow, AuthRateLimitKey, AuthRateLimitSnapshot,
    AuthRateLimitState,
};
use agql_auth::oidc::{hash_oauth_state, pkce_s256_challenge};
use agql_auth::prelude::*;
use agql_auth::role_scope::{
    RoleScopeCatalogue, RoleScopeDefinition, RoleScopeExpansionProvider, RoleScopeGrant,
    StaticRoleScopeExpansion, effective_scopes,
};
use agql_auth::scope_match::HierarchicalScopeOptions;
use agql_auth::stores::MemoryAuthRateLimitStore;
#[cfg(feature = "pqc")]
use agql_auth::{JwtSigningConfig, ML_DSA_SEED_BYTES, MlDsaParameterSet};
use time::OffsetDateTime;
use uuid::Uuid;

const HS256_SECRET: &str = "benchmark-hs256-secret-with-at-least-32-bytes";
const WARMUP_ITERS: u32 = 200;
const SAMPLES: usize = 7;

fn main() {
    let filters: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| !arg.starts_with('-'))
        .collect();
    let should_run = |name: &str| {
        filters.is_empty() || filters.iter().any(|filter| name.contains(filter.as_str()))
    };

    println!(
        "{:<48} {:>12} {:>12} {:>12}",
        "benchmark", "median", "mean", "min"
    );
    println!("{}", "-".repeat(88));

    bench_jwt_decode(&should_run);
    bench_jwt_algorithms(&should_run);
    bench_scope_match(&should_run);
    bench_role_expansion(&should_run);
    bench_hashing(&should_run);
    bench_rate_limit_cas(&should_run);
}

fn run_bench<F>(name: &str, iters_per_sample: u32, should_run: &impl Fn(&str) -> bool, mut f: F)
where
    F: FnMut(),
{
    if !should_run(name) {
        return;
    }

    for _ in 0..WARMUP_ITERS.min(iters_per_sample) {
        f();
    }

    let mut per_iter_ns = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        for _ in 0..iters_per_sample {
            f();
        }
        let elapsed = start.elapsed();
        per_iter_ns.push(elapsed.as_secs_f64() * 1e9 / f64::from(iters_per_sample));
    }

    per_iter_ns.sort_by(f64::total_cmp);
    let median = per_iter_ns[per_iter_ns.len() / 2];
    let min = per_iter_ns[0];
    let mean = per_iter_ns.iter().sum::<f64>() / per_iter_ns.len() as f64;
    println!(
        "{:<48} {:>12} {:>12} {:>12}",
        name,
        format_ns(median),
        format_ns(mean),
        format_ns(min),
    );
}

fn format_ns(ns: f64) -> String {
    if ns >= 1_000_000.0 {
        format!("{:.2} ms", ns / 1_000_000.0)
    } else if ns >= 1_000.0 {
        format!("{:.2} us", ns / 1_000.0)
    } else {
        format!("{ns:.1} ns")
    }
}

fn bench_jwt_decode(should_run: &impl Fn(&str) -> bool) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    let config = AuthConfig::new(HS256_SECRET);
    let validator = AccessTokenValidator::builder()
        .issuer(config.issuer.clone())
        .audience(config.audience.clone())
        .hs256_secret(HS256_SECRET)
        .accept_hs256(true)
        .build()
        .expect("validator");
    let service = AuthService::new(
        config,
        Arc::new(BenchUserStore),
        Arc::new(BenchRefreshStore),
    )
    .expect("service");
    let payload = runtime
        .block_on(
            service.issue_session(
                SessionIssueRequest::new("bench-user-1", AuthMethod::Password)
                    .with_roles(["operator", "support"])
                    .with_scopes(["orders.read", "orders.write", "inventory.*"]),
            ),
        )
        .expect("issue session");
    let token = payload.access_token.clone();
    let bearer = format!("Bearer {token}");

    run_bench(
        "jwt_decode/hs256_authenticate_access_token",
        5_000,
        should_run,
        || {
            let user = service
                .authenticate_access_token(black_box(&token))
                .expect("valid token");
            black_box(user);
        },
    );

    run_bench(
        "jwt_decode/hs256_validator_authenticate_bearer",
        5_000,
        should_run,
        || {
            let user = validator
                .authenticate_bearer(black_box(&bearer))
                .expect("valid token");
            black_box(user);
        },
    );
}

/// Signing and verification cost per algorithm, through the public
/// `AuthService` and `AccessTokenValidator` paths. ML-DSA lanes need `pqc`.
fn bench_jwt_algorithms(should_run: &impl Fn(&str) -> bool) {
    #[cfg_attr(not(feature = "pqc"), allow(unused_mut))]
    let mut lanes: Vec<(&str, AuthConfig)> = vec![
        ("hs256", AuthConfig::new(HS256_SECRET)),
        (
            "rs256",
            AuthConfig::with_rs256_pem(
                include_str!("../testdata/bench/rs256-private.pem"),
                include_str!("../testdata/bench/rs256-public.pem"),
                "bench-rs256",
            ),
        ),
    ];
    #[cfg(feature = "pqc")]
    for (name, parameter_set) in [
        ("ml_dsa_44", MlDsaParameterSet::MlDsa44),
        ("ml_dsa_65", MlDsaParameterSet::MlDsa65),
        ("ml_dsa_87", MlDsaParameterSet::MlDsa87),
    ] {
        lanes.push((
            name,
            AuthConfig::from_jwt_signing(JwtSigningConfig::MlDsa {
                parameter_set,
                seed: [7; ML_DSA_SEED_BYTES],
                key_id: format!("bench-{name}"),
            }),
        ));
    }

    for (name, config) in lanes {
        let hmac = config.jwt_signing.algorithm().is_hmac();
        let builder = AccessTokenValidator::builder()
            .issuer(config.issuer.clone())
            .audience(config.audience.clone());
        let service = AuthService::new(
            config,
            Arc::new(BenchUserStore),
            Arc::new(BenchRefreshStore),
        )
        .expect("service");
        let validator = if hmac {
            builder.hs256_secret(HS256_SECRET).accept_hmac(true)
        } else {
            builder.jwks_json(service.jwks().expect("jwks").to_string())
        }
        .build()
        .expect("validator");
        let request = || {
            AccessTokenOnlyRequest::new(
                "bench-user-1".to_string(),
                vec!["operator".to_string()],
                vec!["orders.read".to_string()],
                SessionContext::for_auth_method(AuthMethod::ServiceToken),
            )
        };
        let token = service
            .issue_access_token_only(request())
            .expect("issue")
            .access_token
            .clone();
        let iterations = if name.starts_with("hs") { 5_000 } else { 500 };

        if should_run(&format!("jwt_alg/{name}")) {
            println!(
                "{:<48} {:>12}",
                format!("jwt_alg/{name}/token_bytes"),
                token.len()
            );
        }
        run_bench(
            &format!("jwt_alg/{name}/sign"),
            iterations,
            should_run,
            || {
                black_box(
                    service
                        .issue_access_token_only(black_box(request()))
                        .expect("issue"),
                );
            },
        );
        run_bench(
            &format!("jwt_alg/{name}/verify"),
            iterations,
            should_run,
            || {
                black_box(
                    validator
                        .authenticate_access_token(black_box(&token))
                        .expect("valid token"),
                );
            },
        );
    }
}

fn bench_scope_match(should_run: &impl Fn(&str) -> bool) {
    let exact_only_scopes: Vec<String> = (0..1_024)
        .map(|i| format!("payments.partition.{i:04}.credentials.release"))
        .collect();
    let matcher = HierarchicalScopeMatch::new(
        HierarchicalScopeOptions::default()
            .with_super_scopes(["platform.admin", "ops.breakglass"])
            .with_exact_only_scopes(exact_only_scopes)
            .with_exact_only_scope_patterns(["tenant.*.secrets.export"]),
    )
    .expect("matcher");

    let granted_exact = vec![
        "orders.read".to_string(),
        "billing.read".to_string(),
        "inventory.items.read".to_string(),
    ];
    let granted_wildcard = vec!["billing.read".to_string(), "inventory.*".to_string()];
    let granted_interior = vec!["tenant.*.orders.read".to_string()];

    run_bench(
        "scope_match/has_scope_exact_hit",
        50_000,
        should_run,
        || {
            black_box(
                matcher.has_scope(black_box(&granted_exact), black_box("inventory.items.read")),
            );
        },
    );

    run_bench(
        "scope_match/has_scope_trailing_wildcard",
        50_000,
        should_run,
        || {
            black_box(matcher.has_scope(
                black_box(&granted_wildcard),
                black_box("inventory.items.stock.read"),
            ));
        },
    );

    run_bench(
        "scope_match/has_scope_interior_wildcard",
        50_000,
        should_run,
        || {
            black_box(matcher.has_scope(
                black_box(&granted_interior),
                black_box("tenant.42.orders.read"),
            ));
        },
    );

    run_bench(
        "scope_match/has_scope_exact_only_miss_1024",
        50_000,
        should_run,
        || {
            black_box(matcher.has_scope(
                black_box(&granted_wildcard),
                black_box("payments.partition.1023.credentials.release"),
            ));
        },
    );
}

fn bench_role_expansion(should_run: &impl Fn(&str) -> bool) {
    let scopes: Vec<RoleScopeDefinition> = (0..1_024)
        .map(|i| {
            let def = RoleScopeDefinition::new(format!("svc.domain.resource.{i:04}.read"));
            if i % 2 == 0 { def.exact_only() } else { def }
        })
        .collect();
    let roles: Vec<RoleScopeGrant> = (0..32)
        .map(|r| {
            let start = r * 16;
            let role_scopes: Vec<String> = (start..start + 64)
                .map(|i| format!("svc.domain.resource.{:04}.read", i % 1_024))
                .collect();
            RoleScopeGrant::new(format!("role-{r}"), format!("Role {r}"), role_scopes)
        })
        .collect();
    let catalogue = RoleScopeCatalogue::new("bench-v1", scopes, roles)
        .with_exact_only_scope_patterns(["tenant.*.secrets.export"]);
    let provider = StaticRoleScopeExpansion::new(&catalogue).expect("static expansion");

    let single_role = vec!["role-3".to_string()];
    let multi_roles = vec![
        "role-0".to_string(),
        "role-1".to_string(),
        "role-2".to_string(),
        "role-3".to_string(),
    ];
    let expanded = provider.expand_roles(&multi_roles).expect("expand");
    let direct: Vec<String> = (0..16)
        .map(|i| format!("direct.scope.{i:02}.read"))
        .collect();

    run_bench("role_scope/expand_roles_single", 20_000, should_run, || {
        black_box(provider.expand_roles(black_box(&single_role)).expect("ok"));
    });

    run_bench(
        "role_scope/expand_roles_multi_4",
        10_000,
        should_run,
        || {
            black_box(provider.expand_roles(black_box(&multi_roles)).expect("ok"));
        },
    );

    run_bench("role_scope/effective_scopes", 10_000, should_run, || {
        black_box(effective_scopes(
            direct.iter().cloned(),
            black_box(&expanded),
        ));
    });

    run_bench("role_scope/apply_exact_only_512", 2_000, should_run, || {
        let base = HierarchicalScopeOptions::default()
            .with_exact_only_scopes(["host.release", "svc.domain.resource.0000.read"]);
        black_box(catalogue.apply_exact_only(black_box(base)));
    });

    run_bench(
        "role_scope/catalogue_validate_1024",
        1_000,
        should_run,
        || {
            catalogue.validate().expect("valid");
        },
    );
}

fn bench_hashing(should_run: &impl Fn(&str) -> bool) {
    let raw_state = "opaque-oauth-state-value-with-typical-48-byte-base64url-length";
    let verifier = "pkce-code-verifier-with-typical-43-character-length";

    run_bench(
        "hashing/hash_oauth_state_sha256_hex",
        50_000,
        should_run,
        || {
            black_box(hash_oauth_state(black_box(raw_state)));
        },
    );

    run_bench("hashing/pkce_s256_challenge", 50_000, should_run, || {
        black_box(pkce_s256_challenge(black_box(verifier)));
    });
}

fn bench_rate_limit_cas(should_run: &impl Fn(&str) -> bool) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    let clock = FixedClock::new(OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_000));
    let store = MemoryAuthRateLimitStore::with_capacity_and_clock(
        NonZeroUsize::new(DEFAULT_MEMORY_AUTH_RATE_LIMIT_CAPACITY).expect("nonzero"),
        Arc::new(clock.clone()),
    );
    let key = AuthRateLimitKey::new(
        AuthRateLimitFlow::PasswordLogin,
        AuthRateLimitBucket::Principal,
        hash_oauth_state("bench-principal"),
    );
    let now = clock.now();
    let expiry = now + time::Duration::minutes(15);
    let mut current_rev = Uuid::new_v4();
    runtime
        .block_on(store.compare_exchange_auth_rate_limit_state(
            &key,
            None,
            AuthRateLimitSnapshot::new(
                AuthRateLimitState::new(key.clone(), 1, now, now, expiry),
                current_rev,
            ),
        ))
        .expect("seed");

    run_bench("rate_limit/memory_find_hit", 50_000, should_run, || {
        let found = runtime
            .block_on(store.find_auth_rate_limit_state(black_box(&key)))
            .expect("find");
        black_box(found);
    });

    let mut attempts = 1u32;
    run_bench(
        "rate_limit/memory_cas_same_expiry_inplace",
        20_000,
        should_run,
        || {
            attempts = attempts.wrapping_add(1);
            let next_rev = Uuid::new_v4();
            let ok = runtime
                .block_on(store.compare_exchange_auth_rate_limit_state(
                    black_box(&key),
                    Some(current_rev),
                    AuthRateLimitSnapshot::new(
                        AuthRateLimitState::new(key.clone(), attempts, now, now, expiry),
                        next_rev,
                    ),
                ))
                .expect("cas");
            assert!(ok);
            current_rev = next_rev;
        },
    );

    let mut offset = 1i64;
    run_bench(
        "rate_limit/memory_cas_changing_expiry",
        20_000,
        should_run,
        || {
            attempts = attempts.wrapping_add(1);
            offset += 1;
            let next_rev = Uuid::new_v4();
            let ok = runtime
                .block_on(store.compare_exchange_auth_rate_limit_state(
                    black_box(&key),
                    Some(current_rev),
                    AuthRateLimitSnapshot::new(
                        AuthRateLimitState::new(
                            key.clone(),
                            attempts,
                            now,
                            now,
                            expiry + time::Duration::seconds(offset),
                        ),
                        next_rev,
                    ),
                ))
                .expect("cas");
            assert!(ok);
            current_rev = next_rev;
        },
    );

    // Ensure bounded lazy purge keeps reads fast when 1,024 expired keys exist.
    let burst_clock = FixedClock::new(OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_000));
    let burst_store = MemoryAuthRateLimitStore::with_capacity_and_clock(
        NonZeroUsize::new(4_096).expect("nonzero"),
        Arc::new(burst_clock.clone()),
    );
    let probe_key = AuthRateLimitKey::new(
        AuthRateLimitFlow::PasswordLogin,
        AuthRateLimitBucket::Principal,
        hash_oauth_state("probe-key"),
    );
    for i in 0..1_024usize {
        let k = AuthRateLimitKey::new(
            AuthRateLimitFlow::PasswordLogin,
            AuthRateLimitBucket::Principal,
            format!("expired-{i:04}"),
        );
        let t = burst_clock.now();
        runtime
            .block_on(burst_store.compare_exchange_auth_rate_limit_state(
                &k,
                None,
                AuthRateLimitSnapshot::new(
                    AuthRateLimitState::new(k.clone(), 1, t, t, t + time::Duration::seconds(10)),
                    Uuid::new_v4(),
                ),
            ))
            .expect("insert expired");
    }
    burst_clock.advance_seconds(20);
    run_bench(
        "rate_limit/memory_find_with_expired_backlog",
        500,
        should_run,
        || {
            let res = runtime
                .block_on(burst_store.find_auth_rate_limit_state(black_box(&probe_key)))
                .expect("find");
            black_box(res);
        },
    );
}

#[derive(Default)]
struct BenchUserStore;

#[async_trait::async_trait]
impl UserStore for BenchUserStore {
    async fn find_user_by_principal(&self, _principal: &str) -> AuthResult<Option<StoredUser>> {
        Ok(None)
    }

    async fn find_user_by_id(&self, _user_id: &str) -> AuthResult<Option<StoredUser>> {
        Ok(None)
    }
}

#[derive(Default)]
struct BenchRefreshStore;

#[async_trait::async_trait]
impl RefreshTokenStore for BenchRefreshStore {
    async fn insert_refresh_token(&self, _token: StoredRefreshToken) -> AuthResult<()> {
        Ok(())
    }

    async fn find_refresh_token_by_hash(
        &self,
        _token_hash: &str,
    ) -> AuthResult<Option<StoredRefreshToken>> {
        Ok(None)
    }

    async fn rotate_refresh_token(
        &self,
        _existing_id: Uuid,
        _replacement: StoredRefreshToken,
        _rotated_at: OffsetDateTime,
        _ip_address: Option<String>,
        _user_agent: Option<String>,
    ) -> AuthResult<bool> {
        Ok(true)
    }

    async fn revoke_refresh_token(
        &self,
        _token_id: Uuid,
        _revoked_at: OffsetDateTime,
        _replaced_by_id: Option<Uuid>,
        _reason: RefreshTokenRevocationReason,
    ) -> AuthResult<()> {
        Ok(())
    }

    async fn revoke_refresh_token_family(
        &self,
        _session_family_id: Uuid,
        _revoked_at: OffsetDateTime,
        _reason: RefreshTokenRevocationReason,
    ) -> AuthResult<()> {
        Ok(())
    }

    async fn revoke_refresh_tokens_for_user(
        &self,
        _user_id: &str,
        _revoked_at: OffsetDateTime,
        _reason: RefreshTokenRevocationReason,
    ) -> AuthResult<u64> {
        Ok(0)
    }
}
