//! Regression tests for AuthService core bugfixes (issue #60):
//! - `prepare_rotation` user-identity guard via `load_enabled_user`
//! - rate-limit refund across the lockout threshold restoring backoff
//! - `login()` client IP pre-check, post-Argon2 re-read settlement, and per-CAS clock reads
//! - IPv6 canonicalization and blank-principal / blank-user_id rejection
//! - atomic `replace_password_reset_token`, expiry re-check, and burst reservation
//! - `issue_tokens_only` `exp == iat` clamp, whole-second `expires_at`, and `issue_access_token_only` assurance validation
//! - TOTP `div_euclid`, upfront length check, and constant-time full-window matching
//! - purpose-token validation order and case-insensitive reserved claims including `scope`

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use data_encoding::BASE32_NOPAD;
use serde_json::json;
use time::{Duration, OffsetDateTime};
use tokio::sync::Barrier;
use uuid::Uuid;

use super::{
    MemoryLoginChallengeStore, MemoryPasswordResetStore, MemoryRefreshTokenStore, MemoryUserStore,
    TEST_HS256_SECRET, metadata, stored_user, test_auth_service,
};
use crate::AuthResult;
use crate::util::{generate_totp_value_for_step, totp_step};
use crate::*;

fn client_ip(ip: &str) -> ClientMetadata {
    ClientMetadata {
        ip_address: Some(ip.to_string()),
        user_agent: Some("hardening-test".to_string()),
    }
}

fn lockout_with_backoff_policy() -> AuthRateLimitPolicy {
    AuthRateLimitPolicy {
        enabled: true,
        window: Duration::minutes(15),
        backoff_after_attempts: 2,
        max_attempts_before_lockout: 3,
        base_backoff: Duration::seconds(10),
        max_backoff: Duration::seconds(60),
        lockout_duration: Duration::minutes(5),
        state_ttl: Duration::hours(1),
    }
}

fn service_with_rate_store<U, S>(
    users: U,
    refresh: MemoryRefreshTokenStore,
    rate_store: Arc<S>,
    clock: Arc<FixedClock>,
    policy: AuthRateLimitPolicy,
) -> AuthService<U, MemoryRefreshTokenStore>
where
    U: UserStore + 'static,
    S: AuthRateLimitStore + 'static,
{
    let mut config = AuthConfig::new(TEST_HS256_SECRET);
    config.rate_limits.credential = policy.clone();
    config.rate_limits.request = policy;
    AuthService::new_with_rate_limit_store_and_clock(
        config,
        Arc::new(users),
        Arc::new(refresh),
        rate_store,
        clock.clone(),
    )
    .unwrap()
    .with_clock(clock)
}

// 1. prepare_rotation user-identity guard

#[tokio::test]
async fn prepare_rotation_rejects_mismatched_user_id_from_store() {
    let users = MemoryUserStore::default();
    let refresh = MemoryRefreshTokenStore::default();
    let auth = test_auth_service(users.clone(), refresh.clone());
    users.insert(stored_user(
        &auth,
        "user-1",
        "alice@example.com",
        "password123",
    ));

    let payload = auth
        .login("alice@example.com", "password123", metadata())
        .await
        .unwrap();
    users.corrupt_returned_id("user-1");

    let err = auth
        .refresh(&payload.refresh_token, metadata())
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::AuthServiceUnavailable));
    assert_eq!(
        *refresh.rotations.lock().unwrap(),
        0,
        "mismatched user must not rotate the refresh token"
    );
}

// 2. Rate-limit refund across lockout threshold

#[tokio::test]
async fn rate_limit_refund_across_lockout_restores_backoff_and_expiry() {
    let start = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let clock = Arc::new(FixedClock::new(start));
    let rate_store = Arc::new(MemoryAuthRateLimitStore::default());
    let mut policy = lockout_with_backoff_policy();
    // Make restored backoff (95 + 90 = 185) exceed window (120), lockout (10), and state_ttl (10)
    // to verify both backoff restoration and expires_at extension.
    policy.base_backoff = Duration::seconds(90);
    policy.max_backoff = Duration::seconds(180);
    policy.lockout_duration = Duration::seconds(10);
    policy.state_ttl = Duration::seconds(10);
    policy.window = Duration::seconds(120);

    let auth = service_with_rate_store(
        MemoryUserStore::default(),
        MemoryRefreshTokenStore::default(),
        rate_store.clone(),
        clock.clone(),
        policy.clone(),
    );

    let key = auth
        .rate_limit_keys(
            AuthRateLimitFlow::TotpVerification,
            Some("user-refund"),
            &ClientMetadata::default(),
        )
        .pop()
        .unwrap();

    // Reserve attempt #1 and #2 concurrently, then attempt #3 hits lockout.
    let res1 = auth
        .reserve_rate_limit_attempt(&policy, std::slice::from_ref(&key))
        .await
        .unwrap();
    let res2 = auth
        .reserve_rate_limit_attempt(&policy, std::slice::from_ref(&key))
        .await
        .unwrap();
    // Advance clock past backoff so attempt #3 is admitted and locks the bucket.
    clock.advance_seconds(95);
    let _res3 = auth
        .reserve_rate_limit_attempt(&policy, std::slice::from_ref(&key))
        .await
        .unwrap();

    let locked_state = rate_store.get(&key).unwrap();
    assert_eq!(locked_state.attempts, 3);
    assert!(locked_state.locked_until.is_some());
    assert!(locked_state.backoff_until.is_none());

    // Refunding attempt #2 drops attempts from 3 -> 2 (below lockout, at backoff threshold).
    auth.refund_rate_limit_reservation(&policy, res2)
        .await
        .unwrap();
    let refunded = rate_store.get(&key).unwrap();
    assert_eq!(refunded.attempts, 2);
    assert!(refunded.locked_until.is_none());
    let expected_backoff = refunded.last_attempt_at + Duration::seconds(90);
    assert_eq!(refunded.backoff_until, Some(expected_backoff));
    assert!(
        refunded.expires_at >= expected_backoff,
        "expires_at must cover restored backoff_until"
    );

    // An immediate next attempt must be throttled by the restored backoff.
    let err = match auth
        .reserve_rate_limit_attempt(&policy, std::slice::from_ref(&key))
        .await
    {
        Err(err) => err,
        Ok(_) => panic!("expected AuthThrottled after refund restoring backoff"),
    };
    assert!(matches!(err, AuthError::AuthThrottled { .. }));

    // Refunding attempt #1 drops attempts from 2 -> 1 (below backoff_after_attempts): clears backoff.
    auth.refund_rate_limit_reservation(&policy, res1)
        .await
        .unwrap();
    let cleared = rate_store.get(&key).unwrap();
    assert_eq!(cleared.attempts, 1);
    assert!(cleared.locked_until.is_none());
    assert!(cleared.backoff_until.is_none());
}

// 3. login() client IP pre-check, post-Argon2 re-read settlement, and per-CAS clock

struct CountingUserStore {
    inner: MemoryUserStore,
    principal_lookups: AtomicUsize,
}

#[async_trait]
impl UserStore for CountingUserStore {
    async fn find_user_by_principal(&self, principal: &str) -> AuthResult<Option<StoredUser>> {
        self.principal_lookups.fetch_add(1, Ordering::SeqCst);
        self.inner.find_user_by_principal(principal).await
    }

    async fn find_user_by_id(&self, user_id: &str) -> AuthResult<Option<StoredUser>> {
        self.inner.find_user_by_id(user_id).await
    }
}

#[tokio::test]
async fn login_rejects_locked_and_throttled_client_before_querying_user_store() {
    let clock = Arc::new(FixedClock::new(
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    ));
    let rate_store = Arc::new(MemoryAuthRateLimitStore::default());
    let inner = MemoryUserStore::default();
    let users = CountingUserStore {
        inner: inner.clone(),
        principal_lookups: AtomicUsize::new(0),
    };
    let auth = service_with_rate_store(
        users,
        MemoryRefreshTokenStore::default(),
        rate_store,
        clock.clone(),
        lockout_with_backoff_policy(),
    );
    inner.insert(StoredUser {
        id: "user-1".to_string(),
        principal: "alice@example.com".to_string(),
        password_hash: auth.hash_password("password123").unwrap(),
        roles: vec!["member".to_string()],
        scopes: vec![],
        disabled: false,
    });

    // Two failures trigger backoff on both principal and client IP.
    for _ in 0..2 {
        assert!(matches!(
            auth.login("alice@example.com", "wrong", client_ip("198.51.100.10"))
                .await,
            Err(AuthError::InvalidCredentials)
        ));
    }
    assert_eq!(auth.user_store.principal_lookups.load(Ordering::SeqCst), 2);

    // Throttled IP must not touch user_store.
    assert!(matches!(
        auth.login("other@example.com", "wrong", client_ip("198.51.100.10"))
            .await,
        Err(AuthError::AuthThrottled { .. })
    ));
    assert_eq!(auth.user_store.principal_lookups.load(Ordering::SeqCst), 2);

    // Advance past backoff, fail a 3rd time to lock the IP.
    clock.advance_seconds(11);
    assert!(matches!(
        auth.login("alice@example.com", "wrong", client_ip("198.51.100.10"))
            .await,
        Err(AuthError::InvalidCredentials)
    ));
    assert_eq!(auth.user_store.principal_lookups.load(Ordering::SeqCst), 3);

    // Locked IP must not touch user_store.
    assert!(matches!(
        auth.login("victim@example.com", "wrong", client_ip("198.51.100.10"))
            .await,
        Err(AuthError::AuthLocked { .. })
    ));
    assert_eq!(auth.user_store.principal_lookups.load(Ordering::SeqCst), 3);
}

#[derive(Clone, Copy)]
enum PostArgon2Mutation {
    Deleted,
    Disabled,
    PasswordChanged,
    MismatchedId,
}

struct MutatingOnRereadUserStore {
    initial: StoredUser,
    mutation: PostArgon2Mutation,
    replacement_hash: String,
}

#[async_trait]
impl UserStore for MutatingOnRereadUserStore {
    async fn find_user_by_principal(&self, principal: &str) -> AuthResult<Option<StoredUser>> {
        if principal == self.initial.principal {
            Ok(Some(self.initial.clone()))
        } else {
            Ok(None)
        }
    }

    async fn find_user_by_id(&self, _user_id: &str) -> AuthResult<Option<StoredUser>> {
        match self.mutation {
            PostArgon2Mutation::Deleted => Ok(None),
            PostArgon2Mutation::Disabled => {
                let mut user = self.initial.clone();
                user.disabled = true;
                Ok(Some(user))
            }
            PostArgon2Mutation::PasswordChanged => {
                let mut user = self.initial.clone();
                user.password_hash = self.replacement_hash.clone();
                Ok(Some(user))
            }
            PostArgon2Mutation::MismatchedId => {
                let mut user = self.initial.clone();
                user.id = "other-user".to_string();
                Ok(Some(user))
            }
        }
    }
}

#[tokio::test]
async fn login_settles_rate_limit_only_after_post_argon2_user_reread() {
    for mutation in [
        PostArgon2Mutation::Deleted,
        PostArgon2Mutation::Disabled,
        PostArgon2Mutation::PasswordChanged,
        PostArgon2Mutation::MismatchedId,
    ] {
        let clock = Arc::new(FixedClock::new(
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        ));
        let rate_store = Arc::new(MemoryAuthRateLimitStore::default());
        let mut policy = lockout_with_backoff_policy();
        policy.backoff_after_attempts = 10;
        policy.max_attempts_before_lockout = 20;

        let helper = test_auth_service(
            MemoryUserStore::default(),
            MemoryRefreshTokenStore::default(),
        );
        let initial = stored_user(&helper, "user-reread", "alice@example.com", "password123");
        let replacement_hash = helper.hash_password("different-password").unwrap();

        let auth = service_with_rate_store(
            MutatingOnRereadUserStore {
                initial: initial.clone(),
                mutation,
                replacement_hash,
            },
            MemoryRefreshTokenStore::default(),
            rate_store.clone(),
            clock,
            policy,
        );

        // Seed one prior failure so we can verify whether the bucket was cleared, incremented, or refunded.
        assert!(matches!(
            auth.login("alice@example.com", "wrong", client_ip("198.51.100.20"))
                .await,
            Err(AuthError::InvalidCredentials)
        ));

        let err = auth
            .login(
                "alice@example.com",
                "password123",
                client_ip("198.51.100.20"),
            )
            .await
            .unwrap_err();
        let keys = auth.password_login_rate_limit_keys(
            "alice@example.com",
            Some(&initial.id),
            &client_ip("198.51.100.20"),
        );
        let principal_attempts = rate_store.get(&keys[0]).map(|s| s.attempts);
        let client_attempts = rate_store.get(&keys[1]).map(|s| s.attempts);

        match mutation {
            PostArgon2Mutation::Deleted | PostArgon2Mutation::PasswordChanged => {
                assert!(matches!(err, AuthError::InvalidCredentials));
                assert_eq!(principal_attempts, Some(2));
                assert_eq!(client_attempts, Some(2));
            }
            PostArgon2Mutation::Disabled => {
                assert!(matches!(err, AuthError::UserDisabled));
                assert_eq!(principal_attempts, Some(2));
                assert_eq!(client_attempts, Some(2));
            }
            PostArgon2Mutation::MismatchedId => {
                assert!(matches!(err, AuthError::AuthServiceUnavailable));
                assert_eq!(
                    principal_attempts,
                    Some(1),
                    "store mismatch must refund the reservation without erasing prior failures"
                );
                assert_eq!(client_attempts, Some(1));
            }
        }
    }
}

struct ClockAdvancingCasStore {
    inner: MemoryAuthRateLimitStore,
    clock: Arc<FixedClock>,
    advance_seconds: i64,
    failed_once: AtomicBool,
}

#[async_trait]
impl AuthRateLimitStore for ClockAdvancingCasStore {
    async fn find_auth_rate_limit_state(
        &self,
        key: &AuthRateLimitKey,
    ) -> AuthResult<Option<AuthRateLimitSnapshot>> {
        self.inner.find_auth_rate_limit_state(key).await
    }

    async fn compare_exchange_auth_rate_limit_state(
        &self,
        key: &AuthRateLimitKey,
        expected_revision: Option<Uuid>,
        replacement: AuthRateLimitSnapshot,
    ) -> AuthResult<bool> {
        if !self.failed_once.swap(true, Ordering::SeqCst) {
            self.clock.advance_seconds(self.advance_seconds);
            return Ok(false);
        }
        self.inner
            .compare_exchange_auth_rate_limit_state(key, expected_revision, replacement)
            .await
    }

    async fn clear_auth_rate_limit_state(
        &self,
        key: &AuthRateLimitKey,
        expected_revision: Option<Uuid>,
    ) -> AuthResult<bool> {
        self.inner
            .clear_auth_rate_limit_state(key, expected_revision)
            .await
    }
}

#[tokio::test]
async fn rate_limit_record_rereads_clock_on_cas_retry() {
    let start = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let clock = Arc::new(FixedClock::new(start));
    let store = Arc::new(ClockAdvancingCasStore {
        inner: MemoryAuthRateLimitStore::default(),
        clock: clock.clone(),
        advance_seconds: 42,
        failed_once: AtomicBool::new(false),
    });
    let auth = service_with_rate_store(
        MemoryUserStore::default(),
        MemoryRefreshTokenStore::default(),
        store.clone(),
        clock,
        lockout_with_backoff_policy(),
    );

    assert!(
        auth.should_process_password_reset_request("alice@example.com", ClientMetadata::default())
            .await
            .unwrap()
    );

    let key = auth
        .rate_limit_keys(
            AuthRateLimitFlow::PasswordResetRequest,
            Some("alice@example.com"),
            &ClientMetadata::default(),
        )
        .pop()
        .unwrap();
    let state = store.inner.get(&key).unwrap();
    assert_eq!(state.last_attempt_at, start + Duration::seconds(42));
    assert_eq!(state.first_attempt_at, start + Duration::seconds(42));
}

// 4. IPv6 canonicalization & blank-principal rejection

#[tokio::test]
async fn ipv6_and_ipv4_mapped_variants_share_canonical_client_bucket() {
    let clock = Arc::new(FixedClock::new(
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    ));
    let rate_store = Arc::new(MemoryAuthRateLimitStore::default());
    let auth = service_with_rate_store(
        MemoryUserStore::default(),
        MemoryRefreshTokenStore::default(),
        rate_store,
        clock,
        lockout_with_backoff_policy(),
    );

    // Different textual forms of the same IPv6 address must share one bucket.
    let v6_a = auth.rate_limit_keys(
        AuthRateLimitFlow::PasswordLogin,
        None,
        &client_ip("2001:db8::1"),
    );
    for variant in [
        "2001:DB8::1",
        "2001:0db8::0001",
        "2001:0db8:0:0:0:0:0:1",
        "  2001:DB8:0000::1  ",
    ] {
        let keys =
            auth.rate_limit_keys(AuthRateLimitFlow::PasswordLogin, None, &client_ip(variant));
        assert_eq!(keys, v6_a, "variant {variant} must match canonical IPv6");
    }

    // IPv4-mapped IPv6 forms must map to the IPv4 bucket.
    let v4 = auth.rate_limit_keys(
        AuthRateLimitFlow::PasswordLogin,
        None,
        &client_ip("192.0.2.1"),
    );
    for variant in [
        "::ffff:192.0.2.1",
        "::FFFF:192.0.2.1",
        "0:0:0:0:0:ffff:c000:0201",
    ] {
        let keys =
            auth.rate_limit_keys(AuthRateLimitFlow::PasswordLogin, None, &client_ip(variant));
        assert_eq!(
            keys, v4,
            "IPv4-mapped variant {variant} must match IPv4 bucket"
        );
    }

    // Non-IP opaque client identifiers fall back to trimmed ASCII lowercase.
    assert_eq!(
        auth.rate_limit_keys(
            AuthRateLimitFlow::PasswordLogin,
            None,
            &client_ip("  Proxy-Client-A ")
        ),
        auth.rate_limit_keys(
            AuthRateLimitFlow::PasswordLogin,
            None,
            &client_ip("proxy-client-a")
        )
    );

    // End-to-end: failures across IPv6 representations trigger throttling on the shared bucket.
    assert!(matches!(
        auth.login("u1@example.com", "wrong", client_ip("2001:db8::1"))
            .await,
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        auth.login("u2@example.com", "wrong", client_ip("2001:DB8:0:0::0001"))
            .await,
        Err(AuthError::InvalidCredentials)
    ));
    assert!(matches!(
        auth.login("u3@example.com", "wrong", client_ip("2001:0db8::1"))
            .await,
        Err(AuthError::AuthThrottled { .. })
    ));
}

#[tokio::test]
async fn blank_principals_and_user_ids_are_rejected_consistently() {
    let users = CountingUserStore {
        inner: MemoryUserStore::default(),
        principal_lookups: AtomicUsize::new(0),
    };
    let refresh = MemoryRefreshTokenStore::default();
    let clock = Arc::new(FixedClock::new(
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    ));
    let auth = service_with_rate_store(
        users,
        refresh.clone(),
        Arc::new(MemoryAuthRateLimitStore::default()),
        clock,
        lockout_with_backoff_policy(),
    );
    let challenge_store = MemoryLoginChallengeStore::default();
    let reset_store = MemoryPasswordResetStore::default();
    let secret = BASE32_NOPAD.encode(b"12345678901234567890");
    let now = OffsetDateTime::from_unix_timestamp(59).unwrap();

    for blank in ["", " ", "\t\n"] {
        // login: InvalidCredentials, zero DB lookups, zero Argon2 work
        assert!(matches!(
            auth.login(blank, "password", client_ip("198.51.100.30"))
                .await,
            Err(AuthError::InvalidCredentials)
        ));
        assert_eq!(auth.user_store.principal_lookups.load(Ordering::SeqCst), 0);
        assert!(auth.password_work.lock().unwrap().is_empty());

        // should_process_*_request: Ok(false)
        assert!(
            !auth
                .should_process_password_reset_request(blank, client_ip("198.51.100.30"))
                .await
                .unwrap()
        );
        assert!(
            !auth
                .should_process_login_code_request(blank, client_ip("198.51.100.30"))
                .await
                .unwrap()
        );

        // create_login_challenge: InvalidConfiguration, zero Argon2 work, nothing stored
        assert!(matches!(
            auth.create_login_challenge(&challenge_store, blank, Default::default())
                .await,
            Err(AuthError::InvalidConfiguration(_))
        ));
        assert!(auth.password_work.lock().unwrap().is_empty());
        assert!(challenge_store.challenges.lock().unwrap().is_empty());

        // verify_totp with principal & replay variant: InvalidConfiguration
        assert!(matches!(
            auth.verify_totp(
                TotpVerificationRequest::new(&secret, "94287082", now)
                    .with_options(
                        TotpOptions::new()
                            .with_digits(8)
                            .with_period_seconds(30)
                            .with_allowed_skew(0),
                    )
                    .with_principal(blank)
                    .with_client_metadata(client_ip("198.51.100.30")),
            )
            .await,
            Err(AuthError::InvalidConfiguration(_))
        ));

        struct NoopTotpReplayStore;
        #[async_trait]
        impl TotpReplayStore for NoopTotpReplayStore {
            async fn consume_totp_step(
                &self,
                _: &str,
                _: Option<&str>,
                _: i64,
                _: OffsetDateTime,
            ) -> AuthResult<bool> {
                panic!("blank principal must fail before replay store");
            }
        }
        assert!(matches!(
            auth.verify_totp(
                TotpVerificationRequest::new(&secret, "94287082", now)
                    .with_options(
                        TotpOptions::new()
                            .with_digits(8)
                            .with_period_seconds(30)
                            .with_allowed_skew(0),
                    )
                    .with_principal(blank)
                    .with_replay_store(&NoopTotpReplayStore)
                    .with_client_metadata(client_ip("198.51.100.30")),
            )
            .await,
            Err(AuthError::InvalidConfiguration(_))
        ));

        // issue_session: InvalidConfiguration, no refresh row
        assert!(matches!(
            auth.issue_session(SessionIssueRequest::for_session_context(
                blank,
                SessionContext::default(),
            ))
            .await,
            Err(AuthError::InvalidConfiguration(_))
        ));
        assert!(refresh.tokens_by_id.lock().unwrap().is_empty());

        // issue_password_reset_token_with_store: InvalidConfiguration
        assert!(matches!(
            auth.issue_password_reset_token_with_store(&reset_store, blank, Duration::hours(1))
                .await,
            Err(AuthError::InvalidConfiguration(_))
        ));
    }
}

// 5. Concurrent password-reset issuance & consume hardening

#[tokio::test]
async fn concurrent_password_reset_issuance_leaves_exactly_one_live_token() {
    const TASKS: usize = 16;
    let mut config = AuthConfig::new(TEST_HS256_SECRET);
    config.rate_limits.credential = AuthRateLimitPolicy::disabled();
    let auth = Arc::new(
        AuthService::new(
            config,
            Arc::new(MemoryUserStore::default()),
            Arc::new(MemoryRefreshTokenStore::default()),
        )
        .unwrap(),
    );
    let store = Arc::new(MemoryPasswordResetStore::default());
    let barrier = Arc::new(Barrier::new(TASKS));

    let mut handles = Vec::with_capacity(TASKS);
    for _ in 0..TASKS {
        let auth = auth.clone();
        let store = store.clone();
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            auth.issue_password_reset_token_with_store(store.as_ref(), "user-1", Duration::hours(1))
                .await
                .unwrap()
        }));
    }

    let mut issued = Vec::with_capacity(TASKS);
    for handle in handles {
        issued.push(handle.await.unwrap());
    }

    let mut consumed = 0;
    let mut replayed = 0;
    for token in issued {
        match auth
            .consume_password_reset_token(store.as_ref(), &token.token)
            .await
        {
            Ok(_) => consumed += 1,
            Err(AuthError::PasswordResetTokenReplayed) => replayed += 1,
            Err(other) => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(
        consumed, 1,
        "exactly one concurrently issued reset token must remain live"
    );
    assert_eq!(replayed, TASKS - 1);
}

#[tokio::test]
async fn password_reset_consume_rechecks_expiry_before_calling_store() {
    struct ExpiryTriggerRateStore {
        inner: MemoryAuthRateLimitStore,
        clock: Arc<FixedClock>,
        advance_on_cas: AtomicBool,
    }
    #[async_trait]
    impl AuthRateLimitStore for ExpiryTriggerRateStore {
        async fn find_auth_rate_limit_state(
            &self,
            key: &AuthRateLimitKey,
        ) -> AuthResult<Option<AuthRateLimitSnapshot>> {
            self.inner.find_auth_rate_limit_state(key).await
        }
        async fn compare_exchange_auth_rate_limit_state(
            &self,
            key: &AuthRateLimitKey,
            expected_revision: Option<Uuid>,
            replacement: AuthRateLimitSnapshot,
        ) -> AuthResult<bool> {
            let applied = self
                .inner
                .compare_exchange_auth_rate_limit_state(key, expected_revision, replacement)
                .await?;
            if applied && self.advance_on_cas.swap(false, Ordering::SeqCst) {
                self.clock.advance_seconds(600);
            }
            Ok(applied)
        }
        async fn clear_auth_rate_limit_state(
            &self,
            key: &AuthRateLimitKey,
            expected_revision: Option<Uuid>,
        ) -> AuthResult<bool> {
            self.inner
                .clear_auth_rate_limit_state(key, expected_revision)
                .await
        }
    }

    struct CountingResetStore {
        inner: MemoryPasswordResetStore,
        consume_calls: AtomicUsize,
    }
    #[async_trait]
    impl PasswordResetTokenStore for CountingResetStore {
        async fn replace_password_reset_token(
            &self,
            token_id: Uuid,
            user_id: &str,
            expires_at: OffsetDateTime,
            issued_at: OffsetDateTime,
        ) -> AuthResult<u64> {
            self.inner
                .replace_password_reset_token(token_id, user_id, expires_at, issued_at)
                .await
        }
        async fn consume_password_reset_token(
            &self,
            token_id: Uuid,
            consumed_at: OffsetDateTime,
        ) -> AuthResult<bool> {
            self.consume_calls.fetch_add(1, Ordering::SeqCst);
            self.inner
                .consume_password_reset_token(token_id, consumed_at)
                .await
        }
        async fn invalidate_password_reset_tokens_for_user(
            &self,
            user_id: &str,
            keep_token_id: Option<Uuid>,
            invalidated_at: OffsetDateTime,
        ) -> AuthResult<u64> {
            self.inner
                .invalidate_password_reset_tokens_for_user(user_id, keep_token_id, invalidated_at)
                .await
        }
    }

    let start = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let clock = Arc::new(FixedClock::new(start));
    let rate_store = Arc::new(ExpiryTriggerRateStore {
        inner: MemoryAuthRateLimitStore::default(),
        clock: clock.clone(),
        advance_on_cas: AtomicBool::new(true),
    });
    let auth = service_with_rate_store(
        MemoryUserStore::default(),
        MemoryRefreshTokenStore::default(),
        rate_store,
        clock,
        lockout_with_backoff_policy(),
    );
    let reset_store = CountingResetStore {
        inner: MemoryPasswordResetStore::default(),
        consume_calls: AtomicUsize::new(0),
    };
    let issued = auth
        .issue_password_reset_token_with_store(&reset_store, "user-1", Duration::minutes(5))
        .await
        .unwrap();

    // JWT passes initial decode, then clock advances past expiry during rate-limit reservation.
    let err = auth
        .consume_password_reset_token_with_metadata(
            &reset_store,
            &issued.token,
            client_ip("198.51.100.40"),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::PasswordResetTokenExpired));
    assert_eq!(
        reset_store.consume_calls.load(Ordering::SeqCst),
        0,
        "expired token must not reach consume_password_reset_token"
    );
}

#[tokio::test]
async fn concurrent_password_reset_consume_burst_respects_lockout_budget() {
    const BURST: usize = 16;

    struct YieldingRateStore(MemoryAuthRateLimitStore);
    #[async_trait]
    impl AuthRateLimitStore for YieldingRateStore {
        async fn find_auth_rate_limit_state(
            &self,
            key: &AuthRateLimitKey,
        ) -> AuthResult<Option<AuthRateLimitSnapshot>> {
            tokio::task::yield_now().await;
            self.0.find_auth_rate_limit_state(key).await
        }
        async fn compare_exchange_auth_rate_limit_state(
            &self,
            key: &AuthRateLimitKey,
            expected_revision: Option<Uuid>,
            replacement: AuthRateLimitSnapshot,
        ) -> AuthResult<bool> {
            tokio::task::yield_now().await;
            self.0
                .compare_exchange_auth_rate_limit_state(key, expected_revision, replacement)
                .await
        }
        async fn clear_auth_rate_limit_state(
            &self,
            key: &AuthRateLimitKey,
            expected_revision: Option<Uuid>,
        ) -> AuthResult<bool> {
            self.0
                .clear_auth_rate_limit_state(key, expected_revision)
                .await
        }
    }

    let clock = Arc::new(FixedClock::new(
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    ));
    let mut policy = lockout_with_backoff_policy();
    policy.backoff_after_attempts = 3;
    policy.max_attempts_before_lockout = 3;
    let auth = Arc::new(service_with_rate_store(
        MemoryUserStore::default(),
        MemoryRefreshTokenStore::default(),
        Arc::new(YieldingRateStore(MemoryAuthRateLimitStore::default())),
        clock,
        policy,
    ));
    let store = Arc::new(MemoryPasswordResetStore::default());
    let issued = auth
        .issue_password_reset_token_with_store(store.as_ref(), "user-burst", Duration::hours(1))
        .await
        .unwrap();
    // Consume once so every burst call is a replay attempt.
    auth.consume_password_reset_token(store.as_ref(), &issued.token)
        .await
        .unwrap();

    let barrier = Arc::new(Barrier::new(BURST));
    let mut handles = Vec::with_capacity(BURST);
    for _ in 0..BURST {
        let auth = auth.clone();
        let store = store.clone();
        let token = issued.token.clone();
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            auth.consume_password_reset_token_with_metadata(
                store.as_ref(),
                &token,
                ClientMetadata::default(),
            )
            .await
        }));
    }

    let mut replayed = 0;
    let mut locked = 0;
    for handle in handles {
        match handle.await.unwrap().unwrap_err() {
            AuthError::PasswordResetTokenReplayed => replayed += 1,
            AuthError::AuthLocked { .. } => locked += 1,
            other => panic!("unexpected burst error: {other:?}"),
        }
    }
    assert_eq!(
        replayed, 3,
        "at most max_attempts_before_lockout replay attempts may be admitted"
    );
    assert_eq!(locked, BURST - 3);
}

// 6. issue_tokens_only exp==iat clamp, whole-second expires_at, and issue_access_token_only assurance

#[tokio::test]
async fn issue_tokens_only_refuses_subsecond_remaining_session_deadline() {
    let base = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let deadline = base + Duration::milliseconds(500);
    let clock = Arc::new(FixedClock::new(base));

    let users = MemoryUserStore::default();
    let refresh = MemoryRefreshTokenStore::default();
    let mut config = AuthConfig::new(TEST_HS256_SECRET);
    config.max_session_lifetime = Some(Duration::hours(1));
    let auth = AuthService::new(config, Arc::new(users.clone()), Arc::new(refresh.clone()))
        .unwrap()
        .with_session_clock(clock.clone());
    users.insert(stored_user(
        &auth,
        "user-1",
        "alice@example.com",
        "password123",
    ));

    let initial = auth
        .login("alice@example.com", "password123", metadata())
        .await
        .unwrap();
    // Force session_expires_at to 500ms into the same second as `now`.
    let token_hash = crate::util::hash_refresh_token(&initial.refresh_token);
    let stored_id = refresh.get_by_hash(&token_hash).unwrap().id;
    refresh
        .tokens_by_id
        .lock()
        .unwrap()
        .get_mut(&stored_id)
        .unwrap()
        .session_expires_at = Some(deadline);
    clock.set(base + Duration::milliseconds(100));

    let err = auth
        .refresh(&initial.refresh_token, metadata())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AuthError::RefreshTokenExpired),
        "must not emit an exp == iat JWT when < 1s remains: got {err:?}"
    );
}

#[tokio::test]
async fn access_token_expires_at_matches_whole_second_jwt_claim() {
    let now =
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap() + Duration::milliseconds(750);
    let clock = Arc::new(FixedClock::new(now));
    let users = MemoryUserStore::default();
    let auth = AuthService::new(
        AuthConfig::new(TEST_HS256_SECRET),
        Arc::new(users.clone()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .unwrap()
    .with_session_clock(clock);
    users.insert(stored_user(
        &auth,
        "user-1",
        "alice@example.com",
        "password123",
    ));

    let payload = auth
        .login("alice@example.com", "password123", metadata())
        .await
        .unwrap();
    assert_eq!(payload.access_token_expires_at.nanosecond(), 0);
    assert_eq!(
        payload.user.token_claims.expires_at,
        Some(payload.access_token_expires_at)
    );

    let grant = auth
        .issue_access_token_only(AccessTokenOnlyRequest::new(
            "user-1",
            vec!["member".into()],
            vec!["read".into()],
            SessionContext::default(),
        ))
        .unwrap();
    assert_eq!(grant.access_token_expires_at.nanosecond(), 0);
    assert_eq!(
        grant.user.token_claims.expires_at,
        Some(grant.access_token_expires_at)
    );
}

#[tokio::test]
async fn issue_access_token_only_validates_and_reconciles_session_assurance() {
    let auth = test_auth_service(Default::default(), Default::default());
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();

    // Invalid (unnormalized) assurance must fail closed.
    let mut bad_session = SessionContext::for_auth_method(AuthMethod::Oidc);
    bad_session.assurance = Some(SessionAssurance {
        authenticated_at: now,
        methods: vec!["PWD".to_string()], // not lowercase-normalized
        acr: None,
        context: None,
        mfa: MfaAcceptance::Satisfied,
    });
    let err = auth
        .issue_access_token_only(AccessTokenOnlyRequest::new(
            "user-1",
            vec![],
            vec![],
            bad_session,
        ))
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidConfiguration(_)));

    // Valid assurance reconciles session.mfa and overrides top-level auth_time/amr/acr.
    let assurance = SessionAssurance::new(
        now,
        ["pwd", "otp"],
        Some("urn:example:loa:2".to_string()),
        Some("policy-ctx".to_string()),
        MfaAcceptance::Satisfied,
    )
    .unwrap();
    let mut session = SessionContext::for_auth_method(AuthMethod::Oidc);
    session.mfa.satisfied = false; // contradicts assurance
    session.assurance = Some(assurance);
    let mut request = AccessTokenOnlyRequest::new("user-1", vec![], vec![], session);
    request.auth_time = Some(12345);
    request.amr = Some(vec!["spoofed".to_string()]);
    request.acr = Some("spoofed-acr".to_string());

    let grant = auth.issue_access_token_only(request).unwrap();
    assert!(grant.user.session.mfa.satisfied);
    assert_eq!(
        grant.user.token_claims.auth_time,
        Some(now.unix_timestamp())
    );
    assert_eq!(
        grant.user.token_claims.amr,
        Some(vec!["pwd".to_string(), "otp".to_string()])
    );
    assert_eq!(
        grant.user.token_claims.acr.as_deref(),
        Some("urn:example:loa:2")
    );
    let decoded = auth.authenticate_access_token(&grant.access_token).unwrap();
    assert_eq!(decoded, grant.user);

    // Unsatisfied assurance forces session.mfa.satisfied = false even if caller set true.
    let unsatisfied =
        SessionAssurance::new(now, ["pwd"], None, None, MfaAcceptance::Unsatisfied).unwrap();
    let mut session = SessionContext::for_auth_method(AuthMethod::Password);
    session.mfa.satisfied = true;
    session.assurance = Some(unsatisfied);
    let mut request = AccessTokenOnlyRequest::new("user-1", vec![], vec![], session);
    request.acr = Some("should-be-cleared".to_string());

    let grant = auth.issue_access_token_only(request).unwrap();
    assert!(!grant.user.session.mfa.satisfied);
    assert_eq!(grant.user.token_claims.acr, None);
}

// 7. TOTP hardening & totp_step div_euclid

#[test]
fn totp_step_uses_euclidean_floor_for_pre_epoch_timestamps() {
    assert_eq!(
        totp_step(OffsetDateTime::from_unix_timestamp(-1).unwrap(), 30).unwrap(),
        -1
    );
    assert_eq!(
        totp_step(OffsetDateTime::from_unix_timestamp(-30).unwrap(), 30).unwrap(),
        -1
    );
    assert_eq!(
        totp_step(OffsetDateTime::from_unix_timestamp(-31).unwrap(), 30).unwrap(),
        -2
    );
    assert_eq!(
        totp_step(OffsetDateTime::from_unix_timestamp(0).unwrap(), 30).unwrap(),
        0
    );
    assert_eq!(
        totp_step(OffsetDateTime::from_unix_timestamp(29).unwrap(), 30).unwrap(),
        0
    );
    assert_eq!(
        totp_step(OffsetDateTime::from_unix_timestamp(30).unwrap(), 30).unwrap(),
        1
    );
}

#[tokio::test]
async fn totp_rejects_pre_epoch_zero_step_and_wrong_length_codes_and_matches_skew_steps() {
    let auth = test_auth_service(Default::default(), Default::default());
    let raw_secret = b"12345678901234567890";
    let base32_secret = BASE32_NOPAD.encode(raw_secret);
    let options = TotpOptions::new()
        .with_digits(8)
        .with_period_seconds(30)
        .with_allowed_skew(0);

    // Pre-epoch -1s maps to step -1, so step 0's code must NOT verify with skew = 0.
    let step0 = format!(
        "{:08}",
        generate_totp_value_for_step(raw_secret, 0, 8, TotpAlgorithm::Sha1).unwrap()
    );
    assert!(matches!(
        auth.verify_totp(
            TotpVerificationRequest::new(
                &base32_secret,
                &step0,
                OffsetDateTime::from_unix_timestamp(-1).unwrap(),
            )
            .with_options(options.clone()),
        )
        .await,
        Err(AuthError::InvalidTotpCode)
    ));

    // Wrong-length digit strings (including huge strings and missing leading zero) are rejected upfront.
    let now = OffsetDateTime::from_unix_timestamp(59).unwrap();
    let huge_digits = "1".repeat(100_000);
    for bad in ["", "9428708", "942870820", huge_digits.as_str()] {
        assert!(matches!(
            auth.verify_totp(
                TotpVerificationRequest::new(&base32_secret, bad, now)
                    .with_options(options.clone()),
            )
            .await,
            Err(AuthError::InvalidTotpCode)
        ));
    }

    // Skew window matches -1, 0, and +1 and records the exact matched step.
    #[derive(Default)]
    struct RecordingTotpStore(Mutex<Vec<i64>>);
    #[async_trait]
    impl TotpReplayStore for RecordingTotpStore {
        async fn consume_totp_step(
            &self,
            _: &str,
            _: Option<&str>,
            step: i64,
            _: OffsetDateTime,
        ) -> AuthResult<bool> {
            let mut steps = self.0.lock().unwrap();
            if steps.contains(&step) {
                return Ok(false);
            }
            steps.push(step);
            Ok(true)
        }
    }

    let store = RecordingTotpStore::default();
    let skew_options = TotpOptions::new()
        .with_digits(6)
        .with_period_seconds(30)
        .with_allowed_skew(1);
    let current_step = 10_i64;
    let check_time = OffsetDateTime::from_unix_timestamp(current_step * 30 + 5).unwrap();
    for offset in [-1_i64, 0, 1] {
        let target_step = current_step + offset;
        let code = format!(
            "{:06}",
            generate_totp_value_for_step(raw_secret, target_step as u64, 6, TotpAlgorithm::Sha1)
                .unwrap()
        );
        auth.verify_totp(
            TotpVerificationRequest::new(&base32_secret, &code, check_time)
                .with_options(skew_options.clone())
                .with_principal("user-skew")
                .with_factor_id("primary")
                .with_replay_store(&store),
        )
        .await
        .unwrap();
    }
    assert_eq!(*store.0.lock().unwrap(), vec![9, 10, 11]);
}

// 8. Purpose-token validation order & case-insensitive reserved claims

#[test]
fn purpose_token_validates_type_purpose_and_audience_before_expiry() {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let clock = Arc::new(FixedClock::new(now));
    let auth = AuthService::new(
        AuthConfig::new(TEST_HS256_SECRET),
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .unwrap()
    .with_session_clock(clock.clone());

    let issued = auth
        .issue_purpose_token(PurposeTokenIssueRequest::new(
            "user-1",
            "capture_upload",
            "capture-clients",
            Duration::minutes(5),
        ))
        .unwrap();

    // Advance past expiry.
    clock.advance_seconds(600);

    // Wrong purpose on an expired token must return InvalidPurposeToken, not PurposeTokenExpired.
    assert!(matches!(
        auth.authenticate_purpose_token(
            &issued.token,
            PurposeTokenValidation::new("wrong_purpose", "capture-clients"),
        ),
        Err(AuthError::InvalidPurposeToken)
    ));

    // Wrong audience on an expired token must return InvalidPurposeToken, not PurposeTokenExpired.
    assert!(matches!(
        auth.authenticate_purpose_token(
            &issued.token,
            PurposeTokenValidation::new("capture_upload", "wrong-audience"),
        ),
        Err(AuthError::InvalidPurposeToken)
    ));

    // Wrong typ on an expired token must return InvalidPurposeToken, not PurposeTokenExpired.
    let expired_wrong_typ = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &json!({
            "typ": "not_a_purpose_token",
            "jti": Uuid::new_v4().to_string(),
            "sub": "user-1",
            "purpose": "capture_upload",
            "iss": "agql-auth",
            "aud": "capture-clients",
            "iat": now.unix_timestamp(),
            "exp": now.unix_timestamp() + 60,
        }),
        &jsonwebtoken::EncodingKey::from_secret(TEST_HS256_SECRET.as_bytes()).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        auth.authenticate_purpose_token(
            &expired_wrong_typ,
            PurposeTokenValidation::new("capture_upload", "capture-clients"),
        ),
        Err(AuthError::InvalidPurposeToken)
    ));

    // Matching typ/purpose/audience on the expired token returns PurposeTokenExpired.
    assert!(matches!(
        auth.authenticate_purpose_token(
            &issued.token,
            PurposeTokenValidation::new("capture_upload", "capture-clients"),
        ),
        Err(AuthError::PurposeTokenExpired)
    ));
}

#[test]
fn purpose_token_reserved_claims_reject_scope_and_mixed_case() {
    let auth = test_auth_service(Default::default(), Default::default());
    for reserved in [
        "scope", "SCOPE", "Scope", "SCOPES", "JTI", "Sub", "TYP", "Purpose", "ISS", "Aud", "EXP",
        "Iat", "NBF", "Sid",
    ] {
        let request = PurposeTokenIssueRequest::new(
            "user-1",
            "capture_upload",
            "capture-clients",
            Duration::minutes(5),
        )
        .with_claim(reserved, json!("spoofed"));
        assert!(
            matches!(
                auth.issue_purpose_token(request),
                Err(AuthError::InvalidConfiguration(_))
            ),
            "reserved claim '{reserved}' must be rejected"
        );
    }
}
