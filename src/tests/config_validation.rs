use std::sync::Arc;

#[cfg(any(feature = "oidc", feature = "oauth2"))]
use serde_json::Value as JsonValue;
use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::jwt_signing::{RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, RSA_PUBLIC_KEY_B};
use super::{MemoryRefreshTokenStore, MemoryUserStore, TEST_HS256_SECRET};
use crate::*;
#[cfg(feature = "oidc")]
use crate::{MAX_OIDC_CACHE_TTL, MAX_OIDC_CLOCK_SKEW, MAX_OIDC_JWKS_FORCED_REFRESH_COOLDOWN};
use crate::{MAX_PREVIOUS_VERIFICATION_KEYS, MAX_RATE_LIMIT_DURATION};

#[cfg(feature = "oidc")]
fn base_oidc_config() -> OidcProviderConfig {
    OidcProviderConfig::new(
        "generic",
        "https://idp.example.invalid/.well-known/openid-configuration",
        "client-123",
        "https://app.example.invalid/auth/callback",
    )
}

#[test]
fn auth_config_validate_is_public_and_validates_subsecond_ttls() {
    let valid = AuthConfig::new(TEST_HS256_SECRET);
    assert!(valid.validate().is_ok());

    for subsecond in [
        Duration::nanoseconds(1),
        Duration::milliseconds(200),
        Duration::milliseconds(999),
    ] {
        let mut access = AuthConfig::new(TEST_HS256_SECRET);
        access.access_token_ttl = subsecond;
        assert!(matches!(
            access.validate(),
            Err(AuthError::InvalidConfiguration(_))
        ));

        let mut max_access = AuthConfig::new(TEST_HS256_SECRET);
        max_access.access_token_ttl = subsecond;
        max_access.max_access_token_ttl = subsecond;
        assert!(matches!(
            max_access.validate(),
            Err(AuthError::InvalidConfiguration(_))
        ));

        let mut delegation = AuthConfig::new(TEST_HS256_SECRET);
        delegation.max_session_bound_delegation_ttl = subsecond;
        assert!(matches!(
            delegation.validate(),
            Err(AuthError::InvalidConfiguration(_))
        ));

        let mut session = AuthConfig::new(TEST_HS256_SECRET);
        session.max_session_lifetime = Some(subsecond);
        assert!(matches!(
            session.validate(),
            Err(AuthError::InvalidConfiguration(_))
        ));
    }

    // Exactly 1 second is accepted across all four lifetimes.
    let mut one_sec = AuthConfig::new(TEST_HS256_SECRET);
    one_sec.access_token_ttl = Duration::seconds(1);
    one_sec.max_access_token_ttl = Duration::seconds(1);
    one_sec.max_session_bound_delegation_ttl = Duration::seconds(1);
    one_sec.max_session_lifetime = Some(Duration::seconds(1));
    assert!(one_sec.validate().is_ok());
}

#[test]
fn auth_config_validate_checks_signing_and_previous_verification_keys() {
    // HS256 secret shorter than 32 bytes.
    assert!(matches!(
        AuthConfig::new("too-short").validate(),
        Err(AuthError::InvalidConfiguration(_))
    ));

    // HS256 rejects previous_verification_keys.
    let hs256_with_prev =
        AuthConfig::new(TEST_HS256_SECRET).with_previous_verification_key("old", RSA_PUBLIC_KEY_B);
    assert!(matches!(
        hs256_with_prev.validate(),
        Err(AuthError::InvalidConfiguration(_))
    ));

    // Valid RS256 config with previous verification key.
    let valid_rs256 = AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "key-a")
        .with_previous_verification_key("key-b", RSA_PUBLIC_KEY_B);
    assert!(valid_rs256.validate().is_ok());

    // Empty RS256 key_id.
    assert!(matches!(
        AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "   ").validate(),
        Err(AuthError::InvalidConfiguration(_))
    ));

    // Invalid private key PEM.
    assert!(matches!(
        AuthConfig::with_rs256_pem("not-a-pem", RSA_PUBLIC_KEY_A, "key-a").validate(),
        Err(AuthError::InvalidConfiguration(_))
    ));

    // Invalid public key PEM.
    assert!(matches!(
        AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, "not-a-pem", "key-a").validate(),
        Err(AuthError::InvalidConfiguration(_))
    ));

    // Mismatched RS256 key pair.
    assert!(matches!(
        AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_B, "key-a").validate(),
        Err(AuthError::InvalidConfiguration(_))
    ));

    // Duplicate previous key id matching active key id.
    let dup_active = AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "key-a")
        .with_previous_verification_key("key-a", RSA_PUBLIC_KEY_B);
    assert!(matches!(
        dup_active.validate(),
        Err(AuthError::InvalidConfiguration(_))
    ));

    // Invalid previous verification key PEM.
    let bad_prev_pem = AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "key-a")
        .with_previous_verification_key("key-b", "not-a-pem");
    assert!(matches!(
        bad_prev_pem.validate(),
        Err(AuthError::InvalidConfiguration(_))
    ));

    // Exceeding MAX_PREVIOUS_VERIFICATION_KEYS.
    let mut too_many = AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "key-a");
    for i in 0..=MAX_PREVIOUS_VERIFICATION_KEYS {
        too_many = too_many.with_previous_verification_key(format!("prev-{i}"), RSA_PUBLIC_KEY_B);
    }
    assert!(matches!(
        too_many.validate(),
        Err(AuthError::InvalidConfiguration(_))
    ));
}

#[test]
fn auth_config_validate_at_detects_overflow_against_injected_time() {
    let config = AuthConfig::new(TEST_HS256_SECRET);
    assert!(config.validate_at(OffsetDateTime::UNIX_EPOCH).is_ok());

    let near_max = time::Date::from_calendar_date(9999, time::Month::December, 31)
        .unwrap()
        .with_hms(23, 59, 50)
        .unwrap()
        .assume_utc();
    assert!(matches!(
        config.validate_at(near_max),
        Err(AuthError::InvalidConfiguration(_))
    ));

    // Even with disabled rate limits, JWT/refresh TTL overflow against the injected clock fails.
    let mut no_rate_limits = AuthConfig::new(TEST_HS256_SECRET);
    no_rate_limits.rate_limits.credential = AuthRateLimitPolicy::disabled();
    no_rate_limits.rate_limits.request = AuthRateLimitPolicy::disabled();
    assert!(matches!(
        no_rate_limits.validate_at(near_max),
        Err(AuthError::InvalidConfiguration(_))
    ));

    // AuthService::new also rejects overflowing rate-limit durations at startup.
    let mut bad_rate_limit = AuthConfig::new(TEST_HS256_SECRET);
    bad_rate_limit.rate_limits.credential.window = Duration::MAX;
    let service = AuthService::new(
        bad_rate_limit,
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    );
    assert!(matches!(service, Err(AuthError::InvalidConfiguration(_))));
}

#[cfg(feature = "oidc")]
#[test]
fn oidc_config_enforces_clock_skew_and_cache_ttl_upper_bounds() {
    // clock_skew boundaries
    let mut config = base_oidc_config();
    config.clock_skew = Duration::ZERO;
    assert!(config.validate().is_ok());
    config.clock_skew = MAX_OIDC_CLOCK_SKEW;
    assert!(config.validate().is_ok());

    for bad_skew in [
        Duration::nanoseconds(-1),
        MAX_OIDC_CLOCK_SKEW + Duration::nanoseconds(1),
        Duration::days(365),
        Duration::MAX,
    ] {
        let mut config = base_oidc_config();
        config.clock_skew = bad_skew;
        assert!(
            matches!(config.validate(), Err(AuthError::InvalidConfiguration(_))),
            "expected clock_skew={bad_skew} to fail"
        );
    }

    // jwks_cache_ttl boundaries
    let mut config = base_oidc_config();
    config.jwks_cache_ttl = MAX_OIDC_CACHE_TTL;
    assert!(config.validate().is_ok());
    for bad_ttl in [
        Duration::ZERO,
        Duration::seconds(-1),
        MAX_OIDC_CACHE_TTL + Duration::seconds(1),
        Duration::MAX,
    ] {
        let mut config = base_oidc_config();
        config.jwks_cache_ttl = bad_ttl;
        assert!(
            matches!(config.validate(), Err(AuthError::InvalidConfiguration(_))),
            "expected jwks_cache_ttl={bad_ttl} to fail"
        );
    }

    // discovery_cache_ttl boundaries
    let mut config = base_oidc_config();
    config.discovery_cache_ttl = MAX_OIDC_CACHE_TTL;
    assert!(config.validate().is_ok());
    for bad_ttl in [
        Duration::ZERO,
        Duration::seconds(-1),
        MAX_OIDC_CACHE_TTL + Duration::seconds(1),
        Duration::MAX,
    ] {
        let mut config = base_oidc_config();
        config.discovery_cache_ttl = bad_ttl;
        assert!(
            matches!(config.validate(), Err(AuthError::InvalidConfiguration(_))),
            "expected discovery_cache_ttl={bad_ttl} to fail"
        );
    }

    // jwks_forced_refresh_cooldown boundaries
    let mut config = base_oidc_config();
    config.jwks_forced_refresh_cooldown = Duration::ZERO;
    assert!(config.validate().is_ok());
    config.jwks_forced_refresh_cooldown = MAX_OIDC_JWKS_FORCED_REFRESH_COOLDOWN;
    assert!(config.validate().is_ok());
    for bad_cooldown in [
        Duration::seconds(-1),
        MAX_OIDC_JWKS_FORCED_REFRESH_COOLDOWN + Duration::seconds(1),
        Duration::MAX,
    ] {
        let mut config = base_oidc_config();
        config.jwks_forced_refresh_cooldown = bad_cooldown;
        assert!(
            matches!(config.validate(), Err(AuthError::InvalidConfiguration(_))),
            "expected jwks_forced_refresh_cooldown={bad_cooldown} to fail"
        );
    }

    // Extreme clock catches checked_add overflow in validate_at.
    let near_max = time::Date::from_calendar_date(9999, time::Month::December, 31)
        .unwrap()
        .with_hms(23, 59, 50)
        .unwrap()
        .assume_utc();
    assert!(matches!(
        base_oidc_config().validate_at(near_max),
        Err(AuthError::InvalidConfiguration(_))
    ));
}

#[cfg(feature = "oidc")]
#[test]
fn oidc_config_rejects_empty_whitespace_and_control_char_elements() {
    let invalid_values = [
        "",
        " ",
        "\t",
        "openid profile",
        "tenant\tid",
        "issuer\nline",
        "val\u{0000}ue",
    ];

    for bad in invalid_values {
        let mut scopes = base_oidc_config();
        scopes.requested_scopes = vec!["openid".to_string(), bad.to_string()];
        assert!(
            matches!(scopes.validate(), Err(AuthError::InvalidConfiguration(_))),
            "requested_scopes should reject {bad:?}"
        );

        let mut tenants = base_oidc_config();
        tenants.allowed_tenants = vec![bad.to_string()];
        assert!(
            matches!(tenants.validate(), Err(AuthError::InvalidConfiguration(_))),
            "allowed_tenants should reject {bad:?}"
        );

        let mut issuers = base_oidc_config();
        issuers.allowed_issuers = vec![bad.to_string()];
        assert!(
            matches!(issuers.validate(), Err(AuthError::InvalidConfiguration(_))),
            "allowed_issuers should reject {bad:?}"
        );

        let mut audiences = base_oidc_config();
        audiences.allowed_additional_audiences = vec![bad.to_string()];
        assert!(
            matches!(
                audiences.validate(),
                Err(AuthError::InvalidConfiguration(_))
            ),
            "allowed_additional_audiences should reject {bad:?}"
        );
    }
}

#[test]
fn rate_limit_policy_rejects_overflowing_and_excessive_durations_at_startup() {
    for bad_duration in [
        MAX_RATE_LIMIT_DURATION + Duration::seconds(1),
        Duration::MAX,
    ] {
        for field in [
            "window",
            "base_backoff",
            "max_backoff",
            "lockout_duration",
            "state_ttl",
        ] {
            let mut config = AuthConfig::new(TEST_HS256_SECRET);
            let policy = &mut config.rate_limits.credential;
            match field {
                "window" => policy.window = bad_duration,
                "base_backoff" => {
                    policy.base_backoff = bad_duration;
                    policy.max_backoff = bad_duration;
                }
                "max_backoff" => policy.max_backoff = bad_duration,
                "lockout_duration" => policy.lockout_duration = bad_duration,
                "state_ttl" => policy.state_ttl = bad_duration,
                _ => unreachable!(),
            }
            assert!(
                matches!(config.validate(), Err(AuthError::InvalidConfiguration(_))),
                "expected credential {field}={bad_duration} to fail validation"
            );
        }
    }

    // Request policy is checked too.
    let mut config = AuthConfig::new(TEST_HS256_SECRET);
    config.rate_limits.request.state_ttl = Duration::MAX;
    assert!(matches!(
        config.validate(),
        Err(AuthError::InvalidConfiguration(_))
    ));

    // Boundary at MAX_RATE_LIMIT_DURATION succeeds.
    let mut boundary = AuthConfig::new(TEST_HS256_SECRET);
    boundary.rate_limits.credential.window = MAX_RATE_LIMIT_DURATION;
    boundary.rate_limits.credential.base_backoff = MAX_RATE_LIMIT_DURATION;
    boundary.rate_limits.credential.max_backoff = MAX_RATE_LIMIT_DURATION;
    boundary.rate_limits.credential.lockout_duration = MAX_RATE_LIMIT_DURATION;
    boundary.rate_limits.credential.state_ttl = MAX_RATE_LIMIT_DURATION;
    assert!(boundary.validate().is_ok());

    // Disabled policy skips bounds checks.
    let mut disabled = AuthConfig::new(TEST_HS256_SECRET);
    disabled.rate_limits.credential = AuthRateLimitPolicy {
        enabled: false,
        window: Duration::MAX,
        backoff_after_attempts: 0,
        max_attempts_before_lockout: 0,
        base_backoff: Duration::MAX,
        max_backoff: Duration::MAX,
        lockout_duration: Duration::MAX,
        state_ttl: Duration::MAX,
    };
    assert!(disabled.validate().is_ok());
}

#[test]
fn host_config_and_policy_structs_deny_unknown_fields() {
    // OidcProviderConfig
    #[cfg(feature = "oidc")]
    {
        let mut oidc_json = serde_json::to_value(base_oidc_config()).unwrap();
        oidc_json["browser_bind"] = json!("not_required_host_binds_state");
        assert!(serde_json::from_value::<OidcProviderConfig>(oidc_json).is_err());

        // MicrosoftEntraConfig (including legacy allow_consumers field name!)
        let entra = MicrosoftEntraConfig::organizations(
            "client-123",
            "https://app.example.invalid/auth/callback",
        );
        let mut entra_json = serde_json::to_value(&entra).unwrap();
        assert_eq!(entra_json["allow_consumer_accounts"], json!(false));
        assert!(entra_json.get("allow_consumers").is_none());
        entra_json["allow_consumers"] = json!(true);
        assert!(serde_json::from_value::<MicrosoftEntraConfig>(entra_json).is_err());
    }

    // OAuth2ProviderConfig, OAuth2ProfileMapping, OAuth2VerifiedEmailList
    #[cfg(feature = "oauth2")]
    {
        let mut oauth2_json = serde_json::to_value(OAuth2ProviderConfig::github(
            "client-123",
            "client-secret",
            "https://app.example.invalid/auth/callback",
        ))
        .unwrap();
        let mut bad_oauth2 = oauth2_json.clone();
        bad_oauth2["unknown_flag"] = json!(true);
        assert!(serde_json::from_value::<OAuth2ProviderConfig>(bad_oauth2).is_err());

        let mut bad_profile = oauth2_json.clone();
        bad_profile["profile"]["extra_pointer"] = json!("/extra");
        assert!(serde_json::from_value::<OAuth2ProviderConfig>(bad_profile).is_err());

        oauth2_json["verified_email_list"]["extra_field"] = json!("nope");
        assert!(serde_json::from_value::<OAuth2ProviderConfig>(oauth2_json).is_err());
    }

    // LoginChallengeOptions
    let mut challenge_json = serde_json::to_value(LoginChallengeOptions::default()).unwrap();
    challenge_json["unknown_option"] = json!(1);
    assert!(serde_json::from_value::<LoginChallengeOptions>(challenge_json).is_err());

    // TotpOptions
    #[cfg(feature = "totp")]
    {
        let mut totp_json = serde_json::to_value(TotpOptions::default()).unwrap();
        totp_json["skew"] = json!(1);
        assert!(serde_json::from_value::<TotpOptions>(totp_json).is_err());
    }

    // PurposeTokenValidation
    let mut purpose_json =
        serde_json::to_value(PurposeTokenValidation::new("upload", "api")).unwrap();
    purpose_json["expected_issuer"] = json!("ignored-typo");
    assert!(serde_json::from_value::<PurposeTokenValidation>(purpose_json).is_err());

    // External protocol inputs and persisted store records keep ignoring unknown fields.
    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    {
        let callback_with_extra: JsonValue = json!({
            "code": "abc",
            "state": "xyz",
            "unknown_provider_param": "keep-working"
        });
        assert!(serde_json::from_value::<OAuthCallbackInput>(callback_with_extra).is_ok());
    }

    let now = OffsetDateTime::UNIX_EPOCH + Duration::hours(1);
    let stored_refresh = StoredRefreshToken {
        id: Uuid::new_v4(),
        user_id: "user-1".into(),
        session_id: Uuid::new_v4(),
        session_family_id: Uuid::new_v4(),
        grant_source: RefreshGrantSource::default(),
        authorization_roles: vec![],
        roles: vec![],
        scopes: vec![],
        session: SessionContext::default(),
        refreshable_metadata: None,
        token_hash: "hash".into(),
        created_at: now,
        expires_at: now + Duration::days(1),
        session_expires_at: None,
        last_used_at: None,
        revoked_at: None,
        replaced_by_token_id: None,
        user_agent: None,
        ip_address: None,
    };
    let mut refresh_json = serde_json::to_value(stored_refresh).unwrap();
    refresh_json["future_column"] = json!("compatible");
    assert!(serde_json::from_value::<StoredRefreshToken>(refresh_json).is_ok());

    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    {
        let stored_state = OAuthLoginState {
            provider_name: "generic".into(),
            state_hash: "state-hash".into(),
            code_verifier: "verifier".into(),
            nonce: "nonce".into(),
            redirect_uri: "https://app.example.invalid/callback".into(),
            scopes: vec!["openid".into()],
            response_mode: OAuthResponseMode::Query,
            browser_binding_hash: None,
            authorization_policy: None,
            created_at: now,
            expires_at: now + Duration::minutes(10),
            consumed_at: None,
        };
        let mut state_json = serde_json::to_value(stored_state).unwrap();
        state_json["future_column"] = json!("compatible");
        assert!(serde_json::from_value::<OAuthLoginState>(state_json).is_ok());
    }
}

#[cfg(feature = "oidc")]
#[test]
fn microsoft_entra_allow_consumer_accounts_alignment() {
    let mut consumers =
        MicrosoftEntraConfig::consumers("client-123", "https://app.example.invalid/auth/callback");
    assert!(consumers.allow_consumer_accounts);
    let oidc = consumers.clone().into_oidc_provider_config().unwrap();
    assert!(oidc.allow_consumer_accounts);

    consumers.allow_consumer_accounts = false;
    assert!(matches!(
        consumers.into_oidc_provider_config(),
        Err(AuthError::InvalidConfiguration(_))
    ));
}

#[test]
fn reauthorization_policy_min_interval_floors_without_outliving_token_or_connection() {
    let now = OffsetDateTime::UNIX_EPOCH + Duration::hours(1);
    let policy = ReauthorizationPolicy {
        min_interval: Duration::seconds(10),
        max_interval: Duration::minutes(1),
        lifetime_fraction: 0.5,
        max_connection_ttl: None,
        failure_mode: StatusCheckFailureMode::FailClosed,
    };

    // Near expiry (15s left): 0.5 * 15s = 8s would shrink below min_interval, so
    // min_interval floors the check to +10s instead of entering a hot loop.
    let near_expiry = AccessTokenMetadata {
        expires_at: Some(now + Duration::seconds(15)),
        ..AccessTokenMetadata::default()
    };
    assert_eq!(
        policy.next_deadline(now, &near_expiry, now),
        now + Duration::seconds(10)
    );

    // Very near expiry (5s left < min_interval): capped by expires_at so the
    // connection never outlives its token.
    let almost_expired = AccessTokenMetadata {
        expires_at: Some(now + Duration::seconds(5)),
        ..AccessTokenMetadata::default()
    };
    assert_eq!(
        policy.next_deadline(now, &almost_expired, now),
        now + Duration::seconds(5)
    );

    // Already expired: fails closed at now.
    let expired = AccessTokenMetadata {
        expires_at: Some(now),
        ..AccessTokenMetadata::default()
    };
    assert_eq!(policy.next_deadline(now, &expired, now), now);

    // Far expiry (10m left): 0.5 * 10m = 5m is capped by max_interval (1m).
    let far_expiry = AccessTokenMetadata {
        expires_at: Some(now + Duration::minutes(10)),
        ..AccessTokenMetadata::default()
    };
    assert_eq!(
        policy.next_deadline(now, &far_expiry, now),
        now + Duration::minutes(1)
    );

    // Intermediate expiry (50s left): 0.5 * 50s = 25s lies between min (10s) and max (60s).
    let mid_expiry = AccessTokenMetadata {
        expires_at: Some(now + Duration::seconds(50)),
        ..AccessTokenMetadata::default()
    };
    assert_eq!(
        policy.next_deadline(now, &mid_expiry, now),
        now + Duration::seconds(25)
    );

    // max_connection_ttl caps below min_interval and clamps to now when elapsed.
    let capped_conn = ReauthorizationPolicy {
        max_connection_ttl: Some(Duration::seconds(5)),
        ..policy.clone()
    };
    assert_eq!(
        capped_conn.next_deadline(now, &far_expiry, now),
        now + Duration::seconds(5)
    );
    assert_eq!(
        capped_conn.next_deadline(now, &far_expiry, now - Duration::seconds(10)),
        now
    );

    // Missing expires_at fails closed even when max_connection_ttl is set.
    let with_conn_ttl = ReauthorizationPolicy {
        max_connection_ttl: Some(Duration::minutes(5)),
        ..policy.clone()
    };
    assert_eq!(
        with_conn_ttl.next_deadline(now, &AccessTokenMetadata::default(), now),
        now
    );

    // Non-positive or non-finite lifetime_fraction fails closed.
    for bad_fraction in [
        0.0,
        -0.0,
        -0.5,
        -1.0,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ] {
        let bad_policy = ReauthorizationPolicy {
            lifetime_fraction: bad_fraction,
            ..policy.clone()
        };
        assert_eq!(
            bad_policy.next_deadline(now, &far_expiry, now),
            now,
            "lifetime_fraction={bad_fraction} must fail closed"
        );
    }

    // lifetime_fraction > 1.0 clamps to 1.0 (and still obeys max_interval & expires_at).
    let over_one = ReauthorizationPolicy {
        min_interval: Duration::seconds(10),
        max_interval: Duration::minutes(10),
        lifetime_fraction: 5.0,
        ..policy
    };
    assert_eq!(
        over_one.next_deadline(now, &mid_expiry, now),
        now + Duration::seconds(50)
    );
}
