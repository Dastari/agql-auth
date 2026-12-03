#[cfg(any(feature = "oidc", feature = "oauth2"))]
use std::future::Future;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
use std::pin::pin;
use std::sync::Arc;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(feature = "oidc", feature = "oauth2"))]
use std::task::{Context, Poll, Waker};

#[cfg(any(feature = "oidc", feature = "oauth2"))]
use async_trait::async_trait;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
use serde_json::Value as JsonValue;
#[cfg(feature = "oidc")]
use serde_json::json;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
use time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;
#[cfg(feature = "totp")]
use zeroize::Zeroizing;

use super::jwt_signing::{RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A};
use super::{MemoryRefreshTokenStore, MemoryUserStore, TEST_HS256_SECRET, metadata};
#[cfg(any(feature = "oidc", feature = "oauth2"))]
use crate::AuthResult;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
use crate::client_auth::{ZeroizingPairs, zeroize_pairs, zeroizing_pairs_drop_count};
use crate::*;

const SENTINEL: &str = "synthetic-zeroize-secret-value-at-least-32-bytes";

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn sample_user() -> AuthUser {
    AuthUser {
        user_id: "user-1".into(),
        session_id: Uuid::new_v4(),
        roles: vec!["Editor".into()],
        scopes: vec!["records.read".into()],
        session: SessionContext::default(),
        token_claims: AccessTokenMetadata::default(),
    }
}

#[cfg(any(feature = "oidc", feature = "oauth2"))]
fn sample_oauth_state() -> OAuthLoginState {
    OAuthLoginState {
        provider_name: "provider".into(),
        state_hash: SENTINEL.into(),
        nonce: SENTINEL.into(),
        code_verifier: SENTINEL.into(),
        redirect_uri: "https://app.example.invalid/callback".into(),
        scopes: vec!["openid".into()],
        authorization_policy: None,
        response_mode: OAuthResponseMode::Query,
        browser_binding_hash: Some(SENTINEL.into()),
        created_at: now(),
        expires_at: now() + Duration::minutes(5),
        consumed_at: None,
    }
}

#[test]
fn signing_configs_require_drop_and_zeroize_secret_material() {
    assert!(std::mem::needs_drop::<JwtSigningConfig>());
    assert!(std::mem::needs_drop::<AuthConfig>());

    let mut hs256 = AuthConfig::with_hs256_secret(SENTINEL);
    hs256.jwt_signing.zeroize_secrets();
    match &hs256.jwt_signing {
        JwtSigningConfig::Hs256 { secret } => assert!(secret.is_empty()),
        JwtSigningConfig::Rs256 { .. } => panic!("expected HS256 signing config"),
    }

    let mut rs256 = AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "auth-key-1");
    rs256.jwt_signing.zeroize_secrets();
    match &rs256.jwt_signing {
        JwtSigningConfig::Rs256 {
            private_key_pem,
            public_key_pem,
            key_id,
        } => {
            assert!(private_key_pem.is_empty());
            assert_eq!(public_key_pem, RSA_PUBLIC_KEY_A);
            assert_eq!(key_id, "auth-key-1");
        }
        JwtSigningConfig::Hs256 { .. } => panic!("expected RS256 signing config"),
    }
}

#[tokio::test]
async fn auth_service_scrubs_raw_signing_secrets_after_constructing_keys() {
    let hs256_service = AuthService::new(
        AuthConfig::with_hs256_secret(TEST_HS256_SECRET),
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .unwrap();
    match &hs256_service.config.jwt_signing {
        JwtSigningConfig::Hs256 { secret } => assert!(
            secret.is_empty(),
            "HS256 secret must be scrubbed from AuthService::config"
        ),
        JwtSigningConfig::Rs256 { .. } => panic!("expected HS256"),
    }
    let hs_payload = hs256_service
        .issue_session(
            SessionIssueRequest::new("user-1", AuthMethod::Password)
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    hs256_service
        .authenticate_access_token(&hs_payload.access_token)
        .unwrap();

    let rs256_service = AuthService::new(
        AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "auth-key-1"),
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .unwrap();
    match &rs256_service.config.jwt_signing {
        JwtSigningConfig::Rs256 {
            private_key_pem,
            public_key_pem,
            key_id,
        } => {
            assert!(
                private_key_pem.is_empty(),
                "RS256 private key PEM must be scrubbed from AuthService::config"
            );
            assert_eq!(public_key_pem, RSA_PUBLIC_KEY_A);
            assert_eq!(key_id, "auth-key-1");
        }
        JwtSigningConfig::Hs256 { .. } => panic!("expected RS256"),
    }
    let rs_payload = rs256_service
        .issue_session(
            SessionIssueRequest::new("user-1", AuthMethod::Password)
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    rs256_service
        .authenticate_access_token(&rs_payload.access_token)
        .unwrap();
}

#[test]
fn secret_holding_models_implement_drop_and_zeroize_secret_fields() {
    #[cfg(feature = "totp")]
    {
        assert!(std::mem::needs_drop::<TotpSecret>());
        assert!(std::mem::needs_drop::<TotpProvisioning>());
    }
    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    {
        assert!(std::mem::needs_drop::<OAuthLoginState>());
        assert!(std::mem::needs_drop::<OAuthCallbackInput>());
    }
    assert!(std::mem::needs_drop::<AuthPayload>());
    #[cfg(feature = "api-tokens")]
    {
        assert!(std::mem::needs_drop::<IssuedApiToken>());
        assert!(std::mem::needs_drop::<StoredApiToken>());
    }
    assert!(std::mem::needs_drop::<IssuedPurposeToken>());
    assert!(std::mem::needs_drop::<PasswordResetToken>());
    assert!(std::mem::needs_drop::<IssuedLoginChallenge>());
    #[cfg(feature = "oidc")]
    assert!(std::mem::needs_drop::<OidcAuthorizationRequest>());
    assert!(std::mem::needs_drop::<StoredUser>());
    assert!(std::mem::needs_drop::<StoredRefreshToken>());
    assert!(std::mem::needs_drop::<StoredLoginChallenge>());

    #[cfg(feature = "totp")]
    {
        let mut totp_secret = TotpSecret {
            raw_secret: SENTINEL.as_bytes().to_vec(),
            base32_secret: SENTINEL.into(),
        };
        totp_secret.zeroize_secrets();
        assert!(totp_secret.raw_secret.is_empty());
        assert!(totp_secret.base32_secret.is_empty());

        let mut totp_provisioning = TotpProvisioning {
            issuer: "agql-auth".into(),
            account_name: "alice@example.invalid".into(),
            secret: SENTINEL.into(),
            uri: format!("otpauth://totp/x?secret={SENTINEL}"),
        };
        totp_provisioning.zeroize_secrets();
        assert!(totp_provisioning.secret.is_empty());
        assert!(totp_provisioning.uri.is_empty());
        assert_eq!(totp_provisioning.issuer, "agql-auth");
    }

    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    {
        let mut oauth_state = sample_oauth_state();
        oauth_state.zeroize_secrets();
        assert!(oauth_state.code_verifier.is_empty());
        assert!(oauth_state.nonce.is_empty());
        assert!(oauth_state.state_hash.is_empty());
        assert_eq!(oauth_state.browser_binding_hash.as_deref(), Some(""));
    }

    let mut payload = AuthPayload {
        user: sample_user(),
        access_token: SENTINEL.into(),
        access_token_expires_at: now(),
        refresh_token: SENTINEL.into(),
        refresh_token_expires_at: now(),
    };
    payload.zeroize_secrets();
    assert!(payload.access_token.is_empty());
    assert!(payload.refresh_token.is_empty());

    #[cfg(feature = "api-tokens")]
    {
        let mut api_token = IssuedApiToken {
            token_id: Uuid::new_v4(),
            token: SENTINEL.into(),
            display_name: "svc-token".into(),
            subject: "svc".into(),
            principal_kind: ApiTokenPrincipalKind::service(),
            scopes: vec![],
            audience: None,
            resource_type: None,
            resource_id: None,
            created_at: now(),
            expires_at: now(),
        };
        api_token.zeroize_secrets();
        assert!(api_token.token.is_empty());
    }

    let mut purpose_token = IssuedPurposeToken {
        token: SENTINEL.into(),
        token_id: Uuid::new_v4(),
        subject: "user-1".into(),
        purpose: "upload".into(),
        audience: "aud".into(),
        session_id: None,
        scopes: vec![],
        claims: Default::default(),
        expires_at: now(),
    };
    purpose_token.zeroize_secrets();
    assert!(purpose_token.token.is_empty());

    let mut reset_token = PasswordResetToken {
        user_id: "user-1".into(),
        token_id: Uuid::new_v4(),
        token: SENTINEL.into(),
        expires_at: now(),
    };
    reset_token.zeroize_secrets();
    assert!(reset_token.token.is_empty());

    let mut issued_challenge = IssuedLoginChallenge {
        challenge_id: Uuid::new_v4(),
        principal: "alice@example.invalid".into(),
        code: "123456".into(),
        expires_at: now(),
        max_attempts: 5,
        channel: Some("email".into()),
    };
    issued_challenge.zeroize_secrets();
    assert!(issued_challenge.code.is_empty());

    #[cfg(feature = "oidc")]
    {
        let mut auth_req = OidcAuthorizationRequest {
            authorization_url: format!("https://idp.example.invalid/auth?state={SENTINEL}"),
            provider_name: "idp".into(),
            state: SENTINEL.into(),
            nonce: SENTINEL.into(),
            code_challenge: "challenge".into(),
            browser_binding: Some(SENTINEL.into()),
            authorization_policy: None,
            expires_at: now(),
        };
        auth_req.zeroize_secrets();
        assert!(auth_req.authorization_url.is_empty());
        assert!(auth_req.state.is_empty());
        assert!(auth_req.nonce.is_empty());
        assert_eq!(auth_req.browser_binding.as_deref(), Some(""));
    }

    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    {
        let mut callback = OAuthCallbackInput::code_and_state(SENTINEL, SENTINEL)
            .with_browser_binding(SENTINEL)
            .with_issuer("https://idp.example.invalid");
        callback.zeroize_secrets();
        assert_eq!(callback.code.as_deref(), Some(""));
        assert_eq!(callback.state.as_deref(), Some(""));
        assert_eq!(callback.browser_binding.as_deref(), Some(""));
        assert_eq!(callback.iss.as_deref(), Some("https://idp.example.invalid"));
    }

    let mut stored_user = StoredUser {
        id: "user-1".into(),
        principal: "alice@example.invalid".into(),
        password_hash: SENTINEL.into(),
        roles: vec![],
        scopes: vec![],
        disabled: false,
    };
    stored_user.zeroize_secrets();
    assert!(stored_user.password_hash.is_empty());

    let mut stored_refresh = StoredRefreshToken {
        id: Uuid::new_v4(),
        user_id: "user-1".into(),
        session_id: Uuid::new_v4(),
        session_family_id: Uuid::new_v4(),
        grant_source: RefreshGrantSource::StoredUser,
        authorization_roles: vec![],
        roles: vec![],
        scopes: vec![],
        session: SessionContext::default(),
        refreshable_metadata: None,
        token_hash: SENTINEL.into(),
        created_at: now(),
        expires_at: now(),
        session_expires_at: None,
        last_used_at: None,
        revoked_at: None,
        replaced_by_token_id: None,
        user_agent: None,
        ip_address: None,
    };
    stored_refresh.zeroize_secrets();
    assert!(stored_refresh.token_hash.is_empty());

    #[cfg(feature = "api-tokens")]
    {
        let mut stored_api = StoredApiToken {
            id: Uuid::new_v4(),
            token_hash: SENTINEL.into(),
            display_name: "svc".into(),
            subject: "svc".into(),
            principal_kind: ApiTokenPrincipalKind::service(),
            scopes: vec![],
            audience: None,
            resource_type: None,
            resource_id: None,
            created_at: now(),
            expires_at: now(),
            last_used_at: None,
            revoked_at: None,
            user_agent: None,
            ip_address: None,
        };
        stored_api.zeroize_secrets();
        assert!(stored_api.token_hash.is_empty());
    }

    let mut stored_challenge = StoredLoginChallenge {
        id: Uuid::new_v4(),
        principal: "alice@example.invalid".into(),
        code_hash: SENTINEL.into(),
        created_at: now(),
        expires_at: now(),
        attempts: 0,
        max_attempts: 5,
        consumed_at: None,
        channel: None,
    };
    stored_challenge.zeroize_secrets();
    assert!(stored_challenge.code_hash.is_empty());
}

#[cfg(feature = "totp")]
#[test]
fn decode_base32_secret_returns_zeroizing_buffer() {
    let encoded = data_encoding::BASE32_NOPAD.encode(b"0123456789abcdef0123");
    let decoded: Zeroizing<Vec<u8>> = crate::util::decode_base32_secret(&encoded).unwrap();
    assert_eq!(decoded.as_slice(), b"0123456789abcdef0123");
    assert!(std::mem::needs_drop::<Zeroizing<Vec<u8>>>());
}

#[cfg(any(feature = "oidc", feature = "oauth2"))]
#[test]
fn zeroizing_pairs_clears_entries_and_runs_drop_guard() {
    let mut raw = vec![("Authorization".to_string(), format!("Bearer {SENTINEL}"))];
    zeroize_pairs(&mut raw);
    assert!(raw[0].0.is_empty());
    assert!(raw[0].1.is_empty());

    let before = zeroizing_pairs_drop_count();
    let mut outer = ZeroizingPairs::new(vec![("code_verifier".into(), SENTINEL.into())]);
    let inner = ZeroizingPairs::new(vec![("client_secret".into(), SENTINEL.into())]);
    outer.extend_from(inner);
    // Moving elements out of `inner` left it empty so only `outer` owns secrets.
    assert_eq!(zeroizing_pairs_drop_count(), before);
    assert_eq!(outer.len(), 2);
    drop(outer);
    assert_eq!(zeroizing_pairs_drop_count(), before + 1);
}

#[cfg(any(feature = "oidc", feature = "oauth2"))]
struct PendingHttpClient {
    entered: Arc<AtomicBool>,
    discovery_doc: JsonValue,
}

#[cfg(any(feature = "oidc", feature = "oauth2"))]
#[async_trait]
impl OAuthHttpClient for PendingHttpClient {
    async fn get_json(&self, _url: &str) -> AuthResult<JsonValue> {
        Ok(self.discovery_doc.clone())
    }

    async fn post_form_json(
        &self,
        _url: &str,
        _form: &[(String, String)],
    ) -> AuthResult<JsonValue> {
        self.entered.store(true, Ordering::SeqCst);
        std::future::pending().await
    }

    fn supports_request_headers(&self) -> bool {
        true
    }

    async fn get_json_with_headers(
        &self,
        _url: &str,
        _headers: &[(String, String)],
    ) -> AuthResult<JsonValue> {
        self.entered.store(true, Ordering::SeqCst);
        std::future::pending().await
    }

    async fn post_form_json_with_headers(
        &self,
        _url: &str,
        _headers: &[(String, String)],
        _form: &[(String, String)],
    ) -> AuthResult<JsonValue> {
        self.entered.store(true, Ordering::SeqCst);
        std::future::pending().await
    }
}

#[cfg(any(feature = "oidc", feature = "oauth2"))]
#[test]
fn cancelled_oidc_and_oauth2_requests_still_drop_zeroizing_pairs() {
    let mut cx = Context::from_waker(Waker::noop());
    let state = sample_oauth_state();

    // 1. OIDC exchange_code with ClientSecretBasic holds both `headers` and `form`
    //    across the `.await`. Cancelling the future must drop both guards.
    #[cfg(feature = "oidc")]
    {
        let oidc_entered = Arc::new(AtomicBool::new(false));
        let oidc_http = Arc::new(PendingHttpClient {
            entered: oidc_entered.clone(),
            discovery_doc: json!({
                "issuer": "https://idp.example.invalid",
                "authorization_endpoint": "https://idp.example.invalid/authorize",
                "token_endpoint": "https://idp.example.invalid/token",
                "jwks_uri": "https://idp.example.invalid/jwks"
            }),
        });
        let mut oidc_config = OidcProviderConfig::new(
            "oidc-cancel",
            "https://idp.example.invalid/.well-known/openid-configuration",
            "client-id",
            "https://app.example.invalid/callback",
        );
        oidc_config.client_secret = Some(SENTINEL.into());
        oidc_config.token_endpoint_auth_method = TokenEndpointAuthMethod::ClientSecretBasic;
        let oidc = OidcProvider::new(oidc_config, oidc_http).unwrap();

        let before = zeroizing_pairs_drop_count();
        {
            let mut fut = pin!(oidc.exchange_code("auth-code", &state));
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
            assert!(oidc_entered.load(Ordering::SeqCst));
            assert_eq!(zeroizing_pairs_drop_count(), before);
        }
        assert_eq!(
            zeroizing_pairs_drop_count(),
            before + 2,
            "cancelling OidcProvider::exchange_code must drop both headers and form ZeroizingPairs"
        );
    }

    // 2. OAuth2 exchange_code holds both `headers` and `form` across `.await`.
    #[cfg(feature = "oauth2")]
    {
        let oauth2_entered = Arc::new(AtomicBool::new(false));
        let oauth2_http = Arc::new(PendingHttpClient {
            entered: oauth2_entered.clone(),
            discovery_doc: JsonValue::Null,
        });
        let mut oauth2_config = OAuth2ProviderConfig::new(
            "oauth2-cancel",
            "https://idp.example.invalid/authorize",
            "https://idp.example.invalid/token",
            "https://idp.example.invalid/userinfo",
            "client-id",
            "https://app.example.invalid/callback",
        );
        oauth2_config.client_secret = Some(SENTINEL.into());
        oauth2_config.token_endpoint_auth_method = TokenEndpointAuthMethod::ClientSecretBasic;
        let oauth2 = OAuth2Provider::new(oauth2_config, oauth2_http).unwrap();

        let before = zeroizing_pairs_drop_count();
        {
            let mut fut = pin!(oauth2.exchange_code("auth-code", &state));
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
            assert!(oauth2_entered.load(Ordering::SeqCst));
            assert_eq!(zeroizing_pairs_drop_count(), before);
        }
        assert_eq!(
            zeroizing_pairs_drop_count(),
            before + 2,
            "cancelling OAuth2Provider::exchange_code must drop both headers and form ZeroizingPairs"
        );

        // 3. OAuth2 fetch_profile / bearer_get holds Authorization Bearer header across `.await`.
        oauth2_entered.store(false, Ordering::SeqCst);
        let before = zeroizing_pairs_drop_count();
        {
            let mut fut = pin!(oauth2.fetch_profile(SENTINEL));
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
            assert!(oauth2_entered.load(Ordering::SeqCst));
            assert_eq!(zeroizing_pairs_drop_count(), before);
        }
        assert_eq!(
            zeroizing_pairs_drop_count(),
            before + 1,
            "cancelling OAuth2Provider::bearer_get must drop the Authorization header ZeroizingPairs"
        );
    }
}
