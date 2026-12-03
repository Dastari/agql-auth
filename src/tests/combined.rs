use std::sync::Arc;

use async_graphql::{Context, EmptyMutation, EmptySubscription, Object, Request, Schema};
use time::Duration;

use super::jwt_signing::RSA_PUBLIC_KEY_A;
use super::validator::rs256_config;
use super::{MemoryApiTokenStore, MemoryRefreshTokenStore, MemoryUserStore, metadata};
use crate::*;

struct CombinedQuery;

#[Object]
impl CombinedQuery {
    async fn principal_subject(&self, ctx: &Context<'_>) -> async_graphql::Result<String> {
        Ok(principal_from_ctx(ctx)?.subject().to_string())
    }

    #[graphql(guard = "RequirePrincipalScope::new(\"shared.read\")")]
    async fn guarded_subject(&self, ctx: &Context<'_>) -> async_graphql::Result<String> {
        Ok(principal_from_ctx(ctx)?.subject().to_string())
    }
}

#[tokio::test]
async fn combined_auth_injects_user_jwt_principal() {
    let auth = auth_service(rs256_config());
    let payload = auth
        .issue_session(
            SessionIssueRequest::new("user-1", AuthMethod::Password)
                .with_scopes(["shared.read"])
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    let validator = validator();
    let api_tokens = ApiTokenService::new(Arc::new(MemoryApiTokenStore::default()));
    let combined = CombinedAuth::new(&validator, &api_tokens);
    let schema = Schema::build(CombinedQuery, EmptyMutation, EmptySubscription).finish();

    let request = combined
        .inject_http_auth(
            Request::new("{ principalSubject guardedSubject }"),
            Some(&format!("Bearer {}", payload.access_token)),
            metadata(),
        )
        .await
        .unwrap();
    let response = schema.execute(request).await;

    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    assert_eq!(data["principalSubject"], "user-1");
    assert_eq!(data["guardedSubject"], "user-1");
}

#[tokio::test]
async fn combined_auth_preserves_the_validators_required_bearer_scheme() {
    let auth = auth_service(rs256_config());
    let payload = auth
        .issue_session(
            SessionIssueRequest::new("user-1", AuthMethod::Password)
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    let validator = AccessTokenValidator::builder()
        .issuer("agql-auth")
        .audience("agql-auth-clients")
        .rs256_public_pem(RSA_PUBLIC_KEY_A)
        .key_id("auth-key-1")
        .bearer_parse_mode(BearerParseMode::RequireBearer)
        .build()
        .unwrap();
    let api_tokens = ApiTokenService::new(Arc::new(MemoryApiTokenStore::default()));
    let combined = CombinedAuth::new(&validator, &api_tokens);
    let schema = Schema::build(CombinedQuery, EmptyMutation, EmptySubscription).finish();
    let header = format!("Bearer {}", payload.access_token);
    assert!(validator.authenticate_bearer(&header).is_ok());
    let request = combined
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some(&header),
            metadata(),
        )
        .await
        .expect("valid Bearer header must survive composition");
    let response = schema.execute(request).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data.into_json().unwrap()["principalSubject"],
        "user-1"
    );

    // Composition must not manufacture a scheme and weaken a strict validator.
    assert!(
        combined
            .inject_http_auth(
                Request::new("{ principalSubject }"),
                Some(&payload.access_token),
                metadata(),
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn combined_auth_injects_api_token_principal() {
    let validator = validator();
    let api_store = MemoryApiTokenStore::default();
    let api_tokens = ApiTokenService::new(Arc::new(api_store));
    let issued = api_tokens.issue_token(api_request()).await.unwrap();
    let combined = CombinedAuth::new(&validator, &api_tokens);
    let schema = Schema::build(CombinedQuery, EmptyMutation, EmptySubscription).finish();

    let request = combined
        .inject_http_auth(
            Request::new("{ principalSubject guardedSubject }"),
            Some(&format!("Bearer {}", issued.token)),
            metadata(),
        )
        .await
        .unwrap();
    let response = schema.execute(request).await;

    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let data = response.data.into_json().unwrap();
    assert_eq!(data["principalSubject"], "svc-sync");
    assert_eq!(data["guardedSubject"], "svc-sync");
}

#[tokio::test]
async fn combined_auth_missing_header_leaves_request_unauthenticated() {
    let validator = validator();
    let api_tokens = ApiTokenService::new(Arc::new(MemoryApiTokenStore::default()));
    let combined = CombinedAuth::new(&validator, &api_tokens);
    let schema = Schema::build(CombinedQuery, EmptyMutation, EmptySubscription).finish();

    let request = combined
        .inject_http_auth(Request::new("{ principalSubject }"), None, metadata())
        .await
        .unwrap();
    let response = schema.execute(request).await;

    assert_eq!(response.errors.len(), 1);
}

#[tokio::test]
async fn combined_auth_does_not_fall_back_for_expired_jwt() {
    let token = super::validator::expired_rs256_token();
    let validator = validator();
    let api_tokens = ApiTokenService::new(Arc::new(MemoryApiTokenStore::default()));
    let combined = CombinedAuth::new(&validator, &api_tokens);

    let err = combined
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some(&format!("Bearer {}", token)),
            metadata(),
        )
        .await
        .unwrap_err();

    assert!(matches!(err, AuthError::AccessTokenExpired));
}

#[tokio::test]
async fn combined_auth_rejects_malformed_jwt_that_is_not_api_token() {
    let validator = validator();
    let api_tokens = ApiTokenService::new(Arc::new(MemoryApiTokenStore::default()));
    let combined = CombinedAuth::new(&validator, &api_tokens);

    let err = combined
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some("Bearer not.a.jwt"),
            metadata(),
        )
        .await
        .unwrap_err();

    assert!(matches!(err, AuthError::InvalidAccessToken));
}

#[derive(Clone, Default)]
struct CountingApiTokenStore {
    inner: MemoryApiTokenStore,
    lookups: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait::async_trait]
impl ApiTokenStore for CountingApiTokenStore {
    async fn insert_api_token(&self, token: StoredApiToken) -> crate::AuthResult<()> {
        self.inner.insert_api_token(token).await
    }

    async fn find_api_token_by_hash(
        &self,
        token_hash: &str,
    ) -> crate::AuthResult<Option<StoredApiToken>> {
        self.lookups
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.find_api_token_by_hash(token_hash).await
    }

    async fn touch_api_token(
        &self,
        token_id: uuid::Uuid,
        used_at: time::OffsetDateTime,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> crate::AuthResult<()> {
        self.inner
            .touch_api_token(token_id, used_at, ip_address, user_agent)
            .await
    }

    async fn revoke_api_token(
        &self,
        token_id: uuid::Uuid,
        revoked_at: time::OffsetDateTime,
        reason: ApiTokenRevocationReason,
    ) -> crate::AuthResult<()> {
        self.inner
            .revoke_api_token(token_id, revoked_at, reason)
            .await
    }
}

#[tokio::test]
async fn combined_auth_respects_bearer_or_raw_mode_on_validator() {
    let auth = auth_service(rs256_config());
    let payload = auth
        .issue_session(
            SessionIssueRequest::new("user-1", AuthMethod::Password)
                .with_scopes(["shared.read"])
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    let validator = AccessTokenValidator::builder()
        .issuer("agql-auth")
        .audience("agql-auth-clients")
        .rs256_public_pem(RSA_PUBLIC_KEY_A)
        .key_id("auth-key-1")
        .bearer_parse_mode(BearerParseMode::BearerOrRaw)
        .build()
        .unwrap();
    let api_tokens = ApiTokenService::new(Arc::new(MemoryApiTokenStore::default()));
    let issued_api = api_tokens.issue_token(api_request()).await.unwrap();
    let combined = CombinedAuth::new(&validator, &api_tokens);
    let schema = Schema::build(CombinedQuery, EmptyMutation, EmptySubscription).finish();

    // Raw JWT without `Bearer ` prefix succeeds when validator opted into BearerOrRaw.
    let raw_jwt_req = combined
        .inject_http_auth(
            Request::new("{ principalSubject guardedSubject }"),
            Some(&payload.access_token),
            metadata(),
        )
        .await
        .expect("raw JWT must be accepted under BearerOrRaw");
    let raw_jwt_res = schema.execute(raw_jwt_req).await;
    assert!(raw_jwt_res.errors.is_empty(), "{:?}", raw_jwt_res.errors);
    assert_eq!(
        raw_jwt_res.data.into_json().unwrap()["principalSubject"],
        "user-1"
    );

    // Bearer-prefixed JWT still works too.
    let bearer_jwt_req = combined
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some(&format!("Bearer {}", payload.access_token)),
            metadata(),
        )
        .await
        .unwrap();
    assert!(schema.execute(bearer_jwt_req).await.errors.is_empty());

    // API token also works with or without Bearer prefix under BearerOrRaw.
    let raw_api_req = combined
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some(&issued_api.token),
            metadata(),
        )
        .await
        .unwrap();
    let raw_api_res = schema.execute(raw_api_req).await;
    assert!(raw_api_res.errors.is_empty(), "{:?}", raw_api_res.errors);
    assert_eq!(
        raw_api_res.data.into_json().unwrap()["principalSubject"],
        "svc-sync"
    );

    // Non-Bearer schemes are still rejected.
    let basic_err = combined
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some("Basic dXNlcjpwYXNz"),
            metadata(),
        )
        .await
        .unwrap_err();
    assert!(matches!(basic_err, AuthError::InvalidBearerToken));
}

#[tokio::test]
async fn combined_auth_never_falls_back_to_api_store_for_dot_tokens() {
    let validator = validator();
    let store = CountingApiTokenStore::default();
    let api_tokens = ApiTokenService::new(Arc::new(store.clone()));
    let combined = CombinedAuth::new(&validator, &api_tokens);

    // Crafted string starting with API prefix and containing `.` goes exclusively to access_tokens.
    let crafted = format!("Bearer {}a.b", DEFAULT_API_TOKEN_PREFIX);
    let err = combined
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some(&crafted),
            metadata(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidAccessToken));
    assert_eq!(
        store.lookups.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "dot-containing token must never hit ApiTokenStore"
    );

    // Non-dot string without API prefix also fails without touching ApiTokenStore.
    let err = combined
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some("Bearer unknown_opaque_token"),
            metadata(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidApiToken));
    assert_eq!(store.lookups.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn combined_auth_with_confirmation_enforces_cnf_binding() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde_json::json;
    use time::OffsetDateTime;

    let thumbprint = "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2";
    let now = OffsetDateTime::now_utc();
    let claims = json!({
        "typ": "access",
        "purpose": "access_token",
        "jti": uuid::Uuid::new_v4().to_string(),
        "tenant_id": "tenant-1",
        "sub": "user-cnf",
        "sid": uuid::Uuid::new_v4().to_string(),
        "roles": [],
        "scope": "shared.read",
        "ctx": SessionContext::for_auth_method(AuthMethod::Password),
        "iss": "agql-auth",
        "aud": "agql-auth-clients",
        "exp": (now + Duration::minutes(5)).unix_timestamp(),
        "iat": now.unix_timestamp(),
        "cnf": { "x5t#S256": thumbprint },
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("auth-key-1".to_string());
    let jwt = encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(super::jwt_signing::RSA_PRIVATE_KEY_A.as_bytes()).unwrap(),
    )
    .unwrap();

    let validator = AccessTokenValidator::builder()
        .issuer("agql-auth")
        .audience("agql-auth-clients")
        .rs256_public_pem(RSA_PUBLIC_KEY_A)
        .key_id("auth-key-1")
        .claim_requirements(ClaimRequirements::tenant_jti_and_cnf())
        .build()
        .unwrap();
    let api_tokens = ApiTokenService::new(Arc::new(MemoryApiTokenStore::default()));
    let issued_api = api_tokens.issue_token(api_request()).await.unwrap();
    let combined = CombinedAuth::new(&validator, &api_tokens);
    let schema = Schema::build(CombinedQuery, EmptyMutation, EmptySubscription).finish();

    let bearer_jwt = format!("Bearer {jwt}");
    assert!(matches!(
        combined
            .inject_http_auth(
                Request::new("{ principalSubject }"),
                Some(&bearer_jwt),
                metadata()
            )
            .await,
        Err(AuthError::InvalidAccessToken)
    ));
    assert!(matches!(
        combined
            .inject_http_auth_with_confirmation(
                Request::new("{ principalSubject }"),
                Some(&bearer_jwt),
                metadata(),
                Some(&PresentedConfirmation::certificate_thumbprint("wrong")),
            )
            .await,
        Err(AuthError::InvalidAccessToken)
    ));

    let req = combined
        .inject_http_auth_with_confirmation(
            Request::new("{ principalSubject guardedSubject }"),
            Some(&bearer_jwt),
            metadata(),
            Some(&PresentedConfirmation::certificate_thumbprint(thumbprint)),
        )
        .await
        .unwrap();
    let res = schema.execute(req).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(
        res.data.into_json().unwrap()["principalSubject"],
        "user-cnf"
    );

    // API tokens still authenticate through inject_http_auth_with_confirmation.
    let api_req = combined
        .inject_http_auth_with_confirmation(
            Request::new("{ principalSubject }"),
            Some(&format!("Bearer {}", issued_api.token)),
            metadata(),
            Some(&PresentedConfirmation::certificate_thumbprint(thumbprint)),
        )
        .await
        .unwrap();
    let api_res = schema.execute(api_req).await;
    assert!(api_res.errors.is_empty(), "{:?}", api_res.errors);
    assert_eq!(
        api_res.data.into_json().unwrap()["principalSubject"],
        "svc-sync"
    );
}

#[tokio::test]
async fn combined_auth_works_with_auth_service_and_custom_access_token_auth() {
    let auth = auth_service(rs256_config());
    let payload = auth
        .issue_session(
            SessionIssueRequest::new("user-svc", AuthMethod::Password)
                .with_scopes(["shared.read"])
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    let api_tokens = ApiTokenService::new(Arc::new(MemoryApiTokenStore::default()));
    let combined = CombinedAuth::new(&auth, &api_tokens);
    let schema = Schema::build(CombinedQuery, EmptyMutation, EmptySubscription).finish();

    // AuthService enforces RequireBearer.
    assert!(matches!(
        combined
            .inject_http_auth(
                Request::new("{ principalSubject }"),
                Some(&payload.access_token),
                metadata(),
            )
            .await,
        Err(AuthError::InvalidBearerToken)
    ));
    let req = combined
        .inject_http_auth(
            Request::new("{ principalSubject guardedSubject }"),
            Some(&format!("Bearer {}", payload.access_token)),
            metadata(),
        )
        .await
        .unwrap();
    let res = schema.execute(req).await;
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    assert_eq!(
        res.data.into_json().unwrap()["principalSubject"],
        "user-svc"
    );

    // Custom AccessTokenAuth implementing only authenticate_bearer still works via defaults.
    struct CustomAuth(AccessTokenValidator);
    impl AccessTokenAuth for CustomAuth {
        fn authenticate_bearer(&self, bearer_or_token: &str) -> crate::AuthResult<AuthUser> {
            self.0.authenticate_bearer(bearer_or_token)
        }
    }

    let custom = CustomAuth(validator());
    let custom_combined = CombinedAuth::new(&custom, &api_tokens);
    let custom_req = custom_combined
        .inject_http_auth(
            Request::new("{ principalSubject }"),
            Some(&format!("Bearer {}", payload.access_token)),
            metadata(),
        )
        .await
        .unwrap();
    let custom_res = schema.execute(custom_req).await;
    assert!(custom_res.errors.is_empty(), "{:?}", custom_res.errors);
    assert_eq!(
        custom_res.data.into_json().unwrap()["principalSubject"],
        "user-svc"
    );
}

fn auth_service(config: AuthConfig) -> AuthService<MemoryUserStore, MemoryRefreshTokenStore> {
    AuthService::new(
        config,
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .unwrap()
}

fn validator() -> AccessTokenValidator {
    AccessTokenValidator::builder()
        .issuer("agql-auth")
        .audience("agql-auth-clients")
        .rs256_public_pem(RSA_PUBLIC_KEY_A)
        .key_id("auth-key-1")
        .build()
        .unwrap()
}

fn api_request() -> ApiTokenIssueRequest {
    ApiTokenIssueRequest::new(
        "sync service",
        "svc-sync",
        ApiTokenPrincipalKind::service(),
        Duration::days(30),
    )
    .with_scopes(["shared.read"])
    .with_metadata(metadata())
}
