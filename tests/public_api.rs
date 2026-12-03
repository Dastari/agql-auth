//! Exercises `agql-auth` strictly through its public API, the way a host
//! application does: host-owned stores implemented outside the crate, the
//! prelude only, and no access to crate internals.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use agql_auth::prelude::*;
use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

const SECRET: &str = "public-api-test-secret-at-least-32-bytes";

#[derive(Default, Clone)]
struct Users(Arc<Mutex<Vec<StoredUser>>>);

#[async_trait]
impl UserStore for Users {
    async fn find_user_by_principal(&self, principal: &str) -> AuthResult<Option<StoredUser>> {
        let users = self.0.lock().unwrap();
        Ok(users.iter().find(|u| u.principal == principal).cloned())
    }

    async fn find_user_by_id(&self, user_id: &str) -> AuthResult<Option<StoredUser>> {
        let users = self.0.lock().unwrap();
        Ok(users.iter().find(|u| u.id == user_id).cloned())
    }
}

/// A host refresh store following the documented contract: hashes only,
/// compare-and-swap rotation, revoked records left unchanged.
#[derive(Default, Clone)]
struct Sessions(Arc<Mutex<HashMap<Uuid, StoredRefreshToken>>>);

impl Sessions {
    fn live_count(&self) -> usize {
        let tokens = self.0.lock().unwrap();
        tokens.values().filter(|t| t.revoked_at.is_none()).count()
    }
}

#[async_trait]
impl RefreshTokenStore for Sessions {
    async fn insert_refresh_token(&self, token: StoredRefreshToken) -> AuthResult<()> {
        self.0.lock().unwrap().insert(token.id, token);
        Ok(())
    }

    async fn find_refresh_token_by_hash(
        &self,
        token_hash: &str,
    ) -> AuthResult<Option<StoredRefreshToken>> {
        let tokens = self.0.lock().unwrap();
        Ok(tokens
            .values()
            .find(|t| t.token_hash == token_hash)
            .cloned())
    }

    async fn revoke_refresh_token(
        &self,
        token_id: Uuid,
        revoked_at: OffsetDateTime,
        replaced_by_token_id: Option<Uuid>,
        reason: RefreshTokenRevocationReason,
    ) -> AuthResult<()> {
        let mut tokens = self.0.lock().unwrap();
        if let Some(token) = tokens.get_mut(&token_id).filter(|t| t.revoked_at.is_none()) {
            token.revoked_at = Some(revoked_at);
            token.replaced_by_token_id = replaced_by_token_id;
            let _ = reason;
        }
        Ok(())
    }

    async fn revoke_refresh_token_family(
        &self,
        session_family_id: Uuid,
        revoked_at: OffsetDateTime,
        _reason: RefreshTokenRevocationReason,
    ) -> AuthResult<()> {
        let mut tokens = self.0.lock().unwrap();
        for token in tokens
            .values_mut()
            .filter(|t| t.session_family_id == session_family_id && t.revoked_at.is_none())
        {
            token.revoked_at = Some(revoked_at);
        }
        Ok(())
    }

    async fn revoke_refresh_tokens_for_user(
        &self,
        user_id: &str,
        revoked_at: OffsetDateTime,
        _reason: RefreshTokenRevocationReason,
    ) -> AuthResult<u64> {
        let mut tokens = self.0.lock().unwrap();
        let mut revoked = 0;
        for token in tokens
            .values_mut()
            .filter(|t| t.user_id == user_id && t.revoked_at.is_none())
        {
            token.revoked_at = Some(revoked_at);
            revoked += 1;
        }
        Ok(revoked)
    }

    async fn rotate_refresh_token(
        &self,
        current_token_id: Uuid,
        replacement: StoredRefreshToken,
        rotated_at: OffsetDateTime,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> AuthResult<bool> {
        let mut tokens = self.0.lock().unwrap();
        let Some(current) = tokens
            .get_mut(&current_token_id)
            .filter(|t| t.revoked_at.is_none())
        else {
            return Ok(false);
        };
        current.revoked_at = Some(rotated_at);
        current.replaced_by_token_id = Some(replacement.id);
        current.last_used_at = Some(rotated_at);
        current.ip_address = ip_address;
        current.user_agent = user_agent;
        tokens.insert(replacement.id, replacement);
        Ok(true)
    }
}

fn client() -> ClientMetadata {
    ClientMetadata::new()
        .with_ip_address("192.0.2.10")
        .with_user_agent("public-api-test")
}

#[cfg(feature = "password")]
fn setup() -> (AuthService<Users, Sessions>, Users, Sessions) {
    let users = Users::default();
    let sessions = Sessions::default();
    let auth = AuthService::new(
        AuthConfig::new(SECRET),
        Arc::new(users.clone()),
        Arc::new(sessions.clone()),
    )
    .unwrap();
    users.0.lock().unwrap().push(
        StoredUser::new(
            "user-1",
            "alice@example.com",
            auth.hash_password("correct horse battery").unwrap(),
        )
        .with_roles(["member"])
        .with_scopes(["orders.read"]),
    );
    (auth, users, sessions)
}

#[tokio::test]
async fn verified_session_tokens_validate_in_the_service_and_a_resource_server() {
    let auth = AuthService::new(
        AuthConfig::new(SECRET),
        Arc::new(Users::default()),
        Arc::new(Sessions::default()),
    )
    .unwrap();
    let payload = auth
        .issue_session(
            SessionIssueRequest::new("user-1", AuthMethod::Password)
                .with_roles(["member"])
                .with_scopes(["orders.read"])
                .with_client_metadata(client()),
        )
        .await
        .unwrap();

    let user = auth
        .authenticate_bearer(&format!("Bearer {}", payload.access_token))
        .unwrap();
    assert_eq!(user.user_id, "user-1");
    assert!(user.scopes.iter().any(|s| s == "orders.read"));

    let validator = AccessTokenValidator::builder()
        .issuer("agql-auth")
        .audience("agql-auth-clients")
        .hs256_secret(SECRET)
        .accept_hs256(true)
        .build()
        .unwrap();
    let validated = validator
        .authenticate_bearer(&format!("Bearer {}", payload.access_token))
        .unwrap();
    assert_eq!(validated.user_id, "user-1");
    assert!(
        validator
            .authenticate_bearer(&payload.access_token)
            .is_err()
    );
}

#[cfg(feature = "password")]
#[tokio::test]
async fn login_tokens_validate_in_the_service_and_a_resource_server() {
    let (auth, _users, _sessions) = setup();
    let payload = auth
        .login("alice@example.com", "correct horse battery", client())
        .await
        .unwrap();

    let user = auth
        .authenticate_bearer(&format!("Bearer {}", payload.access_token))
        .unwrap();
    assert_eq!(user.user_id, "user-1");
    assert!(user.scopes.iter().any(|s| s == "orders.read"));

    let validator = AccessTokenValidator::builder()
        .issuer("agql-auth")
        .audience("agql-auth-clients")
        .hs256_secret(SECRET)
        .accept_hs256(true)
        .build()
        .unwrap();
    let validated = validator
        .authenticate_bearer(&format!("Bearer {}", payload.access_token))
        .unwrap();
    assert_eq!(validated.user_id, "user-1");
    // Resource servers require the Bearer scheme by default.
    assert!(
        validator
            .authenticate_bearer(&payload.access_token)
            .is_err()
    );
}

#[cfg(feature = "password")]
#[tokio::test]
async fn wrong_passwords_and_unknown_users_are_indistinguishable() {
    let (auth, _users, sessions) = setup();
    let wrong = auth
        .login("alice@example.com", "wrong", client())
        .await
        .unwrap_err();
    let unknown = auth
        .login("nobody@example.com", "wrong", client())
        .await
        .unwrap_err();
    assert_eq!(wrong.public_code(), "INVALID_CREDENTIALS");
    assert_eq!(unknown.public_code(), wrong.public_code());
    assert_eq!(unknown.to_string(), wrong.to_string());
    assert_eq!(sessions.live_count(), 0);
}

#[cfg(feature = "password")]
#[tokio::test]
async fn refresh_rotation_replay_and_sign_out_everywhere() {
    let (auth, _users, sessions) = setup();
    let first = auth
        .login("alice@example.com", "correct horse battery", client())
        .await
        .unwrap();
    let rotated = auth.refresh(&first.refresh_token, client()).await.unwrap();
    assert_eq!(sessions.live_count(), 1);

    // Replaying the superseded token is detected and ends the family.
    assert!(auth.refresh(&first.refresh_token, client()).await.is_err());
    assert!(
        auth.refresh(&rotated.refresh_token, client())
            .await
            .is_err()
    );
    assert_eq!(sessions.live_count(), 0);

    let a = auth
        .login("alice@example.com", "correct horse battery", client())
        .await
        .unwrap();
    let _b = auth
        .login("alice@example.com", "correct horse battery", client())
        .await
        .unwrap();
    assert_eq!(sessions.live_count(), 2);
    let revoked = auth
        .revoke_user_sessions("user-1", RefreshTokenRevocationReason::AdminRevoked)
        .await
        .unwrap();
    assert_eq!(revoked, 2);
    assert!(auth.refresh(&a.refresh_token, client()).await.is_err());
}

#[cfg(feature = "password")]
#[tokio::test]
async fn disabled_users_cannot_refresh() {
    let (auth, users, _sessions) = setup();
    let payload = auth
        .login("alice@example.com", "correct horse battery", client())
        .await
        .unwrap();
    users.0.lock().unwrap()[0].disabled = true;
    assert!(
        auth.refresh(&payload.refresh_token, client())
            .await
            .is_err()
    );
}

#[test]
fn errors_display_only_public_messages() {
    let error = AuthError::Store("connection to db://admin:hunter2@10.0.0.5 failed".into());
    let shown = error.to_string();
    assert!(!shown.contains("hunter2"), "Display leaked: {shown}");
    assert_eq!(error.public_code(), "AUTH_SERVICE_UNAVAILABLE");
    #[cfg(feature = "graphql")]
    {
        let graphql: async_graphql::Error = error.into();
        assert!(!graphql.message.contains("hunter2"));
    }
}

#[test]
fn graphql_orm_integration_exports_are_available_through_public_api() {
    use agql_auth::assurance::SessionAssurance;
    use agql_auth::role_scope::{
        RoleScopeCatalogue, RoleScopeCatalogueClaims, RoleScopeCatalogueValidationOptions,
        RoleScopeDefinition, RoleScopeGrant, SignedRoleScopeCatalogue, VerifiedRoleScopeCatalogue,
    };
    use agql_auth::token_status::revalidate_sensitive_principal_with_deadline;

    // Authorization-role bounds are exported from crate root.
    const {
        assert!(agql_auth::MAX_ACCESS_TOKEN_AUTHORIZATION_ROLES > 0);
        assert!(agql_auth::MAX_ACCESS_TOKEN_AUTHORIZATION_ROLE_LENGTH > 0);
    }

    // Public type/function surface check for strict context helpers, deadline
    // revalidation, verified_assurance, and catalogue verification.
    #[cfg(feature = "graphql")]
    {
        let _: fn(&async_graphql::Context<'_>) -> async_graphql::Result<AuthPrincipal> =
            principal_from_ctx_strict;
        let _: fn(&async_graphql::Context<'_>) -> async_graphql::Result<Option<AuthPrincipal>> =
            principal_from_ctx_strict_opt;
        let _: for<'a, 'b> fn(
            &'a async_graphql::Context<'b>,
        ) -> async_graphql::Result<AuthPrincipalRef<'a>> = principal_ref_from_ctx_strict;
        let _: for<'a, 'b> fn(
            &'a async_graphql::Context<'b>,
        ) -> async_graphql::Result<Option<AuthPrincipalRef<'a>>> =
            principal_ref_from_ctx_strict_opt;
        let _: fn(&async_graphql::Context<'_>) -> async_graphql::Result<AuthUser> =
            auth_user_from_ctx_strict;
        let _: fn(&async_graphql::Context<'_>) -> async_graphql::Result<Option<AuthUser>> =
            auth_user_from_ctx_strict_opt;
    }
    let _: fn(&AuthUser) -> Option<&SessionAssurance> = AuthUser::verified_assurance;
    let _: fn(&AuthPrincipal) -> Option<&str> = AuthPrincipal::issuer;
    let _: fn(&AuthPrincipal) -> Option<&str> = AuthPrincipal::audience;

    // Catalogue verification via StaticHs256Key using only public API.
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
    let catalogue = RoleScopeCatalogue::new(
        "v1",
        [RoleScopeDefinition::new("orders.read")],
        [RoleScopeGrant::new("viewer", "Viewer", ["orders.read"])],
    );
    let claims = RoleScopeCatalogueClaims::new(
        catalogue.clone(),
        "https://issuer.test",
        "router",
        now.unix_timestamp(),
        now.unix_timestamp() + 300,
    );
    let _ = claims;
    let resolver = agql_auth::StaticHs256Key::from_secret(SECRET, None).unwrap();
    let invalid = SignedRoleScopeCatalogue::new(catalogue, "not-a-jwt");
    let err = invalid.verify_with_key_resolver(
        &resolver,
        "https://issuer.test",
        "router",
        now,
        RoleScopeCatalogueValidationOptions::default(),
    );
    assert!(err.is_err());

    // RevalidatedPrincipal & revalidate_sensitive_principal_with_deadline are exported.
    let _ = revalidate_sensitive_principal_with_deadline;
    let _ = std::any::type_name::<RevalidatedPrincipal>();
    let _ = std::any::type_name::<VerifiedRoleScopeCatalogue>();
}

#[derive(Clone)]
struct PasswordResetRecord {
    user_id: String,
    expires_at: OffsetDateTime,
    consumed_at: Option<OffsetDateTime>,
    invalidated_at: Option<OffsetDateTime>,
}

#[derive(Default, Clone)]
struct PasswordResets(Arc<Mutex<HashMap<Uuid, PasswordResetRecord>>>);

#[async_trait]
impl agql_auth::stores::PasswordResetTokenStore for PasswordResets {
    async fn replace_password_reset_token(
        &self,
        token_id: Uuid,
        user_id: &str,
        expires_at: OffsetDateTime,
        issued_at: OffsetDateTime,
    ) -> AuthResult<u64> {
        let mut records = self.0.lock().unwrap();
        let mut invalidated = 0;
        for record in records.values_mut() {
            if record.user_id == user_id
                && record.consumed_at.is_none()
                && record.invalidated_at.is_none()
            {
                record.invalidated_at = Some(issued_at);
                invalidated += 1;
            }
        }
        records.insert(
            token_id,
            PasswordResetRecord {
                user_id: user_id.to_string(),
                expires_at,
                consumed_at: None,
                invalidated_at: None,
            },
        );
        Ok(invalidated)
    }

    async fn consume_password_reset_token(
        &self,
        token_id: Uuid,
        consumed_at: OffsetDateTime,
    ) -> AuthResult<bool> {
        let mut records = self.0.lock().unwrap();
        let Some(record) = records.get_mut(&token_id) else {
            return Ok(false);
        };
        if record.consumed_at.is_some()
            || record.invalidated_at.is_some()
            || record.expires_at <= consumed_at
        {
            return Ok(false);
        }
        record.consumed_at = Some(consumed_at);
        Ok(true)
    }

    async fn invalidate_password_reset_tokens_for_user(
        &self,
        user_id: &str,
        keep_token_id: Option<Uuid>,
        invalidated_at: OffsetDateTime,
    ) -> AuthResult<u64> {
        let mut records = self.0.lock().unwrap();
        let mut invalidated = 0;
        for (id, record) in records.iter_mut() {
            if record.user_id == user_id
                && Some(*id) != keep_token_id
                && record.consumed_at.is_none()
                && record.invalidated_at.is_none()
            {
                record.invalidated_at = Some(invalidated_at);
                invalidated += 1;
            }
        }
        Ok(invalidated)
    }
}

#[tokio::test]
async fn password_reset_replace_and_consume_through_public_api() {
    let auth = AuthService::new(
        AuthConfig::new(SECRET),
        Arc::new(Users::default()),
        Arc::new(Sessions::default()),
    )
    .unwrap();
    let resets = PasswordResets::default();

    let first = auth
        .issue_password_reset_token(&resets, "user-1")
        .await
        .unwrap();
    let second = auth
        .issue_password_reset_token(&resets, "user-1")
        .await
        .unwrap();

    assert!(matches!(
        auth.consume_password_reset_token(&resets, &first.token)
            .await,
        Err(AuthError::PasswordResetTokenReplayed)
    ));
    let verified = auth
        .consume_password_reset_token(&resets, &second.token)
        .await
        .unwrap();
    assert_eq!(verified.user_id, "user-1");
    assert!(matches!(
        auth.consume_password_reset_token(&resets, &second.token)
            .await,
        Err(AuthError::PasswordResetTokenReplayed)
    ));
}

#[test]
fn auth_config_uses_jwt_signing_as_single_source_of_truth_and_zeroizes_on_drop() {
    use agql_auth::config::JwtSigningConfig;
    #[cfg(feature = "oidc")]
    use agql_auth::models::OidcAuthorizationRequest;
    #[cfg(feature = "api-tokens")]
    use agql_auth::models::{IssuedApiToken, StoredApiToken};
    use agql_auth::models::{
        IssuedLoginChallenge, IssuedPurposeToken, PasswordResetToken, StoredLoginChallenge,
    };
    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    use agql_auth::models::{OAuthCallbackInput, OAuthLoginState};
    #[cfg(feature = "totp")]
    use agql_auth::models::{TotpProvisioning, TotpSecret};

    let mut config = AuthConfig::with_hs256_secret(SECRET);
    let updated_secret = "updated-public-api-secret-at-least-32-bytes";
    config.set_jwt_signing(JwtSigningConfig::Hs256 {
        secret: updated_secret.to_string(),
    });
    assert!(matches!(
        &config.jwt_signing,
        JwtSigningConfig::Hs256 { secret } if secret == updated_secret
    ));
    let rendered = format!("{config:?}");
    assert!(!rendered.contains("jwt_secret"));
    assert!(!rendered.contains(SECRET));
    assert!(!rendered.contains(updated_secret));

    assert!(std::mem::needs_drop::<AuthConfig>());
    assert!(std::mem::needs_drop::<JwtSigningConfig>());
    assert!(std::mem::needs_drop::<AuthPayload>());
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
}

#[tokio::test]
async fn synchronous_service_helpers_and_deprecated_aliases_work_via_public_api() {
    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    use agql_auth::OAuthHttpClient;
    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    #[allow(deprecated)]
    use agql_auth::OidcHttpClient;
    use agql_auth::grant::AccessTokenOnlyRequest;
    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    use agql_auth::models::OAuthCallbackInput;
    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    #[allow(deprecated)]
    use agql_auth::models::OidcCallbackInput;
    use agql_auth::scope_match::{has_all_scopes, has_any_scope, has_scope};

    let auth = AuthService::new(
        AuthConfig::new(SECRET),
        Arc::new(Users::default()),
        Arc::new(Sessions::default()),
    )
    .unwrap();
    let clock = Arc::new(FixedClock::new(OffsetDateTime::now_utc()));
    #[allow(deprecated)]
    let auth = auth.with_refresh_rotation_clock(clock);

    let grant = auth
        .issue_access_token_only(AccessTokenOnlyRequest::new(
            "user-1",
            vec!["member".to_string()],
            vec!["orders.read".to_string()],
            SessionContext::for_auth_method(AuthMethod::ServiceToken),
        ))
        .unwrap();
    #[cfg(feature = "graphql")]
    {
        let bearer = format!("Bearer {}", grant.access_token);

        let req = auth
            .inject_http_auth(async_graphql::Request::new("{ ok }"), Some(&bearer))
            .unwrap();
        assert!(
            req.data
                .get(&std::any::TypeId::of::<AuthPrincipal>())
                .is_some()
        );

        let ws_data = auth
            .authenticate_connection_init_value(
                &serde_json::json!({ "Authorization": bearer }),
                &["Authorization"],
            )
            .unwrap();
        assert!(
            ws_data
                .get(&std::any::TypeId::of::<AuthPrincipal>())
                .is_some()
        );
    }

    assert!(has_scope(&grant.user.scopes, "orders.read"));
    assert!(has_any_scope(&grant.user.scopes, &["orders.read"]));
    assert!(has_all_scopes(&grant.user.scopes, &["orders.read"]));

    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    {
        let callback = OAuthCallbackInput::code_and_state("code", "state");
        #[allow(deprecated)]
        let deprecated_callback: OidcCallbackInput = callback;
        assert_eq!(deprecated_callback.code.as_deref(), Some("code"));

        struct DummyClient;
        #[async_trait]
        #[allow(deprecated)]
        impl OidcHttpClient for DummyClient {
            async fn get_json(&self, _url: &str) -> AuthResult<serde_json::Value> {
                Ok(serde_json::json!({}))
            }

            async fn post_form_json(
                &self,
                _url: &str,
                _form: &[(String, String)],
            ) -> AuthResult<serde_json::Value> {
                Ok(serde_json::json!({}))
            }
        }
        let _client: Arc<dyn OAuthHttpClient> = Arc::new(DummyClient);
    }
}

#[test]
fn config_builders_and_entra_parity_work_from_outside_the_crate() {
    #[cfg(feature = "oidc")]
    use agql_auth::client_auth::TokenEndpointAuthMethod;
    #[cfg(feature = "oidc")]
    use agql_auth::config::{
        MicrosoftEntraConfig, OAuthBrowserBinding, OAuthResponseMode, OidcProviderConfig,
    };
    use time::Duration;

    let auth_config = AuthConfig::new(SECRET)
        .with_issuer("https://auth.example.com")
        .with_audience("api.example.com")
        .with_access_token_ttl(Duration::minutes(10))
        .with_max_access_token_ttl(Duration::hours(2))
        .with_refresh_token_ttl(Duration::days(14))
        .with_max_session_lifetime(Some(Duration::days(30)))
        .with_rate_limits(AuthRateLimitConfig::disabled());
    #[cfg(feature = "password")]
    let auth_config = auth_config.with_password_hashing(
        PasswordHashingConfig::new()
            .with_max_password_bytes(512)
            .with_memory_kib(19 * 1024)
            .with_iterations(2)
            .with_parallelism(1),
    );
    assert_eq!(auth_config.issuer, "https://auth.example.com");
    assert_eq!(auth_config.audience, "api.example.com");
    assert_eq!(auth_config.access_token_ttl, Duration::minutes(10));
    #[cfg(feature = "password")]
    assert_eq!(auth_config.password_hashing.max_password_bytes, 512);
    assert!(!auth_config.rate_limits.credential.enabled);

    #[cfg(feature = "oidc")]
    {
        let oidc = OidcProviderConfig::new(
            "okta",
            "https://idp.example.com/.well-known/openid-configuration",
            "client-1",
            "https://app.example.com/callback",
        )
        .with_client_secret("top-secret")
        .with_requested_scopes(["openid", "email"])
        .with_response_mode(OAuthResponseMode::FormPost)
        .with_browser_binding(OAuthBrowserBinding::NotRequiredHostBindsState)
        .with_token_endpoint_auth_method(TokenEndpointAuthMethod::ClientSecretBasic)
        .with_allowed_id_token_algs(["RS256", "PS256"]);
        oidc.validate().unwrap();

        let entra = MicrosoftEntraConfig::single_tenant(
            "tenant-123",
            "entra-client",
            "https://app.example.com/entra/callback",
        )
        .with_client_secret("entra-secret")
        .with_allow_consumer_accounts(false)
        .with_response_mode(OAuthResponseMode::FormPost)
        .with_browser_binding(OAuthBrowserBinding::NotRequiredHostBindsState)
        .with_token_endpoint_auth_method(TokenEndpointAuthMethod::ClientSecretBasic)
        .with_allowed_id_token_algs(["RS256", "RS384"]);
        let converted = entra.into_oidc_provider_config().unwrap();
        assert_eq!(converted.response_mode, OAuthResponseMode::FormPost);
        assert_eq!(
            converted.browser_binding,
            OAuthBrowserBinding::NotRequiredHostBindsState
        );
        assert_eq!(
            converted.token_endpoint_auth_method,
            TokenEndpointAuthMethod::ClientSecretBasic
        );
        assert_eq!(converted.allowed_id_token_algs, vec!["RS256", "RS384"]);
    }
}

#[test]
fn non_exhaustive_models_construct_without_struct_literals() {
    use agql_auth::channel::ChannelIdentity;
    use agql_auth::claims::{AccessTokenMetadata, ClaimRequirements};
    #[cfg(feature = "api-tokens")]
    use agql_auth::models::StoredApiToken;
    #[cfg(feature = "totp")]
    use agql_auth::models::TotpOptions;
    use agql_auth::models::{
        ApiTokenPrincipalKind, AuthRateLimitBucket, AuthRateLimitFlow, AuthRateLimitKey,
        AuthRateLimitSnapshot, AuthRateLimitState, LoginChallengeOptions, StoredLoginChallenge,
    };
    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    use agql_auth::models::{ExternalIdentity, OAuthCallbackInput, OAuthLoginState};
    use time::Duration;

    let now = OffsetDateTime::UNIX_EPOCH;
    let user = AuthUser::new("user-1", Uuid::new_v4())
        .with_roles(["admin"])
        .with_scopes(["orders.write"])
        .with_session(SessionContext::for_auth_method(AuthMethod::Password))
        .with_token_claims(AccessTokenMetadata::default());
    assert_eq!(user.user_id, "user-1");

    let api_principal = ApiTokenPrincipal::new(
        Uuid::new_v4(),
        "svc-billing",
        ApiTokenPrincipalKind::service(),
        now + Duration::hours(1),
    )
    .with_scopes(["billing.read"])
    .with_audience(Some("billing-api".into()))
    .with_resource(Some("account".into()), Some("acct-1".into()));
    assert_eq!(api_principal.subject, "svc-billing");

    let stored_refresh = StoredRefreshToken::new(
        Uuid::new_v4(),
        "user-1",
        Uuid::new_v4(),
        Uuid::new_v4(),
        "hash",
        now,
        now + Duration::days(7),
    )
    .with_roles(["member"])
    .with_scopes(["orders.read"])
    .with_session_expires_at(Some(now + Duration::days(30)));
    assert_eq!(stored_refresh.user_id, "user-1");

    #[cfg(feature = "api-tokens")]
    {
        let stored_api = StoredApiToken::new(
            Uuid::new_v4(),
            "hash",
            "CI token",
            "svc-ci",
            ApiTokenPrincipalKind::machine(),
            now,
            now + Duration::days(1),
        )
        .with_scopes(["deploy.run"]);
        assert_eq!(stored_api.display_name, "CI token");
    }

    let stored_challenge = StoredLoginChallenge::new(
        Uuid::new_v4(),
        "alice@example.com",
        "hash",
        now,
        now + Duration::minutes(10),
        5,
    )
    .with_channel(Some("email".into()));
    assert_eq!(stored_challenge.max_attempts, 5);

    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    {
        let oauth_state = OAuthLoginState::new(
            "microsoft",
            "state-hash",
            "nonce",
            "verifier",
            "https://app.example.com/cb",
            now,
            now + Duration::minutes(5),
        )
        .with_scopes(["openid", "email"]);
        assert_eq!(oauth_state.provider_name, "microsoft");

        let ext = ExternalIdentity::new(
            "microsoft",
            "ext-sub",
            "user-1",
            "https://login.microsoftonline.com/tid/v2.0",
            now,
            now,
        )
        .with_tenant_id(Some("tid".into()));
        assert_eq!(ext.user_id, "user-1");
    }

    let key = AuthRateLimitKey::new(
        AuthRateLimitFlow::PasswordLogin,
        AuthRateLimitBucket::Principal,
        "hash",
    );
    let state = AuthRateLimitState::new(key, 1, now, now, now + Duration::hours(1));
    let snapshot = AuthRateLimitSnapshot::new(state, Uuid::new_v4());
    assert_eq!(snapshot.state.attempts, 1);

    let _ = LoginChallengeOptions::new()
        .with_code_length(8)
        .with_max_attempts(3);
    #[cfg(feature = "totp")]
    let _ = TotpOptions::new().with_digits(6).with_allowed_skew(1);
    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    let _ = OAuthCallbackInput::empty()
        .with_code(Some("abc".into()))
        .with_state(Some("xyz".into()));
    let channel = ChannelIdentity::new("mtls", "spiffe://cluster/ns/app").with_claim("fp", "123");
    assert_eq!(channel.scheme, "mtls");

    // ClaimRequirements implements Copy and FixedClock supports sub-second advance.
    let reqs = ClaimRequirements::tenant_and_jti();
    let copied = reqs;
    assert_eq!(reqs, copied);

    let clock = FixedClock::new(now);
    clock.advance(Duration::milliseconds(250));
    assert_eq!(clock.now(), now + Duration::milliseconds(250));
}

#[tokio::test]
async fn issue_session_logout_and_verify_totp_work_via_request_structs() {
    let sessions = Sessions::default();
    let auth = AuthService::new(
        AuthConfig::new(SECRET),
        Arc::new(Users::default()),
        Arc::new(sessions.clone()),
    )
    .unwrap();
    let payload = auth
        .issue_session(
            SessionIssueRequest::new("user-1", AuthMethod::EmailCode)
                .with_roles(["member"])
                .with_scopes(["orders.read"])
                .with_client_metadata(client()),
        )
        .await
        .unwrap();
    assert_eq!(sessions.live_count(), 1);
    assert_eq!(payload.user.user_id, "user-1");

    auth.logout(&payload.refresh_token).await.unwrap();
    assert_eq!(sessions.live_count(), 0);

    #[cfg(feature = "totp")]
    {
        let secret = auth.generate_totp_secret(20).unwrap();
        let err = auth
            .verify_totp(
                TotpVerificationRequest::new(
                    &secret.base32_secret,
                    "not-digits",
                    OffsetDateTime::UNIX_EPOCH,
                )
                .with_principal("user-1")
                .with_client_metadata(client()),
            )
            .await
            .unwrap_err();
        assert_eq!(err.public_code(), "INVALID_TOTP_CODE");
    }
}

#[cfg(feature = "graphql")]
#[tokio::test]
async fn role_and_delegation_binding_guards_enforce_claims() {
    use agql_auth::claims::{AccessTokenGrantKind, AccessTokenMetadata, ExactOperationBinding};
    use async_graphql::{EmptyMutation, EmptySubscription, Object, Request, Schema};

    struct Query;

    #[Object]
    impl Query {
        #[graphql(guard = "RequireRole::new(\"admin\")")]
        async fn admin_only(&self) -> bool {
            true
        }

        #[graphql(guard = "RequireOperation::new(\"ExportReport\", \"sha256-abc\")")]
        async fn delegated_export(&self) -> bool {
            true
        }

        #[graphql(guard = "RequireResource::new(\"report\", \"rep-42\")")]
        async fn specific_report(&self) -> bool {
            true
        }
    }

    let schema = Schema::build(Query, EmptyMutation, EmptySubscription).finish();

    let admin = AuthUser::new("u-admin", Uuid::new_v4()).with_roles(["admin"]);
    let res = schema
        .execute(Request::new("{ adminOnly }").data(admin))
        .await;
    assert!(res.errors.is_empty());

    let member = AuthUser::new("u-member", Uuid::new_v4()).with_roles(["member"]);
    let res = schema
        .execute(Request::new("{ adminOnly }").data(member))
        .await;
    assert!(!res.errors.is_empty());

    let delegated_claims = AccessTokenMetadata {
        grant_kind: Some(AccessTokenGrantKind::SessionBoundDelegation),
        operation: Some(ExactOperationBinding::new("ExportReport", "sha256-abc")),
        resource_type: Some("report".into()),
        resource_id: Some("rep-42".into()),
        ..Default::default()
    };
    let delegated = AuthUser::new("u-1", Uuid::new_v4()).with_token_claims(delegated_claims);

    let res = schema
        .execute(Request::new("{ delegatedExport specificReport }").data(delegated))
        .await;
    assert!(res.errors.is_empty());

    let wrong_res_user =
        AuthUser::new("u-1", Uuid::new_v4()).with_token_claims(AccessTokenMetadata {
            resource_type: Some("report".into()),
            resource_id: Some("rep-99".into()),
            ..Default::default()
        });
    let res = schema
        .execute(Request::new("{ specificReport }").data(wrong_res_user))
        .await;
    assert!(!res.errors.is_empty());
}

#[test]
fn pqc_phase0_additive_public_apis_compile_and_enforce_contracts() {
    use agql_auth::keys::{StaticHs384Key, StaticHs512Key};

    let hs384_secret = "public-api-hs384-secret-with-at-least-48-bytes!!";
    let hs512_secret = "public-api-hs512-secret-with-at-least-64-bytes-for-cnsa-2-level!";

    let k384 = StaticHs384Key::from_secret(hs384_secret, Some("k384".to_string())).unwrap();
    let k512 = StaticHs512Key::from_secret(hs512_secret, Some("k512".to_string())).unwrap();

    // Validator builder accepts accept_hmac + hs384_secret / hs512_secret / resolvers.
    assert!(
        AccessTokenValidator::builder()
            .issuer("https://issuer.example")
            .audience("https://api.example")
            .hs384_secret(hs384_secret)
            .build()
            .is_err()
    );
    let _v384 = AccessTokenValidator::builder()
        .issuer("https://issuer.example")
        .audience("https://api.example")
        .hs384_secret(hs384_secret)
        .accept_hmac(true)
        .build()
        .unwrap();
    let _v512 = AccessTokenValidator::builder()
        .issuer("https://issuer.example")
        .audience("https://api.example")
        .hs512_secret(hs512_secret)
        .accept_hmac(true)
        .build()
        .unwrap();
    let _v384_res = AccessTokenValidator::builder()
        .issuer("https://issuer.example")
        .audience("https://api.example")
        .key_resolver(Arc::new(k384))
        .accept_hmac(true)
        .build()
        .unwrap();
    let _v512_res = AccessTokenValidator::builder()
        .issuer("https://issuer.example")
        .audience("https://api.example")
        .key_resolver(Arc::new(k512))
        .accept_hmac(true)
        .build()
        .unwrap();

    #[cfg(feature = "totp")]
    {
        use agql_auth::{TotpAlgorithm, TotpOptions};
        let default_opts = TotpOptions::new();
        assert_eq!(default_opts.algorithm, TotpAlgorithm::Sha1);
        let sha256_opts = TotpOptions::new().with_algorithm(TotpAlgorithm::Sha256);
        assert_eq!(sha256_opts.algorithm, TotpAlgorithm::Sha256);
        let sha512_opts = TotpOptions::new().with_algorithm(TotpAlgorithm::Sha512);
        assert_eq!(sha512_opts.algorithm, TotpAlgorithm::Sha512);
    }
}
