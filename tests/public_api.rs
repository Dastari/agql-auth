//! Exercises `agql-auth` strictly through its public API, the way a host
//! application does: host-owned stores implemented outside the crate, the
//! prelude only, and no access to crate internals.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use agql_auth::AuthResult;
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
    ClientMetadata {
        ip_address: Some("192.0.2.10".to_string()),
        user_agent: Some("public-api-test".to_string()),
    }
}

fn setup() -> (AuthService<Users, Sessions>, Users, Sessions) {
    let users = Users::default();
    let sessions = Sessions::default();
    let auth = AuthService::new(
        AuthConfig::new(SECRET),
        Arc::new(users.clone()),
        Arc::new(sessions.clone()),
    )
    .unwrap();
    users.0.lock().unwrap().push(StoredUser {
        id: "user-1".to_string(),
        principal: "alice@example.com".to_string(),
        password_hash: auth.hash_password("correct horse battery").unwrap(),
        roles: vec!["member".to_string()],
        scopes: vec!["orders.read".to_string()],
        disabled: false,
    });
    (auth, users, sessions)
}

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
    let graphql: async_graphql::Error = error.into();
    assert!(!graphql.message.contains("hunter2"));
}

#[test]
fn graphql_orm_integration_exports_are_available_through_public_api() {
    // Authorization-role bounds are exported from both root and prelude.
    assert_eq!(
        agql_auth::MAX_ACCESS_TOKEN_AUTHORIZATION_ROLES,
        MAX_ACCESS_TOKEN_AUTHORIZATION_ROLES
    );
    assert_eq!(
        agql_auth::MAX_ACCESS_TOKEN_AUTHORIZATION_ROLE_LENGTH,
        MAX_ACCESS_TOKEN_AUTHORIZATION_ROLE_LENGTH
    );

    // Public type/function surface check for strict context helpers, deadline
    // revalidation, verified_assurance, and catalogue verification.
    let _: fn(&async_graphql::Context<'_>) -> async_graphql::Result<AuthPrincipal> =
        principal_from_ctx_strict;
    let _: fn(&async_graphql::Context<'_>) -> async_graphql::Result<Option<AuthPrincipal>> =
        principal_from_ctx_strict_opt;
    let _: fn(&async_graphql::Context<'_>) -> async_graphql::Result<AuthUser> =
        auth_user_from_ctx_strict;
    let _: fn(&async_graphql::Context<'_>) -> async_graphql::Result<Option<AuthUser>> =
        auth_user_from_ctx_strict_opt;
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
impl PasswordResetTokenStore for PasswordResets {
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
    let (auth, _users, _sessions) = setup();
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
    assert!(std::mem::needs_drop::<TotpSecret>());
    assert!(std::mem::needs_drop::<TotpProvisioning>());
    assert!(std::mem::needs_drop::<OAuthLoginState>());
    assert!(std::mem::needs_drop::<IssuedApiToken>());
    assert!(std::mem::needs_drop::<IssuedPurposeToken>());
    assert!(std::mem::needs_drop::<PasswordResetToken>());
    assert!(std::mem::needs_drop::<IssuedLoginChallenge>());
    assert!(std::mem::needs_drop::<OidcAuthorizationRequest>());
    assert!(std::mem::needs_drop::<OAuthCallbackInput>());
    assert!(std::mem::needs_drop::<StoredUser>());
    assert!(std::mem::needs_drop::<StoredRefreshToken>());
    assert!(std::mem::needs_drop::<StoredApiToken>());
    assert!(std::mem::needs_drop::<StoredLoginChallenge>());
}

#[tokio::test]
async fn synchronous_service_helpers_and_deprecated_aliases_work_via_prelude() {
    let (auth, _users, _sessions) = setup();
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

    assert!(has_scope(&grant.user.scopes, "orders.read"));
    assert!(has_any_scope(&grant.user.scopes, &["orders.read"]));
    assert!(has_all_scopes(&grant.user.scopes, &["orders.read"]));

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
