#[cfg(all(feature = "password", feature = "totp"))]
mod abuse_controls;
#[cfg(feature = "api-tokens")]
mod api_token_binding;
#[cfg(feature = "api-tokens")]
mod api_tokens;
mod assurance;
mod assurance_policy_edges;
#[cfg(all(feature = "graphql", feature = "password", feature = "totp"))]
mod auth_lifecycle;
mod bounded_memory;
#[cfg(feature = "password")]
mod challenge_admission;
#[cfg(feature = "password")]
mod challenge_binding;
#[cfg(feature = "password")]
mod challenges;
#[cfg(feature = "graphql")]
mod channel;
mod claims_and_status;
#[cfg(all(feature = "password", feature = "api-tokens"))]
mod clock_unification;
#[cfg(all(feature = "graphql", feature = "api-tokens"))]
mod combined;
mod config_validation;
mod confirmation;
mod consumer_refresh_store;
#[cfg(feature = "password")]
mod consumer_store;
#[cfg(feature = "password")]
mod current_authority;
mod delegation_reference;
mod error_display;
mod grant;
#[cfg(feature = "graphql")]
mod graphql_orm_integration;
#[cfg(feature = "graphql")]
mod graphql_refresh_cookie;
#[cfg(feature = "graphql")]
mod graphql_transport;
#[cfg(feature = "graphql")]
mod guard_edges;
mod hot_path_optimizations;
mod jwt_signing;
mod key_rotation;
mod model_redaction;
#[cfg(feature = "oauth2")]
mod oauth2;
#[cfg(all(feature = "oidc", feature = "oauth2"))]
mod oauth_callback_binding;
#[cfg(feature = "oidc")]
mod oidc;
#[cfg(feature = "oidc")]
mod oidc_client_credentials;
#[cfg(all(feature = "oidc", feature = "oauth2"))]
mod oidc_hardening;
#[cfg(feature = "password")]
mod password_hashing;
#[cfg(feature = "password")]
mod password_login;
#[cfg(feature = "password")]
mod password_reset_siblings;
#[cfg(feature = "pqc")]
mod pqc;
mod principal_reference;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
mod provider_http;
mod purpose_token_replay;
#[cfg(all(feature = "password", feature = "totp"))]
mod rate_limits;
#[cfg(feature = "password")]
mod recovery;
mod refresh_reuse_grace;
mod refresh_store_conformance;
mod scope_match;
mod scopes;
#[cfg(all(feature = "password", feature = "totp"))]
mod service_hardening;
#[cfg(feature = "password")]
mod session_lifetime;
mod time_invariants;
mod token_config;
#[cfg(feature = "totp")]
mod totp;
mod validation_defaults;
mod validator;
mod zeroization;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use time::OffsetDateTime;
use uuid::Uuid;

#[cfg(feature = "api-tokens")]
use crate::util::hash_api_token;
use crate::*;

#[derive(Clone, Default)]
pub(super) struct MemoryUserStore {
    users_by_id: Arc<Mutex<HashMap<String, StoredUser>>>,
    principal_to_id: Arc<Mutex<HashMap<String, String>>>,
}

impl MemoryUserStore {
    #[allow(dead_code)]
    pub(super) fn corrupt_returned_id(&self, user_id: &str) {
        self.users_by_id
            .lock()
            .unwrap()
            .get_mut(user_id)
            .unwrap()
            .id = "wrong-id".into();
    }

    #[allow(dead_code)]
    pub(super) fn remove(&self, user_id: &str) {
        if let Some(user) = self.users_by_id.lock().unwrap().remove(user_id) {
            self.principal_to_id.lock().unwrap().remove(&user.principal);
        }
    }

    pub(super) fn insert(&self, user: StoredUser) {
        let user_id = user.id.clone();
        let principal = user.principal.clone();
        self.users_by_id
            .lock()
            .unwrap()
            .insert(user_id.clone(), user);
        self.principal_to_id
            .lock()
            .unwrap()
            .insert(principal, user_id);
    }
}

#[async_trait]
impl UserStore for MemoryUserStore {
    async fn find_user_by_principal(
        &self,
        principal: &str,
    ) -> crate::AuthResult<Option<StoredUser>> {
        let user_id = self.principal_to_id.lock().unwrap().get(principal).cloned();
        Ok(user_id.and_then(|id| self.users_by_id.lock().unwrap().get(&id).cloned()))
    }

    async fn find_user_by_id(&self, user_id: &str) -> crate::AuthResult<Option<StoredUser>> {
        Ok(self.users_by_id.lock().unwrap().get(user_id).cloned())
    }
}

#[derive(Clone, Default)]
pub(super) struct MemoryRefreshTokenStore {
    pub(super) tokens_by_id: Arc<Mutex<HashMap<Uuid, StoredRefreshToken>>>,
    token_hash_to_id: Arc<Mutex<HashMap<String, Uuid>>>,
    pub(super) family_revocations:
        Arc<Mutex<Vec<(Uuid, OffsetDateTime, RefreshTokenRevocationReason)>>>,
    pub(super) rotations: Arc<Mutex<u32>>,
}

impl MemoryRefreshTokenStore {
    pub(super) fn get_by_hash(&self, token_hash: &str) -> Option<StoredRefreshToken> {
        let token_id = self
            .token_hash_to_id
            .lock()
            .unwrap()
            .get(token_hash)
            .copied()?;
        self.tokens_by_id.lock().unwrap().get(&token_id).cloned()
    }
}

#[async_trait]
impl RefreshTokenStore for MemoryRefreshTokenStore {
    async fn insert_refresh_token(&self, token: StoredRefreshToken) -> crate::AuthResult<()> {
        self.token_hash_to_id
            .lock()
            .unwrap()
            .insert(token.token_hash.clone(), token.id);
        self.tokens_by_id.lock().unwrap().insert(token.id, token);
        Ok(())
    }

    async fn find_refresh_token_by_hash(
        &self,
        token_hash: &str,
    ) -> crate::AuthResult<Option<StoredRefreshToken>> {
        Ok(self.get_by_hash(token_hash))
    }

    async fn revoke_refresh_token(
        &self,
        token_id: Uuid,
        revoked_at: OffsetDateTime,
        replaced_by_token_id: Option<Uuid>,
        _reason: RefreshTokenRevocationReason,
    ) -> crate::AuthResult<()> {
        if let Some(token) = self.tokens_by_id.lock().unwrap().get_mut(&token_id)
            && token.revoked_at.is_none()
        {
            token.revoked_at = Some(revoked_at);
            token.replaced_by_token_id = replaced_by_token_id;
        }
        Ok(())
    }

    async fn revoke_refresh_token_family(
        &self,
        session_family_id: Uuid,
        revoked_at: OffsetDateTime,
        reason: RefreshTokenRevocationReason,
    ) -> crate::AuthResult<()> {
        self.family_revocations.lock().unwrap().push((
            session_family_id,
            revoked_at,
            reason.clone(),
        ));
        for token in self.tokens_by_id.lock().unwrap().values_mut() {
            if token.session_family_id == session_family_id && token.revoked_at.is_none() {
                token.revoked_at = Some(revoked_at);
            }
        }
        Ok(())
    }

    async fn revoke_refresh_tokens_for_user(
        &self,
        user_id: &str,
        revoked_at: OffsetDateTime,
        _reason: RefreshTokenRevocationReason,
    ) -> crate::AuthResult<u64> {
        let mut revoked = 0;
        for token in self.tokens_by_id.lock().unwrap().values_mut() {
            if token.user_id == user_id && token.revoked_at.is_none() {
                token.revoked_at = Some(revoked_at);
                revoked += 1;
            }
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
    ) -> crate::AuthResult<bool> {
        let mut token_hash_to_id = self.token_hash_to_id.lock().unwrap();
        let mut tokens = self.tokens_by_id.lock().unwrap();
        let Some(current) = tokens.get_mut(&current_token_id) else {
            return Ok(false);
        };
        if current.revoked_at.is_some() {
            return Ok(false);
        }

        *self.rotations.lock().unwrap() += 1;
        current.last_used_at = Some(rotated_at);
        current.ip_address = ip_address;
        current.user_agent = user_agent;
        current.revoked_at = Some(rotated_at);
        current.replaced_by_token_id = Some(replacement.id);

        token_hash_to_id.insert(replacement.token_hash.clone(), replacement.id);
        tokens.insert(replacement.id, replacement);
        Ok(true)
    }

    async fn find_live_refresh_tokens_in_family(
        &self,
        session_family_id: Uuid,
    ) -> crate::AuthResult<Option<Vec<StoredRefreshToken>>> {
        Ok(Some(
            self.tokens_by_id
                .lock()
                .unwrap()
                .values()
                .filter(|token| {
                    token.session_family_id == session_family_id && token.revoked_at.is_none()
                })
                .cloned()
                .collect(),
        ))
    }
}

pub(super) const TEST_HS256_SECRET: &str = "test-secret-must-be-at-least-32-bytes";

#[cfg(feature = "api-tokens")]
#[derive(Clone, Default)]
pub(super) struct MemoryApiTokenStore {
    pub(super) tokens_by_id: Arc<Mutex<HashMap<Uuid, StoredApiToken>>>,
    token_hash_to_id: Arc<Mutex<HashMap<String, Uuid>>>,
}

#[cfg(feature = "api-tokens")]
impl MemoryApiTokenStore {
    pub(super) fn get_by_hash(&self, token_hash: &str) -> Option<StoredApiToken> {
        let token_id = self
            .token_hash_to_id
            .lock()
            .unwrap()
            .get(token_hash)
            .copied()?;
        self.tokens_by_id.lock().unwrap().get(&token_id).cloned()
    }

    pub(super) fn get_by_raw_token(&self, token: &str) -> Option<StoredApiToken> {
        self.get_by_hash(&hash_api_token(token))
    }
}

#[cfg(feature = "api-tokens")]
#[async_trait]
impl ApiTokenStore for MemoryApiTokenStore {
    async fn insert_api_token(&self, token: StoredApiToken) -> crate::AuthResult<()> {
        self.token_hash_to_id
            .lock()
            .unwrap()
            .insert(token.token_hash.clone(), token.id);
        self.tokens_by_id.lock().unwrap().insert(token.id, token);
        Ok(())
    }

    async fn find_api_token_by_hash(
        &self,
        token_hash: &str,
    ) -> crate::AuthResult<Option<StoredApiToken>> {
        Ok(self.get_by_hash(token_hash))
    }

    async fn touch_api_token(
        &self,
        token_id: Uuid,
        used_at: OffsetDateTime,
        ip_address: Option<String>,
        user_agent: Option<String>,
    ) -> crate::AuthResult<()> {
        if let Some(token) = self.tokens_by_id.lock().unwrap().get_mut(&token_id) {
            token.last_used_at = Some(used_at);
            token.ip_address = ip_address;
            token.user_agent = user_agent;
        }
        Ok(())
    }

    async fn revoke_api_token(
        &self,
        token_id: Uuid,
        revoked_at: OffsetDateTime,
        _reason: ApiTokenRevocationReason,
    ) -> crate::AuthResult<()> {
        if let Some(token) = self.tokens_by_id.lock().unwrap().get_mut(&token_id) {
            token.revoked_at = Some(revoked_at);
        }
        Ok(())
    }

    async fn revoke_api_tokens_for_principal(
        &self,
        subject: &str,
        principal_kind: &ApiTokenPrincipalKind,
        revoked_at: OffsetDateTime,
        _reason: ApiTokenRevocationReason,
    ) -> crate::AuthResult<u64> {
        let mut revoked = 0;
        for token in self.tokens_by_id.lock().unwrap().values_mut() {
            if token.subject == subject
                && token.principal_kind == *principal_kind
                && token.revoked_at.is_none()
            {
                token.revoked_at = Some(revoked_at);
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    async fn revoke_api_tokens_for_resource(
        &self,
        resource_type: &str,
        resource_id: &str,
        revoked_at: OffsetDateTime,
        _reason: ApiTokenRevocationReason,
    ) -> crate::AuthResult<u64> {
        let mut revoked = 0;
        for token in self.tokens_by_id.lock().unwrap().values_mut() {
            if token.resource_type.as_deref() == Some(resource_type)
                && token.resource_id.as_deref() == Some(resource_id)
                && token.revoked_at.is_none()
            {
                token.revoked_at = Some(revoked_at);
                revoked += 1;
            }
        }
        Ok(revoked)
    }
}

#[derive(Clone)]
struct MemoryPasswordResetRecord {
    user_id: String,
    expires_at: OffsetDateTime,
    consumed_at: Option<OffsetDateTime>,
    invalidated_at: Option<OffsetDateTime>,
}

#[derive(Clone, Default)]
pub(super) struct MemoryPasswordResetStore {
    records: Arc<Mutex<HashMap<Uuid, MemoryPasswordResetRecord>>>,
}

impl MemoryPasswordResetStore {
    #[allow(dead_code)]
    pub(super) fn insert_raw(&self, token_id: Uuid, user_id: &str, expires_at: OffsetDateTime) {
        self.records.lock().unwrap().insert(
            token_id,
            MemoryPasswordResetRecord {
                user_id: user_id.to_string(),
                expires_at,
                consumed_at: None,
                invalidated_at: None,
            },
        );
    }
}

#[async_trait]
impl PasswordResetTokenStore for MemoryPasswordResetStore {
    async fn replace_password_reset_token(
        &self,
        token_id: Uuid,
        user_id: &str,
        expires_at: OffsetDateTime,
        issued_at: OffsetDateTime,
    ) -> crate::AuthResult<u64> {
        let mut records = self.records.lock().unwrap();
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
            MemoryPasswordResetRecord {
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
    ) -> crate::AuthResult<bool> {
        let mut records = self.records.lock().unwrap();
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
    ) -> crate::AuthResult<u64> {
        let mut records = self.records.lock().unwrap();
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

#[allow(dead_code)]
#[derive(Clone, Default)]
pub(super) struct MemoryLoginChallengeStore {
    pub(super) challenges: Arc<Mutex<HashMap<Uuid, StoredLoginChallenge>>>,
}

#[async_trait]
impl LoginChallengeStore for MemoryLoginChallengeStore {
    async fn insert_login_challenge(
        &self,
        challenge: StoredLoginChallenge,
    ) -> crate::AuthResult<()> {
        let mut challenges = self.challenges.lock().unwrap();
        if challenges.contains_key(&challenge.id) {
            return Err(AuthError::Store("duplicate challenge id".into()));
        }
        challenges.insert(challenge.id, challenge);
        Ok(())
    }

    async fn find_login_challenge(
        &self,
        challenge_id: Uuid,
    ) -> crate::AuthResult<Option<StoredLoginChallenge>> {
        Ok(self.challenges.lock().unwrap().get(&challenge_id).cloned())
    }

    async fn reserve_login_challenge_attempt(
        &self,
        challenge_id: Uuid,
        attempted_at: OffsetDateTime,
    ) -> crate::AuthResult<StoredLoginChallenge> {
        let mut challenges = self.challenges.lock().unwrap();
        let Some(challenge) = challenges.get_mut(&challenge_id) else {
            return Err(AuthError::InvalidLoginChallenge);
        };
        if challenge.is_consumed() {
            return Err(AuthError::LoginChallengeReplayed);
        }
        if challenge.is_expired(attempted_at) {
            return Err(AuthError::LoginChallengeExpired);
        }
        if challenge.attempts_exhausted() {
            return Err(AuthError::LoginChallengeAttemptsExhausted);
        }
        challenge.attempts += 1;
        Ok(challenge.clone())
    }

    async fn consume_login_challenge(
        &self,
        challenge_id: Uuid,
        consumed_at: OffsetDateTime,
    ) -> crate::AuthResult<bool> {
        let mut challenges = self.challenges.lock().unwrap();
        let Some(challenge) = challenges.get_mut(&challenge_id) else {
            return Ok(false);
        };
        if challenge.is_consumed() || challenge.is_expired(consumed_at) || challenge.attempts == 0 {
            return Ok(false);
        }
        challenge.consumed_at = Some(consumed_at);
        Ok(true)
    }
}

pub(super) fn test_auth_service(
    user_store: MemoryUserStore,
    refresh_store: MemoryRefreshTokenStore,
) -> AuthService<MemoryUserStore, MemoryRefreshTokenStore> {
    AuthService::new(
        AuthConfig::new(TEST_HS256_SECRET),
        Arc::new(user_store),
        Arc::new(refresh_store),
    )
    .unwrap()
}

#[cfg(feature = "password")]
pub(super) fn stored_user(
    auth: &AuthService<MemoryUserStore, MemoryRefreshTokenStore>,
    id: &str,
    principal: &str,
    password: &str,
) -> StoredUser {
    StoredUser {
        id: id.to_string(),
        principal: principal.to_string(),
        password_hash: auth.hash_password(password).unwrap(),
        roles: vec!["CatalogEditor".to_string()],
        scopes: vec![
            "users.read".to_string(),
            "collection.collection-1.records.read".to_string(),
        ],
        disabled: false,
    }
}

#[cfg(not(feature = "password"))]
pub(super) fn stored_user(
    _auth: &AuthService<MemoryUserStore, MemoryRefreshTokenStore>,
    id: &str,
    principal: &str,
    _password: &str,
) -> StoredUser {
    StoredUser {
        id: id.to_string(),
        principal: principal.to_string(),
        password_hash: "test-placeholder-hash".to_string(),
        roles: vec!["CatalogEditor".to_string()],
        scopes: vec![
            "users.read".to_string(),
            "collection.collection-1.records.read".to_string(),
        ],
        disabled: false,
    }
}

pub(super) fn metadata() -> ClientMetadata {
    ClientMetadata {
        ip_address: Some("127.0.0.1".to_string()),
        user_agent: Some("test-agent".to_string()),
    }
}
