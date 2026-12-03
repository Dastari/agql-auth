use jsonwebtoken::decode;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::AuthService;
use crate::config::ClientMetadata;
use crate::models::AuthRateLimitFlow;
use crate::models::{PasswordResetToken, VerifiedPasswordResetToken};
use crate::stores::{PasswordResetTokenStore, RefreshTokenStore, UserStore};
use crate::util::map_password_reset_decode_error;
use crate::{AuthError, AuthResult, RefreshTokenRevocationReason};

const PASSWORD_RESET_TOKEN_TYPE: &str = "password_reset";
const PASSWORD_RESET_TOKEN_PURPOSE: &str = "password_reset";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PasswordResetTokenClaims {
    sub: String,
    jti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
    purpose: String,
    iss: String,
    aud: String,
    exp: i64,
    iat: i64,
}

impl<U, R> AuthService<U, R>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
{
    /// Issues a password-reset token with the default one-hour TTL and records
    /// it in `store`.
    ///
    /// Shares the contract of [`Self::issue_password_reset_token_with_store`].
    pub async fn issue_password_reset_token<S>(
        &self,
        store: &S,
        user_id: impl Into<String>,
    ) -> AuthResult<PasswordResetToken>
    where
        S: PasswordResetTokenStore,
    {
        self.issue_password_reset_token_with_store(store, user_id, Duration::hours(1))
            .await
    }

    /// Signs a reset token. Callers must record it before returning it: a
    /// token without a store record could only pass validation, which is
    /// repeatable until expiry, so the crate never hands one out.
    fn sign_password_reset_token(
        &self,
        user_id: impl Into<String>,
        ttl: Duration,
    ) -> AuthResult<(PasswordResetToken, OffsetDateTime)> {
        let user_id = user_id.into();
        if user_id.trim().is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "password-reset user_id must not be empty".to_string(),
            ));
        }
        let issued_at = self.session_clock.now();
        let expires_at = crate::util::checked_jwt_expiry(issued_at, ttl, "password-reset ttl")?;
        let expires_at = OffsetDateTime::from_unix_timestamp(expires_at.unix_timestamp())
            .map_err(|_| AuthError::TokenCreation("invalid password-reset expiry".to_string()))?;
        let token_id = Uuid::new_v4();
        let claims = PasswordResetTokenClaims {
            sub: user_id.clone(),
            jti: token_id.to_string(),
            typ: Some(PASSWORD_RESET_TOKEN_TYPE.to_string()),
            purpose: PASSWORD_RESET_TOKEN_PURPOSE.to_string(),
            iss: self.config.issuer.clone(),
            aud: self.config.audience.clone(),
            exp: expires_at.unix_timestamp(),
            iat: issued_at.unix_timestamp(),
        };

        let token = self.encode_local_jwt(&claims)?;

        Ok((
            PasswordResetToken {
                user_id,
                token_id,
                token,
                expires_at,
            },
            issued_at,
        ))
    }

    /// Issues a password-reset token, atomically replacing the user's other
    /// outstanding reset tokens in `store`.
    ///
    /// Only the newest token for a user can be consumed. Concurrent issuances
    /// serialize in [`PasswordResetTokenStore::replace_password_reset_token`],
    /// so they cannot mutually invalidate each other or leave orphan tokens on
    /// partial failure. This does not send delivery, check user state or apply
    /// request admission; call [`Self::should_process_password_reset_request`]
    /// first.
    pub async fn issue_password_reset_token_with_store<S>(
        &self,
        store: &S,
        user_id: impl Into<String>,
        ttl: Duration,
    ) -> AuthResult<PasswordResetToken>
    where
        S: PasswordResetTokenStore,
    {
        let (issued, issued_at) = self.sign_password_reset_token(user_id, ttl)?;
        store
            .replace_password_reset_token(
                issued.token_id,
                &issued.user_id,
                issued.expires_at,
                issued_at,
            )
            .await?;
        Ok(issued)
    }

    /// Validates a signed reset token without consulting or consuming its store.
    ///
    /// Checks cryptographic claims, the reset `typ` and purpose, and expiry, not
    /// one-time use, store
    /// revocation, attempt limits, current user state or a password change.
    /// Repeated validation can succeed for the same token. Never use validation
    /// alone to authorize a reset; use
    /// [`Self::consume_password_reset_token_with_metadata`], then perform the
    /// host's password update and required session revocation with appropriate
    /// transaction/fencing and recovery behavior.
    pub fn authenticate_password_reset_token(
        &self,
        token: &str,
    ) -> AuthResult<VerifiedPasswordResetToken> {
        let decoding_key = self
            .local_jwt_decoding_key(token)
            .map_err(|_| AuthError::InvalidPasswordResetToken)?;
        let validation = self.validation_for_audience(&self.config.audience);
        let token_data = decode::<PasswordResetTokenClaims>(token, &decoding_key, &validation)
            .map_err(map_password_reset_decode_error)?;
        let claims = token_data.claims;
        if claims.typ.as_deref() != Some(PASSWORD_RESET_TOKEN_TYPE)
            || claims.purpose != PASSWORD_RESET_TOKEN_PURPOSE
            || claims.sub.trim().is_empty()
        {
            return Err(AuthError::InvalidPasswordResetToken);
        }

        let token_id =
            Uuid::parse_str(&claims.jti).map_err(|_| AuthError::InvalidPasswordResetToken)?;
        let issued_at = OffsetDateTime::from_unix_timestamp(claims.iat)
            .map_err(|_| AuthError::InvalidPasswordResetToken)?;
        let expires_at = OffsetDateTime::from_unix_timestamp(claims.exp)
            .map_err(|_| AuthError::InvalidPasswordResetToken)?;
        if expires_at <= self.session_clock.now() {
            return Err(AuthError::PasswordResetTokenExpired);
        }

        Ok(VerifiedPasswordResetToken {
            user_id: claims.sub,
            token_id,
            issued_at,
            expires_at,
        })
    }

    /// Validates and consumes a password-reset token exactly once.
    pub async fn consume_password_reset_token<S>(
        &self,
        store: &S,
        token: &str,
    ) -> AuthResult<VerifiedPasswordResetToken>
    where
        S: PasswordResetTokenStore,
    {
        self.consume_password_reset_token_with_metadata(store, token, ClientMetadata::default())
            .await
    }

    /// Validates and atomically consumes a reset ID with configured abuse
    /// protection, then invalidates the user's other outstanding reset tokens.
    ///
    /// It then revokes every refresh token of the user through
    /// [`Self::revoke_user_sessions`], so no refresh session survives a reset.
    ///
    /// Requires an atomic [`PasswordResetTokenStore`] implementation. If sibling
    /// invalidation or session revocation fails the token stays consumed and
    /// the error is returned; the user needs a fresh reset. This does not
    /// update a password, revoke API tokens or invalidate access tokens already
    /// issued. The host binds the verified user, persists the new password and
    /// implements any further revocation and recovery/fencing if a step fails
    /// after consumption.
    pub async fn consume_password_reset_token_with_metadata<S>(
        &self,
        store: &S,
        token: &str,
        metadata: ClientMetadata,
    ) -> AuthResult<VerifiedPasswordResetToken>
    where
        S: PasswordResetTokenStore,
    {
        let verified = self
            .consume_one_password_reset_token(store, token, metadata)
            .await?;
        store
            .invalidate_password_reset_tokens_for_user(
                &verified.user_id,
                None,
                self.session_clock.now(),
            )
            .await?;
        // A consumed reset proves the account may be compromised: end every
        // refresh session before the host writes the new password.
        self.revoke_user_sessions(
            &verified.user_id,
            RefreshTokenRevocationReason::AdminRevoked,
        )
        .await?;
        Ok(verified)
    }

    async fn consume_one_password_reset_token<S>(
        &self,
        store: &S,
        token: &str,
        metadata: ClientMetadata,
    ) -> AuthResult<VerifiedPasswordResetToken>
    where
        S: PasswordResetTokenStore,
    {
        let policy = &self.config.rate_limits.credential;
        let client_keys = self.rate_limit_keys(
            AuthRateLimitFlow::PasswordResetTokenConsumption,
            None,
            &metadata,
        );
        let client_permit = self.reject_if_rate_limited(policy, &client_keys).await?;

        let verified = match self.authenticate_password_reset_token(token) {
            Ok(verified) => verified,
            Err(err) => {
                self.record_rate_limit_attempt_with_permit(policy, client_permit)
                    .await?;
                return Err(err);
            }
        };
        let principal_keys = self.principal_rate_limit_keys(
            AuthRateLimitFlow::PasswordResetTokenConsumption,
            &verified.user_id,
        );
        let mut rate_limit_permit = self.reject_if_rate_limited(policy, &principal_keys).await?;
        rate_limit_permit.extend(client_permit);
        let reservation = self
            .reserve_credential_attempt_with_permit(policy, rate_limit_permit)
            .await?;

        let now = self.session_clock.now();
        if verified.expires_at <= now {
            self.settle_rate_limit_failure(policy, reservation).await?;
            return Err(AuthError::PasswordResetTokenExpired);
        }

        let consumed = store
            .consume_password_reset_token(verified.token_id, now)
            .await?;
        if !consumed {
            let expired = verified.expires_at <= self.session_clock.now();
            self.settle_rate_limit_failure(policy, reservation).await?;
            if expired {
                return Err(AuthError::PasswordResetTokenExpired);
            }
            return Err(AuthError::PasswordResetTokenReplayed);
        }
        if verified.expires_at <= self.session_clock.now() {
            self.settle_rate_limit_failure(policy, reservation).await?;
            return Err(AuthError::PasswordResetTokenExpired);
        }
        self.settle_rate_limit_success(policy, reservation).await?;
        Ok(verified)
    }
}
