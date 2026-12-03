use std::collections::BTreeMap;

use jsonwebtoken::decode;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::AuthService;
use crate::AuthResult;
use crate::errors::AuthError;
use crate::models::{
    IssuedPurposeToken, PurposeTokenIssueRequest, PurposeTokenValidation, VerifiedPurposeToken,
};
use crate::stores::{PurposeTokenReplayStore, RefreshTokenStore, UserStore};
use crate::util::map_purpose_token_decode_error;

const PURPOSE_TOKEN_TYPE: &str = "purpose_token";

const RESERVED_PURPOSE_TOKEN_CLAIMS: &[&str] = &[
    "typ", "jti", "sub", "sid", "scope", "scopes", "purpose", "iss", "aud", "exp", "iat", "nbf",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PurposeTokenClaims {
    typ: String,
    // Optional on decode so purpose tokens minted before 0.27 still pass
    // plain validation; consumption requires it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jti: Option<String>,
    sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sid: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    purpose: String,
    iss: String,
    aud: String,
    exp: i64,
    iat: i64,
    #[serde(flatten)]
    custom: BTreeMap<String, JsonValue>,
}

impl<U, R> AuthService<U, R>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
{
    /// Issues a short-lived JWT for a specific non-session purpose.
    ///
    /// Purpose tokens are signed with the same configured local key material as
    /// access tokens but carry a distinct `typ`, exact `purpose`, and caller
    /// supplied `aud` claim. Validate them with
    /// [`AuthService::authenticate_purpose_token`], not
    /// [`AuthService::authenticate_access_token`]. An audience reserved by
    /// [`Self::into_shared_with_fixed_audience_delegation`] is refused.
    ///
    /// Every token carries a random `jti` ([`IssuedPurposeToken::token_id`]).
    /// The token is a bearer credential: [`Self::authenticate_purpose_token`]
    /// accepts it repeatedly until `exp`. Use
    /// [`Self::consume_purpose_token`] where a grant must be single-use.
    pub fn issue_purpose_token(
        &self,
        request: PurposeTokenIssueRequest,
    ) -> AuthResult<IssuedPurposeToken> {
        validate_purpose_token_issue_request(&request)?;
        if self
            .fixed_delegation_audience
            .as_deref()
            .is_some_and(|reserved| reserved.eq_ignore_ascii_case(&request.audience))
        {
            return Err(AuthError::Forbidden);
        }
        let issued_at = self.session_clock.now();
        let expires_at =
            crate::util::checked_jwt_expiry(issued_at, request.ttl, "purpose-token ttl")?;
        let token_id = Uuid::new_v4();
        let claims = PurposeTokenClaims {
            typ: PURPOSE_TOKEN_TYPE.to_string(),
            jti: Some(token_id.to_string()),
            sub: request.subject.clone(),
            sid: request.session_id.map(|session_id| session_id.to_string()),
            scopes: request.scopes.clone(),
            purpose: request.purpose.clone(),
            iss: self.config.issuer.clone(),
            aud: request.audience.clone(),
            exp: expires_at.unix_timestamp(),
            iat: issued_at.unix_timestamp(),
            custom: request.claims.clone(),
        };
        let token = self.encode_local_jwt(&claims)?;

        Ok(IssuedPurposeToken {
            token,
            token_id,
            subject: request.subject,
            purpose: request.purpose,
            audience: request.audience,
            session_id: request.session_id,
            scopes: request.scopes,
            claims: request.claims,
            expires_at,
        })
    }

    /// Validates a short-lived purpose token with exact purpose and audience.
    ///
    /// Validation is stateless and repeatable: the same token passes again
    /// until it expires. For a single-use grant call
    /// [`Self::consume_purpose_token`] instead.
    pub fn authenticate_purpose_token(
        &self,
        token: &str,
        expected: PurposeTokenValidation,
    ) -> AuthResult<VerifiedPurposeToken> {
        if expected.purpose.trim().is_empty() || expected.audience.trim().is_empty() {
            return Err(AuthError::InvalidPurposeToken);
        }

        let decoding_key = self
            .local_jwt_decoding_key(token)
            .map_err(|_| AuthError::InvalidPurposeToken)?;
        let validation = self.validation_for_audience(&expected.audience);
        let token_data = decode::<PurposeTokenClaims>(token, &decoding_key, &validation)
            .map_err(map_purpose_token_decode_error)?;
        let claims = token_data.claims;
        if claims.typ != PURPOSE_TOKEN_TYPE
            || claims.purpose != expected.purpose
            || claims.aud != expected.audience
            || claims.sub.trim().is_empty()
        {
            return Err(AuthError::InvalidPurposeToken);
        }
        if claims.exp <= self.session_clock.now().unix_timestamp() {
            return Err(AuthError::PurposeTokenExpired);
        }

        let session_id = claims
            .sid
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| AuthError::InvalidPurposeToken)?;
        let token_id = claims
            .jti
            .as_deref()
            .map(Uuid::parse_str)
            .transpose()
            .map_err(|_| AuthError::InvalidPurposeToken)?;
        let issued_at = OffsetDateTime::from_unix_timestamp(claims.iat)
            .map_err(|_| AuthError::InvalidPurposeToken)?;
        let expires_at = OffsetDateTime::from_unix_timestamp(claims.exp)
            .map_err(|_| AuthError::InvalidPurposeToken)?;

        Ok(VerifiedPurposeToken {
            token_id,
            subject: claims.sub,
            purpose: claims.purpose,
            audience: claims.aud,
            session_id,
            scopes: claims.scopes,
            claims: claims.custom,
            issued_at,
            expires_at,
        })
    }

    /// Validates a purpose token like [`Self::authenticate_purpose_token`] and
    /// consumes its `jti` in `store`, so the token succeeds at most once.
    ///
    /// The store must record the id atomically (insert-if-absent) and keep it
    /// until the token's expiry. A replay returns
    /// [`AuthError::PurposeTokenReplayed`]. Tokens without a `jti` (minted
    /// before 0.27) cannot be consumed and return
    /// [`AuthError::InvalidPurposeToken`]. A store failure fails closed.
    pub async fn consume_purpose_token<S>(
        &self,
        token: &str,
        expected: PurposeTokenValidation,
        store: &S,
    ) -> AuthResult<VerifiedPurposeToken>
    where
        S: PurposeTokenReplayStore + ?Sized,
    {
        let verified = self.authenticate_purpose_token(token, expected)?;
        let token_id = verified.token_id.ok_or(AuthError::InvalidPurposeToken)?;
        if store
            .consume_purpose_token(token_id, verified.expires_at)
            .await?
        {
            Ok(verified)
        } else {
            Err(AuthError::PurposeTokenReplayed)
        }
    }
}

fn validate_purpose_token_issue_request(request: &PurposeTokenIssueRequest) -> AuthResult<()> {
    if request.subject.trim().is_empty() {
        return Err(AuthError::InvalidConfiguration(
            "purpose token subject must not be empty".to_string(),
        ));
    }
    if request.purpose.trim().is_empty() {
        return Err(AuthError::InvalidConfiguration(
            "purpose token purpose must not be empty".to_string(),
        ));
    }
    if request.audience.trim().is_empty() {
        return Err(AuthError::InvalidConfiguration(
            "purpose token audience must not be empty".to_string(),
        ));
    }
    if request.ttl <= Duration::ZERO {
        return Err(AuthError::InvalidConfiguration(
            "purpose token ttl must be greater than zero".to_string(),
        ));
    }

    for key in request.claims.keys() {
        if key.trim().is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "purpose token custom claim name must not be empty".to_string(),
            ));
        }
        if is_reserved_purpose_token_claim(key) {
            return Err(AuthError::InvalidConfiguration(format!(
                "purpose token custom claim '{key}' is reserved"
            )));
        }
    }

    Ok(())
}

fn is_reserved_purpose_token_claim(key: &str) -> bool {
    RESERVED_PURPOSE_TOKEN_CLAIMS
        .iter()
        .any(|reserved| key.eq_ignore_ascii_case(reserved))
}
