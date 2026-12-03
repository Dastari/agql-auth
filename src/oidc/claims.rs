use std::collections::HashMap;

use async_trait::async_trait;
use jsonwebtoken::{Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use time::OffsetDateTime;

use super::OidcProvider;
use super::discovery::OidcDiscoveryDocument;
use super::entra::{stable_external_subject, validate_microsoft_entra_claims};
use super::jwks::validate_cached_jwk_for_header;
use crate::config::OidcProviderKind;
use crate::models::{ExternalIdentity, ValidatedOidcClaims};
use crate::oauth_flow::parse_email_verified;
use crate::{AuthError, AuthResult, OidcAuthorizationOutcome, OidcAuthorizationPolicy};

/// Local roles, scopes, and optional host-accepted assurance derived from provider claims.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MappedClaims {
    /// Local roles to assign.
    pub roles: Vec<String>,
    /// Local scopes to assign.
    pub scopes: Vec<String>,
    /// Host-accepted assurance. `None` leaves local MFA unsatisfied.
    pub assurance: Option<crate::SessionAssurance>,
}

/// Local user resolution returned by an [`ExternalUserProvisioner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedExternalUser {
    /// Local user ID.
    pub user_id: String,
    /// Local roles for the issued session.
    pub roles: Vec<String>,
    /// Local scopes for the issued session.
    pub scopes: Vec<String>,
    /// Whether to link this external identity when no link exists yet.
    pub link_external_identity: bool,
}

impl ProvisionedExternalUser {
    /// Creates a provisioned external-user result that links by default.
    pub fn new(user_id: impl Into<String>, roles: Vec<String>, scopes: Vec<String>) -> Self {
        Self {
            user_id: user_id.into(),
            roles,
            scopes,
            link_external_identity: true,
        }
    }

    /// Creates a provisioned user using mapped local roles and scopes.
    pub fn from_mapped_claims(user_id: impl Into<String>, mapped_claims: &MappedClaims) -> Self {
        Self::new(
            user_id,
            mapped_claims.roles.clone(),
            mapped_claims.scopes.clone(),
        )
    }
}

#[async_trait]
/// Maps validated provider claims into local roles, scopes, and assurance.
pub trait ClaimsMapper: Send + Sync {
    /// Returns local roles, scopes, and optional host-accepted assurance.
    async fn map_claims(&self, claims: &ValidatedOidcClaims) -> AuthResult<MappedClaims>;
}

/// Claims mapper that assigns no roles or scopes.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopClaimsMapper;

#[async_trait]
impl ClaimsMapper for NoopClaimsMapper {
    async fn map_claims(&self, _claims: &ValidatedOidcClaims) -> AuthResult<MappedClaims> {
        Ok(MappedClaims::default())
    }
}

#[async_trait]
/// Host extension point for external user provisioning and account linking.
///
/// [`OidcProvider::login_with_callback`] re-reads the returned user from the
/// [`crate::AuthService`] user store before linking or issuing a session, and
/// refuses a missing user ([`AuthError::ExternalLoginRejected`]) or a disabled
/// one ([`AuthError::UserDisabled`]). The returned user ID must therefore name
/// a stored user. Implementations need not check `disabled` themselves, but
/// must apply any other account policy (deletion, lockout, email trust).
pub trait ExternalUserProvisioner: Send + Sync {
    /// Resolves a validated external identity to a local user.
    ///
    /// Implementations may create a user, link to an existing user, or reject
    /// the login by returning an error.
    async fn resolve_external_user(
        &self,
        claims: &ValidatedOidcClaims,
        existing_identity: Option<&ExternalIdentity>,
        mapped_claims: &MappedClaims,
    ) -> AuthResult<ProvisionedExternalUser>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawOidcIdTokenClaims {
    iss: String,
    aud: OneOrMany,
    sub: String,
    exp: i64,
    nbf: Option<i64>,
    iat: i64,
    auth_time: Option<i64>,
    amr: Option<Vec<String>>,
    acr: Option<String>,
    acrs: Option<Vec<String>>,
    nonce: Option<String>,
    azp: Option<String>,
    tid: Option<String>,
    oid: Option<String>,
    email: Option<String>,
    name: Option<String>,
    preferred_username: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    roles: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    groups: Vec<String>,
    #[serde(flatten)]
    extra: HashMap<String, JsonValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn into_vec(self) -> Vec<String> {
        match self {
            OneOrMany::One(value) => vec![value],
            OneOrMany::Many(values) => values,
        }
    }
}

impl OidcProvider {
    /// Validates an OIDC ID token against discovery, JWKS, audience, issuer, and nonce.
    ///
    /// `exp`, `nbf`, `iat` and `auth_time` are checked against the provider's
    /// clock (see [`Self::new_with_clock`]) with
    /// [`crate::OidcProviderConfig::clock_skew`]. For Microsoft Entra, a signing
    /// key that carries JWKS `issuer` metadata must match the token `iss`, with
    /// `{tenantid}` substituted by the token `tid`.
    pub async fn validate_id_token(
        &self,
        id_token: &str,
        expected_nonce: &str,
    ) -> AuthResult<ValidatedOidcClaims> {
        let discovery = self.discover_cached().await?;
        self.validate_id_token_with_discovery(id_token, expected_nonce, &discovery)
            .await
    }

    pub(super) async fn validate_id_token_with_discovery(
        &self,
        id_token: &str,
        expected_nonce: &str,
        discovery: &OidcDiscoveryDocument,
    ) -> AuthResult<ValidatedOidcClaims> {
        let header = decode_header(id_token).map_err(|_| {
            AuthError::OidcTokenValidation("ID token header is invalid".to_string())
        })?;
        let kid = header.kid.as_deref().ok_or_else(|| {
            AuthError::OidcTokenValidation("ID token header is missing kid".to_string())
        })?;

        if !self.allowed_id_token_algs.contains(&header.alg) {
            return Err(AuthError::OidcTokenValidation(format!(
                "ID token alg {:?} is not allowed",
                header.alg
            )));
        }

        let jwks = self.jwks_with_uri(&discovery.jwks_uri, false).await?;
        let jwks = if jwks.keys.contains_key(kid) {
            jwks
        } else if let Some(refresh_guard) = self.try_begin_forced_jwks_refresh()? {
            match self.jwks_with_uri(&discovery.jwks_uri, true).await {
                Ok(refreshed) => {
                    refresh_guard.record_success(self.clock.now());
                    refreshed
                }
                Err(error) => {
                    refresh_guard.record_failure(self.clock.now());
                    return Err(error);
                }
            }
        } else {
            return Err(AuthError::OidcTokenValidation("unknown key ID".to_string()));
        };

        let entry = jwks
            .keys
            .get(kid)
            .ok_or_else(|| AuthError::OidcTokenValidation("unknown key ID".to_string()))?;

        validate_cached_jwk_for_header(entry, header.alg)?;

        let decoding_key = entry.decoding_key.as_deref().ok_or_else(|| {
            AuthError::OidcTokenValidation("ID token verification key is invalid".to_string())
        })?;
        let mut validation = Validation::new(header.alg);
        validation.set_audience(std::slice::from_ref(&self.config.client_id));
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub", "iat"]);
        // `exp` and `nbf` are checked in `validate_claims` against the
        // injected clock rather than the system clock.
        validation.validate_exp = false;
        validation.validate_nbf = false;

        let token_data = decode::<RawOidcIdTokenClaims>(id_token, decoding_key, &validation)
            .map_err(|_| {
                AuthError::OidcTokenValidation(
                    "ID token signature, time, or claim types are invalid".to_string(),
                )
            })?;

        self.validate_claims(
            token_data.claims,
            expected_nonce,
            discovery,
            entry.issuer.as_deref(),
        )
    }

    fn validate_claims(
        &self,
        claims: RawOidcIdTokenClaims,
        expected_nonce: &str,
        discovery: &OidcDiscoveryDocument,
        key_issuer: Option<&str>,
    ) -> AuthResult<ValidatedOidcClaims> {
        let nonce = claims.nonce.clone().ok_or_else(|| {
            AuthError::OidcTokenValidation("ID token is missing nonce".to_string())
        })?;
        if nonce != expected_nonce {
            return Err(AuthError::OidcTokenValidation(
                "ID token nonce does not match authorization state".to_string(),
            ));
        }

        let audiences = claims.aud.clone().into_vec();
        self.validate_audiences(&audiences, claims.azp.as_deref())?;

        if !is_valid_oidc_subject(&claims.sub) {
            return Err(AuthError::OidcTokenValidation(
                "ID token sub is invalid".to_string(),
            ));
        }
        if let Some(tid) = claims.tid.as_deref()
            && !is_valid_tenant_id_claim(tid)
        {
            return Err(AuthError::OidcTokenValidation(
                "ID token tid is invalid".to_string(),
            ));
        }
        if let Some(oid) = claims.oid.as_deref()
            && !is_valid_object_id_claim(oid)
        {
            return Err(AuthError::OidcTokenValidation(
                "ID token oid is invalid".to_string(),
            ));
        }

        let tenant_id = claims.tid.clone();
        if !self.issuer_allowed(&claims.iss, tenant_id.as_deref(), discovery) {
            return Err(AuthError::OidcTokenValidation(
                "ID token issuer is not allowed".to_string(),
            ));
        }

        if matches!(self.config.provider_kind, OidcProviderKind::MicrosoftEntra) {
            validate_microsoft_entra_claims(
                &self.config,
                &claims.iss,
                tenant_id.as_deref(),
                key_issuer,
            )?;
        }

        let now_datetime = self.clock.now();
        let latest = now_datetime
            .checked_add(self.config.clock_skew)
            .ok_or_else(|| {
                AuthError::OidcTokenValidation("OIDC clock-skew arithmetic overflowed".to_string())
            })?;
        let earliest = now_datetime
            .checked_sub(self.config.clock_skew)
            .ok_or_else(|| {
                AuthError::OidcTokenValidation("OIDC clock-skew arithmetic overflowed".to_string())
            })?;
        if claims.exp <= earliest.unix_timestamp() {
            return Err(AuthError::OidcTokenValidation(
                "ID token signature, time, or claim types are invalid".to_string(),
            ));
        }
        if claims.nbf.is_some_and(|nbf| nbf > latest.unix_timestamp()) {
            return Err(AuthError::OidcTokenValidation(
                "ID token signature, time, or claim types are invalid".to_string(),
            ));
        }
        if claims.iat > latest.unix_timestamp() {
            return Err(AuthError::OidcTokenValidation(
                "ID token iat is in the future".to_string(),
            ));
        }

        if claims.auth_time.is_some_and(|auth_time| auth_time < 0) {
            return Err(AuthError::OidcTokenValidation(
                "ID token auth_time must be a non-negative timestamp".to_string(),
            ));
        }
        if claims
            .auth_time
            .is_some_and(|auth_time| auth_time > latest.unix_timestamp())
        {
            return Err(AuthError::OidcTokenValidation(
                "ID token auth_time is in the future".to_string(),
            ));
        }
        let normalized_assurance = crate::SessionAssurance::new(
            unix_timestamp_to_datetime(claims.auth_time.unwrap_or(claims.iat))?,
            claims.amr.clone().unwrap_or_default(),
            claims.acr.clone(),
            None,
            crate::MfaAcceptance::Unsatisfied,
        )
        .map_err(|error| AuthError::OidcTokenValidation(error.to_string()))?;
        let normalized_amr = claims.amr.as_ref().map(|_| normalized_assurance.methods);
        if let Some(acrs) = &claims.acrs {
            crate::oidc_authorization::validate_acrs(acrs)?;
        }

        let external_subject = stable_external_subject(
            &self.config.provider_kind,
            &claims.iss,
            &claims.sub,
            tenant_id.as_deref(),
            claims.oid.as_deref(),
        );

        let raw = serde_json::to_value(&claims).map_err(|_| {
            AuthError::OidcTokenValidation("validated ID token claims were invalid".to_string())
        })?;
        Ok(ValidatedOidcClaims {
            provider_name: self.config.provider_name.clone(),
            issuer: claims.iss,
            audiences,
            subject: claims.sub,
            external_subject,
            expires_at: unix_timestamp_to_datetime(claims.exp)?,
            not_before: claims.nbf.map(unix_timestamp_to_datetime).transpose()?,
            issued_at: unix_timestamp_to_datetime(claims.iat)?,
            auth_time: claims
                .auth_time
                .map(unix_timestamp_to_datetime)
                .transpose()?,
            amr: normalized_amr,
            acr: normalized_assurance.acr,
            acrs: claims.acrs,
            nonce,
            tenant_id,
            object_id: claims.oid,
            email_verified: claims
                .extra
                .get("email_verified")
                .and_then(parse_email_verified),
            email: claims
                .email
                .filter(|email| email.len() <= crate::MAX_OAUTH2_EMAIL_LENGTH),
            name: claims
                .name
                .filter(|name| name.len() <= crate::MAX_OAUTH2_NAME_LENGTH),
            preferred_username: claims
                .preferred_username
                .filter(|username| username.len() <= crate::MAX_OAUTH2_NAME_LENGTH),
            roles: claims.roles,
            groups: claims.groups,
            raw,
        })
    }

    pub(super) fn enforce_authorization_policy(
        &self,
        policy: Option<&OidcAuthorizationPolicy>,
        claims: &ValidatedOidcClaims,
        now: OffsetDateTime,
    ) -> AuthResult<OidcAuthorizationOutcome> {
        let Some(policy) = policy else {
            return Ok(OidcAuthorizationOutcome {
                policy: None,
                enforced_auth_time: None,
                matched_acr: None,
                matched_acrs: None,
            });
        };

        let requires_auth_time = policy.max_age_seconds().is_some() || policy.essential_auth_time();
        let enforced_auth_time = if requires_auth_time {
            let auth_time = claims.auth_time.ok_or_else(|| {
                AuthError::OidcTokenValidation(
                    "bound authorization requires ID token auth_time".to_string(),
                )
            })?;
            let latest = now.checked_add(self.config.clock_skew).ok_or_else(|| {
                AuthError::OidcTokenValidation(
                    "bound authorization future-skew arithmetic overflowed".to_string(),
                )
            })?;
            if auth_time.unix_timestamp() > latest.unix_timestamp() {
                return Err(AuthError::OidcTokenValidation(
                    "bound authorization auth_time is in the future".to_string(),
                ));
            }
            if let Some(max_age) = policy.max_age_seconds() {
                let max_age = i64::try_from(max_age).map_err(|_| {
                    AuthError::OidcTokenValidation(
                        "bound authorization max_age is invalid".to_string(),
                    )
                })?;
                let oldest = now
                    .checked_sub(time::Duration::seconds(max_age))
                    .and_then(|value| value.checked_sub(self.config.clock_skew))
                    .ok_or_else(|| {
                        AuthError::OidcTokenValidation(
                            "bound authorization max-age arithmetic overflowed".to_string(),
                        )
                    })?;
                if auth_time.unix_timestamp() < oldest.unix_timestamp() {
                    return Err(AuthError::OidcTokenValidation(
                        "bound authorization auth_time is too old".to_string(),
                    ));
                }
            }
            Some(auth_time)
        } else {
            None
        };

        let matched_acr = if policy.essential_acr_values().is_empty() {
            None
        } else {
            let acr = claims.acr.as_ref().ok_or_else(|| {
                AuthError::OidcTokenValidation(
                    "bound authorization requires the standard acr claim".to_string(),
                )
            })?;
            if !policy
                .essential_acr_values()
                .iter()
                .any(|allowed| allowed == acr)
            {
                return Err(AuthError::OidcTokenValidation(
                    "bound authorization standard acr did not match".to_string(),
                ));
            }
            Some(acr.clone())
        };

        let matched_acrs = if let Some(required) = policy.essential_acrs_value() {
            let acrs = claims.acrs.as_ref().ok_or_else(|| {
                AuthError::OidcTokenValidation(
                    "bound authorization requires the acrs claim".to_string(),
                )
            })?;
            if !acrs.iter().any(|returned| returned == required) {
                return Err(AuthError::OidcTokenValidation(
                    "bound authorization acrs did not match".to_string(),
                ));
            }
            Some(required.to_string())
        } else {
            None
        };

        Ok(OidcAuthorizationOutcome {
            policy: Some(policy.clone()),
            enforced_auth_time,
            matched_acr,
            matched_acrs,
        })
    }

    fn validate_audiences(&self, audiences: &[String], azp: Option<&str>) -> AuthResult<()> {
        if let Some(authorized_party) = azp
            && authorized_party != self.config.client_id
        {
            return Err(AuthError::OidcTokenValidation(
                "ID token azp does not match client_id".to_string(),
            ));
        }

        if audiences.len() <= 1 {
            return Ok(());
        }

        if azp != Some(self.config.client_id.as_str()) {
            return Err(AuthError::OidcTokenValidation(
                "multi-audience ID token is missing matching azp".to_string(),
            ));
        }

        if audiences.iter().any(|audience| {
            audience != &self.config.client_id
                && !self
                    .config
                    .allowed_additional_audiences
                    .iter()
                    .any(|allowed| allowed == audience)
        }) {
            return Err(AuthError::OidcTokenValidation(
                "ID token contains an untrusted audience".to_string(),
            ));
        }

        Ok(())
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn is_valid_oidc_subject(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= crate::MAX_OAUTH2_SUBJECT_LENGTH
        && !value.chars().any(char::is_control)
}

pub(super) fn is_valid_tenant_id_claim(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= crate::MAX_OAUTH2_SUBJECT_LENGTH
        && value != "."
        && value != ".."
        && !value.chars().any(|character| {
            character.is_whitespace()
                || character.is_control()
                || matches!(character, '/' | '?' | '#' | '{' | '}' | ':')
        })
}

fn is_valid_object_id_claim(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= crate::MAX_OAUTH2_SUBJECT_LENGTH
        && !value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}

fn unix_timestamp_to_datetime(timestamp: i64) -> AuthResult<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(timestamp).map_err(|_| {
        AuthError::OidcTokenValidation("ID token timestamp is outside supported bounds".to_string())
    })
}
