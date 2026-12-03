use std::collections::BTreeMap;
use std::fmt;

use jsonwebtoken::{DecodingKey, Header, Validation, decode};
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AuthResult;
use crate::claims::{
    AccessTokenGrantKind, AccessTokenMetadata, ActorIdentity, ClaimRequirements,
    ConfirmationClaims, ExactOperationBinding, PresentedConfirmation,
};
use crate::clock::Clock;
use crate::config::{AccessTokenScopeClaimFormat, LegacyScopeClaims};
use crate::errors::AuthError;
use crate::models::AuthUser;
use crate::session::SessionContext;
use crate::util::{dedupe_stable, map_access_token_decode_error};

pub(crate) const ACCESS_TOKEN_TYPE: &str = "access";
pub(crate) const ACCESS_TOKEN_PURPOSE: &str = "access_token";
/// Maximum authorization-role grants carried by one access token.
pub const MAX_ACCESS_TOKEN_AUTHORIZATION_ROLES: usize = 256;
/// Maximum byte length of one access-token authorization-role grant.
pub const MAX_ACCESS_TOKEN_AUTHORIZATION_ROLE_LENGTH: usize = 512;

/// Maximum number of scope values accepted in one access token.
pub const MAX_ACCESS_TOKEN_SCOPES: usize = 256;
/// Maximum encoded byte length of one access-token scope value.
pub const MAX_ACCESS_TOKEN_SCOPE_LENGTH: usize = 512;
/// Maximum aggregate encoded byte length of access-token scope values.
pub const MAX_ACCESS_TOKEN_SCOPE_CLAIM_LENGTH: usize = 16 * 1024;

/// How missing `typ` and `purpose` claims are treated.
///
/// Every access token issued since 0.6.0 carries `typ = "access"` and
/// `purpose = "access_token"`, so the strict default accepts all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PurposePolicy {
    /// Legacy opt-in: also accept pre-0.6 tokens that omit `typ` or
    /// `purpose`. A present claim must still carry the access-token value.
    AccessTokenOrLegacy,
    /// Require `typ = "access"` and `purpose = "access_token"`.
    #[default]
    RequireAccessToken,
}

/// Whether raw tokens without a `Bearer` scheme are accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BearerParseMode {
    /// Legacy opt-in: accept `Bearer <token>` and raw token values.
    BearerOrRaw,
    /// Require an explicit `Bearer` scheme.
    #[default]
    RequireBearer,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct AccessTokenClaims {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) typ: Option<String>,
    pub(crate) sub: String,
    pub(crate) sid: String,
    pub(crate) roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) authorization_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) scope: Option<String>,
    #[serde(default, rename = "scopes", skip_serializing_if = "Option::is_none")]
    pub(crate) legacy_scopes: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) ctx: SessionContext,
    pub(crate) iss: String,
    pub(crate) aud: JsonValue,
    pub(crate) exp: i64,
    pub(crate) iat: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) nbf: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) jti: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) organization_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) session_family_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) grant_kind: Option<AccessTokenGrantKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) session_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) actor: Option<ActorIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) auth_time: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) amr: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) acr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cnf: Option<ConfirmationClaims>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) resource_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) resource_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) operation: Option<ExactOperationBinding>,
    #[serde(default, flatten)]
    pub(crate) additional: BTreeMap<String, JsonValue>,
}

struct AuthorizationRolesField(Vec<String>);

impl<'de> Deserialize<'de> for AuthorizationRolesField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_authorization_roles(deserializer).map(Self)
    }
}

enum AccessTokenClaimField {
    Typ,
    Sub,
    Sid,
    Roles,
    AuthorizationRoles,
    Scope,
    LegacyScopes,
    Ctx,
    Iss,
    Aud,
    Exp,
    Iat,
    Nbf,
    Purpose,
    Jti,
    TenantId,
    OrganizationId,
    SessionFamilyId,
    GrantKind,
    SessionVersion,
    Actor,
    AuthTime,
    Amr,
    Acr,
    Cnf,
    ResourceType,
    ResourceId,
    CorrelationId,
    Operation,
    Additional(String),
}

impl AccessTokenClaimField {
    fn from_known(value: &str) -> Option<Self> {
        Some(match value {
            "typ" => Self::Typ,
            "sub" => Self::Sub,
            "sid" => Self::Sid,
            "roles" => Self::Roles,
            "authorization_roles" => Self::AuthorizationRoles,
            "scope" => Self::Scope,
            "scopes" => Self::LegacyScopes,
            "ctx" => Self::Ctx,
            "iss" => Self::Iss,
            "aud" => Self::Aud,
            "exp" => Self::Exp,
            "iat" => Self::Iat,
            "nbf" => Self::Nbf,
            "purpose" => Self::Purpose,
            "jti" => Self::Jti,
            "tenant_id" => Self::TenantId,
            "organization_id" => Self::OrganizationId,
            "session_family_id" => Self::SessionFamilyId,
            "grant_kind" => Self::GrantKind,
            "session_version" => Self::SessionVersion,
            "actor" => Self::Actor,
            "auth_time" => Self::AuthTime,
            "amr" => Self::Amr,
            "acr" => Self::Acr,
            "cnf" => Self::Cnf,
            "resource_type" => Self::ResourceType,
            "resource_id" => Self::ResourceId,
            "correlation_id" => Self::CorrelationId,
            "operation" => Self::Operation,
            _ => return None,
        })
    }
}

impl<'de> Deserialize<'de> for AccessTokenClaimField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FieldVisitor;

        impl Visitor<'_> for FieldVisitor {
            type Value = AccessTokenClaimField;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JWT claim name")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(AccessTokenClaimField::from_known(value)
                    .unwrap_or_else(|| AccessTokenClaimField::Additional(value.to_owned())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(AccessTokenClaimField::from_known(&value)
                    .unwrap_or(AccessTokenClaimField::Additional(value)))
            }
        }

        deserializer.deserialize_identifier(FieldVisitor)
    }
}

impl<'de> Deserialize<'de> for AccessTokenClaims {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AccessTokenClaimsVisitor;

        impl<'de> Visitor<'de> for AccessTokenClaimsVisitor {
            type Value = AccessTokenClaims;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("access token claims object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                macro_rules! set_once {
                    ($slot:ident, $name:literal) => {{
                        if $slot.is_some() {
                            return Err(de::Error::duplicate_field($name));
                        }
                        $slot = Some(map.next_value()?);
                    }};
                }

                let mut typ: Option<Option<String>> = None;
                let mut sub: Option<String> = None;
                let mut sid: Option<String> = None;
                let mut roles: Option<Vec<String>> = None;
                let mut authorization_roles: Option<Vec<String>> = None;
                let mut scope: Option<Option<String>> = None;
                let mut legacy_scopes: Option<Option<Vec<String>>> = None;
                let mut ctx: Option<SessionContext> = None;
                let mut iss: Option<String> = None;
                let mut aud: Option<JsonValue> = None;
                let mut exp: Option<i64> = None;
                let mut iat: Option<i64> = None;
                let mut nbf: Option<Option<i64>> = None;
                let mut purpose: Option<Option<String>> = None;
                let mut jti: Option<Option<String>> = None;
                let mut tenant_id: Option<Option<String>> = None;
                let mut organization_id: Option<Option<String>> = None;
                let mut session_family_id: Option<Option<String>> = None;
                let mut grant_kind: Option<Option<AccessTokenGrantKind>> = None;
                let mut session_version: Option<Option<String>> = None;
                let mut actor: Option<Option<ActorIdentity>> = None;
                let mut auth_time: Option<Option<i64>> = None;
                let mut amr: Option<Option<Vec<String>>> = None;
                let mut acr: Option<Option<String>> = None;
                let mut cnf: Option<Option<ConfirmationClaims>> = None;
                let mut resource_type: Option<Option<String>> = None;
                let mut resource_id: Option<Option<String>> = None;
                let mut correlation_id: Option<Option<String>> = None;
                let mut operation: Option<Option<ExactOperationBinding>> = None;
                let mut additional: BTreeMap<String, JsonValue> = BTreeMap::new();

                while let Some(field) = map.next_key::<AccessTokenClaimField>()? {
                    match field {
                        AccessTokenClaimField::Typ => set_once!(typ, "typ"),
                        AccessTokenClaimField::Sub => set_once!(sub, "sub"),
                        AccessTokenClaimField::Sid => set_once!(sid, "sid"),
                        AccessTokenClaimField::Roles => set_once!(roles, "roles"),
                        AccessTokenClaimField::AuthorizationRoles => {
                            if authorization_roles.is_some() {
                                return Err(de::Error::duplicate_field("authorization_roles"));
                            }
                            authorization_roles =
                                Some(map.next_value::<AuthorizationRolesField>()?.0);
                        }
                        AccessTokenClaimField::Scope => set_once!(scope, "scope"),
                        AccessTokenClaimField::LegacyScopes => {
                            set_once!(legacy_scopes, "scopes");
                        }
                        AccessTokenClaimField::Ctx => set_once!(ctx, "ctx"),
                        AccessTokenClaimField::Iss => set_once!(iss, "iss"),
                        AccessTokenClaimField::Aud => set_once!(aud, "aud"),
                        AccessTokenClaimField::Exp => set_once!(exp, "exp"),
                        AccessTokenClaimField::Iat => set_once!(iat, "iat"),
                        AccessTokenClaimField::Nbf => set_once!(nbf, "nbf"),
                        AccessTokenClaimField::Purpose => set_once!(purpose, "purpose"),
                        AccessTokenClaimField::Jti => set_once!(jti, "jti"),
                        AccessTokenClaimField::TenantId => set_once!(tenant_id, "tenant_id"),
                        AccessTokenClaimField::OrganizationId => {
                            set_once!(organization_id, "organization_id");
                        }
                        AccessTokenClaimField::SessionFamilyId => {
                            set_once!(session_family_id, "session_family_id");
                        }
                        AccessTokenClaimField::GrantKind => set_once!(grant_kind, "grant_kind"),
                        AccessTokenClaimField::SessionVersion => {
                            set_once!(session_version, "session_version");
                        }
                        AccessTokenClaimField::Actor => set_once!(actor, "actor"),
                        AccessTokenClaimField::AuthTime => set_once!(auth_time, "auth_time"),
                        AccessTokenClaimField::Amr => set_once!(amr, "amr"),
                        AccessTokenClaimField::Acr => set_once!(acr, "acr"),
                        AccessTokenClaimField::Cnf => set_once!(cnf, "cnf"),
                        AccessTokenClaimField::ResourceType => {
                            set_once!(resource_type, "resource_type");
                        }
                        AccessTokenClaimField::ResourceId => {
                            set_once!(resource_id, "resource_id");
                        }
                        AccessTokenClaimField::CorrelationId => {
                            set_once!(correlation_id, "correlation_id");
                        }
                        AccessTokenClaimField::Operation => set_once!(operation, "operation"),
                        AccessTokenClaimField::Additional(name) => {
                            additional.insert(name, map.next_value()?);
                        }
                    }
                }

                Ok(AccessTokenClaims {
                    typ: typ.flatten(),
                    sub: sub.ok_or_else(|| de::Error::missing_field("sub"))?,
                    sid: sid.ok_or_else(|| de::Error::missing_field("sid"))?,
                    roles: roles.ok_or_else(|| de::Error::missing_field("roles"))?,
                    authorization_roles: authorization_roles.unwrap_or_default(),
                    scope: scope.flatten(),
                    legacy_scopes: legacy_scopes.flatten(),
                    ctx: ctx.unwrap_or_default(),
                    iss: iss.ok_or_else(|| de::Error::missing_field("iss"))?,
                    aud: aud.ok_or_else(|| de::Error::missing_field("aud"))?,
                    exp: exp.ok_or_else(|| de::Error::missing_field("exp"))?,
                    iat: iat.ok_or_else(|| de::Error::missing_field("iat"))?,
                    nbf: nbf.flatten(),
                    purpose: purpose.flatten(),
                    jti: jti.flatten(),
                    tenant_id: tenant_id.flatten(),
                    organization_id: organization_id.flatten(),
                    session_family_id: session_family_id.flatten(),
                    grant_kind: grant_kind.flatten(),
                    session_version: session_version.flatten(),
                    actor: actor.flatten(),
                    auth_time: auth_time.flatten(),
                    amr: amr.flatten(),
                    acr: acr.flatten(),
                    cnf: cnf.flatten(),
                    resource_type: resource_type.flatten(),
                    resource_id: resource_id.flatten(),
                    correlation_id: correlation_id.flatten(),
                    operation: operation.flatten(),
                    additional,
                })
            }
        }

        deserializer.deserialize_map(AccessTokenClaimsVisitor)
    }
}

pub(crate) struct AccessTokenDecodeConfig<'a> {
    pub(crate) decoding_key: &'a DecodingKey,
    pub(crate) validation: &'a Validation,
    pub(crate) leeway_seconds: u64,
    pub(crate) purpose_policy: PurposePolicy,
    pub(crate) legacy_scope_claims: LegacyScopeClaims,
    pub(crate) claim_requirements: &'a ClaimRequirements,
    /// Key or certificate the host verified for this request, compared with
    /// `cnf` whenever the token carries a confirmation binding.
    pub(crate) presented_confirmation: Option<&'a PresentedConfirmation>,
    pub(crate) clock: &'a dyn Clock,
}

pub(crate) fn build_jwt_validation(
    algorithm: jsonwebtoken::Algorithm,
    issuer: &str,
    audiences: &[String],
    leeway_seconds: u64,
) -> Validation {
    let mut validation = Validation::new(algorithm);
    validation.algorithms = vec![algorithm];
    validation.set_issuer(std::slice::from_ref(&issuer));
    validation.set_audience(audiences);
    validation.leeway = leeway_seconds;
    // Perform exp/nbf checks with the injectable clock so tests are
    // deterministic and leeway is applied consistently.
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.required_spec_claims.extend(
        ["exp", "iat", "iss", "aud", "sub"]
            .into_iter()
            .map(str::to_string),
    );
    validation
}

pub(crate) fn decode_access_token_claims(
    token: &str,
    header: &Header,
    config: &AccessTokenDecodeConfig<'_>,
) -> AuthResult<DecodedAccessTokenClaims> {
    if !config.validation.algorithms.contains(&header.alg) {
        return Err(AuthError::InvalidAccessToken);
    }

    // Callers pre-build `Validation` with `validate_exp = false` and
    // `validate_nbf = false` so time checks use the injectable clock and
    // consistent leeway without cloning `Validation` per request.
    debug_assert!(!config.validation.validate_exp);
    debug_assert!(!config.validation.validate_nbf);

    let token_data = decode::<AccessTokenClaims>(token, config.decoding_key, config.validation)
        .map_err(map_access_token_decode_error)?;
    let mut claims = token_data.claims;

    let expires_at = validate_time_claims(&claims, config)?;
    validate_type_and_purpose(&claims, config.purpose_policy)?;
    if claims.sub.trim().is_empty() || claims.sub.chars().any(char::is_control) {
        return Err(AuthError::InvalidAccessToken);
    }
    let session_id = Uuid::parse_str(&claims.sid).map_err(|_| AuthError::InvalidAccessToken)?;
    let scopes = parse_access_token_scopes(
        claims.scope.as_deref(),
        claims.legacy_scopes.take(),
        config.legacy_scope_claims,
    )?;
    let issuer = (!claims.iss.trim().is_empty()).then_some(claims.iss);
    let audience = resolve_verified_audience(claims.aud, config.validation);

    let metadata = AccessTokenMetadata {
        issuer,
        audience,
        jti: claims.jti,
        tenant_id: claims.tenant_id,
        organization_id: claims.organization_id,
        session_family_id: claims.session_family_id,
        grant_kind: claims.grant_kind,
        session_version: claims.session_version,
        actor: claims.actor,
        auth_time: claims.auth_time,
        amr: claims.amr,
        acr: claims.acr,
        cnf: claims.cnf,
        resource_type: claims.resource_type,
        resource_id: claims.resource_id,
        correlation_id: claims.correlation_id,
        operation: claims.operation,
        authorization_roles: claims.authorization_roles,
        purpose: claims.purpose,
        expires_at: Some(expires_at),
        additional: claims.additional,
    };

    config
        .claim_requirements
        .validate_with_confirmation(&metadata, config.presented_confirmation)
        .map_err(|_| AuthError::InvalidAccessToken)?;
    // Any token carrying `cnf` is sender-constrained and must prove possession,
    // regardless of `require_cnf` (which only rejects tokens *without* `cnf`).
    if metadata.cnf.is_some() {
        let presented = config
            .presented_confirmation
            .ok_or(AuthError::InvalidAccessToken)?;
        metadata
            .verify_confirmation(presented)
            .map_err(|_| AuthError::InvalidAccessToken)?;
    }

    Ok(DecodedAccessTokenClaims {
        user_id: claims.sub,
        session_id,
        roles: claims.roles,
        scopes,
        session: claims.ctx,
        metadata,
    })
}

pub(crate) struct DecodedAccessTokenClaims {
    user_id: String,
    session_id: Uuid,
    roles: Vec<String>,
    scopes: Vec<String>,
    session: SessionContext,
    metadata: AccessTokenMetadata,
}

fn validate_time_claims(
    claims: &AccessTokenClaims,
    config: &AccessTokenDecodeConfig<'_>,
) -> AuthResult<OffsetDateTime> {
    // A successfully accepted token must retain a representable expiry in its
    // principal metadata; silently turning an out-of-range expiry into None
    // would lose that security boundary for downstream guards.
    let expires_at = OffsetDateTime::from_unix_timestamp(claims.exp)
        .map_err(|_| AuthError::InvalidAccessToken)?;
    OffsetDateTime::from_unix_timestamp(claims.iat).map_err(|_| AuthError::InvalidAccessToken)?;
    if let Some(nbf) = claims.nbf {
        OffsetDateTime::from_unix_timestamp(nbf).map_err(|_| AuthError::InvalidAccessToken)?;
    }
    let now = i128::from(config.clock.now().unix_timestamp());
    let leeway = i128::from(config.leeway_seconds);

    if i128::from(claims.exp) + leeway <= now {
        return Err(AuthError::AccessTokenExpired);
    }
    if let Some(nbf) = claims.nbf
        && i128::from(nbf) > now + leeway
    {
        return Err(AuthError::InvalidAccessToken);
    }
    Ok(expires_at)
}

fn validate_type_and_purpose(
    claims: &AccessTokenClaims,
    purpose_policy: PurposePolicy,
) -> AuthResult<()> {
    let accepted = match purpose_policy {
        PurposePolicy::AccessTokenOrLegacy => {
            matches!(claims.typ.as_deref(), None | Some(ACCESS_TOKEN_TYPE))
                && matches!(claims.purpose.as_deref(), None | Some(ACCESS_TOKEN_PURPOSE))
        }
        PurposePolicy::RequireAccessToken => {
            claims.typ.as_deref() == Some(ACCESS_TOKEN_TYPE)
                && claims.purpose.as_deref() == Some(ACCESS_TOKEN_PURPOSE)
        }
    };
    if accepted {
        Ok(())
    } else {
        Err(AuthError::InvalidAccessToken)
    }
}

fn resolve_verified_audience(aud: JsonValue, validation: &Validation) -> Option<String> {
    let expected = validation.aud.as_ref();
    match aud {
        JsonValue::String(aud) => (!aud.trim().is_empty()
            && expected.is_none_or(|allowed| allowed.contains(&aud)))
        .then_some(aud),
        JsonValue::Array(items) => items.into_iter().find_map(|item| match item {
            JsonValue::String(aud)
                if !aud.trim().is_empty()
                    && expected.is_none_or(|allowed| allowed.contains(&aud)) =>
            {
                Some(aud)
            }
            _ => None,
        }),
        _ => None,
    }
}
pub(crate) fn valid_authorization_role_set(roles: &[String]) -> bool {
    roles.len() <= MAX_ACCESS_TOKEN_AUTHORIZATION_ROLES
        && roles.iter().all(|role| {
            !role.is_empty()
                && role.len() <= MAX_ACCESS_TOKEN_AUTHORIZATION_ROLE_LENGTH
                && !role.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        })
}

fn deserialize_authorization_roles<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let roles = Vec::<String>::deserialize(deserializer)?;
    if !valid_authorization_role_set(&roles) {
        return Err(serde::de::Error::custom(
            "invalid access-token authorization roles",
        ));
    }
    Ok(dedupe_stable(roles))
}

pub(crate) fn access_token_claims_to_user(
    decoded: DecodedAccessTokenClaims,
) -> AuthResult<AuthUser> {
    Ok(AuthUser {
        user_id: decoded.user_id,
        session_id: decoded.session_id,
        roles: decoded.roles,
        scopes: decoded.scopes,
        session: decoded.session,
        token_claims: decoded.metadata,
    })
}

pub(crate) fn issued_scope_claims(
    scopes: &[String],
    format: AccessTokenScopeClaimFormat,
) -> AuthResult<(Option<String>, Option<Vec<String>>)> {
    if !valid_scope_set(scopes) {
        return Err(AuthError::TokenCreation(
            "access-token scopes contain a value that cannot be represented safely".to_string(),
        ));
    }

    Ok(match format {
        AccessTokenScopeClaimFormat::Standard => {
            let scope = (!scopes.is_empty()).then(|| scopes.join(" "));
            (scope, None)
        }
        AccessTokenScopeClaimFormat::LegacyArray => (None, Some(scopes.to_vec())),
    })
}

fn parse_access_token_scopes(
    scope: Option<&str>,
    legacy_scopes: Option<Vec<String>>,
    legacy_policy: LegacyScopeClaims,
) -> AuthResult<Vec<String>> {
    let standard = scope.map(parse_standard_scope).transpose()?;
    let legacy = match legacy_scopes {
        None => None,
        Some(_) if legacy_policy == LegacyScopeClaims::Reject => {
            return Err(AuthError::InvalidAccessToken);
        }
        Some(scopes) => Some(parse_legacy_scopes(scopes)?),
    };

    match (standard, legacy) {
        (Some(standard), Some(legacy))
            if canonical_scopes(&standard) != canonical_scopes(&legacy) =>
        {
            Err(AuthError::InvalidAccessToken)
        }
        (Some(standard), _) => Ok(standard),
        (None, Some(legacy)) => Ok(legacy),
        (None, None) => Ok(Vec::new()),
    }
}

fn parse_standard_scope(value: &str) -> AuthResult<Vec<String>> {
    if value.is_empty() || value.len() > MAX_ACCESS_TOKEN_SCOPE_CLAIM_LENGTH {
        return Err(AuthError::InvalidAccessToken);
    }
    let scopes = value.split(' ').map(str::to_owned).collect::<Vec<_>>();
    if !valid_scope_set(&scopes) {
        return Err(AuthError::InvalidAccessToken);
    }
    Ok(dedupe_stable(scopes))
}

fn parse_legacy_scopes(scopes: Vec<String>) -> AuthResult<Vec<String>> {
    if !valid_scope_set(&scopes) {
        return Err(AuthError::InvalidAccessToken);
    }
    Ok(dedupe_stable(scopes))
}

fn canonical_scopes(scopes: &[String]) -> Vec<&str> {
    let mut canonical = scopes.iter().map(String::as_str).collect::<Vec<_>>();
    canonical.sort_unstable();
    canonical.dedup();
    canonical
}

fn valid_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= MAX_ACCESS_TOKEN_SCOPE_LENGTH
        && scope
            .bytes()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}

pub(crate) fn valid_scope_set(scopes: &[String]) -> bool {
    scopes.len() <= MAX_ACCESS_TOKEN_SCOPES
        && scopes.iter().all(|scope| valid_scope_token(scope))
        && scopes
            .iter()
            .try_fold(0usize, |total, scope| total.checked_add(scope.len()))
            .and_then(|total| total.checked_add(scopes.len().saturating_sub(1)))
            .is_some_and(|total| total <= MAX_ACCESS_TOKEN_SCOPE_CLAIM_LENGTH)
}

pub(crate) fn audience_claim(audience: &str) -> JsonValue {
    JsonValue::String(audience.to_string())
}
