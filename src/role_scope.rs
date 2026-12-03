//! Provider-neutral role-to-scope expansion contracts.
//!
//! Hosts own role membership, catalogue transport, signature verification,
//! caching, and policy names. This module supplies a bounded wire model and a
//! deterministic expansion boundary shared by issuers and resource servers.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use jsonwebtoken::{Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;

use crate::keys::AccessTokenKeyResolver;
use crate::scope_match::{
    HierarchicalScopeMatch, HierarchicalScopeOptions, HierarchicalScopeValidationError,
};

/// Maximum number of scope definitions in one catalogue.
pub const MAX_ROLE_SCOPE_CATALOGUE_SCOPES: usize = 4_096;
/// Maximum number of role definitions in one catalogue.
pub const MAX_ROLE_SCOPE_CATALOGUE_ROLES: usize = 1_024;
/// Maximum scopes referenced by one role.
pub const MAX_ROLE_SCOPE_CATALOGUE_SCOPES_PER_ROLE: usize = 1_024;
/// Maximum number of exact-only scope patterns in one catalogue.
pub const MAX_ROLE_SCOPE_CATALOGUE_EXACT_ONLY_PATTERNS: usize = 1_024;
/// Maximum byte length of role IDs, scope IDs, patterns, and versions.
pub const MAX_ROLE_SCOPE_CATALOGUE_VALUE_LENGTH: usize = 512;
/// Maximum byte length of a host-created catalogue signature, including embedded claims.
///
/// Compact JWS signatures repeat the catalogue in their payload. Hosts must also
/// enforce a finite limit on the entire HTTP envelope before deserialization.
pub const MAX_ROLE_SCOPE_CATALOGUE_SIGNATURE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum symmetric clock-skew leeway accepted when validating signed catalogues.
pub const MAX_ROLE_SCOPE_CATALOGUE_CLOCK_SKEW_LEEWAY_SECONDS: i64 = 300;
/// Stable purpose carried by signed catalogue claims.
pub const ROLE_SCOPE_CATALOGUE_PURPOSE: &str = "role_scope_catalogue";

/// One scope registered in a role-scope catalogue.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct RoleScopeDefinition {
    /// Exact scope identity.
    pub scope: String,
    /// Whether the host requires exact-grant matching for this scope.
    ///
    /// Enforced by a matcher built with
    /// [`RoleScopeCatalogue::hierarchical_scope_match`] or
    /// [`RoleScopeCatalogue::apply_exact_only`]: wildcard grants and (unless
    /// explicitly allowed) super-scopes never satisfy the requirement.
    pub exact_only: bool,
}

impl RoleScopeDefinition {
    /// Creates an ordinary scope definition.
    pub fn new(scope: impl Into<String>) -> Self {
        Self {
            scope: scope.into(),
            exact_only: false,
        }
    }

    /// Marks the scope as exact-only.
    pub fn exact_only(mut self) -> Self {
        self.exact_only = true;
        self
    }
}

/// One role and its exact scope expansion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct RoleScopeGrant {
    /// Stable role identifier carried by access tokens.
    pub id: String,
    /// Human-readable role name. It is presentation metadata, not authority.
    pub name: String,
    /// Exact registered scopes granted by the role.
    pub scopes: Vec<String>,
}

impl RoleScopeGrant {
    /// Creates a role definition.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            scopes: scopes.into_iter().map(Into::into).collect(),
        }
    }
}

/// Versioned role-to-scope catalogue transported by a host application.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct RoleScopeCatalogue {
    /// Opaque content version. Consumers compare it exactly.
    pub version: String,
    /// Registered scope identities and their matching classification.
    pub scopes: Vec<RoleScopeDefinition>,
    /// Role definitions and their exact scope expansions.
    pub roles: Vec<RoleScopeGrant>,
    /// Host-defined exact-only wildcard patterns, enforced like
    /// [`RoleScopeDefinition::exact_only`].
    #[serde(default)]
    pub exact_only_scope_patterns: Vec<String>,
}

impl RoleScopeCatalogue {
    /// Creates a catalogue without exact-only patterns.
    pub fn new(
        version: impl Into<String>,
        scopes: impl IntoIterator<Item = RoleScopeDefinition>,
        roles: impl IntoIterator<Item = RoleScopeGrant>,
    ) -> Self {
        Self {
            version: version.into(),
            scopes: scopes.into_iter().collect(),
            roles: roles.into_iter().collect(),
            exact_only_scope_patterns: Vec::new(),
        }
    }

    /// Sets exact-only scope patterns owned by the host.
    pub fn with_exact_only_scope_patterns(
        mut self,
        patterns: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.exact_only_scope_patterns = patterns.into_iter().map(Into::into).collect();
        self
    }

    /// Adds this catalogue's exact-only scopes and patterns to `options`,
    /// keeping the host's own entries.
    ///
    /// Call it after the catalogue is verified so the request-time matcher
    /// enforces the classification the catalogue declares.
    pub fn apply_exact_only(
        &self,
        mut options: HierarchicalScopeOptions,
    ) -> HierarchicalScopeOptions {
        let new_scopes: Vec<String> = {
            let mut seen: HashSet<&str> = options
                .exact_only_scopes
                .iter()
                .map(String::as_str)
                .collect();
            self.scopes
                .iter()
                .filter(|definition| {
                    definition.exact_only && seen.insert(definition.scope.as_str())
                })
                .map(|definition| definition.scope.clone())
                .collect()
        };
        options.exact_only_scopes.extend(new_scopes);

        let new_patterns: Vec<String> = {
            let mut seen: HashSet<&str> = options
                .exact_only_scope_patterns
                .iter()
                .map(String::as_str)
                .collect();
            self.exact_only_scope_patterns
                .iter()
                .filter(|pattern| seen.insert(pattern.as_str()))
                .cloned()
                .collect()
        };
        options.exact_only_scope_patterns.extend(new_patterns);
        options
    }

    /// Builds a validated hierarchical matcher from `options` plus this
    /// catalogue's exact-only classification.
    ///
    /// Surface [`HierarchicalScopeMatch::validation_warnings`] as with any
    /// other matcher.
    pub fn hierarchical_scope_match(
        &self,
        options: HierarchicalScopeOptions,
    ) -> Result<HierarchicalScopeMatch, HierarchicalScopeValidationError> {
        HierarchicalScopeMatch::new(self.apply_exact_only(options))
    }

    /// Validates all bounds, uniqueness, and role-to-scope references.
    pub fn validate(&self) -> Result<(), RoleScopeCatalogueError> {
        validate_value(&self.version)?;
        if self.scopes.len() > MAX_ROLE_SCOPE_CATALOGUE_SCOPES {
            return invalid("catalogue has too many scope definitions");
        }
        if self.roles.len() > MAX_ROLE_SCOPE_CATALOGUE_ROLES {
            return invalid("catalogue has too many role definitions");
        }
        if self.exact_only_scope_patterns.len() > MAX_ROLE_SCOPE_CATALOGUE_EXACT_ONLY_PATTERNS {
            return invalid("catalogue has too many exact-only patterns");
        }

        let mut registered_scopes = HashSet::with_capacity(self.scopes.len());
        for definition in &self.scopes {
            validate_value(&definition.scope)?;
            if !registered_scopes.insert(definition.scope.as_str()) {
                return invalid("catalogue contains a duplicate scope");
            }
        }

        let mut role_ids = HashSet::with_capacity(self.roles.len());
        for role in &self.roles {
            validate_value(&role.id)?;
            validate_display_name(&role.name)?;
            if !role_ids.insert(role.id.as_str()) {
                return invalid("catalogue contains a duplicate role ID");
            }
            if role.scopes.len() > MAX_ROLE_SCOPE_CATALOGUE_SCOPES_PER_ROLE {
                return invalid("role has too many scope references");
            }
            let mut role_scopes = HashSet::with_capacity(role.scopes.len());
            for scope in &role.scopes {
                validate_value(scope)?;
                if !registered_scopes.contains(scope.as_str()) {
                    return invalid("role references an unregistered scope");
                }
                if !role_scopes.insert(scope.as_str()) {
                    return invalid("role contains a duplicate scope reference");
                }
            }
        }

        let mut patterns = HashSet::with_capacity(self.exact_only_scope_patterns.len());
        for pattern in &self.exact_only_scope_patterns {
            validate_value(pattern)?;
            if !patterns.insert(pattern.as_str()) {
                return invalid("catalogue contains a duplicate exact-only pattern");
            }
        }
        Ok(())
    }
}

/// Signed transport envelope. The signature format and key distribution stay
/// with the host; consumers must verify it before accepting the catalogue.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct SignedRoleScopeCatalogue {
    /// Catalogue repeated in clear text for HTTP cache and inspection.
    pub catalogue: RoleScopeCatalogue,
    /// Host-created signature over claims that contain the exact catalogue.
    pub signature: String,
}

impl SignedRoleScopeCatalogue {
    /// Creates a signed envelope after host-owned signing.
    pub fn new(catalogue: RoleScopeCatalogue, signature: impl Into<String>) -> Self {
        Self {
            catalogue,
            signature: signature.into(),
        }
    }

    /// Checks the unsigned envelope structure before cryptographic validation.
    pub fn validate_structure(&self) -> Result<(), RoleScopeCatalogueError> {
        self.catalogue.validate()?;
        if self.signature.is_empty()
            || self.signature.len() > MAX_ROLE_SCOPE_CATALOGUE_SIGNATURE_BYTES
        {
            return invalid("catalogue signature is missing or too large");
        }
        Ok(())
    }

    /// Cryptographically verifies the JWS signature and claim bindings using an
    /// [`AccessTokenKeyResolver`], returning a verified expansion provider,
    /// authoritative expiry, and signed claims.
    ///
    /// Verification enforces bounded envelope structure before decoding,
    /// matches the resolved key's algorithm and optional `kid` against the JWS
    /// header (preventing algorithm confusion), validates `iss`, `aud`,
    /// `purpose`, exact catalogue equality, and signed lifetime/leeway rules
    /// deterministically against `now`.
    pub fn verify_with_key_resolver(
        &self,
        resolver: &dyn AccessTokenKeyResolver,
        expected_issuer: &str,
        expected_audience: &str,
        now: OffsetDateTime,
        options: RoleScopeCatalogueValidationOptions,
    ) -> Result<VerifiedRoleScopeCatalogue, RoleScopeCatalogueError> {
        self.validate_structure()?;
        if expected_issuer.trim().is_empty() || expected_audience.trim().is_empty() {
            return invalid("catalogue verification requires non-empty issuer and audience");
        }

        let header = decode_header(&self.signature).map_err(|_| {
            RoleScopeCatalogueError::Invalid("catalogue signature header is invalid")
        })?;
        let resolved = resolver.resolve(header.kid.as_deref()).map_err(|_| {
            RoleScopeCatalogueError::Invalid(
                "catalogue verification key is unavailable or rejected",
            )
        })?;
        if resolved.algorithm != header.alg {
            return invalid("catalogue signature algorithm does not match resolved key");
        }
        if let Some(expected_kid) = resolved.kid.as_deref()
            && header.kid.as_deref() != Some(expected_kid)
        {
            return invalid("catalogue signature key id does not match resolved key");
        }

        let mut validation = Validation::new(resolved.algorithm);
        validation.algorithms = vec![resolved.algorithm];
        validation.set_issuer(&[expected_issuer]);
        validation.set_audience(&[expected_audience]);
        // Validate iat/exp deterministically against `now` and `options` below.
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.required_spec_claims.clear();
        validation
            .required_spec_claims
            .extend(["exp", "iat", "iss", "aud"].into_iter().map(str::to_string));

        let token_data = decode::<RoleScopeCatalogueClaims>(
            &self.signature,
            &resolved.decoding_key,
            &validation,
        )
        .map_err(|_| RoleScopeCatalogueError::Invalid("catalogue signature verification failed"))?;
        let claims = token_data.claims;

        let expires_at = OffsetDateTime::from_unix_timestamp(claims.exp).map_err(|_| {
            RoleScopeCatalogueError::Invalid("catalogue signature expiry is out of range")
        })?;
        OffsetDateTime::from_unix_timestamp(claims.iat).map_err(|_| {
            RoleScopeCatalogueError::Invalid("catalogue signature issued-at is out of range")
        })?;

        claims.validate_binding_with_options(
            self,
            expected_issuer,
            expected_audience,
            now.unix_timestamp(),
            options,
        )?;
        let expansion =
            StaticRoleScopeExpansion::new(&claims.catalogue).map_err(|error| match error {
                RoleScopeExpansionError::InvalidCatalogue(message) => {
                    RoleScopeCatalogueError::Invalid(message)
                }
                _ => {
                    RoleScopeCatalogueError::Invalid("catalogue expansion could not be constructed")
                }
            })?;

        Ok(VerifiedRoleScopeCatalogue {
            expansion,
            expires_at,
            claims,
        })
    }
}

/// Cryptographically verified role-scope catalogue ready for role expansion
/// and cache expiry scheduling.
#[derive(Clone, Debug)]
pub struct VerifiedRoleScopeCatalogue {
    /// Deterministic role-to-scope expansion built from the verified catalogue.
    pub expansion: StaticRoleScopeExpansion,
    /// Authoritative signed expiry timestamp (`claims.exp`).
    pub expires_at: OffsetDateTime,
    /// Verified claims carried by the catalogue signature.
    pub claims: RoleScopeCatalogueClaims,
}

impl VerifiedRoleScopeCatalogue {
    /// Returns the verified role-scope catalogue payload.
    pub fn catalogue(&self) -> &RoleScopeCatalogue {
        &self.claims.catalogue
    }
}

/// Claims carried by a host-signed role-scope catalogue token.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct RoleScopeCatalogueClaims {
    /// Exact catalogue protected by the signature.
    pub catalogue: RoleScopeCatalogue,
    /// Stable catalogue-token purpose.
    pub purpose: String,
    /// Signing authority.
    pub iss: String,
    /// Intended resource-server audience.
    pub aud: String,
    /// Issued-at Unix timestamp.
    pub iat: i64,
    /// Expiry Unix timestamp.
    pub exp: i64,
}

/// Host-selected time policy for validating a freshly fetched signed
/// catalogue. Cache refresh cadence is intentionally not part of this policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct RoleScopeCatalogueValidationOptions {
    maximum_lifetime_seconds: i64,
    clock_skew_leeway_seconds: i64,
}

impl Default for RoleScopeCatalogueValidationOptions {
    fn default() -> Self {
        Self {
            maximum_lifetime_seconds: 24 * 60 * 60,
            clock_skew_leeway_seconds: 0,
        }
    }
}

impl RoleScopeCatalogueValidationOptions {
    /// Sets the longest signed lifetime accepted from an issuer.
    pub fn with_maximum_lifetime_seconds(mut self, seconds: i64) -> Self {
        self.maximum_lifetime_seconds = seconds;
        self
    }

    /// Sets symmetric clock-skew leeway for `iat` and `exp` validation.
    ///
    /// Validation accepts values in
    /// `0..=MAX_ROLE_SCOPE_CATALOGUE_CLOCK_SKEW_LEEWAY_SECONDS`.
    pub fn with_clock_skew_leeway_seconds(mut self, seconds: i64) -> Self {
        self.clock_skew_leeway_seconds = seconds;
        self
    }
}

impl RoleScopeCatalogueClaims {
    /// Creates claims with the stable catalogue purpose.
    pub fn new(
        catalogue: RoleScopeCatalogue,
        issuer: impl Into<String>,
        audience: impl Into<String>,
        issued_at: i64,
        expires_at: i64,
    ) -> Self {
        Self {
            catalogue,
            purpose: ROLE_SCOPE_CATALOGUE_PURPOSE.to_owned(),
            iss: issuer.into(),
            aud: audience.into(),
            iat: issued_at,
            exp: expires_at,
        }
    }

    /// Validates binding after a host cryptographically verifies the signature.
    pub fn validate_binding(
        &self,
        envelope: &SignedRoleScopeCatalogue,
        expected_issuer: &str,
        expected_audience: &str,
        now: i64,
        maximum_lifetime_seconds: i64,
    ) -> Result<(), RoleScopeCatalogueError> {
        self.validate_binding_with_options(
            envelope,
            expected_issuer,
            expected_audience,
            now,
            RoleScopeCatalogueValidationOptions::default()
                .with_maximum_lifetime_seconds(maximum_lifetime_seconds),
        )
    }

    /// Validates binding and a host-selected signed-lifetime policy after a
    /// host cryptographically verifies the signature.
    pub fn validate_binding_with_options(
        &self,
        envelope: &SignedRoleScopeCatalogue,
        expected_issuer: &str,
        expected_audience: &str,
        now: i64,
        options: RoleScopeCatalogueValidationOptions,
    ) -> Result<(), RoleScopeCatalogueError> {
        envelope.validate_structure()?;
        if expected_issuer.trim().is_empty()
            || expected_audience.trim().is_empty()
            || expected_issuer.chars().any(char::is_control)
            || expected_audience.chars().any(char::is_control)
        {
            return invalid("expected issuer and audience must not be empty");
        }
        if self.purpose != ROLE_SCOPE_CATALOGUE_PURPOSE
            || self.iss != expected_issuer
            || self.aud != expected_audience
            || self.catalogue != envelope.catalogue
        {
            return invalid("catalogue signature claims do not match the envelope");
        }
        if options.maximum_lifetime_seconds <= 0
            || options.clock_skew_leeway_seconds < 0
            || options.clock_skew_leeway_seconds
                > MAX_ROLE_SCOPE_CATALOGUE_CLOCK_SKEW_LEEWAY_SECONDS
        {
            return invalid("catalogue signature lifetime is invalid");
        }
        let Some(latest_iat) = now.checked_add(options.clock_skew_leeway_seconds) else {
            return invalid("catalogue signature lifetime is invalid");
        };
        let Some(earliest_exp) = now.checked_sub(options.clock_skew_leeway_seconds) else {
            return invalid("catalogue signature lifetime is invalid");
        };
        let Some(lifetime) = self.exp.checked_sub(self.iat) else {
            return invalid("catalogue signature lifetime is invalid");
        };
        if self.iat > latest_iat
            || self.exp <= earliest_exp
            || lifetime <= 0
            || lifetime > options.maximum_lifetime_seconds
        {
            return invalid("catalogue signature lifetime is invalid");
        }
        Ok(())
    }
}

/// Successful role expansion from one verified catalogue version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoleScopeExpansion {
    /// Opaque catalogue version used for the decision.
    pub catalogue_version: String,
    /// Sorted, de-duplicated scopes contributed by matched roles.
    pub scopes: Vec<String>,
}

/// Failure to load or use role-to-scope expansion state.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum RoleScopeExpansionError {
    /// Required verified expansion state is not currently available.
    #[error("role-scope expansion is unavailable")]
    Unavailable,
    /// A token referenced a role absent from the verified catalogue.
    #[error("role-scope catalogue does not contain role `{0}`")]
    UnknownRole(String),
    /// Expansion state violated the bounded catalogue contract.
    #[error("invalid role-scope catalogue: {0}")]
    InvalidCatalogue(&'static str),
}

/// Structural catalogue validation failure.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum RoleScopeCatalogueError {
    /// The catalogue violated a bounded structural or binding rule.
    #[error("invalid role-scope catalogue: {0}")]
    Invalid(&'static str),
}

impl From<RoleScopeCatalogueError> for RoleScopeExpansionError {
    fn from(error: RoleScopeCatalogueError) -> Self {
        match error {
            RoleScopeCatalogueError::Invalid(message) => Self::InvalidCatalogue(message),
        }
    }
}

/// Host-supplied expansion provider used after token roles are verified.
pub trait RoleScopeExpansionProvider: Send + Sync + fmt::Debug {
    /// Resolves every supplied authorization role to one catalogue version
    /// and scope set. Unknown roles return an explicit error so a remote cache
    /// can refresh immediately and callers can fail closed.
    fn expand_roles(&self, roles: &[String])
    -> Result<RoleScopeExpansion, RoleScopeExpansionError>;
}

/// Immutable expansion provider built from one already verified catalogue.
#[derive(Clone)]
pub struct StaticRoleScopeExpansion {
    version: String,
    role_scopes: Arc<HashMap<String, Arc<[String]>>>,
}

impl StaticRoleScopeExpansion {
    /// Builds deterministic expansion state from a verified catalogue.
    pub fn new(catalogue: &RoleScopeCatalogue) -> Result<Self, RoleScopeExpansionError> {
        catalogue.validate()?;
        let mut role_scopes = HashMap::with_capacity(catalogue.roles.len());
        for role in &catalogue.roles {
            let mut scopes = role.scopes.clone();
            scopes.sort_unstable();
            role_scopes.insert(role.id.clone(), Arc::<[String]>::from(scopes));
        }
        Ok(Self {
            version: catalogue.version.clone(),
            role_scopes: Arc::new(role_scopes),
        })
    }
}

impl fmt::Debug for StaticRoleScopeExpansion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StaticRoleScopeExpansion")
            .field("version", &self.version)
            .field("role_count", &self.role_scopes.len())
            .finish()
    }
}

impl RoleScopeExpansionProvider for StaticRoleScopeExpansion {
    fn expand_roles(
        &self,
        roles: &[String],
    ) -> Result<RoleScopeExpansion, RoleScopeExpansionError> {
        let scopes = match roles {
            [] => Vec::new(),
            [role] => self
                .role_scopes
                .get(role)
                .ok_or_else(|| RoleScopeExpansionError::UnknownRole(role.clone()))?
                .to_vec(),
            _ => {
                let mut total = 0usize;
                let mut resolved = Vec::with_capacity(roles.len());
                for role in roles {
                    let scopes = self
                        .role_scopes
                        .get(role)
                        .ok_or_else(|| RoleScopeExpansionError::UnknownRole(role.clone()))?;
                    total += scopes.len();
                    resolved.push(scopes.as_ref());
                }
                let mut merged: Vec<&str> = Vec::with_capacity(total);
                for scopes in resolved {
                    merged.extend(scopes.iter().map(String::as_str));
                }
                merged.sort_unstable();
                merged.dedup();
                merged.into_iter().map(str::to_owned).collect()
            }
        };
        Ok(RoleScopeExpansion {
            catalogue_version: self.version.clone(),
            scopes,
        })
    }
}

/// Produces the sorted union of direct scopes and a verified role expansion.
pub fn effective_scopes(
    direct_scopes: impl IntoIterator<Item = impl Into<String>>,
    expansion: &RoleScopeExpansion,
) -> Vec<String> {
    let mut scopes: Vec<String> = direct_scopes.into_iter().map(Into::into).collect();
    if scopes.is_empty() {
        scopes.clone_from(&expansion.scopes);
        scopes.sort_unstable();
        scopes.dedup();
        return scopes;
    }
    scopes.sort_unstable();
    scopes.dedup();
    let direct_len = scopes.len();
    scopes.reserve(expansion.scopes.len());
    for scope in &expansion.scopes {
        if scopes[..direct_len].binary_search(scope).is_err() {
            scopes.push(scope.clone());
        }
    }
    if scopes.len() > direct_len {
        scopes.sort_unstable();
        scopes.dedup();
    }
    scopes
}

fn validate_value(value: &str) -> Result<(), RoleScopeCatalogueError> {
    if value.is_empty()
        || value.len() > MAX_ROLE_SCOPE_CATALOGUE_VALUE_LENGTH
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return invalid("catalogue contains an empty, oversized, or whitespace-bearing value");
    }
    Ok(())
}

fn validate_display_name(value: &str) -> Result<(), RoleScopeCatalogueError> {
    if value.trim().is_empty()
        || value.len() > MAX_ROLE_SCOPE_CATALOGUE_VALUE_LENGTH
        || value.chars().any(char::is_control)
    {
        return invalid("catalogue contains an invalid role name");
    }
    Ok(())
}

fn invalid<T>(message: &'static str) -> Result<T, RoleScopeCatalogueError> {
    Err(RoleScopeCatalogueError::Invalid(message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};

    fn catalogue() -> RoleScopeCatalogue {
        RoleScopeCatalogue::new(
            "revision-7",
            [
                RoleScopeDefinition::new("inventory.read"),
                RoleScopeDefinition::new("inventory.write").exact_only(),
                RoleScopeDefinition::new("billing.read"),
            ],
            [
                RoleScopeGrant::new("support", "Support", ["inventory.read", "billing.read"]),
                RoleScopeGrant::new("operator", "Operator", ["inventory.write"]),
            ],
        )
        .with_exact_only_scope_patterns(["inventory.item.*.delete"])
    }

    #[test]
    fn neutral_catalogue_round_trips_and_expands_deterministically() {
        let catalogue = catalogue();
        let encoded = serde_json::to_string(&catalogue).unwrap();
        let decoded: RoleScopeCatalogue = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, catalogue);
        let provider = StaticRoleScopeExpansion::new(&decoded).unwrap();
        let expansion = provider
            .expand_roles(&[
                "operator".to_owned(),
                "support".to_owned(),
                "support".to_owned(),
            ])
            .unwrap();
        assert_eq!(expansion.catalogue_version, "revision-7");
        assert_eq!(
            expansion.scopes,
            ["billing.read", "inventory.read", "inventory.write"]
        );
        assert_eq!(
            effective_scopes(["profile.read", "inventory.read"], &expansion),
            [
                "billing.read",
                "inventory.read",
                "inventory.write",
                "profile.read"
            ]
        );
    }

    #[test]
    fn catalogue_exact_only_flags_are_enforced_by_its_matcher() {
        use crate::scope_match::ScopeMatch;

        let catalogue = catalogue();
        let matcher = catalogue
            .hierarchical_scope_match(
                HierarchicalScopeOptions::default().with_super_scopes(["platform.admin"]),
            )
            .unwrap();
        // inventory.write is flagged exact_only.
        assert!(!matcher.matches("inventory.*", "inventory.write"));
        assert!(!matcher.matches("platform.admin", "inventory.write"));
        assert!(matcher.matches("inventory.write", "inventory.write"));
        // inventory.read is not.
        assert!(matcher.matches("inventory.*", "inventory.read"));
        // The catalogue pattern covers resource-qualified scopes.
        assert!(!matcher.matches("platform.admin", "inventory.item.7.delete"));
        assert!(matcher.matches("platform.admin", "billing.read"));

        let options = catalogue.apply_exact_only(
            HierarchicalScopeOptions::default().with_exact_only_scopes(["host.release"]),
        );
        assert_eq!(
            options.exact_only_scopes,
            ["host.release", "inventory.write"]
        );
        assert_eq!(
            options.exact_only_scope_patterns,
            ["inventory.item.*.delete"]
        );
    }

    #[test]
    fn unknown_authorization_role_fails_explicitly() {
        let provider = StaticRoleScopeExpansion::new(&catalogue()).unwrap();
        assert_eq!(
            provider.expand_roles(&["unknown".to_owned()]),
            Err(RoleScopeExpansionError::UnknownRole("unknown".to_owned()))
        );
    }

    #[test]
    fn role_references_and_duplicates_fail_closed() {
        let mut unregistered = catalogue();
        unregistered.roles[0].scopes.push("unknown.read".to_owned());
        assert!(matches!(
            StaticRoleScopeExpansion::new(&unregistered),
            Err(RoleScopeExpansionError::InvalidCatalogue(
                "role references an unregistered scope"
            ))
        ));
        let mut duplicate = catalogue();
        duplicate.roles.push(duplicate.roles[0].clone());
        assert!(duplicate.validate().is_err());
    }

    #[test]
    fn signed_claim_binding_rejects_mismatch_and_invalid_lifetime() {
        let catalogue = catalogue();
        let envelope = SignedRoleScopeCatalogue::new(catalogue.clone(), "signed.token.value");
        let claims = RoleScopeCatalogueClaims::new(
            catalogue,
            "https://issuer.test",
            "resource-servers",
            1_000,
            1_300,
        );
        claims
            .validate_binding(
                &envelope,
                "https://issuer.test",
                "resource-servers",
                1_100,
                300,
            )
            .unwrap();
        let mut mismatch = claims.clone();
        mismatch.catalogue.version = "revision-8".to_owned();
        assert!(
            mismatch
                .validate_binding(
                    &envelope,
                    "https://issuer.test",
                    "resource-servers",
                    1_100,
                    300,
                )
                .is_err()
        );
        assert!(
            claims
                .validate_binding(
                    &envelope,
                    "https://issuer.test",
                    "resource-servers",
                    1_300,
                    300,
                )
                .is_err()
        );
        claims
            .validate_binding_with_options(
                &envelope,
                "https://issuer.test",
                "resource-servers",
                999,
                RoleScopeCatalogueValidationOptions::default()
                    .with_maximum_lifetime_seconds(300)
                    .with_clock_skew_leeway_seconds(2),
            )
            .unwrap();
    }

    #[test]
    fn large_embedded_catalogue_verifies_signature_and_exact_claim_binding() {
        let scopes: Vec<_> = (0..256)
            .map(|index| format!("inventory.partition.{index:04}.read"))
            .collect();
        let catalogue = RoleScopeCatalogue::new(
            "large-revision",
            scopes.iter().map(RoleScopeDefinition::new),
            (0..96).map(|index| {
                RoleScopeGrant::new(format!("role-{index}"), format!("Role {index}"), &scopes)
            }),
        );
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let claims = RoleScopeCatalogueClaims::new(
            catalogue.clone(),
            "https://issuer.test",
            "resource-servers",
            now,
            now + 300,
        );
        // Public, synthetic fixture key; this exercises real JWS cryptography.
        let key = b"public-role-catalogue-test-key-only";
        let signature = encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(key).unwrap(),
        )
        .unwrap();
        assert!(signature.len() > 64 * 1024);
        let envelope = SignedRoleScopeCatalogue::new(catalogue, signature);
        assert!(serde_json::to_vec(&envelope).unwrap().len() > 1024 * 1024);
        envelope.validate_structure().unwrap();
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&["https://issuer.test"]);
        validation.set_audience(&["resource-servers"]);
        let verified = decode::<RoleScopeCatalogueClaims>(
            &envelope.signature,
            &DecodingKey::from_secret(key).unwrap(),
            &validation,
        )
        .unwrap();
        verified
            .claims
            .validate_binding(
                &envelope,
                "https://issuer.test",
                "resource-servers",
                now,
                300,
            )
            .unwrap();
        assert!(
            decode::<RoleScopeCatalogueClaims>(
                &envelope.signature,
                &DecodingKey::from_secret(b"different-public-test-key").unwrap(),
                &validation
            )
            .is_err()
        );
        validation.set_audience(&["different-resource-server"]);
        assert!(
            decode::<RoleScopeCatalogueClaims>(
                &envelope.signature,
                &DecodingKey::from_secret(key).unwrap(),
                &validation
            )
            .is_err()
        );
        assert!(
            verified
                .claims
                .validate_binding(
                    &envelope,
                    "https://issuer.test",
                    "resource-servers",
                    now + 300,
                    300
                )
                .is_err()
        );
        let mut mismatched = envelope;
        mismatched.catalogue.version = "different-revision".into();
        assert!(
            verified
                .claims
                .validate_binding(
                    &mismatched,
                    "https://issuer.test",
                    "resource-servers",
                    now,
                    300
                )
                .is_err()
        );
    }

    #[test]
    fn signature_byte_ceiling_is_finite_and_inclusive() {
        assert!(
            SignedRoleScopeCatalogue::new(catalogue(), "")
                .validate_structure()
                .is_err()
        );
        SignedRoleScopeCatalogue::new(
            catalogue(),
            "s".repeat(MAX_ROLE_SCOPE_CATALOGUE_SIGNATURE_BYTES),
        )
        .validate_structure()
        .unwrap();
        assert!(
            SignedRoleScopeCatalogue::new(
                catalogue(),
                "s".repeat(MAX_ROLE_SCOPE_CATALOGUE_SIGNATURE_BYTES + 1)
            )
            .validate_structure()
            .is_err()
        );
    }

    #[test]
    fn binding_validation_uses_checked_arithmetic_and_bounded_leeway() {
        let cat = catalogue();
        let envelope = SignedRoleScopeCatalogue::new(cat.clone(), "signed.token.value");

        // Excessive or negative clock skew leeway is rejected even when it would
        // otherwise allow an expired catalogue via saturation.
        let expired = RoleScopeCatalogueClaims::new(
            cat.clone(),
            "https://issuer.test",
            "resource-servers",
            1_000,
            1_300,
        );
        for leeway in [
            -1,
            MAX_ROLE_SCOPE_CATALOGUE_CLOCK_SKEW_LEEWAY_SECONDS + 1,
            i64::MAX,
        ] {
            assert!(
                expired
                    .validate_binding_with_options(
                        &envelope,
                        "https://issuer.test",
                        "resource-servers",
                        2_000,
                        RoleScopeCatalogueValidationOptions::default()
                            .with_maximum_lifetime_seconds(300)
                            .with_clock_skew_leeway_seconds(leeway),
                    )
                    .is_err(),
                "leeway {leeway} must be rejected"
            );
        }

        // Exact maximum leeway boundary is accepted when arithmetic does not overflow.
        expired
            .validate_binding_with_options(
                &envelope,
                "https://issuer.test",
                "resource-servers",
                1_300 + MAX_ROLE_SCOPE_CATALOGUE_CLOCK_SKEW_LEEWAY_SECONDS - 1,
                RoleScopeCatalogueValidationOptions::default()
                    .with_maximum_lifetime_seconds(300)
                    .with_clock_skew_leeway_seconds(
                        MAX_ROLE_SCOPE_CATALOGUE_CLOCK_SKEW_LEEWAY_SECONDS,
                    ),
            )
            .unwrap();

        // Overflow on `now + leeway` fails closed.
        let near_max = RoleScopeCatalogueClaims::new(
            cat.clone(),
            "https://issuer.test",
            "resource-servers",
            i64::MAX - 10,
            i64::MAX,
        );
        assert!(
            near_max
                .validate_binding_with_options(
                    &envelope,
                    "https://issuer.test",
                    "resource-servers",
                    i64::MAX,
                    RoleScopeCatalogueValidationOptions::default()
                        .with_maximum_lifetime_seconds(100)
                        .with_clock_skew_leeway_seconds(1),
                )
                .is_err()
        );

        // Overflow on `now - leeway` fails closed.
        let near_min = RoleScopeCatalogueClaims::new(
            cat.clone(),
            "https://issuer.test",
            "resource-servers",
            i64::MIN,
            i64::MIN + 10,
        );
        assert!(
            near_min
                .validate_binding_with_options(
                    &envelope,
                    "https://issuer.test",
                    "resource-servers",
                    i64::MIN,
                    RoleScopeCatalogueValidationOptions::default()
                        .with_maximum_lifetime_seconds(100)
                        .with_clock_skew_leeway_seconds(1),
                )
                .is_err()
        );

        // Overflow on `exp - iat` fails closed even with maximum_lifetime_seconds = i64::MAX.
        let overflowing_lifetime = RoleScopeCatalogueClaims::new(
            cat,
            "https://issuer.test",
            "resource-servers",
            -1,
            i64::MAX,
        );
        assert!(
            overflowing_lifetime
                .validate_binding_with_options(
                    &envelope,
                    "https://issuer.test",
                    "resource-servers",
                    0,
                    RoleScopeCatalogueValidationOptions::default()
                        .with_maximum_lifetime_seconds(i64::MAX),
                )
                .is_err()
        );
    }

    #[test]
    fn binding_validation_rejects_empty_or_whitespace_expected_issuer_and_audience() {
        let cat = catalogue();
        let envelope = SignedRoleScopeCatalogue::new(cat.clone(), "signed.token.value");

        for blank in ["", "   ", "\t", "\u{00A0}", "\u{2003}", "\u{0085}", "\0"] {
            let blank_iss_claims =
                RoleScopeCatalogueClaims::new(cat.clone(), blank, "resource-servers", 1_000, 1_300);
            assert!(
                blank_iss_claims
                    .validate_binding(&envelope, blank, "resource-servers", 1_100, 300)
                    .is_err(),
                "expected_issuer {blank:?} must be rejected"
            );

            let blank_aud_claims = RoleScopeCatalogueClaims::new(
                cat.clone(),
                "https://issuer.test",
                blank,
                1_000,
                1_300,
            );
            assert!(
                blank_aud_claims
                    .validate_binding(&envelope, "https://issuer.test", blank, 1_100, 300)
                    .is_err(),
                "expected_audience {blank:?} must be rejected"
            );
        }
    }

    #[test]
    fn catalogue_validation_rejects_unicode_whitespace_and_control_characters() {
        let forbidden_in_values = [
            "a\u{00A0}b",
            "a\u{2003}b",
            "a\u{0085}b",
            "a\u{009B}b",
            "a b",
            "a\0b",
        ];

        for bad in forbidden_in_values {
            let mut bad_version = catalogue();
            bad_version.version = bad.to_owned();
            assert!(
                bad_version.validate().is_err(),
                "version {bad:?} must be rejected"
            );

            let mut bad_scope = catalogue();
            bad_scope.scopes.push(RoleScopeDefinition::new(bad));
            assert!(
                bad_scope.validate().is_err(),
                "scope {bad:?} must be rejected"
            );

            let mut bad_role_id = catalogue();
            bad_role_id
                .roles
                .push(RoleScopeGrant::new(bad, "Valid Name", ["inventory.read"]));
            assert!(
                bad_role_id.validate().is_err(),
                "role id {bad:?} must be rejected"
            );

            let mut bad_pattern = catalogue();
            bad_pattern.exact_only_scope_patterns.push(bad.to_owned());
            assert!(
                bad_pattern.validate().is_err(),
                "pattern {bad:?} must be rejected"
            );
        }

        // Display names allow normal spaces but reject Unicode control characters
        // and Unicode whitespace-only names.
        let mut space_name = catalogue();
        space_name.roles[0].name = "Inventory Operator".to_owned();
        space_name.validate().unwrap();

        for bad_name in [
            "",
            "   ",
            "\u{00A0}",
            "\u{2003}",
            "Op\u{0085}erator",
            "Op\u{009B}erator",
            "Op\0erator",
        ] {
            let mut bad_display = catalogue();
            bad_display.roles[0].name = bad_name.to_owned();
            assert!(
                bad_display.validate().is_err(),
                "role display name {bad_name:?} must be rejected"
            );
        }
    }
}
