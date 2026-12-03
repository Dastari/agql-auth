use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use time::OffsetDateTime;

use super::OidcProvider;
use super::claims::is_valid_tenant_id_claim;
use crate::oauth_flow::{is_https_endpoint_url, is_secure_endpoint_url};
use crate::{AuthError, AuthResult};

/// OIDC discovery document fields used by `agql-auth`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcDiscoveryDocument {
    /// Provider issuer.
    pub issuer: String,
    /// Authorization endpoint.
    pub authorization_endpoint: String,
    /// Token endpoint.
    pub token_endpoint: String,
    /// JWKS URI.
    pub jwks_uri: String,
    /// Raw discovery response.
    #[serde(default)]
    pub raw: JsonValue,
}

#[derive(Clone)]
pub(super) struct CachedDiscovery {
    pub(super) document: Arc<OidcDiscoveryDocument>,
    pub(super) expires_at: OffsetDateTime,
}

impl OidcProvider {
    /// Fetches and caches the OIDC discovery document.
    pub async fn discover(&self) -> AuthResult<OidcDiscoveryDocument> {
        Ok((*self.discover_cached().await?).clone())
    }

    pub(super) async fn discover_cached(&self) -> AuthResult<Arc<OidcDiscoveryDocument>> {
        let now = self.clock.now();
        if let Some(cache) = self
            .discovery_cache
            .lock()
            .map_err(|_| AuthError::OidcDiscovery("discovery cache lock poisoned".to_string()))?
            .as_ref()
            .cloned()
            && cache.expires_at > now
        {
            return Ok(cache.document);
        }

        let raw = self
            .http_client
            .get_json(&self.config.discovery_url)
            .await
            .map_err(|_| {
                AuthError::OidcDiscovery("provider discovery request failed".to_string())
            })?;
        let mut document = OidcDiscoveryDocument::deserialize(&raw).map_err(|_| {
            AuthError::OidcDiscovery("provider discovery response was invalid".to_string())
        })?;
        document.raw = raw;
        self.validate_discovery_document(&document)?;
        let expires_at = now
            .checked_add(self.config.discovery_cache_ttl)
            .ok_or_else(|| {
                AuthError::OidcDiscovery("discovery cache expiry overflowed".to_string())
            })?;
        let document = Arc::new(document);

        *self
            .discovery_cache
            .lock()
            .map_err(|_| AuthError::OidcDiscovery("discovery cache lock poisoned".to_string()))? =
            Some(CachedDiscovery {
                document: Arc::clone(&document),
                expires_at,
            });

        Ok(document)
    }

    /// Requires the configured issuer and secure endpoints in a fetched
    /// discovery document.
    fn validate_discovery_document(&self, document: &OidcDiscoveryDocument) -> AuthResult<()> {
        if !self
            .config
            .expected_discovery_issuers()
            .iter()
            .any(|expected| expected == &document.issuer)
        {
            return Err(AuthError::OidcDiscovery(
                "provider discovery issuer does not match the configured issuer".to_string(),
            ));
        }
        let userinfo_endpoint = match document.raw.get("userinfo_endpoint") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(endpoint)) => Some(endpoint.as_str()),
            Some(_) => {
                return Err(AuthError::OidcDiscovery(
                    "provider discovery response was invalid".to_string(),
                ));
            }
        };
        let endpoint_allowed = if is_https_endpoint_url(&self.config.discovery_url) {
            is_https_endpoint_url
        } else {
            is_secure_endpoint_url
        };
        if ![
            document.authorization_endpoint.as_str(),
            document.token_endpoint.as_str(),
            document.jwks_uri.as_str(),
        ]
        .into_iter()
        .chain(userinfo_endpoint)
        .all(endpoint_allowed)
        {
            return Err(AuthError::OidcDiscovery(
                "provider discovery endpoint is not an https URL".to_string(),
            ));
        }
        match document
            .raw
            .get("authorization_response_iss_parameter_supported")
        {
            None | Some(JsonValue::Null | JsonValue::Bool(_)) => Ok(()),
            Some(_) => Err(AuthError::OidcDiscovery(
                "provider discovery response was invalid".to_string(),
            )),
        }
    }

    pub(super) fn issuer_allowed(
        &self,
        issuer: &str,
        tenant_id: Option<&str>,
        discovery: &OidcDiscoveryDocument,
    ) -> bool {
        if !self.config.allowed_issuers.is_empty() {
            return self
                .config
                .allowed_issuers
                .iter()
                .any(|allowed| issuer_pattern_matches(allowed, issuer, tenant_id));
        }

        !discovery.issuer.is_empty() && issuer_pattern_matches(&discovery.issuer, issuer, tenant_id)
    }
}

pub(super) fn issuer_pattern_matches(pattern: &str, issuer: &str, tenant_id: Option<&str>) -> bool {
    let has_placeholder = pattern.contains("{tenantid}") || pattern.contains("{tid}");
    if !has_placeholder {
        return !pattern.is_empty() && pattern == issuer;
    }

    let Some(tenant_id) = tenant_id.filter(|tid| is_valid_tenant_id_claim(tid)) else {
        return false;
    };
    let Some((prefix, suffix)) = pattern
        .split_once("{tenantid}")
        .or_else(|| pattern.split_once("{tid}"))
    else {
        return false;
    };
    if prefix.contains("{tenantid}")
        || prefix.contains("{tid}")
        || suffix.contains("{tenantid}")
        || suffix.contains("{tid}")
    {
        return false;
    }

    issuer.len() == prefix.len() + tenant_id.len() + suffix.len()
        && issuer.starts_with(prefix)
        && issuer.ends_with(suffix)
        && &issuer[prefix.len()..prefix.len() + tenant_id.len()] == tenant_id
}

/// Whether `value` equals `pattern`, where a `{tenantid}` placeholder in
/// `pattern` stands for one non-empty path segment.
pub(super) fn issuer_template_matches(pattern: &str, value: &str) -> bool {
    let Some((prefix, suffix)) = pattern.split_once("{tenantid}") else {
        return !pattern.is_empty() && pattern == value;
    };
    if suffix.contains("{tenantid}") {
        return false;
    }
    value.len() > prefix.len() + suffix.len()
        && value.starts_with(prefix)
        && value.ends_with(suffix)
        && is_valid_tenant_id_claim(&value[prefix.len()..value.len() - suffix.len()])
}
