use std::collections::{HashMap, HashSet};

use async_trait::async_trait;

use super::claims::{ClaimsMapper, MappedClaims};
use super::discovery::issuer_pattern_matches;
use crate::config::{OidcProviderConfig, OidcProviderKind};
use crate::models::ValidatedOidcClaims;
use crate::{AuthError, AuthResult};

pub(crate) const MICROSOFT_CONSUMER_TENANT_ID: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

/// Claims mapper for common Microsoft Entra role, group, tenant, and object-ID mappings.
#[derive(Debug, Clone, Default)]
pub struct MicrosoftClaimsMapper {
    /// Microsoft app role to local roles.
    pub role_to_roles: HashMap<String, Vec<String>>,
    /// Microsoft app role to local scopes.
    pub role_to_scopes: HashMap<String, Vec<String>>,
    /// Microsoft group ID to local roles.
    pub group_to_roles: HashMap<String, Vec<String>>,
    /// Microsoft group ID to local scopes.
    pub group_to_scopes: HashMap<String, Vec<String>>,
    /// Microsoft tenant ID to local roles.
    pub tenant_to_roles: HashMap<String, Vec<String>>,
    /// Microsoft tenant ID to local scopes.
    pub tenant_to_scopes: HashMap<String, Vec<String>>,
    /// Microsoft object ID to local roles.
    pub object_id_to_roles: HashMap<String, Vec<String>>,
    /// Microsoft object ID to local scopes.
    pub object_id_to_scopes: HashMap<String, Vec<String>>,
}

impl MicrosoftClaimsMapper {
    /// Creates an empty Microsoft claims mapper.
    pub fn new() -> Self {
        Self::default()
    }

    /// Maps a Microsoft role claim to a local role.
    pub fn map_role_to_role(
        mut self,
        microsoft_role: impl Into<String>,
        local_role: impl Into<String>,
    ) -> Self {
        self.role_to_roles
            .entry(microsoft_role.into())
            .or_default()
            .push(local_role.into());
        self
    }

    /// Maps a Microsoft role claim to a local scope.
    pub fn map_role_to_scope(
        mut self,
        microsoft_role: impl Into<String>,
        local_scope: impl Into<String>,
    ) -> Self {
        self.role_to_scopes
            .entry(microsoft_role.into())
            .or_default()
            .push(local_scope.into());
        self
    }

    /// Maps a Microsoft group ID to a local role.
    pub fn map_group_to_role(
        mut self,
        microsoft_group: impl Into<String>,
        local_role: impl Into<String>,
    ) -> Self {
        self.group_to_roles
            .entry(microsoft_group.into())
            .or_default()
            .push(local_role.into());
        self
    }

    /// Maps a Microsoft group ID to a local scope.
    pub fn map_group_to_scope(
        mut self,
        microsoft_group: impl Into<String>,
        local_scope: impl Into<String>,
    ) -> Self {
        self.group_to_scopes
            .entry(microsoft_group.into())
            .or_default()
            .push(local_scope.into());
        self
    }

    /// Maps a Microsoft tenant ID to a local role.
    pub fn map_tenant_to_role(
        mut self,
        tenant_id: impl Into<String>,
        local_role: impl Into<String>,
    ) -> Self {
        self.tenant_to_roles
            .entry(tenant_id.into())
            .or_default()
            .push(local_role.into());
        self
    }

    /// Maps a Microsoft tenant ID to a local scope.
    pub fn map_tenant_to_scope(
        mut self,
        tenant_id: impl Into<String>,
        local_scope: impl Into<String>,
    ) -> Self {
        self.tenant_to_scopes
            .entry(tenant_id.into())
            .or_default()
            .push(local_scope.into());
        self
    }

    /// Maps a Microsoft object ID to a local role.
    pub fn map_object_id_to_role(
        mut self,
        object_id: impl Into<String>,
        local_role: impl Into<String>,
    ) -> Self {
        self.object_id_to_roles
            .entry(object_id.into())
            .or_default()
            .push(local_role.into());
        self
    }

    /// Maps a Microsoft object ID to a local scope.
    pub fn map_object_id_to_scope(
        mut self,
        object_id: impl Into<String>,
        local_scope: impl Into<String>,
    ) -> Self {
        self.object_id_to_scopes
            .entry(object_id.into())
            .or_default()
            .push(local_scope.into());
        self
    }
}

#[async_trait]
impl ClaimsMapper for MicrosoftClaimsMapper {
    async fn map_claims(&self, claims: &ValidatedOidcClaims) -> AuthResult<MappedClaims> {
        let mut roles = Vec::new();
        let mut scopes = Vec::new();
        let mut seen_roles = HashSet::new();
        let mut seen_scopes = HashSet::new();

        for remote_role in &claims.roles {
            push_mapped(
                self.role_to_roles.get(remote_role),
                &mut roles,
                &mut seen_roles,
            );
            push_mapped(
                self.role_to_scopes.get(remote_role),
                &mut scopes,
                &mut seen_scopes,
            );
        }

        for group in &claims.groups {
            push_mapped(self.group_to_roles.get(group), &mut roles, &mut seen_roles);
            push_mapped(
                self.group_to_scopes.get(group),
                &mut scopes,
                &mut seen_scopes,
            );
        }

        if let Some(tenant_id) = &claims.tenant_id {
            push_mapped(
                self.tenant_to_roles.get(tenant_id),
                &mut roles,
                &mut seen_roles,
            );
            push_mapped(
                self.tenant_to_scopes.get(tenant_id),
                &mut scopes,
                &mut seen_scopes,
            );
        }

        if let Some(object_id) = &claims.object_id {
            push_mapped(
                self.object_id_to_roles.get(object_id),
                &mut roles,
                &mut seen_roles,
            );
            push_mapped(
                self.object_id_to_scopes.get(object_id),
                &mut scopes,
                &mut seen_scopes,
            );
        }

        Ok(MappedClaims {
            roles,
            scopes,
            assurance: None,
        })
    }
}

fn push_mapped<'a>(
    values: Option<&'a Vec<String>>,
    output: &mut Vec<String>,
    seen: &mut HashSet<&'a str>,
) {
    if let Some(values) = values {
        for value in values {
            if seen.insert(value.as_str()) {
                output.push(value.clone());
            }
        }
    }
}

/// Selects the stable external subject used for account linking.
///
/// Microsoft Entra work/school accounts prefer `tenant_id:object_id`. Generic
/// OIDC and Microsoft tokens without an object ID fall back to `issuer:subject`.
pub fn stable_external_subject(
    provider_kind: &OidcProviderKind,
    issuer: &str,
    subject: &str,
    tenant_id: Option<&str>,
    object_id: Option<&str>,
) -> String {
    match provider_kind {
        OidcProviderKind::MicrosoftEntra => {
            if let (Some(tenant_id), Some(object_id)) = (
                tenant_id.filter(|value| !value.trim().is_empty()),
                object_id.filter(|value| !value.trim().is_empty()),
            ) {
                return format!("{tenant_id}:{object_id}");
            }
            format!("{issuer}:{subject}")
        }
        OidcProviderKind::Generic => format!("{issuer}:{subject}"),
    }
}

pub(super) fn validate_microsoft_entra_claims(
    config: &OidcProviderConfig,
    issuer: &str,
    tenant_id: Option<&str>,
    key_issuer: Option<&str>,
) -> AuthResult<()> {
    let tid = tenant_id.ok_or_else(|| {
        AuthError::OidcTokenValidation("Microsoft Entra ID token is missing tid".to_string())
    })?;

    if !config.allowed_tenants.is_empty()
        && !config.allowed_tenants.iter().any(|allowed| allowed == tid)
    {
        return Err(AuthError::OidcTokenValidation(
            "Microsoft Entra tenant is not allowed".to_string(),
        ));
    }

    if tid == MICROSOFT_CONSUMER_TENANT_ID && !config.allow_consumer_accounts {
        return Err(AuthError::OidcTokenValidation(
            "Microsoft consumer accounts are not enabled".to_string(),
        ));
    }

    if key_issuer.is_some_and(|key_issuer| !issuer_pattern_matches(key_issuer, issuer, Some(tid))) {
        return Err(AuthError::OidcTokenValidation(
            "ID token issuer does not match the signing key issuer".to_string(),
        ));
    }

    Ok(())
}
