use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Weak};

use serde_json::Value as JsonValue;

use super::AuthService;
use crate::AuthResult;
use crate::claims::PresentedConfirmation;
use crate::errors::AuthError;
use crate::grant::{
    AccessTokenOnlyGrant, SessionBoundAccessTokenOnlyRequest, SessionBoundDelegationBinding,
};
use crate::models::AuthUser;
use crate::principal_reference::ResolvedPrincipal;
use crate::stores::{RefreshTokenStore, UserStore};

const MAX_FIXED_AUDIENCE_LENGTH: usize = 1024;

/// Restricted session-bound delegation issuer for one startup-selected audience.
///
/// Create it with [`AuthService::into_shared_with_fixed_audience_delegation`].
/// It is a view of its owner, not a second service: it has no keys, policy,
/// stores, abuse state, or clocks of its own, and only the JWT `aud` differs
/// from [`AuthService::issue_session_bound_access_token_only`]. Every call runs
/// the owner's existing preparation and second authoritative read. Both reads
/// also require a current, enabled parent user in the owner's [`UserStore`],
/// as they do for the owner.
///
/// It holds a weak reference and never extends the owner's lifetime. Once every
/// [`Arc`] to the owner is gone, including when the host retires it to change
/// keys or policy, each method fails closed with
/// [`AuthError::AuthServiceUnavailable`]. Build a new owner and facade together.
///
/// The audience cannot be changed through the facade or by a request:
///
/// ```compile_fail
/// # fn f<U, R>(mut facade: agql_auth::FixedAudienceDelegation<U, R>) {
/// facade.audience = "another-receiver".into();
/// # }
/// ```
///
/// ```compile_fail
/// # fn f<U: agql_auth::UserStore + 'static, R: agql_auth::RefreshTokenStore + 'static>(
/// #     facade: agql_auth::FixedAudienceDelegation<U, R>,
/// # ) {
/// let _ = facade.with_audience("another-receiver");
/// # }
/// ```
///
/// ```compile_fail
/// # fn f(request: agql_auth::SessionBoundAccessTokenOnlyRequest) {
/// let _ = request.with_audience("another-receiver");
/// # }
/// ```
pub struct FixedAudienceDelegation<U, R> {
    owner: Weak<AuthService<U, R>>,
    audience: Arc<str>,
}

/// Map of startup-registered fixed delegation audiences to their restricted
/// delegation facades, returned by
/// [`AuthService::into_shared_with_fixed_audience_delegations`].
pub type FixedAudienceDelegations<U, R> = BTreeMap<String, FixedAudienceDelegation<U, R>>;

impl<U, R> Clone for FixedAudienceDelegation<U, R> {
    fn clone(&self) -> Self {
        Self {
            owner: self.owner.clone(),
            audience: self.audience.clone(),
        }
    }
}

impl<U, R> fmt::Debug for FixedAudienceDelegation<U, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixedAudienceDelegation")
            .field("audience", &self.audience)
            .field("owner_live", &(self.owner.strong_count() > 0))
            .finish()
    }
}

impl<U, R> AuthService<U, R>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
{
    /// Shares this fully configured owner and creates its restricted
    /// fixed-audience delegation facade for one startup-selected audience.
    ///
    /// Convenience wrapper over
    /// [`Self::into_shared_with_fixed_audience_delegations`] for a single
    /// receiver audience.
    ///
    /// Call this once from trusted startup code in place of `Arc::new`. Taking
    /// the service by value is the audience policy: code sharing an
    /// `Arc<AuthService>` with other holders cannot select an audience, so give
    /// issuance callers the facade and never a value they can influence. A sole
    /// holder could unwrap the `Arc`, which retires the owner and its facade.
    /// [`AuthService::issue_purpose_token`] refuses the reserved audience. Keep
    /// the returned `Arc` for the service's lifetime; the facade fails closed
    /// without it.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidConfiguration`] when the audience is empty,
    /// over 1024 bytes, padded with whitespace, contains control characters, or
    /// matches the owner's normal audience ignoring ASCII case. Also refuses an
    /// owner without an active-session resolver, and any owner signing with an
    /// HMAC algorithm (RS256 and, with the `pqc` feature, ML-DSA owners are
    /// accepted): a receiver verifying an HMAC token would hold the secret that
    /// signs normal-audience tokens, so the audience would not confine it.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use agql_auth::*;
    /// # async fn example<U, R, S>(
    /// #     config: AuthConfig, users: Arc<U>, refresh_tokens: Arc<R>, sessions: Arc<S>,
    /// #     resolved: ResolvedPrincipal, binding: SessionBoundDelegationBinding,
    /// # ) -> AuthResult<()>
    /// # where
    /// #     U: UserStore + 'static,
    /// #     R: RefreshTokenStore + 'static,
    /// #     S: VerifiedActiveUserSessionResolver + 'static,
    /// # {
    /// // Trusted startup: the audience comes from deployment configuration.
    /// let (auth, receiver) = AuthService::new(config, users, refresh_tokens)?
    ///     .with_active_user_session_resolver(sessions)
    ///     .into_shared_with_fixed_audience_delegation("private-receiver")?;
    ///
    /// // Issuance: callers hold `receiver` and cannot choose the audience.
    /// let request = receiver
    ///     .prepare_session_bound_access_token_only(
    ///         &resolved,
    ///         vec!["Editor".into()],
    ///         vec!["records.read".into()],
    ///         binding,
    ///     )
    ///     .await?;
    /// let grant = receiver.issue_session_bound_access_token_only(request).await?;
    /// # drop((auth, grant));
    /// # Ok(())
    /// # }
    /// ```
    pub fn into_shared_with_fixed_audience_delegation(
        self,
        audience: impl Into<String>,
    ) -> AuthResult<(Arc<Self>, FixedAudienceDelegation<U, R>)> {
        let audience = audience.into();
        let (owner, mut facades) =
            self.into_shared_with_fixed_audience_delegations([audience.clone()])?;
        let facade = facades.remove(&audience).ok_or_else(|| {
            AuthError::InvalidConfiguration("fixed delegation audience was not registered".into())
        })?;
        Ok((owner, facade))
    }

    /// Shares this fully configured owner and creates restricted
    /// fixed-audience delegation facades for multiple startup-selected
    /// audiences.
    ///
    /// Every registered audience receives its own [`FixedAudienceDelegation`]
    /// keyed by the exact audience string, and every registered audience is
    /// refused by [`AuthService::issue_purpose_token`]. Requests prepared by
    /// one facade are rejected by every other facade and by the owner.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidConfiguration`] when `audiences` is empty,
    /// contains duplicate audiences (ignoring ASCII case), or any entry is
    /// empty, over 1024 bytes, padded with whitespace, contains control
    /// characters, or matches the owner's normal audience ignoring ASCII case.
    /// Also requires asymmetric (RS256 or ML-DSA) signing and a configured
    /// active-session resolver.
    pub fn into_shared_with_fixed_audience_delegations<I, S>(
        mut self,
        audiences: I,
    ) -> AuthResult<(Arc<Self>, FixedAudienceDelegations<U, R>)>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if !self.jwt_keys.algorithm().is_asymmetric() {
            return Err(AuthError::InvalidConfiguration(
                "fixed-audience delegation requires an asymmetric (RS256 or ML-DSA) owner"
                    .to_string(),
            ));
        }
        if self.active_user_session_resolver.is_none() {
            return Err(AuthError::InvalidConfiguration(
                "session-bound delegation requires an active-user-session resolver".to_string(),
            ));
        }

        let mut validated = Vec::new();
        for audience in audiences {
            let audience = audience.into();
            if audience.is_empty()
                || audience.len() > MAX_FIXED_AUDIENCE_LENGTH
                || audience.trim() != audience
                || audience.chars().any(char::is_control)
            {
                return Err(AuthError::InvalidConfiguration(
                    "fixed delegation audience is invalid".to_string(),
                ));
            }
            if audience.eq_ignore_ascii_case(&self.config.audience) {
                return Err(AuthError::InvalidConfiguration(
                    "fixed delegation audience must differ from the normal audience".to_string(),
                ));
            }
            if validated
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&audience))
            {
                return Err(AuthError::InvalidConfiguration(
                    "duplicate fixed delegation audience".to_string(),
                ));
            }
            validated.push(audience);
        }

        if validated.is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "at least one fixed delegation audience is required".to_string(),
            ));
        }

        self.fixed_delegation_audiences = validated.clone();
        let owner = Arc::new(self);
        let mut facades = BTreeMap::new();
        for audience in validated {
            let facade = FixedAudienceDelegation {
                owner: Arc::downgrade(&owner),
                audience: audience.as_str().into(),
            };
            facades.insert(audience, facade);
        }
        Ok((owner, facades))
    }
}

impl<U, R> FixedAudienceDelegation<U, R>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
{
    /// Returns the audience selected at startup.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Runs the owner's [`AuthService::prepare_session_bound_access_token_only`]
    /// and binds the opaque request to this facade's audience.
    ///
    /// The bound request is accepted only by a facade for the same audience; a
    /// request prepared by the owner or for another audience is refused.
    pub async fn prepare_session_bound_access_token_only(
        &self,
        resolved: &ResolvedPrincipal,
        roles: Vec<String>,
        scopes: Vec<String>,
        binding: SessionBoundDelegationBinding,
    ) -> AuthResult<SessionBoundAccessTokenOnlyRequest> {
        let owner = self.owner()?;
        let mut request = owner
            .prepare_session_bound_access_token_only(resolved, roles, scopes, binding)
            .await?;
        request.fixed_audience = Some(self.audience.to_string());
        Ok(request)
    }

    /// Issues a delegated token for this audience through the owner's existing
    /// session-bound path.
    ///
    /// The owner re-reads the authoritative session, current grant, and parent
    /// user, and applies the same TTL, delegation ceiling, and session caps. No
    /// refresh token, store row, session family, or idle extension is created.
    pub async fn issue_session_bound_access_token_only(
        &self,
        request: SessionBoundAccessTokenOnlyRequest,
    ) -> AuthResult<AccessTokenOnlyGrant> {
        let owner = self.owner()?;
        if request.fixed_audience.as_deref() != Some(&*self.audience) {
            return Err(AuthError::Forbidden);
        }
        owner
            .issue_session_bound_access_token_only_for_audience(request, &self.audience)
            .await
    }

    /// Validates a delegated token for this audience with the owner's key.
    ///
    /// Only fully bound session-bound delegation tokens are accepted. Like every
    /// JWT validation this is signature and claim proof only: the receiver must
    /// still run its current-session/status check and enforce the bindings.
    ///
    /// Tokens carrying a `cnf` binding always fail closed here; use
    /// [`Self::authenticate_access_token_with_confirmation`].
    pub fn authenticate_access_token(&self, token: &str) -> AuthResult<AuthUser> {
        self.owner()?
            .authenticate_fixed_audience_access_token(token, &self.audience, None)
    }

    /// Validates a delegated token for this audience and verifies any `cnf`
    /// binding against `presented`.
    pub fn authenticate_access_token_with_confirmation(
        &self,
        token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        self.owner()?.authenticate_fixed_audience_access_token(
            token,
            &self.audience,
            Some(presented),
        )
    }

    /// Returns the owner's public JWKS document.
    pub fn jwks(&self) -> AuthResult<JsonValue> {
        self.owner()?.jwks()
    }

    fn owner(&self) -> AuthResult<Arc<AuthService<U, R>>> {
        self.owner
            .upgrade()
            .ok_or(AuthError::AuthServiceUnavailable)
    }

    #[cfg(test)]
    pub(crate) fn live_owner(&self) -> Option<Arc<AuthService<U, R>>> {
        self.owner.upgrade()
    }
}
