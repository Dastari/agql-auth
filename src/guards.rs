//! `async-graphql` guards for local users and generic principals.
//!
//! Every user and principal guard refuses delegated credentials by default: a
//! session-bound delegation (`grant_kind = session_bound_delegation`) or any
//! access token carrying an `actor` claim. Those tokens act on behalf of
//! someone else and are not ordinary bearers. A resolver that is meant to run
//! under delegation opts in with `allow_delegated()` on its guard. API-token
//! principals are not delegations and are unaffected.
//!
//! Guards built from an empty role or scope list deny every request.
//!
//! Guards read identity with [`crate::principal_ref_from_ctx_strict`] (the
//! zero-clone counterpart of [`crate::principal_from_ctx_strict`] /
//! [`crate::auth_user_from_ctx_strict`]), rejecting schema-only principals and
//! conflicting `AuthPrincipal`/`AuthUser`/`ApiTokenPrincipal` entries across
//! `async-graphql` context layers.

use std::borrow::Cow;

use async_graphql::{Context, ErrorExtensions, Guard, Result as GraphqlResult};

use crate::{AuthError, AuthPrincipalRef, AuthRuntime, AuthUser, ChannelIdentity};
use crate::{ExactScopeMatch, ScopeMatch};

static EXACT_SCOPE_MATCH: ExactScopeMatch = ExactScopeMatch;

#[derive(Clone, Debug)]
enum GuardValues {
    Static(&'static [&'static str]),
    Owned(Vec<Cow<'static, str>>),
}

impl GuardValues {
    fn from_iter<I, S>(values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<Cow<'static, str>>,
    {
        Self::Owned(values.into_iter().map(Into::into).collect())
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Static(slice) => slice.is_empty(),
            Self::Owned(vec) => vec.is_empty(),
        }
    }

    fn any_role(&self, user_roles: &[String]) -> bool {
        match self {
            Self::Static(slice) => slice
                .iter()
                .any(|role| user_roles.iter().any(|r| r == role)),
            Self::Owned(vec) => vec
                .iter()
                .any(|role| user_roles.iter().any(|r| r == role.as_ref())),
        }
    }

    fn all_roles(&self, user_roles: &[String]) -> bool {
        match self {
            Self::Static(slice) => {
                !slice.is_empty()
                    && slice
                        .iter()
                        .all(|role| user_roles.iter().any(|r| r == role))
            }
            Self::Owned(vec) => {
                !vec.is_empty()
                    && vec
                        .iter()
                        .all(|role| user_roles.iter().any(|r| r == role.as_ref()))
            }
        }
    }

    fn user_has_any_scope(&self, user: &AuthUser, matcher: &dyn ScopeMatch) -> bool {
        match self {
            Self::Static(slice) => user.has_any_scope_with(matcher, slice),
            Self::Owned(vec) => user.has_any_scope_with(matcher, vec),
        }
    }

    fn user_has_all_scopes(&self, user: &AuthUser, matcher: &dyn ScopeMatch) -> bool {
        match self {
            Self::Static(slice) => !slice.is_empty() && user.has_all_scopes_with(matcher, slice),
            Self::Owned(vec) => !vec.is_empty() && user.has_all_scopes_with(matcher, vec),
        }
    }

    fn principal_has_any_scope(
        &self,
        principal: AuthPrincipalRef<'_>,
        matcher: &dyn ScopeMatch,
    ) -> bool {
        match self {
            Self::Static(slice) => principal.has_any_scope_with(matcher, slice),
            Self::Owned(vec) => principal.has_any_scope_with(matcher, vec),
        }
    }

    fn principal_has_all_scopes(
        &self,
        principal: AuthPrincipalRef<'_>,
        matcher: &dyn ScopeMatch,
    ) -> bool {
        match self {
            Self::Static(slice) => {
                !slice.is_empty() && principal.has_all_scopes_with(matcher, slice)
            }
            Self::Owned(vec) => !vec.is_empty() && principal.has_all_scopes_with(matcher, vec),
        }
    }
}

/// `async-graphql` guard requiring an authenticated `AuthUser` in request data.
///
/// Delegated and actor tokens are refused unless [`Self::allow_delegated`] is
/// set.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequireAuth {
    allow_delegated: bool,
}

impl RequireAuth {
    /// Creates an authentication guard.
    pub const fn new() -> Self {
        Self {
            allow_delegated: false,
        }
    }

    /// Also admits delegated and actor tokens.
    pub const fn allow_delegated(mut self) -> Self {
        self.allow_delegated = true;
        self
    }
}

impl Guard for RequireAuth {
    fn check(
        &self,
        ctx: &Context<'_>,
    ) -> impl std::future::Future<Output = GraphqlResult<()>> + Send {
        let result = user_from_ctx(ctx, self.allow_delegated).map(|_| ());
        async move { result }
    }
}

/// `async-graphql` guard requiring at least one matching role.
///
/// An empty role list denies. Delegated and actor tokens are refused unless
/// [`Self::allow_delegated`] is set.
#[derive(Clone, Debug)]
pub struct RequireAnyRole {
    roles: GuardValues,
    allow_delegated: bool,
}

impl RequireAnyRole {
    /// Creates a guard from accepted role names.
    pub fn new<I, S>(roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<Cow<'static, str>>,
    {
        Self {
            roles: GuardValues::from_iter(roles),
            allow_delegated: false,
        }
    }

    /// Creates a zero-allocation guard from a static slice of accepted role names.
    pub const fn from_static(roles: &'static [&'static str]) -> Self {
        Self {
            roles: GuardValues::Static(roles),
            allow_delegated: false,
        }
    }

    /// Also admits delegated and actor tokens.
    pub fn allow_delegated(mut self) -> Self {
        self.allow_delegated = true;
        self
    }
}

impl Guard for RequireAnyRole {
    fn check(
        &self,
        ctx: &Context<'_>,
    ) -> impl std::future::Future<Output = GraphqlResult<()>> + Send {
        let allowed = user_from_ctx(ctx, self.allow_delegated).and_then(|user| {
            if self.roles.any_role(&user.roles) {
                Ok(())
            } else {
                Err(AuthError::Forbidden.extend())
            }
        });
        async move { allowed }
    }
}

/// `async-graphql` guard requiring every configured role.
///
/// An empty role list denies. Delegated and actor tokens are refused unless
/// [`Self::allow_delegated`] is set.
#[derive(Clone, Debug)]
pub struct RequireAllRoles {
    roles: GuardValues,
    allow_delegated: bool,
}

impl RequireAllRoles {
    /// Creates a guard from required role names.
    pub fn new<I, S>(roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<Cow<'static, str>>,
    {
        Self {
            roles: GuardValues::from_iter(roles),
            allow_delegated: false,
        }
    }

    /// Creates a zero-allocation guard from a static slice of required role names.
    pub const fn from_static(roles: &'static [&'static str]) -> Self {
        Self {
            roles: GuardValues::Static(roles),
            allow_delegated: false,
        }
    }

    /// Also admits delegated and actor tokens.
    pub fn allow_delegated(mut self) -> Self {
        self.allow_delegated = true;
        self
    }
}

impl Guard for RequireAllRoles {
    fn check(
        &self,
        ctx: &Context<'_>,
    ) -> impl std::future::Future<Output = GraphqlResult<()>> + Send {
        let allowed = user_from_ctx(ctx, self.allow_delegated).and_then(|user| {
            if self.roles.all_roles(&user.roles) {
                Ok(())
            } else {
                Err(AuthError::Forbidden.extend())
            }
        });
        async move { allowed }
    }
}

/// `async-graphql` guard requiring one exact scope.
///
/// Delegated and actor tokens are refused unless [`Self::allow_delegated`] is
/// set.
#[derive(Clone, Debug)]
pub struct RequireScope {
    scope: Cow<'static, str>,
    allow_delegated: bool,
}

impl RequireScope {
    /// Creates a guard from the required scope.
    pub fn new(scope: impl Into<Cow<'static, str>>) -> Self {
        Self {
            scope: scope.into(),
            allow_delegated: false,
        }
    }

    /// Also admits delegated and actor tokens.
    pub fn allow_delegated(mut self) -> Self {
        self.allow_delegated = true;
        self
    }
}

impl Guard for RequireScope {
    fn check(
        &self,
        ctx: &Context<'_>,
    ) -> impl std::future::Future<Output = GraphqlResult<()>> + Send {
        let matcher = matcher_from_ctx(ctx);
        let allowed = user_from_ctx(ctx, self.allow_delegated).and_then(|user| {
            if user.has_scope_with(matcher, &self.scope) {
                Ok(())
            } else {
                Err(AuthError::Forbidden.extend())
            }
        });
        async move { allowed }
    }
}

/// `async-graphql` guard requiring at least one exact scope match.
///
/// An empty scope list denies. Delegated and actor tokens are refused unless
/// [`Self::allow_delegated`] is set.
#[derive(Clone, Debug)]
pub struct RequireAnyScope {
    scopes: GuardValues,
    allow_delegated: bool,
}

impl RequireAnyScope {
    /// Creates a guard from accepted scopes.
    pub fn new<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<Cow<'static, str>>,
    {
        Self {
            scopes: GuardValues::from_iter(scopes),
            allow_delegated: false,
        }
    }

    /// Creates a zero-allocation guard from a static slice of accepted scopes.
    pub const fn from_static(scopes: &'static [&'static str]) -> Self {
        Self {
            scopes: GuardValues::Static(scopes),
            allow_delegated: false,
        }
    }

    /// Also admits delegated and actor tokens.
    pub fn allow_delegated(mut self) -> Self {
        self.allow_delegated = true;
        self
    }
}

impl Guard for RequireAnyScope {
    fn check(
        &self,
        ctx: &Context<'_>,
    ) -> impl std::future::Future<Output = GraphqlResult<()>> + Send {
        let matcher = matcher_from_ctx(ctx);
        let allowed = user_from_ctx(ctx, self.allow_delegated).and_then(|user| {
            if self.scopes.user_has_any_scope(user, matcher) {
                Ok(())
            } else {
                Err(AuthError::Forbidden.extend())
            }
        });
        async move { allowed }
    }
}

/// `async-graphql` guard requiring every configured scope.
///
/// An empty scope list denies. Delegated and actor tokens are refused unless
/// [`Self::allow_delegated`] is set.
#[derive(Clone, Debug)]
pub struct RequireAllScopes {
    scopes: GuardValues,
    allow_delegated: bool,
}

impl RequireAllScopes {
    /// Creates a guard from required scopes.
    pub fn new<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<Cow<'static, str>>,
    {
        Self {
            scopes: GuardValues::from_iter(scopes),
            allow_delegated: false,
        }
    }

    /// Creates a zero-allocation guard from a static slice of required scopes.
    pub const fn from_static(scopes: &'static [&'static str]) -> Self {
        Self {
            scopes: GuardValues::Static(scopes),
            allow_delegated: false,
        }
    }

    /// Also admits delegated and actor tokens.
    pub fn allow_delegated(mut self) -> Self {
        self.allow_delegated = true;
        self
    }
}

impl Guard for RequireAllScopes {
    fn check(
        &self,
        ctx: &Context<'_>,
    ) -> impl std::future::Future<Output = GraphqlResult<()>> + Send {
        let matcher = matcher_from_ctx(ctx);
        let allowed = user_from_ctx(ctx, self.allow_delegated).and_then(|user| {
            if !self.scopes.is_empty() && self.scopes.user_has_all_scopes(user, matcher) {
                Ok(())
            } else {
                Err(AuthError::Forbidden.extend())
            }
        });
        async move { allowed }
    }
}

/// `async-graphql` guard requiring any authenticated principal.
///
/// Delegated and actor user tokens are refused unless
/// [`Self::allow_delegated`] is set.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequirePrincipal {
    allow_delegated: bool,
}

impl RequirePrincipal {
    /// Creates a generic principal guard.
    pub const fn new() -> Self {
        Self {
            allow_delegated: false,
        }
    }

    /// Also admits delegated and actor user tokens.
    pub const fn allow_delegated(mut self) -> Self {
        self.allow_delegated = true;
        self
    }
}

impl Guard for RequirePrincipal {
    fn check(
        &self,
        ctx: &Context<'_>,
    ) -> impl std::future::Future<Output = GraphqlResult<()>> + Send {
        let result = principal_ref_from_ctx(ctx, self.allow_delegated).map(|_| ());
        async move { result }
    }
}

/// `async-graphql` guard requiring one exact scope on any authenticated principal.
///
/// Delegated and actor user tokens are refused unless
/// [`Self::allow_delegated`] is set.
#[derive(Clone, Debug)]
pub struct RequirePrincipalScope {
    scope: Cow<'static, str>,
    allow_delegated: bool,
}

impl RequirePrincipalScope {
    /// Creates a generic principal scope guard.
    pub fn new(scope: impl Into<Cow<'static, str>>) -> Self {
        Self {
            scope: scope.into(),
            allow_delegated: false,
        }
    }

    /// Also admits delegated and actor user tokens.
    pub fn allow_delegated(mut self) -> Self {
        self.allow_delegated = true;
        self
    }
}

impl Guard for RequirePrincipalScope {
    fn check(
        &self,
        ctx: &Context<'_>,
    ) -> impl std::future::Future<Output = GraphqlResult<()>> + Send {
        let matcher = matcher_from_ctx(ctx);
        let allowed = principal_ref_from_ctx(ctx, self.allow_delegated).and_then(|principal| {
            if principal.has_scope_with(matcher, &self.scope) {
                Ok(())
            } else {
                Err(AuthError::Forbidden.extend())
            }
        });
        async move { allowed }
    }
}

/// `async-graphql` guard requiring at least one exact scope on any authenticated principal.
///
/// An empty scope list denies. Delegated and actor user tokens are refused
/// unless [`Self::allow_delegated`] is set.
#[derive(Clone, Debug)]
pub struct RequireAnyPrincipalScope {
    scopes: GuardValues,
    allow_delegated: bool,
}

impl RequireAnyPrincipalScope {
    /// Creates a generic principal scope guard from accepted scopes.
    pub fn new<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<Cow<'static, str>>,
    {
        Self {
            scopes: GuardValues::from_iter(scopes),
            allow_delegated: false,
        }
    }

    /// Creates a zero-allocation generic principal scope guard from a static
    /// slice of accepted scopes.
    pub const fn from_static(scopes: &'static [&'static str]) -> Self {
        Self {
            scopes: GuardValues::Static(scopes),
            allow_delegated: false,
        }
    }

    /// Also admits delegated and actor user tokens.
    pub fn allow_delegated(mut self) -> Self {
        self.allow_delegated = true;
        self
    }
}

impl Guard for RequireAnyPrincipalScope {
    fn check(
        &self,
        ctx: &Context<'_>,
    ) -> impl std::future::Future<Output = GraphqlResult<()>> + Send {
        let matcher = matcher_from_ctx(ctx);
        let allowed = principal_ref_from_ctx(ctx, self.allow_delegated).and_then(|principal| {
            if self.scopes.principal_has_any_scope(principal, matcher) {
                Ok(())
            } else {
                Err(AuthError::Forbidden.extend())
            }
        });
        async move { allowed }
    }
}

/// `async-graphql` guard requiring every configured scope on any authenticated principal.
///
/// An empty scope list denies. Delegated and actor user tokens are refused
/// unless [`Self::allow_delegated`] is set.
#[derive(Clone, Debug)]
pub struct RequireAllPrincipalScopes {
    scopes: GuardValues,
    allow_delegated: bool,
}

impl RequireAllPrincipalScopes {
    /// Creates a generic principal scope guard from required scopes.
    pub fn new<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<Cow<'static, str>>,
    {
        Self {
            scopes: GuardValues::from_iter(scopes),
            allow_delegated: false,
        }
    }

    /// Creates a zero-allocation generic principal scope guard from a static
    /// slice of required scopes.
    pub const fn from_static(scopes: &'static [&'static str]) -> Self {
        Self {
            scopes: GuardValues::Static(scopes),
            allow_delegated: false,
        }
    }

    /// Also admits delegated and actor user tokens.
    pub fn allow_delegated(mut self) -> Self {
        self.allow_delegated = true;
        self
    }
}

impl Guard for RequireAllPrincipalScopes {
    fn check(
        &self,
        ctx: &Context<'_>,
    ) -> impl std::future::Future<Output = GraphqlResult<()>> + Send {
        let matcher = matcher_from_ctx(ctx);
        let allowed = principal_ref_from_ctx(ctx, self.allow_delegated).and_then(|principal| {
            if !self.scopes.is_empty() && self.scopes.principal_has_all_scopes(principal, matcher) {
                Ok(())
            } else {
                Err(AuthError::Forbidden.extend())
            }
        });
        async move { allowed }
    }
}

/// `async-graphql` guard requiring a host-verified channel scheme.
#[derive(Clone, Debug)]
pub struct RequireChannelScheme {
    scheme: Cow<'static, str>,
}

impl RequireChannelScheme {
    /// Creates a channel-scheme guard.
    pub fn new(scheme: impl Into<Cow<'static, str>>) -> Self {
        Self {
            scheme: scheme.into(),
        }
    }
}

impl Guard for RequireChannelScheme {
    fn check(
        &self,
        ctx: &Context<'_>,
    ) -> impl std::future::Future<Output = GraphqlResult<()>> + Send {
        let allowed = match ctx.data_opt::<ChannelIdentity>() {
            Some(identity) if identity.scheme == self.scheme => Ok(()),
            _ => Err(AuthError::Forbidden.extend()),
        };
        async move { allowed }
    }
}

fn user_from_ctx<'a>(ctx: &'a Context<'_>, allow_delegated: bool) -> GraphqlResult<&'a AuthUser> {
    let user = match crate::principal_ref_from_ctx_strict(ctx)? {
        AuthPrincipalRef::User(user) => user,
        AuthPrincipalRef::ApiToken(_) => return Err(AuthError::Forbidden.extend()),
    };
    if !allow_delegated && user.token_claims.is_delegated() {
        return Err(AuthError::Forbidden.extend());
    }
    Ok(user)
}

fn principal_ref_from_ctx<'a>(
    ctx: &'a Context<'_>,
    allow_delegated: bool,
) -> GraphqlResult<AuthPrincipalRef<'a>> {
    let principal = crate::principal_ref_from_ctx_strict(ctx)?;
    if !allow_delegated
        && principal
            .access_token_metadata()
            .is_some_and(|claims| claims.is_delegated())
    {
        return Err(AuthError::Forbidden.extend());
    }
    Ok(principal)
}

fn matcher_from_ctx<'a>(ctx: &'a Context<'_>) -> &'a dyn ScopeMatch {
    ctx.data_opt::<AuthRuntime>()
        .map(|runtime| runtime.scope_matcher.as_ref())
        .unwrap_or(&EXACT_SCOPE_MATCH)
}
