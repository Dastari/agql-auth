use std::sync::Arc;

#[cfg(feature = "graphql")]
use async_graphql::Request;

#[cfg(feature = "graphql")]
use crate::AuthPrincipal;
use crate::api_tokens::ApiTokenService;
use crate::claims::PresentedConfirmation;
#[cfg(feature = "graphql")]
use crate::config::ClientMetadata;
#[cfg(feature = "graphql")]
use crate::scope_match::AuthRuntime;
use crate::scope_match::{ExactScopeMatch, ScopeMatch};
use crate::stores::{ApiTokenStore, RefreshTokenStore, UserStore};
use crate::token_decode::BearerParseMode;
use crate::util::strip_bearer_prefix_with_mode;
use crate::{AccessTokenValidator, AuthError, AuthResult, AuthService, AuthUser};

/// Access-token authentication surface shared by issuers and resource servers.
pub trait AccessTokenAuth: Send + Sync {
    /// Authenticates the original bearer input according to the configured
    /// scheme policy, which may require the `Bearer ` prefix.
    ///
    /// Tokens carrying a `cnf` binding always fail closed here; use
    /// [`Self::authenticate_bearer_with_confirmation`].
    fn authenticate_bearer(&self, bearer_or_token: &str) -> AuthResult<AuthUser>;

    /// Authenticates the original bearer input according to the configured
    /// scheme policy and verifies any `cnf` binding against `presented`.
    fn authenticate_bearer_with_confirmation(
        &self,
        bearer_or_token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        let token = strip_bearer_prefix_with_mode(bearer_or_token, self.bearer_parse_mode())?;
        self.authenticate_access_token_with_confirmation(token, presented)
    }

    /// Authenticates a bare access token whose `Authorization` header prefix
    /// has already been validated and stripped.
    ///
    /// Tokens carrying a `cnf` binding always fail closed here; use
    /// [`Self::authenticate_access_token_with_confirmation`].
    fn authenticate_access_token(&self, token: &str) -> AuthResult<AuthUser> {
        self.authenticate_bearer(&format!("Bearer {token}"))
    }

    /// Authenticates a bare access token and verifies its `cnf` binding
    /// against proof-of-possession material the host verified for this
    /// request.
    fn authenticate_access_token_with_confirmation(
        &self,
        token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        let user = self.authenticate_access_token(token)?;
        if user.token_claims.cnf.is_some() {
            user.token_claims
                .verify_confirmation(presented)
                .map_err(|_| AuthError::InvalidAccessToken)?;
        }
        Ok(user)
    }

    /// Returns the bearer-header parse mode enforced by this authenticator.
    fn bearer_parse_mode(&self) -> BearerParseMode {
        BearerParseMode::RequireBearer
    }

    /// Returns the matcher that should be injected for request-time guards.
    fn scope_matcher(&self) -> Arc<dyn ScopeMatch> {
        Arc::new(ExactScopeMatch)
    }
}

impl AccessTokenAuth for AccessTokenValidator {
    fn authenticate_bearer(&self, bearer_or_token: &str) -> AuthResult<AuthUser> {
        AccessTokenValidator::authenticate_bearer(self, bearer_or_token)
    }

    fn authenticate_bearer_with_confirmation(
        &self,
        bearer_or_token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        AccessTokenValidator::authenticate_bearer_with_confirmation(
            self,
            bearer_or_token,
            presented,
        )
    }

    fn authenticate_access_token(&self, token: &str) -> AuthResult<AuthUser> {
        AccessTokenValidator::authenticate_access_token(self, token)
    }

    fn authenticate_access_token_with_confirmation(
        &self,
        token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        AccessTokenValidator::authenticate_access_token_with_confirmation(self, token, presented)
    }

    fn bearer_parse_mode(&self) -> BearerParseMode {
        AccessTokenValidator::bearer_parse_mode(self)
    }

    fn scope_matcher(&self) -> Arc<dyn ScopeMatch> {
        AccessTokenValidator::scope_matcher(self)
    }
}

impl<U, R> AccessTokenAuth for AuthService<U, R>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
{
    fn authenticate_bearer(&self, bearer_or_token: &str) -> AuthResult<AuthUser> {
        AuthService::authenticate_bearer(self, bearer_or_token)
    }

    fn authenticate_bearer_with_confirmation(
        &self,
        bearer_or_token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        AuthService::authenticate_bearer_with_confirmation(self, bearer_or_token, presented)
    }

    fn authenticate_access_token(&self, token: &str) -> AuthResult<AuthUser> {
        AuthService::authenticate_access_token(self, token)
    }

    fn authenticate_access_token_with_confirmation(
        &self,
        token: &str,
        presented: &PresentedConfirmation,
    ) -> AuthResult<AuthUser> {
        AuthService::authenticate_access_token_with_confirmation(self, token, presented)
    }

    fn bearer_parse_mode(&self) -> BearerParseMode {
        BearerParseMode::RequireBearer
    }

    fn scope_matcher(&self) -> Arc<dyn ScopeMatch> {
        AuthService::scope_matcher(self)
    }
}

/// Combined GraphQL injector for endpoints that accept user JWTs or API tokens.
pub struct CombinedAuth<'a, V, S>
where
    V: AccessTokenAuth + ?Sized,
    S: ApiTokenStore,
{
    /// User access-token authenticator.
    pub access_tokens: &'a V,
    /// Opaque API-token service.
    pub api_tokens: &'a ApiTokenService<S>,
}

impl<'a, V, S> CombinedAuth<'a, V, S>
where
    V: AccessTokenAuth + ?Sized,
    S: ApiTokenStore + 'static,
{
    /// Creates a combined injector.
    pub fn new(access_tokens: &'a V, api_tokens: &'a ApiTokenService<S>) -> Self {
        Self {
            access_tokens,
            api_tokens,
        }
    }

    /// Injects a user JWT or API-token principal into an `async-graphql` request.
    ///
    /// Missing auth leaves the request unchanged. Header prefix parsing follows
    /// [`AccessTokenAuth::bearer_parse_mode`] once before routing: tokens
    /// containing `.` go exclusively to `access_tokens` (never falling back to
    /// `api_tokens`), while tokens without `.` that match the configured API
    /// token prefix go directly to `api_tokens`.
    ///
    /// User JWTs carrying a `cnf` binding always fail closed here; use
    /// [`Self::inject_http_auth_with_confirmation`].
    #[cfg(feature = "graphql")]
    pub async fn inject_http_auth(
        &self,
        request: Request,
        authorization: Option<&str>,
        metadata: ClientMetadata,
    ) -> AuthResult<Request> {
        self.inject_http_auth_with_confirmation(request, authorization, metadata, None)
            .await
    }

    /// Like [`Self::inject_http_auth`], also verifying any user JWT `cnf`
    /// binding against `presented` when the host verified a client certificate
    /// or proof-of-possession key for this request.
    ///
    /// User JWTs carrying `cnf` always fail closed when `presented` is `None`.
    #[cfg(feature = "graphql")]
    pub async fn inject_http_auth_with_confirmation(
        &self,
        request: Request,
        authorization: Option<&str>,
        metadata: ClientMetadata,
        presented: Option<&PresentedConfirmation>,
    ) -> AuthResult<Request> {
        let Some(raw) = authorization else {
            return Ok(request);
        };
        let token = strip_bearer_prefix_with_mode(raw, self.access_tokens.bearer_parse_mode())?;
        let runtime = AuthRuntime::new(self.access_tokens.scope_matcher());

        if token.contains('.') {
            let user = match presented {
                Some(confirmation) => self
                    .access_tokens
                    .authenticate_access_token_with_confirmation(token, confirmation)?,
                None => self.access_tokens.authenticate_access_token(token)?,
            };
            return Ok(inject_user(request, runtime, user));
        }

        if token.starts_with(self.api_tokens.token_prefix()) {
            let principal = self.api_tokens.authenticate_token(token, metadata).await?;
            return Ok(request
                .data(runtime)
                .data(principal.clone())
                .data(AuthPrincipal::ApiToken(principal)));
        }

        Err(AuthError::InvalidApiToken)
    }
}

#[cfg(feature = "graphql")]
fn inject_user(request: Request, runtime: AuthRuntime, user: AuthUser) -> Request {
    request
        .data(runtime)
        .data(AuthPrincipal::User(Box::new(user.clone())))
        .data(user)
}
