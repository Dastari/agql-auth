//! Focused prelude of the core `agql-auth` types and helpers.
//!
//! Import `agql_auth::prelude::*` for everyday service setup, access-token
//! validation, GraphQL guards and strict context extractors, core store traits,
//! and clocks. Specialized domains such as OIDC, OAuth 2.0, session assurance,
//! role-scope catalogues, and key resolvers live in their dedicated public
//! modules (for example `oidc`, `oauth2`, [`crate::assurance`],
//! [`crate::role_scope`], [`crate::keys`]) as well as the crate root.

pub use crate::AuthResult;
#[cfg(feature = "api-tokens")]
pub use crate::api_tokens::ApiTokenService;
pub use crate::clock::{Clock, FixedClock, SystemClock};
#[cfg(feature = "api-tokens")]
pub use crate::combined::CombinedAuth;
#[cfg(feature = "password")]
pub use crate::config::PasswordHashingConfig;
pub use crate::config::{AuthConfig, AuthRateLimitConfig, AuthRateLimitPolicy, ClientMetadata};
pub use crate::errors::{AuthError, AuthErrorDiagnostic};
#[cfg(feature = "graphql")]
pub use crate::graphql::{
    auth_user_from_ctx, auth_user_from_ctx_opt, auth_user_from_ctx_strict,
    auth_user_from_ctx_strict_opt, principal_from_ctx, principal_from_ctx_opt,
    principal_from_ctx_strict, principal_from_ctx_strict_opt, principal_ref_from_ctx,
    principal_ref_from_ctx_opt, principal_ref_from_ctx_strict, principal_ref_from_ctx_strict_opt,
};
#[cfg(feature = "graphql")]
pub use crate::guards::{
    RequireAllPrincipalScopes, RequireAllRoles, RequireAllScopes, RequireAnyPrincipalScope,
    RequireAnyRole, RequireAnyScope, RequireAuth, RequireOperation, RequirePrincipal,
    RequirePrincipalScope, RequireResource, RequireRole, RequireScope,
};
pub use crate::models::{
    ApiTokenPrincipal, AuthPayload, AuthPrincipal, AuthPrincipalRef, AuthUser,
    RefreshTokenRevocationReason, StoredRefreshToken, StoredUser,
};
#[cfg(feature = "password")]
pub use crate::password_work::{PasswordWorkPool, PasswordWorkPoolConfig};
pub use crate::scope_match::{ExactScopeMatch, HierarchicalScopeMatch, ScopeMatch};
#[cfg(feature = "totp")]
pub use crate::service::TotpVerificationRequest;
pub use crate::service::{AuthService, SessionIssueRequest};
pub use crate::session::{AuthMethod, SessionContext};
#[cfg(feature = "api-tokens")]
pub use crate::stores::ApiTokenStore;
pub use crate::stores::{AuthRateLimitStore, RefreshTokenStore, UserStore};
pub use crate::token_status::RevalidatedPrincipal;
pub use crate::validator::{AccessTokenValidator, AccessTokenValidatorBuilder};
