//! Focused prelude of the core `agql-auth` types and helpers.
//!
//! Import `agql_auth::prelude::*` for everyday service setup, access-token
//! validation, GraphQL guards and strict context extractors, core store traits,
//! and clocks. Specialized domains such as OIDC, OAuth 2.0, session assurance,
//! role-scope catalogues, and key resolvers live in their dedicated public
//! modules (for example [`crate::oidc`], [`crate::oauth2`],
//! [`crate::assurance`], [`crate::role_scope`], [`crate::keys`]) as well as
//! the crate root.

pub use crate::AuthResult;
pub use crate::api_tokens::ApiTokenService;
pub use crate::clock::{Clock, FixedClock, SystemClock};
pub use crate::combined::CombinedAuth;
pub use crate::config::{
    AuthConfig, AuthRateLimitConfig, AuthRateLimitPolicy, ClientMetadata, PasswordHashingConfig,
};
pub use crate::errors::{AuthError, AuthErrorDiagnostic};
pub use crate::graphql::{
    auth_user_from_ctx, auth_user_from_ctx_opt, auth_user_from_ctx_strict,
    auth_user_from_ctx_strict_opt, principal_from_ctx, principal_from_ctx_opt,
    principal_from_ctx_strict, principal_from_ctx_strict_opt, principal_ref_from_ctx,
    principal_ref_from_ctx_opt, principal_ref_from_ctx_strict, principal_ref_from_ctx_strict_opt,
};
pub use crate::guards::{
    RequireAllPrincipalScopes, RequireAllRoles, RequireAllScopes, RequireAnyPrincipalScope,
    RequireAnyRole, RequireAnyScope, RequireAuth, RequireOperation, RequirePrincipal,
    RequirePrincipalScope, RequireResource, RequireRole, RequireScope,
};
pub use crate::models::{
    ApiTokenPrincipal, AuthPayload, AuthPrincipal, AuthPrincipalRef, AuthUser,
    RefreshTokenRevocationReason, StoredRefreshToken, StoredUser,
};
pub use crate::password_work::{PasswordWorkPool, PasswordWorkPoolConfig};
pub use crate::scope_match::{ExactScopeMatch, HierarchicalScopeMatch, ScopeMatch};
pub use crate::service::{AuthService, SessionIssueRequest, TotpVerificationRequest};
pub use crate::session::{AuthMethod, SessionContext};
pub use crate::stores::{ApiTokenStore, AuthRateLimitStore, RefreshTokenStore, UserStore};
pub use crate::token_status::RevalidatedPrincipal;
pub use crate::validator::{AccessTokenValidator, AccessTokenValidatorBuilder};
