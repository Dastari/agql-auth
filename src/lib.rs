//! Database-agnostic authentication primitives and `async-graphql` helpers.
//!
//! `agql-auth` gives host applications reusable authentication building blocks
//! without taking over the host's database, HTTP framework, cookie policy, user
//! provisioning, or business authorization model.
//!
//! ## Core Pieces
//!
//! - [`AuthService`] issues and validates local sessions.
//! - [`AccessTokenValidator`] validates access tokens in resource servers
//!   without stores.
//! - [`AuthConfig`] configures issuer, audience, TTLs, and JWT signing mode.
//! - [`UserStore`] and [`RefreshTokenStore`] let the host provide persistence.
//! - `ApiTokenService` (`api-tokens` feature) issues and authenticates opaque
//!   service-to-service tokens through `ApiTokenStore`.
//! - [`AuthUser`] is injected into `async-graphql` request data after
//!   authentication.
//! - [`AuthPrincipal`] represents either a user session or an API-token
//!   principal for handlers that accept both.
//! - `CombinedAuth` (`api-tokens` feature) injects either a user JWT or API
//!   token into one [`AuthPrincipal`].
//! - [`ScopeMatch`] supports exact default matching and opt-in hierarchical
//!   matching through [`AuthRuntime`].
//! - [`ChannelIdentity`] carries host-verified channel data for channel guards.
//! - `RequireAuth`, `RequireAnyRole`, `RequireScope`, and related guards
//!   (`graphql` feature) protect resolvers.
//!
//! ## Cargo Features
//!
//! All features are enabled in `default` for batteries-included hosts. Minimal
//! consumers (such as stateless JWT resource servers) can opt into
//! `default-features = false` and enable only the subsystems they need:
//!
//! - `graphql` — `async-graphql` guards, request/context helpers, `ErrorExtensions`,
//!   and `inject_http_auth` / `authenticate_connection_init_value` helpers.
//! - `password` — Argon2 password hashing, `PasswordWorkPool`, password login,
//!   and login challenges.
//! - `totp` — RFC 6238 TOTP secret generation, provisioning URIs, and replay-checked
//!   verification.
//! - `oidc` — OpenID Connect discovery, JWKS caching, ID-token validation, and
//!   Microsoft Entra ID helpers.
//! - `oauth2` — OAuth 2.0 authorization-code + PKCE + userinfo providers without OIDC.
//! - `api-tokens` — `ApiTokenService`, `ApiTokenStore`, and `CombinedAuth`.
//!
//! ## Local Sessions
//!
//! Access tokens are short-lived JWTs containing the local user ID, session ID,
//! application roles, scopes, optional typed authorization roles, and
//! [`SessionContext`]. Refresh tokens are opaque, hashed
//! before storage, and rotated on refresh. A replayed refresh token revokes the
//! token family through the host's [`RefreshTokenStore`]. Hosts can opt in to a
//! short grace window for a response lost after commit with
//! [`AuthService::with_refresh_reuse_grace`].
//! [`SessionAssurance`] carries host-accepted authentication time, AMR, ACR,
//! and MFA acceptance unchanged through refresh rotation. Resource servers can
//! enforce freshness with [`RecentMfaPolicy`] and an injected [`Clock`].
//!
//! [`AuthRateLimitStore`] provides versioned compare-and-swap and conditional
//! clear for durable abuse state. [`AuthService`] keeps window, backoff, and
//! lockout transitions centralized so multi-process stores do not reimplement
//! policy or lose concurrent attempts.
//!
//! ## API And Service Tokens
//!
//! With the `api-tokens` feature enabled, `ApiTokenService` provides long-lived
//! opaque credentials for server-to-server calls. Tokens are generated with a
//! non-JWT-like prefix, returned once, stored only as hashes through
//! `ApiTokenStore`, and authenticated to [`ApiTokenPrincipal`]. Use
//! [`AuthPrincipal`] and the `RequirePrincipal*` guards (`graphql` feature)
//! when a resolver can accept either a user session or an API token.
//!
//! Use [`AuthService::issue_access_token_only`] for short-lived user-shaped JWT
//! grants that should not create refresh-token rows. Use the separate
//! [`AuthService::issue_session_bound_access_token_only`] contract for narrow,
//! non-refreshable delegation from an existing active user session; it re-reads
//! authoritative session state through [`VerifiedActiveUserSessionResolver`]
//! immediately before issuance. [`FixedAudienceDelegation`] issues the same
//! tokens for one private audience selected at startup.
//!
//! ## JWT Signing And JWKS
//!
//! [`AuthConfig::new`] preserves the legacy HS256 behavior. New deployments that
//! need routers or other services to validate local `agql-auth` tokens should
//! use [`AuthConfig::with_rs256_pem`]. RS256 tokens include the configured
//! `kid`, validate locally with public key material, and can be exposed through
//! [`AuthService::jwks`].
//!
//! ## OIDC And Microsoft Entra ID
//!
//! With the `oidc` feature enabled, `OidcProvider` owns OIDC discovery,
//! authorization URL generation, token exchange, JWKS caching, ID-token
//! validation, state and nonce validation, and the handoff into local
//! [`AuthService`] session issuance. `OidcAuthorizationOptions` adds bounded
//! prompt, max-age, and essential ID-token claim requests that are stored with
//! one-time state and enforced at callback. Recent active authentication
//! remains distinct from local MFA.
//!
//! Microsoft Entra ID setup starts with `MicrosoftEntraConfig`. Host
//! applications provide an `OAuthStateStore` with atomic one-time state
//! consumption, an `ExternalIdentityStore` for stable provider links, an
//! `ExternalUserProvisioner` for account creation/linking/rejection, and an
//! optional `ClaimsMapper` for local roles and scopes.
//!
//! Microsoft access tokens are not used as local authorization tokens. After a
//! successful OIDC callback, `agql-auth` returns an `OidcLoginResult` whose
//! `auth` field is a normal local [`AuthPayload`].
//!
//! ## OAuth 2.0 Providers Without OIDC
//!
//! With the `oauth2` feature enabled, `OAuth2Provider` covers
//! authorization-code + PKCE providers that issue no ID token (for example
//! GitHub, see `OAuth2ProviderConfig::github`). It reuses the same one-time
//! `OAuthStateStore` semantics, exchanges the code, and resolves a typed
//! `OAuth2UserProfile` from the userinfo endpoint. Token-endpoint client
//! authentication for both providers is selected with
//! `TokenEndpointAuthMethod`; `ClientJwtSigner` mints `private_key_jwt`
//! assertions or signed client secrets (Sign in with Apple), and
//! `OAuthResponseMode::FormPost` binds `form_post` delivery into the state.
//!
//! ## More Documentation
//!
//! The repository README links focused guides for storage traits, authorization,
//! JWT signing and JWKS, Microsoft Entra OIDC, recovery flows, and MFA
//! primitives.

#![forbid(unsafe_code)]

#[cfg(feature = "api-tokens")]
pub mod api_tokens;
pub mod assurance;
pub mod channel;
pub mod claims;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
pub mod client_auth;
pub mod clock;
#[cfg(feature = "api-tokens")]
pub mod combined;
pub mod config;
pub mod decision;
pub mod errors;
pub mod grant;
#[cfg(feature = "graphql")]
pub mod graphql;
#[cfg(feature = "graphql")]
pub mod guards;
pub mod jws;
pub mod keys;
pub mod memory_rate_limit;
pub mod models;
#[cfg(feature = "oauth2")]
pub mod oauth2;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
mod oauth_flow;
#[cfg(feature = "oidc")]
pub mod oidc;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
pub mod oidc_authorization;
#[cfg(feature = "password")]
pub mod password_work;
pub mod prelude;
pub mod principal_reference;
pub mod purpose_grant;
pub mod refresh_authority;
pub mod refresh_reuse_grace;
pub mod role_scope;
pub mod scope_match;
pub mod service;
pub mod session;
pub mod stores;
mod token_decode;
pub mod token_status;
mod util;
pub mod validator;

#[cfg(test)]
mod tests;

#[cfg(feature = "api-tokens")]
pub use api_tokens::{ApiTokenService, ApiTokenTouchObserver, DEFAULT_API_TOKEN_PREFIX};
pub use assurance::{
    AssuranceDenial, AssuranceDenialCode, AssuranceEvaluation, AssuranceEvaluationState,
    AssuranceInputError, AssuranceMatchMode, AssurancePolicyId, AssurancePolicyIdError,
    AssurancePolicySet, AssuranceRequirement, AuthenticatedAt, MAX_ASSURANCE_CONTEXT_LENGTH,
    MAX_ASSURANCE_METHOD_LENGTH, MAX_ASSURANCE_METHODS, MAX_ASSURANCE_POLICY_ID_LENGTH,
    MfaAcceptance, RecentMfaPolicy, RefreshableTokenMetadata, SatisfiedUntil, ServerEvaluationTime,
    SessionAssurance, SessionAssuranceStatus, StepUpAuthentication,
};
pub use channel::ChannelIdentity;
pub use claims::{
    AccessTokenGrantKind, AccessTokenMetadata, ActorIdentity, ClaimRequirementError,
    ClaimRequirements, ConfirmationClaims, ExactOperationBinding, PresentedConfirmation,
};
#[cfg(any(feature = "oidc", feature = "oauth2"))]
pub use client_auth::{
    CLIENT_ASSERTION_TYPE_JWT_BEARER, ClientJwtAlgorithm, ClientJwtClaims, ClientJwtSigner,
    DEFAULT_CLIENT_JWT_ISSUED_AT_SKEW_SECONDS, MAX_CLIENT_JWT_ISSUED_AT_SKEW_SECONDS,
    MAX_CLIENT_JWT_LIFETIME_SECONDS, MAX_PRIVATE_KEY_JWT_LIFETIME_SECONDS, TokenEndpointAuthMethod,
};
pub use clock::{Clock, FixedClock, SystemClock};
#[cfg(feature = "api-tokens")]
pub use combined::{AccessTokenAuth, CombinedAuth};
pub use config::{
    AccessTokenScopeClaimFormat, AuthConfig, AuthRateLimitConfig, AuthRateLimitPolicy,
    ClientMetadata, DEFAULT_MAX_SESSION_LIFETIME, JwtSigningConfig, JwtVerificationKey,
    LegacyScopeClaims, MAX_PREVIOUS_VERIFICATION_KEYS, MAX_RATE_LIMIT_DURATION,
};
#[cfg(feature = "password")]
pub use config::{DEFAULT_MAX_PASSWORD_BYTES, MAX_PASSWORD_BYTES_LIMIT, PasswordHashingConfig};
#[cfg(feature = "oidc")]
pub use config::{
    MAX_OIDC_CACHE_TTL, MAX_OIDC_CLOCK_SKEW, MAX_OIDC_JWKS_FORCED_REFRESH_COOLDOWN,
    MicrosoftEntraConfig, MicrosoftEntraTenant, OidcProviderConfig, OidcProviderKind,
};
#[cfg(any(feature = "oidc", feature = "oauth2"))]
pub use config::{OAuthBrowserBinding, OAuthResponseMode};
pub use decision::{
    AuthorizationDecision, AuthorizationDecisionHook, AuthorizationInvocation,
    AuthorizationOutcome, AuthorizationReasonCode, LinkedAuthorizationDecision,
    NoopAuthorizationDecisionHook, emit_decision,
};
pub use errors::{AuthError, AuthErrorDiagnostic};
pub use grant::{
    AccessTokenOnlyGrant, AccessTokenOnlyRequest, SessionBoundAccessTokenOnlyRequest,
    SessionBoundDelegationBinding,
};
#[cfg(feature = "graphql")]
pub use graphql::{
    GraphqlRefreshCookieConfig, GraphqlRefreshCookieDirective, GraphqlTopLevelField,
    auth_runtime_from_ctx_opt, auth_user_from_ctx, auth_user_from_ctx_opt,
    auth_user_from_ctx_strict, auth_user_from_ctx_strict_opt, channel_identity_from_ctx,
    channel_identity_from_ctx_opt, graphql_refresh_cookie_directive, principal_from_ctx,
    principal_from_ctx_opt, principal_from_ctx_strict, principal_from_ctx_strict_opt,
    principal_ref_from_ctx, principal_ref_from_ctx_opt, principal_ref_from_ctx_strict,
    principal_ref_from_ctx_strict_opt, scope_matcher_from_ctx,
};
#[cfg(feature = "graphql")]
pub use guards::{
    RequireAllPrincipalScopes, RequireAllRoles, RequireAllScopes, RequireAnyPrincipalScope,
    RequireAnyRole, RequireAnyScope, RequireAuth, RequireChannelScheme, RequireOperation,
    RequirePrincipal, RequirePrincipalScope, RequireResource, RequireRole, RequireScope,
};
pub use jws::{JwsAlgorithm, UnsupportedJwsAlgorithm, VerificationKey};
#[cfg(feature = "pqc")]
pub use jws::{ML_DSA_SEED_BYTES, MlDsaParameterSet};
pub use keys::{
    AccessTokenKeyResolver, ForcedRefreshGuard, KeyRefreshPolicy, ResolvedKey, RotatingJwksKeySet,
    StaleKeyPolicy, StaticHs256Key, StaticHs384Key, StaticHs512Key, StaticJwksKeySet,
    StaticRs256Key, StaticVerificationKey,
};
#[cfg(any(feature = "oidc", feature = "oauth2"))]
#[allow(deprecated)]
pub use models::OidcCallbackInput;
#[cfg(feature = "api-tokens")]
pub use models::{ApiTokenIssueRequest, ApiTokenRevocationReason, IssuedApiToken, StoredApiToken};
pub use models::{
    ApiTokenPrincipal, ApiTokenPrincipalKind, AuthPayload, AuthPrincipal, AuthPrincipalRef,
    AuthRateLimitBucket, AuthRateLimitFlow, AuthRateLimitKey, AuthRateLimitSnapshot,
    AuthRateLimitState, AuthUser, IssuedLoginChallenge, IssuedPurposeToken,
    LoginChallengeExpectation, LoginChallengeOptions, PasswordResetToken, PurposeTokenIssueRequest,
    PurposeTokenValidation, RefreshTokenRevocationReason, StoredLoginChallenge, StoredRefreshToken,
    StoredUser, VerifiedLoginChallenge, VerifiedPasswordResetToken, VerifiedPurposeToken,
};
#[cfg(any(feature = "oidc", feature = "oauth2"))]
pub use models::{ExternalIdentity, OAuthCallbackInput, OAuthLoginState};
#[cfg(feature = "oidc")]
pub use models::{
    MicrosoftEntraClaims, OidcAuthorizationRequest, OidcLoginResult, OidcTokenResponse,
    ValidatedOidcClaims,
};
#[cfg(feature = "totp")]
pub use models::{TotpAlgorithm, TotpOptions, TotpProvisioning, TotpSecret};
/// Deprecated alias for [`OAuthHttpClient`].
#[cfg(any(feature = "oidc", feature = "oauth2"))]
#[deprecated(note = "use `OAuthHttpClient` instead")]
pub use oauth_flow::OAuthHttpClient as OidcHttpClient;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
pub use oauth_flow::{
    MAX_OAUTH_STATE_TTL_SECONDS, OAuthHttpClient, PkcePair, ProvisionedExternalUser,
    generate_oauth_state, generate_pkce_pair, hash_oauth_state, pkce_s256_challenge,
};
#[cfg(feature = "oauth2")]
pub use oauth2::{
    MAX_OAUTH2_EMAIL_LENGTH, MAX_OAUTH2_NAME_LENGTH, MAX_OAUTH2_PICTURE_LENGTH,
    MAX_OAUTH2_SUBJECT_LENGTH, MAX_OAUTH2_VERIFIED_EMAIL_ENTRIES, OAuth2AuthorizationRequest,
    OAuth2CallbackOutcome, OAuth2EmailVerification, OAuth2LoginCallbackContext, OAuth2LoginResult,
    OAuth2ProfileMapping, OAuth2Provider, OAuth2ProviderConfig, OAuth2TokenResponse,
    OAuth2UserProfile, OAuth2UserProvisioner, OAuth2VerifiedEmailList,
    OAuth2VerifiedEmailSelection,
};
#[cfg(feature = "oidc")]
pub use oidc::{
    ClaimsMapper, ExternalUserProvisioner, MappedClaims, MicrosoftClaimsMapper, NoopClaimsMapper,
    OidcCallbackOutcome, OidcDiscoveryDocument, OidcLoginCallbackContext, OidcProvider,
    generate_oidc_nonce, stable_external_subject,
};
#[cfg(any(feature = "oidc", feature = "oauth2"))]
pub use oidc_authorization::{
    MAX_OIDC_AUTHORIZATION_TOTAL_VALUE_LENGTH, MAX_OIDC_AUTHORIZATION_VALUE_LENGTH,
    MAX_OIDC_AUTHORIZATION_VALUES, MAX_OIDC_CLAIMS_REQUEST_LENGTH, MAX_OIDC_MAX_AGE_SECONDS,
    OidcAuthorizationOptions, OidcAuthorizationOutcome, OidcAuthorizationPolicy,
    OidcIdTokenClaimRequest, OidcPrompt,
};
#[cfg(feature = "password")]
pub use password_work::{
    DEFAULT_MAX_PASSWORD_WORKERS, DEFAULT_QUEUED_PASSWORD_JOBS_PER_WORKER, MAX_PASSWORD_WORKERS,
    MAX_QUEUED_PASSWORD_JOBS, PasswordWorkPool, PasswordWorkPoolConfig,
};
pub use principal_reference::{
    CurrentPrincipalResolver, DelegationGrantCeiling, MAX_SESSION_VERSION_LENGTH,
    PrincipalReference, PrincipalReferenceKind, ResolvedPrincipal, VerifiedActiveUserSession,
    VerifiedActiveUserSessionResolver,
};
pub use purpose_grant::{PurposeBoundGrantReference, PurposeGrantBoundary, PurposeGrantStatus};
pub use role_scope::{
    MAX_ROLE_SCOPE_CATALOGUE_CLOCK_SKEW_LEEWAY_SECONDS,
    MAX_ROLE_SCOPE_CATALOGUE_EXACT_ONLY_PATTERNS, MAX_ROLE_SCOPE_CATALOGUE_ROLES,
    MAX_ROLE_SCOPE_CATALOGUE_SCOPES, MAX_ROLE_SCOPE_CATALOGUE_SCOPES_PER_ROLE,
    MAX_ROLE_SCOPE_CATALOGUE_SIGNATURE_BYTES, MAX_ROLE_SCOPE_CATALOGUE_VALUE_LENGTH,
    ROLE_SCOPE_CATALOGUE_PURPOSE, RoleScopeCatalogue, RoleScopeCatalogueClaims,
    RoleScopeCatalogueError, RoleScopeCatalogueValidationOptions, RoleScopeDefinition,
    RoleScopeExpansion, RoleScopeExpansionError, RoleScopeExpansionProvider, RoleScopeGrant,
    SignedRoleScopeCatalogue, StaticRoleScopeExpansion, VerifiedRoleScopeCatalogue,
    effective_scopes,
};
pub use scope_match::{
    AuthRuntime, ExactScopeMatch, HierarchicalScopeMatch, HierarchicalScopeOptions,
    HierarchicalScopeValidationError, HierarchicalScopeValidationWarning, ScopeMatch, ScopeMatcher,
    has_all_scopes, has_any_scope, has_scope,
};
#[cfg(feature = "totp")]
pub use service::TotpVerificationRequest;
pub use service::{
    AuthService, FixedAudienceDelegation, FixedAudienceDelegations, SessionIssueRequest,
};
pub use session::{ActiveScope, AuthMethod, MfaFactor, MfaState, SessionContext};
#[cfg(feature = "api-tokens")]
pub use stores::ApiTokenStore;
#[cfg(feature = "oidc")]
pub use stores::OAuthTokenStore;
#[cfg(feature = "totp")]
pub use stores::TotpReplayStore;
pub use stores::{
    AdditionalTokenRolesProvider, AuthRateLimitStore, LoginChallengeStore,
    MemoryAuthRateLimitStore, PasswordResetTokenStore, PurposeTokenReplayStore, RefreshTokenStore,
    UserStore,
};
#[cfg(any(feature = "oidc", feature = "oauth2"))]
pub use stores::{ExternalIdentityStore, OAuthStateStore};
pub use token_decode::{
    BearerParseMode, MAX_ACCESS_TOKEN_AUTHORIZATION_ROLE_LENGTH,
    MAX_ACCESS_TOKEN_AUTHORIZATION_ROLES, MAX_ACCESS_TOKEN_SCOPE_CLAIM_LENGTH,
    MAX_ACCESS_TOKEN_SCOPE_LENGTH, MAX_ACCESS_TOKEN_SCOPES, PurposePolicy,
};
pub use token_status::{
    AlwaysActiveTokenStatus, ReauthorizationPolicy, RevalidatedPrincipal, StatusCheckFailureMode,
    TokenStatus, TokenStatusChecker, TokenStatusRequest, revalidate_sensitive_principal,
    revalidate_sensitive_principal_with_deadline,
    revalidate_sensitive_principal_with_scope_matcher,
};
pub use validator::{AccessTokenValidator, AccessTokenValidatorBuilder};

pub type AuthResult<T> = Result<T, AuthError>;

pub use crate::refresh_authority::{
    CurrentRefreshGrant, RefreshGrantAuthority, RefreshGrantSource,
};
pub use crate::refresh_reuse_grace::{
    MAX_REFRESH_REUSE_GRACE, RefreshReuseGraceEvent, RefreshReuseGraceObserver,
};

pub use memory_rate_limit::DEFAULT_MEMORY_AUTH_RATE_LIMIT_CAPACITY;
