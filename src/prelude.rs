//! Commonly used `agql-auth` exports.
//!
//! Import this module when you want the primary service, models, stores,
//! guards, OIDC helpers, and session types in one place.

pub use crate::api_tokens::{ApiTokenService, ApiTokenTouchObserver, DEFAULT_API_TOKEN_PREFIX};
pub use crate::assurance::{
    AssuranceDenial, AssuranceDenialCode, AssuranceEvaluation, AssuranceEvaluationState,
    AssuranceInputError, AssuranceMatchMode, AssurancePolicyId, AssurancePolicyIdError,
    AssurancePolicySet, AssuranceRequirement, AuthenticatedAt, MAX_ASSURANCE_CONTEXT_LENGTH,
    MAX_ASSURANCE_METHOD_LENGTH, MAX_ASSURANCE_METHODS, MAX_ASSURANCE_POLICY_ID_LENGTH,
    MfaAcceptance, RecentMfaPolicy, RefreshableTokenMetadata, SatisfiedUntil, ServerEvaluationTime,
    SessionAssurance, SessionAssuranceStatus, StepUpAuthentication,
};
pub use crate::channel::ChannelIdentity;
pub use crate::claims::{
    AccessTokenGrantKind, AccessTokenMetadata, ActorIdentity, ClaimRequirements,
    ConfirmationClaims, ExactOperationBinding, PresentedConfirmation,
};
pub use crate::client_auth::{
    ClientJwtAlgorithm, ClientJwtClaims, ClientJwtSigner, TokenEndpointAuthMethod,
};
pub use crate::clock::{Clock, FixedClock, SystemClock};
pub use crate::combined::{AccessTokenAuth, CombinedAuth};
pub use crate::config::{
    AccessTokenScopeClaimFormat, AuthConfig, AuthRateLimitConfig, AuthRateLimitPolicy,
    ClientMetadata, JwtSigningConfig, JwtVerificationKey, LegacyScopeClaims, MicrosoftEntraConfig,
    MicrosoftEntraTenant, OAuthBrowserBinding, OAuthResponseMode, OidcProviderConfig,
    OidcProviderKind,
};
pub use crate::decision::{
    AuthorizationDecision, AuthorizationDecisionHook, AuthorizationInvocation,
    AuthorizationOutcome, AuthorizationReasonCode, LinkedAuthorizationDecision,
};
pub use crate::errors::AuthError;
pub use crate::grant::{
    AccessTokenOnlyGrant, AccessTokenOnlyRequest, SessionBoundAccessTokenOnlyRequest,
    SessionBoundDelegationBinding,
};
pub use crate::graphql::{
    GraphqlRefreshCookieConfig, GraphqlRefreshCookieDirective, GraphqlTopLevelField,
    auth_runtime_from_ctx_opt, auth_user_from_ctx, auth_user_from_ctx_opt,
    auth_user_from_ctx_strict, auth_user_from_ctx_strict_opt, channel_identity_from_ctx,
    channel_identity_from_ctx_opt, graphql_refresh_cookie_directive, principal_from_ctx,
    principal_from_ctx_opt, principal_from_ctx_strict, principal_from_ctx_strict_opt,
    principal_ref_from_ctx, principal_ref_from_ctx_opt, principal_ref_from_ctx_strict,
    principal_ref_from_ctx_strict_opt, scope_matcher_from_ctx,
};
pub use crate::guards::{
    RequireAllPrincipalScopes, RequireAllRoles, RequireAllScopes, RequireAnyPrincipalScope,
    RequireAnyRole, RequireAnyScope, RequireAuth, RequireChannelScheme, RequirePrincipal,
    RequirePrincipalScope, RequireScope,
};
pub use crate::keys::{
    AccessTokenKeyResolver, ForcedRefreshGuard, KeyRefreshPolicy, RotatingJwksKeySet,
    StaleKeyPolicy, StaticJwksKeySet, StaticRs256Key,
};
#[allow(deprecated)]
pub use crate::models::OidcCallbackInput;
pub use crate::models::{
    ApiTokenIssueRequest, ApiTokenPrincipal, ApiTokenPrincipalKind, ApiTokenRevocationReason,
    AuthPayload, AuthPrincipal, AuthPrincipalRef, AuthRateLimitBucket, AuthRateLimitFlow,
    AuthRateLimitKey, AuthRateLimitSnapshot, AuthRateLimitState, AuthUser, ExternalIdentity,
    IssuedApiToken, IssuedLoginChallenge, IssuedPurposeToken, LoginChallengeExpectation,
    LoginChallengeOptions, MicrosoftEntraClaims, OAuthCallbackInput, OAuthLoginState,
    OidcAuthorizationRequest, OidcLoginResult, OidcTokenResponse, PasswordResetToken,
    PurposeTokenIssueRequest, PurposeTokenValidation, RefreshTokenRevocationReason, StoredApiToken,
    StoredLoginChallenge, StoredRefreshToken, StoredUser, TotpOptions, TotpProvisioning,
    TotpSecret, ValidatedOidcClaims, VerifiedLoginChallenge, VerifiedPasswordResetToken,
    VerifiedPurposeToken,
};
pub use crate::oauth_flow::OAuthHttpClient;
/// Deprecated alias for [`OAuthHttpClient`].
#[deprecated(note = "use `OAuthHttpClient` instead")]
pub use crate::oauth_flow::OAuthHttpClient as OidcHttpClient;
pub use crate::oauth2::{
    OAuth2AuthorizationRequest, OAuth2CallbackOutcome, OAuth2EmailVerification, OAuth2LoginResult,
    OAuth2ProfileMapping, OAuth2Provider, OAuth2ProviderConfig, OAuth2TokenResponse,
    OAuth2UserProfile, OAuth2UserProvisioner, OAuth2VerifiedEmailList,
    OAuth2VerifiedEmailSelection,
};
pub use crate::oidc::{
    ClaimsMapper, ExternalUserProvisioner, MAX_OAUTH_STATE_TTL_SECONDS, MappedClaims,
    MicrosoftClaimsMapper, NoopClaimsMapper, OidcCallbackOutcome, OidcDiscoveryDocument,
    OidcProvider, PkcePair, ProvisionedExternalUser, generate_oauth_state, generate_oidc_nonce,
    generate_pkce_pair, hash_oauth_state, pkce_s256_challenge, stable_external_subject,
};
pub use crate::oidc_authorization::{
    MAX_OIDC_AUTHORIZATION_TOTAL_VALUE_LENGTH, MAX_OIDC_AUTHORIZATION_VALUE_LENGTH,
    MAX_OIDC_AUTHORIZATION_VALUES, MAX_OIDC_CLAIMS_REQUEST_LENGTH, MAX_OIDC_MAX_AGE_SECONDS,
    OidcAuthorizationOptions, OidcAuthorizationOutcome, OidcAuthorizationPolicy,
    OidcIdTokenClaimRequest, OidcPrompt,
};
pub use crate::principal_reference::{
    CurrentPrincipalResolver, DelegationGrantCeiling, MAX_SESSION_VERSION_LENGTH,
    PrincipalReference, PrincipalReferenceKind, ResolvedPrincipal, VerifiedActiveUserSession,
    VerifiedActiveUserSessionResolver,
};
pub use crate::purpose_grant::{
    PurposeBoundGrantReference, PurposeGrantBoundary, PurposeGrantStatus,
};
pub use crate::role_scope::{
    ROLE_SCOPE_CATALOGUE_PURPOSE, RoleScopeCatalogue, RoleScopeCatalogueClaims,
    RoleScopeCatalogueValidationOptions, RoleScopeDefinition, RoleScopeExpansion,
    RoleScopeExpansionError, RoleScopeExpansionProvider, RoleScopeGrant, SignedRoleScopeCatalogue,
    StaticRoleScopeExpansion, VerifiedRoleScopeCatalogue, effective_scopes,
};
pub use crate::scope_match::{
    AuthRuntime, ExactScopeMatch, HierarchicalScopeMatch, HierarchicalScopeOptions,
    HierarchicalScopeValidationError, HierarchicalScopeValidationWarning, ScopeMatch, ScopeMatcher,
    has_all_scopes, has_any_scope, has_scope,
};
pub use crate::service::{AuthService, FixedAudienceDelegation};
pub use crate::session::{ActiveScope, AuthMethod, MfaFactor, MfaState, SessionContext};
pub use crate::stores::{
    AdditionalTokenRolesProvider, ApiTokenStore, AuthRateLimitStore, ExternalIdentityStore,
    LoginChallengeStore, MemoryAuthRateLimitStore, OAuthStateStore, OAuthTokenStore,
    PasswordResetTokenStore, PurposeTokenReplayStore, RefreshTokenStore, TotpReplayStore,
    UserStore,
};
pub use crate::token_decode::{
    BearerParseMode, MAX_ACCESS_TOKEN_AUTHORIZATION_ROLE_LENGTH,
    MAX_ACCESS_TOKEN_AUTHORIZATION_ROLES, MAX_ACCESS_TOKEN_SCOPE_CLAIM_LENGTH,
    MAX_ACCESS_TOKEN_SCOPE_LENGTH, MAX_ACCESS_TOKEN_SCOPES, PurposePolicy,
};
pub use crate::token_status::{
    AlwaysActiveTokenStatus, ReauthorizationPolicy, RevalidatedPrincipal, StatusCheckFailureMode,
    TokenStatus, TokenStatusChecker, TokenStatusRequest, revalidate_sensitive_principal,
    revalidate_sensitive_principal_with_deadline,
    revalidate_sensitive_principal_with_scope_matcher,
};
pub use crate::validator::{AccessTokenValidator, AccessTokenValidatorBuilder};

pub use crate::refresh_authority::{
    CurrentRefreshGrant, RefreshGrantAuthority, RefreshGrantSource,
};
pub use crate::refresh_reuse_grace::{
    MAX_REFRESH_REUSE_GRACE, RefreshReuseGraceEvent, RefreshReuseGraceObserver,
};

pub use crate::DEFAULT_MEMORY_AUTH_RATE_LIMIT_CAPACITY;
