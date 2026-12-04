#[cfg(feature = "api-tokens")]
mod api_tokens;
mod credentials;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
mod oidc;
mod principal;
mod rate_limit;
mod session;

#[cfg(feature = "api-tokens")]
pub use api_tokens::{
    ApiTokenIssueRequest, ApiTokenRevocationReason, IssuedApiToken, StoredApiToken,
};
pub use credentials::{
    IssuedLoginChallenge, IssuedPurposeToken, LoginChallengeExpectation, LoginChallengeOptions,
    PasswordResetToken, PurposeTokenIssueRequest, PurposeTokenValidation, StoredLoginChallenge,
    VerifiedLoginChallenge, VerifiedPasswordResetToken, VerifiedPurposeToken,
};
#[cfg(feature = "totp")]
pub use credentials::{TotpAlgorithm, TotpOptions, TotpProvisioning, TotpSecret};
#[cfg(any(feature = "oidc", feature = "oauth2"))]
#[allow(deprecated)]
pub use oidc::OidcCallbackInput;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
pub use oidc::{ExternalIdentity, OAuthCallbackInput, OAuthLoginState};
#[cfg(feature = "oidc")]
pub use oidc::{
    MicrosoftEntraClaims, OidcAuthorizationRequest, OidcLoginResult, OidcTokenResponse,
    ValidatedOidcClaims,
};
pub use principal::{
    ApiTokenPrincipal, ApiTokenPrincipalKind, AuthPrincipal, AuthPrincipalRef, AuthUser,
};
pub use rate_limit::{
    AuthRateLimitBucket, AuthRateLimitFlow, AuthRateLimitKey, AuthRateLimitSnapshot,
    AuthRateLimitState,
};
pub use session::{AuthPayload, RefreshTokenRevocationReason, StoredRefreshToken, StoredUser};
