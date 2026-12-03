mod auth;
#[cfg(feature = "oidc")]
mod entra;
#[cfg(any(feature = "oidc", feature = "oauth2"))]
mod oidc;
mod rate_limit;

#[cfg(any(feature = "oidc", feature = "oauth2"))]
use zeroize::Zeroize;

pub use auth::{
    AccessTokenScopeClaimFormat, AuthConfig, ClientMetadata, DEFAULT_MAX_SESSION_LIFETIME,
    JwtSigningConfig, JwtVerificationKey, LegacyScopeClaims, MAX_PREVIOUS_VERIFICATION_KEYS,
};
#[cfg(feature = "password")]
pub use auth::{DEFAULT_MAX_PASSWORD_BYTES, MAX_PASSWORD_BYTES_LIMIT, PasswordHashingConfig};
#[cfg(feature = "oidc")]
pub use entra::{MicrosoftEntraConfig, MicrosoftEntraTenant};
#[cfg(feature = "oidc")]
pub use oidc::{
    MAX_OIDC_CACHE_TTL, MAX_OIDC_CLOCK_SKEW, MAX_OIDC_JWKS_FORCED_REFRESH_COOLDOWN,
    OidcProviderConfig, OidcProviderKind,
};
#[cfg(any(feature = "oidc", feature = "oauth2"))]
pub use oidc::{OAuthBrowserBinding, OAuthResponseMode};
pub use rate_limit::{AuthRateLimitConfig, AuthRateLimitPolicy, MAX_RATE_LIMIT_DURATION};

/// Overwrites a secret's bytes before its allocation is released.
#[cfg(any(feature = "oidc", feature = "oauth2"))]
pub(crate) fn zeroize_secret(secret: &mut Option<String>) {
    if let Some(secret) = secret.as_mut() {
        secret.zeroize();
    }
}
