mod auth;
mod entra;
mod oidc;
mod rate_limit;

use zeroize::Zeroize;

pub use auth::{
    AccessTokenScopeClaimFormat, AuthConfig, ClientMetadata, DEFAULT_MAX_PASSWORD_BYTES,
    DEFAULT_MAX_SESSION_LIFETIME, JwtSigningConfig, JwtVerificationKey, LegacyScopeClaims,
    MAX_PASSWORD_BYTES_LIMIT, MAX_PREVIOUS_VERIFICATION_KEYS, PasswordHashingConfig,
};
pub use entra::{MicrosoftEntraConfig, MicrosoftEntraTenant};
pub use oidc::{
    MAX_OIDC_CACHE_TTL, MAX_OIDC_CLOCK_SKEW, MAX_OIDC_JWKS_FORCED_REFRESH_COOLDOWN,
    OAuthBrowserBinding, OAuthResponseMode, OidcProviderConfig, OidcProviderKind,
};
pub use rate_limit::{AuthRateLimitConfig, AuthRateLimitPolicy, MAX_RATE_LIMIT_DURATION};

/// Overwrites a secret's bytes before its allocation is released.
pub(crate) fn zeroize_secret(secret: &mut Option<String>) {
    if let Some(secret) = secret.as_mut() {
        secret.zeroize();
    }
}
