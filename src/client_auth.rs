//! Token-endpoint client authentication shared by `OidcProvider` and
//! `OAuth2Provider`.

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::EncodingKey;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use zeroize::{Zeroize, Zeroizing};

use crate::jws::{JwsAlgorithm, JwsEncodeHeader, JwsSigningKey};
use crate::util::fill_os_random;
use crate::{AuthError, AuthResult};

/// Largest accepted client JWT lifetime (15,777,000 seconds, about six months).
///
/// This is the most lenient documented provider maximum (Sign in with Apple)
/// and applies to signed client secrets. Signers mint a fresh JWT for every
/// token request, so short lifetimes are recommended;
/// [`ClientJwtClaims::new`] defaults to five minutes.
pub const MAX_CLIENT_JWT_LIFETIME_SECONDS: i64 = 15_777_000;

/// Largest accepted `private_key_jwt` assertion lifetime (ten minutes).
///
/// A `client_assertion` authenticates one token request, so it is capped far
/// below [`MAX_CLIENT_JWT_LIFETIME_SECONDS`].
pub const MAX_PRIVATE_KEY_JWT_LIFETIME_SECONDS: i64 = 600;

/// Default backdating of a client JWT `iat` (30 seconds), absorbing clock skew
/// at identity providers that reject an `iat` in their future.
pub const DEFAULT_CLIENT_JWT_ISSUED_AT_SKEW_SECONDS: i64 = 30;

/// Largest accepted `iat` backdating (five minutes).
pub const MAX_CLIENT_JWT_ISSUED_AT_SKEW_SECONDS: i64 = 300;

fn default_issued_at_skew() -> Duration {
    Duration::seconds(DEFAULT_CLIENT_JWT_ISSUED_AT_SKEW_SECONDS)
}

/// RFC 7523 client assertion type for `private_key_jwt`.
pub const CLIENT_ASSERTION_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// `application/x-www-form-urlencoded` component encoding for Basic credentials
/// (RFC 6749 section 2.3.1). Only unreserved characters stay literal.
const FORM_COMPONENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// How the client authenticates at the token endpoint.
///
/// The default, [`Self::ClientSecretPost`], preserves earlier behavior: the
/// client ID is always sent in the form body, and a client secret (static or
/// signed) is added when configured. A client without a secret is a public
/// client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TokenEndpointAuthMethod {
    /// `client_secret_post`: `client_id` and optional `client_secret` in the form body.
    #[default]
    ClientSecretPost,
    /// `client_secret_basic`: HTTP Basic `client_id:client_secret`, each
    /// form-urlencoded first. Requires a static or signed client secret and an
    /// [`crate::OidcHttpClient`] that supports request headers.
    ClientSecretBasic,
    /// RFC 7523 / OIDC Core `private_key_jwt`: a fresh signed
    /// `client_assertion` per request. Requires a [`ClientJwtSigner`] whose
    /// `iss` and `sub` are both the client ID, a lifetime of at most
    /// [`MAX_PRIVATE_KEY_JWT_LIFETIME_SECONDS`], and no static client secret.
    PrivateKeyJwt,
}

/// Signature algorithm for host-supplied client JWT keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ClientJwtAlgorithm {
    /// ECDSA P-256 with SHA-256. Use a PKCS#8 PEM P-256 private key.
    ES256,
    /// ECDSA P-384 with SHA-384. Use a PKCS#8 PEM P-384 private key.
    ES384,
    /// RSASSA-PKCS1-v1_5 with SHA-256. Use a PKCS#1 or PKCS#8 PEM RSA private key.
    RS256,
    /// RSASSA-PSS with SHA-256. Use a PKCS#1 or PKCS#8 PEM RSA private key.
    PS256,
    /// RFC 9964 ML-DSA-44. Use an RFC 9881 PKCS#8 PEM (seed or seed+expanded form), or
    /// [`ClientJwtSigner::from_ml_dsa_private_jwk`]. Requires the `pqc` feature.
    #[cfg(feature = "pqc")]
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    /// RFC 9964 ML-DSA-65. Use an RFC 9881 PKCS#8 PEM (seed or seed+expanded form), or
    /// [`ClientJwtSigner::from_ml_dsa_private_jwk`]. Requires the `pqc` feature.
    #[cfg(feature = "pqc")]
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    /// RFC 9964 ML-DSA-87. Use an RFC 9881 PKCS#8 PEM (seed or seed+expanded form), or
    /// [`ClientJwtSigner::from_ml_dsa_private_jwk`]. Requires the `pqc` feature.
    #[cfg(feature = "pqc")]
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

impl ClientJwtAlgorithm {
    /// Returns the JWS algorithm this client algorithm signs with.
    pub fn jws_algorithm(self) -> JwsAlgorithm {
        match self {
            Self::ES256 => JwsAlgorithm::Es256,
            Self::ES384 => JwsAlgorithm::Es384,
            Self::RS256 => JwsAlgorithm::Rs256,
            Self::PS256 => JwsAlgorithm::Ps256,
            #[cfg(feature = "pqc")]
            Self::MlDsa44 => JwsAlgorithm::MlDsa44,
            #[cfg(feature = "pqc")]
            Self::MlDsa65 => JwsAlgorithm::MlDsa65,
            #[cfg(feature = "pqc")]
            Self::MlDsa87 => JwsAlgorithm::MlDsa87,
        }
    }
}

/// Claims and header values for a host-signed client JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClientJwtClaims {
    /// `kid` header value identifying the key at the provider.
    pub key_id: Option<String>,
    /// `x5t#S256` header value: the base64url (unpadded) SHA-256 thumbprint of
    /// the DER certificate for the key, as Microsoft Entra certificate
    /// credentials document. `None` omits it.
    #[serde(default)]
    pub x509_sha256_thumbprint: Option<String>,
    /// `iss` claim. For `private_key_jwt` this must be the client ID; Sign in
    /// with Apple uses the developer team ID.
    pub issuer: String,
    /// `sub` claim. For `private_key_jwt` this must be the client ID.
    pub subject: String,
    /// `aud` claim. `None` uses the provider default: for `private_key_jwt`
    /// the authorization server's issuer identifier (the validated discovery
    /// issuer of a generic `OidcProvider`, or `OAuth2ProviderConfig::issuer`
    /// when set), and otherwise the
    /// token endpoint URL. Microsoft Entra providers use the token endpoint,
    /// as Microsoft documents. Sign in with Apple requires
    /// `https://appleid.apple.com`.
    pub audience: Option<String>,
    /// Lifetime of each minted JWT (`exp - iat`), in whole seconds. At least
    /// one second longer than `issued_at_skew` and at most
    /// [`MAX_CLIENT_JWT_LIFETIME_SECONDS`].
    pub lifetime: Duration,
    /// How far `iat` is backdated from the signing time, in whole seconds
    /// (default [`DEFAULT_CLIENT_JWT_ISSUED_AT_SKEW_SECONDS`], at most
    /// [`MAX_CLIENT_JWT_ISSUED_AT_SKEW_SECONDS`]). `exp` is `iat + lifetime`,
    /// so the total lifetime never exceeds `lifetime` and the JWT stays
    /// valid for `lifetime - issued_at_skew` after minting.
    #[serde(default = "default_issued_at_skew")]
    pub issued_at_skew: Duration,
    /// Whether to add an `nbf` claim equal to `iat`.
    #[serde(default)]
    pub include_not_before: bool,
}

impl ClientJwtClaims {
    /// Creates claims with no `kid`, the token endpoint audience, and a
    /// five-minute lifetime.
    pub fn new(issuer: impl Into<String>, subject: impl Into<String>) -> Self {
        Self {
            key_id: None,
            x509_sha256_thumbprint: None,
            issuer: issuer.into(),
            subject: subject.into(),
            audience: None,
            lifetime: Duration::minutes(5),
            issued_at_skew: default_issued_at_skew(),
            include_not_before: false,
        }
    }

    /// Sets the `kid` header.
    pub fn with_key_id(mut self, key_id: impl Into<String>) -> Self {
        self.key_id = Some(key_id.into());
        self
    }

    /// Sets the `x5t#S256` header: the base64url (unpadded) SHA-256
    /// thumbprint of the key's DER certificate.
    pub fn with_x509_sha256_thumbprint(mut self, thumbprint: impl Into<String>) -> Self {
        self.x509_sha256_thumbprint = Some(thumbprint.into());
        self
    }

    /// Adds an `nbf` claim equal to `iat` to every minted JWT.
    pub fn with_not_before(mut self) -> Self {
        self.include_not_before = true;
        self
    }

    /// Sets a fixed `aud` claim.
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Sets the lifetime of each minted JWT.
    pub fn with_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// Sets how far `iat` is backdated from the signing time.
    pub fn with_issued_at_skew(mut self, issued_at_skew: Duration) -> Self {
        self.issued_at_skew = issued_at_skew;
        self
    }

    fn validate(&self) -> AuthResult<()> {
        if self.issuer.trim().is_empty() || self.subject.trim().is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "client JWT issuer and subject must not be empty".to_string(),
            ));
        }
        if self
            .key_id
            .as_deref()
            .is_some_and(|kid| kid.trim().is_empty())
        {
            return Err(AuthError::InvalidConfiguration(
                "client JWT key_id must not be empty when set".to_string(),
            ));
        }
        if self
            .x509_sha256_thumbprint
            .as_deref()
            .is_some_and(|thumbprint| {
                URL_SAFE_NO_PAD
                    .decode(thumbprint)
                    .map_or(true, |digest| digest.len() != 32)
            })
        {
            return Err(AuthError::InvalidConfiguration(
                "client JWT x5t#S256 must be an unpadded base64url SHA-256 thumbprint".to_string(),
            ));
        }
        if self
            .audience
            .as_deref()
            .is_some_and(|audience| audience.trim().is_empty())
        {
            return Err(AuthError::InvalidConfiguration(
                "client JWT audience must not be empty when set".to_string(),
            ));
        }
        if self.lifetime < Duration::seconds(1)
            || self.lifetime > Duration::seconds(MAX_CLIENT_JWT_LIFETIME_SECONDS)
        {
            return Err(AuthError::InvalidConfiguration(
                "client JWT lifetime must be at least one second and at most the supported maximum"
                    .to_string(),
            ));
        }
        let skew = self.issued_at_skew;
        if skew < Duration::ZERO || skew > Duration::seconds(MAX_CLIENT_JWT_ISSUED_AT_SKEW_SECONDS)
        {
            return Err(AuthError::InvalidConfiguration(
                "client JWT issued_at_skew must be between zero and the supported maximum"
                    .to_string(),
            ));
        }
        if self.lifetime.whole_seconds() - skew.whole_seconds() < 1 {
            return Err(AuthError::InvalidConfiguration(
                "client JWT lifetime must exceed issued_at_skew by at least one second".to_string(),
            ));
        }
        Ok(())
    }
}

/// Host-supplied private key that mints a fresh client JWT per token request.
///
/// With [`TokenEndpointAuthMethod::PrivateKeyJwt`] the JWT is the RFC 7523
/// `client_assertion` and carries a random `jti`. With
/// [`TokenEndpointAuthMethod::ClientSecretPost`] or
/// [`TokenEndpointAuthMethod::ClientSecretBasic`] it is used as the
/// `client_secret` value (a signed client secret, as Sign in with Apple
/// requires) and carries exactly `iss`, `sub`, `aud`, `iat` and `exp`.
///
/// The key stays in memory: it is never serialized, never logged and is
/// redacted from `Debug`. The PEM input is not retained after parsing.
#[derive(Clone)]
pub struct ClientJwtSigner {
    algorithm: ClientJwtAlgorithm,
    key: Arc<JwsSigningKey>,
    claims: ClientJwtClaims,
}

impl fmt::Debug for ClientJwtSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientJwtSigner")
            .field("algorithm", &self.algorithm)
            .field("key", &"[redacted]")
            .field("claims", &self.claims)
            .finish()
    }
}

#[derive(Serialize)]
struct ClientJwtPayload<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    iat: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nbf: Option<i64>,
    exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    jti: Option<String>,
}

impl ClientJwtSigner {
    /// Parses a PEM private key and validates the claim template.
    ///
    /// A probe signature is produced so a key that does not match the selected
    /// algorithm (for example a P-384 key for ES256) fails here rather than at
    /// the first sign-in.
    pub fn from_pem(
        algorithm: ClientJwtAlgorithm,
        private_key_pem: &[u8],
        claims: ClientJwtClaims,
    ) -> AuthResult<Self> {
        claims.validate()?;
        let not_for_algorithm = || {
            AuthError::InvalidConfiguration(
                "client JWT private key is not a valid PEM key for the algorithm".to_string(),
            )
        };
        let classical = |key: jsonwebtoken::errors::Result<EncodingKey>| {
            key.map(|key| JwsSigningKey::Classical {
                key,
                algorithm: algorithm.jws_algorithm(),
            })
            .map_err(|_| not_for_algorithm())
        };
        let key = match algorithm {
            ClientJwtAlgorithm::ES256 | ClientJwtAlgorithm::ES384 => {
                classical(EncodingKey::from_ec_pem(private_key_pem))?
            }
            ClientJwtAlgorithm::RS256 | ClientJwtAlgorithm::PS256 => {
                classical(EncodingKey::from_rsa_pem(private_key_pem))?
            }
            #[cfg(feature = "pqc")]
            ClientJwtAlgorithm::MlDsa44
            | ClientJwtAlgorithm::MlDsa65
            | ClientJwtAlgorithm::MlDsa87 => {
                let pem = std::str::from_utf8(private_key_pem).map_err(|_| not_for_algorithm())?;
                let key = crate::jws::ml_dsa::MlDsaSigningKey::from_pkcs8_pem(pem)
                    .map_err(|_| not_for_algorithm())?;
                if key.parameter_set().algorithm() != algorithm.jws_algorithm() {
                    return Err(not_for_algorithm());
                }
                JwsSigningKey::MlDsa(key)
            }
        };
        Self::from_signing_key(algorithm, key, claims)
    }

    /// Builds an ML-DSA signer from an RFC 9964 private JWK (`kty: "AKP"`,
    /// 32-byte seed in `priv`). The JWK `alg` selects the algorithm and its
    /// `kid` is not used; set [`ClientJwtClaims::key_id`] for the header.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidConfiguration`] for an invalid JWK or claim
    /// template.
    #[cfg(feature = "pqc")]
    pub fn from_ml_dsa_private_jwk(jwk_json: &str, claims: ClientJwtClaims) -> AuthResult<Self> {
        claims.validate()?;
        let jwk = crate::jws::ml_dsa::parse_private_jwk(jwk_json)?;
        let algorithm = match jwk.parameter_set {
            crate::MlDsaParameterSet::MlDsa44 => ClientJwtAlgorithm::MlDsa44,
            crate::MlDsaParameterSet::MlDsa65 => ClientJwtAlgorithm::MlDsa65,
            crate::MlDsaParameterSet::MlDsa87 => ClientJwtAlgorithm::MlDsa87,
        };
        let key = crate::jws::ml_dsa::MlDsaSigningKey::from_seed(jwk.parameter_set, &jwk.seed);
        Self::from_signing_key(algorithm, JwsSigningKey::MlDsa(key), claims)
    }

    fn from_signing_key(
        algorithm: ClientJwtAlgorithm,
        key: JwsSigningKey,
        claims: ClientJwtClaims,
    ) -> AuthResult<Self> {
        let signer = Self {
            algorithm,
            key: Arc::new(key),
            claims,
        };
        signer
            .sign(OffsetDateTime::UNIX_EPOCH, "probe", false)
            .map_err(|_| {
                AuthError::InvalidConfiguration(
                    "client JWT private key does not match the algorithm".to_string(),
                )
            })?;
        Ok(signer)
    }

    /// Selected signature algorithm.
    pub fn algorithm(&self) -> ClientJwtAlgorithm {
        self.algorithm
    }

    /// Claim template used for each minted JWT.
    pub fn claims(&self) -> &ClientJwtClaims {
        &self.claims
    }

    /// Mints a client JWT signed at `now`, with `iat = now - issued_at_skew`,
    /// `exp = iat + lifetime` and, when enabled, `nbf = iat`.
    ///
    /// `default_audience` is used when the claim template has no fixed
    /// audience. `include_jti` adds a random `jti` (required for
    /// `private_key_jwt`).
    pub fn sign(
        &self,
        now: OffsetDateTime,
        default_audience: &str,
        include_jti: bool,
    ) -> AuthResult<String> {
        let audience = self.claims.audience.as_deref().unwrap_or(default_audience);
        if audience.trim().is_empty() {
            return Err(AuthError::TokenCreation(
                "client JWT audience must not be empty".to_string(),
            ));
        }
        let iat = now
            .unix_timestamp()
            .checked_sub(self.claims.issued_at_skew.whole_seconds())
            .ok_or_else(|| AuthError::TokenCreation("client JWT iat overflowed".to_string()))?;
        let exp = iat
            .checked_add(self.claims.lifetime.whole_seconds())
            .ok_or_else(|| AuthError::TokenCreation("client JWT expiry overflowed".to_string()))?;
        let jti = include_jti.then(|| {
            let mut bytes = Zeroizing::new([0u8; 32]);
            fill_os_random(bytes.as_mut_slice());
            URL_SAFE_NO_PAD.encode(bytes.as_slice())
        });
        let payload = ClientJwtPayload {
            iss: &self.claims.issuer,
            sub: &self.claims.subject,
            aud: audience,
            iat,
            nbf: self.claims.include_not_before.then_some(iat),
            exp,
            jti,
        };
        let header = JwsEncodeHeader {
            kid: self.claims.key_id.as_deref(),
            x5t_s256: self.claims.x509_sha256_thumbprint.as_deref(),
        };
        crate::jws::encode(&header, &payload, &self.key)
            .map_err(|_| AuthError::TokenCreation("client JWT signing failed".to_string()))
    }
}

/// Validates the combination of auth method and credential sources.
pub(crate) fn validate_client_authentication(
    prefix: &str,
    method: TokenEndpointAuthMethod,
    client_id: &str,
    client_secret: Option<&str>,
    client_jwt: Option<&ClientJwtSigner>,
) -> AuthResult<()> {
    if client_secret.is_some_and(str::is_empty) {
        return Err(AuthError::InvalidConfiguration(format!(
            "{prefix} client_secret must not be empty when set"
        )));
    }
    if client_secret.is_some() && client_jwt.is_some() {
        return Err(AuthError::InvalidConfiguration(format!(
            "{prefix} must not configure both client_secret and client_jwt"
        )));
    }
    match method {
        TokenEndpointAuthMethod::ClientSecretPost => Ok(()),
        TokenEndpointAuthMethod::ClientSecretBasic => {
            if client_secret.is_none() && client_jwt.is_none() {
                return Err(AuthError::InvalidConfiguration(format!(
                    "{prefix} client_secret_basic requires client_secret or client_jwt"
                )));
            }
            Ok(())
        }
        TokenEndpointAuthMethod::PrivateKeyJwt => {
            let Some(signer) = client_jwt else {
                return Err(AuthError::InvalidConfiguration(format!(
                    "{prefix} private_key_jwt requires client_jwt"
                )));
            };
            let claims = signer.claims();
            if claims.issuer != client_id || claims.subject != client_id {
                return Err(AuthError::InvalidConfiguration(format!(
                    "{prefix} private_key_jwt issuer and subject must equal client_id"
                )));
            }
            if claims.lifetime > Duration::seconds(MAX_PRIVATE_KEY_JWT_LIFETIME_SECONDS) {
                return Err(AuthError::InvalidConfiguration(format!(
                    "{prefix} private_key_jwt lifetime must be at most the supported maximum"
                )));
            }
            Ok(())
        }
    }
}

/// RAII guard for sensitive `(name, value)` request pairs that zeroizes every
/// string on drop, including when an async request future is cancelled.
pub(crate) struct ZeroizingPairs(Vec<(String, String)>);

impl ZeroizingPairs {
    pub(crate) fn new(pairs: Vec<(String, String)>) -> Self {
        Self(pairs)
    }

    pub(crate) fn push(&mut self, pair: (String, String)) {
        self.0.push(pair);
    }

    pub(crate) fn extend_from(&mut self, mut other: Self) {
        self.0.append(&mut other.0);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::ops::Deref for ZeroizingPairs {
    type Target = [(String, String)];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
thread_local! {
    static ZEROIZING_PAIRS_DROPPED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn zeroizing_pairs_drop_count() -> usize {
    ZEROIZING_PAIRS_DROPPED.with(std::cell::Cell::get)
}

impl Drop for ZeroizingPairs {
    fn drop(&mut self) {
        #[cfg(test)]
        if !self.0.is_empty() {
            ZEROIZING_PAIRS_DROPPED.with(|count| count.set(count.get() + 1));
        }
        zeroize_pairs(&mut self.0);
    }
}

/// Header and form parameters authenticating one token request.
pub(crate) struct ClientAuthentication {
    pub(crate) headers: ZeroizingPairs,
    pub(crate) form: ZeroizingPairs,
}

/// Default `aud` values for client JWTs minted for one token request.
pub(crate) struct ClientJwtAudiences<'a> {
    /// `private_key_jwt` assertion audience.
    pub(crate) assertion: &'a str,
    /// Signed `client_secret` audience (the token endpoint).
    pub(crate) signed_secret: &'a str,
}

/// Overwrites every name and value before the pairs are released.
pub(crate) fn zeroize_pairs(pairs: &mut [(String, String)]) {
    for (name, value) in pairs.iter_mut() {
        name.zeroize();
        value.zeroize();
    }
}

/// Builds the client-authentication parts of a token request.
///
/// Secret values exist only in the returned [`ZeroizingPairs`] guards, which
/// zeroize them automatically on drop.
pub(crate) fn client_authentication(
    method: TokenEndpointAuthMethod,
    client_id: &str,
    client_secret: Option<&str>,
    client_jwt: Option<&ClientJwtSigner>,
    audiences: ClientJwtAudiences<'_>,
    now: OffsetDateTime,
) -> AuthResult<ClientAuthentication> {
    let secret = match (method, client_secret, client_jwt) {
        (TokenEndpointAuthMethod::PrivateKeyJwt, _, _) => None,
        (_, Some(secret), _) => Some(secret.to_string()),
        (_, None, Some(signer)) => Some(signer.sign(now, audiences.signed_secret, false)?),
        (_, None, None) => None,
    };
    let mut headers = ZeroizingPairs::new(Vec::new());
    let mut form = ZeroizingPairs::new(Vec::new());
    match method {
        TokenEndpointAuthMethod::ClientSecretPost => {
            form.push(("client_id".to_string(), client_id.to_string()));
            if let Some(secret) = secret {
                form.push(("client_secret".to_string(), secret));
            }
        }
        TokenEndpointAuthMethod::ClientSecretBasic => {
            let secret = Zeroizing::new(secret.ok_or_else(|| {
                AuthError::InvalidConfiguration(
                    "client_secret_basic requires a client secret".to_string(),
                )
            })?);
            let credentials = Zeroizing::new(format!(
                "{}:{}",
                utf8_percent_encode(client_id, FORM_COMPONENT_ENCODE_SET),
                utf8_percent_encode(&secret, FORM_COMPONENT_ENCODE_SET)
            ));
            headers.push((
                "Authorization".to_string(),
                format!(
                    "Basic {}",
                    Zeroizing::new(STANDARD.encode(credentials.as_bytes())).as_str()
                ),
            ));
        }
        TokenEndpointAuthMethod::PrivateKeyJwt => {
            let signer = client_jwt.ok_or_else(|| {
                AuthError::InvalidConfiguration("private_key_jwt requires client_jwt".to_string())
            })?;
            form.push(("client_id".to_string(), client_id.to_string()));
            form.push((
                "client_assertion_type".to_string(),
                CLIENT_ASSERTION_TYPE_JWT_BEARER.to_string(),
            ));
            form.push((
                "client_assertion".to_string(),
                signer.sign(now, audiences.assertion, true)?,
            ));
        }
    }
    Ok(ClientAuthentication { headers, form })
}
