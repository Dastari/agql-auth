//! Algorithm-agile compact JWS (RFC 7515) signing and verification.
//!
//! [`JwsAlgorithm`] and [`VerificationKey`] are the public algorithm and key
//! types used across `agql-auth`; no `jsonwebtoken` type appears in the public
//! API. Internally, classical algorithms (HMAC, RSA, ECDSA, EdDSA) are still
//! signed and verified by `jsonwebtoken` with its `rust_crypto` backend, so the
//! classical hot path is unchanged. With the `pqc` feature, RFC 9964 ML-DSA
//! tokens are handled by this module's own compact-JWS codec, which applies the
//! same registered-claim validation as the classical path.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::errors::{Error as JwtError, ErrorKind as JwtErrorKind};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::AuthResult;
use crate::errors::AuthError;

#[cfg(feature = "pqc")]
pub(crate) mod ml_dsa;

#[cfg(feature = "pqc")]
pub use ml_dsa::{ML_DSA_SEED_BYTES, MlDsaParameterSet};

/// Largest base64url-encoded JWS protected header accepted before decoding.
///
/// Headers of tokens issued by `agql-auth` and mainstream identity providers
/// are well under 1 KiB; the bound keeps untrusted input from forcing large
/// allocations before any signature check.
pub(crate) const MAX_ENCODED_JWS_HEADER_BYTES: usize = 16 * 1024;

/// JWS signature algorithm.
///
/// The JOSE names (`"RS256"`, `"ML-DSA-65"`, ...) are available through
/// [`JwsAlgorithm::as_str`], [`fmt::Display`] and [`FromStr`]. ML-DSA variants
/// exist only with the `pqc` feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JwsAlgorithm {
    /// HMAC using SHA-256.
    Hs256,
    /// HMAC using SHA-384.
    Hs384,
    /// HMAC using SHA-512.
    Hs512,
    /// RSASSA-PKCS1-v1_5 using SHA-256.
    Rs256,
    /// RSASSA-PKCS1-v1_5 using SHA-384.
    Rs384,
    /// RSASSA-PKCS1-v1_5 using SHA-512.
    Rs512,
    /// RSASSA-PSS using SHA-256.
    Ps256,
    /// RSASSA-PSS using SHA-384.
    Ps384,
    /// RSASSA-PSS using SHA-512.
    Ps512,
    /// ECDSA using P-256 and SHA-256.
    Es256,
    /// ECDSA using P-384 and SHA-384.
    Es384,
    /// EdDSA using Ed25519.
    EdDsa,
    /// RFC 9964 ML-DSA-44 (FIPS 204, NIST security category 2).
    #[cfg(feature = "pqc")]
    MlDsa44,
    /// RFC 9964 ML-DSA-65 (FIPS 204, NIST security category 3).
    #[cfg(feature = "pqc")]
    MlDsa65,
    /// RFC 9964 ML-DSA-87 (FIPS 204, NIST security category 5).
    #[cfg(feature = "pqc")]
    MlDsa87,
}

/// Key family of a [`JwsAlgorithm`]; algorithms of one family share key
/// material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum JwsKeyFamily {
    Hmac,
    Rsa,
    Ec,
    Ed,
    #[cfg(feature = "pqc")]
    MlDsa,
}

impl JwsAlgorithm {
    /// Every algorithm this build supports.
    pub const ALL: &'static [JwsAlgorithm] = &[
        Self::Hs256,
        Self::Hs384,
        Self::Hs512,
        Self::Rs256,
        Self::Rs384,
        Self::Rs512,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
        Self::Es256,
        Self::Es384,
        Self::EdDsa,
        #[cfg(feature = "pqc")]
        Self::MlDsa44,
        #[cfg(feature = "pqc")]
        Self::MlDsa65,
        #[cfg(feature = "pqc")]
        Self::MlDsa87,
    ];

    /// Returns the JOSE `alg` name, such as `"RS256"` or `"ML-DSA-65"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Hs384 => "HS384",
            Self::Hs512 => "HS512",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
            #[cfg(feature = "pqc")]
            Self::MlDsa44 => "ML-DSA-44",
            #[cfg(feature = "pqc")]
            Self::MlDsa65 => "ML-DSA-65",
            #[cfg(feature = "pqc")]
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Returns whether this is a symmetric HMAC algorithm.
    pub const fn is_hmac(self) -> bool {
        matches!(self, Self::Hs256 | Self::Hs384 | Self::Hs512)
    }

    /// Returns whether this is an asymmetric (public-key) algorithm.
    pub const fn is_asymmetric(self) -> bool {
        !self.is_hmac()
    }

    /// Returns whether this is a post-quantum signature algorithm.
    pub const fn is_post_quantum(self) -> bool {
        #[cfg(feature = "pqc")]
        {
            matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
        }
        #[cfg(not(feature = "pqc"))]
        {
            false
        }
    }

    pub(crate) const fn family(self) -> JwsKeyFamily {
        match self {
            Self::Hs256 | Self::Hs384 | Self::Hs512 => JwsKeyFamily::Hmac,
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 | Self::Ps384 | Self::Ps512 => {
                JwsKeyFamily::Rsa
            }
            Self::Es256 | Self::Es384 => JwsKeyFamily::Ec,
            Self::EdDsa => JwsKeyFamily::Ed,
            #[cfg(feature = "pqc")]
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => JwsKeyFamily::MlDsa,
        }
    }

    /// Returns the equivalent `jsonwebtoken` algorithm for classical
    /// algorithms, or `None` for algorithms `jsonwebtoken` does not implement.
    pub(crate) const fn to_jsonwebtoken(self) -> Option<Algorithm> {
        Some(match self {
            Self::Hs256 => Algorithm::HS256,
            Self::Hs384 => Algorithm::HS384,
            Self::Hs512 => Algorithm::HS512,
            Self::Rs256 => Algorithm::RS256,
            Self::Rs384 => Algorithm::RS384,
            Self::Rs512 => Algorithm::RS512,
            Self::Ps256 => Algorithm::PS256,
            Self::Ps384 => Algorithm::PS384,
            Self::Ps512 => Algorithm::PS512,
            Self::Es256 => Algorithm::ES256,
            Self::Es384 => Algorithm::ES384,
            Self::EdDsa => Algorithm::EdDSA,
            #[cfg(feature = "pqc")]
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => return None,
        })
    }

    #[cfg(feature = "pqc")]
    pub(crate) const fn ml_dsa_parameter_set(self) -> Option<MlDsaParameterSet> {
        match self {
            Self::MlDsa44 => Some(MlDsaParameterSet::MlDsa44),
            Self::MlDsa65 => Some(MlDsaParameterSet::MlDsa65),
            Self::MlDsa87 => Some(MlDsaParameterSet::MlDsa87),
            _ => None,
        }
    }

    /// Minimum HMAC secret length in bytes for an HMAC algorithm.
    pub(crate) const fn min_hmac_secret_bytes(self) -> Option<usize> {
        match self {
            Self::Hs256 => Some(crate::keys::MIN_HS256_SECRET_BYTES),
            Self::Hs384 => Some(crate::keys::MIN_HS384_SECRET_BYTES),
            Self::Hs512 => Some(crate::keys::MIN_HS512_SECRET_BYTES),
            _ => None,
        }
    }
}

impl fmt::Display for JwsAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unknown or unsupported JOSE `alg` name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unsupported JWS algorithm")]
pub struct UnsupportedJwsAlgorithm;

impl FromStr for JwsAlgorithm {
    type Err = UnsupportedJwsAlgorithm;

    /// Parses an exact, case-sensitive JOSE `alg` name. `"none"` and names of
    /// algorithms this build does not support (including ML-DSA without the
    /// `pqc` feature) are rejected.
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|algorithm| algorithm.as_str() == name)
            .ok_or(UnsupportedJwsAlgorithm)
    }
}

impl Serialize for JwsAlgorithm {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for JwsAlgorithm {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
        name.parse()
            .map_err(|_| serde::de::Error::custom("unsupported JWS algorithm"))
    }
}

/// Public (or, for HMAC, shared) key material that verifies JWS signatures.
///
/// Cloning is cheap: the parsed key is shared. `Debug` never prints key
/// material. Pair it with the algorithm it may verify in a
/// [`crate::ResolvedKey`].
#[derive(Clone)]
pub struct VerificationKey {
    inner: Arc<VerificationKeyInner>,
}

enum VerificationKeyInner {
    Classical {
        key: DecodingKey,
        family: JwsKeyFamily,
        /// Secret length for HMAC keys, so HS384/HS512 minimums are enforced.
        hmac_secret_len: usize,
    },
    #[cfg(feature = "pqc")]
    MlDsa(ml_dsa::MlDsaVerifyingKey),
}

impl VerificationKey {
    /// Parses a PEM-encoded RSA public key (PKCS#1 or SPKI) of at least 2048
    /// bits, for `RS*` and `PS*` algorithms.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidConfiguration`] for malformed PEM or a key
    /// smaller than 2048 bits.
    pub fn rsa_pem(public_key_pem: &str) -> AuthResult<Self> {
        let key = DecodingKey::from_rsa_pem(public_key_pem.as_bytes()).map_err(|_| {
            AuthError::InvalidConfiguration("invalid RSA public key PEM".to_string())
        })?;
        crate::keys::validate_rsa_decoding_key(&key)?;
        Ok(Self::classical(key, JwsKeyFamily::Rsa))
    }

    /// Parses a PEM-encoded P-256 or P-384 public key, for `ES256`/`ES384`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidConfiguration`] for malformed PEM.
    pub fn ec_pem(public_key_pem: &str) -> AuthResult<Self> {
        let key = DecodingKey::from_ec_pem(public_key_pem.as_bytes()).map_err(|_| {
            AuthError::InvalidConfiguration("invalid EC public key PEM".to_string())
        })?;
        Ok(Self::classical(key, JwsKeyFamily::Ec))
    }

    /// Parses a PEM-encoded Ed25519 public key, for `EdDSA`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidConfiguration`] for malformed PEM.
    pub fn ed_pem(public_key_pem: &str) -> AuthResult<Self> {
        let key = DecodingKey::from_ed_pem(public_key_pem.as_bytes()).map_err(|_| {
            AuthError::InvalidConfiguration("invalid Ed25519 public key PEM".to_string())
        })?;
        Ok(Self::classical(key, JwsKeyFamily::Ed))
    }

    /// Wraps an HMAC secret of at least 32 bytes.
    ///
    /// The key verifies `HS256` with 32+ bytes, `HS384` with 48+ bytes and
    /// `HS512` with 64+ bytes. A validator still refuses HMAC unless
    /// [`crate::AccessTokenValidatorBuilder::accept_hmac`] is set.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidConfiguration`] for a secret shorter than
    /// 32 bytes.
    pub fn hmac_secret(secret: &[u8]) -> AuthResult<Self> {
        if secret.len() < crate::keys::MIN_HS256_SECRET_BYTES {
            return Err(AuthError::InvalidConfiguration(
                "HMAC secret must be at least 32 bytes".to_string(),
            ));
        }
        let key = DecodingKey::from_secret(secret)
            .map_err(|_| AuthError::InvalidConfiguration("invalid HMAC secret".to_string()))?;
        Ok(Self {
            inner: Arc::new(VerificationKeyInner::Classical {
                key,
                family: JwsKeyFamily::Hmac,
                hmac_secret_len: secret.len(),
            }),
        })
    }

    /// Wraps a raw FIPS 204 ML-DSA public key (`pub` in an RFC 9964 JWK).
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidConfiguration`] when the length does not
    /// match `parameter_set` (1312, 1952 or 2592 bytes).
    #[cfg(feature = "pqc")]
    pub fn ml_dsa(parameter_set: MlDsaParameterSet, public_key: &[u8]) -> AuthResult<Self> {
        Ok(Self::from_ml_dsa(ml_dsa::MlDsaVerifyingKey::decode(
            parameter_set,
            public_key,
        )?))
    }

    /// Returns whether this key may verify signatures made with `algorithm`.
    pub fn supports(&self, algorithm: JwsAlgorithm) -> bool {
        match &*self.inner {
            VerificationKeyInner::Classical {
                family,
                hmac_secret_len,
                ..
            } => {
                *family == algorithm.family()
                    && algorithm
                        .min_hmac_secret_bytes()
                        .is_none_or(|min| *hmac_secret_len >= min)
            }
            #[cfg(feature = "pqc")]
            VerificationKeyInner::MlDsa(key) => {
                algorithm.ml_dsa_parameter_set() == Some(key.parameter_set())
            }
        }
    }

    /// Wraps a parsed asymmetric `jsonwebtoken` key, deriving its family.
    /// HMAC keys built this way support no algorithm.
    #[cfg(feature = "oidc")]
    pub(crate) fn from_decoding_key(key: DecodingKey) -> Self {
        let family = match key.family() {
            jsonwebtoken::AlgorithmFamily::Rsa => JwsKeyFamily::Rsa,
            jsonwebtoken::AlgorithmFamily::Ec => JwsKeyFamily::Ec,
            jsonwebtoken::AlgorithmFamily::Ed => JwsKeyFamily::Ed,
            _ => JwsKeyFamily::Hmac,
        };
        Self::classical(key, family)
    }

    /// Returns whether both handles share one parsed key.
    #[cfg(test)]
    pub(crate) fn shares_material_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub(crate) fn classical(key: DecodingKey, family: JwsKeyFamily) -> Self {
        Self {
            inner: Arc::new(VerificationKeyInner::Classical {
                key,
                family,
                hmac_secret_len: 0,
            }),
        }
    }

    #[cfg(feature = "pqc")]
    pub(crate) fn from_ml_dsa(key: ml_dsa::MlDsaVerifyingKey) -> Self {
        Self {
            inner: Arc::new(VerificationKeyInner::MlDsa(key)),
        }
    }

    #[cfg(all(test, feature = "pqc"))]
    pub(crate) fn ml_dsa_key(&self) -> Option<&ml_dsa::MlDsaVerifyingKey> {
        match &*self.inner {
            VerificationKeyInner::MlDsa(key) => Some(key),
            VerificationKeyInner::Classical { .. } => None,
        }
    }
}

impl fmt::Debug for VerificationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &*self.inner {
            VerificationKeyInner::Classical { family, .. } => match family {
                JwsKeyFamily::Hmac => "hmac",
                JwsKeyFamily::Rsa => "rsa",
                JwsKeyFamily::Ec => "ec",
                JwsKeyFamily::Ed => "ed25519",
                #[cfg(feature = "pqc")]
                JwsKeyFamily::MlDsa => "ml-dsa",
            },
            #[cfg(feature = "pqc")]
            VerificationKeyInner::MlDsa(key) => key.parameter_set().algorithm().as_str(),
        };
        f.debug_struct("VerificationKey")
            .field("kind", &kind)
            .finish_non_exhaustive()
    }
}

/// Registered-claim validation policy bound to exactly one algorithm.
///
/// `claims` carries the issuer, audience, required-claim and time policy in
/// `jsonwebtoken`'s representation. For classical algorithms it is handed to
/// `jsonwebtoken::decode` unchanged; for ML-DSA, [`validate_registered_claims`]
/// applies the same rules.
#[derive(Debug, Clone)]
pub(crate) struct JwtValidation {
    pub(crate) algorithm: JwsAlgorithm,
    pub(crate) claims: Validation,
}

impl JwtValidation {
    /// Creates `jsonwebtoken::Validation::new` defaults restricted to
    /// `algorithm`.
    pub(crate) fn new(algorithm: JwsAlgorithm) -> Self {
        let mut claims = Validation::new(Algorithm::HS256);
        // An empty list makes `jsonwebtoken::decode` fail closed if a
        // non-classical policy ever reached it.
        claims.algorithms = algorithm.to_jsonwebtoken().into_iter().collect();
        Self { algorithm, claims }
    }
}

/// The JOSE header members `agql-auth` acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JwsHeader {
    pub(crate) alg: JwsAlgorithm,
    pub(crate) kid: Option<String>,
}

#[derive(Deserialize)]
struct RawJwsHeader {
    alg: String,
    /// Parsed only so a non-string `typ` is refused, as `jsonwebtoken` does.
    #[serde(default)]
    #[allow(dead_code)]
    typ: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Vec<String>>,
    #[serde(default)]
    b64: Option<bool>,
}

fn jwt_error(kind: JwtErrorKind) -> JwtError {
    JwtError::from(kind)
}

/// Splits a compact JWS into exactly three dot-separated segments.
fn split_compact(token: &str) -> Result<(&str, &str, &str), JwtError> {
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(header), Some(payload), Some(signature), None) => Ok((header, payload, signature)),
        _ => Err(jwt_error(JwtErrorKind::InvalidToken)),
    }
}

/// Parses and validates the protected header of a compact JWS without
/// verifying its signature.
///
/// Applies `jsonwebtoken`'s header rules: `b64` must be a boolean and not
/// `false` (RFC 7797 unencoded payloads are refused), and `crit` may only be a
/// single `"b64"` entry with `b64` present. The `alg` must name an algorithm
/// this build supports.
pub(crate) fn decode_header(token: &str) -> Result<JwsHeader, JwtError> {
    let (header_b64, _, _) = split_compact(token)?;
    if header_b64.len() > MAX_ENCODED_JWS_HEADER_BYTES {
        return Err(jwt_error(JwtErrorKind::InvalidToken));
    }
    let header_json = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| jwt_error(JwtErrorKind::InvalidToken))?;
    let raw: RawJwsHeader =
        serde_json::from_slice(&header_json).map_err(|_| jwt_error(JwtErrorKind::InvalidToken))?;
    if raw.b64 == Some(false) {
        return Err(jwt_error(JwtErrorKind::InvalidToken));
    }
    if let Some(crit) = &raw.crit
        && (crit.len() != 1 || crit[0] != "b64" || raw.b64.is_none())
    {
        return Err(jwt_error(JwtErrorKind::InvalidToken));
    }
    let alg = raw
        .alg
        .parse::<JwsAlgorithm>()
        .map_err(|_| jwt_error(JwtErrorKind::InvalidAlgorithm))?;
    Ok(JwsHeader { alg, kid: raw.kid })
}

/// Verifies a compact JWS with `key` under `validation` and deserializes its
/// claims.
///
/// The header `alg` must equal `validation.algorithm`, and `key` must support
/// that algorithm. Errors use `jsonwebtoken`'s error kinds so existing error
/// mapping (for example `ExpiredSignature`) applies to every algorithm.
pub(crate) fn decode<T: DeserializeOwned>(
    token: &str,
    key: &VerificationKey,
    validation: &JwtValidation,
) -> Result<T, JwtError> {
    let header = decode_header(token)?;
    if header.alg != validation.algorithm || !key.supports(validation.algorithm) {
        return Err(jwt_error(JwtErrorKind::InvalidAlgorithm));
    }
    match &*key.inner {
        VerificationKeyInner::Classical { key, .. } => {
            if validation.algorithm.to_jsonwebtoken().is_none() {
                return Err(jwt_error(JwtErrorKind::InvalidAlgorithm));
            }
            jsonwebtoken::decode::<T>(token, key, &validation.claims).map(|data| data.claims)
        }
        #[cfg(feature = "pqc")]
        VerificationKeyInner::MlDsa(key) => {
            let payload = ml_dsa::verify_compact(token, key)?;
            validate_registered_claims(&payload, &validation.claims)?;
            serde_json::from_slice(&payload).map_err(JwtError::from)
        }
    }
}

/// Private key material that signs compact JWS tokens.
pub(crate) enum JwsSigningKey {
    Classical {
        key: EncodingKey,
        algorithm: JwsAlgorithm,
    },
    #[cfg(feature = "pqc")]
    MlDsa(ml_dsa::MlDsaSigningKey),
}

impl JwsSigningKey {
    pub(crate) fn algorithm(&self) -> JwsAlgorithm {
        match self {
            Self::Classical { algorithm, .. } => *algorithm,
            #[cfg(feature = "pqc")]
            Self::MlDsa(key) => key.parameter_set().algorithm(),
        }
    }
}

/// Optional protected-header members for [`encode`].
#[derive(Debug, Default)]
pub(crate) struct JwsEncodeHeader<'a> {
    pub(crate) kid: Option<&'a str>,
    pub(crate) x5t_s256: Option<&'a str>,
}

/// Signs `claims` as a compact JWS with `typ: "JWT"`.
pub(crate) fn encode<T: Serialize>(
    header: &JwsEncodeHeader<'_>,
    claims: &T,
    key: &JwsSigningKey,
) -> Result<String, JwtError> {
    match key {
        JwsSigningKey::Classical { key, algorithm } => {
            let algorithm = algorithm
                .to_jsonwebtoken()
                .ok_or_else(|| jwt_error(JwtErrorKind::InvalidAlgorithm))?;
            let mut jwt_header = Header::new(algorithm);
            jwt_header.kid = header.kid.map(str::to_string);
            jwt_header.x5t_s256 = header.x5t_s256.map(str::to_string);
            jsonwebtoken::encode(&jwt_header, claims, key)
        }
        #[cfg(feature = "pqc")]
        JwsSigningKey::MlDsa(key) => ml_dsa::sign_compact(header, claims, key),
    }
}

/// Applies `jsonwebtoken`'s registered-claim rules (`required_spec_claims`,
/// `exp`/`nbf` with leeway, `sub`, `iss`, `aud`) to a decoded payload.
///
/// This mirrors `jsonwebtoken::validation::validate` for algorithms that
/// `jsonwebtoken` cannot verify, so every algorithm shares one claim policy.
/// `tests::registered_claim_parity` checks it against `jsonwebtoken::decode`.
#[cfg_attr(not(any(feature = "pqc", test)), allow(dead_code))]
pub(crate) fn validate_registered_claims(
    payload: &[u8],
    options: &Validation,
) -> Result<(), JwtError> {
    let claims: RegisteredClaims = serde_json::from_slice(payload)?;

    for required in &options.required_spec_claims {
        let present = match required.as_str() {
            "exp" => matches!(claims.exp, TryParse::Parsed(_)),
            "sub" => matches!(claims.sub, TryParse::Parsed(_)),
            "iss" => matches!(claims.iss, TryParse::Parsed(_)),
            "aud" => matches!(claims.aud, TryParse::Parsed(_)),
            "nbf" => matches!(claims.nbf, TryParse::Parsed(_)),
            _ => continue,
        };
        if !present {
            return Err(jwt_error(JwtErrorKind::MissingRequiredClaim(
                required.clone(),
            )));
        }
    }

    if options.validate_exp || options.validate_nbf {
        let now = jsonwebtoken::get_current_timestamp();
        if options.validate_exp && matches!(claims.exp, TryParse::FailedToParse) {
            return Err(jwt_error(JwtErrorKind::InvalidClaimFormat(
                "exp".to_string(),
            )));
        }
        if options.validate_nbf && matches!(claims.nbf, TryParse::FailedToParse) {
            return Err(jwt_error(JwtErrorKind::InvalidClaimFormat(
                "nbf".to_string(),
            )));
        }
        if matches!(claims.exp, TryParse::Parsed(exp) if exp < options.reject_tokens_expiring_in_less_than)
        {
            return Err(jwt_error(JwtErrorKind::InvalidToken));
        }
        if matches!(claims.exp, TryParse::Parsed(exp) if options.validate_exp
            && exp.saturating_sub(options.reject_tokens_expiring_in_less_than)
                < now.saturating_sub(options.leeway))
        {
            return Err(jwt_error(JwtErrorKind::ExpiredSignature));
        }
        if matches!(claims.nbf, TryParse::Parsed(nbf) if options.validate_nbf
            && nbf > now.saturating_add(options.leeway))
        {
            return Err(jwt_error(JwtErrorKind::ImmatureSignature));
        }
    }

    match (&claims.sub, options.sub.as_deref()) {
        (TryParse::FailedToParse, Some(_)) => {
            return Err(jwt_error(JwtErrorKind::InvalidClaimFormat(
                "sub".to_string(),
            )));
        }
        (TryParse::Parsed(sub), Some(expected)) if sub.as_str() != expected => {
            return Err(jwt_error(JwtErrorKind::InvalidSubject));
        }
        _ => {}
    }

    match (&claims.iss, options.iss.as_ref()) {
        (TryParse::FailedToParse, Some(_)) => {
            return Err(jwt_error(JwtErrorKind::InvalidClaimFormat(
                "iss".to_string(),
            )));
        }
        (TryParse::Parsed(StringOrSet::Single(iss)), Some(expected))
            if !expected.contains(iss.as_str()) =>
        {
            return Err(jwt_error(JwtErrorKind::InvalidIssuer));
        }
        (TryParse::Parsed(StringOrSet::Multiple(iss)), Some(expected))
            if !iss.iter().any(|value| expected.contains(value.as_str())) =>
        {
            return Err(jwt_error(JwtErrorKind::InvalidIssuer));
        }
        _ => {}
    }

    if !options.validate_aud {
        return Ok(());
    }
    match (&claims.aud, options.aud.as_ref()) {
        (TryParse::FailedToParse, _) => {
            return Err(jwt_error(JwtErrorKind::InvalidClaimFormat(
                "aud".to_string(),
            )));
        }
        (TryParse::Parsed(StringOrSet::Multiple(aud)), None) if !aud.is_empty() => {
            return Err(jwt_error(JwtErrorKind::InvalidAudience));
        }
        (TryParse::Parsed(_), None) => {
            return Err(jwt_error(JwtErrorKind::InvalidAudience));
        }
        (TryParse::Parsed(StringOrSet::Single(aud)), Some(expected))
            if !expected.contains(aud.as_str()) =>
        {
            return Err(jwt_error(JwtErrorKind::InvalidAudience));
        }
        (TryParse::Parsed(StringOrSet::Multiple(aud)), Some(expected))
            if !aud.iter().any(|value| expected.contains(value.as_str())) =>
        {
            return Err(jwt_error(JwtErrorKind::InvalidAudience));
        }
        _ => {}
    }
    Ok(())
}

#[derive(Deserialize)]
struct RegisteredClaims {
    #[serde(default, deserialize_with = "numeric_claim")]
    exp: TryParse<u64>,
    #[serde(default, deserialize_with = "numeric_claim")]
    nbf: TryParse<u64>,
    #[serde(default)]
    sub: TryParse<String>,
    #[serde(default)]
    iss: TryParse<StringOrSet>,
    #[serde(default)]
    aud: TryParse<StringOrSet>,
}

#[derive(Default)]
enum TryParse<T> {
    Parsed(T),
    FailedToParse,
    #[default]
    NotPresent,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for TryParse<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match Option::<T>::deserialize(deserializer) {
            Ok(Some(value)) => Self::Parsed(value),
            Ok(None) => Self::NotPresent,
            Err(_) => Self::FailedToParse,
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StringOrSet {
    Single(String),
    Multiple(std::collections::HashSet<String>),
}

fn numeric_claim<'de, D>(deserializer: D) -> Result<TryParse<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // Mirrors `jsonwebtoken`'s `NumericType`: non-negative integers parse,
    // finite non-negative floats round, and anything else (including `null`
    // and negative integers) is present but malformed.
    let Ok(serde_json::Value::Number(number)) = serde_json::Value::deserialize(deserializer) else {
        return Ok(TryParse::FailedToParse);
    };
    if let Some(value) = number.as_u64() {
        return Ok(TryParse::Parsed(value));
    }
    if number.is_f64()
        && let Some(value) = number.as_f64()
        && value.is_finite()
        && value >= 0.0
        && value < u64::MAX as f64
    {
        return Ok(TryParse::Parsed(value.round() as u64));
    }
    Ok(TryParse::FailedToParse)
}

#[cfg(test)]
mod tests;
