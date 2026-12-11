//! Access-token key resolution for resource servers.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration as StdDuration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, KeyOperations, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, DecodingKey};
use serde_json::Value as JsonValue;
use time::OffsetDateTime;

use crate::AuthResult;
use crate::clock::{Clock, SystemClock};
use crate::errors::AuthError;
use crate::jws::{JwsAlgorithm, VerificationKey};

/// Minimum HS256 secret length in bytes (256 bits), enforced on every HS256 path.
pub(crate) const MIN_HS256_SECRET_BYTES: usize = 32;

/// Minimum HS384 secret length in bytes (384 bits), enforced on every HS384 path.
pub(crate) const MIN_HS384_SECRET_BYTES: usize = 48;

/// Minimum HS512 secret length in bytes (512 bits), enforced on every HS512 path.
pub(crate) const MIN_HS512_SECRET_BYTES: usize = 64;

/// Minimum RSA modulus length in bits, enforced on signing and verification keys.
pub(crate) const MIN_RSA_MODULUS_BITS: usize = 2048;

/// Refuses an HS256 secret shorter than [`MIN_HS256_SECRET_BYTES`].
pub(crate) fn validate_hs256_secret(secret: &str) -> AuthResult<()> {
    if secret.len() < MIN_HS256_SECRET_BYTES {
        return Err(AuthError::InvalidConfiguration(
            "HS256 secret must be at least 32 bytes".to_string(),
        ));
    }
    Ok(())
}

/// Refuses an HS384 secret shorter than [`MIN_HS384_SECRET_BYTES`].
pub(crate) fn validate_hs384_secret(secret: &str) -> AuthResult<()> {
    if secret.len() < MIN_HS384_SECRET_BYTES {
        return Err(AuthError::InvalidConfiguration(
            "HS384 secret must be at least 48 bytes".to_string(),
        ));
    }
    Ok(())
}

/// Refuses an HS512 secret shorter than [`MIN_HS512_SECRET_BYTES`].
pub(crate) fn validate_hs512_secret(secret: &str) -> AuthResult<()> {
    if secret.len() < MIN_HS512_SECRET_BYTES {
        return Err(AuthError::InvalidConfiguration(
            "HS512 secret must be at least 64 bytes".to_string(),
        ));
    }
    Ok(())
}

/// Refuses an RSA modulus encoded as base64url if its bit length is smaller
/// than [`MIN_RSA_MODULUS_BITS`].
pub(crate) fn validate_rsa_modulus_b64(modulus_b64: &str) -> AuthResult<()> {
    let bytes = URL_SAFE_NO_PAD
        .decode(modulus_b64)
        .map_err(|_| AuthError::InvalidConfiguration("invalid RSA key modulus".to_string()))?;
    let first_nonzero = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    let significant = &bytes[first_nonzero..];
    let bits = significant
        .first()
        .map(|&msb| (significant.len() - 1) * 8 + (8 - msb.leading_zeros() as usize))
        .unwrap_or(0);
    if bits < MIN_RSA_MODULUS_BITS {
        return Err(AuthError::InvalidConfiguration(format!(
            "RSA key modulus must be at least {MIN_RSA_MODULUS_BITS} bits"
        )));
    }
    Ok(())
}

/// Refuses an RS256 public decoding key whose RSA modulus is shorter than
/// [`MIN_RSA_MODULUS_BITS`].
pub(crate) fn validate_rsa_decoding_key(decoding_key: &DecodingKey) -> AuthResult<()> {
    let invalid = || AuthError::InvalidConfiguration("invalid RS256 public key PEM".to_string());
    let jwk =
        Jwk::from_decoding_key(decoding_key, Some(Algorithm::RS256)).map_err(|_| invalid())?;
    let AlgorithmParameters::RSA(rsa) = jwk.algorithm else {
        return Err(invalid());
    };
    validate_rsa_modulus_b64(&rsa.n)
}

fn validate_optional_kid(kid: Option<&str>) -> AuthResult<()> {
    if let Some(kid) = kid
        && kid.trim().is_empty()
    {
        return Err(AuthError::InvalidConfiguration(
            "key id must not be empty".to_string(),
        ));
    }
    Ok(())
}

/// Resolved verification key for a JWT.
///
/// The key verifies only tokens whose header `alg` equals [`Self::algorithm`],
/// and only when [`VerificationKey::supports`] that algorithm; a mismatched
/// pair built by hand fails closed at verification time.
#[derive(Clone)]
pub struct ResolvedKey {
    /// Shared verification key material.
    pub key: VerificationKey,
    /// Algorithm this key may be used with.
    pub algorithm: JwsAlgorithm,
    /// Key id when known.
    pub kid: Option<String>,
}

impl ResolvedKey {
    /// Pairs a key with the one algorithm it verifies.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidConfiguration`] when `key` cannot verify
    /// `algorithm` (for example an RSA key with `ES256`, an ML-DSA-44 key with
    /// `ML-DSA-65`, or a 32-byte HMAC secret with `HS512`) or `kid` is blank.
    pub fn new(
        key: VerificationKey,
        algorithm: JwsAlgorithm,
        kid: Option<String>,
    ) -> AuthResult<Self> {
        validate_optional_kid(kid.as_deref())?;
        if !key.supports(algorithm) {
            return Err(AuthError::InvalidConfiguration(format!(
                "verification key does not support {algorithm}"
            )));
        }
        Ok(Self {
            key,
            algorithm,
            kid,
        })
    }

    /// Parses one public JWK with the same rules as [`StaticJwksKeySet`]:
    /// the algorithm comes from `alg` or the key type, symmetric and private
    /// keys are refused, and RSA keys must be at least 2048 bits. RFC 9964
    /// `kty: "AKP"` ML-DSA keys are accepted with the `pqc` feature.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::InvalidConfiguration`] for malformed, private,
    /// symmetric, non-signing or unsupported keys.
    pub fn from_jwk_json(jwk_json: &str) -> AuthResult<Self> {
        let invalid = || AuthError::InvalidConfiguration("unsupported JWK".to_string());
        let raw: JsonValue = serde_json::from_str(jwk_json).map_err(|_| invalid())?;
        let jwk: Jwk = serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
        if !is_signing_jwk(&jwk) {
            return Err(invalid());
        }
        validate_optional_kid(jwk.common.key_id.as_deref())?;
        let (algorithm, key) = parse_signing_jwk(&raw, &jwk)?.ok_or_else(invalid)?;
        Ok(Self {
            key,
            algorithm,
            kid: jwk.common.key_id.clone(),
        })
    }
}

impl std::fmt::Debug for ResolvedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedKey")
            .field("algorithm", &self.algorithm)
            .field("kid", &self.kid)
            .field("key", &self.key)
            .finish()
    }
}

/// Resolves verification keys for access-token validation.
pub trait AccessTokenKeyResolver: Send + Sync + std::fmt::Debug {
    /// Resolves a key for the token header `kid`.
    fn resolve(&self, kid: Option<&str>) -> AuthResult<ResolvedKey>;

    /// Returns the verification algorithms known to this resolver when they can
    /// be enumerated without a token `kid`.
    ///
    /// `AccessTokenValidatorBuilder` uses this to derive the default
    /// `allowed_algorithms` allowlist when none is specified explicitly.
    /// Returning `None` indicates the resolver cannot enumerate its algorithms
    /// ahead of time.
    fn known_algorithms(&self) -> Option<Vec<JwsAlgorithm>> {
        None
    }
}

/// Single static RS256 public PEM key.
#[derive(Clone)]
pub struct StaticRs256Key {
    key: VerificationKey,
    kid: Option<String>,
}

impl StaticRs256Key {
    /// Creates a static RS256 public-key resolver.
    pub fn from_pem(public_key_pem: &str, kid: Option<String>) -> AuthResult<Self> {
        validate_optional_kid(kid.as_deref())?;
        let key = VerificationKey::rsa_pem(public_key_pem).map_err(|error| match error {
            AuthError::InvalidConfiguration(message) if message.starts_with("RSA key modulus") => {
                AuthError::InvalidConfiguration(message)
            }
            _ => AuthError::InvalidConfiguration("invalid RS256 public key PEM".to_string()),
        })?;
        Ok(Self { key, kid })
    }
}

impl std::fmt::Debug for StaticRs256Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticRs256Key")
            .field("kid", &self.kid)
            .field("key", &"[redacted]")
            .finish()
    }
}

impl AccessTokenKeyResolver for StaticRs256Key {
    fn resolve(&self, kid: Option<&str>) -> AuthResult<ResolvedKey> {
        if let (Some(expected), Some(actual)) = (self.kid.as_deref(), kid)
            && expected != actual
        {
            return Err(AuthError::InvalidAccessToken);
        }
        if self.kid.is_some() && kid.is_none() {
            return Err(AuthError::InvalidAccessToken);
        }
        Ok(ResolvedKey {
            key: self.key.clone(),
            algorithm: JwsAlgorithm::Rs256,
            kid: self.kid.clone(),
        })
    }

    fn known_algorithms(&self) -> Option<Vec<JwsAlgorithm>> {
        Some(vec![JwsAlgorithm::Rs256])
    }
}

/// Single static verification key for any supported algorithm, including
/// ML-DSA with the `pqc` feature.
///
/// `kid` matching follows [`StaticRs256Key`]: a key with a `kid` requires
/// tokens to carry that `kid`, and a key without one ignores the token `kid`.
/// Build the key with [`ResolvedKey::new`] or [`ResolvedKey::from_jwk_json`].
#[derive(Clone, Debug)]
pub struct StaticVerificationKey {
    resolved: ResolvedKey,
}

impl StaticVerificationKey {
    /// Creates a resolver that always returns `resolved`.
    pub fn new(resolved: ResolvedKey) -> Self {
        Self { resolved }
    }
}

impl AccessTokenKeyResolver for StaticVerificationKey {
    fn resolve(&self, kid: Option<&str>) -> AuthResult<ResolvedKey> {
        match (self.resolved.kid.as_deref(), kid) {
            (Some(expected), Some(actual)) if expected != actual => {
                Err(AuthError::InvalidAccessToken)
            }
            (Some(_), None) => Err(AuthError::InvalidAccessToken),
            _ => Ok(self.resolved.clone()),
        }
    }

    fn known_algorithms(&self) -> Option<Vec<JwsAlgorithm>> {
        Some(vec![self.resolved.algorithm])
    }
}

/// Static JWKS document with key selection by `kid`.
///
/// Each key keeps the algorithm its JWK declares (`alg`), or the one implied by
/// its key type when `alg` is absent: RSA as RS256, EC P-256 as ES256, EC
/// P-384 as ES384 and OKP Ed25519 as EdDSA. A key verifies only tokens whose
/// header `alg` matches. Keys with `use` other than `sig` or with `key_ops`
/// that do not include `verify` are skipped.
///
/// With the `pqc` feature, RFC 9964 `kty: "AKP"` keys whose `alg` is
/// `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` are parsed and verify ML-DSA tokens;
/// their `pub` must have the exact length of the parameter set. Without it,
/// and for AKP keys with any other or no `alg`, those keys are skipped during
/// transitional dual-key rollouts as long as at least one supported signing key
/// remains. Skipped keys still take part in the `kid` non-empty, uniqueness and
/// multi-key identification checks.
///
/// Parsing refuses symmetric (`oct`) keys, any AKP key carrying `priv`, HMAC
/// or encryption `alg` values, malformed or unsupported classical (`RSA`, `EC`,
/// `OKP`) keys, RSA keys smaller than 2048 bits, blank/whitespace or duplicate
/// `kid`s, documents with zero supported signing keys and, in a document with
/// more than one signing key, any key without a `kid`. A multi-key set resolves
/// only by token `kid`, so it can hold the outgoing and incoming keys during a
/// rotation overlap. A one-key set whose JWK has a `kid` requires tokens to
/// carry that `kid`; a one-key set without a `kid` accepts only tokens without
/// one.
#[derive(Clone)]
pub struct StaticJwksKeySet {
    keys_by_kid: HashMap<String, (JwsAlgorithm, VerificationKey)>,
    unnamed_key: Option<(JwsAlgorithm, VerificationKey)>,
}

impl StaticJwksKeySet {
    /// Parses a JWKS JSON document into a static key set.
    pub fn from_jwks_json(jwks_json: &str) -> AuthResult<Self> {
        let invalid = |message: &str| AuthError::InvalidConfiguration(message.to_string());
        let document: JsonValue =
            serde_json::from_str(jwks_json).map_err(|_| invalid("invalid JWKS JSON document"))?;
        let entries =
            parse_jwk_entries(&document).ok_or_else(|| invalid("invalid JWKS JSON document"))?;
        // Checked before the signing-key filter, so `use: "enc"` cannot hide it.
        if publishes_akp_private_key(&entries) {
            return Err(invalid("JWKS document contains a private key"));
        }

        let signing_keys = entries
            .iter()
            .filter(|(_, jwk)| is_signing_jwk(jwk))
            .collect::<Vec<_>>();
        if signing_keys.is_empty() {
            return Err(invalid("JWKS document contains no signing keys"));
        }

        let mut seen_kids = HashSet::with_capacity(signing_keys.len());
        let mut keys_by_kid = HashMap::new();
        let mut unnamed_key = None;
        for (raw, jwk) in &signing_keys {
            // Enforce key-id rules across every signing key, including skipped
            // future key types (such as RFC 9964 `kty: "AKP"`), so an
            // unsupported key cannot collide on `kid` with a supported key or
            // weaken multi-key identification rules.
            let kid = match jwk.common.key_id.as_deref() {
                Some(kid) if kid.trim().is_empty() => {
                    return Err(invalid("JWKS key id must not be empty"));
                }
                Some(kid) => {
                    if !seen_kids.insert(kid.to_string()) {
                        return Err(invalid("JWKS document contains a duplicate key id"));
                    }
                    Some(kid)
                }
                None if signing_keys.len() == 1 => None,
                None => {
                    return Err(invalid(
                        "every key in a multi-key JWKS document requires a key id",
                    ));
                }
            };

            let Some(entry) = parse_signing_jwk(raw, jwk)? else {
                continue;
            };
            match kid {
                Some(kid) => {
                    keys_by_kid.insert(kid.to_string(), entry);
                }
                None => unnamed_key = Some(entry),
            }
        }

        if keys_by_kid.is_empty() && unnamed_key.is_none() {
            return Err(invalid("JWKS document contains no supported signing keys"));
        }

        Ok(Self {
            keys_by_kid,
            unnamed_key,
        })
    }

    pub(crate) fn has_key_id(&self, kid: &str) -> bool {
        self.keys_by_kid.contains_key(kid)
    }

    pub(crate) fn algorithms_for_kids(&self, kids: &[String]) -> Vec<JwsAlgorithm> {
        let mut algorithms = Vec::new();
        if kids.is_empty() {
            let mut sorted_kids = self.keys_by_kid.keys().collect::<Vec<_>>();
            sorted_kids.sort();
            for kid in sorted_kids {
                let alg = self.keys_by_kid[kid].0;
                if !algorithms.contains(&alg) {
                    algorithms.push(alg);
                }
            }
            if let Some((alg, _)) = &self.unnamed_key
                && !algorithms.contains(alg)
            {
                algorithms.push(*alg);
            }
        } else {
            for kid in kids {
                if let Some((alg, _)) = self.keys_by_kid.get(kid)
                    && !algorithms.contains(alg)
                {
                    algorithms.push(*alg);
                }
            }
        }
        algorithms
    }
}

/// Splits a JWKS document into each key's raw JSON and its `jsonwebtoken`
/// parse. Returns `None` when `keys` is missing, not an array, or holds a
/// member that is not a JWK object.
pub(crate) fn parse_jwk_entries(document: &JsonValue) -> Option<Vec<(JsonValue, Jwk)>> {
    document
        .get("keys")?
        .as_array()?
        .iter()
        .map(|raw| {
            let jwk = serde_json::from_value::<Jwk>(raw.clone()).ok()?;
            Some((raw.clone(), jwk))
        })
        .collect()
}

/// Returns whether any RFC 9964 `kty: "AKP"` entry carries its private seed
/// (`priv`), whatever its `use` or `key_ops`. A public key set that does so is
/// refused as a whole.
pub(crate) fn publishes_akp_private_key(entries: &[(JsonValue, Jwk)]) -> bool {
    entries.iter().any(|(raw, _)| {
        raw.get("kty").and_then(JsonValue::as_str) == Some(AKP_KEY_TYPE)
            && raw.get("priv").is_some()
    })
}

/// Returns whether a JWK may verify signatures (`use` absent or `sig`, and
/// `key_ops` absent or containing `verify`).
pub(crate) fn is_signing_jwk(jwk: &Jwk) -> bool {
    let use_ok = jwk
        .common
        .public_key_use
        .as_ref()
        .is_none_or(|key_use| *key_use == PublicKeyUse::Signature);
    let ops_ok = jwk
        .common
        .key_operations
        .as_ref()
        .is_none_or(|ops| ops.contains(&KeyOperations::Verify));
    use_ok && ops_ok
}

/// Parses one signing JWK into its algorithm and verification key.
///
/// Returns `Ok(None)` for keys that are skipped during transitional rollouts
/// (unrecognized key types, and RFC 9964 AKP keys whose algorithm this build
/// does not implement) and an error for keys that must fail closed.
pub(crate) fn parse_signing_jwk(
    raw: &JsonValue,
    jwk: &Jwk,
) -> AuthResult<Option<(JwsAlgorithm, VerificationKey)>> {
    let invalid = || AuthError::InvalidConfiguration("unsupported JWKS key".to_string());
    if raw.get("kty").and_then(JsonValue::as_str) == Some(AKP_KEY_TYPE) {
        return parse_akp_jwk(raw, jwk);
    }
    if is_skippable_unknown_key_type(jwk)? {
        return Ok(None);
    }
    let algorithm = jwk_algorithm(jwk)?;
    if let AlgorithmParameters::RSA(rsa) = &jwk.algorithm {
        validate_rsa_modulus_b64(&rsa.n)?;
    }
    let key = DecodingKey::from_jwk(jwk).map_err(|_| invalid())?;
    Ok(Some((
        algorithm,
        VerificationKey::classical(key, algorithm.family()),
    )))
}

/// RFC 9964 Algorithm Key Pair key type.
pub(crate) const AKP_KEY_TYPE: &str = "AKP";

/// Parses an RFC 9964 `kty: "AKP"` JWK.
fn parse_akp_jwk(
    raw: &JsonValue,
    jwk: &Jwk,
) -> AuthResult<Option<(JwsAlgorithm, VerificationKey)>> {
    let invalid = |message: &str| AuthError::InvalidConfiguration(message.to_string());
    // A public key set must never publish the private seed.
    if raw.get("priv").is_some() {
        return Err(invalid("JWKS document contains a private key"));
    }
    let alg = match raw.get("alg") {
        // RFC 9964 requires `alg`; without it the key cannot be used safely.
        None => return Ok(None),
        Some(JsonValue::String(alg)) => alg.as_str(),
        Some(_) => return Err(invalid("unsupported JWKS key")),
    };
    #[cfg(feature = "pqc")]
    if let Some(parameter_set) = alg
        .parse::<JwsAlgorithm>()
        .ok()
        .and_then(JwsAlgorithm::ml_dsa_parameter_set)
    {
        let public_key = raw
            .get("pub")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| invalid("unsupported JWKS key"))?;
        let key = crate::jws::ml_dsa::verification_key_from_akp(parameter_set, public_key)?;
        return Ok(Some((parameter_set.algorithm(), key)));
    }
    #[cfg(not(feature = "pqc"))]
    let _ = alg;
    // A known classical, HMAC, or encryption `alg` on an AKP key is malformed.
    match jwk.common.key_algorithm {
        None | Some(KeyAlgorithm::UNKNOWN_ALGORITHM) => Ok(None),
        Some(_) => Err(invalid("unsupported JWKS key")),
    }
}

/// Returns `Ok(true)` when `jwk` uses an unrecognized future key type that
/// should be skipped during transitional dual-key rollouts.
///
/// Because `jsonwebtoken::jwk::AlgorithmParameters` is `#[serde(untagged)]`,
/// malformed classical/symmetric keys (`kty` in `RSA`, `EC`, `OKP`, `oct`) and
/// unsupported curves on `EC`/`OKP` also deserialize into `Other`. Those fail
/// closed here rather than being silently skipped, as does any unknown `kty`
/// declaring a known classical, HMAC, or encryption `alg`.
fn is_skippable_unknown_key_type(jwk: &Jwk) -> AuthResult<bool> {
    let AlgorithmParameters::Other(other) = &jwk.algorithm else {
        return Ok(false);
    };
    let invalid = || AuthError::InvalidConfiguration("unsupported JWKS key".to_string());
    let Some(kty) = other
        .fields
        .get("kty")
        .and_then(serde_json::Value::as_str)
        .filter(|kty| !kty.trim().is_empty())
    else {
        return Err(invalid());
    };
    if kty.eq_ignore_ascii_case("rsa")
        || kty.eq_ignore_ascii_case("ec")
        || kty.eq_ignore_ascii_case("okp")
        || kty.eq_ignore_ascii_case("oct")
    {
        return Err(invalid());
    }
    match jwk.common.key_algorithm {
        None | Some(KeyAlgorithm::UNKNOWN_ALGORITHM) => Ok(true),
        Some(_) => Err(invalid()),
    }
}

fn jwk_algorithm(jwk: &Jwk) -> AuthResult<JwsAlgorithm> {
    let invalid = || AuthError::InvalidConfiguration("unsupported JWKS key".to_string());
    let implied = match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => JwsAlgorithm::Rs256,
        AlgorithmParameters::EllipticCurve(params) => match params.curve {
            EllipticCurve::P256 => JwsAlgorithm::Es256,
            EllipticCurve::P384 => JwsAlgorithm::Es384,
            _ => return Err(invalid()),
        },
        AlgorithmParameters::OctetKeyPair(params) if params.curve == EllipticCurve::Ed25519 => {
            JwsAlgorithm::EdDsa
        }
        // Symmetric keys are secrets and never belong in a public key set.
        _ => return Err(invalid()),
    };
    let declared = match jwk.common.key_algorithm {
        None => return Ok(implied),
        Some(KeyAlgorithm::RS256) => JwsAlgorithm::Rs256,
        Some(KeyAlgorithm::RS384) => JwsAlgorithm::Rs384,
        Some(KeyAlgorithm::RS512) => JwsAlgorithm::Rs512,
        Some(KeyAlgorithm::PS256) => JwsAlgorithm::Ps256,
        Some(KeyAlgorithm::PS384) => JwsAlgorithm::Ps384,
        Some(KeyAlgorithm::PS512) => JwsAlgorithm::Ps512,
        Some(KeyAlgorithm::ES256) => JwsAlgorithm::Es256,
        Some(KeyAlgorithm::ES384) => JwsAlgorithm::Es384,
        Some(KeyAlgorithm::EdDSA) => JwsAlgorithm::EdDsa,
        Some(_) => return Err(invalid()),
    };
    if declared.family() != implied.family()
        || (implied.family() == crate::jws::JwsKeyFamily::Ec && declared != implied)
    {
        return Err(invalid());
    }
    Ok(declared)
}

impl std::fmt::Debug for StaticJwksKeySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut kids = self.keys_by_kid.keys().collect::<Vec<_>>();
        kids.sort();
        f.debug_struct("StaticJwksKeySet")
            .field("kids", &kids)
            .field("unnamed_key", &self.unnamed_key.is_some())
            .finish()
    }
}

impl AccessTokenKeyResolver for StaticJwksKeySet {
    fn resolve(&self, kid: Option<&str>) -> AuthResult<ResolvedKey> {
        let (kid, (algorithm, key)) = match kid {
            Some(kid) => match self.keys_by_kid.get(kid) {
                Some(entry) => (Some(kid.to_string()), entry),
                None => return Err(AuthError::InvalidAccessToken),
            },
            None => match &self.unnamed_key {
                Some(entry) => (None, entry),
                None => return Err(AuthError::InvalidAccessToken),
            },
        };
        Ok(ResolvedKey {
            key: key.clone(),
            algorithm: *algorithm,
            kid,
        })
    }

    fn known_algorithms(&self) -> Option<Vec<JwsAlgorithm>> {
        let algorithms = self.algorithms_for_kids(&[]);
        (!algorithms.is_empty()).then_some(algorithms)
    }
}

/// Static HS256 secret resolver. Requires explicit enablement by the host.
#[derive(Clone)]
pub struct StaticHs256Key {
    key: VerificationKey,
    kid: Option<String>,
}

impl StaticHs256Key {
    /// Creates an HS256 resolver from a secret of at least 32 bytes.
    ///
    /// An `AccessTokenValidator` uses it only with `accept_hs256(true)`.
    pub fn from_secret(secret: &str, kid: Option<String>) -> AuthResult<Self> {
        validate_optional_kid(kid.as_deref())?;
        validate_hs256_secret(secret)?;
        let key = VerificationKey::hmac_secret(secret.as_bytes())?;
        Ok(Self { key, kid })
    }
}

impl std::fmt::Debug for StaticHs256Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticHs256Key")
            .field("kid", &self.kid)
            .field("key", &"[redacted]")
            .finish()
    }
}

impl AccessTokenKeyResolver for StaticHs256Key {
    fn resolve(&self, kid: Option<&str>) -> AuthResult<ResolvedKey> {
        if let (Some(expected), Some(actual)) = (self.kid.as_deref(), kid)
            && expected != actual
        {
            return Err(AuthError::InvalidAccessToken);
        }
        if self.kid.is_some() && kid.is_none() {
            return Err(AuthError::InvalidAccessToken);
        }
        Ok(ResolvedKey {
            key: self.key.clone(),
            algorithm: JwsAlgorithm::Hs256,
            kid: self.kid.clone(),
        })
    }

    fn known_algorithms(&self) -> Option<Vec<JwsAlgorithm>> {
        Some(vec![JwsAlgorithm::Hs256])
    }
}

/// Static HS384 secret resolver. Requires explicit HMAC enablement by the host.
#[derive(Clone)]
pub struct StaticHs384Key {
    key: VerificationKey,
    kid: Option<String>,
}

impl StaticHs384Key {
    /// Creates an HS384 resolver from a secret of at least 48 bytes (384 bits).
    ///
    /// An `AccessTokenValidator` uses it only with `accept_hmac(true)` (or
    /// `accept_hs256(true)`).
    pub fn from_secret(secret: &str, kid: Option<String>) -> AuthResult<Self> {
        validate_optional_kid(kid.as_deref())?;
        validate_hs384_secret(secret)?;
        let key = VerificationKey::hmac_secret(secret.as_bytes())?;
        Ok(Self { key, kid })
    }
}

impl std::fmt::Debug for StaticHs384Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticHs384Key")
            .field("kid", &self.kid)
            .field("key", &"[redacted]")
            .finish()
    }
}

impl AccessTokenKeyResolver for StaticHs384Key {
    fn resolve(&self, kid: Option<&str>) -> AuthResult<ResolvedKey> {
        if let (Some(expected), Some(actual)) = (self.kid.as_deref(), kid)
            && expected != actual
        {
            return Err(AuthError::InvalidAccessToken);
        }
        if self.kid.is_some() && kid.is_none() {
            return Err(AuthError::InvalidAccessToken);
        }
        Ok(ResolvedKey {
            key: self.key.clone(),
            algorithm: JwsAlgorithm::Hs384,
            kid: self.kid.clone(),
        })
    }

    fn known_algorithms(&self) -> Option<Vec<JwsAlgorithm>> {
        Some(vec![JwsAlgorithm::Hs384])
    }
}

/// Static HS512 secret resolver. Requires explicit HMAC enablement by the host.
#[derive(Clone)]
pub struct StaticHs512Key {
    key: VerificationKey,
    kid: Option<String>,
}

impl StaticHs512Key {
    /// Creates an HS512 resolver from a secret of at least 64 bytes (512 bits).
    ///
    /// An `AccessTokenValidator` uses it only with `accept_hmac(true)` (or
    /// `accept_hs256(true)`).
    pub fn from_secret(secret: &str, kid: Option<String>) -> AuthResult<Self> {
        validate_optional_kid(kid.as_deref())?;
        validate_hs512_secret(secret)?;
        let key = VerificationKey::hmac_secret(secret.as_bytes())?;
        Ok(Self { key, kid })
    }
}

impl std::fmt::Debug for StaticHs512Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticHs512Key")
            .field("kid", &self.kid)
            .field("key", &"[redacted]")
            .finish()
    }
}

impl AccessTokenKeyResolver for StaticHs512Key {
    fn resolve(&self, kid: Option<&str>) -> AuthResult<ResolvedKey> {
        if let (Some(expected), Some(actual)) = (self.kid.as_deref(), kid)
            && expected != actual
        {
            return Err(AuthError::InvalidAccessToken);
        }
        if self.kid.is_some() && kid.is_none() {
            return Err(AuthError::InvalidAccessToken);
        }
        Ok(ResolvedKey {
            key: self.key.clone(),
            algorithm: JwsAlgorithm::Hs512,
            kid: self.kid.clone(),
        })
    }

    fn known_algorithms(&self) -> Option<Vec<JwsAlgorithm>> {
        Some(vec![JwsAlgorithm::Hs512])
    }
}

/// Behavior when a cached key set is stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StaleKeyPolicy {
    /// Keep using the last known keys for at most
    /// [`KeyRefreshPolicy::max_stale`] after the cache TTL, then reject.
    ///
    /// This is the default: a failing JWKS endpoint does not take the
    /// resource server down at once, yet a key removed from the issuer's JWKS
    /// stops verifying within a bounded time.
    #[default]
    UseStale,
    /// Reject tokens as soon as the cache is older than
    /// [`KeyRefreshPolicy::cache_ttl`]. For deployments whose refresher always
    /// runs ahead of the TTL.
    Reject,
}

/// Refresh controls for resolvers that can reload key material.
///
/// The default keeps keys fresh for 5 minutes and then tolerates a failing
/// refresh for up to 1 hour more before rejecting every token with
/// [`AuthError::AuthServiceUnavailable`]. The host must refresh the set
/// periodically (see [`RotatingJwksKeySet::needs_refresh`]).
#[derive(Debug, Clone)]
pub struct KeyRefreshPolicy {
    /// Maximum cache lifetime before a refresh is preferred.
    pub cache_ttl: StdDuration,
    /// Cooldown after an unknown-`kid` forced refresh.
    pub unknown_kid_cooldown: StdDuration,
    /// Stale-key behavior.
    pub stale_policy: StaleKeyPolicy,
    /// Longest time past `cache_ttl` that [`StaleKeyPolicy::UseStale`] keeps
    /// using the last known keys. Ignored under [`StaleKeyPolicy::Reject`].
    pub max_stale: StdDuration,
}

impl Default for KeyRefreshPolicy {
    fn default() -> Self {
        Self {
            cache_ttl: StdDuration::from_secs(300),
            unknown_kid_cooldown: StdDuration::from_secs(30),
            stale_policy: StaleKeyPolicy::UseStale,
            max_stale: StdDuration::from_secs(3600),
        }
    }
}

fn time_duration(duration: StdDuration) -> time::Duration {
    time::Duration::try_from(duration).unwrap_or(time::Duration::MAX)
}

/// In-memory multi-key set with bounded lifetime metadata for tests and hosts.
///
/// Remote JWKS HTTP fetching is intentionally not embedded here so the core
/// crate stays free of a mandatory HTTP client. Hosts can refresh this set
/// from their own HTTPS client and swap the inner document.
#[derive(Clone)]
pub struct RotatingJwksKeySet {
    snapshot: Arc<RwLock<Arc<RotatingJwksSnapshot>>>,
    refresh_state: Arc<Mutex<RotatingJwksRefreshState>>,
    policy: KeyRefreshPolicy,
    clock: Arc<dyn Clock>,
}

struct RotatingJwksSnapshot {
    key_set: StaticJwksKeySet,
    loaded_at: OffsetDateTime,
}

struct RotatingJwksRefreshState {
    last_forced_refresh_at: Option<OffsetDateTime>,
    in_flight_generation: Option<u64>,
    next_generation: u64,
}

/// RAII guard for an in-flight forced refresh on [`RotatingJwksKeySet`].
///
/// Returned by [`RotatingJwksKeySet::begin_forced_refresh`]. Dropping the guard
/// clears the in-flight flag automatically so a failed fetch, invalid JWKS
/// payload, early return, panic, or cancelled future can never permanently
/// block later refreshes.
#[must_use = "dropping the guard immediately clears the in-flight refresh flag"]
pub struct ForcedRefreshGuard {
    key_set: RotatingJwksKeySet,
    generation: u64,
}

impl ForcedRefreshGuard {
    /// Installs the newly fetched JWKS document and finishes this forced
    /// refresh.
    ///
    /// If parsing fails, the in-flight flag is still cleared when the guard
    /// drops so a future refresh can proceed after the cooldown.
    pub fn replace_jwks(self, jwks_json: &str) -> AuthResult<()> {
        self.key_set.replace_jwks(jwks_json)
    }
}

impl Drop for ForcedRefreshGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.key_set.refresh_state.lock()
            && state.in_flight_generation == Some(self.generation)
        {
            state.in_flight_generation = None;
        }
    }
}

impl std::fmt::Debug for ForcedRefreshGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForcedRefreshGuard")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl RotatingJwksKeySet {
    /// Creates a rotating set from an initial JWKS document.
    pub fn new(jwks_json: &str, policy: KeyRefreshPolicy) -> AuthResult<Self> {
        Self::with_clock(jwks_json, policy, Arc::new(SystemClock))
    }

    /// Creates a rotating set with an injectable clock.
    pub fn with_clock(
        jwks_json: &str,
        policy: KeyRefreshPolicy,
        clock: Arc<dyn Clock>,
    ) -> AuthResult<Self> {
        let key_set = StaticJwksKeySet::from_jwks_json(jwks_json)?;
        let loaded_at = clock.now();
        Ok(Self {
            snapshot: Arc::new(RwLock::new(Arc::new(RotatingJwksSnapshot {
                key_set,
                loaded_at,
            }))),
            refresh_state: Arc::new(Mutex::new(RotatingJwksRefreshState {
                last_forced_refresh_at: None,
                in_flight_generation: None,
                next_generation: 0,
            })),
            policy,
            clock,
        })
    }

    /// Replaces the JWKS document after a successful host-side refresh.
    pub fn replace_jwks(&self, jwks_json: &str) -> AuthResult<()> {
        let key_set = StaticJwksKeySet::from_jwks_json(jwks_json)?;
        let loaded_at = self.clock.now();
        let next_snapshot = Arc::new(RotatingJwksSnapshot { key_set, loaded_at });
        {
            let mut guard = self
                .snapshot
                .write()
                .map_err(|_| AuthError::AuthServiceUnavailable)?;
            *guard = next_snapshot;
        }
        let mut state = self
            .refresh_state
            .lock()
            .map_err(|_| AuthError::AuthServiceUnavailable)?;
        state.in_flight_generation = None;
        Ok(())
    }

    /// Returns whether the cached keys are older than
    /// [`KeyRefreshPolicy::cache_ttl`], so the host should fetch the JWKS and
    /// call [`Self::replace_jwks`].
    pub fn needs_refresh(&self) -> bool {
        let loaded_at = {
            let Ok(guard) = self.snapshot.read() else {
                return true;
            };
            guard.loaded_at
        };
        self.clock.now() - loaded_at >= time_duration(self.policy.cache_ttl)
    }

    /// Returns whether a forced refresh is currently allowed by cooldown and
    /// no forced refresh is already in flight.
    pub fn should_force_refresh_for_unknown_kid(&self) -> bool {
        let now = self.clock.now();
        let Ok(state) = self.refresh_state.lock() else {
            return false;
        };
        if state.in_flight_generation.is_some() {
            return false;
        }
        match state.last_forced_refresh_at {
            None => true,
            Some(last) => {
                let elapsed = now - last;
                elapsed >= time_duration(self.policy.unknown_kid_cooldown)
            }
        }
    }

    /// Marks that a forced refresh is starting (stampede-aware) and returns an
    /// RAII [`ForcedRefreshGuard`] when this caller should perform the refresh.
    ///
    /// Keep the guard alive while fetching and replacing the JWKS document.
    /// Dropping the guard clears the in-flight flag automatically.
    pub fn begin_forced_refresh(&self) -> Option<ForcedRefreshGuard> {
        let now = self.clock.now();
        let mut state = self.refresh_state.lock().ok()?;
        if state.in_flight_generation.is_some() {
            return None;
        }
        if let Some(last) = state.last_forced_refresh_at {
            let elapsed = now - last;
            if elapsed < time_duration(self.policy.unknown_kid_cooldown) {
                return None;
            }
        }
        let generation = state.next_generation;
        state.next_generation = state.next_generation.wrapping_add(1);
        state.in_flight_generation = Some(generation);
        state.last_forced_refresh_at = Some(now);
        Some(ForcedRefreshGuard {
            key_set: self.clone(),
            generation,
        })
    }

    fn is_usable(
        loaded_at: OffsetDateTime,
        now: OffsetDateTime,
        policy: &KeyRefreshPolicy,
    ) -> bool {
        let age = now - loaded_at;
        let limit = match policy.stale_policy {
            StaleKeyPolicy::Reject => time_duration(policy.cache_ttl),
            StaleKeyPolicy::UseStale => {
                time_duration(policy.cache_ttl).saturating_add(time_duration(policy.max_stale))
            }
        };
        age < limit
    }
}

impl std::fmt::Debug for RotatingJwksKeySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotatingJwksKeySet")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl AccessTokenKeyResolver for RotatingJwksKeySet {
    fn resolve(&self, kid: Option<&str>) -> AuthResult<ResolvedKey> {
        let snapshot = {
            let guard = self
                .snapshot
                .read()
                .map_err(|_| AuthError::AuthServiceUnavailable)?;
            Arc::clone(&guard)
        };
        if !Self::is_usable(snapshot.loaded_at, self.clock.now(), &self.policy) {
            // Keys past the policy's freshness bound are not trusted: a key the
            // issuer withdrew must stop verifying.
            return Err(AuthError::AuthServiceUnavailable);
        }
        snapshot.key_set.resolve(kid)
    }

    fn known_algorithms(&self) -> Option<Vec<JwsAlgorithm>> {
        self.snapshot
            .read()
            .ok()
            .and_then(|guard| guard.key_set.known_algorithms())
    }
}
