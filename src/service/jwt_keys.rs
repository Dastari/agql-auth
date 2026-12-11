use std::fmt;
use std::sync::Arc;

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::Serialize;
use serde_json::{Value as JsonValue, json};

use crate::AuthResult;
use crate::config::{
    AuthConfig, JwtSigningConfig, JwtVerificationKey, MAX_PREVIOUS_VERIFICATION_KEYS,
};
use crate::errors::AuthError;
use crate::jws::{JwsAlgorithm, JwsEncodeHeader, JwsKeyFamily, JwsSigningKey, VerificationKey};
use crate::keys::{AccessTokenKeyResolver, ResolvedKey};

/// Verification keys for locally issued JWTs: the current signing key and any
/// verification-only previous keys, each bound to its own algorithm.
pub(super) struct LocalJwtKeyResolver {
    /// `None` for HMAC signing, whose tokens carry no `kid`.
    signing_key_id: Option<String>,
    current: ResolvedKey,
    previous: Vec<ResolvedKey>,
}

impl fmt::Debug for LocalJwtKeyResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalJwtKeyResolver")
            .field("algorithm", &self.current.algorithm)
            .field("signing_key_id", &self.signing_key_id)
            .field(
                "previous_keys",
                &self
                    .previous
                    .iter()
                    .map(|key| (key.kid.as_deref(), key.algorithm))
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl AccessTokenKeyResolver for LocalJwtKeyResolver {
    fn resolve(&self, kid: Option<&str>) -> AuthResult<ResolvedKey> {
        let Some(signing_kid) = &self.signing_key_id else {
            return Ok(self.current.clone());
        };
        let kid = kid.ok_or(AuthError::InvalidAccessToken)?;
        if kid == signing_kid {
            return Ok(self.current.clone());
        }
        self.previous
            .iter()
            .find(|previous| previous.kid.as_deref() == Some(kid))
            .cloned()
            .ok_or(AuthError::InvalidAccessToken)
    }

    fn known_algorithms(&self) -> Option<Vec<JwsAlgorithm>> {
        Some(self.algorithms())
    }
}

impl LocalJwtKeyResolver {
    /// The current algorithm first, then each distinct previous-key algorithm.
    fn algorithms(&self) -> Vec<JwsAlgorithm> {
        let mut algorithms = vec![self.current.algorithm];
        for previous in &self.previous {
            if !algorithms.contains(&previous.algorithm) {
                algorithms.push(previous.algorithm);
            }
        }
        algorithms
    }

    fn key_for_token(&self, token: &str) -> AuthResult<ResolvedKey> {
        let header = crate::jws::decode_header(token).map_err(|_| AuthError::InvalidAccessToken)?;
        let resolved = self.resolve(header.kid.as_deref())?;
        if header.alg != resolved.algorithm {
            return Err(AuthError::InvalidAccessToken);
        }
        Ok(resolved)
    }
}

pub(crate) struct JwtKeyMaterial {
    signing_key: JwsSigningKey,
    resolver: Arc<LocalJwtKeyResolver>,
    jwks: Option<JsonValue>,
}

/// The parsed current signing key: what signs, what verifies, and its JWK.
struct CurrentKey {
    signing_key: JwsSigningKey,
    verification_key: VerificationKey,
    key_id: Option<String>,
    jwk: Option<JsonValue>,
}

impl JwtKeyMaterial {
    pub(crate) fn from_config(config: &AuthConfig) -> AuthResult<Self> {
        let current = current_key(&config.jwt_signing)?;
        let algorithm = current.signing_key.algorithm();
        if algorithm.is_hmac() && !config.previous_verification_keys.is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "previous verification keys require asymmetric signing".to_string(),
            ));
        }
        if config.previous_verification_keys.len() > MAX_PREVIOUS_VERIFICATION_KEYS {
            return Err(AuthError::InvalidConfiguration(format!(
                "at most {MAX_PREVIOUS_VERIFICATION_KEYS} previous verification keys are allowed"
            )));
        }

        let mut jwk_entries = current.jwk.into_iter().collect::<Vec<_>>();
        let mut previous: Vec<ResolvedKey> = Vec::new();
        for configured in &config.previous_verification_keys {
            let previous_kid = configured.key_id();
            if previous_kid.trim().is_empty()
                || current.key_id.as_deref() == Some(previous_kid)
                || previous
                    .iter()
                    .any(|key| key.kid.as_deref() == Some(previous_kid))
            {
                return Err(AuthError::InvalidConfiguration(
                    "previous verification key ids must be non-empty and unique".to_string(),
                ));
            }
            let (key, jwk) = previous_key(configured)?;
            jwk_entries.push(jwk);
            previous.push(ResolvedKey::new(
                key,
                configured.algorithm(),
                Some(previous_kid.to_string()),
            )?);
        }
        let jwks = (!jwk_entries.is_empty()).then(|| json!({ "keys": jwk_entries }));

        let resolver = Arc::new(LocalJwtKeyResolver {
            signing_key_id: current.key_id.clone(),
            current: ResolvedKey::new(current.verification_key, algorithm, current.key_id)?,
            previous,
        });

        Ok(Self {
            signing_key: current.signing_key,
            resolver,
            jwks,
        })
    }

    /// Algorithm of the current signing key.
    pub(super) fn algorithm(&self) -> JwsAlgorithm {
        self.resolver.current.algorithm
    }

    /// Every algorithm a locally issued token may carry: the current signing
    /// algorithm and those of the previous verification keys.
    pub(super) fn verification_algorithms(&self) -> Vec<JwsAlgorithm> {
        self.resolver.algorithms()
    }

    pub(super) fn key_resolver(&self) -> Arc<dyn AccessTokenKeyResolver> {
        self.resolver.clone()
    }

    pub(super) fn jwks(&self) -> AuthResult<JsonValue> {
        self.jwks.clone().ok_or(AuthError::JwksUnsupported)
    }

    pub(super) fn encode_local_jwt<T>(&self, claims: &T) -> AuthResult<String>
    where
        T: Serialize,
    {
        let header = JwsEncodeHeader {
            kid: self.resolver.signing_key_id.as_deref(),
            x5t_s256: None,
        };
        crate::jws::encode(&header, claims, &self.signing_key)
            .map_err(|err| AuthError::TokenCreation(err.to_string()))
    }

    /// Selects the verification key for a locally issued token by header
    /// `kid`, requiring the header `alg` to match that key's algorithm.
    pub(super) fn key_for_token(&self, token: &str) -> AuthResult<ResolvedKey> {
        self.resolver.key_for_token(token)
    }
}

fn hmac_key(algorithm: JwsAlgorithm, secret: &str) -> AuthResult<CurrentKey> {
    match algorithm {
        JwsAlgorithm::Hs256 => crate::keys::validate_hs256_secret(secret)?,
        JwsAlgorithm::Hs384 => crate::keys::validate_hs384_secret(secret)?,
        _ => crate::keys::validate_hs512_secret(secret)?,
    }
    let invalid = || AuthError::InvalidConfiguration(format!("invalid {algorithm} secret"));
    let encoding_key = EncodingKey::from_secret(secret.as_bytes()).map_err(|_| invalid())?;
    Ok(CurrentKey {
        signing_key: JwsSigningKey::Classical {
            key: encoding_key,
            algorithm,
        },
        verification_key: VerificationKey::hmac_secret(secret.as_bytes())?,
        key_id: None,
        jwk: None,
    })
}

fn validate_key_id(algorithm: JwsAlgorithm, key_id: &str) -> AuthResult<()> {
    if key_id.trim().is_empty() {
        return Err(AuthError::InvalidConfiguration(format!(
            "{algorithm} key_id must not be empty"
        )));
    }
    Ok(())
}

fn current_key(signing: &JwtSigningConfig) -> AuthResult<CurrentKey> {
    match signing {
        JwtSigningConfig::Hs256 { secret } => hmac_key(JwsAlgorithm::Hs256, secret),
        JwtSigningConfig::Hs384 { secret } => hmac_key(JwsAlgorithm::Hs384, secret),
        JwtSigningConfig::Hs512 { secret } => hmac_key(JwsAlgorithm::Hs512, secret),
        JwtSigningConfig::Rs256 {
            private_key_pem,
            public_key_pem,
            key_id,
        } => {
            validate_key_id(JwsAlgorithm::Rs256, key_id)?;
            let encoding_key =
                EncodingKey::from_rsa_pem(private_key_pem.as_bytes()).map_err(|_| {
                    AuthError::InvalidConfiguration("invalid RS256 private key PEM".to_string())
                })?;
            let decoding_key =
                DecodingKey::from_rsa_pem(public_key_pem.as_bytes()).map_err(|_| {
                    AuthError::InvalidConfiguration("invalid RS256 public key PEM".to_string())
                })?;
            let jwk = rs256_jwk(&decoding_key, key_id)?;
            validate_rs256_key_pair(&encoding_key, &decoding_key)?;
            Ok(CurrentKey {
                signing_key: JwsSigningKey::Classical {
                    key: encoding_key,
                    algorithm: JwsAlgorithm::Rs256,
                },
                verification_key: VerificationKey::classical(decoding_key, JwsKeyFamily::Rsa),
                key_id: Some(key_id.clone()),
                jwk: Some(jwk),
            })
        }
        #[cfg(feature = "pqc")]
        JwtSigningConfig::MlDsa {
            parameter_set,
            seed,
            key_id,
        } => {
            validate_key_id(parameter_set.algorithm(), key_id)?;
            let signing_key = crate::jws::ml_dsa::MlDsaSigningKey::from_seed(*parameter_set, seed);
            let verifying_key = signing_key.verifying_key();
            let jwk = crate::jws::ml_dsa::public_jwk(key_id, &verifying_key);
            Ok(CurrentKey {
                signing_key: JwsSigningKey::MlDsa(signing_key),
                verification_key: VerificationKey::from_ml_dsa(verifying_key),
                key_id: Some(key_id.clone()),
                jwk: Some(jwk),
            })
        }
    }
}

/// Parses a verification-only previous key and its public JWK.
fn previous_key(configured: &JwtVerificationKey) -> AuthResult<(VerificationKey, JsonValue)> {
    let key_id = configured.key_id();
    if let Some(public_key_pem) = configured.public_key_pem() {
        let decoding_key = DecodingKey::from_rsa_pem(public_key_pem.as_bytes()).map_err(|_| {
            AuthError::InvalidConfiguration("invalid previous verification key PEM".to_string())
        })?;
        let jwk = rs256_jwk(&decoding_key, key_id)?;
        return Ok((
            VerificationKey::classical(decoding_key, JwsKeyFamily::Rsa),
            jwk,
        ));
    }
    #[cfg(feature = "pqc")]
    if let (Some(parameter_set), Some(public_key)) = (
        configured.algorithm().ml_dsa_parameter_set(),
        configured.ml_dsa_public_key(),
    ) {
        let verifying_key = crate::jws::ml_dsa::MlDsaVerifyingKey::decode(
            parameter_set,
            public_key,
        )
        .map_err(|_| {
            AuthError::InvalidConfiguration("invalid previous ML-DSA verification key".to_string())
        })?;
        let jwk = crate::jws::ml_dsa::public_jwk(key_id, &verifying_key);
        return Ok((VerificationKey::from_ml_dsa(verifying_key), jwk));
    }
    Err(AuthError::InvalidConfiguration(
        "unsupported previous verification key".to_string(),
    ))
}

fn validate_rs256_key_pair(
    encoding_key: &EncodingKey,
    decoding_key: &DecodingKey,
) -> AuthResult<()> {
    let probe = json!({
        "sub": "agql-auth-key-validation",
    });
    let token = encode(&Header::new(Algorithm::RS256), &probe, encoding_key).map_err(|_| {
        AuthError::InvalidConfiguration("invalid RS256 private key PEM".to_string())
    })?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;
    decode::<JsonValue>(&token, decoding_key, &validation).map_err(|_| {
        AuthError::InvalidConfiguration(
            "RS256 private and public keys do not form a valid key pair".to_string(),
        )
    })?;
    Ok(())
}

fn rs256_jwk(decoding_key: &DecodingKey, key_id: &str) -> AuthResult<JsonValue> {
    let invalid = || AuthError::InvalidConfiguration("invalid RS256 public key PEM".to_string());
    let jwk = jsonwebtoken::jwk::Jwk::from_decoding_key(decoding_key, Some(Algorithm::RS256))
        .map_err(|_| invalid())?;
    let jsonwebtoken::jwk::AlgorithmParameters::RSA(rsa) = jwk.algorithm else {
        return Err(invalid());
    };
    crate::keys::validate_rsa_modulus_b64(&rsa.n)?;
    Ok(json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": key_id,
        "n": rsa.n,
        "e": rsa.e,
    }))
}
