use std::fmt;
use std::sync::Arc;

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::Serialize;
use serde_json::{Value as JsonValue, json};

use crate::AuthResult;
use crate::config::{AuthConfig, JwtSigningConfig, MAX_PREVIOUS_VERIFICATION_KEYS};
use crate::errors::AuthError;
use crate::keys::{AccessTokenKeyResolver, ResolvedKey};

pub(super) struct LocalJwtKeyResolver {
    algorithm: Algorithm,
    signing_key_id: Option<String>,
    decoding_key: Arc<DecodingKey>,
    previous_decoding_keys: Vec<(String, Arc<DecodingKey>)>,
}

impl fmt::Debug for LocalJwtKeyResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalJwtKeyResolver")
            .field("algorithm", &self.algorithm)
            .field("signing_key_id", &self.signing_key_id)
            .field(
                "previous_key_ids",
                &self
                    .previous_decoding_keys
                    .iter()
                    .map(|(kid, _)| kid.as_str())
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl AccessTokenKeyResolver for LocalJwtKeyResolver {
    fn resolve(&self, kid: Option<&str>) -> AuthResult<ResolvedKey> {
        let Some(signing_kid) = &self.signing_key_id else {
            return Ok(ResolvedKey {
                decoding_key: Arc::clone(&self.decoding_key),
                algorithm: self.algorithm,
                kid: None,
            });
        };
        let kid = kid.ok_or(AuthError::InvalidAccessToken)?;
        if kid == signing_kid {
            return Ok(ResolvedKey {
                decoding_key: Arc::clone(&self.decoding_key),
                algorithm: self.algorithm,
                kid: Some(signing_kid.clone()),
            });
        }
        self.previous_decoding_keys
            .iter()
            .find(|(previous_kid, _)| previous_kid == kid)
            .map(|(previous_kid, key)| ResolvedKey {
                decoding_key: Arc::clone(key),
                algorithm: self.algorithm,
                kid: Some(previous_kid.clone()),
            })
            .ok_or(AuthError::InvalidAccessToken)
    }

    fn known_algorithms(&self) -> Option<Vec<Algorithm>> {
        Some(vec![self.algorithm])
    }
}

impl LocalJwtKeyResolver {
    fn decoding_key_for_token(&self, token: &str) -> AuthResult<Arc<DecodingKey>> {
        let header =
            jsonwebtoken::decode_header(token).map_err(|_| AuthError::InvalidAccessToken)?;
        if header.alg != self.algorithm {
            return Err(AuthError::InvalidAccessToken);
        }
        Ok(self.resolve(header.kid.as_deref())?.decoding_key)
    }
}

pub(crate) struct JwtKeyMaterial {
    encoding_key: EncodingKey,
    resolver: Arc<LocalJwtKeyResolver>,
    jwks: Option<JsonValue>,
}

impl JwtKeyMaterial {
    pub(crate) fn from_config(config: &AuthConfig) -> AuthResult<Self> {
        let mut previous_decoding_keys: Vec<(String, Arc<DecodingKey>)> = Vec::new();
        let (algorithm, encoding_key, decoding_key, signing_key_id, jwks) = match &config
            .jwt_signing
        {
            JwtSigningConfig::Hs256 { secret } => {
                crate::keys::validate_hs256_secret(secret)?;
                if !config.previous_verification_keys.is_empty() {
                    return Err(AuthError::InvalidConfiguration(
                        "previous verification keys require RS256 signing".to_string(),
                    ));
                }

                let encoding_key = EncodingKey::from_secret(secret.as_bytes()).map_err(|_| {
                    AuthError::InvalidConfiguration("invalid HS256 secret".to_string())
                })?;
                let decoding_key = DecodingKey::from_secret(secret.as_bytes()).map_err(|_| {
                    AuthError::InvalidConfiguration("invalid HS256 secret".to_string())
                })?;

                (
                    Algorithm::HS256,
                    encoding_key,
                    Arc::new(decoding_key),
                    None,
                    None,
                )
            }
            JwtSigningConfig::Rs256 {
                private_key_pem,
                public_key_pem,
                key_id,
            } => {
                if key_id.trim().is_empty() {
                    return Err(AuthError::InvalidConfiguration(
                        "RS256 key_id must not be empty".to_string(),
                    ));
                }

                let encoding_key =
                    EncodingKey::from_rsa_pem(private_key_pem.as_bytes()).map_err(|_| {
                        AuthError::InvalidConfiguration("invalid RS256 private key PEM".to_string())
                    })?;
                let decoding_key =
                    DecodingKey::from_rsa_pem(public_key_pem.as_bytes()).map_err(|_| {
                        AuthError::InvalidConfiguration("invalid RS256 public key PEM".to_string())
                    })?;
                let current_jwk = rs256_jwk(&decoding_key, key_id)?;
                validate_rs256_key_pair(&encoding_key, &decoding_key)?;
                if config.previous_verification_keys.len() > MAX_PREVIOUS_VERIFICATION_KEYS {
                    return Err(AuthError::InvalidConfiguration(format!(
                        "at most {MAX_PREVIOUS_VERIFICATION_KEYS} previous verification keys are allowed"
                    )));
                }
                let mut jwk_entries = vec![current_jwk];
                for previous in &config.previous_verification_keys {
                    let previous_kid = previous.key_id();
                    if previous_kid.trim().is_empty()
                        || previous_kid == key_id
                        || previous_decoding_keys
                            .iter()
                            .any(|(kid, _)| kid == previous_kid)
                    {
                        return Err(AuthError::InvalidConfiguration(
                            "previous verification key ids must be non-empty and unique"
                                .to_string(),
                        ));
                    }
                    let previous_key = DecodingKey::from_rsa_pem(
                        previous.public_key_pem().as_bytes(),
                    )
                    .map_err(|_| {
                        AuthError::InvalidConfiguration(
                            "invalid previous verification key PEM".to_string(),
                        )
                    })?;
                    jwk_entries.push(rs256_jwk(&previous_key, previous_kid)?);
                    previous_decoding_keys.push((previous_kid.to_string(), Arc::new(previous_key)));
                }
                let jwks = json!({ "keys": jwk_entries });

                (
                    Algorithm::RS256,
                    encoding_key,
                    Arc::new(decoding_key),
                    Some(key_id.clone()),
                    Some(jwks),
                )
            }
        };

        let resolver = Arc::new(LocalJwtKeyResolver {
            algorithm,
            signing_key_id,
            decoding_key,
            previous_decoding_keys,
        });

        Ok(Self {
            encoding_key,
            resolver,
            jwks,
        })
    }

    pub(super) fn algorithm(&self) -> Algorithm {
        self.resolver.algorithm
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
        let mut header = Header::new(self.resolver.algorithm);
        header.kid = self.resolver.signing_key_id.clone();
        encode(&header, claims, &self.encoding_key)
            .map_err(|err| AuthError::TokenCreation(err.to_string()))
    }

    pub(super) fn decoding_key_for_token(&self, token: &str) -> AuthResult<Arc<DecodingKey>> {
        self.resolver.decoding_key_for_token(token)
    }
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
