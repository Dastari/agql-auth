//! RFC 9964 ML-DSA (FIPS 204) for JOSE, behind the `pqc` feature.
//!
//! The RustCrypto `ml-dsa` crate is used through this module only, so the
//! backend can be replaced without changing the public API.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use getrandom::SysRng;
use jsonwebtoken::errors::{Error as JwtError, ErrorKind as JwtErrorKind};
use ml_dsa::{
    EncodedVerifyingKey, Keypair as _, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, Signature,
    SigningKey, VerifyingKey,
};
use serde::Serialize;
use serde_json::{Value as JsonValue, json};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize as _, Zeroizing};

use super::{JwsAlgorithm, JwsEncodeHeader, VerificationKey};
use crate::AuthResult;
use crate::errors::AuthError;

/// RFC 9964 JWK key type for ML-DSA keys.
pub(crate) const AKP_KEY_TYPE: &str = "AKP";

/// Length in bytes of an ML-DSA private key seed (the RFC 9964 `priv` value).
pub const ML_DSA_SEED_BYTES: usize = 32;

/// FIPS 204 ML-DSA parameter set.
///
/// `MlDsa65` is the recommended default; `MlDsa87` is the CNSA 2.0 level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlDsaParameterSet {
    /// ML-DSA-44 (NIST security category 2).
    MlDsa44,
    /// ML-DSA-65 (NIST security category 3).
    MlDsa65,
    /// ML-DSA-87 (NIST security category 5).
    MlDsa87,
}

impl MlDsaParameterSet {
    /// Returns the JWS algorithm for this parameter set.
    pub const fn algorithm(self) -> JwsAlgorithm {
        match self {
            Self::MlDsa44 => JwsAlgorithm::MlDsa44,
            Self::MlDsa65 => JwsAlgorithm::MlDsa65,
            Self::MlDsa87 => JwsAlgorithm::MlDsa87,
        }
    }

    /// Encoded public key length in bytes (FIPS 204 Table 2).
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Encoded signature length in bytes (FIPS 204 Table 2).
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }
}

impl fmt::Display for MlDsaParameterSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.algorithm().as_str())
    }
}

/// Unpadded base64url length of `bytes` raw bytes.
const fn base64url_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

fn invalid_key(message: &str) -> AuthError {
    AuthError::InvalidConfiguration(message.to_string())
}

/// Parsed ML-DSA public key with its precomputed verification state.
pub(crate) enum MlDsaVerifyingKey {
    MlDsa44(Box<VerifyingKey<MlDsa44>>),
    MlDsa65(Box<VerifyingKey<MlDsa65>>),
    MlDsa87(Box<VerifyingKey<MlDsa87>>),
}

fn decode_verifying_key<P: MlDsaParams>(bytes: &[u8]) -> Option<Box<VerifyingKey<P>>> {
    let encoded = EncodedVerifyingKey::<P>::try_from(bytes).ok()?;
    Some(Box::new(VerifyingKey::<P>::decode(&encoded)))
}

fn verify_with<P: MlDsaParams>(key: &VerifyingKey<P>, message: &[u8], signature: &[u8]) -> bool {
    let Ok(signature) = Signature::<P>::try_from(signature) else {
        return false;
    };
    // RFC 9964 Section 5: the ML-DSA context string is empty for JOSE.
    key.verify_with_context(message, &[], &signature)
}

impl MlDsaVerifyingKey {
    pub(crate) fn decode(parameter_set: MlDsaParameterSet, bytes: &[u8]) -> AuthResult<Self> {
        if bytes.len() != parameter_set.public_key_len() {
            return Err(invalid_key(
                "ML-DSA public key length does not match its parameter set",
            ));
        }
        let key = match parameter_set {
            MlDsaParameterSet::MlDsa44 => decode_verifying_key(bytes).map(Self::MlDsa44),
            MlDsaParameterSet::MlDsa65 => decode_verifying_key(bytes).map(Self::MlDsa65),
            MlDsaParameterSet::MlDsa87 => decode_verifying_key(bytes).map(Self::MlDsa87),
        };
        key.ok_or_else(|| invalid_key("invalid ML-DSA public key"))
    }

    pub(crate) fn parameter_set(&self) -> MlDsaParameterSet {
        match self {
            Self::MlDsa44(_) => MlDsaParameterSet::MlDsa44,
            Self::MlDsa65(_) => MlDsaParameterSet::MlDsa65,
            Self::MlDsa87(_) => MlDsaParameterSet::MlDsa87,
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            Self::MlDsa44(key) => key.encode().to_vec(),
            Self::MlDsa65(key) => key.encode().to_vec(),
            Self::MlDsa87(key) => key.encode().to_vec(),
        }
    }

    /// Verifies a raw signature over `message` with an empty context.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != self.parameter_set().signature_len() {
            return false;
        }
        match self {
            Self::MlDsa44(key) => verify_with(key, message, signature),
            Self::MlDsa65(key) => verify_with(key, message, signature),
            Self::MlDsa87(key) => verify_with(key, message, signature),
        }
    }
}

/// ML-DSA signing key derived from a 32-byte seed. The seed and expanded key
/// are zeroized on drop by the backend.
pub(crate) enum MlDsaSigningKey {
    MlDsa44(Box<SigningKey<MlDsa44>>),
    MlDsa65(Box<SigningKey<MlDsa65>>),
    MlDsa87(Box<SigningKey<MlDsa87>>),
}

fn signing_key_from_seed<P: MlDsaParams>(seed: &[u8; ML_DSA_SEED_BYTES]) -> Box<SigningKey<P>> {
    let mut seed = Seed::from(*seed);
    let key = Box::new(SigningKey::<P>::from_seed(&seed));
    seed.zeroize();
    key
}

/// Seed and, for the RFC 9881 `both` form, the encoded expanded key.
type Rfc9881PrivateKey<'a> = (Zeroizing<[u8; ML_DSA_SEED_BYTES]>, Option<&'a [u8]>);

/// Splits an RFC 9881 `ML-DSA-PrivateKey` CHOICE into its seed and, for the
/// `both` form, the expanded key.
fn parse_rfc9881_private_key(der: &[u8]) -> AuthResult<Rfc9881PrivateKey<'_>> {
    use pkcs8::der::asn1::OctetStringRef;
    use pkcs8::der::{Decode as _, Reader as _, SliceReader};

    let invalid = || invalid_key("ML-DSA PKCS#8 privateKey is not a valid RFC 9881 encoding");
    let mut seed = Zeroizing::new([0u8; ML_DSA_SEED_BYTES]);
    match der.first() {
        // seed [0] IMPLICIT OCTET STRING (SIZE (32))
        Some(0x80) => {
            let body = der
                .strip_prefix(&[0x80, ML_DSA_SEED_BYTES as u8])
                .filter(|body| body.len() == ML_DSA_SEED_BYTES)
                .ok_or_else(invalid)?;
            seed.copy_from_slice(body);
            Ok((seed, None))
        }
        // both SEQUENCE { seed OCTET STRING (SIZE (32)), expandedKey OCTET STRING }
        Some(0x30) => {
            let mut reader = SliceReader::new(der).map_err(|_| invalid())?;
            let (seed_bytes, expanded) = reader
                .sequence(|nested| {
                    let seed = <&OctetStringRef>::decode(nested)?;
                    let expanded = <&OctetStringRef>::decode(nested)?;
                    Ok::<_, pkcs8::der::Error>((seed.as_bytes(), expanded.as_bytes()))
                })
                .map_err(|_| invalid())?;
            reader.finish().map_err(|_| invalid())?;
            if seed_bytes.len() != ML_DSA_SEED_BYTES {
                return Err(invalid());
            }
            seed.copy_from_slice(seed_bytes);
            Ok((seed, Some(expanded)))
        }
        // expandedKey OCTET STRING
        Some(0x04) => Err(invalid_key(
            "ML-DSA PKCS#8 keys without a seed are not supported; re-export the key with its seed",
        )),
        _ => Err(invalid()),
    }
}

#[allow(deprecated)] // `to_expanded` is only used to check a supplied expanded key.
fn expanded_key_matches<P: MlDsaParams>(key: &SigningKey<P>, expanded: &[u8]) -> bool {
    use subtle::ConstantTimeEq as _;

    let mut derived = key.expanded_key().to_expanded();
    let matches = derived.len() == expanded.len() && bool::from(derived.as_slice().ct_eq(expanded));
    derived.as_mut_slice().zeroize();
    matches
}

fn sign_with<P: MlDsaParams>(key: &SigningKey<P>, message: &[u8]) -> Result<Vec<u8>, JwtError> {
    // Hedged (randomized) ML-DSA.Sign, the FIPS 204 default, with the empty
    // JOSE context string required by RFC 9964.
    key.expanded_key()
        .sign_randomized(message, &[], &mut SysRng)
        .map(|signature| signature.encode().to_vec())
        .map_err(|_| JwtError::from(JwtErrorKind::Signing("ML-DSA signing failed".to_string())))
}

impl MlDsaSigningKey {
    pub(crate) fn from_seed(
        parameter_set: MlDsaParameterSet,
        seed: &[u8; ML_DSA_SEED_BYTES],
    ) -> Self {
        match parameter_set {
            MlDsaParameterSet::MlDsa44 => Self::MlDsa44(signing_key_from_seed(seed)),
            MlDsaParameterSet::MlDsa65 => Self::MlDsa65(signing_key_from_seed(seed)),
            MlDsaParameterSet::MlDsa87 => Self::MlDsa87(signing_key_from_seed(seed)),
        }
    }

    pub(crate) fn parameter_set(&self) -> MlDsaParameterSet {
        match self {
            Self::MlDsa44(_) => MlDsaParameterSet::MlDsa44,
            Self::MlDsa65(_) => MlDsaParameterSet::MlDsa65,
            Self::MlDsa87(_) => MlDsaParameterSet::MlDsa87,
        }
    }

    pub(crate) fn verifying_key(&self) -> MlDsaVerifyingKey {
        match self {
            Self::MlDsa44(key) => MlDsaVerifyingKey::MlDsa44(Box::new(key.verifying_key())),
            Self::MlDsa65(key) => MlDsaVerifyingKey::MlDsa65(Box::new(key.verifying_key())),
            Self::MlDsa87(key) => MlDsaVerifyingKey::MlDsa87(Box::new(key.verifying_key())),
        }
    }

    /// Parses an RFC 9881 PKCS#8 PEM (`PRIVATE KEY`) for any parameter set.
    ///
    /// The algorithm OID selects the parameter set. Both the `seed` form and
    /// the `both` form (seed plus expanded key, the OpenSSL 3.5 default) are
    /// accepted; in the `both` form the expanded key must match the one
    /// derived from the seed. The expanded-key-only form is rejected because
    /// it carries no seed.
    pub(crate) fn from_pkcs8_pem(pem: &str) -> AuthResult<Self> {
        use pkcs8::spki::AssociatedAlgorithmIdentifier as _;

        let invalid =
            || invalid_key("ML-DSA private key PEM must be an RFC 9881 PKCS#8 `PRIVATE KEY`");
        let (label, document) = pkcs8::SecretDocument::from_pem(pem).map_err(|_| invalid())?;
        if label != "PRIVATE KEY" {
            return Err(invalid());
        }
        let info =
            pkcs8::PrivateKeyInfoRef::try_from(document.as_bytes()).map_err(|_| invalid())?;
        if info.algorithm.parameters.is_some() {
            return Err(invalid());
        }
        let oid = info.algorithm.oid;
        let parameter_set = if oid == MlDsa44::ALGORITHM_IDENTIFIER.oid {
            MlDsaParameterSet::MlDsa44
        } else if oid == MlDsa65::ALGORITHM_IDENTIFIER.oid {
            MlDsaParameterSet::MlDsa65
        } else if oid == MlDsa87::ALGORITHM_IDENTIFIER.oid {
            MlDsaParameterSet::MlDsa87
        } else {
            return Err(invalid_key(
                "PKCS#8 private key is not ML-DSA-44, ML-DSA-65, or ML-DSA-87",
            ));
        };

        let (seed, expanded) = parse_rfc9881_private_key(info.private_key.as_bytes())?;
        let key = Self::from_seed(parameter_set, &seed);
        if let Some(expanded) = expanded
            && !key.expanded_key_matches(expanded)
        {
            return Err(invalid_key(
                "ML-DSA PKCS#8 expandedKey does not match the key derived from its seed",
            ));
        }
        Ok(key)
    }

    fn expanded_key_matches(&self, expanded: &[u8]) -> bool {
        match self {
            Self::MlDsa44(key) => expanded_key_matches(key, expanded),
            Self::MlDsa65(key) => expanded_key_matches(key, expanded),
            Self::MlDsa87(key) => expanded_key_matches(key, expanded),
        }
    }

    /// Returns a copy of the 32-byte seed.
    pub(crate) fn seed(&self) -> Zeroizing<[u8; ML_DSA_SEED_BYTES]> {
        let mut out = Zeroizing::new([0u8; ML_DSA_SEED_BYTES]);
        let mut seed = match self {
            Self::MlDsa44(key) => key.to_seed(),
            Self::MlDsa65(key) => key.to_seed(),
            Self::MlDsa87(key) => key.to_seed(),
        };
        out.copy_from_slice(&seed);
        seed.zeroize();
        out
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JwtError> {
        match self {
            Self::MlDsa44(key) => sign_with(key, message),
            Self::MlDsa65(key) => sign_with(key, message),
            Self::MlDsa87(key) => sign_with(key, message),
        }
    }
}

impl fmt::Debug for MlDsaSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigningKey")
            .field("parameter_set", &self.parameter_set())
            .finish_non_exhaustive()
    }
}

/// Verifies the signature of an ML-DSA compact JWS whose header has already
/// been validated, and returns the decoded payload bytes.
///
/// The encoded and decoded signature lengths must match the key's parameter
/// set exactly; both checks run before any lattice arithmetic.
pub(crate) fn verify_compact(token: &str, key: &MlDsaVerifyingKey) -> Result<Vec<u8>, JwtError> {
    let invalid_token = || JwtError::from(JwtErrorKind::InvalidToken);
    let invalid_signature = || JwtError::from(JwtErrorKind::InvalidSignature);
    let (header_b64, payload_b64, signature_b64) = super::split_compact(token)?;
    let parameter_set = key.parameter_set();
    if signature_b64.len() != base64url_len(parameter_set.signature_len()) {
        return Err(invalid_signature());
    }
    let signature = URL_SAFE_NO_PAD
        .decode(signature_b64)
        .map_err(|_| invalid_signature())?;
    // The JWS signing input is ASCII(BASE64URL(header) || '.' || BASE64URL(payload)).
    let signing_input = &token[..header_b64.len() + 1 + payload_b64.len()];
    if !key.verify(signing_input.as_bytes(), &signature) {
        return Err(invalid_signature());
    }
    URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| invalid_token())
}

#[derive(Serialize)]
struct MlDsaProtectedHeader<'a> {
    typ: &'static str,
    alg: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
    #[serde(rename = "x5t#S256", skip_serializing_if = "Option::is_none")]
    x5t_s256: Option<&'a str>,
}

/// Signs `claims` as an RFC 9964 compact JWS.
pub(crate) fn sign_compact<T: Serialize>(
    header: &JwsEncodeHeader<'_>,
    claims: &T,
    key: &MlDsaSigningKey,
) -> Result<String, JwtError> {
    let protected = MlDsaProtectedHeader {
        typ: "JWT",
        alg: key.parameter_set().algorithm().as_str(),
        kid: header.kid,
        x5t_s256: header.x5t_s256,
    };
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected)?);
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
    let signature_len = base64url_len(key.parameter_set().signature_len());
    let mut token = String::with_capacity(header_b64.len() + payload_b64.len() + signature_len + 2);
    token.push_str(&header_b64);
    token.push('.');
    token.push_str(&payload_b64);
    let signature = key.sign(token.as_bytes())?;
    token.push('.');
    token.push_str(&URL_SAFE_NO_PAD.encode(signature));
    Ok(token)
}

/// Returns the RFC 9964 public JWK (`kty: "AKP"`) for a signing key id.
pub(crate) fn public_jwk(key_id: &str, key: &MlDsaVerifyingKey) -> JsonValue {
    json!({
        "kty": AKP_KEY_TYPE,
        "use": "sig",
        "alg": key.parameter_set().algorithm().as_str(),
        "kid": key_id,
        "pub": URL_SAFE_NO_PAD.encode(key.encode()),
    })
}

/// RFC 9964 private JWK (`kty: "AKP"` with the seed in `priv`) as JSON text.
/// The returned string holds secret material and is zeroized on drop.
pub(crate) fn private_jwk_json(key_id: &str, key: &MlDsaSigningKey) -> Zeroizing<String> {
    let seed = key.seed();
    let encoded_seed = Zeroizing::new(URL_SAFE_NO_PAD.encode(seed.as_ref()));
    let public_key = URL_SAFE_NO_PAD.encode(key.verifying_key().encode());
    let kid = JsonValue::String(key_id.to_string()).to_string();
    Zeroizing::new(format!(
        r#"{{"kty":"{AKP_KEY_TYPE}","alg":"{}","kid":{kid},"pub":"{public_key}","priv":"{}"}}"#,
        key.parameter_set().algorithm().as_str(),
        encoded_seed.as_str(),
    ))
}

/// RFC 7638 JWK thumbprint (SHA-256, base64url) over the RFC 9964 required
/// members `alg`, `kty` and `pub`.
pub(crate) fn jwk_thumbprint(key: &MlDsaVerifyingKey) -> String {
    let canonical = format!(
        r#"{{"alg":"{}","kty":"{}","pub":"{}"}}"#,
        key.parameter_set().algorithm().as_str(),
        AKP_KEY_TYPE,
        URL_SAFE_NO_PAD.encode(key.encode()),
    );
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// Builds a verification key from the `pub` member of an RFC 9964 public JWK.
pub(crate) fn verification_key_from_akp(
    parameter_set: MlDsaParameterSet,
    public_key_b64: &str,
) -> AuthResult<VerificationKey> {
    if public_key_b64.len() != base64url_len(parameter_set.public_key_len()) {
        return Err(invalid_key(
            "ML-DSA public key length does not match its parameter set",
        ));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(public_key_b64)
        .map_err(|_| invalid_key("invalid ML-DSA public key encoding"))?;
    VerificationKey::ml_dsa(parameter_set, &bytes)
}

/// A private ML-DSA key loaded from an RFC 9964 JWK.
pub(crate) struct MlDsaPrivateJwk {
    pub(crate) parameter_set: MlDsaParameterSet,
    pub(crate) seed: Zeroizing<[u8; ML_DSA_SEED_BYTES]>,
    pub(crate) key_id: String,
}

/// Parses an RFC 9964 private JWK (`kty: "AKP"`, ML-DSA `alg`, 32-byte seed
/// in `priv`). When `pub` is present it must match the key derived from the
/// seed. A missing `kid` defaults to the RFC 7638 thumbprint.
pub(crate) fn parse_private_jwk(jwk_json: &str) -> AuthResult<MlDsaPrivateJwk> {
    let invalid = || invalid_key("invalid ML-DSA private JWK");
    let mut jwk: serde_json::Map<String, JsonValue> =
        serde_json::from_str(jwk_json).map_err(|_| invalid())?;
    // Move the seed out of the map so its only copy is zeroized on drop.
    let encoded_seed = match jwk.remove("priv") {
        Some(JsonValue::String(seed)) => Zeroizing::new(seed),
        _ => return Err(invalid()),
    };
    let text = |name: &str| {
        jwk.get(name)
            .map(|value| value.as_str().ok_or_else(invalid))
    };
    if text("kty").transpose()? != Some(AKP_KEY_TYPE) {
        return Err(invalid());
    }
    let algorithm = text("alg")
        .transpose()?
        .and_then(|alg| alg.parse::<JwsAlgorithm>().ok())
        .and_then(JwsAlgorithm::ml_dsa_parameter_set)
        .ok_or_else(invalid)?;
    let decoded_seed = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(encoded_seed.as_bytes())
            .map_err(|_| invalid())?,
    );
    let mut seed = Zeroizing::new([0u8; ML_DSA_SEED_BYTES]);
    if decoded_seed.len() != ML_DSA_SEED_BYTES {
        // RFC 9964 Section 7.3: `priv` is the 32-byte seed, never the
        // expanded private key.
        return Err(invalid_key(
            "ML-DSA private JWK priv must be a 32-byte seed",
        ));
    }
    seed.copy_from_slice(&decoded_seed);
    let verifying_key = MlDsaSigningKey::from_seed(algorithm, &seed).verifying_key();
    if let Some(public_key) = text("pub").transpose()?
        && public_key != URL_SAFE_NO_PAD.encode(verifying_key.encode())
    {
        return Err(invalid_key(
            "ML-DSA private JWK pub does not match its priv seed",
        ));
    }
    let key_id = match text("kid").transpose()? {
        Some(kid) if kid.trim().is_empty() => return Err(invalid()),
        Some(kid) => kid.to_string(),
        None => jwk_thumbprint(&verifying_key),
    };
    Ok(MlDsaPrivateJwk {
        parameter_set: algorithm,
        seed,
        key_id,
    })
}
