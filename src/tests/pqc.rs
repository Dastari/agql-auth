//! RFC 9964 ML-DSA integration tests (`pqc` feature).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value as JsonValue, json};
use time::OffsetDateTime;

use super::jwt_signing::{
    RSA_PRIVATE_KEY_A, RSA_PRIVATE_KEY_B, RSA_PUBLIC_KEY_A, RSA_PUBLIC_KEY_B,
};
use super::{MemoryRefreshTokenStore, MemoryUserStore, metadata};
use crate::jws::ml_dsa::{self as backend, MlDsaSigningKey};
use crate::jws::{JwsEncodeHeader, JwsSigningKey};
use crate::*;

type Service = AuthService<MemoryUserStore, MemoryRefreshTokenStore>;

const PARAMETER_SETS: [(MlDsaParameterSet, &str); 3] = [
    (MlDsaParameterSet::MlDsa44, "44"),
    (MlDsaParameterSet::MlDsa65, "65"),
    (MlDsaParameterSet::MlDsa87, "87"),
];

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/testdata/ml-dsa/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// Raw FIPS 204 public key from an OpenSSL SubjectPublicKeyInfo PEM; the key
/// is the trailing `len` bytes of the BIT STRING.
fn spki_public_key(pem: &str, len: usize) -> Vec<u8> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = STANDARD.decode(body).unwrap();
    der[der.len() - len..].to_vec()
}

fn pem(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

fn pem_der(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    STANDARD.decode(body).unwrap()
}

fn seed(byte: u8) -> [u8; ML_DSA_SEED_BYTES] {
    [byte; ML_DSA_SEED_BYTES]
}

fn ml_dsa_signing(parameter_set: MlDsaParameterSet, byte: u8, kid: &str) -> JwtSigningConfig {
    JwtSigningConfig::MlDsa {
        parameter_set,
        seed: seed(byte),
        key_id: kid.to_string(),
    }
}

fn service(config: AuthConfig) -> Service {
    AuthService::new(
        config,
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .unwrap()
}

async fn access_token(auth: &Service) -> String {
    auth.issue_session(
        SessionIssueRequest::new("user-1", AuthMethod::Password).with_client_metadata(metadata()),
    )
    .await
    .unwrap()
    .access_token
    .clone()
}

fn header_of(token: &str) -> JsonValue {
    let segment = token.split('.').next().unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).unwrap()).unwrap()
}

fn jwks_validator(jwks: &JsonValue) -> AccessTokenValidator {
    AccessTokenValidator::builder()
        .issuer("agql-auth")
        .audience("agql-auth-clients")
        .jwks_json(jwks.to_string())
        .build()
        .unwrap()
}

// ---------------------------------------------------------------------------
// Local issuance, validation and JWKS
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ml_dsa_issuer_signs_validates_and_publishes_akp_jwks() {
    for (parameter_set, level) in PARAMETER_SETS {
        let kid = format!("ml-dsa-{level}-1");
        let auth = service(AuthConfig::from_jwt_signing(ml_dsa_signing(
            parameter_set,
            7,
            &kid,
        )));
        let token = access_token(&auth).await;

        let header = header_of(&token);
        assert_eq!(header["alg"], json!(format!("ML-DSA-{level}")));
        assert_eq!(header["kid"], json!(kid));
        assert_eq!(header["typ"], json!("JWT"));
        let signature = token.rsplit('.').next().unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.decode(signature).unwrap().len(),
            parameter_set.signature_len()
        );

        assert_eq!(
            auth.authenticate_access_token(&token).unwrap().user_id,
            "user-1"
        );

        let jwks = auth.jwks().unwrap();
        let keys = jwks["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1);
        let jwk = &keys[0];
        assert_eq!(jwk["kty"], json!("AKP"));
        assert_eq!(jwk["alg"], json!(format!("ML-DSA-{level}")));
        assert_eq!(jwk["use"], json!("sig"));
        assert_eq!(jwk["kid"], json!(kid));
        assert!(jwk.get("priv").is_none());
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(jwk["pub"].as_str().unwrap())
                .unwrap()
                .len(),
            parameter_set.public_key_len()
        );

        // A store-free resource server validates from the published JWKS and
        // from a single static key.
        assert_eq!(
            jwks_validator(&jwks)
                .authenticate_access_token(&token)
                .unwrap()
                .user_id,
            "user-1"
        );
        let resolved = ResolvedKey::from_jwk_json(&jwk.to_string()).unwrap();
        assert_eq!(resolved.algorithm, parameter_set.algorithm());
        let static_validator = AccessTokenValidator::builder()
            .issuer("agql-auth")
            .audience("agql-auth-clients")
            .key_resolver(Arc::new(StaticVerificationKey::new(resolved)))
            .build()
            .unwrap();
        assert_eq!(
            static_validator
                .authenticate_access_token(&token)
                .unwrap()
                .user_id,
            "user-1"
        );

        // A tampered payload fails.
        let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
        let mut claims: JsonValue =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&parts[1]).unwrap()).unwrap();
        claims["sub"] = json!("user-2");
        parts[1] = URL_SAFE_NO_PAD.encode(claims.to_string());
        let tampered = parts.join(".");
        assert!(matches!(
            auth.authenticate_access_token(&tampered),
            Err(AuthError::InvalidAccessToken)
        ));
    }
}

#[test]
fn ml_dsa_signing_is_hedged() {
    // Hedged signing: the same signing input yields different signatures.
    let key = MlDsaSigningKey::from_seed(MlDsaParameterSet::MlDsa65, &seed(1));
    assert_ne!(
        key.sign(b"same input").unwrap(),
        key.sign(b"same input").unwrap()
    );
}

#[tokio::test]
async fn hs384_and_hs512_issuers_sign_with_their_algorithm() {
    let hs384 = "h".repeat(48);
    let hs512 = "h".repeat(64);
    for (signing, alg) in [
        (
            JwtSigningConfig::Hs384 {
                secret: hs384.clone(),
            },
            "HS384",
        ),
        (
            JwtSigningConfig::Hs512 {
                secret: hs512.clone(),
            },
            "HS512",
        ),
    ] {
        let auth = service(AuthConfig::from_jwt_signing(signing));
        let token = access_token(&auth).await;
        assert_eq!(header_of(&token)["alg"], json!(alg));
        auth.authenticate_access_token(&token).unwrap();
        assert!(matches!(auth.jwks(), Err(AuthError::JwksUnsupported)));
    }

    let validator = AccessTokenValidator::builder()
        .issuer("agql-auth")
        .audience("agql-auth-clients")
        .hs512_secret(hs512.clone())
        .accept_hmac(true)
        .build()
        .unwrap();
    let auth = service(AuthConfig::from_jwt_signing(JwtSigningConfig::Hs512 {
        secret: hs512,
    }));
    validator
        .authenticate_access_token(&access_token(&auth).await)
        .unwrap();

    // Short secrets are refused per algorithm.
    let error = AuthService::new(
        AuthConfig::from_jwt_signing(JwtSigningConfig::Hs384 {
            secret: "h".repeat(47),
        }),
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .err()
    .unwrap();
    assert!(matches!(error, AuthError::InvalidConfiguration(_)));
}

// ---------------------------------------------------------------------------
// Cross-algorithm rotation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rs256_to_ml_dsa_rotation_keeps_outstanding_rs256_tokens_valid() {
    let old_config = AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "rsa-1");
    let previous = old_config.jwt_signing.verification_key().unwrap();
    let old = service(old_config);
    let old_token = access_token(&old).await;

    assert_eq!(previous.algorithm(), JwsAlgorithm::Rs256);
    let new = service(
        AuthConfig::from_jwt_signing(ml_dsa_signing(MlDsaParameterSet::MlDsa65, 3, "ml-dsa-1"))
            .with_previous_verification_keys([previous]),
    );
    let new_token = access_token(&new).await;
    assert_eq!(header_of(&new_token)["alg"], json!("ML-DSA-65"));

    assert_eq!(
        new.authenticate_access_token(&old_token).unwrap().user_id,
        "user-1"
    );
    assert_eq!(
        new.authenticate_access_token(&new_token).unwrap().user_id,
        "user-1"
    );

    let jwks = new.jwks().unwrap();
    let kinds: Vec<(&str, &str)> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| (key["kty"].as_str().unwrap(), key["kid"].as_str().unwrap()))
        .collect();
    assert_eq!(kinds, [("AKP", "ml-dsa-1"), ("RSA", "rsa-1")]);

    let validator = jwks_validator(&jwks);
    validator.authenticate_access_token(&old_token).unwrap();
    validator.authenticate_access_token(&new_token).unwrap();

    // A token claiming the RS256 kid but ML-DSA alg (and the reverse) fails:
    // each kid verifies only its own algorithm.
    let ml_dsa_key = MlDsaSigningKey::from_seed(MlDsaParameterSet::MlDsa65, &seed(3));
    let forged = crate::jws::encode(
        &JwsEncodeHeader {
            kid: Some("rsa-1"),
            x5t_s256: None,
        },
        &serde_json::from_slice::<JsonValue>(
            &URL_SAFE_NO_PAD
                .decode(new_token.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap(),
        &JwsSigningKey::MlDsa(ml_dsa_key),
    )
    .unwrap();
    assert!(matches!(
        new.authenticate_access_token(&forged),
        Err(AuthError::InvalidAccessToken)
    ));
    assert!(matches!(
        validator.authenticate_access_token(&forged),
        Err(AuthError::InvalidAccessToken)
    ));
}

#[tokio::test]
async fn ml_dsa_to_rs256_rollback_keeps_outstanding_ml_dsa_tokens_valid() {
    let signing = ml_dsa_signing(MlDsaParameterSet::MlDsa87, 9, "ml-dsa-87");
    let previous = signing.verification_key().unwrap();
    let old = service(AuthConfig::from_jwt_signing(signing));
    let old_token = access_token(&old).await;

    let new = service(
        AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_B, RSA_PUBLIC_KEY_B, "rsa-2")
            .with_previous_verification_keys([
                previous,
                JwtVerificationKey::rs256_pem("rsa-1", RSA_PUBLIC_KEY_A),
            ]),
    );
    let new_token = access_token(&new).await;
    assert_eq!(header_of(&new_token)["alg"], json!("RS256"));
    new.authenticate_access_token(&old_token).unwrap();
    new.authenticate_access_token(&new_token).unwrap();

    let validator = jwks_validator(&new.jwks().unwrap());
    validator.authenticate_access_token(&old_token).unwrap();
    validator.authenticate_access_token(&new_token).unwrap();
}

#[test]
fn previous_ml_dsa_keys_are_validated_at_startup() {
    let build = |previous: JwtVerificationKey| {
        AuthService::new(
            AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "rsa-1")
                .with_previous_verification_keys([previous]),
            Arc::new(MemoryUserStore::default()),
            Arc::new(MemoryRefreshTokenStore::default()),
        )
        .err()
    };
    // Wrong length for the parameter set.
    assert!(matches!(
        build(JwtVerificationKey::ml_dsa(
            "old",
            MlDsaParameterSet::MlDsa65,
            vec![0u8; MlDsaParameterSet::MlDsa44.public_key_len()],
        )),
        Some(AuthError::InvalidConfiguration(_))
    ));
    // Duplicate of the current kid.
    let duplicate = ml_dsa_signing(MlDsaParameterSet::MlDsa44, 1, "rsa-1")
        .verification_key()
        .unwrap();
    assert!(matches!(
        build(duplicate),
        Some(AuthError::InvalidConfiguration(_))
    ));
    // HMAC signers cannot carry previous keys.
    let error = AuthService::new(
        AuthConfig::from_jwt_signing(JwtSigningConfig::Hs512 {
            secret: "h".repeat(64),
        })
        .with_previous_verification_keys([ml_dsa_signing(
            MlDsaParameterSet::MlDsa44,
            1,
            "old",
        )
        .verification_key()
        .unwrap()]),
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .err()
    .unwrap();
    assert!(matches!(error, AuthError::InvalidConfiguration(_)));
}

// ---------------------------------------------------------------------------
// Key material formats
// ---------------------------------------------------------------------------

#[test]
fn generated_keys_round_trip_through_private_jwk() {
    let generated =
        JwtSigningConfig::generate_ml_dsa(MlDsaParameterSet::MlDsa65, "generated-1").unwrap();
    let other =
        JwtSigningConfig::generate_ml_dsa(MlDsaParameterSet::MlDsa65, "generated-1").unwrap();
    assert_ne!(
        generated.verification_key().unwrap(),
        other.verification_key().unwrap()
    );
    assert!(JwtSigningConfig::generate_ml_dsa(MlDsaParameterSet::MlDsa65, " ").is_err());

    let jwk = generated.ml_dsa_private_jwk().unwrap();
    let parsed: JsonValue = serde_json::from_str(&jwk).unwrap();
    assert_eq!(parsed["kty"], json!("AKP"));
    assert_eq!(parsed["kid"], json!("generated-1"));
    let loaded = JwtSigningConfig::ml_dsa_from_private_jwk(&jwk).unwrap();
    assert_eq!(loaded.verification_key(), generated.verification_key());
    assert!(format!("{loaded:?}").contains("[redacted]"));
    assert!(!format!("{loaded:?}").contains(parsed["priv"].as_str().unwrap()));

    assert!(
        JwtSigningConfig::Hs512 {
            secret: "h".repeat(64)
        }
        .ml_dsa_private_jwk()
        .is_none()
    );
}

#[test]
fn openssl_pkcs8_seed_and_both_forms_load_and_agree() {
    for (parameter_set, level) in PARAMETER_SETS {
        let seed_form = fixture(&format!("openssl-ml-dsa-{level}-seed.pem"));
        let both_form = fixture(&format!("openssl-ml-dsa-{level}-both.pem"));
        let public = spki_public_key(
            &fixture(&format!("openssl-ml-dsa-{level}.pub.pem")),
            parameter_set.public_key_len(),
        );

        let from_seed = JwtSigningConfig::ml_dsa_from_pkcs8_pem(&seed_form, "k").unwrap();
        let from_both = JwtSigningConfig::ml_dsa_from_pkcs8_pem(&both_form, "k").unwrap();
        assert_eq!(from_seed.algorithm(), parameter_set.algorithm());
        let expected = JwtVerificationKey::ml_dsa("k", parameter_set, public.clone());
        assert_eq!(from_seed.verification_key().unwrap(), expected);
        assert_eq!(from_both.verification_key().unwrap(), expected);
    }
}

#[test]
fn openssl_signed_ml_dsa_jws_verifies() {
    for (parameter_set, level) in PARAMETER_SETS {
        let public = spki_public_key(
            &fixture(&format!("openssl-ml-dsa-{level}.pub.pem")),
            parameter_set.public_key_len(),
        );
        let token = fixture(&format!("openssl-ml-dsa-{level}.jws"));
        let token = token.trim();
        let key = VerificationKey::ml_dsa(parameter_set, &public).unwrap();
        let header = crate::jws::decode_header(token).unwrap();
        assert_eq!(header.alg, parameter_set.algorithm());
        let mut validation = crate::jws::JwtValidation::new(parameter_set.algorithm());
        validation.claims.required_spec_claims.clear();
        validation.claims.validate_exp = false;
        let claims: JsonValue = crate::jws::decode(token, &key, &validation).unwrap();
        assert_eq!(claims["sub"], json!("openssl-interop"));

        // The other parameter sets' keys refuse it.
        for (other, _) in PARAMETER_SETS {
            if other != parameter_set {
                let wrong =
                    VerificationKey::ml_dsa(other, &vec![0u8; other.public_key_len()]).unwrap();
                assert!(crate::jws::decode::<JsonValue>(token, &wrong, &validation).is_err());
            }
        }
    }
}

#[test]
fn pkcs8_parsing_fails_closed() {
    let invalid = |pem: &str| {
        matches!(
            JwtSigningConfig::ml_dsa_from_pkcs8_pem(pem, "k"),
            Err(AuthError::InvalidConfiguration(_))
        )
    };

    // Expanded-key-only form carries no seed.
    assert!(invalid(&fixture("openssl-ml-dsa-65-expanded-only.pem")));
    // RSA keys and other labels.
    assert!(invalid(RSA_PRIVATE_KEY_A));
    assert!(invalid(&fixture("openssl-ml-dsa-65.pub.pem")));
    assert!(invalid("not a pem"));

    // `both` form whose expanded key does not match the seed.
    let mut der = pem_der(&fixture("openssl-ml-dsa-65-both.pem"));
    let last = der.len() - 1;
    der[last] ^= 0x01;
    assert!(invalid(&pem("PRIVATE KEY", &der)));

    // Seed form relabelled, or with a truncated seed.
    let seed_der = pem_der(&fixture("openssl-ml-dsa-65-seed.pem"));
    assert!(invalid(&pem("ENCRYPTED PRIVATE KEY", &seed_der)));
    let mut truncated = seed_der.clone();
    // SEQUENCE length, OCTET STRING length, [0] length each shrink by one.
    truncated[1] -= 1;
    truncated[17] -= 1;
    truncated[19] -= 1;
    truncated.pop();
    assert!(invalid(&pem("PRIVATE KEY", &truncated)));

    // The ClientJwtSigner path enforces the selected parameter set.
    #[cfg(any(feature = "oidc", feature = "oauth2"))]
    {
        let claims = ClientJwtClaims::new("client", "client").with_audience("https://as.test");
        assert!(
            ClientJwtSigner::from_pem(
                ClientJwtAlgorithm::MlDsa44,
                fixture("openssl-ml-dsa-65-seed.pem").as_bytes(),
                claims,
            )
            .is_err()
        );
    }
}

// ---------------------------------------------------------------------------
// StaticJwksKeySet AKP parsing
// ---------------------------------------------------------------------------

fn akp_jwk(parameter_set: MlDsaParameterSet, kid: &str) -> JsonValue {
    let key = MlDsaSigningKey::from_seed(parameter_set, &seed(4));
    backend::public_jwk(kid, &key.verifying_key())
}

#[test]
fn static_jwks_parses_akp_keys_and_fails_closed_on_malformed_ones() {
    let rsa = service(AuthConfig::with_rs256_pem(
        RSA_PRIVATE_KEY_A,
        RSA_PUBLIC_KEY_A,
        "rsa-1",
    ))
    .jwks()
    .unwrap()["keys"][0]
        .clone();
    let akp = akp_jwk(MlDsaParameterSet::MlDsa44, "akp-1");
    let set = StaticJwksKeySet::from_jwks_json(
        &json!({ "keys": [rsa.clone(), akp.clone()] }).to_string(),
    )
    .unwrap();
    assert_eq!(
        set.resolve(Some("akp-1")).unwrap().algorithm,
        JwsAlgorithm::MlDsa44
    );
    let mut known = set.known_algorithms().unwrap();
    known.sort_by_key(|alg| alg.as_str());
    assert_eq!(known, [JwsAlgorithm::MlDsa44, JwsAlgorithm::Rs256]);

    let rejects = |key: JsonValue| {
        StaticJwksKeySet::from_jwks_json(&json!({ "keys": [rsa.clone(), key] }).to_string())
            .is_err()
    };
    // Private material.
    let mut with_priv = akp.clone();
    with_priv["priv"] = json!(URL_SAFE_NO_PAD.encode([0u8; 32]));
    assert!(rejects(with_priv));
    // Public key length for another parameter set.
    let mut wrong_length = akp.clone();
    wrong_length["alg"] = json!("ML-DSA-65");
    assert!(rejects(wrong_length));
    // Missing or non-base64url `pub`.
    let mut missing = akp.clone();
    missing.as_object_mut().unwrap().remove("pub");
    assert!(rejects(missing));
    let mut not_base64 = akp.clone();
    let length = not_base64["pub"].as_str().unwrap().len();
    not_base64["pub"] = json!("*".repeat(length));
    assert!(rejects(not_base64));
    // Non-string `alg`.
    let mut numeric_alg = akp.clone();
    numeric_alg["alg"] = json!(65);
    assert!(rejects(numeric_alg));
    // HMAC `alg` on an AKP key.
    let mut hmac_alg = akp.clone();
    hmac_alg["alg"] = json!("HS256");
    assert!(rejects(hmac_alg));

    // Unknown AKP algorithms (for example SLH-DSA) are still skipped.
    let mut unknown = akp.clone();
    unknown["alg"] = json!("SLH-DSA-SHA2-128s");
    assert!(!rejects(unknown));
}

// ---------------------------------------------------------------------------
// Client assertions
// ---------------------------------------------------------------------------

#[cfg(any(feature = "oidc", feature = "oauth2"))]
#[test]
fn client_jwt_signer_signs_ml_dsa_assertions_from_jwk_and_pkcs8() {
    let now = OffsetDateTime::now_utc();
    let claims = || {
        ClientJwtClaims::new("client-id", "client-id")
            .with_key_id("client-key")
            .with_audience("https://as.test/token")
            .with_lifetime(time::Duration::minutes(2))
    };
    let jwk = ml_dsa_signing(MlDsaParameterSet::MlDsa65, 5, "ignored")
        .ml_dsa_private_jwk()
        .unwrap();
    let from_jwk = ClientJwtSigner::from_ml_dsa_private_jwk(&jwk, claims()).unwrap();
    assert_eq!(from_jwk.algorithm(), ClientJwtAlgorithm::MlDsa65);
    assert_eq!(from_jwk.algorithm().jws_algorithm(), JwsAlgorithm::MlDsa65);
    assert!(!format!("{from_jwk:?}").contains("priv"));

    let from_pem = ClientJwtSigner::from_pem(
        ClientJwtAlgorithm::MlDsa87,
        fixture("openssl-ml-dsa-87-both.pem").as_bytes(),
        claims(),
    )
    .unwrap();

    for (signer, verifier) in [
        (
            &from_jwk,
            VerificationKey::ml_dsa(
                MlDsaParameterSet::MlDsa65,
                &MlDsaSigningKey::from_seed(MlDsaParameterSet::MlDsa65, &seed(5))
                    .verifying_key()
                    .encode(),
            )
            .unwrap(),
        ),
        (
            &from_pem,
            VerificationKey::ml_dsa(
                MlDsaParameterSet::MlDsa87,
                &spki_public_key(
                    &fixture("openssl-ml-dsa-87.pub.pem"),
                    MlDsaParameterSet::MlDsa87.public_key_len(),
                ),
            )
            .unwrap(),
        ),
    ] {
        let assertion = signer.sign(now, "unused", true).unwrap();
        let header = header_of(&assertion);
        assert_eq!(header["kid"], json!("client-key"));
        assert_eq!(
            header["alg"],
            json!(signer.algorithm().jws_algorithm().as_str())
        );
        let mut validation = crate::jws::JwtValidation::new(signer.algorithm().jws_algorithm());
        validation.claims.set_audience(&["https://as.test/token"]);
        validation.claims.set_issuer(&["client-id"]);
        let payload: JsonValue = crate::jws::decode(&assertion, &verifier, &validation).unwrap();
        assert_eq!(payload["sub"], json!("client-id"));
        assert!(payload["jti"].is_string());
    }

    // The serde name matches RFC 9964.
    assert_eq!(
        serde_json::to_value(ClientJwtAlgorithm::MlDsa44).unwrap(),
        json!("ML-DSA-44")
    );
}

// ---------------------------------------------------------------------------
// Role-scope catalogues
// ---------------------------------------------------------------------------

#[test]
fn role_scope_catalogue_verifies_with_an_ml_dsa_key_resolver() {
    let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
    let catalogue = RoleScopeCatalogue::new(
        "revision-1",
        [RoleScopeDefinition::new("inventory.read")],
        [RoleScopeGrant::new(
            "support",
            "Support",
            ["inventory.read"],
        )],
    );
    let claims = RoleScopeCatalogueClaims::new(
        catalogue.clone(),
        "https://issuer.test",
        "resource-servers",
        now.unix_timestamp(),
        now.unix_timestamp() + 300,
    );
    let signing = MlDsaSigningKey::from_seed(MlDsaParameterSet::MlDsa65, &seed(6));
    let jwk = backend::public_jwk("cat-ml-dsa", &signing.verifying_key());
    let signature = crate::jws::encode(
        &JwsEncodeHeader {
            kid: Some("cat-ml-dsa"),
            x5t_s256: None,
        },
        &claims,
        &JwsSigningKey::MlDsa(signing),
    )
    .unwrap();
    let envelope = SignedRoleScopeCatalogue::new(catalogue.clone(), signature);
    let options = RoleScopeCatalogueValidationOptions::default()
        .with_maximum_lifetime_seconds(600)
        .with_clock_skew_leeway_seconds(5);

    let resolver = StaticJwksKeySet::from_jwks_json(&json!({ "keys": [jwk] }).to_string()).unwrap();
    let verified = envelope
        .verify_with_key_resolver(
            &resolver,
            "https://issuer.test",
            "resource-servers",
            now,
            options,
        )
        .unwrap();
    assert_eq!(verified.catalogue(), &catalogue);

    // A different ML-DSA key with the same kid fails.
    let other = MlDsaSigningKey::from_seed(MlDsaParameterSet::MlDsa65, &seed(7));
    let other_jwk = backend::public_jwk("cat-ml-dsa", &other.verifying_key());
    let other_resolver =
        StaticJwksKeySet::from_jwks_json(&json!({ "keys": [other_jwk] }).to_string()).unwrap();
    assert!(
        envelope
            .verify_with_key_resolver(
                &other_resolver,
                "https://issuer.test",
                "resource-servers",
                now,
                options,
            )
            .is_err()
    );
}

#[test]
fn akp_private_keys_are_refused_whatever_their_use() {
    let rsa = service(AuthConfig::with_rs256_pem(
        RSA_PRIVATE_KEY_A,
        RSA_PUBLIC_KEY_A,
        "rsa-1",
    ))
    .jwks()
    .unwrap()["keys"][0]
        .clone();
    let mut encryption_key = akp_jwk(MlDsaParameterSet::MlDsa44, "akp-enc");
    encryption_key["use"] = json!("enc");
    encryption_key["priv"] = json!(URL_SAFE_NO_PAD.encode([0u8; 32]));
    let document = json!({ "keys": [rsa, encryption_key] }).to_string();
    assert!(StaticJwksKeySet::from_jwks_json(&document).is_err());
    assert!(RotatingJwksKeySet::new(&document, KeyRefreshPolicy::default()).is_err());
}
