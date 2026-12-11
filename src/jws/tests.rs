use std::mem::discriminant;

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde_json::{Value as JsonValue, json};

use super::*;

const PARITY_SECRET: &[u8] = b"registered-claim-parity-secret-0123456789";

fn parity_validations() -> Vec<(&'static str, Validation)> {
    let base = || {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = false;
        validation.required_spec_claims.clear();
        validation.validate_aud = false;
        validation
    };
    let mut out = Vec::new();
    out.push(("jsonwebtoken defaults", Validation::new(Algorithm::HS256)));
    out.push(("no checks", base()));
    let mut v = base();
    v.set_issuer(&["https://issuer.example"]);
    out.push(("issuer", v));
    let mut v = base();
    v.validate_aud = true;
    v.set_audience(&["api", "other-api"]);
    out.push(("audience set", v));
    let mut v = base();
    v.validate_aud = true;
    out.push(("audience unset but validated", v));
    let mut v = base();
    v.set_required_spec_claims(&["exp", "iss", "aud", "sub", "nbf"]);
    out.push(("all required", v));
    let mut v = base();
    v.validate_exp = true;
    v.leeway = 30;
    out.push(("exp with leeway", v));
    let mut v = base();
    v.validate_nbf = true;
    out.push(("nbf", v));
    let mut v = base();
    v.validate_exp = true;
    v.reject_tokens_expiring_in_less_than = 120;
    out.push(("reject soon-expiring", v));
    let mut v = base();
    v.sub = Some("user-1".to_string());
    out.push(("subject", v));
    let mut v = build_like_access_tokens();
    v.validate_aud = true;
    out.push(("access-token policy", v));
    out
}

fn build_like_access_tokens() -> Validation {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&["https://issuer.example"]);
    validation.set_audience(&["api"]);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation
        .required_spec_claims
        .extend(["exp", "iat", "iss", "aud", "sub"].map(str::to_string));
    validation
}

fn parity_payloads() -> Vec<JsonValue> {
    let now = jsonwebtoken::get_current_timestamp();
    vec![
        json!({}),
        json!({"exp": now + 600}),
        json!({"exp": now - 600}),
        json!({"exp": now - 10}),
        json!({"exp": now + 60}),
        json!({"exp": (now + 600) as f64 + 0.4}),
        json!({"exp": -5}),
        json!({"exp": null}),
        json!({"exp": "soon"}),
        json!({"exp": 1e300}),
        json!({"exp": now + 600, "nbf": now + 600}),
        json!({"exp": now + 600, "nbf": now - 600}),
        json!({"exp": now + 600, "nbf": "later"}),
        json!({"exp": now + 600, "iss": "https://issuer.example"}),
        json!({"exp": now + 600, "iss": "https://evil.example"}),
        json!({"exp": now + 600, "iss": ["https://evil.example", "https://issuer.example"]}),
        json!({"exp": now + 600, "iss": ["https://evil.example"]}),
        json!({"exp": now + 600, "iss": 7}),
        json!({"exp": now + 600, "aud": "api"}),
        json!({"exp": now + 600, "aud": "unrelated"}),
        json!({"exp": now + 600, "aud": ["unrelated", "api"]}),
        json!({"exp": now + 600, "aud": []}),
        json!({"exp": now + 600, "aud": [1, 2]}),
        json!({"exp": now + 600, "aud": {"api": true}}),
        json!({"exp": now + 600, "sub": "user-1"}),
        json!({"exp": now + 600, "sub": "user-2"}),
        json!({"exp": now + 600, "sub": 42}),
        json!({"exp": now + 600, "iat": now, "iss": "https://issuer.example", "aud": "api", "sub": "user-1", "nbf": now}),
        json!({"exp": now + 600, "iat": now, "iss": "https://issuer.example", "aud": ["api"], "sub": "user-1"}),
    ]
}

/// `validate_registered_claims` must agree with `jsonwebtoken::decode` on
/// every payload and policy, including the exact error kind.
#[test]
fn registered_claim_parity() {
    let encoding_key = EncodingKey::from_secret(PARITY_SECRET).unwrap();
    let decoding_key = DecodingKey::from_secret(PARITY_SECRET).unwrap();
    for (name, validation) in parity_validations() {
        for payload in parity_payloads() {
            let token =
                jsonwebtoken::encode(&Header::new(Algorithm::HS256), &payload, &encoding_key)
                    .unwrap();
            let expected = jsonwebtoken::decode::<JsonValue>(&token, &decoding_key, &validation)
                .map(|_| ())
                .map_err(|error| error.into_kind());
            let actual =
                validate_registered_claims(&serde_json::to_vec(&payload).unwrap(), &validation)
                    .map_err(|error| error.into_kind());
            match (&expected, &actual) {
                (Ok(()), Ok(())) => {}
                (Err(expected_kind), Err(actual_kind)) => assert_eq!(
                    discriminant(expected_kind),
                    discriminant(actual_kind),
                    "{name}: {payload} expected {expected_kind:?}, got {actual_kind:?}"
                ),
                _ => panic!("{name}: {payload} expected {expected:?}, got {actual:?}"),
            }
        }
    }
}

#[test]
fn algorithm_names_round_trip_and_reject_unknown_names() {
    for algorithm in JwsAlgorithm::ALL {
        assert_eq!(algorithm.as_str().parse::<JwsAlgorithm>(), Ok(*algorithm));
        assert_eq!(algorithm.to_string(), algorithm.as_str());
        let json = serde_json::to_string(algorithm).unwrap();
        assert_eq!(
            serde_json::from_str::<JwsAlgorithm>(&json).unwrap(),
            *algorithm
        );
        if let Some(classical) = algorithm.to_jsonwebtoken() {
            assert_eq!(
                format!("{classical:?}").to_ascii_uppercase(),
                algorithm.as_str().to_ascii_uppercase()
            );
        }
    }
    for name in ["none", "NONE", "rs256", "HS1", "", "ES512", "ML-DSA-128"] {
        assert!(name.parse::<JwsAlgorithm>().is_err(), "{name}");
    }
    #[cfg(not(feature = "pqc"))]
    assert!("ML-DSA-65".parse::<JwsAlgorithm>().is_err());
    assert!(JwsAlgorithm::Hs384.is_hmac());
    assert!(JwsAlgorithm::Rs256.is_asymmetric());
    assert!(!JwsAlgorithm::Es256.is_post_quantum());
}

fn header_token(header: &JsonValue) -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap()),
        URL_SAFE_NO_PAD.encode(b"{}"),
        URL_SAFE_NO_PAD.encode(b"sig"),
    )
}

#[test]
fn header_parsing_applies_jsonwebtoken_rules() {
    let ok = decode_header(&header_token(
        &json!({"alg": "RS256", "kid": "k1", "typ": "JWT"}),
    ))
    .unwrap();
    assert_eq!(ok.alg, JwsAlgorithm::Rs256);
    assert_eq!(ok.kid.as_deref(), Some("k1"));
    assert!(
        decode_header(&header_token(
            &json!({"alg": "RS256", "b64": true, "crit": ["b64"]})
        ))
        .is_ok()
    );

    for header in [
        json!({"alg": "none"}),
        json!({"kid": "k1"}),
        json!({"alg": "RS256", "typ": 1}),
        json!({"alg": "RS256", "kid": 1}),
        json!({"alg": "RS256", "b64": false}),
        json!({"alg": "RS256", "b64": "true"}),
        json!({"alg": "RS256", "crit": []}),
        json!({"alg": "RS256", "crit": ["exp"]}),
        json!({"alg": "RS256", "crit": ["b64"]}),
        json!({"alg": "RS256", "b64": true, "crit": ["b64", "b64"]}),
    ] {
        assert!(decode_header(&header_token(&header)).is_err(), "{header}");
    }
    let good = header_token(&json!({"alg": "RS256"}));
    assert!(decode_header(&format!("{good}.extra")).is_err());
    assert!(decode_header("only.two").is_err());
    let oversized = format!("{}.e30.c2ln", "A".repeat(MAX_ENCODED_JWS_HEADER_BYTES + 1));
    assert!(decode_header(&oversized).is_err());
}

#[test]
fn hmac_verification_keys_enforce_per_algorithm_minimums() {
    assert!(VerificationKey::hmac_secret(&[7; 31]).is_err());
    let short = VerificationKey::hmac_secret(&[7; 32]).unwrap();
    assert!(short.supports(JwsAlgorithm::Hs256));
    assert!(!short.supports(JwsAlgorithm::Hs384));
    assert!(!short.supports(JwsAlgorithm::Rs256));
    let long = VerificationKey::hmac_secret(&[7; 64]).unwrap();
    assert!(long.supports(JwsAlgorithm::Hs384) && long.supports(JwsAlgorithm::Hs512));
    assert!(!format!("{long:?}").contains('7'));
}

#[test]
fn classical_decode_requires_matching_algorithm_and_key() {
    let secret = [9u8; 48];
    let signing = JwsSigningKey::Classical {
        key: EncodingKey::from_secret(&secret).unwrap(),
        algorithm: JwsAlgorithm::Hs384,
    };
    let claims = json!({"sub": "user-1", "exp": jsonwebtoken::get_current_timestamp() + 60});
    let token = encode(&JwsEncodeHeader::default(), &claims, &signing).unwrap();
    let key = VerificationKey::hmac_secret(&secret).unwrap();
    let decoded: JsonValue =
        decode(&token, &key, &JwtValidation::new(JwsAlgorithm::Hs384)).unwrap();
    assert_eq!(decoded["sub"], "user-1");
    assert!(decode::<JsonValue>(&token, &key, &JwtValidation::new(JwsAlgorithm::Hs256)).is_err());
    assert!(decode::<JsonValue>(&token, &key, &JwtValidation::new(JwsAlgorithm::Hs512)).is_err());
}

#[cfg(feature = "pqc")]
mod ml_dsa_vectors {
    use super::*;
    use crate::jws::ml_dsa::{
        ML_DSA_SEED_BYTES, MlDsaSigningKey, jwk_thumbprint, parse_private_jwk, public_jwk,
        verification_key_from_akp, verify_compact,
    };

    const VECTORS: [(MlDsaParameterSet, &str); 3] = [
        (
            MlDsaParameterSet::MlDsa44,
            include_str!("../../testdata/rfc9964/jose-ml-dsa-44.json"),
        ),
        (
            MlDsaParameterSet::MlDsa65,
            include_str!("../../testdata/rfc9964/jose-ml-dsa-65.json"),
        ),
        (
            MlDsaParameterSet::MlDsa87,
            include_str!("../../testdata/rfc9964/jose-ml-dsa-87.json"),
        ),
    ];

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// RFC 9964 Appendix A.1: the all-zero seed derives the published public
    /// key and `kid` thumbprint, and the published JWS verifies.
    #[test]
    fn rfc9964_jose_examples_verify() {
        for (parameter_set, vector) in VECTORS {
            let vector: JsonValue = serde_json::from_str(vector).unwrap();
            let jwk = &vector["jwk"];
            assert_eq!(jwk["alg"], parameter_set.algorithm().as_str());

            let signing = MlDsaSigningKey::from_seed(parameter_set, &[0; ML_DSA_SEED_BYTES]);
            let derived = signing.verifying_key();
            assert_eq!(
                hex(&derived.encode()),
                vector["raw_public_key"].as_str().unwrap()
            );
            assert_eq!(
                URL_SAFE_NO_PAD.encode(derived.encode()),
                jwk["pub"].as_str().unwrap()
            );
            assert_eq!(jwk_thumbprint(&derived), jwk["kid"].as_str().unwrap());

            let jws = vector["jws"].as_str().unwrap();
            let header = decode_header(jws).unwrap();
            assert_eq!(header.alg, parameter_set.algorithm());
            assert_eq!(header.kid.as_deref(), jwk["kid"].as_str());
            let (header_b64, payload_b64, _) = split_compact(jws).unwrap();
            assert_eq!(
                hex(format!("{header_b64}.{payload_b64}").as_bytes()),
                vector["raw_to_be_signed"].as_str().unwrap()
            );

            let key =
                verification_key_from_akp(parameter_set, jwk["pub"].as_str().unwrap()).unwrap();
            let payload = verify_compact(jws, key.ml_dsa_key().unwrap()).unwrap();
            assert!(String::from_utf8(payload).unwrap().contains("Frodo"));

            let private = parse_private_jwk(&jwk.to_string()).unwrap();
            assert_eq!(private.parameter_set, parameter_set);
            assert_eq!(*private.seed, [0; ML_DSA_SEED_BYTES]);
            assert_eq!(private.key_id, jwk["kid"].as_str().unwrap());

            let exported = public_jwk(jwk["kid"].as_str().unwrap(), &derived);
            assert_eq!(exported["pub"], jwk["pub"]);
            assert_eq!(exported["kty"], "AKP");
            assert!(exported.get("priv").is_none());
        }
    }

    #[test]
    fn rfc9964_examples_reject_tampering_and_wrong_parameter_sets() {
        let vector: JsonValue = serde_json::from_str(VECTORS[1].1).unwrap();
        let jws = vector["jws"].as_str().unwrap();
        let key = verification_key_from_akp(
            MlDsaParameterSet::MlDsa65,
            vector["jwk"]["pub"].as_str().unwrap(),
        )
        .unwrap();
        let (header_b64, payload_b64, signature_b64) = split_compact(jws).unwrap();

        let tampered_payload = format!(
            "{header_b64}.{}.{signature_b64}",
            URL_SAFE_NO_PAD.encode(b"It's a safe business")
        );
        assert!(verify_compact(&tampered_payload, key.ml_dsa_key().unwrap()).is_err());

        let mut signature = URL_SAFE_NO_PAD.decode(signature_b64).unwrap();
        signature[10] ^= 1;
        let tampered_signature = format!(
            "{header_b64}.{payload_b64}.{}",
            URL_SAFE_NO_PAD.encode(&signature)
        );
        assert!(verify_compact(&tampered_signature, key.ml_dsa_key().unwrap()).is_err());

        let truncated = &jws[..jws.len() - 4];
        assert!(verify_compact(truncated, key.ml_dsa_key().unwrap()).is_err());

        let ml_dsa_44 = verification_key_from_akp(
            MlDsaParameterSet::MlDsa44,
            serde_json::from_str::<JsonValue>(VECTORS[0].1).unwrap()["jwk"]["pub"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert!(!ml_dsa_44.supports(JwsAlgorithm::MlDsa65));
        assert!(verify_compact(jws, ml_dsa_44.ml_dsa_key().unwrap()).is_err());

        assert!(
            verification_key_from_akp(
                MlDsaParameterSet::MlDsa87,
                vector["jwk"]["pub"].as_str().unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn private_jwk_parsing_fails_closed() {
        let vector: JsonValue = serde_json::from_str(VECTORS[0].1).unwrap();
        let jwk = vector["jwk"].clone();
        let with = |edit: &dyn Fn(&mut JsonValue)| {
            let mut jwk = jwk.clone();
            edit(&mut jwk);
            parse_private_jwk(&jwk.to_string())
        };
        assert!(with(&|jwk| jwk["kty"] = json!("OKP")).is_err());
        assert!(with(&|jwk| jwk["alg"] = json!("ML-DSA-128")).is_err());
        assert!(with(&|jwk| jwk["alg"] = json!("RS256")).is_err());
        assert!(with(&|jwk| jwk["priv"] = json!(URL_SAFE_NO_PAD.encode([0u8; 31]))).is_err());
        assert!(with(&|jwk| jwk["priv"] = json!(URL_SAFE_NO_PAD.encode([0u8; 2560]))).is_err());
        assert!(with(&|jwk| jwk["priv"] = json!(URL_SAFE_NO_PAD.encode([1u8; 32]))).is_err());
        assert!(with(&|jwk| jwk["kid"] = json!(" ")).is_err());
        assert!(
            with(&|jwk| {
                jwk.as_object_mut().unwrap().remove("priv");
            })
            .is_err()
        );
        let derived = with(&|jwk| {
            let object = jwk.as_object_mut().unwrap();
            object.remove("kid");
            object.remove("pub");
        })
        .unwrap();
        assert_eq!(derived.key_id, jwk["kid"].as_str().unwrap());
    }

    #[test]
    fn ml_dsa_round_trip_applies_registered_claim_policy() {
        for parameter_set in [
            MlDsaParameterSet::MlDsa44,
            MlDsaParameterSet::MlDsa65,
            MlDsaParameterSet::MlDsa87,
        ] {
            let signing =
                JwsSigningKey::MlDsa(MlDsaSigningKey::from_seed(parameter_set, &[42; 32]));
            let verification = VerificationKey::from_ml_dsa(match &signing {
                JwsSigningKey::MlDsa(key) => key.verifying_key(),
                JwsSigningKey::Classical { .. } => unreachable!(),
            });
            let now = jsonwebtoken::get_current_timestamp();
            let claims = json!({"sub": "user-1", "iss": "https://issuer.example", "aud": "api", "exp": now + 60, "iat": now});
            let header = JwsEncodeHeader {
                kid: Some("pq-1"),
                x5t_s256: None,
            };
            let token = encode(&header, &claims, &signing).unwrap();
            let parsed = decode_header(&token).unwrap();
            assert_eq!(parsed.alg, parameter_set.algorithm());
            assert_eq!(parsed.kid.as_deref(), Some("pq-1"));

            let mut validation = JwtValidation::new(parameter_set.algorithm());
            validation.claims = build_like_access_tokens();
            let decoded: JsonValue = decode(&token, &verification, &validation).unwrap();
            assert_eq!(decoded, claims);

            validation.claims.set_audience(&["other"]);
            let error = decode::<JsonValue>(&token, &verification, &validation).unwrap_err();
            assert!(matches!(error.kind(), JwtErrorKind::InvalidAudience));

            let mut expiring = JwtValidation::new(parameter_set.algorithm());
            expiring.claims.validate_aud = false;
            let expired = encode(&header, &json!({"exp": now - 600}), &signing).unwrap();
            let error = decode::<JsonValue>(&expired, &verification, &expiring).unwrap_err();
            assert!(matches!(error.kind(), JwtErrorKind::ExpiredSignature));

            let hmac = VerificationKey::hmac_secret(&[1; 64]).unwrap();
            assert!(decode::<JsonValue>(&token, &hmac, &validation).is_err());
            for other in JwsAlgorithm::ALL
                .iter()
                .filter(|alg| **alg != parameter_set.algorithm())
            {
                let mut other_validation = JwtValidation::new(*other);
                other_validation.claims = build_like_access_tokens();
                assert!(decode::<JsonValue>(&token, &verification, &other_validation).is_err());
            }
        }
    }
}
