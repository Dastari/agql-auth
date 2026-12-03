use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use data_encoding::BASE32_NOPAD;
use time::OffsetDateTime;

use super::test_auth_service;
use crate::*;

#[tokio::test]
async fn totp_supports_known_vector_and_invalid_code_rejection() {
    let auth = test_auth_service(Default::default(), Default::default());
    let options = TotpOptions::new()
        .with_digits(8)
        .with_period_seconds(30)
        .with_allowed_skew(0);
    let secret = TotpSecret {
        raw_secret: b"12345678901234567890".to_vec(),
        base32_secret: BASE32_NOPAD.encode(b"12345678901234567890"),
    };

    auth.verify_totp(
        TotpVerificationRequest::new(
            &secret.base32_secret,
            "94287082",
            OffsetDateTime::from_unix_timestamp(59).unwrap(),
        )
        .with_options(options.clone()),
    )
    .await
    .unwrap();

    let err = auth
        .verify_totp(
            TotpVerificationRequest::new(
                &secret.base32_secret,
                "00000000",
                OffsetDateTime::from_unix_timestamp(59).unwrap(),
            )
            .with_options(options.clone()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidTotpCode));

    let provisioning = auth
        .build_totp_provisioning(&secret, "agql-auth", "alice@example.com", options)
        .unwrap();
    assert!(provisioning.uri.starts_with("otpauth://totp/"));
    assert!(provisioning.uri.contains("issuer="));
    assert!(provisioning.uri.contains("&algorithm=SHA1&"));
}

#[tokio::test]
async fn totp_matches_all_rfc_6238_appendix_b_vectors_for_sha1_sha256_and_sha512() {
    let auth = test_auth_service(Default::default(), Default::default());

    let sha1_secret = BASE32_NOPAD.encode(b"12345678901234567890");
    let sha256_secret = BASE32_NOPAD.encode(b"12345678901234567890123456789012");
    let sha512_secret =
        BASE32_NOPAD.encode(b"1234567890123456789012345678901234567890123456789012345678901234");

    // Official RFC 6238 Appendix B test vectors (8-digit TOTP, X = 30s, T0 = 0).
    let vectors = [
        (59_i64, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ];

    for (timestamp, sha1_code, sha256_code, sha512_code) in vectors {
        let now = OffsetDateTime::from_unix_timestamp(timestamp).unwrap();
        for (algorithm, secret, code) in [
            (TotpAlgorithm::Sha1, &sha1_secret, sha1_code),
            (TotpAlgorithm::Sha256, &sha256_secret, sha256_code),
            (TotpAlgorithm::Sha512, &sha512_secret, sha512_code),
        ] {
            let options = TotpOptions::new()
                .with_digits(8)
                .with_period_seconds(30)
                .with_allowed_skew(0)
                .with_algorithm(algorithm);
            auth.verify_totp(TotpVerificationRequest::new(secret, code, now).with_options(options))
                .await
                .unwrap_or_else(|err| {
                    panic!("RFC 6238 vector failed for {algorithm:?} at T={timestamp}: {err:?}")
                });
        }
    }

    // Cross-algorithm mismatch must fail closed.
    let t59 = OffsetDateTime::from_unix_timestamp(59).unwrap();
    let sha256_opts = TotpOptions::new()
        .with_digits(8)
        .with_period_seconds(30)
        .with_allowed_skew(0)
        .with_algorithm(TotpAlgorithm::Sha256);
    assert!(matches!(
        auth.verify_totp(
            TotpVerificationRequest::new(&sha256_secret, "94287082", t59).with_options(sha256_opts),
        )
        .await,
        Err(AuthError::InvalidTotpCode)
    ));
}

#[test]
fn totp_provisioning_uri_emits_algorithm_and_options_deserialize_backwards_compatibly() {
    let auth = test_auth_service(Default::default(), Default::default());

    for (algorithm, bytes, expected_param) in [
        (TotpAlgorithm::Sha1, 20, "&algorithm=SHA1&"),
        (TotpAlgorithm::Sha256, 32, "&algorithm=SHA256&"),
        (TotpAlgorithm::Sha512, 64, "&algorithm=SHA512&"),
    ] {
        let secret = auth.generate_totp_secret(bytes).unwrap();
        assert_eq!(secret.raw_secret.len(), bytes);
        let options = TotpOptions::new().with_algorithm(algorithm);
        let provisioning = auth
            .build_totp_provisioning(&secret, "agql-auth", "alice@example.com", options)
            .unwrap();
        assert!(
            provisioning.uri.contains(expected_param),
            "expected {expected_param} in {}",
            provisioning.uri
        );
    }

    // Pre-0.28.1 JSON without `algorithm` defaults cleanly to SHA-1.
    let legacy: TotpOptions =
        serde_json::from_str(r#"{"digits":6,"period_seconds":30,"allowed_skew":1}"#).unwrap();
    assert_eq!(legacy.algorithm, TotpAlgorithm::Sha1);

    let sha256_json =
        serde_json::to_string(&TotpOptions::new().with_algorithm(TotpAlgorithm::Sha256)).unwrap();
    let roundtrip: TotpOptions = serde_json::from_str(&sha256_json).unwrap();
    assert_eq!(roundtrip.algorithm, TotpAlgorithm::Sha256);
}

#[tokio::test]
async fn totp_replay_store_rejects_reused_step() {
    let auth = test_auth_service(Default::default(), Default::default());
    let store = MemoryTotpReplayStore::default();
    let options = TotpOptions::new()
        .with_digits(8)
        .with_period_seconds(30)
        .with_allowed_skew(0);
    let secret = TotpSecret {
        raw_secret: b"12345678901234567890".to_vec(),
        base32_secret: BASE32_NOPAD.encode(b"12345678901234567890"),
    };
    let now = OffsetDateTime::from_unix_timestamp(59).unwrap();

    auth.verify_totp(
        TotpVerificationRequest::new(&secret.base32_secret, "94287082", now)
            .with_options(options.clone())
            .with_principal("user-1")
            .with_factor_id("primary")
            .with_replay_store(&store),
    )
    .await
    .unwrap();

    let err = auth
        .verify_totp(
            TotpVerificationRequest::new(&secret.base32_secret, "94287082", now)
                .with_options(options.clone())
                .with_principal("user-1")
                .with_factor_id("primary")
                .with_replay_store(&store),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::TotpCodeReplayed));

    let missing_principal = auth
        .verify_totp(
            TotpVerificationRequest::new(&secret.base32_secret, "94287082", now)
                .with_options(options)
                .with_replay_store(&store),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        missing_principal,
        AuthError::InvalidConfiguration(_)
    ));
}

#[test]
fn totp_secret_and_provisioning_debug_redact_secret_material() {
    let secret = TotpSecret {
        raw_secret: b"super-secret".to_vec(),
        base32_secret: "JBSWY3DPEHPK3PXP".to_string(),
    };
    let debug_secret = format!("{secret:?}");
    assert!(!debug_secret.contains("super-secret"));
    assert!(!debug_secret.contains("JBSWY3DPEHPK3PXP"));

    let provisioning = TotpProvisioning {
        issuer: "agql-auth".to_string(),
        account_name: "alice@example.com".to_string(),
        secret: "JBSWY3DPEHPK3PXP".to_string(),
        uri: "otpauth://totp/agql-auth:alice@example.com?secret=JBSWY3DPEHPK3PXP".to_string(),
    };
    let debug_provisioning = format!("{provisioning:?}");
    assert!(!debug_provisioning.contains("JBSWY3DPEHPK3PXP"));
    assert!(!debug_provisioning.contains("otpauth://"));
    assert!(debug_provisioning.contains("alice@example.com"));

    let request = TotpVerificationRequest::new(
        "JBSWY3DPEHPK3PXP",
        "123456",
        OffsetDateTime::from_unix_timestamp(59).unwrap(),
    );
    let debug_request = format!("{request:?}");
    assert!(!debug_request.contains("JBSWY3DPEHPK3PXP"));
    assert!(!debug_request.contains("123456"));
}

type ConsumedTotpSteps = HashSet<(String, Option<String>, i64)>;

#[derive(Clone, Default)]
struct MemoryTotpReplayStore {
    consumed: Arc<Mutex<ConsumedTotpSteps>>,
}

#[async_trait]
impl TotpReplayStore for MemoryTotpReplayStore {
    async fn consume_totp_step(
        &self,
        principal_id: &str,
        factor_id: Option<&str>,
        step: i64,
        _consumed_at: OffsetDateTime,
    ) -> crate::AuthResult<bool> {
        Ok(self.consumed.lock().unwrap().insert((
            principal_id.to_string(),
            factor_id.map(str::to_string),
            step,
        )))
    }
}
