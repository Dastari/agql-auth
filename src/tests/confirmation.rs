use std::sync::Arc;

#[cfg(feature = "graphql")]
use async_graphql::{EmptyMutation, EmptySubscription, Object, Request, Schema};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value as JsonValue, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::jwt_signing::{RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A};
#[cfg(all(feature = "graphql", feature = "api-tokens"))]
use super::{MemoryApiTokenStore, metadata};
use super::{MemoryRefreshTokenStore, MemoryUserStore};
use crate::*;

const THUMBPRINT: &str = "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2";

fn claims(cnf: Option<JsonValue>) -> JsonValue {
    let now = OffsetDateTime::now_utc();
    let mut claims = json!({
        "typ": "access",
        "purpose": "access_token",
        "jti": Uuid::new_v4().to_string(),
        "tenant_id": "tenant-1",
        "sub": "user-1",
        "sid": Uuid::new_v4().to_string(),
        "roles": [],
        "ctx": SessionContext::for_auth_method(AuthMethod::Password),
        "iss": "agql-auth",
        "aud": "agql-auth-clients",
        "exp": (now + Duration::minutes(5)).unix_timestamp(),
        "iat": now.unix_timestamp(),
    });
    if let Some(cnf) = cnf {
        claims["cnf"] = cnf;
    }
    claims
}

fn sign(claims: &JsonValue) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("auth-key-1".to_string());
    encode(
        &header,
        claims,
        &EncodingKey::from_rsa_pem(RSA_PRIVATE_KEY_A.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn validator(requirements: ClaimRequirements) -> AccessTokenValidator {
    AccessTokenValidator::builder()
        .issuer("agql-auth")
        .audience("agql-auth-clients")
        .rs256_public_pem(RSA_PUBLIC_KEY_A)
        .key_id("auth-key-1")
        .claim_requirements(requirements)
        .build()
        .unwrap()
}

// `require_cnf` proves possession, not mere presence of a claim.
#[test]
fn tenant_jti_and_cnf_requires_the_presented_thumbprint() {
    let validator = validator(ClaimRequirements::tenant_jti_and_cnf());
    let bound = sign(&claims(Some(json!({ "x5t#S256": THUMBPRINT }))));

    // A stolen bound token replayed without the certificate fails.
    assert!(matches!(
        validator.authenticate_access_token(&bound),
        Err(AuthError::InvalidAccessToken)
    ));
    assert!(matches!(
        validator.authenticate_bearer_with_confirmation(
            &format!("Bearer {bound}"),
            &PresentedConfirmation::certificate_thumbprint("another-certificate"),
        ),
        Err(AuthError::InvalidAccessToken)
    ));
    assert!(matches!(
        validator.authenticate_access_token_with_confirmation(
            &bound,
            &PresentedConfirmation::jwk_thumbprint(THUMBPRINT),
        ),
        Err(AuthError::InvalidAccessToken)
    ));
    assert_eq!(
        validator
            .authenticate_bearer_with_confirmation(
                &format!("Bearer {bound}"),
                &PresentedConfirmation::certificate_thumbprint(THUMBPRINT),
            )
            .unwrap()
            .user_id,
        "user-1"
    );

    let unbound = sign(&claims(None));
    assert!(
        validator
            .authenticate_access_token_with_confirmation(
                &unbound,
                &PresentedConfirmation::certificate_thumbprint(THUMBPRINT),
            )
            .is_err()
    );
}

#[test]
fn confirmation_is_checked_whenever_material_is_presented() {
    let validator = validator(ClaimRequirements::none());
    let bound = sign(&claims(Some(json!({ "jkt": THUMBPRINT }))));
    assert!(
        validator
            .authenticate_access_token_with_confirmation(
                &bound,
                &PresentedConfirmation::jwk_thumbprint("other"),
            )
            .is_err()
    );
    assert!(
        validator
            .authenticate_access_token_with_confirmation(
                &bound,
                &PresentedConfirmation::jwk_thumbprint(THUMBPRINT),
            )
            .is_ok()
    );
    // An unbound token is fine when binding is not required.
    let unbound = sign(&claims(None));
    assert!(
        validator
            .authenticate_access_token_with_confirmation(
                &unbound,
                &PresentedConfirmation::jwk_thumbprint(THUMBPRINT),
            )
            .is_ok()
    );

    // A token bound to both methods needs both.
    let both = sign(&claims(Some(
        json!({ "x5t#S256": THUMBPRINT, "jkt": THUMBPRINT }),
    )));
    assert!(
        validator
            .authenticate_access_token_with_confirmation(
                &both,
                &PresentedConfirmation::certificate_thumbprint(THUMBPRINT),
            )
            .is_err()
    );
    assert!(
        validator
            .authenticate_access_token_with_confirmation(
                &both,
                &PresentedConfirmation::certificate_thumbprint(THUMBPRINT)
                    .with_jwk_thumbprint(THUMBPRINT),
            )
            .is_ok()
    );
}

#[cfg(feature = "graphql")]
#[tokio::test]
async fn injection_with_confirmation_checks_the_binding() {
    let validator = validator(ClaimRequirements::tenant_jti_and_cnf());
    let bound = format!(
        "Bearer {}",
        sign(&claims(Some(json!({ "x5t#S256": THUMBPRINT }))))
    );
    assert!(
        validator
            .inject_http_auth(Request::new("{ ok }"), Some(&bound))
            .is_err()
    );
    assert!(
        validator
            .inject_http_auth_with_confirmation(Request::new("{ ok }"), Some(&bound), None)
            .is_err()
    );
    let request = validator
        .inject_http_auth_with_confirmation(
            Request::new("{ ok }"),
            Some(&bound),
            Some(&PresentedConfirmation::certificate_thumbprint(THUMBPRINT)),
        )
        .unwrap();
    let schema = Schema::build(Query, EmptyMutation, EmptySubscription).finish();
    let response = schema.execute(request).await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
}

#[test]
fn metadata_confirmation_check_is_exact() {
    let metadata = AccessTokenMetadata {
        cnf: Some(ConfirmationClaims {
            x5t_s256: Some(THUMBPRINT.to_string()),
            jkt: None,
        }),
        ..AccessTokenMetadata::default()
    };
    assert!(
        metadata
            .verify_confirmation(&PresentedConfirmation::certificate_thumbprint(THUMBPRINT))
            .is_ok()
    );
    for near_miss in [&THUMBPRINT[1..], "", &format!("{THUMBPRINT}x")] {
        assert!(
            metadata
                .verify_confirmation(&PresentedConfirmation::certificate_thumbprint(near_miss))
                .is_err()
        );
    }
    assert!(
        AccessTokenMetadata::default()
            .verify_confirmation(&PresentedConfirmation::certificate_thumbprint(THUMBPRINT))
            .is_err()
    );
    let debug = format!(
        "{:?}",
        PresentedConfirmation::certificate_thumbprint(THUMBPRINT)
    );
    assert!(!debug.contains(THUMBPRINT));
}

#[cfg(feature = "graphql")]
struct Query;

#[cfg(feature = "graphql")]
#[Object]
impl Query {
    #[graphql(guard = "RequireAuth::new()")]
    async fn ok(&self) -> bool {
        true
    }
}

#[cfg(feature = "graphql")]
struct DelegatedQuery;

#[cfg(feature = "graphql")]
#[Object]
impl DelegatedQuery {
    #[graphql(guard = "RequireScope::new(\"orders.read\").allow_delegated()")]
    async fn scope(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAuth::new().allow_delegated()")]
    async fn auth(&self) -> bool {
        true
    }

    #[graphql(guard = "RequirePrincipalScope::new(\"orders.read\").allow_delegated()")]
    async fn principal_scope(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireAllRoles::new([\"Editor\"]).allow_delegated()")]
    async fn all_roles(&self) -> bool {
        true
    }
}

// a guard may explicitly admit delegated tokens.
#[cfg(feature = "graphql")]
#[tokio::test]
async fn guards_admit_delegated_tokens_only_when_opted_in() {
    let schema = Schema::build(DelegatedQuery, EmptyMutation, EmptySubscription).finish();
    let user = AuthUser {
        user_id: "user-1".to_string(),
        session_id: Uuid::new_v4(),
        roles: vec!["Editor".to_string()],
        scopes: vec!["orders.read".to_string()],
        session: SessionContext::for_auth_method(AuthMethod::Password),
        token_claims: AccessTokenMetadata {
            grant_kind: Some(AccessTokenGrantKind::SessionBoundDelegation),
            actor: Some(ActorIdentity {
                sub: "agent".to_string(),
                amr: Vec::new(),
            }),
            ..AccessTokenMetadata::default()
        },
    };
    assert!(user.token_claims.is_delegated());
    let response = schema
        .execute(
            Request::new("{ scope auth principalScope allRoles }")
                .data(AuthPrincipal::User(Box::new(user.clone())))
                .data(user)
                .data(AuthRuntime::new(Arc::new(ExactScopeMatch))),
        )
        .await;
    assert!(response.errors.is_empty(), "{:?}", response.errors);
}

#[tokio::test]
async fn cnf_bound_token_cannot_downgrade_to_plain_bearer_when_require_cnf_is_false() {
    // Mixed-mode validator: require_cnf == false allows unbound bearer tokens
    // while still failing closed on any token carrying `cnf` without proof.
    let validator = validator(ClaimRequirements::none());
    let bound = sign(&claims(Some(json!({ "x5t#S256": THUMBPRINT }))));
    let bound_bearer = format!("Bearer {bound}");
    let unbound = sign(&claims(None));
    let presented = PresentedConfirmation::certificate_thumbprint(THUMBPRINT);

    assert!(validator.authenticate_access_token(&unbound).is_ok());

    // Every non-confirmation path fails closed on a `cnf`-bound token.
    assert!(matches!(
        validator.authenticate_access_token(&bound),
        Err(AuthError::InvalidAccessToken)
    ));
    assert!(matches!(
        validator.authenticate_bearer(&bound_bearer),
        Err(AuthError::InvalidAccessToken)
    ));
    #[cfg(feature = "graphql")]
    {
        assert!(matches!(
            validator.inject_http_auth(Request::new("{ ok }"), Some(&bound_bearer)),
            Err(AuthError::InvalidAccessToken)
        ));
        assert!(matches!(
            validator.inject_http_auth_with_confirmation(
                Request::new("{ ok }"),
                Some(&bound_bearer),
                None,
            ),
            Err(AuthError::InvalidAccessToken)
        ));
        assert!(matches!(
            validator
                .authenticate_connection_init_value(&json!({ "Authorization": bound_bearer }), &[]),
            Err(AuthError::InvalidAccessToken)
        ));
        assert!(matches!(
            validator.authenticate_connection_init_value_with_confirmation(
                &json!({ "Authorization": bound_bearer }),
                &[],
                None,
            ),
            Err(AuthError::InvalidAccessToken)
        ));
        assert!(matches!(
            validator.authenticate_connection_init_value_with_confirmation(
                &json!({ "WsAuth": bound_bearer }),
                &["WsAuth"],
                None,
            ),
            Err(AuthError::InvalidAccessToken)
        ));

        // Confirmation-aware paths succeed with matching material and fail on mismatch.
        assert_eq!(
            validator
                .authenticate_connection_init_value_with_confirmation(
                    &json!({ "Authorization": bound_bearer }),
                    &[],
                    Some(&presented),
                )
                .unwrap()
                .user_id,
            "user-1"
        );
        assert_eq!(
            validator
                .authenticate_connection_init_value_with_confirmation(
                    &json!({ "WsAuth": bound_bearer }),
                    &["WsAuth"],
                    Some(&presented),
                )
                .unwrap()
                .user_id,
            "user-1"
        );
        assert!(matches!(
            validator.authenticate_connection_init_value_with_confirmation(
                &json!({ "Authorization": bound_bearer }),
                &[],
                Some(&PresentedConfirmation::certificate_thumbprint("wrong")),
            ),
            Err(AuthError::InvalidAccessToken)
        ));
        assert_eq!(
            validator
                .authenticate_connection_init_value_with_confirmation(
                    &json!({ "Authorization": format!("Bearer {unbound}") }),
                    &[],
                    None,
                )
                .unwrap()
                .user_id,
            "user-1"
        );
    }

    // Direct ClaimRequirements validation also refuses `cnf` without presentation.
    let bound_metadata = AccessTokenMetadata {
        cnf: Some(ConfirmationClaims {
            x5t_s256: Some(THUMBPRINT.to_string()),
            jkt: None,
        }),
        ..AccessTokenMetadata::default()
    };
    assert_eq!(
        ClaimRequirements::none().validate(&bound_metadata),
        Err(crate::ClaimRequirementError::ConfirmationNotPresented)
    );
    assert!(
        ClaimRequirements::none()
            .validate_with_confirmation(&bound_metadata, Some(&presented))
            .is_ok()
    );
}

#[tokio::test]
async fn auth_service_and_combined_auth_enforce_cnf_with_confirmation_paths() {
    let auth = AuthService::new(
        AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "auth-key-1"),
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .unwrap();
    let bound = sign(&claims(Some(json!({ "x5t#S256": THUMBPRINT }))));
    let bound_bearer = format!("Bearer {bound}");
    let presented = PresentedConfirmation::certificate_thumbprint(THUMBPRINT);
    let wrong = PresentedConfirmation::certificate_thumbprint("wrong-thumbprint");

    // AuthService fails closed without confirmation.
    assert!(matches!(
        auth.authenticate_access_token(&bound),
        Err(AuthError::InvalidAccessToken)
    ));
    assert!(matches!(
        auth.authenticate_bearer(&bound_bearer),
        Err(AuthError::InvalidAccessToken)
    ));
    #[cfg(feature = "graphql")]
    {
        assert!(matches!(
            auth.inject_http_auth(Request::new("{ ok }"), Some(&bound_bearer)),
            Err(AuthError::InvalidAccessToken)
        ));
        assert!(matches!(
            auth.inject_http_auth_with_confirmation(
                Request::new("{ ok }"),
                Some(&bound_bearer),
                None,
            ),
            Err(AuthError::InvalidAccessToken)
        ));
        assert!(matches!(
            auth.authenticate_connection_init_value(&json!({ "Authorization": bound_bearer }), &[]),
            Err(AuthError::InvalidAccessToken)
        ));
    }

    // AuthService confirmation-aware paths verify matching proof and reject mismatches.
    assert_eq!(
        auth.authenticate_access_token_with_confirmation(&bound, &presented)
            .unwrap()
            .user_id,
        "user-1"
    );
    assert_eq!(
        auth.authenticate_bearer_with_confirmation(&bound_bearer, &presented)
            .unwrap()
            .user_id,
        "user-1"
    );
    assert!(matches!(
        auth.authenticate_bearer_with_confirmation(&bound_bearer, &wrong),
        Err(AuthError::InvalidAccessToken)
    ));
    #[cfg(feature = "graphql")]
    {
        let schema = Schema::build(Query, EmptyMutation, EmptySubscription).finish();
        let injected = auth
            .inject_http_auth_with_confirmation(
                Request::new("{ ok }"),
                Some(&bound_bearer),
                Some(&presented),
            )
            .unwrap();
        let response = schema.execute(injected).await;
        assert!(response.errors.is_empty(), "{:?}", response.errors);
        assert!(
            auth.authenticate_connection_init_value_with_confirmation(
                &json!({ "Authorization": bound_bearer }),
                &[],
                Some(&presented),
            )
            .is_ok()
        );

        // CombinedAuth works with both AccessTokenValidator and AuthService via AccessTokenAuth.
        #[cfg(feature = "api-tokens")]
        {
            let api_tokens = ApiTokenService::new(Arc::new(MemoryApiTokenStore::default()));
            let validator = validator(ClaimRequirements::none());
            let combined_validator = CombinedAuth::new(&validator, &api_tokens);
            let combined_service = CombinedAuth::new(&auth, &api_tokens);

            for (combined_name, result) in [
                (
                    "validator plain",
                    combined_validator
                        .inject_http_auth(Request::new("{ ok }"), Some(&bound_bearer), metadata())
                        .await,
                ),
                (
                    "validator none",
                    combined_validator
                        .inject_http_auth_with_confirmation(
                            Request::new("{ ok }"),
                            Some(&bound_bearer),
                            metadata(),
                            None,
                        )
                        .await,
                ),
                (
                    "validator wrong",
                    combined_validator
                        .inject_http_auth_with_confirmation(
                            Request::new("{ ok }"),
                            Some(&bound_bearer),
                            metadata(),
                            Some(&wrong),
                        )
                        .await,
                ),
                (
                    "service plain",
                    combined_service
                        .inject_http_auth(Request::new("{ ok }"), Some(&bound_bearer), metadata())
                        .await,
                ),
                (
                    "service none",
                    combined_service
                        .inject_http_auth_with_confirmation(
                            Request::new("{ ok }"),
                            Some(&bound_bearer),
                            metadata(),
                            None,
                        )
                        .await,
                ),
            ] {
                assert!(
                    matches!(result, Err(AuthError::InvalidAccessToken)),
                    "{combined_name} must reject unconfirmed cnf token"
                );
            }

            for request in [
                combined_validator
                    .inject_http_auth_with_confirmation(
                        Request::new("{ ok }"),
                        Some(&bound_bearer),
                        metadata(),
                        Some(&presented),
                    )
                    .await
                    .unwrap(),
                combined_service
                    .inject_http_auth_with_confirmation(
                        Request::new("{ ok }"),
                        Some(&bound_bearer),
                        metadata(),
                        Some(&presented),
                    )
                    .await
                    .unwrap(),
            ] {
                let response = schema.execute(request).await;
                assert!(response.errors.is_empty(), "{:?}", response.errors);
            }
        }
    }
}

#[tokio::test]
async fn empty_whitespace_and_control_char_cnf_thumbprints_are_rejected() {
    let validator = validator(ClaimRequirements::none());
    let invalid_values = [
        "",
        "   ",
        "\t\n",
        "\u{00a0}",
        "thumb with space",
        "thumb\0null",
        "thumb\nnewline",
        "thumb\u{0085}nel",
    ];

    for bad in invalid_values {
        // Token carries bad x5t#S256 and caller offers the exact same bad value: must NOT match!
        let bad_x5t_token = sign(&claims(Some(json!({ "x5t#S256": bad }))));
        assert!(
            matches!(
                validator.authenticate_access_token_with_confirmation(
                    &bad_x5t_token,
                    &PresentedConfirmation::certificate_thumbprint(bad),
                ),
                Err(AuthError::InvalidAccessToken)
            ),
            "bad x5t#S256 {bad:?} must be rejected"
        );

        let bad_jkt_token = sign(&claims(Some(json!({ "jkt": bad }))));
        assert!(
            matches!(
                validator.authenticate_access_token_with_confirmation(
                    &bad_jkt_token,
                    &PresentedConfirmation::jwk_thumbprint(bad),
                ),
                Err(AuthError::InvalidAccessToken)
            ),
            "bad jkt {bad:?} must be rejected"
        );

        // Metadata verify_confirmation returns MissingCnf for invalid token cnf
        // and ConfirmationMismatch for invalid PresentedConfirmation.
        let bad_meta = AccessTokenMetadata {
            cnf: Some(ConfirmationClaims {
                x5t_s256: Some(bad.to_string()),
                jkt: None,
            }),
            ..AccessTokenMetadata::default()
        };
        assert_eq!(
            bad_meta.verify_confirmation(&PresentedConfirmation::certificate_thumbprint(bad)),
            Err(crate::ClaimRequirementError::MissingCnf)
        );

        let valid_meta = AccessTokenMetadata {
            cnf: Some(ConfirmationClaims {
                x5t_s256: Some(THUMBPRINT.to_string()),
                jkt: None,
            }),
            ..AccessTokenMetadata::default()
        };
        assert_eq!(
            valid_meta.verify_confirmation(&PresentedConfirmation::certificate_thumbprint(bad)),
            Err(crate::ClaimRequirementError::ConfirmationMismatch)
        );
        // Invalid secondary presented field also fails closed.
        assert_eq!(
            valid_meta.verify_confirmation(
                &PresentedConfirmation::certificate_thumbprint(THUMBPRINT).with_jwk_thumbprint(bad)
            ),
            Err(crate::ClaimRequirementError::ConfirmationMismatch)
        );
    }

    // Empty `cnf: {}` fails closed even when require_cnf == false.
    let empty_cnf_token = sign(&claims(Some(json!({}))));
    assert!(matches!(
        validator.authenticate_access_token(&empty_cnf_token),
        Err(AuthError::InvalidAccessToken)
    ));
    assert!(matches!(
        validator.authenticate_access_token_with_confirmation(
            &empty_cnf_token,
            &PresentedConfirmation::certificate_thumbprint(THUMBPRINT),
        ),
        Err(AuthError::InvalidAccessToken)
    ));

    // Sessionless issuance also refuses invalid cnf thumbprints.
    let auth = AuthService::new(
        AuthConfig::with_rs256_pem(RSA_PRIVATE_KEY_A, RSA_PUBLIC_KEY_A, "auth-key-1"),
        Arc::new(MemoryUserStore::default()),
        Arc::new(MemoryRefreshTokenStore::default()),
    )
    .unwrap();
    for bad_cnf in [
        ConfirmationClaims::default(),
        ConfirmationClaims {
            x5t_s256: Some(String::new()),
            jkt: None,
        },
        ConfirmationClaims {
            x5t_s256: None,
            jkt: Some("   ".to_string()),
        },
        ConfirmationClaims {
            x5t_s256: Some(THUMBPRINT.to_string()),
            jkt: Some("bad\0jkt".to_string()),
        },
    ] {
        let mut request = AccessTokenOnlyRequest::new(
            "svc-1",
            vec![],
            vec![],
            SessionContext::for_auth_method(AuthMethod::ServiceToken),
        );
        request.cnf = Some(bad_cnf);
        assert!(matches!(
            auth.issue_access_token_only(request),
            Err(AuthError::InvalidConfiguration(_))
        ));
    }
}
