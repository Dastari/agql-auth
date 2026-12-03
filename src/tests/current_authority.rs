use super::*;

#[derive(Clone)]
struct GrantAuthority(Arc<Mutex<CurrentRefreshGrant>>);
#[async_trait]
impl RefreshGrantAuthority for GrantAuthority {
    async fn current_grant(
        &self,
        _: &StoredRefreshToken,
        _: &StoredUser,
    ) -> crate::AuthResult<CurrentRefreshGrant> {
        Ok(self.0.lock().unwrap().clone())
    }
}

#[tokio::test]
async fn password_refresh_removes_grants_twice_and_never_adds_new_authority() {
    let users = MemoryUserStore::default();
    let refresh = MemoryRefreshTokenStore::default();
    let auth = test_auth_service(users.clone(), refresh);
    let mut user = stored_user(
        &auth,
        "audit-user",
        "audit@example.invalid",
        "synthetic-password",
    );
    user.scopes = vec!["read".into(), "sensitive.write".into()];
    user.roles = vec!["member".into(), "admin".into()];
    users.insert(user.clone());
    let first = auth
        .login(&user.principal, "synthetic-password", metadata())
        .await
        .unwrap();
    user.scopes = vec!["read".into(), "new.scope".into()];
    user.roles = vec!["member".into(), "new.role".into()];
    users.insert(user.clone());
    let second = auth
        .refresh(&first.refresh_token, metadata())
        .await
        .unwrap();
    assert_eq!(second.user.scopes, ["read"]);
    assert_eq!(second.user.roles, ["member"]);
    user.scopes = vec!["sensitive.write".into()];
    user.roles = vec!["admin".into()];
    users.insert(user.clone());
    let third = auth
        .refresh(&second.refresh_token, metadata())
        .await
        .unwrap();
    let signed = auth.authenticate_access_token(&third.access_token).unwrap();
    assert!(signed.scopes.is_empty());
    assert!(signed.roles.is_empty());
    let fresh = auth
        .login(&user.principal, "synthetic-password", metadata())
        .await
        .unwrap();
    assert_eq!(fresh.user.scopes, ["sensitive.write"]);
}

#[tokio::test]
async fn host_refresh_requires_authority_preserves_external_downscope_and_propagates_removal() {
    let users = MemoryUserStore::default();
    let refresh = MemoryRefreshTokenStore::default();
    let auth = test_auth_service(users.clone(), refresh.clone());
    users.insert(stored_user(
        &auth,
        "u",
        "u@example.invalid",
        "synthetic-password",
    ));
    let issued = auth
        .issue_session(
            SessionIssueRequest::new("u", AuthMethod::Oidc)
                .with_roles(["external.member"])
                .with_scopes(["external.read"])
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    assert!(matches!(
        auth.refresh(&issued.refresh_token, metadata()).await,
        Err(AuthError::Forbidden)
    ));
    let grants = Arc::new(Mutex::new(CurrentRefreshGrant {
        roles: vec!["external.member".into(), "admin".into()],
        scopes: vec!["external.read".into(), "external.write".into()],
    }));
    let auth = auth.with_refresh_grant_authority(Arc::new(GrantAuthority(grants.clone())));
    let second = auth
        .refresh(&issued.refresh_token, metadata())
        .await
        .unwrap();
    assert_eq!(second.user.scopes, ["external.read"]);
    assert_eq!(second.user.roles, ["external.member"]);
    *grants.lock().unwrap() = CurrentRefreshGrant::default();
    let third = auth
        .refresh(&second.refresh_token, metadata())
        .await
        .unwrap();
    assert!(third.user.scopes.is_empty());
    assert!(third.user.roles.is_empty());
}

struct BrokenAuthority;
#[async_trait]
impl RefreshGrantAuthority for BrokenAuthority {
    async fn current_grant(
        &self,
        _: &StoredRefreshToken,
        _: &StoredUser,
    ) -> crate::AuthResult<CurrentRefreshGrant> {
        Err(AuthError::Store("synthetic authority outage".into()))
    }
}

#[tokio::test]
async fn authority_failure_and_legacy_records_issue_nothing_and_disabled_deleted_users_fail() {
    let users = MemoryUserStore::default();
    let refresh = MemoryRefreshTokenStore::default();
    let auth = test_auth_service(users.clone(), refresh.clone())
        .with_refresh_grant_authority(Arc::new(BrokenAuthority));
    let mut user = stored_user(&auth, "u", "u@example.invalid", "synthetic-password");
    users.insert(user.clone());
    let issued = auth
        .issue_session(
            SessionIssueRequest::new("u", AuthMethod::Oidc).with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    assert!(matches!(
        auth.refresh(&issued.refresh_token, metadata()).await,
        Err(AuthError::Store(_))
    ));
    assert_eq!(*refresh.rotations.lock().unwrap(), 0);
    for row in refresh.tokens_by_id.lock().unwrap().values_mut() {
        row.grant_source = RefreshGrantSource::Legacy;
    }
    assert!(matches!(
        auth.refresh(&issued.refresh_token, metadata()).await,
        Err(AuthError::Forbidden)
    ));
    user.disabled = true;
    users.insert(user);
    assert!(matches!(
        auth.refresh(&issued.refresh_token, metadata()).await,
        Err(AuthError::UserDisabled)
    ));
    users.users_by_id.lock().unwrap().clear();
    assert!(matches!(
        auth.refresh(&issued.refresh_token, metadata()).await,
        Err(AuthError::InvalidRefreshToken)
    ));
    assert_eq!(refresh.tokens_by_id.lock().unwrap().len(), 1);
}

struct Resolver {
    current: AuthPrincipal,
    fail: bool,
}
#[async_trait]
impl CurrentPrincipalResolver for Resolver {
    async fn resolve(
        &self,
        reference: &PrincipalReference,
    ) -> crate::AuthResult<ResolvedPrincipal> {
        if self.fail {
            return Err(AuthError::Forbidden);
        }
        ResolvedPrincipal::new(
            reference.clone(),
            self.current.clone(),
            OffsetDateTime::now_utc(),
        )
    }
}
struct DelegationStatus(TokenStatus);
#[async_trait]
impl TokenStatusChecker for DelegationStatus {
    async fn check(&self, request: TokenStatusRequest<'_>) -> crate::AuthResult<TokenStatus> {
        assert_eq!(request.token_id, Some("delegated-token"));
        assert_eq!(
            request.principal.reference().grant_kind,
            Some(AccessTokenGrantKind::SessionBoundDelegation)
        );
        Ok(self.0)
    }
}
struct Status(Option<TokenStatus>);
#[async_trait]
impl TokenStatusChecker for Status {
    async fn check(&self, _: TokenStatusRequest<'_>) -> crate::AuthResult<TokenStatus> {
        self.0.ok_or(AuthError::AuthServiceUnavailable)
    }
}

#[tokio::test]
async fn sensitive_revalidation_uses_current_grants_every_time_and_fails_closed() {
    let users = MemoryUserStore::default();
    let auth = test_auth_service(users.clone(), MemoryRefreshTokenStore::default());
    let user = stored_user(&auth, "u", "u@example.invalid", "synthetic-password");
    users.insert(user.clone());
    let issued = auth
        .login(&user.principal, "synthetic-password", metadata())
        .await
        .unwrap();
    let accepted = AuthPrincipal::from(issued.user.clone());
    let now = OffsetDateTime::now_utc();
    let mut current = accepted.clone();
    if let AuthPrincipal::User(user) = &mut current {
        user.roles.clear();
        user.scopes = vec!["new.scope".into()];
    }
    let resolver = Resolver {
        current,
        fail: false,
    };
    let result = revalidate_sensitive_principal(
        &accepted,
        &resolver,
        &Status(Some(TokenStatus::Active)),
        now,
    )
    .await
    .unwrap();
    assert!(result.roles().is_empty());
    assert!(result.scopes().is_empty());
    assert_eq!(result.reference(), accepted.reference());
    for status in [None, Some(TokenStatus::Revoked), Some(TokenStatus::Expired)] {
        assert!(
            revalidate_sensitive_principal(&accepted, &resolver, &Status(status), now)
                .await
                .is_err()
        );
    }
    let broken = Resolver {
        current: accepted.clone(),
        fail: true,
    };
    assert!(
        revalidate_sensitive_principal(&accepted, &broken, &Status(Some(TokenStatus::Active)), now)
            .await
            .is_err()
    );
    let mut wrong = accepted.clone();
    if let AuthPrincipal::User(user) = &mut wrong {
        user.token_claims.jti = Some("replacement-token".into());
    }
    assert!(
        revalidate_sensitive_principal(
            &accepted,
            &Resolver {
                current: wrong,
                fail: false
            },
            &Status(Some(TokenStatus::Active)),
            now
        )
        .await
        .is_err()
    );
    assert!(
        revalidate_sensitive_principal(
            &accepted,
            &resolver,
            &Status(Some(TokenStatus::Active)),
            now + time::Duration::days(1)
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn delegation_revalidation_checks_original_status_and_exact_parent_context() {
    let users = MemoryUserStore::default();
    let auth = test_auth_service(users.clone(), MemoryRefreshTokenStore::default());
    let user = stored_user(&auth, "u", "u@example.invalid", "synthetic-password");
    users.insert(user.clone());
    let issued = auth
        .login(&user.principal, "synthetic-password", metadata())
        .await
        .unwrap();
    let mut parent = issued.user.clone();
    parent.token_claims.session_version = Some("current-v1".into());
    parent.token_claims.tenant_id = Some("tenant-a".into());
    let mut delegated = parent.clone();
    delegated.token_claims.grant_kind = Some(AccessTokenGrantKind::SessionBoundDelegation);
    delegated.token_claims.jti = Some("delegated-token".into());
    delegated.token_claims.resource_type = Some("project".into());
    delegated.token_claims.resource_id = Some("project-1".into());
    let accepted = AuthPrincipal::from(delegated);
    let now = OffsetDateTime::now_utc();
    let resolver = Resolver {
        current: AuthPrincipal::from(parent.clone()),
        fail: false,
    };
    let result = revalidate_sensitive_principal(
        &accepted,
        &resolver,
        &DelegationStatus(TokenStatus::Active),
        now,
    )
    .await
    .unwrap();
    assert_eq!(result.reference(), accepted.reference());
    assert!(
        revalidate_sensitive_principal(
            &accepted,
            &resolver,
            &DelegationStatus(TokenStatus::Revoked),
            now
        )
        .await
        .is_err()
    );
    for change in 0..6 {
        let mut wrong = parent.clone();
        match change {
            0 => wrong.user_id = "other-user".into(),
            1 => wrong.session_id = Uuid::new_v4(),
            2 => wrong.token_claims.tenant_id = Some("tenant-b".into()),
            3 => wrong.token_claims.session_version = Some("revoked-v2".into()),
            4 => {
                wrong.session.active_scope = Some(ActiveScope {
                    tenant_id: Some("tenant-b".into()),
                    ..ActiveScope::default()
                })
            }
            _ => wrong.token_claims.expires_at = Some(now - time::Duration::seconds(1)),
        }
        let resolver = Resolver {
            current: AuthPrincipal::from(wrong),
            fail: false,
        };
        assert!(
            revalidate_sensitive_principal(
                &accepted,
                &resolver,
                &DelegationStatus(TokenStatus::Active),
                now
            )
            .await
            .is_err()
        );
    }
}

#[tokio::test]
async fn api_revalidation_narrows_grants_preserves_bindings_and_checks_each_operation() {
    let now = OffsetDateTime::now_utc();
    let token = ApiTokenPrincipal {
        token_id: Uuid::new_v4(),
        subject: "service-1".into(),
        principal_kind: ApiTokenPrincipalKind::service(),
        scopes: vec!["read".into(), "write".into()],
        audience: Some("sensitive-api".into()),
        resource_type: Some("project".into()),
        resource_id: Some("project-1".into()),
        expires_at: now + time::Duration::hours(1),
    };
    let accepted = AuthPrincipal::ApiToken(token.clone());
    let mut current = token.clone();
    current.scopes = vec!["read".into(), "admin".into()];
    let resolver = Resolver {
        current: AuthPrincipal::ApiToken(current),
        fail: false,
    };
    let result = revalidate_sensitive_principal(
        &accepted,
        &resolver,
        &Status(Some(TokenStatus::Active)),
        now,
    )
    .await
    .unwrap();
    assert_eq!(result.scopes(), ["read"]);
    assert_eq!(result.reference(), accepted.reference());
    assert!(
        revalidate_sensitive_principal(
            &accepted,
            &resolver,
            &Status(Some(TokenStatus::Revoked)),
            now
        )
        .await
        .is_err()
    );
    for change in 0..5 {
        let mut wrong = token.clone();
        match change {
            0 => wrong.token_id = Uuid::new_v4(),
            1 => wrong.subject = "other-service".into(),
            2 => wrong.audience = Some("other-api".into()),
            3 => wrong.resource_id = Some("project-2".into()),
            _ => wrong.principal_kind = ApiTokenPrincipalKind::integration(),
        }
        let resolver = Resolver {
            current: AuthPrincipal::ApiToken(wrong),
            fail: false,
        };
        assert!(
            revalidate_sensitive_principal(
                &accepted,
                &resolver,
                &Status(Some(TokenStatus::Active)),
                now
            )
            .await
            .is_err()
        );
    }
}

#[test]
fn historical_refresh_records_cannot_guess_grant_provenance() {
    assert_eq!(
        serde_json::from_str::<RefreshGrantSource>("\"legacy\"").unwrap(),
        RefreshGrantSource::Legacy
    );
    assert!(serde_json::from_str::<RefreshGrantSource>("\"unsupported\"").is_err());
}

struct PausedAuthority {
    grants: Arc<Mutex<CurrentRefreshGrant>>,
    observed: Arc<tokio::sync::Notify>,
    resume: Arc<tokio::sync::Notify>,
}
#[async_trait]
impl RefreshGrantAuthority for PausedAuthority {
    async fn current_grant(
        &self,
        _: &StoredRefreshToken,
        _: &StoredUser,
    ) -> crate::AuthResult<CurrentRefreshGrant> {
        let snapshot = self.grants.lock().unwrap().clone();
        self.observed.notify_one();
        self.resume.notified().await;
        Ok(snapshot)
    }
}

#[tokio::test]
async fn concurrent_grant_removal_is_ordered_at_authority_read_not_later_rotation() {
    let users = MemoryUserStore::default();
    let auth = test_auth_service(users.clone(), MemoryRefreshTokenStore::default());
    users.insert(stored_user(
        &auth,
        "u",
        "u@example.invalid",
        "synthetic-password",
    ));
    let grants = Arc::new(Mutex::new(CurrentRefreshGrant {
        roles: vec![],
        scopes: vec!["write".into()],
    }));
    let observed = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let auth = Arc::new(auth.with_refresh_grant_authority(Arc::new(PausedAuthority {
        grants: grants.clone(),
        observed: observed.clone(),
        resume: resume.clone(),
    })));
    let first = auth
        .issue_session(
            SessionIssueRequest::new("u", AuthMethod::Oidc)
                .with_scopes(["write"])
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    let rotating = auth.clone();
    let task =
        tokio::spawn(async move { rotating.refresh(&first.refresh_token, metadata()).await });
    observed.notified().await;
    grants.lock().unwrap().scopes.clear();
    resume.notify_one();
    let second = task.await.unwrap().unwrap();
    assert_eq!(
        second.user.scopes,
        ["write"],
        "a later removal cannot change the authority snapshot already read"
    );
    resume.notify_one();
    let third = auth
        .refresh(&second.refresh_token, metadata())
        .await
        .unwrap();
    assert!(
        third.user.scopes.is_empty(),
        "removal completed before this authority read must be reflected"
    );
}

struct DynamicAuthorizationRoles(Arc<Mutex<Vec<String>>>);
#[async_trait]
impl AdditionalTokenRolesProvider for DynamicAuthorizationRoles {
    async fn additional_token_roles(&self, _: &AuthUser) -> crate::AuthResult<Vec<String>> {
        Ok(self.0.lock().unwrap().clone())
    }
}

#[tokio::test]
async fn typed_authorization_roles_never_widen_and_removals_survive_readdition() {
    let users = MemoryUserStore::default();
    let roles = Arc::new(Mutex::new(vec!["reader".into(), "writer".into()]));
    let auth = test_auth_service(users.clone(), MemoryRefreshTokenStore::default())
        .with_additional_token_roles_provider(Arc::new(DynamicAuthorizationRoles(roles.clone())));
    let user = stored_user(&auth, "u", "u@example.invalid", "synthetic-password");
    users.insert(user.clone());
    let first = auth
        .login(&user.principal, "synthetic-password", metadata())
        .await
        .unwrap();
    *roles.lock().unwrap() = vec!["reader".into(), "admin".into()];
    let second = auth
        .refresh(&first.refresh_token, metadata())
        .await
        .unwrap();
    assert_eq!(second.user.token_claims.authorization_roles, ["reader"]);
    *roles.lock().unwrap() = vec!["writer".into(), "admin".into()];
    let third = auth
        .refresh(&second.refresh_token, metadata())
        .await
        .unwrap();
    assert!(third.user.token_claims.authorization_roles.is_empty());
    assert!(
        auth.authenticate_access_token(&third.access_token)
            .unwrap()
            .token_claims
            .authorization_roles
            .is_empty()
    );
    let fresh = auth
        .login(&user.principal, "synthetic-password", metadata())
        .await
        .unwrap();
    assert_eq!(
        fresh.user.token_claims.authorization_roles,
        ["writer", "admin"]
    );
}

struct CurrentSessionResolver {
    current: AuthPrincipal,
    now: OffsetDateTime,
    wrong_reference: bool,
}
#[async_trait]
impl CurrentPrincipalResolver for CurrentSessionResolver {
    async fn resolve(
        &self,
        reference: &PrincipalReference,
    ) -> crate::AuthResult<ResolvedPrincipal> {
        let mut reference = reference.clone();
        if self.wrong_reference {
            reference.correlation_id = Some("different-original".into());
        }
        ResolvedPrincipal::from_current_session(reference, self.current.clone(), self.now)
    }
}
struct OriginalStatus(PrincipalReference);
#[async_trait]
impl TokenStatusChecker for OriginalStatus {
    async fn check(&self, request: TokenStatusRequest<'_>) -> crate::AuthResult<TokenStatus> {
        assert_eq!(request.principal.reference(), self.0);
        assert_eq!(request.token_id, self.0.token_id.as_deref());
        assert_eq!(request.session_id, self.0.session_id.as_deref());
        assert_eq!(
            request.session_family_id,
            self.0.session_family_id.as_deref()
        );
        assert_eq!(request.tenant_id, self.0.tenant_id.as_deref());
        Ok(TokenStatus::Active)
    }
}
async fn ordinary_session_pair() -> (AuthPrincipal, AuthPrincipal, OffsetDateTime) {
    let roles = Arc::new(Mutex::new(vec!["catalog.reader".into()]));
    let auth = test_auth_service(
        MemoryUserStore::default(),
        MemoryRefreshTokenStore::default(),
    )
    .with_additional_token_roles_provider(Arc::new(DynamicAuthorizationRoles(roles)));
    let issued = auth
        .issue_session(
            SessionIssueRequest::new("ordinary-user", AuthMethod::Password)
                .with_roles(["reader"])
                .with_scopes(["records.read"])
                .with_refreshable_metadata(RefreshableTokenMetadata {
                    tenant_id: Some("tenant-a".into()),
                    correlation_id: Some("original-correlation".into()),
                    ..Default::default()
                })
                .with_client_metadata(metadata()),
        )
        .await
        .unwrap();
    let accepted = AuthPrincipal::from(
        auth.authenticate_access_token(&issued.access_token)
            .unwrap(),
    );
    let now = OffsetDateTime::now_utc();
    let mut current = accepted.clone();
    let AuthPrincipal::User(user) = &mut current else {
        unreachable!()
    };
    user.token_claims.jti = None;
    user.token_claims.correlation_id = None;
    user.token_claims.session_version = Some("current-v1".into());
    user.token_claims.expires_at = Some(now + time::Duration::hours(1));
    (accepted, current, now)
}

#[tokio::test]
async fn ordinary_current_session_preserves_original_and_independent_deadline() {
    let (accepted, current, now) = ordinary_session_pair().await;
    let original = accepted.reference();
    assert!(original.token_id.is_some());
    assert_eq!(
        original.correlation_id.as_deref(),
        Some("original-correlation")
    );
    assert_ne!(original, current.reference());
    let proof =
        ResolvedPrincipal::from_current_session(original.clone(), current.clone(), now).unwrap();
    assert_eq!(proof.reference(), &original);
    assert_eq!(proof.principal(), &current);
    let resolver = CurrentSessionResolver {
        current,
        now,
        wrong_reference: false,
    };
    let result = revalidate_sensitive_principal(
        &accepted,
        &resolver,
        &OriginalStatus(original.clone()),
        now,
    )
    .await
    .unwrap();
    assert_eq!(result, accepted);
    assert_eq!(result.reference(), original);
    // The opt-in does not weaken the legacy exact-credential path.
    assert!(
        revalidate_sensitive_principal(
            &accepted,
            &Resolver {
                current: resolver.current.clone(),
                fail: false,
            },
            &OriginalStatus(original.clone()),
            now,
        )
        .await
        .is_err()
    );
    let mut short = resolver.current.clone();
    if let AuthPrincipal::User(user) = &mut short {
        user.token_claims.expires_at = Some(now + time::Duration::seconds(1));
    }
    let proof = ResolvedPrincipal::from_current_session(original, short.clone(), now).unwrap();
    assert_eq!(
        proof.principal().reference().expires_at,
        short.reference().expires_at
    );
    let resolver = CurrentSessionResolver {
        current: short,
        now,
        wrong_reference: false,
    };
    assert!(
        revalidate_sensitive_principal(
            &accepted,
            &resolver,
            &Status(Some(TokenStatus::Active)),
            now + time::Duration::seconds(2),
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn current_session_proof_rejects_wrong_original_and_invalid_current_bindings() {
    let (accepted, current, now) = ordinary_session_pair().await;
    let original = accepted.reference();
    let resolver = CurrentSessionResolver {
        current: current.clone(),
        now,
        wrong_reference: true,
    };
    assert!(
        revalidate_sensitive_principal(
            &accepted,
            &resolver,
            &OriginalStatus(original.clone()),
            now,
        )
        .await
        .is_err()
    );
    for change in 0..15 {
        let mut wrong = current.clone();
        let AuthPrincipal::User(user) = &mut wrong else {
            unreachable!()
        };
        match change {
            0 => user.user_id = "other".into(),
            1 => user.session_id = Uuid::new_v4(),
            2 => user.token_claims.session_family_id = Some("other-family".into()),
            3 => user.token_claims.tenant_id = Some("other-tenant".into()),
            4 => user.token_claims.grant_kind = Some(AccessTokenGrantKind::Sessionless),
            5 => user.token_claims.grant_kind = Some(AccessTokenGrantKind::SessionBoundDelegation),
            6 => user.token_claims.session_version = None,
            7 => user.token_claims.session_version = Some(String::new()),
            8 => user.token_claims.expires_at = None,
            9 => user.token_claims.expires_at = Some(now),
            10 => user.token_claims.resource_id = Some("different-resource".into()),
            11 => user.token_claims.grant_kind = None,
            12 => user.token_claims.session_version = Some("x".repeat(257)),
            13 => {
                user.token_claims.actor = Some(crate::ActorIdentity {
                    sub: "other-actor".into(),
                    amr: vec![],
                })
            }
            _ => {
                user.token_claims.operation = Some(ExactOperationBinding {
                    operation_name: "other".into(),
                    document_sha256: "00".repeat(32),
                })
            }
        }
        assert!(
            ResolvedPrincipal::from_current_session(original.clone(), wrong, now).is_err(),
            "change {change}"
        );
    }
    for change in 0..7 {
        let mut wrong = original.clone();
        match change {
            0 => wrong.session_version = Some("different-version".into()),
            1 => wrong.token_id = None,
            2 => wrong.session_family_id = None,
            3 => wrong.grant_kind = Some(AccessTokenGrantKind::Sessionless),
            4 => wrong.grant_kind = Some(AccessTokenGrantKind::SessionBoundDelegation),
            5 => wrong.expires_at = None,
            _ => wrong.expires_at = Some(now),
        }
        assert!(
            ResolvedPrincipal::from_current_session(wrong, current.clone(), now).is_err(),
            "original {change}"
        );
    }
    let mut versioned = original;
    versioned.session_version = Some("current-v1".into());
    assert!(ResolvedPrincipal::from_current_session(versioned, current, now).is_ok());
}

#[tokio::test]
async fn current_session_proof_never_widens_any_grant_and_fails_closed_on_missing_status() {
    let (accepted, mut current, now) = ordinary_session_pair().await;
    let AuthPrincipal::User(user) = &mut current else {
        unreachable!()
    };
    user.roles.push("new-admin".into());
    user.scopes.push("records.*".into());
    user.token_claims
        .authorization_roles
        .push("catalog.admin".into());
    let mut resolver = CurrentSessionResolver {
        current,
        now,
        wrong_reference: false,
    };
    let result = revalidate_sensitive_principal(
        &accepted,
        &resolver,
        &OriginalStatus(accepted.reference()),
        now,
    )
    .await
    .unwrap();
    assert_eq!(result, accepted);
    let AuthPrincipal::User(user) = &mut resolver.current else {
        unreachable!()
    };
    user.roles.retain(|role| role != "reader");
    user.scopes.retain(|scope| scope != "records.read");
    user.token_claims
        .authorization_roles
        .retain(|role| role != "catalog.reader");
    let narrowed = revalidate_sensitive_principal(
        &accepted,
        &resolver,
        &OriginalStatus(accepted.reference()),
        now,
    )
    .await
    .unwrap();
    assert!(narrowed.roles().is_empty());
    assert!(narrowed.scopes().is_empty());
    let AuthPrincipal::User(user) = narrowed else {
        unreachable!()
    };
    assert!(user.token_claims.authorization_roles.is_empty());
    for status in [None, Some(TokenStatus::Revoked), Some(TokenStatus::Expired)] {
        assert!(
            revalidate_sensitive_principal(&accepted, &resolver, &Status(status), now)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn sensitive_revalidation_clamps_expiry_to_shorter_current_deadline() {
    let (accepted, mut current, now) = ordinary_session_pair().await;
    let tighter = now + time::Duration::minutes(2);
    if let AuthPrincipal::User(user) = &mut current {
        user.token_claims.expires_at = Some(tighter);
    }
    let resolver = CurrentSessionResolver {
        current,
        now,
        wrong_reference: false,
    };
    let narrowed = revalidate_sensitive_principal(
        &accepted,
        &resolver,
        &OriginalStatus(accepted.reference()),
        now,
    )
    .await
    .unwrap();
    assert_eq!(narrowed.expires_at(), Some(tighter));

    // API token expiry is also clamped to current's shorter deadline.
    let api_token = ApiTokenPrincipal {
        token_id: Uuid::new_v4(),
        subject: "svc-clamp".into(),
        principal_kind: ApiTokenPrincipalKind::service(),
        scopes: vec!["records.read".into()],
        audience: Some("api".into()),
        resource_type: None,
        resource_id: None,
        expires_at: now + time::Duration::hours(2),
    };
    let mut tighter_api = api_token.clone();
    tighter_api.expires_at = now + time::Duration::minutes(5);
    let api_resolver = Resolver {
        current: AuthPrincipal::ApiToken(tighter_api.clone()),
        fail: false,
    };
    let narrowed_api = revalidate_sensitive_principal(
        &AuthPrincipal::ApiToken(api_token),
        &api_resolver,
        &Status(Some(TokenStatus::Active)),
        now,
    )
    .await
    .unwrap();
    assert_eq!(narrowed_api.expires_at(), Some(tighter_api.expires_at));
}

struct HierarchicalDelegationResolver {
    parent: AuthPrincipal,
    now: OffsetDateTime,
    matcher: HierarchicalScopeMatch,
}

#[async_trait]
impl CurrentPrincipalResolver for HierarchicalDelegationResolver {
    async fn resolve(
        &self,
        reference: &PrincipalReference,
    ) -> crate::AuthResult<ResolvedPrincipal> {
        ResolvedPrincipal::new_with_scope_matcher(
            reference.clone(),
            self.parent.clone(),
            self.now,
            &self.matcher,
        )
    }
}

#[tokio::test]
async fn sensitive_revalidation_supports_hierarchical_scope_matcher_without_widening() {
    let (accepted, mut current, now) = ordinary_session_pair().await;
    if let AuthPrincipal::User(user) = &mut current {
        user.scopes = vec!["records.*".into()];
    }
    let resolver = CurrentSessionResolver {
        current,
        now,
        wrong_reference: false,
    };
    // Exact matching wipes records.read when current holds records.*.
    let exact = revalidate_sensitive_principal(
        &accepted,
        &resolver,
        &OriginalStatus(accepted.reference()),
        now,
    )
    .await
    .unwrap();
    assert!(exact.scopes().is_empty());

    // Hierarchical matching retains records.read without widening to records.*.
    let matcher = HierarchicalScopeMatch::with_defaults();
    let hierarchical = revalidate_sensitive_principal_with_scope_matcher(
        &accepted,
        &resolver,
        &OriginalStatus(accepted.reference()),
        now,
        &matcher,
    )
    .await
    .unwrap();
    assert_eq!(hierarchical.scopes(), ["records.read"]);

    // Delegation with narrowed scope under wildcard parent also survives.
    let AuthPrincipal::User(mut parent) = accepted.clone() else {
        unreachable!()
    };
    parent.token_claims.session_version = Some("v1".into());
    parent.scopes = vec!["records.*".into()];
    let mut delegated = parent.clone();
    delegated.scopes = vec!["records.read".into()];
    delegated.token_claims.grant_kind = Some(AccessTokenGrantKind::SessionBoundDelegation);
    delegated.token_claims.jti = Some("delegated-token".into());
    let delegated_principal = AuthPrincipal::User(delegated);
    let delegation_resolver = HierarchicalDelegationResolver {
        parent: AuthPrincipal::User(parent),
        now,
        matcher: matcher.clone(),
    };
    let narrowed_delegation = revalidate_sensitive_principal_with_scope_matcher(
        &delegated_principal,
        &delegation_resolver,
        &DelegationStatus(TokenStatus::Active),
        now,
        &matcher,
    )
    .await
    .unwrap();
    assert_eq!(narrowed_delegation.scopes(), ["records.read"]);
}

#[tokio::test]
async fn sensitive_revalidation_returns_api_token_expired_for_expired_api_tokens() {
    let now = OffsetDateTime::now_utc();
    let token = ApiTokenPrincipal {
        token_id: Uuid::new_v4(),
        subject: "svc-expiry".into(),
        principal_kind: ApiTokenPrincipalKind::service(),
        scopes: vec!["read".into()],
        audience: None,
        resource_type: None,
        resource_id: None,
        expires_at: now + time::Duration::hours(1),
    };
    let accepted = AuthPrincipal::ApiToken(token.clone());
    let resolver = Resolver {
        current: accepted.clone(),
        fail: false,
    };

    // Expired accepted API token.
    let mut expired_accepted = token.clone();
    expired_accepted.expires_at = now;
    assert!(matches!(
        revalidate_sensitive_principal(
            &AuthPrincipal::ApiToken(expired_accepted),
            &resolver,
            &Status(Some(TokenStatus::Active)),
            now,
        )
        .await,
        Err(AuthError::ApiTokenExpired)
    ));

    // Checker reports Expired for API token.
    assert!(matches!(
        revalidate_sensitive_principal(
            &accepted,
            &resolver,
            &Status(Some(TokenStatus::Expired)),
            now,
        )
        .await,
        Err(AuthError::ApiTokenExpired)
    ));

    // Current API token expired at resolver.
    let mut expired_current = token;
    expired_current.expires_at = now - time::Duration::seconds(1);
    let expired_resolver = Resolver {
        current: AuthPrincipal::ApiToken(expired_current),
        fail: false,
    };
    assert!(matches!(
        revalidate_sensitive_principal(
            &accepted,
            &expired_resolver,
            &Status(Some(TokenStatus::Active)),
            now,
        )
        .await,
        Err(AuthError::ApiTokenExpired)
    ));
}

#[tokio::test]
async fn sensitive_revalidation_reconciles_assurance_mfa_and_organization_id() {
    let (mut accepted, mut current, now) = ordinary_session_pair().await;
    let auth_at = OffsetDateTime::from_unix_timestamp(now.unix_timestamp()).unwrap();
    let assurance = SessionAssurance::new(
        auth_at,
        ["pwd", "otp"],
        Some("urn:example:loa:2".into()),
        Some("corp".into()),
        MfaAcceptance::Satisfied,
    )
    .unwrap();
    for principal in [&mut accepted, &mut current] {
        let AuthPrincipal::User(user) = principal else {
            unreachable!()
        };
        user.token_claims.organization_id = Some("org-1".into());
        user.token_claims.auth_time = Some(assurance.auth_time());
        user.token_claims.amr = Some(assurance.methods.clone());
        user.token_claims.acr = assurance.acr.clone();
        user.session = user.session.clone().with_assurance(assurance.clone());
    }

    // Mismatched organization_id fails closed.
    let mut wrong_org = current.clone();
    if let AuthPrincipal::User(user) = &mut wrong_org {
        user.token_claims.organization_id = Some("org-2".into());
    }
    assert!(matches!(
        revalidate_sensitive_principal(
            &accepted,
            &CurrentSessionResolver {
                current: wrong_org,
                now,
                wrong_reference: false,
            },
            &OriginalStatus(accepted.reference()),
            now,
        )
        .await,
        Err(AuthError::Forbidden)
    ));

    // Downgraded MFA + dropped AMR method + dropped ACR on current take effect.
    let mut downgraded = current.clone();
    if let AuthPrincipal::User(user) = &mut downgraded {
        let weaker = SessionAssurance::new(
            auth_at,
            ["pwd"],
            None,
            Some("corp".into()),
            MfaAcceptance::Unsatisfied,
        )
        .unwrap();
        user.token_claims.amr = Some(weaker.methods.clone());
        user.token_claims.acr = None;
        user.session = user.session.clone().with_assurance(weaker);
    }
    let narrowed = revalidate_sensitive_principal(
        &accepted,
        &CurrentSessionResolver {
            current: downgraded,
            now,
            wrong_reference: false,
        },
        &OriginalStatus(accepted.reference()),
        now,
    )
    .await
    .unwrap();
    let AuthPrincipal::User(narrowed_user) = narrowed else {
        unreachable!()
    };
    assert!(!narrowed_user.session.mfa.satisfied);
    assert_eq!(narrowed_user.token_claims.amr, Some(vec!["pwd".into()]));
    assert_eq!(narrowed_user.token_claims.acr, None);
    let narrowed_assurance = narrowed_user.session.assurance.as_ref().unwrap();
    assert_eq!(narrowed_assurance.mfa, MfaAcceptance::Unsatisfied);
    assert_eq!(narrowed_assurance.methods, vec!["pwd".to_string()]);
    assert_eq!(narrowed_assurance.acr, None);

    // Cleared assurance on current clears accepted assurance & MFA completely.
    let mut cleared = current;
    if let AuthPrincipal::User(user) = &mut cleared {
        user.session.assurance = None;
        user.session.mfa = MfaState::default();
        user.token_claims.auth_time = None;
        user.token_claims.amr = None;
        user.token_claims.acr = None;
    }
    let cleared_result = revalidate_sensitive_principal(
        &accepted,
        &CurrentSessionResolver {
            current: cleared,
            now,
            wrong_reference: false,
        },
        &OriginalStatus(accepted.reference()),
        now,
    )
    .await
    .unwrap();
    let AuthPrincipal::User(cleared_user) = cleared_result else {
        unreachable!()
    };
    assert!(cleared_user.session.assurance.is_none());
    assert!(!cleared_user.session.mfa.satisfied);
    assert_eq!(cleared_user.token_claims.auth_time, None);
    assert_eq!(cleared_user.token_claims.amr, None);
    assert_eq!(cleared_user.token_claims.acr, None);
}
