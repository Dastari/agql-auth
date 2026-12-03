use time::OffsetDateTime;
use uuid::Uuid;

use super::AuthService;
use super::password::{DUMMY_PASSWORD_HASH, is_verifiable_password_hash};
use super::rate_limit::{account_rate_limit_key, principal_rate_limit_key};
use crate::AuthResult;
use crate::assurance::{
    MfaAcceptance, RefreshableTokenMetadata, SessionAssurance, StepUpAuthentication,
};
use crate::claims::{AccessTokenGrantKind, AccessTokenMetadata};
use crate::clock::Clock;
use crate::config::ClientMetadata;
use crate::errors::AuthError;
use crate::models::{
    AuthPayload, AuthRateLimitFlow, AuthUser, RefreshTokenRevocationReason, StoredRefreshToken,
};
use crate::refresh_reuse_grace::{RefreshReuseGraceEvent, can_replace_newest, superseded_within};
use crate::session::{AuthMethod, SessionContext};
use crate::stores::{RefreshTokenStore, UserStore};
use crate::util::{dedupe_stable, generate_opaque_token, hash_refresh_token};

const MAX_REFRESH_REUSE_GRACE_RETRIES: usize = 32;

impl<U, R> AuthService<U, R>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
{
    /// Performs password login and issues a local session.
    /// Password work awaits the bounded pool; saturation returns
    /// `AuthServiceUnavailable` and refunds the reserved attempt, so throttle
    /// the login route at the edge as well (see
    /// [`PasswordWorkPool`](crate::PasswordWorkPool)).
    ///
    /// The returned [`AuthPayload`] contains a short-lived local JWT access
    /// token and an opaque refresh token.
    ///
    /// Every admitted attempt is counted against the principal bucket as a
    /// credential failure before any password work. The principal bucket is the
    /// resolved local user ID when the store finds an account, otherwise the
    /// normalized submitted principal. A store that cannot record the attempt
    /// fails closed with `AuthServiceUnavailable` before verification, so no
    /// outcome depends on the password. The client bucket (the IP address) is
    /// checked before the work and records only failed attempts, so concurrent
    /// correct logins behind one address never throttle each other. Success
    /// clears the principal bucket and leaves the client bucket unchanged.
    ///
    /// Unknown principals and stored hashes this crate cannot verify perform
    /// one dummy Argon2 verification and return
    /// [`AuthError::InvalidCredentials`]. Disabled accounts verify their stored
    /// hash and return [`AuthError::UserDisabled`] only for the correct
    /// password; that attempt stays counted, never clears counters and never
    /// issues a session. Password work awaits the process-wide bounded pool;
    /// saturation returns `AuthServiceUnavailable` and refunds the attempt,
    /// because no password was checked.
    pub async fn login(
        &self,
        principal: &str,
        password: &str,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        if principal.trim().is_empty() {
            return Err(AuthError::InvalidCredentials);
        }
        let policy = &self.config.rate_limits.credential;
        let client_keys = self.rate_limit_keys(AuthRateLimitFlow::PasswordLogin, None, &metadata);
        let client_permit = self.reject_if_rate_limited(policy, &client_keys).await?;

        let user = self.user_store.find_user_by_principal(principal).await?;
        if user.as_ref().is_some_and(|user| user.id.trim().is_empty()) {
            return Err(AuthError::AuthServiceUnavailable);
        }
        let principal_key = user.as_ref().map_or_else(
            || principal_rate_limit_key(AuthRateLimitFlow::PasswordLogin, principal.trim()),
            |user| account_rate_limit_key(AuthRateLimitFlow::PasswordLogin, &user.id),
        );
        let mut permit = self
            .reject_if_rate_limited(policy, &[principal_key])
            .await?;
        permit.extend(client_permit);
        let reservation = self
            .reserve_credential_attempt_with_permit(policy, permit)
            .await?;

        // Unknown accounts and unverifiable stored hashes use the same fixed
        // dummy work as a real verification, independent of the password.
        let user = user.filter(|user| is_verifiable_password_hash(&user.password_hash));
        let verified = self
            .verify_password_async(
                password,
                user.as_ref()
                    .map_or(DUMMY_PASSWORD_HASH, |user| user.password_hash.as_str()),
            )
            .await;
        match verified {
            Ok(()) => {}
            Err(AuthError::AuthServiceUnavailable) => {
                self.refund_rate_limit_reservation(policy, reservation)
                    .await?;
                return Err(AuthError::AuthServiceUnavailable);
            }
            Err(_) => {
                self.settle_rate_limit_failure(policy, reservation).await?;
                return Err(AuthError::InvalidCredentials);
            }
        }
        let Some(user) = user else {
            self.settle_rate_limit_failure(policy, reservation).await?;
            return Err(AuthError::InvalidCredentials);
        };
        if user.disabled {
            // Proven password, still a counted failure: never clear or issue.
            self.settle_rate_limit_failure(policy, reservation).await?;
            return Err(AuthError::UserDisabled);
        }

        // Queueing and counter-store awaits can outlive the original user
        // snapshot. Observe current authority immediately before settling
        // success and creating a session.
        let current = match self
            .load_enabled_user(&user.id, || AuthError::InvalidCredentials)
            .await
        {
            Ok(current) => current,
            Err(err @ (AuthError::InvalidCredentials | AuthError::UserDisabled)) => {
                self.settle_rate_limit_failure(policy, reservation).await?;
                return Err(err);
            }
            Err(err @ AuthError::AuthServiceUnavailable) => {
                self.refund_rate_limit_reservation(policy, reservation)
                    .await?;
                return Err(err);
            }
            Err(err) => {
                let _ = self
                    .refund_rate_limit_reservation(policy, reservation)
                    .await;
                return Err(err);
            }
        };
        if current.password_hash != user.password_hash {
            self.settle_rate_limit_failure(policy, reservation).await?;
            return Err(AuthError::InvalidCredentials);
        }
        self.settle_rate_limit_success(policy, reservation).await?;
        let user = current;

        let session_id = Uuid::new_v4();
        let session_family_id = Uuid::new_v4();
        let auth_user = AuthUser {
            user_id: user.id.clone(),
            session_id,
            roles: dedupe_stable(user.roles.clone()),
            scopes: dedupe_stable(user.scopes.clone()),
            session: SessionContext::for_auth_method(AuthMethod::Password),
            token_claims: AccessTokenMetadata {
                session_family_id: Some(session_family_id.to_string()),
                ..AccessTokenMetadata::default()
            },
        };

        self.issue_auth_payload(
            auth_user,
            session_family_id,
            metadata,
            crate::RefreshGrantSource::StoredUser,
        )
        .await
    }

    /// Rotates a refresh token and returns a new local session payload.
    ///
    /// Reuse of a revoked refresh token is treated as replay and revokes the
    /// token family through the configured store. Roles/scopes are intersected
    /// with current authority and never widen. Host-issued grants require an
    /// installed [`crate::RefreshGrantAuthority`]; legacy records require login.
    /// The authority read precedes atomic store rotation; cross-store fencing
    /// for concurrent permission changes remains the host's responsibility.
    pub async fn refresh(
        &self,
        refresh_token: &str,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.rotate_session(refresh_token, metadata, None).await
    }

    /// Rotates one refreshable session after a successful host-verified step-up.
    ///
    /// The injected clock supplies the genuine step-up time. Only the session
    /// identified by `refresh_token` is changed; unrelated sessions and token
    /// families are untouched. Calling this method is the host's assertion that
    /// the supplied methods/ACR satisfy its MFA policy. A step-up without at
    /// least one method is refused with [`AuthError::InvalidConfiguration`] and
    /// rotates nothing.
    pub async fn step_up_session(
        &self,
        refresh_token: &str,
        step_up: StepUpAuthentication,
        metadata: ClientMetadata,
        clock: &dyn Clock,
    ) -> AuthResult<AuthPayload> {
        if step_up.methods.is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "step-up requires at least one authentication method".to_string(),
            ));
        }
        let assurance = SessionAssurance::new(
            clock.now(),
            step_up.methods,
            step_up.acr,
            step_up.context,
            MfaAcceptance::Satisfied,
        )
        .map_err(|error| AuthError::InvalidConfiguration(error.to_string()))?;
        self.rotate_session(refresh_token, metadata, Some(assurance))
            .await
    }

    async fn rotate_session(
        &self,
        refresh_token: &str,
        metadata: ClientMetadata,
        assurance_override: Option<SessionAssurance>,
    ) -> AuthResult<AuthPayload> {
        let now = self.session_clock.now();
        let token_hash = hash_refresh_token(refresh_token);
        let existing = self
            .refresh_store
            .find_refresh_token_by_hash(&token_hash)
            .await?
            .ok_or(AuthError::InvalidRefreshToken)?;

        if existing.is_revoked() {
            if let Some(payload) = self
                .reissue_within_reuse_grace(&existing, &metadata, &assurance_override)
                .await?
            {
                return Ok(payload);
            }
            self.refresh_store
                .revoke_refresh_token_family(
                    existing.session_family_id,
                    now,
                    RefreshTokenRevocationReason::ReplayDetected,
                )
                .await?;
            return Err(AuthError::RefreshTokenReplayDetected);
        }

        if existing.is_expired(now) {
            self.refresh_store
                .revoke_refresh_token(
                    existing.id,
                    now,
                    None,
                    RefreshTokenRevocationReason::Expired,
                )
                .await?;
            return Err(AuthError::RefreshTokenExpired);
        }

        let (new_raw_refresh_token, new_record, access_token, access_token_expires_at, user) = self
            .prepare_rotation(
                &existing,
                None,
                metadata.clone(),
                assurance_override.clone(),
                now,
            )
            .await?;

        let new_record_expires_at = new_record.expires_at;
        let rotated = self
            .refresh_store
            .rotate_refresh_token(
                existing.id,
                new_record,
                now,
                metadata.ip_address.clone(),
                metadata.user_agent.clone(),
            )
            .await?;

        if !rotated {
            if self.refresh_reuse_grace.is_some() {
                // The record read above is stale: re-read why this call lost.
                let current = self
                    .refresh_store
                    .find_refresh_token_by_hash(&token_hash)
                    .await?;
                if let Some(current) = current
                    && let Some(payload) = self
                        .reissue_within_reuse_grace(&current, &metadata, &assurance_override)
                        .await?
                {
                    return Ok(payload);
                }
            }
            self.refresh_store
                .revoke_refresh_token_family(
                    existing.session_family_id,
                    now,
                    RefreshTokenRevocationReason::ReplayDetected,
                )
                .await?;
            return Err(AuthError::RefreshTokenReplayDetected);
        }

        Ok(AuthPayload {
            user,
            access_token,
            access_token_expires_at,
            refresh_token: new_raw_refresh_token,
            refresh_token_expires_at: new_record_expires_at,
        })
    }

    /// Issues the next token for `presented` if the reuse grace covers it.
    ///
    /// `Ok(None)` means the reuse is replay. The family's newest token is read
    /// and then replaced through [`RefreshTokenStore::rotate_refresh_token`],
    /// which is a compare-and-swap on that token. If another call replaced it
    /// first, this reads the new one and rebuilds the replacement, so each commit
    /// moves the one live token and no caller can branch the family. A reuse only
    /// ever writes the newest token: the presented token's `revoked_at`, and so
    /// its window, cannot move.
    async fn reissue_within_reuse_grace(
        &self,
        presented: &StoredRefreshToken,
        metadata: &ClientMetadata,
        assurance_override: &Option<SessionAssurance>,
    ) -> AuthResult<Option<AuthPayload>> {
        let Some(window) = self.refresh_reuse_grace else {
            return Ok(None);
        };

        for _ in 0..MAX_REFRESH_REUSE_GRACE_RETRIES {
            let now = self.session_clock.now();
            if !superseded_within(presented, now, window) {
                return Ok(None);
            }
            // None: the store has no support. Empty: the family has been revoked.
            // More than one: the store has broken its contract.
            let Some(live) = self
                .refresh_store
                .find_live_refresh_tokens_in_family(presented.session_family_id)
                .await?
            else {
                return Ok(None);
            };
            let [newest] = live.as_slice() else {
                return Ok(None);
            };
            if !can_replace_newest(presented, newest, now) {
                return Ok(None);
            }

            let (new_raw_refresh_token, new_record, access_token, access_token_expires_at, user) =
                self.prepare_rotation(
                    presented,
                    Some(newest),
                    metadata.clone(),
                    assurance_override.clone(),
                    now,
                )
                .await?;

            let new_record_id = new_record.id;
            let new_record_expires_at = new_record.expires_at;
            let replaced = self
                .refresh_store
                .rotate_refresh_token(
                    newest.id,
                    new_record,
                    now,
                    metadata.ip_address.clone(),
                    metadata.user_agent.clone(),
                )
                .await?;
            if !replaced {
                continue;
            }

            if let (Some(observer), Some(presented_revoked_at)) =
                (&self.refresh_reuse_grace_observer, presented.revoked_at)
            {
                observer
                    .refresh_reuse_granted(&RefreshReuseGraceEvent {
                        session_family_id: presented.session_family_id,
                        session_id: presented.session_id,
                        user_id: presented.user_id.clone(),
                        presented_token_id: presented.id,
                        presented_revoked_at,
                        superseded_token_id: newest.id,
                        replacement_token_id: new_record_id,
                        occurred_at: now,
                        ip_address: metadata.ip_address.clone(),
                        user_agent: metadata.user_agent.clone(),
                    })
                    .await;
            }

            return Ok(Some(AuthPayload {
                user,
                access_token,
                access_token_expires_at,
                refresh_token: new_raw_refresh_token,
                refresh_token_expires_at: new_record_expires_at,
            }));
        }

        // Contention, not evidence of theft: leave the family alone. The caller
        // can retry while the window lasts.
        Err(AuthError::Store(
            "refresh reuse grace retry limit exceeded".to_string(),
        ))
    }

    /// Builds the replacement for `source` under current authority.
    ///
    /// On a grace reuse `newest` is the family's live token. Session, assurance
    /// and metadata still come from `source`, and every grant must also be in
    /// `newest`, so a reuse never exceeds what either token would rotate to.
    async fn prepare_rotation(
        &self,
        source: &StoredRefreshToken,
        newest: Option<&StoredRefreshToken>,
        metadata: ClientMetadata,
        assurance_override: Option<SessionAssurance>,
        now: OffsetDateTime,
    ) -> AuthResult<(String, StoredRefreshToken, String, OffsetDateTime, AuthUser)> {
        let user = self
            .load_enabled_user(&source.user_id, || AuthError::InvalidRefreshToken)
            .await?;

        let current_grant = match source.grant_source {
            crate::RefreshGrantSource::StoredUser => crate::CurrentRefreshGrant {
                roles: user.roles.clone(),
                scopes: user.scopes.clone(),
            },
            crate::RefreshGrantSource::Host => {
                self.refresh_grant_authority
                    .as_ref()
                    .ok_or(AuthError::Forbidden)?
                    .current_grant(newest.unwrap_or(source), &user)
                    .await?
            }
            crate::RefreshGrantSource::Legacy => return Err(AuthError::Forbidden),
        };
        let roles = source
            .roles
            .iter()
            .filter(|role| current_grant.roles.contains(role))
            .filter(|role| newest.is_none_or(|newest| newest.roles.contains(role)))
            .cloned()
            .collect();
        let scopes = source
            .scopes
            .iter()
            .filter(|scope| current_grant.scopes.contains(scope))
            .filter(|scope| newest.is_none_or(|newest| newest.scopes.contains(scope)))
            .cloned()
            .collect();
        let authorization_role_ceiling: Vec<String> = source
            .authorization_roles
            .iter()
            .filter(|role| newest.is_none_or(|newest| newest.authorization_roles.contains(role)))
            .cloned()
            .collect();

        let mut session = source.session.clone();
        if let Some(assurance) = assurance_override {
            session = session.with_assurance(assurance);
        }
        let refreshable_metadata = source.refreshable_metadata.clone().unwrap_or_default();
        let auth_time = session.assurance.as_ref().map(SessionAssurance::auth_time);
        let amr = session
            .assurance
            .as_ref()
            .map(|value| value.methods.clone());
        let acr = session
            .assurance
            .as_ref()
            .and_then(|value| value.acr.clone());
        let auth_user = AuthUser {
            user_id: user.id.clone(),
            session_id: source.session_id,
            roles: dedupe_stable(roles),
            scopes: dedupe_stable(scopes),
            session,
            token_claims: AccessTokenMetadata {
                session_family_id: Some(source.session_family_id.to_string()),
                tenant_id: refreshable_metadata.tenant_id,
                organization_id: refreshable_metadata.organization_id,
                actor: refreshable_metadata.actor,
                auth_time,
                amr,
                acr,
                correlation_id: refreshable_metadata.correlation_id,
                ..AccessTokenMetadata::default()
            },
        };

        let session_expires_at = [Some(source), newest]
            .into_iter()
            .flatten()
            .filter_map(|record| self.session_deadline(record))
            .min();
        self.issue_tokens_only(
            auth_user,
            source.session_family_id,
            metadata,
            now,
            source.grant_source,
            Some(&authorization_role_ceiling),
            session_expires_at,
        )
        .await
    }

    /// The absolute deadline a replacement for `record` inherits.
    ///
    /// A record without one, from before the setting or from a store that does
    /// not persist it, is not extended past its own expiry while a maximum
    /// lifetime is configured.
    fn session_deadline(&self, record: &StoredRefreshToken) -> Option<OffsetDateTime> {
        record
            .session_expires_at
            .or(self.config.max_session_lifetime.map(|_| record.expires_at))
    }

    /// Revokes every refresh token of a user, in every session family.
    ///
    /// Call this when disabling a user, after a password change or reset, and
    /// for "sign out everywhere". Returns the number of tokens revoked. Access
    /// tokens already issued stay valid until they expire, so pair it with
    /// short access-token lifetimes or a status check. Store errors are
    /// returned; nothing is reported as revoked unless the store did it.
    pub async fn revoke_user_sessions(
        &self,
        user_id: &str,
        reason: RefreshTokenRevocationReason,
    ) -> AuthResult<u64> {
        self.refresh_store
            .revoke_refresh_tokens_for_user(user_id, self.session_clock.now(), reason)
            .await
    }

    /// Ends the session that `refresh_token` belongs to.
    ///
    /// Use `revoke_family = true` for sign-out. It revokes every token in the
    /// session family.
    ///
    /// With `false`, only the presented token is revoked while it is the
    /// family's live token. A token that rotation has superseded, before or
    /// during this call, is a reuse signal: its successor may be held by
    /// someone else, so the whole family is revoked, with
    /// [`RefreshTokenRevocationReason::ReplayDetected`] when it was already
    /// superseded. Either way no token of the family stays live. A token
    /// revoked for another reason, or an unknown token, changes nothing.
    pub async fn logout(&self, refresh_token: &str, revoke_family: bool) -> AuthResult<()> {
        let now = self.session_clock.now();
        let token_hash = hash_refresh_token(refresh_token);
        let Some(existing) = self
            .refresh_store
            .find_refresh_token_by_hash(&token_hash)
            .await?
        else {
            return Ok(());
        };

        if revoke_family {
            return self
                .refresh_store
                .revoke_refresh_token_family(
                    existing.session_family_id,
                    now,
                    RefreshTokenRevocationReason::Logout,
                )
                .await;
        }
        if existing.is_revoked() {
            if existing.replaced_by_token_id.is_none() {
                // Already ended by sign-out, expiry or revocation. A second
                // revocation could only move `revoked_at`.
                return Ok(());
            }
            return self
                .refresh_store
                .revoke_refresh_token_family(
                    existing.session_family_id,
                    now,
                    RefreshTokenRevocationReason::ReplayDetected,
                )
                .await;
        }

        self.refresh_store
            .revoke_refresh_token(existing.id, now, None, RefreshTokenRevocationReason::Logout)
            .await?;
        // The store leaves a token that a concurrent rotation revoked first
        // unchanged, so read again: a successor must not outlive the sign-out.
        let rotated = self
            .refresh_store
            .find_refresh_token_by_hash(&token_hash)
            .await?
            .is_none_or(|current| current.replaced_by_token_id.is_some());
        if rotated {
            self.refresh_store
                .revoke_refresh_token_family(
                    existing.session_family_id,
                    now,
                    RefreshTokenRevocationReason::Logout,
                )
                .await?;
        }
        Ok(())
    }

    /// Issues a local session for a user already verified by the trusted host.
    ///
    /// This is an issuance primitive, not a credential verifier: it does not
    /// load the user, check disabled/deleted state, validate a code/assertion,
    /// or authorize caller-supplied roles. Resolve current identity/grants and
    /// verify evidence first. The auth-method label does not establish MFA.
    /// Host-issued refresh requires [`Self::with_refresh_grant_authority`].
    /// See [`Self::issue_verified_user_session_with_scopes`] for a complete
    /// challenge-to-session example and the
    /// [complete host-flow guide](https://github.com/Dastari/agql-auth/blob/main/docs/secure-primitive-flows.md).
    pub async fn issue_verified_user_session(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        auth_method: AuthMethod,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.issue_verified_user_session_with_scopes(
            user_id,
            roles,
            Vec::new(),
            auth_method,
            metadata,
        )
        .await
    }

    /// Issues a local session with grants already authorized by the trusted host.
    ///
    /// Does not independently verify identity, current user state, grant ownership
    /// or authentication evidence. Never pass request-selected roles/scopes here.
    /// Configure [`Self::with_refresh_grant_authority`] for subsequent refresh.
    /// This example consumes a bound challenge and reads current user authority;
    /// delivery, channel/CSRF controls and cross-store transaction fencing remain
    /// host responsibilities. Failed lookup/issuance leaves the challenge consumed.
    ///
    /// ```no_run
    /// # use agql_auth::*;
    /// # async fn email_code_login<U: UserStore + 'static, R: RefreshTokenStore + 'static, C: LoginChallengeStore>(
    /// # auth: &AuthService<U, R>, users: &U, challenges: &C, challenge_id: uuid::Uuid,
    /// # submitted_code: &str, metadata: ClientMetadata) -> AuthResult<AuthPayload> {
    /// let verified = auth.verify_login_challenge_with_metadata(
    ///     challenges, challenge_id, submitted_code, metadata.clone(),
    /// ).await?;
    /// let user = users.find_user_by_principal(&verified.principal).await?
    ///     .ok_or(AuthError::InvalidCredentials)?;
    /// if user.disabled { return Err(AuthError::UserDisabled); }
    /// auth.issue_verified_user_session_with_scopes(
    ///     user.id.clone(),
    ///     user.roles.clone(),
    ///     user.scopes.clone(),
    ///     AuthMethod::EmailCode,
    ///     metadata,
    /// ).await
    /// # }
    /// ```
    pub async fn issue_verified_user_session_with_scopes(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
        auth_method: AuthMethod,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.issue_session_for_user_with_scopes(
            user_id,
            roles,
            scopes,
            SessionContext::for_auth_method(auth_method),
            metadata,
        )
        .await
    }

    /// Issues a local session from host-verified identity and context.
    ///
    /// Shares the trusted-caller contract of [`Self::issue_verified_user_session`];
    /// an explicit context is a host assertion, not verification of its contents.
    pub async fn issue_session_for_user(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        session: SessionContext,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.issue_session_for_user_with_scopes(user_id, roles, Vec::new(), session, metadata)
            .await
    }

    /// Issues a local session from host-authorized grants and context.
    ///
    /// Shares the trusted-caller contract of
    /// [`Self::issue_verified_user_session_with_scopes`]. It does not read user
    /// state or validate external authentication evidence.
    pub async fn issue_session_for_user_with_scopes(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
        session: SessionContext,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.issue_session_for_user_with_metadata(
            user_id,
            roles,
            scopes,
            session,
            RefreshableTokenMetadata::default(),
            metadata,
        )
        .await
    }

    /// Issues a refreshable session with host-validated assurance and an
    /// explicitly refresh-safe subset of standard access-token metadata.
    ///
    /// Existing issuance methods call this with no assurance or refreshable
    /// metadata. Sender/resource bindings and arbitrary custom claims are not
    /// accepted here because their validity may be per-token. This records host
    /// grant provenance; refresh requires [`Self::with_refresh_grant_authority`],
    /// including when the host verified a password itself. Structural assurance
    /// validation cannot establish that evidence happened: current identity,
    /// enabled state, grant ownership and MFA acceptance are host assertions.
    pub async fn issue_session_for_user_with_metadata(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
        mut session: SessionContext,
        refreshable_metadata: RefreshableTokenMetadata,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        let user_id = user_id.into();
        if user_id.trim().is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "session user_id must not be empty".to_string(),
            ));
        }
        if let Some(assurance) = session.assurance.as_ref() {
            assurance
                .validate()
                .map_err(|error| AuthError::InvalidConfiguration(error.to_string()))?;
            session.mfa = assurance.mfa_state();
        }
        let session_family_id = Uuid::new_v4();
        let assurance_auth_time = session.assurance.as_ref().map(SessionAssurance::auth_time);
        let assurance_amr = session
            .assurance
            .as_ref()
            .map(|value| value.methods.clone());
        let assurance_acr = session
            .assurance
            .as_ref()
            .and_then(|value| value.acr.clone());
        let auth_user = AuthUser {
            user_id,
            session_id: Uuid::new_v4(),
            roles: dedupe_stable(roles),
            scopes: dedupe_stable(scopes),
            session,
            token_claims: AccessTokenMetadata {
                session_family_id: Some(session_family_id.to_string()),
                tenant_id: refreshable_metadata.tenant_id.clone(),
                organization_id: refreshable_metadata.organization_id.clone(),
                actor: refreshable_metadata.actor.clone(),
                auth_time: assurance_auth_time,
                amr: assurance_amr,
                acr: assurance_acr,
                correlation_id: refreshable_metadata.correlation_id.clone(),
                ..AccessTokenMetadata::default()
            },
        };
        self.issue_auth_payload(
            auth_user,
            session_family_id,
            metadata,
            crate::RefreshGrantSource::Host,
        )
        .await
    }

    /// Issues a refreshable session from host-accepted authentication facts.
    ///
    /// This is the direct typed entry point for password, passkey, OIDC, or
    /// other host flows that have already established authoritative assurance.
    /// It validates assurance structure, not the external proof or its meaning.
    /// The host must bind that proof to this user/session and authorize grants.
    #[allow(clippy::too_many_arguments)]
    pub async fn issue_assured_user_session(
        &self,
        user_id: impl Into<String>,
        roles: Vec<String>,
        scopes: Vec<String>,
        auth_method: AuthMethod,
        assurance: SessionAssurance,
        refreshable_metadata: RefreshableTokenMetadata,
        metadata: ClientMetadata,
    ) -> AuthResult<AuthPayload> {
        self.issue_session_for_user_with_metadata(
            user_id,
            roles,
            scopes,
            SessionContext::for_auth_method(auth_method).with_assurance(assurance),
            refreshable_metadata,
            metadata,
        )
        .await
    }

    pub(super) async fn load_enabled_user(
        &self,
        user_id: &str,
        missing_error: impl FnOnce() -> AuthError,
    ) -> AuthResult<crate::StoredUser> {
        let user = self
            .user_store
            .find_user_by_id(user_id)
            .await?
            .ok_or_else(missing_error)?;
        if user.id != user_id {
            return Err(AuthError::AuthServiceUnavailable);
        }
        if user.disabled {
            return Err(AuthError::UserDisabled);
        }
        Ok(user)
    }

    async fn issue_auth_payload(
        &self,
        auth_user: AuthUser,
        session_family_id: Uuid,
        metadata: ClientMetadata,
        grant_source: crate::RefreshGrantSource,
    ) -> AuthResult<AuthPayload> {
        let now = self.session_clock.now();
        let session_expires_at = self
            .config
            .max_session_lifetime
            .map(|lifetime| crate::util::checked_expiry(now, lifetime, "maximum session lifetime"))
            .transpose()?;
        let (refresh_token, record, access_token, access_token_expires_at, user) = self
            .issue_tokens_only(
                auth_user,
                session_family_id,
                metadata,
                now,
                grant_source,
                None,
                session_expires_at,
            )
            .await?;

        let refresh_token_expires_at = record.expires_at;
        self.refresh_store.insert_refresh_token(record).await?;

        Ok(AuthPayload {
            user,
            access_token,
            access_token_expires_at,
            refresh_token,
            refresh_token_expires_at,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn issue_tokens_only(
        &self,
        mut auth_user: AuthUser,
        session_family_id: Uuid,
        metadata: ClientMetadata,
        now: OffsetDateTime,
        grant_source: crate::RefreshGrantSource,
        authorization_role_ceiling: Option<&[String]>,
        session_expires_at: Option<OffsetDateTime>,
    ) -> AuthResult<(String, StoredRefreshToken, String, OffsetDateTime, AuthUser)> {
        #[cfg(test)]
        self.token_work
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        auth_user.token_claims.grant_kind = Some(AccessTokenGrantKind::UserSession);
        if let Some(provider) = &self.additional_token_roles_provider {
            let additional = provider.additional_token_roles(&auth_user).await?;
            auth_user.token_claims.authorization_roles = dedupe_stable(additional);
        }
        if let Some(ceiling) = authorization_role_ceiling {
            auth_user
                .token_claims
                .authorization_roles
                .retain(|role| ceiling.contains(role));
        }
        if session_expires_at.is_some_and(|deadline| deadline <= now) {
            return Err(AuthError::RefreshTokenExpired);
        }
        let access_token_expires_at =
            crate::util::checked_jwt_expiry(now, self.config.access_token_ttl, "access-token ttl")?;
        // No token outlives the session's absolute deadline.
        let access_token_expires_at = session_expires_at
            .map_or(access_token_expires_at, |deadline| {
                access_token_expires_at.min(deadline)
            });
        if access_token_expires_at.unix_timestamp() <= now.unix_timestamp() {
            return Err(AuthError::RefreshTokenExpired);
        }
        let access_token_expires_at =
            OffsetDateTime::from_unix_timestamp(access_token_expires_at.unix_timestamp())
                .map_err(|_| AuthError::TokenCreation("invalid access-token expiry".to_string()))?;
        let (access_token, user) =
            self.issue_access_token_with_user(auth_user, now, access_token_expires_at)?;

        let raw_refresh_token = generate_opaque_token();
        let refresh_token_expires_at =
            crate::util::checked_expiry(now, self.config.refresh_token_ttl, "refresh-token ttl")?;
        // Rotation never extends a session past its absolute deadline.
        let refresh_token_expires_at = session_expires_at
            .map_or(refresh_token_expires_at, |deadline| {
                refresh_token_expires_at.min(deadline)
            });
        let refreshable_metadata = RefreshableTokenMetadata {
            tenant_id: user.token_claims.tenant_id.clone(),
            organization_id: user.token_claims.organization_id.clone(),
            actor: user.token_claims.actor.clone(),
            correlation_id: user.token_claims.correlation_id.clone(),
        };
        let refreshable_metadata = (refreshable_metadata != RefreshableTokenMetadata::default())
            .then_some(refreshable_metadata);
        let refresh_record = StoredRefreshToken {
            id: Uuid::new_v4(),
            user_id: user.user_id.clone(),
            session_id: user.session_id,
            session_family_id,
            scopes: user.scopes.clone(),
            roles: user.roles.clone(),
            authorization_roles: user.token_claims.authorization_roles.clone(),
            grant_source,
            session: user.session.clone(),
            refreshable_metadata,
            token_hash: hash_refresh_token(&raw_refresh_token),
            created_at: now,
            expires_at: refresh_token_expires_at,
            session_expires_at,
            last_used_at: None,
            revoked_at: None,
            replaced_by_token_id: None,
            user_agent: metadata.user_agent,
            ip_address: metadata.ip_address,
        };

        Ok((
            raw_refresh_token,
            refresh_record,
            access_token,
            access_token_expires_at,
            user,
        ))
    }
}
