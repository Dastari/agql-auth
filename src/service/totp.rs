use std::fmt;

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::AuthService;
use crate::config::ClientMetadata;
use crate::models::AuthRateLimitFlow;
use crate::models::{TotpOptions, TotpProvisioning, TotpSecret};
use crate::stores::{RefreshTokenStore, TotpReplayStore, UserStore};
use crate::util::{
    MAX_GENERATED_TOTP_SECRET_BYTES, MIN_GENERATED_TOTP_SECRET_BYTES, decode_base32_secret,
    fill_os_random, generate_totp_value_for_step, totp_step, validate_totp_options,
};
use crate::{AuthError, AuthResult};

/// Request for verifying a TOTP code through [`AuthService::verify_totp`].
///
/// Construct with [`Self::new`] for stateless verification, then chain
/// [`Self::with_principal`], [`Self::with_replay_store`],
/// [`Self::with_factor_id`], [`Self::with_options`], and
/// [`Self::with_client_metadata`] as needed.
///
/// `Debug` redacts both `secret_base32` and `code`.
#[non_exhaustive]
pub struct TotpVerificationRequest<'a> {
    /// Base32-encoded TOTP secret supplied by the trusted host.
    pub secret_base32: &'a str,
    /// Submitted TOTP digits to verify.
    pub code: &'a str,
    /// TOTP generation and skew options. Defaults to [`TotpOptions::default`].
    pub options: TotpOptions,
    /// Trusted verification timestamp.
    pub now: OffsetDateTime,
    /// Optional principal identifier for abuse protection and replay tracking.
    pub principal_id: Option<&'a str>,
    /// Optional factor identifier disambiguating multiple factors per principal.
    pub factor_id: Option<&'a str>,
    /// Optional atomic replay store for single-use time-step consumption.
    pub replay_store: Option<&'a dyn TotpReplayStore>,
    /// Client IP and user-agent metadata for abuse protection.
    pub client_metadata: ClientMetadata,
}

impl<'a> TotpVerificationRequest<'a> {
    /// Creates a TOTP verification request with [`TotpOptions::default`].
    pub fn new(secret_base32: &'a str, code: &'a str, now: OffsetDateTime) -> Self {
        Self {
            secret_base32,
            code,
            options: TotpOptions::default(),
            now,
            principal_id: None,
            factor_id: None,
            replay_store: None,
            client_metadata: ClientMetadata::default(),
        }
    }

    /// Sets custom TOTP generation and skew options.
    #[must_use]
    pub fn with_options(mut self, options: TotpOptions) -> Self {
        self.options = options;
        self
    }

    /// Binds verification to `principal_id`, enabling principal and client
    /// abuse protection and allowing replay-step tracking.
    #[must_use]
    pub fn with_principal(mut self, principal_id: &'a str) -> Self {
        self.principal_id = Some(principal_id);
        self
    }

    /// Sets the optional factor identifier passed to [`TotpReplayStore::consume_totp_step`].
    #[must_use]
    pub fn with_factor_id(mut self, factor_id: &'a str) -> Self {
        self.factor_id = Some(factor_id);
        self
    }

    /// Sets the optional factor identifier passed to [`TotpReplayStore::consume_totp_step`].
    #[must_use]
    pub fn with_factor_id_opt(mut self, factor_id: Option<&'a str>) -> Self {
        self.factor_id = factor_id;
        self
    }

    /// Enables atomic single-use step consumption using `store`.
    ///
    /// Requires [`Self::with_principal`] to also be set; otherwise
    /// [`AuthService::verify_totp`] fails closed with
    /// [`AuthError::InvalidConfiguration`].
    #[must_use]
    pub fn with_replay_store(mut self, store: &'a dyn TotpReplayStore) -> Self {
        self.replay_store = Some(store);
        self
    }

    /// Sets client IP and user-agent metadata for abuse protection.
    #[must_use]
    pub fn with_client_metadata(mut self, client_metadata: ClientMetadata) -> Self {
        self.client_metadata = client_metadata;
        self
    }
}

impl fmt::Debug for TotpVerificationRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpVerificationRequest")
            .field("secret_base32", &"[redacted]")
            .field("code", &"[redacted]")
            .field("options", &self.options)
            .field("now", &self.now)
            .field("principal_id", &self.principal_id)
            .field("factor_id", &self.factor_id)
            .field("has_replay_store", &self.replay_store.is_some())
            .field("client_metadata", &self.client_metadata)
            .finish()
    }
}

impl<U, R> AuthService<U, R>
where
    U: UserStore + 'static,
    R: RefreshTokenStore + 'static,
{
    /// Generates a random TOTP secret of `num_bytes` bytes.
    ///
    /// `num_bytes` must be between 20 (the 160-bit length RFC 4226 recommends
    /// for SHA-1) and 64 (accommodating RFC 6238 recommended lengths of 32
    /// bytes for SHA-256 and 64 bytes for SHA-512).
    pub fn generate_totp_secret(&self, num_bytes: usize) -> AuthResult<TotpSecret> {
        if !(MIN_GENERATED_TOTP_SECRET_BYTES..=MAX_GENERATED_TOTP_SECRET_BYTES).contains(&num_bytes)
        {
            return Err(AuthError::InvalidConfiguration(format!(
                "totp secret must be between {MIN_GENERATED_TOTP_SECRET_BYTES} and \
                 {MAX_GENERATED_TOTP_SECRET_BYTES} bytes"
            )));
        }

        let mut raw_secret = vec![0u8; num_bytes];
        fill_os_random(&mut raw_secret);
        let base32_secret = data_encoding::BASE32_NOPAD.encode(&raw_secret);
        Ok(TotpSecret {
            raw_secret,
            base32_secret,
        })
    }

    /// Builds an `otpauth://` provisioning URI for an authenticator app.
    ///
    /// Rejects options and secrets that verification would refuse.
    pub fn build_totp_provisioning(
        &self,
        secret: &TotpSecret,
        issuer: impl Into<String>,
        account_name: impl Into<String>,
        options: TotpOptions,
    ) -> AuthResult<TotpProvisioning> {
        validate_totp_options(&options)?;
        decode_base32_secret(&secret.base32_secret)?;
        let issuer = issuer.into();
        let account_name = account_name.into();
        let label = format!("{}:{}", issuer, account_name);
        let uri = format!(
            "otpauth://totp/{}?secret={}&issuer={}&algorithm={}&digits={}&period={}",
            utf8_percent_encode(&label, NON_ALPHANUMERIC),
            utf8_percent_encode(&secret.base32_secret, NON_ALPHANUMERIC),
            utf8_percent_encode(&issuer, NON_ALPHANUMERIC),
            options.algorithm.uri_param(),
            options.digits,
            options.period_seconds
        );

        Ok(TotpProvisioning {
            issuer,
            account_name,
            secret: secret.base32_secret.clone(),
            uri,
        })
    }

    /// Verifies a TOTP code according to `request`.
    ///
    /// - Without [`TotpVerificationRequest::principal_id`], verification is
    ///   stateless: it validates the options and secret and checks the code
    ///   within `options.allowed_skew` steps of `request.now`.
    /// - With [`TotpVerificationRequest::principal_id`], configured credential
    ///   abuse protection applies to the principal and client buckets. The
    ///   attempt is reserved before checking the code, so concurrent guesses
    ///   cannot exceed the lockout budget and a store that cannot record fails
    ///   closed with [`AuthError::AuthServiceUnavailable`].
    /// - With [`TotpVerificationRequest::replay_store`], the matched time step
    ///   is atomically consumed once for `(principal_id, factor_id, step)` and
    ///   a replayed step stays counted and returns [`AuthError::TotpCodeReplayed`].
    ///   Production MFA flows should supply both `principal_id` and a durable
    ///   shared [`TotpReplayStore`], then bind the accepted result to the exact
    ///   authenticated session (for example via [`Self::step_up_session`]).
    pub async fn verify_totp(&self, request: TotpVerificationRequest<'_>) -> AuthResult<()> {
        let secret = prepare_totp_secret(request.secret_base32, &request.options)?;

        let Some(principal_id) = request.principal_id else {
            if request.replay_store.is_some() {
                return Err(AuthError::InvalidConfiguration(
                    "totp replay protection requires principal_id".to_string(),
                ));
            }
            let match_result =
                match_totp_code(&secret, request.code, &request.options, request.now);
            drop(secret);
            match_result?;
            return Ok(());
        };

        if principal_id.trim().is_empty() {
            return Err(AuthError::InvalidConfiguration(
                "totp principal_id must not be empty".to_string(),
            ));
        }

        let policy = &self.config.rate_limits.credential;
        let rate_limit_keys = self.rate_limit_keys(
            AuthRateLimitFlow::TotpVerification,
            Some(principal_id),
            &request.client_metadata,
        );
        let reservation = self
            .reserve_credential_attempt(policy, &rate_limit_keys)
            .await?;

        let match_result = match_totp_code(&secret, request.code, &request.options, request.now);
        drop(secret);
        let step = match match_result {
            Ok(step) => step,
            Err(AuthError::InvalidTotpCode) => {
                self.settle_rate_limit_failure(policy, reservation).await?;
                return Err(AuthError::InvalidTotpCode);
            }
            Err(err) => {
                self.refund_rate_limit_reservation(policy, reservation)
                    .await?;
                return Err(err);
            }
        };

        if let Some(store) = request.replay_store {
            // A replayed step and a replay-store error stay counted.
            if !store
                .consume_totp_step(principal_id, request.factor_id, step, request.now)
                .await?
            {
                self.settle_rate_limit_failure(policy, reservation).await?;
                return Err(AuthError::TotpCodeReplayed);
            }
        }

        self.settle_rate_limit_success(policy, reservation).await
    }
}

/// Validates host-supplied options and secret before any attempt is counted.
fn prepare_totp_secret(
    secret_base32: &str,
    options: &TotpOptions,
) -> AuthResult<Zeroizing<Vec<u8>>> {
    validate_totp_options(options)?;
    decode_base32_secret(secret_base32)
}

fn match_totp_code(
    secret: &[u8],
    code: &str,
    options: &TotpOptions,
    now: OffsetDateTime,
) -> AuthResult<i64> {
    let expected_len = usize::try_from(options.digits)
        .map_err(|_| AuthError::InvalidConfiguration("invalid totp digits".to_string()))?;
    if code.len() != expected_len || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AuthError::InvalidTotpCode);
    }
    let submitted_value = code
        .bytes()
        .fold(0u32, |acc, byte| acc * 10 + u32::from(byte - b'0'));

    let current_step = totp_step(now, options.period_seconds)?;
    let skew = i64::try_from(options.allowed_skew)
        .map_err(|_| AuthError::InvalidConfiguration("invalid totp skew".to_string()))?;

    let mut matched = Choice::from(0u8);
    let mut matched_step = 0i64;

    for offset in -skew..=skew {
        let step = current_step.checked_add(offset).ok_or_else(|| {
            AuthError::InvalidConfiguration("totp step arithmetic overflowed".to_string())
        })?;
        if step < 0 {
            continue;
        }
        let expected = generate_totp_value_for_step(
            secret,
            u64::try_from(step)
                .map_err(|_| AuthError::InvalidConfiguration("invalid totp step".to_string()))?,
            options.digits,
            options.algorithm,
        )?;
        let step_matches = expected.ct_eq(&submitted_value);
        // Evaluate every step in the skew window without early return while
        // preserving earliest-step precedence if two steps share a code.
        let take_step = step_matches & !matched;
        matched_step = i64::conditional_select(&matched_step, &step, take_step);
        matched |= step_matches;
    }

    if bool::from(matched) {
        Ok(matched_step)
    } else {
        Err(AuthError::InvalidTotpCode)
    }
}
