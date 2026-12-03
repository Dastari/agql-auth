use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroize;

/// Request used to issue a short-lived JWT for one narrow purpose.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct PurposeTokenIssueRequest {
    /// Token subject.
    pub subject: String,
    /// Purpose expected by validators, such as `mobile_capture`.
    pub purpose: String,
    /// Intended audience for this token.
    pub audience: String,
    /// Token lifetime.
    pub ttl: Duration,
    /// Optional local session ID bound to the token.
    pub session_id: Option<Uuid>,
    /// Optional scopes carried by the token.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Additional custom JWT claims.
    #[serde(default)]
    pub claims: BTreeMap<String, JsonValue>,
}

impl PurposeTokenIssueRequest {
    /// Creates a purpose-token issue request.
    pub fn new(
        subject: impl Into<String>,
        purpose: impl Into<String>,
        audience: impl Into<String>,
        ttl: Duration,
    ) -> Self {
        Self {
            subject: subject.into(),
            purpose: purpose.into(),
            audience: audience.into(),
            ttl,
            session_id: None,
            scopes: Vec::new(),
            claims: BTreeMap::new(),
        }
    }

    /// Binds the token to a local session ID.
    #[must_use]
    pub fn with_session_id(mut self, session_id: Uuid) -> Self {
        self.session_id = Some(session_id);
        self
    }

    /// Sets scopes carried by the token.
    #[must_use]
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Adds a custom JWT claim.
    #[must_use]
    pub fn with_claim(mut self, name: impl Into<String>, value: JsonValue) -> Self {
        self.claims.insert(name.into(), value);
        self
    }
}

/// Purpose-token validation requirements.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct PurposeTokenValidation {
    /// Required purpose claim.
    pub purpose: String,
    /// Required audience claim.
    pub audience: String,
}

impl PurposeTokenValidation {
    /// Creates purpose-token validation requirements.
    pub fn new(purpose: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            purpose: purpose.into(),
            audience: audience.into(),
        }
    }
}

/// Purpose token returned at issuance time.
#[derive(Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct IssuedPurposeToken {
    /// Raw signed JWT.
    pub token: String,
    /// Unique token id carried in the `jti` claim.
    pub token_id: Uuid,
    /// Token subject.
    pub subject: String,
    /// Purpose claim.
    pub purpose: String,
    /// Audience claim.
    pub audience: String,
    /// Optional bound local session ID.
    pub session_id: Option<Uuid>,
    /// Token scopes.
    pub scopes: Vec<String>,
    /// Custom claims.
    pub claims: BTreeMap<String, JsonValue>,
    /// Token expiry time.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for IssuedPurposeToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedPurposeToken")
            .field("token", &"[redacted]")
            .field("token_id", &self.token_id)
            .field("subject", &self.subject)
            .field("purpose", &self.purpose)
            .field("audience", &self.audience)
            .field("session_id", &self.session_id)
            .field("scopes", &self.scopes)
            .field("claims", &self.claims)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl IssuedPurposeToken {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.token.zeroize();
    }
}

impl Drop for IssuedPurposeToken {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Validated short-lived purpose token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[non_exhaustive]
pub struct VerifiedPurposeToken {
    /// Token id from the `jti` claim; `None` only for tokens minted before
    /// 0.27, which cannot be consumed.
    #[serde(default)]
    pub token_id: Option<Uuid>,
    /// Token subject.
    pub subject: String,
    /// Purpose claim.
    pub purpose: String,
    /// Audience claim.
    pub audience: String,
    /// Optional bound local session ID.
    pub session_id: Option<Uuid>,
    /// Token scopes.
    pub scopes: Vec<String>,
    /// Custom claims.
    pub claims: BTreeMap<String, JsonValue>,
    /// Issued-at time.
    pub issued_at: OffsetDateTime,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
}

/// Password-reset token issued by [`crate::AuthService`].
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct PasswordResetToken {
    /// Local user ID.
    pub user_id: String,
    /// Token ID used for one-time storage.
    pub token_id: Uuid,
    /// Signed reset token sent to the user.
    pub token: String,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for PasswordResetToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordResetToken")
            .field("user_id", &self.user_id)
            .field("token_id", &self.token_id)
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl PasswordResetToken {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.token.zeroize();
    }
}

impl Drop for PasswordResetToken {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Verified password-reset token claims.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedPasswordResetToken {
    /// Local user ID.
    pub user_id: String,
    /// Token ID used for one-time consume.
    pub token_id: Uuid,
    /// Token issued-at time.
    pub issued_at: OffsetDateTime,
    /// Token expiry time.
    pub expires_at: OffsetDateTime,
}

/// Host-persisted one-time login challenge.
///
/// `Debug` redacts `code_hash`.
#[derive(Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StoredLoginChallenge {
    /// Challenge ID.
    pub id: Uuid,
    /// Principal being challenged.
    pub principal: String,
    /// Password hash of the one-time code.
    pub code_hash: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
    /// Atomically admitted verification attempts, including successful,
    /// cancelled, and interrupted work. Reservations are never refunded.
    pub attempts: u32,
    /// Maximum admitted verification attempts.
    pub max_attempts: u32,
    /// Consumption time, if consumed.
    pub consumed_at: Option<OffsetDateTime>,
    /// Optional delivery channel label.
    pub channel: Option<String>,
}

impl fmt::Debug for StoredLoginChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredLoginChallenge")
            .field("id", &self.id)
            .field("principal", &self.principal)
            .field("code_hash", &"[redacted]")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("attempts", &self.attempts)
            .field("max_attempts", &self.max_attempts)
            .field("consumed_at", &self.consumed_at)
            .field("channel", &self.channel)
            .finish()
    }
}

impl Drop for StoredLoginChallenge {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl StoredLoginChallenge {
    /// Creates a stored login challenge with zero attempts, unconsumed, and no channel.
    pub fn new(
        id: Uuid,
        principal: impl Into<String>,
        code_hash: impl Into<String>,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        max_attempts: u32,
    ) -> Self {
        Self {
            id,
            principal: principal.into(),
            code_hash: code_hash.into(),
            created_at,
            expires_at,
            attempts: 0,
            max_attempts,
            consumed_at: None,
            channel: None,
        }
    }

    /// Sets the number of admitted verification attempts.
    #[must_use]
    pub fn with_attempts(mut self, attempts: u32) -> Self {
        self.attempts = attempts;
        self
    }

    /// Sets the consumption timestamp.
    #[must_use]
    pub fn with_consumed_at(mut self, consumed_at: Option<OffsetDateTime>) -> Self {
        self.consumed_at = consumed_at;
        self
    }

    /// Sets the optional delivery channel label.
    #[must_use]
    pub fn with_channel(mut self, channel: Option<String>) -> Self {
        self.channel = channel;
        self
    }

    pub(crate) fn zeroize_secrets(&mut self) {
        self.code_hash.zeroize();
    }

    /// Returns `true` when the challenge has expired.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at <= now
    }

    /// Returns `true` when the challenge has been consumed.
    pub fn is_consumed(&self) -> bool {
        self.consumed_at.is_some()
    }

    /// Returns `true` when no further verification attempt may be admitted.
    pub fn attempts_exhausted(&self) -> bool {
        self.attempts >= self.max_attempts
    }
}

/// Options for a one-time login challenge.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct LoginChallengeOptions {
    /// Numeric code length, 6 to 12 digits.
    pub code_length: usize,
    /// Challenge lifetime.
    pub ttl: Duration,
    /// Maximum admitted verification attempts before rejecting further work,
    /// 1 to 10.
    pub max_attempts: u32,
    /// Optional delivery channel label.
    pub channel: Option<String>,
}

impl Default for LoginChallengeOptions {
    fn default() -> Self {
        Self {
            code_length: 6,
            ttl: Duration::minutes(10),
            max_attempts: 5,
            channel: None,
        }
    }
}

impl LoginChallengeOptions {
    /// Creates default login-challenge options (6 digits, 10-minute TTL, 5 attempts).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the numeric code length (6 to 12 digits).
    #[must_use]
    pub fn with_code_length(mut self, code_length: usize) -> Self {
        self.code_length = code_length;
        self
    }

    /// Sets the challenge lifetime.
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Sets the maximum admitted verification attempts (1 to 10).
    #[must_use]
    pub fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = max_attempts;
        self
    }

    /// Sets the optional delivery channel label.
    #[must_use]
    pub fn with_channel(mut self, channel: impl Into<String>) -> Self {
        self.channel = Some(channel.into());
        self
    }
}

/// Principal and delivery channel a login-challenge verification requires.
///
/// Pass this to `AuthService::verify_login_challenge_for` (available with the
/// `password` feature) when the
/// host already knows who is completing the challenge, such as a second factor
/// after a password or a step-up for the current session, or when the flow
/// accepts only one delivery channel. Values are compared exactly with the
/// stored challenge, so normalize them the same way as at creation. Every
/// constructor sets at least one value; an unset value is not checked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoginChallengeExpectation {
    principal: Option<String>,
    channel: Option<String>,
}

impl LoginChallengeExpectation {
    /// Requires the challenge to have been created for exactly this principal.
    pub fn for_principal(principal: impl Into<String>) -> Self {
        Self {
            principal: Some(principal.into()),
            channel: None,
        }
    }

    /// Requires the challenge to carry exactly this delivery channel label.
    pub fn for_channel(channel: impl Into<String>) -> Self {
        Self {
            principal: None,
            channel: Some(channel.into()),
        }
    }

    /// Also requires exactly this principal.
    #[must_use]
    pub fn with_principal(mut self, principal: impl Into<String>) -> Self {
        self.principal = Some(principal.into());
        self
    }

    /// Also requires exactly this delivery channel label. A challenge created
    /// without a channel never matches.
    #[must_use]
    pub fn with_channel(mut self, channel: impl Into<String>) -> Self {
        self.channel = Some(channel.into());
        self
    }

    /// Returns the required principal, if any.
    pub fn principal(&self) -> Option<&str> {
        self.principal.as_deref()
    }

    /// Returns the required channel label, if any.
    pub fn channel(&self) -> Option<&str> {
        self.channel.as_deref()
    }

    /// Returns whether a stored challenge satisfies every set value.
    #[cfg(feature = "password")]
    pub(crate) fn matches(&self, challenge: &StoredLoginChallenge) -> bool {
        self.principal
            .as_ref()
            .is_none_or(|principal| principal == &challenge.principal)
            && self
                .channel
                .as_ref()
                .is_none_or(|channel| challenge.channel.as_ref() == Some(channel))
    }
}

/// One-time login challenge returned to the host for delivery.
///
/// `Debug` redacts the raw `code`; serialization still contains it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct IssuedLoginChallenge {
    /// Challenge ID.
    pub challenge_id: Uuid,
    /// Principal being challenged.
    pub principal: String,
    /// Raw code to deliver to the user.
    pub code: String,
    /// Expiry time.
    pub expires_at: OffsetDateTime,
    /// Maximum failed attempts.
    pub max_attempts: u32,
    /// Optional delivery channel label.
    pub channel: Option<String>,
}

impl fmt::Debug for IssuedLoginChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedLoginChallenge")
            .field("challenge_id", &self.challenge_id)
            .field("principal", &self.principal)
            .field("code", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("max_attempts", &self.max_attempts)
            .field("channel", &self.channel)
            .finish()
    }
}

impl IssuedLoginChallenge {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.code.zeroize();
    }
}

impl Drop for IssuedLoginChallenge {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Result of a successfully verified login challenge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedLoginChallenge {
    /// Challenge ID.
    pub challenge_id: Uuid,
    /// Principal that completed the challenge.
    pub principal: String,
    /// Verification time.
    pub verified_at: OffsetDateTime,
    /// Optional delivery channel label.
    pub channel: Option<String>,
}

/// Generated TOTP secret.
#[cfg(feature = "totp")]
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct TotpSecret {
    /// Raw random secret bytes.
    pub raw_secret: Vec<u8>,
    /// Base32-encoded secret used in authenticator apps.
    pub base32_secret: String,
}

#[cfg(feature = "totp")]
impl TotpSecret {
    /// Creates a TOTP secret from raw bytes and their base32 encoding.
    pub fn new(raw_secret: Vec<u8>, base32_secret: impl Into<String>) -> Self {
        Self {
            raw_secret,
            base32_secret: base32_secret.into(),
        }
    }

    pub(crate) fn zeroize_secrets(&mut self) {
        self.raw_secret.zeroize();
        self.base32_secret.zeroize();
    }
}

#[cfg(feature = "totp")]
impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpSecret")
            .field("raw_secret", &"[redacted]")
            .field("base32_secret", &"[redacted]")
            .finish()
    }
}

#[cfg(feature = "totp")]
impl Drop for TotpSecret {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// TOTP provisioning details for authenticator apps.
#[cfg(feature = "totp")]
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct TotpProvisioning {
    /// Issuer displayed by authenticator apps.
    pub issuer: String,
    /// Account name displayed by authenticator apps.
    pub account_name: String,
    /// Base32 secret.
    pub secret: String,
    /// `otpauth://` provisioning URI.
    pub uri: String,
}

#[cfg(feature = "totp")]
impl fmt::Debug for TotpProvisioning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpProvisioning")
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .field("secret", &"[redacted]")
            .field("uri", &"[redacted]")
            .finish()
    }
}

#[cfg(feature = "totp")]
impl TotpProvisioning {
    pub(crate) fn zeroize_secrets(&mut self) {
        self.secret.zeroize();
        self.uri.zeroize();
    }
}

#[cfg(feature = "totp")]
impl Drop for TotpProvisioning {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// HMAC digest algorithm for RFC 6238 TOTP generation and verification.
///
/// Defaults to [`Self::Sha1`] for compatibility with existing authenticator
/// apps. Select [`Self::Sha256`] or [`Self::Sha512`] for stronger symmetric
/// security margins when clients support RFC 6238 SHA-2 algorithms.
#[cfg(feature = "totp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TotpAlgorithm {
    /// HMAC-SHA1 (RFC 4226 / RFC 6238 default).
    #[default]
    Sha1,
    /// HMAC-SHA256 (RFC 6238).
    Sha256,
    /// HMAC-SHA512 (RFC 6238).
    Sha512,
}

#[cfg(feature = "totp")]
impl TotpAlgorithm {
    /// Returns the `algorithm` query parameter value used in `otpauth://` URIs.
    pub(crate) const fn uri_param(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

/// TOTP generation and validation options.
#[cfg(feature = "totp")]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct TotpOptions {
    /// Number of digits in generated codes, 6 to 8.
    pub digits: u32,
    /// TOTP period length, 15 to 300 seconds.
    pub period_seconds: u64,
    /// Allowed number of time steps before and after the current step, 0 to 2.
    pub allowed_skew: u64,
    /// HMAC digest algorithm, defaulting to [`TotpAlgorithm::Sha1`].
    #[serde(default)]
    pub algorithm: TotpAlgorithm,
}

#[cfg(feature = "totp")]
impl Default for TotpOptions {
    fn default() -> Self {
        Self {
            digits: 6,
            period_seconds: 30,
            allowed_skew: 1,
            algorithm: TotpAlgorithm::Sha1,
        }
    }
}

#[cfg(feature = "totp")]
impl TotpOptions {
    /// Creates default TOTP options (6 digits, 30-second period, skew of 1 step, SHA-1).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the number of digits in generated codes (6 to 8).
    #[must_use]
    pub fn with_digits(mut self, digits: u32) -> Self {
        self.digits = digits;
        self
    }

    /// Sets the TOTP period length in seconds (15 to 300).
    #[must_use]
    pub fn with_period_seconds(mut self, period_seconds: u64) -> Self {
        self.period_seconds = period_seconds;
        self
    }

    /// Sets the allowed number of time steps before and after the current step (0 to 2).
    #[must_use]
    pub fn with_allowed_skew(mut self, allowed_skew: u64) -> Self {
        self.allowed_skew = allowed_skew;
        self
    }

    /// Sets the RFC 6238 HMAC digest algorithm (`Sha1`, `Sha256`, or `Sha512`).
    #[must_use]
    pub fn with_algorithm(mut self, algorithm: TotpAlgorithm) -> Self {
        self.algorithm = algorithm;
        self
    }
}
