use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
#[cfg(feature = "totp")]
use data_encoding::BASE32_NOPAD;
#[cfg(feature = "totp")]
use hmac::{Hmac, KeyInit, Mac};
use jsonwebtoken::errors::ErrorKind as JwtErrorKind;
#[cfg(feature = "graphql")]
use serde_json::Value as JsonValue;
#[cfg(feature = "totp")]
use sha1::Sha1;
#[cfg(feature = "totp")]
use sha2::Sha512;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

#[cfg(feature = "password")]
use crate::LoginChallengeOptions;
use crate::{AuthError, AuthResult};
#[cfg(feature = "totp")]
use crate::{TotpAlgorithm, TotpOptions};

#[cfg(feature = "totp")]
type HmacSha1 = Hmac<Sha1>;
#[cfg(feature = "totp")]
type HmacSha256 = Hmac<Sha256>;
#[cfg(feature = "totp")]
type HmacSha512 = Hmac<Sha512>;

/// Login-code length bounds: at least one million codes, at most twelve digits.
#[cfg(feature = "password")]
pub(crate) const LOGIN_CHALLENGE_CODE_LENGTH: std::ops::RangeInclusive<usize> = 6..=12;
/// Upper bound for admitted guesses against one login challenge.
#[cfg(feature = "password")]
pub(crate) const MAX_LOGIN_CHALLENGE_ATTEMPTS: u32 = 10;
/// TOTP period bounds in seconds.
#[cfg(feature = "totp")]
pub(crate) const TOTP_PERIOD_SECONDS: std::ops::RangeInclusive<u64> = 15..=300;
/// Largest accepted number of TOTP steps before and after the current one.
#[cfg(feature = "totp")]
pub(crate) const MAX_TOTP_ALLOWED_SKEW: u64 = 2;
/// Shortest TOTP secret accepted anywhere: the 128-bit minimum of RFC 4226.
#[cfg(feature = "totp")]
pub(crate) const MIN_TOTP_SECRET_BYTES: usize = 16;
/// Shortest generated TOTP secret: the 160-bit length RFC 4226 recommends.
#[cfg(feature = "totp")]
pub(crate) const MIN_GENERATED_TOTP_SECRET_BYTES: usize = 20;
/// Longest generated TOTP secret: the HMAC-SHA1 block size.
#[cfg(feature = "totp")]
pub(crate) const MAX_GENERATED_TOTP_SECRET_BYTES: usize = 64;

/// Validates a trusted duration before constructing an expiry. All callers fail
/// before signing or persisting a credential if the result is unrepresentable.
pub(crate) fn checked_expiry(
    now: OffsetDateTime,
    ttl: Duration,
    name: &str,
) -> AuthResult<OffsetDateTime> {
    if ttl <= Duration::ZERO {
        return Err(AuthError::InvalidConfiguration(format!(
            "{name} must be positive"
        )));
    }
    now.checked_add(ttl).ok_or_else(|| {
        AuthError::InvalidConfiguration(format!("{name} exceeds the supported timestamp range"))
    })
}

pub(crate) fn checked_jwt_expiry(
    now: OffsetDateTime,
    ttl: Duration,
    name: &str,
) -> AuthResult<OffsetDateTime> {
    let expiry = checked_expiry(now, ttl, name)?;
    if expiry.unix_timestamp() <= now.unix_timestamp() {
        return Err(AuthError::InvalidConfiguration(format!(
            "{name} expires within the issuance second"
        )));
    }
    Ok(expiry)
}

/// Removes duplicates while keeping first-seen order.
pub(crate) fn dedupe_stable(mut values: Vec<String>) -> Vec<String> {
    if values.len() <= 1 {
        return values;
    }
    if values.len() <= 16 {
        let mut write = 0;
        for read in 0..values.len() {
            if !values[..write]
                .iter()
                .any(|existing| existing == &values[read])
            {
                if write != read {
                    values.swap(write, read);
                }
                write += 1;
            }
        }
        values.truncate(write);
        return values;
    }
    let mut seen = std::collections::HashSet::with_capacity(values.len());
    let keep: Vec<bool> = values
        .iter()
        .map(|value| seen.insert(value.as_str()))
        .collect();
    drop(seen);
    let mut keep_iter = keep.into_iter();
    values.retain(|_| keep_iter.next().unwrap_or(false));
    values
}

/// Parses an `Authorization` value, which must use the `Bearer` scheme.
#[cfg(feature = "api-tokens")]
pub(crate) fn strip_bearer_prefix(input: &str) -> AuthResult<&str> {
    strip_bearer_prefix_with_mode(input, crate::token_decode::BearerParseMode::RequireBearer)
}

pub(crate) fn strip_bearer_prefix_with_mode(
    input: &str,
    mode: crate::token_decode::BearerParseMode,
) -> AuthResult<&str> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(AuthError::InvalidBearerToken);
    }
    if trimmed.eq_ignore_ascii_case("Bearer") {
        return Err(AuthError::InvalidBearerToken);
    }

    let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) else {
        return match mode {
            crate::token_decode::BearerParseMode::BearerOrRaw => Ok(trimmed),
            crate::token_decode::BearerParseMode::RequireBearer => {
                Err(AuthError::InvalidBearerToken)
            }
        };
    };

    if !scheme.eq_ignore_ascii_case("Bearer") {
        // Explicitly reject Basic and other schemes.
        return Err(AuthError::InvalidBearerToken);
    }

    let token = rest.trim();
    if token.is_empty() || token.chars().any(char::is_whitespace) {
        return Err(AuthError::InvalidBearerToken);
    }

    Ok(token)
}

/// Returns the bare token from a connection-init payload. An `authorization`
/// value must use `bearer_mode` (the `Bearer` scheme by default); the
/// `access_token` / `accessToken` fields are token fields and carry the bare
/// token, optionally with a `Bearer` prefix.
#[cfg(feature = "graphql")]
pub(crate) fn extract_connection_init_token(
    value: &JsonValue,
    bearer_mode: crate::token_decode::BearerParseMode,
) -> AuthResult<&str> {
    let Some(object) = value.as_object() else {
        return Err(AuthError::MissingConnectionInitAuth);
    };

    for key in ["authorization", "Authorization"] {
        if let Some(raw) = object.get(key).and_then(JsonValue::as_str) {
            return strip_bearer_prefix_with_mode(raw, bearer_mode);
        }
    }
    for key in ["access_token", "accessToken"] {
        if let Some(raw) = object.get(key).and_then(JsonValue::as_str) {
            return strip_bearer_prefix_with_mode(
                raw,
                crate::token_decode::BearerParseMode::BearerOrRaw,
            );
        }
    }

    Err(AuthError::MissingConnectionInitAuth)
}

pub(crate) fn map_access_token_decode_error(err: jsonwebtoken::errors::Error) -> AuthError {
    match err.kind() {
        JwtErrorKind::ExpiredSignature => AuthError::AccessTokenExpired,
        _ => AuthError::InvalidAccessToken,
    }
}

pub(crate) fn map_password_reset_decode_error(err: jsonwebtoken::errors::Error) -> AuthError {
    match err.kind() {
        JwtErrorKind::ExpiredSignature => AuthError::PasswordResetTokenExpired,
        _ => AuthError::InvalidPasswordResetToken,
    }
}

pub(crate) fn map_purpose_token_decode_error(err: jsonwebtoken::errors::Error) -> AuthError {
    match err.kind() {
        JwtErrorKind::ExpiredSignature => AuthError::PurposeTokenExpired,
        _ => AuthError::InvalidPurposeToken,
    }
}

#[cfg(feature = "password")]
pub(crate) fn validate_login_challenge_options(options: &LoginChallengeOptions) -> AuthResult<()> {
    if !LOGIN_CHALLENGE_CODE_LENGTH.contains(&options.code_length) {
        return Err(AuthError::InvalidConfiguration(format!(
            "login challenge code length must be between {} and {}",
            LOGIN_CHALLENGE_CODE_LENGTH.start(),
            LOGIN_CHALLENGE_CODE_LENGTH.end()
        )));
    }

    if !(1..=MAX_LOGIN_CHALLENGE_ATTEMPTS).contains(&options.max_attempts) {
        return Err(AuthError::InvalidConfiguration(format!(
            "login challenge max_attempts must be between 1 and {MAX_LOGIN_CHALLENGE_ATTEMPTS}"
        )));
    }

    if options.ttl <= Duration::ZERO {
        return Err(AuthError::InvalidConfiguration(
            "login challenge ttl must be greater than zero".to_string(),
        ));
    }

    Ok(())
}

#[cfg(feature = "totp")]
pub(crate) fn validate_totp_options(options: &TotpOptions) -> AuthResult<()> {
    if !(6..=8).contains(&options.digits) {
        return Err(AuthError::InvalidConfiguration(
            "totp digits must be between 6 and 8".to_string(),
        ));
    }

    if !TOTP_PERIOD_SECONDS.contains(&options.period_seconds) {
        return Err(AuthError::InvalidConfiguration(format!(
            "totp period must be between {} and {} seconds",
            TOTP_PERIOD_SECONDS.start(),
            TOTP_PERIOD_SECONDS.end()
        )));
    }

    if options.allowed_skew > MAX_TOTP_ALLOWED_SKEW {
        return Err(AuthError::InvalidConfiguration(format!(
            "totp allowed_skew must not exceed {MAX_TOTP_ALLOWED_SKEW}"
        )));
    }

    Ok(())
}

/// Fills `dest` with cryptographically secure bytes from the operating system.
///
/// Panics if the OS random number generator fails, matching `OsRng::fill_bytes`
/// and `uuid::Uuid::new_v4`.
pub(crate) fn fill_os_random(dest: &mut [u8]) {
    getrandom::fill(dest).expect("OS random number generator failed");
}

#[cfg(feature = "password")]
pub(crate) fn generate_numeric_code(length: usize) -> String {
    let mut out = String::with_capacity(length);
    let mut bytes = Zeroizing::new([0u8; 32]);
    while out.len() < length {
        fill_os_random(bytes.as_mut_slice());
        for &byte in bytes.as_slice() {
            if byte < 250 {
                out.push(char::from(b'0' + (byte % 10)));
                if out.len() == length {
                    break;
                }
            }
        }
    }
    out
}

pub(crate) fn generate_opaque_token() -> String {
    let mut bytes = Zeroizing::new([0u8; 48]);
    fill_os_random(bytes.as_mut_slice());
    URL_SAFE_NO_PAD.encode(bytes.as_slice())
}

/// Whether `value` has the shape of [`generate_opaque_token`] output.
/// Hex-only strings (for example SHA-256 digests) are excluded: a generated
/// token is all-hex with probability below 1e-29.
#[cfg(feature = "graphql")]
pub(crate) fn is_opaque_token_shape(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        && !value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub(crate) fn hash_refresh_token(token: &str) -> String {
    hash_opaque_token(token)
}

#[cfg(feature = "api-tokens")]
pub(crate) fn hash_api_token(token: &str) -> String {
    hash_opaque_token(token)
}

pub(crate) fn hash_rate_limit_segments(segments: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for (index, segment) in segments.iter().enumerate() {
        if index > 0 {
            hasher.update(b":");
        }
        hasher.update(segment.as_bytes());
    }
    encode_hex(hasher.finalize())
}

pub(crate) fn hash_rate_limit_segments_ascii_lower_last(
    prefix_segments: &[&str],
    last_segment: &str,
) -> String {
    let mut hasher = Sha256::new();
    for segment in prefix_segments {
        hasher.update(segment.as_bytes());
        hasher.update(b":");
    }
    let mut buf = [0u8; 256];
    for chunk in last_segment.as_bytes().chunks(buf.len()) {
        for (dst, &src) in buf.iter_mut().zip(chunk) {
            *dst = src.to_ascii_lowercase();
        }
        hasher.update(&buf[..chunk.len()]);
    }
    encode_hex(hasher.finalize())
}

fn hash_opaque_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    encode_hex(digest)
}

pub(crate) fn encode_hex(bytes: impl AsRef<[u8]>) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = bytes.as_ref();
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(feature = "totp")]
pub(crate) fn totp_step(now: OffsetDateTime, period_seconds: u64) -> AuthResult<i64> {
    let period = i64::try_from(period_seconds)
        .map_err(|_| AuthError::InvalidConfiguration("totp period is too large".to_string()))?;
    if period <= 0 {
        return Err(AuthError::InvalidConfiguration(
            "totp period must be positive".to_string(),
        ));
    }
    Ok(now.unix_timestamp().div_euclid(period))
}

#[cfg(feature = "totp")]
pub(crate) fn generate_totp_value_for_step(
    secret: &[u8],
    step: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> AuthResult<u32> {
    fn dynamic_truncate(digest: &[u8], digits: u32) -> AuthResult<u32> {
        let offset = usize::from(digest[digest.len() - 1] & 0x0f);
        let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
            | (u32::from(digest[offset + 1]) << 16)
            | (u32::from(digest[offset + 2]) << 8)
            | u32::from(digest[offset + 3]);
        let modulo = 10u32
            .checked_pow(digits)
            .ok_or_else(|| AuthError::InvalidConfiguration("invalid totp digits".to_string()))?;
        Ok(binary % modulo)
    }

    let step_bytes = step.to_be_bytes();
    match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac =
                HmacSha1::new_from_slice(secret).map_err(|_| AuthError::InvalidTotpSecret)?;
            mac.update(&step_bytes);
            let digest = mac.finalize().into_bytes();
            dynamic_truncate(&digest, digits)
        }
        TotpAlgorithm::Sha256 => {
            let mut mac =
                HmacSha256::new_from_slice(secret).map_err(|_| AuthError::InvalidTotpSecret)?;
            mac.update(&step_bytes);
            let digest = mac.finalize().into_bytes();
            dynamic_truncate(&digest, digits)
        }
        TotpAlgorithm::Sha512 => {
            let mut mac =
                HmacSha512::new_from_slice(secret).map_err(|_| AuthError::InvalidTotpSecret)?;
            mac.update(&step_bytes);
            let digest = mac.finalize().into_bytes();
            dynamic_truncate(&digest, digits)
        }
    }
}

/// Decodes a stored TOTP secret, rejecting secrets shorter than 128 bits.
#[cfg(feature = "totp")]
pub(crate) fn decode_base32_secret(secret_base32: &str) -> AuthResult<Zeroizing<Vec<u8>>> {
    BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .ok()
        .map(Zeroizing::new)
        .filter(|secret| secret.len() >= MIN_TOTP_SECRET_BYTES)
        .ok_or(AuthError::InvalidTotpSecret)
}
