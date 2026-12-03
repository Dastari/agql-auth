# Recovery, Login Challenges, And MFA

`agql-auth` includes primitives for recovery and step-up flows without taking
over delivery, UI, or persistence. Read the
[primitive-versus-complete-flow contracts](secure-primitive-flows.md) before
using a helper as an application security boundary.

## Password Reset

Password reset tokens are signed local JWTs with a `password_reset` type and
purpose and a token ID. Every token is recorded in a `PasswordResetTokenStore`
at issuance; the crate does not issue an unrecorded token, because one could
only pass validation, which repeats until expiry. A token without the
`password_reset` type is refused.

```rust
use time::Duration;

let issued = auth
    .issue_password_reset_token_with_store(
        &reset_store,
        user_id,
        Duration::hours(1),
    )
    .await?;

send_reset_email(&issued.token).await?;
```

Issuing a token invalidates the user's other outstanding reset tokens, so only
the newest link works. `issue_password_reset_token(&reset_store, user_id)` does
the same with a one-hour TTL.

When the token is submitted:

```rust
let verified = auth
    .consume_password_reset_token_with_metadata(
        &reset_store,
        submitted_token,
        client_metadata,
    )
    .await?;
```

Consumption also invalidates the user's other outstanding reset tokens and
revokes every refresh token of the user (`AuthService::revoke_user_sessions`).
If either store call fails, the token stays consumed and an error is returned.

`authenticate_password_reset_token` only validates claims and does not consult
or consume a stored token ID, check revocation, or count attempts. It cannot by
itself authorize a one-time reset. After consumption succeeds, the host checks
current account/expiry, updates the password hash and implements any further
revocation (API tokens, access-token status) with transaction/fencing and
recovery if a later write fails. See the [complete reset sequence](secure-primitive-flows.md#one-time-reset-through-password-update-and-revocation).

## Login Challenges

Login challenges support short numeric codes for email, SMS, or similar flows.
The crate generates the code, stores only a password hash of that code, tracks
attempts, and consumes the challenge once. Each verification first reserves an
attempt atomically in the store. The cap includes all admitted guesses and
cancelled work, preventing concurrent callers from sharing the last available
attempt. The guess is also counted against the principal and client
rate-limit buckets before the code is checked. Failed or expired attempts
never create verified authority.

`LoginChallengeOptions` is validated when the challenge is created:
`code_length` must be 6 to 12 digits and `max_attempts` 1 to 10. Anything else
returns `InvalidConfiguration`. Six digits with at most ten guesses keeps the
chance of guessing one challenge at or below 1 in 100,000. The service
uses system UTC by default; `with_login_challenge_clock` installs a separate
trusted clock aligned with your challenge store.

```rust
use agql_auth::LoginChallengeOptions;

let challenge = auth
    .create_login_challenge(
        &challenge_store,
        "alice@example.com",
        LoginChallengeOptions::default(),
    )
    .await?;

deliver_code(&challenge.code).await?;
```

Verification consumes the challenge:

```rust
let verified = auth
    .verify_login_challenge_with_metadata(
        &challenge_store,
        challenge_id,
        submitted_code,
        client_metadata,
    )
    .await?;
```

This form checks no expectation: the challenge itself fixes the principal and
channel, so use `verified.principal` and never a separately submitted one. When
the host already knows who is completing the challenge (a second factor after a
password, or step-up for the current session), or accepts only one delivery
channel, bind the verification:

```rust
use agql_auth::LoginChallengeExpectation;

let verified = auth
    .verify_login_challenge_for(
        &challenge_store,
        challenge_id,
        submitted_code,
        &LoginChallengeExpectation::for_principal(&session_principal).with_channel("sms"),
        client_metadata,
    )
    .await?;
```

A challenge created for another principal or channel fails with
`InvalidLoginChallenge`, the error for an unknown challenge ID, before any
attempt is admitted or the code is hashed. Values compare exactly, so normalize
them as at creation.

The host decides what verified challenges can do. For example, the host can
issue a local session with `AuthMethod::EmailCode`:

```rust
use agql_auth::{AuthError, AuthMethod, ClientMetadata};

// The consumed challenge fixes the principal; request-selected user IDs/grants do not.
let user = users.find_user_by_principal(&verified.principal).await?
    .ok_or(AuthError::InvalidCredentials)?;
if user.disabled { return Err(AuthError::UserDisabled); }
let payload = auth.issue_verified_user_session_with_scopes(
    user.id.clone(),
    user.roles.clone(),
    user.scopes.clone(),
    AuthMethod::EmailCode,
    ClientMetadata::default(),
).await?;
```

Configure host refresh authority before issuing a refreshable host grant. This
issuer does not verify credentials or read the user store itself; see the
[complete challenge-to-session contract](secure-primitive-flows.md#bound-challenge-to-current-user-session).

## TOTP

The TOTP helpers generate secrets, build provisioning URIs, and verify codes.
The host stores the user's TOTP secret and owns enrollment UI.

```rust
use agql_auth::TotpOptions;
use time::OffsetDateTime;

// 20 to 64 bytes; 20 (160 bits) is the length RFC 4226 recommends.
let secret = auth.generate_totp_secret(20)?;
let provisioning = auth.build_totp_provisioning(
    &secret,
    "Example App",
    "alice@example.com",
    TotpOptions::default(),
)?;
```

Keep a newly provisioned secret pending until the host's authenticated enrollment
confirmation succeeds. Generating/provisioning a secret does not enroll a factor
or establish MFA. Verification below uses an existing confirmed factor loaded
for the authenticated user, not the just-generated secret.

TOTP inputs fail closed with `InvalidConfiguration` or `InvalidTotpSecret`:

| Input | Accepted |
| --- | --- |
| `generate_totp_secret` length | 20 to 64 bytes |
| Stored secret used for provisioning or verification | at least 16 bytes (128 bits, the RFC 4226 minimum) |
| `digits` | 6 to 8 |
| `period_seconds` | 15 to 300 |
| `allowed_skew` | 0 to 2 steps each side |

New secrets default to the 160 bits RFC 4226 recommends and match the
HMAC-SHA1 output size; 64 bytes is the HMAC-SHA1 block size, beyond which keys
are hashed down. Verification accepts 128-bit secrets so existing enrollments
at the RFC minimum keep working. Factors enrolled with shorter secrets, such as
80-bit ones, must be re-enrolled.

`verify_totp_code` is stateless and has no attempt limiter.
`verify_totp_code_for_principal` adds configured abuse controls but still permits
replay. Neither changes enrollment or session assurance. Production flows
should prefer `verify_totp_code_with_replay_store_and_metadata`, which records
the accepted time step through `TotpReplayStore`, rejects the same step on
reuse, and applies per-principal/per-client abuse protection. Both rate-limited
variants count the attempt before checking the code, so a concurrent burst
cannot verify more codes than the lockout budget allows; a replayed step stays
counted:

```rust
// Host-owned lookup must enforce confirmed enrollment and user/session ownership.
let stored_secret = host.load_confirmed_totp_secret(user_id, "primary").await?;
auth.verify_totp_code_with_replay_store_and_metadata(
    &totp_replay_store,
    user_id,
    Some("primary"),
    &stored_secret,
    submitted_code,
    TotpOptions::default(),
    OffsetDateTime::now_utc(),
    client_metadata,
).await?;
```

A successful replay-safe check still does not establish factor ownership or
update session assurance. Bind the stored factor and submitted refresh token to
the exact authenticated session, apply host MFA policy, then call
`step_up_session`. See the [complete bound step-up sequence](secure-primitive-flows.md#totp-step-up-bound-to-the-existing-session).
Do not infer MFA from an auth-method label or a client-supplied flag.

## Delivery And Persistence

The crate intentionally does not send email or SMS and does not store MFA
enrollment records. Host services should:

- call `should_process_password_reset_request` and
  `should_process_login_code_request` before user lookup or email delivery;
  `Ok(false)` means preserve silent-success semantics but do not send email
- pass `ClientMetadata` to verification/consumption helpers when possible
- keep challenge admission and one-time consume operations atomic
- expire unused records
- avoid logging reset tokens or login codes
- call `revoke_user_sessions` when disabling a user or changing a password outside
  the reset flow; reset consumption already does

Credential throttling returns `AuthError::AuthThrottled` during exponential
backoff and `AuthError::AuthLocked` during temporary lockout. Password-reset
and login-code request helpers suppress those errors and return `Ok(false)` so
the host can avoid revealing whether the principal exists.

`Debug` output for issued reset tokens, issued login codes, TOTP
secrets/provisioning URIs, local auth payloads, refresh-cookie directives, OIDC
token responses and issued API tokens redacts raw secret material. Stored
records (`StoredUser`, `StoredLoginChallenge`, `StoredRefreshToken`,
`StoredApiToken`) redact their password, code and token hashes. Serialization
still contains the actual values when those structs are intentionally returned
or persisted by the host.
