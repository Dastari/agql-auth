# WebSocket Reauthorization

Long-lived GraphQL subscriptions and device channels need more than
connection-init authentication. `agql-auth` provides generic hooks; hosts own
transport and storage.

## Connection Init

```rust
let user = validator.authenticate_connection_init_value(
    &payload,
    &["authorization", "Authorization"],
)?;
```

Missing auth returns `MissingConnectionInitAuth` (public code
`UNAUTHENTICATED`). Invalid tokens fail closed and never become anonymous.

## Status Checker

```rust
use agql_auth::{TokenStatus, TokenStatusChecker, TokenStatusRequest};

#[async_trait::async_trait]
impl TokenStatusChecker for MyRevocationStore {
    async fn check(&self, request: TokenStatusRequest<'_>) -> agql_auth::AuthResult<TokenStatus> {
        // An authoritative online read; store errors propagate (fail closed).
        let record = self
            .find_status(
                request.principal.subject(),
                request.token_id,
                request.session_id,
                request.session_family_id,
            )
            .await?;
        Ok(match record {
            Some(status) if status.revoked => TokenStatus::Revoked,
            Some(status) if status.expired => TokenStatus::Expired,
            Some(_) => TokenStatus::Active,
            // An unknown account, session or family is not active.
            None => TokenStatus::Revoked,
        })
    }
}
```

`find_status` stands for the host's own lookup of account, session, family and,
where applicable, per-token revocation. A checker that always returns
`TokenStatus::Active` establishes nothing; see
[principal lifecycle](principal-lifecycle.md).

Use `ReauthorizationPolicy` to derive the next check deadline from token expiry:

```rust
use agql_auth::{AccessTokenMetadata, ReauthorizationPolicy};

let policy = ReauthorizationPolicy::default(); // fail-closed; 10s min, 1m max, 0.5 fraction
let deadline = policy.next_deadline(now, &user.token_claims, connection_started_at);
```

`next_deadline` schedules the periodic check at `remaining * lifetime_fraction`,
clamped to `[min_interval, max_interval]`, and always caps the result at
`metadata.expires_at` and `connection_started_at + max_connection_ttl` so a
connection never outlives its token or configured connection lifetime.
`min_interval` prevents tight polling loops near expiry without ever extending a
deadline past `expires_at`.

## Failure Modes

| Mode | Behavior |
|------|----------|
| `FailClosed` (default) | Checker errors become auth failures |
| `FailOpen` | Checker errors are treated as active (explicit opt-in) |

Security-sensitive defaults fail closed.

## Recommended Host Loop

1. Authenticate `connection_init`.
2. Store principal, `jti`, session id, and next deadline.
3. On each high-risk operation or when `now >= deadline`, call the status checker.
4. On `Revoked` / `Expired`, close the socket with a safe public error.
5. Never log raw tokens from the connection payload.

## Assurance Aging

Connection-init authentication is not a permanent recent-MFA decision. For an
operation protected by `RecentMfaPolicy`, reevaluate the current `AuthUser` at
operation start with the host clock. Also schedule a channel deadline no later
than `auth_time + maximum_age` (subject to the configured skew rule).

When assurance ages out, pause or deny protected operations with the policy's
safe public code/message. Require a genuine step-up over the host's normal HTTP
or device flow, rotate the selected session, and reauthenticate the channel
with the new access token. Do not mutate an in-flight principal or extend its
`auth_time` merely because the socket remains connected.

## Current authority for sensitive operations

See [principal lifecycle](principal-lifecycle.md#current-authority-for-sensitive-operations)
for immediate fail-closed status/current-grant checks and the
[0.20 migration](../MIGRATION.md#0192-to-0200-current-authority-and-sensitive-operations)
for refresh provenance, stored role ceilings, and mandatory host/OIDC authority.

Invalid or overflowing schedule durations (including `min_interval > max_interval`),
non-finite or non-positive (`<= 0.0`) lifetime fractions, and missing or elapsed
`metadata.expires_at` values produce an immediate deadline (`now`). This avoids a
panic or an indefinitely postponed check; it does not convert periodic
reauthorization into an immediate revocation guarantee for sensitive operations.
