# agql-auth

Reusable authentication primitives for Rust services built with `async-graphql`.

`agql-auth` gives host applications the hard parts of authentication without taking over the application's database, HTTP framework, ORM, cookie policy, or authorization model. It issues local application sessions, validates requests, and exposes database-agnostic traits so the host keeps control of persistence and business policy.

## What It Provides

- Argon2 password hashing and password login
- Short-lived JWT access tokens and rotated opaque refresh tokens
- Store-free access-token validation for resource servers
- Long-lived opaque API/service tokens for server-to-server calls
- HS256 compatibility mode and RS256 signing with JWKS export
- Roles, standard OAuth `scope`, and typed session context in access-token claims
- Bounded provider-neutral role-to-scope catalogue and expansion contracts
- Exact scope matching by default with opt-in hierarchical matching
- Microsoft Entra ID / OIDC authorization-code + PKCE login
- Host-controlled external user provisioning and account linking
- Password reset tokens, one-time login challenges, and TOTP primitives
- Rate limiting, exponential backoff, and temporary lockout for auth flows
- Short-lived typed purpose JWTs with explicit audience validation
- Access-token-only grants without refresh-token storage
- Combined user JWT or API-token principal injection
- Host-verified channel identity request data and guards
- Provider-neutral recent-authentication policy IDs, evaluation, and safe
  client session status
- `async-graphql` request injection and guards
- Storage traits instead of built-in database assumptions

## Current-session authority

An explicit validated pairing combines an original ordinary credential with
current session authority without rewriting either principal. Original status,
grant ceilings, and both deadlines remain mandatory. Sensitive operations
require immediate current-status and current-authority checks through
`revalidate_sensitive_principal`; see
[the lifecycle contract](docs/principal-lifecycle.md#ordinary-current-session-proof)
and the [compilable current-authority boundary example](examples/current-authority.rs).

## Install

```toml
[dependencies]
agql-auth = { git = "https://github.com/Dastari/agql-auth.git", tag = "v0.29.0" }
```

Pin the immutable annotated release tag (`tag = "v<version>"`) and record the
matching commit from the release manifest (`v<version>.json`); see the
[release process](docs/release-process.md#release-identities).

## Cargo features

All optional features except `pqc` are enabled in `default` (`graphql`, `password`, `totp`, `oidc`, `oauth2`, `api-tokens`), so existing hosts keep the full batteries-included surface unchanged. `pqc` is opt-in because its ML-DSA backend has not been independently audited.

Minimal consumers such as stateless JWT resource servers can disable default features to compile only the core JWT validation, keys, claims, scopes, assurance, role-scope, decision, principal-reference, and token-status modules:

```toml
[dependencies]
agql-auth = { git = "https://github.com/Dastari/agql-auth.git", tag = "v0.29.0", default-features = false }
```

| Feature | Enables | Optional dependencies |
| --- | --- | --- |
| `graphql` | `async-graphql` guards, context helpers, `ErrorExtensions`, `inject_http_auth`, `authenticate_connection_init_value` | `async-graphql` (`default-features = false`) |
| `password` | Argon2 password hashing, `PasswordWorkPool`, `PasswordHashingConfig`, password login, login challenges | `argon2`, `futures-channel` |
| `totp` | RFC 6238 TOTP secret generation, provisioning URIs, replay-checked verification | `sha1`, `hmac`, `data-encoding`, `percent-encoding` |
| `oidc` | OIDC discovery, JWKS caching, ID-token validation, Microsoft Entra ID helpers, `client_auth` | `percent-encoding` |
| `oauth2` | OAuth 2.0 authorization-code + PKCE + userinfo providers without OIDC, `client_auth` | `percent-encoding` |
| `api-tokens` | `ApiTokenService`, `ApiTokenStore`, `CombinedAuth` | none |
| `pqc` (opt-in, not in `default`) | RFC 9964 ML-DSA (`ML-DSA-44`/`65`/`87`) JWT signing, JWKS `kty: "AKP"` export and verification; see [Post-quantum](docs/post-quantum.md) | `ml-dsa`, `pkcs8` |

## GraphQL features

Auth 0.24 contributes no async-graphql default or named features. Hosts enable
extra capabilities directly on their own async-graphql dependency. This changes
transitive build defaults; see [migration](MIGRATION.md) and the
[minimal/additive consumer guide](docs/graphql-features.md). Auth APIs and
authentication behavior are unchanged.

## Basic Usage

Create the service with your user and refresh-token stores:

```rust
use std::sync::Arc;
use agql_auth::{AuthConfig, AuthService};

let auth = AuthService::new(
    AuthConfig::new(std::env::var("JWT_SECRET")?),
    Arc::new(user_store),
    Arc::new(refresh_token_store),
)?;
```

`AuthService::new` uses a bounded in-memory abuse-protection store with at most
16,384 live records. Expired state is reclaimed on each operation; active
counters and lockouts are preserved. New distinct keys at capacity return
`AuthServiceUnavailable`, which hosts must treat as denied admission.

Single-process hosts can customize the limit and trusted clock with
`MemoryAuthRateLimitStore::with_capacity_and_clock` (a `NonZeroUsize` capacity
and `Arc<dyn Clock>`). Use the same clock/time basis as the service, then pass
the store through the constructor below. `purge_expired()` permits idle cleanup.
See [bounded process-local storage](docs/abuse-protection.md#bounded-process-local-storage).
Production multi-instance apps should provide a durable `AuthRateLimitStore`:

```rust
let auth = AuthService::new_with_rate_limit_store(
    config,
    Arc::new(user_store),
    Arc::new(refresh_token_store),
    Arc::new(rate_limit_store),
)?;
```

The durable contract uses versioned compare-and-swap and conditional clear, so
concurrent instances cannot lose increments or erase a newer failure. See
[atomic abuse protection](docs/abuse-protection.md).

HS256 secrets must be at least 32 bytes. Use a random secret from a
secret manager; prefer RS256 when routers or other services validate tokens.

Issue a local session with password login:

```rust
use agql_auth::ClientMetadata;

let payload = auth
    .login(
        "alice@example.com",
        "correct horse battery staple",
        ClientMetadata::new()
            .with_ip_address("203.0.113.10")
            .with_user_agent("example-client"),
    )
    .await?;

// payload.access_token is the short-lived local JWT.
// payload.refresh_token is an opaque rotated refresh token.
```

Authenticate an `async-graphql` request:

```rust
let request = auth
    .inject_http_auth(graphql_request, bearer_or_cookie_token.as_deref())?;
```

Use guards in GraphQL resolvers:

```rust
use agql_auth::{RequireAnyRole, RequireScope};

#[Object]
impl Query {
    #[graphql(guard = "RequireAnyRole::new([\"Admin\", \"Operator\"])")]
    async fn admin_view(&self) -> bool {
        true
    }

    #[graphql(guard = "RequireScope::new(\"users.read\")")]
    async fn users(&self) -> Vec<User> {
        Vec::new()
    }
}
```

Exact scope matching remains the default. To opt into hierarchical matching for
guards, configure a matcher and inject it with your auth path:

```rust
use std::sync::Arc;
use agql_auth::{HierarchicalScopeMatch, HierarchicalScopeOptions};

let matcher = HierarchicalScopeMatch::new(
    HierarchicalScopeOptions::default().with_super_scopes(["platform.admin"]),
)?;
let auth = auth.with_scope_matcher(Arc::new(matcher));
```

See [Scope matching](docs/scope-matching.md).

For compact role grants, resource servers can use the generic
`RoleScopeExpansionProvider` contract with a host-verified catalogue. The host
keeps membership, transport, signature keys, and cache policy; see
[Role-to-scope expansion](docs/role-scope-expansion.md).

Issuers can install an `AdditionalTokenRolesProvider` to re-read membership
for every refreshable-session issuance. Those grants use the distinct
`authorization_roles` claim and `AccessTokenMetadata` field; application roles
remain in `roles`. Catalogue expansion rejects unknown authorization-role IDs
explicitly so a remote consumer can refresh its last-known-good snapshot and
fail closed rather than dropping inherited authority silently.

Hosts that verify channel credentials outside the crate can attach
`ChannelIdentity` and use `RequireChannelScheme`:

```rust
use agql_auth::{ChannelIdentity, RequireChannelScheme};

let request = request.data(ChannelIdentity::new("mtls", "device-1"));
```

### Bounded Async Password Work

Async password login and login-challenge issuance/verification use a runtime-neutral
`PasswordWorkPool`, by default one process-wide pool sized from the available cores
(at most 8 workers, 16 queued jobs each); `AuthService::with_password_work_pool`
installs another. Throttle the login route at the edge: the pool bounds work, not
request rates.
Saturation or executor failure returns `AuthServiceUnavailable` without recording a
bad credential; admitted disabled accounts still perform fixed dummy verification.
Cancellation retains queued/running work until completion. A committed challenge
reservation is never refunded, including when the password queue is unavailable.

The explicit `hash_password` and `verify_password` helpers remain synchronous CPU
work. `AuthConfig::password_hashing` sets the Argon2id parameters and a password
length cap (1024 bytes by default), and `password_hash_needs_rehash` flags stored
hashes made with other parameters. Hosts own request concurrency/body limits; a
bounded job count does not bound one job's memory or CPU. The executor does not log
credentials or hashes. See the
[migration guide](MIGRATION.md#0210-to-0211-bounded-async-password-work).

## RS256 And JWKS

For services that need routers or other systems to validate local `agql-auth` tokens without sharing a symmetric secret, configure RS256 signing:

```rust
use std::sync::Arc;
use agql_auth::{AuthConfig, AuthService};

let auth = AuthService::new(
    AuthConfig::with_rs256_pem(
        std::env::var("JWT_PRIVATE_KEY_PEM")?,
        std::env::var("JWT_PUBLIC_KEY_PEM")?,
        "auth-key-2026-06",
    ),
    Arc::new(user_store),
    Arc::new(refresh_token_store),
)?;
```

Expose public keys through your host framework:

```rust
async fn jwks(auth: &AuthService<AppUserStore, AppRefreshTokenStore>)
    -> agql_auth::AuthResult<serde_json::Value>
{
    auth.jwks()
}
```

With the `pqc` feature, `AuthConfig::from_jwt_signing(JwtSigningConfig::ml_dsa_from_private_jwk(&jwk)?)` signs with post-quantum RFC 9964 ML-DSA instead, and `jwks()` publishes a `kty: "AKP"` key. `JwtSigningConfig::Hs384`/`Hs512` are available for symmetric deployments.

See [JWT signing and JWKS](docs/jwt-signing-and-jwks.md) and [Post-quantum](docs/post-quantum.md).

Validate the same access tokens in a resource server without user or refresh
stores:

```rust
use agql_auth::AccessTokenValidator;

let validator = AccessTokenValidator::builder()
    .issuer("agql-auth")
    .audience("agql-auth-clients")
    .rs256_public_pem(std::env::var("JWT_PUBLIC_KEY_PEM")?)
    .key_id("auth-key-2026-07")
    .build()?;

let user = validator.authenticate_bearer(authorization_header)?;
```

See [Resource servers](docs/resource-servers.md).

Use purpose tokens for short-lived, non-session grants:

```rust
use agql_auth::{PurposeTokenIssueRequest, PurposeTokenValidation};
use serde_json::json;
use time::Duration;

let issued = auth.issue_purpose_token(
    PurposeTokenIssueRequest::new(
        user_id,
        "capture_upload",
        "capture-upload-clients",
        Duration::minutes(15),
    )
    .with_session_id(session_id)
    .with_claim("collectionId", json!(collection_id)),
)?;

let grant = auth.authenticate_purpose_token(
    &issued.token,
    PurposeTokenValidation::new("capture_upload", "capture-upload-clients"),
)?;
```

Issue a user-shaped access token without a refresh-token row:

```rust
use agql_auth::{AccessTokenOnlyRequest, AuthMethod, SessionContext};
use time::Duration;

let grant = auth.issue_access_token_only(
    AccessTokenOnlyRequest::new(
        "device-user-1",
        vec!["Device".to_string()],
        vec!["devices.read".to_string()],
        SessionContext::for_auth_method(AuthMethod::ServiceToken),
    )
    .with_ttl(Duration::minutes(30)),
)?;
```

For short-lived application-tool delegation that must retain an already
verified active user session ID, use the separate
`issue_session_bound_access_token_only` contract. It re-reads authoritative
session state during issuance, narrows current authority, requires exact
actor/resource/correlation/operation bindings, and creates no durable delegated
session. See [Access-token-only grants](docs/access-token-only.md).

When those tokens must be accepted only by one or more private receivers,
create `FixedAudienceDelegation` facades at startup with
`into_shared_with_fixed_audience_delegation` (single audience) or
`into_shared_with_fixed_audience_delegations` (multiple audiences). They use
the same owner, keys, and checks; only the startup-selected audience differs.
See
[Restricted fixed-audience delegation](docs/access-token-only.md#restricted-fixed-audience-delegation).

## API And Service Tokens

Use `ApiTokenService` for long-lived server-to-server credentials. API tokens
are opaque, prefixed strings; `agql-auth` stores only their SHA-256 hash and
returns the raw token once.

```rust
use std::sync::Arc;
use agql_auth::{
    ApiTokenIssueRequest, ApiTokenPrincipalKind, ApiTokenService, ClientMetadata,
};
use time::Duration;

// Authentication accepts only tokens issued for this audience.
let api_tokens = ApiTokenService::new(Arc::new(api_token_store))
    .with_expected_audience("graphql-api")?;

let issued = api_tokens
    .issue_token(
        ApiTokenIssueRequest::new(
            "inventory sync",
            "svc-inventory",
            ApiTokenPrincipalKind::service(),
            Duration::days(365),
        )
        .with_scopes(["inventory.read", "inventory.write"])
        .with_audience("graphql-api"),
    )
    .await?;

let principal = api_tokens
    .authenticate_bearer(
        &format!("Bearer {}", issued.token),
        ClientMetadata::default(),
    )
    .await?;
```

Accept either a user JWT or an API token on one endpoint:

```rust
use agql_auth::CombinedAuth;

let request = CombinedAuth::new(&validator, &api_tokens)
    .inject_http_auth(graphql_request, authorization_header, metadata)
    .await?;
```

See [API and service tokens](docs/api-service-tokens.md).

## Microsoft Login

`agql-auth` supports Microsoft Entra ID login through OIDC authorization-code flow with PKCE. After Microsoft ID-token validation and host-controlled user resolution, the library issues a normal local `AuthPayload`; Microsoft access tokens do not become your app session tokens.

```rust
use std::sync::Arc;
use agql_auth::{MicrosoftEntraConfig, OidcProvider};

let entra = MicrosoftEntraConfig::single_tenant(
    "00000000-0000-0000-0000-000000000000",
    std::env::var("MICROSOFT_CLIENT_ID")?,
    "https://app.example.com/auth/microsoft/callback",
)
.with_client_secret(std::env::var("MICROSOFT_CLIENT_SECRET")?);

let microsoft = OidcProvider::new(
    entra.into_oidc_provider_config()?,
    Arc::new(app_oidc_http_client),
)?;
```

See [Microsoft Entra OIDC](docs/microsoft-entra-oidc.md).
For typed recent-authentication requests bound to one-time state, see
[OIDC reauthentication and step-up](docs/oidc-step-up.md).

Providers without OpenID Connect (for example GitHub) use `OAuth2Provider`,
which exchanges the code with PKCE and resolves a typed profile from the
userinfo endpoint. See [OAuth 2.0 userinfo providers](docs/oauth2-userinfo-providers.md).
`form_post` responses, `client_secret_basic`, `private_key_jwt` and signed
client secrets (Sign in with Apple) are covered in
[OIDC form_post and signed client credentials](docs/oidc-form-post-and-client-credentials.md).

## Documentation

- [Getting started](docs/getting-started.md)
- [Storage traits](docs/storage-traits.md)
- [Refresh reuse grace](docs/refresh-reuse-grace.md)
- [Authorization, scopes, and guards](docs/authorization.md)
- [Access-token scope claims](docs/access-token-scope-claims.md)
- [Resource servers](docs/resource-servers.md)
- [Scope matching](docs/scope-matching.md)
- [Role-to-scope expansion](docs/role-scope-expansion.md)
- [Access-token-only grants](docs/access-token-only.md)
- [Multi-tenant claims](docs/multi-tenant-claims.md)
- [Key rotation and JWKS](docs/key-rotation.md)
- [API and service tokens](docs/api-service-tokens.md)
- [WebSocket reauthorization](docs/websocket-reauthorization.md)
- [Durable principal lifecycle](docs/principal-lifecycle.md)
- [Public error codes](docs/public-error-codes.md)
- [JWT signing and JWKS](docs/jwt-signing-and-jwks.md)
- [Post-quantum cryptography posture and roadmap](docs/post-quantum.md)
- [Microsoft Entra OIDC](docs/microsoft-entra-oidc.md)
- [OIDC reauthentication and step-up](docs/oidc-step-up.md)
- [OAuth 2.0 userinfo providers](docs/oauth2-userinfo-providers.md)
- [OIDC form_post and signed client credentials](docs/oidc-form-post-and-client-credentials.md)
- [Recovery, login challenges, and MFA](docs/recovery-mfa-and-challenges.md)
- [Primitives and complete secure host flows](docs/secure-primitive-flows.md)
- [Session assurance and recent MFA](docs/session-assurance.md)
- [Atomic abuse protection](docs/abuse-protection.md)
- [Dependency advisories](docs/dependency-advisories.md)
- [GraphQL feature selection](docs/graphql-features.md)
- [Release process](docs/release-process.md)
- [Changelog](CHANGELOG.md)
- [Migration guide](MIGRATION.md)

## Changelog And Migration

Release history and version-by-version upgrade instructions live in
[CHANGELOG.md](CHANGELOG.md) and [MIGRATION.md](MIGRATION.md).

## Design Boundaries

`agql-auth` intentionally does not own:

- database schema or migrations
- HTTP routing, cookies, or CORS
- email/SMS delivery
- UI flows
- application-specific user provisioning policy
- business authorization beyond roles, scopes, and guard helpers

The host application implements those pieces around the reusable primitives.

## Releasing

See the [release process](docs/release-process.md) for validation, human-approved
GitHub releases, immutable version tags, and source-manifest verification.

## License

Licensed under the [MIT License](LICENSE).
