# Durable Principal Lifecycle

Long-lived jobs, subscriptions, and internal request bridges must not persist a
bearer credential or treat roles and scopes captured at creation time as
current authority. `agql-auth` provides project-agnostic references and
rehydration contracts for that boundary.

## Persist a Non-Secret Reference

```rust
use agql_auth::AuthPrincipal;

let reference = principal.reference();
persist_for_later(&reference).await?;
```

`PrincipalReference` contains stable identity, session/token, session version,
grant kind, audience, tenant, organization, actor, resource, exact operation,
expiry, and correlation references where available. It deliberately omits bearer
values, token hashes and cookies. Current roles and scopes are not part of it;
only a session-bound delegation carries a `grant_ceiling` recording the roles,
scopes, authorization roles, `auth_time`, MFA satisfaction, `amr`, `acr`,
assurance context, and `actor_amr` of the delegated token, as an upper bound.
It is not proof that the principal remains active or authorized.

Store references where the job's submitter cannot edit them. Resolution trusts the
stored `grant_ceiling` and expiry: an edited ceiling can widen plain resolution up
to the parent's current authority (sensitive revalidation still narrows to the
accepted token). A delegation reference that has expired, or carries no expiry, is
refused with `AccessTokenExpired`.

## Rehydrate Current Authority

Hosts implement `CurrentPrincipalResolver` against their authoritative stores:

```rust
use agql_auth::{
    AuthResult, CurrentPrincipalResolver, PrincipalReference, ResolvedPrincipal,
};
use async_trait::async_trait;
use time::OffsetDateTime;

struct HostPrincipalResolver;

#[async_trait]
impl CurrentPrincipalResolver for HostPrincipalResolver {
    async fn resolve(
        &self,
        reference: &PrincipalReference,
    ) -> AuthResult<ResolvedPrincipal> {
        let principal = load_and_validate_current_principal(reference).await?;
        ResolvedPrincipal::new(reference.clone(), principal, OffsetDateTime::now_utc())
    }
}
```

The host must check current session/token status, revocation, expiry,
membership, assurance, roles, and scopes. `ResolvedPrincipal::new` additionally
verifies that immutable identity and resource bindings match the requested
reference. Callers then use `resolved.principal()` for current authority.

For `session_bound_delegation`, the host resolves the underlying normal user
session. `ResolvedPrincipal::new` (or `ResolvedPrincipal::new_with_scope_matcher`
when using hierarchical scopes) requires exact subject, session, family,
tenant, organization, and non-empty session version continuity, rejects
actor-bearing parents and missing/expired parent deadlines, and requires a
`grant_ceiling` on the reference; a delegation reference without one, including
any persisted before 0.27, is refused with `Forbidden`. `resolved.principal()`
is then not the parent session but a delegated view of it that never has more
authority than the delegated token had:

- roles and authorization roles are the ceiling's values retained only while the
  parent still holds them, and scopes are the ceiling's values retained only
  while the parent satisfies them under the scope matcher (exact by default, or
  hierarchical with `ResolvedPrincipal::new_with_scope_matcher`), so removals
  propagate and nothing is widened;
- token ID, actor (including persisted `actor_amr`), resource, operation and
  correlation come from the reference, parent `cnf` is cleared, and the grant
  kind stays `session_bound_delegation`, so the view cannot manage the session
  or prepare a further delegation;
- expiry is the earlier of the delegated token's and the parent's;
- the parent's assurance survives only when `ceiling.auth_time` and
  `ceiling.amr` are present, match the parent's authentication, and are
  narrowed to the ceiling's MFA/AMR/ACR/context bounds (older persisted ceilings
  without these fields fail closed with no inherited MFA/assurance); custom
  additional claims are dropped.

The protected operation must still enforce the delegation bindings, and
sensitive operations still go through `revalidate_sensitive_principal`.

Rehydrate before every protected operation, after approval, before external
disclosure, and before each sensitive subscription event or job action. Periodic
checks are an additional connection-lifetime measure, not immediate revocation.

`VerifiedActiveUserSessionResolver` is the stricter read-only adapter used by
session-bound token issuance. It must not touch idle expiry or interactive
last-active timestamps. See [Access-token-only grants](access-token-only.md).

## Purpose-Bound Grants

`PurposeBoundGrantReference` describes an exact principal kind, subject,
audience, resource, action, purpose, validity interval, and revocation state.
Its `evaluate` method checks that exact boundary (`PurposeGrantBoundary`)
against a current principal, rejects empty/whitespace boundary values, and
treats any `revoked_at: Some(_)` as unconditionally revoked. An active result
still does not replace ordinary application authorization.

## Linked Authorization Audits

`AuthorizationDecision::with_invocation` produces a
`LinkedAuthorizationDecision`. The wrapper adds a safe mechanism, causation ID,
and optional grant reference while retaining the original actor and decision.
Never put credentials, prompts, request bodies, or protected arguments in this
metadata.

## Current authority for sensitive operations

See [the 0.20 migration](../MIGRATION.md#0192-to-0200-current-authority-and-sensitive-operations)
for mandatory immediate status/current-grant checks and refresh provenance.
Refresh narrows the previous role/scope/typed authorization-role ceilings.
Password sessions use current StoredUser grants; custom/OIDC sessions require
`RefreshGrantAuthority`. Typed roles use `AdditionalTokenRolesProvider` while
retaining their previous persisted ceiling.
Legacy refresh records require reauthentication. Persist `grant_source` and
`roles`/`authorization_roles` alongside scopes in the same atomic rotation.

For each sensitive operation or subscription event, use
`revalidate_sensitive_principal` with an authoritative `TokenStatusChecker`
and `CurrentPrincipalResolver`, then use the returned narrowed principal for
policy/context injection. Supply `now` from the trusted evaluation clock
immediately before calling; do not reuse old timestamps or successful results.
Durable-job resolvers may return refreshed credentials; the sensitive-operation
helper instead requires exact accepted token identity on the legacy constructor
path. Explicit ordinary current-session proof and the session-bound-delegation
parent exception are described below. Keep the original credential
bindings available for
resource/operation/tenant/audience/purpose/confirmation enforcement. Signature
validation, periodic checks and always-active checkers do not establish immediate
revocation. Missing authority or status must deny. A decision observes state at
evaluation; subsequent writes need host transaction/version fencing where atomic
revocation ordering is required.

For session-bound delegation, the resolver returns the current parent session,
which `ResolvedPrincipal::new` narrows to the delegated view described above;
the requested delegation reference must remain exact and its subject/session,
family, tenant, session version and active business scope must match that parent.
The status checker independently checks the original delegated token, even when
the parent is active. All original delegation bindings remain on the narrowed
result and must be enforced by the operation policy.

The [compilable boundary example](../examples/current-authority.rs) shows calling
the helper before a sensitive scope decision.

## Ordinary current-session proof

For an ordinary accepted JWT, a freshly read session is authority rather than a
replacement credential. Return
`ResolvedPrincipal::from_current_session(reference.clone(), current, verified_at)`
from the host resolver. The wrapper retains the exact original reference and the
unmodified current principal separately. Both must explicitly be `UserSession`
grants with matching subject/session/family/tenant, resource/actor/operation
bindings and any accepted version. A nonempty bounded current version and
original/current live expiry are mandatory. Current jti and correlation need not
match the original access-token metadata; do not manufacture those values.
The legacy `ResolvedPrincipal::new` sensitive path remains exact-reference-only.
Delegation/sessionless/API credentials cannot select the ordinary-session path.

`revalidate_sensitive_principal` (or `revalidate_sensitive_principal_with_scope_matcher`
when using hierarchical scopes) still checks **the original accepted principal**
through the status checker, verifies the exact reference returned by the resolver,
then intersects scopes (using the scope matcher), scalar roles, and authorization
roles independently. New current grants never widen the accepted credential,
removed grants disappear, `expires_at` is clamped to `min(accepted, current)`,
and `session.assurance` / `session.mfa` / `organization_id` are reconciled
against current authority so downgrades take effect immediately. Expired API
tokens return `AuthError::ApiTokenExpired`. The returned principal retains the
original `jti`, `correlation_id`, `cnf`, and other immutable bindings. It must
never be replaced by `resolved.principal()` at the protected operation.

The resolver's current expiry is a separate ceiling. A host retaining work across
awaits must check the minimum original/current deadline with its trusted clock
and revalidate after relevant asynchronous authorization work, before release.
The single helper call observes its status/resolver reads; it is not a reusable
permit, asynchronous clock fence or atomic cross-store revocation transaction.
Current/session status, disabled/deleted state, membership and grant reads must
be authoritative and fail closed. No proof can be supplied by a deserialized
client authority snapshot merely because its structure matches.

The host must state and implement its actual original-token revocation domain:
account, session and family status, plus per-token invalidation when applicable.
A jti alone proves no status. This API neither creates a jti ledger nor permits
an always-active checker to replace a real applicable status producer. Read-only
verification must not renew idle/session/provider authority. Resource ownership,
filters, row currentness and transaction/revision fences remain host-owned;
revocation after the final owner read cannot be atomically ordered by this API.
