# Scope Matching

`agql-auth` has two layers:

- exact helpers (`has_scope`, `AuthUser::has_scope`) that keep existing exact
  behavior
- pluggable matchers used by GraphQL guards through `AuthRuntime`

The default matcher is [`ExactScopeMatch`](../src/scope_match.rs), so upgrading
does not change runtime authorization decisions unless the host explicitly
injects a different matcher.

## Exact Default

```rust
use agql_auth::{AuthUser, has_scope};

assert!(has_scope(&user.scopes, "orders.read"));
assert!(!has_scope(&user.scopes, "orders.*"));
assert!(user.has_scope("orders.read"));
```

Direct helper calls remain exact even when a request runtime uses a hierarchical
matcher. Use `has_scope_with` when application code needs the configured
matcher:

```rust
use agql_auth::{HierarchicalScopeMatch, ScopeMatch};

let matcher = HierarchicalScopeMatch::with_defaults();
assert!(user.has_scope_with(&matcher, "orders.items.read"));
```

## Hierarchical Matcher

`HierarchicalScopeMatch` is opt-in:

```rust
use agql_auth::{HierarchicalScopeMatch, HierarchicalScopeOptions};

let matcher = HierarchicalScopeMatch::new(HierarchicalScopeOptions::default())?;
```

Defaults:

- `separator = '.'`
- `wildcard = "*"`
- `wildcard_matches_multi_segment = true`
- `allow_universal_wildcard = false`
- `super_scopes = []`
- `allow_super_scopes_for_exact_only = false`
- `exact_only_scopes = []`
- `exact_only_scope_patterns = []`

No hidden admin scope is configured by the crate. Scope comparison is
**case-sensitive**.

`HierarchicalScopeOptions` is non-exhaustive. Start from `Default` and use its
`with_*` methods instead of a struct literal so future options remain a
compatible addition.

## Normative Algorithm

For `matches(granted, required)`:

1. If `required` is configured in `exact_only_scopes`, or is selected by a
   configured `exact_only_scope_patterns` entry under the same wildcard rules,
   allow an exact grant. A configured super-scope may also allow when
   `allow_super_scopes_for_exact_only` is explicitly enabled. Reject all other
   grants and stop, including wildcard-derived matches.
2. If `granted` is configured in `super_scopes`, allow.
3. If `granted == required`, allow.
4. If `granted` equals the bare wildcard, allow only when
   `allow_universal_wildcard` is true.
5. Split both strings on the separator. If the last granted segment equals the
   wildcard (and is not the only segment), each granted prefix segment must
   either equal the corresponding required segment or equal the wildcard while
   the required segment is non-empty, and the trailing wildcard consumes the
   remaining required segments: one or more in multi-segment mode, exactly one
   otherwise. Every consumed segment must be non-empty.
6. Otherwise segment counts must be equal, and each granted segment must either
   equal the required segment or equal the wildcard while the required segment
   is non-empty (middle wildcards are whole segments only and never match empty
   segments).

Wildcards are interpreted only in the granted scope and only as whole
segments. The required scope is treated literally. A wildcard inside a segment
has no wildcard meaning: `tenant.1*` matches only the literal `tenant.1*`, never
`tenant.10.read`, and `tenant.1.*` never covers `tenant.10.read`. Before 0.27 a
trailing wildcard was a raw string prefix, so `tenant.1*` matched
`tenant.10.read` and `a.b*` matched `a.bc` (golden vector 8 changed).

## Golden Vectors

Language-neutral JSON vectors live at
[`testdata/scope_match_golden.json`](../testdata/scope_match_golden.json) so
non-Rust routers can implement identical behavior. The file is at version
`2.0` since 0.27 because vector 8 changed meaning; update external
implementations together with it.

Summary:

| # | Granted | Required | Expected |
|---|---------|----------|----------|
| 1 | `a.b.c.d` | `a.b.c.d` | allow |
| 2 | `a.b.c.read` | `a.b.c.write` | deny |
| 3 | `a.b.*` | `a.b.c` | allow |
| 4 | `a.b.*` | `a.b.c.d` | allow (multi-segment) |
| 8 | `a.b*` | `a.bc` | deny (partial-segment wildcard is literal) |
| 40 | `tenant.1*` | `tenant.10.read` | deny |
| 42 | `tenant.1.*` | `tenant.10.read` | deny |
| 7 | `*` | `anything.at.all` | deny by default |
| 30 | `*` | `orders.read` | allow when `allow_universal_wildcard` |
| 25 | `orders.*` | `orders.items.read` | deny when single-segment mode |
| 29 | `platform.admin` | `orders.delete` | allow only as configured super-scope |
| 35 | `platform.admin` | `payments.account.42.read` | allow when an exact-only pattern does not match |
| 36 | `*` | `payments.credentials.release` | deny when exact-only, even with universal wildcard enabled |
| 37 | `root.admin` | `payments.credentials.release` | allow only under the explicit exact-only super-scope policy |
| 39 | `root.admin.copy` | `payments.credentials.release` | deny because similar strings are not configured super-scopes |

## Super-Scopes

`super_scopes` are empty by default. If a host configures
`super_scopes = ["platform.admin"]`, then a principal holding `platform.admin`
satisfies every required scope through that matcher.

This is a behavioral opt-in. It also affects direct `has_scope_with` calls:

```rust
let matcher = HierarchicalScopeMatch::new(
    HierarchicalScopeOptions::default().with_super_scopes(["platform.admin"]),
)?;

assert!(matcher.has_scope(&["platform.admin".to_string()], "orders.delete"));
```

## Exact-Only Scopes

`exact_only_scopes` lets a host declare requirements that wildcard grants must
never satisfy. Configured super-scopes remain excluded by default. The crate
supplies no built-in values. A consumer can configure a sensitive operation
while retaining ordinary hierarchical behavior elsewhere:

```rust
let matcher = HierarchicalScopeMatch::new(
    HierarchicalScopeOptions::default()
        .with_super_scopes(["platform.admin"])
        .with_exact_only_scopes(["payments.credentials.release"]),
)?;

assert!(!matcher.matches("platform.admin", "payments.credentials.release"));
assert!(!matcher.matches("payments.*", "payments.credentials.release"));
assert!(matcher.matches(
    "payments.credentials.release",
    "payments.credentials.release",
));
```

A host can separately opt configured super-scopes into exact-only matching.
The comparison against `super_scopes` remains exact and case-sensitive; a
similar string is not admitted:

```rust
let matcher = HierarchicalScopeMatch::new(
    HierarchicalScopeOptions::default()
        .with_super_scopes(["root.admin", "operations.breakglass"])
        .with_allow_super_scopes_for_exact_only(true)
        .with_exact_only_scopes(["payments.credentials.release"]),
)?;

assert!(matcher.matches("root.admin", "payments.credentials.release"));
assert!(!matcher.matches("root.admin.copy", "payments.credentials.release"));
assert!(!matcher.matches("payments.*", "payments.credentials.release"));
```

Membership is an exact, case-sensitive comparison against the required scope.
Hosts remain responsible for supplying and maintaining the set.

Resource-qualified families can be selected without enumerating identifiers:

```rust
let matcher = HierarchicalScopeMatch::new(
    HierarchicalScopeOptions::default()
        .with_super_scopes(["platform.admin"])
        .with_exact_only_scope_patterns([
            "payments.account.*.credentials.release",
        ]),
)?;

assert!(!matcher.matches(
    "platform.admin",
    "payments.account.42.credentials.release",
));
```

Pattern selection uses the configured separator, wildcard, multi-segment, and
universal-wildcard options. Pattern values select which requirements are
exact-only; they never become grants.

A verified [role-scope catalogue](role-scope-expansion.md) carries its own
exact-only classification (`RoleScopeDefinition::exact_only` and
`exact_only_scope_patterns`). Build the request-time matcher from it so that
classification is enforced:

```rust
let matcher = catalogue.hierarchical_scope_match(
    HierarchicalScopeOptions::default().with_super_scopes(["platform.admin"]),
)?;
// or merge into options you build yourself:
let options = catalogue.apply_exact_only(HierarchicalScopeOptions::default());
```

Validation rejects an exact-only pattern equal to the configured bare
wildcard. Every other wildcard-bearing exact-only pattern is accepted with a
[`HierarchicalScopeValidationWarning`](../src/scope_match.rs), because it can
make an entire requirement subtree exact-only. Configuration loaders should
surface `matcher.validation_warnings()` rather than hiding those diagnostics.

## GraphQL Guards

`RequireScope`, `RequireAnyScope`, `RequireAllScopes`, and the
`Require*PrincipalScope` guards read `AuthRuntime` from request data and fall
back to exact matching when no runtime is present. Guards with an empty scope
list deny, and `has_all_scopes` returns `false` for an empty list. `AuthService`,
`AccessTokenValidator`, `ApiTokenService`, and `CombinedAuth` inject runtime
data on successful authentication.
