# Dependency advisories

CI runs `cargo audit` on the committed `Cargo.lock`. An advisory may be ignored
in `.cargo/audit.toml` only with a disposition recorded here. Re-check each
entry at every release and remove it as soon as an upgrade resolves it.

## Resolved in 0.27.0

| Advisory | Crate | Resolution |
|---|---|---|
| RUSTSEC-2026-0386 | tokio 1.53.1 (dev-dependency only) | Upgraded to 1.54.1. |
| RUSTSEC-2023-0071 (direct use) | rsa 0.9.10 | The direct `rsa` dependency was removed; JWKS `n`/`e` are now derived through `jsonwebtoken`. |

## Accepted, pending upstream

| Advisory | Crate | Path |
|---|---|---|
| RUSTSEC-2023-0071 | rsa 0.9.10 | `jsonwebtoken` 11.1.0 `rust_crypto` backend |
| RUSTSEC-2026-0387 | crypto-bigint 0.5.5 | `jsonwebtoken` 11.1.0 → p256/p384 0.13 → elliptic-curve 0.13 |
| RUSTSEC-2026-0620 | curve25519-dalek 4.1.3 | `jsonwebtoken` 11.1.0 → ed25519-dalek 2.2.0 |

`jsonwebtoken` 11.1.0 is the latest 11.x release and its `rust_crypto` backend
still depends on rsa 0.9, the p256/p384 0.13 line, and ed25519-dalek 2.2
(curve25519-dalek 4.1). `jsonwebtoken` 12.0.0 upgrades all three lines, but
`agql-auth` exposes `jsonwebtoken::Algorithm` and `jsonwebtoken::DecodingKey` in
its public API (`AccessTokenValidatorBuilder::allowed_algorithms` and
`ResolvedKey`), so upgrading to `jsonwebtoken` 12 is a SemVer-breaking change
deferred to the next breaking release (`0.28.0`).

`RUSTSEC-2023-0071` and `RUSTSEC-2026-0387` concern timing side channels in
private-key arithmetic. In `agql-auth` that arithmetic runs when RS256 access
tokens are signed (`AuthConfig::with_rs256_pem`) and when `ClientJwtSigner`
signs `private_key_jwt` assertions with RS256, PS256, ES256 or ES384.
`agql-auth` never performs RSA decryption, the operation the Marvin attack
targets most directly.

`RUSTSEC-2026-0620` is a scalar-multiplication arithmetic bug in the AVX-512
backend of `curve25519-dalek`. On `curve25519-dalek` 4.0.0–4.1.3 the AVX-512
backend is enabled only when compiled with a nightly Rust toolchain on x86_64
CPUs with `avx512ifma` and `avx512vl`; builds on stable Rust (including
`agql-auth`'s MSRV 1.90 and CI toolchain) are unaffected. In addition,
`agql-auth` never signs `EdDSA` / Ed25519 tokens (`AuthConfig` signs HS256 or
RS256; `ClientJwtSigner` signs ES256, ES384, RS256 or PS256), and both
`AccessTokenValidator` and `OidcProviderConfig` default to `RS256` and reject
`EdDSA` unless a host explicitly adds `EdDSA` to `allowed_algorithms` or
`allowed_id_token_algs` alongside an Ed25519 JWK. Even if built on nightly on an
affected CPU with `EdDSA` verification enabled, the advisory notes the worst
case for `ed25519-dalek` is rejecting a valid signature under an attacker-chosen
public key rather than accepting a forgery.

Switching `jsonwebtoken` to its `aws_lc_rs` backend is not a safe local fix:
`jsonwebtoken` panics at first use when both backends are enabled, and Cargo
feature unification would enable both in any host whose graph also contains a
`rust_crypto` user such as graphql-orm-router.

Mitigations for hosts with a strict side-channel or nightly-toolchain requirement:

- Build on stable Rust (or set `--cfg curve25519_dalek_backend="serial"` on
  nightly x86_64) and leave `EdDSA` out of `allowed_algorithms` and
  `allowed_id_token_algs` so `RUSTSEC-2026-0620` cannot trigger.
- HS256 local sessions and `client_secret_post` / `client_secret_basic` token
  endpoint authentication do not use the RSA/EC private-key arithmetic covered
  by `RUSTSEC-2023-0071` and `RUSTSEC-2026-0387`.
- Keep signing hosts on dedicated hardware where co-tenant microarchitectural
  observation is not possible, and rotate RS256 keys on the schedule in
  [key rotation](key-rotation.md).

Remove all three ignores when `agql-auth` upgrades to `jsonwebtoken` 12 in the
next breaking release (`rsa` 0.10, `p256`/`p384` 0.14, and `ed25519-dalek` 3 /
`curve25519-dalek` >= 5.1.0).
