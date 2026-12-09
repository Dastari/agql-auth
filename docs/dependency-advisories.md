# Dependency advisories

CI runs `cargo audit --deny warnings` on the committed `Cargo.lock`. An advisory
may be ignored in `.cargo/audit.toml` only with a disposition recorded here.
Re-check each entry at every release and remove it as soon as an upgrade
resolves it.

## Accepted, pending upstream

None. `.cargo/audit.toml` currently ignores zero advisories (`ignore = []`).

## Resolved in 0.28.1

| Advisory | Crate | Resolution |
|---|---|---|
| RUSTSEC-2026-0649 | serde_json 1.0.151 | Upgraded `serde_json` to `1.0.157` (and moved `serde`/`serde_core`/`serde_derive` off yanked `1.0.229` to `1.0.230`). |
| RUSTSEC-2026-0650 | serde_json 1.0.151 | Upgraded `serde_json` to `1.0.157`. |
| RUSTSEC-2026-0659 | serde_json 1.0.151 | Upgraded `serde_json` to `1.0.157`. |

## Resolved in 0.28.0

| Advisory | Crate | Resolution |
|---|---|---|
| RUSTSEC-2023-0071 | rsa 0.9.10 | Upgraded `jsonwebtoken` 11.1.0 to 12.0.0 (`rust_crypto`), moving `rsa` to 0.10.0. |
| RUSTSEC-2026-0387 | crypto-bigint 0.5.5 | Upgraded `jsonwebtoken` 11.1.0 to 12.0.0 (`rust_crypto`), moving `p256`/`p384` to 0.14.0 (`elliptic-curve` 0.14.3, `crypto-bigint` 0.7.11). |
| RUSTSEC-2026-0620 | curve25519-dalek 4.1.3 | Upgraded `jsonwebtoken` 11.1.0 to 12.0.0 (`rust_crypto`), moving `ed25519-dalek` to 3.0.0 (`curve25519-dalek` 5.1.0). |

## Resolved in 0.27.0

| Advisory | Crate | Resolution |
|---|---|---|
| RUSTSEC-2026-0386 | tokio 1.53.1 (dev-dependency only) | Upgraded to 1.54.1. |
| RUSTSEC-2023-0071 (direct use) | rsa 0.9.10 | The direct `rsa` dependency was removed; JWKS `n`/`e` are now derived through `jsonwebtoken`. |
