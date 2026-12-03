# Post-Quantum Cryptography (PQC) Posture And Roadmap

This guide documents the cryptographic posture of `agql-auth` against current post-quantum standards, how to use the Phase 0 crypto-agility features shipped in `0.28.1`, what is planned for future releases, and which post-quantum obligations remain the responsibility of the host application and deployment infrastructure.

## Standards Baseline

- **NIST FIPS 203 (ML-KEM):** Module-Lattice-Based Key-Encapsulation Mechanism for quantum-resistant key establishment (primarily at the TLS 1.3 transport layer).
- **NIST FIPS 204 (ML-DSA):** Module-Lattice-Based Digital Signature Algorithm (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) for quantum-resistant digital signatures (such as JWT/JWS signing and verification).
- **NIST FIPS 205 (SLH-DSA):** Stateless Hash-Based Digital Signature Algorithm.
- **IETF RFC 9964 (May 2026):** *Use of ML-DSA in the JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)*. Defines `kty: "AKP"` (Algorithm Key Pair) and JWS algorithms `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`.
- **NSA CNSA 2.0:** Commercial National Security Algorithm Suite 2.0 guidance for symmetric/hash security levels (SHA-384 / SHA-512, 256-bit+ symmetric keys, ML-KEM-1024, ML-DSA-87) and software transition timelines through 2030–2033.

## Cryptographic Posture Matrix

Symmetric primitives and hashes are affected by Grover's algorithm (halving effective bit strength for preimage/key search), whereas asymmetric RSA/ECDSA/Ed25519 signatures are broken by Shor's algorithm once a cryptographically relevant quantum computer (CRQC) exists.

| Primitive / Subsystem | Current Implementation (`0.28.1`) | Quantum Posture | Roadmap |
| --- | --- | --- | --- |
| Password hashing (`password`) | Argon2id (memory-hard, 128-bit+ salts) | **Quantum-resistant** (Grover gives at most quadratic speedup against memory-hard KDF) | No change required |
| Opaque refresh / API tokens | 384-bit OS CSPRNG tokens (`getrandom`), SHA-256 hashed at rest | **Resistant** (~128-bit post-quantum collision / preimage margin; 384-bit raw entropy) | Phase 2 (#93): optional SHA-384 / SHA-512 token hashing for strict CNSA 2.0 |
| Rate-limit / state / PKCE hashing | SHA-256 (`S256` PKCE per RFC 7636) | **Resistant** (short-lived ephemeral tokens) | Bound to OAuth 2.0 RFC 7636 for PKCE |
| TOTP MFA (`totp`) | RFC 6238 **HMAC-SHA1** (default), **HMAC-SHA256**, **HMAC-SHA512** (`0.28.1`) | **CNSA 2.0-capable** via `TotpAlgorithm::{Sha256, Sha512}` | Complete in Phase 0 (#91) |
| Resource-server HMAC JWT validation | `HS256` (>= 32 B), **`HS384` (>= 48 B)**, **`HS512` (>= 64 B)** (`0.28.1`) | **CNSA 2.0-capable** via `HS384`/`HS512` (192–256-bit post-quantum margin) | Phase 1 (#92): local `AuthService` signing via `JwtSigningConfig::{Hs384, Hs512}` |
| Resource-server JWKS ingestion | Classical `RS256`–`RS512`, `PS256`–`PS512`, `ES256`, `ES384`, `EdDSA`; **RFC 9964 `kty: "AKP"` skipped cleanly** in mixed JWKS (`0.28.1`) | **Transitional interop ready** (IdP dual-key rollouts do not break verification) | Phase 1 (#92): RFC 9964 `ML-DSA-44/65/87` signing & verification |
| OIDC JWKS caching (`oidc`) | Caches classical keys and **tolerates RFC 9964 `kty: "AKP"` entries** alongside classical keys (`0.28.1`) | **Transitional interop ready** | Phase 1 (#92): OIDC ID-token `ML-DSA-*` verification |
| Local asymmetric JWT signing (`AuthService`) | `RS256` (>= 2048-bit RSA) | **Classical** (vulnerable to Shor's algorithm on CRQC) | Phase 1 (#92): `#[non_exhaustive]` `JwtSigningConfig`, `Hs384`/`Hs512`, `ML-DSA-44/65/87`; Phase 2 (#93): CNSA 2.0 profile & hybrid composite JWS |

## Using Phase 0 Features (`0.28.1`)

### 1. RFC 9964 Mixed Classical + Post-Quantum JWKS Tolerance

When an upstream identity provider begins a dual-key rollout by publishing RFC 9964 `kty: "AKP"` (`ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`) keys alongside classical RSA, EC, or Ed25519 keys in its JWKS document:

- `StaticJwksKeySet::from_jwks_json`, `RotatingJwksKeySet`, and `AccessTokenValidatorBuilder::jwks_json` skip unrecognized future key types (such as `kty: "AKP"` with `alg: "ML-DSA-65"`) while continuing to verify classical tokens.
- `OidcProvider` caches mixed JWKS documents and validates classical ID tokens while failing closed if a token references an unsupported `AKP` key `kid`.
- All existing fail-closed invariants remain enforced:
  - Symmetric `kty: "oct"` keys (valid or malformed) are always rejected.
  - Malformed classical keys (`RSA`, `EC`, `OKP`), weak RSA keys (`< 2048` bits), unsupported curves (such as `P-521`, `secp256k1`, `Ed448`), and `AKP` keys claiming a known classical/HMAC/encryption `alg` are always rejected.
  - `kid` uniqueness, non-empty `kid`, and multi-key `kid` requirements are enforced across **all** signing keys in the document, including skipped `AKP` entries.
  - A JWKS document with zero supported signing keys (for example, *only* `AKP` keys) fails closed with `AuthError::InvalidConfiguration`.

### 2. CNSA 2.0-Strength Symmetric JWT Validation (`HS384` / `HS512`)

Resource servers validating symmetric access tokens issued by external or internal services with `HS384` or `HS512` can use the additive `StaticHs384Key`, `StaticHs512Key`, and `AccessTokenValidatorBuilder` helpers:

```rust
use agql_auth::AccessTokenValidator;

let validator = AccessTokenValidator::builder()
    .issuer("https://auth.example.com")
    .audience("api-clients")
    .hs512_secret(std::env::var("JWT_HS512_SECRET")?) // >= 64 bytes (512 bits)
    .accept_hmac(true) // explicit opt-in required for HS256, HS384, and HS512
    .build()?;
```

Secret-length minimums and algorithm isolation are enforced strictly:

- `HS256`: minimum **32 bytes** (256 bits)
- `HS384`: minimum **48 bytes** (384 bits)
- `HS512`: minimum **64 bytes** (512 bits)
- Tokens signed with one HMAC algorithm are rejected by validators configured for a different HMAC algorithm.
- Explicit opt-in via `accept_hmac(true)` (or its backwards-compatible alias `accept_hs256(true)`) is required on every HMAC path.

> Note: Local `AuthService` signing with `HS384`/`HS512` (and marking `JwtSigningConfig` `#[non_exhaustive]` to prepare for `ML-DSA`) is scheduled for `0.29.0` (Phase 1, issue #92) to keep `0.28.1` strictly SemVer-additive.

### 3. RFC 6238 SHA-256 and SHA-512 TOTP (`totp` feature)

`TotpOptions` defaults to `TotpAlgorithm::Sha1` for maximum compatibility with consumer authenticator apps. Deployments targeting CNSA 2.0 or stronger symmetric TOTP margins can select `TotpAlgorithm::Sha256` (recommended 32-byte secret) or `TotpAlgorithm::Sha512` (recommended 64-byte secret):

```rust
use agql_auth::{TotpAlgorithm, TotpOptions, TotpVerificationRequest};

let secret = auth.generate_totp_secret(64)?; // 512-bit secret for SHA-512
let options = TotpOptions::new()
    .with_digits(6)
    .with_period_seconds(30)
    .with_algorithm(TotpAlgorithm::Sha512);

// Emits `otpauth://totp/...&algorithm=SHA512&digits=6&period=30`
let provisioning = auth.build_totp_provisioning(
    &secret,
    "example-app",
    "alice@example.com",
    options.clone(),
)?;

auth.verify_totp(
    TotpVerificationRequest::new(&secret.base32_secret, submitted_code, now)
        .with_options(options)
        .with_principal("user-1")
        .with_replay_store(&replay_store),
)
.await?;
```

Before switching consumer accounts away from SHA-1, verify that your target authenticator apps honor the `algorithm=SHA256` / `algorithm=SHA512` `otpauth://` URI parameter (some older apps silently fall back to SHA-1).

## Roadmap: Phase 1 (#92) And Phase 2 (#93)

- **Phase 1 (`0.29.0`, issue #92):**
  - Mark `JwtSigningConfig` `#[non_exhaustive]` and add `JwtSigningConfig::Hs384` / `JwtSigningConfig::Hs512` for local `AuthService` issuance.
  - Add RFC 9964 `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` signing, JWKS export (`kty: "AKP"`), `AccessTokenValidator` verification, and OIDC ID-token verification once pure-Rust JOSE/ML-DSA dependencies stabilize.
- **Phase 2 (issue #93):**
  - Optional CNSA 2.0 policy profile (for example, disallowing classical-only algorithms when mandated).
  - Optional SHA-384/SHA-512 opaque token hashing for refresh tokens and API tokens.
  - Hybrid classical + post-quantum JWS support as IETF JOSE hybrid specifications finalize.

## Host-Owned Responsibilities Outside `agql-auth`

`agql-auth` intentionally does not own networking, TLS termination, HTTP server limits, or database drivers. Two critical post-quantum protections must be configured by the host application and its infrastructure:

1. **Hybrid ML-KEM TLS 1.3 against Harvest-Now-Decrypt-Later (HNDL):**
   Authentication payloads (passwords, OAuth authorization codes, client secrets, refresh tokens, and access tokens) traverse the network in cleartext inside TLS. Enable hybrid post-quantum key exchange (`X25519MLKEM768` / `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`) on:
   - Your inbound TLS terminator / reverse proxy / load balancer.
   - The outbound HTTPS client backing your `OAuthHttpClient` implementation (for example, `rustls` with `aws-lc-rs` hybrid ML-KEM key exchange when talking to OIDC/OAuth 2.0 providers).
   - Database and cache connections carrying refresh-token hashes, login challenges, TOTP secrets, and rate-limit state.
2. **HTTP `Authorization` header size budgets (>= 16 KB):**
   Classical RS256 JWTs are typically ~0.8–1.5 KB, whereas RFC 9964 `ML-DSA` signatures are substantially larger (`ML-DSA-44`: 2,420 B raw / ~3.2 KB base64url; `ML-DSA-65`: 3,309 B raw / ~4.4 KB base64url; `ML-DSA-87`: 4,627 B raw / ~6.2 KB base64url), and hybrid tokens can be larger still. Many reverse proxies and HTTP servers default to 4 KB or 8 KB per header. Budget at least **16 KB** for `Authorization` headers (and `Cookie` headers if carrying tokens) across ingress proxies, API gateways, and application servers ahead of ML-DSA JWT rollouts.
