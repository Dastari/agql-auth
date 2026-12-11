# Post-Quantum Cryptography (PQC) Posture And Roadmap

This guide covers the post-quantum posture of `agql-auth`, how to use RFC 9964
ML-DSA JWT signatures (Phase 1, `0.29.0`, opt-in `pqc` feature), the Phase 0
crypto-agility features from `0.28.1`, what is planned next, and which
obligations stay with the host application and its infrastructure.

## Standards Baseline

- **NIST FIPS 203 (ML-KEM):** Module-Lattice-Based Key-Encapsulation Mechanism for quantum-resistant key establishment (primarily at the TLS 1.3 transport layer).
- **NIST FIPS 204 (ML-DSA):** Module-Lattice-Based Digital Signature Algorithm (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) for quantum-resistant digital signatures (such as JWT/JWS signing and verification).
- **NIST FIPS 205 (SLH-DSA):** Stateless Hash-Based Digital Signature Algorithm.
- **IETF RFC 9964 (May 2026):** *Use of ML-DSA in the JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)*. Defines `kty: "AKP"` (Algorithm Key Pair) and JWS algorithms `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`.
- **IETF RFC 9881:** ML-DSA keys in X.509 and PKCS#8 (`seed`, `expandedKey` and `both` private-key forms).
- **NSA CNSA 2.0:** Commercial National Security Algorithm Suite 2.0 guidance for symmetric/hash security levels (SHA-384 / SHA-512, 256-bit+ symmetric keys, ML-KEM-1024, ML-DSA-87) and software transition timelines through 2030–2033.

## Cryptographic Posture Matrix

Symmetric primitives and hashes are affected by Grover's algorithm (halving effective bit strength for preimage/key search), whereas asymmetric RSA/ECDSA/Ed25519 signatures are broken by Shor's algorithm once a cryptographically relevant quantum computer (CRQC) exists.

| Primitive / Subsystem | Current implementation (`0.29.0`) | Quantum posture | Roadmap |
| --- | --- | --- | --- |
| Password hashing (`password`) | Argon2id | **Resistant** (Grover gives at most a quadratic speedup against a memory-hard KDF) | No change required |
| Opaque refresh / API tokens | 384-bit OS CSPRNG tokens, SHA-256 hashed at rest | **Resistant** (~128-bit post-quantum margin) | Phase 2 (#93): optional SHA-384 / SHA-512 hashing |
| Rate-limit / state / PKCE hashing | SHA-256 (`S256` PKCE per RFC 7636) | **Resistant** (short-lived values) | Bound to RFC 7636 |
| TOTP MFA (`totp`) | HMAC-SHA1 (default), HMAC-SHA256, HMAC-SHA512 | **CNSA 2.0-capable** via `TotpAlgorithm::{Sha256, Sha512}` | Done (Phase 0) |
| Local HMAC JWT signing | `HS256`, **`HS384`**, **`HS512`** (`0.29.0`) | **CNSA 2.0-capable** with `HS384`/`HS512` | Done (Phase 1) |
| Local asymmetric JWT signing (`AuthService`) | `RS256`; **`ML-DSA-44/65/87`** with `pqc` (`0.29.0`) | **Post-quantum** with ML-DSA | Phase 2 (#93): CNSA 2.0 profile, hybrid/composite JWS |
| Resource-server validation (`AccessTokenValidator`, JWKS key sets) | Classical `RS*`, `PS*`, `ES256`, `ES384`, `EdDSA`, `HS*`; **RFC 9964 `AKP` keys** with `pqc` | **Post-quantum** with ML-DSA; without `pqc`, AKP keys are skipped | |
| OIDC ID tokens (`oidc`) | Classical family plus optional **`ML-DSA-*`** with `pqc` | **Post-quantum ready** for IdPs that publish AKP keys | |
| `private_key_jwt` client assertions | `ES256`, `ES384`, `RS256`, `PS256`; **`ML-DSA-*`** with `pqc` | **Post-quantum** with ML-DSA | |
| Transport (TLS) | Host-owned | See [Host-owned responsibilities](#host-owned-responsibilities-outside-agql-auth) | |

## ML-DSA JWTs (`pqc` Feature, `0.29.0`)

### Enabling it

```toml
agql-auth = { git = "https://github.com/Dastari/agql-auth.git", tag = "v0.29.0", features = ["pqc"] }
```

`pqc` is off by default. The backend is RustCrypto
[`ml-dsa`](https://crates.io/crates/ml-dsa) 0.1.3: pure Rust, constant-time by
design, checked here against the RFC 9964 Appendix A JOSE vectors and against
keys and signatures produced by OpenSSL 3.5, but **not independently audited
and not FIPS 140-validated**. It adds five crates to the build (`ml-dsa`,
`module-lattice`, `shake`, `keccak`, `sponge-cursor`) and turns on `pkcs8`,
which is already in the RustCrypto graph; `jsonwebtoken` keeps its
`rust_crypto` backend for classical algorithms. Deployments that need a
validated module should treat ML-DSA as defence in depth alongside their
compliance boundary, not as a replacement for it.

`jsonwebtoken` has no ML-DSA support, so ML-DSA tokens use a small JWS codec in
`agql_auth::jws` that applies the same header rules (`crit`/`b64`, 16 KiB
header cap) and the same registered-claim validation (`exp`, `nbf`, `iss`,
`aud`, leeway, required claims) as the classical path, with the same error
mapping.

### Choosing a parameter set

| Parameter set | NIST category | Public key | Signature | Typical access token |
| --- | --- | --- | --- | --- |
| `ML-DSA-44` | 2 | 1,312 B | 2,420 B | ~3.8 KB |
| `ML-DSA-65` (recommended) | 3 | 1,952 B | 3,309 B | ~4.9 KB |
| `ML-DSA-87` (CNSA 2.0) | 5 | 2,592 B | 4,627 B | ~6.7 KB |
| `RS256` (for comparison) | broken by a CRQC | 256 B modulus | 256 B | ~0.9 KB |

Token size is the main operational cost: check `Authorization` header limits
on every proxy (see below) and avoid cookies for ML-DSA access tokens where a
4 KB cookie limit applies.

CPU cost is not a concern. `cargo bench --features pqc -- jwt_alg` measures
issuing an access token and validating it through `AccessTokenValidator` (one
x86-64 core, release build, median):

| Algorithm | Sign | Verify |
| --- | --- | --- |
| `HS256` | 1.4 µs | 2.6 µs |
| `RS256` (2048) | 1.34 ms | 44 µs |
| `ML-DSA-44` | 252 µs | 33 µs |
| `ML-DSA-65` | 400 µs | 44 µs |
| `ML-DSA-87` | 439 µs | 63 µs |

ML-DSA verification costs about the same as RS256, and signing is roughly 3x
faster.

### Keys

The private key is the 32-byte FIPS 204 seed; the public key is derived from
it. Supported formats:

- **RFC 9964 private JWK**: `{"kty":"AKP","alg":"ML-DSA-65","kid":"…","pub":"…","priv":"<base64url seed>"}`,
  loaded with `JwtSigningConfig::ml_dsa_from_private_jwk`. `pub`, if present,
  must match the seed; a missing `kid` defaults to the RFC 7638 thumbprint.
- **RFC 9881 PKCS#8 PEM** (`-----BEGIN PRIVATE KEY-----`), loaded with
  `JwtSigningConfig::ml_dsa_from_pkcs8_pem`. The `seed` and `both` forms are
  accepted (in `both`, the expanded key must match the seed); the
  `expandedKey`-only form has no seed and is refused.
- **Raw seed**: `JwtSigningConfig::MlDsa { parameter_set, seed, key_id }`.

```sh
# OpenSSL 3.5+. The default output is the `both` form, which agql-auth accepts.
openssl genpkey -algorithm ML-DSA-65 -out jwt-ml-dsa-65.pem
# Smaller seed-only file:
openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -out jwt-ml-dsa-65.pem
```

Or generate and export in Rust:

```rust
use agql_auth::{JwtSigningConfig, MlDsaParameterSet};

let signing = JwtSigningConfig::generate_ml_dsa(MlDsaParameterSet::MlDsa65, "auth-key-2026-12")?;
let private_jwk = signing.ml_dsa_private_jwk().expect("ML-DSA"); // store as a secret
```

The seed is zeroized when `JwtSigningConfig` drops; `Debug` output redacts it.

### Issuing and publishing

```rust
use agql_auth::{AuthConfig, AuthService, JwtSigningConfig};

let auth = AuthService::new(
    AuthConfig::from_jwt_signing(JwtSigningConfig::ml_dsa_from_private_jwk(&jwk_json)?),
    users,
    refresh_tokens,
)?;
let jwks = auth.jwks()?; // {"keys":[{"kty":"AKP","alg":"ML-DSA-65","use":"sig","kid":"…","pub":"…"}]}
```

Access, purpose and password-reset tokens, and fixed-audience delegation, all
sign with the configured key. Signing is hedged (randomized), the FIPS 204
default, with the empty context string RFC 9964 requires.

### Verifying

- `AccessTokenValidator::builder().jwks_json(..)`, `StaticJwksKeySet` and
  `RotatingJwksKeySet` parse `AKP` keys with `alg` `ML-DSA-44`/`65`/`87`. The
  `pub` length must match the parameter set, and a key with `priv` is refused.
- `ResolvedKey::from_jwk_json` or `VerificationKey::ml_dsa(parameter_set, &raw)`
  with `StaticVerificationKey` for a single key.
- Each key verifies only its own parameter set; the signature length is
  checked before any lattice arithmetic.
- OIDC: add `ML-DSA-*` to `allowed_id_token_algs` next to the provider's
  classical family.
- `private_key_jwt`: `ClientJwtSigner::from_ml_dsa_private_jwk` or
  `ClientJwtSigner::from_pem(ClientJwtAlgorithm::MlDsa65, ..)`, if the
  authorization server accepts ML-DSA assertions.

### Migrating an issuer from RS256

Previous verification keys carry their own algorithm, so the
[key rotation](key-rotation.md#rotating-the-issuers-signing-key) procedure
works across algorithms:

1. Upgrade every resource server to `0.29.0` with `pqc`. Resource servers that
   use another JWT library must at least tolerate `kty: "AKP"` keys in the
   JWKS; one that rejects the whole document on an unknown key type breaks as
   soon as the ML-DSA key is published, even while tokens are still RS256.
2. Publish the ML-DSA public key before signing with it: keep signing RS256
   and list the new key as a previous verification key
   (`ml_dsa_signing.verification_key()`), so `jwks()` serves both. Wait for
   every JWKS cache to refresh.
3. Switch signing to ML-DSA with the RS256 key as a previous key:

   ```rust
   let config = AuthConfig::from_jwt_signing(ml_dsa_signing)
       .with_previous_verification_keys([rs256_signing.verification_key().unwrap()]);
   ```

4. After the longest token lifetime, remove the RS256 key.

Rolling back is the same procedure in reverse (`JwtVerificationKey::ml_dsa`
as the previous key).

## Phase 0 Features (`0.28.1`)

### 1. RFC 9964 Mixed-JWKS Tolerance Without `pqc`

Without the `pqc` feature (and, with it, for `AKP` keys whose `alg` is not an
ML-DSA parameter set), `StaticJwksKeySet`, `RotatingJwksKeySet`,
`AccessTokenValidatorBuilder::jwks_json` and `OidcProvider` skip `kty: "AKP"`
keys while at least one supported signing key remains, so an IdP's dual-key
rollout does not break classical verification. Skipped keys still count for
`kid` uniqueness and multi-key `kid` requirements, an `AKP` key claiming a
classical, HMAC or encryption `alg` is refused, and a document with only
`AKP` keys fails closed.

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

Local `AuthService` signing with `JwtSigningConfig::Hs384` / `Hs512` arrived
in `0.29.0`.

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

## Roadmap

- **Phase 1 (`0.29.0`, #92): done.** `HS384`/`HS512` signing, ML-DSA signing
  and verification across the crate, cross-algorithm rotation, `jsonwebtoken`
  removed from the public API.
- **Phase 2 (#93):**
  - Optional CNSA 2.0 policy profile (for example, refusing classical-only
    algorithms).
  - Optional SHA-384/SHA-512 opaque token hashing for refresh and API tokens.
  - Hybrid / composite classical + post-quantum JWS once the IETF JOSE drafts
    settle.
  - Revisit the backend once an audited or FIPS-validated pure-Rust ML-DSA is
    available.

## Host-Owned Responsibilities Outside `agql-auth`

`agql-auth` intentionally does not own networking, TLS termination, HTTP server limits, or database drivers. Two critical post-quantum protections must be configured by the host application and its infrastructure:

1. **Hybrid ML-KEM TLS 1.3 against Harvest-Now-Decrypt-Later (HNDL):**
   Authentication payloads (passwords, OAuth authorization codes, client secrets, refresh tokens, and access tokens) traverse the network in cleartext inside TLS. Enable hybrid post-quantum key exchange (`X25519MLKEM768` / `SecP256r1MLKEM768` or `SecP384r1MLKEM1024`) on:
   - Your inbound TLS terminator / reverse proxy / load balancer.
   - The outbound HTTPS client backing your `OAuthHttpClient` implementation (for example, `rustls` with `aws-lc-rs` hybrid ML-KEM key exchange when talking to OIDC/OAuth 2.0 providers).
   - Database and cache connections carrying refresh-token hashes, login challenges, TOTP secrets, and rate-limit state.
2. **HTTP `Authorization` header size budgets (>= 16 KB):**
   Classical RS256 JWTs are typically ~0.8–1.5 KB, whereas RFC 9964 `ML-DSA` signatures are substantially larger (`ML-DSA-44`: 2,420 B raw / ~3.2 KB base64url; `ML-DSA-65`: 3,309 B raw / ~4.4 KB base64url; `ML-DSA-87`: 4,627 B raw / ~6.2 KB base64url), and hybrid tokens can be larger still. Many reverse proxies and HTTP servers default to 4 KB or 8 KB per header. Budget at least **16 KB** for `Authorization` headers (and `Cookie` headers if carrying tokens) across ingress proxies, API gateways, and application servers ahead of ML-DSA JWT rollouts.
