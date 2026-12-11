# ML-DSA interoperability fixtures

Test-only keys; they protect nothing. Generated with OpenSSL 3.5.5:

- `openssl-ml-dsa-{44,65,87}-both.pem`: `openssl genpkey -algorithm ML-DSA-NN`
  (RFC 9881 `both` form, the OpenSSL default)
- `openssl-ml-dsa-{44,65,87}-seed.pem`: the same key re-exported with
  `-provparam ml-dsa.output_formats=seed-only`
- `openssl-ml-dsa-65-expanded-only.pem`: `ml-dsa.output_formats=priv-only`
  (no seed; must be refused)
- `openssl-ml-dsa-{44,65,87}.pub.pem`: `openssl pkey -pubout`
- `openssl-ml-dsa-{44,65,87}.jws`: compact JWS over
  `{"sub":"openssl-interop","iss":"openssl"}` with header
  `{"alg":"ML-DSA-NN","typ":"JWT"}`, signed by
  `openssl pkeyutl -sign -rawin` (pure ML-DSA, empty context)

`../bench/rs256-*.pem` is a test-only RSA-2048 pair used by the benchmarks.
