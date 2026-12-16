# Vanaheimr COSE (Rust)

[![CI](https://github.com/Vanaheimr/COSE.RS/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/COSE.RS/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/COSE.RS/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/COSE.RS/actions/workflows/nightly.yml)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Pure-Rust implementation of **CBOR Object Signing and Encryption (COSE)** and **strict DER X.509 certificate chain validation**, built on top of [`metrological-cbor`](https://github.com/Vanaheimr/MetrologicalCBOR.RS).

Designed for byte-for-byte cross-implementation interoperability with **Vanaheimr Styx** (C# / .NET) and **[COSE.TS](https://github.com/Vanaheimr/COSE.TS)** (TypeScript), verified by [MCBORConformanceTests](https://github.com/Vanaheimr/MCBORConformanceTests).

## Features

- **COSE Structures** (RFC 9052, RFC 9338, RFC 9360, RFC 9679)
  - `COSE_Sign1` (tag 18) with RFC 9338 v2 countersignatures (`label 11`), RFC 8152 v1 countersignatures (`label 7`), detached payloads, external AAD, `crit` enforcement, and `x5chain` / `x5t` verification
  - `COSE_Sign` (tag 98) multi-signer messages (`verify_any`, `verify_all`, `verify_threshold`)
  - `COSE_Mac0` (tag 17) & `COSE_Mac` (tag 97)
  - `COSE_Encrypt0` (tag 16) & `COSE_Encrypt` (tag 96) with `COSE_recipient` nesting
  - `COSE_Key` (EC2, OKP, RSA incl. multi-prime, Symmetric, AKP) with RFC 9679 COSE Key Thumbprints
- **Post-Quantum & Hybrid Cryptography**
  - **ML-DSA-44 / ML-DSA-65 / ML-DSA-87** (FIPS 204 / RFC 9964, deterministic signing, AKP keys)
  - **ML-DSA-44-Ed25519** hybrid composite signatures (RFC 10073 / `draft-ietf-jose-pq-composite-sigs`)
- **Classical Signatures**
  - **ECDSA** (RFC 6979 deterministic, un-normalized `s`, raw `r || s`) across all 8 COSE EC2 curves: `P-256`, `P-384`, `P-521`, `secp256k1`, `brainpoolP256r1`, `brainpoolP320r1`, `brainpoolP384r1`, `brainpoolP512r1` (`ES256`/`384`/`512`, `ES256K`, `ESP256`/`384`/`512`, `ESB256`/`320`/`384`/`512`)
  - **EdDSA** (strict RFC 8032): `EdDSA`, `Ed25519`, `Ed448`
  - **RSA** (RFC 8230 / RFC 8812, two-prime & multi-prime CRT with fault check): `PS256`/`384`/`512`, `RS256`/`384`/`512`
- **MAC, AEAD, Key Wrap & ECDH-ES**
  - `HMAC 256/64`, `HMAC 256/256`, `HMAC 384/384`, `HMAC 512/512`
  - `A128GCM`, `A192GCM`, `A256GCM`, `ChaCha20/Poly1305`
  - `direct`, `A128KW`, `A192KW`, `A256KW`
  - `ECDH-ES + HKDF-256/512`, `ECDH-ES + A128KW/A192KW/A256KW` across all 8 EC2 curves + `X25519` + `X448`
- **Strict DER X.509 Certificate Validation** (RFC 5280 / RFC 4055 / RFC 9360)
  - Strict ASN.1 DER parser rejecting BER / non-minimal encodings
  - Full chain validation (validity periods, CA constraints, `pathLenConstraint`, `keyUsage`, `extendedKeyUsage`, `certificatePolicies`, `nameConstraints`, RSASSA-PSS key restrictions) across all supported classical and PQC signature algorithms

## Quick Start

```rust
use vanaheimr_cose::{
    CoseAlgorithm, CoseKey, CoseKeyParts, CoseSign1, Sign1Options, VerifyOptions,
};

let seed = [0x42u8; 32];
let key = CoseKey::from_akp_seed(
    CoseAlgorithm::MlDsa44,
    &seed,
    CoseKeyParts {
        key_identifier: Some(b"meter-pqc-1".to_vec()),
        ..Default::default()
    },
)?;

let signed = CoseSign1::sign(b"hello metrological world", &key, &Sign1Options::default())?;
let wire_bytes = signed.to_bytes()?;

let parsed = CoseSign1::parse_bytes(&wire_bytes)?;
let pub_key = key.public_key()?;
assert!(parsed.verify(&pub_key, &VerifyOptions::default()).is_verified());
# Ok::<(), vanaheimr_cose::CoseError>(())
```

## Documentation & Benchmarks

- Full API overview: [docs/api.md](docs/api.md)
- Standalone golden-vector tests (RFC 9052, RFC 6979, RFC 9338, multi-prime RSA, ML-DSA, Composite, X.509): [tests/golden_vectors.rs](tests/golden_vectors.rs)
- Throughput benchmark across classical, post-quantum, hybrid, MAC, and AEAD algorithms: [examples/benchmark.rs](examples/benchmark.rs)

## Development

```bash
cargo test --release
cargo run --release --example benchmark
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
