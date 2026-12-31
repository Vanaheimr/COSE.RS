# CBOR Object Signing and Encryption (COSE) for Rust

[![CI](https://github.com/Vanaheimr/COSE.RS/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/COSE.RS/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Nightly](https://github.com/Vanaheimr/COSE.RS/actions/workflows/nightly.yml/badge.svg?branch=master)](https://github.com/Vanaheimr/COSE.RS/actions/workflows/nightly.yml?query=branch%3Amaster)
[![Conformance CI](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Cross-signing](https://img.shields.io/github/actions/workflow/status/Vanaheimr/MCBORConformanceTests/ci.yml?branch=master&event=push&label=cross-signing)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Pure-Rust implementation of **CBOR Object Signing and Encryption (COSE)** and **strict DER X.509 certificate chain validation**, built on top of [`metrological-cbor`](https://github.com/Vanaheimr/MetrologicalCBOR.RS).

Designed for byte-for-byte cross-implementation interoperability with **[COSE.NET](https://github.com/Vanaheimr/COSE.NET)** (C# / .NET), **[COSE.TS](https://github.com/Vanaheimr/COSE.TS)** (TypeScript), and **[COSE.PY](https://github.com/Vanaheimr/COSE.PY)** (Python), continuously verified by [MCBORConformanceTests](https://github.com/Vanaheimr/MCBORConformanceTests).

## Features

- **COSE Structures** (RFC 9052, RFC 9338, RFC 9360, RFC 9679)
  - `COSE_Sign1` (tag 18) with RFC 9338 v2 countersignatures (`label 11`), RFC 8152 v1 countersignatures (`label 7`), detached payloads, external AAD, `crit` enforcement, and `x5chain` / `x5t` verification
  - `COSE_Sign` (tag 98) multi-signer messages (`verify_any`, `verify_signatures`, `verify_all`, `verify_threshold`)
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

## Security Notes

Some private-key operations take longer or shorter depending on the key. Someone
who can measure many of them might learn it. This concerns

- ECDSA and ECDH on `brainpoolP320r1` and `brainpoolP512r1`, and
- RSA signatures.

Do not use these where an attacker can measure such times. On the other six EC2
curves the [RustCrypto](https://github.com/RustCrypto/elliptic-curves) crates do
the arithmetic. They are written to run in constant time.

EdDSA is verified with the equation without the cofactor, which RFC 8032 allows,
and an `R` of small order is refused. On Ed448 a public key with a component of
small order is refused as well. Another library can therefore accept a signature
that is refused here. Only the owner of the key can make such a signature.

## Usage Examples

### 1. Signing and Verifying `COSE_Sign1` (ECDSA & RFC 9679 Thumbprint)

```rust
use vanaheimr_cose::{
    CoseAlgorithm, CoseCurve, CoseKey, CoseKeyParts, CoseSign1, DigestAlgorithm,
    Sign1Options, VerifyOptions,
};

// Demo P-256 scalar — generate via a CSPRNG in [1, n-1] in production
let scalar: [u8; 32] = [0x11; 32];
let key = CoseKey::from_private_scalar(
    CoseCurve::P256,
    &scalar,
    CoseKeyParts {
        algorithm: Some(CoseAlgorithm::Es256),
        key_identifier: Some(b"meter-01".to_vec()),
        ..Default::default()
    },
)?;
let pub_key = key.public_key()?;
let _thumbprint = pub_key.thumbprint(DigestAlgorithm::Sha256)?;

let signed = CoseSign1::sign(b"Meter reading #42", &key, &Sign1Options::default())?;
let wire_bytes = signed.to_bytes()?;

let parsed = CoseSign1::parse_bytes(&wire_bytes)?;
assert!(parsed.verify(&pub_key, &VerifyOptions::default()).is_verified());
assert_eq!(parsed.payload.as_deref(), Some(b"Meter reading #42".as_slice()));
# Ok::<(), vanaheimr_cose::CoseError>(())
```

### 2. Post-Quantum (`ML-DSA`) & Hybrid Composite (`ML-DSA-44-Ed25519`) Signed Meter Reading

```rust
use metrological_cbor::Measurement;
use vanaheimr_cose::{
    CoseAlgorithm, CoseKey, CoseKeyParts, CoseSign1, Sign1Options, VerifyOptions,
};

let reading_cbor = Measurement::parse("(42.500 ±0.020) kWh, k=2")
    .unwrap()
    .to_cbor()
    .unwrap();

// Pure post-quantum signature (FIPS 204 / RFC 9964 — 32-byte seed)
let pqc_key = CoseKey::from_akp_seed(
    CoseAlgorithm::MlDsa65,
    &[0x42u8; 32],
    CoseKeyParts {
        key_identifier: Some(b"meter-pqc-1".to_vec()),
        ..Default::default()
    },
)?;
let pqc_signed = CoseSign1::sign(&reading_cbor, &pqc_key, &Sign1Options::default())?;
let pqc_parsed = CoseSign1::parse_bytes(&pqc_signed.to_bytes()?)?;
assert!(pqc_parsed.verify(&pqc_key.public_key()?, &VerifyOptions::default()).is_verified());

// Hybrid post-quantum + classical composite signature (RFC 10073 — 64-byte seed)
let hybrid_key = CoseKey::from_akp_seed(
    CoseAlgorithm::MlDsa44Ed25519,
    &[0x24u8; 64],
    CoseKeyParts {
        key_identifier: Some(b"meter-hybrid-1".to_vec()),
        ..Default::default()
    },
)?;
let hybrid_signed = CoseSign1::sign(&reading_cbor, &hybrid_key, &Sign1Options::default())?;
let hybrid_parsed = CoseSign1::parse_bytes(&hybrid_signed.to_bytes()?)?;
assert!(hybrid_parsed.verify(&hybrid_key.public_key()?, &VerifyOptions::default()).is_verified());
# Ok::<(), vanaheimr_cose::CoseError>(())
```

### 3. RFC 9338 v2 Countersignatures

```rust
use vanaheimr_cose::{
    CoseAlgorithm, CoseCurve, CoseKey, CoseKeyParts, CoseSign1, Sign1Options, VerifyOptions,
};

let meter_key = CoseKey::from_private_scalar(
    CoseCurve::BrainpoolP256r1,
    &[0x22u8; 32],
    CoseKeyParts {
        algorithm: Some(CoseAlgorithm::Esb256),
        key_identifier: Some(b"meter".to_vec()),
        ..Default::default()
    },
)?;
let operator_key = CoseKey::from_private_scalar(
    CoseCurve::P384,
    &[0x33u8; 48],
    CoseKeyParts {
        algorithm: Some(CoseAlgorithm::Es384),
        key_identifier: Some(b"operator".to_vec()),
        ..Default::default()
    },
)?;

let signed = CoseSign1::sign(b"12.345 kWh", &meter_key, &Sign1Options::default())?;
let countersigned = signed.add_countersignature(&operator_key, &Sign1Options::default(), None)?;

let received = CoseSign1::parse_bytes(&countersigned.to_bytes()?)?;
assert!(received.verify(&meter_key.public_key()?, &VerifyOptions::default()).is_verified());

let cs = &received.countersignatures()?[0];
assert!(received
    .verify_countersignature(cs, &operator_key.public_key()?, &VerifyOptions::default())
    .is_verified());
# Ok::<(), vanaheimr_cose::CoseError>(())
```

### 4. Multi-Signer Messages (`COSE_Sign`, Tag 98) with Threshold Policies

```rust
use vanaheimr_cose::{
    CoseAlgorithm, CoseCurve, CoseKey, CoseKeyParts, CoseSign, Sign1Options, VerifyOptions,
};

let k1 = CoseKey::from_private_scalar(
    CoseCurve::P256,
    &[0x11u8; 32],
    CoseKeyParts { algorithm: Some(CoseAlgorithm::Es256), ..Default::default() },
)?;
let k2 = CoseKey::from_private_scalar(
    CoseCurve::Ed25519,
    &[0x22u8; 32],
    CoseKeyParts { algorithm: Some(CoseAlgorithm::Ed25519), ..Default::default() },
)?;
let k3 = CoseKey::from_akp_seed(CoseAlgorithm::MlDsa44, &[0x33u8; 32], CoseKeyParts::default())?;

let msg = CoseSign::sign(b"Firmware release v2.0", &k1, &Sign1Options::default())?
    .add_signature(&k2, &Sign1Options::default(), None)?;

let received = CoseSign::parse_bytes(&msg.to_bytes()?)?;
let authorized = [k1.public_key()?, k2.public_key()?, k3.public_key()?];

assert!(received.verify_threshold(&authorized, 2, &VerifyOptions::default()).is_verified());
assert!(!received.verify_all(&authorized, &VerifyOptions::default()).is_verified());

let rows = received.verify_signatures(&authorized, &VerifyOptions::default())?;
assert!(rows[0].results[0].verified);
assert!(rows[1].results[1].verified);
assert!(!rows[0].results[2].verified);
assert!(rows[0].results[2].reason.is_some());
# Ok::<(), vanaheimr_cose::CoseError>(())
```

Each `SignatureVerification` contains a zero-based `signature_index` in wire
order and a `results` entry for each supplied key, including duplicates.
Each `KeyVerification` stores `key_index`, `verified` and an optional failure
`reason`, with no key material. Use `verify_signatures_with_aad` to supply
a callback such as `|_, i| Some(aad[i].as_slice())` instead of shared AAD.
Exceeding `max_verification_pairs` returns `Err` before invoking the callback.
Use `verify_threshold` to count distinct signers.

### 5. Symmetric Authentication (`COSE_Mac0`, Tag 17)

```rust
use vanaheimr_cose::{
    CoseAlgorithm, CoseKey, CoseKeyParts, CoseMac0, Mac0Options, Mac0VerifyOptions,
};

let mac_key = CoseKey::from_symmetric_key(
    &[0xAAu8; 32],
    CoseKeyParts {
        algorithm: Some(CoseAlgorithm::Hmac256_256),
        key_identifier: Some(b"link-key-1".to_vec()),
        ..Default::default()
    },
)?;

let mac = CoseMac0::create(b"Telemetry frame", &mac_key, &Mac0Options::default())?;
let parsed = CoseMac0::parse_bytes(&mac.to_bytes()?)?;
assert!(parsed.verify(&mac_key, &Mac0VerifyOptions::default()).is_verified());
# Ok::<(), vanaheimr_cose::CoseError>(())
```

### 6. Authenticated Encryption (`COSE_Encrypt0` & `COSE_Encrypt` with ECDH-ES X25519)

```rust
use vanaheimr_cose::{
    CoseAlgorithm, CoseCurve, CoseEncrypt, CoseEncrypt0, CoseKey, CoseKeyParts, CoseRecipient,
    DecryptOptions, EcdhRecipientOptions, EncryptOptions,
};

let plaintext = b"Confidential charging session data";
let iv = [0x01u8; 12]; // Never reuse an IV under the same key!

// Option A: Pre-shared symmetric key (COSE_Encrypt0, AES-256-GCM)
let shared_key = CoseKey::from_symmetric_key(
    &[0xBBu8; 32],
    CoseKeyParts { algorithm: Some(CoseAlgorithm::A256Gcm), ..Default::default() },
)?;
let enc0 = CoseEncrypt0::encrypt(plaintext, &shared_key, &EncryptOptions::new(&iv))?;
let dec0 = CoseEncrypt0::parse_bytes(&enc0.to_bytes()?)?
    .decrypt(&shared_key, &DecryptOptions::default());
assert_eq!(dec0.plaintext(), Some(plaintext.as_slice()));

// Option B: Public-key encryption via ECDH-ES + HKDF-256 on X25519 (COSE_Encrypt)
let recipient_priv = CoseKey::from_private_scalar(
    CoseCurve::X25519,
    &[0x55u8; 32],
    CoseKeyParts { key_identifier: Some(b"recipient-1".to_vec()), ..Default::default() },
)?;
let ephemeral = CoseKey::from_private_scalar(
    CoseCurve::X25519,
    &[0x66u8; 32],
    CoseKeyParts::default(),
)?;

let agreed = CoseRecipient::ecdh_direct(
    &recipient_priv.public_key()?,
    &ephemeral,
    CoseAlgorithm::A128Gcm,
    CoseAlgorithm::EcdhEsHkdf256,
    &EcdhRecipientOptions::default(),
)?;
let enc = CoseEncrypt::encrypt(
    plaintext,
    &agreed.content_key,
    vec![agreed.recipient],
    &EncryptOptions::new(&iv),
)?;
let dec = CoseEncrypt::parse_bytes(&enc.to_bytes()?)?
    .decrypt(&recipient_priv, &DecryptOptions::default());
assert_eq!(dec.plaintext(), Some(plaintext.as_slice()));
# Ok::<(), vanaheimr_cose::CoseError>(())
```

### 7. X.509 Certificate Chains (`x5chain` & `x5t`, RFC 9360)

```rust,no_run
use metrological_cbor::CborValue;
use vanaheimr_cose::{
    header_label, int_label, ChainValidationOptions, CoseAlgorithm, CoseCertificateChain,
    CoseCertificateHash, CoseHeaders, CoseKey, CoseSign1, Sign1Options, UtcTimestamp,
    VerifyOptions, X509Certificate,
};

# fn example(
#     payload: &[u8],
#     leaf_key: &CoseKey,
#     leaf_der: &[u8],
#     intermediate_der: &[u8],
#     root_der: &[u8],
# ) -> vanaheimr_cose::Result<()> {
let leaf = X509Certificate::parse(leaf_der)?;
let intermediate = X509Certificate::parse(intermediate_der)?;
let root_anchor = X509Certificate::parse(root_der)?;

let chain = CoseCertificateChain::new(vec![leaf.clone(), intermediate])?;
let thumbprint = CoseCertificateHash::from_certificate(&leaf, CoseAlgorithm::Sha256)?;

let protected = CoseHeaders::new(vec![
    (int_label(header_label::ALGORITHM), CborValue::Int(CoseAlgorithm::Es256.id().into())),
    (int_label(header_label::X5_CHAIN), chain.to_cbor()),
    (int_label(header_label::X5_T), thumbprint.to_cbor()),
])?;

let signed = CoseSign1::sign_with_headers(
    payload,
    leaf_key,
    &protected,
    None,
    &Sign1Options::default(),
    None,
)?;

let parsed = CoseSign1::parse_bytes(&signed.to_bytes()?)?;
let check = parsed.verify_with_certificate_chain(
    &[root_anchor],
    &VerifyOptions::default(),
    &ChainValidationOptions {
        at: Some(UtcTimestamp::parse_iso8601("2026-08-15T12:00:00Z")?),
        ..Default::default()
    },
);
assert!(check.is_verified());
# Ok(())
# }
```

A chain may hold 16 certificates by default. Set `ChainValidationOptions::max_certificates` for another
limit. A trust anchor counts only when the chain includes it. A longer chain
fails before any of its certificates is read. Signatures are checked from the
trust anchor down to the signer.

RFC 9360 section 2 requires the end-entity certificate to be integrity
protected, for example by `x5chain` or `x5t` in the protected header. By default
a certificate that only the unprotected header names is accepted, because the
application may protect it through the external AAD instead, which the library cannot
see. Set `ChainValidationOptions::require_protected_certificate` for
`verify_with_certificate_chain` to refuse it. Do so when a trusted CA may
issue certificates without proof of possession of the key. Otherwise somebody on
the path can swap in a certificate for the same key and another name.

In a `COSE_Sign` message every signer carries its own chain, in the header of its
signature. A chain in the header of the message body names no signer and is not
used. A verified chain vouches for one signature. To require several signers,
collect the certified keys and count them with `verify_threshold`, which counts each
key once.

```rust,no_run
use vanaheimr_cose::{
    ChainValidationOptions, CoseCertificateChain, CoseKey, CoseSign, Sign1Options, VerifyOptions,
    X509Certificate,
};

# fn example(
#     payload: &[u8],
#     meter_key: &CoseKey,
#     meter_chain: &CoseCertificateChain,
#     operator_key: &CoseKey,
#     operator_chain: &CoseCertificateChain,
#     anchors: &[X509Certificate],
# ) -> vanaheimr_cose::Result<()> {
let options = Sign1Options::default();
let signed = CoseSign::sign_with_certificate_chain(payload, meter_key, meter_chain, &options)?
    .add_signature_with_certificate_chain(operator_key, operator_chain, &options, None)?;

let message = CoseSign::parse_bytes(&signed.to_bytes()?)?;
let verify = VerifyOptions::default();
let certified: Vec<CoseKey> = message
    .signatures
    .iter()
    .filter_map(|signature| {
        message
            .verify_with_certificate_chain(
                signature,
                anchors,
                &verify,
                &ChainValidationOptions::default(),
            )
            .signer()
            .map(|signer| signer.public_key.clone())
    })
    .collect();

assert!(message.verify_threshold(&certified, 2, &verify).is_verified());
# Ok(())
# }
```

## Documentation & Benchmarks

- Full API overview: [docs/api.md](docs/api.md)
- Standalone golden-vector tests (RFC 9052, RFC 6979, RFC 9338, multi-prime RSA, ML-DSA, Composite, X.509): [tests/golden_vectors.rs](tests/golden_vectors.rs)
- Throughput benchmark across classical, post-quantum, hybrid, MAC, and AEAD algorithms: [examples/benchmark.rs](examples/benchmark.rs)

## Parsing limits

The per-string limit defaults to 16 MiB (16,777,216 bytes). It applies to each
byte string and each UTF-8 text string in the outer CBOR item, including map
keys. Chunks of one indefinite-length string count together. Separate strings
have separate budgets. Zero permits only empty strings. The whole-message
limit remains independent (32 MiB by default).

Decoded inputs use their re-encoded size. Each chunk counts towards the
65,536-item wire budget without adding a nesting level. CBOR depth starts
at zero and cannot exceed 64. The defaults allow 64 signatures, 128 recipients
and eight recipient levels. For multi-key verification, `VerifyOptions`
limits signatures times supplied keys to 4,096 via `max_verification_pairs`.

Use `CoseParseLimits { max_string_bytes: 4096, ..Default::default() }` with
`parse_bytes_with_limits` for a 4 KiB limit. For decoded CBOR, pass the
limits to `parse_cbor` or use `parse_cbor_with_limits` on `CoseKey`,
`CoseMac0` and `CoseEncrypt0`. Existing full struct literals must add
`max_string_bytes` or use struct update syntax.

## Development

```bash
cargo test --release
cargo run --release --example benchmark
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
