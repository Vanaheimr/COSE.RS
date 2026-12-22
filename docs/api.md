# Vanaheimr COSE (Rust) — API Reference

Crate name: `vanaheimr-cose` (`use vanaheimr_cose::*;`).  
All wire serialization uses [`metrological_cbor`](https://github.com/Vanaheimr/MetrologicalCBOR.RS).

## 1. Algorithms & Curves

| Family | `CoseAlgorithm` variants | `CoseCurve` / Key Type |
| --- | --- | --- |
| **ECDSA** (RFC 6979 deterministic) | `Es256`, `Es384`, `Es512`, `Es256K`, `Esp256`, `Esp384`, `Esp512`, `Esb256`, `Esb320`, `Esb384`, `Esb512` | `EC2`: `P256`, `P384`, `P521`, `Secp256k1`, `BrainpoolP256r1`, `BrainpoolP320r1`, `BrainpoolP384r1`, `BrainpoolP512r1` |
| **EdDSA** (RFC 8032 strict) | `EdDsa`, `Ed25519`, `Ed448` | `OKP`: `Ed25519`, `Ed448` |
| **Post-Quantum ML-DSA** (FIPS 204 / RFC 9964) | `MlDsa44`, `MlDsa65`, `MlDsa87` | `AKP` (32-byte seed private key) |
| **Hybrid Composite** (RFC 10073) | `MlDsa44Ed25519` | `AKP` (64-byte seed: 32-byte ML-DSA-44 + 32-byte Ed25519) |
| **RSA** (RFC 8230 / RFC 8812, 2- & multi-prime) | `Ps256`, `Ps384`, `Ps512`, `Rs256`, `Rs384`, `Rs512` | `RSA` (≥ 2048-bit modulus) |
| **HMAC** (RFC 9053 §3.1) | `Hmac256_64`, `Hmac256_256`, `Hmac384_384`, `Hmac512_512` | `Symmetric` |
| **AEAD** (RFC 9053 §4) | `A128Gcm`, `A192Gcm`, `A256Gcm`, `ChaCha20Poly1305` | `Symmetric` (12-byte IV required explicitly) |
| **Key Wrap & Direct** | `Direct`, `A128Kw`, `A192Kw`, `A256Kw` | `Symmetric` |
| **ECDH-ES** | `EcdhEsHkdf256`, `EcdhEsHkdf512`, `EcdhEsA128Kw`, `EcdhEsA192Kw`, `EcdhEsA256Kw` | All 8 `EC2` curves + `OKP` (`X25519`, `X448`) |

## 2. Keys (`CoseKey`)

```rust
use vanaheimr_cose::{CoseAlgorithm, CoseCurve, CoseKey, CoseKeyParts, DigestAlgorithm};

// EC2 / OKP from private scalar or seed
let ec_key = CoseKey::from_private_scalar(CoseCurve::P256, &scalar_bytes, CoseKeyParts {
    algorithm: Some(CoseAlgorithm::Es256),
    key_identifier: Some(b"kid-1".to_vec()),
    ..Default::default()
})?;

// Post-quantum AKP (ML-DSA or Composite)
let pqc_key = CoseKey::from_akp_seed(CoseAlgorithm::MlDsa65, &seed_32, CoseKeyParts::default())?;

// Symmetric key
let sym_key = CoseKey::from_symmetric_key(&key_bytes, CoseKeyParts {
    algorithm: Some(CoseAlgorithm::A256Gcm),
    ..Default::default()
})?;

// Public projection & RFC 9679 thumbprint
let pub_key = ec_key.public_key()?;
let thumbprint = pub_key.thumbprint(DigestAlgorithm::Sha256)?;
```

CBOR roundtrips: `key.to_bytes()`, `CoseKey::parse_bytes(&bytes)`.

## 3. Signing & Verification (`CoseSign1` & `CoseSign`)

- `CoseSign1::sign(payload, &key, &Sign1Options::default())` — signs payload (canonicalizing CBOR payloads by default per RFC 8949 §4.2.1; set `canonicalize_payload: false` to sign raw bytes).
- `CoseSign1::parse_bytes(&bytes)` — decodes tagged (tag 18) or untagged `COSE_Sign1`.
- `msg.verify(&pub_key, &VerifyOptions::default())` — returns `Verification::Verified` or `Verification::NotVerified { reason }`.
- `msg.add_countersignature(&counter_key, &Sign1Options::default(), None)` / `msg.verify_countersignature(&cs, &counter_pub, &VerifyOptions::default())` — RFC 9338 v2 countersignatures (`label 11`).
- `msg.verify_with_certificate_chain(&trust_anchors, &VerifyOptions::default(), &ChainValidationOptions::default())` — validates `x5chain` (and `x5t` if present) against trust anchors before verifying the message signature.
- `CoseSign::sign(payload, &key1, &opts)?.add_signature(&key2, &opts, None)` — multi-signer messages verified with `verify_any`, `verify_all`, or `verify_threshold`.
- `msg.verify_with_certificate_chain(&msg.signatures[i], &trust_anchors, &VerifyOptions::default(), &ChainValidationOptions::default())` — verifies one `COSE_Sign` signature against the `x5chain` of its signer. Write a chain with `CoseSign::sign_with_certificate_chain` and `add_signature_with_certificate_chain`.

## 4. MAC & Encryption (`CoseMac0`, `CoseMac`, `CoseEncrypt0`, `CoseEncrypt`)

- `CoseMac0::create(payload, &sym_key, &Mac0Options::default())` and `mac0.verify(&sym_key, &Mac0VerifyOptions::default())`.
- `CoseMac::create(payload, &cek, &recipients, &MacOptions::default())` and `mac.verify(&recipient_key, &MacVerifyOptions::default())`.
- `CoseEncrypt0::encrypt(plaintext, &sym_key, &EncryptOptions::new(&iv12))` and `enc0.decrypt(&sym_key, &DecryptOptions::default())`.
- `CoseEncrypt::encrypt(plaintext, &cek, &recipients, &EncryptOptions::new(&iv12))` and `enc.decrypt(&recipient_key, &DecryptOptions::default())`.
  - Build recipients with `CoseRecipient::direct(...)`, `CoseRecipient::key_wrap(...)`, `CoseRecipient::ecdh_direct(...)`, or `CoseRecipient::ecdh_key_wrap(...)`.
  - Nonces (`iv`, 12 bytes) are always supplied explicitly by the caller and never generated silently.

## 5. X.509 & Strict DER (`X509Certificate`, `CoseCertificateChain`)

- `X509Certificate::parse(der)` — strict ASN.1 DER parser rejecting non-minimal / BER encodings.
- `CoseCertificateChain::from_cbor(&value)` / `chain.validate(&trust_anchors, &ChainValidationOptions { at: Some(UtcTimestamp::from_ymd_hms(...)), ..Default::default() })` — enforces validity periods, CA basic constraints, `pathLenConstraint`, `keyUsage`, `extendedKeyUsage`, `certificatePolicies`, `nameConstraints`, and RSASSA-PSS key parameters. `max_certificates` (16 by default) limits the chain before any signature is checked. `require_protected_certificate` (off by default) concerns only `verify_with_certificate_chain`: it refuses a signer whose protected header holds neither `x5chain` nor `x5t`.

## 6. Error & Verification Types

- `CoseError` (`Result<T>`) — structural, parameter, or cryptographic construction errors.
- `Verification` — `.is_verified()`, `.reason()` (never throws on tampered signatures or mismatched keys).
- `Decryption` — `.is_decrypted()`, `.plaintext()`, `.reason()` (never throws on authentication tag failure).
