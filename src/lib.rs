/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! **Vanaheimr COSE** — pure-Rust CBOR Object Signing and Encryption
//! (RFC 9052 / 9053 / 8230 / 8812 / 9338 / 9360 / 9679 / 9864 / 9964 / 10073)
//! built on top of [`metrological_cbor`].
//!
//! Supported cryptography:
//! - **ECDSA** (RFC 6979 deterministic, `lowS = false`) across all 8 COSE EC2 curves:
//!   `P-256`, `P-384`, `P-521`, `secp256k1`, `brainpoolP256r1`, `brainpoolP320r1`,
//!   `brainpoolP384r1`, `brainpoolP512r1` (`ES256`/`384`/`512`, `ES256K`, `ESP256`/`384`/`512`, `ESB256`/`320`/`384`/`512`)
//! - **EdDSA** (strict RFC 8032): `EdDSA`, `Ed25519`, `Ed448`
//! - **Post-Quantum ML-DSA** (FIPS 204, RFC 9964): `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`
//! - **Hybrid Post-Quantum Composite** (RFC 10073): `ML-DSA-44-Ed25519`
//! - **RSA** (RFC 8230 / 8812, 2-prime & multi-prime CRT): `PS256`/`384`/`512`, `RS256`/`384`/`512`
//! - **HMAC** (RFC 9053 §3.1): `HMAC 256/64`, `HMAC 256/256`, `HMAC 384/384`, `HMAC 512/512`
//! - **AEAD & Key Wrap**: `A128GCM`, `A192GCM`, `A256GCM`, `ChaCha20/Poly1305`, `direct`, `A128KW`/`A192KW`/`A256KW`
//! - **ECDH-ES**: `ECDH-ES + HKDF-256/512`, `ECDH-ES + A128KW/A192KW/A256KW` on all EC2 curves + `X25519` + `X448`
//! - **X.509 & Strict DER** (RFC 5280 / RFC 9360): `x5chain`, `x5t`, path validation
//! - **COSE Envelopes**: `COSE_Sign1` (+ RFC 9338 v2 & RFC 8152 v1 countersignatures), `COSE_Sign`, `COSE_Mac0`, `COSE_Mac`, `COSE_Encrypt0`, `COSE_Encrypt`, `COSE_Key` (+ RFC 9679 thumbprints)

pub mod aead;
pub mod algorithm;
pub mod asn1;
pub mod cbor_bridge;
pub mod composite;
pub mod curve;
pub mod ecdh;
pub mod ecdsa;
pub mod eddsa;
pub mod encrypt;
pub mod errors;
pub mod hash;
pub mod headers;
pub mod key;
pub mod labels;
pub mod mac;
pub mod mac0;
pub mod mldsa;
pub mod recipient;
pub mod rsa;
mod rust_crypto;
pub mod sign;
pub mod sign1;
pub mod signature;
pub mod x509;
pub mod x5chain;

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Short Git commit hash embedded at build time.
pub const COMMIT: &str = env!("COSE_RS_COMMIT");

pub use algorithm::{AlgorithmFamily, CoseAlgorithm, ALL_ALGORITHMS};
pub use asn1::UtcTimestamp;
pub use cbor_bridge::{
    canonicalize_payload, decode_lenient, encode_deterministic, encode_preserve,
    is_canonical_payload, CoseParseLimits,
};
pub use composite::CompositeScheme;
pub use curve::{
    CoseCurve, ALL_CURVES, KEY_TYPE_AKP, KEY_TYPE_EC2, KEY_TYPE_OKP, KEY_TYPE_RSA,
    KEY_TYPE_SYMMETRIC,
};
pub use ecdh::{ecdh_shared_secret, kdf_context, KdfContextParts, PartyInfo, PartyNonce};
pub use encrypt::{
    enc_structure, CoseEncrypt, CoseEncrypt0, DecryptOptions, EncryptOptions, COSE_ENCRYPT0_TAG,
    COSE_ENCRYPT_TAG, ENCRYPT0_CONTEXT, ENCRYPT_CONTEXT,
};
pub use errors::{CoseError, Decryption, Result, Verification};
pub use hash::{digest, hkdf_derive, hmac, mac_tag, tags_equal, DigestAlgorithm};
pub use headers::{verify_critical_header_parameters, verify_initialization_vectors, CoseHeaders};
pub use key::{CoseKey, CoseKeyOperation, CoseKeyParts};
pub use labels::{header_label, int_label, key_label, text_label};
pub use mac::{CoseMac, MacOptions, MacVerifyOptions, COSE_MAC_TAG, MAC_CONTEXT};
pub use mac0::{CoseMac0, Mac0Options, Mac0VerifyOptions, COSE_MAC0_TAG, MAC0_CONTEXT};
pub use mldsa::MldsaParam;
pub use recipient::{
    key_wrap_algorithm_for, AgreedRecipient, CoseRecipient, EcdhRecipientOptions, RecipientOptions,
};
pub use rsa::{RsaOtherPrime, RsaPrivateKey, RsaPublicKey, RsaScheme, RSA_MINIMUM_MODULUS_BITS};
pub use sign::{CoseSign, KeyVerification, SignatureVerification, COSE_SIGN_TAG};
pub use sign1::{
    CertificateChainVerification, CoseSign1, Sign1Options, VerifyOptions, COSE_SIGN1_TAG,
    COUNTERSIGNATURE_CONTEXT, RFC8152_COUNTERSIGNATURE_CONTEXT, SIGNATURE_CONTEXT,
};
pub use signature::CoseSignature;
pub use x509::{
    key_usage, BasicConstraints, GeneralName, NameAttribute, NameConstraints, X509Certificate,
    X509Name,
};
pub use x5chain::{ChainValidationOptions, CoseCertificateChain, CoseCertificateHash};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct _ReadmeDoctests;
