/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Registered COSE algorithms (RFC 9053, RFC 8230, RFC 8812, RFC 9864, RFC 9964, RFC 10073)
//! and cryptographic dispatch.

use metrological_cbor::cbor::CborValue;
use metrological_cbor::BigInt;

use crate::composite::{composite_sign, composite_verify, CompositeScheme};
use crate::curve::CoseCurve;
use crate::ecdsa::{ecdsa_sign, ecdsa_verify};
use crate::eddsa::{eddsa_sign, eddsa_verify};
use crate::errors::{CoseError, Result};
use crate::hash::{digest, mac_tag, tags_equal, DigestAlgorithm};
use crate::mldsa::{mldsa_sign, mldsa_verify, MldsaParam};
use crate::rsa::{rsa_sign, rsa_verify, RsaPrivateKey, RsaPublicKey, RsaScheme};

/// Cryptographic family of a COSE algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlgorithmFamily {
    Ecdsa,
    Eddsa,
    Mldsa,
    Composite,
    RsaPss,
    RsaPkcs1,
    Hmac,
    AesGcm,
    ChaCha20Poly1305,
    Direct,
    KeyWrap,
    EcdhDirect,
    EcdhKeyWrap,
    Hash,
}

/// Registered COSE algorithm identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoseAlgorithm {
    // ECDSA — curve-agnostic (RFC 9053 §2.1, RFC 8812)
    Es256,
    Es384,
    Es512,
    Es256K,
    // ECDSA — fully specified (RFC 9864)
    Esp256,
    Esp384,
    Esp512,
    Esb256,
    Esb320,
    Esb384,
    Esb512,
    // EdDSA (RFC 9053 §2.2, RFC 9864)
    EdDsa,
    Ed25519,
    Ed448,
    // Post-Quantum ML-DSA (RFC 9964)
    MlDsa44,
    MlDsa65,
    MlDsa87,
    // Hybrid Post-Quantum Composite (RFC 10073 / draft-ietf-jose-pq-composite-sigs)
    MlDsa44Ed25519,
    // RSA (RFC 8230, RFC 8812)
    Ps256,
    Ps384,
    Ps512,
    Rs256,
    Rs384,
    Rs512,
    // HMAC (RFC 9053 §3.1)
    Hmac256_64,
    Hmac256_256,
    Hmac384_384,
    Hmac512_512,
    // Content encryption AEAD (RFC 9053 §4.1, §4.3)
    A128Gcm,
    A192Gcm,
    A256Gcm,
    ChaCha20Poly1305,
    // Direct & AES Key Wrap (RFC 9053 §6.1, §6.2)
    Direct,
    A128Kw,
    A192Kw,
    A256Kw,
    // ECDH-ES (RFC 9053 §6.3)
    EcdhEsHkdf256,
    EcdhEsHkdf512,
    EcdhEsA128Kw,
    EcdhEsA192Kw,
    EcdhEsA256Kw,
    // Hash algorithms (RFC 9054)
    Sha256,
    Sha384,
    Sha512,
    Sha1,
}

/// All registered algorithms.
pub const ALL_ALGORITHMS: &[CoseAlgorithm] = &[
    CoseAlgorithm::Es256,
    CoseAlgorithm::Es384,
    CoseAlgorithm::Es512,
    CoseAlgorithm::Es256K,
    CoseAlgorithm::Esp256,
    CoseAlgorithm::Esp384,
    CoseAlgorithm::Esp512,
    CoseAlgorithm::Esb256,
    CoseAlgorithm::Esb320,
    CoseAlgorithm::Esb384,
    CoseAlgorithm::Esb512,
    CoseAlgorithm::EdDsa,
    CoseAlgorithm::Ed25519,
    CoseAlgorithm::Ed448,
    CoseAlgorithm::MlDsa44,
    CoseAlgorithm::MlDsa65,
    CoseAlgorithm::MlDsa87,
    CoseAlgorithm::MlDsa44Ed25519,
    CoseAlgorithm::Ps256,
    CoseAlgorithm::Ps384,
    CoseAlgorithm::Ps512,
    CoseAlgorithm::Rs256,
    CoseAlgorithm::Rs384,
    CoseAlgorithm::Rs512,
    CoseAlgorithm::Hmac256_64,
    CoseAlgorithm::Hmac256_256,
    CoseAlgorithm::Hmac384_384,
    CoseAlgorithm::Hmac512_512,
    CoseAlgorithm::A128Gcm,
    CoseAlgorithm::A192Gcm,
    CoseAlgorithm::A256Gcm,
    CoseAlgorithm::ChaCha20Poly1305,
    CoseAlgorithm::Direct,
    CoseAlgorithm::A128Kw,
    CoseAlgorithm::A192Kw,
    CoseAlgorithm::A256Kw,
    CoseAlgorithm::EcdhEsHkdf256,
    CoseAlgorithm::EcdhEsHkdf512,
    CoseAlgorithm::EcdhEsA128Kw,
    CoseAlgorithm::EcdhEsA192Kw,
    CoseAlgorithm::EcdhEsA256Kw,
    CoseAlgorithm::Sha256,
    CoseAlgorithm::Sha384,
    CoseAlgorithm::Sha512,
    CoseAlgorithm::Sha1,
];

impl CoseAlgorithm {
    /// IANA COSE algorithm integer identifier.
    pub const fn id(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::Es384 => -35,
            Self::Es512 => -36,
            Self::Es256K => -47,
            Self::Esp256 => -9,
            Self::Esp384 => -51,
            Self::Esp512 => -52,
            Self::Esb256 => -265,
            Self::Esb320 => -266,
            Self::Esb384 => -267,
            Self::Esb512 => -268,
            Self::EdDsa => -8,
            Self::Ed25519 => -19,
            Self::Ed448 => -53,
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
            Self::MlDsa44Ed25519 => -58,
            Self::Ps256 => -37,
            Self::Ps384 => -38,
            Self::Ps512 => -39,
            Self::Rs256 => -257,
            Self::Rs384 => -258,
            Self::Rs512 => -259,
            Self::Hmac256_64 => 4,
            Self::Hmac256_256 => 5,
            Self::Hmac384_384 => 6,
            Self::Hmac512_512 => 7,
            Self::A128Gcm => 1,
            Self::A192Gcm => 2,
            Self::A256Gcm => 3,
            Self::ChaCha20Poly1305 => 24,
            Self::Direct => -6,
            Self::A128Kw => -3,
            Self::A192Kw => -4,
            Self::A256Kw => -5,
            Self::EcdhEsHkdf256 => -25,
            Self::EcdhEsHkdf512 => -26,
            Self::EcdhEsA128Kw => -29,
            Self::EcdhEsA192Kw => -30,
            Self::EcdhEsA256Kw => -31,
            Self::Sha256 => -16,
            Self::Sha384 => -43,
            Self::Sha512 => -44,
            Self::Sha1 => -14,
        }
    }

    /// Registered COSE algorithm name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::Es256K => "ES256K",
            Self::Esp256 => "ESP256",
            Self::Esp384 => "ESP384",
            Self::Esp512 => "ESP512",
            Self::Esb256 => "ESB256",
            Self::Esb320 => "ESB320",
            Self::Esb384 => "ESB384",
            Self::Esb512 => "ESB512",
            Self::EdDsa => "EdDSA",
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::MlDsa44Ed25519 => "ML-DSA-44-Ed25519",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Hmac256_64 => "HMAC 256/64",
            Self::Hmac256_256 => "HMAC 256/256",
            Self::Hmac384_384 => "HMAC 384/384",
            Self::Hmac512_512 => "HMAC 512/512",
            Self::A128Gcm => "A128GCM",
            Self::A192Gcm => "A192GCM",
            Self::A256Gcm => "A256GCM",
            Self::ChaCha20Poly1305 => "ChaCha20/Poly1305",
            Self::Direct => "direct",
            Self::A128Kw => "A128KW",
            Self::A192Kw => "A192KW",
            Self::A256Kw => "A256KW",
            Self::EcdhEsHkdf256 => "ECDH-ES + HKDF-256",
            Self::EcdhEsHkdf512 => "ECDH-ES + HKDF-512",
            Self::EcdhEsA128Kw => "ECDH-ES + A128KW",
            Self::EcdhEsA192Kw => "ECDH-ES + A192KW",
            Self::EcdhEsA256Kw => "ECDH-ES + A256KW",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sha1 => "SHA-1",
        }
    }

    pub const fn family(self) -> AlgorithmFamily {
        match self {
            Self::Es256
            | Self::Es384
            | Self::Es512
            | Self::Es256K
            | Self::Esp256
            | Self::Esp384
            | Self::Esp512
            | Self::Esb256
            | Self::Esb320
            | Self::Esb384
            | Self::Esb512 => AlgorithmFamily::Ecdsa,
            Self::EdDsa | Self::Ed25519 | Self::Ed448 => AlgorithmFamily::Eddsa,
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => AlgorithmFamily::Mldsa,
            Self::MlDsa44Ed25519 => AlgorithmFamily::Composite,
            Self::Ps256 | Self::Ps384 | Self::Ps512 => AlgorithmFamily::RsaPss,
            Self::Rs256 | Self::Rs384 | Self::Rs512 => AlgorithmFamily::RsaPkcs1,
            Self::Hmac256_64 | Self::Hmac256_256 | Self::Hmac384_384 | Self::Hmac512_512 => {
                AlgorithmFamily::Hmac
            }
            Self::A128Gcm | Self::A192Gcm | Self::A256Gcm => AlgorithmFamily::AesGcm,
            Self::ChaCha20Poly1305 => AlgorithmFamily::ChaCha20Poly1305,
            Self::Direct => AlgorithmFamily::Direct,
            Self::A128Kw | Self::A192Kw | Self::A256Kw => AlgorithmFamily::KeyWrap,
            Self::EcdhEsHkdf256 | Self::EcdhEsHkdf512 => AlgorithmFamily::EcdhDirect,
            Self::EcdhEsA128Kw | Self::EcdhEsA192Kw | Self::EcdhEsA256Kw => {
                AlgorithmFamily::EcdhKeyWrap
            }
            Self::Sha256 | Self::Sha384 | Self::Sha512 | Self::Sha1 => AlgorithmFamily::Hash,
        }
    }

    pub const fn is_signing(self) -> bool {
        matches!(
            self.family(),
            AlgorithmFamily::Ecdsa
                | AlgorithmFamily::Eddsa
                | AlgorithmFamily::Mldsa
                | AlgorithmFamily::Composite
                | AlgorithmFamily::RsaPss
                | AlgorithmFamily::RsaPkcs1
        )
    }

    pub const fn is_content_encryption(self) -> bool {
        matches!(
            self.family(),
            AlgorithmFamily::AesGcm | AlgorithmFamily::ChaCha20Poly1305
        )
    }

    /// Associated SHA-2 digest, if any. (`SHA-1` returns `None` intentionally:
    /// RFC 9054 marks SHA-1 "Filter Only" and it is not computed for `x5t`.)
    pub const fn hash(self) -> Option<DigestAlgorithm> {
        match self {
            Self::Es256
            | Self::Es256K
            | Self::Esp256
            | Self::Esb256
            | Self::Ps256
            | Self::Rs256
            | Self::Hmac256_64
            | Self::Hmac256_256
            | Self::EcdhEsHkdf256
            | Self::EcdhEsA128Kw
            | Self::EcdhEsA192Kw
            | Self::EcdhEsA256Kw
            | Self::Sha256 => Some(DigestAlgorithm::Sha256),
            Self::Es384
            | Self::Esp384
            | Self::Esb320
            | Self::Esb384
            | Self::Ps384
            | Self::Rs384
            | Self::Hmac384_384
            | Self::Sha384 => Some(DigestAlgorithm::Sha384),
            Self::Es512
            | Self::Esp512
            | Self::Esb512
            | Self::Ps512
            | Self::Rs512
            | Self::Hmac512_512
            | Self::EcdhEsHkdf512
            | Self::Sha512 => Some(DigestAlgorithm::Sha512),
            _ => None,
        }
    }

    /// Curve fixed by fully-specified algorithms (RFC 9864 / RFC 8812).
    pub const fn curve(self) -> Option<CoseCurve> {
        match self {
            Self::Es256K => Some(CoseCurve::Secp256k1),
            Self::Esp256 => Some(CoseCurve::P256),
            Self::Esp384 => Some(CoseCurve::P384),
            Self::Esp512 => Some(CoseCurve::P521),
            Self::Esb256 => Some(CoseCurve::BrainpoolP256r1),
            Self::Esb320 => Some(CoseCurve::BrainpoolP320r1),
            Self::Esb384 => Some(CoseCurve::BrainpoolP384r1),
            Self::Esb512 => Some(CoseCurve::BrainpoolP512r1),
            Self::Ed25519 => Some(CoseCurve::Ed25519),
            Self::Ed448 => Some(CoseCurve::Ed448),
            _ => None,
        }
    }

    /// Tag size in bytes for HMAC algorithms.
    pub const fn tag_size(self) -> Option<usize> {
        match self {
            Self::Hmac256_64 => Some(8),
            Self::Hmac256_256 => Some(32),
            Self::Hmac384_384 => Some(48),
            Self::Hmac512_512 => Some(64),
            _ => None,
        }
    }

    /// Symmetric key / KEK size in bytes for AEAD, KW, and ECDH+KW algorithms.
    pub const fn key_size(self) -> Option<usize> {
        match self {
            Self::A128Gcm | Self::A128Kw | Self::EcdhEsA128Kw => Some(16),
            Self::A192Gcm | Self::A192Kw | Self::EcdhEsA192Kw => Some(24),
            Self::A256Gcm | Self::ChaCha20Poly1305 | Self::A256Kw | Self::EcdhEsA256Kw => Some(32),
            _ => None,
        }
    }

    /// ML-DSA parameter set if this is a standalone ML-DSA algorithm.
    pub const fn mldsa_param(self) -> Option<MldsaParam> {
        match self {
            Self::MlDsa44 => Some(MldsaParam::MlDsa44),
            Self::MlDsa65 => Some(MldsaParam::MlDsa65),
            Self::MlDsa87 => Some(MldsaParam::MlDsa87),
            _ => None,
        }
    }

    /// Composite scheme if this is a hybrid composite algorithm.
    pub const fn composite_scheme(self) -> Option<CompositeScheme> {
        match self {
            Self::MlDsa44Ed25519 => Some(CompositeScheme::MlDsa44Ed25519),
            _ => None,
        }
    }

    /// AKP (ML-DSA / Composite) `(public_key_size, private_key_size)` pair.
    pub const fn akp_sizes(self) -> Option<(usize, usize)> {
        if let Some(p) = self.mldsa_param() {
            return Some((p.public_key_size(), crate::mldsa::MLDSA_SEED_SIZE));
        }
        if let Some(c) = self.composite_scheme() {
            return Some((c.public_key_size(), c.private_key_size()));
        }
        None
    }

    pub fn from_id(id: i64) -> Option<Self> {
        ALL_ALGORITHMS.iter().copied().find(|a| a.id() == id)
    }

    pub fn from_name(name: &str) -> Option<Self> {
        ALL_ALGORITHMS.iter().copied().find(|a| a.name() == name)
    }

    pub fn to_cbor(self) -> CborValue {
        CborValue::Int(BigInt::from_i64(self.id()))
    }

    pub fn from_cbor(value: &CborValue) -> Result<Self> {
        match value {
            CborValue::Int(n) => {
                let id = n.to_i64().ok_or_else(|| {
                    CoseError::new(format!(
                        "The COSE algorithm identifier {n} is out of range!"
                    ))
                })?;
                Self::from_id(id).ok_or_else(|| {
                    CoseError::new(format!("The COSE algorithm {id} is not registered!"))
                })
            }
            _ => Err(CoseError::new(
                "The COSE algorithm identifier must be an integer!",
            )),
        }
    }
}

/// Resolve and validate the curve for a curve-based signature algorithm.
pub fn resolve_curve(algorithm: CoseAlgorithm, key_curve: Option<CoseCurve>) -> Result<CoseCurve> {
    if let Some(fixed) = algorithm.curve() {
        if let Some(kc) = key_curve {
            if kc != fixed {
                return Err(CoseError::new(format!(
                    "The COSE algorithm '{}' requires curve '{}', but the key is on '{}'!",
                    algorithm.name(),
                    fixed.name(),
                    kc.name()
                )));
            }
        }
        return Ok(fixed);
    }
    key_curve.ok_or_else(|| {
        CoseError::new(format!(
            "The COSE algorithm '{}' requires an elliptic curve on the key!",
            algorithm.name()
        ))
    })
}

/// Private key material handed to [`sign_with`].
pub enum SigningMaterial<'a> {
    Bytes(&'a [u8]),
    Rsa(&'a RsaPrivateKey),
}

/// Public key material handed to [`verify_with`].
pub enum VerificationMaterial<'a> {
    Bytes(&'a [u8]),
    Rsa(&'a RsaPublicKey),
}

/// Sign `to_be_signed` using `algorithm`.
pub fn sign_with(
    algorithm: CoseAlgorithm,
    key_curve: Option<CoseCurve>,
    to_be_signed: &[u8],
    key: SigningMaterial<'_>,
    salt: Option<&[u8]>,
) -> Result<Vec<u8>> {
    match algorithm.family() {
        AlgorithmFamily::Ecdsa => {
            let curve = resolve_curve(algorithm, key_curve)?;
            let hash = algorithm.hash().ok_or_else(|| {
                CoseError::new(format!("Algorithm '{}' has no hash!", algorithm.name()))
            })?;
            let SigningMaterial::Bytes(priv_bytes) = key else {
                return Err(CoseError::new("ECDSA requires an EC2 private scalar!"));
            };
            let msg_hash = digest(hash, to_be_signed);
            ecdsa_sign(curve, &msg_hash, priv_bytes)
        }
        AlgorithmFamily::Eddsa => {
            let curve = resolve_curve(algorithm, key_curve)?;
            let SigningMaterial::Bytes(priv_bytes) = key else {
                return Err(CoseError::new("EdDSA requires an OKP private key!"));
            };
            eddsa_sign(curve, to_be_signed, priv_bytes)
        }
        AlgorithmFamily::Mldsa => {
            let param = algorithm.mldsa_param().unwrap();
            let SigningMaterial::Bytes(seed) = key else {
                return Err(CoseError::new("ML-DSA requires an AKP seed!"));
            };
            mldsa_sign(param, to_be_signed, seed, &[])
        }
        AlgorithmFamily::Composite => {
            let scheme = algorithm.composite_scheme().unwrap();
            let SigningMaterial::Bytes(priv_bytes) = key else {
                return Err(CoseError::new(
                    "Composite algorithm requires an AKP private key!",
                ));
            };
            composite_sign(scheme, to_be_signed, priv_bytes, &[])
        }
        AlgorithmFamily::RsaPss => {
            let hash = algorithm.hash().unwrap();
            let SigningMaterial::Rsa(rsa_key) = key else {
                return Err(CoseError::new("RSASSA-PSS requires an RSA private key!"));
            };
            rsa_sign(hash, RsaScheme::Pss, rsa_key, to_be_signed, salt)
        }
        AlgorithmFamily::RsaPkcs1 => {
            let hash = algorithm.hash().unwrap();
            let SigningMaterial::Rsa(rsa_key) = key else {
                return Err(CoseError::new(
                    "RSASSA-PKCS1-v1_5 requires an RSA private key!",
                ));
            };
            rsa_sign(hash, RsaScheme::Pkcs1, rsa_key, to_be_signed, None)
        }
        _ => Err(CoseError::new(format!(
            "The COSE algorithm '{}' is not a signature algorithm!",
            algorithm.name()
        ))),
    }
}

/// Verify `signature` over `to_be_signed` using `algorithm`.
pub fn verify_with(
    algorithm: CoseAlgorithm,
    key_curve: Option<CoseCurve>,
    to_be_signed: &[u8],
    signature: &[u8],
    key: VerificationMaterial<'_>,
) -> Result<bool> {
    match algorithm.family() {
        AlgorithmFamily::Ecdsa => {
            let curve = resolve_curve(algorithm, key_curve)?;
            let hash = algorithm.hash().ok_or_else(|| {
                CoseError::new(format!("Algorithm '{}' has no hash!", algorithm.name()))
            })?;
            let VerificationMaterial::Bytes(pub_bytes) = key else {
                return Err(CoseError::new("ECDSA requires an EC2 public key!"));
            };
            let msg_hash = digest(hash, to_be_signed);
            ecdsa_verify(curve, signature, &msg_hash, pub_bytes)
        }
        AlgorithmFamily::Eddsa => {
            let curve = resolve_curve(algorithm, key_curve)?;
            let VerificationMaterial::Bytes(pub_bytes) = key else {
                return Err(CoseError::new("EdDSA requires an OKP public key!"));
            };
            eddsa_verify(curve, signature, to_be_signed, pub_bytes)
        }
        AlgorithmFamily::Mldsa => {
            let param = algorithm.mldsa_param().unwrap();
            let VerificationMaterial::Bytes(pub_bytes) = key else {
                return Err(CoseError::new("ML-DSA requires an AKP public key!"));
            };
            mldsa_verify(param, signature, to_be_signed, pub_bytes, &[])
        }
        AlgorithmFamily::Composite => {
            let scheme = algorithm.composite_scheme().unwrap();
            let VerificationMaterial::Bytes(pub_bytes) = key else {
                return Err(CoseError::new(
                    "Composite algorithm requires an AKP public key!",
                ));
            };
            composite_verify(scheme, signature, to_be_signed, pub_bytes, &[])
        }
        AlgorithmFamily::RsaPss => {
            let hash = algorithm.hash().unwrap();
            let VerificationMaterial::Rsa(rsa_key) = key else {
                return Err(CoseError::new("RSASSA-PSS requires an RSA public key!"));
            };
            rsa_verify(hash, RsaScheme::Pss, rsa_key, to_be_signed, signature)
        }
        AlgorithmFamily::RsaPkcs1 => {
            let hash = algorithm.hash().unwrap();
            let VerificationMaterial::Rsa(rsa_key) = key else {
                return Err(CoseError::new(
                    "RSASSA-PKCS1-v1_5 requires an RSA public key!",
                ));
            };
            rsa_verify(hash, RsaScheme::Pkcs1, rsa_key, to_be_signed, signature)
        }
        _ => Err(CoseError::new(format!(
            "The COSE algorithm '{}' is not a signature algorithm!",
            algorithm.name()
        ))),
    }
}

/// Compute a COSE HMAC tag.
pub fn mac_with(algorithm: CoseAlgorithm, to_be_maced: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    if algorithm.family() != AlgorithmFamily::Hmac {
        return Err(CoseError::new(format!(
            "The COSE algorithm '{}' is not a MAC algorithm!",
            algorithm.name()
        )));
    }
    let hash = algorithm.hash().unwrap();
    let tag_size = algorithm.tag_size().unwrap();
    mac_tag(hash, tag_size, key, to_be_maced)
}

/// Verify a COSE HMAC tag in constant time.
pub fn verify_mac_with(
    algorithm: CoseAlgorithm,
    to_be_maced: &[u8],
    tag: &[u8],
    key: &[u8],
) -> Result<bool> {
    let expected = mac_with(algorithm, to_be_maced, key)?;
    Ok(tags_equal(&expected, tag))
}
