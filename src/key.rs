/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! COSE_Key representation, validation, serialization, and RFC 9679 thumbprints.
//!
//! Supports EC2 (kty=2), OKP (kty=1), RSA (kty=3, incl. multi-prime),
//! Symmetric (kty=4), and AKP (kty=7, ML-DSA & Composite).

use std::fmt;

use metrological_cbor::cbor::CborValue;
use metrological_cbor::BigInt;

use crate::algorithm::{resolve_curve, AlgorithmFamily, CoseAlgorithm};
use crate::cbor_bridge::{
    cbor_as_bytes, cbor_as_i64, cbor_type_name, decode_lenient, encode_deterministic,
    encode_preserve, CoseParseLimits,
};
use crate::composite::composite_public_key_for;
use crate::curve::{
    CoseCurve, KEY_TYPE_AKP, KEY_TYPE_EC2, KEY_TYPE_OKP, KEY_TYPE_RSA, KEY_TYPE_SYMMETRIC,
};
use crate::ecdsa::{ec2_decompress_y, ec2_is_on_curve, ec2_public_key_for};
use crate::eddsa::{eddsa_public_key_for, montgomery_public_key_for};
use crate::errors::{CoseError, Result};
use crate::hash::{digest, DigestAlgorithm};
use crate::labels::{key_label, same_label};
use crate::mldsa::{mldsa_public_key_for, MLDSA_SEED_SIZE};
use crate::rsa::{RsaOtherPrime, RsaPrivateKey, RsaPublicKey};

/// Registered COSE key operations (RFC 9052 Table 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i64)]
pub enum CoseKeyOperation {
    Sign = 1,
    Verify = 2,
    Encrypt = 3,
    Decrypt = 4,
    WrapKey = 5,
    UnwrapKey = 6,
    DeriveKey = 7,
    DeriveBits = 8,
    MacCreate = 9,
    MacVerify = 10,
}

impl CoseKeyOperation {
    pub const fn id(self) -> i64 {
        self as i64
    }
}

/// Optional metadata common to COSE key constructors.
#[derive(Debug, Clone, Default)]
pub struct CoseKeyParts {
    pub key_identifier: Option<Vec<u8>>,
    pub algorithm: Option<CoseAlgorithm>,
    pub key_operations: Option<Vec<CoseKeyOperation>>,
}

/// A COSE key (RFC 9052 §7, RFC 8230, RFC 9053, RFC 9964, RFC 10073).
///
/// `Debug` never prints secrets: it names the private fields that are set and
/// shows `<redacted>` for their values.
#[derive(Clone, PartialEq)]
pub struct CoseKey {
    pub key_type: i64,
    pub key_identifier: Option<Vec<u8>>,
    pub algorithm: Option<CoseAlgorithm>,
    pub key_operations: Option<CborValue>,
    pub curve_id: Option<i64>,
    pub x: Option<Vec<u8>>,
    pub y: Option<Vec<u8>>,
    pub d: Option<Vec<u8>>,
    pub pub_key: Option<Vec<u8>>,
    pub priv_key: Option<Vec<u8>>,
    pub k: Option<Vec<u8>>,
    pub n: Option<Vec<u8>>,
    pub e: Option<Vec<u8>>,
    pub p: Option<Vec<u8>>,
    pub q: Option<Vec<u8>>,
    pub dp: Option<Vec<u8>>,
    pub dq: Option<Vec<u8>>,
    pub q_inv: Option<Vec<u8>>,
    pub other: Option<CborValue>,
    pub additional: Vec<(CborValue, CborValue)>,
}

/// Stands in for a secret value in `Debug` output.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Debug for CoseKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Destructured without `..`, so that a new field cannot be forgotten here.
        let Self {
            key_type,
            key_identifier,
            algorithm,
            key_operations,
            curve_id,
            x,
            y,
            d,
            pub_key,
            priv_key,
            k,
            n,
            e,
            p,
            q,
            dp,
            dq,
            q_inv,
            other,
            additional,
        } = self;
        // An unknown parameter may be private, so only its label is shown.
        let additional: Vec<_> = additional
            .iter()
            .map(|(label, _)| (label, Redacted))
            .collect();
        f.debug_struct("CoseKey")
            .field("key_type", key_type)
            .field("key_identifier", key_identifier)
            .field("algorithm", algorithm)
            .field("key_operations", key_operations)
            .field("curve_id", curve_id)
            .field("x", x)
            .field("y", y)
            .field("d", &d.as_ref().map(|_| Redacted))
            .field("pub_key", pub_key)
            .field("priv_key", &priv_key.as_ref().map(|_| Redacted))
            .field("k", &k.as_ref().map(|_| Redacted))
            .field("n", n)
            .field("e", e)
            .field("p", &p.as_ref().map(|_| Redacted))
            .field("q", &q.as_ref().map(|_| Redacted))
            .field("dp", &dp.as_ref().map(|_| Redacted))
            .field("dq", &dq.as_ref().map(|_| Redacted))
            .field("q_inv", &q_inv.as_ref().map(|_| Redacted))
            .field("other", &other.as_ref().map(|_| Redacted))
            .field("additional", &additional)
            .finish()
    }
}

fn padded(value: &[u8], width: usize, what: &str) -> Result<Vec<u8>> {
    if value.len() == width {
        return Ok(value.to_vec());
    }
    if value.len() > width {
        let excess = value.len() - width;
        if value[..excess].iter().any(|&b| b != 0) {
            return Err(CoseError::new(format!(
                "The {what} of a COSE key must be {width} bytes wide, but a {}-byte value does not fit!",
                value.len()
            )));
        }
        return Ok(value[excess..].to_vec());
    }
    let mut out = vec![0u8; width];
    out[width - value.len()..].copy_from_slice(value);
    Ok(out)
}

fn minimal_rsa_int(value: &[u8], what: &str) -> Result<Vec<u8>> {
    let first = value
        .iter()
        .position(|&b| b != 0)
        .ok_or_else(|| CoseError::new(format!("The {what} of an RSA key must not be zero!")))?;
    Ok(value[first..].to_vec())
}

fn parse_rsa_int(value: &CborValue, what: &str) -> Result<Vec<u8>> {
    let bytes = cbor_as_bytes(value).ok_or_else(|| {
        CoseError::new(format!("The {what} of an RSA key must be a byte string!"))
    })?;
    if bytes.is_empty() || bytes[0] == 0x00 {
        return Err(CoseError::new(format!(
            "The {what} of an RSA key must be encoded in the minimum number of octets without leading zeroes [RFC 8230, Section 4]!"
        )));
    }
    Ok(bytes.to_vec())
}

fn other_primes_to_cbor(other: &[RsaOtherPrime]) -> Result<Option<CborValue>> {
    if other.is_empty() {
        return Ok(None);
    }
    let mut arr = Vec::with_capacity(other.len());
    for (idx, p) in other.iter().enumerate() {
        let which = format!("prime {}", idx + 3);
        let r = minimal_rsa_int(&p.r, &format!("factor r_i of {which}"))?;
        let d = minimal_rsa_int(&p.d, &format!("exponent d_i of {which}"))?;
        let t = minimal_rsa_int(&p.t, &format!("coefficient t_i of {which}"))?;
        arr.push(CborValue::Map(vec![
            (
                CborValue::Int(BigInt::from_i64(key_label::R_I)),
                CborValue::Bytes(r),
            ),
            (
                CborValue::Int(BigInt::from_i64(key_label::D_I)),
                CborValue::Bytes(d),
            ),
            (
                CborValue::Int(BigInt::from_i64(key_label::T_I)),
                CborValue::Bytes(t),
            ),
        ]));
    }
    Ok(Some(CborValue::Array(arr)))
}

fn parse_other_primes(value: &CborValue) -> Result<Vec<RsaOtherPrime>> {
    let CborValue::Array(items) = value else {
        return Err(CoseError::new(
            "The further primes of a multi-prime RSA key must be an array of maps [RFC 8230, Section 4]!",
        ));
    };
    if items.is_empty() {
        return Err(CoseError::new(
            "The further primes of a multi-prime RSA key must name at least one prime, or the field must be absent [RFC 8230, Section 4]!",
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let CborValue::Map(entries) = item else {
            return Err(CoseError::new(format!(
                "Multi-prime RSA entry for prime {} must be a CBOR map!",
                idx + 3
            )));
        };
        let mut r = None;
        let mut d = None;
        let mut t = None;
        for (k, v) in entries {
            if let Some(id) = cbor_as_i64(k) {
                match id {
                    key_label::R_I => r = Some(parse_rsa_int(v, "prime factor r_i")?),
                    key_label::D_I => d = Some(parse_rsa_int(v, "CRT exponent d_i")?),
                    key_label::T_I => t = Some(parse_rsa_int(v, "CRT coefficient t_i")?),
                    _ => {}
                }
            }
        }
        out.push(RsaOtherPrime {
            r: r.ok_or_else(|| CoseError::new("Missing r_i in multi-prime RSA entry!"))?,
            d: d.ok_or_else(|| CoseError::new("Missing d_i in multi-prime RSA entry!"))?,
            t: t.ok_or_else(|| CoseError::new("Missing t_i in multi-prime RSA entry!"))?,
        });
    }
    Ok(out)
}

fn akp_public_key_for(algorithm: CoseAlgorithm, seed: &[u8]) -> Result<Vec<u8>> {
    if let Some(param) = algorithm.mldsa_param() {
        return mldsa_public_key_for(param, seed);
    }
    if let Some(scheme) = algorithm.composite_scheme() {
        return composite_public_key_for(scheme, seed);
    }
    Err(CoseError::new(format!(
        "The COSE algorithm '{}' is not an AKP algorithm!",
        algorithm.name()
    )))
}

impl CoseKey {
    fn validate_key_ops(&self) -> Result<()> {
        if let Some(ops) = &self.key_operations {
            let CborValue::Array(items) = ops else {
                return Err(CoseError::new(
                    "COSE key_ops must be an array of integer or text labels!",
                ));
            };
            if items
                .iter()
                .any(|item| !matches!(item, CborValue::Int(_) | CborValue::Text(_)))
            {
                return Err(CoseError::new(
                    "COSE key_ops must be an array of integer or text labels!",
                ));
            }
            if items.is_empty() && (self.d.is_some() || !self.has_agreement_curve()) {
                return Err(CoseError::new(
                    "Only a public key for key agreement may have empty key_ops!",
                ));
            }
        }
        Ok(())
    }

    fn has_agreement_curve(&self) -> bool {
        self.curve()
            .is_some_and(|c| c.key_type() == self.key_type && c.is_ecdh())
    }

    fn empty(key_type: i64, parts: CoseKeyParts) -> Self {
        let key_operations = parts.key_operations.map(|ops| {
            CborValue::Array(
                ops.into_iter()
                    .map(|op| CborValue::Int(BigInt::from_i64(op.id())))
                    .collect(),
            )
        });
        Self {
            key_type,
            key_identifier: parts.key_identifier,
            algorithm: parts.algorithm,
            key_operations,
            curve_id: None,
            x: None,
            y: None,
            d: None,
            pub_key: None,
            priv_key: None,
            k: None,
            n: None,
            e: None,
            p: None,
            q: None,
            dp: None,
            dq: None,
            q_inv: None,
            other: None,
            additional: Vec::new(),
        }
    }

    /// Construct an EC2 or OKP key pair from its private scalar/seed.
    pub fn from_private_scalar(curve: CoseCurve, d: &[u8], parts: CoseKeyParts) -> Result<Self> {
        if curve.key_type() == KEY_TYPE_OKP {
            return Self::from_okp_private_key(curve, d, parts);
        }
        let scalar = padded(d, curve.order_size(), "private key")?;
        let uncompressed = ec2_public_key_for(curve, &scalar)?;
        let field_size = curve.field_size();
        let mut key = Self::empty(KEY_TYPE_EC2, parts);
        key.curve_id = Some(curve.id());
        key.x = Some(uncompressed[1..1 + field_size].to_vec());
        key.y = Some(uncompressed[1 + field_size..].to_vec());
        key.d = Some(scalar);
        key.validate_key_ops()?;
        Ok(key)
    }

    /// Construct an OKP key pair (Ed25519, Ed448, X25519, X448) from its private key.
    pub fn from_okp_private_key(curve: CoseCurve, d: &[u8], parts: CoseKeyParts) -> Result<Self> {
        let width = curve.order_size();
        if d.len() != width {
            return Err(CoseError::new(format!(
                "The private key of a COSE key on '{}' must be {width} bytes long, got {}!",
                curve.name(),
                d.len()
            )));
        }
        let x = if curve.is_ecdh() {
            montgomery_public_key_for(curve, d)?
        } else {
            eddsa_public_key_for(curve, d)?
        };
        let mut key = Self::empty(KEY_TYPE_OKP, parts);
        key.curve_id = Some(curve.id());
        key.x = Some(x);
        key.d = Some(d.to_vec());
        key.validate_key_ops()?;
        Ok(key)
    }

    /// Construct a public OKP key from `x`.
    pub fn from_okp_public_key(curve: CoseCurve, x: &[u8], parts: CoseKeyParts) -> Result<Self> {
        let mut key = Self::empty(KEY_TYPE_OKP, parts);
        key.curve_id = Some(curve.id());
        key.x = Some(x.to_vec());
        key.validate_key_ops()?;
        Ok(key)
    }

    /// Construct a public EC2 key from `(x, y)` coordinates.
    pub fn from_coordinates(
        curve: CoseCurve,
        x: &[u8],
        y: &[u8],
        parts: CoseKeyParts,
    ) -> Result<Self> {
        let width = curve.field_size();
        let mut key = Self::empty(KEY_TYPE_EC2, parts);
        key.curve_id = Some(curve.id());
        key.x = Some(padded(x, width, "x coordinate")?);
        key.y = Some(padded(y, width, "y coordinate")?);
        key.validate_key_ops()?;
        Ok(key)
    }

    /// Construct an AKP key pair (ML-DSA or Composite) from its private seed.
    pub fn from_akp_seed(
        algorithm: CoseAlgorithm,
        seed: &[u8],
        mut parts: CoseKeyParts,
    ) -> Result<Self> {
        let (_, expected_priv) = algorithm.akp_sizes().ok_or_else(|| {
            CoseError::new(format!(
                "The COSE algorithm '{}' is not an AKP algorithm!",
                algorithm.name()
            ))
        })?;
        if seed.len() != expected_priv {
            return Err(CoseError::new(format!(
                "The private key of '{}' must be {expected_priv} bytes long, got {}!",
                algorithm.name(),
                seed.len()
            )));
        }
        parts.algorithm = Some(algorithm);
        let pub_key = akp_public_key_for(algorithm, seed)?;
        let mut key = Self::empty(KEY_TYPE_AKP, parts);
        key.pub_key = Some(pub_key);
        key.priv_key = Some(seed.to_vec());
        key.validate_key_ops()?;
        Ok(key)
    }

    /// Construct a public AKP key from raw public key bytes.
    pub fn from_akp_public_key(
        algorithm: CoseAlgorithm,
        pub_key: &[u8],
        mut parts: CoseKeyParts,
    ) -> Result<Self> {
        let (expected_pub, _) = algorithm.akp_sizes().ok_or_else(|| {
            CoseError::new(format!(
                "The COSE algorithm '{}' is not an AKP algorithm!",
                algorithm.name()
            ))
        })?;
        if pub_key.len() != expected_pub {
            return Err(CoseError::new(format!(
                "The public key of '{}' must be {expected_pub} bytes long, got {}!",
                algorithm.name(),
                pub_key.len()
            )));
        }
        parts.algorithm = Some(algorithm);
        let mut key = Self::empty(KEY_TYPE_AKP, parts);
        key.pub_key = Some(pub_key.to_vec());
        key.validate_key_ops()?;
        Ok(key)
    }

    /// Construct a symmetric COSE key.
    pub fn from_symmetric_key(k: &[u8], parts: CoseKeyParts) -> Result<Self> {
        if k.is_empty() {
            return Err(CoseError::new(
                "A symmetric COSE key must carry a key value!",
            ));
        }
        let mut key = Self::empty(KEY_TYPE_SYMMETRIC, parts);
        key.k = Some(k.to_vec());
        key.validate_key_ops()?;
        Ok(key)
    }

    /// Construct an RSA private COSE key (2-prime or multi-prime).
    pub fn from_rsa_private_key(rsa: &RsaPrivateKey, parts: CoseKeyParts) -> Result<Self> {
        let mut key = Self::empty(KEY_TYPE_RSA, parts);
        key.n = Some(minimal_rsa_int(&rsa.n, "modulus n")?);
        key.e = Some(minimal_rsa_int(&rsa.e, "public exponent e")?);
        key.d = Some(minimal_rsa_int(&rsa.d, "private exponent d")?);
        key.p = Some(minimal_rsa_int(&rsa.p, "prime factor p")?);
        key.q = Some(minimal_rsa_int(&rsa.q, "prime factor q")?);
        key.dp = Some(minimal_rsa_int(&rsa.dp, "CRT exponent dP")?);
        key.dq = Some(minimal_rsa_int(&rsa.dq, "CRT exponent dQ")?);
        key.q_inv = Some(minimal_rsa_int(&rsa.q_inv, "CRT coefficient qInv")?);
        key.other = other_primes_to_cbor(&rsa.other)?;
        key.validate_key_ops()?;
        Ok(key)
    }

    /// Construct an RSA public COSE key.
    pub fn from_rsa_public_key(n: &[u8], e: &[u8], parts: CoseKeyParts) -> Result<Self> {
        let mut key = Self::empty(KEY_TYPE_RSA, parts);
        key.n = Some(minimal_rsa_int(n, "modulus n")?);
        key.e = Some(minimal_rsa_int(e, "public exponent e")?);
        key.validate_key_ops()?;
        Ok(key)
    }

    /// Parse a COSE_Key from CBOR bytes.
    pub fn parse_bytes(input: &[u8]) -> Result<Self> {
        Self::parse_bytes_with_limits(input, &CoseParseLimits::DEFAULT)
    }

    pub fn parse_bytes_with_limits(input: &[u8], limits: &CoseParseLimits) -> Result<Self> {
        let val = decode_lenient(input, limits)?;
        Self::parse_checked(&val)
    }

    /// Parse a COSE_Key from a decoded `CborValue`.
    pub fn parse_cbor(value: &CborValue) -> Result<Self> {
        Self::parse_cbor_with_limits(value, &CoseParseLimits::DEFAULT)
    }

    pub fn parse_cbor_with_limits(value: &CborValue, limits: &CoseParseLimits) -> Result<Self> {
        limits.check_cbor_limits(value)?;
        Self::parse_checked(value)
    }

    fn parse_checked(value: &CborValue) -> Result<Self> {
        let CborValue::Map(entries) = value else {
            return Err(CoseError::new(format!(
                "A COSE key must be a CBOR map, but was a CBOR {}!",
                cbor_type_name(value)
            )));
        };

        // Check label types & duplicates
        for (i, (label, _)) in entries.iter().enumerate() {
            if !matches!(label, CborValue::Int(_) | CborValue::Text(_)) {
                return Err(CoseError::new(
                    "A COSE key label must be an integer or text!",
                ));
            }
            for (prev_label, _) in &entries[..i] {
                if same_label(prev_label, label) {
                    return Err(CoseError::new(
                        "A COSE key label must not appear more than once!",
                    ));
                }
            }
        }

        // First establish key type (label 1)
        let key_type = entries
            .iter()
            .find(|(k, _)| cbor_as_i64(k) == Some(key_label::KEY_TYPE))
            .map(|(_, v)| {
                cbor_as_i64(v)
                    .ok_or_else(|| CoseError::new("The key type of a COSE key must be an integer!"))
            })
            .ok_or_else(|| CoseError::new("A COSE key must have a key type!"))??;

        let mut key = Self::empty(key_type, CoseKeyParts::default());
        let mut y_raw: Option<CborValue> = None;

        for (k, v) in entries {
            let Some(id) = cbor_as_i64(k) else {
                key.additional.push((k.clone(), v.clone()));
                continue;
            };
            match id {
                key_label::KEY_TYPE => {}
                key_label::KEY_IDENTIFIER => {
                    key.key_identifier = Some(
                        cbor_as_bytes(v)
                            .ok_or_else(|| {
                                CoseError::new(
                                    "The key identifier of a COSE key must be a byte string!",
                                )
                            })?
                            .to_vec(),
                    );
                }
                key_label::ALGORITHM => {
                    key.algorithm = Some(CoseAlgorithm::from_cbor(v)?);
                }
                key_label::KEY_OPERATIONS => {
                    key.key_operations = Some(v.clone());
                }
                _ => match key_type {
                    KEY_TYPE_AKP => match id {
                        key_label::PUB => {
                            key.pub_key = Some(
                                cbor_as_bytes(v)
                                    .ok_or_else(|| {
                                        CoseError::new("AKP pub must be a byte string!")
                                    })?
                                    .to_vec(),
                            );
                        }
                        key_label::PRIV => {
                            key.priv_key = Some(
                                cbor_as_bytes(v)
                                    .ok_or_else(|| {
                                        CoseError::new("AKP priv must be a byte string!")
                                    })?
                                    .to_vec(),
                            );
                        }
                        _ => key.additional.push((k.clone(), v.clone())),
                    },
                    KEY_TYPE_SYMMETRIC => match id {
                        key_label::K => {
                            key.k = Some(
                                cbor_as_bytes(v)
                                    .ok_or_else(|| {
                                        CoseError::new(
                                            "Symmetric key value k must be a byte string!",
                                        )
                                    })?
                                    .to_vec(),
                            );
                        }
                        _ => key.additional.push((k.clone(), v.clone())),
                    },
                    KEY_TYPE_RSA => match id {
                        key_label::N => key.n = Some(parse_rsa_int(v, "modulus n")?),
                        key_label::E => key.e = Some(parse_rsa_int(v, "public exponent e")?),
                        key_label::RSA_D => key.d = Some(parse_rsa_int(v, "private exponent d")?),
                        key_label::P => key.p = Some(parse_rsa_int(v, "prime factor p")?),
                        key_label::Q => key.q = Some(parse_rsa_int(v, "prime factor q")?),
                        key_label::DP => key.dp = Some(parse_rsa_int(v, "CRT exponent dP")?),
                        key_label::DQ => key.dq = Some(parse_rsa_int(v, "CRT exponent dQ")?),
                        key_label::Q_INV => {
                            key.q_inv = Some(parse_rsa_int(v, "CRT coefficient qInv")?);
                        }
                        key_label::OTHER => {
                            parse_other_primes(v)?;
                            key.other = Some(v.clone());
                        }
                        _ => key.additional.push((k.clone(), v.clone())),
                    },
                    _ => match id {
                        key_label::CURVE => {
                            key.curve_id = Some(cbor_as_i64(v).ok_or_else(|| {
                                CoseError::new("The curve of a COSE key must be an integer!")
                            })?);
                        }
                        key_label::X => {
                            key.x = Some(
                                cbor_as_bytes(v)
                                    .ok_or_else(|| {
                                        CoseError::new("The x coordinate must be a byte string!")
                                    })?
                                    .to_vec(),
                            );
                        }
                        key_label::Y => {
                            y_raw = Some(v.clone());
                        }
                        key_label::D => {
                            key.d = Some(
                                cbor_as_bytes(v)
                                    .ok_or_else(|| {
                                        CoseError::new(
                                            "The private scalar d must be a byte string!",
                                        )
                                    })?
                                    .to_vec(),
                            );
                        }
                        _ => key.additional.push((k.clone(), v.clone())),
                    },
                },
            }
        }

        if key_type == KEY_TYPE_SYMMETRIC && key.k.is_none() {
            return Err(CoseError::new(
                "A COSE key of key type Symmetric must carry its key value [RFC 9053, Section 7.3]!",
            ));
        }
        if key_type == KEY_TYPE_RSA && (key.n.is_none() || key.e.is_none()) {
            return Err(CoseError::new(
                "A COSE key of key type RSA must carry its modulus n and public exponent e [RFC 8230, Section 4]!",
            ));
        }

        // Resolve y (byte string or compressed boolean parity bit)
        if let Some(yv) = y_raw {
            match yv {
                CborValue::Bytes(b) => key.y = Some(b),
                CborValue::Bool(odd_y) => {
                    let curve = key.curve().ok_or_else(|| {
                        CoseError::new(
                            "The y coordinate is a sign bit, which requires a known curve!",
                        )
                    })?;
                    let x = key.x.as_deref().ok_or_else(|| {
                        CoseError::new(
                            "The y coordinate is a sign bit, which requires the x coordinate!",
                        )
                    })?;
                    key.y = Some(ec2_decompress_y(curve, x, odd_y)?);
                }
                _ => {
                    return Err(CoseError::new(
                        "The y coordinate of a COSE key must be a byte string or boolean sign bit!",
                    ));
                }
            }
        }

        key.validate_key_ops()?;
        Ok(key)
    }

    /// Curve of this key, if registered.
    pub fn curve(&self) -> Option<CoseCurve> {
        self.curve_id.and_then(CoseCurve::from_id)
    }

    /// Whether this key holds secret material (`d`, `priv`, or `k`).
    pub fn is_private(&self) -> bool {
        self.d.is_some() || self.priv_key.is_some() || self.k.is_some()
    }

    /// Return a copy of this key with its private material stripped.
    pub fn public_key(&self) -> Result<Self> {
        if self.key_type == KEY_TYPE_SYMMETRIC {
            return Err(CoseError::new(
                "A COSE key of key type Symmetric has no public half [RFC 9053, Section 7.3]!",
            ));
        }
        let mut pub_k = self.clone();
        if let Some(CborValue::Array(items)) = &pub_k.key_operations {
            if self.has_agreement_curve()
                && items
                    .iter()
                    .all(|op| matches!(cbor_as_i64(op), Some(7 | 8)))
            {
                pub_k.key_operations = Some(CborValue::Array(Vec::new()));
            }
        }
        pub_k.d = None;
        pub_k.priv_key = None;
        pub_k.p = None;
        pub_k.q = None;
        pub_k.dp = None;
        pub_k.dq = None;
        pub_k.q_inv = None;
        pub_k.other = None;
        pub_k.validate_key_ops()?;
        Ok(pub_k)
    }

    /// Return a copy of this key carrying the given algorithm.
    pub fn with_algorithm(&self, algorithm: CoseAlgorithm) -> Self {
        let mut copy = self.clone();
        copy.algorithm = Some(algorithm);
        copy
    }

    /// Whether `key_ops` allows `operation`.
    pub fn allows_operation(&self, operation: CoseKeyOperation) -> bool {
        match &self.key_operations {
            None => true,
            Some(CborValue::Array(items)) => items
                .iter()
                .any(|item| cbor_as_i64(item) == Some(operation.id())),
            _ => false,
        }
    }

    /// Require that `key_ops` allows at least one of `operations`.
    pub fn require_operation(&self, operations: &[CoseKeyOperation]) -> Result<()> {
        if operations.iter().any(|&op| self.allows_operation(op)) {
            Ok(())
        } else {
            Err(CoseError::new(
                "COSE key_ops does not permit the requested operation!",
            ))
        }
    }

    /// Enforce key type, curve, and algorithm compatibility.
    pub fn require_algorithm(&self, algorithm: CoseAlgorithm) -> Result<()> {
        if let Some(key_alg) = self.algorithm {
            if key_alg != algorithm {
                return Err(CoseError::new(format!(
                    "Requested '{}', but the key names '{}'!",
                    algorithm.name(),
                    key_alg.name()
                )));
            }
        }

        if algorithm.is_signing() {
            match algorithm.family() {
                AlgorithmFamily::RsaPss | AlgorithmFamily::RsaPkcs1 => {
                    if self.key_type != KEY_TYPE_RSA {
                        return Err(CoseError::new(format!(
                            "The COSE algorithm '{}' needs an RSA key!",
                            algorithm.name()
                        )));
                    }
                    return Ok(());
                }
                AlgorithmFamily::Mldsa | AlgorithmFamily::Composite => {
                    if self.key_type != KEY_TYPE_AKP || self.algorithm.is_none() {
                        return Err(CoseError::new(
                            "A signature with an algorithm key pair needs an AKP key with an algorithm!",
                        ));
                    }
                    return Ok(());
                }
                AlgorithmFamily::Ecdsa | AlgorithmFamily::Eddsa => {
                    if self.key_type == KEY_TYPE_RSA {
                        return Err(CoseError::new(format!(
                            "The COSE algorithm '{}' cannot use an RSA key!",
                            algorithm.name()
                        )));
                    }
                    let curve = self.require_curve()?;
                    let expected_kty = if algorithm.family() == AlgorithmFamily::Ecdsa {
                        KEY_TYPE_EC2
                    } else {
                        KEY_TYPE_OKP
                    };
                    if curve.key_type() != self.key_type || self.key_type != expected_kty {
                        return Err(CoseError::new(format!(
                            "The key type does not match '{}' and '{}'!",
                            algorithm.name(),
                            curve.name()
                        )));
                    }
                    if algorithm.family() == AlgorithmFamily::Eddsa && !curve.is_eddsa() {
                        return Err(CoseError::new(format!(
                            "'{}' is not an EdDSA signature curve!",
                            curve.name()
                        )));
                    }
                    resolve_curve(algorithm, Some(curve))?;
                    return Ok(());
                }
                _ => {}
            }
        } else if matches!(
            algorithm.family(),
            AlgorithmFamily::EcdhDirect | AlgorithmFamily::EcdhKeyWrap
        ) {
            let curve = self.require_curve()?;
            if curve.key_type() != self.key_type || !curve.is_ecdh() {
                return Err(CoseError::new("ECDH requires a compatible EC2 or OKP key!"));
            }
            return Ok(());
        } else if self.key_type != KEY_TYPE_SYMMETRIC || algorithm.family() == AlgorithmFamily::Hash
        {
            return Err(CoseError::new(format!(
                "Incompatible key type for '{}'!",
                algorithm.name()
            )));
        }
        Ok(())
    }

    pub fn require_curve(&self) -> Result<CoseCurve> {
        if self.key_type != KEY_TYPE_EC2 && self.key_type != KEY_TYPE_OKP {
            return Err(CoseError::new(format!(
                "A COSE key of key type {} has no elliptic curve!",
                self.key_type
            )));
        }
        self.curve().ok_or_else(|| match self.curve_id {
            None => CoseError::new("This COSE key does not name an elliptic curve!"),
            Some(id) => CoseError::new(format!(
                "The elliptic curve {id} of this COSE key is not registered!"
            )),
        })
    }

    /// Public key bytes: `0x04 || x || y` for EC2, `x` for OKP, `pub` for AKP.
    pub fn public_key_bytes(&self) -> Result<Vec<u8>> {
        if self.key_type == KEY_TYPE_SYMMETRIC {
            return Err(CoseError::new("A symmetric COSE key has no public key!"));
        }
        if self.key_type == KEY_TYPE_RSA {
            return Err(CoseError::new(
                "RSA public keys use modulus n and exponent e!",
            ));
        }
        if self.key_type == KEY_TYPE_AKP {
            return self
                .pub_key
                .clone()
                .ok_or_else(|| CoseError::new("This AKP COSE key carries no public key!"));
        }

        let curve = self.require_curve()?;
        let field_size = curve.field_size();
        let x = self.x.as_deref().ok_or_else(|| {
            CoseError::new(format!(
                "A COSE key on '{}' needs its public key!",
                curve.name()
            ))
        })?;

        if self.key_type == KEY_TYPE_OKP {
            if x.len() != field_size {
                return Err(CoseError::new(format!(
                    "The public key on '{}' must be {field_size} bytes long, got {}!",
                    curve.name(),
                    x.len()
                )));
            }
            return Ok(x.to_vec());
        }

        let y = self.y.as_deref().ok_or_else(|| {
            CoseError::new(format!(
                "A COSE key on '{}' needs both x and y coordinates!",
                curve.name()
            ))
        })?;
        if x.len() != field_size || y.len() != field_size {
            return Err(CoseError::new(format!(
                "Coordinates on '{}' must be {field_size} bytes wide, got {} and {}!",
                curve.name(),
                x.len(),
                y.len()
            )));
        }
        let mut uncompressed = Vec::with_capacity(1 + 2 * field_size);
        uncompressed.push(0x04);
        uncompressed.extend_from_slice(x);
        uncompressed.extend_from_slice(y);
        if !ec2_is_on_curve(curve, &uncompressed) {
            return Err(CoseError::new(format!(
                "The public key does not lie on '{}'!",
                curve.name()
            )));
        }
        Ok(uncompressed)
    }

    /// Private key bytes: `k` for Symmetric, `priv` for AKP, `d` for EC2/OKP.
    pub fn private_key_bytes(&self) -> Result<Vec<u8>> {
        if self.key_type == KEY_TYPE_SYMMETRIC {
            return self
                .k
                .clone()
                .ok_or_else(|| CoseError::new("This symmetric COSE key carries no key value!"));
        }
        if self.key_type == KEY_TYPE_RSA {
            return Err(CoseError::new(
                "RSA private keys use rsa_private_key() rather than private_key_bytes()!",
            ));
        }
        if self.key_type == KEY_TYPE_AKP {
            let priv_bytes = self.priv_key.as_deref().ok_or_else(|| {
                CoseError::new("This AKP COSE key carries no private key material!")
            })?;
            let expected = match self.algorithm.and_then(CoseAlgorithm::akp_sizes) {
                Some((_, p)) => p,
                None => MLDSA_SEED_SIZE,
            };
            if priv_bytes.len() != expected {
                return Err(CoseError::new(format!(
                    "The AKP private key must be {expected} bytes long, got {}!",
                    priv_bytes.len()
                )));
            }
            if let Some(alg) = self.algorithm {
                if alg.family() == AlgorithmFamily::Composite {
                    if let Some(pub_bytes) = &self.pub_key {
                        if akp_public_key_for(alg, priv_bytes)? != *pub_bytes {
                            return Err(CoseError::new(
                                "The private key of this composite COSE key does not match its public key!",
                            ));
                        }
                    }
                }
            }
            return Ok(priv_bytes.to_vec());
        }

        let curve = self.require_curve()?;
        let order_size = curve.order_size();
        let d = self
            .d
            .as_deref()
            .ok_or_else(|| CoseError::new("This COSE key carries no private key material!"))?;
        if d.len() != order_size {
            return Err(CoseError::new(format!(
                "The private key on '{}' must be {order_size} bytes wide, got {}!",
                curve.name(),
                d.len()
            )));
        }
        if self.key_type == KEY_TYPE_EC2 && d.iter().all(|&b| b == 0) {
            return Err(CoseError::new(format!(
                "The private key is zero for '{}'!",
                curve.name()
            )));
        }
        Ok(d.to_vec())
    }

    /// Assemble an [`RsaPrivateKey`] from an RSA COSE key.
    pub fn rsa_private_key(&self) -> Result<RsaPrivateKey> {
        if self.key_type != KEY_TYPE_RSA {
            return Err(CoseError::new("Not an RSA COSE key!"));
        }
        let other = match &self.other {
            Some(v) => parse_other_primes(v)?,
            None => Vec::new(),
        };
        Ok(RsaPrivateKey {
            n: self
                .n
                .clone()
                .ok_or_else(|| CoseError::new("Missing RSA modulus n!"))?,
            e: self
                .e
                .clone()
                .ok_or_else(|| CoseError::new("Missing RSA public exponent e!"))?,
            d: self
                .d
                .clone()
                .ok_or_else(|| CoseError::new("Missing RSA private exponent d!"))?,
            p: self
                .p
                .clone()
                .ok_or_else(|| CoseError::new("Missing RSA prime factor p!"))?,
            q: self
                .q
                .clone()
                .ok_or_else(|| CoseError::new("Missing RSA prime factor q!"))?,
            dp: self
                .dp
                .clone()
                .ok_or_else(|| CoseError::new("Missing RSA CRT exponent dP!"))?,
            dq: self
                .dq
                .clone()
                .ok_or_else(|| CoseError::new("Missing RSA CRT exponent dQ!"))?,
            q_inv: self
                .q_inv
                .clone()
                .ok_or_else(|| CoseError::new("Missing RSA CRT coefficient qInv!"))?,
            other,
        })
    }

    /// Assemble an [`RsaPublicKey`] from an RSA COSE key.
    pub fn rsa_public_key(&self) -> Result<RsaPublicKey> {
        if self.key_type != KEY_TYPE_RSA {
            return Err(CoseError::new("Not an RSA COSE key!"));
        }
        Ok(RsaPublicKey {
            n: self
                .n
                .clone()
                .ok_or_else(|| CoseError::new("Missing RSA modulus n!"))?,
            e: self
                .e
                .clone()
                .ok_or_else(|| CoseError::new("Missing RSA public exponent e!"))?,
        })
    }

    /// Validate key usage & algorithm for signing, returning owned signing key material.
    pub fn check_signing_key(&self, algorithm: CoseAlgorithm) -> Result<OwnedSigningMaterial> {
        self.require_operation(&[CoseKeyOperation::Sign])?;
        if !algorithm.is_signing() {
            return Err(CoseError::new(format!(
                "'{}' is not a signature algorithm!",
                algorithm.name()
            )));
        }
        self.require_algorithm(algorithm)?;
        if self.key_type == KEY_TYPE_RSA {
            Ok(OwnedSigningMaterial::Rsa(self.rsa_private_key()?))
        } else {
            Ok(OwnedSigningMaterial::Bytes(self.private_key_bytes()?))
        }
    }

    /// Validate key usage & algorithm for verification, returning owned verification key material.
    pub fn check_verification_key(
        &self,
        algorithm: CoseAlgorithm,
    ) -> Result<OwnedVerificationMaterial> {
        self.require_operation(&[CoseKeyOperation::Verify])?;
        if !algorithm.is_signing() {
            return Err(CoseError::new(format!(
                "'{}' is not a signature algorithm!",
                algorithm.name()
            )));
        }
        self.require_algorithm(algorithm)?;
        if self.key_type == KEY_TYPE_RSA {
            Ok(OwnedVerificationMaterial::Rsa(self.rsa_public_key()?))
        } else {
            Ok(OwnedVerificationMaterial::Bytes(self.public_key_bytes()?))
        }
    }

    /// Convert to a CBOR map in canonical label order (`1, 2, 3, 4, -1, -2, ...`).
    pub fn to_cbor(&self) -> CborValue {
        let mut entries = vec![(
            CborValue::Int(BigInt::from_i64(key_label::KEY_TYPE)),
            CborValue::Int(BigInt::from_i64(self.key_type)),
        )];

        if let Some(kid) = &self.key_identifier {
            entries.push((
                CborValue::Int(BigInt::from_i64(key_label::KEY_IDENTIFIER)),
                CborValue::Bytes(kid.clone()),
            ));
        }
        if let Some(alg) = self.algorithm {
            entries.push((
                CborValue::Int(BigInt::from_i64(key_label::ALGORITHM)),
                alg.to_cbor(),
            ));
        }
        if let Some(ops) = &self.key_operations {
            entries.push((
                CborValue::Int(BigInt::from_i64(key_label::KEY_OPERATIONS)),
                ops.clone(),
            ));
        }

        match self.key_type {
            KEY_TYPE_AKP => {
                if let Some(p) = &self.pub_key {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::PUB)),
                        CborValue::Bytes(p.clone()),
                    ));
                }
                if let Some(s) = &self.priv_key {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::PRIV)),
                        CborValue::Bytes(s.clone()),
                    ));
                }
            }
            KEY_TYPE_SYMMETRIC => {
                if let Some(k) = &self.k {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::K)),
                        CborValue::Bytes(k.clone()),
                    ));
                }
            }
            KEY_TYPE_RSA => {
                if let Some(v) = &self.n {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::N)),
                        CborValue::Bytes(v.clone()),
                    ));
                }
                if let Some(v) = &self.e {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::E)),
                        CborValue::Bytes(v.clone()),
                    ));
                }
                if let Some(v) = &self.d {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::RSA_D)),
                        CborValue::Bytes(v.clone()),
                    ));
                }
                if let Some(v) = &self.p {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::P)),
                        CborValue::Bytes(v.clone()),
                    ));
                }
                if let Some(v) = &self.q {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::Q)),
                        CborValue::Bytes(v.clone()),
                    ));
                }
                if let Some(v) = &self.dp {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::DP)),
                        CborValue::Bytes(v.clone()),
                    ));
                }
                if let Some(v) = &self.dq {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::DQ)),
                        CborValue::Bytes(v.clone()),
                    ));
                }
                if let Some(v) = &self.q_inv {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::Q_INV)),
                        CborValue::Bytes(v.clone()),
                    ));
                }
                if let Some(v) = &self.other {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::OTHER)),
                        v.clone(),
                    ));
                }
            }
            _ => {
                if let Some(crv) = self.curve_id {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::CURVE)),
                        CborValue::Int(BigInt::from_i64(crv)),
                    ));
                }
                if let Some(x) = &self.x {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::X)),
                        CborValue::Bytes(x.clone()),
                    ));
                }
                if let Some(y) = &self.y {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::Y)),
                        CborValue::Bytes(y.clone()),
                    ));
                }
                if let Some(d) = &self.d {
                    entries.push((
                        CborValue::Int(BigInt::from_i64(key_label::D)),
                        CborValue::Bytes(d.clone()),
                    ));
                }
            }
        }

        entries.extend(self.additional.iter().cloned());
        CborValue::Map(entries)
    }

    /// Encode this key to CBOR bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_preserve(&self.to_cbor())
    }

    /// Deterministic CBOR thumbprint input per RFC 9679 §3 (and RFC 9964 for AKP).
    pub fn thumbprint_input(&self) -> Result<Vec<u8>> {
        let entries =
            match self.key_type {
                KEY_TYPE_EC2 => {
                    let crv = self.curve_id.ok_or_else(|| {
                        CoseError::new("EC2 thumbprint requires curve, x, and y!")
                    })?;
                    let x = self.x.as_ref().ok_or_else(|| {
                        CoseError::new("EC2 thumbprint requires curve, x, and y!")
                    })?;
                    let y = self.y.as_ref().ok_or_else(|| {
                        CoseError::new("EC2 thumbprint requires curve, x, and y!")
                    })?;
                    vec![
                        (
                            CborValue::Int(BigInt::from_i64(key_label::KEY_TYPE)),
                            CborValue::Int(BigInt::from_i64(self.key_type)),
                        ),
                        (
                            CborValue::Int(BigInt::from_i64(key_label::CURVE)),
                            CborValue::Int(BigInt::from_i64(crv)),
                        ),
                        (
                            CborValue::Int(BigInt::from_i64(key_label::X)),
                            CborValue::Bytes(x.clone()),
                        ),
                        (
                            CborValue::Int(BigInt::from_i64(key_label::Y)),
                            CborValue::Bytes(y.clone()),
                        ),
                    ]
                }
                KEY_TYPE_OKP => {
                    let crv = self
                        .curve_id
                        .ok_or_else(|| CoseError::new("OKP thumbprint requires curve and x!"))?;
                    let x = self
                        .x
                        .as_ref()
                        .ok_or_else(|| CoseError::new("OKP thumbprint requires curve and x!"))?;
                    vec![
                        (
                            CborValue::Int(BigInt::from_i64(key_label::KEY_TYPE)),
                            CborValue::Int(BigInt::from_i64(self.key_type)),
                        ),
                        (
                            CborValue::Int(BigInt::from_i64(key_label::CURVE)),
                            CborValue::Int(BigInt::from_i64(crv)),
                        ),
                        (
                            CborValue::Int(BigInt::from_i64(key_label::X)),
                            CborValue::Bytes(x.clone()),
                        ),
                    ]
                }
                KEY_TYPE_AKP => {
                    let alg = self.algorithm.ok_or_else(|| {
                        CoseError::new("AKP thumbprint requires algorithm and pub!")
                    })?;
                    let pub_key = self.pub_key.as_ref().ok_or_else(|| {
                        CoseError::new("AKP thumbprint requires algorithm and pub!")
                    })?;
                    vec![
                        (
                            CborValue::Int(BigInt::from_i64(key_label::KEY_TYPE)),
                            CborValue::Int(BigInt::from_i64(self.key_type)),
                        ),
                        (
                            CborValue::Int(BigInt::from_i64(key_label::ALGORITHM)),
                            alg.to_cbor(),
                        ),
                        (
                            CborValue::Int(BigInt::from_i64(key_label::PUB)),
                            CborValue::Bytes(pub_key.clone()),
                        ),
                    ]
                }
                KEY_TYPE_RSA => {
                    let n = self.n.as_ref().ok_or_else(|| {
                        CoseError::new("RSA thumbprint requires modulus n and public exponent e!")
                    })?;
                    let e = self.e.as_ref().ok_or_else(|| {
                        CoseError::new("RSA thumbprint requires modulus n and public exponent e!")
                    })?;
                    vec![
                        (
                            CborValue::Int(BigInt::from_i64(key_label::KEY_TYPE)),
                            CborValue::Int(BigInt::from_i64(self.key_type)),
                        ),
                        (
                            CborValue::Int(BigInt::from_i64(key_label::N)),
                            CborValue::Bytes(n.clone()),
                        ),
                        (
                            CborValue::Int(BigInt::from_i64(key_label::E)),
                            CborValue::Bytes(e.clone()),
                        ),
                    ]
                }
                KEY_TYPE_SYMMETRIC => {
                    let k = self.k.as_ref().ok_or_else(|| {
                        CoseError::new("Symmetric thumbprint requires key value k!")
                    })?;
                    vec![
                        (
                            CborValue::Int(BigInt::from_i64(key_label::KEY_TYPE)),
                            CborValue::Int(BigInt::from_i64(self.key_type)),
                        ),
                        (
                            CborValue::Int(BigInt::from_i64(key_label::K)),
                            CborValue::Bytes(k.clone()),
                        ),
                    ]
                }
                other => {
                    return Err(CoseError::new(format!(
                        "The thumbprint of a COSE key of key type {other} is not implemented!"
                    )));
                }
            };
        encode_deterministic(&CborValue::Map(entries))
    }

    /// Compute the RFC 9679 COSE Key Thumbprint (defaults to SHA-256).
    pub fn thumbprint(&self, hash: DigestAlgorithm) -> Result<Vec<u8>> {
        let input = self.thumbprint_input()?;
        Ok(digest(hash, &input))
    }

    /// Leading `length` bytes of the RFC 9679 thumbprint, suitable as a `kid`.
    pub fn thumbprint_key_identifier(
        &self,
        length: usize,
        hash: DigestAlgorithm,
    ) -> Result<Vec<u8>> {
        let full = self.thumbprint(hash)?;
        if length == 0 || length > full.len() {
            return Err(CoseError::new(format!(
                "A thumbprint key identifier must be between 1 and {} bytes, got {length}!",
                full.len()
            )));
        }
        Ok(full[..length].to_vec())
    }
}

/// Owned signing key material produced by [`CoseKey::check_signing_key`].
pub enum OwnedSigningMaterial {
    Bytes(Vec<u8>),
    Rsa(RsaPrivateKey),
}

impl OwnedSigningMaterial {
    pub fn as_borrowed(&self) -> crate::algorithm::SigningMaterial<'_> {
        match self {
            Self::Bytes(b) => crate::algorithm::SigningMaterial::Bytes(b),
            Self::Rsa(k) => crate::algorithm::SigningMaterial::Rsa(k),
        }
    }
}

/// Owned verification key material produced by [`CoseKey::check_verification_key`].
pub enum OwnedVerificationMaterial {
    Bytes(Vec<u8>),
    Rsa(RsaPublicKey),
}

impl OwnedVerificationMaterial {
    pub fn as_borrowed(&self) -> crate::algorithm::VerificationMaterial<'_> {
        match self {
            Self::Bytes(b) => crate::algorithm::VerificationMaterial::Bytes(b),
            Self::Rsa(k) => crate::algorithm::VerificationMaterial::Rsa(k),
        }
    }
}
