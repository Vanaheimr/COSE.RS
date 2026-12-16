/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! ECDH key agreement and `COSE_KDF_Context` encoding (RFC 9053 §5.2 & §6.3).

use metrological_cbor::cbor::CborValue;
use metrological_cbor::BigInt;

use crate::cbor_bridge::encode_preserve;
use crate::curve::{CoseCurve, KEY_TYPE_EC2};
use crate::ecdsa::ec2_ecdh_secret;
use crate::eddsa::montgomery_ecdh_secret;
use crate::errors::Result;

/// Party nonce value in `COSE_KDF_Context`: byte string or integer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartyNonce {
    Bytes(Vec<u8>),
    Int(i64),
}

/// PartyU or PartyV information in `COSE_KDF_Context` (RFC 9053 §5.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartyInfo {
    pub identity: Option<Vec<u8>>,
    pub nonce: Option<PartyNonce>,
    pub other: Option<Vec<u8>>,
}

impl PartyInfo {
    pub fn is_empty(&self) -> bool {
        self.identity.is_none() && self.nonce.is_none() && self.other.is_none()
    }

    fn to_cbor(&self) -> CborValue {
        let id = match &self.identity {
            Some(b) => CborValue::Bytes(b.clone()),
            None => CborValue::Null,
        };
        let nonce = match &self.nonce {
            Some(PartyNonce::Bytes(b)) => CborValue::Bytes(b.clone()),
            Some(PartyNonce::Int(n)) => CborValue::Int(BigInt::from_i64(*n)),
            None => CborValue::Null,
        };
        let other = match &self.other {
            Some(b) => CborValue::Bytes(b.clone()),
            None => CborValue::Null,
        };
        CborValue::Array(vec![id, nonce, other])
    }
}

/// Inputs to `COSE_KDF_Context` (RFC 9053 §5.2).
#[derive(Debug, Clone)]
pub struct KdfContextParts<'a> {
    /// Target algorithm ID (content algorithm for direct ECDH, or KW algorithm for ECDH+KW).
    pub algorithm_id: i64,
    /// Derived key length in **bytes** (encoded in bits in `SuppPubInfo`).
    pub key_length: usize,
    /// Serialized protected bucket of the recipient structure.
    pub protected_bytes: &'a [u8],
    pub party_u: Option<&'a PartyInfo>,
    pub party_v: Option<&'a PartyInfo>,
}

/// Encode a `COSE_KDF_Context` CBOR structure (RFC 9053 §5.2).
pub fn kdf_context(parts: &KdfContextParts<'_>) -> Result<Vec<u8>> {
    let default_party = PartyInfo::default();
    let party_u = parts.party_u.unwrap_or(&default_party);
    let party_v = parts.party_v.unwrap_or(&default_party);

    let val = CborValue::Array(vec![
        CborValue::Int(BigInt::from_i64(parts.algorithm_id)),
        party_u.to_cbor(),
        party_v.to_cbor(),
        CborValue::Array(vec![
            CborValue::Int(BigInt::from_u64((parts.key_length as u64) * 8)),
            CborValue::Bytes(parts.protected_bytes.to_vec()),
        ]),
    ]);
    encode_preserve(&val)
}

/// Compute raw ECDH shared secret on any EC2 curve or X25519/X448.
pub fn ecdh_shared_secret(
    curve: CoseCurve,
    private_key: &[u8],
    public_key: &[u8],
) -> Result<Vec<u8>> {
    if curve.key_type() == KEY_TYPE_EC2 {
        ec2_ecdh_secret(curve, private_key, public_key)
    } else {
        montgomery_ecdh_secret(curve, private_key, public_key)
    }
}
