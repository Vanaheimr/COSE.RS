/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! `COSE_Mac0` (RFC 9052 §6.2, CBOR tag 17): symmetric HMAC-authenticated messages.

use metrological_cbor::cbor::CborValue;

use crate::algorithm::{mac_with, verify_mac_with, AlgorithmFamily, CoseAlgorithm};
use crate::cbor_bridge::{
    canonicalize_payload, cbor_as_bytes, cbor_type_name, decode_lenient, encode_preserve,
    CoseParseLimits,
};
use crate::curve::KEY_TYPE_SYMMETRIC;
use crate::errors::{CoseError, Result, Verification};
use crate::headers::{
    resolve_algorithm, resolve_payload, verify_critical_header_parameters, CoseHeaders,
};
use crate::key::{CoseKey, CoseKeyOperation};
use crate::labels::{header_label, int_label};

/// CBOR tag for `COSE_Mac0` (RFC 9052 §2).
pub const COSE_MAC0_TAG: u64 = 17;
/// Context string for `COSE_Mac0` `MAC_structure` (RFC 9052 §6.3).
pub const MAC0_CONTEXT: &str = "MAC0";

/// Options for creating a `COSE_Mac0`.
#[derive(Debug, Clone)]
pub struct Mac0Options<'a> {
    pub key_identifier: Option<Option<&'a [u8]>>,
    pub external_aad: Option<&'a [u8]>,
    pub detach_payload: bool,
    pub canonicalize_payload: bool,
    pub tagged: bool,
}

impl Default for Mac0Options<'_> {
    fn default() -> Self {
        Self {
            key_identifier: None,
            external_aad: None,
            detach_payload: false,
            canonicalize_payload: true,
            tagged: true,
        }
    }
}

/// Options for verifying a `COSE_Mac0`.
#[derive(Debug, Clone, Default)]
pub struct Mac0VerifyOptions<'a> {
    pub external_aad: Option<&'a [u8]>,
    pub detached_payload: Option<&'a [u8]>,
    pub expected_algorithm: Option<CoseAlgorithm>,
    pub also_understood: Vec<CborValue>,
}

/// A `COSE_Mac0` message (RFC 9052 §6.2).
#[derive(Debug, Clone, PartialEq)]
pub struct CoseMac0 {
    pub protected_header_bytes: Vec<u8>,
    pub protected_header: CoseHeaders,
    pub unprotected_header: CoseHeaders,
    pub payload: Option<Vec<u8>>,
    pub tag: Vec<u8>,
    pub is_tagged: bool,
}

impl CoseMac0 {
    pub fn new(
        protected_header_bytes: Vec<u8>,
        unprotected_header: Option<CoseHeaders>,
        payload: Option<Vec<u8>>,
        tag: Vec<u8>,
        is_tagged: bool,
    ) -> Result<Self> {
        let protected_header = CoseHeaders::parse_protected(&protected_header_bytes)?;
        Ok(Self {
            protected_header_bytes,
            protected_header,
            unprotected_header: unprotected_header.unwrap_or_else(CoseHeaders::empty),
            payload,
            tag,
            is_tagged,
        })
    }

    pub fn is_detached(&self) -> bool {
        self.payload.is_none()
    }

    pub fn algorithm(&self) -> Option<CoseAlgorithm> {
        self.protected_header
            .algorithm()
            .or_else(|| self.unprotected_header.algorithm())
    }

    pub fn key_identifier(&self) -> Option<&[u8]> {
        self.protected_header
            .key_identifier()
            .or_else(|| self.unprotected_header.key_identifier())
    }

    pub fn to_be_maced_bytes(
        protected_header_bytes: &[u8],
        payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let structure = CborValue::Array(vec![
            CborValue::Text(MAC0_CONTEXT.to_string()),
            CborValue::Bytes(protected_header_bytes.to_vec()),
            CborValue::Bytes(external_aad.unwrap_or(&[]).to_vec()),
            CborValue::Bytes(payload.to_vec()),
        ]);
        encode_preserve(&structure)
    }

    pub fn to_be_maced(
        &self,
        external_aad: Option<&[u8]>,
        detached_payload: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let payload = resolve_payload(
            self.payload.as_deref(),
            detached_payload,
            "this COSE_Mac0 message",
        )
        .map_err(CoseError::new)?;
        Self::to_be_maced_bytes(&self.protected_header_bytes, payload, external_aad)
    }

    pub fn create(payload: &[u8], key: &CoseKey, options: &Mac0Options<'_>) -> Result<Self> {
        let alg = require_mac_algorithm(key)?;
        let kid: Option<&[u8]> = match options.key_identifier {
            None => key.key_identifier.as_deref(),
            Some(explicit) => explicit,
        };
        let protected =
            CoseHeaders::new(vec![(int_label(header_label::ALGORITHM), alg.to_cbor())])?;
        let unprotected = match kid {
            Some(k) => Some(CoseHeaders::new(vec![(
                int_label(header_label::KEY_IDENTIFIER),
                CborValue::Bytes(k.to_vec()),
            )])?),
            None => None,
        };
        Self::create_with_headers(payload, key, &protected, unprotected.as_ref(), options)
    }

    pub fn create_with_headers(
        payload: &[u8],
        key: &CoseKey,
        protected_header: &CoseHeaders,
        unprotected_header: Option<&CoseHeaders>,
        options: &Mac0Options<'_>,
    ) -> Result<Self> {
        let alg = match protected_header.algorithm() {
            Some(a) => a,
            None => require_mac_algorithm(key)?,
        };
        if !protected_header.permits_algorithm(alg)
            || unprotected_header.is_some_and(|u| !u.permits_algorithm(alg))
        {
            return Err(CoseError::new("Conflicting or unsupported alg header!"));
        }
        require_symmetric_mac(key, alg)?;

        let protected_bytes = protected_header.to_protected_bytes()?;
        let authenticated = if options.canonicalize_payload {
            canonicalize_payload(payload)
        } else {
            payload.to_vec()
        };
        if options.detach_payload && authenticated != payload {
            return Err(CoseError::new(
                "Detached payload differs from its canonical CBOR encoding!",
            ));
        }

        let tbs = Self::to_be_maced_bytes(&protected_bytes, &authenticated, options.external_aad)?;
        let tag = mac_with(alg, &tbs, &key.private_key_bytes()?)?;

        Self::new(
            protected_bytes,
            unprotected_header.cloned(),
            if options.detach_payload {
                None
            } else {
                Some(authenticated)
            },
            tag,
            options.tagged,
        )
    }

    pub fn verify(&self, key: &CoseKey, options: &Mac0VerifyOptions<'_>) -> Verification {
        let crit = verify_critical_header_parameters(
            &self.protected_header,
            &self.unprotected_header,
            &options.also_understood,
        );
        if !crit.is_verified() {
            return crit;
        }
        let alg = match resolve_algorithm(
            &self.protected_header,
            &self.unprotected_header,
            options.expected_algorithm.or(key.algorithm),
            "This COSE_Mac0 message",
        ) {
            Ok(a) => a,
            Err(r) => return Verification::not_verified(r),
        };
        let payload = match resolve_payload(
            self.payload.as_deref(),
            options.detached_payload,
            "this COSE_Mac0 message",
        ) {
            Ok(p) => p,
            Err(r) => return Verification::not_verified(r),
        };
        if alg.family() != AlgorithmFamily::Hmac {
            return Verification::not_verified(format!(
                "The COSE algorithm '{}' is not a MAC algorithm!",
                alg.name()
            ));
        }
        if key.key_type != KEY_TYPE_SYMMETRIC {
            return Verification::not_verified(format!(
                "A COSE_Mac0 message needs a Symmetric key, got key type {}!",
                key.key_type
            ));
        }
        if let Err(e) = key
            .require_algorithm(alg)
            .and_then(|()| key.require_operation(&[CoseKeyOperation::MacVerify]))
        {
            return Verification::not_verified(e.message());
        }
        let key_bytes = match key.private_key_bytes() {
            Ok(b) => b,
            Err(e) => return Verification::not_verified(e.message()),
        };
        let tbs = match Self::to_be_maced_bytes(
            &self.protected_header_bytes,
            payload,
            options.external_aad,
        ) {
            Ok(b) => b,
            Err(e) => return Verification::not_verified(e.message()),
        };
        match verify_mac_with(alg, &tbs, &self.tag, &key_bytes) {
            Ok(true) => Verification::verified(),
            Ok(false) => Verification::not_verified(
                "The authentication tag is not valid for this payload and key!",
            ),
            Err(e) => Verification::not_verified(e.message()),
        }
    }

    pub fn parse_bytes(input: &[u8]) -> Result<Self> {
        Self::parse_bytes_with_limits(input, &CoseParseLimits::DEFAULT)
    }

    pub fn parse_bytes_with_limits(input: &[u8], limits: &CoseParseLimits) -> Result<Self> {
        let val = decode_lenient(input, limits)?;
        Self::parse_checked(&val)
    }

    pub fn parse_cbor(value: &CborValue) -> Result<Self> {
        Self::parse_cbor_with_limits(value, &CoseParseLimits::DEFAULT)
    }

    pub fn parse_cbor_with_limits(value: &CborValue, limits: &CoseParseLimits) -> Result<Self> {
        limits.check_cbor_limits(value)?;
        Self::parse_checked(value)
    }

    fn parse_checked(value: &CborValue) -> Result<Self> {
        let (is_tagged, message) = match value {
            CborValue::Tag(tag, inner) => {
                if *tag != COSE_MAC0_TAG {
                    return Err(CoseError::new(format!(
                        "A COSE_Mac0 message must be tagged with CBOR tag {COSE_MAC0_TAG}, got {tag}!"
                    )));
                }
                (true, inner.as_ref())
            }
            other => (false, other),
        };
        let CborValue::Array(items) = message else {
            return Err(CoseError::new(format!(
                "A COSE_Mac0 message must be a CBOR array, got {}!",
                cbor_type_name(message)
            )));
        };
        if items.len() != 4 {
            return Err(CoseError::new(format!(
                "A COSE_Mac0 message must have 4 elements, got {}!",
                items.len()
            )));
        }
        let protected_bytes = cbor_as_bytes(&items[0]).ok_or_else(|| {
            CoseError::new("The protected header bucket of COSE_Mac0 must be a byte string!")
        })?;
        let unprotected = CoseHeaders::parse(&items[1])?;
        let payload = match &items[2] {
            CborValue::Null => None,
            CborValue::Bytes(b) => Some(b.clone()),
            _ => {
                return Err(CoseError::new(
                    "The payload of COSE_Mac0 must be a byte string or null!",
                ));
            }
        };
        let tag_bytes = cbor_as_bytes(&items[3]).ok_or_else(|| {
            CoseError::new("The authentication tag of COSE_Mac0 must be a byte string!")
        })?;
        Self::new(
            protected_bytes.to_vec(),
            Some(unprotected),
            payload,
            tag_bytes.to_vec(),
            is_tagged,
        )
    }

    pub fn to_cbor(&self) -> CborValue {
        let arr = CborValue::Array(vec![
            CborValue::Bytes(self.protected_header_bytes.clone()),
            self.unprotected_header.to_cbor(),
            match &self.payload {
                Some(p) => CborValue::Bytes(p.clone()),
                None => CborValue::Null,
            },
            CborValue::Bytes(self.tag.clone()),
        ]);
        if self.is_tagged {
            CborValue::Tag(COSE_MAC0_TAG, Box::new(arr))
        } else {
            arr
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_preserve(&self.to_cbor())
    }

    pub fn detach(&self) -> Result<Self> {
        Self::new(
            self.protected_header_bytes.clone(),
            Some(self.unprotected_header.clone()),
            None,
            self.tag.clone(),
            self.is_tagged,
        )
    }
}

fn require_mac_algorithm(key: &CoseKey) -> Result<CoseAlgorithm> {
    let alg = key.algorithm.ok_or_else(|| {
        CoseError::new("A COSE_Mac0 message needs a MAC algorithm on the key or protected header!")
    })?;
    if alg.family() != AlgorithmFamily::Hmac {
        return Err(CoseError::new(format!(
            "The COSE algorithm '{}' is not a MAC algorithm!",
            alg.name()
        )));
    }
    Ok(alg)
}

fn require_symmetric_mac(key: &CoseKey, alg: CoseAlgorithm) -> Result<()> {
    if alg.family() != AlgorithmFamily::Hmac {
        return Err(CoseError::new(format!(
            "The COSE algorithm '{}' is not a MAC algorithm!",
            alg.name()
        )));
    }
    if key.key_type != KEY_TYPE_SYMMETRIC {
        return Err(CoseError::new(format!(
            "A COSE_Mac0 message needs a Symmetric key, got key type {}!",
            key.key_type
        )));
    }
    key.require_algorithm(alg)?;
    key.require_operation(&[CoseKeyOperation::MacCreate])?;
    Ok(())
}
