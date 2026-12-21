/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! `COSE_Mac` (RFC 9052 §6.1, CBOR tag 97): recipient-enveloped HMAC messages.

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
use crate::recipient::{parse_recipients, require_recipients_compatible, CoseRecipient};
use crate::x509::X509Certificate;

/// CBOR tag for `COSE_Mac` (RFC 9052 §2).
pub const COSE_MAC_TAG: u64 = 97;
/// Context string for `COSE_Mac` `MAC_structure` (RFC 9052 §6.3).
pub const MAC_CONTEXT: &str = "MAC";

/// Options for creating a `COSE_Mac`.
#[derive(Debug, Clone)]
pub struct MacOptions<'a> {
    pub external_aad: Option<&'a [u8]>,
    pub detach_payload: bool,
    pub canonicalize_payload: bool,
    pub tagged: bool,
}

impl Default for MacOptions<'_> {
    fn default() -> Self {
        Self {
            external_aad: None,
            detach_payload: false,
            canonicalize_payload: true,
            tagged: true,
        }
    }
}

/// Options for verifying a `COSE_Mac`.
#[derive(Debug, Clone, Default)]
pub struct MacVerifyOptions<'a> {
    pub external_aad: Option<&'a [u8]>,
    pub detached_payload: Option<&'a [u8]>,
    pub expected_algorithm: Option<CoseAlgorithm>,
    pub also_understood: Vec<CborValue>,
    pub recipient_certificate: Option<&'a X509Certificate>,
}

/// A `COSE_Mac` message (RFC 9052 §6.1).
#[derive(Debug, Clone, PartialEq)]
pub struct CoseMac {
    pub protected_header_bytes: Vec<u8>,
    pub protected_header: CoseHeaders,
    pub unprotected_header: CoseHeaders,
    pub payload: Option<Vec<u8>>,
    pub tag: Vec<u8>,
    pub recipients: Vec<CoseRecipient>,
    pub is_tagged: bool,
}

impl CoseMac {
    pub fn new(
        protected_header_bytes: Vec<u8>,
        unprotected_header: Option<CoseHeaders>,
        payload: Option<Vec<u8>>,
        tag: Vec<u8>,
        recipients: Vec<CoseRecipient>,
        is_tagged: bool,
    ) -> Result<Self> {
        if recipients.is_empty() {
            return Err(CoseError::new(
                "A COSE_Mac message must carry at least one recipient!",
            ));
        }
        let protected_header = CoseHeaders::parse_protected(&protected_header_bytes)?;
        Ok(Self {
            protected_header_bytes,
            protected_header,
            unprotected_header: unprotected_header.unwrap_or_else(CoseHeaders::empty),
            payload,
            tag,
            recipients,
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

    pub fn to_be_maced_bytes(
        protected_header_bytes: &[u8],
        payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let structure = CborValue::Array(vec![
            CborValue::Text(MAC_CONTEXT.to_string()),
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
            "this COSE_Mac message",
        )
        .map_err(CoseError::new)?;
        Self::to_be_maced_bytes(&self.protected_header_bytes, payload, external_aad)
    }

    pub fn create(
        payload: &[u8],
        content_key: &CoseKey,
        recipients: Vec<CoseRecipient>,
        options: &MacOptions<'_>,
    ) -> Result<Self> {
        let alg = content_key.algorithm.ok_or_else(|| {
            CoseError::new("A COSE_Mac message needs a MAC algorithm on its content key!")
        })?;
        if alg.family() != AlgorithmFamily::Hmac {
            return Err(CoseError::new(format!(
                "The COSE algorithm '{}' is not a MAC algorithm!",
                alg.name()
            )));
        }
        if content_key.key_type != KEY_TYPE_SYMMETRIC {
            return Err(CoseError::new(format!(
                "A COSE_Mac message needs a Symmetric content key, got key type {}!",
                content_key.key_type
            )));
        }
        content_key.require_algorithm(alg)?;
        content_key.require_operation(&[CoseKeyOperation::MacCreate])?;
        require_recipients_compatible(&recipients, "A COSE_Mac message")?;

        let protected =
            CoseHeaders::new(vec![(int_label(header_label::ALGORITHM), alg.to_cbor())])?;
        let protected_bytes = protected.to_protected_bytes()?;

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
        let tag = mac_with(alg, &tbs, &content_key.private_key_bytes()?)?;

        Self::new(
            protected_bytes,
            None,
            if options.detach_payload {
                None
            } else {
                Some(authenticated)
            },
            tag,
            recipients,
            options.tagged,
        )
    }

    pub fn verify(&self, key: &CoseKey, options: &MacVerifyOptions<'_>) -> Verification {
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
            options.expected_algorithm,
            "This COSE_Mac message",
        ) {
            Ok(a) => a,
            Err(r) => return Verification::not_verified(r),
        };
        if alg.family() != AlgorithmFamily::Hmac {
            return Verification::not_verified(format!(
                "The COSE algorithm '{}' is not a MAC algorithm!",
                alg.name()
            ));
        }
        let payload = match resolve_payload(
            self.payload.as_deref(),
            options.detached_payload,
            "this COSE_Mac message",
        ) {
            Ok(p) => p,
            Err(r) => return Verification::not_verified(r),
        };
        let to_be_maced = match Self::to_be_maced_bytes(
            &self.protected_header_bytes,
            payload,
            options.external_aad,
        ) {
            Ok(b) => b,
            Err(e) => return Verification::not_verified(e.message()),
        };

        let mut tried = 0usize;
        for recipient in &self.recipients {
            if let Some(cert) = options.recipient_certificate {
                if !recipient.is_for(cert) {
                    continue;
                }
            }
            let Some(content_key) = recipient.content_key(key, Some(alg)) else {
                continue;
            };
            tried += 1;
            if verify_mac_with(alg, &to_be_maced, &self.tag, &content_key).unwrap_or(false) {
                return Verification::verified();
            }
        }

        if tried == 0 {
            Verification::not_verified(
                "None of the recipients of this COSE_Mac message yielded a content key for the given key!",
            )
        } else {
            Verification::not_verified(
                "A recipient yielded a content key, and the authentication tag is not valid under it!",
            )
        }
    }

    pub fn parse_bytes(input: &[u8]) -> Result<Self> {
        Self::parse_bytes_with_limits(input, &CoseParseLimits::DEFAULT)
    }

    pub fn parse_bytes_with_limits(input: &[u8], limits: &CoseParseLimits) -> Result<Self> {
        let val = decode_lenient(input, limits)?;
        Self::parse_checked(&val, limits)
    }

    pub fn parse_cbor(value: &CborValue, limits: &CoseParseLimits) -> Result<Self> {
        limits.check_cbor_limits(value)?;
        Self::parse_checked(value, limits)
    }

    fn parse_checked(value: &CborValue, limits: &CoseParseLimits) -> Result<Self> {
        let (is_tagged, message) = match value {
            CborValue::Tag(tag, inner) => {
                if *tag != COSE_MAC_TAG {
                    return Err(CoseError::new(format!(
                        "A COSE_Mac message must be tagged with CBOR tag {COSE_MAC_TAG}, got {tag}!"
                    )));
                }
                (true, inner.as_ref())
            }
            other => (false, other),
        };
        let CborValue::Array(items) = message else {
            return Err(CoseError::new(format!(
                "A COSE_Mac message must be a CBOR array, got {}!",
                cbor_type_name(message)
            )));
        };
        if items.len() != 5 {
            return Err(CoseError::new(format!(
                "A COSE_Mac message must have 5 elements, got {}!",
                items.len()
            )));
        }
        let protected_bytes = cbor_as_bytes(&items[0]).ok_or_else(|| {
            CoseError::new("The protected header bucket of COSE_Mac must be a byte string!")
        })?;
        let unprotected = CoseHeaders::parse(&items[1])?;
        let payload = match &items[2] {
            CborValue::Null => None,
            CborValue::Bytes(b) => Some(b.clone()),
            _ => {
                return Err(CoseError::new(
                    "The payload of COSE_Mac must be a byte string or null!",
                ));
            }
        };
        let tag_bytes = cbor_as_bytes(&items[3]).ok_or_else(|| {
            CoseError::new("The authentication tag of COSE_Mac must be a byte string!")
        })?;
        let CborValue::Array(rec_items) = &items[4] else {
            return Err(CoseError::new(
                "A COSE_Mac message must carry a non-empty array of recipients!",
            ));
        };
        if rec_items.is_empty() {
            return Err(CoseError::new(
                "A COSE_Mac message must carry a non-empty array of recipients!",
            ));
        }
        let recipients = parse_recipients(rec_items, limits)?;
        Self::new(
            protected_bytes.to_vec(),
            Some(unprotected),
            payload,
            tag_bytes.to_vec(),
            recipients,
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
            CborValue::Array(self.recipients.iter().map(CoseRecipient::to_cbor).collect()),
        ]);
        if self.is_tagged {
            CborValue::Tag(COSE_MAC_TAG, Box::new(arr))
        } else {
            arr
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_preserve(&self.to_cbor())
    }
}
