/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! `COSE_Sign` (RFC 9052 §4.1, CBOR tag 98): multi-signer signed messages.

use std::collections::{BTreeMap, BTreeSet};

use metrological_cbor::cbor::CborValue;

use crate::algorithm::sign_with;
use crate::cbor_bridge::{
    canonicalize_payload, cbor_as_bytes, cbor_type_name, decode_lenient, encode_preserve,
    CoseParseLimits,
};
use crate::curve::KEY_TYPE_SYMMETRIC;
use crate::errors::{CoseError, Result, Verification};
use crate::hash::DigestAlgorithm;
use crate::headers::{
    resolve_algorithm, resolve_payload, verify_critical_header_parameters, CoseHeaders,
};
use crate::key::CoseKey;
use crate::sign1::{verify_signature, Sign1Options, VerifyOptions};
use crate::signature::CoseSignature;

/// CBOR tag for `COSE_Sign` (RFC 9052 §2).
pub const COSE_SIGN_TAG: u64 = 98;
/// Context string for `COSE_Sign` `Sig_structure` (RFC 9052 §4.4).
pub const SIGNATURE_CONTEXT: &str = "Signature";

/// A multi-signer `COSE_Sign` message (RFC 9052 §4.1).
#[derive(Debug, Clone, PartialEq)]
pub struct CoseSign {
    pub protected_header_bytes: Vec<u8>,
    pub protected_header: CoseHeaders,
    pub unprotected_header: CoseHeaders,
    pub payload: Option<Vec<u8>>,
    pub signatures: Vec<CoseSignature>,
    pub is_tagged: bool,
}

impl CoseSign {
    pub fn new(
        protected_header_bytes: Vec<u8>,
        unprotected_header: Option<CoseHeaders>,
        payload: Option<Vec<u8>>,
        signatures: Vec<CoseSignature>,
        is_tagged: bool,
    ) -> Result<Self> {
        if signatures.is_empty() {
            return Err(CoseError::new(
                "A COSE_Sign message must carry at least one signature!",
            ));
        }
        let protected_header = CoseHeaders::parse_protected(&protected_header_bytes)?;
        Ok(Self {
            protected_header_bytes,
            protected_header,
            unprotected_header: unprotected_header.unwrap_or_else(CoseHeaders::empty),
            payload,
            signatures,
            is_tagged,
        })
    }

    pub fn is_detached(&self) -> bool {
        self.payload.is_none()
    }

    /// Encode 5-element `Sig_structure` for `COSE_Sign` (RFC 9052 §4.4).
    pub fn to_be_signed_bytes(
        body_protected: &[u8],
        signature_protected: &[u8],
        payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let structure = CborValue::Array(vec![
            CborValue::Text(SIGNATURE_CONTEXT.to_string()),
            CborValue::Bytes(body_protected.to_vec()),
            CborValue::Bytes(signature_protected.to_vec()),
            CborValue::Bytes(external_aad.unwrap_or(&[]).to_vec()),
            CborValue::Bytes(payload.to_vec()),
        ]);
        encode_preserve(&structure)
    }

    pub fn to_be_signed(
        &self,
        signature: &CoseSignature,
        external_aad: Option<&[u8]>,
        detached_payload: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let payload = resolve_payload(
            self.payload.as_deref(),
            detached_payload,
            "this COSE_Sign message",
        )
        .map_err(CoseError::new)?;
        Self::to_be_signed_bytes(
            &self.protected_header_bytes,
            &signature.protected_header_bytes,
            payload,
            external_aad,
        )
    }

    /// Sign a payload with a first signer.
    pub fn sign(payload: &[u8], key: &CoseKey, options: &Sign1Options<'_>) -> Result<Self> {
        let signed = if options.canonicalize_payload {
            canonicalize_payload(payload)
        } else {
            payload.to_vec()
        };
        if options.detach_payload && signed != payload {
            return Err(CoseError::new(
                "Detached payload differs from its canonical CBOR encoding!",
            ));
        }
        let first_sig = signature_over(&[], &signed, key, options)?;
        Self::new(
            Vec::new(),
            Some(CoseHeaders::empty()),
            if options.detach_payload {
                None
            } else {
                Some(signed)
            },
            vec![first_sig],
            options.tagged,
        )
    }

    /// Return a copy of this message with one additional independent signer.
    pub fn add_signature(
        &self,
        key: &CoseKey,
        options: &Sign1Options<'_>,
        detached_payload: Option<&[u8]>,
    ) -> Result<Self> {
        let payload = resolve_payload(
            self.payload.as_deref(),
            detached_payload,
            "this COSE_Sign message",
        )
        .map_err(CoseError::new)?;
        let next_sig = signature_over(&self.protected_header_bytes, payload, key, options)?;
        let mut sigs = self.signatures.clone();
        sigs.push(next_sig);
        Self::new(
            self.protected_header_bytes.clone(),
            Some(self.unprotected_header.clone()),
            self.payload.clone(),
            sigs,
            self.is_tagged,
        )
    }

    /// Verify one signature of this message by index or reference.
    pub fn verify(
        &self,
        signature: &CoseSignature,
        key: &CoseKey,
        options: &VerifyOptions<'_>,
    ) -> Verification {
        if !self.signatures.iter().any(|s| s == signature) {
            return Verification::not_verified(
                "The given signature is not one of the signatures of this COSE_Sign message!",
            );
        }
        let body_crit = verify_critical_header_parameters(
            &self.protected_header,
            &self.unprotected_header,
            &options.also_understood,
        );
        if !body_crit.is_verified() {
            return body_crit;
        }
        let sig_crit = verify_critical_header_parameters(
            &signature.protected_header,
            &signature.unprotected_header,
            &options.also_understood,
        );
        if !sig_crit.is_verified() {
            return sig_crit;
        }
        let payload = match resolve_payload(
            self.payload.as_deref(),
            options.detached_payload,
            "this COSE_Sign message",
        ) {
            Ok(p) => p,
            Err(r) => return Verification::not_verified(r),
        };
        let alg = match resolve_algorithm(
            &signature.protected_header,
            &signature.unprotected_header,
            options.expected_algorithm.or(key.algorithm),
            "This signature of a COSE_Sign message",
        ) {
            Ok(a) => a,
            Err(r) => return Verification::not_verified(r),
        };
        let tbs = match Self::to_be_signed_bytes(
            &self.protected_header_bytes,
            &signature.protected_header_bytes,
            payload,
            options.external_aad,
        ) {
            Ok(b) => b,
            Err(e) => return Verification::not_verified(e.message()),
        };
        verify_signature(alg, key, &tbs, &signature.signature)
    }

    /// Return the first signature verified by `key`.
    pub fn verify_any(&self, key: &CoseKey, options: &VerifyOptions<'_>) -> Option<&CoseSignature> {
        self.signatures
            .iter()
            .find(|sig| self.verify(sig, key, options).is_verified())
    }

    /// Require at least `threshold` distinct public keys to verify distinct signatures.
    pub fn verify_threshold(
        &self,
        keys: &[CoseKey],
        threshold: usize,
        options: &VerifyOptions<'_>,
    ) -> Verification {
        if threshold == 0 {
            return Verification::not_verified("The signature threshold must be at least 1!");
        }
        if threshold > keys.len() || threshold > self.signatures.len() {
            return Verification::not_verified(
                "The signature threshold exceeds the available keys or signatures!",
            );
        }

        // A valid threshold implies a non-empty signature list.
        if keys.len() > options.max_verification_pairs / self.signatures.len() {
            return Verification::not_verified(
                "The number of signature and key pairs exceeds max_verification_pairs!",
            );
        }
        let mut candidates: BTreeMap<Vec<u8>, Vec<&CoseKey>> = BTreeMap::new();
        for key in keys {
            if key.key_type == KEY_TYPE_SYMMETRIC {
                continue;
            }
            if let Ok(tp) = key.thumbprint(DigestAlgorithm::Sha256) {
                candidates.entry(tp).or_default().push(key);
            }
        }
        if threshold > candidates.len() {
            return Verification::not_verified(
                "Too few distinct public keys for the signature threshold!",
            );
        }

        let mut counted_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut counted_sigs: BTreeSet<Vec<u8>> = BTreeSet::new();

        for sig in &self.signatures {
            if counted_sigs.contains(&sig.signature) {
                continue;
            }
            for (tp, aliases) in &candidates {
                if counted_keys.contains(tp) {
                    continue;
                }
                if aliases
                    .iter()
                    .any(|k| self.verify(sig, k, options).is_verified())
                {
                    counted_keys.insert(tp.clone());
                    counted_sigs.insert(sig.signature.clone());
                    if counted_keys.len() == threshold {
                        return Verification::verified();
                    }
                    break;
                }
            }
        }

        Verification::not_verified(format!(
            "Only {} distinct signers verified, need {threshold}!",
            counted_keys.len()
        ))
    }

    /// Require exactly one valid signature per expected public key.
    pub fn verify_all(&self, keys: &[CoseKey], options: &VerifyOptions<'_>) -> Verification {
        if keys.len() != self.signatures.len() {
            return Verification::not_verified("Expected exactly one signature per supplied key!");
        }
        self.verify_threshold(keys, keys.len(), options)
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
                if *tag != COSE_SIGN_TAG {
                    return Err(CoseError::new(format!(
                        "A COSE_Sign message must be tagged with CBOR tag {COSE_SIGN_TAG}, got {tag}!"
                    )));
                }
                (true, inner.as_ref())
            }
            other => (false, other),
        };

        let CborValue::Array(items) = message else {
            return Err(CoseError::new(format!(
                "A COSE_Sign message must be a CBOR array, got {}!",
                cbor_type_name(message)
            )));
        };
        if items.len() != 4 {
            return Err(CoseError::new(format!(
                "A COSE_Sign message must have 4 elements, got {}!",
                items.len()
            )));
        }

        let protected_bytes = cbor_as_bytes(&items[0]).ok_or_else(|| {
            CoseError::new("The protected header bucket of COSE_Sign must be a byte string!")
        })?;
        let unprotected = CoseHeaders::parse(&items[1])?;
        let payload = match &items[2] {
            CborValue::Null => None,
            CborValue::Bytes(b) => Some(b.clone()),
            _ => {
                return Err(CoseError::new(
                    "The payload of COSE_Sign must be a byte string or null!",
                ));
            }
        };
        let CborValue::Array(sig_items) = &items[3] else {
            return Err(CoseError::new(
                "The signatures of COSE_Sign must be a CBOR array!",
            ));
        };
        if sig_items.len() > limits.max_signatures {
            return Err(CoseError::new(format!(
                "COSE signature count limit exceeded (maximum {})!",
                limits.max_signatures
            )));
        }
        let signatures = sig_items
            .iter()
            .map(CoseSignature::parse_cbor)
            .collect::<Result<Vec<_>>>()?;

        Self::new(
            protected_bytes.to_vec(),
            Some(unprotected),
            payload,
            signatures,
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
            CborValue::Array(self.signatures.iter().map(CoseSignature::to_cbor).collect()),
        ]);
        if self.is_tagged {
            CborValue::Tag(COSE_SIGN_TAG, Box::new(arr))
        } else {
            arr
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_preserve(&self.to_cbor())
    }
}

fn signature_over(
    body_protected: &[u8],
    payload: &[u8],
    key: &CoseKey,
    options: &Sign1Options<'_>,
) -> Result<CoseSignature> {
    let alg = key.algorithm.ok_or_else(|| {
        CoseError::new("The COSE key does not name the signature algorithm to use!")
    })?;
    let kid: Option<&[u8]> = match options.key_identifier {
        None => key.key_identifier.as_deref(),
        Some(explicit) => explicit,
    };
    let protected_bytes = CoseHeaders::create(Some(alg), None).to_protected_bytes()?;
    let signing_mat = key.check_signing_key(alg)?;
    let tbs = CoseSign::to_be_signed_bytes(
        body_protected,
        &protected_bytes,
        payload,
        options.external_aad,
    )?;
    let sig = sign_with(
        alg,
        key.curve(),
        &tbs,
        signing_mat.as_borrowed(),
        options.salt,
    )?;
    CoseSignature::new(
        protected_bytes,
        Some(match kid {
            Some(k) => CoseHeaders::create(None, Some(k)),
            None => CoseHeaders::empty(),
        }),
        sig,
    )
}
