/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! COSE header buckets (RFC 9052 §3), `crit` validation (§3.1), IV conflict checks,
//! and algorithm/payload resolution.

use metrological_cbor::cbor::CborValue;

use crate::algorithm::CoseAlgorithm;
use crate::cbor_bridge::{
    cbor_as_bytes, cbor_as_i64, cbor_type_name, decode_lenient, encode_preserve, CoseParseLimits,
};
use crate::errors::{CoseError, Result, Verification};
use crate::labels::{header_label, header_label_name, int_label, is_understood, same_label};

/// An immutable bucket of COSE header parameters (RFC 9052 §3).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CoseHeaders {
    parameters: Vec<(CborValue, CborValue)>,
}

impl CoseHeaders {
    /// Construct a header bucket, rejecting duplicate labels.
    pub fn new(parameters: Vec<(CborValue, CborValue)>) -> Result<Self> {
        for (i, (key, _)) in parameters.iter().enumerate() {
            if !matches!(key, CborValue::Int(_) | CborValue::Text(_)) {
                continue;
            }
            for (prev_key, _) in &parameters[..i] {
                if same_label(prev_key, key) {
                    return Err(CoseError::new(format!(
                        "The COSE header parameter '{}' was given more than once!",
                        header_label_name(key)
                    )));
                }
            }
        }
        Ok(Self { parameters })
    }

    /// An empty header bucket.
    pub fn empty() -> Self {
        Self {
            parameters: Vec::new(),
        }
    }

    /// Convenience builder carrying an optional algorithm and/or key identifier.
    pub fn create(
        algorithm: Option<CoseAlgorithm>,
        key_identifier: Option<&[u8]>,
    ) -> Self {
        let mut params = Vec::new();
        if let Some(alg) = algorithm {
            params.push((int_label(header_label::ALGORITHM), alg.to_cbor()));
        }
        if let Some(kid) = key_identifier {
            params.push((
                int_label(header_label::KEY_IDENTIFIER),
                CborValue::Bytes(kid.to_vec()),
            ));
        }
        Self { parameters: params }
    }

    /// Parse a CBOR map as a header bucket.
    pub fn parse(value: &CborValue) -> Result<Self> {
        let CborValue::Map(entries) = value else {
            return Err(CoseError::new(format!(
                "A bucket of COSE header parameters must be a CBOR map, but was a CBOR {}!",
                cbor_type_name(value)
            )));
        };
        Self::new(entries.clone())
    }

    /// Parse a serialized protected header bucket (`b""` -> empty bucket).
    pub fn parse_protected(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self::empty());
        }
        let value = decode_lenient(bytes, &CoseParseLimits::DEFAULT)?;
        Self::parse(&value)
    }

    pub fn parameters(&self) -> &[(CborValue, CborValue)] {
        &self.parameters
    }

    pub fn len(&self) -> usize {
        self.parameters.len()
    }

    pub fn is_empty(&self) -> bool {
        self.parameters.is_empty()
    }

    pub fn get(&self, label: &CborValue) -> Option<&CborValue> {
        self.parameters
            .iter()
            .find(|(k, _)| same_label(k, label))
            .map(|(_, v)| v)
    }

    pub fn get_int(&self, id: i64) -> Option<&CborValue> {
        self.get(&int_label(id))
    }

    pub fn has(&self, label: &CborValue) -> bool {
        self.get(label).is_some()
    }

    pub fn has_int(&self, id: i64) -> bool {
        self.get_int(id).is_some()
    }

    /// Return a copy with `label` replaced in-place or appended.
    pub fn set(&self, label: CborValue, value: CborValue) -> Result<Self> {
        let mut updated = Vec::with_capacity(self.parameters.len() + 1);
        let mut replaced = false;
        for (k, v) in &self.parameters {
            if same_label(k, &label) {
                updated.push((label.clone(), value.clone()));
                replaced = true;
            } else {
                updated.push((k.clone(), v.clone()));
            }
        }
        if !replaced {
            updated.push((label, value));
        }
        Self::new(updated)
    }

    /// The `alg` (label 1) header parameter, if present and registered.
    pub fn algorithm(&self) -> Option<CoseAlgorithm> {
        let val = self.get_int(header_label::ALGORITHM)?;
        let id = cbor_as_i64(val)?;
        CoseAlgorithm::from_id(id)
    }

    /// True if `alg` is absent or matches `algorithm`. False on conflicting or unregistered `alg`.
    pub fn permits_algorithm(&self, algorithm: CoseAlgorithm) -> bool {
        match self.get_int(header_label::ALGORITHM) {
            None => true,
            Some(v) => cbor_as_i64(v) == Some(algorithm.id()),
        }
    }

    /// The `kid` (label 4) header parameter as bytes.
    pub fn key_identifier(&self) -> Option<&[u8]> {
        self.get_int(header_label::KEY_IDENTIFIER)
            .and_then(cbor_as_bytes)
    }

    /// The `content type` (label 3) header parameter.
    pub fn content_type(&self) -> Option<&CborValue> {
        self.get_int(header_label::CONTENT_TYPE)
    }

    /// The `crit` (label 2) header parameter array items, if present and an array.
    pub fn critical(&self) -> Option<&[CborValue]> {
        match self.get_int(header_label::CRITICAL) {
            Some(CborValue::Array(items)) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Convert to a CBOR map preserving insertion order.
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Map(self.parameters.clone())
    }

    /// Serialize as a protected header byte string (`b""` when empty, else CBOR map).
    pub fn to_protected_bytes(&self) -> Result<Vec<u8>> {
        if self.is_empty() {
            Ok(Vec::new())
        } else {
            encode_preserve(&self.to_cbor())
        }
    }
}

/// Enforce RFC 9052 §3.1 `crit` header rules.
pub fn verify_critical_header_parameters(
    protected_header: &CoseHeaders,
    unprotected_header: &CoseHeaders,
    also_understood: &[CborValue],
) -> Verification {
    if unprotected_header.has_int(header_label::CRITICAL) {
        return Verification::not_verified(
            "The \"crit\" header parameter must be placed within the protected header bucket!",
        );
    }

    let Some(critical) = protected_header.critical() else {
        if protected_header.has_int(header_label::CRITICAL) {
            return Verification::not_verified(
                "The \"crit\" header parameter must be an array of header parameter labels!",
            );
        }
        return Verification::verified();
    };

    if critical.is_empty() {
        return Verification::not_verified(
            "The \"crit\" header parameter must list at least one header parameter label!",
        );
    }

    for each in critical {
        if !protected_header.has(each) {
            return Verification::not_verified(format!(
                "The \"crit\" header parameter lists '{}', which is not present within the protected header bucket!",
                header_label_name(each)
            ));
        }
        if !is_understood(each) && !also_understood.iter().any(|u| same_label(u, each)) {
            return Verification::not_verified(format!(
                "The \"crit\" header parameter demands that '{}' be understood, which this implementation does not!",
                header_label_name(each)
            ));
        }
    }

    Verification::verified()
}

/// Enforce RFC 9052 §3.1 rule forbidding both `IV` (5) and `Partial IV` (6) in one layer.
pub fn verify_initialization_vectors(
    protected_header: &CoseHeaders,
    unprotected_header: &CoseHeaders,
) -> Verification {
    let has_iv = protected_header.has_int(header_label::IV)
        || unprotected_header.has_int(header_label::IV);
    let has_partial = protected_header.has_int(header_label::PARTIAL_IV)
        || unprotected_header.has_int(header_label::PARTIAL_IV);
    if has_iv && has_partial {
        Verification::not_verified(
            "The \"IV\" and \"Partial IV\" header parameters must not both be present within the same security layer!",
        )
    } else {
        Verification::verified()
    }
}

/// Resolve the algorithm for verification, never silently trusting an unprotected `alg`.
pub fn resolve_algorithm(
    protected_header: &CoseHeaders,
    unprotected_header: &CoseHeaders,
    expected: Option<CoseAlgorithm>,
    what: &str,
) -> core::result::Result<CoseAlgorithm, String> {
    let Some(algorithm) = expected.or_else(|| protected_header.algorithm()) else {
        return match unprotected_header.algorithm() {
            Some(stated) => Err(format!(
                "{what} states its algorithm '{}' within the unprotected header bucket only, where it is not covered by the signature: pass the expected algorithm explicitly in order to accept it!",
                stated.name()
            )),
            None => Err(format!(
                "{what} does not state its signature algorithm: pass the expected algorithm explicitly!"
            )),
        };
    };

    if let Some(stated) = protected_header
        .algorithm()
        .or_else(|| unprotected_header.algorithm())
    {
        if stated != algorithm {
            return Err(format!(
                "{what} was signed with the algorithm '{}', but the algorithm '{}' was expected!",
                stated.name(),
                algorithm.name()
            ));
        }
    }

    if !protected_header.permits_algorithm(algorithm)
        || !unprotected_header.permits_algorithm(algorithm)
    {
        return Err(format!("{what} has a conflicting or unsupported alg header!"));
    }

    Ok(algorithm)
}

/// Resolve payload between carried payload and externally supplied detached payload.
pub fn resolve_payload<'a>(
    carried: Option<&'a [u8]>,
    detached: Option<&'a [u8]>,
    what: &str,
) -> core::result::Result<&'a [u8], String> {
    match (carried, detached) {
        (Some(_), Some(_)) => Err(format!(
            "{what} carries its payload, therefore no detached payload must be supplied!"
        )),
        (Some(p), None) => Ok(p),
        (None, Some(p)) => Ok(p),
        (None, None) => Err(format!(
            "The payload of {what} is detached, therefore it must be supplied!"
        )),
    }
}
