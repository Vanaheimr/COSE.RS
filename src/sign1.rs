/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! `COSE_Sign1` (RFC 9052 §4.2, CBOR tag 18), RFC 9338 v2 countersignatures (label 11),
//! RFC 8152 v1 countersignatures (label 7), and RFC 9360 X.509 certificate chain verification.

use metrological_cbor::cbor::CborValue;

use crate::algorithm::{sign_with, verify_with, AlgorithmFamily, CoseAlgorithm};
use crate::cbor_bridge::{
    canonicalize_payload, cbor_as_bytes, cbor_type_name, decode_lenient, encode_preserve,
    CoseParseLimits,
};
use crate::errors::{CoseError, Result, Verification};
use crate::headers::{
    resolve_algorithm, resolve_payload, verify_critical_header_parameters, CoseHeaders,
};
use crate::key::CoseKey;
use crate::labels::{header_label, int_label};
use crate::signature::CoseSignature;
use crate::x509::X509Certificate;
use crate::x5chain::{
    certificate_chain_of, certificate_thumbprint_of, check_chain_length, x5chain_of,
    ChainValidationOptions, CoseCertificateChain, CoseCertificateHash,
};

/// CBOR tag for `COSE_Sign1` (RFC 9052 §2).
pub const COSE_SIGN1_TAG: u64 = 18;
/// Context string for `COSE_Sign1` `Sig_structure` (RFC 9052 §4.4).
pub const SIGNATURE_CONTEXT: &str = "Signature1";
/// Context string for RFC 9338 v2 countersignatures (label 11).
pub const COUNTERSIGNATURE_CONTEXT: &str = "CounterSignatureV2";
/// Context string for deprecated RFC 8152 countersignatures (label 7).
pub const RFC8152_COUNTERSIGNATURE_CONTEXT: &str = "CounterSignature";

/// Options for signing a `COSE_Sign1` or `COSE_Sign` message.
#[derive(Debug, Clone)]
pub struct Sign1Options<'a> {
    /// Override `kid` in unprotected headers (`None` = use key's own `kid`, `Some(None)` = omit).
    pub key_identifier: Option<Option<&'a [u8]>>,
    /// External AAD covered by the signature.
    pub external_aad: Option<&'a [u8]>,
    /// Omit the payload (`null`) from the serialized message.
    pub detach_payload: bool,
    /// Wrap in CBOR tag 18 (defaults to `true`).
    pub tagged: bool,
    /// Canonicalize CBOR payloads via RFC 8949 §4.2.1 before signing (defaults to `true`).
    pub canonicalize_payload: bool,
    /// Optional explicit RSASSA-PSS salt (defaults to zero salt of hash length).
    pub salt: Option<&'a [u8]>,
}

impl Default for Sign1Options<'_> {
    fn default() -> Self {
        Self {
            key_identifier: None,
            external_aad: None,
            detach_payload: false,
            tagged: true,
            canonicalize_payload: true,
            salt: None,
        }
    }
}

/// Options for verifying a `COSE_Sign1` / `COSE_Sign` / countersignature.
#[derive(Debug, Clone)]
pub struct VerifyOptions<'a> {
    pub external_aad: Option<&'a [u8]>,
    pub detached_payload: Option<&'a [u8]>,
    pub expected_algorithm: Option<CoseAlgorithm>,
    pub also_understood: Vec<CborValue>,
    /// Maximum number of signatures times supplied keys in multi-key verification.
    pub max_verification_pairs: usize,
}

impl Default for VerifyOptions<'_> {
    fn default() -> Self {
        Self {
            external_aad: None,
            detached_payload: None,
            expected_algorithm: None,
            also_understood: Vec::new(),
            max_verification_pairs: 4096,
        }
    }
}

/// Outcome of verifying a `COSE_Sign1` against a certificate chain (`x5chain`).
#[derive(Debug, Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "Verified exposes an owned X509Certificate. Boxing it would break the public API."
)]
pub enum CertificateChainVerification {
    Verified { signer: X509Certificate },
    NotVerified { reason: String },
}

impl CertificateChainVerification {
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    pub fn signer(&self) -> Option<&X509Certificate> {
        match self {
            Self::Verified { signer } => Some(signer),
            Self::NotVerified { .. } => None,
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Verified { .. } => None,
            Self::NotVerified { reason } => Some(reason.as_str()),
        }
    }
}

/// A `COSE_Sign1` message (RFC 9052 §4.2).
#[derive(Debug, Clone, PartialEq)]
pub struct CoseSign1 {
    pub protected_header_bytes: Vec<u8>,
    pub protected_header: CoseHeaders,
    pub unprotected_header: CoseHeaders,
    pub payload: Option<Vec<u8>>,
    pub signature: Vec<u8>,
    pub is_tagged: bool,
}

impl CoseSign1 {
    pub fn new(
        protected_header_bytes: Vec<u8>,
        unprotected_header: Option<CoseHeaders>,
        payload: Option<Vec<u8>>,
        signature: Vec<u8>,
        is_tagged: bool,
    ) -> Result<Self> {
        let protected_header = CoseHeaders::parse_protected(&protected_header_bytes)?;
        Ok(Self {
            protected_header_bytes,
            protected_header,
            unprotected_header: unprotected_header.unwrap_or_else(CoseHeaders::empty),
            payload,
            signature,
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

    /// Encode `Sig_structure = ["Signature1", protected, external_aad, payload]`.
    pub fn to_be_signed_bytes(
        protected_header_bytes: &[u8],
        payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let structure = CborValue::Array(vec![
            CborValue::Text(SIGNATURE_CONTEXT.to_string()),
            CborValue::Bytes(protected_header_bytes.to_vec()),
            CborValue::Bytes(external_aad.unwrap_or(&[]).to_vec()),
            CborValue::Bytes(payload.to_vec()),
        ]);
        encode_preserve(&structure)
    }

    /// Encode `Sig_structure` for this message.
    pub fn to_be_signed(
        &self,
        external_aad: Option<&[u8]>,
        detached_payload: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let payload = resolve_payload(
            self.payload.as_deref(),
            detached_payload,
            "this COSE_Sign1 message",
        )
        .map_err(CoseError::new)?;
        Self::to_be_signed_bytes(&self.protected_header_bytes, payload, external_aad)
    }

    /// Sign a payload, placing `alg` in the protected bucket and `kid` in the unprotected bucket.
    pub fn sign(payload: &[u8], key: &CoseKey, options: &Sign1Options<'_>) -> Result<Self> {
        let alg = key.algorithm.ok_or_else(|| {
            CoseError::new("The COSE key does not name the signature algorithm to use!")
        })?;
        let kid: Option<&[u8]> = match options.key_identifier {
            None => key.key_identifier.as_deref(),
            Some(explicit) => explicit,
        };
        let protected = CoseHeaders::create(Some(alg), None);
        let unprotected = match kid {
            Some(k) => CoseHeaders::create(None, Some(k)),
            None => CoseHeaders::empty(),
        };
        Self::sign_with_headers(payload, key, &protected, Some(&unprotected), options, None)
    }

    /// Sign with an application-context algorithm (empty protected header bucket).
    pub fn sign_with_application_algorithm(
        payload: &[u8],
        key: &CoseKey,
        options: &Sign1Options<'_>,
    ) -> Result<Self> {
        let alg = key.algorithm.ok_or_else(|| {
            CoseError::new("The COSE key does not name the signature algorithm to use!")
        })?;
        let kid: Option<&[u8]> = match options.key_identifier {
            None => key.key_identifier.as_deref(),
            Some(explicit) => explicit,
        };
        let unprotected = match kid {
            Some(k) => CoseHeaders::create(None, Some(k)),
            None => CoseHeaders::empty(),
        };
        Self::sign_with_headers(
            payload,
            key,
            &CoseHeaders::empty(),
            Some(&unprotected),
            options,
            Some(alg),
        )
    }

    /// Sign a payload with explicit protected and unprotected header buckets.
    pub fn sign_with_headers(
        payload: &[u8],
        key: &CoseKey,
        protected_header: &CoseHeaders,
        unprotected_header: Option<&CoseHeaders>,
        options: &Sign1Options<'_>,
        application_algorithm: Option<CoseAlgorithm>,
    ) -> Result<Self> {
        let stated = protected_header.algorithm();
        if let (Some(app_alg), Some(st_alg)) = (application_algorithm, stated) {
            if st_alg != app_alg {
                return Err(CoseError::new(format!(
                    "The protected header bucket names '{}', but the application context names '{}'!",
                    st_alg.name(),
                    app_alg.name()
                )));
            }
        }
        let algorithm = stated.or(application_algorithm).ok_or_else(|| {
            CoseError::new(
                "Neither the protected header bucket nor the application context names the signature algorithm!",
            )
        })?;
        if !protected_header.permits_algorithm(algorithm)
            || unprotected_header.is_some_and(|u| !u.permits_algorithm(algorithm))
        {
            return Err(CoseError::new("Conflicting or unsupported alg header!"));
        }

        let protected_bytes = protected_header.to_protected_bytes()?;
        let signed_payload = if options.canonicalize_payload {
            canonicalize_payload(payload)
        } else {
            payload.to_vec()
        };

        if options.detach_payload && signed_payload != payload {
            return Err(CoseError::new(
                "Detached payload differs from its canonical CBOR encoding: canonicalize first or set canonicalize_payload = false!",
            ));
        }

        let signing_mat = key.check_signing_key(algorithm)?;
        let tbs =
            Self::to_be_signed_bytes(&protected_bytes, &signed_payload, options.external_aad)?;
        let sig = sign_with(
            algorithm,
            key.curve(),
            &tbs,
            signing_mat.as_borrowed(),
            options.salt,
        )?;

        Self::new(
            protected_bytes,
            unprotected_header.cloned(),
            if options.detach_payload {
                None
            } else {
                Some(signed_payload)
            },
            sig,
            options.tagged,
        )
    }

    /// Verify the signature under `key`.
    pub fn verify(&self, key: &CoseKey, options: &VerifyOptions<'_>) -> Verification {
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
            "This COSE_Sign1 message",
        ) {
            Ok(a) => a,
            Err(r) => return Verification::not_verified(r),
        };

        let payload = match resolve_payload(
            self.payload.as_deref(),
            options.detached_payload,
            "this COSE_Sign1 message",
        ) {
            Ok(p) => p,
            Err(r) => return Verification::not_verified(r),
        };

        let tbs = match Self::to_be_signed_bytes(
            &self.protected_header_bytes,
            payload,
            options.external_aad,
        ) {
            Ok(b) => b,
            Err(e) => return Verification::not_verified(e.message()),
        };

        verify_signature(alg, key, &tbs, &self.signature)
    }

    // --------------------------------------------------- X.509 (RFC 9360)

    /// Extract `x5chain` (label 33) from protected or unprotected headers.
    pub fn certificate_chain(&self) -> Result<Option<CoseCertificateChain>> {
        certificate_chain_of(&self.protected_header, &self.unprotected_header)
    }

    /// Extract `x5t` (label 34) from protected or unprotected headers.
    pub fn certificate_thumbprint(&self) -> Result<Option<CoseCertificateHash>> {
        certificate_thumbprint_of(&self.protected_header, &self.unprotected_header)
    }

    /// Validate `x5chain` (and `x5t` if present) to `trust_anchors`, then verify the signature
    /// with the end-entity certificate's public key.
    pub fn verify_with_certificate_chain(
        &self,
        trust_anchors: &[X509Certificate],
        verify_options: &VerifyOptions<'_>,
        chain_options: &ChainValidationOptions,
    ) -> CertificateChainVerification {
        verify_certified_signer(
            &self.protected_header,
            &self.unprotected_header,
            trust_anchors,
            verify_options,
            chain_options,
            "This COSE_Sign1 message",
            |key, understood| {
                let options = VerifyOptions {
                    also_understood: understood,
                    ..verify_options.clone()
                };
                self.verify(key, &options)
            },
        )
    }

    // --------------------------------------------------- Countersignatures

    /// RFC 9338 v2 countersignatures (unprotected label 11).
    pub fn countersignatures(&self) -> Result<Vec<CoseSignature>> {
        self.countersignatures_at(
            header_label::COUNTER_SIGNATURE_V2,
            "The countersignature header parameter must be a COSE_Countersignature or an array of them!",
        )
    }

    /// Deprecated RFC 8152 countersignatures (unprotected label 7).
    pub fn rfc8152_countersignatures(&self) -> Result<Vec<CoseSignature>> {
        self.countersignatures_at(
            header_label::COUNTER_SIGNATURE,
            "The RFC 8152 counter signature header parameter must be a COSE_Signature or an array of them!",
        )
    }

    fn countersignatures_at(
        &self,
        label_id: i64,
        not_an_array: &str,
    ) -> Result<Vec<CoseSignature>> {
        let Some(val) = self.unprotected_header.get_int(label_id) else {
            return Ok(Vec::new());
        };
        let CborValue::Array(items) = val else {
            return Err(CoseError::new(not_an_array));
        };
        if !items.is_empty() && matches!(items[0], CborValue::Array(_)) {
            items.iter().map(CoseSignature::parse_cbor).collect()
        } else {
            Ok(vec![CoseSignature::parse_cbor(val)?])
        }
    }

    /// Encode RFC 9338 `Countersign_structure` (`["CounterSignatureV2", body_protected, sign_protected, external_aad, payload, [signature]]`).
    pub fn to_be_countersigned_bytes(
        body_protected: &[u8],
        countersig_protected: &[u8],
        payload: &[u8],
        signature: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let structure = CborValue::Array(vec![
            CborValue::Text(COUNTERSIGNATURE_CONTEXT.to_string()),
            CborValue::Bytes(body_protected.to_vec()),
            CborValue::Bytes(countersig_protected.to_vec()),
            CborValue::Bytes(external_aad.unwrap_or(&[]).to_vec()),
            CborValue::Bytes(payload.to_vec()),
            CborValue::Array(vec![CborValue::Bytes(signature.to_vec())]),
        ]);
        encode_preserve(&structure)
    }

    /// Encode deprecated RFC 8152 `CounterSignature` structure (5 elements, no body signature).
    pub fn to_be_rfc8152_countersigned_bytes(
        body_protected: &[u8],
        countersig_protected: &[u8],
        payload: &[u8],
        external_aad: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let structure = CborValue::Array(vec![
            CborValue::Text(RFC8152_COUNTERSIGNATURE_CONTEXT.to_string()),
            CborValue::Bytes(body_protected.to_vec()),
            CborValue::Bytes(countersig_protected.to_vec()),
            CborValue::Bytes(external_aad.unwrap_or(&[]).to_vec()),
            CborValue::Bytes(payload.to_vec()),
        ]);
        encode_preserve(&structure)
    }

    /// Encode `Countersign_structure` for one v2 countersignature of this message.
    pub fn to_be_countersigned(
        &self,
        countersig: &CoseSignature,
        external_aad: Option<&[u8]>,
        detached_payload: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let payload = resolve_payload(
            self.payload.as_deref(),
            detached_payload,
            "this COSE_Sign1 message",
        )
        .map_err(CoseError::new)?;
        Self::to_be_countersigned_bytes(
            &self.protected_header_bytes,
            &countersig.protected_header_bytes,
            payload,
            &self.signature,
            external_aad,
        )
    }

    /// Return a copy of this message with one more RFC 9338 v2 countersignature (label 11).
    pub fn add_countersignature(
        &self,
        key: &CoseKey,
        options: &Sign1Options<'_>,
        detached_payload: Option<&[u8]>,
    ) -> Result<Self> {
        let alg = key.algorithm.ok_or_else(|| {
            CoseError::new("The COSE key does not name the signature algorithm to use!")
        })?;
        let kid: Option<&[u8]> = match options.key_identifier {
            None => key.key_identifier.as_deref(),
            Some(explicit) => explicit,
        };
        let protected_bytes = CoseHeaders::create(Some(alg), None).to_protected_bytes()?;
        let payload = resolve_payload(
            self.payload.as_deref(),
            detached_payload,
            "this COSE_Sign1 message",
        )
        .map_err(CoseError::new)?;

        let signing_mat = key.check_signing_key(alg)?;
        let tbs = Self::to_be_countersigned_bytes(
            &self.protected_header_bytes,
            &protected_bytes,
            payload,
            &self.signature,
            options.external_aad,
        )?;
        let sig = sign_with(
            alg,
            key.curve(),
            &tbs,
            signing_mat.as_borrowed(),
            options.salt,
        )?;

        let added = CoseSignature::new(
            protected_bytes,
            Some(match kid {
                Some(k) => CoseHeaders::create(None, Some(k)),
                None => CoseHeaders::empty(),
            }),
            sig,
        )?;

        let mut all = self.countersignatures()?;
        all.push(added);

        let cbor_val = if all.len() == 1 {
            all[0].to_cbor()
        } else {
            CborValue::Array(all.iter().map(CoseSignature::to_cbor).collect())
        };

        let new_unprotected = self
            .unprotected_header
            .set(int_label(header_label::COUNTER_SIGNATURE_V2), cbor_val)?;

        Self::new(
            self.protected_header_bytes.clone(),
            Some(new_unprotected),
            self.payload.clone(),
            self.signature.clone(),
            self.is_tagged,
        )
    }

    /// Verify one RFC 9338 v2 countersignature (label 11).
    pub fn verify_countersignature(
        &self,
        countersig: &CoseSignature,
        key: &CoseKey,
        options: &VerifyOptions<'_>,
    ) -> Verification {
        self.verify_any_countersignature(countersig, key, options, |payload| {
            Self::to_be_countersigned_bytes(
                &self.protected_header_bytes,
                &countersig.protected_header_bytes,
                payload,
                &self.signature,
                options.external_aad,
            )
        })
    }

    /// Verify one deprecated RFC 8152 countersignature (label 7).
    pub fn verify_rfc8152_countersignature(
        &self,
        countersig: &CoseSignature,
        key: &CoseKey,
        options: &VerifyOptions<'_>,
    ) -> Verification {
        self.verify_any_countersignature(countersig, key, options, |payload| {
            Self::to_be_rfc8152_countersigned_bytes(
                &self.protected_header_bytes,
                &countersig.protected_header_bytes,
                payload,
                options.external_aad,
            )
        })
    }

    fn verify_any_countersignature<F>(
        &self,
        countersig: &CoseSignature,
        key: &CoseKey,
        options: &VerifyOptions<'_>,
        build_tbs: F,
    ) -> Verification
    where
        F: FnOnce(&[u8]) -> Result<Vec<u8>>,
    {
        let crit = verify_critical_header_parameters(
            &countersig.protected_header,
            &countersig.unprotected_header,
            &options.also_understood,
        );
        if !crit.is_verified() {
            return crit;
        }
        let alg = match resolve_algorithm(
            &countersig.protected_header,
            &countersig.unprotected_header,
            options.expected_algorithm.or(key.algorithm),
            "This countersignature",
        ) {
            Ok(a) => a,
            Err(r) => return Verification::not_verified(r),
        };
        let payload = match resolve_payload(
            self.payload.as_deref(),
            options.detached_payload,
            "this COSE_Sign1 message",
        ) {
            Ok(p) => p,
            Err(r) => return Verification::not_verified(r),
        };
        let tbs = match build_tbs(payload) {
            Ok(b) => b,
            Err(e) => return Verification::not_verified(e.message()),
        };
        verify_signature(alg, key, &tbs, &countersig.signature)
    }

    // --------------------------------------------------- Serialization

    pub fn parse_bytes(input: &[u8]) -> Result<Self> {
        Self::parse_bytes_with_limits(input, &CoseParseLimits::DEFAULT)
    }

    pub fn parse_bytes_with_limits(input: &[u8], limits: &CoseParseLimits) -> Result<Self> {
        let value = decode_lenient(input, limits)?;
        Self::parse_checked(&value, limits)
    }

    pub fn parse_cbor(value: &CborValue, limits: &CoseParseLimits) -> Result<Self> {
        limits.check_cbor_limits(value)?;
        Self::parse_checked(value, limits)
    }

    fn parse_checked(value: &CborValue, limits: &CoseParseLimits) -> Result<Self> {
        let (is_tagged, message) = match value {
            CborValue::Tag(tag, inner) => {
                if *tag != COSE_SIGN1_TAG {
                    return Err(CoseError::new(format!(
                        "A COSE_Sign1 message must be tagged with CBOR tag {COSE_SIGN1_TAG}, got {tag}!"
                    )));
                }
                (true, inner.as_ref())
            }
            other => (false, other),
        };

        let CborValue::Array(items) = message else {
            return Err(CoseError::new(format!(
                "A COSE_Sign1 message must be a CBOR array, but was a CBOR {}!",
                cbor_type_name(message)
            )));
        };
        if items.len() != 4 {
            return Err(CoseError::new(format!(
                "A COSE_Sign1 message must have 4 elements, got {}!",
                items.len()
            )));
        }

        let protected_bytes = cbor_as_bytes(&items[0]).ok_or_else(|| {
            CoseError::new("The protected header bucket of COSE_Sign1 must be a byte string!")
        })?;
        let unprotected = CoseHeaders::parse(&items[1])?;
        let payload = match &items[2] {
            CborValue::Null => None,
            CborValue::Bytes(b) => Some(b.clone()),
            _ => {
                return Err(CoseError::new(
                    "The payload of COSE_Sign1 must be a byte string or null!",
                ));
            }
        };
        let sig_bytes = cbor_as_bytes(&items[3])
            .ok_or_else(|| CoseError::new("The signature of COSE_Sign1 must be a byte string!"))?;

        let mut sig_count: usize = 1;
        for id in [
            header_label::COUNTER_SIGNATURE,
            header_label::COUNTER_SIGNATURE_V2,
        ] {
            if let Some(counter) = unprotected.get_int(id) {
                sig_count += match counter {
                    CborValue::Array(arr)
                        if !arr.is_empty() && matches!(arr[0], CborValue::Array(_)) =>
                    {
                        arr.len()
                    }
                    _ => 1,
                };
            }
        }
        if sig_count > limits.max_signatures {
            return Err(CoseError::new(format!(
                "COSE signature count limit exceeded (maximum {})!",
                limits.max_signatures
            )));
        }

        Self::new(
            protected_bytes.to_vec(),
            Some(unprotected),
            payload,
            sig_bytes.to_vec(),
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
            CborValue::Bytes(self.signature.clone()),
        ]);
        if self.is_tagged {
            CborValue::Tag(COSE_SIGN1_TAG, Box::new(arr))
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
            self.signature.clone(),
            self.is_tagged,
        )
    }

    pub fn attach(&self, payload: &[u8]) -> Result<Self> {
        if let Some(carried) = &self.payload {
            if carried.as_slice() != payload {
                return Err(CoseError::new(
                    "This COSE_Sign1 message already carries a different payload!",
                ));
            }
        }
        Self::new(
            self.protected_header_bytes.clone(),
            Some(self.unprotected_header.clone()),
            Some(payload.to_vec()),
            self.signature.clone(),
            self.is_tagged,
        )
    }
}

/// Shared signature verification helper used by `CoseSign1` and `CoseSign`.
pub(crate) fn verify_signature(
    algorithm: CoseAlgorithm,
    key: &CoseKey,
    to_be_signed: &[u8],
    signature: &[u8],
) -> Verification {
    let ver_mat = match key.check_verification_key(algorithm) {
        Ok(m) => m,
        Err(e) => return Verification::not_verified(e.message()),
    };
    match verify_with(
        algorithm,
        key.curve(),
        to_be_signed,
        signature,
        ver_mat.as_borrowed(),
    ) {
        Ok(true) => Verification::verified(),
        Ok(false) => {
            Verification::not_verified("The signature is not valid for this payload and this key!")
        }
        Err(e) => Verification::not_verified(e.message()),
    }
}

/// Walk the chain a signer carries to a trust anchor and verify with the key it ends in.
///
/// The signer is a `COSE_Sign1` message or one signature of a `COSE_Sign` message. `verify`
/// checks the signature itself, and is told which header parameters have been processed
/// here on behalf of a `crit`.
pub(crate) fn verify_certified_signer(
    protected: &CoseHeaders,
    unprotected: &CoseHeaders,
    trust_anchors: &[X509Certificate],
    verify_options: &VerifyOptions<'_>,
    chain_options: &ChainValidationOptions,
    what: &str,
    verify: impl FnOnce(&CoseKey, Vec<CborValue>) -> Verification,
) -> CertificateChainVerification {
    let mut understood = verify_options.also_understood.clone();
    understood.push(int_label(header_label::X5_CHAIN));
    understood.push(int_label(header_label::X5_T));

    let crit = verify_critical_header_parameters(protected, unprotected, &understood);
    if let Verification::NotVerified { reason } = crit {
        return CertificateChainVerification::NotVerified { reason };
    }

    // Count before reading: the DER of every certificate is parsed below.
    if let Some(CborValue::Array(items)) = x5chain_of(protected, unprotected) {
        if let Verification::NotVerified { reason } = check_chain_length(items.len(), chain_options)
        {
            return CertificateChainVerification::NotVerified { reason };
        }
    }

    let chain = match certificate_chain_of(protected, unprotected) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return CertificateChainVerification::NotVerified {
                reason: format!("{what} carries no certificate chain!"),
            };
        }
        Err(e) => {
            return CertificateChainVerification::NotVerified {
                reason: e.message().to_string(),
            };
        }
    };

    let thumbprint = match certificate_thumbprint_of(protected, unprotected) {
        Ok(t) => t,
        Err(e) => {
            return CertificateChainVerification::NotVerified {
                reason: e.message().to_string(),
            };
        }
    };

    if let Some(t) = thumbprint {
        if let Verification::NotVerified { reason } = t.matches(chain.end_entity()) {
            return CertificateChainVerification::NotVerified { reason };
        }
    }

    // A thumbprint in the protected header has just been matched, so it protects a chain in
    // the unprotected one.
    if chain_options.require_protected_certificate
        && !protected.has_int(header_label::X5_CHAIN)
        && !protected.has_int(header_label::X5_T)
    {
        return CertificateChainVerification::NotVerified {
            reason: format!(
                "{what} does not protect its end-entity certificate: neither \"x5chain\" nor \"x5t\" is in its protected header [RFC 9360, Section 2]!"
            ),
        };
    }

    if let Verification::NotVerified { reason } = chain.validate(trust_anchors, chain_options) {
        return CertificateChainVerification::NotVerified { reason };
    }

    if chain.end_entity().restricted_to_rsassa_pss {
        if let Ok(alg) = resolve_algorithm(
            protected,
            unprotected,
            verify_options.expected_algorithm,
            what,
        ) {
            if alg.family() != AlgorithmFamily::RsaPss {
                return CertificateChainVerification::NotVerified {
                    reason: format!(
                        "The end-entity certificate '{}' restricts its key to RSASSA-PSS, but this message uses '{}' [RFC 4055, Section 3.1]!",
                        chain.end_entity().subject,
                        alg.name()
                    ),
                };
            }
        }
    }

    match verify(chain.public_key(), understood) {
        Verification::Verified => CertificateChainVerification::Verified {
            signer: chain.end_entity().clone(),
        },
        Verification::NotVerified { reason } => {
            CertificateChainVerification::NotVerified { reason }
        }
    }
}
