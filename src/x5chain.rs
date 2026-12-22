/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! COSE X.509 header parameters (RFC 9360): `x5chain` (label 33) and `x5t` (label 34),
//! plus RFC 5280 certificate path validation.

use metrological_cbor::cbor::CborValue;
use metrological_cbor::BigInt;

use crate::algorithm::{AlgorithmFamily, CoseAlgorithm};
use crate::asn1::UtcTimestamp;
use crate::cbor_bridge::{cbor_as_bytes, cbor_as_i64, cbor_type_name};
use crate::errors::{CoseError, Result, Verification};
use crate::hash::{tags_equal, DigestAlgorithm};
use crate::headers::CoseHeaders;
use crate::key::CoseKey;
use crate::labels::header_label;
use crate::x509::{key_usage, permits_names, X509Certificate};

/// Options controlling RFC 5280 certificate chain validation.
#[derive(Debug, Clone)]
pub struct ChainValidationOptions {
    /// Timestamp at which validity periods are checked (defaults to `UtcTimestamp::now()`).
    pub at: Option<UtcTimestamp>,
    /// Required explicit Extended Key Usage OID.
    pub required_extended_key_usage: Option<String>,
    /// Required explicit Certificate Policy OID.
    pub required_certificate_policy: Option<String>,
    /// Maximum certificates in the chain (16 by default), checked before any signature.
    /// A trust anchor counts only when the chain includes it.
    pub max_certificates: usize,
    /// Refuse a signer whose protected header holds neither `x5chain` nor `x5t` (default `false`).
    ///
    /// RFC 9360 §2 requires the end-entity certificate to be integrity protected. The default
    /// accepts such a message, because the certificate may be protected through the external
    /// AAD, which only the application knows. Read by the `verify_with_certificate_chain`
    /// methods alone: `CoseCertificateChain::validate` sees no message.
    pub require_protected_certificate: bool,
}

impl Default for ChainValidationOptions {
    fn default() -> Self {
        Self {
            at: None,
            required_extended_key_usage: None,
            required_certificate_policy: None,
            max_certificates: 16,
            require_protected_certificate: false,
        }
    }
}

/// Refuse an oversized chain. Internal, so that a message can ask before it reads any DER.
pub(crate) fn check_chain_length(count: usize, options: &ChainValidationOptions) -> Verification {
    if count > options.max_certificates {
        return Verification::not_verified(format!(
            "The certificate chain holds {count} certificates, which exceeds max_certificates ({})!",
            options.max_certificates
        ));
    }
    Verification::verified()
}

/// An ordered `COSE_X509` certificate chain (RFC 9360 §2, end-entity first).
#[derive(Debug, Clone)]
pub struct CoseCertificateChain {
    certificates: Vec<X509Certificate>,
}

impl CoseCertificateChain {
    pub fn new(certificates: Vec<X509Certificate>) -> Result<Self> {
        if certificates.is_empty() {
            return Err(CoseError::new(
                "A certificate chain must hold at least one certificate!",
            ));
        }
        Ok(Self { certificates })
    }

    pub fn certificates(&self) -> &[X509Certificate] {
        &self.certificates
    }

    pub fn end_entity(&self) -> &X509Certificate {
        &self.certificates[0]
    }

    pub fn public_key(&self) -> &CoseKey {
        &self.end_entity().public_key
    }

    /// Parse a `COSE_X509` (`bstr / [ 2*certs: bstr ]`).
    pub fn from_cbor(value: &CborValue) -> Result<Self> {
        let mut encoded: Vec<&[u8]> = Vec::new();
        match value {
            CborValue::Bytes(b) => encoded.push(b.as_slice()),
            CborValue::Array(items) => {
                if items.len() < 2 {
                    return Err(CoseError::new(
                        "A COSE_X509 of fewer than two certificates must be a bare byte string, not an array!",
                    ));
                }
                for item in items {
                    let b = cbor_as_bytes(item).ok_or_else(|| {
                        CoseError::new("Every certificate of a COSE_X509 must be a byte string!")
                    })?;
                    encoded.push(b);
                }
            }
            other => {
                return Err(CoseError::new(format!(
                    "A COSE_X509 must be a byte string or an array of them, but was a CBOR {}!",
                    cbor_type_name(other)
                )));
            }
        }

        let mut certs = Vec::with_capacity(encoded.len());
        for (idx, der) in encoded.into_iter().enumerate() {
            let cert = X509Certificate::parse(der).map_err(|e| {
                CoseError::new(format!(
                    "The certificate at position {idx} of the COSE_X509 could not be read: {e}"
                ))
            })?;
            certs.push(cert);
        }
        Self::new(certs)
    }

    /// Encode to CBOR (`bstr` for 1 certificate, `array` for 2+).
    pub fn to_cbor(&self) -> CborValue {
        if self.certificates.len() == 1 {
            CborValue::Bytes(self.certificates[0].encoded.clone())
        } else {
            CborValue::Array(
                self.certificates
                    .iter()
                    .map(|c| CborValue::Bytes(c.encoded.clone()))
                    .collect(),
            )
        }
    }

    /// Validate this certificate chain to one of the supplied `trust_anchors`.
    pub fn validate(
        &self,
        trust_anchors: &[X509Certificate],
        options: &ChainValidationOptions,
    ) -> Verification {
        let length = check_chain_length(self.certificates.len(), options);
        if !length.is_verified() {
            return length;
        }

        let at = options.at.unwrap_or_else(UtcTimestamp::now);

        if trust_anchors.is_empty() {
            return Verification::not_verified(
                "A certificate chain can not be validated without at least one trust anchor!",
            );
        }

        for cert in &self.certificates {
            let valid = cert.is_valid_at(at);
            if !valid.is_verified() {
                return valid;
            }
        }

        if !self.end_entity().allows(key_usage::DIGITAL_SIGNATURE) {
            return Verification::not_verified(format!(
                "The end-entity certificate '{}' is not allowed to create digital signatures!",
                self.end_entity().subject
            ));
        }

        let last = self.certificates.last().unwrap();
        if trust_anchors.iter().any(|anchor| anchor.equals(last)) {
            let links = self.verify_links();
            if !links.is_verified() {
                return links;
            }
            let path: Vec<&X509Certificate> = self.certificates.iter().collect();
            return validate_path(&path, options);
        }

        let mut failure = Verification::not_verified(format!(
            "The certificate chain ends at '{}', which is neither a trust anchor nor issued by one!",
            last.subject
        ));
        // The links below do not depend on the candidate anchor, so check them once.
        let mut links_checked = false;
        for issuer in trust_anchors {
            if !last.issuer.equivalent_to(&issuer.subject) {
                continue;
            }
            let issued = last.verify_signed_by(issuer);
            if !issued.is_verified() {
                failure = issued;
                continue;
            }
            if !links_checked {
                let links = self.verify_links();
                if !links.is_verified() {
                    return links;
                }
                links_checked = true;
            }
            let valid = issuer.is_valid_at(at);
            if !valid.is_verified() {
                failure = valid;
                continue;
            }
            let allowed = may_issue(issuer);
            if !allowed.is_verified() {
                failure = allowed;
                continue;
            }
            let mut path: Vec<&X509Certificate> = self.certificates.iter().collect();
            path.push(issuer);
            let res = validate_path(&path, options);
            if res.is_verified() {
                return res;
            }
            failure = res;
        }
        failure
    }

    /// Check that each certificate was issued by the next one, from the anchor's end downwards.
    ///
    /// An issuer is authenticated before its key checks anything, so a sender without a
    /// certified key cannot make this verify a long chain of its own certificates.
    fn verify_links(&self) -> Verification {
        for pair in self.certificates.windows(2).rev() {
            let (certificate, issuer) = (&pair[0], &pair[1]);
            let allowed = may_issue(issuer);
            if !allowed.is_verified() {
                return allowed;
            }
            let issued = certificate.verify_signed_by(issuer);
            if !issued.is_verified() {
                return issued;
            }
        }
        Verification::verified()
    }
}

/// The raw `x5chain` of one signer's header buckets, the protected one first.
pub(crate) fn x5chain_of<'a>(
    protected: &'a CoseHeaders,
    unprotected: &'a CoseHeaders,
) -> Option<&'a CborValue> {
    protected
        .get_int(header_label::X5_CHAIN)
        .or_else(|| unprotected.get_int(header_label::X5_CHAIN))
}

pub(crate) fn certificate_chain_of(
    protected: &CoseHeaders,
    unprotected: &CoseHeaders,
) -> Result<Option<CoseCertificateChain>> {
    x5chain_of(protected, unprotected)
        .map(CoseCertificateChain::from_cbor)
        .transpose()
}

pub(crate) fn certificate_thumbprint_of(
    protected: &CoseHeaders,
    unprotected: &CoseHeaders,
) -> Result<Option<CoseCertificateHash>> {
    protected
        .get_int(header_label::X5_T)
        .or_else(|| unprotected.get_int(header_label::X5_T))
        .map(CoseCertificateHash::from_cbor)
        .transpose()
}

fn may_issue(cert: &X509Certificate) -> Verification {
    if !cert.is_certificate_authority() {
        return Verification::not_verified(format!(
            "The certificate '{}' issued another one although it is not a certification authority!",
            cert.subject
        ));
    }
    if !cert.allows(key_usage::KEY_CERT_SIGN) {
        return Verification::not_verified(format!(
            "The certificate '{}' issued another one although it is not allowed to sign certificates!",
            cert.subject
        ));
    }
    Verification::verified()
}

fn validate_path(path: &[&X509Certificate], options: &ChainValidationOptions) -> Verification {
    let purpose = options.required_extended_key_usage.as_deref();
    let policy = options.required_certificate_policy.as_deref();
    if policy == Some("2.5.29.32.0") || purpose == Some("2.5.29.37.0") {
        return Verification::not_verified(
            "An application must request a specific policy or purpose OID!",
        );
    }

    let mut intermediates: usize = 0;
    for (index, cert) in path.iter().enumerate() {
        let subject = cert.subject.format_dn();
        if !cert.unsupported_extensions.is_empty() {
            return Verification::not_verified(format!(
                "Unsupported X.509 extension on '{subject}': {}!",
                cert.unsupported_extensions.join(", ")
            ));
        }

        if let Some(req_purpose) = purpose {
            match &cert.extended_key_usage {
                None => {
                    if index == 0 {
                        return Verification::not_verified(format!(
                            "Certificate '{subject}' does not permit extendedKeyUsage '{req_purpose}'!"
                        ));
                    }
                }
                Some(usage) => {
                    if !usage.iter().any(|u| u == req_purpose)
                        && (index == 0 || !usage.iter().any(|u| u == "2.5.29.37.0"))
                    {
                        return Verification::not_verified(format!(
                            "Certificate '{subject}' does not permit extendedKeyUsage '{req_purpose}'!"
                        ));
                    }
                }
            }
        } else if let Some(usage) = &cert.extended_key_usage {
            if !usage.iter().any(|u| u == "2.5.29.37.0") {
                return Verification::not_verified(format!(
                    "Certificate '{subject}' restricts extendedKeyUsage. Specify required_extended_key_usage!"
                ));
            }
        }

        if let Some(req_policy) = policy {
            if index == 0 || index < path.len() - 1 {
                let has_policy = cert
                    .certificate_policies
                    .as_ref()
                    .is_some_and(|p| p.iter().any(|o| o == req_policy));
                if !has_policy {
                    return Verification::not_verified(format!(
                        "Certificate '{subject}' does not assert certificate policy '{req_policy}'!"
                    ));
                }
            }
        }

        if let Some(limit) = cert.basic_constraints.and_then(|bc| bc.path_length) {
            if intermediates > limit {
                return Verification::not_verified(format!(
                    "Certificate '{subject}' exceeds its pathLenConstraint of {limit}!"
                ));
            }
        }

        if let Some(nc) = &cert.name_constraints {
            if !cert.is_certificate_authority() {
                return Verification::not_verified("Only a CA may impose name constraints!");
            }
            for (child, &below) in path[..index].iter().enumerate() {
                if child != 0 && below.issuer.equivalent_to(&below.subject) {
                    continue;
                }
                if !permits_names(nc, below) {
                    return Verification::not_verified(format!(
                        "Certificate '{}' violates name constraints of '{subject}'!",
                        below.subject
                    ));
                }
            }
        }

        if index > 0 && !cert.issuer.equivalent_to(&cert.subject) {
            intermediates += 1;
        }
    }

    Verification::verified()
}

/// A `COSE_CertHash` (`x5t`, RFC 9360 §2): `[ hashAlg: int, hashValue: bstr ]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseCertificateHash {
    pub algorithm: CoseAlgorithm,
    pub value: Vec<u8>,
}

fn usable_hash_of(algorithm: CoseAlgorithm) -> Option<DigestAlgorithm> {
    if algorithm.family() == AlgorithmFamily::Hash {
        algorithm.hash()
    } else {
        None
    }
}

fn not_usable_hash_error(algorithm: CoseAlgorithm, where_str: &str) -> String {
    if algorithm.family() == AlgorithmFamily::Hash {
        format!(
            "The COSE algorithm '{}'{where_str} is a hash algorithm this implementation does not compute!",
            algorithm.name()
        )
    } else {
        format!(
            "The COSE algorithm '{}'{where_str} is not a hash algorithm!",
            algorithm.name()
        )
    }
}

impl CoseCertificateHash {
    pub fn new(algorithm: CoseAlgorithm, value: Vec<u8>) -> Self {
        Self { algorithm, value }
    }

    /// Compute the thumbprint of `certificate` using `algorithm` (e.g. `CoseAlgorithm::Sha256`).
    pub fn from_certificate(
        certificate: &X509Certificate,
        algorithm: CoseAlgorithm,
    ) -> Result<Self> {
        let hash = usable_hash_of(algorithm)
            .ok_or_else(|| CoseError::new(not_usable_hash_error(algorithm, "")))?;
        Ok(Self {
            algorithm,
            value: certificate.thumbprint(hash),
        })
    }

    pub fn from_cbor(value: &CborValue) -> Result<Self> {
        let CborValue::Array(items) = value else {
            return Err(CoseError::new(format!(
                "A COSE_CertHash must be a CBOR array, but was a CBOR {}!",
                cbor_type_name(value)
            )));
        };
        if items.len() != 2 {
            return Err(CoseError::new(format!(
                "A COSE_CertHash must hold exactly two elements, but held {}!",
                items.len()
            )));
        }
        let hash_bytes = cbor_as_bytes(&items[1]).ok_or_else(|| {
            CoseError::new("The hash value of a COSE_CertHash must be a byte string!")
        })?;
        let alg_id = cbor_as_i64(&items[0]).ok_or_else(|| {
            CoseError::new("The hash algorithm of a COSE_CertHash must be an integer!")
        })?;
        let alg = CoseAlgorithm::from_id(alg_id).ok_or_else(|| {
            CoseError::new(format!(
                "The COSE algorithm {alg_id} of the COSE_CertHash is not registered!"
            ))
        })?;
        if usable_hash_of(alg).is_none() {
            return Err(CoseError::new(not_usable_hash_error(
                alg,
                " of the COSE_CertHash",
            )));
        }
        Ok(Self {
            algorithm: alg,
            value: hash_bytes.to_vec(),
        })
    }

    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Int(BigInt::from_i64(self.algorithm.id())),
            CborValue::Bytes(self.value.clone()),
        ])
    }

    pub fn matches(&self, certificate: &X509Certificate) -> Verification {
        let Some(hash) = usable_hash_of(self.algorithm) else {
            return Verification::not_verified(not_usable_hash_error(
                self.algorithm,
                " of the certificate thumbprint",
            ));
        };
        let computed = certificate.thumbprint(hash);
        if tags_equal(&computed, &self.value) {
            Verification::verified()
        } else {
            Verification::not_verified(format!(
                "The certificate thumbprint does not match the certificate '{}'!",
                certificate.subject
            ))
        }
    }
}
