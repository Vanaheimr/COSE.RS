/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! `COSE_Signature` (RFC 9052 §4.1) and `COSE_Countersignature` (RFC 9338).

use metrological_cbor::cbor::CborValue;

use crate::algorithm::CoseAlgorithm;
use crate::cbor_bridge::{cbor_as_bytes, cbor_type_name, encode_preserve};
use crate::errors::{CoseError, Result};
use crate::headers::CoseHeaders;
use crate::x5chain::{
    certificate_chain_of, certificate_thumbprint_of, CoseCertificateChain, CoseCertificateHash,
};

/// A three-element `COSE_Signature`: `[ protected, unprotected, signature ]`.
#[derive(Debug, Clone, PartialEq)]
pub struct CoseSignature {
    pub protected_header_bytes: Vec<u8>,
    pub protected_header: CoseHeaders,
    pub unprotected_header: CoseHeaders,
    pub signature: Vec<u8>,
}

impl CoseSignature {
    pub fn new(
        protected_header_bytes: Vec<u8>,
        unprotected_header: Option<CoseHeaders>,
        signature: Vec<u8>,
    ) -> Result<Self> {
        let protected_header = CoseHeaders::parse_protected(&protected_header_bytes)?;
        Ok(Self {
            protected_header_bytes,
            protected_header,
            unprotected_header: unprotected_header.unwrap_or_else(CoseHeaders::empty),
            signature,
        })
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

    /// The certificate chain of this signer (RFC 9360), from either header bucket.
    ///
    /// It is untrusted until `CoseSign::verify_with_certificate_chain` has walked it to an
    /// anchor. Returns `Err` when the parameter is present but is not a `COSE_X509`.
    pub fn certificate_chain(&self) -> Result<Option<CoseCertificateChain>> {
        certificate_chain_of(&self.protected_header, &self.unprotected_header)
    }

    /// The certificate thumbprint of this signer, from either header bucket.
    ///
    /// Returns `Err` when the parameter is present but is not a `COSE_CertHash`.
    pub fn certificate_thumbprint(&self) -> Result<Option<CoseCertificateHash>> {
        certificate_thumbprint_of(&self.protected_header, &self.unprotected_header)
    }

    pub fn parse_cbor(value: &CborValue) -> Result<Self> {
        let CborValue::Array(items) = value else {
            return Err(CoseError::new(format!(
                "A COSE_Signature must be a CBOR array, but was a CBOR {}!",
                cbor_type_name(value)
            )));
        };
        if items.len() != 3 {
            return Err(CoseError::new(format!(
                "A COSE_Signature must be a CBOR array of 3 elements, but had {}!",
                items.len()
            )));
        }
        let protected_bytes = cbor_as_bytes(&items[0]).ok_or_else(|| {
            CoseError::new("The protected header bucket of a COSE_Signature must be a byte string!")
        })?;
        let unprotected = CoseHeaders::parse(&items[1])?;
        let sig_bytes = cbor_as_bytes(&items[2]).ok_or_else(|| {
            CoseError::new("The signature of a COSE_Signature must be a byte string!")
        })?;
        Self::new(
            protected_bytes.to_vec(),
            Some(unprotected),
            sig_bytes.to_vec(),
        )
    }

    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.protected_header_bytes.clone()),
            self.unprotected_header.to_cbor(),
            CborValue::Bytes(self.signature.clone()),
        ])
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_preserve(&self.to_cbor())
    }
}
