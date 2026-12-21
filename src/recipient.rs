/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! `COSE_recipient` (RFC 9052 §5.1): `direct`, AES Key Wrap (`A128KW`/`A192KW`/`A256KW`),
//! `ECDH-ES + HKDF-256/512`, and `ECDH-ES + A128KW/A192KW/A256KW`.

use metrological_cbor::cbor::CborValue;
use metrological_cbor::BigInt;

use crate::aead::{aes_key_unwrap, aes_key_wrap};
use crate::algorithm::{AlgorithmFamily, CoseAlgorithm};
use crate::cbor_bridge::{cbor_as_bytes, cbor_type_name, CoseParseLimits};
use crate::curve::{CoseCurve, KEY_TYPE_EC2, KEY_TYPE_OKP, KEY_TYPE_SYMMETRIC};
use crate::ecdh::{ecdh_shared_secret, kdf_context, KdfContextParts, PartyInfo, PartyNonce};
use crate::errors::{CoseError, Result};
use crate::hash::{hkdf_derive, DigestAlgorithm};
use crate::headers::CoseHeaders;
use crate::key::{CoseKey, CoseKeyOperation, CoseKeyParts};
use crate::labels::{header_label, int_label};
use crate::x509::X509Certificate;
use crate::x5chain::CoseCertificateHash;

/// Options for building a `direct` or key-wrap recipient.
#[derive(Debug, Clone, Default)]
pub struct RecipientOptions<'a> {
    pub key_identifier: Option<Option<&'a [u8]>>,
    pub recipients: Vec<CoseRecipient>,
}

/// Options for building an ECDH-ES recipient.
#[derive(Debug, Clone, Default)]
pub struct EcdhRecipientOptions<'a> {
    pub key_identifier: Option<Option<&'a [u8]>>,
    pub recipients: Vec<CoseRecipient>,
    pub salt: Option<&'a [u8]>,
    pub party_u: Option<PartyInfo>,
    pub party_v: Option<PartyInfo>,
    pub certificate_thumbprint: Option<CoseCertificateHash>,
}

/// Result of direct ECDH-ES key agreement: recipient structure + agreed symmetric content key.
#[derive(Debug, Clone)]
pub struct AgreedRecipient {
    pub recipient: CoseRecipient,
    pub content_key: CoseKey,
}

/// A `COSE_recipient` structure (RFC 9052 §5.1).
#[derive(Debug, Clone, PartialEq)]
pub struct CoseRecipient {
    pub protected_header_bytes: Vec<u8>,
    pub protected_header: CoseHeaders,
    pub unprotected_header: CoseHeaders,
    pub ciphertext: Vec<u8>,
    pub recipients: Vec<CoseRecipient>,
}

impl CoseRecipient {
    pub fn new(
        protected_header_bytes: Vec<u8>,
        unprotected_header: Option<CoseHeaders>,
        ciphertext: Vec<u8>,
        recipients: Vec<CoseRecipient>,
    ) -> Result<Self> {
        let protected_header = CoseHeaders::parse_protected(&protected_header_bytes)?;
        Ok(Self {
            protected_header_bytes,
            protected_header,
            unprotected_header: unprotected_header.unwrap_or_else(CoseHeaders::empty),
            ciphertext,
            recipients,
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

    pub fn certificate_thumbprint(&self) -> Result<Option<CoseCertificateHash>> {
        match self.parameter(header_label::X5_T) {
            None => Ok(None),
            Some(v) => Ok(Some(CoseCertificateHash::from_cbor(v)?)),
        }
    }

    /// Whether this recipient may be intended for `certificate` (matching `x5t` if present).
    pub fn is_for(&self, certificate: &X509Certificate) -> bool {
        match self.certificate_thumbprint() {
            Ok(None) => true,
            Ok(Some(t)) => t.matches(certificate).is_verified(),
            Err(_) => false,
        }
    }

    /// Build a `direct` recipient (RFC 9053 §6.1.1).
    pub fn direct(key: &CoseKey, options: &RecipientOptions<'_>) -> Result<Self> {
        require_symmetric(key, "A direct recipient")?;
        let kid = match options.key_identifier {
            None => key.key_identifier.as_deref(),
            Some(explicit) => explicit,
        };
        Self::new(
            Vec::new(),
            Some(headers_for(CoseAlgorithm::Direct, kid)?),
            Vec::new(),
            options.recipients.clone(),
        )
    }

    /// Build an AES Key Wrap recipient (`A128KW`, `A192KW`, or `A256KW`).
    pub fn key_wrap(
        content_key: &[u8],
        kek_key: &CoseKey,
        options: &RecipientOptions<'_>,
    ) -> Result<Self> {
        require_symmetric(kek_key, "A key-wrap recipient")?;
        let kek = kek_key.private_key_bytes()?;
        let alg = key_wrap_algorithm_for(kek.len())?;
        kek_key.require_algorithm(alg)?;
        kek_key.require_operation(&[CoseKeyOperation::WrapKey, CoseKeyOperation::Encrypt])?;
        let kid = match options.key_identifier {
            None => kek_key.key_identifier.as_deref(),
            Some(explicit) => explicit,
        };
        let wrapped = aes_key_wrap(&kek, content_key)?;
        Self::new(
            Vec::new(),
            Some(headers_for(alg, kid)?),
            wrapped,
            options.recipients.clone(),
        )
    }

    /// Build a direct ECDH-ES recipient (`ECDH-ES + HKDF-256` or `HKDF-512`), returning
    /// both the recipient structure and the derived symmetric content key.
    pub fn ecdh_direct(
        recipient_key: &CoseKey,
        ephemeral_key: &CoseKey,
        content_algorithm: CoseAlgorithm,
        ecdh_algorithm: CoseAlgorithm,
        options: &EcdhRecipientOptions<'_>,
    ) -> Result<AgreedRecipient> {
        if ecdh_algorithm.family() != AlgorithmFamily::EcdhDirect {
            return Err(CoseError::new(format!(
                "The COSE algorithm '{}' is not a direct ECDH key agreement algorithm!",
                ecdh_algorithm.name()
            )));
        }
        let key_length = content_key_size_of(content_algorithm)?;
        let protected_bytes = protected_for(ecdh_algorithm)?;
        let secret = agree(ephemeral_key, recipient_key, ecdh_algorithm)?;
        let context = kdf_context(&KdfContextParts {
            algorithm_id: content_algorithm.id(),
            key_length,
            protected_bytes: &protected_bytes,
            party_u: options.party_u.as_ref(),
            party_v: options.party_v.as_ref(),
        })?;
        let derived = hkdf_derive(
            hash_of(ecdh_algorithm)?,
            &secret,
            &context,
            key_length,
            options.salt,
        )?;
        let unprotected = ecdh_headers_for(ephemeral_key, options, recipient_key)?;
        let recipient = Self::new(
            protected_bytes,
            Some(unprotected),
            Vec::new(),
            options.recipients.clone(),
        )?;
        let content_key = CoseKey::from_symmetric_key(
            &derived,
            CoseKeyParts {
                algorithm: Some(content_algorithm),
                ..Default::default()
            },
        )?;
        Ok(AgreedRecipient {
            recipient,
            content_key,
        })
    }

    /// Build an ECDH-ES + AES Key Wrap recipient (`ECDH-ES + A128KW/A192KW/A256KW`).
    pub fn ecdh_key_wrap(
        content_key: &[u8],
        recipient_key: &CoseKey,
        ephemeral_key: &CoseKey,
        ecdh_algorithm: CoseAlgorithm,
        options: &EcdhRecipientOptions<'_>,
    ) -> Result<Self> {
        if ecdh_algorithm.family() != AlgorithmFamily::EcdhKeyWrap {
            return Err(CoseError::new(format!(
                "The COSE algorithm '{}' is not an ECDH key agreement with key wrap!",
                ecdh_algorithm.name()
            )));
        }
        let kek_len = ecdh_algorithm.key_size().ok_or_else(|| {
            CoseError::new(format!(
                "Algorithm '{}' has no KEK size!",
                ecdh_algorithm.name()
            ))
        })?;
        let kw_alg = key_wrap_algorithm_for(kek_len)?;
        let protected_bytes = protected_for(ecdh_algorithm)?;
        let secret = agree(ephemeral_key, recipient_key, ecdh_algorithm)?;
        let context = kdf_context(&KdfContextParts {
            algorithm_id: kw_alg.id(),
            key_length: kek_len,
            protected_bytes: &protected_bytes,
            party_u: options.party_u.as_ref(),
            party_v: options.party_v.as_ref(),
        })?;
        let kek = hkdf_derive(
            hash_of(ecdh_algorithm)?,
            &secret,
            &context,
            kek_len,
            options.salt,
        )?;
        let wrapped = aes_key_wrap(&kek, content_key)?;
        let unprotected = ecdh_headers_for(ephemeral_key, options, recipient_key)?;
        Self::new(
            protected_bytes,
            Some(unprotected),
            wrapped,
            options.recipients.clone(),
        )
    }

    /// Recover the content key using `key`, returning `None` if this recipient is not for `key`.
    pub fn content_key(
        &self,
        key: &CoseKey,
        content_algorithm: Option<CoseAlgorithm>,
    ) -> Option<Vec<u8>> {
        let alg = self.algorithm()?;
        if !self.protected_header.permits_algorithm(alg)
            || !self.unprotected_header.permits_algorithm(alg)
        {
            return None;
        }

        if matches!(
            alg.family(),
            AlgorithmFamily::EcdhDirect | AlgorithmFamily::EcdhKeyWrap
        ) {
            return self.agreed_content_key(alg, key, content_algorithm);
        }

        if key.key_type != KEY_TYPE_SYMMETRIC {
            return None;
        }

        match alg.family() {
            AlgorithmFamily::Direct => {
                if !self.protected_header_bytes.is_empty() || !self.ciphertext.is_empty() {
                    return None;
                }
                let content = content_algorithm.or(key.algorithm);
                if let Some(c) = content {
                    key.require_algorithm(c).ok()?;
                    match c.family() {
                        AlgorithmFamily::Hmac => {
                            key.require_operation(&[CoseKeyOperation::MacVerify]).ok()?;
                        }
                        AlgorithmFamily::AesGcm | AlgorithmFamily::ChaCha20Poly1305 => {
                            key.require_operation(&[
                                CoseKeyOperation::Decrypt,
                                CoseKeyOperation::UnwrapKey,
                            ])
                            .ok()?;
                        }
                        _ => return None,
                    }
                } else if key.key_operations.is_some() {
                    return None;
                }
                key.private_key_bytes().ok()
            }
            AlgorithmFamily::KeyWrap => {
                if alg.key_size() != key.k.as_ref().map(Vec::len) {
                    return None;
                }
                key.require_algorithm(alg).ok()?;
                key.require_operation(&[CoseKeyOperation::UnwrapKey, CoseKeyOperation::Decrypt])
                    .ok()?;
                let kek = key.private_key_bytes().ok()?;
                aes_key_unwrap(&kek, &self.ciphertext)
            }
            _ => None,
        }
    }

    fn agreed_content_key(
        &self,
        alg: CoseAlgorithm,
        key: &CoseKey,
        content_algorithm: Option<CoseAlgorithm>,
    ) -> Option<Vec<u8>> {
        if (key.key_type != KEY_TYPE_EC2 && key.key_type != KEY_TYPE_OKP) || !key.is_private() {
            return None;
        }
        let ephemeral_val = self.parameter(header_label::EPHEMERAL_KEY)?;
        let ephemeral = CoseKey::parse_cbor(ephemeral_val).ok()?;
        if ephemeral.key_type != key.key_type || ephemeral.curve_id != key.curve_id {
            return None;
        }
        let secret = agree(key, &ephemeral, alg).ok()?;
        let salt = self.bytes_parameter(header_label::SALT).ok()?;
        let party_u = self
            .party_info(
                header_label::PARTY_U_IDENTITY,
                header_label::PARTY_U_NONCE,
                header_label::PARTY_U_OTHER,
            )
            .ok()?;
        let party_v = self
            .party_info(
                header_label::PARTY_V_IDENTITY,
                header_label::PARTY_V_NONCE,
                header_label::PARTY_V_OTHER,
            )
            .ok()?;

        if alg.family() == AlgorithmFamily::EcdhDirect {
            let content_alg = content_algorithm?;
            if !self.ciphertext.is_empty() {
                return None;
            }
            let key_length = content_key_size_of(content_alg).ok()?;
            let ctx = kdf_context(&KdfContextParts {
                algorithm_id: content_alg.id(),
                key_length,
                protected_bytes: &self.protected_header_bytes,
                party_u: Some(&party_u),
                party_v: Some(&party_v),
            })
            .ok()?;
            return hkdf_derive(
                hash_of(alg).ok()?,
                &secret,
                &ctx,
                key_length,
                salt.as_deref(),
            )
            .ok();
        }

        let kek_len = alg.key_size()?;
        let kw_alg = key_wrap_algorithm_for(kek_len).ok()?;
        let ctx = kdf_context(&KdfContextParts {
            algorithm_id: kw_alg.id(),
            key_length: kek_len,
            protected_bytes: &self.protected_header_bytes,
            party_u: Some(&party_u),
            party_v: Some(&party_v),
        })
        .ok()?;
        let kek = hkdf_derive(hash_of(alg).ok()?, &secret, &ctx, kek_len, salt.as_deref()).ok()?;
        aes_key_unwrap(&kek, &self.ciphertext)
    }

    fn parameter(&self, id: i64) -> Option<&CborValue> {
        self.protected_header
            .get_int(id)
            .or_else(|| self.unprotected_header.get_int(id))
    }

    fn bytes_parameter(&self, id: i64) -> Result<Option<Vec<u8>>> {
        match self.parameter(id) {
            None => Ok(None),
            Some(v) => {
                let b = cbor_as_bytes(v).ok_or_else(|| {
                    CoseError::new("An ECDH header parameter must be a byte string!")
                })?;
                Ok(Some(b.to_vec()))
            }
        }
    }

    fn party_info(&self, id_lbl: i64, nonce_lbl: i64, other_lbl: i64) -> Result<PartyInfo> {
        let nonce = match self.parameter(nonce_lbl) {
            None => None,
            Some(CborValue::Bytes(b)) => Some(PartyNonce::Bytes(b.clone())),
            Some(CborValue::Int(n)) => {
                let v = n
                    .to_i64()
                    .ok_or_else(|| CoseError::new("Party nonce integer out of range!"))?;
                Some(PartyNonce::Int(v))
            }
            Some(_) => {
                return Err(CoseError::new(
                    "A party nonce must be a byte string or an integer!",
                ));
            }
        };
        Ok(PartyInfo {
            identity: self.bytes_parameter(id_lbl)?,
            nonce,
            other: self.bytes_parameter(other_lbl)?,
        })
    }

    pub fn to_cbor(&self) -> CborValue {
        let mut items = vec![
            CborValue::Bytes(self.protected_header_bytes.clone()),
            self.unprotected_header.to_cbor(),
            CborValue::Bytes(self.ciphertext.clone()),
        ];
        if !self.recipients.is_empty() {
            items.push(CborValue::Array(
                self.recipients.iter().map(Self::to_cbor).collect(),
            ));
        }
        CborValue::Array(items)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        crate::cbor_bridge::encode_preserve(&self.to_cbor())
    }
}

/// Parse an array of `COSE_recipient` items with shared depth & count budgets.
pub(crate) fn parse_recipients(
    items: &[CborValue],
    limits: &CoseParseLimits,
) -> Result<Vec<CoseRecipient>> {
    let mut count = 0usize;
    parse_level(items, 1, limits, &mut count)
}

fn parse_level(
    items: &[CborValue],
    depth: usize,
    limits: &CoseParseLimits,
    count: &mut usize,
) -> Result<Vec<CoseRecipient>> {
    if depth > limits.max_recipient_depth {
        return Err(CoseError::new(format!(
            "COSE recipient depth limit exceeded (maximum {})!",
            limits.max_recipient_depth
        )));
    }
    *count += items.len();
    if *count > limits.max_recipients {
        return Err(CoseError::new(format!(
            "COSE recipient count limit exceeded (maximum {})!",
            limits.max_recipients
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    for value in items {
        let CborValue::Array(elems) = value else {
            return Err(CoseError::new(format!(
                "A COSE_recipient must be a CBOR array, got {}!",
                cbor_type_name(value)
            )));
        };
        if elems.len() != 3 && elems.len() != 4 {
            return Err(CoseError::new(format!(
                "A COSE_recipient must have 3 or 4 elements, got {}!",
                elems.len()
            )));
        }
        let protected_bytes = cbor_as_bytes(&elems[0]).ok_or_else(|| {
            CoseError::new("The protected header bucket of COSE_recipient must be a byte string!")
        })?;
        let unprotected = CoseHeaders::parse(&elems[1])?;
        let ciphertext = match &elems[2] {
            CborValue::Bytes(b) => b.clone(),
            CborValue::Null => Vec::new(),
            _ => {
                return Err(CoseError::new(
                    "The ciphertext of COSE_recipient must be a byte string or null!",
                ));
            }
        };
        let nested = if elems.len() == 4 {
            let CborValue::Array(sub) = &elems[3] else {
                return Err(CoseError::new(
                    "Nested recipients of COSE_recipient must be a non-empty array!",
                ));
            };
            if sub.is_empty() {
                return Err(CoseError::new(
                    "Nested recipients of COSE_recipient must be non-empty!",
                ));
            }
            parse_level(sub, depth + 1, limits, count)?
        } else {
            Vec::new()
        };
        out.push(CoseRecipient::new(
            protected_bytes.to_vec(),
            Some(unprotected),
            ciphertext,
            nested,
        )?);
    }
    Ok(out)
}

pub fn key_wrap_algorithm_for(key_size: usize) -> Result<CoseAlgorithm> {
    match key_size {
        16 => Ok(CoseAlgorithm::A128Kw),
        24 => Ok(CoseAlgorithm::A192Kw),
        32 => Ok(CoseAlgorithm::A256Kw),
        n => Err(CoseError::new(format!(
            "AES key wrap needs a 16, 24, or 32-byte KEK, got {n}!"
        ))),
    }
}

pub(crate) fn require_recipients_compatible(
    recipients: &[CoseRecipient],
    what: &str,
) -> Result<()> {
    if recipients.len() > 1
        && recipients
            .iter()
            .any(|r| r.algorithm().map(CoseAlgorithm::family) == Some(AlgorithmFamily::EcdhDirect))
    {
        return Err(CoseError::new(format!(
            "{what} with a direct ECDH key agreement recipient may have only that one recipient!"
        )));
    }
    Ok(())
}

fn require_symmetric(key: &CoseKey, what: &str) -> Result<()> {
    if key.key_type != KEY_TYPE_SYMMETRIC {
        return Err(CoseError::new(format!(
            "{what} needs a Symmetric COSE key, got key type {}!",
            key.key_type
        )));
    }
    Ok(())
}

fn headers_for(alg: CoseAlgorithm, kid: Option<&[u8]>) -> Result<CoseHeaders> {
    let mut params = vec![(int_label(header_label::ALGORITHM), alg.to_cbor())];
    if let Some(k) = kid {
        params.push((
            int_label(header_label::KEY_IDENTIFIER),
            CborValue::Bytes(k.to_vec()),
        ));
    }
    CoseHeaders::new(params)
}

fn agree(private_key: &CoseKey, public_key: &CoseKey, alg: CoseAlgorithm) -> Result<Vec<u8>> {
    private_key.require_algorithm(alg)?;
    public_key.require_algorithm(alg)?;
    private_key.require_operation(&[CoseKeyOperation::DeriveKey, CoseKeyOperation::DeriveBits])?;
    if let Some(ops) = &public_key.key_operations {
        match ops {
            CborValue::Array(items) if items.is_empty() => {}
            _ => {
                return Err(CoseError::new(
                    "ECDH requires empty or absent key_ops on the public key!",
                ));
            }
        }
    }

    let curve = require_agreement_curve(private_key, "The private key")?;
    let pub_curve = require_agreement_curve(public_key, "The public key")?;
    if pub_curve != curve {
        return Err(CoseError::new(format!(
            "ECDH needs both keys on the same curve, got '{}' and '{}'!",
            curve.name(),
            pub_curve.name()
        )));
    }
    if !private_key.is_private() {
        return Err(CoseError::new("ECDH needs the private half of the key!"));
    }
    ecdh_shared_secret(
        curve,
        &private_key.private_key_bytes()?,
        &public_key.public_key_bytes()?,
    )
}

fn require_agreement_curve(key: &CoseKey, what: &str) -> Result<CoseCurve> {
    if key.key_type != KEY_TYPE_EC2 && key.key_type != KEY_TYPE_OKP {
        return Err(CoseError::new(format!("{what} is not an EC2 or OKP key!")));
    }
    let curve = key.require_curve()?;
    if !curve.is_ecdh() {
        return Err(CoseError::new(format!(
            "{what} is on '{}', which is not a key agreement curve!",
            curve.name()
        )));
    }
    Ok(curve)
}

pub(crate) fn content_key_size_of(alg: CoseAlgorithm) -> Result<usize> {
    if alg.is_content_encryption() {
        if let Some(sz) = alg.key_size() {
            return Ok(sz);
        }
    }
    if alg.family() == AlgorithmFamily::Hmac {
        if let Some(h) = alg.hash() {
            return Ok(h.output_len());
        }
    }
    Err(CoseError::new(format!(
        "The COSE algorithm '{}' is not a content algorithm a key can be agreed for!",
        alg.name()
    )))
}

fn hash_of(alg: CoseAlgorithm) -> Result<DigestAlgorithm> {
    alg.hash().ok_or_else(|| {
        CoseError::new(format!(
            "The COSE algorithm '{}' names no HKDF hash!",
            alg.name()
        ))
    })
}

fn protected_for(alg: CoseAlgorithm) -> Result<Vec<u8>> {
    CoseHeaders::new(vec![(int_label(header_label::ALGORITHM), alg.to_cbor())])?
        .to_protected_bytes()
}

fn ecdh_headers_for(
    ephemeral_key: &CoseKey,
    options: &EcdhRecipientOptions<'_>,
    recipient_key: &CoseKey,
) -> Result<CoseHeaders> {
    let mut params = vec![(
        int_label(header_label::EPHEMERAL_KEY),
        ephemeral_public_key_cbor(ephemeral_key)?,
    )];

    if let Some(salt) = options.salt {
        params.push((
            int_label(header_label::SALT),
            CborValue::Bytes(salt.to_vec()),
        ));
    }
    if let Some(pu) = &options.party_u {
        push_party_headers(
            &mut params,
            pu,
            header_label::PARTY_U_IDENTITY,
            header_label::PARTY_U_NONCE,
            header_label::PARTY_U_OTHER,
        );
    }
    if let Some(pv) = &options.party_v {
        push_party_headers(
            &mut params,
            pv,
            header_label::PARTY_V_IDENTITY,
            header_label::PARTY_V_NONCE,
            header_label::PARTY_V_OTHER,
        );
    }

    let kid = match options.key_identifier {
        None => recipient_key.key_identifier.as_deref(),
        Some(explicit) => explicit,
    };
    if let Some(k) = kid {
        params.push((
            int_label(header_label::KEY_IDENTIFIER),
            CborValue::Bytes(k.to_vec()),
        ));
    }
    if let Some(x5t) = &options.certificate_thumbprint {
        params.push((int_label(header_label::X5_T), x5t.to_cbor()));
    }

    CoseHeaders::new(params)
}

fn push_party_headers(
    params: &mut Vec<(CborValue, CborValue)>,
    party: &PartyInfo,
    id_lbl: i64,
    nonce_lbl: i64,
    other_lbl: i64,
) {
    if let Some(id) = &party.identity {
        params.push((int_label(id_lbl), CborValue::Bytes(id.clone())));
    }
    match &party.nonce {
        Some(PartyNonce::Bytes(b)) => {
            params.push((int_label(nonce_lbl), CborValue::Bytes(b.clone())))
        }
        Some(PartyNonce::Int(n)) => {
            params.push((int_label(nonce_lbl), CborValue::Int(BigInt::from_i64(*n))));
        }
        None => {}
    }
    if let Some(other) = &party.other {
        params.push((int_label(other_lbl), CborValue::Bytes(other.clone())));
    }
}

fn ephemeral_public_key_cbor(key: &CoseKey) -> Result<CborValue> {
    let curve = require_agreement_curve(key, "The ephemeral key")?;
    let pub_bytes = key.public_key_bytes()?;
    if key.key_type == KEY_TYPE_OKP {
        return Ok(CborValue::Map(vec![
            (
                CborValue::Int(BigInt::from_i64(1)),
                CborValue::Int(BigInt::from_i64(KEY_TYPE_OKP)),
            ),
            (
                CborValue::Int(BigInt::from_i64(-1)),
                CborValue::Int(BigInt::from_i64(curve.id())),
            ),
            (
                CborValue::Int(BigInt::from_i64(-2)),
                CborValue::Bytes(pub_bytes),
            ),
        ]));
    }
    let field_size = curve.field_size();
    Ok(CborValue::Map(vec![
        (
            CborValue::Int(BigInt::from_i64(1)),
            CborValue::Int(BigInt::from_i64(KEY_TYPE_EC2)),
        ),
        (
            CborValue::Int(BigInt::from_i64(-1)),
            CborValue::Int(BigInt::from_i64(curve.id())),
        ),
        (
            CborValue::Int(BigInt::from_i64(-2)),
            CborValue::Bytes(pub_bytes[1..1 + field_size].to_vec()),
        ),
        (
            CborValue::Int(BigInt::from_i64(-3)),
            CborValue::Bytes(pub_bytes[1 + field_size..].to_vec()),
        ),
    ]))
}
