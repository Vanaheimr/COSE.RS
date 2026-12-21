/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! `COSE_Encrypt0` (CBOR tag 16) and `COSE_Encrypt` (CBOR tag 96) with
//! AES-128/192/256-GCM and ChaCha20/Poly1305 (RFC 9052 §5, RFC 9053 §4).

use metrological_cbor::cbor::CborValue;

use crate::aead::{
    aes_gcm_decrypt, aes_gcm_encrypt, chacha_poly_decrypt, chacha_poly_encrypt, AEAD_NONCE_SIZE,
};
use crate::algorithm::{AlgorithmFamily, CoseAlgorithm};
use crate::cbor_bridge::{
    cbor_as_bytes, cbor_type_name, decode_lenient, encode_preserve, CoseParseLimits,
};
use crate::curve::KEY_TYPE_SYMMETRIC;
use crate::errors::{CoseError, Decryption, Result};
use crate::headers::{
    verify_critical_header_parameters, verify_initialization_vectors, CoseHeaders,
};
use crate::key::{CoseKey, CoseKeyOperation};
use crate::labels::{header_label, int_label};
use crate::recipient::{parse_recipients, require_recipients_compatible, CoseRecipient};
use crate::x509::X509Certificate;

/// CBOR tag for `COSE_Encrypt0`.
pub const COSE_ENCRYPT0_TAG: u64 = 16;
/// CBOR tag for `COSE_Encrypt`.
pub const COSE_ENCRYPT_TAG: u64 = 96;
/// Context string for `COSE_Encrypt0` `Enc_structure`.
pub const ENCRYPT0_CONTEXT: &str = "Encrypt0";
/// Context string for `COSE_Encrypt` `Enc_structure`.
pub const ENCRYPT_CONTEXT: &str = "Encrypt";

/// Encode `Enc_structure = [ context, protected, external_aad ]` (RFC 9052 §5.3).
pub fn enc_structure(
    context: &str,
    protected_header_bytes: &[u8],
    external_aad: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let val = CborValue::Array(vec![
        CborValue::Text(context.to_string()),
        CborValue::Bytes(protected_header_bytes.to_vec()),
        CborValue::Bytes(external_aad.unwrap_or(&[]).to_vec()),
    ]);
    encode_preserve(&val)
}

/// Options for encrypting a `COSE_Encrypt0` or `COSE_Encrypt` message.
#[derive(Debug, Clone)]
pub struct EncryptOptions<'a> {
    /// Required 12-byte AEAD nonce (never generated internally).
    pub iv: &'a [u8],
    pub key_identifier: Option<Option<&'a [u8]>>,
    pub external_aad: Option<&'a [u8]>,
    pub detach_payload: bool,
    pub tagged: bool,
}

impl<'a> EncryptOptions<'a> {
    pub fn new(iv: &'a [u8]) -> Self {
        Self {
            iv,
            key_identifier: None,
            external_aad: None,
            detach_payload: false,
            tagged: true,
        }
    }
}

/// Options for decrypting a `COSE_Encrypt0` or `COSE_Encrypt` message.
#[derive(Debug, Clone, Default)]
pub struct DecryptOptions<'a> {
    pub external_aad: Option<&'a [u8]>,
    pub detached_ciphertext: Option<&'a [u8]>,
    pub expected_algorithm: Option<CoseAlgorithm>,
    pub also_understood: Vec<CborValue>,
    pub recipient_certificate: Option<&'a X509Certificate>,
}

/// A `COSE_Encrypt0` message (RFC 9052 §5.2, tag 16).
#[derive(Debug, Clone, PartialEq)]
pub struct CoseEncrypt0 {
    pub protected_header_bytes: Vec<u8>,
    pub protected_header: CoseHeaders,
    pub unprotected_header: CoseHeaders,
    pub ciphertext: Option<Vec<u8>>,
    pub is_tagged: bool,
}

impl CoseEncrypt0 {
    pub fn new(
        protected_header_bytes: Vec<u8>,
        unprotected_header: Option<CoseHeaders>,
        ciphertext: Option<Vec<u8>>,
        is_tagged: bool,
    ) -> Result<Self> {
        let protected_header = CoseHeaders::parse_protected(&protected_header_bytes)?;
        Ok(Self {
            protected_header_bytes,
            protected_header,
            unprotected_header: unprotected_header.unwrap_or_else(CoseHeaders::empty),
            ciphertext,
            is_tagged,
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

    pub fn iv(&self) -> Result<Option<&[u8]>> {
        iv_of(&self.protected_header, &self.unprotected_header)
    }

    pub fn is_detached(&self) -> bool {
        self.ciphertext.is_none()
    }

    pub fn to_be_encrypted(&self, external_aad: Option<&[u8]>) -> Result<Vec<u8>> {
        enc_structure(ENCRYPT0_CONTEXT, &self.protected_header_bytes, external_aad)
    }

    pub fn encrypt(plaintext: &[u8], key: &CoseKey, options: &EncryptOptions<'_>) -> Result<Self> {
        let alg = require_content_encryption(key)?;
        let kid = match options.key_identifier {
            None => key.key_identifier.as_deref(),
            Some(explicit) => explicit,
        };
        let mut unprotected = vec![(
            int_label(header_label::IV),
            CborValue::Bytes(options.iv.to_vec()),
        )];
        if let Some(k) = kid {
            unprotected.push((
                int_label(header_label::KEY_IDENTIFIER),
                CborValue::Bytes(k.to_vec()),
            ));
        }
        let protected =
            CoseHeaders::new(vec![(int_label(header_label::ALGORITHM), alg.to_cbor())])?;
        Self::encrypt_with_headers(
            plaintext,
            key,
            &protected,
            Some(&CoseHeaders::new(unprotected)?),
            options,
        )
    }

    pub fn encrypt_with_headers(
        plaintext: &[u8],
        key: &CoseKey,
        protected_header: &CoseHeaders,
        unprotected_header: Option<&CoseHeaders>,
        options: &EncryptOptions<'_>,
    ) -> Result<Self> {
        let alg = match protected_header.algorithm() {
            Some(a) => a,
            None => require_content_encryption(key)?,
        };
        if !protected_header.permits_algorithm(alg)
            || unprotected_header.is_some_and(|u| !u.permits_algorithm(alg))
        {
            return Err(CoseError::new("Conflicting or unsupported alg header!"));
        }
        require_usable(key, alg)?;
        let protected_bytes = protected_header.to_protected_bytes()?;
        let aad = enc_structure(ENCRYPT0_CONTEXT, &protected_bytes, options.external_aad)?;
        let ct = aead_encrypt(alg, &key.private_key_bytes()?, options.iv, plaintext, &aad)?;
        Self::new(
            protected_bytes,
            unprotected_header.cloned(),
            if options.detach_payload {
                None
            } else {
                Some(ct)
            },
            options.tagged,
        )
    }

    pub fn decrypt(&self, key: &CoseKey, options: &DecryptOptions<'_>) -> Decryption {
        if key.key_type != KEY_TYPE_SYMMETRIC {
            return Decryption::not_decrypted(format!(
                "A COSE_Encrypt0 message needs a Symmetric key, got key type {}!",
                key.key_type
            ));
        }
        if let Some(alg) = options.expected_algorithm.or_else(|| self.algorithm()) {
            if let Err(e) = key.require_algorithm(alg) {
                return Decryption::not_decrypted(e.message());
            }
        }
        if let Err(e) =
            key.require_operation(&[CoseKeyOperation::Decrypt, CoseKeyOperation::UnwrapKey])
        {
            return Decryption::not_decrypted(e.message());
        }
        let key_bytes = match key.private_key_bytes() {
            Ok(b) => b,
            Err(e) => return Decryption::not_decrypted(e.message()),
        };
        decrypt_common(
            &self.protected_header_bytes,
            &self.protected_header,
            &self.unprotected_header,
            self.ciphertext.as_deref(),
            &key_bytes,
            ENCRYPT0_CONTEXT,
            options,
        )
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
        let (is_tagged, items) = untag(value, COSE_ENCRYPT0_TAG, 3, "COSE_Encrypt0")?;
        let protected_bytes = cbor_as_bytes(&items[0]).ok_or_else(|| {
            CoseError::new("The protected header bucket of COSE_Encrypt0 must be a byte string!")
        })?;
        let unprotected = CoseHeaders::parse(&items[1])?;
        let ct = ciphertext_of(&items[2], "COSE_Encrypt0")?;
        Self::new(protected_bytes.to_vec(), Some(unprotected), ct, is_tagged)
    }

    pub fn to_cbor(&self) -> CborValue {
        let arr = CborValue::Array(vec![
            CborValue::Bytes(self.protected_header_bytes.clone()),
            self.unprotected_header.to_cbor(),
            match &self.ciphertext {
                Some(c) => CborValue::Bytes(c.clone()),
                None => CborValue::Null,
            },
        ]);
        if self.is_tagged {
            CborValue::Tag(COSE_ENCRYPT0_TAG, Box::new(arr))
        } else {
            arr
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_preserve(&self.to_cbor())
    }
}

/// A `COSE_Encrypt` message (RFC 9052 §5.1, tag 96).
#[derive(Debug, Clone, PartialEq)]
pub struct CoseEncrypt {
    pub protected_header_bytes: Vec<u8>,
    pub protected_header: CoseHeaders,
    pub unprotected_header: CoseHeaders,
    pub ciphertext: Option<Vec<u8>>,
    pub recipients: Vec<CoseRecipient>,
    pub is_tagged: bool,
}

impl CoseEncrypt {
    pub fn new(
        protected_header_bytes: Vec<u8>,
        unprotected_header: Option<CoseHeaders>,
        ciphertext: Option<Vec<u8>>,
        recipients: Vec<CoseRecipient>,
        is_tagged: bool,
    ) -> Result<Self> {
        if recipients.is_empty() {
            return Err(CoseError::new(
                "A COSE_Encrypt message must carry at least one recipient!",
            ));
        }
        let protected_header = CoseHeaders::parse_protected(&protected_header_bytes)?;
        Ok(Self {
            protected_header_bytes,
            protected_header,
            unprotected_header: unprotected_header.unwrap_or_else(CoseHeaders::empty),
            ciphertext,
            recipients,
            is_tagged,
        })
    }

    pub fn algorithm(&self) -> Option<CoseAlgorithm> {
        self.protected_header
            .algorithm()
            .or_else(|| self.unprotected_header.algorithm())
    }

    pub fn iv(&self) -> Result<Option<&[u8]>> {
        iv_of(&self.protected_header, &self.unprotected_header)
    }

    pub fn is_detached(&self) -> bool {
        self.ciphertext.is_none()
    }

    pub fn to_be_encrypted(&self, external_aad: Option<&[u8]>) -> Result<Vec<u8>> {
        enc_structure(ENCRYPT_CONTEXT, &self.protected_header_bytes, external_aad)
    }

    pub fn encrypt(
        plaintext: &[u8],
        content_key: &CoseKey,
        recipients: Vec<CoseRecipient>,
        options: &EncryptOptions<'_>,
    ) -> Result<Self> {
        let alg = require_content_encryption(content_key)?;
        require_usable(content_key, alg)?;
        require_recipients_compatible(&recipients, "A COSE_Encrypt message")?;

        let protected =
            CoseHeaders::new(vec![(int_label(header_label::ALGORITHM), alg.to_cbor())])?;
        let protected_bytes = protected.to_protected_bytes()?;
        let aad = enc_structure(ENCRYPT_CONTEXT, &protected_bytes, options.external_aad)?;
        let ct = aead_encrypt(
            alg,
            &content_key.private_key_bytes()?,
            options.iv,
            plaintext,
            &aad,
        )?;
        let unprotected = CoseHeaders::new(vec![(
            int_label(header_label::IV),
            CborValue::Bytes(options.iv.to_vec()),
        )])?;
        Self::new(
            protected_bytes,
            Some(unprotected),
            if options.detach_payload {
                None
            } else {
                Some(ct)
            },
            recipients,
            options.tagged,
        )
    }

    pub fn decrypt(&self, key: &CoseKey, options: &DecryptOptions<'_>) -> Decryption {
        let mut tried = 0usize;
        let target_alg = options.expected_algorithm.or_else(|| self.algorithm());
        for recipient in &self.recipients {
            if let Some(cert) = options.recipient_certificate {
                if !recipient.is_for(cert) {
                    continue;
                }
            }
            let Some(content_key) = recipient.content_key(key, target_alg) else {
                continue;
            };
            tried += 1;
            let res = decrypt_common(
                &self.protected_header_bytes,
                &self.protected_header,
                &self.unprotected_header,
                self.ciphertext.as_deref(),
                &content_key,
                ENCRYPT_CONTEXT,
                options,
            );
            if res.is_decrypted() {
                return res;
            }
        }
        if tried == 0 {
            Decryption::not_decrypted(
                "None of the recipients of this COSE_Encrypt message yielded a content key for the given key!",
            )
        } else {
            Decryption::not_decrypted(
                "A recipient yielded a content key, but the ciphertext did not authenticate under it!",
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
        let (is_tagged, items) = untag(value, COSE_ENCRYPT_TAG, 4, "COSE_Encrypt")?;
        let protected_bytes = cbor_as_bytes(&items[0]).ok_or_else(|| {
            CoseError::new("The protected header bucket of COSE_Encrypt must be a byte string!")
        })?;
        let unprotected = CoseHeaders::parse(&items[1])?;
        let ct = ciphertext_of(&items[2], "COSE_Encrypt")?;
        let CborValue::Array(rec_items) = &items[3] else {
            return Err(CoseError::new(
                "A COSE_Encrypt message must carry a non-empty array of recipients!",
            ));
        };
        if rec_items.is_empty() {
            return Err(CoseError::new(
                "A COSE_Encrypt message must carry a non-empty array of recipients!",
            ));
        }
        let recipients = parse_recipients(rec_items, limits)?;
        Self::new(
            protected_bytes.to_vec(),
            Some(unprotected),
            ct,
            recipients,
            is_tagged,
        )
    }

    pub fn to_cbor(&self) -> CborValue {
        let arr = CborValue::Array(vec![
            CborValue::Bytes(self.protected_header_bytes.clone()),
            self.unprotected_header.to_cbor(),
            match &self.ciphertext {
                Some(c) => CborValue::Bytes(c.clone()),
                None => CborValue::Null,
            },
            CborValue::Array(self.recipients.iter().map(CoseRecipient::to_cbor).collect()),
        ]);
        if self.is_tagged {
            CborValue::Tag(COSE_ENCRYPT_TAG, Box::new(arr))
        } else {
            arr
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_preserve(&self.to_cbor())
    }
}

fn decrypt_common(
    protected_bytes: &[u8],
    protected_header: &CoseHeaders,
    unprotected_header: &CoseHeaders,
    carried_ct: Option<&[u8]>,
    content_key: &[u8],
    context: &str,
    options: &DecryptOptions<'_>,
) -> Decryption {
    let crit = verify_critical_header_parameters(
        protected_header,
        unprotected_header,
        &options.also_understood,
    );
    if let Some(reason) = crit.reason() {
        return Decryption::not_decrypted(reason);
    }

    let iv_check = verify_initialization_vectors(protected_header, unprotected_header);
    if let Some(reason) = iv_check.reason() {
        return Decryption::not_decrypted(reason);
    }

    let stated = protected_header
        .algorithm()
        .or_else(|| unprotected_header.algorithm());
    let Some(alg) = options.expected_algorithm.or(stated) else {
        return Decryption::not_decrypted(
            "This COSE message does not state its content encryption algorithm!",
        );
    };
    if let Some(st) = stated {
        if st != alg {
            return Decryption::not_decrypted(format!(
                "Message encrypted with '{}', but '{}' was expected!",
                st.name(),
                alg.name()
            ));
        }
    }
    if !protected_header.permits_algorithm(alg) || !unprotected_header.permits_algorithm(alg) {
        return Decryption::not_decrypted("Conflicting or unsupported alg header!");
    }
    if !alg.is_content_encryption() {
        return Decryption::not_decrypted(format!(
            "The COSE algorithm '{}' is not a supported content encryption algorithm!",
            alg.name()
        ));
    }
    if let Some(expected_len) = alg.key_size() {
        if content_key.len() != expected_len {
            return Decryption::not_decrypted(format!(
                "Algorithm '{}' needs a {expected_len}-byte key, got {}!",
                alg.name(),
                content_key.len()
            ));
        }
    }

    let nonce = match iv_of(protected_header, unprotected_header) {
        Ok(Some(n)) => n,
        Ok(None) => return Decryption::not_decrypted("This COSE message carries no IV!"),
        Err(e) => return Decryption::not_decrypted(e.message()),
    };
    if nonce.len() != AEAD_NONCE_SIZE {
        return Decryption::not_decrypted(format!(
            "{} requires a {AEAD_NONCE_SIZE}-byte nonce, got {}!",
            alg.name(),
            nonce.len()
        ));
    }

    let body = match (carried_ct, options.detached_ciphertext) {
        (Some(_), Some(_)) => {
            return Decryption::not_decrypted(
                "This COSE message carries its ciphertext, and a detached ciphertext was also supplied!",
            );
        }
        (Some(c), None) | (None, Some(c)) => c,
        (None, None) => {
            return Decryption::not_decrypted(
                "This COSE message carries a detached ciphertext, which must be supplied!",
            );
        }
    };

    let aad = match enc_structure(context, protected_bytes, options.external_aad) {
        Ok(b) => b,
        Err(e) => return Decryption::not_decrypted(e.message()),
    };

    match aead_decrypt(alg, content_key, nonce, body, &aad) {
        Ok(Some(pt)) => Decryption::decrypted(pt),
        Ok(None) => {
            Decryption::not_decrypted("The ciphertext did not authenticate under this key!")
        }
        Err(e) => Decryption::not_decrypted(e.message()),
    }
}

fn iv_of<'a>(protected: &'a CoseHeaders, unprotected: &'a CoseHeaders) -> Result<Option<&'a [u8]>> {
    match protected
        .get_int(header_label::IV)
        .or_else(|| unprotected.get_int(header_label::IV))
    {
        None => Ok(None),
        Some(v) => cbor_as_bytes(v).map(Some).ok_or_else(|| {
            CoseError::new("The initialization vector of a COSE message must be a byte string!")
        }),
    }
}

fn untag<'a>(
    value: &'a CborValue,
    tag: u64,
    elements: usize,
    what: &str,
) -> Result<(bool, &'a [CborValue])> {
    let (is_tagged, message) = match value {
        CborValue::Tag(t, inner) => {
            if *t != tag {
                return Err(CoseError::new(format!(
                    "A {what} message must be tagged with CBOR tag {tag}, got {t}!"
                )));
            }
            (true, inner.as_ref())
        }
        other => (false, other),
    };
    let CborValue::Array(items) = message else {
        return Err(CoseError::new(format!(
            "A {what} message must be a CBOR array, got {}!",
            cbor_type_name(message)
        )));
    };
    if items.len() != elements {
        return Err(CoseError::new(format!(
            "A {what} message must have {elements} elements, got {}!",
            items.len()
        )));
    }
    Ok((is_tagged, items.as_slice()))
}

fn ciphertext_of(value: &CborValue, what: &str) -> Result<Option<Vec<u8>>> {
    match value {
        CborValue::Null => Ok(None),
        CborValue::Bytes(b) => Ok(Some(b.clone())),
        _ => Err(CoseError::new(format!(
            "The ciphertext of a {what} message must be a byte string or null!"
        ))),
    }
}

fn aead_encrypt(
    alg: CoseAlgorithm,
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    match alg.family() {
        AlgorithmFamily::ChaCha20Poly1305 => chacha_poly_encrypt(key, nonce, plaintext, aad),
        AlgorithmFamily::AesGcm => aes_gcm_encrypt(key, nonce, plaintext, aad),
        _ => Err(CoseError::new(format!(
            "Algorithm '{}' is not a content encryption algorithm!",
            alg.name()
        ))),
    }
}

fn aead_decrypt(
    alg: CoseAlgorithm,
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Option<Vec<u8>>> {
    match alg.family() {
        AlgorithmFamily::ChaCha20Poly1305 => chacha_poly_decrypt(key, nonce, ciphertext, aad),
        AlgorithmFamily::AesGcm => aes_gcm_decrypt(key, nonce, ciphertext, aad),
        _ => Err(CoseError::new(format!(
            "Algorithm '{}' is not a content encryption algorithm!",
            alg.name()
        ))),
    }
}

fn require_content_encryption(key: &CoseKey) -> Result<CoseAlgorithm> {
    let alg = key.algorithm.ok_or_else(|| {
        CoseError::new(
            "An encrypted COSE message needs a content encryption algorithm on the key or protected header!",
        )
    })?;
    if !alg.is_content_encryption() {
        return Err(CoseError::new(format!(
            "The COSE algorithm '{}' is not a supported content encryption algorithm!",
            alg.name()
        )));
    }
    Ok(alg)
}

fn require_usable(key: &CoseKey, alg: CoseAlgorithm) -> Result<()> {
    if !alg.is_content_encryption() {
        return Err(CoseError::new(format!(
            "The COSE algorithm '{}' is not a supported content encryption algorithm!",
            alg.name()
        )));
    }
    if key.key_type != KEY_TYPE_SYMMETRIC {
        return Err(CoseError::new(format!(
            "An encrypted COSE message needs a Symmetric key, got key type {}!",
            key.key_type
        )));
    }
    key.require_algorithm(alg)?;
    key.require_operation(&[CoseKeyOperation::Encrypt, CoseKeyOperation::WrapKey])?;
    let width = key.private_key_bytes()?.len();
    if let Some(expected) = alg.key_size() {
        if width != expected {
            return Err(CoseError::new(format!(
                "Algorithm '{}' needs a {expected}-byte key, got {width}!",
                alg.name()
            )));
        }
    }
    Ok(())
}
