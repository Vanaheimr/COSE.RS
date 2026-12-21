/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! SHA-2 digests, HMAC (RFC 2104), constant-time tag comparison, and HKDF (RFC 5869).

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;

use crate::errors::{CoseError, Result};

/// Digest algorithms used by COSE signatures, HMAC, HKDF, and thumbprints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DigestAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    /// Output width in bytes.
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Lowercase name for diagnostics.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }
}

/// Compute a SHA-2 digest.
pub fn digest(alg: DigestAlgorithm, data: &[u8]) -> Vec<u8> {
    match alg {
        DigestAlgorithm::Sha256 => Sha256::digest(data).to_vec(),
        DigestAlgorithm::Sha384 => Sha384::digest(data).to_vec(),
        DigestAlgorithm::Sha512 => Sha512::digest(data).to_vec(),
    }
}

/// Compute a full (untruncated) HMAC tag.
pub fn hmac(alg: DigestAlgorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
    match alg {
        DigestAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        DigestAlgorithm::Sha384 => {
            let mut mac = Hmac::<Sha384>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        DigestAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

/// Compute an HMAC tag truncated to the leftmost `tag_size` bytes (RFC 9053 §3.1).
pub fn mac_tag(
    alg: DigestAlgorithm,
    tag_size: usize,
    key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    let full = hmac(alg, key, message);
    if tag_size > full.len() {
        return Err(CoseError::new(format!(
            "An HMAC over {} is {} bytes long and can not be truncated to {tag_size}!",
            alg.name(),
            full.len()
        )));
    }
    Ok(full[..tag_size].to_vec())
}

/// Constant-time comparison of two authentication tags.
pub fn tags_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    bool::from(left.ct_eq(right))
}

/// HKDF-Extract + HKDF-Expand (RFC 5869) as used by COSE ECDH-ES (RFC 9053 §5.1).
pub fn hkdf_derive(
    alg: DigestAlgorithm,
    ikm: &[u8],
    info: &[u8],
    length: usize,
    salt: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut okm = vec![0u8; length];
    match alg {
        DigestAlgorithm::Sha256 => {
            let hk = Hkdf::<Sha256>::new(salt, ikm);
            hk.expand(info, &mut okm)
                .map_err(|_| CoseError::new("HKDF-SHA-256 output length too large!"))?;
        }
        DigestAlgorithm::Sha384 => {
            let hk = Hkdf::<Sha384>::new(salt, ikm);
            hk.expand(info, &mut okm)
                .map_err(|_| CoseError::new("HKDF-SHA-384 output length too large!"))?;
        }
        DigestAlgorithm::Sha512 => {
            let hk = Hkdf::<Sha512>::new(salt, ikm);
            hk.expand(info, &mut okm)
                .map_err(|_| CoseError::new("HKDF-SHA-512 output length too large!"))?;
        }
    }
    Ok(okm)
}
