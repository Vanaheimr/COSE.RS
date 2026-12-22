/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! AEAD content encryption (AES-128/192/256-GCM, ChaCha20/Poly1305) and
//! AES Key Wrap (RFC 3394: A128KW, A192KW, A256KW).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, Nonce};
use aes_kw::{KwAes128, KwAes192, KwAes256};
use chacha20poly1305::ChaCha20Poly1305;

use crate::errors::{CoseError, Result};

/// Standard 96-bit (12-byte) AEAD nonce length for AES-GCM and ChaCha20/Poly1305.
pub const AEAD_NONCE_SIZE: usize = 12;

type Aes192Gcm = AesGcm<aes_gcm::aes::Aes192, aes_gcm::aead::consts::U12>;

/// AES-128/192/256-GCM encryption returning `ciphertext || tag(16)`.
pub fn aes_gcm_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if nonce.len() != AEAD_NONCE_SIZE {
        return Err(CoseError::new(format!(
            "AES-GCM requires a {AEAD_NONCE_SIZE}-byte nonce, got {}!",
            nonce.len()
        )));
    }
    let nonce_val = Nonce::try_from(nonce).map_err(|_| CoseError::new("Invalid AES-GCM nonce!"))?;
    let nonce_ref = &nonce_val;
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    match key.len() {
        16 => Aes128Gcm::new_from_slice(key)
            .map_err(|_| CoseError::new("Invalid AES-128-GCM key!"))?
            .encrypt(nonce_ref, payload)
            .map_err(|_| CoseError::new("AES-128-GCM encryption failed!")),
        24 => Aes192Gcm::new_from_slice(key)
            .map_err(|_| CoseError::new("Invalid AES-192-GCM key!"))?
            .encrypt(nonce_ref, payload)
            .map_err(|_| CoseError::new("AES-192-GCM encryption failed!")),
        32 => Aes256Gcm::new_from_slice(key)
            .map_err(|_| CoseError::new("Invalid AES-256-GCM key!"))?
            .encrypt(nonce_ref, payload)
            .map_err(|_| CoseError::new("AES-256-GCM encryption failed!")),
        n => Err(CoseError::new(format!(
            "AES-GCM requires a 16, 24, or 32-byte key, got {n}!"
        ))),
    }
}

/// AES-128/192/256-GCM decryption. Returns `Ok(None)` if authentication fails.
pub fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Option<Vec<u8>>> {
    if nonce.len() != AEAD_NONCE_SIZE {
        return Err(CoseError::new(format!(
            "AES-GCM requires a {AEAD_NONCE_SIZE}-byte nonce, got {}!",
            nonce.len()
        )));
    }
    let nonce_val = Nonce::try_from(nonce).map_err(|_| CoseError::new("Invalid AES-GCM nonce!"))?;
    let nonce_ref = &nonce_val;
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    match key.len() {
        16 => Ok(Aes128Gcm::new_from_slice(key)
            .map_err(|_| CoseError::new("Invalid AES-128-GCM key!"))?
            .decrypt(nonce_ref, payload)
            .ok()),
        24 => Ok(Aes192Gcm::new_from_slice(key)
            .map_err(|_| CoseError::new("Invalid AES-192-GCM key!"))?
            .decrypt(nonce_ref, payload)
            .ok()),
        32 => Ok(Aes256Gcm::new_from_slice(key)
            .map_err(|_| CoseError::new("Invalid AES-256-GCM key!"))?
            .decrypt(nonce_ref, payload)
            .ok()),
        n => Err(CoseError::new(format!(
            "AES-GCM requires a 16, 24, or 32-byte key, got {n}!"
        ))),
    }
}

/// ChaCha20/Poly1305 encryption returning `ciphertext || tag(16)`.
pub fn chacha_poly_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    if key.len() != 32 {
        return Err(CoseError::new(format!(
            "ChaCha20/Poly1305 requires a 32-byte key, got {}!",
            key.len()
        )));
    }
    if nonce.len() != AEAD_NONCE_SIZE {
        return Err(CoseError::new(format!(
            "ChaCha20/Poly1305 requires a {AEAD_NONCE_SIZE}-byte nonce, got {}!",
            nonce.len()
        )));
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| CoseError::new("Invalid ChaCha20/Poly1305 key!"))?;
    let nonce_val = chacha20poly1305::Nonce::try_from(nonce)
        .map_err(|_| CoseError::new("Invalid ChaCha20/Poly1305 nonce!"))?;
    let nonce_ref = &nonce_val;
    cipher
        .encrypt(
            nonce_ref,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoseError::new("ChaCha20/Poly1305 encryption failed!"))
}

/// ChaCha20/Poly1305 decryption. Returns `Ok(None)` if authentication fails.
pub fn chacha_poly_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Option<Vec<u8>>> {
    if key.len() != 32 {
        return Err(CoseError::new(format!(
            "ChaCha20/Poly1305 requires a 32-byte key, got {}!",
            key.len()
        )));
    }
    if nonce.len() != AEAD_NONCE_SIZE {
        return Err(CoseError::new(format!(
            "ChaCha20/Poly1305 requires a {AEAD_NONCE_SIZE}-byte nonce, got {}!",
            nonce.len()
        )));
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| CoseError::new("Invalid ChaCha20/Poly1305 key!"))?;
    let nonce_val = chacha20poly1305::Nonce::try_from(nonce)
        .map_err(|_| CoseError::new("Invalid ChaCha20/Poly1305 nonce!"))?;
    let nonce_ref = &nonce_val;
    Ok(cipher
        .decrypt(
            nonce_ref,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok())
}

/// AES Key Wrap (RFC 3394) for 16, 24, or 32-byte KEKs.
pub fn aes_key_wrap(kek: &[u8], plaintext_key: &[u8]) -> Result<Vec<u8>> {
    if plaintext_key.len() < 16 || !plaintext_key.len().is_multiple_of(8) {
        return Err(CoseError::new(format!(
            "AES key wrap requires plaintext to be a multiple of 8 bytes and at least 16 bytes, got {}!",
            plaintext_key.len()
        )));
    }
    let mut out = vec![0u8; plaintext_key.len() + 8];
    match kek.len() {
        16 => KwAes128::new_from_slice(kek)
            .map_err(|_| CoseError::new("Invalid AES-128 KEK!"))?
            .wrap_key(plaintext_key, &mut out)
            .map_err(|_| CoseError::new("AES-128 key wrap failed!"))?,
        24 => KwAes192::new_from_slice(kek)
            .map_err(|_| CoseError::new("Invalid AES-192 KEK!"))?
            .wrap_key(plaintext_key, &mut out)
            .map_err(|_| CoseError::new("AES-192 key wrap failed!"))?,
        32 => KwAes256::new_from_slice(kek)
            .map_err(|_| CoseError::new("Invalid AES-256 KEK!"))?
            .wrap_key(plaintext_key, &mut out)
            .map_err(|_| CoseError::new("AES-256 key wrap failed!"))?,
        n => {
            return Err(CoseError::new(format!(
                "AES key wrap requires a 16, 24, or 32-byte KEK, got {n}!"
            )));
        }
    };
    Ok(out)
}

/// AES Key Unwrap (RFC 3394). Returns `None` if integrity check fails or lengths are invalid.
pub fn aes_key_unwrap(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return None;
    }
    let mut out = vec![0u8; wrapped.len() - 8];
    let ok = match kek.len() {
        16 => KwAes128::new_from_slice(kek)
            .ok()?
            .unwrap_key(wrapped, &mut out)
            .is_ok(),
        24 => KwAes192::new_from_slice(kek)
            .ok()?
            .unwrap_key(wrapped, &mut out)
            .is_ok(),
        32 => KwAes256::new_from_slice(kek)
            .ok()?
            .unwrap_key(wrapped, &mut out)
            .is_ok(),
        _ => false,
    };
    if ok {
        Some(out)
    } else {
        None
    }
}
