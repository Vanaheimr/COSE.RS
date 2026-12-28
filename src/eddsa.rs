/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! EdDSA (Ed25519 & Ed448, strict RFC 8032) and Montgomery ECDH (X25519 & X448, RFC 7748).

use ed25519_dalek::{
    Signer as Ed25519Signer, SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey,
};
use ed448_goldilocks_plus::{
    x448, Signature as Ed448Signature, SigningKey as Ed448SigningKey,
    VerifyingKey as Ed448VerifyingKey,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::curve::CoseCurve;
use crate::errors::{CoseError, Result};

/// Signature length in bytes for an EdDSA curve.
pub fn eddsa_signature_size(curve: CoseCurve) -> Result<usize> {
    match curve {
        CoseCurve::Ed25519 => Ok(64),
        CoseCurve::Ed448 => Ok(114),
        _ => Err(CoseError::new(format!(
            "The curve '{}' is not an EdDSA signature curve!",
            curve.name()
        ))),
    }
}

/// Sign `message` (the raw `Sig_structure`, not prehashed) with Ed25519 or Ed448.
pub fn eddsa_sign(curve: CoseCurve, message: &[u8], private_key: &[u8]) -> Result<Vec<u8>> {
    match curve {
        CoseCurve::Ed25519 => {
            let seed: [u8; 32] = private_key.try_into().map_err(|_| {
                CoseError::new(format!(
                    "Ed25519 private key must be 32 bytes, got {}!",
                    private_key.len()
                ))
            })?;
            let sk = Ed25519SigningKey::from_bytes(&seed);
            Ok(sk.sign(message).to_bytes().to_vec())
        }
        CoseCurve::Ed448 => {
            let seed: [u8; 57] = private_key.try_into().map_err(|_| {
                CoseError::new(format!(
                    "Ed448 private key must be 57 bytes, got {}!",
                    private_key.len()
                ))
            })?;
            let sk = Ed448SigningKey::from_bytes((&seed).into());
            let sig = sk.sign_raw(message);
            Ok(sig.to_bytes().to_vec())
        }
        _ => Err(CoseError::new(format!(
            "The curve '{}' is not an EdDSA signature curve!",
            curve.name()
        ))),
    }
}

/// Strict RFC 8032 EdDSA verification (rejecting non-canonical point encodings,
/// neutral/small-order public keys, and non-canonical `S`).
pub fn eddsa_verify(
    curve: CoseCurve,
    signature: &[u8],
    message: &[u8],
    public_key: &[u8],
) -> Result<bool> {
    let expected = eddsa_signature_size(curve)?;
    if signature.len() != expected {
        return Err(CoseError::new(format!(
            "An EdDSA signature on '{}' must be {expected} bytes wide, but was {} bytes wide!",
            curve.name(),
            signature.len()
        )));
    }

    match curve {
        CoseCurve::Ed25519 => {
            let pk_bytes: [u8; 32] = match public_key.try_into() {
                Ok(b) => b,
                Err(_) => return Ok(false),
            };
            // Strict RFC 8032: reject non-canonical y >= p = 2^255 - 19!
            if !is_canonical_ed25519_y(&pk_bytes) || !is_canonical_ed25519_y(&signature[..32]) {
                return Ok(false);
            }
            let vk = match Ed25519VerifyingKey::from_bytes(&pk_bytes) {
                Ok(v) => v,
                Err(_) => return Ok(false),
            };
            if vk.is_weak() {
                return Ok(false);
            }
            let sig = match ed25519_dalek::Signature::from_slice(signature) {
                Ok(s) => s,
                Err(_) => return Ok(false),
            };
            Ok(vk.verify_strict(message, &sig).is_ok())
        }
        CoseCurve::Ed448 => {
            let pk_bytes: [u8; 57] = match public_key.try_into() {
                Ok(b) => b,
                Err(_) => return Ok(false),
            };
            let sig_bytes: [u8; 114] = match signature.try_into() {
                Ok(b) => b,
                Err(_) => return Ok(false),
            };
            // Strict RFC 8032 §5.2.3: reject non-canonical y >= p = 2^448 - 2^224 - 1,
            // including any non-zero unused bits 448..454 in byte 56 of A or R.
            if !is_canonical_ed448_y(&pk_bytes) || !is_canonical_ed448_y(&sig_bytes[..57]) {
                return Ok(false);
            }
            let vk = match Ed448VerifyingKey::from_bytes(&pk_bytes) {
                Ok(v) => v,
                Err(_) => return Ok(false),
            };
            let sig = match Ed448Signature::from_bytes(&sig_bytes) {
                Ok(s) => s,
                Err(_) => return Ok(false),
            };
            Ok(vk.verify_raw(&sig, message).is_ok())
        }
        _ => Err(CoseError::new(format!(
            "The curve '{}' is not an EdDSA signature curve!",
            curve.name()
        ))),
    }
}

/// Derive the public key bytes for an Ed25519 or Ed448 private key.
pub fn eddsa_public_key_for(curve: CoseCurve, private_key: &[u8]) -> Result<Vec<u8>> {
    match curve {
        CoseCurve::Ed25519 => {
            let seed: [u8; 32] = private_key.try_into().map_err(|_| {
                CoseError::new(format!(
                    "Ed25519 private key must be 32 bytes, got {}!",
                    private_key.len()
                ))
            })?;
            let sk = Ed25519SigningKey::from_bytes(&seed);
            Ok(sk.verifying_key().to_bytes().to_vec())
        }
        CoseCurve::Ed448 => {
            let seed: [u8; 57] = private_key.try_into().map_err(|_| {
                CoseError::new(format!(
                    "Ed448 private key must be 57 bytes, got {}!",
                    private_key.len()
                ))
            })?;
            let sk = Ed448SigningKey::from_bytes((&seed).into());
            Ok(sk.verifying_key().to_bytes().to_vec())
        }
        _ => Err(CoseError::new(format!(
            "The curve '{}' is not an EdDSA signature curve!",
            curve.name()
        ))),
    }
}

/// Derive the public key bytes for an X25519 or X448 private key.
pub fn montgomery_public_key_for(curve: CoseCurve, private_key: &[u8]) -> Result<Vec<u8>> {
    match curve {
        CoseCurve::X25519 => {
            let bytes: [u8; 32] = private_key.try_into().map_err(|_| {
                CoseError::new(format!(
                    "X25519 private key must be 32 bytes, got {}!",
                    private_key.len()
                ))
            })?;
            let secret = X25519StaticSecret::from(bytes);
            Ok(X25519PublicKey::from(&secret).to_bytes().to_vec())
        }
        CoseCurve::X448 => {
            let bytes: [u8; 56] = private_key.try_into().map_err(|_| {
                CoseError::new(format!(
                    "X448 private key must be 56 bytes, got {}!",
                    private_key.len()
                ))
            })?;
            let secret = x448::StaticSecret::from(bytes);
            Ok(x448::PublicKey::from(&secret).to_bytes().to_vec())
        }
        _ => Err(CoseError::new(format!(
            "The curve '{}' is not a Montgomery key agreement curve!",
            curve.name()
        ))),
    }
}

/// Compute X25519 or X448 shared secret, rejecting all-zero low-order outputs (RFC 7748 §6.1).
pub fn montgomery_ecdh_secret(
    curve: CoseCurve,
    private_key: &[u8],
    public_key: &[u8],
) -> Result<Vec<u8>> {
    let secret = match curve {
        CoseCurve::X25519 => {
            let sk_bytes: [u8; 32] = private_key.try_into().map_err(|_| {
                CoseError::new(format!(
                    "X25519 private key must be 32 bytes, got {}!",
                    private_key.len()
                ))
            })?;
            let pk_bytes: [u8; 32] = public_key.try_into().map_err(|_| {
                CoseError::new(format!(
                    "X25519 public key must be 32 bytes, got {}!",
                    public_key.len()
                ))
            })?;
            let sk = X25519StaticSecret::from(sk_bytes);
            let pk = X25519PublicKey::from(pk_bytes);
            sk.diffie_hellman(&pk).to_bytes().to_vec()
        }
        CoseCurve::X448 => {
            let sk_bytes: [u8; 56] = private_key.try_into().map_err(|_| {
                CoseError::new(format!(
                    "X448 private key must be 56 bytes, got {}!",
                    private_key.len()
                ))
            })?;
            let pk_bytes: [u8; 56] = public_key.try_into().map_err(|_| {
                CoseError::new(format!(
                    "X448 public key must be 56 bytes, got {}!",
                    public_key.len()
                ))
            })?;
            let sk = x448::StaticSecret::from(sk_bytes);
            let pk = x448::PublicKey::from(pk_bytes);
            sk.diffie_hellman(&pk).as_bytes().to_vec()
        }
        _ => {
            return Err(CoseError::new(format!(
                "The curve '{}' is not a Montgomery key agreement curve!",
                curve.name()
            )));
        }
    };

    if secret.iter().all(|&b| b == 0) {
        return Err(CoseError::new(format!(
            "The {} shared secret is the all-zero low-order point [RFC 7748, Section 6.1]!",
            curve.name()
        )));
    }
    Ok(secret)
}

/// Check that the 255-bit little-endian `y` coordinate in an Ed25519 point
/// encoding is strictly less than `p = 2^255 - 19` (RFC 8032 §5.1.3).
fn is_canonical_ed25519_y(encoded: &[u8]) -> bool {
    if encoded.len() != 32 {
        return false;
    }
    // p = 0x7fff...ffed in little-endian: byte[31] & 0x7f == 0x7f, bytes[1..31] == 0xff, byte[0] >= 0xed
    let top = encoded[31] & 0x7f;
    if top < 0x7f {
        return true;
    }
    for &b in &encoded[1..31] {
        if b < 0xff {
            return true;
        }
    }
    encoded[0] < 0xed
}

/// Check that the 455-bit little-endian `y` coordinate in an Ed448 point
/// encoding is strictly less than `p = 2^448 - 2^224 - 1` (RFC 8032 §5.2.3).
/// This rejects any non-zero unused bit (bits 448..454 in byte 56) as well as
/// `y >= p` in bytes 0..56.
fn is_canonical_ed448_y(encoded: &[u8]) -> bool {
    if encoded.len() != 57 {
        return false;
    }
    // Bits 448..454 (low 7 bits of byte 56) are unused because p < 2^448;
    // bit 455 (0x80) is the sign bit of x.
    if (encoded[56] & 0x7f) != 0 {
        return false;
    }
    // p = 2^448 - 2^224 - 1 in little-endian 56 bytes:
    // bytes 29..56 are 0xff, byte 28 is 0xfe, bytes 0..28 are 0xff.
    if encoded[29..56].iter().any(|&b| b < 0xff) {
        return true;
    }
    if encoded[28] != 0xfe {
        return encoded[28] < 0xfe;
    }
    encoded[0..28].iter().any(|&b| b < 0xff)
}

#[cfg(test)]
mod tests {
    use super::is_canonical_ed448_y;

    fn ed448_p() -> [u8; 57] {
        let mut p = [0xffu8; 57];
        p[28] = 0xfe;
        p[56] = 0x00;
        p
    }

    #[test]
    fn ed448_y_canonical_boundaries() {
        let p = ed448_p();
        assert!(!is_canonical_ed448_y(&p));

        // p with sign bit set is still non-canonical
        let mut p_signed = p;
        p_signed[56] = 0x80;
        assert!(!is_canonical_ed448_y(&p_signed));

        // p - 1 (both sign bits) is canonical
        let mut p_minus_1 = p;
        p_minus_1[0] = 0xfe;
        assert!(is_canonical_ed448_y(&p_minus_1));
        p_minus_1[56] = 0x80;
        assert!(is_canonical_ed448_y(&p_minus_1));

        // p + 1 is non-canonical
        let mut p_plus_1 = [0u8; 57];
        p_plus_1[28..56].fill(0xff);
        assert!(!is_canonical_ed448_y(&p_plus_1));

        // Any of the 7 unused bits 448..454 set in byte 56 is non-canonical
        for bit in 0..7 {
            let mut b = [0u8; 57];
            b[56] = 1u8 << bit;
            assert!(!is_canonical_ed448_y(&b), "bit {bit} must be rejected");
            b[56] |= 0x80;
            assert!(
                !is_canonical_ed448_y(&b),
                "bit {bit} with sign bit must be rejected"
            );
        }

        // Zero with or without sign bit has canonical y (< p)
        let mut zero = [0u8; 57];
        assert!(is_canonical_ed448_y(&zero));
        zero[56] = 0x80;
        assert!(is_canonical_ed448_y(&zero));
    }
}
