/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Hybrid Post-Quantum Composite signatures (`ML-DSA-44-Ed25519`, RFC 10073 /
//! `draft-ietf-jose-pq-composite-sigs`, COSE algorithm `-58`).

use crate::curve::CoseCurve;
use crate::eddsa::{eddsa_public_key_for, eddsa_sign, eddsa_verify};
use crate::errors::{CoseError, Result};
use crate::hash::{digest, DigestAlgorithm};
use crate::mldsa::{mldsa_public_key_for, mldsa_sign, mldsa_verify, MldsaParam, MLDSA_SEED_SIZE};

/// Domain prefix `"CompositeAlgorithmSignatures2025"` (RFC 10073 §2.2).
pub const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

const ED25519_KEY_SIZE: usize = 32;
const ED25519_SIGNATURE_SIZE: usize = 64;

/// Composite ML-DSA + Ed25519 algorithm specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompositeScheme {
    MlDsa44Ed25519,
}

impl CompositeScheme {
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 => "MLDSA44-Ed25519-SHA512",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 => "COMPSIG-MLDSA44-Ed25519-SHA512",
        }
    }

    /// X.509 OID `id-MLDSA44-Ed25519-SHA512` (RFC 10073 §7).
    pub const fn oid(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 => "1.3.6.1.5.5.7.6.39",
        }
    }

    pub const fn mldsa_param(self) -> MldsaParam {
        match self {
            Self::MlDsa44Ed25519 => MldsaParam::MlDsa44,
        }
    }

    pub const fn mldsa_public_key_size(self) -> usize {
        self.mldsa_param().public_key_size()
    }

    pub const fn mldsa_signature_size(self) -> usize {
        self.mldsa_param().signature_size()
    }

    pub const fn public_key_size(self) -> usize {
        self.mldsa_public_key_size() + ED25519_KEY_SIZE
    }

    pub const fn private_key_size(self) -> usize {
        MLDSA_SEED_SIZE + ED25519_KEY_SIZE
    }

    pub const fn signature_size(self) -> usize {
        self.mldsa_signature_size() + ED25519_SIGNATURE_SIZE
    }
}

/// Build the RFC 10073 message representative:
/// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
pub fn composite_message_representative(
    scheme: CompositeScheme,
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>> {
    if context.len() > 255 {
        return Err(CoseError::new(format!(
            "A composite signature context may be at most 255 bytes, got {}!",
            context.len()
        )));
    }
    let label = scheme.label().as_bytes();
    let ph = digest(DigestAlgorithm::Sha512, message);
    let mut out =
        Vec::with_capacity(COMPOSITE_PREFIX.len() + label.len() + 1 + context.len() + ph.len());
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(label);
    out.push(context.len() as u8);
    out.extend_from_slice(context);
    out.extend_from_slice(&ph);
    Ok(out)
}

/// Derive the composite public key `mldsa_pk || ed25519_pk` from `mldsa_seed || ed25519_sk`.
pub fn composite_public_key_for(scheme: CompositeScheme, private_key: &[u8]) -> Result<Vec<u8>> {
    if private_key.len() != scheme.private_key_size() {
        return Err(CoseError::new(format!(
            "The private key of '{}' must be {} bytes long, got {}!",
            scheme.name(),
            scheme.private_key_size(),
            private_key.len()
        )));
    }
    let mldsa_pk = mldsa_public_key_for(scheme.mldsa_param(), &private_key[..MLDSA_SEED_SIZE])?;
    let ed_pk = eddsa_public_key_for(CoseCurve::Ed25519, &private_key[MLDSA_SEED_SIZE..])?;
    let mut out = Vec::with_capacity(scheme.public_key_size());
    out.extend_from_slice(&mldsa_pk);
    out.extend_from_slice(&ed_pk);
    Ok(out)
}

/// Deterministically sign `message` with a composite key (`mldsa_sig || ed25519_sig`).
pub fn composite_sign(
    scheme: CompositeScheme,
    message: &[u8],
    private_key: &[u8],
    context: &[u8],
) -> Result<Vec<u8>> {
    if private_key.len() != scheme.private_key_size() {
        return Err(CoseError::new(format!(
            "The private key of '{}' must be {} bytes long, got {}!",
            scheme.name(),
            scheme.private_key_size(),
            private_key.len()
        )));
    }
    let m_prime = composite_message_representative(scheme, message, context)?;
    let mldsa_sig = mldsa_sign(
        scheme.mldsa_param(),
        &m_prime,
        &private_key[..MLDSA_SEED_SIZE],
        scheme.label().as_bytes(),
    )?;
    let ed_sig = eddsa_sign(
        CoseCurve::Ed25519,
        &m_prime,
        &private_key[MLDSA_SEED_SIZE..],
    )?;

    let mut sig = Vec::with_capacity(scheme.signature_size());
    sig.extend_from_slice(&mldsa_sig);
    sig.extend_from_slice(&ed_sig);
    Ok(sig)
}

/// Verify a composite signature: BOTH the ML-DSA and Ed25519 (strict RFC 8032)
/// halves must verify over `M'`.
pub fn composite_verify(
    scheme: CompositeScheme,
    signature: &[u8],
    message: &[u8],
    public_key: &[u8],
    context: &[u8],
) -> Result<bool> {
    if signature.len() != scheme.signature_size() {
        return Err(CoseError::new(format!(
            "A '{}' signature must be {} bytes wide, but was {} bytes wide!",
            scheme.name(),
            scheme.signature_size(),
            signature.len()
        )));
    }
    if public_key.len() != scheme.public_key_size() {
        return Err(CoseError::new(format!(
            "A '{}' public key must be {} bytes wide, but was {} bytes wide!",
            scheme.name(),
            scheme.public_key_size(),
            public_key.len()
        )));
    }

    let m_prime = composite_message_representative(scheme, message, context)?;
    let mldsa_pk_len = scheme.mldsa_public_key_size();
    let mldsa_sig_len = scheme.mldsa_signature_size();

    let ed_ok = eddsa_verify(
        CoseCurve::Ed25519,
        &signature[mldsa_sig_len..],
        &m_prime,
        &public_key[mldsa_pk_len..],
    )?;
    if !ed_ok {
        return Ok(false);
    }

    mldsa_verify(
        scheme.mldsa_param(),
        &signature[..mldsa_sig_len],
        &m_prime,
        &public_key[..mldsa_pk_len],
        scheme.label().as_bytes(),
    )
}
