/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Post-Quantum ML-DSA (FIPS 204 / RFC 9964) for COSE:
//! `ML-DSA-44` (-48), `ML-DSA-65` (-49), and `ML-DSA-87` (-50).
//!
//! Private keys are stored as 32-byte seeds (`xi`), and signing uses the
//! deterministic FIPS 204 variant (`rnd = [0u8; 32]`) for byte-identical
//! cross-implementation reproducibility.

use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};

use crate::errors::{CoseError, Result};

/// Fixed 32-byte seed length for ML-DSA private keys (RFC 9964).
pub const MLDSA_SEED_SIZE: usize = 32;

/// ML-DSA FIPS 204 parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MldsaParam {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MldsaParam {
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    pub const fn public_key_size(self) -> usize {
        match self {
            Self::MlDsa44 => ml_dsa_44::PK_LEN,
            Self::MlDsa65 => ml_dsa_65::PK_LEN,
            Self::MlDsa87 => ml_dsa_87::PK_LEN,
        }
    }

    pub const fn signature_size(self) -> usize {
        match self {
            Self::MlDsa44 => ml_dsa_44::SIG_LEN,
            Self::MlDsa65 => ml_dsa_65::SIG_LEN,
            Self::MlDsa87 => ml_dsa_87::SIG_LEN,
        }
    }
}

/// Derive the ML-DSA public key bytes from a 32-byte seed.
pub fn mldsa_public_key_for(param: MldsaParam, seed: &[u8]) -> Result<Vec<u8>> {
    let xi: [u8; 32] = seed.try_into().map_err(|_| {
        CoseError::new(format!(
            "An ML-DSA private key seed must be {MLDSA_SEED_SIZE} bytes, got {}!",
            seed.len()
        ))
    })?;
    Ok(match param {
        MldsaParam::MlDsa44 => ml_dsa_44::KG::keygen_from_seed(&xi).0.into_bytes().to_vec(),
        MldsaParam::MlDsa65 => ml_dsa_65::KG::keygen_from_seed(&xi).0.into_bytes().to_vec(),
        MldsaParam::MlDsa87 => ml_dsa_87::KG::keygen_from_seed(&xi).0.into_bytes().to_vec(),
    })
}

/// Deterministic FIPS 204 ML-DSA signing (`rnd = [0u8; 32]`) with optional context string.
pub fn mldsa_sign(
    param: MldsaParam,
    message: &[u8],
    seed: &[u8],
    context: &[u8],
) -> Result<Vec<u8>> {
    let xi: [u8; 32] = seed.try_into().map_err(|_| {
        CoseError::new(format!(
            "An ML-DSA private key seed must be {MLDSA_SEED_SIZE} bytes, got {}!",
            seed.len()
        ))
    })?;
    let zero_rnd = [0u8; 32];
    match param {
        MldsaParam::MlDsa44 => {
            let (_, sk) = ml_dsa_44::KG::keygen_from_seed(&xi);
            let sig = sk
                .try_sign_with_seed(&zero_rnd, message, context)
                .map_err(|e| CoseError::new(format!("ML-DSA-44 signing failed: {e}")))?;
            Ok(sig.to_vec())
        }
        MldsaParam::MlDsa65 => {
            let (_, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
            let sig = sk
                .try_sign_with_seed(&zero_rnd, message, context)
                .map_err(|e| CoseError::new(format!("ML-DSA-65 signing failed: {e}")))?;
            Ok(sig.to_vec())
        }
        MldsaParam::MlDsa87 => {
            let (_, sk) = ml_dsa_87::KG::keygen_from_seed(&xi);
            let sig = sk
                .try_sign_with_seed(&zero_rnd, message, context)
                .map_err(|e| CoseError::new(format!("ML-DSA-87 signing failed: {e}")))?;
            Ok(sig.to_vec())
        }
    }
}

/// Verify a FIPS 204 ML-DSA signature with optional context string.
pub fn mldsa_verify(
    param: MldsaParam,
    signature: &[u8],
    message: &[u8],
    public_key: &[u8],
    context: &[u8],
) -> Result<bool> {
    let expected_sig = param.signature_size();
    if signature.len() != expected_sig {
        return Err(CoseError::new(format!(
            "An {} signature must be {expected_sig} bytes wide, but was {} bytes wide!",
            param.name(),
            signature.len()
        )));
    }
    let expected_pk = param.public_key_size();
    if public_key.len() != expected_pk {
        return Err(CoseError::new(format!(
            "An {} public key must be {expected_pk} bytes wide, but was {} bytes wide!",
            param.name(),
            public_key.len()
        )));
    }

    Ok(match param {
        MldsaParam::MlDsa44 => {
            let pk_arr: [u8; ml_dsa_44::PK_LEN] = public_key.try_into().unwrap();
            let sig_arr: [u8; ml_dsa_44::SIG_LEN] = signature.try_into().unwrap();
            match ml_dsa_44::PublicKey::try_from_bytes(pk_arr) {
                Ok(pk) => pk.verify(message, &sig_arr, context),
                Err(_) => false,
            }
        }
        MldsaParam::MlDsa65 => {
            let pk_arr: [u8; ml_dsa_65::PK_LEN] = public_key.try_into().unwrap();
            let sig_arr: [u8; ml_dsa_65::SIG_LEN] = signature.try_into().unwrap();
            match ml_dsa_65::PublicKey::try_from_bytes(pk_arr) {
                Ok(pk) => pk.verify(message, &sig_arr, context),
                Err(_) => false,
            }
        }
        MldsaParam::MlDsa87 => {
            let pk_arr: [u8; ml_dsa_87::PK_LEN] = public_key.try_into().unwrap();
            let sig_arr: [u8; ml_dsa_87::SIG_LEN] = signature.try_into().unwrap();
            match ml_dsa_87::PublicKey::try_from_bytes(pk_arr) {
                Ok(pk) => pk.verify(message, &sig_arr, context),
                Err(_) => false,
            }
        }
    })
}
