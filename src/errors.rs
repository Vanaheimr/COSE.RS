/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Error and verification outcome types for Vanaheimr COSE.

use core::fmt;

/// An error raised while constructing, parsing, or encoding a COSE structure
/// or X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseError {
    message: String,
}

impl CoseError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for CoseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CoseError {}

impl From<metrological_cbor::Error> for CoseError {
    fn from(err: metrological_cbor::Error) -> Self {
        Self::new(err.to_string())
    }
}

/// Convenience result alias using [`CoseError`].
pub type Result<T> = core::result::Result<T, CoseError>;

/// Outcome of verifying a signature, MAC, or certificate chain.
///
/// Failed verification is an expected outcome when checking untrusted data,
/// rather than an exceptional error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    Verified,
    NotVerified { reason: String },
}

impl Verification {
    pub fn verified() -> Self {
        Self::Verified
    }

    pub fn not_verified(reason: impl Into<String>) -> Self {
        Self::NotVerified {
            reason: reason.into(),
        }
    }

    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified)
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Verified => None,
            Self::NotVerified { reason } => Some(reason.as_str()),
        }
    }
}

/// Outcome of decrypting a `COSE_Encrypt0` or `COSE_Encrypt` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decryption {
    Decrypted { plaintext: Vec<u8> },
    NotDecrypted { reason: String },
}

impl Decryption {
    pub fn decrypted(plaintext: Vec<u8>) -> Self {
        Self::Decrypted { plaintext }
    }

    pub fn not_decrypted(reason: impl Into<String>) -> Self {
        Self::NotDecrypted {
            reason: reason.into(),
        }
    }

    pub fn is_decrypted(&self) -> bool {
        matches!(self, Self::Decrypted { .. })
    }

    pub fn plaintext(&self) -> Option<&[u8]> {
        match self {
            Self::Decrypted { plaintext } => Some(plaintext.as_slice()),
            Self::NotDecrypted { .. } => None,
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Decrypted { .. } => None,
            Self::NotDecrypted { reason } => Some(reason.as_str()),
        }
    }
}
