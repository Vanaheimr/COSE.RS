/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Registered COSE header and key parameter labels (RFC 9052, RFC 9053, RFC 9338, RFC 9360).

use metrological_cbor::cbor::CborValue;
use metrological_cbor::BigInt;

/// Registered COSE header parameter labels.
pub mod header_label {
    /// Cryptographic algorithm (RFC 9052 §3.1).
    pub const ALGORITHM: i64 = 1;
    /// Critical header labels that must be understood (RFC 9052 §3.1).
    pub const CRITICAL: i64 = 2;
    /// Content type (RFC 9052 §3.1).
    pub const CONTENT_TYPE: i64 = 3;
    /// Key identifier (RFC 9052 §3.1).
    pub const KEY_IDENTIFIER: i64 = 4;
    /// Full initialization vector (RFC 9052 §3.1).
    pub const IV: i64 = 5;
    /// Partial initialization vector (RFC 9052 §3.1).
    pub const PARTIAL_IV: i64 = 6;
    /// Deprecated RFC 8152 counter signature (RFC 9052 §3.1).
    pub const COUNTER_SIGNATURE: i64 = 7;
    /// RFC 9338 version 2 counter signature.
    pub const COUNTER_SIGNATURE_V2: i64 = 11;
    /// Unordered bag of X.509 certificates (RFC 9360 §2).
    pub const X5_BAG: i64 = 32;
    /// Ordered X.509 certificate chain (RFC 9360 §2).
    pub const X5_CHAIN: i64 = 33;
    /// X.509 certificate thumbprint (RFC 9360 §2).
    pub const X5_T: i64 = 34;
    /// URI pointing to an X.509 certificate (RFC 9360 §2).
    pub const X5_U: i64 = 35;

    // ECDH recipient header parameters (RFC 9053 §6.3, §5.2).
    pub const EPHEMERAL_KEY: i64 = -1;
    pub const STATIC_KEY: i64 = -2;
    pub const STATIC_KEY_ID: i64 = -3;
    pub const SALT: i64 = -20;
    pub const PARTY_U_IDENTITY: i64 = -21;
    pub const PARTY_U_NONCE: i64 = -22;
    pub const PARTY_U_OTHER: i64 = -23;
    pub const PARTY_V_IDENTITY: i64 = -24;
    pub const PARTY_V_NONCE: i64 = -25;
    pub const PARTY_V_OTHER: i64 = -26;
}

/// Registered COSE key parameter labels.
pub mod key_label {
    pub const KEY_TYPE: i64 = 1;
    pub const KEY_IDENTIFIER: i64 = 2;
    pub const ALGORITHM: i64 = 3;
    pub const KEY_OPERATIONS: i64 = 4;

    // EC2 and OKP
    pub const CURVE: i64 = -1;
    pub const X: i64 = -2;
    pub const Y: i64 = -3;
    pub const D: i64 = -4;

    // AKP (RFC 9964)
    pub const PUB: i64 = -1;
    pub const PRIV: i64 = -2;

    // Symmetric (RFC 9053 §7.3)
    pub const K: i64 = -1;

    // RSA (RFC 8230 §4)
    pub const N: i64 = -1;
    pub const E: i64 = -2;
    pub const RSA_D: i64 = -3;
    pub const P: i64 = -4;
    pub const Q: i64 = -5;
    pub const DP: i64 = -6;
    pub const DQ: i64 = -7;
    pub const Q_INV: i64 = -8;
    pub const OTHER: i64 = -9;
    pub const R_I: i64 = -10;
    pub const D_I: i64 = -11;
    pub const T_I: i64 = -12;
}

/// Build an integer header label CBOR value.
pub fn int_label(id: i64) -> CborValue {
    CborValue::Int(BigInt::from_i64(id))
}

/// Build a text header label CBOR value.
pub fn text_label(name: impl Into<String>) -> CborValue {
    CborValue::Text(name.into())
}

/// Whether two CBOR header labels denote the same label.
pub fn same_label(left: &CborValue, right: &CborValue) -> bool {
    match (left, right) {
        (CborValue::Int(a), CborValue::Int(b)) => a == b,
        (CborValue::Text(a), CborValue::Text(b)) => a == b,
        _ => false,
    }
}

/// Whether this library intrinsically understands and processes the given
/// header parameter label (for RFC 9052 §3.1 `crit` enforcement).
///
/// Note: `x5chain` (33) and `x5t` (34) are intentionally NOT in this set;
/// they become understood only when verifying via `verify_with_certificate_chain`.
/// `partial_iv` (6), `x5bag` (32), and `x5u` (35) are NOT understood.
pub fn is_understood(label: &CborValue) -> bool {
    match label {
        CborValue::Int(n) => matches!(
            n.to_i64(),
            Some(
                header_label::ALGORITHM
                    | header_label::CRITICAL
                    | header_label::CONTENT_TYPE
                    | header_label::KEY_IDENTIFIER
                    | header_label::IV
                    | header_label::COUNTER_SIGNATURE
                    | header_label::COUNTER_SIGNATURE_V2
            )
        ),
        _ => false,
    }
}

/// Human-readable name for a header label (used in diagnostics).
pub fn header_label_name(label: &CborValue) -> String {
    match label {
        CborValue::Int(n) => match n.to_i64() {
            Some(header_label::ALGORITHM) => "alg (1)".to_string(),
            Some(header_label::CRITICAL) => "crit (2)".to_string(),
            Some(header_label::CONTENT_TYPE) => "content type (3)".to_string(),
            Some(header_label::KEY_IDENTIFIER) => "kid (4)".to_string(),
            Some(header_label::IV) => "IV (5)".to_string(),
            Some(header_label::PARTIAL_IV) => "Partial IV (6)".to_string(),
            Some(header_label::COUNTER_SIGNATURE) => "counter signature (7)".to_string(),
            Some(header_label::COUNTER_SIGNATURE_V2) => "countersign (11)".to_string(),
            Some(header_label::X5_BAG) => "x5bag (32)".to_string(),
            Some(header_label::X5_CHAIN) => "x5chain (33)".to_string(),
            Some(header_label::X5_T) => "x5t (34)".to_string(),
            Some(header_label::X5_U) => "x5u (35)".to_string(),
            _ => n.to_string(),
        },
        CborValue::Text(s) => s.clone(),
        other => format!("{other:?}"),
    }
}
