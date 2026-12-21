/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Bridge between Vanaheimr COSE and `metrological-cbor`.
//!
//! COSE needs two distinct CBOR modes:
//! - **Preserve order** (`encode_preserve`) and **lenient wire decode**
//!   (`decode_lenient`) for COSE messages and header maps, where re-sorting
//!   keys or rejecting non-canonical wire encodings would break interop.
//! - **RFC 8949 Core Deterministic Encoding** (`encode_deterministic`), delegated
//!   directly to `metrological_cbor::cbor::encode`, for RFC 9679 COSE Key
//!   Thumbprints and payload canonicalization.

use metrological_cbor::cbor::CborValue;
use metrological_cbor::BigInt;

use crate::errors::{CoseError, Result};

/// Resource limits for parsing untrusted COSE messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoseParseLimits {
    pub max_message_bytes: usize,
    /// Maximum bytes in one byte or UTF-8 text string, including all chunks.
    pub max_string_bytes: usize,
    pub max_depth: usize,
    pub max_items: usize,
    pub max_signatures: usize,
    pub max_recipients: usize,
    pub max_recipient_depth: usize,
}

impl Default for CoseParseLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl CoseParseLimits {
    pub const DEFAULT: Self = Self {
        max_message_bytes: 32 * 1024 * 1024,
        max_string_bytes: 16 * 1024 * 1024,
        max_depth: 64,
        max_items: 65_536,
        max_signatures: 64,
        max_recipients: 128,
        max_recipient_depth: 8,
    };

    fn check_string_size(&self, size: usize) -> Result<()> {
        if size > self.max_string_bytes {
            return Err(CoseError::new(format!(
                "COSE string size limit exceeded (maximum {})!",
                self.max_string_bytes
            )));
        }
        Ok(())
    }

    /// Check existing CBOR trees before the message parser clones any fields.
    pub(crate) fn check_cbor_limits(&self, value: &CborValue) -> Result<()> {
        self.validate()?;
        self.inspect(value, 0, &mut 0, &mut 0)?;
        self.check_message_size(encode_preserve(value)?.len())
    }

    fn validate(&self) -> Result<()> {
        if self.max_depth > 64 {
            return Err(CoseError::new("max_depth cannot exceed 64 levels!"));
        }
        Ok(())
    }

    fn check_message_size(&self, size: usize) -> Result<()> {
        if size > self.max_message_bytes {
            return Err(CoseError::new(format!(
                "COSE message size limit exceeded (maximum {})!",
                self.max_message_bytes
            )));
        }
        Ok(())
    }

    fn inspect(
        &self,
        value: &CborValue,
        depth: usize,
        items: &mut usize,
        minimum: &mut usize,
    ) -> Result<()> {
        self.check_item(depth, items)?;
        let size = match value {
            CborValue::Bytes(bytes) => bytes.len(),
            CborValue::Text(text) => text.len(),
            _ => 0,
        };
        self.check_string_size(size)?;
        *minimum = minimum.saturating_add(1).saturating_add(size);
        self.check_message_size(*minimum)?;
        match value {
            CborValue::Tag(_, inner) => self.inspect(inner, depth + 1, items, minimum)?,
            CborValue::Array(values) => {
                for child in values {
                    self.inspect(child, depth + 1, items, minimum)?;
                }
            }
            CborValue::Map(entries) => {
                for (key, child) in entries {
                    self.inspect(key, depth + 1, items, minimum)?;
                    self.inspect(child, depth + 1, items, minimum)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn check_item(&self, depth: usize, items: &mut usize) -> Result<()> {
        if depth > self.max_depth {
            return Err(CoseError::new(format!(
                "COSE nesting depth limit exceeded (maximum {})!",
                self.max_depth
            )));
        }
        *items += 1;
        if *items > self.max_items {
            return Err(CoseError::new(format!(
                "COSE item count limit exceeded (maximum {})!",
                self.max_items
            )));
        }
        Ok(())
    }
}

/// Encode a `CborValue` using RFC 8949 Core Deterministic Encoding
/// (sorted map keys, shortest integers, preferred floats).
pub fn encode_deterministic(value: &CborValue) -> Result<Vec<u8>> {
    metrological_cbor::cbor::encode(value).map_err(CoseError::from)
}

/// Encode a `CborValue` preserving map entry order (used for COSE envelopes
/// and header buckets).
pub fn encode_preserve(value: &CborValue) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    encode_preserve_into(value, &mut out)?;
    Ok(out)
}

fn write_head(major: u8, arg: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if arg < 24 {
        out.push(prefix | (arg as u8));
    } else if arg <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(arg as u8);
    } else if arg <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

fn encode_preserve_into(value: &CborValue, out: &mut Vec<u8>) -> Result<()> {
    match value {
        CborValue::Int(n) => {
            if !n.is_negative() {
                if let Some(u) = n.to_u64() {
                    write_head(0, u, out);
                    return Ok(());
                }
                let bytes = n.to_be_bytes_unsigned();
                write_head(6, 2, out);
                write_head(2, bytes.len() as u64, out);
                out.extend_from_slice(&bytes);
                Ok(())
            } else {
                let mag = n.cbor_neg_magnitude();
                if let Some(u) = mag.to_u64() {
                    write_head(1, u, out);
                    return Ok(());
                }
                let bytes = mag.to_be_bytes_unsigned();
                write_head(6, 3, out);
                write_head(2, bytes.len() as u64, out);
                out.extend_from_slice(&bytes);
                Ok(())
            }
        }
        CborValue::Bytes(b) => {
            write_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
            Ok(())
        }
        CborValue::Text(s) => {
            write_head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
        CborValue::Array(items) => {
            write_head(4, items.len() as u64, out);
            for item in items {
                encode_preserve_into(item, out)?;
            }
            Ok(())
        }
        CborValue::Map(entries) => {
            write_head(5, entries.len() as u64, out);
            for (k, v) in entries {
                encode_preserve_into(k, out)?;
                encode_preserve_into(v, out)?;
            }
            Ok(())
        }
        CborValue::Tag(num, inner) => {
            write_head(6, *num, out);
            encode_preserve_into(inner, out)
        }
        CborValue::Bool(false) => {
            out.push(0xF4);
            Ok(())
        }
        CborValue::Bool(true) => {
            out.push(0xF5);
            Ok(())
        }
        CborValue::Null => {
            out.push(0xF6);
            Ok(())
        }
        CborValue::Undefined => {
            out.push(0xF7);
            Ok(())
        }
        CborValue::Simple(s) => {
            if *s < 24 {
                out.push(0xE0 | *s);
            } else {
                out.push(0xF8);
                out.push(*s);
            }
            Ok(())
        }
        CborValue::Float(f) => {
            let encoded = encode_deterministic(&CborValue::Float(*f))?;
            out.extend_from_slice(&encoded);
            Ok(())
        }
    }
}

/// Lenient RFC 8949 CBOR decoder for COSE wire inputs (accepts non-sorted
/// maps, non-preferred integer/float encodings, and indefinite-length items)
/// while enforcing message size, string size, nesting depth, and item count limits.
pub fn decode_lenient(input: &[u8], limits: &CoseParseLimits) -> Result<CborValue> {
    limits.validate()?;
    limits.check_message_size(input.len())?;
    let mut decoder = LenientDecoder {
        data: input,
        pos: 0,
        limits: *limits,
        items: 0,
    };
    let val = decoder.read_item(0)?;
    if decoder.pos != input.len() {
        return Err(CoseError::new(format!(
            "Trailing bytes after CBOR data item ({} byte(s) remaining)!",
            input.len() - decoder.pos
        )));
    }
    Ok(val)
}

/// Rewrite a payload in RFC 8949 Core Deterministic Encoding if it is one
/// well-formed CBOR data item, or return it unchanged otherwise.
pub fn canonicalize_payload(payload: &[u8]) -> Vec<u8> {
    match decode_lenient(payload, &CoseParseLimits::DEFAULT)
        .and_then(|v| encode_deterministic(&v))
    {
        Ok(canonical) => canonical,
        Err(_) => payload.to_vec(),
    }
}

/// Whether `payload` is a single well-formed CBOR item whose deterministic
/// encoding equals `payload` byte-for-byte.
pub fn is_canonical_payload(payload: &[u8]) -> bool {
    match decode_lenient(payload, &CoseParseLimits::DEFAULT)
        .and_then(|v| encode_deterministic(&v))
    {
        Ok(canonical) => canonical == payload,
        Err(_) => false,
    }
}

struct LenientDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    limits: CoseParseLimits,
    items: usize,
}

impl<'a> LenientDecoder<'a> {
    fn next_byte(&mut self) -> Result<u8> {
        if self.pos >= self.data.len() {
            return Err(CoseError::new("Unexpected end of CBOR input!"));
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| CoseError::new("CBOR length overflow!"))?;
        if end > self.data.len() {
            return Err(CoseError::new("Unexpected end of CBOR input!"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_arg(&mut self, ai: u8) -> Result<u64> {
        match ai {
            0..=23 => Ok(ai as u64),
            24 => Ok(self.next_byte()? as u64),
            25 => {
                let s = self.read_slice(2)?;
                Ok(u16::from_be_bytes([s[0], s[1]]) as u64)
            }
            26 => {
                let s = self.read_slice(4)?;
                Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as u64)
            }
            27 => {
                let s = self.read_slice(8)?;
                Ok(u64::from_be_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ]))
            }
            _ => Err(CoseError::new(format!("Invalid CBOR additional info {ai}!"))),
        }
    }

    fn read_chunk(&mut self, major: u8, previous: usize, depth: usize) -> Result<&'a [u8]> {
        self.limits.check_item(depth, &mut self.items)?;
        let head = self.next_byte()?;
        if head >> 5 != major || head & 31 == 31 {
            return Err(CoseError::new(
                "Expected a definite string chunk of the same type!",
            ));
        }
        let len = usize::try_from(self.read_arg(head & 31)?)
            .map_err(|_| CoseError::new("CBOR chunk length overflow!"))?;
        let total = previous
            .checked_add(len)
            .ok_or_else(|| CoseError::new("CBOR string length overflow!"))?;
        self.limits.check_string_size(total)?;
        self.read_slice(len)
    }

    fn read_item(&mut self, depth: usize) -> Result<CborValue> {
        self.limits.check_item(depth, &mut self.items)?;

        let initial = self.next_byte()?;
        let major = initial >> 5;
        let ai = initial & 0x1F;

        match major {
            0 => {
                let v = self.read_arg(ai)?;
                Ok(CborValue::Int(BigInt::from_u64(v)))
            }
            1 => {
                let v = self.read_arg(ai)?;
                Ok(CborValue::Int(BigInt::from_cbor_neg_u64(v)))
            }
            2 => {
                if ai == 31 {
                    let mut buf = Vec::new();
                    loop {
                        if self.pos >= self.data.len() {
                            return Err(CoseError::new("Unterminated indefinite byte string!"));
                        }
                        if self.data[self.pos] == 0xFF {
                            self.pos += 1;
                            break;
                        }
                        let chunk = self.read_chunk(2, buf.len(), depth)?;
                        buf.extend_from_slice(chunk);
                    }
                    Ok(CborValue::Bytes(buf))
                } else {
                    let len = usize::try_from(self.read_arg(ai)?)
                        .map_err(|_| CoseError::new("CBOR byte string length overflow!"))?;
                    self.limits.check_string_size(len)?;
                    let slice = self.read_slice(len)?;
                    Ok(CborValue::Bytes(slice.to_vec()))
                }
            }
            3 => {
                if ai == 31 {
                    let mut s = String::new();
                    loop {
                        if self.pos >= self.data.len() {
                            return Err(CoseError::new("Unterminated indefinite text string!"));
                        }
                        if self.data[self.pos] == 0xFF {
                            self.pos += 1;
                            break;
                        }
                        let chunk = self.read_chunk(3, s.len(), depth)?;
                        let text = std::str::from_utf8(chunk)
                            .map_err(|_| CoseError::new("Invalid UTF-8 in CBOR text chunk!"))?;
                        s.push_str(text);
                    }
                    Ok(CborValue::Text(s))
                } else {
                    let len = usize::try_from(self.read_arg(ai)?)
                        .map_err(|_| CoseError::new("CBOR text string length overflow!"))?;
                    self.limits.check_string_size(len)?;
                    let slice = self.read_slice(len)?;
                    let text = std::str::from_utf8(slice)
                        .map_err(|_| CoseError::new("Invalid UTF-8 in CBOR text string!"))?;
                    Ok(CborValue::Text(text.to_string()))
                }
            }
            4 => {
                let mut items = Vec::new();
                if ai == 31 {
                    loop {
                        if self.pos >= self.data.len() {
                            return Err(CoseError::new("Unterminated indefinite array!"));
                        }
                        if self.data[self.pos] == 0xFF {
                            self.pos += 1;
                            break;
                        }
                        items.push(self.read_item(depth + 1)?);
                    }
                } else {
                    let len = usize::try_from(self.read_arg(ai)?)
                        .map_err(|_| CoseError::new("CBOR array length overflow!"))?;
                    items.reserve(len.min(1024));
                    for _ in 0..len {
                        items.push(self.read_item(depth + 1)?);
                    }
                }
                Ok(CborValue::Array(items))
            }
            5 => {
                let mut entries = Vec::new();
                if ai == 31 {
                    loop {
                        if self.pos >= self.data.len() {
                            return Err(CoseError::new("Unterminated indefinite map!"));
                        }
                        if self.data[self.pos] == 0xFF {
                            self.pos += 1;
                            break;
                        }
                        let k = self.read_item(depth + 1)?;
                        let v = self.read_item(depth + 1)?;
                        entries.push((k, v));
                    }
                } else {
                    let len = usize::try_from(self.read_arg(ai)?)
                        .map_err(|_| CoseError::new("CBOR map length overflow!"))?;
                    entries.reserve(len.min(1024));
                    for _ in 0..len {
                        let k = self.read_item(depth + 1)?;
                        let v = self.read_item(depth + 1)?;
                        entries.push((k, v));
                    }
                }
                Ok(CborValue::Map(entries))
            }
            6 => {
                let tag = self.read_arg(ai)?;
                let inner = self.read_item(depth + 1)?;
                if tag == 2 {
                    if let CborValue::Bytes(b) = inner {
                        return Ok(CborValue::Int(BigInt::from_be_bytes_unsigned(&b)));
                    }
                    return Err(CoseError::new("CBOR tag 2 (bignum) must wrap a byte string!"));
                }
                if tag == 3 {
                    if let CborValue::Bytes(b) = inner {
                        let mag = BigInt::from_be_bytes_unsigned(&b);
                        let neg = -(&mag + &BigInt::from_u64(1));
                        return Ok(CborValue::Int(neg));
                    }
                    return Err(CoseError::new(
                        "CBOR tag 3 (negative bignum) must wrap a byte string!",
                    ));
                }
                Ok(CborValue::Tag(tag, Box::new(inner)))
            }
            7 => match ai {
                0..=19 => Ok(CborValue::Simple(ai)),
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                23 => Ok(CborValue::Undefined),
                24 => {
                    let s = self.next_byte()?;
                    if s < 32 {
                        return Err(CoseError::new(
                            "Invalid 2-byte CBOR simple value below 32!",
                        ));
                    }
                    Ok(CborValue::Simple(s))
                }
                25 => {
                    let s = self.read_slice(2)?;
                    let bits = u16::from_be_bytes([s[0], s[1]]);
                    Ok(CborValue::Float(decode_f16(bits)))
                }
                26 => {
                    let s = self.read_slice(4)?;
                    let bits = u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
                    Ok(CborValue::Float(f32::from_bits(bits) as f64))
                }
                27 => {
                    let s = self.read_slice(8)?;
                    let bits = u64::from_be_bytes([
                        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                    ]);
                    Ok(CborValue::Float(f64::from_bits(bits)))
                }
                31 => Err(CoseError::new("Unexpected CBOR break stop code!")),
                _ => Err(CoseError::new(format!("Invalid CBOR major 7 AI {ai}!"))),
            },
            _ => unreachable!(),
        }
    }
}

fn decode_f16(bits: u16) -> f64 {
    let sign = (bits >> 15) & 1;
    let exp = ((bits >> 10) & 0x1F) as i32;
    let mant = (bits & 0x03FF) as u32;
    let val = if exp == 0 {
        (mant as f64) * 2.0_f64.powi(-24)
    } else if exp == 31 {
        if mant == 0 {
            f64::INFINITY
        } else {
            f64::NAN
        }
    } else {
        ((1024 + mant) as f64) * 2.0_f64.powi(exp - 25)
    };
    if sign != 0 { -val } else { val }
}

/// Extract an `i64` from a `CborValue::Int`.
pub fn cbor_as_i64(value: &CborValue) -> Option<i64> {
    match value {
        CborValue::Int(n) => n.to_i64(),
        _ => None,
    }
}

/// Extract a byte slice from a `CborValue::Bytes`.
pub fn cbor_as_bytes(value: &CborValue) -> Option<&[u8]> {
    match value {
        CborValue::Bytes(b) => Some(b.as_slice()),
        _ => None,
    }
}

/// Human-readable CBOR type name for error diagnostics.
pub fn cbor_type_name(value: &CborValue) -> &'static str {
    match value {
        CborValue::Int(_) => "int",
        CborValue::Bytes(_) => "bytes",
        CborValue::Text(_) => "text",
        CborValue::Array(_) => "array",
        CborValue::Map(_) => "map",
        CborValue::Tag(_, _) => "tag",
        CborValue::Bool(_) => "bool",
        CborValue::Null => "null",
        CborValue::Undefined => "undefined",
        CborValue::Simple(_) => "simple",
        CborValue::Float(_) => "float",
    }
}
