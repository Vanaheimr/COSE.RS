/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Strict ASN.1 DER reader for X.509 certificates (ITU-T X.690 / RFC 5280).
//!
//! Enforces strict DER rules (definite minimal lengths, minimal INTEGERs,
//! canonical BOOLEAN `0x00`/`0xFF`, canonical OIDs, valid UTF-8/BMP/Universal
//! strings, canonical UTCTime/GeneralizedTime with real calendar validation)
//! to prevent BER/DER parsing differentials.

use num_bigint::BigInt as SignedBigInt;
use num_traits::Zero;

use crate::errors::{CoseError, Result};

/// Universal ASN.1 DER tag constants.
pub mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OBJECT_IDENTIFIER: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0c;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const TELETEX_STRING: u8 = 0x14;
    pub const IA5_STRING: u8 = 0x16;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const UNIVERSAL_STRING: u8 = 0x1c;
    pub const BMP_STRING: u8 = 0x1e;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
}

/// Context-specific constructed tag `[number]`.
pub const fn context_tag(number: u8) -> u8 {
    0xa0 | number
}

/// One parsed DER TLV record borrowing from the source buffer.
#[derive(Debug, Clone, Copy)]
pub struct Asn1Node<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub encoded: &'a [u8],
}

/// Strict DER cursor.
pub struct DerCursor<'a> {
    data: &'a [u8],
    what: String,
    at: usize,
}

impl<'a> DerCursor<'a> {
    pub fn new(data: &'a [u8], what: impl Into<String>) -> Self {
        Self {
            data,
            what: what.into(),
            at: 0,
        }
    }

    pub fn at_end(&self) -> bool {
        self.at >= self.data.len()
    }

    pub fn remaining(&self) -> &'a [u8] {
        &self.data[self.at..]
    }

    fn fail(&self, reason: impl AsRef<str>) -> CoseError {
        CoseError::new(format!("{}: {}", self.what, reason.as_ref()))
    }

    pub fn read(&mut self, expected_tag: Option<u8>) -> Result<Asn1Node<'a>> {
        let start = self.at;
        if self.at + 2 > self.data.len() {
            return Err(self.fail(format!(
                "a DER record needs at least two octets, and only {} remain",
                self.data.len() - self.at
            )));
        }
        let id = self.data[self.at];
        self.at += 1;

        if (id & 0x1f) == 0x1f {
            return Err(self.fail(
                "a DER identifier of more than one octet is not something a certificate contains",
            ));
        }

        if let Some(exp) = expected_tag {
            if id != exp {
                return Err(self.fail(format!("expected DER tag 0x{exp:02x}, found 0x{id:02x}")));
            }
        }

        let first = self.data[self.at];
        self.at += 1;

        let length: usize = if first == 0x80 {
            return Err(self.fail("an indefinite length is BER, not DER"));
        } else if first == 0xff {
            return Err(self.fail("0xFF is not a valid DER length octet"));
        } else if first < 0x80 {
            first as usize
        } else {
            let count = (first & 0x7f) as usize;
            if count > 8 {
                return Err(self.fail(format!("DER length of {count} octets is too long")));
            }
            if self.at + count > self.data.len() {
                return Err(self.fail("long-form DER length runs past end of data"));
            }
            if self.data[self.at] == 0x00 {
                return Err(self.fail("DER length must not have a leading zero octet"));
            }
            let mut len: u64 = 0;
            for _ in 0..count {
                len = (len << 8) | (self.data[self.at] as u64);
                self.at += 1;
            }
            if len < 0x80 {
                return Err(self.fail(format!("length {len} must be encoded in short form")));
            }
            usize::try_from(len).map_err(|_| self.fail("DER length overflows usize"))?
        };

        let end = self
            .at
            .checked_add(length)
            .ok_or_else(|| self.fail("DER record length overflow"))?;
        if end > self.data.len() {
            return Err(self.fail(format!(
                "a record claims {length} octets, and only {} remain",
                self.data.len() - self.at
            )));
        }

        let content = &self.data[self.at..end];
        self.at = end;
        Ok(Asn1Node {
            tag: id,
            content,
            encoded: &self.data[start..self.at],
        })
    }

    pub fn read_tag(&mut self, expected_tag: u8) -> Result<Asn1Node<'a>> {
        self.read(Some(expected_tag))
    }

    pub fn read_any(&mut self) -> Result<Asn1Node<'a>> {
        self.read(None)
    }

    pub fn peek_is(&self, expected_tag: u8) -> bool {
        !self.at_end() && self.data[self.at] == expected_tag
    }

    pub fn read_optional(&mut self, expected_tag: u8) -> Result<Option<Asn1Node<'a>>> {
        if self.peek_is(expected_tag) {
            Ok(Some(self.read_tag(expected_tag)?))
        } else {
            Ok(None)
        }
    }

    pub fn expect_end(&self) -> Result<()> {
        if !self.at_end() {
            return Err(self.fail(format!(
                "{} octets follow the structure and should not",
                self.data.len() - self.at
            )));
        }
        Ok(())
    }
}

pub fn der_contents<'a>(node: Asn1Node<'a>, what: impl Into<String>) -> DerCursor<'a> {
    DerCursor::new(node.content, what)
}

/// Strict DER INTEGER as signed arbitrary-precision integer.
pub fn der_integer(node: Asn1Node<'_>, what: &str) -> Result<SignedBigInt> {
    let bytes = node.content;
    if bytes.is_empty() {
        return Err(CoseError::new(format!(
            "{what}: DER INTEGER must not be empty"
        )));
    }
    if bytes.len() > 1
        && ((bytes[0] == 0x00 && (bytes[1] & 0x80) == 0)
            || (bytes[0] == 0xff && (bytes[1] & 0x80) != 0))
    {
        return Err(CoseError::new(format!(
            "{what}: DER INTEGER must be minimally encoded"
        )));
    }
    Ok(SignedBigInt::from_signed_bytes_be(bytes))
}

/// Strict positive DER INTEGER as minimal unsigned big-endian bytes.
pub fn der_unsigned_integer(node: Asn1Node<'_>, what: &str) -> Result<Vec<u8>> {
    let val = der_integer(node, what)?;
    if val <= SignedBigInt::zero() {
        return Err(CoseError::new(format!(
            "{what}: expected a positive DER INTEGER"
        )));
    }
    let bytes = node.content;
    if bytes[0] == 0x00 {
        Ok(bytes[1..].to_vec())
    } else {
        Ok(bytes.to_vec())
    }
}

/// Strict DER BIT STRING with unused-bit count.
pub fn der_bit_string_raw<'a>(node: Asn1Node<'a>, what: &str) -> Result<(u8, &'a [u8])> {
    let content = node.content;
    if content.is_empty() {
        return Err(CoseError::new(format!(
            "{what}: DER BIT STRING needs at least its unused-bit count"
        )));
    }
    let unused = content[0];
    if unused > 7 {
        return Err(CoseError::new(format!(
            "{what}: DER BIT STRING cannot have {unused} unused bits"
        )));
    }
    if unused != 0 && content.len() == 1 {
        return Err(CoseError::new(format!(
            "{what}: empty DER BIT STRING must declare 0 unused bits"
        )));
    }
    // Strict DER: unused trailing bits in the last octet MUST be 0 (X.690 §11.2.1).
    if unused != 0 {
        let mask = (1u8 << unused) - 1;
        if (content[content.len() - 1] & mask) != 0 {
            return Err(CoseError::new(format!(
                "{what}: unused bits in DER BIT STRING must be zero"
            )));
        }
    }
    Ok((unused, &content[1..]))
}

/// Octet-aligned DER BIT STRING (0 unused bits).
pub fn der_bit_string<'a>(node: Asn1Node<'a>, what: &str) -> Result<&'a [u8]> {
    let (unused, bytes) = der_bit_string_raw(node, what)?;
    if unused != 0 {
        return Err(CoseError::new(format!(
            "{what}: expected octet-aligned BIT STRING, but {unused} bits are unused"
        )));
    }
    Ok(bytes)
}

/// Strict DER BOOLEAN (`0x00` or `0xFF` only).
pub fn der_boolean(node: Asn1Node<'_>, what: &str) -> Result<bool> {
    if node.content.len() != 1 {
        return Err(CoseError::new(format!(
            "{what}: DER BOOLEAN must be 1 octet"
        )));
    }
    match node.content[0] {
        0x00 => Ok(false),
        0xff => Ok(true),
        other => Err(CoseError::new(format!(
            "{what}: DER BOOLEAN must be 0x00 or 0xFF, found 0x{other:02x}"
        ))),
    }
}

/// Strict DER OBJECT IDENTIFIER in dotted-decimal notation.
pub fn der_oid(node: Asn1Node<'_>, what: &str) -> Result<String> {
    let bytes = node.content;
    if bytes.is_empty() {
        return Err(CoseError::new(format!(
            "{what}: DER OBJECT IDENTIFIER must not be empty"
        )));
    }

    let mut arcs: Vec<String> = Vec::new();
    let mut value = num_bigint::BigUint::zero();
    let mut started = false;

    for (idx, &octet) in bytes.iter().enumerate() {
        if !started && octet == 0x80 {
            return Err(CoseError::new(format!(
                "{what}: an arc of a DER OBJECT IDENTIFIER must be minimally encoded"
            )));
        }
        started = true;
        value = (value << 7) | num_bigint::BigUint::from((octet & 0x7f) as u32);

        if (octet & 0x80) != 0 {
            if idx == bytes.len() - 1 {
                return Err(CoseError::new(format!(
                    "{what}: DER OBJECT IDENTIFIER ends in the middle of an arc"
                )));
            }
            continue;
        }

        if arcs.is_empty() {
            let forty = num_bigint::BigUint::from(40u32);
            let eighty = num_bigint::BigUint::from(80u32);
            let first = if value < forty {
                0u32
            } else if value < eighty {
                1u32
            } else {
                2u32
            };
            arcs.push(first.to_string());
            let second = &value - num_bigint::BigUint::from(first * 40);
            arcs.push(second.to_string());
        } else {
            arcs.push(value.to_string());
        }

        value = num_bigint::BigUint::zero();
        started = false;
    }

    Ok(arcs.join("."))
}

/// Decode an X.509 `DirectoryString` / `IA5String`.
pub fn der_string(node: Asn1Node<'_>, what: &str) -> Result<String> {
    match node.tag {
        tag::UTF8_STRING | tag::PRINTABLE_STRING | tag::IA5_STRING => {
            std::str::from_utf8(node.content)
                .map(|s| s.to_string())
                .map_err(|_| CoseError::new(format!("{what}: content is not valid UTF-8")))
        }
        tag::TELETEX_STRING => Ok(node.content.iter().map(|&b| b as char).collect()),
        tag::BMP_STRING => {
            if node.content.len() % 2 != 0 {
                return Err(CoseError::new(format!(
                    "{what}: BMPString must have even byte length"
                )));
            }
            let units: Vec<u16> = node
                .content
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units)
                .map_err(|_| CoseError::new(format!("{what}: invalid UTF-16BE in BMPString")))
        }
        tag::UNIVERSAL_STRING => {
            if node.content.len() % 4 != 0 {
                return Err(CoseError::new(format!(
                    "{what}: UniversalString must have length divisible by 4"
                )));
            }
            let mut out = String::new();
            for c in node.content.chunks_exact(4) {
                let cp = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
                let ch = char::from_u32(cp).ok_or_else(|| {
                    CoseError::new(format!("{what}: 0x{cp:x} is not a valid Unicode scalar"))
                })?;
                out.push(ch);
            }
            Ok(out)
        }
        other => Err(CoseError::new(format!(
            "{what}: 0x{other:02x} is not a string type an X.509 name may use"
        ))),
    }
}

/// A validated UTC timestamp (seconds precision, ISO-8601 / RFC 5280).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTimestamp {
    /// Seconds since 1970-01-01T00:00:00Z (can be negative before 1970).
    pub unix_seconds: i64,
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl UtcTimestamp {
    pub fn from_ymd_hms(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Result<Self> {
        if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
            return Err(CoseError::new(format!(
                "Invalid UTC timestamp {year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z!"
            )));
        }
        let max_day = days_in_month(year, month);
        if day < 1 || day > max_day {
            return Err(CoseError::new(format!(
                "Invalid calendar date {year:04}-{month:02}-{day:02}!"
            )));
        }
        let days = days_from_civil(year, month as u32, day as u32);
        let unix_seconds =
            days * 86_400 + (hour as i64) * 3_600 + (minute as i64) * 60 + (second as i64);
        Ok(Self {
            unix_seconds,
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }

    /// Parse an ISO-8601 UTC string `YYYY-MM-DDTHH:MM:SSZ` (optional fractional seconds ignored).
    pub fn parse_iso8601(text: &str) -> Result<Self> {
        let s = text.trim();
        let core = s.strip_suffix('Z').ok_or_else(|| {
            CoseError::new(format!(
                "Expected UTC ISO-8601 timestamp ending in 'Z', got '{s}'!"
            ))
        })?;
        let main = core.split('.').next().unwrap_or(core);
        let bytes = main.as_bytes();
        if bytes.len() != 19
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || bytes[10] != b'T'
            || bytes[13] != b':'
            || bytes[16] != b':'
        {
            return Err(CoseError::new(format!(
                "Invalid ISO-8601 UTC timestamp '{s}'!"
            )));
        }
        let year: i32 = main[0..4]
            .parse()
            .map_err(|_| CoseError::new(format!("Invalid year in '{s}'!")))?;
        let month: u8 = main[5..7]
            .parse()
            .map_err(|_| CoseError::new(format!("Invalid month in '{s}'!")))?;
        let day: u8 = main[8..10]
            .parse()
            .map_err(|_| CoseError::new(format!("Invalid day in '{s}'!")))?;
        let hour: u8 = main[11..13]
            .parse()
            .map_err(|_| CoseError::new(format!("Invalid hour in '{s}'!")))?;
        let minute: u8 = main[14..16]
            .parse()
            .map_err(|_| CoseError::new(format!("Invalid minute in '{s}'!")))?;
        let second: u8 = main[17..19]
            .parse()
            .map_err(|_| CoseError::new(format!("Invalid second in '{s}'!")))?;
        Self::from_ymd_hms(year, month, day, hour, minute, second)
    }

    /// Current wall-clock UTC time.
    pub fn now() -> Self {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self::from_unix_seconds(secs)
    }

    pub fn from_unix_seconds(unix_seconds: i64) -> Self {
        let days = unix_seconds.div_euclid(86_400);
        let rem = unix_seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let hour = (rem / 3_600) as u8;
        let minute = ((rem % 3_600) / 60) as u8;
        let second = (rem % 60) as u8;
        Self {
            unix_seconds,
            year,
            month: month as u8,
            day: day as u8,
            hour,
            minute,
            second,
        }
    }

    pub fn to_iso_string(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

/// Strict DER UTCTime or GeneralizedTime (seconds required, no fractional seconds, Zulu only).
pub fn der_time(node: Asn1Node<'_>, what: &str) -> Result<UtcTimestamp> {
    let text = std::str::from_utf8(node.content)
        .map_err(|_| CoseError::new(format!("{what}: non-UTF-8 time value")))?;
    let bytes = text.as_bytes();
    match node.tag {
        tag::UTC_TIME => {
            if bytes.len() != 13 || bytes[12] != b'Z' || !bytes[..12].iter().all(u8::is_ascii_digit)
            {
                return Err(CoseError::new(format!(
                    "{what}: '{text}' is not a DER UTCTime of the form YYMMDDHHMMSSZ"
                )));
            }
            let yy: i32 = text[0..2].parse().unwrap();
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month: u8 = text[2..4].parse().unwrap();
            let day: u8 = text[4..6].parse().unwrap();
            let hour: u8 = text[6..8].parse().unwrap();
            let minute: u8 = text[8..10].parse().unwrap();
            let second: u8 = text[10..12].parse().unwrap();
            UtcTimestamp::from_ymd_hms(year, month, day, hour, minute, second)
                .map_err(|_| CoseError::new(format!("{what}: '{text}' is not a valid UTC time")))
        }
        tag::GENERALIZED_TIME => {
            if bytes.len() != 15 || bytes[14] != b'Z' || !bytes[..14].iter().all(u8::is_ascii_digit)
            {
                return Err(CoseError::new(format!(
                    "{what}: '{text}' is not a DER GeneralizedTime of the form YYYYMMDDHHMMSSZ"
                )));
            }
            let year: i32 = text[0..4].parse().unwrap();
            let month: u8 = text[4..6].parse().unwrap();
            let day: u8 = text[6..8].parse().unwrap();
            let hour: u8 = text[8..10].parse().unwrap();
            let minute: u8 = text[10..12].parse().unwrap();
            let second: u8 = text[12..14].parse().unwrap();
            UtcTimestamp::from_ymd_hms(year, month, day, hour, minute, second)
                .map_err(|_| CoseError::new(format!("{what}: '{text}' is not a valid UTC time")))
        }
        other => Err(CoseError::new(format!(
            "{what}: 0x{other:02x} is not a DER time tag"
        ))),
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = year as i64 - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u32, d as u32)
}
