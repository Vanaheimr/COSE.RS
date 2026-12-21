/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

use vanaheimr_cose::{
    decode_lenient, CoseEncrypt, CoseEncrypt0, CoseKey, CoseMac, CoseMac0, CoseParseLimits,
    CoseSign, CoseSign1,
};

fn limits(max_string_bytes: usize) -> CoseParseLimits {
    CoseParseLimits {
        max_string_bytes,
        ..Default::default()
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn string_limits_count_utf8_and_all_chunks() {
    // Same COSE_Sign1 messages as COSE.TS, COSE.NET and COSE.PY.
    for hex in [
        "8440a0440102030440",
        "8440a05f420102420304ff40",
        "8440a1182a64f09f8c8d4040",
        "8440a164f09f8c8d004040",
        "8440a1182a7f62c3a962c3a9ff4040",
        "8440a1182a82440102030444050607084040",
    ] {
        let wire = bytes(hex);
        let value = decode_lenient(&wire, &CoseParseLimits::DEFAULT).unwrap();
        CoseSign1::parse_bytes_with_limits(&wire, &limits(4)).unwrap();
        CoseSign1::parse_cbor(&value, &limits(4)).unwrap();
        for result in [
            CoseSign1::parse_bytes_with_limits(&wire, &limits(3)),
            CoseSign1::parse_cbor(&value, &limits(3)),
        ] {
            assert!(result.unwrap_err().message().contains("string size"));
        }
    }
}

#[test]
fn every_message_and_key_parser_checks_strings() {
    macro_rules! check {
        ($ty:ident, $parse:ident, $hex:literal) => {{
            let wire = bytes($hex);
            let value = decode_lenient(&wire, &CoseParseLimits::DEFAULT).unwrap();
            $ty::parse_bytes_with_limits(&wire, &limits(4)).unwrap();
            $ty::$parse(&value, &limits(4)).unwrap();
            assert!($ty::parse_bytes_with_limits(&wire, &limits(3)).is_err());
            assert!($ty::$parse(&value, &limits(3)).is_err());
        }};
    }
    check!(CoseSign, parse_cbor, "8440a04401020304818340a040");
    check!(CoseMac0, parse_cbor_with_limits, "8440a0440102030440");
    check!(CoseMac, parse_cbor, "8540a0440102030440818340a040");
    check!(CoseEncrypt0, parse_cbor_with_limits, "8340a04401020304");
    check!(CoseEncrypt, parse_cbor, "8440a04401020304818340a040");
    check!(CoseKey, parse_cbor_with_limits, "a20104204401020304");
}

#[test]
fn tree_and_wire_budgets() {
    let wire = bytes("8440a1182a014040");
    let value = decode_lenient(&wire, &CoseParseLimits::DEFAULT).unwrap();
    let exact = CoseParseLimits {
        max_message_bytes: wire.len(),
        max_items: 7,
        max_depth: 2,
        max_signatures: 1,
        ..Default::default()
    };
    CoseSign1::parse_cbor(&value, &exact).unwrap();
    CoseSign1::parse_bytes_with_limits(&wire, &exact).unwrap();
    for small in [
        CoseParseLimits {
            max_message_bytes: wire.len() - 1,
            ..exact
        },
        CoseParseLimits {
            max_items: 6,
            ..exact
        },
        CoseParseLimits {
            max_depth: 1,
            ..exact
        },
        CoseParseLimits {
            max_signatures: 0,
            ..exact
        },
        CoseParseLimits {
            max_depth: 65,
            ..exact
        },
    ] {
        assert!(CoseSign1::parse_cbor(&value, &small).is_err());
        assert!(CoseSign1::parse_bytes_with_limits(&wire, &small).is_err());
    }
    for malformed in ["5f5f40ffff", "7f7f60ffff"] {
        assert!(decode_lenient(&bytes(malformed), &CoseParseLimits::DEFAULT).is_err());
    }
}

#[test]
fn empty_and_large_strings() {
    CoseSign1::parse_bytes_with_limits(&bytes("8440a04040"), &limits(0)).unwrap();
    assert!(CoseSign1::parse_bytes_with_limits(&bytes("8440a0410040"), &limits(0)).is_err());
    assert_eq!(CoseParseLimits::DEFAULT.max_string_bytes, 16 * 1024 * 1024);
    let size = CoseParseLimits::DEFAULT.max_string_bytes + 1;
    let mut wire = bytes("8440a05a01000001");
    wire.resize(wire.len() + size, 0);
    wire.push(0x40);
    assert!(CoseSign1::parse_bytes(&wire).is_err());
    CoseSign1::parse_bytes_with_limits(&wire, &limits(size)).unwrap();
}
