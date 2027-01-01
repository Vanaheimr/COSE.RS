/*
 * Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! ECDSA and ECDH on all eight EC2 curves, against fixed values.

use sha2::{Digest, Sha256, Sha384, Sha512};
use vanaheimr_cose::ecdsa::{
    ec2_decompress_y, ec2_ecdh_secret, ec2_is_on_curve, ec2_public_key_for, ecdsa_sign,
    ecdsa_verify,
};
use vanaheimr_cose::{CoseCurve, DigestAlgorithm};

const EC2_CURVES: [CoseCurve; 8] = [
    CoseCurve::P256,
    CoseCurve::P384,
    CoseCurve::P521,
    CoseCurve::Secp256k1,
    CoseCurve::BrainpoolP256r1,
    CoseCurve::BrainpoolP320r1,
    CoseCurve::BrainpoolP384r1,
    CoseCurve::BrainpoolP512r1,
];

/// Curve, hash, private key and `r || s` for the message "sample".
type Row = (CoseCurve, DigestAlgorithm, &'static str, &'static str);

/// RFC 6979, A.2.5 to A.2.7.
const RFC_6979: &[Row] = &[
    (
        CoseCurve::P256,
        DigestAlgorithm::Sha256,
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c94\
         2d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
    ),
    (
        CoseCurve::P256,
        DigestAlgorithm::Sha384,
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
        "0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef77194861f049\
         1e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954",
    ),
    (
        CoseCurve::P256,
        DigestAlgorithm::Sha512,
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
        "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f002362ab1a\
         dbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe",
    ),
    (
        CoseCurve::P384,
        DigestAlgorithm::Sha256,
        "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e\
         4c70a825f872c9ea60d2edf5",
        "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888\
         e63355d92fa2b3c36d8fb2cdf3aa443fb107745bf4bd77cb3891674632068a10ca67e3d4\
         5db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0",
    ),
    (
        CoseCurve::P384,
        DigestAlgorithm::Sha384,
        "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e\
         4c70a825f872c9ea60d2edf5",
        "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a64815\
         2e44acf96e36dd1e80fabe4699ef4aeb15f178cea1fe40db2603138f130e740a19624526\
         203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8",
    ),
    (
        CoseCurve::P384,
        DigestAlgorithm::Sha512,
        "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e\
         4c70a825f872c9ea60d2edf5",
        "ed0959d5880ab2d869ae7f6c2915c6d60f96507f9cb3e047c0046861da4a799cfe30f35c\
         c900056d7c99cd7882433709512c8cceee3890a84058ce1e22dbc2198f42323ce8aca913\
         5329f03c068e5112dc7cc3ef3446defceb01a45c2667fdd5",
    ),
    (
        CoseCurve::P521,
        DigestAlgorithm::Sha256,
        "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb\
         32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538",
        "01511bb4d675114fe266fc4372b87682baecc01d3cc62cf2303c92b3526012659d16876e\
         25c7c1e57648f23b73564d67f61c6f14d527d54972810421e7d87589e1a7004a171143a8\
         3163d6df460aaf61522695f207a58b95c0644d87e52aa1a347916e4f7a72930b1bc06dbe\
         22ce3f58264afd23704cbb63b29b931f7de6c9d949a7ecfc",
    ),
    (
        CoseCurve::P521,
        DigestAlgorithm::Sha384,
        "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb\
         32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538",
        "01ea842a0e17d2de4f92c15315c63ddf72685c18195c2bb95e572b9c5136ca4b4b576ad7\
         12a52be9730627d16054ba40cc0b8d3ff035b12ae75168397f5d50c6745101f21a3cee06\
         6e1961025fb048bd5fe2b7924d0cd797babe0a83b66f1e35eeaf5fde143fa85dc394a7de\
         e766523393784484bdf3e00114a1c857cde1aa203db65d61",
    ),
    (
        CoseCurve::P521,
        DigestAlgorithm::Sha512,
        "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb\
         32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538",
        "00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f174e25a1\
         ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e377fa00617cce7cf5\
         064806c467f678d3b4080d6f1cc50af26ca209417308281b68af282623eaa63e5b5c0723\
         d8b8c37ff0777b1a20f8ccb1dccc43997f1ee0e44da4a67a",
    ),
];

/// The RFC has no other curves. COSE.PY has the same values in its tests.
const OTHER_CURVES: &[Row] = &[
    (
        CoseCurve::Secp256k1,
        DigestAlgorithm::Sha256,
        "80a564e87a5a293a629442f470407b9340346597f157549847b2b05214d0817c",
        "9246792750c9724f90b37077937700c0a54563e1b68c70a733caaa3daed214742ea949bb\
         f06186eb13cb83cdf18eddb8410f90a0d0ee89236832fa4bfa810b20",
    ),
    (
        CoseCurve::BrainpoolP256r1,
        DigestAlgorithm::Sha256,
        "0c8160efa7e8242c881a175f8117733aa67e3a7cd0e0d596dc78576324dffb80",
        "3b5880b7ba4e469c4ea53cee84d7ec6c64a65769738dd40234abe7485e3e474c3276ef07\
         261db9d45ca833a4fdc1bc9da4c3a37829a332df558f1abd5525ad99",
    ),
    (
        CoseCurve::BrainpoolP320r1,
        DigestAlgorithm::Sha384,
        "46428b753135802a65dda52302972420a0f56a9c122c93f2c7b861040785477d440294c6\
         4c6440d7",
        "95f762a02d451c746d6fdcc8da6b0dddaece5d228427f922aa4637e12f6d7642dd087973\
         3b5fc928a61856d76b063e5b737a16c62eff21931ce54e7136a631df166a5cd3a0af00eb\
         cdc71a20a9b53750",
    ),
    (
        CoseCurve::BrainpoolP384r1,
        DigestAlgorithm::Sha384,
        "7402def9593465dbaaa02bf192c0917b3ee7f9837864ff77cf094649085df9164bf150d7\
         8a366b3d1083c164aa6fb890",
        "09726b5f89f6ed99ba1674122408ecb32db0edb972b1fbee64ffeeb81e366b5310f16cd0\
         ad1ed9b7f7212e2014f3a22872c974e9ef3dadc6544e44c7049345464de67932f19ae4c0\
         ba19d012290f6d10d92f61ac1eb4a6e5fc7c33403c53ba68",
    ),
    (
        CoseCurve::BrainpoolP512r1,
        DigestAlgorithm::Sha512,
        "542fdf2e9c02f9fb4cc30fb67b00b482980c53f57850e24d8d2e9a927a75de88a1f09416\
         6237ed99735a6712d222a70109f978486522a5c08505ce1b737f7a0c",
        "0bcd082c8a0c1b887010aabc3c06fcb1e576452fce1c53cb8483c6cb5eb3e35fceb441ec\
         0ae93f7967f914449112412ea038ce2f439dc82da339e5d135bc21c763bf85eec00d7823\
         3d7d9fc606fa5928fe8ee3a1fa020d52b17d83f56d85fb6e81bb7202061bf19f636b201c\
         51c636fe4d44ed7bc0e458532fe42ac146fbe6f7",
    ),
];

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// A curve constant, which may lack leading zeroes, in `width` bytes.
fn constant(hex: &str, width: usize) -> Vec<u8> {
    unhex(&format!("{hex:0>0$}", 2 * width))
}

/// `a - b` for numbers of the same width with `a > b`.
fn minus(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = a.to_vec();
    let mut borrow = 0i16;
    for i in (0..a.len()).rev() {
        let digit = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = i16::from(digit < 0);
        out[i] = digit.rem_euclid(256) as u8;
    }
    out
}

fn order(curve: CoseCurve) -> Vec<u8> {
    constant(
        curve.weierstrass_params().unwrap().n_hex,
        curve.order_size(),
    )
}

#[test]
fn deterministic_signatures() {
    for (curve, hash, private_key, expected) in RFC_6979.iter().chain(OTHER_CURVES) {
        let message_hash = match hash {
            DigestAlgorithm::Sha256 => Sha256::digest(b"sample").to_vec(),
            DigestAlgorithm::Sha384 => Sha384::digest(b"sample").to_vec(),
            DigestAlgorithm::Sha512 => Sha512::digest(b"sample").to_vec(),
        };
        let private_key = unhex(private_key);
        let mut signature = ecdsa_sign(*curve, &message_hash, &private_key).unwrap();
        assert_eq!(signature, unhex(expected), "{curve:?} {hash:?}");
        let public_key = ec2_public_key_for(*curve, &private_key).unwrap();
        assert!(ecdsa_verify(*curve, &signature, &message_hash, &public_key).unwrap());
        *signature.last_mut().unwrap() ^= 1;
        assert!(!ecdsa_verify(*curve, &signature, &message_hash, &public_key).unwrap());
    }
}

/// The `k256` crate would return the lower `s`. OpenSSL gives this value.
#[test]
fn secp256k1_signatures_keep_the_higher_s() {
    let expected = "8a311a6f1474da7c79a5e358989cb8478d216dceca30567df866730be4d0d1d0ae3c5404\
         f9c1cfbd78c6e1bba14f3bb0f5260ccd183cdc2d9a5ef58a2bde2d08";
    let message_hash = Sha256::digest(b"sample");
    let signature = ecdsa_sign(CoseCurve::Secp256k1, &message_hash, &[2]).unwrap();
    assert_eq!(signature, unhex(expected));
}

/// `ecdsa` 0.17.0 converted a hash of 66 bytes or more wrongly on P-521.
#[test]
fn a_long_hash_on_p521_uses_the_leftmost_521_bits() {
    let message_hash: Vec<u8> = (0..70).map(|i| 255 - i).collect();
    let mut private_key = [0x42; 66];
    private_key[0] = 0;
    let expected = "01dc0c8062d4f2426e003e86becce3c887e8bc77bcbab39ddc8ce8029c8b1912bf50e862\
         d7a63b362b2e389feadc6338095f1fc056602f5839447077a47abf320e7600d2dd94c2b2\
         ec00ee8dabae7a939f8c6836a6ef2fc80795824fd408f49d88b65d67c8c0704853750901\
         2493d12230a7d7b9eee2bb7cb786461fc8fa319815f52a8d";
    let signature = ecdsa_sign(CoseCurve::P521, &message_hash, &private_key).unwrap();
    assert_eq!(signature, unhex(expected));
    let public_key = ec2_public_key_for(CoseCurve::P521, &private_key).unwrap();
    assert!(ecdsa_verify(CoseCurve::P521, &signature, &message_hash, &public_key).unwrap());
}

#[test]
fn the_smallest_and_largest_scalar_give_the_published_generator() {
    for curve in EC2_CURVES {
        let params = curve.weierstrass_params().unwrap();
        let size = curve.field_size();
        let (x, y) = (constant(params.gx_hex, size), constant(params.gy_hex, size));
        let minus_y = minus(&constant(params.p_hex, size), &y);
        let last = minus(&order(curve), &constant("1", curve.order_size()));
        let point = |y: &[u8]| [&[0x04], x.as_slice(), y].concat();
        assert_eq!(ec2_public_key_for(curve, &[1]).unwrap(), point(&y));
        assert_eq!(ec2_public_key_for(curve, &last).unwrap(), point(&minus_y));
    }
}

#[test]
fn private_scalars_outside_the_range_are_refused() {
    for curve in EC2_CURVES {
        let public_key = ec2_public_key_for(curve, &[1]).unwrap();
        let mut too_long = vec![0; curve.order_size() + 1];
        too_long[0] = 1;
        too_long[curve.order_size()] = 1;
        for scalar in [vec![], vec![0; curve.order_size()], order(curve), too_long] {
            assert!(ecdsa_sign(curve, &[1; 32], &scalar).is_err(), "{curve:?}");
            assert!(ec2_public_key_for(curve, &scalar).is_err(), "{curve:?}");
            assert!(ec2_ecdh_secret(curve, &scalar, &public_key).is_err());
        }
        let padded = [vec![0; 80], vec![1]].concat();
        assert_eq!(ec2_public_key_for(curve, &padded).unwrap(), public_key);
    }
}

#[test]
fn high_s_is_accepted_and_values_outside_the_range_are_not() {
    for curve in EC2_CURVES {
        let (message_hash, n) = ([7; 32], order(curve));
        let public_key = ec2_public_key_for(curve, &[2]).unwrap();
        let signature = ecdsa_sign(curve, &message_hash, &[2]).unwrap();
        let (r, s) = signature.split_at(curve.order_size());
        let verify =
            |r: &[u8], s: &[u8]| ecdsa_verify(curve, &[r, s].concat(), &message_hash, &public_key);
        let zero = vec![0; n.len()];
        assert!(verify(r, s).unwrap(), "{curve:?}");
        assert!(verify(r, &minus(&n, s)).unwrap(), "{curve:?}");
        for (r, s) in [(&zero[..], s), (r, &zero[..]), (&n[..], s), (r, &n[..])] {
            assert!(!verify(r, s).unwrap(), "{curve:?}");
        }
        assert!(verify(r, &s[1..]).is_err(), "{curve:?}");
    }
}

#[test]
fn bytes_that_are_not_a_point_on_the_curve_are_refused() {
    for curve in EC2_CURVES {
        let (size, message_hash) = (curve.field_size(), [7; 32]);
        let public_key = ec2_public_key_for(curve, &[3]).unwrap();
        let signature = ecdsa_sign(curve, &message_hash, &[3]).unwrap();
        let odd = public_key[2 * size] & 1;
        let (x, y) = public_key[1..].split_at(size);
        assert_eq!(ec2_decompress_y(curve, x, odd == 1).unwrap(), y);
        assert_eq!(
            ec2_decompress_y(curve, x, odd == 0).unwrap(),
            minus(
                &constant(curve.weierstrass_params().unwrap().p_hex, size),
                y
            )
        );
        let compressed = [&[2 + odd], x].concat();
        for point in [&public_key, &compressed] {
            assert!(ec2_is_on_curve(curve, point), "{curve:?}");
            assert!(ecdsa_verify(curve, &signature, &message_hash, point).unwrap());
        }

        let mut off_curve = public_key.clone();
        *off_curve.last_mut().unwrap() ^= 1;
        let hybrid = [&[6 + odd], &public_key[1..]].concat();
        let compact = [&[5], x].concat();
        let longer = [&public_key[..], &[0]].concat();
        let shorter = public_key[..2 * size].to_vec();
        for point in [vec![], vec![0], off_curve, hybrid, compact, longer, shorter] {
            assert!(!ec2_is_on_curve(curve, &point), "{curve:?} {point:?}");
            assert!(!ecdsa_verify(curve, &signature, &message_hash, &point).unwrap());
            assert!(ec2_ecdh_secret(curve, &[3], &point).is_err());
        }
    }
}

#[test]
fn ecdh_agrees_and_keeps_leading_zeroes() {
    for curve in EC2_CURVES {
        let peer = ec2_public_key_for(curve, &[5]).unwrap();
        let scalar = (1u32..5000)
            .find(|value| ec2_public_key_for(curve, &(5 * value).to_be_bytes()).unwrap()[1] == 0)
            .unwrap()
            .to_be_bytes();
        let secret = ec2_ecdh_secret(curve, &scalar, &peer).unwrap();
        assert_eq!((secret.len(), secret[0]), (curve.field_size(), 0));
        let public_key = ec2_public_key_for(curve, &scalar).unwrap();
        assert_eq!(secret, ec2_ecdh_secret(curve, &[5], &public_key).unwrap());
    }
}

#[test]
fn an_empty_hash_counts_as_zero() {
    for curve in EC2_CURVES {
        let signature = ecdsa_sign(curve, &[], &[9]).unwrap();
        let public_key = ec2_public_key_for(curve, &[9]).unwrap();
        assert!(ecdsa_verify(curve, &signature, &[0], &public_key).unwrap());
    }
}
