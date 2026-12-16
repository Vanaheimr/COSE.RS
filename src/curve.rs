/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! COSE elliptic curve registry (IANA "COSE Elliptic Curves", RFC 9053, RFC 9864)
//! and Weierstrass domain parameters for all 8 EC2 curves.

/// Key type 1: Octet Key Pair (RFC 9052 §7).
pub const KEY_TYPE_OKP: i64 = 1;
/// Key type 2: Elliptic Curve with x and y coordinates (RFC 9052 §7).
pub const KEY_TYPE_EC2: i64 = 2;
/// Key type 3: RSA key (RFC 8230 §4).
pub const KEY_TYPE_RSA: i64 = 3;
/// Key type 4: Symmetric key (RFC 9053 §7.3).
pub const KEY_TYPE_SYMMETRIC: i64 = 4;
/// Key type 7: Algorithm Key Pair — ML-DSA & Composite (RFC 9964 / RFC 10073).
pub const KEY_TYPE_AKP: i64 = 7;

/// Registered COSE elliptic curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoseCurve {
    P256,
    P384,
    P521,
    X25519,
    X448,
    Ed25519,
    Ed448,
    Secp256k1,
    BrainpoolP256r1,
    BrainpoolP320r1,
    BrainpoolP384r1,
    BrainpoolP512r1,
}

/// All registered COSE curves in registry order.
pub const ALL_CURVES: &[CoseCurve] = &[
    CoseCurve::P256,
    CoseCurve::P384,
    CoseCurve::P521,
    CoseCurve::X25519,
    CoseCurve::X448,
    CoseCurve::Ed25519,
    CoseCurve::Ed448,
    CoseCurve::Secp256k1,
    CoseCurve::BrainpoolP256r1,
    CoseCurve::BrainpoolP320r1,
    CoseCurve::BrainpoolP384r1,
    CoseCurve::BrainpoolP512r1,
];

/// Domain parameters of a prime-field short Weierstrass curve y^2 = x^3 + a*x + b (mod p).
#[derive(Debug, Clone, Copy)]
pub struct WeierstrassParams {
    pub p_hex: &'static str,
    pub a_hex: &'static str,
    pub b_hex: &'static str,
    pub gx_hex: &'static str,
    pub gy_hex: &'static str,
    pub n_hex: &'static str,
}

impl CoseCurve {
    /// IANA COSE Elliptic Curves identifier.
    pub const fn id(self) -> i64 {
        match self {
            Self::P256 => 1,
            Self::P384 => 2,
            Self::P521 => 3,
            Self::X25519 => 4,
            Self::X448 => 5,
            Self::Ed25519 => 6,
            Self::Ed448 => 7,
            Self::Secp256k1 => 8,
            Self::BrainpoolP256r1 => 256,
            Self::BrainpoolP320r1 => 257,
            Self::BrainpoolP384r1 => 258,
            Self::BrainpoolP512r1 => 259,
        }
    }

    /// Registered case-sensitive name (e.g. `"P-256"`, `"brainpoolP320r1"`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
            Self::X25519 => "X25519",
            Self::X448 => "X448",
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
            Self::Secp256k1 => "secp256k1",
            Self::BrainpoolP256r1 => "brainpoolP256r1",
            Self::BrainpoolP320r1 => "brainpoolP320r1",
            Self::BrainpoolP384r1 => "brainpoolP384r1",
            Self::BrainpoolP512r1 => "brainpoolP512r1",
        }
    }

    /// COSE key type (`KEY_TYPE_EC2` or `KEY_TYPE_OKP`).
    pub const fn key_type(self) -> i64 {
        match self {
            Self::X25519 | Self::X448 | Self::Ed25519 | Self::Ed448 => KEY_TYPE_OKP,
            _ => KEY_TYPE_EC2,
        }
    }

    /// Coordinate / public key width in bytes.
    pub const fn field_size(self) -> usize {
        match self {
            Self::P256 | Self::Secp256k1 | Self::BrainpoolP256r1 | Self::X25519 | Self::Ed25519 => {
                32
            }
            Self::BrainpoolP320r1 => 40,
            Self::P384 | Self::BrainpoolP384r1 => 48,
            Self::X448 => 56,
            Self::Ed448 => 57,
            Self::BrainpoolP512r1 => 64,
            Self::P521 => 66,
        }
    }

    /// Private scalar / signature component width in bytes.
    pub const fn order_size(self) -> usize {
        self.field_size()
    }

    /// Whether this curve is an EC2 short Weierstrass curve.
    pub const fn is_ec2(self) -> bool {
        self.key_type() == KEY_TYPE_EC2
    }

    /// Whether this curve is an EdDSA signature curve (`Ed25519` or `Ed448`).
    pub const fn is_eddsa(self) -> bool {
        matches!(self, Self::Ed25519 | Self::Ed448)
    }

    /// Whether this curve supports ECDH key agreement (all EC2 curves + X25519 + X448).
    pub const fn is_ecdh(self) -> bool {
        self.is_ec2() || matches!(self, Self::X25519 | Self::X448)
    }

    /// Lookup by IANA COSE curve identifier.
    pub fn from_id(id: i64) -> Option<Self> {
        ALL_CURVES.iter().copied().find(|c| c.id() == id)
    }

    /// Lookup by case-sensitive registered name.
    pub fn from_name(name: &str) -> Option<Self> {
        ALL_CURVES.iter().copied().find(|c| c.name() == name)
    }

    /// Lookup by X.509 named curve OID.
    pub fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            "1.2.840.10045.3.1.7" => Some(Self::P256),
            "1.3.132.0.34" => Some(Self::P384),
            "1.3.132.0.35" => Some(Self::P521),
            "1.3.132.0.10" => Some(Self::Secp256k1),
            "1.3.36.3.3.2.8.1.1.7" => Some(Self::BrainpoolP256r1),
            "1.3.36.3.3.2.8.1.1.9" => Some(Self::BrainpoolP320r1),
            "1.3.36.3.3.2.8.1.1.11" => Some(Self::BrainpoolP384r1),
            "1.3.36.3.3.2.8.1.1.13" => Some(Self::BrainpoolP512r1),
            _ => None,
        }
    }

    /// X.509 named curve OID for EC2 curves.
    pub const fn oid(self) -> Option<&'static str> {
        match self {
            Self::P256 => Some("1.2.840.10045.3.1.7"),
            Self::P384 => Some("1.3.132.0.34"),
            Self::P521 => Some("1.3.132.0.35"),
            Self::Secp256k1 => Some("1.3.132.0.10"),
            Self::BrainpoolP256r1 => Some("1.3.36.3.3.2.8.1.1.7"),
            Self::BrainpoolP320r1 => Some("1.3.36.3.3.2.8.1.1.9"),
            Self::BrainpoolP384r1 => Some("1.3.36.3.3.2.8.1.1.11"),
            Self::BrainpoolP512r1 => Some("1.3.36.3.3.2.8.1.1.13"),
            _ => None,
        }
    }

    /// Weierstrass domain parameters for EC2 curves (SEC 2 / FIPS 186-4 / RFC 5639).
    pub const fn weierstrass_params(self) -> Option<WeierstrassParams> {
        match self {
            Self::P256 => Some(WeierstrassParams {
                p_hex: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
                a_hex: "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
                b_hex: "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
                gx_hex: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                gy_hex: "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
                n_hex: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            }),
            Self::P384 => Some(WeierstrassParams {
                p_hex: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
                a_hex: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
                b_hex: "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
                gx_hex: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
                gy_hex: "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
                n_hex: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            }),
            Self::P521 => Some(WeierstrassParams {
                p_hex: "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                a_hex: "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc",
                b_hex: "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
                gx_hex: "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
                gy_hex: "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
                n_hex: "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
            }),
            Self::Secp256k1 => Some(WeierstrassParams {
                p_hex: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
                a_hex: "0000000000000000000000000000000000000000000000000000000000000000",
                b_hex: "0000000000000000000000000000000000000000000000000000000000000007",
                gx_hex: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                gy_hex: "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
                n_hex: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
            }),
            Self::BrainpoolP256r1 => Some(WeierstrassParams {
                p_hex: "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
                a_hex: "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
                b_hex: "26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6",
                gx_hex: "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
                gy_hex: "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
                n_hex: "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
            }),
            Self::BrainpoolP320r1 => Some(WeierstrassParams {
                p_hex: "d35e472036bc4fb7e13c785ed201e065f98fcfa6f6f40def4f92b9ec7893ec28fcd412b1f1b32e27",
                a_hex: "3ee30b568fbab0f883ccebd46d3f3bb8a2a73513f5eb79da66190eb085ffa9f492f375a97d860eb4",
                b_hex: "520883949dfdbc42d3ad198640688a6fe13f41349554b49acc31dccd884539816f5eb4ac8fb1f1a6",
                gx_hex: "43bd7e9afb53d8b85289bcc48ee5bfe6f20137d10a087eb6e7871e2a10a599c710af8d0d39e20611",
                gy_hex: "14fdd05545ec1cc8ab4093247f77275e0743ffed117182eaa9c77877aaac6ac7d35245d1692e8ee1",
                n_hex: "d35e472036bc4fb7e13c785ed201e065f98fcfa5b68f12a32d482ec7ee8658e98691555b44c59311",
            }),
            Self::BrainpoolP384r1 => Some(WeierstrassParams {
                p_hex: "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
                a_hex: "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
                b_hex: "04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11",
                gx_hex: "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
                gy_hex: "8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
                n_hex: "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
            }),
            Self::BrainpoolP512r1 => Some(WeierstrassParams {
                p_hex: "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3",
                a_hex: "7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca",
                b_hex: "3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723",
                gx_hex: "81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822",
                gy_hex: "7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892",
                n_hex: "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069",
            }),
            _ => None,
        }
    }
}
