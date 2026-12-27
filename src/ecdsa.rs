/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Unified pure-Rust ECDSA (RFC 6979 deterministic, `lowS = false`), point
//! decompression, curve membership validation, and EC2 ECDH across all 8 COSE
//! EC2 curves.
//!
//! RustCrypto computes `P-256`, `P-384`, `P-521`, `secp256k1`, `brainpoolP256r1`
//! and `brainpoolP384r1`. It has no arithmetic for `brainpoolP320r1` and
//! `brainpoolP512r1`, so this module computes those two itself.
//!
//! **Warning:** on `brainpoolP320r1` and `brainpoolP512r1` the time an operation
//! takes depends on the private key and the nonce. Someone who can measure many
//! signatures or key agreements might learn the key.

use num_bigint::BigUint;
use num_traits::{One, Zero};

use crate::curve::CoseCurve;
use crate::errors::{CoseError, Result};
use crate::hash::{hmac, DigestAlgorithm};
use crate::rust_crypto::arithmetic_for;

/// Parsed prime-field Weierstrass curve y^2 = x^3 + a*x + b (mod p).
struct CurveDomain {
    p: BigUint,
    a: BigUint,
    b: BigUint,
    gx: BigUint,
    gy: BigUint,
    n: BigUint,
    field_size: usize,
    order_size: usize,
}

/// Jacobian projective point (X, Y, Z) representing affine (X/Z^2, Y/Z^3),
/// with Z = 0 representing the point at infinity.
#[derive(Clone)]
struct JacPoint {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl CurveDomain {
    fn for_curve(curve: CoseCurve) -> Result<Self> {
        let params = curve.weierstrass_params().ok_or_else(|| {
            CoseError::new(format!(
                "The elliptic curve '{}' is not an EC2 Weierstrass curve!",
                curve.name()
            ))
        })?;
        Ok(Self {
            p: parse_hex(params.p_hex),
            a: parse_hex(params.a_hex),
            b: parse_hex(params.b_hex),
            gx: parse_hex(params.gx_hex),
            gy: parse_hex(params.gy_hex),
            n: parse_hex(params.n_hex),
            field_size: curve.field_size(),
            order_size: curve.order_size(),
        })
    }

    fn infinity(&self) -> JacPoint {
        JacPoint {
            x: BigUint::zero(),
            y: BigUint::one(),
            z: BigUint::zero(),
        }
    }

    fn generator(&self) -> JacPoint {
        JacPoint {
            x: self.gx.clone(),
            y: self.gy.clone(),
            z: BigUint::one(),
        }
    }

    fn mod_add(&self, a: &BigUint, b: &BigUint) -> BigUint {
        let s = a + b;
        if s >= self.p {
            s - &self.p
        } else {
            s
        }
    }

    fn mod_sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        if a >= b {
            a - b
        } else {
            &self.p - (b - a)
        }
    }

    fn mod_mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a * b) % &self.p
    }

    fn mod_sq(&self, a: &BigUint) -> BigUint {
        (a * a) % &self.p
    }

    fn mod_inv_p(&self, a: &BigUint) -> Option<BigUint> {
        mod_inv(a, &self.p)
    }

    /// Standard Jacobian point doubling for general short Weierstrass y^2 = x^3 + a*x + b.
    fn double(&self, pt: &JacPoint) -> JacPoint {
        if pt.z.is_zero() || pt.y.is_zero() {
            return self.infinity();
        }
        let y2 = self.mod_sq(&pt.y);
        let s = self.mod_mul(&BigUint::from(4u32), &self.mod_mul(&pt.x, &y2));
        let z2 = self.mod_sq(&pt.z);
        let z4 = self.mod_sq(&z2);
        let x2 = self.mod_sq(&pt.x);
        let three_x2 = self.mod_mul(&BigUint::from(3u32), &x2);
        let az4 = self.mod_mul(&self.a, &z4);
        let m = self.mod_add(&three_x2, &az4);

        let m2 = self.mod_sq(&m);
        let two_s = self.mod_add(&s, &s);
        let x3 = self.mod_sub(&m2, &two_s);

        let y4 = self.mod_sq(&y2);
        let eight_y4 = self.mod_mul(&BigUint::from(8u32), &y4);
        let s_minus_x3 = self.mod_sub(&s, &x3);
        let y3 = self.mod_sub(&self.mod_mul(&m, &s_minus_x3), &eight_y4);

        let z3 = self.mod_mul(&BigUint::from(2u32), &self.mod_mul(&pt.y, &pt.z));

        JacPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Jacobian point addition P + Q.
    fn add(&self, p1: &JacPoint, p2: &JacPoint) -> JacPoint {
        if p1.z.is_zero() {
            return p2.clone();
        }
        if p2.z.is_zero() {
            return p1.clone();
        }

        let z1z1 = self.mod_sq(&p1.z);
        let z2z2 = self.mod_sq(&p2.z);
        let u1 = self.mod_mul(&p1.x, &z2z2);
        let u2 = self.mod_mul(&p2.x, &z1z1);
        let s1 = self.mod_mul(&p1.y, &self.mod_mul(&p2.z, &z2z2));
        let s2 = self.mod_mul(&p2.y, &self.mod_mul(&p1.z, &z1z1));

        if u1 == u2 {
            if s1 == s2 {
                return self.double(p1);
            } else {
                return self.infinity();
            }
        }

        let h = self.mod_sub(&u2, &u1);
        let r = self.mod_sub(&s2, &s1);
        let hh = self.mod_sq(&h);
        let hhh = self.mod_mul(&h, &hh);
        let v = self.mod_mul(&u1, &hh);

        let r2 = self.mod_sq(&r);
        let two_v = self.mod_add(&v, &v);
        let x3 = self.mod_sub(&self.mod_sub(&r2, &hhh), &two_v);

        let v_minus_x3 = self.mod_sub(&v, &x3);
        let y3 = self.mod_sub(&self.mod_mul(&r, &v_minus_x3), &self.mod_mul(&s1, &hhh));
        let z3 = self.mod_mul(&self.mod_mul(&p1.z, &p2.z), &h);

        JacPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Scalar multiplication k * P via double-and-add.
    fn scalar_mul(&self, k: &BigUint, pt: &JacPoint) -> JacPoint {
        let mut res = self.infinity();
        let bits = k.bits();
        for i in (0..bits).rev() {
            res = self.double(&res);
            if k.bit(i) {
                res = self.add(&res, pt);
            }
        }
        res
    }

    fn to_affine(&self, pt: &JacPoint) -> Option<(BigUint, BigUint)> {
        if pt.z.is_zero() {
            return None;
        }
        let z_inv = self.mod_inv_p(&pt.z)?;
        let z_inv2 = self.mod_sq(&z_inv);
        let z_inv3 = self.mod_mul(&z_inv2, &z_inv);
        let x = self.mod_mul(&pt.x, &z_inv2);
        let y = self.mod_mul(&pt.y, &z_inv3);
        Some((x, y))
    }

    fn is_on_curve_xy(&self, x: &BigUint, y: &BigUint) -> bool {
        if x >= &self.p || y >= &self.p {
            return false;
        }
        let lhs = self.mod_sq(y);
        let x2 = self.mod_sq(x);
        let x3 = self.mod_mul(&x2, x);
        let ax = self.mod_mul(&self.a, x);
        let rhs = self.mod_add(&self.mod_add(&x3, &ax), &self.b);
        lhs == rhs
    }

    fn parse_public_point(&self, bytes: &[u8]) -> Result<(BigUint, BigUint)> {
        if bytes.is_empty() {
            return Err(CoseError::new("Empty elliptic curve public key!"));
        }
        match bytes[0] {
            0x04 => {
                if bytes.len() != 1 + 2 * self.field_size {
                    return Err(CoseError::new(format!(
                        "Invalid uncompressed EC point length: expected {}, got {}!",
                        1 + 2 * self.field_size,
                        bytes.len()
                    )));
                }
                let x = BigUint::from_bytes_be(&bytes[1..1 + self.field_size]);
                let y = BigUint::from_bytes_be(&bytes[1 + self.field_size..]);
                if !self.is_on_curve_xy(&x, &y) {
                    return Err(CoseError::new("EC public key point is not on curve!"));
                }
                Ok((x, y))
            }
            0x02 | 0x03 => {
                if bytes.len() != 1 + self.field_size {
                    return Err(CoseError::new(format!(
                        "Invalid compressed EC point length: expected {}, got {}!",
                        1 + self.field_size,
                        bytes.len()
                    )));
                }
                let x = BigUint::from_bytes_be(&bytes[1..]);
                let y = self.decompress_y_val(&x, bytes[0] == 0x03)?;
                Ok((x, y))
            }
            tag => Err(CoseError::new(format!(
                "Unsupported EC point prefix 0x{tag:02x}!"
            ))),
        }
    }

    fn decompress_y_val(&self, x: &BigUint, odd_y: bool) -> Result<BigUint> {
        if x >= &self.p {
            return Err(CoseError::new("EC x coordinate is >= field prime p!"));
        }
        let x2 = self.mod_sq(x);
        let x3 = self.mod_mul(&x2, x);
        let ax = self.mod_mul(&self.a, x);
        let rhs = self.mod_add(&self.mod_add(&x3, &ax), &self.b);
        let y = mod_sqrt(&rhs, &self.p).ok_or_else(|| {
            CoseError::new("EC x coordinate does not correspond to a point on the curve!")
        })?;
        let is_odd = y.bit(0);
        let chosen = if is_odd == odd_y {
            y
        } else if y.is_zero() {
            return Err(CoseError::new("Decompressed y = 0 cannot have odd parity!"));
        } else {
            &self.p - y
        };
        Ok(chosen)
    }

    /// RFC 6979 Section 2.3.2 `bits2int`.
    fn bits2int(&self, b: &[u8]) -> BigUint {
        let qlen = self.n.bits() as usize;
        let blen = b.len() * 8;
        let val = BigUint::from_bytes_be(b);
        if blen > qlen {
            val >> (blen - qlen)
        } else {
            val
        }
    }

    /// RFC 6979 Section 2.3.3 `int2octets`.
    fn int2octets(&self, v: &BigUint) -> Vec<u8> {
        to_fixed_be(v, self.order_size)
    }

    /// RFC 6979 Section 2.3.4 `bits2octets`.
    fn bits2octets(&self, b: &[u8]) -> Vec<u8> {
        let z1 = self.bits2int(b);
        let z2 = z1 % &self.n;
        self.int2octets(&z2)
    }
}

/// Native RFC 6979 hash matching each EC2 curve (and matching `@noble/curves` / BouncyCastle).
fn rfc6979_hash_for(curve: CoseCurve, msg_hash_len: usize) -> DigestAlgorithm {
    match msg_hash_len {
        32 => DigestAlgorithm::Sha256,
        48 => DigestAlgorithm::Sha384,
        64 => DigestAlgorithm::Sha512,
        _ => match curve {
            CoseCurve::P256 | CoseCurve::Secp256k1 | CoseCurve::BrainpoolP256r1 => {
                DigestAlgorithm::Sha256
            }
            CoseCurve::P384 | CoseCurve::BrainpoolP320r1 | CoseCurve::BrainpoolP384r1 => {
                DigestAlgorithm::Sha384
            }
            CoseCurve::P521 | CoseCurve::BrainpoolP512r1 => DigestAlgorithm::Sha512,
            _ => DigestAlgorithm::Sha256,
        },
    }
}

fn private_key_out_of_range(curve: CoseCurve) -> CoseError {
    CoseError::new(format!(
        "The private key is not within [1, n-1] for curve '{}'!",
        curve.name()
    ))
}

/// Deterministic RFC 6979 ECDSA signing over `message_hash` (prehashed digest),
/// returning COSE raw `r || s` with `lowS = false` (un-normalized `s`).
pub fn ecdsa_sign(curve: CoseCurve, message_hash: &[u8], private_key: &[u8]) -> Result<Vec<u8>> {
    let hash_alg = rfc6979_hash_for(curve, message_hash.len());
    if let Some(arithmetic) = arithmetic_for(curve) {
        return arithmetic
            .sign(hash_alg, message_hash, private_key)
            .ok_or_else(|| private_key_out_of_range(curve));
    }

    let dom = CurveDomain::for_curve(curve)?;
    let d = BigUint::from_bytes_be(private_key);
    if d.is_zero() || d >= dom.n {
        return Err(private_key_out_of_range(curve));
    }

    let e = dom.bits2int(message_hash) % &dom.n;
    let hlen = hash_alg.output_len();

    // RFC 6979 §3.2
    let x_octets = dom.int2octets(&d);
    let h1_octets = dom.bits2octets(message_hash);

    let mut v = vec![0x01u8; hlen];
    let mut k_hmac = vec![0x00u8; hlen];

    // Step d
    let mut buf = Vec::with_capacity(hlen + 1 + x_octets.len() + h1_octets.len());
    buf.extend_from_slice(&v);
    buf.push(0x00);
    buf.extend_from_slice(&x_octets);
    buf.extend_from_slice(&h1_octets);
    k_hmac = hmac(hash_alg, &k_hmac, &buf);

    // Step e
    v = hmac(hash_alg, &k_hmac, &v);

    // Step f
    buf.clear();
    buf.extend_from_slice(&v);
    buf.push(0x01);
    buf.extend_from_slice(&x_octets);
    buf.extend_from_slice(&h1_octets);
    k_hmac = hmac(hash_alg, &k_hmac, &buf);

    // Step g
    v = hmac(hash_alg, &k_hmac, &v);

    let g = dom.generator();
    let rolen = dom.order_size;

    // Step h
    loop {
        let mut t = Vec::with_capacity(rolen + hlen);
        while t.len() < rolen {
            v = hmac(hash_alg, &k_hmac, &v);
            t.extend_from_slice(&v);
        }
        let k = dom.bits2int(&t[..rolen]);
        if !k.is_zero() && k < dom.n {
            if let Some((rx, _)) = dom.to_affine(&dom.scalar_mul(&k, &g)) {
                let r = rx % &dom.n;
                if !r.is_zero() {
                    if let Some(k_inv) = mod_inv(&k, &dom.n) {
                        let rd = (&r * &d) % &dom.n;
                        let e_plus_rd = (&e + &rd) % &dom.n;
                        let s = (&k_inv * &e_plus_rd) % &dom.n;
                        if !s.is_zero() {
                            let mut sig = Vec::with_capacity(2 * rolen);
                            sig.extend_from_slice(&to_fixed_be(&r, rolen));
                            sig.extend_from_slice(&to_fixed_be(&s, rolen));
                            return Ok(sig);
                        }
                    }
                }
            }
        }

        buf.clear();
        buf.extend_from_slice(&v);
        buf.push(0x00);
        k_hmac = hmac(hash_alg, &k_hmac, &buf);
        v = hmac(hash_alg, &k_hmac, &v);
    }
}

/// Verify a COSE raw `r || s` ECDSA signature over `message_hash`.
/// Accepts both low-S and high-S signatures (RFC 9053 §2.1).
pub fn ecdsa_verify(
    curve: CoseCurve,
    signature: &[u8],
    message_hash: &[u8],
    public_key: &[u8],
) -> Result<bool> {
    let dom = CurveDomain::for_curve(curve)?;
    let expected = 2 * dom.order_size;
    if signature.len() != expected {
        return Err(CoseError::new(format!(
            "An ECDSA signature on the curve '{}' must be {expected} bytes wide (r || s), but was {} bytes wide!",
            curve.name(),
            signature.len()
        )));
    }

    if let Some(arithmetic) = arithmetic_for(curve) {
        return Ok(arithmetic.verify(signature, message_hash, public_key));
    }

    let (qx, qy) = match dom.parse_public_point(public_key) {
        Ok(pt) => pt,
        Err(_) => return Ok(false),
    };

    let r = BigUint::from_bytes_be(&signature[..dom.order_size]);
    let s = BigUint::from_bytes_be(&signature[dom.order_size..]);
    if r.is_zero() || r >= dom.n || s.is_zero() || s >= dom.n {
        return Ok(false);
    }

    let s_inv = match mod_inv(&s, &dom.n) {
        Some(v) => v,
        None => return Ok(false),
    };

    let e = dom.bits2int(message_hash) % &dom.n;
    let u1 = (&e * &s_inv) % &dom.n;
    let u2 = (&r * &s_inv) % &dom.n;

    let q = JacPoint {
        x: qx,
        y: qy,
        z: BigUint::one(),
    };
    let p1 = dom.scalar_mul(&u1, &dom.generator());
    let p2 = dom.scalar_mul(&u2, &q);
    let sum = dom.add(&p1, &p2);

    match dom.to_affine(&sum) {
        Some((x, _)) => Ok((x % &dom.n) == r),
        None => Ok(false),
    }
}

/// Compute uncompressed public key `0x04 || x || y` from private scalar `d`.
pub fn ec2_public_key_for(curve: CoseCurve, private_key: &[u8]) -> Result<Vec<u8>> {
    if let Some(arithmetic) = arithmetic_for(curve) {
        return arithmetic
            .public_key(private_key)
            .ok_or_else(|| private_key_out_of_range(curve));
    }

    let dom = CurveDomain::for_curve(curve)?;
    let d = BigUint::from_bytes_be(private_key);
    if d.is_zero() || d >= dom.n {
        return Err(private_key_out_of_range(curve));
    }
    let (x, y) = dom
        .to_affine(&dom.scalar_mul(&d, &dom.generator()))
        .ok_or_else(|| CoseError::new("Scalar multiplication yielded point at infinity!"))?;
    let mut out = Vec::with_capacity(1 + 2 * dom.field_size);
    out.push(0x04);
    out.extend_from_slice(&to_fixed_be(&x, dom.field_size));
    out.extend_from_slice(&to_fixed_be(&y, dom.field_size));
    Ok(out)
}

/// Recover the fixed-width `y` coordinate from `x` and parity bit `odd_y`.
pub fn ec2_decompress_y(curve: CoseCurve, x: &[u8], odd_y: bool) -> Result<Vec<u8>> {
    let dom = CurveDomain::for_curve(curve)?;
    if x.len() != dom.field_size {
        return Err(CoseError::new(format!(
            "The x coordinate for '{}' must be {} bytes wide, got {}!",
            curve.name(),
            dom.field_size,
            x.len()
        )));
    }
    if let Some(arithmetic) = arithmetic_for(curve) {
        let compressed = [&[if odd_y { 0x03 } else { 0x02 }], x].concat();
        let point = arithmetic.uncompressed(&compressed).ok_or_else(|| {
            CoseError::new("EC x coordinate does not correspond to a point on the curve!")
        })?;
        return Ok(point[1 + dom.field_size..].to_vec());
    }
    let x_val = BigUint::from_bytes_be(x);
    let y_val = dom.decompress_y_val(&x_val, odd_y)?;
    Ok(to_fixed_be(&y_val, dom.field_size))
}

/// Check whether an uncompressed point `0x04 || x || y` lies on `curve`.
pub fn ec2_is_on_curve(curve: CoseCurve, uncompressed: &[u8]) -> bool {
    if let Some(arithmetic) = arithmetic_for(curve) {
        return arithmetic.uncompressed(uncompressed).is_some();
    }
    let Ok(dom) = CurveDomain::for_curve(curve) else {
        return false;
    };
    dom.parse_public_point(uncompressed).is_ok()
}

/// Compute the EC2 ECDH shared secret: fixed-width `x` coordinate of `d * Q`
/// (preserving leading zeroes, RFC 9053 §6.3.1).
pub fn ec2_ecdh_secret(curve: CoseCurve, private_key: &[u8], public_key: &[u8]) -> Result<Vec<u8>> {
    if let Some(arithmetic) = arithmetic_for(curve) {
        return arithmetic
            .shared_secret(private_key, public_key)
            .ok_or_else(|| {
                CoseError::new(format!(
                    "The ECDH private scalar is out of range or the public key is not a point on '{}'!",
                    curve.name()
                ))
            });
    }

    let dom = CurveDomain::for_curve(curve)?;
    let d = BigUint::from_bytes_be(private_key);
    if d.is_zero() || d >= dom.n {
        return Err(CoseError::new(format!(
            "ECDH private scalar out of range for '{}'!",
            curve.name()
        )));
    }
    let (qx, qy) = dom.parse_public_point(public_key)?;
    let q = JacPoint {
        x: qx,
        y: qy,
        z: BigUint::one(),
    };
    let (sx, _) = dom
        .to_affine(&dom.scalar_mul(&d, &q))
        .ok_or_else(|| CoseError::new("ECDH yielded the point at infinity!"))?;
    Ok(to_fixed_be(&sx, dom.field_size))
}

/// Modular inverse `a^-1 mod m` via binary extended Euclidean algorithm.
pub(crate) fn mod_inv(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    if m.is_zero() || m.is_one() {
        return None;
    }
    let a = a % m;
    if a.is_zero() {
        return None;
    }
    // Extended Euclidean algorithm using unsigned arithmetic with sign flags.
    let mut r0 = m.clone();
    let mut r1 = a;
    let mut t0 = BigUint::zero();
    let mut t0_neg = false;
    let mut t1 = BigUint::one();
    let mut t1_neg = false;

    while !r1.is_zero() {
        let q = &r0 / &r1;
        let r2 = &r0 - &q * &r1;
        r0 = r1;
        r1 = r2;

        // t2 = t0 - q * t1
        let qt1 = &q * &t1;
        let (t2, t2_neg) = signed_sub(&t0, t0_neg, &qt1, t1_neg);
        t0 = t1;
        t0_neg = t1_neg;
        t1 = t2;
        t1_neg = t2_neg;
    }

    if !r0.is_one() {
        return None;
    }
    if t0_neg {
        let rem = &t0 % m;
        if rem.is_zero() {
            Some(BigUint::zero())
        } else {
            Some(m - rem)
        }
    } else {
        Some(&t0 % m)
    }
}

fn signed_sub(a: &BigUint, a_neg: bool, b: &BigUint, b_neg: bool) -> (BigUint, bool) {
    // Computes (a_sign * a) - (b_sign * b) = (a_sign * a) + ((-b_sign) * b)
    let rhs_neg = !b_neg;
    if a_neg == rhs_neg {
        (a + b, a_neg)
    } else if a >= b {
        (a - b, a_neg)
    } else {
        (b - a, rhs_neg)
    }
}

/// Square root modulo odd prime `p` (fast path for `p ≡ 3 (mod 4)`, Tonelli-Shanks otherwise).
fn mod_sqrt(a: &BigUint, p: &BigUint) -> Option<BigUint> {
    let a = a % p;
    if a.is_zero() {
        return Some(BigUint::zero());
    }
    let one = BigUint::one();
    let two = BigUint::from(2u32);
    let four = BigUint::from(4u32);

    // Euler criterion: a^((p-1)/2) == 1 mod p
    let p_minus_1 = p - &one;
    let half = &p_minus_1 >> 1;
    if a.modpow(&half, p) != one {
        return None;
    }

    // Fast path: p ≡ 3 (mod 4)
    if (p % &four) == BigUint::from(3u32) {
        let exp = (p + &one) >> 2;
        let r = a.modpow(&exp, p);
        return if ((&r * &r) % p) == a { Some(r) } else { None };
    }

    // General Tonelli-Shanks
    let mut q = p_minus_1.clone();
    let mut s: u64 = 0;
    while !q.bit(0) {
        q >>= 1;
        s += 1;
    }
    let mut z = two.clone();
    while z.modpow(&half, p) != p_minus_1 {
        z += &one;
    }
    let mut m = s;
    let mut c = z.modpow(&q, p);
    let mut t = a.modpow(&q, p);
    let mut r = a.modpow(&((&q + &one) >> 1), p);

    while !t.is_one() {
        let mut i = 1u64;
        let mut t2i = (&t * &t) % p;
        while !t2i.is_one() {
            t2i = (&t2i * &t2i) % p;
            i += 1;
            if i == m {
                return None;
            }
        }
        let b = c.modpow(&(one.clone() << (m - i - 1)), p);
        m = i;
        c = (&b * &b) % p;
        t = (&t * &c) % p;
        r = (&r * &b) % p;
    }
    Some(r)
}

fn parse_hex(hex: &str) -> BigUint {
    BigUint::parse_bytes(hex.as_bytes(), 16).expect("valid curve constant hex")
}

pub(crate) fn to_fixed_be(val: &BigUint, width: usize) -> Vec<u8> {
    let raw = val.to_bytes_be();
    if raw.len() >= width {
        raw[raw.len() - width..].to_vec()
    } else {
        let mut out = vec![0u8; width];
        out[width - raw.len()..].copy_from_slice(&raw);
        out
    }
}
