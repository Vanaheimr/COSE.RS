/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! RSA signatures for COSE (RFC 8230 / RFC 8812):
//! - RSASSA-PSS (`PS256`, `PS384`, `PS512`) with deterministic zero salt by default
//! - RSASSA-PKCS1-v1_5 (`RS256`, `RS384`, `RS512`)
//! - Two-prime and multi-prime CRT signing with Boneh-DeMillo-Lipton self-verification
//! - Minimum 2048-bit modulus (RFC 8230 §6.1)

use std::fmt;

use num_bigint::BigUint;
use num_traits::{One, Zero};

use crate::errors::{CoseError, Result};
use crate::hash::{digest, tags_equal, DigestAlgorithm};

/// Minimum RSA modulus size required by RFC 8230 §6.1.
pub const RSA_MINIMUM_MODULUS_BITS: usize = 2048;

/// RSA padding scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RsaScheme {
    Pss,
    Pkcs1,
}

/// RSA public key parameters (`n`, `e`), unsigned big-endian bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    pub n: Vec<u8>,
    pub e: Vec<u8>,
}

/// Additional prime factor `(r_i, d_i, t_i)` for multi-prime RSA (RFC 8230 §4).
///
/// All three values are secret, and `Debug` prints none of them.
#[derive(Clone, PartialEq, Eq)]
pub struct RsaOtherPrime {
    pub r: Vec<u8>,
    pub d: Vec<u8>,
    pub t: Vec<u8>,
}

impl fmt::Debug for RsaOtherPrime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaOtherPrime").finish_non_exhaustive()
    }
}

/// Full RSA private key (RFC 8230 §4: modulus, exponents, CRT factors, optional `other`).
///
/// `Debug` prints the modulus and the public exponent only.
#[derive(Clone, PartialEq, Eq)]
pub struct RsaPrivateKey {
    pub n: Vec<u8>,
    pub e: Vec<u8>,
    pub d: Vec<u8>,
    pub p: Vec<u8>,
    pub q: Vec<u8>,
    pub dp: Vec<u8>,
    pub dq: Vec<u8>,
    pub q_inv: Vec<u8>,
    pub other: Vec<RsaOtherPrime>,
}

impl fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaPrivateKey")
            .field("n", &self.n)
            .field("e", &self.e)
            .finish_non_exhaustive()
    }
}

impl RsaPrivateKey {
    pub fn public_key(&self) -> RsaPublicKey {
        RsaPublicKey {
            n: self.n.clone(),
            e: self.e.clone(),
        }
    }
}

const DIGEST_INFO_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const DIGEST_INFO_SHA384: &[u8] = &[
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
const DIGEST_INFO_SHA512: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

fn digest_info_prefix(hash: DigestAlgorithm) -> &'static [u8] {
    match hash {
        DigestAlgorithm::Sha256 => DIGEST_INFO_SHA256,
        DigestAlgorithm::Sha384 => DIGEST_INFO_SHA384,
        DigestAlgorithm::Sha512 => DIGEST_INFO_SHA512,
    }
}

fn modulus_of(n_bytes: &[u8]) -> Result<(BigUint, usize, usize)> {
    let n = BigUint::from_bytes_be(n_bytes);
    let bits = n.bits() as usize;
    if bits < RSA_MINIMUM_MODULUS_BITS {
        return Err(CoseError::new(format!(
            "An RSA key must have a modulus of at least {RSA_MINIMUM_MODULUS_BITS} bits [RFC 8230, Section 6.1], but this one has {bits} bits!"
        )));
    }
    let octets = bits.div_ceil(8);
    Ok((n, bits, octets))
}

/// I2OSP (RFC 8017 §4.1). Returns `None` if `value` requires more than `length` octets.
fn i2osp(value: &BigUint, length: usize) -> Option<Vec<u8>> {
    if value.is_zero() {
        return Some(vec![0u8; length]);
    }
    let raw = value.to_bytes_be();
    if raw.len() > length {
        return None;
    }
    let mut out = vec![0u8; length];
    out[length - raw.len()..].copy_from_slice(&raw);
    Some(out)
}

fn mgf1(hash: DigestAlgorithm, seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + hash.output_len());
    let mut counter: u32 = 0;
    let mut buf = Vec::with_capacity(seed.len() + 4);
    while out.len() < length {
        buf.clear();
        buf.extend_from_slice(seed);
        buf.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&digest(hash, &buf));
        counter = counter.wrapping_add(1);
    }
    out.truncate(length);
    out
}

fn pkcs1_encode(hash: DigestAlgorithm, message: &[u8], em_len: usize) -> Result<Vec<u8>> {
    let prefix = digest_info_prefix(hash);
    let m_hash = digest(hash, message);
    let t_len = prefix.len() + m_hash.len();
    if em_len < t_len + 11 {
        return Err(CoseError::new(format!(
            "An RSASSA-PKCS1-v1_5 signature with {} needs a larger modulus!",
            hash.name()
        )));
    }
    let ps_len = em_len - t_len - 3;
    let mut em = Vec::with_capacity(em_len);
    em.push(0x00);
    em.push(0x01);
    em.resize(2 + ps_len, 0xFF);
    em.push(0x00);
    em.extend_from_slice(prefix);
    em.extend_from_slice(&m_hash);
    Ok(em)
}

fn pss_encode(
    hash: DigestAlgorithm,
    message: &[u8],
    salt: &[u8],
    em_bits: usize,
) -> Result<Vec<u8>> {
    let em_len = em_bits.div_ceil(8);
    let m_hash = digest(hash, message);
    let h_len = m_hash.len();

    if em_len < h_len + salt.len() + 2 {
        return Err(CoseError::new(format!(
            "An RSASSA-PSS signature with {} needs a larger modulus!",
            hash.name()
        )));
    }

    let mut m_prime = Vec::with_capacity(8 + h_len + salt.len());
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(&m_hash);
    m_prime.extend_from_slice(salt);
    let h = digest(hash, &m_prime);

    let db_len = em_len - h_len - 1;
    let mut db = vec![0u8; db_len];
    db[db_len - salt.len() - 1] = 0x01;
    db[db_len - salt.len()..].copy_from_slice(salt);

    let db_mask = mgf1(hash, &h, db_len);
    for (b, m) in db.iter_mut().zip(db_mask.iter()) {
        *b ^= *m;
    }

    let unused = 8 * em_len - em_bits;
    if unused > 0 {
        db[0] &= 0xFFu8 >> unused;
    }

    let mut em = Vec::with_capacity(em_len);
    em.extend_from_slice(&db);
    em.extend_from_slice(&h);
    em.push(0xBC);
    Ok(em)
}

fn pss_verify(
    hash: DigestAlgorithm,
    message: &[u8],
    em: &[u8],
    salt_len: usize,
    em_bits: usize,
) -> bool {
    let em_len = em_bits.div_ceil(8);
    let m_hash = digest(hash, message);
    let h_len = m_hash.len();

    if em.len() != em_len || em_len < h_len + salt_len + 2 {
        return false;
    }
    if em[em_len - 1] != 0xBC {
        return false;
    }

    let db_len = em_len - h_len - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..em_len - 1];

    let unused = 8 * em_len - em_bits;
    if unused > 0 && (masked_db[0] & !(0xFFu8 >> unused)) != 0 {
        return false;
    }

    let db_mask = mgf1(hash, h, db_len);
    let mut db = masked_db.to_vec();
    for (b, m) in db.iter_mut().zip(db_mask.iter()) {
        *b ^= *m;
    }
    if unused > 0 {
        db[0] &= 0xFFu8 >> unused;
    }

    let ps_len = db_len - salt_len - 1;
    if db[..ps_len].iter().any(|&b| b != 0x00) {
        return false;
    }
    if db[ps_len] != 0x01 {
        return false;
    }

    let salt = &db[ps_len + 1..];
    let mut m_prime = Vec::with_capacity(8 + h_len + salt.len());
    m_prime.extend_from_slice(&[0u8; 8]);
    m_prime.extend_from_slice(&m_hash);
    m_prime.extend_from_slice(salt);
    let h_prime = digest(hash, &m_prime);
    tags_equal(&h_prime, h)
}

/// Multi-prime CRT exponentiation (RFC 8017 §5.1.2).
fn crt_exponentiate(key: &RsaPrivateKey, m: &BigUint, n: &BigUint) -> Result<BigUint> {
    let p = BigUint::from_bytes_be(&key.p);
    let q = BigUint::from_bytes_be(&key.q);
    let dp = BigUint::from_bytes_be(&key.dp);
    let dq = BigUint::from_bytes_be(&key.dq);
    let q_inv = BigUint::from_bytes_be(&key.q_inv);

    if p.is_zero() || q.is_zero() {
        return Err(CoseError::new("RSA prime factors must be non-zero!"));
    }

    let mut product = &p * &q;
    for other in &key.other {
        let r = BigUint::from_bytes_be(&other.r);
        if r.is_zero() {
            return Err(CoseError::new("Multi-prime RSA factor must be non-zero!"));
        }
        product *= &r;
    }
    if &product != n {
        return Err(CoseError::new(
            "The prime factors of this RSA private key do not multiply to its modulus!",
        ));
    }

    let m1 = (m % &p).modpow(&dp, &p);
    let m2 = (m % &q).modpow(&dq, &q);

    // h = ((m1 - m2) mod p) * qInv mod p
    let m2_mod_p = &m2 % &p;
    let diff = if m1 >= m2_mod_p {
        &m1 - &m2_mod_p
    } else {
        &p - (&m2_mod_p - &m1)
    };
    let h = (&diff * &q_inv) % &p;
    let mut s = &m2 + &q * &h;

    // Multi-prime steps (RFC 8017 §5.1.2 steps ii & v)
    let mut r_prod = p;
    for (idx, other) in key.other.iter().enumerate() {
        let ri = BigUint::from_bytes_be(&other.r);
        let di = BigUint::from_bytes_be(&other.d);
        let ti = BigUint::from_bytes_be(&other.t);

        let mi = (m % &ri).modpow(&di, &ri);
        r_prod *= if idx == 0 {
            q.clone()
        } else {
            BigUint::from_bytes_be(&key.other[idx - 1].r)
        };
        let s_mod_ri = &s % &ri;
        let diff_i = if mi >= s_mod_ri {
            &mi - &s_mod_ri
        } else {
            &ri - (&s_mod_ri - &mi)
        };
        let hi = (&diff_i * &ti) % &ri;
        s += &r_prod * &hi;
    }

    Ok(s)
}

/// Sign `message` (the raw `Sig_structure`) with RSA (PSS or PKCS#1 v1.5).
/// For PSS, `salt` defaults to `hLen` zero bytes when `None`.
pub fn rsa_sign(
    hash: DigestAlgorithm,
    scheme: RsaScheme,
    key: &RsaPrivateKey,
    message: &[u8],
    salt: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let (n, bits, octets) = modulus_of(&key.n)?;
    let h_len = hash.output_len();
    if let Some(s) = salt {
        if s.len() != h_len {
            return Err(CoseError::new(format!(
                "The salt of an RSASSA-PSS signature with {} must be {h_len} bytes long [RFC 8230, Section 2], but a {}-byte salt was given!",
                hash.name(),
                s.len()
            )));
        }
    }

    let zero_salt = vec![0u8; h_len];
    let em = match scheme {
        RsaScheme::Pkcs1 => pkcs1_encode(hash, message, octets)?,
        RsaScheme::Pss => pss_encode(hash, message, salt.unwrap_or(&zero_salt), bits - 1)?,
    };

    let m = BigUint::from_bytes_be(&em);
    let s = crt_exponentiate(key, &m, &n)?;
    let signature = i2osp(&s, octets)
        .ok_or_else(|| CoseError::new("This RSA signature came out wider than its own modulus!"))?;

    // Boneh-DeMillo-Lipton fault-attack self-verification check
    if !rsa_verify(hash, scheme, &key.public_key(), message, &signature)? {
        return Err(CoseError::new(
            "This RSA signature does not verify under its own public key!",
        ));
    }

    Ok(signature)
}

/// Verify an RSA signature (PSS or PKCS#1 v1.5) over `message`.
pub fn rsa_verify(
    hash: DigestAlgorithm,
    scheme: RsaScheme,
    key: &RsaPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<bool> {
    let (n, bits, octets) = modulus_of(&key.n)?;
    let e = BigUint::from_bytes_be(&key.e);
    if e <= BigUint::one() || e >= n {
        return Err(CoseError::new(
            "The public exponent of this RSA key must be greater than 1 and smaller than the modulus!",
        ));
    }

    if signature.len() != octets {
        return Ok(false);
    }

    let s = BigUint::from_bytes_be(signature);
    if s.is_zero() || s >= n {
        return Ok(false);
    }

    let em_len = match scheme {
        RsaScheme::Pkcs1 => octets,
        RsaScheme::Pss => (bits - 1).div_ceil(8),
    };

    let m = s.modpow(&e, &n);
    let Some(em) = i2osp(&m, em_len) else {
        return Ok(false);
    };

    match scheme {
        RsaScheme::Pkcs1 => {
            let expected = pkcs1_encode(hash, message, octets)?;
            Ok(tags_equal(&em, &expected))
        }
        RsaScheme::Pss => Ok(pss_verify(hash, message, &em, hash.output_len(), bits - 1)),
    }
}
