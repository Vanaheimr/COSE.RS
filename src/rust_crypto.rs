/*
 * Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! ECDSA and ECDH on the six EC2 curves for which RustCrypto has arithmetic.
//! It is written to handle private scalars and nonces in constant time.

use std::marker::PhantomData;

use ecdsa::{hazmat, EcdsaCurve, Signature, SignatureSize};
use elliptic_curve::{
    ecdh::diffie_hellman,
    ops::{Invert, Reduce},
    point::AffineCoordinates,
    sec1::{FromSec1Point, ModulusSize, ToSec1Point},
    AffinePoint, CurveArithmetic, CurveGroup, FieldBytes, FieldBytesSize, Group, NonZeroScalar,
    ProjectivePoint, Scalar,
};
use sha2::digest::array::ArraySize;
use sha2::digest::{block_api::BlockSizeUser, Digest};
use sha2::{Sha256, Sha384, Sha512};

use crate::curve::CoseCurve;
use crate::hash::DigestAlgorithm;

/// The operations of one curve. `None` stands for a private key outside
/// `[1, n-1]` or for bytes that are not a point on the curve.
pub(crate) trait Ec2Arithmetic {
    fn public_key(&self, private_key: &[u8]) -> Option<Vec<u8>>;
    /// `0x04 || x || y` of a compressed or uncompressed point.
    fn uncompressed(&self, point: &[u8]) -> Option<Vec<u8>>;
    fn shared_secret(&self, private_key: &[u8], point: &[u8]) -> Option<Vec<u8>>;
    fn sign(
        &self,
        hash: DigestAlgorithm,
        message_hash: &[u8],
        private_key: &[u8],
    ) -> Option<Vec<u8>>;
    fn verify(&self, signature: &[u8], message_hash: &[u8], point: &[u8]) -> bool;
}

/// The arithmetic for `curve`, or `None` if RustCrypto has none.
pub(crate) fn arithmetic_for(curve: CoseCurve) -> Option<&'static dyn Ec2Arithmetic> {
    match curve {
        CoseCurve::P256 => Some(&RustCrypto::<p256::NistP256>(PhantomData)),
        CoseCurve::P384 => Some(&RustCrypto::<p384::NistP384>(PhantomData)),
        CoseCurve::P521 => Some(&RustCrypto::<p521::NistP521>(PhantomData)),
        CoseCurve::Secp256k1 => Some(&RustCrypto::<k256::Secp256k1>(PhantomData)),
        CoseCurve::BrainpoolP256r1 => Some(&RustCrypto::<bp256::BrainpoolP256r1>(PhantomData)),
        CoseCurve::BrainpoolP384r1 => Some(&RustCrypto::<bp384::BrainpoolP384r1>(PhantomData)),
        _ => None,
    }
}

struct RustCrypto<C>(PhantomData<C>);

impl<C> Ec2Arithmetic for RustCrypto<C>
where
    C: EcdsaCurve + CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C> + ToSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
    SignatureSize<C>: ArraySize,
{
    fn public_key(&self, private_key: &[u8]) -> Option<Vec<u8>> {
        let d = private_scalar::<C>(private_key)?;
        let point = ProjectivePoint::<C>::mul_by_generator(&d).to_affine();
        Some(point.to_sec1_point(false).as_bytes().to_vec())
    }

    fn uncompressed(&self, point: &[u8]) -> Option<Vec<u8>> {
        Some(
            public_point::<C>(point)?
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
        )
    }

    fn shared_secret(&self, private_key: &[u8], point: &[u8]) -> Option<Vec<u8>> {
        let d = private_scalar::<C>(private_key)?;
        let q = public_point::<C>(point)?;
        Some(diffie_hellman::<C>(&d, &q).raw_secret_bytes().to_vec())
    }

    fn sign(
        &self,
        hash: DigestAlgorithm,
        message_hash: &[u8],
        private_key: &[u8],
    ) -> Option<Vec<u8>> {
        let d = private_scalar::<C>(private_key)?;
        // An empty hash is the number zero, but `rfc6979` wants at least one byte.
        let message_hash = if message_hash.is_empty() {
            &[0]
        } else {
            message_hash
        };
        let signature = match hash {
            DigestAlgorithm::Sha256 => sign_with::<C, Sha256>(&d, message_hash),
            DigestAlgorithm::Sha384 => sign_with::<C, Sha384>(&d, message_hash),
            DigestAlgorithm::Sha512 => sign_with::<C, Sha512>(&d, message_hash),
        };
        Some(signature.to_bytes().to_vec())
    }

    fn verify(&self, signature: &[u8], message_hash: &[u8], point: &[u8]) -> bool {
        let (Some(q), Ok(signature)) = (
            public_point::<C>(point),
            Signature::<C>::from_slice(signature),
        ) else {
            return false;
        };
        // `s` and `n - s` are equally valid (RFC 9053 §2.1), but for secp256k1
        // the crate accepts only the lower one.
        let signature = if C::NORMALIZE_S {
            signature.normalize_s()
        } else {
            signature
        };
        hazmat::verify_prehashed::<C>(&q.into(), message_hash, &signature).is_ok()
    }
}

/// Read a big-endian scalar, with or without leading zeroes.
fn private_scalar<C: CurveArithmetic>(bytes: &[u8]) -> Option<NonZeroScalar<C>> {
    let mut repr = FieldBytes::<C>::default();
    let (excess, bytes) = bytes.split_at(bytes.len().saturating_sub(repr.len()));
    if excess.iter().fold(0, |all, byte| all | byte) != 0 {
        return None;
    }
    let start = repr.len() - bytes.len();
    repr[start..].copy_from_slice(bytes);
    NonZeroScalar::<C>::from_repr(repr).into_option()
}

/// Read `0x04 || x || y`, `0x02 || x` or `0x03 || x`. SEC 1 has further forms,
/// among them the point at infinity, but COSE and RFC 5480 use none of them.
fn public_point<C>(bytes: &[u8]) -> Option<AffinePoint<C>>
where
    C: CurveArithmetic,
    AffinePoint<C>: FromSec1Point<C>,
    FieldBytesSize<C>: ModulusSize,
{
    if !matches!(bytes.first(), Some(0x02..=0x04)) {
        return None;
    }
    AffinePoint::<C>::from_sec1_bytes(bytes).ok()
}

/// Deterministic signature (RFC 6979) whose `s` is not normalized.
fn sign_with<C, D>(d: &NonZeroScalar<C>, message_hash: &[u8]) -> Signature<C>
where
    C: EcdsaCurve + CurveArithmetic,
    SignatureSize<C>: ArraySize,
    D: Digest + BlockSizeUser,
{
    if !C::NORMALIZE_S {
        return hazmat::sign_prehashed_rfc6979::<C, D>(d, message_hash, &[]).0;
    }

    // For secp256k1 the crate always returns the lower `s`, which would change
    // our signatures. These are the steps of `hazmat` without that one. They
    // rely on an order of whole bytes, which secp256k1 has.
    let mut z = FieldBytes::<C>::default();
    let used = message_hash.len().min(z.len());
    let start = z.len() - used;
    z[start..].copy_from_slice(&message_hash[..used]);
    let z = <Scalar<C> as Reduce<FieldBytes<C>>>::reduce(&z);

    let order = C::ORDER;
    let mut nonces = rfc6979::KGenerator::<D, C::Uint>::new(
        &FieldBytes::<C>::from(d),
        message_hash,
        &[],
        &order,
    );
    loop {
        let mut k = FieldBytes::<C>::default();
        nonces.fill_next_k(&mut k);
        let Some(k) = NonZeroScalar::<C>::from_repr(k).into_option() else {
            continue;
        };
        let x = ProjectivePoint::<C>::mul_by_generator(&k).to_affine().x();
        let r = <Scalar<C> as Reduce<FieldBytes<C>>>::reduce(&x);
        let s = *k.invert() * (z + r * **d);
        if let Ok(signature) = Signature::from_scalars(r, s) {
            return signature;
        }
    }
}
