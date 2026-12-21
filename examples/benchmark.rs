/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Release benchmark comparing Vanaheimr COSE (Rust) classical, post-quantum,
//! hybrid composite, MAC, and AEAD throughput.
//!
//! Run with:
//!   cargo run --release --example benchmark
//!   cargo run --release --example benchmark -- --quick

use std::env;
use std::time::Instant;

use vanaheimr_cose::{
    CoseAlgorithm, CoseCurve, CoseEncrypt0, CoseKey, CoseKeyParts, CoseMac0, CoseSign1,
    DecryptOptions, EncryptOptions, Mac0Options, Mac0VerifyOptions, Sign1Options, VerifyOptions,
};

// Realistic 31-byte tag-44252 metrological reading payload: (1234.567 +/- 12.3) kWh
const PAYLOAD: &[u8] = &[
    0xD9, 0xAC, 0xDC, 0x84, 0xC4, 0x82, 0x22, 0x1A, 0x00, 0x12, 0xD6, 0x87, 0x02, 0x03, 0xA4, 0x01,
    0xC4, 0x82, 0x20, 0x18, 0x7B, 0x02, 0x02, 0x03, 0xC4, 0x82, 0x21, 0x18, 0x5F, 0x04, 0x01,
];

fn bench<F: FnMut()>(label: &str, iters: usize, mut f: F) {
    // Warmup
    f();
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let total_us = elapsed.as_secs_f64() * 1_000_000.0;
    let us_per_op = total_us / iters as f64;
    let ops_per_sec = 1_000_000.0 / us_per_op;
    println!(
        "{label:<36} | {iters:>5} iters | {us_per_op:>10.1} us/op | {ops_per_sec:>10.1} ops/s"
    );
}

fn bench_sign1(name: &str, key: &CoseKey, iters: usize) {
    let pub_key = key.public_key().unwrap();
    let sign_opts = Sign1Options::default();
    let verify_opts = VerifyOptions::default();

    let mut wire = Vec::new();
    bench(&format!("{name} sign"), iters, || {
        let msg = CoseSign1::sign(PAYLOAD, key, &sign_opts).unwrap();
        wire = msg.to_bytes().unwrap();
    });

    let parsed = CoseSign1::parse_bytes(&wire).unwrap();
    bench(
        &format!("{name} verify ({} B wire)", wire.len()),
        iters,
        || {
            assert!(parsed.verify(&pub_key, &verify_opts).is_verified());
        },
    );
}

fn main() {
    let quick = env::args().any(|a| a == "--quick");
    let fast_iters = if quick { 5 } else { 200 };
    let med_iters = if quick { 3 } else { 50 };
    let sym_iters = if quick { 50 } else { 2_000 };

    println!(
        "Vanaheimr COSE (Rust) Benchmark (payload = {} bytes, mode = {})",
        PAYLOAD.len(),
        if quick { "quick" } else { "full" }
    );
    println!("{:-<78}", "");

    // Classical ECDSA
    let p256_key = CoseKey::from_private_scalar(
        CoseCurve::P256,
        &[0x11u8; 32],
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Es256),
            ..Default::default()
        },
    )
    .unwrap();
    bench_sign1("ES256 (P-256)", &p256_key, med_iters);

    let bp256_key = CoseKey::from_private_scalar(
        CoseCurve::BrainpoolP256r1,
        &[0x22u8; 32],
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Esb256),
            ..Default::default()
        },
    )
    .unwrap();
    bench_sign1("ESB256 (brainpoolP256r1)", &bp256_key, med_iters);

    // EdDSA
    let ed25519_key = CoseKey::from_private_scalar(
        CoseCurve::Ed25519,
        &[0x33u8; 32],
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Ed25519),
            ..Default::default()
        },
    )
    .unwrap();
    bench_sign1("Ed25519", &ed25519_key, fast_iters);

    let ed448_key = CoseKey::from_private_scalar(
        CoseCurve::Ed448,
        &[0x44u8; 57],
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Ed448),
            ..Default::default()
        },
    )
    .unwrap();
    bench_sign1("Ed448", &ed448_key, med_iters);

    // Post-Quantum ML-DSA & Hybrid Composite
    let seed32 = [0x55u8; 32];
    for (label, alg) in [
        ("ML-DSA-44", CoseAlgorithm::MlDsa44),
        ("ML-DSA-65", CoseAlgorithm::MlDsa65),
        ("ML-DSA-87", CoseAlgorithm::MlDsa87),
    ] {
        let key = CoseKey::from_akp_seed(alg, &seed32, CoseKeyParts::default()).unwrap();
        bench_sign1(label, &key, med_iters);
    }

    let seed64 = [0x66u8; 64];
    let comp_key = CoseKey::from_akp_seed(
        CoseAlgorithm::MlDsa44Ed25519,
        &seed64,
        CoseKeyParts::default(),
    )
    .unwrap();
    bench_sign1("ML-DSA-44-Ed25519", &comp_key, med_iters);

    // Symmetric HMAC & AEAD
    let hmac_key = CoseKey::from_symmetric_key(
        &[0x77u8; 32],
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Hmac256_256),
            ..Default::default()
        },
    )
    .unwrap();
    let mac_opts = Mac0Options::default();
    let mac_vopts = Mac0VerifyOptions::default();
    let mut mac_wire = Vec::new();
    bench("HMAC 256/256 auth", sym_iters, || {
        mac_wire = CoseMac0::create(PAYLOAD, &hmac_key, &mac_opts)
            .unwrap()
            .to_bytes()
            .unwrap();
    });
    let mac_parsed = CoseMac0::parse_bytes(&mac_wire).unwrap();
    bench("HMAC 256/256 verify", sym_iters, || {
        assert!(mac_parsed.verify(&hmac_key, &mac_vopts).is_verified());
    });

    let iv = [0xAAu8; 12];
    for (label, alg) in [
        ("A256GCM", CoseAlgorithm::A256Gcm),
        ("ChaCha20/Poly1305", CoseAlgorithm::ChaCha20Poly1305),
    ] {
        let key = CoseKey::from_symmetric_key(
            &[0x88u8; 32],
            CoseKeyParts {
                algorithm: Some(alg),
                ..Default::default()
            },
        )
        .unwrap();
        let enc_opts = EncryptOptions::new(&iv);
        let dec_opts = DecryptOptions::default();
        let mut ct_wire = Vec::new();
        bench(&format!("{label} encrypt"), sym_iters, || {
            ct_wire = CoseEncrypt0::encrypt(PAYLOAD, &key, &enc_opts)
                .unwrap()
                .to_bytes()
                .unwrap();
        });
        let parsed = CoseEncrypt0::parse_bytes(&ct_wire).unwrap();
        bench(&format!("{label} decrypt"), sym_iters, || {
            assert_eq!(parsed.decrypt(&key, &dec_opts).plaintext(), Some(PAYLOAD));
        });
    }
}
