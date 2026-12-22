use metrological_cbor::cbor::CborValue;
use vanaheimr_cose::{
    asn1::{der_boolean, der_integer, der_string, DerCursor, UtcTimestamp},
    ecdsa::{ec2_decompress_y, ec2_ecdh_secret, ec2_public_key_for},
    eddsa::eddsa_verify,
    header_label, int_label, text_label, CoseAlgorithm, CoseCurve, CoseEncrypt, CoseEncrypt0,
    CoseHeaders, CoseKey, CoseKeyParts, CoseMac, CoseMac0, CoseRecipient, CoseSign, CoseSign1,
    DecryptOptions, DigestAlgorithm, EcdhRecipientOptions, EncryptOptions, Mac0Options,
    Mac0VerifyOptions, MacOptions, MacVerifyOptions, PartyInfo, PartyNonce, RecipientOptions,
    Sign1Options, VerifyOptions,
};

fn seed_of(len: usize, fill: u8) -> Vec<u8> {
    let mut v: Vec<u8> = (0..len)
        .map(|i| fill.wrapping_add(i as u8).max(1))
        .collect();
    if len == 66 {
        v[0] = 0x00; // P-521 scalar must be < 2^521 - ...
    }
    v
}

#[test]
fn all_ec2_curves_sign_verify_decompress_and_ecdh() {
    let cases = [
        (CoseCurve::P256, CoseAlgorithm::Es256),
        (CoseCurve::P256, CoseAlgorithm::Esp256),
        (CoseCurve::P384, CoseAlgorithm::Es384),
        (CoseCurve::P384, CoseAlgorithm::Esp384),
        (CoseCurve::P521, CoseAlgorithm::Es512),
        (CoseCurve::P521, CoseAlgorithm::Esp512),
        (CoseCurve::Secp256k1, CoseAlgorithm::Es256K),
        (CoseCurve::BrainpoolP256r1, CoseAlgorithm::Esb256),
        (CoseCurve::BrainpoolP320r1, CoseAlgorithm::Esb320),
        (CoseCurve::BrainpoolP384r1, CoseAlgorithm::Esb384),
        (CoseCurve::BrainpoolP512r1, CoseAlgorithm::Esb512),
    ];

    for (curve, alg) in cases {
        let d = seed_of(curve.order_size(), 0x11);
        let key = CoseKey::from_private_scalar(
            curve,
            &d,
            CoseKeyParts {
                algorithm: Some(alg),
                key_identifier: Some(b"k1".to_vec()),
                ..Default::default()
            },
        )
        .unwrap();

        // Point decompression roundtrip
        let x = key.x.as_ref().unwrap();
        let y = key.y.as_ref().unwrap();
        let odd_y = (y[y.len() - 1] & 1) == 1;
        let recovered_y = ec2_decompress_y(curve, x, odd_y).unwrap();
        assert_eq!(&recovered_y, y, "decompress failed for {}", curve.name());

        // Sign & verify roundtrip
        let msg = CoseSign1::sign(b"metrological reading", &key, &Sign1Options::default()).unwrap();
        let msg2 =
            CoseSign1::sign(b"metrological reading", &key, &Sign1Options::default()).unwrap();
        assert_eq!(
            msg.signature,
            msg2.signature,
            "RFC 6979 determinism failed for {}",
            alg.name()
        );

        let wire = msg.to_bytes().unwrap();
        let parsed = CoseSign1::parse_bytes(&wire).unwrap();
        let pub_key = key.public_key().unwrap();
        assert!(
            parsed
                .verify(&pub_key, &VerifyOptions::default())
                .is_verified(),
            "verify failed for {}",
            alg.name()
        );

        // ECDH symmetry
        let d2 = seed_of(curve.order_size(), 0x33);
        let pub1 = ec2_public_key_for(curve, &d).unwrap();
        let pub2 = ec2_public_key_for(curve, &d2).unwrap();
        assert_eq!(
            ec2_ecdh_secret(curve, &d, &pub2).unwrap(),
            ec2_ecdh_secret(curve, &d2, &pub1).unwrap(),
            "ECDH asymmetry on {}",
            curve.name()
        );

        // RFC 9679 thumbprint invariance across public/private
        assert_eq!(
            key.thumbprint(DigestAlgorithm::Sha256).unwrap(),
            pub_key.thumbprint(DigestAlgorithm::Sha256).unwrap()
        );
    }
}

#[test]
fn eddsa_and_strict_neutral_rejection() {
    for (curve, alg) in [
        (CoseCurve::Ed25519, CoseAlgorithm::Ed25519),
        (CoseCurve::Ed25519, CoseAlgorithm::EdDsa),
        (CoseCurve::Ed448, CoseAlgorithm::Ed448),
    ] {
        let sk = seed_of(curve.order_size(), 0x22);
        let key = CoseKey::from_okp_private_key(
            curve,
            &sk,
            CoseKeyParts {
                algorithm: Some(alg),
                ..Default::default()
            },
        )
        .unwrap();
        let signed = CoseSign1::sign(b"eddsa payload", &key, &Sign1Options::default()).unwrap();
        let parsed = CoseSign1::parse_bytes(&signed.to_bytes().unwrap()).unwrap();
        assert!(parsed
            .verify(&key.public_key().unwrap(), &VerifyOptions::default())
            .is_verified());
    }

    // Non-canonical Ed25519 neutral element y = p + 1 must be rejected
    let mut non_canon_pk = [0xffu8; 32];
    non_canon_pk[0] = 0xee; // 2^255 - 18 = p + 1
    non_canon_pk[31] = 0x7f;
    let mut forged_sig = [0u8; 64];
    forged_sig[..32].copy_from_slice(&non_canon_pk);
    assert!(!eddsa_verify(CoseCurve::Ed25519, &forged_sig, b"any", &non_canon_pk).unwrap());
}

#[test]
fn pqc_mldsa_and_composite_sign_verify() {
    for alg in [
        CoseAlgorithm::MlDsa44,
        CoseAlgorithm::MlDsa65,
        CoseAlgorithm::MlDsa87,
        CoseAlgorithm::MlDsa44Ed25519,
    ] {
        let (_, priv_len) = alg.akp_sizes().unwrap();
        let seed = seed_of(priv_len, 0x44);
        let key = CoseKey::from_akp_seed(alg, &seed, CoseKeyParts::default()).unwrap();
        let pub_key = key.public_key().unwrap();

        let s1 = CoseSign1::sign(b"post-quantum payload", &key, &Sign1Options::default()).unwrap();
        let s2 = CoseSign1::sign(b"post-quantum payload", &key, &Sign1Options::default()).unwrap();
        assert_eq!(
            s1.signature,
            s2.signature,
            "{} must be deterministic",
            alg.name()
        );

        let parsed = CoseSign1::parse_bytes(&s1.to_bytes().unwrap()).unwrap();
        assert!(parsed
            .verify(&pub_key, &VerifyOptions::default())
            .is_verified());

        // Tampering fails verification
        let mut tampered = parsed.clone();
        tampered.signature[0] ^= 0x01;
        assert!(!tampered
            .verify(&pub_key, &VerifyOptions::default())
            .is_verified());

        // Thumbprint matches between public & private AKP keys
        assert_eq!(
            key.thumbprint(DigestAlgorithm::Sha256).unwrap(),
            pub_key.thumbprint(DigestAlgorithm::Sha256).unwrap()
        );
    }
}

#[test]
fn signature_rows_preserve_key_indices_aliases_and_reasons() {
    let signer = |seed| {
        CoseKey::from_private_scalar(
            CoseCurve::Ed25519,
            &[seed; 32],
            CoseKeyParts {
                algorithm: Some(CoseAlgorithm::Ed25519),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let first = signer(1);
    let second = signer(2);
    let msg = CoseSign::sign(b"content", &first, &Sign1Options::default())
        .unwrap()
        .add_signature(&second, &Sign1Options::default(), None)
        .unwrap();
    let keys = [
        second.public_key().unwrap(),
        first.public_key().unwrap(),
        second.public_key().unwrap(),
    ];
    let opts = VerifyOptions {
        max_verification_pairs: 6,
        ..Default::default()
    };
    let rows: Vec<vanaheimr_cose::SignatureVerification> =
        msg.verify_signatures(&keys, &opts).unwrap();
    assert_eq!(rows.len(), 2);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row.signature_index, i);
        assert_eq!(row.results.len(), keys.len());
        for (j, key) in keys.iter().enumerate() {
            let cell: &vanaheimr_cose::KeyVerification = &row.results[j];
            assert_eq!(cell.key_index, j);
            assert_eq!(cell.verified, (i == 0) == (j == 1));
            let single = msg.verify(&msg.signatures[i], key, &opts);
            assert_eq!(cell.verified, single.is_verified());
            assert_eq!(cell.reason.as_deref(), single.reason());
            assert_eq!(cell.reason.is_some(), !cell.verified);
        }
    }
    let empty = msg
        .verify_signatures(
            &[],
            &VerifyOptions {
                max_verification_pairs: 0,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(empty.len(), 2);
    assert!(empty.iter().all(|row| row.results.is_empty()));
}

#[test]
fn signature_rows_check_budget_before_aad_and_report_detached_payload_errors() {
    let key = CoseKey::from_private_scalar(
        CoseCurve::Ed25519,
        &[3; 32],
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Ed25519),
            ..Default::default()
        },
    )
    .unwrap();
    let payload = b"content";
    let msg = CoseSign::sign(
        payload,
        &key,
        &Sign1Options {
            external_aad: Some(b"one"),
            detach_payload: true,
            ..Default::default()
        },
    )
    .unwrap()
    .add_signature(
        &key,
        &Sign1Options {
            external_aad: Some(b"two"),
            ..Default::default()
        },
        Some(payload),
    )
    .unwrap();
    let keys = [key.public_key().unwrap()];
    let mut opts = VerifyOptions {
        max_verification_pairs: 1,
        ..Default::default()
    };
    let error = msg
        .verify_signatures_with_aad(&keys, &opts, |_, _| -> Option<&[u8]> {
            panic!("AAD requested before the pair check")
        })
        .unwrap_err();
    assert!(error.message().contains("max_verification_pairs"));
    opts.max_verification_pairs = 2;
    for row in msg.verify_signatures(&keys, &opts).unwrap() {
        assert!(!row.results[0].verified);
        assert!(row.results[0]
            .reason
            .as_deref()
            .unwrap()
            .contains("detached"));
    }
    opts.detached_payload = Some(payload);
    opts.external_aad = Some(b"one");
    let shared = msg.verify_signatures(&keys, &opts).unwrap();
    assert!(shared[0].results[0].verified);
    assert!(!shared[1].results[0].verified);
    let mut calls = Vec::new();
    let rows = msg
        .verify_signatures_with_aad(&keys, &opts, |sig, i| {
            assert_eq!(sig, &msg.signatures[i]);
            calls.push(i);
            Some([b"one", b"two"][i])
        })
        .unwrap();
    assert_eq!(calls, [0, 1]);
    assert!(rows.iter().all(|row| row.results[0].verified));
}

#[test]
fn countersignatures_and_multi_signer() {
    let k1 = CoseKey::from_private_scalar(
        CoseCurve::P256,
        &seed_of(32, 0x51),
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Es256),
            key_identifier: Some(b"s1".to_vec()),
            ..Default::default()
        },
    )
    .unwrap();
    let k2 = CoseKey::from_akp_seed(
        CoseAlgorithm::MlDsa44,
        &seed_of(32, 0x52),
        CoseKeyParts {
            key_identifier: Some(b"s2".to_vec()),
            ..Default::default()
        },
    )
    .unwrap();

    // RFC 9338 v2 countersignature
    let base = CoseSign1::sign(b"counter-test", &k1, &Sign1Options::default()).unwrap();
    let with_cs = base
        .add_countersignature(&k2, &Sign1Options::default(), None)
        .unwrap();
    let parsed = CoseSign1::parse_bytes(&with_cs.to_bytes().unwrap()).unwrap();
    assert!(parsed
        .verify(&k1.public_key().unwrap(), &VerifyOptions::default())
        .is_verified());
    let cs = parsed.countersignatures().unwrap();
    assert_eq!(cs.len(), 1);
    assert!(parsed
        .verify_countersignature(&cs[0], &k2.public_key().unwrap(), &VerifyOptions::default())
        .is_verified());

    // COSE_Sign multi-signer
    let multi = CoseSign::sign(b"multi-signer", &k1, &Sign1Options::default())
        .unwrap()
        .add_signature(&k2, &Sign1Options::default(), None)
        .unwrap();
    let parsed_multi = CoseSign::parse_bytes(&multi.to_bytes().unwrap()).unwrap();
    let pub_keys = vec![k1.public_key().unwrap(), k2.public_key().unwrap()];
    let mut budget = VerifyOptions {
        max_verification_pairs: 4,
        ..Default::default()
    };
    assert!(parsed_multi.verify_all(&pub_keys, &budget).is_verified());
    budget.max_verification_pairs = 3;
    assert!(!parsed_multi.verify_all(&pub_keys, &budget).is_verified());
    assert!(!parsed_multi
        .verify_threshold(&pub_keys, 1, &budget)
        .is_verified());
    assert_eq!(VerifyOptions::default().max_verification_pairs, 4096);
    assert!(parsed_multi
        .verify_all(&pub_keys, &VerifyOptions::default())
        .is_verified());
    assert!(parsed_multi
        .verify_threshold(&pub_keys, 2, &VerifyOptions::default())
        .is_verified());
}

#[test]
fn crit_header_enforcement() {
    let key = CoseKey::from_private_scalar(
        CoseCurve::P256,
        &seed_of(32, 0x61),
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Es256),
            ..Default::default()
        },
    )
    .unwrap();
    let protected = CoseHeaders::new(vec![
        (
            int_label(header_label::ALGORITHM),
            CoseAlgorithm::Es256.to_cbor(),
        ),
        (text_label("x-custom"), CborValue::Bool(true)),
        (
            int_label(header_label::CRITICAL),
            CborValue::Array(vec![text_label("x-custom")]),
        ),
    ])
    .unwrap();
    let msg = CoseSign1::sign_with_headers(
        b"crit payload",
        &key,
        &protected,
        None,
        &Sign1Options::default(),
        None,
    )
    .unwrap();
    let pub_key = key.public_key().unwrap();
    // Refused without caller declaring understanding
    assert!(!msg
        .verify(&pub_key, &VerifyOptions::default())
        .is_verified());
    // Accepted when caller explicitly understands it
    let opts = VerifyOptions {
        also_understood: vec![text_label("x-custom")],
        ..Default::default()
    };
    assert!(msg.verify(&pub_key, &opts).is_verified());
}

#[test]
fn mac0_mac_encrypt0_encrypt_and_ecdh() {
    // COSE_Mac0
    let mac_key = CoseKey::from_symmetric_key(
        &seed_of(32, 0x71),
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Hmac256_64),
            ..Default::default()
        },
    )
    .unwrap();
    let mac0 = CoseMac0::create(b"mac0 payload", &mac_key, &Mac0Options::default()).unwrap();
    assert_eq!(mac0.tag.len(), 8);
    let parsed_mac0 = CoseMac0::parse_bytes(&mac0.to_bytes().unwrap()).unwrap();
    assert!(parsed_mac0
        .verify(&mac_key, &Mac0VerifyOptions::default())
        .is_verified());

    // COSE_Encrypt0 (A256GCM & ChaCha20/Poly1305)
    let iv = [0x01u8; 12];
    for alg in [CoseAlgorithm::A256Gcm, CoseAlgorithm::ChaCha20Poly1305] {
        let ek = CoseKey::from_symmetric_key(
            &seed_of(32, 0x72),
            CoseKeyParts {
                algorithm: Some(alg),
                ..Default::default()
            },
        )
        .unwrap();
        let enc0 =
            CoseEncrypt0::encrypt(b"secret message", &ek, &EncryptOptions::new(&iv)).unwrap();
        let parsed = CoseEncrypt0::parse_bytes(&enc0.to_bytes().unwrap()).unwrap();
        let dec = parsed.decrypt(&ek, &DecryptOptions::default());
        assert_eq!(dec.plaintext(), Some(b"secret message".as_slice()));
    }

    // COSE_Encrypt with ECDH-ES + HKDF-256 on X25519 and X448
    for curve in [
        CoseCurve::X25519,
        CoseCurve::X448,
        CoseCurve::BrainpoolP256r1,
    ] {
        let recipient_priv = CoseKey::from_private_scalar(
            curve,
            &seed_of(curve.order_size(), 0x81),
            CoseKeyParts::default(),
        )
        .unwrap();
        let eph = CoseKey::from_private_scalar(
            curve,
            &seed_of(curve.order_size(), 0x82),
            CoseKeyParts::default(),
        )
        .unwrap();
        let agreed = CoseRecipient::ecdh_direct(
            &recipient_priv.public_key().unwrap(),
            &eph,
            CoseAlgorithm::A128Gcm,
            CoseAlgorithm::EcdhEsHkdf256,
            &EcdhRecipientOptions {
                party_u: Some(PartyInfo {
                    identity: Some(b"sender".to_vec()),
                    nonce: Some(PartyNonce::Int(42)),
                    other: None,
                }),
                ..Default::default()
            },
        )
        .unwrap();
        let enc = CoseEncrypt::encrypt(
            b"ecdh secret",
            &agreed.content_key,
            vec![agreed.recipient],
            &EncryptOptions::new(&iv),
        )
        .unwrap();
        let parsed = CoseEncrypt::parse_bytes(&enc.to_bytes().unwrap()).unwrap();
        let dec = parsed.decrypt(&recipient_priv, &DecryptOptions::default());
        assert_eq!(dec.plaintext(), Some(b"ecdh secret".as_slice()));
    }

    // COSE_Mac with AES Key Wrap
    let kek = CoseKey::from_symmetric_key(&seed_of(16, 0x91), CoseKeyParts::default()).unwrap();
    let cek = CoseKey::from_symmetric_key(
        &seed_of(32, 0x92),
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Hmac256_256),
            ..Default::default()
        },
    )
    .unwrap();
    let rec = CoseRecipient::key_wrap(
        &cek.private_key_bytes().unwrap(),
        &kek,
        &RecipientOptions::default(),
    )
    .unwrap();
    let mac = CoseMac::create(b"enveloped mac", &cek, vec![rec], &MacOptions::default()).unwrap();
    let parsed_mac = CoseMac::parse_bytes(&mac.to_bytes().unwrap()).unwrap();
    assert!(parsed_mac
        .verify(&kek, &MacVerifyOptions::default())
        .is_verified());
}

#[test]
fn der_strings_decode_big_endian_units_and_reject_partial_or_invalid_code_points() {
    let decode = |bytes: &[u8]| {
        let node = DerCursor::new(bytes, "name").read_any().unwrap();
        der_string(node, "name")
    };
    assert_eq!(decode(&[0x1e, 4, 0, 65, 0x20, 0xac]).unwrap(), "A€");
    assert_eq!(decode(&[0x1c, 4, 0, 1, 0xf6, 0]).unwrap(), "😀");
    assert!(decode(&[0x1e, 3, 0, 65, 0]).is_err());
    assert!(decode(&[0x1c, 5, 0, 0, 0, 65, 0]).is_err());
    assert!(decode(&[0x1e, 2, 0xd8, 0]).is_err());
    assert!(decode(&[0x1c, 4, 0, 0x11, 0, 0]).is_err());
}

#[test]
fn strict_der_rejects_ber_encodings() {
    // Indefinite length
    assert!(DerCursor::new(&[0x30, 0x80, 0x00, 0x00], "test")
        .read_any()
        .is_err());
    // Non-minimal length
    assert!(DerCursor::new(&[0x04, 0x81, 0x01, 0xaa], "test")
        .read_any()
        .is_err());
    // Non-canonical BOOLEAN 0x01
    let node = DerCursor::new(&[0x01, 0x01, 0x01], "test")
        .read_any()
        .unwrap();
    assert!(der_boolean(node, "test").is_err());
    // Non-minimal INTEGER
    let int_node = DerCursor::new(&[0x02, 0x02, 0x00, 0x05], "test")
        .read_any()
        .unwrap();
    assert!(der_integer(int_node, "test").is_err());
    // Invalid leap date
    assert!(UtcTimestamp::parse_iso8601("2026-02-29T00:00:00Z").is_err());
    assert!(UtcTimestamp::parse_iso8601("2024-02-29T00:00:00Z").is_ok());
}
