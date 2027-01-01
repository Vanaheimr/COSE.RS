/*
 * Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Certificate chains: the work an untrusted one may cause, and those of several signers.

use metrological_cbor::cbor::CborValue;
use vanaheimr_cose::algorithm::sign_with;
use vanaheimr_cose::{
    header_label, int_label, ChainValidationOptions, CoseAlgorithm, CoseCertificateChain,
    CoseCertificateHash, CoseCurve, CoseHeaders, CoseKey, CoseKeyParts, CoseSign, CoseSign1,
    CoseSignature, Sign1Options, UtcTimestamp, Verification, VerifyOptions, X509Certificate,
};

// From the certificate corpus shared with COSE.TS.
const METROLOGY_ROOT: &str = "3082014A3081F1A003020102020203E8300A06082A8648CE3D040302301C311A301806035504030C114D6574726F6C6F677920526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A301C311A301806035504030C114D6574726F6C6F677920526F6F742043413059301306072A8648CE3D020106082A8648CE3D03010703420004A6F1465CB69471E09403B5B759B2D48BB53E90A409008F8FA7A7B3BE6241B8B1C269B21195D2F33F8F5C98E5549F1E7F7617C89A214A15284D68C01A375AE73CA3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D040302034800304502200E9CE0CDBB01E4AC9A003E7142BA82BF78CEED0FBFDF49C1A156AE8F3DA1753C022100AC5D748DC29E9B533F738A874D0BB60C97B0B338FB99F78F7E8DB27463F22519";
const MANUFACTURER_CA: &str = "308201503081F6A003020102020203E9300A06082A8648CE3D040302301C311A301806035504030C114D6574726F6C6F677920526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A3020311E301C06035504030C154D65746572204D616E756661637475726572204341305A301406072A8648CE3D020106092B24030302080101070342000468FC1C5F78C52A1935DA8BB36DB491FF257F4CCA26F06BD1DF7E86CBE25D03C97BB809ACAD2649851074A04791F277BDD7106A0EF87E453AB1A630E866C2B6C8A3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D0403020349003046022100C1F3D9B2C21CB5232F872EE344B80F55F3276A25AA11CA882EF30AAFF76E1B3202210080F46A35F36ED83BC75A3CEA954C2E7B607C865F8458582FD182A619E135E831";
const METER: &str = "3082014E3081F6A003020102020203EA300A06082A8648CE3D0403023020311E301C06035504030C154D65746572204D616E756661637475726572204341301E170D3234303130313030303030305A170D3334303130313030303030305A301F311D301B06035504030C144D65746572203149534130303030303030303432305A301406072A8648CE3D020106092B240303020801010703420004A734FB1962C381113C746BDDBCBC774801E3B73FA7F73479615D290E91E488898A188C8261A560197B37C73044E3009BA1DAED226C324A35FEE76AA144740678A320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780300A06082A8648CE3D040302034700304402207C4635DC69AA855FC801CAC839C037A7AAD659C144B7F3384DFC0DD5A22766BC02206D449AF87697E243E3B9A4560B864C161DBF74D02B56C7921F217E1E97339A2E";
const EDWARDS_ROOT: &str = "308201063081B9A003020102020203F1300506032B6570301A3118301606035504030C0F4564776172647320526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A301A3118301606035504030C0F4564776172647320526F6F74204341302A300506032B6570032100D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511AA3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300506032B657003410002DC91D1C60B9B2CF2B41924AB3352AB4435D4A857B3563B4FEFA7B6C0DACEE9A7C99A0E84CA1F221DC3B9A4ABDD44670B4EDB2A678A6D12AC904409C3834200";
const EDWARDS_METER: &str = "308201013081B4A003020102020203F2300506032B6570301A3118301606035504030C0F4564776172647320526F6F74204341301E170D3234303130313030303030305A170D3334303130313030303030305A30183116301406035504030C0D4D657465722045643235353139302A300506032B65700321003D4017C3E843895A92B70AA74D1B7EBC9C982CCF2EC4968CC0CD55F12AF4660CA320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780300506032B6570034100F82D59FEFD2E8346336EFA9DDDADCDF06AF43B888C1B43650F8DD123DB6B9304B0E4DD975E4A1A0A5D3CD81E42EBE93F04323B3B96EDE3A39583342AE2C11B02";
const OTHER_ROOT: &str = "308201423081E9A003020102020203F5300A06082A8648CE3D04030230183116301406035504030C0D4F7468657220526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A30183116301406035504030C0D4F7468657220526F6F742043413059301306072A8648CE3D020106082A8648CE3D03010703420004160B0615159EBBDF7FD4B1194D42B2986C6B2CCCAD799521B8B326292B6419B393A20E124AD2A56ECEA74F8DAE84D8D91D0F5AC4A33F221226D1681CD12552CAA3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D0403020348003045022100ACC65854302BA507FC6CC563F8C5C259323297A34649C6A89EE01287C3F4921E022000AA1DF7929B62DB435A2A32F32D12DF2FC946E4FC66E5D427878DB1B10EEA7E";

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn certificate(hex: &str) -> X509Certificate {
    X509Certificate::parse(&unhex(hex)).unwrap()
}

fn chain(certificates: &[&str]) -> CoseCertificateChain {
    CoseCertificateChain::new(certificates.iter().map(|hex| certificate(hex)).collect()).unwrap()
}

/// Every link of a repeated self-signed certificate is a valid one.
fn repeated(count: usize) -> CoseCertificateChain {
    CoseCertificateChain::new(vec![certificate(METROLOGY_ROOT); count]).unwrap()
}

fn limited(max_certificates: usize) -> ChainValidationOptions {
    ChainValidationOptions {
        max_certificates,
        ..defaults()
    }
}

fn defaults() -> ChainValidationOptions {
    ChainValidationOptions {
        at: Some(UtcTimestamp::from_ymd_hms(2026, 6, 15, 12, 0, 0).unwrap()),
        ..Default::default()
    }
}

#[track_caller]
fn assert_refused(result: &Verification, text: &str) {
    match result {
        Verification::Verified => panic!("verified, but expected: {text}"),
        Verification::NotVerified { reason } => assert!(reason.contains(text), "{reason}"),
    }
}

#[test]
fn accepts_the_limit_and_refuses_one_more() {
    let anchors = [certificate(METROLOGY_ROOT)];
    let path = chain(&[METER, MANUFACTURER_CA]);
    assert!(path.validate(&anchors, &limited(2)).is_verified());
    assert_refused(
        &path.validate(&anchors, &limited(1)),
        "exceeds max_certificates (1)",
    );
    assert_refused(
        &path.validate(&anchors, &limited(0)),
        "exceeds max_certificates (0)",
    );

    // Sixteen pass the default. This path ends at a trusted certificate.
    assert!(repeated(16).validate(&anchors, &defaults()).is_verified());
    assert_refused(
        &repeated(17).validate(&anchors, &defaults()),
        "exceeds max_certificates (16)",
    );
    assert!(repeated(17).validate(&anchors, &limited(17)).is_verified());
}

#[test]
fn checks_links_from_the_trust_anchor_down() {
    // Neither link holds. The reported one is the one checked first.
    let broken = chain(&[METER, METROLOGY_ROOT, EDWARDS_ROOT]);
    assert_refused(
        &broken.validate(&[certificate(EDWARDS_ROOT)], &defaults()),
        "'CN=Metrology Root CA' names issuer",
    );
    // Without an anchor of that name no link is checked at all.
    assert_refused(
        &broken.validate(&[certificate(OTHER_ROOT)], &defaults()),
        "neither a trust anchor nor issued by one",
    );
}

#[test]
fn counts_the_certificates_of_a_message_before_reading_them() {
    let anchors = [certificate(METROLOGY_ROOT)];
    let carrying = CoseHeaders::new(vec![
        (
            int_label(header_label::ALGORITHM),
            CborValue::Int(CoseAlgorithm::Es256.id().into()),
        ),
        (
            int_label(header_label::X5_CHAIN),
            CborValue::Array(vec![CborValue::Bytes(vec![0xff]); 17]),
        ),
    ])
    .unwrap();
    let protected = carrying.to_protected_bytes().unwrap();
    for (protected, unprotected) in [(protected, None), (Vec::new(), Some(carrying))] {
        let message = CoseSign1::new(
            protected,
            unprotected,
            Some(b"content".to_vec()),
            vec![0; 64],
            true,
        )
        .unwrap();
        let reason = |options: &ChainValidationOptions| {
            message
                .verify_with_certificate_chain(&anchors, &VerifyOptions::default(), options)
                .reason()
                .unwrap()
                .to_string()
        };
        assert!(reason(&defaults()).contains("exceeds max_certificates (16)"));
        assert!(reason(&limited(17)).contains("could not be read"));
    }
}

const CONTENT: &[u8] = b"This is the content.";

fn key(curve: CoseCurve, algorithm: CoseAlgorithm, scalar: &str) -> CoseKey {
    let parts = CoseKeyParts {
        algorithm: Some(algorithm),
        ..Default::default()
    };
    CoseKey::from_private_scalar(curve, &unhex(scalar), parts).unwrap()
}

fn meter_key() -> CoseKey {
    key(
        CoseCurve::BrainpoolP256r1,
        CoseAlgorithm::Esb256,
        "08F001BB03BEF4FBD1C59F10B50555CD37D2B53421331DBFA98815A581326FB3",
    )
}

fn edwards_key() -> CoseKey {
    key(
        CoseCurve::Ed25519,
        CoseAlgorithm::Ed25519,
        "4CCD089B28FF96DA9DB6C346EC114E0F5B8A319F35ABA624DA8CF6ED4FB8A6FB",
    )
}

fn signer_anchors() -> Vec<X509Certificate> {
    vec![certificate(METROLOGY_ROOT), certificate(EDWARDS_ROOT)]
}

fn two_signers() -> CoseSign {
    let signed = CoseSign::sign_with_certificate_chain(
        CONTENT,
        &meter_key(),
        &chain(&[METER, MANUFACTURER_CA]),
        &Sign1Options::default(),
    )
    .unwrap()
    .add_signature_with_certificate_chain(
        &edwards_key(),
        &chain(&[EDWARDS_METER]),
        &Sign1Options::default(),
        None,
    )
    .unwrap();
    CoseSign::parse_bytes(&signed.to_bytes().unwrap()).unwrap()
}

/// Verify the first signature: the name of its certified signer, or the reason.
fn first(message: &CoseSign, options: &ChainValidationOptions) -> Result<String, String> {
    signer_of(message, 0, &VerifyOptions::default(), options).map(|c| c.subject.to_string())
}

fn signer_of(
    message: &CoseSign,
    index: usize,
    verify_options: &VerifyOptions<'_>,
    options: &ChainValidationOptions,
) -> Result<X509Certificate, String> {
    let result = message.verify_with_certificate_chain(
        &message.signatures[index],
        &signer_anchors(),
        verify_options,
        options,
    );
    match result.signer() {
        Some(signer) => Ok(signer.clone()),
        None => Err(result.reason().unwrap().to_string()),
    }
}

fn ed25519_headers() -> CoseHeaders {
    CoseHeaders::create(Some(CoseAlgorithm::Ed25519), None)
}

fn with_chain(headers: &CoseHeaders) -> CoseHeaders {
    let value = chain(&[EDWARDS_METER]).to_cbor();
    headers
        .set(int_label(header_label::X5_CHAIN), value)
        .unwrap()
}

fn critical(headers: &CoseHeaders) -> CoseHeaders {
    let labels = CborValue::Array(vec![int_label(header_label::X5_CHAIN)]);
    headers
        .set(int_label(header_label::CRITICAL), labels)
        .unwrap()
}

/// One signature by the Ed25519 meter, with arbitrary headers.
fn custom(
    signer: &CoseHeaders,
    body: &CoseHeaders,
    body_unprotected: Option<CoseHeaders>,
) -> CoseSign {
    let key = edwards_key();
    let protected = signer.to_protected_bytes().unwrap();
    let body = body.to_protected_bytes().unwrap();
    let signed = CoseSign::to_be_signed_bytes(&body, &protected, CONTENT, None).unwrap();
    let material = key.check_signing_key(CoseAlgorithm::Ed25519).unwrap();
    let signature = sign_with(
        CoseAlgorithm::Ed25519,
        key.curve(),
        &signed,
        material.as_borrowed(),
        None,
    )
    .unwrap();
    let signature = CoseSignature::new(protected, None, signature).unwrap();
    CoseSign::new(
        body,
        body_unprotected,
        Some(CONTENT.to_vec()),
        vec![signature],
        true,
    )
    .unwrap()
}

#[test]
fn names_and_counts_the_certified_signers() {
    let certified = |message: &CoseSign| -> Vec<CoseKey> {
        (0..message.signatures.len())
            .map(|i| signer_of(message, i, &VerifyOptions::default(), &defaults()).unwrap())
            .map(|signer| signer.public_key)
            .collect()
    };
    let message = two_signers();
    assert_eq!(
        first(&message, &defaults()).unwrap(),
        certificate(METER).subject.to_string()
    );
    let carried = message.signatures[0].certificate_chain().unwrap().unwrap();
    assert_eq!(carried.certificates().len(), 2);
    assert!(message.signatures[1]
        .protected_header
        .has_int(header_label::X5_CHAIN));
    assert!(message
        .verify_all(&certified(&message), &VerifyOptions::default())
        .is_verified());

    // The same signature twice stays one signer.
    let mut twice = message.clone();
    twice.signatures[0] = twice.signatures[1].clone();
    let keys = certified(&twice);
    assert_eq!(keys.len(), 2);
    assert!(!twice
        .verify_threshold(&keys, 2, &VerifyOptions::default())
        .is_verified());
}

#[test]
fn binds_each_chain_to_the_signature_that_carries_it() {
    let message = two_signers();
    let mut swapped = message.clone();
    swapped.signatures[0].signature = message.signatures[1].signature.clone();
    assert!(first(&swapped, &defaults()).is_err());

    // A valid chain for somebody else's key.
    let borrowed = CoseSign::sign_with_certificate_chain(
        CONTENT,
        &edwards_key(),
        &chain(&[METER, MANUFACTURER_CA]),
        &Sign1Options::default(),
    )
    .unwrap();
    assert!(first(&borrowed, &defaults()).is_err());
    let foreign = message.verify_with_certificate_chain(
        &borrowed.signatures[0],
        &signer_anchors(),
        &VerifyOptions::default(),
        &defaults(),
    );
    assert!(foreign
        .reason()
        .unwrap()
        .contains("not one of the signatures"));
}

#[test]
fn refuses_missing_malformed_untrusted_and_oversized_chains() {
    let bare = CoseSign::sign(CONTENT, &meter_key(), &Sign1Options::default()).unwrap();
    assert_eq!(
        first(&bare, &defaults()).unwrap_err(),
        "This signature of a COSE_Sign message carries no certificate chain!"
    );
    let malformed = ed25519_headers()
        .set(int_label(header_label::X5_CHAIN), CborValue::Null)
        .unwrap();
    let malformed = custom(&malformed, &CoseHeaders::empty(), None);
    assert!(first(&malformed, &defaults()).is_err());
    assert!(malformed.signatures[0].certificate_chain().is_err());

    let message = two_signers();
    assert!(first(&message, &limited(2)).is_ok());
    assert!(first(&message, &limited(1))
        .unwrap_err()
        .contains("exceeds max_certificates (1)"));
    let late = ChainValidationOptions {
        at: Some(UtcTimestamp::from_ymd_hms(2099, 1, 1, 0, 0, 0).unwrap()),
        ..Default::default()
    };
    assert!(first(&message, &late).is_err());
    for anchors in [vec![], vec![certificate(OTHER_ROOT)]] {
        let result = message.verify_with_certificate_chain(
            &message.signatures[0],
            &anchors,
            &VerifyOptions::default(),
            &defaults(),
        );
        assert!(!result.is_verified());
    }
}

#[test]
fn holds_a_thumbprint_to_the_certificate_that_travelled() {
    for (hex, expected) in [(EDWARDS_METER, true), (METER, false)] {
        let thumbprint =
            CoseCertificateHash::from_certificate(&certificate(hex), CoseAlgorithm::Sha256)
                .unwrap();
        let headers = with_chain(&ed25519_headers())
            .set(int_label(header_label::X5_T), thumbprint.to_cbor())
            .unwrap();
        let message = custom(&headers, &CoseHeaders::empty(), None);
        let carried = message.signatures[0].certificate_thumbprint().unwrap();
        assert_eq!(carried, Some(thumbprint));
        assert_eq!(first(&message, &defaults()).is_ok(), expected);
    }
}

#[test]
fn uses_a_chain_and_a_crit_of_the_signature_but_not_of_the_body() {
    let empty = CoseHeaders::empty();
    let in_body = with_chain(&empty);
    let bare = ed25519_headers();
    let chained = with_chain(&bare);
    assert!(first(&custom(&bare, &in_body, None), &defaults()).is_err());
    assert!(first(&custom(&bare, &empty, Some(in_body.clone())), &defaults()).is_err());

    let demanding = custom(&critical(&chained), &empty, None);
    assert!(first(&demanding, &defaults()).is_ok());
    let key = certificate(EDWARDS_METER).public_key;
    assert!(!demanding
        .verify(&demanding.signatures[0], &key, &VerifyOptions::default())
        .is_verified());

    let demanding_body = custom(&chained, &critical(&in_body), None);
    assert!(first(&demanding_body, &defaults()).is_err());
}

#[test]
fn passes_detached_payloads_and_external_data_through() {
    let options = Sign1Options {
        detach_payload: true,
        external_aad: Some(b"aad"),
        ..Default::default()
    };
    let path = chain(&[METER, MANUFACTURER_CA]);
    let detached =
        CoseSign::sign_with_certificate_chain(CONTENT, &meter_key(), &path, &options).unwrap();
    for (detached_payload, external_aad, expected) in [
        (Some(CONTENT), Some(&b"aad"[..]), true),
        (Some(CONTENT), None, false),
        (None, Some(&b"aad"[..]), false),
    ] {
        let options = VerifyOptions {
            detached_payload,
            external_aad,
            ..Default::default()
        };
        let result = signer_of(&detached, 0, &options, &defaults());
        assert_eq!(result.is_ok(), expected);
    }
}

#[test]
fn can_require_a_protected_certificate() {
    let empty = CoseHeaders::empty();
    let bare = ed25519_headers();
    let chained = with_chain(&bare);
    let in_unprotected = with_chain(&empty);
    let print = |headers: &CoseHeaders| {
        let leaf = certificate(EDWARDS_METER);
        let hash = CoseCertificateHash::from_certificate(&leaf, CoseAlgorithm::Sha256).unwrap();
        headers
            .set(int_label(header_label::X5_T), hash.to_cbor())
            .unwrap()
    };
    let both = print(&in_unprotected);
    for (signer, unprotected, body, expected) in [
        (&chained, &empty, &empty, true),
        (&print(&bare), &in_unprotected, &empty, true),
        (&bare, &in_unprotected, &empty, false),
        (&bare, &both, &empty, false),
        (&bare, &in_unprotected, &print(&empty), false),
    ] {
        let mut many = custom(signer, body, None);
        many.signatures[0].unprotected_header = unprotected.clone();
        let one = CoseSign1::sign_with_headers(
            CONTENT,
            &edwards_key(),
            signer,
            Some(unprotected),
            &Sign1Options::default(),
            None,
        )
        .unwrap();
        for required in [false, true] {
            let options = ChainValidationOptions {
                require_protected_certificate: required,
                ..defaults()
            };
            let verify = VerifyOptions::default();
            let anchors = signer_anchors();
            for (what, result) in [
                (
                    "This COSE_Sign1 message",
                    one.verify_with_certificate_chain(&anchors, &verify, &options),
                ),
                (
                    "This signature of a COSE_Sign message",
                    many.verify_with_certificate_chain(
                        &many.signatures[0],
                        &anchors,
                        &verify,
                        &options,
                    ),
                ),
            ] {
                assert_eq!(result.is_verified(), expected || !required);
                if let Some(reason) = result.reason() {
                    assert_eq!(
                        reason,
                        format!("{what} does not protect its end-entity certificate: neither \"x5chain\" nor \"x5t\" is in its protected header [RFC 9360, Section 2]!")
                    );
                }
            }
        }
    }
}

#[test]
fn refuses_key_usage_with_trailing_zero_bits() {
    let base = unhex(EDWARDS_METER);
    let needle = unhex("A320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780");
    let pos = base
        .windows(needle.len())
        .position(|w| w == needle.as_slice())
        .expect("keyUsage extension needle not found");

    let with_key_usage = |bit_string_hex: &str| -> Vec<u8> {
        let replacement = unhex(bit_string_hex);
        let delta = replacement.len() as isize - 4;
        let ext_block = unhex(&format!(
            "A3{:02X}30{:02X}300C0603551D130101FF0402300030{:02X}0603551D0F0101FF04{:02X}{bit_string_hex}",
            (0x20isize + delta) as u8,
            (0x1Eisize + delta) as u8,
            (0x0Eisize + delta) as u8,
            (0x04isize + delta) as u8,
        ));
        let mut out = Vec::with_capacity((base.len() as isize + delta) as usize);
        out.extend_from_slice(&base[..pos]);
        out.extend_from_slice(&ext_block);
        out.extend_from_slice(&base[pos + needle.len()..]);

        let outer_len = ((((out[2] as usize) << 8) | (out[3] as usize)) as isize + delta) as usize;
        out[2] = ((outer_len >> 8) & 0xFF) as u8;
        out[3] = (outer_len & 0xFF) as u8;
        out[6] = ((out[6] as isize + delta) & 0xFF) as u8;
        out
    };

    for valid in ["03020780", "03020284", "0303078080", "030100"] {
        assert!(
            X509Certificate::parse(&with_key_usage(valid)).is_ok(),
            "expected valid keyUsage {valid} to parse"
        );
    }

    for bad in [
        "03020680",
        "03020080",
        "0303008000",
        "0303078000",
        "03020700",
        "03020000",
    ] {
        let err = X509Certificate::parse(&with_key_usage(bad))
            .expect_err(&format!("expected keyUsage {bad} to be refused"));
        assert!(
            err.to_string().contains("trailing zero bits"),
            "unexpected error for {bad}: {err}"
        );
    }
}
