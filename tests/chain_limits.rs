/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! The work an untrusted certificate chain may cause, and the order of its checks.

use metrological_cbor::cbor::CborValue;
use vanaheimr_cose::{
    header_label, int_label, ChainValidationOptions, CoseAlgorithm, CoseCertificateChain,
    CoseHeaders, CoseSign1, UtcTimestamp, Verification, VerifyOptions, X509Certificate,
};

// From the certificate corpus shared with COSE.TS.
const METROLOGY_ROOT: &str = "3082014A3081F1A003020102020203E8300A06082A8648CE3D040302301C311A301806035504030C114D6574726F6C6F677920526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A301C311A301806035504030C114D6574726F6C6F677920526F6F742043413059301306072A8648CE3D020106082A8648CE3D03010703420004A6F1465CB69471E09403B5B759B2D48BB53E90A409008F8FA7A7B3BE6241B8B1C269B21195D2F33F8F5C98E5549F1E7F7617C89A214A15284D68C01A375AE73CA3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D040302034800304502200E9CE0CDBB01E4AC9A003E7142BA82BF78CEED0FBFDF49C1A156AE8F3DA1753C022100AC5D748DC29E9B533F738A874D0BB60C97B0B338FB99F78F7E8DB27463F22519";
const MANUFACTURER_CA: &str = "308201503081F6A003020102020203E9300A06082A8648CE3D040302301C311A301806035504030C114D6574726F6C6F677920526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A3020311E301C06035504030C154D65746572204D616E756661637475726572204341305A301406072A8648CE3D020106092B24030302080101070342000468FC1C5F78C52A1935DA8BB36DB491FF257F4CCA26F06BD1DF7E86CBE25D03C97BB809ACAD2649851074A04791F277BDD7106A0EF87E453AB1A630E866C2B6C8A3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D0403020349003046022100C1F3D9B2C21CB5232F872EE344B80F55F3276A25AA11CA882EF30AAFF76E1B3202210080F46A35F36ED83BC75A3CEA954C2E7B607C865F8458582FD182A619E135E831";
const METER: &str = "3082014E3081F6A003020102020203EA300A06082A8648CE3D0403023020311E301C06035504030C154D65746572204D616E756661637475726572204341301E170D3234303130313030303030305A170D3334303130313030303030305A301F311D301B06035504030C144D65746572203149534130303030303030303432305A301406072A8648CE3D020106092B240303020801010703420004A734FB1962C381113C746BDDBCBC774801E3B73FA7F73479615D290E91E488898A188C8261A560197B37C73044E3009BA1DAED226C324A35FEE76AA144740678A320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780300A06082A8648CE3D040302034700304402207C4635DC69AA855FC801CAC839C037A7AAD659C144B7F3384DFC0DD5A22766BC02206D449AF87697E243E3B9A4560B864C161DBF74D02B56C7921F217E1E97339A2E";
const EDWARDS_ROOT: &str = "308201063081B9A003020102020203F1300506032B6570301A3118301606035504030C0F4564776172647320526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A301A3118301606035504030C0F4564776172647320526F6F74204341302A300506032B6570032100D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511AA3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300506032B657003410002DC91D1C60B9B2CF2B41924AB3352AB4435D4A857B3563B4FEFA7B6C0DACEE9A7C99A0E84CA1F221DC3B9A4ABDD44670B4EDB2A678A6D12AC904409C3834200";
const OTHER_ROOT: &str = "308201423081E9A003020102020203F5300A06082A8648CE3D04030230183116301406035504030C0D4F7468657220526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A30183116301406035504030C0D4F7468657220526F6F742043413059301306072A8648CE3D020106082A8648CE3D03010703420004160B0615159EBBDF7FD4B1194D42B2986C6B2CCCAD799521B8B326292B6419B393A20E124AD2A56ECEA74F8DAE84D8D91D0F5AC4A33F221226D1681CD12552CAA3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D0403020348003045022100ACC65854302BA507FC6CC563F8C5C259323297A34649C6A89EE01287C3F4921E022000AA1DF7929B62DB435A2A32F32D12DF2FC946E4FC66E5D427878DB1B10EEA7E";

fn certificate(hex: &str) -> X509Certificate {
    let der: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    X509Certificate::parse(&der).unwrap()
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
