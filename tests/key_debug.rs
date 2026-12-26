//! `Debug` must never print secret key material.

use metrological_cbor::cbor::CborValue;
use vanaheimr_cose::{
    rsa::{RsaOtherPrime, RsaPrivateKey},
    CoseAlgorithm, CoseCurve, CoseKey, CoseKeyParts,
};

/// The bytes as `{:?}` and `{:#?}` print them, without white space.
fn needle(value: &[u8]) -> String {
    let items: Vec<String> = value.iter().map(u8::to_string).collect();
    items.join(",")
}

/// Both `Debug` forms, without white space.
fn printed(value: &impl std::fmt::Debug) -> [String; 2] {
    [format!("{value:?}"), format!("{value:#?}")]
        .map(|text| text.chars().filter(|c| !c.is_whitespace()).collect())
}

fn assert_hidden(value: &impl std::fmt::Debug, secrets: &[&[u8]]) {
    for text in printed(value) {
        for secret in secrets {
            assert!(!text.contains(&needle(secret)), "a secret is in {text}");
        }
    }
}

fn assert_shown(value: &impl std::fmt::Debug, public: &[&[u8]]) {
    for text in printed(value) {
        for item in public {
            assert!(
                text.contains(&needle(item)),
                "a public value is not in {text}"
            );
        }
    }
}

#[test]
fn private_keys_of_every_type_hide_their_secret() {
    let secret = [0x5A_u8; 32];
    let parts = CoseKeyParts::default;

    let ec2 = CoseKey::from_private_scalar(CoseCurve::P256, &secret, parts()).unwrap();
    assert_hidden(&ec2, &[&secret]);
    assert_shown(&ec2, &[ec2.x.as_ref().unwrap(), ec2.y.as_ref().unwrap()]);

    let okp = CoseKey::from_okp_private_key(CoseCurve::Ed25519, &secret, parts()).unwrap();
    assert_hidden(&okp, &[&secret]);
    assert_shown(&okp, &[okp.x.as_ref().unwrap()]);

    let akp = CoseKey::from_akp_seed(CoseAlgorithm::MlDsa44, &secret, parts()).unwrap();
    assert_hidden(&akp, &[&secret]);
    assert_shown(&akp, &[akp.pub_key.as_ref().unwrap()]);

    let symmetric = CoseKey::from_symmetric_key(&secret, parts()).unwrap();
    assert_hidden(&symmetric, &[&secret]);
    assert!(format!("{symmetric:?}").contains("k: Some(<redacted>)"));
}

#[test]
fn every_secret_field_and_every_unknown_parameter_is_redacted() {
    let filled = |byte: u8| Some(vec![byte; 8]);
    let mut key = CoseKey::from_symmetric_key(&[1; 8], CoseKeyParts::default()).unwrap();
    key.d = filled(2);
    key.priv_key = filled(3);
    key.p = filled(4);
    key.q = filled(5);
    key.dp = filled(6);
    key.dq = filled(7);
    key.q_inv = filled(8);
    key.other = Some(CborValue::Bytes(vec![9; 8]));
    key.additional = vec![(
        CborValue::Text("vendorSecret".into()),
        CborValue::Bytes(vec![10; 8]),
    )];
    key.n = filled(20);
    key.e = filled(21);

    let secrets: Vec<Vec<u8>> = (1..=10).map(|byte| vec![byte; 8]).collect();
    let secrets: Vec<&[u8]> = secrets.iter().map(Vec::as_slice).collect();
    assert_hidden(&key, &secrets);
    assert_shown(&key, &[&[20; 8], &[21; 8]]);

    let text = format!("{key:?}");
    assert_eq!(text.matches("<redacted>").count(), 10);
    assert!(text.contains("vendorSecret"));
}

#[test]
fn rsa_private_keys_show_only_the_public_part() {
    let other = RsaOtherPrime {
        r: vec![1; 8],
        d: vec![2; 8],
        t: vec![3; 8],
    };
    let key = RsaPrivateKey {
        n: vec![20; 8],
        e: vec![21; 8],
        d: vec![4; 8],
        p: vec![5; 8],
        q: vec![6; 8],
        dp: vec![7; 8],
        dq: vec![8; 8],
        q_inv: vec![9; 8],
        other: vec![other.clone()],
    };
    let secrets: Vec<Vec<u8>> = (1..=9).map(|byte| vec![byte; 8]).collect();
    let secrets: Vec<&[u8]> = secrets.iter().map(Vec::as_slice).collect();
    assert_hidden(&other, &secrets);
    assert_hidden(&key, &secrets);
    assert_shown(&key, &[&[20; 8], &[21; 8]]);
}
