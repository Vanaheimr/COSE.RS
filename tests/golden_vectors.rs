/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! Standalone golden-vector tests for Vanaheimr COSE (Rust):
//! - RFC 9052 Appendix C.2.1 (`COSE_Sign1`, tagged/untagged/detached/external AAD)
//! - RFC 9052 Appendix C.1.1 & C.1.2 (`COSE_Sign` 1 & 2 signers, leading-zero P-521 key)
//! - RFC 6979 Appendix A.2.5 (exact deterministic ECDSA `r` and `s` bytes)
//! - RFC 9338 Appendix A.2.1 (v2 countersignature structure, verification, tamper detection)
//! - RFC 8230 / RFC 8812 / RFC 9679 (two-prime & three-prime RSA + thumbprint invariance)
//! - RFC 9964 & RFC 10073 (ML-DSA-44/65/87 & ML-DSA-44-Ed25519 deterministic roundtrips)
//! - RFC 5280 / RFC 9360 (strict DER X.509 certificate chains, expiry, non-CA rejection)

use metrological_cbor::cbor::CborValue;
use vanaheimr_cose::algorithm::{sign_with, SigningMaterial};
use vanaheimr_cose::cbor_bridge::{decode_lenient, CoseParseLimits};
use vanaheimr_cose::hash::DigestAlgorithm;
use vanaheimr_cose::{
    int_label, ChainValidationOptions, CoseAlgorithm, CoseCertificateChain, CoseCertificateHash,
    CoseCurve, CoseHeaders, CoseKey, CoseKeyParts, CoseSign, CoseSign1, CoseSignature,
    RsaOtherPrime, RsaPrivateKey, Sign1Options, UtcTimestamp, VerifyOptions, X509Certificate,
};

fn unhex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(clean.len().is_multiple_of(2), "odd hex length");
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02X}"));
    }
    out
}

const CONTENT: &[u8] = b"This is the content.";

// RFC 9052 example P-256 key ("11")
const KEY_11_D: &str = "57C92077664146E876760C9520D054AA93C3AFB04E306705DB6090308507B4D3";
const KEY_11_X: &str = "BAC5B11CAD8F99F9C72B05CF4B9E26D244DC189F745228255A219A86D6A09EFF";
const KEY_11_Y: &str = "20138BF82DC1B6D562BE0FA54AB7804A3A64B6D72CCFED6B6FB6ED28BBFC117E";

// RFC 9052 example P-521 key ("bilbo.baggins@hobbiton.example") — leading 0x00 in both d and x!
const KEY_BILBO_D: &str =
    "00085138DDABF5CA975F5860F91A08E91D6D5F9A76AD4018766A476680B55CD339E8AB6C72B5FACDB2A2A50AC25BD086647DD3E2E6E99E84CA2C3609FDF177FEB26D";
const KEY_BILBO_X: &str =
    "0072992CB3AC08ECF3E5C63DEDEC0D51A8C1F79EF2F82F94F3C737BF5DE7986671EAC625FE8257BBD0394644CAAA3AAF8F27A4585FBBCAD0F2457620085E5C8F42AD";
const KEY_BILBO_Y: &str =
    "01DCA6947BCE88BC5790485AC97427342BC35F887D86D65A089377E247E60BAA55E4E8501E2ADA5724AC51D6909008033EBC10AC999B9D7F5CC2519F3FE1EA1D9475";

fn key_11() -> CoseKey {
    CoseKey::from_private_scalar(
        CoseCurve::P256,
        &unhex(KEY_11_D),
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Es256),
            key_identifier: Some(b"11".to_vec()),
            ..Default::default()
        },
    )
    .unwrap()
}

fn key_bilbo() -> CoseKey {
    CoseKey::from_private_scalar(
        CoseCurve::P521,
        &unhex(KEY_BILBO_D),
        CoseKeyParts {
            algorithm: Some(CoseAlgorithm::Es512),
            key_identifier: Some(b"bilbo.baggins@hobbiton.example".to_vec()),
            ..Default::default()
        },
    )
    .unwrap()
}

#[test]
fn rfc9052_example_keys_derive_exact_coordinates_and_preserve_leading_zeros() {
    let k11 = key_11();
    assert_eq!(hex_upper(k11.x.as_deref().unwrap()), KEY_11_X);
    assert_eq!(hex_upper(k11.y.as_deref().unwrap()), KEY_11_Y);

    let bilbo = key_bilbo();
    assert_eq!(bilbo.d.as_deref().unwrap().len(), 66);
    assert_eq!(bilbo.x.as_deref().unwrap().len(), 66);
    assert_eq!(bilbo.d.as_deref().unwrap()[0], 0x00);
    assert_eq!(bilbo.x.as_deref().unwrap()[0], 0x00);
    assert_eq!(hex_upper(bilbo.x.as_deref().unwrap()), KEY_BILBO_X);
    assert_eq!(hex_upper(bilbo.y.as_deref().unwrap()), KEY_BILBO_Y);
}

#[test]
fn rfc9052_appendix_c21_sign1_tagged_untagged_detached_and_aad() {
    const C21_MESSAGE: &str = "D28443A10126A10442313154546869732069732074686520636F6E74656E742E\
        58408EB33E4CA31D1C465AB05AAC34CC6B23D58FEF5C083106C4D25A91AEF0B0117E\
        2AF9A291AA32E14AB834DC56ED2A223444547E01F11D3B0916E5A4C345CACB36";
    const C21_TBS: &str =
        "846A5369676E61747572653143A101264054546869732069732074686520636F6E74656E742E";
    const C21_UNTAGGED: &str = "8443A10126A10442313154546869732069732074686520636F6E74656E742E\
        58408EB33E4CA31D1C465AB05AAC34CC6B23D58FEF5C083106C4D25A91AEF0B0117E\
        2AF9A291AA32E14AB834DC56ED2A223444547E01F11D3B0916E5A4C345CACB36";
    const AAD_MESSAGE: &str = "D28443A10126A10442313154546869732069732074686520636F6E74656E742E\
        584010729CD711CB3813D8D8E944A8DA7111E7B258C9BDCA6135F7AE1ADBEE950989\
        1267837E1E33BD36C150326AE62755C6BD8E540C3E8F92D7D225E8DB72B8820B";
    const AAD_TBS: &str =
        "846A5369676E61747572653143A101264C11AA22BB33CC44DD5500669954546869732069732074686520636F6E74656E742E";

    let pub11 = key_11().public_key().unwrap();

    // Tagged C.2.1
    let msg = CoseSign1::parse_bytes(&unhex(C21_MESSAGE)).unwrap();
    assert!(msg.is_tagged);
    assert_eq!(msg.algorithm(), Some(CoseAlgorithm::Es256));
    assert_eq!(msg.key_identifier(), Some(b"11".as_slice()));
    assert_eq!(msg.payload.as_deref(), Some(CONTENT));
    assert_eq!(hex_upper(&msg.to_be_signed(None, None).unwrap()), C21_TBS);
    assert!(msg.verify(&pub11, &VerifyOptions::default()).is_verified());
    assert_eq!(hex_upper(&msg.to_bytes().unwrap()), C21_MESSAGE);

    // Untagged C.2.1
    let untagged = CoseSign1::parse_bytes(&unhex(C21_UNTAGGED)).unwrap();
    assert!(!untagged.is_tagged);
    assert_eq!(untagged.signature, msg.signature);
    assert!(untagged
        .verify(&pub11, &VerifyOptions::default())
        .is_verified());
    assert_eq!(hex_upper(&untagged.to_bytes().unwrap()), C21_UNTAGGED);

    // Detached payload
    let detached = msg.detach().unwrap();
    assert!(detached.is_detached());
    assert!(detached
        .verify(
            &pub11,
            &VerifyOptions {
                detached_payload: Some(CONTENT),
                ..Default::default()
            }
        )
        .is_verified());
    assert!(!detached
        .verify(&pub11, &VerifyOptions::default())
        .is_verified());

    // External AAD
    let aad = unhex("11AA22BB33CC44DD55006699");
    let aad_msg = CoseSign1::parse_bytes(&unhex(AAD_MESSAGE)).unwrap();
    assert_eq!(
        hex_upper(&aad_msg.to_be_signed(Some(&aad), None).unwrap()),
        AAD_TBS
    );
    assert!(aad_msg
        .verify(
            &pub11,
            &VerifyOptions {
                external_aad: Some(&aad),
                ..Default::default()
            }
        )
        .is_verified());
    assert!(!aad_msg
        .verify(&pub11, &VerifyOptions::default())
        .is_verified());
}

#[test]
fn rfc9052_appendix_c11_and_c12_cose_sign_multi_signer() {
    const ONE_SIGNER: &str = "D8628440A054546869732069732074686520636F6E74656E742E\
        818343A10126A1044231315840E2AEAFD40D69D19DFE6E52077C5D7FF4E408282CBEFB5D06CBF414AF2E19D982\
        AC45AC98B8544C908B4507DE1E90B717C3D34816FE926A2B98F53AFD2FA0F30A";
    const TWO_SIGNERS: &str = "D8628440A054546869732069732074686520636F6E74656E742E\
        828343A10126A1044231315840E2AEAFD40D69D19DFE6E52077C5D7FF4E408282CBEFB5D06CBF414AF2E19D982\
        AC45AC98B8544C908B4507DE1E90B717C3D34816FE926A2B98F53AFD2FA0F30A\
        8344A1013823A104581E62696C626F2E62616767696E7340686F626269746F6E2E6578616D706C65\
        588400A2D28A7C2BDB1587877420F65ADF7D0B9A06635DD1DE64BB62974C863F0B160\
        DD2163734034E6AC003B01E8705524C5C4CA479A952F0247EE8CB0B4FB7397BA08D00\
        9E0C8BF482270CC5771AA143966E5A469A09F613488030C5B07EC6D722E3835ADB5B2\
        D8C44E95FFB13877DD2582866883535DE3BB03D01753F83AB87BB4F7A0297";

    let pub11 = key_11().public_key().unwrap();
    let pub_bilbo = key_bilbo().public_key().unwrap();

    let one = CoseSign::parse_bytes(&unhex(ONE_SIGNER)).unwrap();
    assert_eq!(one.signatures.len(), 1);
    assert!(one.verify_any(&pub11, &VerifyOptions::default()).is_some());
    assert_eq!(hex_upper(&one.to_bytes().unwrap()), ONE_SIGNER);

    let two = CoseSign::parse_bytes(&unhex(TWO_SIGNERS)).unwrap();
    assert_eq!(two.signatures.len(), 2);
    assert!(two
        .verify_all(
            &[pub11.clone(), pub_bilbo.clone()],
            &VerifyOptions::default()
        )
        .is_verified());
    assert!(two
        .verify_threshold(
            &[pub11.clone(), pub_bilbo.clone()],
            2,
            &VerifyOptions::default()
        )
        .is_verified());
    assert!(!two
        .verify_threshold(std::slice::from_ref(&pub11), 2, &VerifyOptions::default())
        .is_verified());
    assert_eq!(hex_upper(&two.to_bytes().unwrap()), TWO_SIGNERS);
}

#[test]
fn rfc6979_appendix_a25_deterministic_ecdsa_p256_vectors() {
    let priv_key = unhex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");

    let vectors = [
        (
            b"sample".as_slice(),
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
        ),
        (
            b"test".as_slice(),
            "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
            "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
        ),
    ];

    for (msg, expected_r, expected_s) in vectors {
        let sig = sign_with(
            CoseAlgorithm::Es256,
            Some(CoseCurve::P256),
            msg,
            SigningMaterial::Bytes(&priv_key),
            None,
        )
        .unwrap();
        assert_eq!(sig.len(), 64);
        assert_eq!(hex_upper(&sig[..32]), expected_r);
        assert_eq!(hex_upper(&sig[32..]), expected_s);
    }
}

#[test]
fn rfc9338_appendix_a21_countersignature_v2_and_body_signature_binding() {
    let body_protected = unhex("A201260300");
    let cs_protected = unhex("A1013823");
    let body_sig = unhex(
        "BB587D6B15F47BFD54D2CBFCECEF75451E92B08A514BD439FA3AA65C6AC92DF0\
         D7328C4A47529B32ADD3DD1B4E940071C021E9A8F2641F1D8E3B053DDD65AE52",
    );
    let cs_sig = unhex(
        "01B1291B0E60A79C459A4A9184A0D393E034B34AF069A1CCA34F5A913AFFFF69\
         8002295FA9F8FCBFB6FDFF59132FC0C406E98754A98F1FBFE81C03095F481856\
         BC470170227206FA5BEE3C0431C56A66824E7AAF692985952E31271434B2BA2E\
         47A335C658B5E995AEB5D63CF2D0CED367D3E4CC8FFFD53B70D115BAA9E86961\
         FBD1A5CF",
    );

    let cs = CoseSignature::new(cs_protected, None, cs_sig).unwrap();
    let unprotected = CoseHeaders::empty()
        .set(int_label(11), cs.to_cbor())
        .unwrap();
    let msg = CoseSign1::new(
        body_protected.clone(),
        Some(unprotected.clone()),
        Some(CONTENT.to_vec()),
        body_sig.clone(),
        true,
    )
    .unwrap();

    let countersigs = msg.countersignatures().unwrap();
    assert_eq!(countersigs.len(), 1);
    assert_eq!(countersigs[0].algorithm(), Some(CoseAlgorithm::Es512));

    // Verify 6-element CounterSignatureV2 structure
    let tbs_cs = msg
        .to_be_countersigned(&countersigs[0], None, None)
        .unwrap();
    let CborValue::Array(items) = decode_lenient(&tbs_cs, &CoseParseLimits::default()).unwrap()
    else {
        panic!("expected CBOR array");
    };
    assert_eq!(items.len(), 6);
    assert_eq!(items[0], CborValue::Text("CounterSignatureV2".into()));
    assert_eq!(
        items[5],
        CborValue::Array(vec![CborValue::Bytes(body_sig.clone())])
    );

    let k11 = key_11();
    let pub11 = k11.public_key().unwrap();
    let pub_bilbo = key_bilbo().public_key().unwrap();

    assert!(msg.verify(&pub11, &VerifyOptions::default()).is_verified());
    assert!(msg
        .verify_countersignature(&countersigs[0], &pub_bilbo, &VerifyOptions::default())
        .is_verified());
    // Cross-key swaps fail
    assert!(!msg
        .verify(&pub_bilbo, &VerifyOptions::default())
        .is_verified());
    assert!(!msg
        .verify_countersignature(&countersigs[0], &pub11, &VerifyOptions::default())
        .is_verified());

    // Replacing the body signature with another valid signature over the same payload
    // invalidates the RFC 9338 v2 countersignature!
    let alt_sig = sign_with(
        CoseAlgorithm::Es256,
        Some(CoseCurve::P256),
        &CoseSign1::to_be_signed_bytes(&body_protected, CONTENT, None).unwrap(),
        SigningMaterial::Bytes(k11.d.as_deref().unwrap()),
        None,
    )
    .unwrap();
    assert_ne!(alt_sig, body_sig);
    let resigned = CoseSign1::new(
        body_protected,
        Some(unprotected),
        Some(CONTENT.to_vec()),
        alt_sig,
        true,
    )
    .unwrap();
    assert!(resigned
        .verify(&pub11, &VerifyOptions::default())
        .is_verified());
    let resigned_cs = resigned.countersignatures().unwrap();
    assert!(!resigned
        .verify_countersignature(&resigned_cs[0], &pub_bilbo, &VerifyOptions::default())
        .is_verified());
}

#[test]
fn rfc8230_and_rfc8812_two_prime_and_three_prime_rsa_plus_thumbprint() {
    let rsa3 = RsaPrivateKey {
        n: unhex("BCB36284D8B8480ECD5173C3A45C735FEAC58571FADA993CA377A1E0819304B82DAFE070FD80803B4090422958205E01384EE6F7A24FD4FB9B914E8157BF28874D29B755E5E179BF7576B27DD8BB184BD1F5519D18FA98CCCB53F782A378273280B5DF3EBB5EF18D10F1C55CB5EF77ACCBD4674DBDF67B2AB49A406B31021E52532A5C3EB4FDAC93EA122B3145933195C33F87F94D313D6CFD65E102A54BB5F111E208FABAF4A2B4BF11A5B9357495EF423B38718C0EFD59E1E4ADC3450C4E3C406EF4AA78CE935A98C4AECDF27AED1F3971CED402A26481300D9562F4E14264770D9BE4D1652EE4D046DD51658B61747C23406E02CA752D8683C5C75EEBA903"),
        e: unhex("010001"),
        d: unhex("3CA58EA95199D096E9481F63A6848C142CB934CD5029478CA4A10366CB5E3BEB11CBEFDF80A9F70C941089230E8EC087B5D82E0532A663B645E66A8BC96EC790CCACF69E65D694B18308160FBA434F68B6DF184EDC20F483812F7D86F6E25DF7758ED38495C543AF5193303FE02FD5059A0FF034F68C6FFAD9D93D56A56C96AD1B6DB544206E3BEFC36B248029B25A2492525BE2809B98D360E55619B490443038CC5CF9ADEE12357AA9B5465331862A363317E8B2B56CECF239AD5E76E56FEBE1A285E53C06C9C1AB5988538734E23CD44F240F5B1AB2BFEB17E31B0FEAD63F4D2445FF22C0DD19C177777E724629507F2262E66204C4A93691778A7E330421"),
        p: unhex("079AA5EA2806BF86F41F00AFDD13CD547AD64B3E9BC86E7DE108D7D7F4B5015749E145FC5AAAAD00CBD140083154B1C9F7B561E6D8B07C34E156EC7CCFDBECE64ABAF76834221D80CB905CFB1A9701379A45244A7FF5"),
        q: unhex("077E3CB613734832ADD09A392A27135A76C45C99095F25C578D1EC42D84B6CEFAD7A96975BAE84D04291809BB828D99803BE4634E40BE655D13C123103326F88D491FF2EB28786ECC31386DB793EA981EE0F78EFF0AD"),
        dp: unhex("0294A7AE7A7B1FD14B54A2450D40C534E0A38DD1E7C8F446E072C1DE56FC7F42029EE3C3AB79B55149DAF062576BA913247078938203138456DDCB50E8B2790A075EC0CCAAB4D1527EC3B5EABAB1790647E32357ED69"),
        dq: unhex("0200377DF71BA57FC2E21D0C7EB1087DF390E39909E39A566CB8C179E7FFDC0AF42BF3E25EDCEF221D64750F1FD1E8A8AAF738100F850DF0847AA1F0EC859F3ACE685DD7BE5C6A2EF6B8541E6EF5C895A55804572DD1"),
        q_inv: unhex("0531B5EA58EBCEFD727D60B34FB58442E5E3AB2813ACE337AAA42AC769A9294FCAA6F4A1D6BB413D2C405ABA36E5BF05F6EB5CA775BEFD3917CA6C6AFEDB59DA29A9EC3F4DD6DB5633441465CF01654C66DF2E5297E6"),
        other: vec![RsaOtherPrime {
            r: unhex("034FD1F20CBE22ED6B924FF7C1C9E82402974866447E3FE1AC70CCD2F81CDA5D23DA0CC1C8B50407CFB6F0AD3F9C35B3F459FB8CE68CB6025BBD758E4F032154FCF1DC218A12E267C326D4CBE701ED76C27C05AC6253"),
            d: unhex("013040F8AB6804A2CD6AE975D13EC3274122C761A40CE6A1F73F57D21226509B0245BB3443F1EA2B5F789870A4164C13738A6342D26E06D75BD2E700160CDA86646BEB82C1C93B24DF9CECDAEBE0FE36135F6CADCB6F"),
            t: unhex("E792A46FF2BC4C7C0CA3F0516FE2201094C6DEFB78E91B7007C64F45D48D3328172E1AE52C658A801A89B8AD535922EEF2875D149B98CF0F6F5C11E42284F8F9E9BB76A870BA39D963229CE9189D9958CCDDFF3998"),
        }],
    };

    for alg in [CoseAlgorithm::Rs256, CoseAlgorithm::Ps256] {
        let key = CoseKey::from_rsa_private_key(
            &rsa3,
            CoseKeyParts {
                algorithm: Some(alg),
                key_identifier: Some(b"RSA2048/3".to_vec()),
                ..Default::default()
            },
        )
        .unwrap();
        let pub_key = key.public_key().unwrap();

        // RFC 9679 thumbprint depends only on (kty, n, e), never on private or other primes
        assert_eq!(
            key.thumbprint(DigestAlgorithm::Sha256).unwrap(),
            pub_key.thumbprint(DigestAlgorithm::Sha256).unwrap()
        );

        let signed = CoseSign1::sign(CONTENT, &key, &Sign1Options::default()).unwrap();
        assert_eq!(signed.signature.len(), 256);
        let parsed = CoseSign1::parse_bytes(&signed.to_bytes().unwrap()).unwrap();
        assert!(parsed
            .verify(&pub_key, &VerifyOptions::default())
            .is_verified());
    }
}

#[test]
fn rfc9964_and_rfc10073_pqc_and_composite_deterministic_roundtrip() {
    let seed = unhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    for (alg, expected_sig_len) in [
        (CoseAlgorithm::MlDsa44, 2420usize),
        (CoseAlgorithm::MlDsa65, 3309usize),
        (CoseAlgorithm::MlDsa87, 4627usize),
    ] {
        let key = CoseKey::from_akp_seed(alg, &seed, CoseKeyParts::default()).unwrap();
        let s1 = CoseSign1::sign(CONTENT, &key, &Sign1Options::default()).unwrap();
        let s2 = CoseSign1::sign(CONTENT, &key, &Sign1Options::default()).unwrap();
        assert_eq!(s1.signature.len(), expected_sig_len);
        assert_eq!(s1.to_bytes().unwrap(), s2.to_bytes().unwrap());
        assert!(s1
            .verify(&key.public_key().unwrap(), &VerifyOptions::default())
            .is_verified());
    }

    let comp_seed = unhex(
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F\
         9D61B19DEFFD5A60BA844AF492EC2CC44449C5697B326919703BAC031CAE7F60",
    );
    let comp_key = CoseKey::from_akp_seed(
        CoseAlgorithm::MlDsa44Ed25519,
        &comp_seed,
        CoseKeyParts::default(),
    )
    .unwrap();
    let cs1 = CoseSign1::sign(CONTENT, &comp_key, &Sign1Options::default()).unwrap();
    let cs2 = CoseSign1::sign(CONTENT, &comp_key, &Sign1Options::default()).unwrap();
    assert_eq!(cs1.signature.len(), 2484);
    assert_eq!(cs1.to_bytes().unwrap(), cs2.to_bytes().unwrap());
    assert!(cs1
        .verify(&comp_key.public_key().unwrap(), &VerifyOptions::default())
        .is_verified());
}

#[test]
fn x509_chain_validation_expiry_and_non_ca_rejection() {
    // Real deterministic DER certificates from the metrology X.509 corpus
    const METROLOGY_ROOT: &str = "3082014A3081F1A003020102020203E8300A06082A8648CE3D040302301C311A301806035504030C114D6574726F6C6F677920526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A301C311A301806035504030C114D6574726F6C6F677920526F6F742043413059301306072A8648CE3D020106082A8648CE3D03010703420004A6F1465CB69471E09403B5B759B2D48BB53E90A409008F8FA7A7B3BE6241B8B1C269B21195D2F33F8F5C98E5549F1E7F7617C89A214A15284D68C01A375AE73CA3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D040302034800304502200E9CE0CDBB01E4AC9A003E7142BA82BF78CEED0FBFDF49C1A156AE8F3DA1753C022100AC5D748DC29E9B533F738A874D0BB60C97B0B338FB99F78F7E8DB27463F22519";
    const MANUFACTURER_CA: &str = "308201503081F6A003020102020203E9300A06082A8648CE3D040302301C311A301806035504030C114D6574726F6C6F677920526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A3020311E301C06035504030C154D65746572204D616E756661637475726572204341305A301406072A8648CE3D020106092B24030302080101070342000468FC1C5F78C52A1935DA8BB36DB491FF257F4CCA26F06BD1DF7E86CBE25D03C97BB809ACAD2649851074A04791F277BDD7106A0EF87E453AB1A630E866C2B6C8A3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D0403020349003046022100C1F3D9B2C21CB5232F872EE344B80F55F3276A25AA11CA882EF30AAFF76E1B3202210080F46A35F36ED83BC75A3CEA954C2E7B607C865F8458582FD182A619E135E831";
    const METER: &str = "3082014E3081F6A003020102020203EA300A06082A8648CE3D0403023020311E301C06035504030C154D65746572204D616E756661637475726572204341301E170D3234303130313030303030305A170D3334303130313030303030305A301F311D301B06035504030C144D65746572203149534130303030303030303432305A301406072A8648CE3D020106092B240303020801010703420004A734FB1962C381113C746BDDBCBC774801E3B73FA7F73479615D290E91E488898A188C8261A560197B37C73044E3009BA1DAED226C324A35FEE76AA144740678A320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780300A06082A8648CE3D040302034700304402207C4635DC69AA855FC801CAC839C037A7AAD659C144B7F3384DFC0DD5A22766BC02206D449AF87697E243E3B9A4560B864C161DBF74D02B56C7921F217E1E97339A2E";
    const EXPIRED_METER: &str = "3082014E3081F6A003020102020203EB300A06082A8648CE3D0403023020311E301C06035504030C154D65746572204D616E756661637475726572204341301E170D3230303630313030303030305A170D3231303630313030303030305A301F311D301B06035504030C144D65746572203149534130303030303030303433305A301406072A8648CE3D020106092B24030302080101070342000418190978A77B05220F7ECD0957A5730D47E6AC223A291D3515F3B2469E7E17346E253438954D9727D0461DA279657CF3CCE6A33C45269D1283CA39588334345EA320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780300A06082A8648CE3D0403020347003044022022F1F9440F631ACA0A178B5E2421754C27BFD5257E8F6EA05ACBD216FEB7E45802207283096981FC85D159529648B0D98C3D369027A1C0CEFB499703F7FE42291DD9";
    const NOT_A_CA: &str = "3082013E3081E5A003020102020203EF300A06082A8648CE3D040302301C311A301806035504030C114D6574726F6C6F677920526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A30133111300F06035504030C084E6F7420412043413059301306072A8648CE3D020106082A8648CE3D03010703420004ED94B5D85C132CC478F286836D75A3C03079394E81090E75608791A4702B7B149C05170F510B27A96FD0E9557CC2B5CB5406C8C67F3FE13F06F168AA42AAFFADA320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780300A06082A8648CE3D0403020348003045022049A21EFA6C33994AC45AF30F512465C57DF0C211B6FADA81C2339AD2139368160221009D94F1545543D9F61890F426476C3F9457A7547E6EABB17138A79DC9D88913D6";
    const METER_UNDER_NON_CA: &str = "308201423081E9A003020102020203F0300A06082A8648CE3D04030230133111300F06035504030C084E6F742041204341301E170D3234303130313030303030305A170D3334303130313030303030305A301F311D301B06035504030C144D65746572203149534130303030303030303436305A301406072A8648CE3D020106092B2403030208010107034200048DCB010625C155E94EB5216B25BBB6FF471FCE7DADEAD38CFB43B364403B5003585776120EFB4004EA7AEEFFF2622B7DAC2738CEE2BCC71F8840095AF4D38614A320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780300A06082A8648CE3D040302034800304502205B150070B2778B6318CB399D0008FDEC6289151C7856A60A981D43F66884A38702210084D2254D3438EDB4A481EE15102C5049EB5C3E8DD9C1913BD264920DE94C35E0";
    const EDWARDS_ROOT: &str = "308201063081B9A003020102020203F1300506032B6570301A3118301606035504030C0F4564776172647320526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A301A3118301606035504030C0F4564776172647320526F6F74204341302A300506032B6570032100D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511AA3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300506032B657003410002DC91D1C60B9B2CF2B41924AB3352AB4435D4A857B3563B4FEFA7B6C0DACEE9A7C99A0E84CA1F221DC3B9A4ABDD44670B4EDB2A678A6D12AC904409C3834200";
    const EDWARDS_METER: &str = "308201013081B4A003020102020203F2300506032B6570301A3118301606035504030C0F4564776172647320526F6F74204341301E170D3234303130313030303030305A170D3334303130313030303030305A30183116301406035504030C0D4D657465722045643235353139302A300506032B65700321003D4017C3E843895A92B70AA74D1B7EBC9C982CCF2EC4968CC0CD55F12AF4660CA320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780300506032B6570034100F82D59FEFD2E8346336EFA9DDDADCDF06AF43B888C1B43650F8DD123DB6B9304B0E4DD975E4A1A0A5D3CD81E42EBE93F04323B3B96EDE3A39583342AE2C11B02";

    let root = X509Certificate::parse(&unhex(METROLOGY_ROOT)).unwrap();
    let intermediate = X509Certificate::parse(&unhex(MANUFACTURER_CA)).unwrap();
    let meter = X509Certificate::parse(&unhex(METER)).unwrap();
    let expired = X509Certificate::parse(&unhex(EXPIRED_METER)).unwrap();
    let not_a_ca = X509Certificate::parse(&unhex(NOT_A_CA)).unwrap();
    let meter_under_non_ca = X509Certificate::parse(&unhex(METER_UNDER_NON_CA)).unwrap();
    let ed_root = X509Certificate::parse(&unhex(EDWARDS_ROOT)).unwrap();
    let ed_meter = X509Certificate::parse(&unhex(EDWARDS_METER)).unwrap();

    let opts = ChainValidationOptions {
        at: Some(UtcTimestamp::from_ymd_hms(2026, 6, 15, 12, 0, 0).unwrap()),
        ..Default::default()
    };

    // Valid BrainpoolP256r1 -> P-256 chain
    let chain = CoseCertificateChain::new(vec![meter.clone(), intermediate.clone()]).unwrap();
    assert!(chain
        .validate(std::slice::from_ref(&root), &opts)
        .is_verified());

    // CBOR x5chain roundtrip + x5t thumbprint match
    let parsed_chain = CoseCertificateChain::from_cbor(&chain.to_cbor()).unwrap();
    assert_eq!(parsed_chain.certificates().len(), 2);
    let x5t = CoseCertificateHash::from_certificate(&meter, CoseAlgorithm::Sha256).unwrap();
    assert!(x5t.matches(&meter).is_verified());
    assert!(!x5t.matches(&expired).is_verified());

    // Expired leaf is rejected
    let expired_chain = CoseCertificateChain::new(vec![expired, intermediate]).unwrap();
    assert!(!expired_chain
        .validate(std::slice::from_ref(&root), &opts)
        .is_verified());

    // Non-CA issuer is rejected
    let non_ca_chain = CoseCertificateChain::new(vec![meter_under_non_ca, not_a_ca]).unwrap();
    assert!(!non_ca_chain.validate(&[root], &opts).is_verified());

    // Valid Ed25519 X.509 chain
    let ed_chain = CoseCertificateChain::new(vec![ed_meter]).unwrap();
    assert!(ed_chain.validate(&[ed_root], &opts).is_verified());
}

#[test]
fn wycheproof_ed448_rejects_nonzero_unused_bits_in_r() {
    use vanaheimr_cose::eddsa::eddsa_verify;

    // C2SP Wycheproof ed448_test.json: tcId 5 (valid control) and tcId 63-65
    // (bits 448, 449, 454 set in R[56], violating RFC 8032 section 5.2.3).
    const PK: &str = "419610a534af127f583b04818cdb7f0ff300b025f2e01682bcae33fd691cee03\
        9511df0cddc690ee978426e8b38e50ce5af7dcfba50f704c00";
    const MSG: &str = "313233343030";
    const VALID_SIG_TC5: &str = "5db94c53101f521f6c1f43b60ea4d7e06fbd49c2e8afaf4fcc289e645e0880a8\
        7b8e55858df4cf2291a7303ffda446b82a117b4dd408cff28060a05236fc9c16\
        82b0e55b60a082c9a57bffe61ef4dda5ce65df539805122b3a09a05976d41ad6\
        8ab52df85428152c57da93531e5d16920e00";
    const INVALID_SIG_TC63_BIT448: &str = "5db94c53101f521f6c1f43b60ea4d7e06fbd49c2e8afaf4fcc289e645e0880a8\
        7b8e55858df4cf2291a7303ffda446b82a117b4dd408cff2811adf92201088e0\
        51ee48b57aecf46edfc68e5baeed5ae4910ba5681d370f75ab593811e18293ef\
        0808581c254196bcbf2b4c454136a6711b00";
    const INVALID_SIG_TC64_BIT449: &str = "5db94c53101f521f6c1f43b60ea4d7e06fbd49c2e8afaf4fcc289e645e0880a8\
        7b8e55858df4cf2291a7303ffda446b82a117b4dd408cff2825e06c3999e8308\
        be439c40940b0075d3e4f65147c1608cbe6e9c432e33bed6686f9393ae2568f0\
        ad60febcb4b6179c0d90d034e7c3c4681000";
    const INVALID_SIG_TC65_BIT454: &str = "5db94c53101f521f6c1f43b60ea4d7e06fbd49c2e8afaf4fcc289e645e0880a8\
        7b8e55858df4cf2291a7303ffda446b82a117b4dd408cff2c02456bbd141df04\
        8dbf1843be6d5fef402483314c2af547b361a09f3319489eaede43404df9faf6\
        34c1298d678b5261c808b0be3726013e3900";

    let pk = unhex(PK);
    let msg = unhex(MSG);

    // Control: valid signature with sign bit (bit 455) set and unused bits 448..454 zero
    assert!(eddsa_verify(CoseCurve::Ed448, &unhex(VALID_SIG_TC5), &msg, &pk).unwrap());

    // Refusals: unused bits 448, 449, or 454 set in R[56]
    assert!(!eddsa_verify(CoseCurve::Ed448, &unhex(INVALID_SIG_TC63_BIT448), &msg, &pk).unwrap());
    assert!(!eddsa_verify(CoseCurve::Ed448, &unhex(INVALID_SIG_TC64_BIT449), &msg, &pk).unwrap());
    assert!(!eddsa_verify(CoseCurve::Ed448, &unhex(INVALID_SIG_TC65_BIT454), &msg, &pk).unwrap());

    // Non-canonical unused bit in public key must also be refused
    let mut bad_pk = pk.clone();
    bad_pk[56] |= 0x01;
    assert!(!eddsa_verify(CoseCurve::Ed448, &unhex(VALID_SIG_TC5), &msg, &bad_pk).unwrap());
}
