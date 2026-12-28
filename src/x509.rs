/*
 * Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr COSE <https://github.com/Vanaheimr/COSE.RS>
 * SPDX-License-Identifier: Apache-2.0
 */

//! X.509 v1/v2/v3 certificate parsing and signature verification (RFC 5280 / RFC 4055 /
//! RFC 5480 / RFC 5639 / RFC 8410 / RFC 9881 / RFC 10073).
//!
//! Verifies certificate signatures through the same COSE cryptographic engine,
//! supporting NIST ECDSA, secp256k1, Brainpool P256/P320/P384/P512, Ed25519, Ed448,
//! RSA PKCS#1 v1.5, RSASSA-PSS, ML-DSA-44/65/87, and Composite `ML-DSA-44-Ed25519`.

use std::collections::BTreeSet;

use num_bigint::BigInt as SignedBigInt;
use num_traits::ToPrimitive;

use crate::algorithm::{verify_with, AlgorithmFamily, CoseAlgorithm};
use crate::asn1::{
    context_tag, der_bit_string, der_bit_string_raw, der_boolean, der_contents, der_integer,
    der_oid, der_string, der_time, der_unsigned_integer, tag, Asn1Node, DerCursor, UtcTimestamp,
};
use crate::composite::CompositeScheme;
use crate::curve::CoseCurve;
use crate::ecdsa::ec2_decompress_y;
use crate::errors::{CoseError, Result, Verification};
use crate::hash::{digest, DigestAlgorithm};
use crate::key::{CoseKey, CoseKeyParts};

const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_ED25519: &str = "1.3.101.112";
const OID_ED448: &str = "1.3.101.113";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_MGF1: &str = "1.2.840.113549.1.1.8";
const OID_MLDSA44: &str = "2.16.840.1.101.3.4.3.17";
const OID_MLDSA65: &str = "2.16.840.1.101.3.4.3.18";
const OID_MLDSA87: &str = "2.16.840.1.101.3.4.3.19";
const OID_MLDSA44_ED25519: &str = CompositeScheme::MlDsa44Ed25519.oid();

const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_SUBJECT_ALT_NAME: &str = "2.5.29.17";
const OID_NAME_CONSTRAINTS: &str = "2.5.29.30";
const OID_CERT_POLICIES: &str = "2.5.29.32";
const OID_POLICY_MAPPINGS: &str = "2.5.29.33";
const OID_POLICY_CONSTRAINTS: &str = "2.5.29.36";
const OID_EXT_KEY_USAGE: &str = "2.5.29.37";
const OID_INHIBIT_ANY_POLICY: &str = "2.5.29.54";

fn signature_algorithm_by_oid(oid: &str) -> Option<CoseAlgorithm> {
    match oid {
        "1.2.840.10045.4.3.2" => Some(CoseAlgorithm::Es256),
        "1.2.840.10045.4.3.3" => Some(CoseAlgorithm::Es384),
        "1.2.840.10045.4.3.4" => Some(CoseAlgorithm::Es512),
        "1.2.840.113549.1.1.11" => Some(CoseAlgorithm::Rs256),
        "1.2.840.113549.1.1.12" => Some(CoseAlgorithm::Rs384),
        "1.2.840.113549.1.1.13" => Some(CoseAlgorithm::Rs512),
        OID_ED25519 => Some(CoseAlgorithm::Ed25519),
        OID_ED448 => Some(CoseAlgorithm::Ed448),
        OID_MLDSA44 => Some(CoseAlgorithm::MlDsa44),
        OID_MLDSA65 => Some(CoseAlgorithm::MlDsa65),
        OID_MLDSA87 => Some(CoseAlgorithm::MlDsa87),
        oid if oid == OID_MLDSA44_ED25519 => Some(CoseAlgorithm::MlDsa44Ed25519),
        _ => None,
    }
}

fn rsassa_pss_hash_by_oid(oid: &str) -> Option<(CoseAlgorithm, usize)> {
    match oid {
        "2.16.840.1.101.3.4.2.1" => Some((CoseAlgorithm::Ps256, 32)),
        "2.16.840.1.101.3.4.2.2" => Some((CoseAlgorithm::Ps384, 48)),
        "2.16.840.1.101.3.4.2.3" => Some((CoseAlgorithm::Ps512, 64)),
        _ => None,
    }
}

fn name_oid_short(oid: &str) -> Option<&'static str> {
    match oid {
        "2.5.4.3" => Some("CN"),
        "2.5.4.4" => Some("SN"),
        "2.5.4.5" => Some("SERIALNUMBER"),
        "2.5.4.6" => Some("C"),
        "2.5.4.7" => Some("L"),
        "2.5.4.8" => Some("ST"),
        "2.5.4.9" => Some("STREET"),
        "2.5.4.10" => Some("O"),
        "2.5.4.11" => Some("OU"),
        "2.5.4.12" => Some("T"),
        "2.5.4.42" => Some("GIVENNAME"),
        "1.2.840.113549.1.9.1" => Some("E"),
        "0.9.2342.19200300.100.1.25" => Some("DC"),
        "0.9.2342.19200300.100.1.1" => Some("UID"),
        _ => None,
    }
}

/// One attribute of an X.501 Distinguished Name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameAttribute {
    pub oid: String,
    pub value: String,
}

/// An X.501 Distinguished Name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Name {
    pub attributes: Vec<NameAttribute>,
    pub encoded: Vec<u8>,
    rdns: Vec<Vec<String>>,
}

impl X509Name {
    pub fn parse(node: Asn1Node<'_>, what: &str) -> Result<Self> {
        let mut attributes = Vec::new();
        let mut rdns = Vec::new();
        let mut relatives = der_contents(node, format!("{what}: relative distinguished names"));

        while !relatives.at_end() {
            let set = relatives.read_tag(tag::SET)?;
            let mut members = der_contents(set, format!("{what}: relative distinguished name"));
            let mut rdn = Vec::new();
            while !members.at_end() {
                let mut pair = der_contents(
                    members.read_tag(tag::SEQUENCE)?,
                    format!("{what}: name attribute"),
                );
                let oid = der_oid(
                    pair.read_tag(tag::OBJECT_IDENTIFIER)?,
                    &format!("{what}: attribute type"),
                )?;
                let value = pair.read_any()?;
                pair.expect_end()?;
                let text = der_string(value, &format!("{what}: attribute value {oid}"))?;
                rdn.push(format!("{oid}={}", normalize_name_str(&text)));
                attributes.push(NameAttribute { oid, value: text });
            }
            if rdn.is_empty() {
                return Err(CoseError::new(
                    "A relative distinguished name cannot be empty!",
                ));
            }
            rdn.sort();
            rdns.push(rdn);
        }

        Ok(Self {
            attributes,
            encoded: node.encoded.to_vec(),
            rdns,
        })
    }

    pub fn equivalent_to(&self, other: &Self) -> bool {
        if self.encoded == other.encoded {
            return true;
        }
        self.rdns.len() == other.rdns.len() && self.is_within(other)
    }

    pub fn is_within(&self, base: &Self) -> bool {
        if self.rdns.len() < base.rdns.len() {
            return false;
        }
        base.rdns
            .iter()
            .enumerate()
            .all(|(i, rdn)| self.rdns[i] == *rdn)
    }

    pub fn format_dn(&self) -> String {
        self.attributes
            .iter()
            .map(|a| format!("{}={}", name_oid_short(&a.oid).unwrap_or(&a.oid), a.value))
            .collect::<Vec<_>>()
            .join(",")
    }
}

impl core::fmt::Display for X509Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.format_dn())
    }
}

fn normalize_name_str(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// `basicConstraints` extension (RFC 5280 §4.2.1.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BasicConstraints {
    pub certificate_authority: bool,
    pub path_length: Option<usize>,
}

/// `keyUsage` bit indices (RFC 5280 §4.2.1.3).
pub mod key_usage {
    pub const DIGITAL_SIGNATURE: usize = 0;
    pub const NON_REPUDIATION: usize = 1;
    pub const KEY_ENCIPHERMENT: usize = 2;
    pub const DATA_ENCIPHERMENT: usize = 3;
    pub const KEY_AGREEMENT: usize = 4;
    pub const KEY_CERT_SIGN: usize = 5;
    pub const CRL_SIGN: usize = 6;
    pub const ENCIPHER_ONLY: usize = 7;
    pub const DECIPHER_ONLY: usize = 8;
}

/// Supported `GeneralName` variants for SAN and NameConstraints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeneralName {
    Email(String),
    Dns(String),
    Uri(String),
    Ip(Vec<u8>),
    Directory(X509Name),
}

/// Permitted and excluded subtrees from `nameConstraints`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameConstraints {
    pub permitted: Vec<GeneralName>,
    pub excluded: Vec<GeneralName>,
}

/// Parsed X.509 certificate.
#[derive(Debug, Clone)]
pub struct X509Certificate {
    pub encoded: Vec<u8>,
    pub tbs_bytes: Vec<u8>,
    pub version: u8,
    pub serial_number: SignedBigInt,
    pub issuer: X509Name,
    pub subject: X509Name,
    pub not_before: UtcTimestamp,
    pub not_after: UtcTimestamp,
    pub public_key: CoseKey,
    pub restricted_to_rsassa_pss: bool,
    pub signature_algorithm: CoseAlgorithm,
    pub signature_value: Vec<u8>,
    pub basic_constraints: Option<BasicConstraints>,
    pub key_usage: Option<Vec<bool>>,
    pub extended_key_usage: Option<Vec<String>>,
    pub certificate_policies: Option<Vec<String>>,
    pub subject_alt_names: Vec<GeneralName>,
    pub has_subject_alt_name: bool,
    pub name_constraints: Option<NameConstraints>,
    pub unsupported_extensions: Vec<String>,
    pub critical_extensions: Vec<String>,
}

impl X509Certificate {
    /// Parse a strict DER-encoded X.509 certificate.
    pub fn parse(der: &[u8]) -> Result<Self> {
        let what = "This X.509 certificate";
        let mut outer = DerCursor::new(der, what);
        let cert_node = outer.read_tag(tag::SEQUENCE)?;
        outer.expect_end()?;

        let mut body = der_contents(cert_node, what);
        let tbs = body.read_tag(tag::SEQUENCE)?;
        let outer_alg_node = body.read_tag(tag::SEQUENCE)?;
        let sig_node = body.read_tag(tag::BIT_STRING)?;
        body.expect_end()?;

        let outer_alg =
            algorithm_identifier(outer_alg_node, &format!("{what}: signature algorithm"))?;
        let mut fields = der_contents(tbs, format!("{what}: tbsCertificate"));

        let version_node = fields.read_optional(context_tag(0))?;
        let version: u8 = match version_node {
            None => 1,
            Some(vn) => {
                let mut vc = der_contents(vn, format!("{what}: version"));
                let v = der_integer(vc.read_tag(tag::INTEGER)?, &format!("{what}: version"))?;
                vc.expect_end()?;
                let v_i64 = v.to_i64().ok_or_else(|| {
                    CoseError::new(format!("{what}: certificate version out of range"))
                })?;
                if !(0..=2).contains(&v_i64) {
                    return Err(CoseError::new(format!(
                        "{what}: version v{} is not defined by X.509",
                        v_i64 + 1
                    )));
                }
                (v_i64 + 1) as u8
            }
        };

        let serial_number = der_integer(
            fields.read_tag(tag::INTEGER)?,
            &format!("{what}: serial number"),
        )?;
        let inner_alg = algorithm_identifier(
            fields.read_tag(tag::SEQUENCE)?,
            &format!("{what}: inner signature algorithm"),
        )?;
        let issuer = X509Name::parse(fields.read_tag(tag::SEQUENCE)?, &format!("{what}: issuer"))?;

        let mut validity =
            der_contents(fields.read_tag(tag::SEQUENCE)?, format!("{what}: validity"));
        let not_before = der_time(validity.read_any()?, &format!("{what}: notBefore"))?;
        let not_after = der_time(validity.read_any()?, &format!("{what}: notAfter"))?;
        validity.expect_end()?;

        let subject =
            X509Name::parse(fields.read_tag(tag::SEQUENCE)?, &format!("{what}: subject"))?;
        let (public_key, restricted_to_rsassa_pss) =
            subject_public_key(fields.read_tag(tag::SEQUENCE)?, what)?;

        if outer_alg.oid != inner_alg.oid {
            return Err(CoseError::new(format!(
                "{what}: outer signature algorithm '{}' disagrees with inner '{}'",
                outer_alg.oid, inner_alg.oid
            )));
        }
        if outer_alg.oid == OID_RSASSA_PSS {
            let outer_p = outer_alg.parameters.map(|n| n.encoded).unwrap_or(&[]);
            let inner_p = inner_alg.parameters.map(|n| n.encoded).unwrap_or(&[]);
            if outer_p != inner_p {
                return Err(CoseError::new(format!(
                    "{what}: outer RSASSA-PSS parameters disagree with inner parameters"
                )));
            }
        }

        let signature_algorithm = signature_algorithm_of(&outer_alg, what)?;

        // Optional v2 unique identifiers
        let _ = fields.read_optional(0x81)?;
        let _ = fields.read_optional(0x82)?;

        let ext_node = fields.read_optional(context_tag(3))?;
        fields.expect_end()?;

        if ext_node.is_some() && version != 3 {
            return Err(CoseError::new(format!(
                "{what}: carries extensions, which only a v3 certificate may"
            )));
        }

        let parsed_ext = match ext_node {
            None => ParsedExtensions::default(),
            Some(en) => parse_extensions(en, what)?,
        };

        let signature_value = der_bit_string(sig_node, &format!("{what}: signature"))?.to_vec();

        Ok(Self {
            encoded: cert_node.encoded.to_vec(),
            tbs_bytes: tbs.encoded.to_vec(),
            version,
            serial_number,
            issuer,
            subject,
            not_before,
            not_after,
            public_key,
            restricted_to_rsassa_pss,
            signature_algorithm,
            signature_value,
            basic_constraints: parsed_ext.basic_constraints,
            key_usage: parsed_ext.key_usage,
            extended_key_usage: parsed_ext.extended_key_usage,
            certificate_policies: parsed_ext.certificate_policies,
            subject_alt_names: parsed_ext.subject_alt_names,
            has_subject_alt_name: parsed_ext.has_subject_alt_name,
            name_constraints: parsed_ext.name_constraints,
            unsupported_extensions: parsed_ext.unsupported_extensions,
            critical_extensions: parsed_ext.critical_extensions,
        })
    }

    pub fn is_valid_at(&self, at: UtcTimestamp) -> Verification {
        if at < self.not_before {
            return Verification::not_verified(format!(
                "The certificate '{}' is not valid before {}, checked at {}!",
                self.subject,
                self.not_before.to_iso_string(),
                at.to_iso_string()
            ));
        }
        if at > self.not_after {
            return Verification::not_verified(format!(
                "The certificate '{}' expired at {}, checked at {}!",
                self.subject,
                self.not_after.to_iso_string(),
                at.to_iso_string()
            ));
        }
        Verification::verified()
    }

    pub fn allows(&self, usage_bit: usize) -> bool {
        match &self.key_usage {
            None => true,
            Some(bits) => bits.get(usage_bit).copied().unwrap_or(false),
        }
    }

    pub fn is_certificate_authority(&self) -> bool {
        self.basic_constraints
            .map(|bc| bc.certificate_authority)
            .unwrap_or(false)
    }

    /// Verify that `self` was issued and signed by `issuer`.
    pub fn verify_signed_by(&self, issuer: &X509Certificate) -> Verification {
        if !self.issuer.equivalent_to(&issuer.subject) {
            return Verification::not_verified(format!(
                "The certificate '{}' names issuer '{}', which does not match '{}'!",
                self.subject, self.issuer, issuer.subject
            ));
        }

        let key = &issuer.public_key;

        if issuer.restricted_to_rsassa_pss {
            if self.signature_algorithm.family() != AlgorithmFamily::RsaPss {
                return Verification::not_verified(format!(
                    "The certificate '{}' is signed with '{}', but '{}' restricts its key to RSASSA-PSS!",
                    self.subject,
                    self.signature_algorithm.name(),
                    issuer.subject
                ));
            }
            if let Some(key_alg) = key.algorithm {
                if key_alg != self.signature_algorithm {
                    return Verification::not_verified(format!(
                        "The certificate '{}' is signed with '{}', but '{}' restricts its key to '{}'!",
                        self.subject,
                        self.signature_algorithm.name(),
                        issuer.subject,
                        key_alg.name()
                    ));
                }
            }
        }

        let sig_bytes = if self.signature_algorithm.family() == AlgorithmFamily::Ecdsa {
            match raw_ecdsa_signature(
                &self.signature_value,
                key.curve(),
                &self.subject.format_dn(),
            ) {
                Ok(raw) => raw,
                Err(e) => return Verification::not_verified(e.message()),
            }
        } else {
            self.signature_value.clone()
        };

        let ver_mat = match key.check_verification_key(self.signature_algorithm) {
            Ok(m) => m,
            Err(e) => {
                return Verification::not_verified(format!(
                    "The certificate '{}' could not be checked against '{}': {}",
                    self.subject, issuer.subject, e
                ));
            }
        };

        match verify_with(
            self.signature_algorithm,
            key.curve(),
            &self.tbs_bytes,
            &sig_bytes,
            ver_mat.as_borrowed(),
        ) {
            Ok(true) => Verification::verified(),
            Ok(false) => Verification::not_verified(format!(
                "The certificate '{}' was not signed by '{}'!",
                self.subject, issuer.subject
            )),
            Err(e) => Verification::not_verified(format!(
                "The certificate '{}' could not be checked against '{}': {}",
                self.subject, issuer.subject, e
            )),
        }
    }

    /// Hash of this certificate's DER encoding (for `x5t`).
    pub fn thumbprint(&self, hash: DigestAlgorithm) -> Vec<u8> {
        digest(hash, &self.encoded)
    }

    pub fn equals(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

struct AlgId<'a> {
    oid: String,
    parameters: Option<Asn1Node<'a>>,
}

fn algorithm_identifier<'a>(node: Asn1Node<'a>, what: &str) -> Result<AlgId<'a>> {
    let mut fields = der_contents(node, what);
    let oid = der_oid(fields.read_tag(tag::OBJECT_IDENTIFIER)?, what)?;
    let parameters = if fields.at_end() {
        None
    } else {
        Some(fields.read_any()?)
    };
    fields.expect_end()?;
    Ok(AlgId { oid, parameters })
}

fn expect_no_parameters(id: &AlgId<'_>, what: &str) -> Result<()> {
    if let Some(p) = id.parameters {
        if p.tag != tag::NULL {
            return Err(CoseError::new(format!(
                "{what}: carries unexpected parameters beside '{}'",
                id.oid
            )));
        }
    }
    Ok(())
}

fn tagged_algorithm<'a>(node: Asn1Node<'a>, what: &str) -> Result<AlgId<'a>> {
    let mut wrapper = der_contents(node, what);
    let id = algorithm_identifier(wrapper.read_tag(tag::SEQUENCE)?, what)?;
    wrapper.expect_end()?;
    Ok(id)
}

fn tagged_i64(node: Asn1Node<'_>, what: &str) -> Result<i64> {
    let mut wrapper = der_contents(node, what);
    let val = der_integer(wrapper.read_tag(tag::INTEGER)?, what)?;
    wrapper.expect_end()?;
    val.to_i64()
        .ok_or_else(|| CoseError::new(format!("{what}: integer out of i64 range")))
}

fn signature_algorithm_of(id: &AlgId<'_>, what: &str) -> Result<CoseAlgorithm> {
    if id.oid == OID_RSASSA_PSS {
        return rsassa_pss_algorithm(id.parameters, what, false);
    }
    let alg = signature_algorithm_by_oid(&id.oid).ok_or_else(|| {
        CoseError::new(format!(
            "{what}: unsupported signature algorithm OID '{}'",
            id.oid
        ))
    })?;
    if alg.family() == AlgorithmFamily::RsaPkcs1 {
        expect_no_parameters(id, &format!("{what}: signature algorithm"))?;
    }
    if alg.family() == AlgorithmFamily::Composite && id.parameters.is_some() {
        return Err(CoseError::new(format!(
            "{what}: composite signature algorithm '{}' must have absent parameters [RFC 10073]",
            alg.name()
        )));
    }
    Ok(alg)
}

fn rsassa_pss_algorithm(
    parameters: Option<Asn1Node<'_>>,
    what: &str,
    for_key: bool,
) -> Result<CoseAlgorithm> {
    let where_str = format!("{what}: RSASSA-PSS parameters");
    let params_node = parameters.ok_or_else(|| {
        CoseError::new(format!(
            "{what}: RSASSA-PSS signature parameters must be present [RFC 4055, Section 3.1]"
        ))
    })?;
    if params_node.tag != tag::SEQUENCE {
        return Err(CoseError::new(format!("{where_str}: expected SEQUENCE")));
    }

    let mut fields = der_contents(params_node, &where_str);
    let hash_node = fields.read_optional(context_tag(0))?;
    let mgf_node = fields.read_optional(context_tag(1))?;
    let salt_node = fields.read_optional(context_tag(2))?;
    let trailer_node = fields.read_optional(context_tag(3))?;
    fields.expect_end()?;

    let hash_node = hash_node.ok_or_else(|| {
        CoseError::new(format!(
            "{where_str}: missing hashAlgorithm (defaults to SHA-1)"
        ))
    })?;
    let mgf_node = mgf_node.ok_or_else(|| {
        CoseError::new(format!(
            "{where_str}: missing maskGenAlgorithm (defaults to MGF1-SHA-1)"
        ))
    })?;

    let hash_id = tagged_algorithm(hash_node, &format!("{where_str}: hashAlgorithm"))?;
    expect_no_parameters(&hash_id, &format!("{where_str}: hashAlgorithm"))?;
    let (alg, digest_size) = rsassa_pss_hash_by_oid(&hash_id.oid).ok_or_else(|| {
        CoseError::new(format!(
            "{where_str}: unsupported RSASSA-PSS hash '{}'",
            hash_id.oid
        ))
    })?;

    let mgf = tagged_algorithm(mgf_node, &format!("{where_str}: maskGenAlgorithm"))?;
    if mgf.oid != OID_MGF1 {
        return Err(CoseError::new(format!(
            "{where_str}: unsupported MGF '{}'",
            mgf.oid
        )));
    }
    let mgf_param = mgf
        .parameters
        .filter(|n| n.tag == tag::SEQUENCE)
        .ok_or_else(|| CoseError::new(format!("{where_str}: MGF1 missing hash parameter")))?;
    let mgf_hash = algorithm_identifier(mgf_param, &format!("{where_str}: MGF1 hash"))?;
    expect_no_parameters(&mgf_hash, &format!("{where_str}: MGF1 hash"))?;
    if mgf_hash.oid != hash_id.oid {
        return Err(CoseError::new(format!(
            "{where_str}: hashAlgorithm '{}' differs from MGF1 hash '{}'",
            hash_id.oid, mgf_hash.oid
        )));
    }

    let trailer = match trailer_node {
        None => 1,
        Some(n) => tagged_i64(n, &format!("{where_str}: trailerField"))?,
    };
    if trailer != 1 {
        return Err(CoseError::new(format!(
            "{where_str}: trailerField must be 1, got {trailer}"
        )));
    }

    let salt_len = match salt_node {
        None => 20,
        Some(n) => tagged_i64(n, &format!("{where_str}: saltLength"))?,
    };
    if !for_key && salt_len != digest_size as i64 {
        return Err(CoseError::new(format!(
            "{where_str}: signature saltLength {salt_len} must equal digest size {digest_size}"
        )));
    }
    if for_key && salt_len > digest_size as i64 {
        return Err(CoseError::new(format!(
            "{where_str}: key saltLength floor {salt_len} exceeds digest size {digest_size}"
        )));
    }

    Ok(alg)
}

fn subject_public_key(node: Asn1Node<'_>, what: &str) -> Result<(CoseKey, bool)> {
    let mut fields = der_contents(node, format!("{what}: subjectPublicKeyInfo"));
    let alg = algorithm_identifier(
        fields.read_tag(tag::SEQUENCE)?,
        &format!("{what}: public key algorithm"),
    )?;
    let bits = der_bit_string(
        fields.read_tag(tag::BIT_STRING)?,
        &format!("{what}: public key"),
    )?;
    fields.expect_end()?;

    let restricted = alg.oid == OID_RSASSA_PSS;
    let key = public_key_of(&alg, bits, what)?;
    Ok((key, restricted))
}

fn public_key_of(alg: &AlgId<'_>, bits: &[u8], what: &str) -> Result<CoseKey> {
    if alg.oid == OID_EC_PUBLIC_KEY {
        let param = alg.parameters.ok_or_else(|| {
            CoseError::new(format!("{what}: EC public key does not name its curve"))
        })?;
        if param.tag != tag::OBJECT_IDENTIFIER {
            return Err(CoseError::new(format!(
                "{what}: EC public key parameters must be a named curve OID"
            )));
        }
        let oid = der_oid(param, &format!("{what}: curve OID"))?;
        let curve = CoseCurve::from_oid(&oid)
            .ok_or_else(|| CoseError::new(format!("{what}: unsupported EC curve OID '{oid}'")))?;
        return ec_public_key(curve, bits, what);
    }

    if alg.oid == OID_RSA_ENCRYPTION {
        expect_no_parameters(alg, &format!("{what}: RSA public key algorithm"))?;
        return rsa_spki_public_key(bits, what, None);
    }

    if alg.oid == OID_RSASSA_PSS {
        let restricted_alg = match alg.parameters {
            None => None,
            Some(p) => Some(rsassa_pss_algorithm(Some(p), what, true)?),
        };
        return rsa_spki_public_key(bits, what, restricted_alg);
    }

    if alg.oid == OID_ED25519 {
        return CoseKey::from_okp_public_key(
            CoseCurve::Ed25519,
            bits,
            CoseKeyParts {
                algorithm: Some(CoseAlgorithm::Ed25519),
                ..Default::default()
            },
        );
    }

    if alg.oid == OID_ED448 {
        return CoseKey::from_okp_public_key(
            CoseCurve::Ed448,
            bits,
            CoseKeyParts {
                algorithm: Some(CoseAlgorithm::Ed448),
                ..Default::default()
            },
        );
    }

    if alg.oid == OID_MLDSA44 {
        return CoseKey::from_akp_public_key(CoseAlgorithm::MlDsa44, bits, CoseKeyParts::default());
    }
    if alg.oid == OID_MLDSA65 {
        return CoseKey::from_akp_public_key(CoseAlgorithm::MlDsa65, bits, CoseKeyParts::default());
    }
    if alg.oid == OID_MLDSA87 {
        return CoseKey::from_akp_public_key(CoseAlgorithm::MlDsa87, bits, CoseKeyParts::default());
    }

    if alg.oid == OID_MLDSA44_ED25519 {
        if alg.parameters.is_some() {
            return Err(CoseError::new(format!(
                "{what}: composite key must have absent parameters [RFC 10073]"
            )));
        }
        return CoseKey::from_akp_public_key(
            CoseAlgorithm::MlDsa44Ed25519,
            bits,
            CoseKeyParts::default(),
        );
    }

    Err(CoseError::new(format!(
        "{what}: unsupported public key type OID '{}'",
        alg.oid
    )))
}

fn rsa_spki_public_key(
    bits: &[u8],
    what: &str,
    algorithm: Option<CoseAlgorithm>,
) -> Result<CoseKey> {
    let where_str = format!("{what}: RSA public key");
    let mut outer = DerCursor::new(bits, &where_str);
    let seq = outer.read_tag(tag::SEQUENCE)?;
    outer.expect_end()?;
    let mut fields = der_contents(seq, &where_str);
    let n = der_unsigned_integer(
        fields.read_tag(tag::INTEGER)?,
        &format!("{where_str}: modulus"),
    )?;
    let e = der_unsigned_integer(
        fields.read_tag(tag::INTEGER)?,
        &format!("{where_str}: publicExponent"),
    )?;
    fields.expect_end()?;
    CoseKey::from_rsa_public_key(
        &n,
        &e,
        CoseKeyParts {
            algorithm,
            ..Default::default()
        },
    )
}

fn ec_public_key(curve: CoseCurve, point: &[u8], what: &str) -> Result<CoseKey> {
    let width = curve.field_size();
    if point.is_empty() {
        return Err(CoseError::new(format!("{what}: empty EC public key point")));
    }
    match point[0] {
        0x04 => {
            if point.len() != 1 + 2 * width {
                return Err(CoseError::new(format!(
                    "{what}: uncompressed EC point must be {} bytes, got {}",
                    1 + 2 * width,
                    point.len()
                )));
            }
            CoseKey::from_coordinates(
                curve,
                &point[1..1 + width],
                &point[1 + width..],
                CoseKeyParts::default(),
            )
        }
        0x02 | 0x03 => {
            if point.len() != 1 + width {
                return Err(CoseError::new(format!(
                    "{what}: compressed EC point must be {} bytes, got {}",
                    1 + width,
                    point.len()
                )));
            }
            let x = &point[1..];
            let y = ec2_decompress_y(curve, x, point[0] == 0x03)?;
            CoseKey::from_coordinates(curve, x, &y, CoseKeyParts::default())
        }
        other => Err(CoseError::new(format!(
            "{what}: unsupported EC point prefix 0x{other:02x}"
        ))),
    }
}

fn raw_ecdsa_signature(der: &[u8], curve: Option<CoseCurve>, subject: &str) -> Result<Vec<u8>> {
    let curve = curve.ok_or_else(|| {
        CoseError::new(format!(
            "Cannot decode ECDSA signature of '{subject}' without issuer curve!"
        ))
    })?;
    let width = curve.order_size();
    let what = format!("ECDSA signature of '{subject}'");
    let mut outer = DerCursor::new(der, &what);
    let seq = outer.read_tag(tag::SEQUENCE)?;
    outer.expect_end()?;
    let mut fields = der_contents(seq, &what);
    let r = der_unsigned_integer(fields.read_tag(tag::INTEGER)?, &format!("{what}: r"))?;
    let s = der_unsigned_integer(fields.read_tag(tag::INTEGER)?, &format!("{what}: s"))?;
    fields.expect_end()?;

    if r.len() > width || s.len() > width {
        return Err(CoseError::new(format!(
            "{what}: r or s exceeds order width {width}"
        )));
    }
    let mut raw = vec![0u8; 2 * width];
    raw[width - r.len()..width].copy_from_slice(&r);
    raw[2 * width - s.len()..].copy_from_slice(&s);
    Ok(raw)
}

#[derive(Default)]
struct ParsedExtensions {
    basic_constraints: Option<BasicConstraints>,
    key_usage: Option<Vec<bool>>,
    extended_key_usage: Option<Vec<String>>,
    certificate_policies: Option<Vec<String>>,
    subject_alt_names: Vec<GeneralName>,
    has_subject_alt_name: bool,
    name_constraints: Option<NameConstraints>,
    unsupported_extensions: Vec<String>,
    critical_extensions: Vec<String>,
}

fn parse_extensions(node: Asn1Node<'_>, what: &str) -> Result<ParsedExtensions> {
    let mut wrapper = der_contents(node, format!("{what}: extensions"));
    let mut list = der_contents(
        wrapper.read_tag(tag::SEQUENCE)?,
        format!("{what}: extensions"),
    );
    wrapper.expect_end()?;

    let mut result = ParsedExtensions::default();
    let mut seen = BTreeSet::new();

    while !list.at_end() {
        let mut ext = der_contents(list.read_tag(tag::SEQUENCE)?, format!("{what}: extension"));
        let oid = der_oid(
            ext.read_tag(tag::OBJECT_IDENTIFIER)?,
            &format!("{what}: extension OID"),
        )?;
        if !seen.insert(oid.clone()) {
            return Err(CoseError::new(format!(
                "{what}: duplicate extension OID '{oid}' [RFC 5280]"
            )));
        }

        let is_critical = match ext.read_optional(tag::BOOLEAN)? {
            None => false,
            Some(bn) => der_boolean(bn, &format!("{what}: criticality of '{oid}'"))?,
        };
        if is_critical {
            result.critical_extensions.push(oid.clone());
        }

        let value = ext.read_tag(tag::OCTET_STRING)?;
        ext.expect_end()?;

        match oid.as_str() {
            OID_BASIC_CONSTRAINTS => {
                result.basic_constraints = Some(parse_basic_constraints(value, what)?);
            }
            OID_KEY_USAGE => {
                result.key_usage = Some(parse_key_usage(value, what)?);
            }
            OID_EXT_KEY_USAGE | OID_CERT_POLICIES | OID_SUBJECT_ALT_NAME | OID_NAME_CONSTRAINTS => {
                parse_path_extension(&mut result, &oid, value, is_critical)?;
            }
            OID_POLICY_MAPPINGS | OID_POLICY_CONSTRAINTS | OID_INHIBIT_ANY_POLICY => {
                result.unsupported_extensions.push(oid);
            }
            _ => {
                if is_critical {
                    result.unsupported_extensions.push(oid);
                }
            }
        }
    }

    Ok(result)
}

fn parse_basic_constraints(value: Asn1Node<'_>, what: &str) -> Result<BasicConstraints> {
    let where_str = format!("{what}: basicConstraints");
    let mut outer = der_contents(value, &where_str);
    let mut seq = der_contents(outer.read_tag(tag::SEQUENCE)?, &where_str);
    outer.expect_end()?;

    let ca = match seq.read_optional(tag::BOOLEAN)? {
        None => false,
        Some(n) => der_boolean(n, &where_str)?,
    };
    let path_length = match seq.read_optional(tag::INTEGER)? {
        None => None,
        Some(n) => {
            let v = der_integer(n, &where_str)?;
            let i = v
                .to_i64()
                .ok_or_else(|| CoseError::new("Invalid pathLenConstraint in basicConstraints!"))?;
            if !ca || i < 0 {
                return Err(CoseError::new(
                    "Invalid pathLenConstraint in basicConstraints!",
                ));
            }
            Some(i as usize)
        }
    };
    seq.expect_end()?;

    Ok(BasicConstraints {
        certificate_authority: ca,
        path_length,
    })
}

fn parse_key_usage(value: Asn1Node<'_>, what: &str) -> Result<Vec<bool>> {
    let where_str = format!("{what}: keyUsage");
    let mut outer = der_contents(value, &where_str);
    let (unused, bytes) = der_bit_string_raw(outer.read_tag(tag::BIT_STRING)?, &where_str)?;
    outer.expect_end()?;

    // X.690 §11.2.2: a BIT STRING with a NamedBitList must omit trailing zero bits.
    if let Some(&last) = bytes.last() {
        if (last & (1u8 << unused)) == 0 {
            return Err(CoseError::new(format!(
                "{where_str}: a named DER BIT STRING must omit trailing zero bits"
            )));
        }
    }

    let total_bits = bytes.len() * 8 - (unused as usize);
    let mut bits = Vec::with_capacity(total_bits);
    for idx in 0..total_bits {
        bits.push((bytes[idx >> 3] & (0x80 >> (idx & 7))) != 0);
    }
    Ok(bits)
}

fn parse_general_name(node: Asn1Node<'_>, is_constraint: bool) -> Result<Option<GeneralName>> {
    if node.tag == context_tag(4) {
        let mut inner = der_contents(node, "directoryName");
        let name = X509Name::parse(inner.read_tag(tag::SEQUENCE)?, "directoryName")?;
        inner.expect_end()?;
        return Ok(Some(GeneralName::Directory(name)));
    }
    if node.tag == 0x87 {
        let sz = node.content.len();
        let ok = if is_constraint {
            sz == 8 || sz == 32
        } else {
            sz == 4 || sz == 16
        };
        if !ok {
            return Err(CoseError::new("Invalid iPAddress length in GeneralName!"));
        }
        return Ok(Some(GeneralName::Ip(node.content.to_vec())));
    }
    if !matches!(node.tag, 0x81 | 0x82 | 0x86) {
        return Ok(None);
    }
    if node.content.is_empty() || node.content.iter().any(|&b| !(33..=126).contains(&b)) {
        return Err(CoseError::new("Expected a non-empty ASCII GeneralName!"));
    }
    let text = String::from_utf8(node.content.to_vec())
        .map_err(|_| CoseError::new("Invalid ASCII in GeneralName!"))?;
    Ok(Some(match node.tag {
        0x81 => GeneralName::Email(text),
        0x82 => GeneralName::Dns(text),
        _ => GeneralName::Uri(text),
    }))
}

fn parse_subtrees(node: Option<Asn1Node<'_>>) -> Result<Vec<GeneralName>> {
    let Some(node) = node else {
        return Ok(Vec::new());
    };
    let mut seq = der_contents(node, "GeneralSubtrees");
    let mut names = Vec::new();
    while !seq.at_end() {
        let mut subtree = der_contents(seq.read_tag(tag::SEQUENCE)?, "GeneralSubtree");
        let name = parse_general_name(subtree.read_any()?, true)?
            .ok_or_else(|| CoseError::new("Unsupported GeneralName in name constraints!"))?;
        subtree.expect_end()?;
        names.push(name);
    }
    if names.is_empty() {
        return Err(CoseError::new("Empty GeneralSubtrees in name constraints!"));
    }
    Ok(names)
}

fn parse_path_extension(
    result: &mut ParsedExtensions,
    oid: &str,
    value: Asn1Node<'_>,
    is_critical: bool,
) -> Result<()> {
    let mut outer = der_contents(value, oid);
    let mut seq = der_contents(outer.read_tag(tag::SEQUENCE)?, oid);
    outer.expect_end()?;
    if seq.at_end() {
        return Err(CoseError::new(format!("Empty X.509 extension '{oid}'!")));
    }

    match oid {
        OID_NAME_CONSTRAINTS => {
            let permitted = parse_subtrees(seq.read_optional(context_tag(0))?)?;
            let excluded = parse_subtrees(seq.read_optional(context_tag(1))?)?;
            seq.expect_end()?;
            result.name_constraints = Some(NameConstraints {
                permitted,
                excluded,
            });
        }
        OID_SUBJECT_ALT_NAME => {
            let mut names = Vec::new();
            while !seq.at_end() {
                match parse_general_name(seq.read_any()?, false)? {
                    Some(n) => names.push(n),
                    None if is_critical => result.unsupported_extensions.push(oid.to_string()),
                    None => {}
                }
            }
            result.subject_alt_names = names;
            result.has_subject_alt_name = true;
        }
        OID_CERT_POLICIES | OID_EXT_KEY_USAGE => {
            let mut ids = Vec::new();
            let mut seen = BTreeSet::new();
            while !seq.at_end() {
                let id = if oid == OID_CERT_POLICIES {
                    let mut policy = der_contents(seq.read_tag(tag::SEQUENCE)?, oid);
                    let id = der_oid(policy.read_tag(tag::OBJECT_IDENTIFIER)?, oid)?;
                    if !policy.at_end() {
                        policy.read_tag(tag::SEQUENCE)?;
                        policy.expect_end()?;
                        if is_critical {
                            result.unsupported_extensions.push(oid.to_string());
                        }
                    }
                    id
                } else {
                    der_oid(seq.read_tag(tag::OBJECT_IDENTIFIER)?, oid)?
                };
                if !seen.insert(id.clone()) {
                    return Err(CoseError::new(format!(
                        "Duplicate identifier '{id}' in '{oid}'!"
                    )));
                }
                ids.push(id);
            }
            if oid == OID_CERT_POLICIES {
                result.certificate_policies = Some(ids);
            } else {
                result.extended_key_usage = Some(ids);
            }
        }
        _ => {}
    }

    Ok(())
}

/// Evaluate RFC 5280 NameConstraints against a subject certificate.
pub(crate) fn permits_names(constraints: &NameConstraints, cert: &X509Certificate) -> bool {
    let mut names = cert.subject_alt_names.clone();
    if !cert.subject.attributes.is_empty() {
        names.push(GeneralName::Directory(cert.subject.clone()));
    }
    if !cert.has_subject_alt_name {
        for attr in &cert.subject.attributes {
            if attr.oid == "1.2.840.113549.1.9.1" {
                names.push(GeneralName::Email(attr.value.clone()));
            }
        }
    }

    for name in &names {
        let same_kind =
            |other: &GeneralName| core::mem::discriminant(name) == core::mem::discriminant(other);
        let permitted: Vec<&GeneralName> = constraints
            .permitted
            .iter()
            .filter(|b| same_kind(b))
            .collect();
        let excluded: Vec<&GeneralName> = constraints
            .excluded
            .iter()
            .filter(|b| same_kind(b))
            .collect();
        if permitted.is_empty() && excluded.is_empty() {
            continue;
        }
        if let GeneralName::Uri(u) = name {
            match extract_uri_hostname(u) {
                Some(h) if !h.is_empty() && !h.starts_with('[') && !is_ipv4_literal(&h) => {}
                _ => return false,
            }
        }
        if let GeneralName::Email(e) = name {
            let parts: Vec<&str> = e.split('@').collect();
            if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
                return false;
            }
        }
        if excluded.iter().any(|b| general_name_matches(name, b)) {
            return false;
        }
        if !permitted.is_empty() && !permitted.iter().any(|b| general_name_matches(name, b)) {
            return false;
        }
    }
    true
}

fn general_name_matches(name: &GeneralName, base: &GeneralName) -> bool {
    match (name, base) {
        (GeneralName::Directory(n), GeneralName::Directory(b)) => n.is_within(b),
        (GeneralName::Ip(n), GeneralName::Ip(b)) => {
            let sz = n.len();
            b.len() == sz * 2
                && n.iter()
                    .enumerate()
                    .all(|(i, &byte)| ((byte ^ b[i]) & b[sz + i]) == 0)
        }
        (GeneralName::Dns(n), GeneralName::Dns(b)) => {
            let host = n.to_lowercase();
            let host = host.strip_suffix('.').unwrap_or(&host);
            let constraint = b.to_lowercase();
            if constraint.starts_with('.') {
                host.ends_with(&constraint)
            } else {
                host == constraint || host.ends_with(&format!(".{constraint}"))
            }
        }
        (GeneralName::Email(n), GeneralName::Email(b)) => {
            let constraint = b.to_lowercase();
            let host_lower = n.to_lowercase();
            let Some(at) = host_lower.rfind('@') else {
                return false;
            };
            if let Some(c_at) = constraint.rfind('@') {
                return n[..at] == b[..c_at] && host_lower[at..] == constraint[c_at..];
            }
            let domain = host_lower[at + 1..].trim_end_matches('.');
            if constraint.starts_with('.') {
                domain.ends_with(&constraint)
            } else {
                domain == constraint
            }
        }
        (GeneralName::Uri(n), GeneralName::Uri(b)) => {
            let Some(host) = extract_uri_hostname(n) else {
                return false;
            };
            let host = host.to_lowercase();
            let host = host.strip_suffix('.').unwrap_or(&host);
            let constraint = b.to_lowercase();
            if constraint.starts_with('.') {
                host.ends_with(&constraint)
            } else {
                host == constraint
            }
        }
        _ => false,
    }
}

fn extract_uri_hostname(uri: &str) -> Option<String> {
    let (_, rest) = uri.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    if hostport.starts_with('[') {
        return Some(hostport.to_string());
    }
    let host = hostport.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn is_ipv4_literal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}
