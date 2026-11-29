//! Synthetic certificate factory and initial positive profile observations.
//! Strict profile checks are separate from the future TLS peer verifier.

pub(in crate::e2e_lab) mod profile;

use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256,
};
use ring::{
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use rustls::{
    crypto::{ring::default_provider, CryptoProvider},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
};
use x509_parser::prelude::*;

use super::{nonzero, valid_id, LabResult, Rejected};

const DER_LIMIT: usize = 8192;

fn generate_key() -> LabResult<KeyPair> {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| Rejected)
}

fn root_params() -> LabResult<CertificateParams> {
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|_| Rejected)?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "EloneAl synthetic laboratory CA");
    params.not_before = date_time_ymd(2026, 11, 18);
    params.not_after = date_time_ymd(2026, 11, 26);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.key_identifier_method = KeyIdMethod::Sha256;
    Ok(params)
}

fn leaf_params(id: &str) -> LabResult<CertificateParams> {
    if !valid_id(id.as_bytes()) {
        return Err(Rejected);
    }
    let dns = format!("device-{id}.e2e.invalid");
    let mut params = CertificateParams::new(vec![dns.clone()]).map_err(|_| Rejected)?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, dns);
    params.not_before = date_time_ymd(2026, 11, 19);
    params.not_after = date_time_ymd(2026, 11, 23);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    params.key_identifier_method = KeyIdMethod::Sha256;
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

fn require_key_match(identity: &CertifiedKey) -> LabResult<()> {
    identity.keys_match().map_err(|_| Rejected)
}

fn import_leaf(
    cert: CertificateDer<'static>,
    key: &KeyPair,
    provider: &CryptoProvider,
) -> LabResult<CertifiedKey> {
    if cert.is_empty() || cert.len() > DER_LIMIT {
        return Err(Rejected);
    }
    let key = PrivatePkcs8KeyDer::from(key.serialize_der());
    let identity =
        CertifiedKey::from_der(vec![cert], key.into(), provider).map_err(|_| Rejected)?;
    // from_der alone also permits Unknown; the lab requires explicit match.
    require_key_match(&identity)?;
    Ok(identity)
}

fn issue_leaf(
    id: &str,
    issuer: &Issuer<'_, &KeyPair>,
    provider: &CryptoProvider,
) -> LabResult<CertifiedKey> {
    let key = generate_key()?;
    let cert = leaf_params(id)?
        .signed_by(&key, issuer)
        .map_err(|_| Rejected)?;
    import_leaf(cert.der().clone(), &key, provider)
}

pub(in crate::e2e_lab) fn fresh_nonce() -> LabResult<[u8; 32]> {
    let mut nonce = [0; 32];
    SystemRandom::new().fill(&mut nonce).map_err(|_| Rejected)?;
    if !nonzero(&nonce) {
        return Err(Rejected);
    }
    Ok(nonce)
}

// The assertions below are observations of generated positive fixtures,
// not an implementation of the mandatory strict peer-certificate policy.
fn parse(der: &[u8]) -> LabResult<X509Certificate<'_>> {
    if der.is_empty() || der.len() > DER_LIMIT {
        return Err(Rejected);
    }
    let (rest, cert) = parse_x509_certificate(der).map_err(|_| Rejected)?;
    if !rest.is_empty() {
        return Err(Rejected);
    }
    Ok(cert)
}

fn extension<'a>(cert: &'a X509Certificate<'_>, oid: &str) -> (bool, &'a [u8]) {
    let ext = cert
        .extensions()
        .iter()
        .find(|ext| ext.oid.to_id_string() == oid)
        .expect("generated extension missing");
    (ext.critical, ext.value)
}

fn assert_key_profile(cert: &X509Certificate<'_>) {
    assert_eq!(cert.version(), X509Version::V3);
    assert_eq!(
        cert.public_key().algorithm.algorithm.to_id_string(),
        "1.2.840.10045.2.1"
    );
    let point = &cert.public_key().subject_public_key;
    assert_eq!(point.unused_bits, 0);
    assert_eq!(point.data.len(), 65);
    assert_eq!(point.data[0], 4);
    assert_eq!(
        cert.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2"
    );
    // rcgen Sha256 uses the first 20 bytes of SHA-256(SPKI DER).
    let digest = digest(&SHA256, cert.public_key().raw);
    let mut ski = [0; 22];
    ski[..2].copy_from_slice(&[4, 20]);
    ski[2..].copy_from_slice(&digest.as_ref()[..20]);
    assert_eq!(extension(cert, "2.5.29.14"), (false, ski.as_slice()));
}

fn assert_leaf_profile(cert: &X509Certificate<'_>, root: &X509Certificate<'_>, id: &str) {
    assert_key_profile(cert);
    assert_eq!(cert.extensions_map().unwrap().len(), 6);
    assert_eq!(cert.issuer(), root.subject());
    assert!(cert.verify_signature(Some(root.public_key())).is_ok());
    assert_eq!(extension(cert, "2.5.29.19"), (true, [0x30, 0].as_slice()));
    assert_eq!(
        extension(cert, "2.5.29.15"),
        (true, [3, 2, 7, 0x80].as_slice())
    );
    assert_eq!(
        extension(cert, "2.5.29.37"),
        (
            false,
            [0x30, 20, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 2, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1,]
                .as_slice()
        )
    );
    let san = cert.subject_alternative_name().unwrap().unwrap();
    assert!(!san.critical);
    let expected = format!("device-{id}.e2e.invalid");
    assert!(matches!(
        san.value.general_names.as_slice(),
        [GeneralName::DNSName(name)] if *name == expected.as_str()
    ));
    let mut aki = [0; 24];
    aki[..4].copy_from_slice(&[0x30, 22, 0x80, 20]);
    aki[4..].copy_from_slice(&extension(root, "2.5.29.14").1[2..]);
    assert_eq!(extension(cert, "2.5.29.35"), (false, aki.as_slice()));
    assert_eq!(
        cert.validity().not_before.timestamp(),
        date_time_ymd(2026, 11, 19).unix_timestamp()
    );
    assert_eq!(
        cert.validity().not_after.timestamp(),
        date_time_ymd(2026, 11, 23).unix_timestamp()
    );
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn generated_root_and_two_distinct_leaves() {
    let provider = default_provider();
    let root_key = generate_key().unwrap();
    let params = root_params().unwrap();
    let root = params.self_signed(&root_key).unwrap();
    let issuer = Issuer::from_params(&params, &root_key);
    let a = issue_leaf("123456789", &issuer, &provider).unwrap();
    let b = issue_leaf("987654321", &issuer, &provider).unwrap();

    let root = parse(root.der()).unwrap();
    assert_key_profile(&root);
    assert_eq!(root.extensions_map().unwrap().len(), 3);
    assert_eq!(root.subject(), root.issuer());
    assert!(root.verify_signature(None).is_ok());
    assert_eq!(
        extension(&root, "2.5.29.19"),
        (true, [0x30, 6, 1, 1, 0xff, 2, 1, 0].as_slice())
    );
    assert_eq!(
        extension(&root, "2.5.29.15"),
        (true, [3, 2, 2, 4].as_slice())
    );
    assert_eq!(
        root.validity().not_before.timestamp(),
        date_time_ymd(2026, 11, 18).unix_timestamp()
    );
    assert_eq!(
        root.validity().not_after.timestamp(),
        date_time_ymd(2026, 11, 26).unix_timestamp()
    );

    let a = parse(a.end_entity_cert().unwrap()).unwrap();
    let b = parse(b.end_entity_cert().unwrap()).unwrap();
    assert_leaf_profile(&a, &root, "123456789");
    assert_leaf_profile(&b, &root, "987654321");
    assert_ne!(a.subject(), b.subject());
    assert_ne!(root.public_key().raw, a.public_key().raw);
    assert_ne!(root.public_key().raw, b.public_key().raw);
    assert_ne!(a.public_key().raw, b.public_key().raw);
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn mismatched_private_key_is_rejected() {
    let provider = default_provider();
    let root = generate_key().unwrap();
    let params = root_params().unwrap();
    let issuer = Issuer::from_params(&params, &root);
    let key = generate_key().unwrap();
    let cert = leaf_params("123456789")
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let other = generate_key().unwrap();
    assert!(import_leaf(cert.der().clone(), &other, &provider).is_err());
    assert!(import_leaf(cert.der().clone(), &key, &provider).is_ok());
    assert!(leaf_params("012345678").is_err());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn system_rng_supplies_distinct_nonzero_nonces() {
    let first = fresh_nonce().unwrap();
    let second = fresh_nonce().unwrap();
    assert!(nonzero(&first));
    assert!(nonzero(&second));
    assert_ne!(first, second);
}
