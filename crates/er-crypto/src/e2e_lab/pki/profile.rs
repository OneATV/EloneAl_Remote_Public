//! Exact synthetic certificate profile. Additional to, never a substitute
//! for, the standard TLS chain, name and handshake-signature verifier.

use super::*;

pub(in crate::e2e_lab) mod tls;

// The canonical DER prefix of a P-256 SubjectPublicKeyInfo with a 65-byte
// uncompressed point. Comparing the fixed encoding avoids accepting alternate
// curve parameters, explicit curves, compressed points or nonzero padding.
// No elliptic curve arithmetic is implemented here.
const SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const ROOT_CN: &str = "EloneAl synthetic laboratory CA";
type Pin = [u8; 32];
type Point = [u8; 65];

fn pin(der: &[u8]) -> Pin {
    digest(&SHA256, der).as_ref().try_into().unwrap()
}

fn pinned_parse<'a>(der: &'a [u8], expected: &Pin) -> LabResult<X509Certificate<'a>> {
    if der.is_empty() || der.len() > DER_LIMIT || !nonzero(expected) || &pin(der) != expected {
        return Err(Rejected);
    }
    parse(der)
}

fn require_extension(
    cert: &X509Certificate<'_>,
    oid: &str,
    critical: bool,
    exact: &[u8],
) -> LabResult<()> {
    let mut matches = cert
        .extensions()
        .iter()
        .filter(|ext| ext.oid.to_id_string() == oid);
    let ext = matches.next().ok_or(Rejected)?;
    if matches.next().is_some() || ext.critical != critical || ext.value != exact {
        return Err(Rejected);
    }
    Ok(())
}

fn ski(cert: &X509Certificate<'_>) -> [u8; 22] {
    let hash = digest(&SHA256, cert.public_key().raw);
    let mut value = [0; 22];
    value[..2].copy_from_slice(&[4, 20]);
    value[2..].copy_from_slice(&hash.as_ref()[..20]);
    value
}

fn subject_is(cert: &X509Certificate<'_>, expected: &str) -> bool {
    cert.subject().iter_attributes().count() == 1
        && cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            == Some(expected)
}

fn check_common(cert: &X509Certificate<'_>, now: i64, extension_count: usize) -> LabResult<Point> {
    let start = cert.validity().not_before.timestamp();
    let end = cert.validity().not_after.timestamp();
    if cert.version() != X509Version::V3
        || cert.signature_algorithm.algorithm.to_id_string() != ECDSA_SHA256
        || cert.signature_algorithm.parameters.is_some()
        || cert.tbs_certificate.signature != cert.signature_algorithm
        || cert.signature_value.unused_bits != 0
        || start >= end
        || now < start
        || now > end
        || cert.extensions_map().map_err(|_| Rejected)?.len() != extension_count
    {
        return Err(Rejected);
    }

    let spki = cert.public_key().raw;
    let point: Point = spki
        .strip_prefix(SPKI_PREFIX)
        .ok_or(Rejected)?
        .try_into()
        .map_err(|_| Rejected)?;
    if point[0] != 4 {
        return Err(Rejected);
    }
    require_extension(cert, "2.5.29.14", false, &ski(cert))?;
    Ok(point)
}

struct Root<'a> {
    cert: X509Certificate<'a>,
    point: Point,
    now: i64,
}

impl<'a> Root<'a> {
    fn verify(der: &'a [u8], expected: &Pin, now: i64) -> LabResult<Self> {
        let cert = pinned_parse(der, expected)?;
        let point = check_common(&cert, now, 3)?;
        if !subject_is(&cert, ROOT_CN) || cert.issuer() != cert.subject() {
            return Err(Rejected);
        }
        require_extension(&cert, "2.5.29.19", true, &[0x30, 6, 1, 1, 0xff, 2, 1, 0])?;
        require_extension(&cert, "2.5.29.15", true, &[3, 2, 2, 4])?;
        cert.verify_signature(None).map_err(|_| Rejected)?;
        Ok(Self { cert, point, now })
    }
}

struct ExpectedLeaf<'a> {
    id: &'a str,
    pin: Pin,
}

// These are the only two accepted DER encodings of the unordered set
// {clientAuth, serverAuth}; duplicates, extra OIDs and tails cannot match.
const EKU_CLIENT_SERVER: &[u8] = &[
    0x30, 20, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 2, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1,
];
const EKU_SERVER_CLIENT: &[u8] = &[
    0x30, 20, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 2,
];

fn verify_leaf(
    root: &Root<'_>,
    der: &[u8],
    intermediates: &[CertificateDer<'_>],
    expected: &ExpectedLeaf<'_>,
    other_point: Option<&Point>,
) -> LabResult<Point> {
    // No chain intermediates are permitted, even if valid.
    if !intermediates.is_empty() || !valid_id(expected.id.as_bytes()) {
        return Err(Rejected);
    }
    let cert = pinned_parse(der, &expected.pin)?;
    let point = check_common(&cert, root.now, 6)?;
    let start = cert.validity().not_before.timestamp();
    let end = cert.validity().not_after.timestamp();
    let dns = format!("device-{}.e2e.invalid", expected.id);
    if !subject_is(&cert, &dns)
        || cert.issuer() != root.cert.subject()
        || start < root.cert.validity().not_before.timestamp()
        || end > root.cert.validity().not_after.timestamp()
        || end
            .checked_sub(start)
            .is_none_or(|seconds| seconds > 7 * 86400)
        || point == root.point
        || other_point == Some(&point)
    {
        return Err(Rejected);
    }
    require_extension(&cert, "2.5.29.19", true, &[0x30, 0])?;
    require_extension(&cert, "2.5.29.15", true, &[3, 2, 7, 0x80])?;
    require_extension(&cert, "2.5.29.37", false, EKU_CLIENT_SERVER)
        .or_else(|_| require_extension(&cert, "2.5.29.37", false, EKU_SERVER_CLIENT))?;

    // Exact DER for a single DNS SAN in the fixed, canonical lab namespace.
    let length = dns.len() as u8;
    let mut san = vec![0x30, length + 2, 0x82, length];
    san.extend_from_slice(dns.as_bytes());
    require_extension(&cert, "2.5.29.17", false, &san)?;

    let mut aki = [0; 24];
    aki[..4].copy_from_slice(&[0x30, 22, 0x80, 20]);
    aki[4..].copy_from_slice(&ski(&root.cert)[2..]);
    require_extension(&cert, "2.5.29.35", false, &aki)?;
    cert.verify_signature(Some(root.cert.public_key()))
        .map_err(|_| Rejected)?;
    Ok(point)
}

// All freshly minted pins below are local test expectations; the eventual
// endpoint verifier must receive them from independent local provisioning.
fn verify_expected(
    root: &Root<'_>,
    der: &[u8],
    id: &str,
    other: Option<&Point>,
) -> LabResult<Point> {
    verify_leaf(root, der, &[], &ExpectedLeaf { id, pin: pin(der) }, other)
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn exact_profile_positive_and_time_boundaries() {
    let key = generate_key().unwrap();
    let params = root_params().unwrap();
    let ca = params.self_signed(&key).unwrap();
    let issuer = Issuer::from_params(&params, &key);
    let leaf_key = generate_key().unwrap();
    let leaf = leaf_params("123456789")
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let ca_pin = pin(ca.der());
    let root_start = params.not_before.unix_timestamp();
    let root_end = params.not_after.unix_timestamp();
    let start = date_time_ymd(2026, 11, 19).unix_timestamp();
    let end = date_time_ymd(2026, 11, 23).unix_timestamp();

    for now in [root_start, root_end] {
        assert!(Root::verify(ca.der(), &ca_pin, now).is_ok());
    }
    for now in [root_start - 1, root_end + 1] {
        assert!(Root::verify(ca.der(), &ca_pin, now).is_err());
    }
    for now in [start, end] {
        let root = Root::verify(ca.der(), &ca_pin, now).unwrap();
        assert!(verify_expected(&root, leaf.der(), "123456789", None).is_ok());
    }
    for now in [start - 1, end + 1] {
        let root = Root::verify(ca.der(), &ca_pin, now).unwrap();
        assert!(verify_expected(&root, leaf.der(), "123456789", None).is_err());
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn rejects_pins_extra_chain_and_der_bounds() {
    let key = generate_key().unwrap();
    let params = root_params().unwrap();
    let ca = params.self_signed(&key).unwrap();
    let issuer = Issuer::from_params(&params, &key);
    let leaf_key = generate_key().unwrap();
    let leaf = leaf_params("123456789")
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let now = date_time_ymd(2026, 11, 20).unix_timestamp();
    let ca_pin = pin(ca.der());
    let root = Root::verify(ca.der(), &ca_pin, now).unwrap();
    let expected = ExpectedLeaf {
        id: "123456789",
        pin: pin(leaf.der()),
    };
    assert!(verify_leaf(&root, leaf.der(), &[], &expected, None).is_ok());
    let mut bad = ca_pin;
    bad[0] ^= 1;
    assert!(Root::verify(ca.der(), &bad, now).is_err());
    let mut bad = expected.pin;
    bad[0] ^= 1;
    assert!(verify_leaf(
        &root,
        leaf.der(),
        &[],
        &ExpectedLeaf {
            pin: bad,
            ..expected
        },
        None,
    )
    .is_err());
    assert!(verify_leaf(&root, leaf.der(), &[ca.der().clone()], &expected, None).is_err());
    let mut tail = leaf.der().to_vec();
    tail.push(0);
    for wrong in [
        Vec::new(),
        vec![0; DER_LIMIT + 1],
        tail,
        leaf.der()[..leaf.der().len() - 1].to_vec(),
    ] {
        assert!(verify_expected(&root, &wrong, "123456789", None).is_err());
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn rejects_signed_wrong_profiles_with_matching_pins() {
    let key = generate_key().unwrap();
    let params = root_params().unwrap();
    let ca = params.self_signed(&key).unwrap();
    let issuer = Issuer::from_params(&params, &key);
    let now = date_time_ymd(2026, 11, 20).unix_timestamp();
    let root = Root::verify(ca.der(), &pin(ca.der()), now).unwrap();
    let leaf_key = generate_key().unwrap();

    // Change a single profile property; every leaf has a matching local pin
    // and is signed by the selected root.
    for case in 0..9 {
        let mut leaf = leaf_params("123456789").unwrap();
        match case {
            0 => leaf.is_ca = IsCa::NoCa,
            1 => leaf.key_usages = vec![KeyUsagePurpose::KeyEncipherment],
            2 => leaf.extended_key_usages.clear(),
            3 => leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth],
            4 => leaf
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ClientAuth),
            5 => leaf.use_authority_key_identifier_extension = false,
            6 => {
                leaf.subject_alt_names = leaf_params("987654321").unwrap().subject_alt_names;
            }
            7 => {
                leaf.subject_alt_names
                    .extend(leaf_params("987654321").unwrap().subject_alt_names);
            }
            8 => leaf.not_before = date_time_ymd(2026, 11, 18),
            _ => unreachable!(),
        }
        if case == 8 {
            leaf.not_after = date_time_ymd(2026, 11, 26);
        }
        let cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        assert!(
            verify_expected(&root, cert.der(), "123456789", None).is_err(),
            "case {case}"
        );
    }
    let cert = leaf_params("123456789")
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    assert!(verify_expected(&root, cert.der(), "123456789", None).is_ok());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn rejects_shared_points_and_foreign_signer() {
    let key = generate_key().unwrap();
    let params = root_params().unwrap();
    let ca = params.self_signed(&key).unwrap();
    let issuer = Issuer::from_params(&params, &key);
    let now = date_time_ymd(2026, 11, 20).unix_timestamp();
    let root = Root::verify(ca.der(), &pin(ca.der()), now).unwrap();
    let leaf_key = generate_key().unwrap();
    let a = leaf_params("123456789")
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let b = leaf_params("987654321")
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let point = verify_expected(&root, a.der(), "123456789", None).unwrap();
    assert!(verify_expected(&root, b.der(), "987654321", Some(&point)).is_err());
    let separate = generate_key().unwrap();
    let good = leaf_params("987654321")
        .unwrap()
        .signed_by(&separate, &issuer)
        .unwrap();
    assert!(verify_expected(&root, good.der(), "987654321", Some(&point)).is_ok());

    let reused_root = leaf_params("123456789")
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    assert!(verify_expected(&root, reused_root.der(), "123456789", None).is_err());
    let foreign = generate_key().unwrap();
    let foreign_issuer = Issuer::from_params(&params, &foreign);
    let foreign_leaf = leaf_params("123456789")
        .unwrap()
        .signed_by(&leaf_key, &foreign_issuer)
        .unwrap();
    assert!(verify_expected(&root, foreign_leaf.der(), "123456789", None).is_err());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn signed_wrong_ca_constraints_and_usage_are_rejected_with_matching_pin() {
    let key = generate_key().unwrap();
    let now = date_time_ymd(2026, 11, 20).unix_timestamp();
    for case in 0..5 {
        let mut params = root_params().unwrap();
        match case {
            0 => params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained),
            1 => params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1)),
            2 => params.is_ca = IsCa::ExplicitNoCa,
            3 => params.key_usages = vec![KeyUsagePurpose::DigitalSignature],
            4 => params.key_usages.push(KeyUsagePurpose::DigitalSignature),
            _ => unreachable!(),
        }
        let cert = params.self_signed(&key).unwrap();
        assert!(
            Root::verify(cert.der(), &pin(cert.der()), now).is_err(),
            "case {case}"
        );
    }
    let good = root_params().unwrap().self_signed(&key).unwrap();
    assert!(Root::verify(good.der(), &pin(good.der()), now).is_ok());
}
