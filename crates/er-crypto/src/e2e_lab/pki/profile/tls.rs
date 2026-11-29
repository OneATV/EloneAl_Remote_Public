//! TLS-only laboratory fixture. No application messages or session grants.
//! Bounded FIFO primitives are separate from the future attempt driver.

use std::{
    io::{Read, Write},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        Resumption, WebPkiServerVerifier,
    },
    compress::CompressionCache,
    pki_types::{ServerName, SubjectPublicKeyInfoDer, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        NoServerSessionStorage, ServerSessionMemoryCache, WebPkiClientVerifier,
    },
    sign::{Signer, SigningKey, SingleCertAndKey},
    time_provider::TimeProvider,
    version::{TLS12, TLS13},
    CertificateError, ClientConfig, ClientConnection, Connection, DigitallySignedStruct,
    DistinguishedName, Error, HandshakeKind, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, SignatureAlgorithm, SignatureScheme,
};

use super::*;

pub(in crate::e2e_lab) mod pump;
use pump::{Budget, Direction};

pub(in crate::e2e_lab) const ALPN: &[u8] = b"eloneal-e2e-diagnostic-v1";

#[derive(Debug)]
struct FixedTime(UnixTime);

impl TimeProvider for FixedTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(self.0)
    }
}

#[derive(Debug)]
struct PeerPolicy {
    ca: CertificateDer<'static>,
    ca_pin: Pin,
    peer_id: &'static str,
    peer_pin: Pin,
    local_point: Point,
    now: i64,
}

impl PeerPolicy {
    fn check(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        let reject =
            |_| Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure);
        if i64::try_from(now.as_secs()).ok() != Some(self.now)
            || !chain.is_empty()
            || leaf.is_empty()
            || leaf.len() > DER_LIMIT
            || pin(leaf) != self.peer_pin
        {
            return Err(reject(Rejected));
        }
        let root = Root::verify(&self.ca, &self.ca_pin, self.now).map_err(reject)?;
        verify_leaf(
            &root,
            leaf,
            chain,
            &ExpectedLeaf {
                id: self.peer_id,
                pin: self.peer_pin,
            },
            Some(&self.local_point),
        )
        .map_err(reject)?;
        Ok(())
    }
}

#[derive(Debug)]
struct PinnedServer {
    standard: Arc<WebPkiServerVerifier>,
    policy: PeerPolicy,
    observed: Arc<Observations>,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !end_entity.is_empty()
            && end_entity.len() <= DER_LIMIT
            && pin(end_entity) == self.policy.peer_pin
        {
            self.observed
                .server_matching_pin
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Err(error) = self.policy.check(end_entity, intermediates, now) {
            self.observed
                .server_profile_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Err(error);
        }
        self.standard
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.standard.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.standard.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.standard.root_hint_subjects()
    }
}

// Counters observe actual certificate and CertificateVerify reception at
// the target, not just certificate resolver invocation.
#[derive(Debug, Default)]
struct Observations {
    client_certificate: AtomicUsize,
    server_profile_rejected: AtomicUsize,
    client_profile_rejected: AtomicUsize,
    server_matching_pin: AtomicUsize,
    client_matching_pin: AtomicUsize,
    client_signature: AtomicUsize,
    client_sign_prepared: AtomicUsize,
}

// Observe real client signing, not resolver invocation. All cryptographic
// operations remain delegated to the original provider.
#[derive(Debug)]
struct ObservedSigningKey {
    inner: Arc<dyn SigningKey>,
    observed: Arc<Observations>,
}

impl SigningKey for ObservedSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let inner = self.inner.choose_scheme(offered)?;
        Some(Box::new(ObservedSigner {
            inner,
            observed: self.observed.clone(),
        }))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.inner.public_key()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }
}

#[derive(Debug)]
struct ObservedSigner {
    inner: Box<dyn Signer>,
    observed: Arc<Observations>,
}

impl Signer for ObservedSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.observed
            .client_sign_prepared
            .fetch_add(1, Ordering::Relaxed);
        self.inner.sign(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.inner.scheme()
    }
}

#[derive(Debug)]
struct PinnedClient {
    standard: Arc<dyn ClientCertVerifier>,
    policy: PeerPolicy,
    observed: Arc<Observations>,
}

impl ClientCertVerifier for PinnedClient {
    fn offer_client_auth(&self) -> bool {
        self.standard.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.standard.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.standard.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.observed
            .client_certificate
            .fetch_add(1, Ordering::Relaxed);
        if !end_entity.is_empty()
            && end_entity.len() <= DER_LIMIT
            && pin(end_entity) == self.policy.peer_pin
        {
            self.observed
                .client_matching_pin
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Err(error) = self.policy.check(end_entity, intermediates, now) {
            self.observed
                .client_profile_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Err(error);
        }
        self.standard
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.observed
            .client_signature
            .fetch_add(1, Ordering::Relaxed);
        self.standard.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.standard.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.standard.requires_raw_public_keys()
    }
}

#[derive(Clone, Copy)]
pub(in crate::e2e_lab) enum Case {
    Normal,
    WrongServerPin,
    WrongClientPin,
    NoClientCert,
    WrongName,
    WrongAlpn,
    MissingAlpn,
    ClientTls12Only,
    ServerTls12Only,
}

pub(in crate::e2e_lab) struct Pair {
    pub(in crate::e2e_lab) created: Instant,
    client: Connection,
    server: Connection,
    identity: IdentitySnapshot,
    strict: bool,
    observed: Arc<Observations>,
    pub(in crate::e2e_lab) expected_client_pin: [u8; 32],
    pub(in crate::e2e_lab) expected_server_pin: [u8; 32],
    pub(in crate::e2e_lab) root_pin: [u8; 32],
}

// Created from the exact local leaf material and root used by the TLS configs.
#[derive(Clone, Copy, PartialEq, Eq)]
struct IdentitySnapshot {
    client_id: &'static str,
    server_id: &'static str,
    client_pin: Pin,
    server_pin: Pin,
    root_pin: Pin,
}

pub(in crate::e2e_lab) struct EndpointTls {
    connection: Connection,
    identity: IdentitySnapshot,
}

// Proof of synthetic TLS identity only, not a session grant.
pub(in crate::e2e_lab) struct VerifiedIdentity {
    identity: IdentitySnapshot,
    initiator: bool,
}

impl VerifiedIdentity {
    pub(in crate::e2e_lab) fn matches_binding(
        &self,
        binding: &crate::e2e_lab::Binding,
        initiator: bool,
    ) -> bool {
        let b = &binding.0;
        let id = self.identity;
        self.initiator == initiator
            && &b[12..21] == id.client_id.as_bytes()
            && &b[21..30] == id.server_id.as_bytes()
            && b[94..126] == id.client_pin
            && b[126..158] == id.server_pin
            && b[190..222] == id.root_pin
    }
}

impl EndpointTls {
    pub(in crate::e2e_lab) fn is_handshaking(&self) -> bool {
        self.connection.is_handshaking()
    }

    pub(in crate::e2e_lab) fn wants_write(&self) -> bool {
        self.connection.wants_write()
    }

    pub(in crate::e2e_lab) fn reader(&mut self) -> rustls::Reader<'_> {
        self.connection.reader()
    }

    pub(in crate::e2e_lab) fn writer(&mut self) -> rustls::Writer<'_> {
        self.connection.writer()
    }

    pub(in crate::e2e_lab) fn send_close_notify(&mut self) {
        self.connection.send_close_notify();
    }

    pub(in crate::e2e_lab) fn read_tls(&mut self, rd: &mut dyn Read) -> std::io::Result<usize> {
        self.connection.read_tls(rd)
    }

    pub(in crate::e2e_lab) fn write_tls(&mut self, wr: &mut dyn Write) -> std::io::Result<usize> {
        self.connection.write_tls(wr)
    }

    pub(in crate::e2e_lab) fn process_new_packets(&mut self) -> Result<rustls::IoState, Error> {
        self.connection.process_new_packets()
    }

    pub(in crate::e2e_lab) fn verified_identity(&self) -> LabResult<VerifiedIdentity> {
        let tls = &self.connection;
        let initiator = matches!(tls, Connection::Client(_));
        let expected_peer = if initiator {
            self.identity.server_pin
        } else {
            self.identity.client_pin
        };
        if tls.is_handshaking()
            || tls.wants_write()
            || tls.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || tls.alpn_protocol() != Some(ALPN)
            || !matches!(
                tls.handshake_kind(),
                Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
            )
            || !matches!(tls.peer_certificates(), Some([leaf]) if pin(leaf) == expected_peer)
            || matches!(tls, Connection::Server(server) if server.server_name().is_some())
        {
            return Err(Rejected);
        }
        // Full TLS passed strict certificate and delegated signature checks.
        Ok(VerifiedIdentity {
            identity: self.identity,
            initiator,
        })
    }
}

pub(in crate::e2e_lab) struct LabConfigs {
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    name: ServerName<'static>,
    identity: IdentitySnapshot,
    strict: bool,
}

#[derive(Clone, Copy, Debug)]
enum PeerFault {
    San,
    Expired,
    ForeignSigner,
    KeyUsage,
    BasicConstraints,
    DuplicateEku,
    DuplicateOid,
    WrongSpki,
    MalformedKu,
    MalformedBc,
}

fn adversarial_leaf(
    id: &str,
    issuer: &Issuer<'_, &KeyPair>,
    provider: &rustls::crypto::CryptoProvider,
    fault: PeerFault,
) -> LabResult<rustls::sign::CertifiedKey> {
    let key = if matches!(fault, PeerFault::WrongSpki) {
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).map_err(|_| Rejected)?
    } else {
        generate_key()?
    };
    let mut params = leaf_params(id)?;
    match fault {
        PeerFault::San => {
            let other = if id == "123456789" {
                "987654321"
            } else {
                "123456789"
            };
            params.subject_alt_names = leaf_params(other)?.subject_alt_names;
        }
        PeerFault::Expired => {
            params.not_before = date_time_ymd(2026, 11, 18);
            params.not_after = date_time_ymd(2026, 11, 19);
        }
        PeerFault::ForeignSigner => {
            let foreign_key = generate_key()?;
            let foreign_params = root_params()?;
            let foreign = Issuer::from_params(&foreign_params, &foreign_key);
            let cert = params.signed_by(&key, &foreign).map_err(|_| Rejected)?;
            return import_leaf(cert.der().clone(), &key, provider);
        }
        PeerFault::KeyUsage => params.key_usages = vec![KeyUsagePurpose::KeyEncipherment],
        PeerFault::BasicConstraints => params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0)),
        PeerFault::DuplicateEku => params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth),
        PeerFault::DuplicateOid => {
            let ext = rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 37],
                EKU_CLIENT_SERVER.to_vec(),
            );
            params.custom_extensions.push(ext);
        }
        PeerFault::WrongSpki => {}
        PeerFault::MalformedKu | PeerFault::MalformedBc => {
            let (oid, bytes) = if matches!(fault, PeerFault::MalformedKu) {
                params.key_usages.clear();
                ([2, 5, 29, 15], vec![3, 2, 8, 0x80])
            } else {
                params.is_ca = IsCa::NoCa;
                ([2, 5, 29, 19], vec![0x30, 3, 1, 2, 0xff])
            };
            let mut ext = rcgen::CustomExtension::from_oid_content(&oid, bytes);
            ext.set_criticality(true);
            params.custom_extensions.push(ext);
        }
    }
    let cert = params.signed_by(&key, issuer).map_err(|_| Rejected)?;
    // Only the deliberately invalid sender can bypass local certificate
    // parsing. It uses the exact key with which the synthetic leaf was
    // generated. The receiving callback never bypasses any checks.
    let private = PrivatePkcs8KeyDer::from(key.serialize_der());
    let signing_key = provider
        .key_provider
        .load_private_key(private.into())
        .map_err(|_| Rejected)?;
    Ok(rustls::sign::CertifiedKey::new(
        vec![cert.der().clone()],
        signing_key,
    ))
}

impl Pair {
    pub(in crate::e2e_lab) fn new(case: Case, reverse: bool) -> LabResult<Self> {
        Self::prepare(case, reverse).map(|(pair, _)| pair)
    }

    pub(in crate::e2e_lab) fn prepare(case: Case, reverse: bool) -> LabResult<(Self, LabConfigs)> {
        Self::prepare_inner(case, reverse, None)
    }

    fn prepare_inner(
        case: Case,
        reverse: bool,
        adversarial: Option<(bool, PeerFault)>,
    ) -> LabResult<(Self, LabConfigs)> {
        let created = Instant::now();
        let provider = Arc::new(default_provider());
        let root_key = generate_key()?;
        let params = root_params()?;
        let ca = params.self_signed(&root_key).map_err(|_| Rejected)?;
        let issuer = Issuer::from_params(&params, &root_key);
        let (client_id, server_id) = if reverse {
            ("987654321", "123456789")
        } else {
            ("123456789", "987654321")
        };
        let mut client_key = issue_leaf(client_id, &issuer, &provider)?;
        let mut server_key = issue_leaf(server_id, &issuer, &provider)?;
        let client_der = client_key.end_entity_cert().map_err(|_| Rejected)?;
        let server_der = server_key.end_entity_cert().map_err(|_| Rejected)?;
        // Synthetic provisioning inputs created before either connection.
        // Never learn expected pins from received handshake bytes.
        let ca_der = ca.der().clone();
        let ca_pin = pin(&ca_der);
        let mut client_pin = pin(client_der);
        let mut server_pin = pin(server_der);
        let now = date_time_ymd(2026, 11, 20).unix_timestamp();
        let root = Root::verify(&ca_der, &ca_pin, now)?;
        require_key_match(&client_key)?;
        require_key_match(&server_key)?;
        let client_point = verify_leaf(
            &root,
            client_der,
            &[],
            &ExpectedLeaf {
                id: client_id,
                pin: client_pin,
            },
            None,
        )?;
        let server_point = verify_leaf(
            &root,
            server_der,
            &[],
            &ExpectedLeaf {
                id: server_id,
                pin: server_pin,
            },
            Some(&client_point),
        )?;
        if client_pin == server_pin {
            return Err(Rejected);
        }

        // Deliberate bad-peer fixture: the honest receiving verifier is unchanged.
        if let Some((client, fault)) = adversarial {
            if client {
                client_key = adversarial_leaf(client_id, &issuer, &provider, fault)?;
                client_pin = pin(client_key.end_entity_cert().map_err(|_| Rejected)?);
            } else {
                server_key = adversarial_leaf(server_id, &issuer, &provider, fault)?;
                server_pin = pin(server_key.end_entity_cert().map_err(|_| Rejected)?);
            }
        }

        let mut roots = RootCertStore::empty();
        roots.add(ca_der.clone()).map_err(|_| Rejected)?;
        let roots = Arc::new(roots);
        let standard_server =
            WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
                .build()
                .map_err(|_| Rejected)?;
        let standard_client = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .map_err(|_| Rejected)?;
        if !standard_client.offer_client_auth() || !standard_client.client_auth_mandatory() {
            return Err(Rejected);
        }

        let mut expect_server = server_pin;
        let mut expect_client = client_pin;
        if matches!(case, Case::WrongServerPin) {
            expect_server[0] ^= 1;
        }
        if matches!(case, Case::WrongClientPin) {
            expect_client[0] ^= 1;
        }
        let observed = Arc::new(Observations::default());
        client_key.key = Arc::new(ObservedSigningKey {
            inner: client_key.key.clone(),
            observed: observed.clone(),
        });
        if !matches!(adversarial, Some((true, _))) {
            require_key_match(&client_key)?;
        }
        let server_verifier = Arc::new(PinnedServer {
            standard: standard_server,
            observed: observed.clone(),
            policy: PeerPolicy {
                ca: ca_der.clone(),
                ca_pin,
                peer_id: server_id,
                peer_pin: expect_server,
                local_point: client_point,
                now,
            },
        });
        let client_verifier = Arc::new(PinnedClient {
            standard: standard_client,
            policy: PeerPolicy {
                ca: ca_der,
                ca_pin,
                peer_id: client_id,
                peer_pin: expect_client,
                local_point: server_point,
                now,
            },
            observed: observed.clone(),
        });
        let time = Arc::new(FixedTime(UnixTime::since_unix_epoch(Duration::from_secs(
            u64::try_from(now).map_err(|_| Rejected)?,
        ))));
        let client_versions: &[&rustls::SupportedProtocolVersion] =
            if matches!(case, Case::ClientTls12Only) {
                &[&TLS12]
            } else {
                &[&TLS13]
            };
        let client_builder = ClientConfig::builder_with_details(provider.clone(), time.clone())
            .with_protocol_versions(client_versions)
            .map_err(|_| Rejected)?
            .dangerous()
            .with_custom_certificate_verifier(server_verifier);
        let mut client_config = if matches!(case, Case::NoClientCert) {
            client_builder.with_no_client_auth()
        } else {
            client_builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(client_key)))
        };
        client_config.alpn_protocols = match case {
            Case::WrongAlpn => vec![b"wrong-lab-alpn".to_vec()],
            Case::MissingAlpn => vec![],
            _ => vec![ALPN.to_vec()],
        };
        client_config.check_selected_alpn = true;
        client_config.enable_sni = false;
        client_config.enable_early_data = false;
        client_config.enable_secret_extraction = false;
        client_config.resumption = Resumption::disabled();
        client_config.cert_compressors.clear();
        client_config.cert_decompressors.clear();
        client_config.cert_compression_cache = Arc::new(CompressionCache::Disabled);

        let server_versions: &[&rustls::SupportedProtocolVersion] =
            if matches!(case, Case::ServerTls12Only) {
                &[&TLS12]
            } else {
                &[&TLS13]
            };
        let mut server_config = ServerConfig::builder_with_details(provider, time)
            .with_protocol_versions(server_versions)
            .map_err(|_| Rejected)?
            .with_client_cert_verifier(client_verifier)
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(server_key)));
        server_config.alpn_protocols = vec![ALPN.to_vec()];
        server_config.session_storage = Arc::new(NoServerSessionStorage {});
        server_config.send_tls13_tickets = 0;
        server_config.max_tls13_tickets = 0;
        server_config.max_early_data_size = 0;
        server_config.send_half_rtt_data = false;
        server_config.enable_secret_extraction = false;
        server_config.cert_compressors.clear();
        server_config.cert_decompressors.clear();
        server_config.cert_compression_cache = Arc::new(CompressionCache::Disabled);
        if server_config.ticketer.enabled() {
            return Err(Rejected);
        }

        let name = if matches!(case, Case::WrongName) {
            "wrong.e2e.invalid".to_string()
        } else {
            format!("device-{server_id}.e2e.invalid")
        };
        let name = ServerName::try_from(name).map_err(|_| Rejected)?;
        let identity = IdentitySnapshot {
            client_id,
            server_id,
            client_pin,
            server_pin,
            root_pin: ca_pin,
        };
        let configs = LabConfigs {
            identity,
            strict: matches!(case, Case::Normal) && adversarial.is_none(),
            client: Arc::new(client_config),
            server: Arc::new(server_config),
            name,
        };
        let mut client = Connection::Client(
            ClientConnection::new(configs.client.clone(), configs.name.clone())
                .map_err(|_| Rejected)?,
        );
        let mut server = Connection::Server(
            ServerConnection::new(configs.server.clone()).map_err(|_| Rejected)?,
        );
        client.set_buffer_limit(Some(4096));
        server.set_buffer_limit(Some(4096));
        Ok((
            Self {
                created,
                client,
                server,
                identity,
                strict: configs.strict,
                observed,
                expected_client_pin: client_pin,
                expected_server_pin: server_pin,
                root_pin: ca_pin,
            },
            configs,
        ))
    }

    // Only normal synthetic configs enter the integrated driver.
    pub(in crate::e2e_lab) fn into_endpoints(self) -> LabResult<[EndpointTls; 2]> {
        if !self.strict {
            return Err(Rejected);
        }
        Ok([
            EndpointTls {
                connection: self.client,
                identity: self.identity,
            },
            EndpointTls {
                connection: self.server,
                identity: self.identity,
            },
        ])
    }

    // Separate full TLS connections with the same synthetic identities.
    pub(in crate::e2e_lab) fn fresh_pair(&self, configs: &LabConfigs) -> LabResult<Self> {
        if self.identity != configs.identity || self.strict != configs.strict {
            return Err(Rejected);
        }
        let created = Instant::now();
        let mut client = Connection::Client(
            ClientConnection::new(configs.client.clone(), configs.name.clone())
                .map_err(|_| Rejected)?,
        );
        let mut server = Connection::Server(
            ServerConnection::new(configs.server.clone()).map_err(|_| Rejected)?,
        );
        client.set_buffer_limit(Some(4096));
        server.set_buffer_limit(Some(4096));
        Ok(Self {
            created,
            client,
            server,
            identity: configs.identity,
            strict: configs.strict,
            observed: self.observed.clone(),
            expected_client_pin: self.expected_client_pin,
            expected_server_pin: self.expected_server_pin,
            root_pin: self.root_pin,
        })
    }

    fn drive(&mut self, chunk: usize) -> LabResult<()> {
        if !(1..=4096).contains(&chunk) {
            return Err(Rejected);
        }
        let mut budget = Budget::new(self.created);
        let mut directions = [Direction::default(), Direction::default()];
        loop {
            budget.charge()?;
            if !self.client.is_handshaking()
                && !self.server.is_handshaking()
                && !self.client.wants_write()
                && !self.server.wants_write()
                && directions.iter().all(Direction::empty)
            {
                break;
            }
            let a = transfer(
                &mut self.client,
                &mut self.server,
                chunk,
                &mut directions[0],
                &mut budget,
            )?;
            let b = transfer(
                &mut self.server,
                &mut self.client,
                chunk,
                &mut directions[1],
                &mut budget,
            )?;
            if a + b == 0 || !directions.iter().all(Direction::consistent) {
                return Err(Rejected);
            }
        }
        budget.charge()?;
        Ok(())
    }

    fn run(&mut self, chunk: usize) -> LabResult<()> {
        self.drive(chunk)?;
        // No application data is ever written by the strict smoke fixture.
        for (conn, expected) in [
            (&self.client, self.expected_server_pin),
            (&self.server, self.expected_client_pin),
        ] {
            if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
                || conn.alpn_protocol() != Some(ALPN)
                || !matches!(
                    conn.handshake_kind(),
                    Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
                )
                || !matches!(conn.peer_certificates(),
                    Some([leaf]) if pin(leaf) == expected)
            {
                return Err(Rejected);
            }
        }
        if let Connection::Server(server) = &self.server {
            if server.server_name().is_some() {
                return Err(Rejected);
            }
        }
        Ok(())
    }
}

// Deterministic handshake schedule on the bounded FIFO. The forthcoming
// application driver will own independent phase deadlines, local events,
// deliberate delayed delivery, authenticated closure and terminal outcomes.
fn transfer(
    from: &mut Connection,
    to: &mut Connection,
    chunk: usize,
    direction: &mut Direction,
    budget: &mut Budget,
) -> LabResult<usize> {
    let mut written = 0;
    if from.wants_write() {
        budget.charge()?;
        written = from
            .write_tls(&mut direction.writer(budget, chunk))
            .map_err(|_| Rejected)?;
        if written == 0 {
            return Err(Rejected);
        }
    }
    let delivered = direction.deliver(chunk, budget)?;
    let mut consumed = 0;
    while consumed < delivered {
        budget.charge()?;
        let n = to
            .read_tls(&mut direction.reader(budget, delivered - consumed))
            .map_err(|_| Rejected)?;
        if n == 0 || n > delivered - consumed {
            return Err(Rejected);
        }
        consumed += n;
        budget.charge()?;
        let state = to.process_new_packets().map_err(|_| Rejected)?;
        if state.plaintext_bytes_to_read() != 0 || state.peer_has_closed() {
            return Err(Rejected);
        }
    }
    Ok(written + consumed)
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn full_tls13_mtls_both_roles_and_single_byte_delivery() {
    for (reverse, chunk) in [(false, 4096), (true, 1)] {
        let mut pair = Pair::new(Case::Normal, reverse).unwrap();
        pair.run(chunk).unwrap();
        assert_eq!(pair.observed.client_certificate.load(Ordering::Relaxed), 1);
        assert_eq!(pair.observed.client_signature.load(Ordering::Relaxed), 1);
        assert_eq!(
            pair.observed.client_sign_prepared.load(Ordering::Relaxed),
            1
        );
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn wrong_server_pin_rejected_before_target_receives_client_certificate() {
    let mut pair = Pair::new(Case::WrongServerPin, false).unwrap();
    assert!(pair.run(4096).is_err());
    assert_eq!(pair.observed.client_certificate.load(Ordering::Relaxed), 0);
    assert_eq!(pair.observed.client_signature.load(Ordering::Relaxed), 0);
    assert_eq!(
        pair.observed.client_sign_prepared.load(Ordering::Relaxed),
        0
    );
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn wrong_client_pin_rejected_at_target() {
    let mut pair = Pair::new(Case::WrongClientPin, false).unwrap();
    assert!(pair.run(4096).is_err());
    assert_eq!(pair.observed.client_certificate.load(Ordering::Relaxed), 1);
    assert_eq!(pair.observed.client_signature.load(Ordering::Relaxed), 0);
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn client_certificate_is_mandatory() {
    let mut pair = Pair::new(Case::NoClientCert, false).unwrap();
    assert!(pair.run(4096).is_err());
    assert_eq!(pair.observed.client_certificate.load(Ordering::Relaxed), 0);
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn wrong_standard_server_name_and_wrong_or_missing_alpn_never_complete() {
    for case in [Case::WrongName, Case::WrongAlpn, Case::MissingAlpn] {
        let mut pair = Pair::new(case, false).unwrap();
        assert!(pair.run(4096).is_err());
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn tls12_only_peer_cannot_negotiate_in_either_role() {
    for case in [Case::ClientTls12Only, Case::ServerTls12Only] {
        let mut pair = Pair::new(case, false).unwrap();
        assert!(pair.run(4096).is_err());
        assert_eq!(pair.observed.client_certificate.load(Ordering::Relaxed), 0);
        assert_ne!(
            pair.client.protocol_version(),
            Some(ProtocolVersion::TLSv1_2)
        );
        assert_ne!(
            pair.server.protocol_version(),
            Some(ProtocolVersion::TLSv1_2)
        );
    }
    Pair::new(Case::Normal, false).unwrap().run(4096).unwrap();
}

// Only the separate ticket/early-data control uses permissive resumption
// settings. No application state machine or product API is reachable here.
fn reconnect(
    pair: &mut Pair,
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    name: ServerName<'static>,
) {
    // The ticket control may replace configs; it is never an integrated endpoint.
    pair.strict = false;
    pair.created = Instant::now();
    pair.client = Connection::Client(ClientConnection::new(client, name).unwrap());
    pair.server = Connection::Server(ServerConnection::new(server).unwrap());
    pair.client.set_buffer_limit(Some(4096));
    pair.server.set_buffer_limit(Some(4096));
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn actual_ticket_and_early_data_offer_cannot_resume_strict_server() {
    const PROBE: &[u8] = b"synthetic early-data probe";
    for strict in [false, true] {
        let (mut pair, configs) = Pair::prepare(Case::Normal, false).unwrap();
        let mut control_client = (*configs.client).clone();
        control_client.resumption = Resumption::in_memory_sessions(8);
        control_client.enable_early_data = true;
        let control_client = Arc::new(control_client);

        let mut control_server = (*configs.server).clone();
        control_server.session_storage = ServerSessionMemoryCache::new(8);
        control_server.send_tls13_tickets = 1;
        control_server.max_early_data_size = 256;
        let control_server = Arc::new(control_server);
        reconnect(
            &mut pair,
            control_client.clone(),
            control_server.clone(),
            configs.name.clone(),
        );
        pair.run(4096).unwrap();
        let Connection::Client(client) = &pair.client else {
            panic!("client role")
        };
        assert!(client.tls13_tickets_received() >= 1);

        let server = if strict {
            configs.server
        } else {
            control_server
        };
        reconnect(&mut pair, control_client, server, configs.name);
        let Connection::Client(client) = &mut pair.client else {
            panic!("client role")
        };
        // An actual cached TLS 1.3 ticket enabled 0-RTT on this new connection.
        // Write the probe before the handshake transfers any peer response.
        client
            .early_data()
            .expect("real 0-RTT offer")
            .write_all(PROBE)
            .unwrap();
        let cert_count = pair.observed.client_certificate.load(Ordering::Relaxed);
        pair.drive(4096).unwrap();
        let Connection::Client(client) = &pair.client else {
            panic!("client role")
        };
        let Connection::Server(server) = &mut pair.server else {
            panic!("server role")
        };
        if strict {
            assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(server.alpn_protocol(), Some(ALPN));
            assert!(!client.is_early_data_accepted());
            assert!(server.early_data().is_none());
            assert_eq!(client.tls13_tickets_received(), 0);
            assert_eq!(
                pair.observed.client_certificate.load(Ordering::Relaxed),
                cert_count + 1
            );
        } else {
            // Positive control: the exact offer mechanism actually resumes.
            assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
            assert_eq!(server.handshake_kind(), Some(HandshakeKind::Resumed));
            assert!(client.is_early_data_accepted());
            let mut actual = [0; PROBE.len()];
            server
                .early_data()
                .expect("control accepted early data")
                .read_exact(&mut actual)
                .unwrap();
            assert_eq!(actual.as_slice(), PROBE);
        }
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn strict_connections_issue_no_tickets_or_early_data() {
    let (mut pair, configs) = Pair::prepare(Case::Normal, false).unwrap();
    for _ in 0..2 {
        reconnect(
            &mut pair,
            configs.client.clone(),
            configs.server.clone(),
            configs.name.clone(),
        );
        let Connection::Client(client) = &mut pair.client else {
            panic!("client role")
        };
        assert!(client.early_data().is_none());
        pair.run(4096).unwrap();
        let Connection::Client(client) = &pair.client else {
            panic!("client role")
        };
        assert_eq!(client.tls13_tickets_received(), 0);
        assert!(!client.is_early_data_accepted());
    }
    assert_eq!(
        pair.observed.client_sign_prepared.load(Ordering::Relaxed),
        2
    );
}

// Bounded capture of one actual application record from the synthetic peer.
// The record contains no real credentials or product data.
fn capture_probe(client: &mut Connection, probe: &[u8], out: &mut [u8; 4096]) -> usize {
    assert!(!client.wants_write());
    client.writer().write_all(probe).unwrap();
    let mut sink = out.as_mut_slice();
    let n = client.write_tls(&mut sink).unwrap();
    assert!(n > probe.len() && n <= 4096);
    assert!(!client.wants_write());
    n
}

fn inject_probe(server: &mut Connection, bytes: &[u8]) -> LabResult<usize> {
    let mut budget = Budget::new(Instant::now());
    let mut direction = Direction::default();
    direction
        .writer(&mut budget, 4096)
        .write_all(bytes)
        .map_err(|_| Rejected)?;
    direction.deliver(4096, &mut budget)?;
    let mut consumed = 0;
    let mut plaintext = 0;
    while consumed < bytes.len() {
        budget.charge()?;
        let n = server
            .read_tls(&mut direction.reader(&mut budget, 4096))
            .map_err(|_| Rejected)?;
        if n == 0 {
            return Err(Rejected);
        }
        consumed += n;
        budget.charge()?;
        let state = server.process_new_packets().map_err(|_| Rejected)?;
        plaintext = state.plaintext_bytes_to_read();
        if state.peer_has_closed() {
            return Err(Rejected);
        }
    }
    assert!(direction.consistent());
    Ok(plaintext)
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn captured_ciphertext_fails_on_fresh_full_tls_with_same_identities() {
    const PROBE: &[u8] = b"synthetic diagnostic record";
    let (mut old, configs) = Pair::prepare(Case::Normal, false).unwrap();
    old.run(4096).unwrap();
    let mut captured = [0; 4096];
    let n = capture_probe(&mut old.client, PROBE, &mut captured);
    assert_eq!(
        inject_probe(&mut old.server, &captured[..n]).unwrap(),
        PROBE.len()
    );
    let mut clear = [0; PROBE.len()];
    old.server.reader().read_exact(&mut clear).unwrap();
    assert_eq!(clear.as_slice(), PROBE);

    let mut fresh = old.fresh_pair(&configs).unwrap();
    fresh.run(4096).unwrap();
    assert!(inject_probe(&mut fresh.server, &captured[..n]).is_err());
    let mut byte = [0; 1];
    assert!(!matches!(fresh.server.reader().read(&mut byte), Ok(n) if n != 0));

    // Same identities, same plaintext, fresh ciphertext: positive control.
    let mut control = old.fresh_pair(&configs).unwrap();
    control.run(4096).unwrap();
    let mut new_record = [0; 4096];
    let len = capture_probe(&mut control.client, PROBE, &mut new_record);
    assert_eq!(
        inject_probe(&mut control.server, &new_record[..len]).unwrap(),
        PROBE.len()
    );
    control.server.reader().read_exact(&mut clear).unwrap();
    assert_eq!(clear.as_slice(), PROBE);
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn signed_invalid_profile_peers_reach_strict_tls_callback_with_matching_pin() {
    for client in [false, true] {
        for fault in [
            PeerFault::San,
            PeerFault::Expired,
            PeerFault::ForeignSigner,
            PeerFault::KeyUsage,
            PeerFault::BasicConstraints,
            PeerFault::DuplicateEku,
            PeerFault::DuplicateOid,
            PeerFault::WrongSpki,
            PeerFault::MalformedKu,
            PeerFault::MalformedBc,
        ] {
            let (mut pair, _) =
                Pair::prepare_inner(Case::Normal, false, Some((client, fault))).unwrap();
            assert!(pair.run(4096).is_err(), "client={client} fault={fault:?}");
            let (expected, other, matching) = if client {
                (
                    &pair.observed.client_profile_rejected,
                    &pair.observed.server_profile_rejected,
                    &pair.observed.client_matching_pin,
                )
            } else {
                (
                    &pair.observed.server_profile_rejected,
                    &pair.observed.client_profile_rejected,
                    &pair.observed.server_matching_pin,
                )
            };
            assert_eq!(matching.load(Ordering::Relaxed), 1);
            assert_eq!(
                expected.load(Ordering::Relaxed),
                1,
                "client={client} fault={fault:?}"
            );
            assert_eq!(other.load(Ordering::Relaxed), 0);
            assert!(pair.into_endpoints().is_err());
        }
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn verified_identity_checks_both_roles_after_completed_full_mtls() {
    for reverse in [false, true] {
        let mut pair = Pair::new(Case::Normal, reverse).unwrap();
        pair.run(4096).unwrap();
        let id = pair.identity;
        let mut bytes = crate::e2e_lab::binding().0;
        bytes[12..21].copy_from_slice(id.client_id.as_bytes());
        bytes[21..30].copy_from_slice(id.server_id.as_bytes());
        bytes[94..126].copy_from_slice(&id.client_pin);
        bytes[126..158].copy_from_slice(&id.server_pin);
        bytes[190..222].copy_from_slice(&id.root_pin);
        let endpoints = pair.into_endpoints().unwrap();
        for (index, endpoint) in endpoints.iter().enumerate() {
            let verified = endpoint.verified_identity().unwrap();
            let binding = crate::e2e_lab::Binding::from_local(bytes).unwrap();
            assert!(verified.matches_binding(&binding, index == 0));
            assert!(!verified.matches_binding(&binding, index != 0));
            for offset in [12, 21, 94, 126, 190] {
                let mut wrong = bytes;
                if offset == 12 || offset == 21 {
                    wrong[offset + 8] = b'5';
                } else {
                    wrong[offset] ^= 1;
                }
                let wrong = crate::e2e_lab::Binding::from_local(wrong).unwrap();
                assert!(!verified.matches_binding(&wrong, index == 0));
            }
        }
    }
}

#[derive(Debug)]
struct OpaquePublicKey(Arc<dyn SigningKey>);

impl SigningKey for OpaquePublicKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.0.choose_scheme(offered)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        None
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn unknown_provider_key_match_is_rejected_by_constructor_gate() {
    let provider = default_provider();
    let key = generate_key().unwrap();
    let params = root_params().unwrap();
    let issuer = Issuer::from_params(&params, &key);
    for id in ["123456789", "987654321"] {
        let mut identity = issue_leaf(id, &issuer, &provider).unwrap();
        assert!(require_key_match(&identity).is_ok());
        identity.key = Arc::new(OpaquePublicKey(identity.key.clone()));
        assert!(matches!(
            identity.keys_match(),
            Err(Error::InconsistentKeys(rustls::InconsistentKeys::Unknown))
        ));
        assert!(require_key_match(&identity).is_err());
    }
}
