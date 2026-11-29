//! Trusted-device prototype: standard mutual TLS 1.3, no application
//! permissions. Not a Quick-password verifier or live session integration.
//! Credentials and expected peer leaf pins must come from independently
//! trusted local provisioning, never from routing/consent responses.

use std::io::{Read, Write};
use std::sync::Arc;

use ring::digest::{digest, SHA256};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        Resumption, WebPkiServerVerifier,
    },
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        NoServerSessionStorage, WebPkiClientVerifier,
    },
    CertificateError, ClientConfig, ClientConnection, Connection, DigitallySignedStruct,
    DistinguishedName, Error, HandshakeKind, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, SignatureScheme,
};

const ALPN: &[u8] = b"eloneal-trusted-prototype-v1";
const MAX_CERT_BYTES: usize = 16 * 1024;
const TLS_BUFFER_LIMIT: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsError {
    Credentials,
    Configuration,
    Transport,
    Handshake,
    Incomplete,
    Rejected,
}

// No Debug/Clone on the credential container: never log private keys.
pub struct TrustedCredentials {
    pub root: CertificateDer<'static>,
    pub local: CertificateDer<'static>,
    pub private_key: PrivateKeyDer<'static>,
    pub peer_leaf_sha256: [u8; 32],
}

fn fingerprint(cert: &CertificateDer<'_>) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest(&SHA256, cert.as_ref()).as_ref());
    out
}

fn bounded_cert(cert: &CertificateDer<'_>) -> bool {
    !cert.is_empty() && cert.len() <= MAX_CERT_BYTES
}

fn check_peer(
    leaf: &CertificateDer<'_>,
    chain: &[CertificateDer<'_>],
    pin: &[u8; 32],
) -> Result<(), Error> {
    if !bounded_cert(leaf) || !chain.is_empty() || fingerprint(leaf) != *pin {
        return Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct PinnedServer {
    standard: Arc<WebPkiServerVerifier>,
    pin: [u8; 32],
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        check_peer(leaf, chain, &self.pin)?;
        self.standard.verify_server_cert(leaf, chain, name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard.verify_tls12_signature(msg, cert, sig)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard.verify_tls13_signature(msg, cert, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.standard.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct PinnedClient {
    standard: Arc<dyn ClientCertVerifier>,
    pin: [u8; 32],
}

impl ClientCertVerifier for PinnedClient {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.standard.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        check_peer(leaf, chain, &self.pin)?;
        self.standard.verify_client_cert(leaf, chain, now)
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard.verify_tls12_signature(msg, cert, sig)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard.verify_tls13_signature(msg, cert, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.standard.supported_verify_schemes()
    }
}

impl TrustedCredentials {
    fn roots(&self) -> Result<Arc<RootCertStore>, TlsError> {
        if !bounded_cert(&self.root)
            || !bounded_cert(&self.local)
            || self.peer_leaf_sha256 == [0; 32]
            || self.peer_leaf_sha256 == fingerprint(&self.local)
            || self.peer_leaf_sha256 == fingerprint(&self.root)
            || self.local == self.root
        {
            return Err(TlsError::Credentials);
        }
        let mut roots = RootCertStore::empty();
        roots.add(self.root.clone()).map_err(|_| TlsError::Credentials)?;
        Ok(Arc::new(roots))
    }
}

/// Only handshake I/O is exposed before verification. A transport owner
/// must enforce its own total bytes, deadline, context and cancellation.
/// No socket, capture, input or network route is created here.
pub struct TrustedHandshake {
    inner: Option<Connection>,
    pin: [u8; 32],
    local_pin: [u8; 32],
    role: TrustedRole,
}

impl TrustedHandshake {
    pub fn viewer(
        credentials: TrustedCredentials,
        expected_host_name: ServerName<'static>,
    ) -> Result<Self, TlsError> {
        let roots = credentials.roots()?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .map_err(|_| TlsError::Configuration)?;
        let pin = credentials.peer_leaf_sha256;
        let local_pin = fingerprint(&credentials.local);
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| TlsError::Configuration)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedServer {
                standard: verifier,
                pin,
            }))
            .with_client_auth_cert(vec![credentials.local], credentials.private_key)
            .map_err(|_| TlsError::Credentials)?;
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.enable_early_data = false;
        config.resumption = Resumption::disabled();
        config.enable_secret_extraction = false;
        let conn = ClientConnection::new(Arc::new(config), expected_host_name)
            .map_err(|_| TlsError::Configuration)?;
        Ok(Self::new(Connection::Client(conn), pin, local_pin, TrustedRole::Viewer))
    }

    pub fn host(credentials: TrustedCredentials) -> Result<Self, TlsError> {
        let roots = credentials.roots()?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .map_err(|_| TlsError::Configuration)?;
        let pin = credentials.peer_leaf_sha256;
        let local_pin = fingerprint(&credentials.local);
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| TlsError::Configuration)?
            .with_client_cert_verifier(Arc::new(PinnedClient {
                standard: verifier,
                pin,
            }))
            .with_single_cert(vec![credentials.local], credentials.private_key)
            .map_err(|_| TlsError::Credentials)?;
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        config.send_half_rtt_data = false;
        config.enable_secret_extraction = false;
        let conn = ServerConnection::new(Arc::new(config))
            .map_err(|_| TlsError::Configuration)?;
        Ok(Self::new(Connection::Server(conn), pin, local_pin, TrustedRole::Host))
    }

    fn new(mut conn: Connection, pin: [u8; 32], local_pin: [u8; 32], role: TrustedRole) -> Self {
        conn.set_buffer_limit(Some(TLS_BUFFER_LIMIT));
        Self { inner: Some(conn), pin, local_pin, role }
    }

    pub fn wants_write(&self) -> bool {
        self.inner.as_ref().is_some_and(|c| c.wants_write())
    }

    pub fn write_tls(&mut self, out: &mut dyn Write) -> Result<usize, TlsError> {
        let result = self.inner.as_mut().ok_or(TlsError::Rejected)?.write_tls(out);
        match result {
            Ok(n) => Ok(n),
            Err(_) => {
                self.inner = None;
                Err(TlsError::Transport)
            }
        }
    }

    /// No application data may arrive before the handshake-only boundary
    /// completes. Transport EOF or a processing error permanently retires it.
    pub fn read_tls(&mut self, input: &mut dyn Read) -> Result<usize, TlsError> {
        let conn = self.inner.as_mut().ok_or(TlsError::Rejected)?;
        let n = match conn.read_tls(input) {
            Ok(n) if n > 0 => n,
            _ => {
                self.inner = None;
                return Err(TlsError::Transport);
            }
        };
        match conn.process_new_packets() {
            Ok(state) if state.plaintext_bytes_to_read() == 0 && !state.peer_has_closed() => Ok(n),
            _ => {
                self.inner = None;
                Err(TlsError::Handshake)
            }
        }
    }

    pub fn ready(&self) -> bool {
        let Some(c) = self.inner.as_ref() else {
            return false;
        };
        !c.is_handshaking()
            && !c.wants_write()
            && c.protocol_version() == Some(ProtocolVersion::TLSv1_3)
            && c.alpn_protocol() == Some(ALPN)
            && matches!(
                c.handshake_kind(),
                Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
            )
            && c.peer_certificates().is_some_and(|certs| {
                certs.len() == 1 && fingerprint(&certs[0]) == self.pin
            })
    }

    /// Consumes the handshake. Success means local TLS peer authentication
    /// only; the application still needs exact session context, freshness,
    /// authorization and both sides' explicit readiness/consent before media.
    /// Not connected to any product caller in this increment.
    #[cfg(test)]
    fn finish(mut self) -> Result<Connection, TlsError> {
        if !self.ready() {
            return Err(TlsError::Incomplete);
        }
        self.inner.take().ok_or(TlsError::Rejected)
    }
    /// Bind the exact independently authorized request to these authenticated
    /// TLS identities. This step proves agreement, not authorization.
    pub fn begin_binding(mut self, context: TrustedContext) -> Result<ContextBinding, TlsError> {
        if !self.ready() || !context.valid() {
            return Err(TlsError::Rejected);
        }
        let (local, peer) = match self.role {
            TrustedRole::Viewer => (context.viewer_pin, context.host_pin),
            TrustedRole::Host => (context.host_pin, context.viewer_pin),
        };
        if local != self.local_pin || peer != self.pin {
            return Err(TlsError::Rejected);
        }
        let conn = self.inner.take().ok_or(TlsError::Rejected)?;
        ContextBinding::new(conn, context, self.role)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedRole {
    Viewer,
    Host,
}

/// Trusted local inputs, NOT an authority grant. IDs are the original
/// nine digits, and request is the decoded 32-byte request ID.
/// deployment identifies the independently provisioned authority realm,
/// not a value learned from the relay. Pins are exact TLS leaf SHA-256.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TrustedContext {
    pub request: [u8; 32],
    pub deployment: [u8; 32],
    pub viewer_id: [u8; 9],
    pub host_id: [u8; 9],
    pub viewer_pin: [u8; 32],
    pub host_pin: [u8; 32],
}

fn valid_id(id: &[u8; 9]) -> bool {
    id[0] != b'0' && id.iter().all(u8::is_ascii_digit)
}

const BIND_LEN: usize = 150;

impl TrustedContext {
    fn valid(&self) -> bool {
        self.request != [0; 32]
            && self.deployment != [0; 32]
            && valid_id(&self.viewer_id)
            && valid_id(&self.host_id)
            && self.viewer_id != self.host_id
            && self.viewer_pin != [0; 32]
            && self.host_pin != [0; 32]
            && self.viewer_pin != self.host_pin
    }

    fn record(&self, role: TrustedRole) -> [u8; BIND_LEN] {
        let mut b = [0; BIND_LEN];
        b[0] = 1; // binding protocol version
        b[1] = match role {
            TrustedRole::Viewer => 1,
            TrustedRole::Host => 2,
        };
        b[2] = 1; // view-only
        b[3] = 1; // explicit confirmation mode; never password fallback
        b[4..36].copy_from_slice(&self.request);
        b[36..68].copy_from_slice(&self.deployment);
        b[68..77].copy_from_slice(&self.viewer_id);
        b[77..86].copy_from_slice(&self.host_id);
        b[86..118].copy_from_slice(&self.viewer_pin);
        b[118..150].copy_from_slice(&self.host_pin);
        b
    }
}

/// A one-use, fixed-size exchange inside TLS. Viewer sends first; Host
/// answers only after an exact match. No media API is exposed yet.
/// Any extra plaintext, EOF, mismatch or transport failure retires it.
/// Both endpoints still need current authorization and local consent.
pub struct ContextBinding {
    inner: Option<Connection>,
    context: TrustedContext,
    role: TrustedRole,
    received: [u8; BIND_LEN],
    used: usize,
    matched: bool,
}

impl ContextBinding {
    fn new(conn: Connection, context: TrustedContext, role: TrustedRole) -> Result<Self, TlsError> {
        let mut binding = Self {
            inner: Some(conn),
            context,
            role,
            received: [0; BIND_LEN],
            used: 0,
            matched: false,
        };
        if role == TrustedRole::Viewer {
            binding.queue_local()?;
        }
        Ok(binding)
    }

    fn queue_local(&mut self) -> Result<(), TlsError> {
        let record = self.context.record(self.role);
        let c = self.inner.as_mut().ok_or(TlsError::Rejected)?;
        if c.writer().write_all(&record).is_err() {
            self.inner = None;
            return Err(TlsError::Transport);
        }
        Ok(())
    }

    pub fn wants_write(&self) -> bool {
        self.inner.as_ref().is_some_and(|c| c.wants_write())
    }

    pub fn write_tls(&mut self, out: &mut dyn Write) -> Result<usize, TlsError> {
        let result = self.inner.as_mut().ok_or(TlsError::Rejected)?.write_tls(out);
        match result {
            Ok(n) => Ok(n),
            Err(_) => {
                self.inner = None;
                Err(TlsError::Transport)
            }
        }
    }

    pub fn read_tls(&mut self, input: &mut dyn Read) -> Result<usize, TlsError> {
        let result = self.read_checked(input);
        if result.is_err() {
            self.inner = None;
            self.received.fill(0);
        }
        result
    }

    fn read_checked(&mut self, input: &mut dyn Read) -> Result<usize, TlsError> {
        let c = self.inner.as_mut().ok_or(TlsError::Rejected)?;
        let n = c.read_tls(input).map_err(|_| TlsError::Transport)?;
        if n == 0 {
            return Err(TlsError::Transport);
        }
        let state = c.process_new_packets().map_err(|_| TlsError::Handshake)?;
        let count = state.plaintext_bytes_to_read();
        if state.peer_has_closed() || count > BIND_LEN - self.used {
            return Err(TlsError::Rejected);
        }
        if count == 0 {
            return Ok(n);
        }
        c.reader().read_exact(&mut self.received[self.used..self.used + count])
            .map_err(|_| TlsError::Transport)?;
        self.used += count;
        if self.used == BIND_LEN {
            let peer_role = match self.role {
                TrustedRole::Viewer => TrustedRole::Host,
                TrustedRole::Host => TrustedRole::Viewer,
            };
            if self.received != self.context.record(peer_role) {
                return Err(TlsError::Rejected);
            }
            self.matched = true;
            if self.role == TrustedRole::Host {
                self.queue_local()?;
            }
        }
        Ok(n)
    }

    /// Local match only, not proof the peer has received the answer or
    /// granted permission. Future application readiness is separate.
    pub fn ready(&self) -> bool {
        self.matched && self.inner.as_ref().is_some_and(|c| !c.wants_write())
    }
}

// TLS is a byte stream, not a WebSocket message or TCP packet protocol.
// Read exactly one TLS record at a time so application binding bytes
// cannot be consumed by the preceding handshake phase.
const MAX_TLS_RECORD: usize = 5 + 16384 + 256;
const MAX_PHASE_BYTES: usize = 256 * 1024;
const MAX_PHASE_RECORDS: usize = 128;

trait StreamPhase {
    fn ready(&self) -> bool;
    fn wants_write(&self) -> bool;
    fn write_tls(&mut self, out: &mut dyn Write) -> Result<usize, TlsError>;
    fn read_tls(&mut self, input: &mut dyn Read) -> Result<usize, TlsError>;
}

macro_rules! stream_phase {
    ($t:ty) => {
        impl StreamPhase for $t {
            fn ready(&self) -> bool { <$t>::ready(self) }
            fn wants_write(&self) -> bool { <$t>::wants_write(self) }
            fn write_tls(&mut self, out: &mut dyn Write) -> Result<usize, TlsError> {
                <$t>::write_tls(self, out)
            }
            fn read_tls(&mut self, input: &mut dyn Read) -> Result<usize, TlsError> {
                <$t>::read_tls(self, input)
            }
        }
    };
}
stream_phase!(TrustedHandshake);
stream_phase!(ContextBinding);

fn drive_phase(
    phase: &mut impl StreamPhase,
    stream: &mut (impl Read + Write),
) -> Result<(), TlsError> {
    let mut budget = MAX_PHASE_BYTES;
    let mut buffer = [0u8; MAX_TLS_RECORD];
    for _ in 0..MAX_PHASE_RECORDS {
        while phase.wants_write() {
            let limit = budget.min(buffer.len());
            if limit == 0 {
                return Err(TlsError::Rejected);
            }
            let mut out = std::io::Cursor::new(&mut buffer[..limit]);
            let n = phase.write_tls(&mut out)?;
            if n == 0 || n != out.position() as usize || n > limit {
                return Err(TlsError::Transport);
            }
            stream.write_all(&buffer[..n]).map_err(|_| TlsError::Transport)?;
            budget -= n;
        }
        stream.flush().map_err(|_| TlsError::Transport)?;
        if phase.ready() {
            return Ok(());
        }
        if budget < 5 {
            return Err(TlsError::Rejected);
        }
        stream.read_exact(&mut buffer[..5]).map_err(|_| TlsError::Transport)?;
        let body = u16::from_be_bytes([buffer[3], buffer[4]]) as usize;
        let size = 5 + body;
        if body == 0 || size > buffer.len() || size > budget {
            return Err(TlsError::Rejected);
        }
        stream.read_exact(&mut buffer[5..size]).map_err(|_| TlsError::Transport)?;
        budget -= size;
        let mut remaining = &buffer[..size];
        while !remaining.is_empty() {
            let n = phase.read_tls(&mut remaining)?;
            if n == 0 {
                return Err(TlsError::Transport);
            }
        }
    }
    Err(TlsError::Incomplete)
}

/// Drive mutual TLS then encrypted context binding on an already-owned
/// reliable byte stream. Caller MUST supply bounded blocking I/O, total
/// monotonic deadline, cancellation, independently trusted credentials and
/// current authorized context. On any error caller closes the stream,
/// never retries or reuses it. This API neither opens a socket nor grants
/// permission; the result has no application/media plaintext interface.
/// The live product must not call it before admission and effect gates.
pub fn bind_stream(
    mut handshake: TrustedHandshake,
    context: TrustedContext,
    stream: &mut (impl Read + Write),
) -> Result<ContextBinding, TlsError> {
    drive_phase(&mut handshake, stream)?;
    let mut binding = handshake.begin_binding(context)?;
    drive_phase(&mut binding, stream)?;
    Ok(binding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::pki_types::PrivatePkcs8KeyDer;

    struct Material {
        root: CertificateDer<'static>,
        host: CertificateDer<'static>,
        host_key: PrivateKeyDer<'static>,
        viewer: CertificateDer<'static>,
        viewer_key: PrivateKeyDer<'static>,
    }

    fn material() -> Material {
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate().unwrap();
        let root = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca, &ca_key);
        let mut host = CertificateParams::new(vec!["host.test".to_owned()]).unwrap();
        host.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        host.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let host_key = KeyPair::generate().unwrap();
        let host = host.signed_by(&host_key, &issuer).unwrap();
        let mut viewer = CertificateParams::new(vec!["viewer.test".to_owned()]).unwrap();
        viewer.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        viewer.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let viewer_key = KeyPair::generate().unwrap();
        let viewer = viewer.signed_by(&viewer_key, &issuer).unwrap();
        Material {
            root: root.der().clone(),
            host: host.der().clone(),
            host_key: PrivatePkcs8KeyDer::from(host_key.serialize_der()).into(),
            viewer: viewer.der().clone(),
            viewer_key: PrivatePkcs8KeyDer::from(viewer_key.serialize_der()).into(),
        }
    }

    impl Material {
        fn pair(self, name: &str, wrong_host: bool, wrong_viewer: bool) -> (TrustedHandshake, TrustedHandshake) {
            let mut host_pin = fingerprint(&self.host);
            let mut viewer_pin = fingerprint(&self.viewer);
            if wrong_host {
                host_pin[0] ^= 1;
            }
            if wrong_viewer {
                viewer_pin[0] ^= 1;
            }
            let viewer = TrustedHandshake::viewer(
                TrustedCredentials {
                    root: self.root.clone(),
                    local: self.viewer,
                    private_key: self.viewer_key,
                    peer_leaf_sha256: host_pin,
                },
                ServerName::try_from(name.to_owned()).unwrap(),
            ).unwrap();
            let host = TrustedHandshake::host(TrustedCredentials {
                root: self.root,
                local: self.host,
                private_key: self.host_key,
                peer_leaf_sha256: viewer_pin,
            }).unwrap();
            (viewer, host)
        }
    }

    fn transfer(a: &mut TrustedHandshake, b: &mut TrustedHandshake) -> Result<bool, TlsError> {
        if !a.wants_write() {
            return Ok(false);
        }
        let mut wire = Vec::new();
        a.write_tls(&mut wire)?;
        let mut remaining = wire.as_slice();
        while !remaining.is_empty() {
            b.read_tls(&mut remaining)?;
        }
        Ok(true)
    }

    fn handshake(a: &mut TrustedHandshake, b: &mut TrustedHandshake) -> Result<(), TlsError> {
        for _ in 0..32 {
            let moved_a = transfer(a, b)?;
            let moved_b = transfer(b, a)?;
            if a.ready() && b.ready() {
                return Ok(());
            }
            if !moved_a && !moved_b {
                break;
            }
        }
        Err(TlsError::Incomplete)
    }

    #[test]
    fn trusted_tls_mutual_auth_and_encrypted_bytes() {
        let (mut viewer, mut host) = material().pair("host.test", false, false);
        assert!(!viewer.ready());
        assert!(!host.ready());
        handshake(&mut viewer, &mut host).unwrap();
        let mut viewer = viewer.finish().unwrap();
        let mut host = host.finish().unwrap();
        let plain = b"synthetic media bytes only";
        viewer.writer().write_all(plain).unwrap();
        let mut wire = Vec::new();
        viewer.write_tls(&mut wire).unwrap();
        assert!(!wire.windows(plain.len()).any(|x| x == plain));
        let mut remaining = wire.as_slice();
        while !remaining.is_empty() {
            host.read_tls(&mut remaining).unwrap();
            host.process_new_packets().unwrap();
        }
        let mut received = [0; 26];
        host.reader().read_exact(&mut received).unwrap();
        assert_eq!(&received, plain);
    }

    #[test]
    fn trusted_tls_wrong_host_pin_denied() {
        let (mut viewer, mut host) = material().pair("host.test", true, false);
        assert!(handshake(&mut viewer, &mut host).is_err());
        assert!(!viewer.ready());
    }

    #[test]
    fn trusted_tls_wrong_viewer_pin_denied() {
        let (mut viewer, mut host) = material().pair("host.test", false, true);
        assert!(handshake(&mut viewer, &mut host).is_err());
        assert!(!host.ready());
    }

    #[test]
    fn trusted_tls_wrong_dns_name_denied() {
        let (mut viewer, mut host) = material().pair("wrong.test", false, false);
        assert!(handshake(&mut viewer, &mut host).is_err());
        assert!(!viewer.ready());
    }

    #[test]
    fn trusted_tls_incomplete_and_eof_denied() {
        let (viewer, mut host) = material().pair("host.test", false, false);
        assert!(matches!(viewer.finish(), Err(TlsError::Incomplete)));
        assert_eq!(host.read_tls(&mut &[][..]), Err(TlsError::Transport));
        assert!(matches!(host.finish(), Err(TlsError::Incomplete)));
    }

    fn bound_pair() -> (TrustedHandshake, TrustedHandshake, TrustedContext) {
        let m = material();
        let context = TrustedContext {
            request: [7; 32],
            deployment: [8; 32],
            viewer_id: *b"123456789",
            host_id: *b"987654321",
            viewer_pin: fingerprint(&m.viewer),
            host_pin: fingerprint(&m.host),
        };
        let (mut viewer, mut host) = m.pair("host.test", false, false);
        handshake(&mut viewer, &mut host).unwrap();
        (viewer, host, context)
    }

    fn binding_transfer(a: &mut ContextBinding, b: &mut ContextBinding) -> Result<(), TlsError> {
        let mut wire = Vec::new();
        a.write_tls(&mut wire)?;
        for chunk in wire.chunks(11) {
            let mut remaining = chunk;
            while !remaining.is_empty() {
                b.read_tls(&mut remaining)?;
            }
        }
        Ok(())
    }

    #[test]
    fn trusted_binding_exact_context() {
        let (viewer, host, context) = bound_pair();
        let mut viewer = viewer.begin_binding(context).unwrap();
        let mut host = host.begin_binding(context).unwrap();
        assert!(!host.ready() && !viewer.ready());
        binding_transfer(&mut viewer, &mut host).unwrap();
        assert!(!viewer.ready());
        assert!(!host.ready());
        binding_transfer(&mut host, &mut viewer).unwrap();
        assert!(host.ready() && viewer.ready());
    }

    #[test]
    fn trusted_binding_wrong_request_and_deployment() {
        for change_request in [true, false] {
            let (viewer, host, context) = bound_pair();
            let mut wrong = context;
            if change_request {
                wrong.request[0] ^= 1;
            } else {
                wrong.deployment[0] ^= 1;
            }
            let mut viewer = viewer.begin_binding(context).unwrap();
            let mut host = host.begin_binding(wrong).unwrap();
            assert!(binding_transfer(&mut viewer, &mut host).is_err());
            assert!(!host.ready() && !viewer.ready());
            assert!(!host.wants_write());
        }
    }

    #[test]
    fn trusted_binding_wrong_id_and_leaf_pin() {
        let (viewer, host, context) = bound_pair();
        let mut wrong = context;
        wrong.host_id = *b"333333333";
        let mut viewer = viewer.begin_binding(context).unwrap();
        let mut host = host.begin_binding(wrong).unwrap();
        assert!(binding_transfer(&mut viewer, &mut host).is_err());
        let (viewer, _, mut context) = bound_pair();
        context.host_pin[31] ^= 1;
        assert!(viewer.begin_binding(context).is_err());
    }

    #[test]
    fn trusted_binding_eof_retires() {
        let (viewer, host, context) = bound_pair();
        let mut viewer = viewer.begin_binding(context).unwrap();
        let mut host = host.begin_binding(context).unwrap();
        binding_transfer(&mut viewer, &mut host).unwrap();
        binding_transfer(&mut host, &mut viewer).unwrap();
        assert!(viewer.ready());
        assert_eq!(viewer.read_tls(&mut &[][..]), Err(TlsError::Transport));
        assert!(!viewer.ready());
    }

    // Ordinary integration test with generated synthetic certificates only.
    // Direct loopback is the default; the Go test harness sets the address
    // of its own private loopback bridge to exercise the same code path.
    #[test]
    fn trusted_stream_loopback() {
        use std::net::{SocketAddr, TcpListener, TcpStream};
        use std::sync::mpsc;
        use std::time::Duration;

        let timeout = Duration::from_secs(5);
        let (mut viewer_stream, mut host_stream) =
            if let Ok(value) = std::env::var("ELONEAL_TRUSTED_TEST_RELAY") {
                let addr: SocketAddr = value.parse().expect("test relay address");
                assert!(addr.is_ipv4() && addr.ip().is_loopback());
                (
                    TcpStream::connect_timeout(&addr, timeout).unwrap(),
                    TcpStream::connect_timeout(&addr, timeout).unwrap(),
                )
            } else {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let viewer = TcpStream::connect_timeout(&listener.local_addr().unwrap(), timeout)
                    .unwrap();
                let (host, _) = listener.accept().unwrap();
                (viewer, host)
            };
        for stream in [&viewer_stream, &host_stream] {
            stream.set_read_timeout(Some(timeout)).unwrap();
            stream.set_write_timeout(Some(timeout)).unwrap();
        }
        let m = material();
        let context = TrustedContext {
            request: [7; 32],
            deployment: [8; 32],
            viewer_id: *b"123456789",
            host_id: *b"987654321",
            viewer_pin: fingerprint(&m.viewer),
            host_pin: fingerprint(&m.host),
        };
        let (viewer, host) = m.pair("host.test", false, false);
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let bound = bind_stream(host, context, &mut host_stream)?;
            if !bound.ready() {
                return Err(TlsError::Incomplete);
            }
            // Keep the host socket open until viewer has read the reply.
            rx.recv_timeout(timeout).map_err(|_| TlsError::Transport)?;
            Ok::<(), TlsError>(())
        });
        let result = bind_stream(viewer, context, &mut viewer_stream);
        let viewer_ready = result.as_ref().is_ok_and(ContextBinding::ready);
        if viewer_ready {
            tx.send(()).unwrap();
        }
        drop(tx);
        let host_result = worker.join().unwrap();
        assert!(viewer_ready, "viewer: {:?}", result.err());
        host_result.unwrap();
    }
}
