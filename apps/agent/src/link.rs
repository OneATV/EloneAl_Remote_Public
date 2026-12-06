//! Foreground-only authenticated link. This is not a remote control session.
use crate::{hello, identity};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use std::{
    io,
    net::{TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};
use tungstenite::{
    client::{client_with_config, IntoClientRequest},
    protocol::{frame::coding::CloseCode, WebSocketConfig},
    Error as WsError, Message, WebSocket,
};
use url::Url;

#[path = "consent_client.rs"]
mod consent_client;
#[cfg(any(feature = "product-session", target_os = "macos"))]
#[path = "link/product_data.rs"]
pub(crate) mod product_data;
pub use consent_client::run as run_consent;
pub use consent_client::run_ui as run_consent_ui;
pub use consent_client::{ProductScreenTile,ProductInputEvent,ProductFileWork};
#[cfg(any(feature="product-session",target_os="macos"))]
pub use consent_client::ProductPasswordAttempt;
#[cfg(feature = "stage7-native-candidate")]
pub(crate) use consent_client::{ControlV2, Stage7Intent, TransportTicket};

const PROTOCOL: &str = "eloneal-link-v1";
type Socket = WebSocket<StreamOwned<ClientConnection, TcpStream>>;
pub(crate) type Result<T> = std::result::Result<T, Failure>;

#[derive(Debug)]
pub(crate) enum Failure {
    Retry(String),
    Fatal(String),
}

fn fatal(error: impl std::fmt::Display) -> Failure {
    Failure::Fatal(error.to_string())
}

fn transport(error: io::Error) -> Failure {
    if error.kind() == io::ErrorKind::InvalidData {
        fatal(error)
    } else {
        Failure::Retry(error.to_string())
    }
}

fn ws_failure(error: WsError) -> Failure {
    match error {
        WsError::Io(error) => transport(error),
        WsError::ConnectionClosed
        | WsError::AlreadyClosed
        | WsError::Protocol(tungstenite::error::ProtocolError::ResetWithoutClosingHandshake) => {
            Failure::Retry("connection closed".into())
        }
        WsError::Http(ref response) if matches!(response.status().as_u16(), 429 | 503) => {
            Failure::Retry(format!("HTTP {}", response.status()))
        }
        other => fatal(other),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    #[serde(rename = "type")]
    kind: String,
    server_identity: String,
    nonce: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authenticated {
    #[serde(rename = "type")]
    kind: String,
    device_id: String,
    heartbeat_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    #[serde(rename = "type")]
    kind: String,
    seq: u64,
}

fn transcript(ch: &Challenge, host: &str, pk: &str) -> Result<String> {
    protocol_transcript(ch, host, pk, PROTOCOL)
}

fn protocol_transcript(ch: &Challenge, host: &str, pk: &str, protocol: &str) -> Result<String> {
    let domain = match protocol {
        PROTOCOL => "EloneAl-Remote/device-link/v1",
        consent_client::PROTOCOL => "EloneAl-Remote/consent-pilot/v1",
        _ => return Err(fatal("unknown link protocol")),
    };
    let nonce = URL_SAFE_NO_PAD.decode(&ch.nonce).map_err(fatal)?;
    if ch.kind != "challenge"
        || ch.server_identity != host
        || nonce.len() != 32
        || URL_SAFE_NO_PAD.encode(&nonce) != ch.nonce
    {
        return Err(fatal("invalid link challenge"));
    }
    Ok(format!("{domain}\n{host}\n{}\n{pk}", ch.nonce))
}

fn valid_id(id: &str) -> bool {
    id.len() == 9 && !id.starts_with('0') && id.bytes().all(|b| b.is_ascii_digit())
}

fn tls_config() -> Result<Arc<ClientConfig>> {
    let native = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(native.certs);
    if roots.is_empty() {
        return Err(fatal("no trusted TLS roots"));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(fatal)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

fn open_socket(
    url: &Url,
    host: &str,
    config: Arc<ClientConfig>,
    protocol: &'static str,
) -> Result<Socket> {
    open_socket_with_limit(url, host, config, protocol, 2048)
}

// The product data stream carries only already encrypted endpoint bytes.
// Its binary chunk limit is bounded independently of signaling JSON.
#[cfg(any(feature="product-session", target_os = "macos"))]
fn open_data_socket(
    url: &Url, host: &str, config: Arc<ClientConfig>,
    protocol: &'static str,
) -> Result<Socket> {
    open_socket_with_limit(url, host, config, protocol, 32*1024)
}

fn open_socket_with_limit(
    url: &Url,
    host: &str,
    config: Arc<ClientConfig>,
    protocol: &'static str,
    limit: usize,
) -> Result<Socket> {
    let port = url
        .port_or_known_default()
        .ok_or_else(|| fatal("missing port"))?;
    let mut last = None;
    let mut tcp = None;
    for addr in (host, port).to_socket_addrs().map_err(transport)?.take(4) {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(error) => last = Some(error),
        }
    }
    let mut tcp = tcp.ok_or_else(|| {
        Failure::Retry(last.map_or_else(|| "no resolved address".into(), |e| e.to_string()))
    })?;
    tcp.set_read_timeout(Some(Duration::from_secs(8)))
        .map_err(transport)?;
    tcp.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(transport)?;
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(fatal)?;
    let mut tls = ClientConnection::new(config, name).map_err(fatal)?;
    // Complete TLS explicitly: invalid certificates are fatal, never downgraded.
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp).map_err(transport)?;
    }
    let stream = StreamOwned::new(tls, tcp);
    let mut request = url.as_str().into_client_request().map_err(fatal)?;
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        tungstenite::http::HeaderValue::from_static(protocol),
    );
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(limit))
        .max_frame_size(Some(limit));
    let (socket, response) =
        client_with_config(request, stream, Some(ws_config)).map_err(|e| match e {
            tungstenite::HandshakeError::Failure(error) => ws_failure(error),
            tungstenite::HandshakeError::Interrupted(_) => fatal("interrupted WebSocket handshake"),
        })?;
    if response
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|v| v.to_str().ok())
        != Some(protocol)
    {
        return Err(fatal("invalid WebSocket subprotocol"));
    }
    Ok(socket)
}

fn send(socket: &mut Socket, value: serde_json::Value) -> Result<()> {
    socket
        .send(Message::Text(value.to_string().into()))
        .map_err(ws_failure)
}

fn receive<T: DeserializeOwned>(socket: &mut Socket) -> Result<T> {
    for _ in 0..8 {
        match socket.read().map_err(ws_failure)? {
            Message::Text(body) => return serde_json::from_str(&body).map_err(fatal),
            Message::Ping(_) | Message::Pong(_) => socket.flush().map_err(ws_failure)?,
            Message::Close(frame) => {
                let _ = socket.flush();
                return match frame {
                    Some(frame) if matches!(frame.code, CloseCode::Normal | CloseCode::Away) => {
                        Err(Failure::Retry("server closed link".into()))
                    }
                    None => Err(Failure::Retry("server closed link".into())),
                    _ => Err(fatal("server rejected link")),
                };
            }
            _ => return Err(fatal("unexpected WebSocket frame")),
        }
    }
    Err(fatal("too many control frames"))
}

fn wait(stop: &AtomicBool, duration: Duration) -> bool {
    let until = Instant::now() + duration;
    while !stop.load(Ordering::SeqCst) && Instant::now() < until {
        thread::sleep(Duration::from_millis(100));
    }
    stop.load(Ordering::SeqCst)
}

fn authenticate(
    url: &Url,
    host: &str,
    config: Arc<ClientConfig>,
    key: &Ed25519KeyPair,
    protocol: &'static str,
    established_id: &Option<String>,
) -> Result<(Socket, Authenticated)> {
    let mut socket = open_socket(url, host, config, protocol)?;
    let ch: Challenge = receive(&mut socket)?;
    let pk = URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
    let message = if protocol == PROTOCOL {
        transcript(&ch, host, &pk)?
    } else {
        protocol_transcript(&ch, host, &pk, protocol)?
    };
    let sig = URL_SAFE_NO_PAD.encode(key.sign(message.as_bytes()).as_ref());
    send(
        &mut socket,
        json!({"type":"proof","public_key":pk,"signature":sig}),
    )?;
    let welcome: Authenticated = receive(&mut socket)?;
    if welcome.kind != "authenticated"
        || !valid_id(&welcome.device_id)
        || welcome.heartbeat_seconds != 5
        || established_id
            .as_ref()
            .is_some_and(|id| id != &welcome.device_id)
    {
        return Err(fatal("invalid authenticated identity"));
    }
    Ok((socket, welcome))
}

fn attempt(
    url: &Url,
    host: &str,
    config: Arc<ClientConfig>,
    key: &Ed25519KeyPair,
    stop: &AtomicBool,
    established_id: &mut Option<String>,
    confirmed: &mut bool,
) -> Result<()> {
    let (mut socket, welcome) = authenticate(url, host, config, key, PROTOCOL, established_id)?;
    *established_id = Some(welcome.device_id.clone());
    println!("Authenticated: {}", welcome.device_id);
    println!("Heartbeat: every 5 seconds; remote access DISABLED");
    for seq in 1..=u64::MAX {
        if wait(stop, Duration::from_secs(5)) {
            let _ = socket.close(None);
            return Ok(());
        }
        send(&mut socket, json!({"type":"heartbeat","seq":seq}))?;
        let ack: Ack = receive(&mut socket)?;
        if ack.kind != "ack" || ack.seq != seq {
            return Err(fatal("invalid heartbeat acknowledgment"));
        }
        *confirmed = true;
        println!("Heartbeat {seq}: ACK");
    }
    Err(fatal("sequence exhausted"))
}

pub fn run(address: &str) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let (mut url, host) = hello::endpoint(address)?;
    // Explicit CLI action, never creates or replaces a device identity.
    let key = identity::registration_key()?;
    let config = tls_config().map_err(failure_text)?;
    url.set_scheme("wss").map_err(|_| "invalid WSS scheme")?;
    url.set_path("/v1/devices/connect");
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    ctrlc::set_handler(move || flag.store(true, Ordering::SeqCst))?;
    let mut delay = 2;
    let mut id = None;
    while !stop.load(Ordering::SeqCst) {
        let mut confirmed = false;
        match attempt(
            &url,
            &host,
            config.clone(),
            &key,
            &stop,
            &mut id,
            &mut confirmed,
        ) {
            Ok(()) => break,
            Err(Failure::Fatal(error)) => return Err(error.into()),
            Err(Failure::Retry(error)) => {
                if confirmed {
                    delay = 2;
                }
                println!("Disconnected: {error}; retry in {delay}s");
                if wait(&stop, Duration::from_secs(delay)) {
                    break;
                }
                delay = (delay * 2).min(30);
            }
        }
    }
    println!("Link stopped.");
    Ok(())
}

fn failure_text(failure: Failure) -> String {
    match failure {
        Failure::Fatal(text) | Failure::Retry(text) => text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_is_bound_to_verified_host() {
        let mut ch = Challenge {
            kind: "challenge".into(),
            server_identity: "test.example".into(),
            nonce: URL_SAFE_NO_PAD.encode([1; 32]),
        };
        let msg = transcript(&ch, "test.example", "pub").unwrap();
        assert_eq!(
            msg,
            format!(
                "EloneAl-Remote/device-link/v1\ntest.example\n{}\npub",
                ch.nonce
            )
        );
        assert!(transcript(&ch, "other.example", "pub").is_err());
        ch.nonce.push('=');
        assert!(transcript(&ch, "test.example", "pub").is_err());
    }

    #[test]
    fn validates_device_id() {
        assert!(valid_id("241420740"));
        for id in ["", "012345678", "12345678", "12345678a"] {
            assert!(!valid_id(id));
        }
    }
}
