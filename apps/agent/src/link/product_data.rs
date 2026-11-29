//! Product outer transport for ONE already consented request.
//! Carries opaque E2E TLS records only; not an API for sending raw screen,
//! input events or other plaintext. A product session owner must first
//! obtain fresh independent Authority eligibility and both certificate pins.
use super::{fatal, open_data_socket, receive, send, tls_config, Socket};
use crate::{hello, identity};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::signature::KeyPair;
use serde::Deserialize;
use serde_json::json;
use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
};
use tungstenite::Message;
use zeroize::Zeroize;

const PROTOCOL: &str = "eloneal-data-v1";
const PATH: &str = "/v1/session/data";
const INPUT_PROTOCOL: &str = "eloneal-input-v1";
const INPUT_PATH: &str = "/v1/session/input";
const FILES_PROTOCOL: &str = "eloneal-files-v1";
const FILES_PATH: &str = "/v1/session/files";
const PASSWORD_PROTOCOL:&str="eloneal-password-v1";
const PASSWORD_PATH:&str="/v1/session/password";
const CHUNK_MAX: usize = 16 * 1024;
const RECEIVED_MAX: usize = 32 * 1024;

type Result<T> = super::Result<T>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DataChallenge {
    #[serde(rename = "type")]
    kind: String,
    server_identity: String,
    nonce: String,
}

fn canonical_request(request: &str) -> bool {
    request.len() == 64
        && request.as_bytes().chunks_exact(2).all(|b| {
            b.iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
        })
        && request.bytes().any(|b| b != b'0')
}

fn transcript(server: &str, nonce: &str, request: &str, key: &str) -> String {
    format!("EloneAl-Remote/product-data/v1\n{server}\n{nonce}\n{request}\n{key}")
}
fn input_transcript(server:&str,nonce:&str,request:&str,key:&str)->String{
    format!("EloneAl-Remote/product-input/v1\n{server}\n{nonce}\n{request}\n{key}")
}
fn files_transcript(server:&str,nonce:&str,request:&str,key:&str)->String{
    format!("EloneAl-Remote/product-files/v1\n{server}\n{nonce}\n{request}\n{key}")
}
fn password_transcript(server:&str,nonce:&str,request:&str,key:&str)->String{
    format!("EloneAl-Remote/product-password/v1\n{server}\n{nonce}\n{request}\n{key}")
}

pub(crate) struct ProductDataStream {
    socket: Socket,
    unread: Vec<u8>,
    position: usize,
}

// The local Windows identity is loaded in native code only, never passed
// through Vue/Tauri IPC or provided by the remote peer.
pub(crate) fn connect(origin: &str, request: &str) -> Result<ProductDataStream> {
    connect_kind(origin,request,0)
}
pub(crate) fn connect_input(origin:&str,request:&str)->Result<ProductDataStream>{
    connect_kind(origin,request,1)
}
pub(crate) fn connect_files(origin:&str,request:&str)->Result<ProductDataStream>{
    connect_kind(origin,request,2)
}
pub(crate) fn connect_password(origin:&str,request:&str)->Result<ProductDataStream>{
    connect_kind(origin,request,3)
}
fn connect_kind(origin:&str,request:&str,kind:u8)->Result<ProductDataStream>{
    if !canonical_request(request) {
        return Err(fatal("invalid product session request"));
    }
    let (mut url, host) = hello::endpoint(origin).map_err(fatal)?;
    url.set_scheme("wss")
        .map_err(|_| fatal("failed to select secure WebSocket scheme for product data"))?;
    url.set_path(match kind {1=>INPUT_PATH,2=>FILES_PATH,3=>PASSWORD_PATH,_=>PATH});
    let key = identity::registration_key().map_err(fatal)?;
    let pk = URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
    let mut socket = open_data_socket(&url, &host, tls_config()?,
        match kind {1=>INPUT_PROTOCOL,2=>FILES_PROTOCOL,3=>PASSWORD_PROTOCOL,_=>PROTOCOL})?;
    let challenge: DataChallenge = receive(&mut socket)?;
    let nonce = URL_SAFE_NO_PAD.decode(&challenge.nonce).map_err(fatal)?;
    if challenge.kind != "challenge" || challenge.server_identity != host ||
        nonce.len() != 32 || URL_SAFE_NO_PAD.encode(&nonce) != challenge.nonce {
        return Err(fatal("invalid product data challenge"));
    }
    let signature = URL_SAFE_NO_PAD.encode(
        key.sign(match kind {
            1=>input_transcript(&host,&challenge.nonce,request,&pk),
            2=>files_transcript(&host,&challenge.nonce,request,&pk),
            3=>password_transcript(&host,&challenge.nonce,request,&pk),
            _=>transcript(&host,&challenge.nonce,request,&pk),
        }.as_bytes()).as_ref());
    send(&mut socket, json!({
        "type":"proof", "request_id":request,
        "public_key":pk, "signature":signature
    }))?;
    // The server sends NO authorization result in this channel.
    // A rejected join immediately closes the socket; only a successful
    // mutually authenticated inner TLS handshake can open media.
    socket.get_mut().sock.set_read_timeout(None).map_err(super::transport)?;
    Ok(ProductDataStream {
        socket,
        unread: Vec::new(),
        position: 0,
    })
}

impl ProductDataStream {
    /// A separate cancellation owner can close the cloned TCP handle,
    /// unblocking a thread in Read without an artificial session timeout.
    pub(crate) fn cancellation_socket(&self) -> io::Result<TcpStream> {
        self.socket.get_ref().sock.try_clone()
    }
    // Eight seconds only while establishing peer TLS and binding the exact
    // consent request. Remove the timeout for an established session.
    pub(crate) fn handshake_timeout(&mut self, timeout: Option<std::time::Duration>)
        -> io::Result<()> {
        self.socket.get_mut().sock.set_read_timeout(timeout)
    }
    pub(crate) fn stop(&mut self) {
        let _ = self.socket.get_mut().sock.shutdown(Shutdown::Both);
        self.unread.zeroize();
        self.unread.clear();
        self.position = 0;
    }
}

impl Drop for ProductDataStream {
    fn drop(&mut self) { self.stop(); }
}

impl Read for ProductDataStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() { return Ok(0); }
        while self.position == self.unread.len() {
            self.unread.zeroize();
            self.unread.clear();
            self.position = 0;
            match self.socket.read().map_err(io::Error::other)? {
                Message::Binary(bytes) => {
                    if bytes.is_empty() || bytes.len() > RECEIVED_MAX {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid E2E chunk"));
                    }
                    self.unread.extend_from_slice(&bytes);
                }
                Message::Ping(_) | Message::Pong(_) => {
                    self.socket.flush().map_err(io::Error::other)?;
                }
                Message::Close(_) => return Ok(0),
                _ => return Err(io::Error::new(
                    io::ErrorKind::InvalidData, "unexpected product data frame")),
            }
        }
        let remaining = self.unread.len() - self.position;
        let take = remaining.min(out.len());
        out[..take].copy_from_slice(&self.unread[self.position..self.position+take]);
        self.position += take;
        Ok(take)
    }
}

impl Write for ProductDataStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {return Ok(0);}
        let n=bytes.len().min(CHUNK_MAX);
        self.socket.send(Message::Binary(bytes[..n].to_vec().into()))
            .map_err(io::Error::other)?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush().map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_nonzero_request_is_required() {
        assert!(canonical_request(&"ab".repeat(32)));
        assert!(!canonical_request(&"0".repeat(64)));
        assert!(!canonical_request(&"AB".repeat(32)));
        assert!(!canonical_request(&"ab".repeat(31)));
        assert!(!canonical_request(&"abcdef".repeat(20)));
        assert!(!canonical_request("00"));
    }
    #[test]
    fn data_proof_transcript_binds_all_four_fields() {
        let expected="EloneAl-Remote/product-data/v1\nrelay.example\nnonce\nrequest\nkey";
        assert_eq!(transcript("relay.example","nonce","request","key"), expected);
        assert_ne!(transcript("relay.example","nonce2","request","key"), expected);
        assert_ne!(transcript("relay.example","nonce","request2","key"), expected);
        assert_ne!(transcript("different.example","nonce","request","key"), expected);
    }
}