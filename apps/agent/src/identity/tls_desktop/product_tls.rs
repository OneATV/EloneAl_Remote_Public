//! Session-scoped mutual TLS 1.3 over the opaque product Relay data
//! transport. Both installation certificates must validate under the
//! deployment's pinned endpoint CA and match independently verified pins.
//! No CA is installed in the Windows root store.
use super::{decode, pin_context, TrustedMaterial, MAX_LEAF};
#[path = "product_tls/tile_wire.rs"]
mod tile_wire;
#[path = "product_tls/input_wire.rs"]
mod input_wire;
pub(crate) use tile_wire::{TileFrame,TileCodec};
pub(crate) use input_wire::{InputCommand,InputMessage};
use input_wire::InputSequence;
use tile_wire::TileSequence;
use crate::{identity::tls_pins::PeerPins, link::product_data::ProductDataStream};
use ring::digest::{digest, SHA256};
use rustls::{
    client::Resumption, server::{WebPkiClientVerifier, NoServerSessionStorage},
    pki_types::{CertificateDer, ServerName}, ClientConfig, ClientConnection,
    ProtocolVersion, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use std::{
    io::{Read, Write}, sync::Arc, time::Duration,
};
use zeroize::Zeroize;

type Result<T> = super::Result<T>;
const ALPN: &[u8] = b"eloneal-product-e2e-v1";
const INPUT_ALPN: &[u8] = b"eloneal-input-e2e-v1";
const FILES_ALPN: &[u8] = b"eloneal-files-e2e-v1";
const PASSWORD_ALPN:&[u8]=b"eloneal-password-e2e-v1";
const GREETING: &[u8;4] = b"ERD1";
const INPUT_GREETING: &[u8;4] = b"ERI1";
const FILES_GREETING: &[u8;4] = b"ERF1";
const PASSWORD_GREETING:&[u8;4]=b"ERP1";
const CONTEXT_LEN: usize = 4 + 32 + 32 + 9 + 9 + 1;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

/// Only an accepted native session owner can consume this encrypted
/// channel. Viewer and host use the same framed bytes after handshake.
type ViewerStream=StreamOwned<ClientConnection,ProductDataStream>;
type HostStream=StreamOwned<ServerConnection,ProductDataStream>;

enum ProductChannel{
    Viewer(ViewerStream),
    Host(HostStream),
}
impl Read for ProductChannel{
    fn read(&mut self,out:&mut [u8])->std::io::Result<usize>{
        match self {
            Self::Viewer(c)=>c.read(out),
            Self::Host(c)=>c.read(out),
        }
    }
}
impl Write for ProductChannel{
    fn write(&mut self,bytes:&[u8])->std::io::Result<usize>{
        match self {
            Self::Viewer(c)=>c.write(bytes),
            Self::Host(c)=>c.write(bytes),
        }
    }
    fn flush(&mut self)->std::io::Result<()>{
        match self{
            Self::Viewer(c)=>c.flush(),
            Self::Host(c)=>c.flush(),
        }
    }
}
impl ProductChannel {
    fn handshake_timeout(&mut self,timeout:Option<Duration>)->std::io::Result<()>{
        match self{
            Self::Viewer(c)=>c.sock.handshake_timeout(timeout),
            Self::Host(c)=>c.sock.handshake_timeout(timeout),
        }
    }
    fn stop(&mut self){
        match self{
            Self::Viewer(c)=>{
                c.conn.send_close_notify();
                let _=c.flush();
                c.sock.stop();
            },
            Self::Host(c)=>{
                c.conn.send_close_notify();
                let _=c.flush();
                c.sock.stop();
            }
        }
    }
    fn cancellation_socket(&self)->std::io::Result<std::net::TcpStream>{
        match self{
            Self::Viewer(c)=>c.sock.cancellation_socket(),
            Self::Host(c)=>c.sock.cancellation_socket(),
        }
    }
}

pub(crate) struct ProductE2e {
    channel: ProductChannel,
    viewer_role: bool,
    tx: TileSequence,
    rx: TileSequence,
    input_tx:InputSequence,
    input_rx:InputSequence,
}

fn peer_pin(
    chain:Option<&[CertificateDer<'static>]>,
    version:Option<ProtocolVersion>,
    alpn:Option<&[u8]>,
    handshake:Option<rustls::HandshakeKind>,
    expected:&[u8;32],
    alpn_required:&[u8],
)->Result<()>{

    let chain=chain.ok_or("missing E2E peer certificate")?;
    if chain.len()!=1 || chain[0].len()>MAX_LEAF || chain[0].is_empty() ||
        *expected==[0;32] || digest(&SHA256,chain[0].as_ref()).as_ref()!=expected.as_slice(){
        return Err("wrong E2E peer certificate pin".into());
    }
    if version!=Some(ProtocolVersion::TLSv1_3) ||
        alpn!=Some(alpn_required) ||
        handshake!=Some(rustls::HandshakeKind::Full) {
        return Err("invalid E2E TLS protocol or resumed session".into());
    }
    Ok(())
}

fn greeting(deployment:[u8;32],request:[u8;32],viewer:[u8;9],host:[u8;9],viewer_role:bool)
    ->[u8;CONTEXT_LEN]{
    let mut msg=[0u8;CONTEXT_LEN];
    msg[0..4].copy_from_slice(GREETING);
    msg[4..36].copy_from_slice(&deployment);
    msg[36..68].copy_from_slice(&request);
    msg[68..77].copy_from_slice(&viewer);
    msg[77..86].copy_from_slice(&host);
    msg[86]=u8::from(viewer_role);
    msg
}

impl ProductE2e {
    pub(crate) fn connect(
        material:&TrustedMaterial,request:&str,viewer:&str,host:&str,
        pins:&PeerPins,wire:ProductDataStream,
    )->Result<Self>{
        Self::connect_kind(material,request,viewer,host,pins,wire,0)
    }
    pub(crate) fn connect_input(
        material:&TrustedMaterial,request:&str,viewer:&str,host:&str,
        pins:&PeerPins,wire:ProductDataStream,
    )->Result<Self>{
        Self::connect_kind(material,request,viewer,host,pins,wire,1)
    }
    pub(crate) fn connect_files(
        material:&TrustedMaterial,request:&str,viewer:&str,host:&str,
        pins:&PeerPins,wire:ProductDataStream,
    )->Result<Self>{
        Self::connect_kind(material,request,viewer,host,pins,wire,2)
    }
    pub(crate) fn connect_password(
        material:&TrustedMaterial,request:&str,viewer:&str,host:&str,
        pins:&PeerPins,wire:ProductDataStream,
    )->Result<Self>{
        Self::connect_kind(material,request,viewer,host,pins,wire,3)
    }
    fn connect_kind(
        material:&TrustedMaterial,request:&str,viewer:&str,host:&str,
        pins:&PeerPins,wire:ProductDataStream,kind:u8,
    )->Result<Self>{
        let alpn=match kind {1=>INPUT_ALPN,2=>FILES_ALPN,3=>PASSWORD_ALPN,_=>ALPN};
        // Pending password entry may take up to 60 seconds. The server
        // terminates this isolated channel when the invitation expires.
        let handshake_timeout=if kind==3 {Duration::from_secs(65)}
            else{HANDSHAKE_TIMEOUT};
        // Descriptor must still be verifiable independently. Relay cannot
        // replace our endpoint roots or select another host certificate.
        material.verify_independent()?;
        let (request,viewer,host,viewer_role)=
            pin_context(request,viewer,host,material.local_id)?;
        let local_pin=if viewer_role { &pins.viewer } else { &pins.host };
        let remote_pin=if viewer_role { &pins.host } else { &pins.viewer };
        if *local_pin==[0;32] || *remote_pin==[0;32] || local_pin==remote_pin ||
            digest(&SHA256,material.material.leaf.as_ref()).as_ref()!=local_pin.as_slice(){
            return Err("E2E local identity mismatch".into());
        }
        let ca=decode(&material.descriptor.endpoint_ca,MAX_LEAF)?;
        let mut roots=RootCertStore::empty();
        roots.add(CertificateDer::from(ca))?;
        let roots=Arc::new(roots);
        let provider=Arc::new(rustls::crypto::ring::default_provider());
        let chain=vec![material.material.leaf.clone()];
        let key=material.material.identity.copy_tls_private_key();
        let mut channel=if viewer_role {
            let mut cfg=ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
                .with_client_auth_cert(chain,key)?;
            cfg.resumption=Resumption::disabled();
            cfg.enable_early_data=false;
            cfg.alpn_protocols=vec![alpn.to_vec()];
            let name=ServerName::try_from(format!(
                "er-{}.invalid",std::str::from_utf8(&host)?))?;
            let mut connection=StreamOwned::new(ClientConnection::new(Arc::new(cfg),name)?,wire);
            connection.sock.handshake_timeout(Some(handshake_timeout))?;
            while connection.conn.is_handshaking(){
                connection.conn.complete_io(&mut connection.sock)?;
            }
            peer_pin(connection.conn.peer_certificates(),connection.conn.protocol_version(),
                connection.conn.alpn_protocol(),connection.conn.handshake_kind(),remote_pin,alpn)?;
            ProductChannel::Viewer(connection)
        }else{
            let verifier=WebPkiClientVerifier::builder_with_provider(roots,provider.clone())
                .build()?;
            let mut cfg=ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_client_cert_verifier(verifier)
                .with_single_cert(chain,key)?;
            cfg.alpn_protocols=vec![alpn.to_vec()];
            cfg.session_storage=Arc::new(NoServerSessionStorage {});
            cfg.send_tls13_tickets=0;
            let mut connection=StreamOwned::new(ServerConnection::new(Arc::new(cfg))?,wire);
            connection.sock.handshake_timeout(Some(handshake_timeout))?;
            while connection.conn.is_handshaking(){
                connection.conn.complete_io(&mut connection.sock)?;
            }
            peer_pin(connection.conn.peer_certificates(),connection.conn.protocol_version(),
                connection.conn.alpn_protocol(),connection.conn.handshake_kind(),remote_pin,alpn)?;
            ProductChannel::Host(connection)
        };
        // The handshake has already established a shared TLS exporter secret.
        // Exchange original session context INSIDE that authenticated E2E
        // channel to defeat accidental cross-request stream swapping.
        let mut expected=greeting(material.deployment,request,viewer,host,viewer_role);
        if kind==1 { expected[..4].copy_from_slice(INPUT_GREETING); }
        if kind==2 { expected[..4].copy_from_slice(FILES_GREETING); }
        if kind==3 { expected[..4].copy_from_slice(PASSWORD_GREETING); }
        let mut other=expected;
        other[86]=u8::from(!viewer_role);
        channel.write_all(&expected)?;
        channel.flush()?;
        let mut received=[0u8;CONTEXT_LEN];
        channel.read_exact(&mut received)?;
        if received!=other{
            received.zeroize();
            return Err("E2E handshake request/role mismatch".into());
        }
        received.zeroize();
        // There is no lifetime timer on a valid established E2E stream.
        // The session owner must continuously enforce current Authority
        // lease + consent for every future media/input write.
        channel.handshake_timeout(None)?;
        Ok(Self{channel,viewer_role,tx:TileSequence::default(),rx:TileSequence::default(),
            input_tx:InputSequence::default(),input_rx:InputSequence::default()})
    }

    /// Separate pending-only TLS channel. No media/input methods are called.
    /// One bounded password attempt; only the host checks the verifier.
    pub(crate) fn check_password(&mut self,expected:impl FnOnce(&str)->bool)->Result<bool>{
        if self.viewer_role{return Err("host only".into())}
        self.channel.handshake_timeout(Some(Duration::from_secs(12)))?;
        let mut len=[0u8;2];
        self.channel.read_exact(&mut len)?;
        let count=u16::from_be_bytes(len) as usize;
        if count<12 || count>256{return Err("Invalid remote password length".into())}
        let mut bytes=zeroize::Zeroizing::new(vec![0u8;count]);
        self.channel.read_exact(&mut bytes)?;
        let matched=std::str::from_utf8(&bytes).is_ok_and(expected);
        self.channel.write_all(&[u8::from(matched)])?;
        self.channel.flush()?;
        self.channel.handshake_timeout(None)?;
        Ok(matched)
    }
    pub(crate) fn present_password(&mut self,password:&str)->Result<bool>{
        if !self.viewer_role{return Err("viewer only".into())}
        if password.len()<12 || password.len()>256{return Err("Invalid password length".into())}
        self.channel.handshake_timeout(Some(Duration::from_secs(12)))?;
        self.channel.write_all(&(password.len() as u16).to_be_bytes())?;
        self.channel.write_all(password.as_bytes())?;
        self.channel.flush()?;
        let mut status=[0u8;1];
        self.channel.read_exact(&mut status)?;
        self.channel.handshake_timeout(None)?;
        Ok(status==[1])
    }

    // All desktop tile updates are encrypted by the inner TLS.
    // The owner must check current Authority lease and local consent before
    // EACH invocation, and cancel this entire stream on loss.
    pub(crate) fn is_viewer(&self)->bool{self.viewer_role}
    #[cfg(windows)]
    pub(crate) fn send_tile(&mut self, frame:&crate::product_media::ScreenTile)->Result<()>{
        self.tx.write(&mut self.channel,frame)?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    pub(crate) fn send_mac_tile(&mut self,frame:&TileFrame)->Result<()>{
        if self.viewer_role{return Err("Host only".into())}
        self.tx.write(&mut self.channel,frame)?;
        Ok(())
    }
    pub(crate) fn receive_tile(&mut self)->Result<TileFrame>{
        Ok(self.rx.read(&mut self.channel)?)
    }
    pub(crate) fn send_input(&mut self, command:&InputCommand)->Result<()>{
        if !self.viewer_role{return Err("only viewer may send remote input".into())}
        let mut c=*command;
        c.seq=self.input_tx.next()?;
        self.input_tx.write(&mut self.channel,&c)?;
        Ok(())
    }
    pub(crate) fn receive_input(&mut self)->Result<InputMessage>{
        if self.viewer_role{return Err("only host may receive remote input".into())}
        Ok(self.input_rx.read(&mut self.channel)?)
    }
    pub(crate) fn send_monitor_catalog(
        &mut self,catalog:&crate::product_monitors::MonitorCatalog)->Result<()>{
        if self.viewer_role{return Err("only host may advertise monitors".into())}
        self.input_tx.write_catalog(&mut self.channel,catalog)?;
        Ok(())
    }
    pub(crate) fn receive_monitor_catalog(
        &mut self)->Result<crate::product_monitors::MonitorCatalog>{
        if !self.viewer_role{return Err("only viewer may read monitor catalog".into())}
        match self.input_rx.read(&mut self.channel)?{
            InputMessage::Monitors(catalog)=>Ok(catalog),
            _=>Err("unexpected E2E monitor catalog response".into()),
        }
    }
    /// Same separately authorized, encrypted control stream: text clipboard
    /// requests/replies run in order with input, not mixed into video tiles.
    pub(crate) fn send_clipboard(&mut self, text:Option<&str>)->Result<()>{
        self.input_tx.write_clipboard(&mut self.channel,text)?;
        Ok(())
    }
    pub(crate) fn receive_clipboard(&mut self)->Result<Option<String>>{
        if !self.viewer_role{return Err("only viewer reads clipboard replies".into())}
        match self.input_rx.read(&mut self.channel)? {
            InputMessage::Clipboard(text)=>Ok(text),
            InputMessage::Remote(_)=>Err("unexpected remote input response".into()),
            InputMessage::Monitors(_)=>Err("unexpected monitor catalog in clipboard response".into()),
        }
    }
    #[cfg(any(windows,target_os="macos"))]
    pub(crate) fn send_file_packet(&mut self,packet:&crate::product_files::Packet)->Result<()>{
        crate::product_files::write_packet(&mut self.channel,packet)?;
        Ok(())
    }
    #[cfg(any(windows,target_os="macos"))]
    pub(crate) fn receive_file_packet(&mut self)->Result<crate::product_files::Packet>{
        Ok(crate::product_files::read_packet(&mut self.channel)?)
    }
    pub(crate) fn cancellation_socket(&self)->std::io::Result<std::net::TcpStream>{
        self.channel.cancellation_socket()
    }
    pub(crate) fn shutdown(&mut self){
        self.channel.stop();
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn full_context_binds_request_deployment_roles(){
        let a=greeting([1;32],[2;32],*b"123456789",*b"987654321",true);
        let b=greeting([1;32],[2;32],*b"123456789",*b"987654321",false);
        assert_ne!(a,b);
        assert_eq!(a.len(),CONTEXT_LEN);
        assert_eq!(&a[0..4],GREETING);
        assert_ne!(a,greeting([1;32],[3;32],*b"123456789",*b"987654321",true));
        assert_ne!(a,greeting([4;32],[2;32],*b"123456789",*b"987654321",true));
    }
}
