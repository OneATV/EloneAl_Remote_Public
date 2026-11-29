//! Isolated application-only trust profile. Expected digest must come
//! from independent trusted distribution, not from the profile or server.
//! Build-time embedding only; package provenance is an external prerequisite.
//! No runtime filesystem, OS trust changes or live caller.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::digest::{digest, SHA256};
use rustls::{pki_types::CertificateDer, RootCertStore};
use serde::Deserialize;
use crate::identity::tls_desktop::ExistingApproval;
use std::net::{IpAddr, SocketAddr};

const MAX_PROFILE: usize = 96 * 1024;
const MAX_DER: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    version: u8,
    deployment: String,
    relay_origin: String,
    authority_origin: String,
    discovery_origin: String,
    relay_address: String,
    time_address: String,
    time_key: String,
    relay_roots: Vec<String>,
    discovery_roots: Vec<String>,
    authority_root: String,
    endpoint_root: String,
    #[serde(default)]
    pilot_devices: Vec<DeviceWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceWire {
    id: String,
    descriptor_sha256: String,
    registration_sha256: String,
    tls_key_sha256: String,
    leaf_sha256: String,
}

struct Device {
    id: String,
    descriptor: [u8;32],
    registration: [u8;32],
    tls_key: [u8;32],
    leaf: [u8;32],
}

// Immutable, native-only; does not grant a session.
pub(super) struct VerifiedProfile {
    fingerprint: [u8; 32],
    deployment: [u8; 32],
    relay_origin: String,
    authority_origin: String,
    relay_address: SocketAddr,
    time_address: SocketAddr,
    time_key: [u8; 32],
    relay_roots: Vec<CertificateDer<'static>>,
    discovery_roots: Vec<CertificateDer<'static>>,
    authority_root: CertificateDer<'static>,
    endpoint_root: CertificateDer<'static>,
    pilot_devices: Vec<Device>,
}

fn decode(s: &str, max: usize) -> Result<Vec<u8>> {
    if s.is_empty() || s.len() > max.checked_mul(2).ok_or(Denied::State)? {
        return Err(Denied::State);
    }
    let bytes = URL_SAFE_NO_PAD.decode(s).map_err(|_| Denied::State)?;
    if bytes.is_empty() || bytes.len() > max || URL_SAFE_NO_PAD.encode(&bytes) != s {
        return Err(Denied::State);
    }
    Ok(bytes)
}

fn value32(s: &str) -> Result<[u8; 32]> {
    let bytes: [u8; 32] = decode(s, 32)?.try_into().map_err(|_| Denied::State)?;
    if bytes == [0; 32] { return Err(Denied::State); }
    Ok(bytes)
}

// Closed pilot only: exactly two independently approved existing
// identities. No enrollment, no automatic trust of a local cache.
fn devices(values:Vec<DeviceWire>)->Result<Vec<Device>>{
    if values.is_empty(){return Ok(Vec::new());}
    if values.len()!=2{return Err(Denied::State);}
    let mut out:Vec<Device>=Vec::with_capacity(2);
    for v in values{
        let id=v.id.as_bytes();
        if id.len()!=9 || id[0]==b'0' || !id.iter().all(u8::is_ascii_digit){
            return Err(Denied::State);
        }
        let d=Device{id:v.id,descriptor:value32(&v.descriptor_sha256)?,
            registration:value32(&v.registration_sha256)?,tls_key:value32(&v.tls_key_sha256)?,
            leaf:value32(&v.leaf_sha256)?};
        if d.registration==d.tls_key || out.iter().any(|old|
            old.id==d.id || old.registration==d.registration || old.tls_key==d.tls_key ||
            old.registration==d.tls_key || old.tls_key==d.registration || old.leaf==d.leaf){
            return Err(Denied::State);
        }
        out.push(d);
    }
    Ok(out)
}
fn root(s: &str) -> Result<CertificateDer<'static>> {
    let bytes = decode(s, MAX_DER)?;
    CertWindow::parse(&bytes)?;
    let der = CertificateDer::from(bytes);
    let mut isolated = RootCertStore::empty();
    isolated.add(der.clone()).map_err(|_| Denied::State)?;
    Ok(der)
}

fn roots(values: &[String]) -> Result<Vec<CertificateDer<'static>>> {
    if values.is_empty() || values.len() > 4 { return Err(Denied::State); }
    let mut result: Vec<CertificateDer<'static>> = Vec::new();
    for value in values {
        let cert = root(value)?;
        if result.iter().any(|old| old.as_ref() == cert.as_ref()) {
            return Err(Denied::State);
        }
        result.push(cert);
    }
    Ok(result)
}

fn origin(s: &str) -> Result<(String, u16)> {
    let (url, host) = crate::hello::endpoint(s).map_err(|_| Denied::State)?;
    let port = url.port_or_known_default().ok_or(Denied::State)?;
    if s != url.origin().ascii_serialization()
        || !super::websocket::valid_authority(s.strip_prefix("https://").ok_or(Denied::State)?)
        || port == 0
    { return Err(Denied::State); }
    Ok((host, port))
}

fn address(s: &str) -> Result<SocketAddr> {
    let a: SocketAddr = s.parse().map_err(|_| Denied::State)?;
    if a.to_string() != s || a.port() == 0 || a.ip().is_unspecified() || a.ip().is_multicast()
        || matches!(a.ip(), IpAddr::V4(v) if v.is_broadcast())
        || matches!(a, SocketAddr::V6(v) if v.scope_id() != 0 || v.flowinfo() != 0 || v.ip().to_ipv4_mapped().is_some())
    { return Err(Denied::State); }
    Ok(a)
}

impl VerifiedProfile {
    // Caller must independently establish approved digest provenance.
    // This is not an onboarding API or a self-authenticating profile.
    fn verify(bytes: &[u8], approved: [u8; 32], selected: &str) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_PROFILE || approved == [0; 32]
            || digest(&SHA256, bytes).as_ref() != approved.as_slice()
        { return Err(Denied::State); }
        let w: Wire = serde_json::from_slice(bytes).map_err(|_| Denied::State)?;
        if w.version != 2 || w.relay_origin != selected { return Err(Denied::State); }
        let (host, relay_port) = origin(&w.relay_origin)?;
        let (authority_host, authority_port) = origin(&w.authority_origin)?;
        let (discovery_host, discovery_port) = origin(&w.discovery_origin)?;
        if authority_host != host || authority_port != 43872
            || discovery_host != format!("authority.{host}") || discovery_port != 43872
        { return Err(Denied::State); }
        let relay_address = address(&w.relay_address)?;
        let time_address = address(&w.time_address)?;
        if relay_address.port() != relay_port || time_address == relay_address
            || time_address.port() == 43872
        { return Err(Denied::State); }
        Ok(Self {
            fingerprint: approved, deployment: value32(&w.deployment)?,
            relay_origin: w.relay_origin, authority_origin: w.authority_origin,
            relay_address, time_address,
            time_key: value32(&w.time_key)?, relay_roots: roots(&w.relay_roots)?,
            discovery_roots: roots(&w.discovery_roots)?,
            authority_root: root(&w.authority_root)?, endpoint_root: root(&w.endpoint_root)?,
            pilot_devices:devices(w.pilot_devices)?,
        })
    }

    // The only non-test producer: immutable bytes and independently
    // approved digest compiled into a trusted Windows candidate build.
    // No runtime environment variable, adjacent file or server input
    // can change either. Package authenticity remains a prerequisite.
    fn embedded_bytes()->(&'static [u8],[u8;32]){
        const BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/stage7-profile.bin"));
        const PIN: &[u8; 32] = include_bytes!(concat!(env!("OUT_DIR"), "/stage7-profile-pin.bin"));
        (BYTES,*PIN)
    }
    // Read-only package inspection has no UI-supplied selected origin.
    // Verify digest before decoding the origin, then validate the whole
    // profile using the same strict parser as the native bootstrap.
    fn inspect(bytes:&[u8],pin:[u8;32])->Result<Self>{
        if bytes.is_empty() || bytes.len()>MAX_PROFILE || pin==[0;32] ||
            digest(&SHA256,bytes).as_ref()!=pin.as_slice(){return Err(Denied::State);}
        let wire:Wire=serde_json::from_slice(bytes).map_err(|_|Denied::State)?;
        Self::verify(bytes,pin,&wire.relay_origin)
    }
    pub(super) fn inspect_embedded()->Result<Self>{
        let (bytes,pin)=Self::embedded_bytes();
        Self::inspect(bytes,pin)
    }

    // Select using the actual already loaded registration public key.
    // A matching public fingerprint is not a session grant; the same
    // owned key must subsequently prove possession to the relay.
    pub(super) fn existing_device(&self,registration_public:&[u8])->Result<(&str,ExistingApproval)>{
        if registration_public.len()!=32 || registration_public.iter().all(|b|*b==0){
            return Err(Denied::State);
        }
        let hash=digest(&SHA256,registration_public);
        let d=self.pilot_devices.iter().find(|d|d.registration.as_slice()==hash.as_ref())
            .ok_or(Denied::State)?;
        Ok((&d.id,ExistingApproval{deployment:self.deployment,descriptor_sha256:d.descriptor,
            registration_sha256:d.registration,tls_key_sha256:d.tls_key,leaf_sha256:d.leaf}))
    }

    pub(super) fn fingerprint(&self) -> [u8; 32] { self.fingerprint }
    pub(super) fn deployment(&self) -> [u8; 32] { self.deployment }
    pub(super) fn time_key(&self) -> [u8; 32] { self.time_key }
    pub(super) fn time_address(&self) -> SocketAddr { self.time_address }
    pub(super) fn relay_address(&self) -> SocketAddr { self.relay_address }
    pub(super) fn relay_origin(&self) -> &str { &self.relay_origin }
    pub(super) fn authority_origin(&self) -> &str { &self.authority_origin }
    pub(super) fn relay_roots(&self) -> &[CertificateDer<'static>] { &self.relay_roots }
    pub(super) fn discovery_roots(&self) -> &[CertificateDer<'static>] { &self.discovery_roots }
    pub(super) fn authority_root(&self) -> &CertificateDer<'static> { &self.authority_root }
    pub(super) fn endpoint_root(&self) -> &CertificateDer<'static> { &self.endpoint_root }

    #[cfg(test)]
    pub(super) fn matches_descriptor(&self, deployment: [u8; 32], relay: &str,
        authority: &str, authority_root: &[u8], endpoint_root: &[u8]) -> Result<()> {
        if deployment != self.deployment || relay != self.relay_origin
            || authority != self.authority_origin || authority_root != self.authority_root.as_ref()
            || endpoint_root != self.endpoint_root.as_ref()
        { return Err(Denied::State); }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    // Synthetic public test-only CA. Not a deployment trust anchor.
    const DER: &str = "MIIBDDCBv6ADAgECAgEBMAUGAytlcDAkMSIwIAYDVQQDDBlTeW50aGV0aWMgcHJvZmlsZSB0ZXN0IENBMB4XDTI1MDEwMTAwMDAwMFoXDTMwMDEwMTAwMDAwMFowJDEiMCAGA1UEAwwZU3ludGhldGljIHByb2ZpbGUgdGVzdCBDQTAqMAUGAytlcAMhABl_ayPhbIUyxqvIOPrNXqeJvgx2spIDNAOb-os9No1hoxYwFDASBgNVHRMBAf8ECDAGAQH_AgEAMAUGAytlcANBAD2Q9V7RCHZaW2njR4-HBRufHK1mX-ysUThH8zTNFHPQN0CE6VBZQ01v9zk2Il_6sWmQg3aPFMrhpJC2HELbYAI";
    const RELAY: &str = "https://relay.example:43871";
    const AUTHORITY: &str = "https://relay.example:43872";
    fn fixture() -> Value {
        json!({"version":2,"deployment":URL_SAFE_NO_PAD.encode([7;32]),
            "relay_origin":RELAY,"authority_origin":AUTHORITY,
            "discovery_origin":"https://authority.relay.example:43872",
            "relay_address":"192.0.2.1:43871","time_address":"192.0.2.2:43873",
            "time_key":URL_SAFE_NO_PAD.encode([9;32]),"relay_roots":[DER],
            "discovery_roots":[DER],"authority_root":DER,"endpoint_root":DER,
            "pilot_devices":[
                {"id":"123456789","descriptor_sha256":URL_SAFE_NO_PAD.encode([4;32]),
                 "registration_sha256":URL_SAFE_NO_PAD.encode(pin(&[11;32])),
                 "tls_key_sha256":URL_SAFE_NO_PAD.encode([5;32]),"leaf_sha256":URL_SAFE_NO_PAD.encode([6;32])},
                {"id":"987654321","descriptor_sha256":URL_SAFE_NO_PAD.encode([4;32]),
                 "registration_sha256":URL_SAFE_NO_PAD.encode(pin(&[12;32])),
                 "tls_key_sha256":URL_SAFE_NO_PAD.encode([13;32]),"leaf_sha256":URL_SAFE_NO_PAD.encode([14;32])}
            ]})
    }
    fn pin(b: &[u8]) -> [u8; 32] { digest(&SHA256,b).as_ref().try_into().unwrap() }
    fn verified(v: Value) -> Result<VerifiedProfile> {
        let bytes = serde_json::to_vec(&v).unwrap();
        VerifiedProfile::verify(&bytes,pin(&bytes),RELAY)
    }
    #[test]
    fn package_inspection_requires_exact_pin_and_valid_profile(){
        let bytes=serde_json::to_vec(&fixture()).unwrap();
        assert_eq!(VerifiedProfile::inspect(&bytes,pin(&bytes)).unwrap().relay_origin(),RELAY);
        assert!(VerifiedProfile::inspect(&bytes,[1;32]).is_err());
        let mut v=fixture();
        v["authority_origin"]=json!("https://other.example:43872");
        let bytes=serde_json::to_vec(&v).unwrap();
        assert!(VerifiedProfile::inspect(&bytes,pin(&bytes)).is_err());
    }
    #[test]
    fn empty_package_has_no_trust() {
        assert!(VerifiedProfile::verify(&[], [0; 32], RELAY).is_err());
        assert!(VerifiedProfile::verify(&[], [1; 32], RELAY).is_err());
        let bytes=serde_json::to_vec(&fixture()).unwrap();
        assert!(VerifiedProfile::verify(&bytes,[0;32],RELAY).is_err());
    }
    #[test]
    fn select_existing_device_from_actual_registration_public(){
        let p=verified(fixture()).unwrap();
        let (id,approved)=p.existing_device(&[11;32]).unwrap();
        assert_eq!(id,"123456789");
        assert_eq!(approved.deployment,[7;32]);
        assert_eq!(approved.registration_sha256,pin(&[11;32]));
        assert_eq!(approved.descriptor_sha256,[4;32]);
        assert_eq!(approved.tls_key_sha256,[5;32]);
        assert_eq!(approved.leaf_sha256,[6;32]);
        assert_eq!(p.existing_device(&[12;32]).unwrap().0,"987654321");
        assert!(p.existing_device(&[13;32]).is_err());
        assert!(p.existing_device(&[0;32]).is_err());
        assert!(p.existing_device(&[11;31]).is_err());
    }
    #[test]
    fn deny_ambiguous_or_missing_pilot_devices(){
        for field in ["id","registration_sha256","tls_key_sha256","leaf_sha256"]{
            let mut v=fixture();
            let duplicate=v["pilot_devices"][0][field].clone();
            v["pilot_devices"][1][field]=duplicate;
            assert!(verified(v).is_err(),"{field}");
        }
        let mut v=fixture();
        v["pilot_devices"][0]["id"]=json!("023456789");
        assert!(verified(v).is_err());
        let mut v=fixture();
        v["pilot_devices"][0]["leaf_sha256"]=json!(URL_SAFE_NO_PAD.encode([0;32]));
        assert!(verified(v).is_err());
        let mut v=fixture();
        let registration=v["pilot_devices"][0]["registration_sha256"].clone();
        v["pilot_devices"][1]["tls_key_sha256"]=registration.clone();
        assert!(verified(v).is_err());
        let mut v=fixture();
        v["pilot_devices"][0]["tls_key_sha256"]=registration;
        assert!(verified(v).is_err());
        let mut v=fixture();
        let duplicate=v["pilot_devices"][0].clone();
        v["pilot_devices"].as_array_mut().unwrap().push(duplicate);
        assert!(verified(v).is_err());
        let mut v=fixture();
        v["pilot_devices"][0]["extra"]=json!(true);
        assert!(verified(v).is_err());
        let mut v=fixture();
        v["pilot_devices"]=json!([]);
        assert!(verified(v).is_ok());
        let mut v=fixture();
        v.as_object_mut().unwrap().remove("pilot_devices");
        assert!(verified(v).is_ok());
    }
    #[test]
    fn exact_profile_and_descriptor() {
        let p = verified(fixture()).unwrap();
        let der = decode(DER,MAX_DER).unwrap();
        assert_eq!(p.deployment(),[7;32]);
        assert_eq!(p.time_address().to_string(),"192.0.2.2:43873");
        assert_eq!(p.relay_roots().len(),1);
        assert!(p.matches_descriptor([7;32],RELAY,AUTHORITY,&der,&der).is_ok());
        assert!(p.matches_descriptor([8;32],RELAY,AUTHORITY,&der,&der).is_err());
        assert!(p.matches_descriptor([7;32],RELAY,AUTHORITY,&der,&[]).is_err());
        assert!(p.matches_descriptor([7;32],RELAY,RELAY,&der,&der).is_err());
    }
    #[test]
    fn independent_pin_and_selected_context() {
        let bytes = serde_json::to_vec(&fixture()).unwrap();
        let approved = pin(&bytes);
        assert!(VerifiedProfile::verify(&bytes,[0;32],RELAY).is_err());
        assert!(VerifiedProfile::verify(&bytes,approved,AUTHORITY).is_err());
        let mut altered = bytes.clone(); altered.push(b' ');
        assert!(VerifiedProfile::verify(&altered,approved,RELAY).is_err());
        assert!(VerifiedProfile::verify(&bytes,approved,RELAY).is_ok());
    }
    #[test]
    fn deny_bad_origins_addresses_and_keys() {
        for (field,value) in [
            ("version",json!(1)),("relay_origin",json!("https://relay.example:43871/")),
            ("authority_origin",json!("https://other.example:43872")),
            ("discovery_origin",json!("https://relay.example:43872")),
            ("relay_address",json!("192.0.2.1:443")),
            ("time_address",json!("0.0.0.0:43873")),
            ("time_address",json!("192.0.2.1:43871")),
            ("time_address",json!("192.0.2.2:43872")),
            ("time_key",json!(URL_SAFE_NO_PAD.encode([0;32]))),
            ("deployment",json!("AA==")),
        ] {
            let mut v=fixture(); v[field]=value;
            assert!(verified(v).is_err(),"{field}");
        }
    }
    #[test]
    fn deny_unknown_duplicate_fields_and_bad_roots() {
        for (field,value) in [
            ("relay_roots",json!([])),("relay_roots",json!([DER,DER])),
            ("discovery_roots",json!([DER,DER,DER,DER,DER])),
            ("authority_root",json!("MAA")),("endpoint_root",json!(format!("{DER}="))),
            ("extra",json!(true)),
        ] {
            let mut v=fixture(); v[field]=value;
            assert!(verified(v).is_err(),"{field}");
        }
        let bytes=serde_json::to_vec(&fixture()).unwrap();
        let mut duplicate=b"{\"version\":1,".to_vec(); duplicate.extend_from_slice(&bytes[1..]);
        assert!(VerifiedProfile::verify(&duplicate,pin(&duplicate),RELAY).is_err());
        let oversized=vec![b' ';MAX_PROFILE+1];
        assert!(VerifiedProfile::verify(&oversized,pin(&oversized),RELAY).is_err());
    }
}
