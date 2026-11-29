//! Current authority certificate metadata. Not a session grant.
use super::{tls_provisioning::ProvisionedIdentity, Result};
use reqwest::{blocking::Client, redirect::Policy, StatusCode};
use rustls::{ClientConfig, RootCertStore, pki_types::CertificateDer};
use ring::digest::{digest, SHA256};
use std::{io::Read, sync::Arc, time::Duration};

#[derive(Debug, PartialEq, Eq)]
pub struct PeerPins {
    pub viewer: [u8; 32],
    pub host: [u8; 32],
}

fn request_body(request: [u8; 32], viewer: [u8; 9], host: [u8; 9]) -> Result<Vec<u8>> {
    let valid = |id: &[u8;9]| id[0] != b'0' && id.iter().all(u8::is_ascii_digit);
    if request == [0;32] || viewer == host || !valid(&viewer) || !valid(&host) {
        return Err("invalid peer pins context".into());
    }
    let mut out = Vec::with_capacity(50);
    out.extend_from_slice(&request);
    out.extend_from_slice(&viewer);
    out.extend_from_slice(&host);
    Ok(out)
}

fn parse_response(data: &[u8], deployment: [u8;32], request: &[u8], local: &[u8], viewer_role: bool) -> Result<PeerPins> {
    if deployment == [0;32] || request.len() != 50 || data.len() != 146 ||
        data[..32] != deployment || &data[32..82] != request {
        return Err("wrong authority pins response context".into());
    }
    let viewer: [u8;32] = data[82..114].try_into()?;
    let host: [u8;32] = data[114..146].try_into()?;
    let own = if viewer_role { &viewer } else { &host };
    if viewer == [0;32] || host == [0;32] || viewer == host || own.as_slice() != digest(&SHA256, local).as_ref() {
        return Err("wrong authority pins or local certificate".into());
    }
    Ok(PeerPins { viewer, host })
}

/// Only native code calls this with independently installed authority trust.
/// The returned snapshot is not eligibility, consent or a freshness lease.
pub fn fetch_current_pins(
    authority_origin: &str, authority_https_root: &[u8], deployment: [u8;32],
    request: [u8;32], viewer: [u8;9], host: [u8;9], viewer_role: bool,
    material: &ProvisionedIdentity,
) -> Result<PeerPins> {
    let body = request_body(request, viewer, host)?;
    if deployment == [0;32] || authority_https_root.is_empty() || authority_https_root.len() > 16384 {
        return Err("invalid authority trust".into());
    }
    let (mut url, _) = crate::hello::endpoint(authority_origin)?;
    url.set_path("/v1/tls/pins");
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(authority_https_root.to_vec()))?;
    let mut tls = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![material.leaf.clone()], material.identity.copy_tls_private_key())?;
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_early_data = false;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let client = Client::builder().https_only(true).use_preconfigured_tls(tls)
        .http1_only().redirect(Policy::none()).no_proxy()
        .connect_timeout(Duration::from_secs(2)).timeout(Duration::from_secs(3)).build()?;
    let response = client.post(url).header("Content-Type","application/octet-stream").body(body.clone()).send()?;
    if response.status() != StatusCode::OK ||
        response.headers().get("Content-Type").and_then(|v| v.to_str().ok()) != Some("application/octet-stream") {
        return Err("authority pins denied".into());
    }
    let mut data = Vec::new();
    response.take(147).read_to_end(&mut data)?;
    parse_response(&data, deployment, &body, material.leaf.as_ref(), viewer_role)
}

// Candidate-only pin lookup. Same server/parser and trust anchors,
// with actual peer validity and direct Authority Date. The original
// local intent/cell remains the sole eligibility source.
#[cfg(feature = "stage7-native-candidate")]
pub(crate) fn fetch_stage7_pins(
    authority_origin:&str,root:&[u8],deployment:[u8;32],
    request:[u8;32],viewer:[u8;9],host:[u8;9],role:bool,
    material:&ProvisionedIdentity,time:Arc<crate::stage7_native_owner::Stage7Time>,
    consent:&crate::consent_control::Stage7Consent<'_>,
    mut eligible:impl FnMut()->bool,
)->Result<PeerPins>{
    use crate::stage7_native_owner::TimedServer;
    let body=request_body(request,viewer,host)?;
    if !eligible() || !consent.live(std::time::Instant::now()) ||
        consent.context_parts()!=(request,viewer,host,role){
        return Err("stage7 pins intent denied".into());
    }
    let (mut url,_)=crate::hello::endpoint(authority_origin)?;
    url.set_path("/v1/tls/pins");
    let verifier=TimedServer::new(Arc::clone(&time),vec![CertificateDer::from(root.to_vec())],
        Some(&material.leaf)).map_err(|_|"stage7 pins certificate denied")?;
    let mut tls=ClientConfig::builder_with_details(Arc::new(rustls::crypto::ring::default_provider()),verifier.tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous().with_custom_certificate_verifier(verifier.clone())
        .with_client_auth_cert(vec![material.leaf.clone()],material.identity.copy_tls_private_key())?;
    tls.resumption=rustls::client::Resumption::disabled();tls.enable_early_data=false;
    tls.alpn_protocols=vec![b"http/1.1".to_vec()];
    let client=Client::builder().https_only(true).use_preconfigured_tls(tls)
        .http1_only().redirect(Policy::none()).no_proxy().pool_max_idle_per_host(0)
        .connect_timeout(Duration::from_secs(2)).timeout(Duration::from_secs(3)).build()?;
    let cell=consent.cancellation();
    let result=(||{
        verifier.begin_exchange().map_err(|_|"stage7 pins TLS denied")?;
        let sent=time.observe().map_err(|_|"stage7 pins UTC denied")?;
        if !eligible() || !consent.live(sent.clock().instant){return Err("stage7 pins withdrawn".into());}
        cell.begin().map_err(|_|"stage7 pins admission denied")?;
        let response=client.post(url).header("content-type","application/octet-stream")
            .header("cache-control","no-store").body(body.clone()).send()?;
        let receipt=time.observe().map_err(|_|"stage7 pins receipt denied")?;
        verifier.check(true).map_err(|_|"stage7 pins actual peer denied")?;
        if response.status()!=StatusCode::OK ||
            response.headers().get("content-type").and_then(|v|v.to_str().ok())!=Some("application/octet-stream"){
            return Err("stage7 pins response denied".into());
        }
        let date=super::session_authority::stage7_single_date(response.headers())?;
        let mut data=Vec::new();response.take(147).read_to_end(&mut data)?;
        let pins=parse_response(&data,deployment,&body,material.leaf.as_ref(),role)?;
        time.accept_date(&sent,&receipt,&date).map_err(|_|"stage7 pins Date denied")?;
        let now=verifier.check(true).map_err(|_|"stage7 pins final peer denied")?;
        if !eligible() || !consent.live(now.instant){return Err("stage7 pins withdrawn".into());}
        cell.finish().map_err(|_|"stage7 pins cancelled")?;
        Ok(pins)
    })();
    if result.is_err(){cell.cancel();}
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pins_context_and_local_leaf() {
        let req = request_body([2;32], *b"123456789", *b"987654321").unwrap();
        let local = b"synthetic public leaf";
        let mut data = vec![1;32];
        data.extend_from_slice(&req);
        data.extend_from_slice(digest(&SHA256,local).as_ref());
        data.extend_from_slice(&[3;32]);
        assert!(parse_response(&data,[1;32],&req,local,true).is_ok());
        assert!(parse_response(&data,[1;32],&req,local,false).is_err());
        assert!(parse_response(&data,[1;32],&req,b"other",true).is_err());
        data[32] ^= 1;
        assert!(parse_response(&data,[1;32],&req,local,true).is_err());
        assert!(request_body([0;32],*b"123456789",*b"987654321").is_err());
    }
}
