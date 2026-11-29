//! Native HTTPS bootstrap client. No session or media authority.
//! Both roots and deployment must come from trusted local configuration,
//! not from the relay, HTTP response or unverified discovery.

use super::{registration_key, tls_identity::LocalTlsIdentity, Result};
use reqwest::{blocking::Client, redirect::Policy, StatusCode};
use ring::signature::KeyPair;
use rustls::{
    client::{danger::ServerCertVerifier, WebPkiServerVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    RootCertStore,
};
use std::{io::Read, sync::Arc, time::Duration};

const RENEW_BEFORE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

pub struct ProvisionedIdentity {
    pub leaf: CertificateDer<'static>,
    pub identity: LocalTlsIdentity,
}

fn challenge_body(id: [u8; 9], registration: [u8; 32]) -> Result<Vec<u8>> {
    if id[0] == b'0' || !id.iter().all(u8::is_ascii_digit) || registration == [0; 32] {
        return Err("invalid provisioning identity".into());
    }
    let mut body = Vec::with_capacity(41);
    body.extend_from_slice(&id);
    body.extend_from_slice(&registration);
    Ok(body)
}

fn post(client: &Client, mut url: url::Url, path: &str, body: Vec<u8>, limit: usize) -> Result<Vec<u8>> {
    url.set_path(path);
    let response = client.post(url)
        .header("Content-Type", "application/octet-stream")
        .body(body)
        .send()?;
    if response.status() != StatusCode::OK
        || response.headers().get("Content-Type").and_then(|v| v.to_str().ok()) != Some("application/octet-stream")
    {
        return Err("authority provisioning denied".into());
    }
    let mut out = Vec::new();
    response.take(limit as u64 + 1).read_to_end(&mut out)?;
    if out.is_empty() || out.len() > limit {
        return Err("invalid authority response size".into());
    }
    Ok(out)
}

/// Explicitly provisioned authority HTTPS trust root is distinct from the
/// endpoint certificate CA. No system CA fallback, redirects or proxy.
/// The caller must retain current authority/eligibility and session checks.
pub fn provision(
    authority_origin: &str,
    authority_https_root: &[u8],
    endpoint_ca: CertificateDer<'static>,
    deployment: [u8; 32],
    id: [u8; 9],
    identity: LocalTlsIdentity,
) -> Result<ProvisionedIdentity> {
    if deployment == [0; 32] || authority_https_root.is_empty()
        || authority_https_root.len() > 16384 || endpoint_ca.is_empty()
        || endpoint_ca.len() > 16384
    {
        return Err("missing trusted authority configuration".into());
    }
    let (url, _) = crate::hello::endpoint(authority_origin)?;
    let client = Client::builder()
        .https_only(true)
        .use_rustls_tls()
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_der(authority_https_root)?)
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()?;
    let registration = registration_key()?;
    let reg: [u8; 32] = registration.public_key().as_ref().try_into()?;
    let prefix = challenge_body(id, reg)?;
    let nonce: [u8; 32] = post(&client, url.clone(), "/v1/tls/challenge", prefix.clone(), 32)?
        .try_into().map_err(|_| "invalid challenge length")?;
    let proof = identity.enrollment_proof(id, deployment, nonce)?;
    if proof.registration_public != reg {
        return Err("registration changed during provisioning".into());
    }
    let mut body = prefix;
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&proof.tls_public);
    body.extend_from_slice(&proof.registration_signature);
    body.extend_from_slice(&proof.tls_signature);
    let leaf = CertificateDer::from(post(&client, url, "/v1/tls/complete", body, 16384)?);
    verify_leaf_at(&leaf, endpoint_ca, id, &identity, UnixTime::now())?;
    Ok(ProvisionedIdentity { leaf, identity })
}

/// Reuse a locally cached public certificate if its chain, name and key
/// are valid now and through the renewal window. Otherwise request a new
/// certificate. The caller must separately obtain current eligibility;
/// this helper does not grant a session or authorize offline access.
/// Persistent cache ownership belongs to the native worker.
pub fn provision_or_reuse(
    authority_origin: &str,
    authority_https_root: &[u8],
    endpoint_ca: CertificateDer<'static>,
    deployment: [u8; 32],
    id: [u8; 9],
    identity: LocalTlsIdentity,
    cached: Option<CertificateDer<'static>>,
) -> Result<ProvisionedIdentity> {
    if deployment == [0; 32] || authority_https_root.is_empty()
        || authority_https_root.len() > 16384 || endpoint_ca.is_empty()
        || endpoint_ca.len() > 16384
    {
        return Err("missing trusted authority configuration".into());
    }
    crate::hello::endpoint(authority_origin)?;
    let now = UnixTime::now();
    let renewal = UnixTime::since_unix_epoch(Duration::from_secs(
        now.as_secs().checked_add(RENEW_BEFORE.as_secs()).ok_or("invalid clock")?,
    ));
    if let Some(leaf) = cached {
        if !leaf.is_empty() && leaf.len() <= 16384
            && verify_leaf_at(&leaf, endpoint_ca.clone(), id, &identity, now).is_ok()
            && verify_leaf_at(&leaf, endpoint_ca.clone(), id, &identity, renewal).is_ok()
        {
            return Ok(ProvisionedIdentity { leaf, identity });
        }
    }
    provision(authority_origin, authority_https_root, endpoint_ca, deployment, id, identity)
}

fn verify_leaf_at(
    leaf: &CertificateDer<'static>,
    root: CertificateDer<'static>,
    id: [u8; 9],
    identity: &LocalTlsIdentity,
    at: UnixTime,
) -> Result<()> {
    let mut roots = RootCertStore::empty();
    roots.add(root)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let name = ServerName::try_from(format!("er-{}.invalid", std::str::from_utf8(&id)?))?;
    verifier.verify_server_cert(leaf, &[], &name, &[], at)?;
    // rustls uses its standard key consistency check, not custom ASN.1.
    let key = identity.copy_tls_private_key();
    let certified = rustls::sign::CertifiedKey::from_der(vec![leaf.clone()], key, &provider)?;
    certified.keys_match()?;
    Ok(())
}

// Existing certificate must be valid for both endpoint TLS roles.
 // No renewal, network, or change to the legacy provisioning path.
#[cfg(feature = "stage7-native-candidate")]
pub(super) fn verify_cached_stage7(
    leaf:&CertificateDer<'static>,root:CertificateDer<'static>,id:[u8;9],
    identity:&LocalTlsIdentity,now:UnixTime,
)->Result<()>{
    use rustls::server::WebPkiClientVerifier;
    verify_leaf_at(leaf,root.clone(),id,identity,now)?;
    let mut roots=RootCertStore::empty();
    roots.add(root)?;
    let verifier=WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),Arc::new(rustls::crypto::ring::default_provider())).build()?;
    verifier.verify_client_cert(leaf,&[],now)?;
    Ok(())
}

#[cfg(test)]
pub(super) fn verify_cached_for_replay(
    leaf: &CertificateDer<'static>, root: CertificateDer<'static>,
    id: [u8; 9], identity: &LocalTlsIdentity,
) -> Result<()> {
    verify_leaf_at(leaf, root, id, identity, UnixTime::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provisioning_request_exact_bytes() {
        let body = challenge_body(*b"123456789", [7; 32]).unwrap();
        assert_eq!(body.len(), 41);
        assert_eq!(&body[..9], b"123456789");
        assert_eq!(&body[9..], &[7; 32]);
        assert!(challenge_body(*b"023456789", [7; 32]).is_err());
        assert!(challenge_body(*b"123456789", [0; 32]).is_err());
    }
}

#[cfg(feature="stage7-native-candidate")]
pub(super) fn provision_stage7(authority:&str,https_root:CertificateDer<'static>,
    endpoint_ca:CertificateDer<'static>,deployment:[u8;32],id:[u8;9],
    identity:LocalTlsIdentity,cached:Option<CertificateDer<'static>>,
    registration:&ring::signature::Ed25519KeyPair,
    time:Arc<crate::stage7_native_owner::Stage7Time>)->Result<ProvisionedIdentity>{
    let at=time.observe().map_err(|_|"certificate clock denied")?;
    let now=at.unix_time().map_err(|_|"certificate clock denied")?;
    let renewal=UnixTime::since_unix_epoch(Duration::from_secs(now.as_secs().checked_add(RENEW_BEFORE.as_secs()).ok_or("invalid clock")?));
    if let Some(leaf)=cached{
        if at.certificate(leaf.as_ref()).is_ok() && at.certificate(endpoint_ca.as_ref()).is_ok() &&
            verify_cached_stage7(&leaf,endpoint_ca.clone(),id,&identity,now).is_ok() &&
            verify_cached_stage7(&leaf,endpoint_ca.clone(),id,&identity,renewal).is_ok(){
            return Ok(ProvisionedIdentity{leaf,identity});
        }
    }
    drop(at);
    let (url,_)=crate::hello::endpoint(authority)?;
    let (client,verifier)=super::tls_desktop::stage7_http_client(vec![https_root],time.clone())?;
    let reg:[u8;32]=registration.public_key().as_ref().try_into()?;
    let prefix=challenge_body(id,reg)?;
    verifier.begin_exchange().map_err(|_|"provisioning clock denied")?;
    let nonce:[u8;32]=post(&client,url.clone(),"/v1/tls/challenge",prefix.clone(),32)?.try_into().map_err(|_|"invalid nonce")?;
    verifier.check(true).map_err(|_|"provisioning server denied")?;
    let proof=identity.proof_with(registration,id,deployment,nonce)?;
    if proof.registration_public!=reg{return Err("registration changed".into());}
    let mut body=prefix;
    body.extend_from_slice(&nonce);body.extend_from_slice(&proof.tls_public);
    body.extend_from_slice(&proof.registration_signature);body.extend_from_slice(&proof.tls_signature);
    verifier.begin_exchange().map_err(|_|"provisioning clock denied")?;
    let leaf=CertificateDer::from(post(&client,url,"/v1/tls/complete",body,16384)?);
    verifier.check(true).map_err(|_|"provisioning server denied")?;
    let at=time.observe().map_err(|_|"certificate clock denied")?;
    at.certificate(leaf.as_ref()).map_err(|_|"leaf time denied")?;
    at.certificate(endpoint_ca.as_ref()).map_err(|_|"root time denied")?;
    verify_cached_stage7(&leaf,endpoint_ca,id,&identity,at.unix_time().map_err(|_|"certificate clock denied")?)?;
    Ok(ProvisionedIdentity{leaf,identity})
}
