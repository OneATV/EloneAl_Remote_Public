//! Native desktop certificate lifecycle. No remote session grant.
//! Require independent deployment discovery before using or persisting
//! routing-supplied trust anchors. Subsequent connections also reject
//! changed metadata. No diagnostic trust fallback.

use super::{hex, identity_path, random, tls_identity, tls_provisioning, Result};
#[cfg(any(all(windows, feature = "product-session"), target_os = "macos"))]
#[path = "tls_desktop/product_tls.rs"]
mod product_tls;
#[cfg(any(all(windows, feature = "product-session"), target_os = "macos"))]
pub(crate) use product_tls::{ProductE2e,InputCommand,InputMessage};
#[cfg(target_os = "macos")]
pub(crate) use product_tls::TileFrame;
#[cfg(any(all(windows,feature="product-session"),target_os="macos"))]
pub(crate) use product_tls::TileCodec;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::digest::{Context, SHA256};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const MAX_CONFIG: usize = 65536;
const MAX_LEAF: usize = 16384;

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Deployment {
    relay_origin: String,
    authority_origin: String,
    authority_https_root: String,
    endpoint_ca: String,
    deployment_id: String,
}

fn bounded_read(path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if !file.metadata()?.is_file() {
        return Err("not a regular configuration or cache file".into());
    }
    let mut data = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut data)?;
    if data.is_empty() || data.len() > limit {
        return Err("configuration or cache size invalid".into());
    }
    Ok(Some(data))
}

fn decode(value: &str, max: usize) -> Result<Vec<u8>> {
    let data = URL_SAFE_NO_PAD.decode(value)?;
    if data.is_empty() || data.len() > max || URL_SAFE_NO_PAD.encode(&data) != value {
        return Err("invalid deployment data".into());
    }
    Ok(data)
}

fn canonical_origin(value: &str) -> Result<String> {
    let (url, _) = crate::hello::endpoint(value)?;
    Ok(url.origin().ascii_serialization())
}

fn cache_name(deployment: &[u8; 32], ca: &[u8], id: &[u8; 9], tls: &[u8; 32]) -> String {
    let mut hash = Context::new(&SHA256);
    hash.update(b"EloneAlRemote/leaf-cache/1\0");
    hash.update(deployment);
    hash.update(id);
    hash.update(tls);
    hash.update(ca);
    format!("tls-leaf-{}.der", hex(hash.finish().as_ref()))
}

fn save_leaf(path: &Path, leaf: &[u8]) -> Result<()> {
    if leaf.is_empty() || leaf.len() > MAX_LEAF {
        return Err("certificate size invalid".into());
    }
    let parent = path.parent().ok_or("missing certificate cache directory")?;
    let tmp = parent.join(format!("leaf-{}.tmp", hex(&*random::<16>()?)));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let result = (|| -> io::Result<()> {
        file.write_all(leaf)?;
        file.sync_all()
    })();
    drop(file);
    // Public cache only; the key file is never touched. Windows rename
    // replaces the destination atomically or returns an error.
    let result = result.and_then(|()| fs::rename(&tmp, path));
    let _ = fs::remove_file(&tmp);
    result?;
    Ok(())
}

fn config_path(origin: &str) -> Result<PathBuf> {
    let mut hash = Context::new(&SHA256);
    hash.update(b"EloneAlRemote/deployment-cache/1\\0");
    hash.update(origin.as_bytes());
    Ok(identity_path()?.with_file_name(format!("trusted-deployment-{}.json", hex(hash.finish().as_ref()))))
}

fn parse_deployment(bytes: &[u8], selected: &str) -> Result<Deployment> {
    let mut cfg: Deployment = serde_json::from_slice(bytes)?;
    cfg.relay_origin = canonical_origin(&cfg.relay_origin)?;
    cfg.authority_origin = canonical_origin(&cfg.authority_origin)?;
    let (_, relay_host) = crate::hello::endpoint(selected)?;
    let (_, authority_host) = crate::hello::endpoint(&cfg.authority_origin)?;
    if cfg.relay_origin != canonical_origin(selected)? || relay_host != authority_host {
        return Err("trusted deployment origin mismatch".into());
    }
    let id: [u8;32] = decode(&cfg.deployment_id,32)?.try_into().map_err(|_| "invalid deployment ID")?;
    if id == [0;32] { return Err("invalid deployment ID".into()); }
    for root in [&cfg.authority_https_root, &cfg.endpoint_ca] {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(decode(root,MAX_LEAF)?))?;
    }
    Ok(cfg)
}

fn check_pinned(current: &Deployment, previous: &Deployment) -> Result<()> {
    if current != previous {
        return Err("trusted deployment changed; administrator recovery required".into());
    }
    Ok(())
}

fn discover(relay: &str) -> Result<(Deployment, PathBuf)> {
    let origin = canonical_origin(relay)?;
    let path = config_path(&origin)?;
    let (mut url, _) = crate::hello::endpoint(&origin)?;
    url.set_path("/v1/deployment");
    let response = crate::hello::client()?.get(url).header("Accept","application/json").send()?;
    if response.status() != reqwest::StatusCode::OK ||
        response.headers().get("Content-Type").and_then(|v| v.to_str().ok()) != Some("application/json") {
        return Err("server deployment discovery unavailable".into());
    }
    let mut bytes = Vec::new();
    response.take(MAX_CONFIG as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > MAX_CONFIG { return Err("deployment response size invalid".into()); }
    let current = parse_deployment(&bytes, &origin)?;
    if let Some(previous) = bounded_read(&path, MAX_CONFIG)? {
        check_pinned(&current, &parse_deployment(&previous,&origin)?)?;
    } else {
        // Optional migration of the previous administrator-installed anchor.
        // Never require this file on a fresh installation.
        let exe = std::env::current_exe()?;
        let legacy = exe.parent().ok_or("missing executable directory")?.join("trusted-deployment.json");
        if let Some(previous) = bounded_read(&legacy, MAX_CONFIG)? {
            check_pinned(&current, &parse_deployment(&previous,&origin)?)?;
        }
    }
    Ok((current,path))
}

// First publication never replaces an existing pin, including a racing
// instance. Hard-link publication is atomic on the Windows NTFS profile.
fn persist_deployment(path: &Path, cfg: &Deployment) -> Result<()> {
    let bytes = serde_json::to_vec(cfg)?;
    let parent = path.parent().ok_or("missing deployment directory")?;
    let tmp = parent.join(format!("deployment-{}.tmp", hex(&*random::<16>()?)));
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let write = f.write_all(&bytes).and_then(|()| f.sync_all());
    drop(f);
    let result = write.and_then(|()| fs::hard_link(&tmp,path));
    let _ = fs::remove_file(&tmp);
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let previous = bounded_read(path,MAX_CONFIG)?.ok_or("deployment cache disappeared")?;
            check_pinned(cfg,&parse_deployment(&previous,&cfg.relay_origin)?)
        }
        Err(e) => Err(e.into()),
    }
}

// Independent authority origin is derived only from the user's selected
// relay DNS name, never from downloaded metadata.
fn independent_url(relay: &str) -> Result<url::Url> {
    let (_, host) = crate::hello::endpoint(relay)?;
    let origin = format!("https://authority.{host}:43872");
    let (mut url, _) = crate::hello::endpoint(&origin)?;
    url.set_path("/v1/deployment");
    Ok(url)
}

// Verify the entire descriptor over a separate OS-trusted HTTPS identity.
// Never accept a cached success or a relay-supplied alternate destination.
fn verify_independent_deployment(cfg: &Deployment) -> Result<()> {
    let response = reqwest::blocking::Client::builder()
        .https_only(true)
        .use_rustls_tls()
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(std::time::Duration::from_secs(3))
        .timeout(std::time::Duration::from_secs(3))
        .build()?
        .get(independent_url(&cfg.relay_origin)?)
        .header("Accept", "application/json")
        .send()?;
    if response.status() != reqwest::StatusCode::OK ||
        response.headers().get("Content-Type").and_then(|v| v.to_str().ok()) != Some("application/json") {
        return Err("independent authority discovery unavailable".into());
    }
    let mut bytes = Vec::new();
    response.take(MAX_CONFIG as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > MAX_CONFIG {
        return Err("invalid independent deployment response".into());
    }
    check_pinned(cfg, &parse_deployment(&bytes, &cfg.relay_origin)?)
}

// The independent descriptor was just verified before provisioning. Use
// its pinned private Authority root and the native TLS identity. The
// server derives the public certificate from the authenticated connection.
// A 204 is only a receipt of X intake. No receipt is cached as permission.
fn register_pending_installation(
    cfg: &Deployment, https_root: &[u8], deployment: [u8;32], id: [u8;9],
    material: &tls_provisioning::ProvisionedIdentity,
) -> Result<()> {
    use rustls::{ClientConfig, RootCertStore};
    use std::{sync::Arc, time::Duration};
    let (mut url, _) = crate::hello::endpoint(&cfg.authority_origin)?;
    url.set_path("/v1/installations/enroll");
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(https_root.to_vec()))?;
    let mut tls = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![material.leaf.clone()], material.identity.copy_tls_private_key())?;
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_early_data = false;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let client = reqwest::blocking::Client::builder().https_only(true).use_preconfigured_tls(tls)
        .http1_only().redirect(reqwest::redirect::Policy::none()).no_proxy()
        .connect_timeout(Duration::from_secs(2)).timeout(Duration::from_secs(4)).build()?;
    let mut body = Vec::with_capacity(41);
    body.extend_from_slice(&deployment);
    body.extend_from_slice(&id);
    let response = client.post(url).header("Content-Type","application/octet-stream").body(body).send()?;
    let status = response.status();
    let mut data = Vec::new();
    if status == reqwest::StatusCode::NO_CONTENT {
        response.take(1).read_to_end(&mut data)?;
    }
    validate_enrollment_receipt(status, &data)
}

// Receipt interpretation is deliberately not a permission decision.
// An explicit 404 means disabled/unsupported, never enrolled.
fn validate_enrollment_receipt(status: reqwest::StatusCode, body: &[u8]) -> Result<()> {
    match status {
        reqwest::StatusCode::NOT_FOUND => Ok(()),
        reqwest::StatusCode::NO_CONTENT if body.is_empty() => Ok(()),
        _ => Err("Authority installation registration denied or malformed".into()),
    }
}

/// Native-only worker material. No certificate or private key crosses IPC.
pub struct TrustedMaterial {
    descriptor: Deployment,
    authority_origin: String,
    https_root: Vec<u8>,
    deployment: [u8; 32],
    local_id: [u8; 9],
    material: tls_provisioning::ProvisionedIdentity,
}

// Native-only approved public tuple. All fingerprints are SHA-256
// over the specified bytes, never read from the candidate cache itself.
// The independently approved embedded pilot profile supplies this tuple.
#[cfg(feature = "stage7-native-candidate")]
pub(crate) struct ExistingApproval{
    pub(crate) deployment:[u8;32],
    pub(crate) descriptor_sha256:[u8;32],
    pub(crate) registration_sha256:[u8;32],
    pub(crate) tls_key_sha256:[u8;32],
    pub(crate) leaf_sha256:[u8;32],
}

#[cfg(feature = "stage7-native-candidate")]
fn approved_sha256(bytes:&[u8],expected:&[u8;32])->Result<()>{
    if *expected==[0;32] || ring::digest::digest(&SHA256,bytes).as_ref()!=expected.as_slice(){
        return Err("stage7 approved fingerprint mismatch".into());
    }
    Ok(())
}

// Explicit offline observation for a physically controlled pilot machine.
// The supplied ID is only a cache selector, NOT an approved identity.
// No key creation, cache write, network or time acceptance. Administrator
// must independently reconcile every public observation with the registry,
// approved descriptor and cohort before embedding a profile.
#[cfg(feature = "stage7-native-candidate")]
pub fn stage7_observe_existing(relay:&str,local:&str)->Result<serde_json::Value>{
    use ring::signature::KeyPair;
    let id:[u8;9]=local.as_bytes().try_into()?;
    if id[0]==b'0' || !id.iter().all(u8::is_ascii_digit){
        return Err("invalid observed device ID".into());
    }
    let origin=canonical_origin(relay)?;
    if origin!=relay{return Err("canonical relay origin required".into());}
    let bytes=bounded_read(&config_path(&origin)?,MAX_CONFIG)?
        .ok_or("existing deployment required")?;
    let cfg=parse_deployment(&bytes,&origin)?;
    let deployment:[u8;32]=decode(&cfg.deployment_id,32)?.try_into()
        .map_err(|_|"invalid deployment length")?;
    let ca=decode(&cfg.endpoint_ca,MAX_LEAF)?;
    let registration=super::registration_key()?;
    let identity=tls_identity::load_existing_stage7(&registration)?;
    let path=identity_path()?.with_file_name(cache_name(&deployment,&ca,&id,&identity.tls_public()));
    let leaf=bounded_read(&path,MAX_LEAF)?.ok_or("existing leaf required")?;
    let (rest,cert)=x509_parser::parse_x509_certificate(&leaf)
        .map_err(|_|"invalid observed certificate")?;
    if !rest.is_empty() || cert.public_key().subject_public_key.data.as_ref()!=identity.tls_public().as_slice(){
        return Err("observed leaf/key mismatch".into());
    }
    let pin=|data:&[u8]|URL_SAFE_NO_PAD.encode(ring::digest::digest(&SHA256,data).as_ref());
    Ok(serde_json::json!({
        "kind":"stage7_local_observation_v1",
        "relay_origin":origin,
        "authority_origin":cfg.authority_origin,
        "deployment":cfg.deployment_id,
        "authority_root_sha256":pin(&decode(&cfg.authority_https_root,MAX_LEAF)?),
        "endpoint_root_sha256":pin(&ca),
        "device":{
            "id":local,
            "descriptor_sha256":pin(&bytes),
            "registration_sha256":pin(registration.public_key().as_ref()),
            "tls_key_sha256":pin(&identity.tls_public()),
            "leaf_sha256":pin(&leaf)
        }
    }))
}

// Read only the established same-user DPAPI identity, pinned deployment
// and existing public leaf. All positive evidence is rechecked against
// the independent approved tuple and actual time verifier. No fallback
// to prepare_registered, provisioning, enrollment or file writes.
#[cfg(feature = "stage7-native-candidate")]
pub(crate) fn load_existing_stage7(
    relay:&str,local:&str,approval:&ExistingApproval,
    time:&crate::stage7_native_owner::Stage7Time,
    registration:ring::signature::Ed25519KeyPair,
    expected_authority:&str,expected_https_root:&[u8],expected_endpoint_root:&[u8],
)->Result<(TrustedMaterial,ring::signature::Ed25519KeyPair)>{
    use ring::signature::KeyPair;
    let id:[u8;9]=local.as_bytes().try_into()?;
    if id[0]==b'0' || !id.iter().all(u8::is_ascii_digit) || approval.deployment==[0;32]{
        return Err("invalid stage7 approved local context".into());
    }
    let origin=canonical_origin(relay)?;
    let bytes=bounded_read(&config_path(&origin)?,MAX_CONFIG)?
        .ok_or("stage7 existing deployment required")?;
    // Exact pinned cache bytes, including representation. The trusted
    // administrator records this digest independently before enablement.
    approved_sha256(&bytes,&approval.descriptor_sha256)?;
    let cfg=parse_deployment(&bytes,&origin)?;
    let deployment:[u8;32]=decode(&cfg.deployment_id,32)?.try_into()
        .map_err(|_|"invalid stage7 deployment length")?;
    if deployment!=approval.deployment{return Err("stage7 deployment mismatch".into());}
    let https_root=decode(&cfg.authority_https_root,MAX_LEAF)?;
    let ca=decode(&cfg.endpoint_ca,MAX_LEAF)?;
    if cfg.authority_origin!=expected_authority || https_root.as_slice()!=expected_https_root || ca.as_slice()!=expected_endpoint_root{
        return Err("stage7 embedded profile descriptor mismatch".into());
    }
    // Use the same owned key that selected the embedded cohort entry;
    // never reopen the registration file after that selection.
    approved_sha256(registration.public_key().as_ref(),&approval.registration_sha256)?;
    let identity=tls_identity::load_existing_stage7(&registration)?;
    approved_sha256(&identity.tls_public(),&approval.tls_key_sha256)?;
    let path=identity_path()?.with_file_name(cache_name(&deployment,&ca,&id,&identity.tls_public()));
    let leaf=CertificateDer::from(bounded_read(&path,MAX_LEAF)?
        .ok_or("stage7 existing leaf required")?);
    approved_sha256(leaf.as_ref(),&approval.leaf_sha256)?;
    let at=time.observe().map_err(|_|"stage7 local UTC denied")?;
    for der in [&https_root[..],&ca[..],leaf.as_ref()]{
        at.certificate(der).map_err(|_|"stage7 local certificate interval denied")?;
    }
    tls_provisioning::verify_cached_stage7(&leaf,CertificateDer::from(ca.clone()),id,&identity,
        at.unix_time().map_err(|_|"stage7 local UTC denied")?)?;
    let after=time.observe().map_err(|_|"stage7 local UTC denied")?;
    for der in [&https_root[..],&ca[..],leaf.as_ref()]{
        after.certificate(der).map_err(|_|"stage7 local certificate interval denied")?;
    }
    Ok((TrustedMaterial{authority_origin:cfg.authority_origin.clone(),descriptor:cfg,
        https_root,deployment,local_id:id,material:tls_provisioning::ProvisionedIdentity{leaf,identity}},
        registration))
}

impl TrustedMaterial {
    /// Fresh independent bootstrap check for the future positive
    /// authorization boundary; failure is never a positive observation.
    /// This alone is not permission or a current eligibility check.
    pub fn verify_independent(&self) -> Result<()> {
        verify_independent_deployment(&self.descriptor)
    }

    // Construct only after the native consent gate consumes exact local
    // intent. Do not expose this through desktop IPC.
    pub(crate) fn prepare_session_authority(
        &self, request: &str, viewer: &str, host: &str,
        pins: &super::tls_pins::PeerPins,
    ) -> Result<super::session_authority::SessionAuthority> {
        self.verify_independent()?;
        let (request, viewer, host, viewer_role) = pin_context(request, viewer, host, self.local_id)?;
        super::session_authority::SessionAuthority::new(
            &self.authority_origin, &self.https_root, self.deployment,
            request, viewer, host, pins, viewer_role, &self.material,
        )
    }

    // Read-only independent descriptor revalidation using the
    // approved OS/admin root snapshot and independent endpoint UTC.
    // No provisioning, cache write, fallback or trust promotion.
    #[cfg(feature = "stage7-native-candidate")]
    pub(crate) fn verify_stage7_preflight(&self,
        roots:Vec<CertificateDer<'static>>,time:std::sync::Arc<crate::stage7_native_owner::Stage7Time>,
        cancel:&crate::stage7_native_owner::Cell)->Result<()>{
        use crate::stage7_native_owner::TimedServer;
        use std::{sync::Arc,time::Duration};
        let at=time.observe().map_err(|_|"stage7 preflight UTC denied")?;
        let ca=decode(&self.descriptor.endpoint_ca,MAX_LEAF)?;
        for cert in [&self.https_root[..],&ca[..],self.material.leaf.as_ref()]{
            at.certificate(cert).map_err(|_|"stage7 local certificate denied")?;
        }
        let verifier=TimedServer::new(Arc::clone(&time),roots,None)
            .map_err(|_|"stage7 discovery trust denied")?;
        let mut tls=rustls::ClientConfig::builder_with_details(Arc::new(rustls::crypto::ring::default_provider()),verifier.tls_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous().with_custom_certificate_verifier(verifier.clone()).with_no_client_auth();
        tls.resumption=rustls::client::Resumption::disabled();
        tls.enable_early_data=false;tls.alpn_protocols=vec![b"http/1.1".to_vec()];
        let client=reqwest::blocking::Client::builder().https_only(true).use_preconfigured_tls(tls)
            .http1_only().redirect(reqwest::redirect::Policy::none()).no_proxy()
            .pool_max_idle_per_host(0).connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(3)).build()?;
        verifier.begin_exchange().map_err(|_|"stage7 discovery preflight denied")?;
        cancel.begin().map_err(|_|"stage7 discovery cancelled")?;
        let result=(||{
            let response=client.get(independent_url(&self.descriptor.relay_origin)?)
                .header("Accept","application/json").header("Cache-Control","no-store").send()?;
            if response.status()!=reqwest::StatusCode::OK ||
                response.headers().get("content-type").and_then(|v|v.to_str().ok())!=Some("application/json") ||
                response.headers().contains_key("age") || response.headers().contains_key("via"){
                return Err("stage7 independent discovery denied".into());
            }
            let mut bytes=Vec::new();response.take(MAX_CONFIG as u64+1).read_to_end(&mut bytes)?;
            if bytes.is_empty() || bytes.len()>MAX_CONFIG{return Err("invalid stage7 descriptor size".into());}
            check_pinned(&self.descriptor,&parse_deployment(&bytes,&self.descriptor.relay_origin)?)?;
            verifier.check(true).map_err(|_|"stage7 independent discovery peer denied")?;
            cancel.finish().map_err(|_|"stage7 discovery cancelled")?;
            Ok(())
        })();
        if result.is_err(){cancel.cancel();}
        result
    }

    // No legacy discovery, registration or renewal in this slice.
    // The native read-only loader must supply independently approved
    // existing material. No routing trust promotion or new identity.
    #[cfg(feature = "stage7-native-candidate")]
    pub(crate) fn stage7_matches_relay(&self,host:&str,local:&str)->Result<()>{
        if canonical_origin(&format!("https://{host}"))?!=self.descriptor.relay_origin ||
            local.as_bytes()!=self.local_id{return Err("stage7 relay context denied".into());}
        Ok(())
    }

    #[cfg(feature = "stage7-native-candidate")]
    pub(crate) fn prepare_stage7<'a>(&self,consent:crate::consent_control::Stage7Consent<'a>,
        time:std::sync::Arc<crate::stage7_native_owner::Stage7Time>,
        eligible:impl FnMut()->bool)
        ->Result<(super::Stage7Authority<'a>,crate::stage7_native_owner::Stage7ExpectedContext,
            crate::stage7_native_owner::Stage7Credentials)>{
        let (request,viewer,host,role)=consent.context_parts();
        if (if role{viewer}else{host})!=self.local_id{return Err("stage7 local role denied".into());}
        let pins=super::tls_pins::fetch_stage7_pins(&self.authority_origin,&self.https_root,
            self.deployment,request,viewer,host,role,&self.material,
            std::sync::Arc::clone(&time),&consent,eligible)?;
        let expected=crate::stage7_native_owner::Stage7ExpectedContext::from_verified_parts(
            self.deployment,request,viewer,host,pins.viewer,pins.host,role)
            .map_err(|_|"stage7 context denied")?;
        let authority=super::session_authority::SessionAuthority::new_stage7(
            &self.authority_origin,&self.https_root,self.deployment,request,viewer,host,&pins,role,
            &self.material,std::sync::Arc::clone(&time))?.into_stage7(consent,time)?;
        Ok((authority,expected,self.stage7_credentials()?))
    }

    // Native-only material for the isolated inner probe. The exact
    // deployment, local ID and leaf pin are checked again against the
    // consumed Authority context before any inner TLS is constructed.
    #[cfg(feature = "stage7-native-candidate")]
    pub(crate) fn stage7_credentials(&self)->Result<crate::stage7_native_owner::Stage7Credentials>{
        let ca=decode(&self.descriptor.endpoint_ca,MAX_LEAF)?;
        Ok(crate::stage7_native_owner::Stage7Credentials::from_provisioned(
            rustls::pki_types::CertificateDer::from(ca),self.material.leaf.clone(),
            self.material.identity.copy_tls_private_key(),self.deployment,self.local_id))
    }

    pub(crate) fn current_pins(
        &self,
        request: &str,
        viewer: &str,
        host: &str,
    ) -> Result<super::tls_pins::PeerPins> {
        let (request, viewer, host, viewer_role) =
            pin_context(request, viewer, host, self.local_id)?;
        super::tls_pins::fetch_current_pins(
            &self.authority_origin, &self.https_root, self.deployment,
            request, viewer, host, viewer_role, &self.material,
        )
    }
}

fn pin_context(request: &str, viewer: &str, host: &str, local: [u8; 9])
    -> Result<([u8; 32], [u8; 9], [u8; 9], bool)>
{
    let valid_hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if request.len() != 64 || !request.bytes().all(valid_hex) {
        return Err("invalid consent request ID".into());
    }
    let mut decoded = [0u8; 32];
    for (i, item) in decoded.iter_mut().enumerate() {
        *item = u8::from_str_radix(&request[i*2..i*2+2], 16)?;
    }
    let v: [u8; 9] = viewer.as_bytes().try_into()?;
    let h: [u8; 9] = host.as_bytes().try_into()?;
    if decoded == [0; 32] || v == h || (local != v && local != h) {
        return Err("invalid consent participant".into());
    }
    Ok((decoded, v, h, local == v))
}

/// Called after verified device registration. Discovery is mandatory;
/// missing or changed metadata denies the connection, without fallback.
/// No new access mode or user-visible certificate handling. The returned
/// native material is NOT permission, and must never be serialized to UI.
pub fn prepare_registered(
    relay_origin: &str,
    device_id: &str,
) -> Result<Option<TrustedMaterial>> {
    let id: [u8; 9] = device_id.as_bytes().try_into()?;
    if id[0] == b'0' || !id.iter().all(u8::is_ascii_digit) {
        return Err("invalid registered device ID".into());
    }
    let identity = tls_identity::prepare_local()?;
    // Public-only administrative enrollment record, never a trust grant.
    let public = serde_json::to_vec(&serde_json::json!({
        "id": device_id,
        "registration": URL_SAFE_NO_PAD.encode(identity.registration_public()),
        "tls": URL_SAFE_NO_PAD.encode(identity.tls_public()),
    }))?;
    save_leaf(&identity_path()?.with_file_name("tls-public.json"), &public)?;
    let (cfg, config_path) = discover(relay_origin)?;
    verify_independent_deployment(&cfg)?;
    let deployment: [u8; 32] = decode(&cfg.deployment_id, 32)?
        .try_into().map_err(|_| "invalid deployment ID")?;
    if deployment == [0; 32] {
        return Err("invalid deployment ID".into());
    }
    let https_root = decode(&cfg.authority_https_root, MAX_LEAF)?;
    let ca = decode(&cfg.endpoint_ca, MAX_LEAF)?;
    let path = identity_path()?.with_file_name(cache_name(&deployment, &ca, &id, &identity.tls_public()));
    let cached = bounded_read(&path, MAX_LEAF)?.map(CertificateDer::from);
    let old = cached.clone();
    let ready = tls_provisioning::provision_or_reuse(
        &cfg.authority_origin, &https_root, CertificateDer::from(ca),
        deployment, id, identity, cached,
    )?;
    persist_deployment(&config_path, &cfg)?;
    if old.as_ref() != Some(&ready.leaf) {
        save_leaf(&path, ready.leaf.as_ref())?;
    }
    // No manual DER export, SCP or client-side manifest. Failure never
    // promotes the installation or enables a remote effect.
    register_pending_installation(&cfg, &https_root, deployment, id, &ready)?;
    Ok(Some(TrustedMaterial {
        authority_origin: cfg.authority_origin.clone(),
        descriptor: cfg,
        https_root,
        deployment,
        local_id: id,
        material: ready,
    }))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    // Closed-pilot operator acceptance only. No production IPC/CLI path.
    // Explicit historical tuple from independently verified SQL, existing
    // pinned deployment, and existing same-user TLS identity only.
    #[test]
    #[ignore = "explicit closed-pilot historical replay; uses real pilot network"]
    fn stage6_historical_replay_denied() {
        fn run() -> Result<()> {
            if std::env::var("ER_STAGE6_REPLAY_CONFIRM").as_deref() != Ok("HISTORICAL_REQUEST_ONLY") {
                return Err("explicit historical replay confirmation required".into());
            }
            let value = std::env::var("ER_STAGE6_REPLAY_TUPLE")?;
            let fields: Vec<_> = value.split(',').collect();
            let [relay, deployment_hex, request, viewer, host, local, viewer_pin, host_pin] =
                fields.as_slice() else { return Err("invalid replay tuple".into()); };
            fn token(s: &str) -> Result<[u8; 32]> {
                if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                    return Err("invalid historical token".into());
                }
                let mut out = [0; 32];
                for (i, b) in out.iter_mut().enumerate() {
                    *b = u8::from_str_radix(&s[i*2..i*2+2], 16)?;
                }
                if out == [0; 32] { return Err("zero historical token".into()); }
                Ok(out)
            }
            let local_id: [u8; 9] = local.as_bytes().try_into()?;
            let (req, v, h, viewer_role) = pin_context(request, viewer, host, local_id)?;
            let expected = token(deployment_hex)?;
            let origin = canonical_origin(relay)?;
            let cached = bounded_read(&config_path(&origin)?, MAX_CONFIG)?
                .ok_or("existing pinned deployment required")?;
            let cfg = parse_deployment(&cached, &origin)?;
            let deployment: [u8; 32] = decode(&cfg.deployment_id, 32)?
                .try_into().map_err(|_| "invalid historical deployment ID length")?;
            if deployment != expected { return Err("wrong historical deployment".into()); }
            verify_independent_deployment(&cfg)?;
            let identity = tls_identity::load_existing_for_replay()?;
            let ca = decode(&cfg.endpoint_ca, MAX_LEAF)?;
            let path = identity_path()?.with_file_name(cache_name(&deployment, &ca, &local_id, &identity.tls_public()));
            let leaf = CertificateDer::from(bounded_read(&path, MAX_LEAF)?.ok_or("existing cached leaf required")?);
            tls_provisioning::verify_cached_for_replay(&leaf, CertificateDer::from(ca), local_id, &identity)?;
            let material = tls_provisioning::ProvisionedIdentity { leaf, identity };
            let pins = super::super::tls_pins::PeerPins { viewer: token(viewer_pin)?, host: token(host_pin)? };
            let client = super::super::session_authority::SessionAuthority::new(
                &cfg.authority_origin, &decode(&cfg.authority_https_root, MAX_LEAF)?,
                deployment, req, v, h, &pins, viewer_role, &material)?;
            let status = client.replay_denial_status()?;
            println!("Historical Join HTTP {}", status.as_u16());
            if status != reqwest::StatusCode::FORBIDDEN {
                return Err("historical Join did not receive exact HTTP 403; stop testing".into());
            }
            Ok(())
        }
        run().expect("historical replay test failed");
    }

    #[cfg(feature = "stage7-native-candidate")]
    #[test]
    fn approved_fingerprint_is_exact_and_nonzero(){
        let bytes=b"synthetic public evidence";
        let digest:[u8;32]=ring::digest::digest(&SHA256,bytes).as_ref().try_into().unwrap();
        assert!(approved_sha256(bytes,&digest).is_ok());
        assert!(approved_sha256(b"other",&digest).is_err());
        assert!(approved_sha256(bytes,&[0;32]).is_err());
        let mut changed=digest;changed[31]^=1;
        assert!(approved_sha256(bytes,&changed).is_err());
    }

    #[test]
    fn enrollment_receipt_is_not_a_grant_and_rejects_other_statuses() {
        use reqwest::StatusCode;
        assert!(validate_enrollment_receipt(StatusCode::NO_CONTENT, b"").is_ok());
        assert!(validate_enrollment_receipt(StatusCode::NO_CONTENT, b"unexpected").is_err());
        assert!(validate_enrollment_receipt(StatusCode::NOT_FOUND, b"").is_ok());
        for status in [StatusCode::OK, StatusCode::FORBIDDEN, StatusCode::SERVICE_UNAVAILABLE, StatusCode::TEMPORARY_REDIRECT] {
            assert!(validate_enrollment_receipt(status, b"").is_err());
        }
    }

    #[test]
    fn independent_origin_is_derived_not_redirected() {
        let url = independent_url("https://elalrd.example:43871").unwrap();
        assert_eq!(url.as_str(), "https://authority.elalrd.example:43872/v1/deployment");
        assert!(independent_url("https://127.0.0.1:43871").is_err());
        assert!(independent_url("https://user@elalrd.example:43871").is_err());
    }

    #[test]
    fn changed_deployment_is_rejected() {
        let cfg = || Deployment {
            relay_origin: "https://example.test:43871".into(),
            authority_origin: "https://example.test:43872".into(),
            authority_https_root: "root".into(),
            endpoint_ca: "ca".into(),
            deployment_id: "id".into(),
        };
        let first = cfg();
        assert!(check_pinned(&first,&cfg()).is_ok());
        let mut changed = cfg();
        changed.endpoint_ca = "different".into();
        assert!(check_pinned(&first,&changed).is_err());
        changed = cfg();
        changed.authority_origin = "https://example.test:443".into();
        assert!(check_pinned(&first,&changed).is_err());
    }

    #[test]
    fn pin_context_is_correlated_to_local_role() {
        let request = "12".repeat(32);
        let (nonce, _, _, viewer) =
            pin_context(&request, "123456789", "987654321", *b"123456789").unwrap();
        assert_eq!(nonce, [0x12; 32]);
        assert!(viewer);
        assert!(!pin_context(&request, "123456789", "987654321", *b"987654321").unwrap().3);
        assert!(pin_context(&request, "123456789", "987654321", *b"111111111").is_err());
        assert!(pin_context(&"00".repeat(32), "123456789", "987654321", *b"123456789").is_err());
    }

    #[test]
    fn cache_is_scoped_and_replaced_without_touching_keys() {
        let dir = std::env::temp_dir().join(format!("eloneal-leaf-test-{}", hex(&*random::<16>().unwrap())));
        fs::create_dir(&dir).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
        }
        let _cleanup = Cleanup(dir.clone());
        let name = cache_name(&[1;32], b"root", b"123456789", &[2;32]);
        assert_ne!(name, cache_name(&[3;32], b"root", b"123456789", &[2;32]));
        assert_ne!(name, cache_name(&[1;32], b"other", b"123456789", &[2;32]));
        assert_ne!(name, cache_name(&[1;32], b"root", b"987654321", &[2;32]));
        assert_ne!(name, cache_name(&[1;32], b"root", b"123456789", &[4;32]));
        let path = dir.join(name);
        let key = dir.join("tls-identity.dpapi");
        fs::write(&key, b"untouched").unwrap();
        assert!(bounded_read(&path, MAX_LEAF).unwrap().is_none());
        save_leaf(&path, b"first").unwrap();
        save_leaf(&path, b"second").unwrap();
        assert_eq!(bounded_read(&path, MAX_LEAF).unwrap().unwrap(), b"second");
        assert_eq!(fs::read(&key).unwrap(), b"untouched");
        assert!(save_leaf(&path, &[]).is_err());
        assert!(bounded_read(&path, 2).is_err());
    }
}

#[cfg(feature="stage7-native-candidate")]
pub(crate) fn stage7_http_client(roots:Vec<CertificateDer<'static>>,
    time:std::sync::Arc<crate::stage7_native_owner::Stage7Time>)
    ->Result<(reqwest::blocking::Client,std::sync::Arc<crate::stage7_native_owner::TimedServer>)>{
    use crate::stage7_native_owner::TimedServer;
    use std::{sync::Arc,time::Duration};
    let verifier=TimedServer::new(time,roots,None).map_err(|_|"trusted HTTPS roots denied")?;
    let mut tls=rustls::ClientConfig::builder_with_details(Arc::new(rustls::crypto::ring::default_provider()),verifier.tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous().with_custom_certificate_verifier(verifier.clone()).with_no_client_auth();
    tls.resumption=rustls::client::Resumption::disabled();
    tls.enable_early_data=false;tls.alpn_protocols=vec![b"http/1.1".to_vec()];
    let client=reqwest::blocking::Client::builder().https_only(true).use_preconfigured_tls(tls)
        .http1_only().redirect(reqwest::redirect::Policy::none()).no_proxy()
        .pool_max_idle_per_host(0).connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10)).build()?;
    Ok((client,verifier))
}

#[cfg(feature="stage7-native-candidate")]
pub(crate) fn prepare_stage7(relay:&str,authority:&str,deployment:[u8;32],
    relay_roots:Vec<CertificateDer<'static>>,discovery_roots:Vec<CertificateDer<'static>>,
    authority_root:CertificateDer<'static>,endpoint_root:CertificateDer<'static>,
    time:std::sync::Arc<crate::stage7_native_owner::Stage7Time>)
    ->Result<(String,TrustedMaterial,ring::signature::Ed25519KeyPair)>{
    use ring::signature::KeyPair;
    fn detail(stage:&str,e:impl std::fmt::Display)->Box<dyn std::error::Error>{format!("{stage}: {e}").into()}
    let cfg=Deployment{relay_origin:canonical_origin(relay)?,authority_origin:canonical_origin(authority)?,
        deployment_id:URL_SAFE_NO_PAD.encode(deployment),
        authority_https_root:URL_SAFE_NO_PAD.encode(authority_root.as_ref()),
        endpoint_ca:URL_SAFE_NO_PAD.encode(endpoint_root.as_ref())};
    let path=config_path(relay).map_err(|e|detail("Локальный профиль",e))?;
    if let Some(previous)=bounded_read(&path,MAX_CONFIG)?{
        check_pinned(&cfg,&parse_deployment(&previous,relay)?).map_err(|e|detail("Локальный профиль",e))?;
    }
    let (client,verifier)=stage7_http_client(discovery_roots,time.clone()).map_err(|e|detail("Доверие к Authority",e))?;
    verifier.begin_exchange().map_err(|_|"discovery time denied")?;
    let response=client.get(independent_url(relay)?).header("Accept","application/json")
        .header("Cache-Control","no-store").send().map_err(|e|detail("HTTPS discovery (43872)",e))?;
    if response.status()!=reqwest::StatusCode::OK ||
        response.headers().get("Content-Type").and_then(|v|v.to_str().ok())!=Some("application/json"){
        return Err(format!("HTTPS discovery (43872): HTTP {}",response.status()).into());
    }
    let mut bytes=Vec::new();response.take(MAX_CONFIG as u64+1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len()>MAX_CONFIG{return Err("invalid discovery response".into());}
    check_pinned(&cfg,&parse_deployment(&bytes,relay)?).map_err(|e|detail("Профиль Authority",e))?;
    verifier.check(true).map_err(|_|"independent discovery denied")?;
    super::prepare_local().map_err(|e|detail("Создание ключа DPAPI",e))?;
    let registration=super::registration_key().map_err(|e|detail("Чтение ключа DPAPI",e))?;
    let device=crate::registration::register_stage7(relay,relay_roots,time.clone(),&registration).map_err(|e|detail("Регистрация Relay (43871)",e))?;
    let id:[u8;9]=device.device_id.as_bytes().try_into()?;
    let identity=tls_identity::prepare_stage7(&registration).map_err(|e|detail("Ключ TLS",e))?;
    if identity.registration_public().as_slice()!=registration.public_key().as_ref(){return Err("identity changed".into());}
    let leaf_path=identity_path()?.with_file_name(cache_name(&deployment,endpoint_root.as_ref(),&id,&identity.tls_public()));
    let cached=bounded_read(&leaf_path,MAX_LEAF)?.map(CertificateDer::from);
    let ready=tls_provisioning::provision_stage7(authority,authority_root.clone(),endpoint_root,
        deployment,id,identity,cached.clone(),&registration,time).map_err(|e|detail("Выпуск сертификата Authority (43872)",e))?;
    persist_deployment(&path,&cfg).map_err(|e|detail("Сохранение профиля",e))?;
    if cached.as_ref()!=Some(&ready.leaf){save_leaf(&leaf_path,ready.leaf.as_ref())?;}
    Ok((device.device_id,TrustedMaterial{authority_origin:cfg.authority_origin.clone(),descriptor:cfg,
        https_root:authority_root.as_ref().to_vec(),deployment,local_id:id,material:ready},registration))
}
