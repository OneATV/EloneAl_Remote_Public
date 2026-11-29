#![allow(dead_code)] // Candidate not connected to live effects.
//! Native session authorization protocol candidate. Not a remote capability.
use super::{tls_pins::PeerPins, tls_provisioning::ProvisionedIdentity, Result};
use reqwest::{blocking::Client, redirect::Policy, StatusCode};
use ring::digest::{digest, SHA256};
use rustls::{pki_types::CertificateDer, ClientConfig, RootCertStore};
use std::{
    io::Read,
    sync::Arc,
    time::{Duration, Instant},
};

const REQUEST: usize = 211;
const RESPONSE: usize = 278;
const MAX_LEASE: u16 = 10000;
const AUTHORITY_FRESHNESS: Duration = Duration::from_millis(MAX_LEASE as u64);
type Token = [u8; 32];

#[derive(Clone, Debug, PartialEq, Eq)]
struct Observation {
    attempt: Token,
    challenge: Token,
    deadline: Option<Instant>,
    challenge_deadline: Instant,
}

fn context(
    deployment: Token,
    request: Token,
    viewer: [u8; 9],
    host: [u8; 9],
    pins: &PeerPins,
    local: &[u8],
    viewer_role: bool,
) -> Result<[u8; 147]> {
    let valid_id = |id: &[u8; 9]| id[0] != b'0' && id.iter().all(u8::is_ascii_digit);
    let own = if viewer_role { &pins.viewer } else { &pins.host };
    if deployment == [0; 32] || request == [0; 32] ||
        !valid_id(&viewer) || !valid_id(&host) || viewer == host ||
        pins.viewer == [0; 32] || pins.host == [0; 32] || pins.viewer == pins.host ||
        own.as_slice() != digest(&SHA256, local).as_ref()
    {
        return Err("invalid authorization context".into());
    }
    let mut out = [0; 147];
    out[1..33].copy_from_slice(&deployment);
    out[33..65].copy_from_slice(&request);
    out[65..74].copy_from_slice(&viewer);
    out[74..83].copy_from_slice(&host);
    out[83..115].copy_from_slice(&pins.viewer);
    out[115..147].copy_from_slice(&pins.host);
    Ok(out)
}

fn frame(ctx: &[u8; 147], operation: u8, previous: Option<&Observation>) -> Result<[u8; REQUEST]> {
    let mut out = [0; REQUEST];
    out[..147].copy_from_slice(ctx);
    out[0] = operation;
    match (operation, previous) {
        (1, None) => (),
        (2, Some(p)) => {
            out[147..179].copy_from_slice(&p.attempt);
            out[179..211].copy_from_slice(&p.challenge);
        }
        (3, Some(p)) => out[147..179].copy_from_slice(&p.attempt),
        _ => return Err("invalid authorization operation".into()),
    }
    Ok(out)
}

fn parse(
    body: &[u8], request: &[u8; REQUEST], sent: Instant, now: Instant,
) -> Result<Observation> {
    if body.len() != RESPONSE || &body[..REQUEST] != request ||
        now < sent || now.duration_since(sent) >= AUTHORITY_FRESHNESS
    {
        return Err("invalid or stale authorization response".into());
    }
    let attempt: Token = body[211..243].try_into()?;
    let challenge: Token = body[243..275].try_into()?;
    if attempt == [0; 32] || challenge == [0; 32] ||
        (request[0] == 2 && (attempt.as_slice() != &request[147..179] ||
            challenge.as_slice() == &request[179..211])) ||
        !matches!(request[0], 1 | 2)
    {
        return Err("authorization attempt or challenge mismatch".into());
    }
    let ms = u16::from_be_bytes(body[276..278].try_into()?);
    let deadline = match (body[275], ms) {
        (0, 0) => None,
        (1, 1..=MAX_LEASE) => {
            let expires = sent + Duration::from_millis(u64::from(ms));
            if now >= expires {
                return Err("authorization lease expired".into());
            }
            Some(expires)
        }
        _ => return Err("invalid authorization lease".into()),
    };
    Ok(Observation { attempt, challenge, deadline, challenge_deadline: sent + AUTHORITY_FRESHNESS })
}

/// Private native state. Construct only after independent discovery,
/// current pins and one-use local intent have all succeeded. The caller
/// must retire on local cancellation, disconnect, or loss of eligibility.
/// No capture, rendering, input or E2E permission is produced here.
pub(crate) struct SessionAuthority {
    client: Client,
    url: url::Url,
    context: [u8; 147],
    observation: Option<Observation>,
    // Retained independently of lease; never used to renew.
    stop_attempt: Option<Token>,
    retired: bool,
    #[cfg(feature = "stage7-native-candidate")]
    viewer_role: bool,
    #[cfg(feature = "stage7-native-candidate")]
    utc_certificates: [Vec<u8>;2],
    #[cfg(feature = "stage7-native-candidate")]
    timed: Option<Arc<crate::stage7_native_owner::TimedServer>>,
}

impl SessionAuthority {
    pub(crate) fn new(
        origin: &str, root: &[u8], deployment: Token, request: Token,
        viewer: [u8; 9], host: [u8; 9], pins: &PeerPins,
        viewer_role: bool, material: &ProvisionedIdentity,
    ) -> Result<Self> {
        let context = context(deployment, request, viewer, host, pins, material.leaf.as_ref(), viewer_role)?;
        if root.is_empty() || root.len() > 16384 {
            return Err("invalid authority root".into());
        }
        let (mut url, _) = crate::hello::endpoint(origin)?;
        url.set_path("/v1/session/authorize");
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(root.to_vec()))?;
        let mut tls = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![material.leaf.clone()], material.identity.copy_tls_private_key())?;
        tls.resumption = rustls::client::Resumption::disabled();
        tls.enable_early_data = false;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = Client::builder()
            .https_only(true)
            .use_preconfigured_tls(tls)
            .http1_only()
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(3))
            .build()?;
        Ok(Self { client, url, context, observation: None, stop_attempt: None, retired: false,
            #[cfg(feature = "stage7-native-candidate")]
            viewer_role,
            #[cfg(feature = "stage7-native-candidate")]
            utc_certificates: [root.to_vec(),material.leaf.as_ref().to_vec()],
            #[cfg(feature = "stage7-native-candidate")]
            timed:None,
        })
    }

    // Stage 7 uses a separate native-only constructor; the legacy
    // client's configuration is never promoted into this profile.
    #[cfg(feature = "stage7-native-candidate")]
    pub(crate) fn new_stage7(
        origin:&str,root:&[u8],deployment:Token,request:Token,
        viewer:[u8;9],host:[u8;9],pins:&PeerPins,viewer_role:bool,
        material:&ProvisionedIdentity,time:Arc<crate::stage7_native_owner::Stage7Time>,
    )->Result<Self>{
        let mut this=Self::new(origin,root,deployment,request,viewer,host,pins,viewer_role,material)?;
        let verifier=crate::stage7_native_owner::TimedServer::new(time,
            vec![CertificateDer::from(root.to_vec())],Some(&material.leaf))
            .map_err(|_|"authority time/certificate preflight denied")?;
        let mut tls=ClientConfig::builder_with_details(Arc::new(rustls::crypto::ring::default_provider()),verifier.tls_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous().with_custom_certificate_verifier(verifier.clone())
            .with_client_auth_cert(vec![material.leaf.clone()],material.identity.copy_tls_private_key())?;
        tls.resumption=rustls::client::Resumption::disabled();
        tls.enable_early_data=false;
        tls.alpn_protocols=vec![b"http/1.1".to_vec()];
        this.client=Client::builder().https_only(true).use_preconfigured_tls(tls)
            .http1_only().redirect(Policy::none()).no_proxy().pool_max_idle_per_host(0)
            .connect_timeout(Duration::from_secs(2)).timeout(Duration::from_secs(3)).build()?;
        this.timed=Some(verifier);
        Ok(this)
    }

    // Test-only, one Join, no retained observation, no renewal or effects.
    #[cfg(test)]
    pub(super) fn replay_denial_status(&self) -> Result<StatusCode> {
        let response = self.client.post(self.url.clone())
            .header("Content-Type", "application/octet-stream")
            .body(frame(&self.context, 1, None)?.to_vec()).send()?;
        let status = response.status();
        if status == StatusCode::FORBIDDEN {
            let mut body = Vec::new();
            response.take(1).read_to_end(&mut body)?;
            if !body.is_empty() { return Err("unexpected denial body".into()); }
        }
        Ok(status)
    }

    fn exchange(&self, request: [u8; REQUEST]) -> Result<Observation> {
        #[cfg(feature = "stage7-native-candidate")]
        if self.timed.is_some(){return Err("stage7 requires timed exchange".into());}
        self.exchange_at(request, Instant::now())
    }

    // The candidate supplies its original sampled send anchor. The
    // ordinary diagnostic path still samples immediately before POST.
    fn exchange_at(&self, request: [u8; REQUEST], sent: Instant) -> Result<Observation> {
        let response = self.client.post(self.url.clone())
            .header("Content-Type", "application/octet-stream")
            .body(request.to_vec()).send()?;
        if response.status() != StatusCode::OK ||
            response.headers().get("Content-Type").and_then(|v| v.to_str().ok()) != Some("application/octet-stream")
        {
            return Err("session authorization denied".into());
        }
        let mut bytes = Vec::new();
        response.take((RESPONSE + 1) as u64).read_to_end(&mut bytes)?;
        parse(&bytes, &request, sent, Instant::now())
    }

    /// Initial join is single-use even on transport failure.
    pub(crate) fn join(&mut self) -> Result<()> {
        if self.retired || self.observation.is_some() {
            return Err("authorization attempt already used".into());
        }
        self.retired = true;
        let observation = self.exchange(frame(&self.context, 1, None)?)?;
        self.stop_attempt = Some(observation.attempt);
        self.observation = Some(observation);
        self.retired = false;
        Ok(())
    }

    /// Any failed renewal permanently retires the local attempt.
    pub(crate) fn renew(&mut self) -> Result<()> {
        if self.retired {
            return Err("authorization retired".into());
        }
        let previous = self.observation.take().ok_or("no authorization attempt")?;
        self.retired = true;
        let prior_deadline = previous.deadline.unwrap_or(previous.challenge_deadline);
        if Instant::now() >= prior_deadline {
            return Err("authorization expired".into());
        }
        let next = self.exchange(frame(&self.context, 2, Some(&previous))?)?;
        // A response arriving after the previous deadline cannot resurrect
        // authority, even if the server would have accepted the renewal.
        if Instant::now() >= prior_deadline || (previous.deadline.is_some() && next.deadline.is_none()) {
            return Err("authorization lost during renewal".into());
        }
        self.observation = Some(next);
        self.retired = false;
        Ok(())
    }

    pub(crate) fn paired_until(&self, now: Instant) -> Option<Instant> {
        if self.retired { return None; }
        self.observation.as_ref()?.deadline.filter(|d| now < *d)
    }

    /// Local retirement precedes best-effort network Stop.
    pub(crate) fn stop(&mut self) -> Result<()> {
        self.retired = true;
        self.observation = None;
        let Some(attempt) = self.stop_attempt.take() else { return Ok(()); };
        let mut body = [0; REQUEST];
        body[..147].copy_from_slice(&self.context);
        body[0] = 3;
        body[147..179].copy_from_slice(&attempt);
        #[cfg(feature = "stage7-native-candidate")]
        if let Some(verifier)=&self.timed{
            verifier.begin_exchange().map_err(|_|"authority stop time denied")?;
        }
        let mut request=self.client.post(self.url.clone())
            .header("Content-Type", "application/octet-stream").body(body.to_vec());
        #[cfg(feature = "stage7-native-candidate")]
        if self.timed.is_some(){request=request.timeout(Duration::from_secs(1));}
        let response=request.send()?;
        if response.status() != StatusCode::NO_CONTENT {
            return Err("authority stop not acknowledged".into());
        }
        #[cfg(feature = "stage7-native-candidate")]
        if let Some(verifier)=&self.timed {
            // A 204 is cleanup evidence only after fresh timed TLS
            // peer verification; never restore positive authority.
            verifier.check(true).map_err(|_|"authority stop peer interval denied")?;
        }
        Ok(())
    }
}

#[cfg(feature = "stage7-native-candidate")]
mod one_lease;
#[cfg(feature = "stage7-native-candidate")]
pub(super) fn stage7_single_date(headers:&reqwest::header::HeaderMap)->Result<String>{
    one_lease::single_date(headers)
}
#[cfg(feature = "stage7-native-candidate")]
pub(crate) use one_lease::{Stage7Authority, Stage7Lease};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_reply_and_anchored_expiry() {
        let sent = Instant::now();
        let request = frame(&[0; 147], 1, None).unwrap();
        let mut reply = vec![0; RESPONSE];
        reply[..REQUEST].copy_from_slice(&request);
        reply[211] = 1;
        reply[243] = 2;
        assert!(parse(&reply, &request, sent, sent).unwrap().deadline.is_none());
        reply[275] = 1;
        reply[276..].copy_from_slice(&MAX_LEASE.to_be_bytes());
        let result = parse(&reply, &request, sent, sent + Duration::from_secs(1)).unwrap();
        assert_eq!(result.deadline, Some(sent + AUTHORITY_FRESHNESS));
        assert!(parse(&reply, &request, sent, sent + Duration::from_secs(9)).is_ok());
        assert!(parse(&reply, &request, sent, sent + AUTHORITY_FRESHNESS).is_err());
        reply[33] ^= 1;
        assert!(parse(&reply, &request, sent, sent).is_err());
        reply[33] ^= 1;
        reply[276..].copy_from_slice(&(MAX_LEASE + 1).to_be_bytes());
        assert!(parse(&reply, &request, sent, sent).is_err());
        let renew = frame(&[0; 147], 2, Some(&result)).unwrap();
        reply[..REQUEST].copy_from_slice(&renew);
        reply[276..].copy_from_slice(&MAX_LEASE.to_be_bytes());
        assert!(parse(&reply, &renew, sent, sent).is_err()); // repeated challenge
        reply[243] = 3;
        assert!(parse(&reply, &renew, sent, sent).is_ok());
        reply[211] = 4;
        assert!(parse(&reply, &renew, sent, sent).is_err());
    }

    #[test]
    fn exact_local_leaf_and_role() {
        let leaf = b"synthetic";
        let pins = PeerPins {
            viewer: digest(&SHA256, leaf).as_ref().try_into().unwrap(),
            host: [3; 32],
        };
        assert!(context([1; 32], [2; 32], *b"123456789", *b"987654321", &pins, leaf, true).is_ok());
        assert!(context([1; 32], [2; 32], *b"123456789", *b"987654321", &pins, leaf, false).is_err());
    }
}
