//! Additional uncertainty check around the pinned rustls WebPKI verifier.
//! No change to hostname, trust chain, CertificateVerify or TLS policy.
use super::*;
use rustls::{
    client::{danger::{HandshakeSignatureValid,ServerCertVerified,ServerCertVerifier},
        WebPkiServerVerifier},
    pki_types::{CertificateDer,ServerName,UnixTime},
    CertificateError,DigitallySignedStruct,Error,RootCertStore,SignatureScheme,
};
use std::fmt;

const ROOT_MAX:usize=512;
const CHAIN_MAX:usize=8;

fn cert_error()->Error{
    Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
}

// One verifier per candidate connection (or one serial Authority
// exchange at a time). The peer window is installed only once until
// the Authority explicitly starts its next fresh exchange.
pub(crate) struct TimedServer{
    standard:Arc<WebPkiServerVerifier>,
    time:Arc<Stage7Time>,
    fixed:CertWindow,
    peer:Mutex<Option<CertWindow>>,
}
impl fmt::Debug for TimedServer{
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{
        f.write_str("Stage7TimedServer")
    }
}
impl TimedServer{
    // Use only independently trusted local roots supplied by the
    // native loader. An expired root is never an admitted anchor.
    // Intersect all *admitted* root validity intervals conservatively:
    // no need to infer which WebPKI path was selected.
    pub(crate) fn new(time:Arc<Stage7Time>,roots:Vec<CertificateDer<'static>>,
        local:Option<&CertificateDer<'_>>)->Result<Arc<Self>>{
        if roots.is_empty() || roots.len()>ROOT_MAX{return Err(Denied::State);}
        let at=time.observe()?;
        let mut store=RootCertStore::empty();
        let mut fixed:Option<CertWindow>=None;
        for root in roots{
            let window=CertWindow::parse(root.as_ref())?;
            if at.window(window).is_err(){continue;}
            store.add(root).map_err(|_|Denied::Io)?;
            fixed=Some(match fixed{Some(w)=>w.intersect(window)?,None=>window});
        }
        let mut fixed=fixed.ok_or(Denied::Clock)?;
        if let Some(leaf)=local{
            fixed=fixed.intersect(CertWindow::parse(leaf.as_ref())?)?;
        }
        at.window(fixed)?;
        let provider=Arc::new(rustls::crypto::ring::default_provider());
        let standard=WebPkiServerVerifier::builder_with_provider(Arc::new(store),provider)
            .build().map_err(|_|Denied::Io)?;
        drop(at);
        Ok(Arc::new(Self{standard,time,fixed,peer:Mutex::new(None)}))
    }
    pub(crate) fn tls_provider(&self)->Arc<dyn rustls::time_provider::TimeProvider>{
        self.time.tls_provider()
    }
    pub(crate) fn matches_time(&self,time:&Arc<Stage7Time>)->bool{
        Arc::ptr_eq(&self.time,time)
    }
    // Existing direct mTLS client has idle pooling disabled. Require
    // a fresh verification callback for every response, even if an
    // underlying library ever changes its connection reuse behavior.
    pub(crate) fn begin_exchange(&self)->Result<()>{
        let result=(||{
            let mut p=lock(&self.peer)?;
            *p=None;
            self.time.observe()?.window(self.fixed)
        })();
        if result.is_err(){self.time.deny_run();}
        result
    }
    // Snapshot actual verified certificate bounds, not a new trust
    // decision. Used only by the hidden historical slot post-check.
    pub(in crate::stage7_native_owner) fn verified_window(&self)->Result<CertWindow>{
        let p=lock(&self.peer)?;
        self.fixed.intersect((*p).ok_or(Denied::State)?)
    }
    pub(crate) fn check(&self,require_peer:bool)->Result<Clock>{
        let result=(||{
            let p=lock(&self.peer)?;
            let at=self.time.observe()?;
            at.window(self.fixed)?;
            match *p{
                Some(w)=>at.window(w)?,
                None if require_peer=>return Err(Denied::State),
                None=>{},
            }
            Ok(at.clock())
        })();
        // Preserve run denial on TLS error without poisoning UTC
        // solely because a canceled registry refused an observation.
        if result.is_err(){self.time.deny_run();}
        result
    }
}
impl ServerCertVerifier for TimedServer{
    fn verify_server_cert(&self,leaf:&CertificateDer<'_>,chain:&[CertificateDer<'_>],
        name:&ServerName<'_>,ocsp:&[u8],now:UnixTime)->std::result::Result<ServerCertVerified,Error>{
        let result=(||{
            let mut p=lock(&self.peer).map_err(|_|cert_error())?;
            if p.is_some() || chain.len()>CHAIN_MAX{return Err(cert_error());}
            let mut window=self.fixed.intersect(CertWindow::parse(leaf.as_ref())
                .map_err(|_|cert_error())?).map_err(|_|cert_error())?;
            for cert in chain{
                window=window.intersect(CertWindow::parse(cert.as_ref())
                    .map_err(|_|cert_error())?).map_err(|_|cert_error())?;
            }
            self.time.observe().and_then(|v|v.window(window)).map_err(|_|cert_error())?;
            // This is the standard verifier, not an assertion that the
            // application interval or a pin substitutes for WebPKI.
            let verified=self.standard.verify_server_cert(leaf,chain,name,ocsp,now)?;
            self.time.observe().and_then(|v|v.window(window)).map_err(|_|cert_error())?;
            *p=Some(window);
            Ok(verified)
        })();
        if result.is_err(){self.time.deny_run();}
        result
    }
    fn verify_tls12_signature(&self,_msg:&[u8],_cert:&CertificateDer<'_>,
        _sig:&DigitallySignedStruct)->std::result::Result<HandshakeSignatureValid,Error>{
        Err(cert_error())
    }
    fn verify_tls13_signature(&self,msg:&[u8],cert:&CertificateDer<'_>,
        sig:&DigitallySignedStruct)->std::result::Result<HandshakeSignatureValid,Error>{
        self.check(true).map_err(|_|cert_error())?;
        let result=self.standard.verify_tls13_signature(msg,cert,sig);
        if result.is_err(){self.time.deny_run();}
        let verified=result?;
        self.check(true).map_err(|_|cert_error())?;
        Ok(verified)
    }
    fn supported_verify_schemes(&self)->Vec<SignatureScheme>{
        self.standard.supported_verify_schemes()
    }
}
