//! Fixed-width inner context state. This module neither opens a socket
//! nor handles TLS keys. Only the owning InnerHandshake may queue/parse
//! these records and observe full ciphertext submission.
use super::{Denied,Result};
use super::super::authority_binding::BIND_LEN;
use zeroize::{Zeroize,Zeroizing};
use ring::digest::{Context,SHA256};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum State{Dormant,SendViewer,ReceiveViewer,ReceiveHost,SendHost,Complete,Failed}

pub(super) struct Binding{
    viewer:bool,
    canonical:Zeroizing<[u8;BIND_LEN]>,
    received:Zeroizing<[u8;BIND_LEN]>,
    used:usize,
    state:State,
}
impl Binding{
    pub(super) fn new(viewer:bool,canonical:[u8;BIND_LEN])->Self{
        Self{viewer,canonical:Zeroizing::new(canonical),
            received:Zeroizing::new([0;BIND_LEN]),used:0,state:State::Dormant}
    }
    pub(super) fn dormant(&self)->bool{self.state==State::Dormant}
    pub(super) fn sending(&self)->bool{matches!(self.state,State::SendViewer|State::SendHost)}
    pub(super) fn receiving(&self)->bool{matches!(self.state,State::ReceiveViewer|State::ReceiveHost)}
    pub(super) fn complete(&self)->bool{self.state==State::Complete}
    pub(super) fn correlation(&self)->Result<([u8;32],[u8;32])>{
        if !self.complete(){return Err(Denied::State);}
        let mut hash=Context::new(&SHA256);
        hash.update(b"EloneAl-Remote/probe-result/v2\n");
        hash.update(&self.canonical[..1]);hash.update(&self.canonical[2..]);
        let mut digest=[0;32];digest.copy_from_slice(hash.finish().as_ref());
        let mut request=[0;32];request.copy_from_slice(&self.canonical[4..36]);
        Ok((request,digest))
    }
    pub(super) fn fail(&mut self){
        self.canonical.zeroize();self.received.zeroize();self.used=0;self.state=State::Failed;
    }
    pub(super) fn begin(&mut self)->Result<()>{
        if !self.dormant(){self.fail();return Err(Denied::State);}
        self.state=if self.viewer{State::SendViewer}else{State::ReceiveViewer};
        Ok(())
    }
    pub(super) fn local(&self)->Result<Zeroizing<[u8;BIND_LEN]>>{
        if !self.sending(){return Err(Denied::State);}
        let mut out=Zeroizing::new(*self.canonical);
        out[1]=if self.viewer{1}else{2};
        Ok(out)
    }
    pub(super) fn drained(&mut self)->Result<()>{
        self.state=match self.state{
            State::SendViewer=>State::ReceiveHost,
            State::SendHost=>State::Complete,
            _=>{self.fail();return Err(Denied::State);}
        };
        Ok(())
    }
    // Count the entire record's plaintext BEFORE copying/transition.
    // No ignored tail, reflection, other context or speculative reply.
    pub(super) fn remaining(&self)->Result<usize>{
        if !self.receiving() || self.used>=BIND_LEN{return Err(Denied::State);}
        Ok(BIND_LEN-self.used)
    }
    pub(super) fn accept(&mut self,bytes:&[u8])->Result<()>{
        let result=self.accept_inner(bytes);
        if result.is_err(){self.fail();}
        result
    }
    fn accept_inner(&mut self,bytes:&[u8])->Result<()>{
        if bytes.is_empty() || bytes.len()>self.remaining()?{return Err(Denied::State);}
        let end=self.used+bytes.len();
        self.received[self.used..end].copy_from_slice(bytes);self.used=end;
        if self.used==BIND_LEN{
            let expected_role=if self.viewer{2}else{1};
            if self.received[1]!=expected_role ||
                self.received[..1]!=self.canonical[..1] ||
                self.received[2..]!=self.canonical[2..]{
                return Err(Denied::State);
            }
            self.received.zeroize();self.used=0;
            self.state=if self.viewer{State::Complete}else{State::SendHost};
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    fn record()->[u8;BIND_LEN]{
        let mut b=[7;BIND_LEN];b[..4].copy_from_slice(&[2,1,2,1]);b
    }
    #[test]
    fn viewer_first_and_host_response_requires_full_match_and_drain(){
        let canonical=record();let mut v=Binding::new(true,canonical);
        let mut h=Binding::new(false,canonical);
        v.begin().unwrap();h.begin().unwrap();
        assert!(h.local().is_err());assert!(v.sending());
        let a=v.local().unwrap();assert_eq!(*a,canonical);
        v.drained().unwrap();assert!(v.receiving());
        for part in a.chunks(17){h.accept(part).unwrap();}
        assert!(h.sending());assert!(!h.complete());
        let b=h.local().unwrap();assert_eq!(b[1],2);
        assert_eq!(&b[2..],&a[2..]);assert_eq!(b[0],a[0]);
        v.accept(&b[..181]).unwrap();assert!(!v.complete());
        v.accept(&b[181..]).unwrap();assert!(v.complete());
        h.drained().unwrap();assert!(h.complete());
    }
    #[test]
    fn correlation_known_answer_and_role_independence(){
        let mut b=[0;BIND_LEN];b[..4].copy_from_slice(&[2,1,2,1]);
        b[4..36].fill(7);b[36..68].fill(8);
        b[68..77].copy_from_slice(b"123456789");b[77..86].copy_from_slice(b"987654321");
        b[86..118].fill(9);b[118..150].fill(10);b[150..].fill(11);
        let mut v=Binding::new(true,b);let mut h=Binding::new(false,b);
        assert!(v.correlation().is_err());v.begin().unwrap();h.begin().unwrap();
        v.drained().unwrap();h.accept(&b).unwrap();
        let host=h.local().unwrap();h.drained().unwrap();v.accept(&host[..]).unwrap();
        let (request,digest)=v.correlation().unwrap();
        assert_eq!(request,[7;32]);assert_eq!(h.correlation(),Ok((request,digest)));
        let hex:String=digest.iter().map(|x|format!("{x:02x}")).collect::<Vec<_>>().join("");
        assert_eq!(hex,"33c8967bfca65e7b619a9edc149837bedf834593dfd976468223c05be8833a4d");
    }

    #[test]
    fn every_context_byte_and_role_mismatch_is_fatal(){
        for i in 0..BIND_LEN{
            let canonical=record();let mut h=Binding::new(false,canonical);
            h.begin().unwrap();let mut bad=canonical;bad[i]^=1;
            assert!(h.accept(&bad).is_err());
            assert!(h.local().is_err());assert!(!h.complete());
            assert!(h.begin().is_err());assert!(h.accept(&canonical).is_err());
        }
    }
    #[test]
    fn early_reflected_duplicate_and_extra_plaintext_denied(){
        let a=record();let mut v=Binding::new(true,a);v.begin().unwrap();
        let mut b=a;b[1]=2;
        assert!(v.accept(&b).is_err()); // before Viewer submission
        let mut v=Binding::new(true,a);v.begin().unwrap();v.drained().unwrap();
        assert!(v.accept(&a).is_err()); // reflected Viewer role
        let mut h=Binding::new(false,a);h.begin().unwrap();
        let mut extra=[0;BIND_LEN+1];extra[..BIND_LEN].copy_from_slice(&a);
        assert!(h.accept(&extra).is_err());
        let mut h=Binding::new(false,a);h.begin().unwrap();
        h.accept(&a).unwrap();assert!(h.accept(&a).is_err()); // before Host drain
        let mut h=Binding::new(false,a);h.begin().unwrap();h.accept(&a).unwrap();
        h.drained().unwrap();assert!(h.accept(&a).is_err());assert!(!h.complete());
    }
}
