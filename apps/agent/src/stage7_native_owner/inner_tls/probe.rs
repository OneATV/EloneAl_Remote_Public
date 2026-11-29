//! Fixed first-screen challenge-response, private to the inner TLS owner.
//! No caller-defined plaintext, status publication, or permission.
use super::{Denied,Result};
use ring::rand::{SecureRandom,SystemRandom};
use zeroize::{Zeroize,Zeroizing};

const MSG:usize=36;
use super::screen::FRAME_BYTES;
pub(super) const MAX_PLAIN:usize=2*MSG+FRAME_BYTES;
const VIEWER:u8=1;
const HOST:u8=2;
const CHALLENGE:u8=1;
const RESPONSE:u8=2;

fn message(role:u8,kind:u8,value:&[u8;32])->Result<[u8;MSG]>{
    if !matches!(role,VIEWER|HOST) || !matches!(kind,CHALLENGE|RESPONSE) ||
        *value==[0;32]{return Err(Denied::State);}
    let mut b=[0;MSG];
    b[..4].copy_from_slice(&[2,2,role,kind]);b[4..].copy_from_slice(value);
    Ok(b)
}
fn parse(b:&[u8],role:u8,kind:u8)->Result<Zeroizing<[u8;32]>>{
    if b.len()!=MSG || b[..4]!=[2,2,role,kind]{return Err(Denied::State);}
    let v=Zeroizing::new(<[u8;32]>::try_from(&b[4..]).map_err(|_|Denied::State)?);
    if *v==[0;32]{return Err(Denied::State);}
    Ok(v)
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum State{SendV,ReceiveV,SendBoth,ReceiveBoth,SendH,ReceiveH,Complete,Failed}

pub(super) struct Probe{
    nonce:Zeroizing<[u8;32]>,
    peer:Zeroizing<[u8;32]>,
    input:Zeroizing<Vec<u8>>,
    screen:Option<Zeroizing<Vec<u8>>>,
    viewer:bool,
    used:usize,
    state:State,
}
impl Probe{
    pub(super) fn new(viewer:bool)->Result<Self>{
        let mut nonce=Zeroizing::new([0u8;32]);
        SystemRandom::new().fill(&mut nonce[..]).map_err(|_|Denied::Io)?;
        // No retry after a failed or all-zero random draw.
        Self::from_nonce(viewer,nonce)
    }
    fn from_nonce(viewer:bool,nonce:Zeroizing<[u8;32]>)->Result<Self>{
        if *nonce==[0;32]{return Err(Denied::State);}
        Ok(Self{nonce,peer:Zeroizing::new([0;32]),input:Zeroizing::new(vec![0;MAX_PLAIN]),screen:None,viewer,
            used:0,state:if viewer{State::SendV}else{State::ReceiveV}})
    }
    pub(super) fn sending(&self)->bool{
        matches!(self.state,State::SendV|State::SendBoth|State::SendH)
    }
    pub(super) fn complete(&self)->bool{self.state==State::Complete}
    pub(super) fn needs_screen(&self)->bool{self.state==State::SendBoth && self.screen.is_none()}
    pub(super) fn set_screen(&mut self,screen:Zeroizing<Vec<u8>>)->Result<()>{
        if !self.needs_screen() || self.viewer || screen.len()!=FRAME_BYTES{return Err(Denied::State);}
        self.screen=Some(screen);Ok(())
    }
    pub(super) fn take_screen(&mut self)->Result<Option<Zeroizing<Vec<u8>>>>{
        if !self.complete(){return Err(Denied::State);}
        if self.viewer{Ok(Some(self.screen.take().ok_or(Denied::State)?))}else{Ok(None)}
    }
    pub(super) fn fail(&mut self){
        self.nonce.zeroize();self.peer.zeroize();self.input.as_mut_slice().zeroize();self.screen=None;
        self.used=0;self.state=State::Failed;
    }
    pub(super) fn local(&self)->Result<(Zeroizing<Vec<u8>>,usize)>{
        let mut out=Zeroizing::new(vec![0;MAX_PLAIN]);
        let n=match self.state{
            State::SendV=>{out[..MSG].copy_from_slice(&message(VIEWER,CHALLENGE,&self.nonce)?);MSG}
            State::SendBoth=>{
                out[..MSG].copy_from_slice(&message(HOST,RESPONSE,&self.peer)?);
                out[MSG..2*MSG].copy_from_slice(&message(HOST,CHALLENGE,&self.nonce)?);
                out[2*MSG..].copy_from_slice(self.screen.as_ref().ok_or(Denied::State)?.as_slice());
                MAX_PLAIN
            }
            State::SendH=>{out[..MSG].copy_from_slice(&message(VIEWER,RESPONSE,&self.peer)?);MSG}
            _=>return Err(Denied::State),
        };
        Ok((out,n))
    }
    // Called only after the full associated TLS ciphertext flight has
    // traversed the outer submission boundary, never on writer.write.
    pub(super) fn drained(&mut self)->Result<()>{
        self.state=match self.state{
            State::SendV=>State::ReceiveBoth,
            State::SendBoth=>{self.screen=None;State::ReceiveH},
            State::SendH=>State::Complete,
            _=>{self.fail();return Err(Denied::State);}
        };
        if self.complete(){self.nonce.zeroize();self.peer.zeroize();}
        Ok(())
    }
    fn expected(&self)->Result<usize>{
        match self.state{
            State::ReceiveV|State::ReceiveH=>Ok(MSG),
            State::ReceiveBoth=>Ok(MAX_PLAIN),
            _=>Err(Denied::State),
        }
    }
    pub(super) fn remaining(&self)->Result<usize>{
        self.expected()?.checked_sub(self.used).filter(|n|*n!=0).ok_or(Denied::State)
    }
    pub(super) fn accept(&mut self,b:&[u8])->Result<()>{
        let result=self.accept_inner(b);
        if result.is_err(){self.fail();}
        result
    }
    fn accept_inner(&mut self,b:&[u8])->Result<()>{
        if b.is_empty() || b.len()>self.remaining()?{return Err(Denied::State);}
        let before=self.used;
        let end=before+b.len();
        self.input[before..end].copy_from_slice(b);self.used=end;
        // Check the first of the two Host messages as soon as complete,
        // including when the next message is fragmented across records.
        if self.state==State::ReceiveBoth && before<MSG && end>=MSG &&
            *parse(&self.input[..MSG],HOST,RESPONSE)?!=*self.nonce{
            return Err(Denied::State);
        }
        if end!=self.expected()?{return Ok(());}
        self.state=match self.state{
            State::ReceiveV=>{
                let v=parse(&self.input[..MSG],VIEWER,CHALLENGE)?;
                if *v==*self.nonce{return Err(Denied::State);}
                self.peer.copy_from_slice(&v[..]);State::SendBoth
            }
            State::ReceiveBoth=>{
                let h=parse(&self.input[MSG..2*MSG],HOST,CHALLENGE)?;
                if *h==*self.nonce{return Err(Denied::State);}
                self.screen=Some(Zeroizing::new(self.input[2*MSG..].to_vec()));
                self.peer.copy_from_slice(&h[..]);State::SendH
            }
            State::ReceiveH=>{
                if *parse(&self.input[..MSG],VIEWER,RESPONSE)?!=*self.nonce{
                    return Err(Denied::State);
                }
                State::Complete
            }
            _=>return Err(Denied::State),
        };
        self.input.as_mut_slice().zeroize();self.used=0;
        if self.complete(){self.nonce.zeroize();self.peer.zeroize();}
        Ok(())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    fn p(viewer:bool,n:u8)->Probe{
        Probe::from_nonce(viewer,Zeroizing::new([n;32])).unwrap()
    }
    #[test]
    fn four_messages_coalesced_or_fragmented_and_local_completion(){
        for chunk in [1,17,36,72]{
            let mut v=p(true,7);let mut h=p(false,8);
            let (a,n)=v.local().unwrap();
            assert_eq!(n,MSG);assert!(!v.complete());
            v.drained().unwrap();
            for b in a[..n].chunks(chunk){h.accept(b).unwrap();}
            h.set_screen(Zeroizing::new(vec![0x5a;FRAME_BYTES])).unwrap();
            let (a,n)=h.local().unwrap();assert_eq!(n,MAX_PLAIN);
            assert!(!h.complete());h.drained().unwrap();
            for b in a[..n].chunks(chunk){v.accept(b).unwrap();}
            let (a,n)=v.local().unwrap();assert_eq!(n,MSG);
            assert!(!v.complete() && !h.complete());
            v.drained().unwrap();assert!(v.complete() && !h.complete());
            for b in a[..n].chunks(chunk){h.accept(b).unwrap();}
            assert!(h.complete());
            assert_eq!(v.take_screen().unwrap().unwrap().as_slice(),vec![0x5a;FRAME_BYTES].as_slice());
            assert!(h.take_screen().unwrap().is_none());
        }
    }
    #[test]
    fn rejects_zero_wrong_echo_reflection_and_equal_challenges(){
        assert!(Probe::from_nonce(true,Zeroizing::new([0;32])).is_err());
        let mut h=p(false,8);
        assert!(h.accept(&message(VIEWER,CHALLENGE,&[8;32]).unwrap()).is_err());
        let mut v=p(true,7);v.drained().unwrap();
        assert!(v.accept(&message(HOST,RESPONSE,&[9;32]).unwrap()).is_err());
        let mut v=p(true,7);v.drained().unwrap();
        assert!(v.accept(&message(VIEWER,CHALLENGE,&[7;32]).unwrap()).is_err());
        let mut v=p(true,7);v.drained().unwrap();
        v.accept(&message(HOST,RESPONSE,&[7;32]).unwrap()).unwrap();
        assert!(v.accept(&message(HOST,CHALLENGE,&[7;32]).unwrap()).is_err());
        assert!(!v.complete());assert!(v.local().is_err());
        let mut h=p(false,8);let mut valid=message(VIEWER,CHALLENGE,&[7;32]).unwrap();
        valid[4..].fill(0);assert!(h.accept(&valid).is_err());
        let mut h=p(false,8);let mut partial_zero=[7;32];partial_zero[0]=0;
        assert!(h.accept(&message(VIEWER,CHALLENGE,&partial_zero).unwrap()).is_ok());
    }
    #[test]
    fn wrong_order_extra_bytes_and_wrong_final_echo_fail(){
        let mut v=p(true,7);
        assert!(v.accept(&message(HOST,RESPONSE,&[7;32]).unwrap()).is_err());
        let mut h=p(false,8);let mut extra=[0;MSG+1];
        extra[..MSG].copy_from_slice(&message(VIEWER,CHALLENGE,&[7;32]).unwrap());
        assert!(h.accept(&extra).is_err());
        let mut h=p(false,8);h.accept(&extra[..MSG]).unwrap();
        assert!(h.accept(&message(VIEWER,RESPONSE,&[8;32]).unwrap()).is_err());
        let mut h=p(false,8);h.accept(&extra[..MSG]).unwrap();
        h.set_screen(Zeroizing::new(vec![0;FRAME_BYTES])).unwrap();h.drained().unwrap();
        assert!(h.accept(&message(VIEWER,RESPONSE,&[9;32]).unwrap()).is_err());
        assert!(!h.complete());assert!(h.drained().is_err());
    }
    #[test]
    fn fixed_header_validation(){
        for i in 0..4{
            let mut h=p(false,8);let mut b=message(VIEWER,CHALLENGE,&[7;32]).unwrap();
            b[i]^=0x80;assert!(h.accept(&b).is_err());
        }
    }
}
