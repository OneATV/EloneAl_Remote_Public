//! Disconnected candidate time wire and monotonic interval primitives.
//! No network, trust-profile producer, TLS configuration or UTC loader.
//! Windows wall clock is deliberately absent.
use super::*;
use super::trust_profile::VerifiedProfile;
use ring::{digest::{digest,SHA256},rand::{SecureRandom,SystemRandom},
    signature::{UnparsedPublicKey,ED25519}};

const REQUEST:usize=98;
const UNSIGNED:usize=114;
pub(super) const RESPONSE:usize=178;
const DOMAIN:&[u8]=b"EloneAl-Remote/trusted-time/v1\n";
const ERROR_MAX:u64=100_000_000;
const RTT_MAX:u64=500_000_000;
const WIDTH_MAX:u64=2_000_000_000;
const AGE_MAX:Duration=Duration::from_secs(60);
const DRIFT_DIVISOR:u64=9_999;
const UNIX_MAX:u64=i64::MAX as u64;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) struct Interval{pub(super) lower:u64,pub(super) upper:u64}
impl Interval{
    fn checked(lower:u64,upper:u64)->Result<Self>{
        if lower==0 || upper>UNIX_MAX ||
            upper.checked_sub(lower).is_none_or(|w|w>WIDTH_MAX){
            return Err(Denied::Clock);
        }
        Ok(Self{lower,upper})
    }
}

fn nanos(d:Duration)->Result<u64>{
    u64::try_from(d.as_nanos()).map_err(|_|Denied::Clock)
}
fn drift(n:u64)->Result<u64>{
    n.checked_add(DRIFT_DIVISOR-1).map(|x|x/DRIFT_DIVISOR).ok_or(Denied::Clock)
}
fn elapsed_bounds(now:Clock,old:Clock)->Result<(u64,u64)>{
    now.elapsed(old)?;
    let a=nanos(now.instant.checked_duration_since(old.instant).ok_or(Denied::Clock)?)?;
    let b=now.biased.checked_sub(old.biased).and_then(|n|n.checked_mul(100)).ok_or(Denied::Clock)?;
    let hi=a.max(b);let d=drift(hi)?;
    Ok((a.min(b).saturating_sub(d),hi.checked_add(d).ok_or(Denied::Clock)?))
}

// Owned once; future transport must bind sent to before connect,
// received to after exact response+EOF, and enforce cancellation.
// Supplied key must already come from verified application trust.
pub(super) struct Pending{
    request:[u8;REQUEST],key:[u8;32],profile:[u8;32],sent:Clock,until:Deadline,
}
impl Pending{
    pub(super) fn new(profile:&VerifiedProfile,sent:Clock)->Result<Self>{
        let mut challenge=[0;32];
        SystemRandom::new().fill(&mut challenge).map_err(|_|Denied::Io)?;
        Self::from_challenge(profile.deployment(),profile.time_key(),profile.fingerprint(),challenge,sent)
    }
    fn from_challenge(deployment:[u8;32],key:[u8;32],profile:[u8;32],challenge:[u8;32],sent:Clock)->Result<Self>{
        if deployment==[0;32] || key==[0;32] || profile==[0;32] || challenge==[0;32]{
            return Err(Denied::State);
        }
        let mut request=[0;REQUEST];
        request[..2].copy_from_slice(&[1,1]);
        request[2..34].copy_from_slice(&deployment);
        request[34..66].copy_from_slice(digest(&SHA256,&key).as_ref());
        request[66..].copy_from_slice(&challenge);
        Ok(Self{request,key,profile,sent,until:Deadline::anchored(sent,Duration::from_millis(500))?})
    }
    pub(super) fn request(&self)->&[u8;REQUEST]{&self.request}
    pub(super) fn deadline(&self)->Deadline{self.until}
    pub(super) fn verify(self,response:&[u8],received:Clock)->Result<VerifiedTime>{
        if !self.until.live(received){return Err(Denied::Clock);}
        let (_,rtt)=elapsed_bounds(received,self.sent)?;
        if rtt>RTT_MAX{return Err(Denied::Clock);}
        if response.len()!=RESPONSE || response[..REQUEST]!=self.request{
            return Err(Denied::State);
        }
        let mut message=[0u8;DOMAIN.len()+UNSIGNED];
        message[..DOMAIN.len()].copy_from_slice(DOMAIN);
        message[DOMAIN.len()..].copy_from_slice(&response[..UNSIGNED]);
        UnparsedPublicKey::new(&ED25519,&self.key).verify(&message,&response[UNSIGNED..])
            .map_err(|_|Denied::State)?;
        let sample=u64::from_be_bytes(response[98..106].try_into().map_err(|_|Denied::State)?);
        let error=u64::from_be_bytes(response[106..114].try_into().map_err(|_|Denied::State)?);
        if error==0 || error>ERROR_MAX || sample<=error || sample>UNIX_MAX-ERROR_MAX-RTT_MAX{
            return Err(Denied::Clock);
        }
        let upper=sample.checked_add(error).and_then(|n|n.checked_add(rtt)).ok_or(Denied::Clock)?;
        let interval=Interval::checked(sample-error,upper)?;
        Ok(VerifiedTime{anchor:received,interval,error,rtt,profile:self.profile})
    }
}

// Only minted after signature verification of the consumed challenge.
// No constructor from wall time, unsigned Date or caller-supplied bool.
pub(super) struct VerifiedTime{anchor:Clock,interval:Interval,error:u64,rtt:u64,profile:[u8;32]}
impl VerifiedTime{
    pub(super) fn matches_profile(&self,profile:&VerifiedProfile)->bool{
        self.profile==profile.fingerprint()
    }
    pub(super) fn at(&self,now:Clock)->Result<Interval>{
        let (lo,hi)=elapsed_bounds(now,self.anchor)?;
        if now.elapsed(self.anchor)?>RUN_MAX+AGE_MAX{return Err(Denied::Clock);}
        Interval::checked(self.interval.lower.checked_add(lo).ok_or(Denied::Clock)?,
            self.interval.upper.checked_add(hi).ok_or(Denied::Clock)?)
    }
    // Original evidence age and conservative drift reserve. No new
    // lease or extension of run is created by this observation.
    pub(super) fn admit_run(&self,now:Clock,run:Deadline)->Result<Interval>{
        if now.elapsed(self.anchor)?>AGE_MAX || !run.live(now){return Err(Denied::Clock);}
        let age=now.elapsed(self.anchor)?;
        let remaining_a=run.instant.checked_duration_since(now.instant).ok_or(Denied::Clock)?;
        let remaining_b=Duration::from_nanos(run.biased.checked_sub(now.biased)
            .and_then(|n|n.checked_mul(100)).ok_or(Denied::Clock)?);
        let remaining=remaining_a.max(remaining_b);
        if remaining>RUN_MAX{return Err(Denied::Clock);}
        // Server sample may predate receipt by the entire exchange.
        let budget=nanos(age.checked_add(remaining).ok_or(Denied::Clock)?)?
            .checked_add(self.rtt).ok_or(Denied::Clock)?;
        if self.error.checked_add(drift(budget)?).is_none_or(|n|n>ERROR_MAX){
            return Err(Denied::Clock);
        }
        // Bound the worst future interval without taking a future
        // observation or inventing a fresh anchor.
        let i=self.at(now)?;
        let width=i.upper.checked_sub(i.lower).ok_or(Denied::Clock)?;
        let growth=drift(nanos(remaining)?)?.checked_mul(2)
            .and_then(|n|n.checked_add(nanos(CLOCK_SKEW_MAX).ok()?)).ok_or(Denied::Clock)?;
        if width.checked_add(growth).is_none_or(|n|n>WIDTH_MAX) ||
            i.upper.checked_add(nanos(remaining)?).and_then(|n|n.checked_add(growth))
                .is_none_or(|n|n>UNIX_MAX){
            return Err(Denied::Clock);
        }
        Ok(i)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    const KEY:&str="03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    const REQUEST_HEX:&str="0101070707070707070707070707070707070707070707070707070707070707070756475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c0909090909090909090909090909090909090909090909090909090909090909";
    const RESPONSE_HEX:&str="0101070707070707070707070707070707070707070707070707070707070707070756475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c090909090909090909090909090909090909090909090909090909090909090918ec752fed8eccbc0000000001312d00dbcfe4d359d08ba2bd5ad532899299a7237251fb46b6196293e9222ee9b2fef64ec6e59c99508ad84be91418f82de28953f4ae2ee122ae6f38d1fbd54bd6e309";
    fn hex(s:&str)->Vec<u8>{
        (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()
    }
    fn clock(at:Instant,ms:u64)->Clock{Clock{instant:at+Duration::from_millis(ms),biased:1_000_000+ms*10_000}}
    fn pending(at:Instant)->Pending{
        Pending::from_challenge([7;32],hex(KEY).try_into().unwrap(),[1;32],[9;32],clock(at,0)).unwrap()
    }
    #[test]
    fn known_answer_and_interval(){
        let at=Instant::now();let p=pending(at);
        assert_eq!(p.request().as_slice(),hex(REQUEST_HEX).as_slice());
        let v=p.verify(&hex(RESPONSE_HEX),clock(at,100)).unwrap();
        let i=v.at(clock(at,100)).unwrap();
        assert_eq!(i.lower,1795939200103456700);
        assert!(i.upper>=1795939200243456700);
        let later=v.at(clock(at,1100)).unwrap();
        assert!(later.lower<i.lower+1_000_000_000 && later.upper>i.upper+1_000_000_000);
    }
    #[test]
    fn exact_context_signature_and_length(){
        let at=Instant::now();let response=hex(RESPONSE_HEX);
        for i in [0,1,2,34,66,98,106,114,177]{
            let mut bad=response.clone();bad[i]^=1;
            assert!(pending(at).verify(&bad,clock(at,100)).is_err());
        }
        assert!(pending(at).verify(&response[..177],clock(at,100)).is_err());
        let mut extra=response.clone();extra.push(0);
        assert!(pending(at).verify(&extra,clock(at,100)).is_err());
        let other=Pending::from_challenge([7;32],hex(KEY).try_into().unwrap(),[1;32],[8;32],clock(at,0)).unwrap();
        assert!(other.verify(&response,clock(at,100)).is_err());
    }
    #[test]
    fn valid_signature_is_not_enough_for_invalid_time(){
        use ring::signature::Ed25519KeyPair;
        let at=Instant::now();
        let key=Ed25519KeyPair::from_seed_unchecked(&std::array::from_fn::<u8,32,_>(|i|i as u8)).unwrap();
        for (sample,error) in [(0,1),(1,1),(1795939200123456700,0),
            (1795939200123456700,ERROR_MAX+1),(u64::MAX,1)]{
            let mut response=hex(RESPONSE_HEX);
            response[98..106].copy_from_slice(&sample.to_be_bytes());
            response[106..114].copy_from_slice(&error.to_be_bytes());
            let mut message=DOMAIN.to_vec();
            message.extend_from_slice(&response[..UNSIGNED]);
            response[UNSIGNED..].copy_from_slice(key.sign(&message).as_ref());
            assert!(matches!(pending(at).verify(&response,clock(at,100)),Err(Denied::Clock)));
        }
    }
    #[test]
    fn original_deadline_and_evidence_age(){
        let at=Instant::now();let response=hex(RESPONSE_HEX);
        assert!(pending(at).verify(&response,clock(at,500)).is_err());
        assert!(pending(at).verify(&response,Clock{instant:at,biased:999_999}).is_err());
        let v=pending(at).verify(&response,clock(at,100)).unwrap();
        let now=clock(at,1000);
        assert!(v.admit_run(now,Deadline::anchored(now,RUN_MAX).unwrap()).is_ok());
        let late=clock(at,60_101);
        assert!(v.admit_run(late,Deadline::anchored(late,RUN_MAX).unwrap()).is_err());
        assert!(v.at(clock(at,99)).is_err());
    }
}
