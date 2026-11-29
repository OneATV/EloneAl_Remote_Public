//! Unreferenced, test-only serialized native owner and proof adapter.
//! This models verified synthetic events, not an actual Windows/TLS owner.
#![cfg(test)]
type Id=[u8;32];
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Role{Viewer,Host}
impl Role{
    fn byte(self)->u8{match self{Self::Viewer=>1,Self::Host=>2}}
    fn opposite(self)->Self{match self{Self::Viewer=>Self::Host,Self::Host=>Self::Viewer}}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Intent{request:Id,generation:u64,role:Role}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Key{intent:Intent,attempt:Id}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum State{AwaitPaired,Reserved,Attaching,Binding,Probing,CommittedPending,Published,RetiringNormal,RetiringRevoked,Retired}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Time{monotonic:u64,biased:u64,healthy:bool,os_live:bool}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Deadline{monotonic:u64,biased:u64}
impl Deadline{
    fn from_send(t:Time,remaining:u64)->Option<Self>{
        if !t.healthy||!t.os_live||remaining==0{return None}
        Some(Self{monotonic:t.monotonic.checked_add(remaining)?,biased:t.biased.checked_add(remaining)?})
    }
    fn min(self,b:Self)->Self{Self{monotonic:self.monotonic.min(b.monotonic),biased:self.biased.min(b.biased)}}
    fn valid(self,t:Time)->bool{t.healthy&&t.os_live&&t.monotonic<self.monotonic&&t.biased<self.biased}
}
#[derive(Clone,Copy)]
struct Context{deployment:Id,viewer:[u8;9],host:[u8;9],viewer_pin:Id,host_pin:Id}
impl Context{
    fn valid(&self)->bool{
        let id=|s:&[u8;9]|s[0]!=b'0'&&s.iter().all(u8::is_ascii_digit);
        self.deployment!=[0;32]&&id(&self.viewer)&&id(&self.host)&&self.viewer!=self.host
            &&self.viewer_pin!=[0;32]&&self.host_pin!=[0;32]&&self.viewer_pin!=self.host_pin
    }
    fn binding(&self,k:Key,r:Role)->[u8;182]{
        let mut b=[0;182];b[..4].copy_from_slice(&[2,r.byte(),2,1]);
        b[4..36].copy_from_slice(&k.intent.request);b[36..68].copy_from_slice(&self.deployment);
        b[68..77].copy_from_slice(&self.viewer);b[77..86].copy_from_slice(&self.host);
        b[86..118].copy_from_slice(&self.viewer_pin);b[118..150].copy_from_slice(&self.host_pin);
        b[150..].copy_from_slice(&k.attempt);b
    }
    fn digest(&self,k:Key)->Id{
        use ring::digest::{Context as Hash,SHA256};
        let b=self.binding(k,Role::Viewer);let mut h=Hash::new(&SHA256);
        h.update(b"EloneAl-Remote/probe-result/v2\n");h.update(&b[..1]);h.update(&b[2..]);
        let mut d=[0;32];d.copy_from_slice(h.finish().as_ref());d
    }
}
// A synthetic Authority observation is a consumed value, never a copied
// deadline or bare attempt. The real verifier remains outside this model.
struct Observation{intent:Intent,attempt:Id,context:Context,sent:Time,remaining:u64}
#[derive(Clone,Copy)]
struct Routing{intent:Intent,sent:Time,remaining:u64}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct History{request:Id,generation:u64,digest:Id}
struct Mailbox{open:bool,record:Option<History>}
impl Mailbox{
    fn new()->Self{Self{open:true,record:None}}
    fn transfer(&mut self,h:History)->bool{if !self.open||self.record.is_some(){return false}self.record=Some(h);true}
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum ProbeStep{ViewerSend,ViewerEcho,ViewerChallenge,ViewerFinal,HostChallenge,HostSend,HostEcho,Complete}
fn message(r:Role,k:u8,n:Id)->[u8;36]{
    let mut b=[0;36];b[..4].copy_from_slice(&[2,2,r.byte(),k]);b[4..].copy_from_slice(&n);b
}
fn parse(b:&[u8],r:Role,k:u8)->Option<Id>{
    if b.len()!=36||b[..4]!=[2,2,r.byte(),k]{return None}
    let n:Id=b[4..].try_into().ok()?;(n!=[0;32]).then_some(n)
}
// Private adapter produces typed evidence only after exact synthetic
// binding and ordered probe events. No freely supplied digest/ready bool.
// Future harness must join this boundary to verified TLS events.
mod evidence{
    use super::*;
    pub(super) struct Bound{key:Key,context:Context}
    pub(super) struct FinalProof{key:Key,digest:Id}
    impl Bound{
        pub(super) fn verify(key:Key,context:Context,local:&[u8],peer:&[u8])->Option<Self>{
            if local!=context.binding(key,key.intent.role)||peer!=context.binding(key,key.intent.role.opposite()){return None}
            Some(Self{key,context})
        }
        pub(super) fn start(self,expected:Key,nonce:Id)->Option<Adapter>{
            if self.key!=expected||nonce==[0;32]{return None}
            let mut a=Adapter{key:self.key,context:self.context,nonce,step:ProbeStep::HostChallenge,
                output:Vec::new(),cursor:0,taken:false};
            if expected.intent.role==Role::Viewer{a.step=ProbeStep::ViewerSend;a.output.extend(message(Role::Viewer,1,nonce));}
            Some(a)
        }
    }
    pub(super) struct Adapter{key:Key,context:Context,nonce:Id,step:ProbeStep,output:Vec<u8>,cursor:usize,taken:bool}
    impl Adapter{
        // Synthetic acceptance of a prefix of exact pending output.
        // A zero write does not advance; offset cannot replay a prefix.
        pub(super) fn submit(&mut self,offset:usize,n:usize)->bool{
            if self.output.is_empty()||offset!=self.cursor||n>self.output.len()-self.cursor{return false}
            self.cursor+=n;
            if self.cursor==self.output.len(){
                self.output.clear();self.cursor=0;
                self.step=match self.step{
                    ProbeStep::ViewerSend=>ProbeStep::ViewerEcho,ProbeStep::ViewerFinal=>ProbeStep::Complete,
                    ProbeStep::HostSend=>ProbeStep::HostEcho,_=>return false
                };
            }true
        }
        pub(super) fn receive(&mut self,b:&[u8])->bool{
            if !self.output.is_empty(){return false}
            match self.step{
                ProbeStep::ViewerEcho=>{if parse(b,Role::Host,2)!=Some(self.nonce){return false}self.step=ProbeStep::ViewerChallenge;}
                ProbeStep::ViewerChallenge=>{let Some(h)=parse(b,Role::Host,1)else{return false};
                    if h==self.nonce{return false}self.output.extend(message(Role::Viewer,2,h));self.step=ProbeStep::ViewerFinal;}
                ProbeStep::HostChallenge=>{let Some(v)=parse(b,Role::Viewer,1)else{return false};
                    if v==self.nonce{return false}self.output.extend(message(Role::Host,2,v));
                    self.output.extend(message(Role::Host,1,self.nonce));self.step=ProbeStep::HostSend;}
                ProbeStep::HostEcho=>{if parse(b,Role::Viewer,2)!=Some(self.nonce){return false}self.step=ProbeStep::Complete;}
                _=>return false
            }true
        }
        pub(super) fn finish(&mut self)->Option<FinalProof>{
            if self.taken||self.step!=ProbeStep::Complete||!self.output.is_empty(){return None}
            self.taken=true;Some(FinalProof{key:self.key,digest:self.context.digest(self.key)})
        }
    }
    impl FinalProof{
        pub(super) fn history(self,k:Key,ctx:Context)->Option<History>{
            if self.key!=k||self.digest!=ctx.digest(k){return None}
            Some(History{request:k.intent.request,generation:k.intent.generation,digest:self.digest})
        }
    }
}
struct Owner{
    intent:Intent,key:Option<Key>,context:Option<Context>,state:State,deadline:Option<Deadline>,
    epoch:Time,last:Time,workers:u8,socket:bool,cancel:bool,routing:bool,
    pending:Option<History>,adapter:Option<evidence::Adapter>,intent_deadline:Deadline
}
impl Owner{
    fn new(intent:Intent,t:Time,intent_deadline:Deadline)->Option<Self>{
        if intent.request==[0;32]||intent.generation==0||!intent_deadline.valid(t){return None}
        Some(Self{intent,key:None,context:None,state:State::AwaitPaired,deadline:None,
            epoch:t,last:t,workers:0,socket:false,cancel:false,routing:true,pending:None,adapter:None,intent_deadline})
    }
    fn observe(&mut self,t:Time)->bool{
        let monotone=t.monotonic>=self.last.monotonic&&t.biased>=self.last.biased;
        let delta=t.monotonic.checked_sub(self.epoch.monotonic).zip(t.biased.checked_sub(self.epoch.biased));
        if !t.healthy||!t.os_live||!monotone||!delta.is_some_and(|(a,b)|a.abs_diff(b)<=100){self.stop();return false}
        self.last=t;true
    }
    fn paired(&mut self,o:Observation,r:Routing,t:Time)->bool{
        if o.intent!=self.intent||r.intent!=self.intent{return false}
        let sent_valid=|s:Time|s.monotonic>=self.epoch.monotonic&&s.biased>=self.epoch.biased
            &&s.monotonic<=t.monotonic&&s.biased<=t.biased
            &&(s.monotonic-self.epoch.monotonic).abs_diff(s.biased-self.epoch.biased)<=100;
        if !sent_valid(o.sent)||!sent_valid(r.sent)||!self.observe(t)||self.state!=State::AwaitPaired
            ||o.attempt==[0;32]||!o.context.valid()||o.remaining>5000||r.remaining>8000||!self.routing{
            self.stop();return false
        }
        let ds=Deadline::from_send(o.sent,o.remaining).zip(Deadline::from_send(r.sent,r.remaining))
            .zip(Deadline::from_send(t,4000));
        let Some(((lease,routing),local))=ds else{self.stop();return false};
        let d=lease.min(routing).min(self.intent_deadline).min(local);
        if !d.valid(t)||d.monotonic-t.monotonic<2000||d.biased-t.biased<2000{self.stop();return false}
        self.key=Some(Key{intent:self.intent,attempt:o.attempt});self.context=Some(o.context);
        self.deadline=Some(d);self.state=State::Reserved;true
    }
    fn live(&mut self,k:Key,t:Time)->bool{
        if self.key!=Some(k){return false}
        if !self.observe(t)||self.cancel||!self.routing||!matches!(self.state,State::Reserved|State::Attaching|State::Binding|State::Probing|State::CommittedPending)
            ||!self.deadline.is_some_and(|d|d.valid(t)){self.stop();return false}true
    }
    fn route_lost(&mut self,i:Intent){if i==self.intent{self.routing=false;self.stop();}}
    fn attach_start(&mut self,k:Key,t:Time)->bool{
        if !self.live(k,t)||self.state!=State::Reserved{return false}
        self.workers=1;self.state=State::Attaching;true
    }
    fn adopt(&mut self,k:Key,t:Time)->bool{
        if !self.live(k,t)||self.state!=State::Attaching||self.socket{return false}
        self.socket=true;self.state=State::Binding;true
    }
    // local is the complete previously submitted binding in the synthetic
    // transport event, peer is the exact verified opposite binding.
    fn bound(&mut self,k:Key,t:Time,local:&[u8],peer:&[u8],nonce:Id)->bool{
        if !self.live(k,t)||self.state!=State::Binding||!self.socket{return false}
        let Some(a)=self.context.and_then(|c|evidence::Bound::verify(k,c,local,peer)).and_then(|b|b.start(k,nonce))
            else{self.stop();return false};
        self.adapter=Some(a);self.state=State::Probing;true
    }
    fn submit(&mut self,k:Key,t:Time,offset:usize,n:usize)->bool{
        if !self.live(k,t)||self.state!=State::Probing{return false}
        if !self.adapter.as_mut().is_some_and(|a|a.submit(offset,n)){self.stop();return false}true
    }
    fn receive(&mut self,k:Key,t:Time,b:&[u8])->bool{
        if !self.live(k,t)||self.state!=State::Probing{return false}
        if !self.adapter.as_mut().is_some_and(|a|a.receive(b)){self.stop();return false}true
    }
    fn commit(&mut self,k:Key,t:Time)->bool{
        if !self.live(k,t)||self.state!=State::Probing{return false}
        let Some(proof)=self.adapter.as_mut().and_then(|a|a.finish())else{self.stop();return false};
        let Some(h)=self.context.and_then(|c|proof.history(k,c))else{self.stop();return false};
        self.adapter=None;self.pending=Some(h);self.state=State::CommittedPending;true
    }
    fn publish(&mut self,k:Key,t:Time,mailbox:&mut Mailbox)->bool{
        if !self.live(k,t)||self.state!=State::CommittedPending{return false}
        if !self.pending.take().is_some_and(|h|mailbox.transfer(h)){self.stop();return false}
        self.state=State::Published;true
    }
    fn normal_close(&mut self){
        if self.state==State::Published{self.cancel=true;self.socket=false;self.state=State::RetiringNormal}
        else{self.stop()}
    }
    fn stop(&mut self){
        self.cancel=true;self.socket=false;self.pending=None;self.adapter=None;
        if self.state!=State::Retired{self.state=State::RetiringRevoked}
    }
    fn worker_exit(&mut self,k:Key)->bool{
        if self.key!=Some(k)||self.workers==0{return false}
        if !matches!(self.state,State::RetiringNormal|State::RetiringRevoked){self.stop()}
        self.workers-=1;true
    }
    fn retire(&mut self)->bool{
        if matches!(self.state,State::RetiringNormal|State::RetiringRevoked)&&self.workers==0&&!self.socket{
            self.state=State::Retired;true
        }else{false}
    }
}
fn time(n:u64)->Time{Time{monotonic:n,biased:n,healthy:true,os_live:true}}
fn context()->Context{Context{deployment:[8;32],viewer:*b"123456789",host:*b"987654321",viewer_pin:[9;32],host_pin:[10;32]}}
fn intent(r:Role)->Intent{Intent{request:[7;32],generation:1,role:r}}
fn new_owner(r:Role)->Owner{Owner::new(intent(r),time(0),Deadline::from_send(time(0),5000).unwrap()).unwrap()}
fn observation(i:Intent)->Observation{Observation{intent:i,attempt:[11;32],context:context(),sent:time(0),remaining:5000}}
fn routing(i:Intent)->Routing{Routing{intent:i,sent:time(0),remaining:8000}}
fn owner(r:Role)->Owner{
    let mut o=new_owner(r);assert!(o.paired(observation(intent(r)),routing(intent(r)),time(100)));o
}
fn probing(r:Role)->Owner{
    let mut o=owner(r);let k=o.key.unwrap();assert!(o.attach_start(k,time(110)));assert!(o.adopt(k,time(120)));
    assert!(o.bound(k,time(130),&context().binding(k,r),&context().binding(k,r.opposite()),if r==Role::Viewer{[12;32]}else{[13;32]}));o
}
fn completed()->Owner{
    let mut o=probing(Role::Viewer);let k=o.key.unwrap();
    assert!(o.submit(k,time(140),0,5));assert!(o.submit(k,time(141),5,0));assert!(o.submit(k,time(142),5,31));
    assert!(o.receive(k,time(143),&message(Role::Host,2,[12;32])));
    assert!(o.receive(k,time(144),&message(Role::Host,1,[13;32])));
    assert!(o.submit(k,time(145),0,36));assert!(o.commit(k,time(146)));o
}
#[test]
#[ignore="Stage 7 disconnected source; execution not admitted"]
fn owner_observation_and_proof_are_bound(){
    for i in [Intent{generation:2,..intent(Role::Viewer)},Intent{request:[6;32],..intent(Role::Viewer)},intent(Role::Host)]{
        let mut o=new_owner(Role::Viewer);
        assert!(!o.paired(observation(i),routing(intent(Role::Viewer)),time(100)));assert!(o.key.is_none());
    }
    let mut o=probing(Role::Viewer);let k=o.key.unwrap();assert!(!o.commit(k,time(140)));assert!(o.pending.is_none());
    let mut o=owner(Role::Viewer);let k=o.key.unwrap();assert!(o.attach_start(k,time(110)));assert!(o.adopt(k,time(120)));
    let wrong=Key{attempt:[99;32],..k};
    assert!(!o.bound(k,time(130),&context().binding(k,Role::Viewer),&context().binding(wrong,Role::Host),[12;32]));
}
#[test]
#[ignore="Stage 7 disconnected source; execution not admitted"]
fn stop_and_mailbox_order(){
    let mut o=completed();let k=o.key.unwrap();let mut m=Mailbox::new();o.stop();
    assert!(!o.publish(k,time(147),&mut m));assert!(m.record.is_none());
    assert!(!o.retire());assert!(o.worker_exit(k));assert!(o.retire());
    let mut o=completed();assert!(o.publish(k,time(147),&mut m));o.normal_close();
    assert!(o.worker_exit(k));assert!(o.retire());assert!(m.record.is_some());
    let mut o=completed();assert!(!o.publish(k,time(147),&mut m));assert!(o.pending.is_none());
    let mut o=completed();let mut closed=Mailbox{open:false,record:None};assert!(!o.publish(k,time(147),&mut closed));
    let mut o=completed();let mut m=Mailbox::new();assert!(o.publish(k,time(147),&mut m));o.stop();
    assert!(m.record.is_some());assert!(!o.submit(k,time(148),0,1));
}
#[test]
#[ignore="Stage 7 disconnected source; execution not admitted"]
fn cursor_deadline_and_late_adoption(){
    let mut o=owner(Role::Viewer);let k=o.key.unwrap();assert!(o.attach_start(k,time(110)));o.stop();
    assert!(!o.adopt(k,time(120)));
    let mut o=probing(Role::Viewer);assert!(o.submit(k,time(140),0,5));assert!(!o.submit(k,time(141),0,1));
    let mut o=probing(Role::Viewer);assert!(o.submit(k,time(4099),0,1));assert!(!o.submit(k,time(4100),1,1));
    let mut o=probing(Role::Viewer);o.route_lost(k.intent);assert!(!o.submit(k,time(140),0,1));
}
#[test]
#[ignore="Stage 7 disconnected source; execution not admitted"]
fn cumulative_drift_and_send_anchor(){
    let mut o=probing(Role::Viewer);let k=o.key.unwrap();
    let t=Time{biased:200,..time(140)};assert!(o.submit(k,t,0,1));
    let t=Time{biased:270,..time(150)};assert!(!o.submit(k,t,1,1));
    let mut o=new_owner(Role::Viewer);let i=o.intent;let mut ob=observation(i);ob.remaining=2099;
    assert!(!o.paired(ob,routing(i),time(100)));
    let mut o=new_owner(Role::Viewer);let mut ob=observation(i);ob.remaining=2100;
    assert!(o.paired(ob,routing(i),time(100)));
    let mut o=probing(Role::Viewer);assert!(!o.submit(k,Time{os_live:false,..time(140)},0,1));
}
#[test]
#[ignore="Stage 7 disconnected source; execution not admitted"]
fn asymmetric_dual_owner_trace(){
    let mut v=owner(Role::Viewer);let vk=v.key.unwrap();
    let mut h=new_owner(Role::Host);let hi=h.intent;
    assert!(h.paired(observation(hi),routing(hi),time(300)));let hk=h.key.unwrap();
    for (o,k,nonce) in [(&mut v,vk,[12;32]),(&mut h,hk,[13;32])]{
        assert!(o.attach_start(k,time(310)));assert!(o.adopt(k,time(320)));
        assert!(o.bound(k,time(330),&context().binding(k,k.intent.role),&context().binding(k,k.intent.role.opposite()),nonce));
    }
    assert!(v.submit(vk,time(340),0,36));assert!(h.receive(hk,time(350),&message(Role::Viewer,1,[12;32])));
    assert!(h.submit(hk,time(360),0,72));
    assert!(v.receive(vk,time(370),&message(Role::Host,2,[12;32])));
    assert!(v.receive(vk,time(380),&message(Role::Host,1,[13;32])));
    assert!(v.submit(vk,time(390),0,36));assert!(v.commit(vk,time(391)));
    assert!(h.receive(hk,time(400),&message(Role::Viewer,2,[13;32])));assert!(h.commit(hk,time(401)));
    let mut vm=Mailbox::new();let mut hm=Mailbox::new();
    assert!(v.publish(vk,time(402),&mut vm));assert!(h.publish(hk,time(403),&mut hm));
    assert_eq!(vm.record.unwrap().digest,hm.record.unwrap().digest);
}
