//! One native cross-owner attach slot. No IPC or worker spawn.
//! A dedicated event wakes control without resetting its sticky cancel.
use super::*;
use super::winsock::{Startup,Wake};
use crate::link::TransportTicket;

enum State {
    Empty,
    Pending(AttachPermit),
    InFlight,
    Delivered(TransportTicket),
    Taken,
    Closed,
}

struct Slot {
    state:State,
    pair:Option<Arc<Cell>>,
}

pub(super) struct AttachExchange {
    slot:Mutex<Slot>,
    wake:Wake,
    control:Arc<Cell>,
}

impl AttachExchange {
    pub(super) fn new(startup:&Arc<Startup>,control:Arc<Cell>)->Result<Arc<Self>>{
        Ok(Arc::new(Self{
            slot:Mutex::new(Slot{state:State::Empty,pair:None}),
            wake:Wake::new(startup)?,control,
        }))
    }

    fn close_locked(slot:&mut Slot){
        if let Some(pair)=&slot.pair{pair.cancel();}
        slot.state=State::Closed;
    }

    fn slot(&self)->Result<MutexGuard<'_,Slot>>{
        match self.slot.lock(){
            Ok(slot)=>Ok(slot),
            Err(poison)=>{
                Self::close_locked(&mut poison.into_inner());
                self.control.cancel();
                self.wake.signal();
                Err(Denied::State)
            }
        }
    }

    pub(super) fn close(&self){
        if let Ok(mut slot)=self.slot(){Self::close_locked(&mut slot);}
        self.wake.signal();
    }

    pub(super) fn command_wake(&self)->&Wake{&self.wake}

    // Only the actual reserved pair can submit a permit. No second
    // slot, retry, replacement generation or queued raw token.
    pub(super) fn request(&self,permit:AttachPermit,now:Clock)->Result<()>{
        let mut slot=self.slot()?;
        let pair=permit.pair_cell();
        if !matches!(slot.state,State::Empty) || !permit.live(now) ||
            !self.control.owns_pair(&pair){
            Self::close_locked(&mut slot);
            return Err(Denied::State);
        }
        slot.pair=Some(pair);
        slot.state=State::Pending(permit);
        // Same lock as reset; a racing producer cannot lose wakeup.
        self.wake.signal();
        Ok(())
    }

    // Serialized control calls only when it can dispatch, before poll.
    pub(super) fn take_pending(&self,now:Clock)->Result<Option<AttachPermit>>{
        let mut slot=self.slot()?;
        self.wake.reset_command().map_err(|e|{
            Self::close_locked(&mut slot);self.control.cancel();e
        })?;
        if self.control.cancelled(){
            Self::close_locked(&mut slot);
            return Err(Denied::Cancelled);
        }
        if let State::Pending(permit)=&slot.state{
            if !permit.live(now){
                Self::close_locked(&mut slot);
                return Err(Denied::Cancelled);
            }
            let State::Pending(permit)=std::mem::replace(&mut slot.state,State::InFlight)
                else{unreachable!()};
            return Ok(Some(permit));
        }
        Ok(None)
    }

    pub(super) fn deliver(&self,ticket:TransportTicket,now:Clock)->Result<()>{
        let mut slot=self.slot()?;
        if !matches!(slot.state,State::InFlight) || self.control.cancelled() ||
            !slot.pair.as_ref().is_some_and(|p|!p.cancelled()) || !ticket.handoff_live(now){
            Self::close_locked(&mut slot);
            return Err(Denied::State);
        }
        slot.state=State::Delivered(ticket);
        Ok(())
    }

    // The data owner takes the sole opaque object; actual exact-owner
    // redemption still takes place in its actual raw transport.
    pub(super) fn take_ticket(&self,now:Clock)->Result<Option<TransportTicket>>{
        let mut slot=self.slot()?;
        if self.control.cancelled() || slot.pair.as_ref().is_some_and(|p|p.cancelled()){
            Self::close_locked(&mut slot);
            return Err(Denied::Cancelled);
        }
        match &slot.state{
            State::Delivered(t) if t.handoff_live(now)=>{
                let State::Delivered(t)=std::mem::replace(&mut slot.state,State::Taken)
                    else{unreachable!()};
                Ok(Some(t))
            }
            State::Pending(_)|State::InFlight=>Ok(None),
            _=>{Self::close_locked(&mut slot);Err(Denied::State)}
        }
    }
}
impl Drop for AttachExchange{
    fn drop(&mut self){self.close();}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn slot_retirement_is_sticky_without_os_event(){
        let pair=Arc::new(Cell::new());
        let now=Clock{instant:Instant::now(),biased:1_000_000};
        let permit=AttachPermit::synthetic([1;32],true,1,Arc::clone(&pair),now);
        let mut slot=Slot{state:State::Pending(permit),pair:Some(Arc::clone(&pair))};
        AttachExchange::close_locked(&mut slot);
        assert!(pair.cancelled());
        assert!(matches!(slot.state,State::Closed));
        AttachExchange::close_locked(&mut slot);
        assert!(matches!(slot.state,State::Closed));
    }
}
