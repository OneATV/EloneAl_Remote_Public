//! Single private native historical slot. No IPC, file, log, network,
//! authority or general status API. The reader is not an owner.
use super::*;
use super::inner_tls::LocalProof;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) struct HistoricalRecord{
    pub(super) request:[u8;32],
    pub(super) generation:u64,
    pub(super) viewer:bool,
    pub(super) correlation:[u8;32],
}

enum Slot{Empty,Hidden(HistoricalRecord),Visible(HistoricalRecord),Taken,Closed}
pub(super) struct HistoryWriter{slot:Arc<Mutex<Slot>>}
pub(super) struct HistoryReader{slot:Arc<Mutex<Slot>>}
pub(super) fn channel()->(HistoryWriter,HistoryReader){
    let slot=Arc::new(Mutex::new(Slot::Empty));
    (HistoryWriter{slot:Arc::clone(&slot)},HistoryReader{slot})
}
impl HistoryReader{
    pub(super) fn take(&self)->Result<Option<HistoricalRecord>>{
        let mut slot=lock(&self.slot)?;
        match *slot{
            Slot::Empty=>Ok(None),
            Slot::Visible(record)=>{*slot=Slot::Taken;Ok(Some(record))}
            // Hidden must never be accessible outside the writer lock.
            _=>Err(Denied::State),
        }
    }
}
impl Drop for HistoryReader{
    fn drop(&mut self){
        if let Ok(mut slot)=self.slot.lock(){*slot=Slot::Closed;}
    }
}

impl Owner{
    // The production path requires the exact noncopyable completed
    // inner proof. Generation comes from the actual socket owner.
    pub(super) fn publish_proof(&mut self,proof:LocalProof,writer:&HistoryWriter,
        before:impl FnMut()->Result<Clock>,after:impl FnOnce()->Result<Clock>)->Result<()>{
        let result=(||{
            let (request,viewer,correlation)=proof.for_cell(&self.handle.cell)?;
            let record=HistoricalRecord{request,viewer,correlation,generation:self.handle.generation};
            self.publish_record(record,writer,before,after)
        })();
        if result.is_err(){self.retire();}
        result
    }
    // All observations and the fixed slot transfer are inside the
    // mailbox/withdrawal boundary. No I/O or arbitrary callback to
    // reader, and no registry lock across the time observation.
    fn publish_record(&mut self,record:HistoricalRecord,writer:&HistoryWriter,
        mut before:impl FnMut()->Result<Clock>,after:impl FnOnce()->Result<Clock>)->Result<()>{
        let result=(||{
            let mut slot=lock(&writer.slot)?;
            if self.lane!=Lane::Pair || record.generation!=self.handle.generation ||
                record.request==[0;32] || !matches!(*slot,Slot::Empty){
                return Err(Denied::State);
            }
            self.check(before()?)?;
            self.handle.cell.pending()?; // close further I/O admission
            *slot=Slot::Hidden(record);
            let published=(||{
                let pre=before()?;
                self.check_current(pre)?;
                self.handle.cell.publish()?; // linearization vs CANCEL
                // No authorization or CANCEL check here. After-CAS
                // cancellation alone cannot erase valid history.
                // Independently verify both clocks, UTC/cert windows,
                // original D and run bound before releasing the lock.
                let post=after()?;
                post.elapsed(pre)?;
                post.elapsed(self.anchor)?;
                if !self.deadline.live(post) || !self.registry.run_until.live(post){
                    return Err(Denied::Clock);
                }
                Ok(())
            })();
            match published{
                Ok(())=>{
                    let Slot::Hidden(record)=*slot else{return Err(Denied::State);};
                    *slot=Slot::Visible(record);
                    Ok(())
                }
                Err(e)=>{*slot=Slot::Closed;Err(e)}
            }
        })();
        if result.is_err(){self.retire();}
        result
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    fn setup()->(Owner,Clock,HistoricalRecord,HistoryWriter,HistoryReader){
        let now=Clock{instant:Instant::now(),biased:1_000_000};
        let d=Deadline::anchored(now,Duration::from_secs(6)).unwrap();
        let r=Arc::new(Registry::new(d));let m=r.monitor_generation().unwrap();
        r.publish_sample(SessionSample{monitor_generation:m,started:now,session:1,logon:1},now).unwrap();
        let owner=r.reserve(m,1,now,d).unwrap();
        let record=HistoricalRecord{request:[7;32],generation:owner.handle.generation,viewer:true,correlation:[8;32]};
        let (w,reader)=channel();
        (owner,now,record,w,reader)
    }
    #[test]
    fn cancel_before_pending_or_publication_cas_hides_result(){
        for at in [1,2]{
            let (mut o,now,r,w,reader)=setup();let cell=Arc::clone(&o.handle.cell);
            let mut count=0;
            assert!(o.publish_record(r,&w,||{
                count+=1;if count==at{cell.cancel();}Ok(now)
            },||panic!("post CAS observation on rejected publication")).is_err());
            assert!(!matches!(reader.take(),Ok(Some(_))));
            assert!(cell.cancelled());
        }
    }
    #[test]
    fn cancel_after_cas_preserves_valid_history_and_denies_io(){
        let (mut o,now,r,w,reader)=setup();let cell=Arc::clone(&o.handle.cell);
        o.publish_record(r,&w,||Ok(now),||{
            assert_eq!(cell.word.load(SeqCst),PUBLISHED);
            assert!(w.slot.try_lock().is_err());
            cell.cancel();Ok(now)
        }).unwrap();
        assert_eq!(reader.take(),Ok(Some(r)));
        assert!(reader.take().is_err());
        assert!(o.admit::<()>(||Ok(now),||panic!("published owner sent again")).is_err());
        assert!(cell.cancelled());
    }
    #[test]
    fn post_cas_deadline_equality_regression_and_uncertainty_suppress(){
        for case in 0..4{
            let (mut o,now,r,w,reader)=setup();
            let d=o.deadline;let cell=Arc::clone(&o.handle.cell);
            assert!(o.publish_record(r,&w,||Ok(now),||{
                assert_eq!(cell.word.load(SeqCst),PUBLISHED);
                match case{
                    0=>Ok(Clock{instant:d.instant,biased:d.biased}),
                    1=>Ok(Clock{instant:now.instant,biased:d.biased}),
                    2=>Ok(Clock{instant:now.instant,biased:now.biased-1}),
                    _=>Err(Denied::Clock),
                }
            }).is_err());
            assert!(!matches!(reader.take(),Ok(Some(_))));
            assert!(cell.cancelled());
        }
    }
    #[test]
    fn after_cas_cancel_does_not_mask_an_independent_post_failure(){
        let (mut o,now,r,w,reader)=setup();
        let cell=Arc::clone(&o.handle.cell);
        assert!(o.publish_record(r,&w,||Ok(now),||{
            assert_eq!(cell.word.load(SeqCst),PUBLISHED);
            cell.cancel();Err(Denied::Clock)
        }).is_err());
        assert!(!matches!(reader.take(),Ok(Some(_))));
    }

    #[test]
    fn disconnected_full_and_consumed_slot_cannot_be_reused(){
        let (mut o,now,r,w,reader)=setup();
        drop(reader);
        assert!(o.publish_record(r,&w,||Ok(now),||Ok(now)).is_err());
        let (mut o,now,r,w,reader)=setup();
        *w.slot.lock().unwrap()=Slot::Visible(r);
        assert!(o.publish_record(r,&w,||Ok(now),||Ok(now)).is_err());
        assert_eq!(reader.take(),Ok(Some(r)));
        assert!(reader.take().is_err());
        let (mut o,now,r,w,reader)=setup();
        o.publish_record(r,&w,||Ok(now),||Ok(now)).unwrap();
        assert!(o.publish_record(r,&w,||Ok(now),||Ok(now)).is_err());
        assert_eq!(reader.take(),Ok(Some(r)));
    }
}
