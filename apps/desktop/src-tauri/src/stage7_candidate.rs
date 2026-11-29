//! Tauri diagnostic integration. No auto-connect, browser Accept or media.
use eloneal_agent::Stage7DesktopRun;
use serde_json::{json,Value};
use std::sync::Mutex;
use tauri::State;

#[derive(Default)]
pub(super) struct Stage7State{
    slot:Mutex<Slot>,
}
#[derive(Default)]
enum Slot{
    #[default]
    Cold,
    Owned(Stage7DesktopRun),
    Collecting,
    Retired,
}
fn denied()->String{"Диагностический запуск Stage 7 недоступен".into()}

#[tauri::command]
pub(super) fn stage7_start(state:State<'_,Stage7State>)->Result<(),String>{
    let mut slot=state.slot.lock().map_err(|_|denied())?;
    if !matches!(*slot,Slot::Cold){return Err(denied());}
    // Failure also retires this UI generation; no legacy fallback.
    *slot=Slot::Retired;
    let run=Stage7DesktopRun::start().map_err(|_|denied())?;
    *slot=Slot::Owned(run);
    Ok(())
}
#[tauri::command]
pub(super) fn stage7_request(state:State<'_,Stage7State>,device_id:String)->Result<(),String>{
    if device_id.len()!=9 || device_id.starts_with('0') ||
        !device_id.bytes().all(|c|c.is_ascii_digit()){return Err(denied());}
    let slot=state.slot.lock().map_err(|_|denied())?;
    let Slot::Owned(run)=&*slot else{return Err(denied());};
    run.request(&device_id).map_err(|_|denied())
}
// Stop also wins before Start, does not wait on network or join.
fn stop_slot(slot:&mut Slot){
    match slot{
        Slot::Cold|Slot::Collecting=>*slot=Slot::Retired,
        Slot::Owned(run)=>run.stop(),
        Slot::Retired=>{},
    }
}
impl Stage7State{
    pub(super) fn stop(&self){
        stop_slot(&mut *self.slot.lock().unwrap_or_else(|p|p.into_inner()));
    }
    // Stop before taking the owner; join outside the IPC slot lock.
    pub(super) fn shutdown(&self){
        let retired={
            let mut slot=self.slot.lock().unwrap_or_else(|p|p.into_inner());
            stop_slot(&mut *slot);
            std::mem::replace(&mut *slot,Slot::Retired)
        };
        drop(retired);
    }
}
#[tauri::command]
pub(super) fn stage7_stop(state:State<'_,Stage7State>){
    state.stop();
}
#[tauri::command]
pub(super) fn stage7_status(state:State<'_,Stage7State>)->Result<Value,String>{
    let slot=state.slot.lock().map_err(|_|denied())?;
    let status=match &*slot{
        Slot::Cold=>"idle",
        Slot::Owned(run)=>run.status().map_err(|_|denied())?,
        Slot::Collecting|Slot::Retired=>"retired",
    };
    Ok(json!({"state":status}))
}
#[tauri::command]
pub(super) fn stage7_screen(state:State<'_,Stage7State>,after:u64)->Result<Value,String>{
    let slot=state.slot.lock().map_err(|_|denied())?;
    match &*slot{
        Slot::Owned(run) if !run.finished()=>run.screen_after(after).map_err(|_|denied()),
        _=>Ok(Value::Null),
    }
}
#[tauri::command]
pub(super) fn stage7_collect(state:State<'_,Stage7State>)->Result<Value,String>{
    let run={
        let mut slot=state.slot.lock().map_err(|_|denied())?;
        if !matches!(&*slot,Slot::Owned(run) if run.finished()){
            return Err(denied());
        }
        match std::mem::replace(&mut *slot,Slot::Collecting){
            Slot::Owned(run)=>run,
            _=>return Err(denied()),
        }
    };
    // Finished worker only. No join under UI mutex. Start remains
    // excluded until collection completes; shutdown cannot be undone.
    let result=run.collect().map_err(|_|denied());
    let mut slot=state.slot.lock().map_err(|_|denied())?;
    finish_collection(&mut *slot,result.as_ref().is_ok_and(|v|cleanup_confirmed(v)));
    result
}

fn cleanup_confirmed(value:&Value)->bool{
    value.get("monitor_cleanup_ok").and_then(Value::as_bool)==Some(true) &&
        ["control_cleanup_ok","data_cleanup_ok","authority_stop_ok"].iter()
            .all(|key|matches!(value.get(*key),Some(v) if v.is_null() || v.as_bool()==Some(true)))
}
fn finish_collection(slot:&mut Slot,clean:bool){
    if matches!(*slot,Slot::Collecting){
        *slot=if clean{Slot::Cold}else{Slot::Retired};
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn initial_slot_is_cold_without_starting_network(){
        let state=Stage7State::default();
        assert!(matches!(*state.slot.lock().unwrap(),Slot::Cold));
    }
    #[test]
    fn shutdown_retires_empty_state(){
        let state=Stage7State::default();
        state.shutdown();
        assert!(matches!(*state.slot.lock().unwrap(),Slot::Retired));
    }
    #[test]
    fn collection_reopens_only_a_clean_current_slot(){
        let mut slot=Slot::Collecting;
        finish_collection(&mut slot,true);
        assert!(matches!(slot,Slot::Cold));
        let mut slot=Slot::Collecting;
        finish_collection(&mut slot,false);
        assert!(matches!(slot,Slot::Retired));
        let mut slot=Slot::Collecting;
        stop_slot(&mut slot);
        finish_collection(&mut slot,true);
        assert!(matches!(slot,Slot::Retired));
        let clean=json!({"monitor_cleanup_ok":true,"control_cleanup_ok":true,
            "data_cleanup_ok":null,"authority_stop_ok":true});
        assert!(cleanup_confirmed(&clean));
        let mut bad=clean.clone();bad["authority_stop_ok"]=json!(false);
        assert!(!cleanup_confirmed(&bad));
        let mut missing=clean;missing.as_object_mut().unwrap().remove("control_cleanup_ok");
        assert!(!cleanup_confirmed(&missing));
    }
    #[test]
    fn stop_before_start_is_irreversible(){
        let mut slot=Slot::Cold;
        stop_slot(&mut slot);
        assert!(matches!(slot,Slot::Retired));
        stop_slot(&mut slot);
        assert!(matches!(slot,Slot::Retired));
    }
}
