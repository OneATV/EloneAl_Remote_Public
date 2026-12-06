//! Bounded, lossless desktop-tile handoff from the verified E2E owner to UI.
//! Every accepted request has an independent tile queue. A slow window cannot
//! consume another window's frame nor overwrite its remote desktop.
use eloneal_agent::ProductScreenTile;
use std::{collections::{HashMap, HashSet,VecDeque},sync::{Condvar,Mutex}};
use tauri::{ipc::Response,AppHandle,Emitter,State};

const MAX_TILE:usize=1024*1024;
const MAX_QUEUE:usize=256;
const MAX_QUEUED_BYTES:usize=64*1024*1024;
const MAX_SESSIONS:usize=5;

#[derive(Default)]
struct SessionQueue {
    tiles:VecDeque<ProductScreenTile>,
    bytes:usize,
}
#[derive(Default)]
struct Queue {
    sessions:HashMap<String,SessionQueue>,
    retired:HashSet<String>,
    closed:bool,
}
#[derive(Default)]
pub(super) struct FrameStore {
    state:Mutex<Queue>,
    ready:Condvar,
}

impl FrameStore {
    pub(super) fn open(&self){
        if let Ok(mut q)=self.state.lock(){
            q.sessions.clear();
            q.retired.clear();
            q.closed=false;
            self.ready.notify_all();
        }
    }

    pub(super) fn publish(&self,app:&AppHandle,tile:ProductScreenTile){
        let bytes=tile.webp.len();
        if bytes==0 || bytes>MAX_TILE{return;}
        let Ok(mut q)=self.state.lock() else{return};
        if q.closed || q.retired.contains(&tile.request_id){return;}
        let first=!q.sessions.contains_key(&tile.request_id);
        if first {
            if q.sessions.len()>=MAX_SESSIONS{return;}
            q.sessions.insert(tile.request_id.clone(),SessionQueue::default());
        }
        loop {
            if q.closed || q.retired.contains(&tile.request_id){return;}
            let Some(queue)=q.sessions.get(&tile.request_id) else{return};
            if queue.tiles.len()<MAX_QUEUE && queue.bytes+bytes<=MAX_QUEUED_BYTES{break;}
            // Backpressure is independent for each session. No delta frames
            // are silently dropped when the viewer temporarily falls behind.
            let Ok(next)=self.ready.wait(q) else{return};
            q=next;
        }
        let queue=q.sessions.get_mut(&tile.request_id).expect("live screen queue");
        let remote=if first && cfg!(feature="product-runtime") && !cfg!(feature="host-only"){
            Some(tile.sender_id.clone())
        }else{None};
        queue.bytes+=bytes;
        queue.tiles.push_back(tile);
        drop(q);
        if let Some(device_id)=remote {
            match super::address_book::remember_connected(&device_id){
                Ok(())=>{let _=app.emit("er-book-updated",());}
                Err(e)=>{let _=app.emit("er-book-error",e);}
            }
        }
        let _=app.emit("er-screen",());
    }

    pub(super) fn clear(&self,request:Option<&str>){
        if let Ok(mut q)=self.state.lock(){
            if let Some(request)=request {
                q.sessions.remove(request);
                if q.retired.len()<1024{q.retired.insert(request.to_owned());}
            }else{
                q.sessions.clear();
            }
            self.ready.notify_all();
        }
    }

    pub(super) fn close(&self){
        if let Ok(mut q)=self.state.lock(){
            q.sessions.clear();
            q.closed=true;
            self.ready.notify_all();
        }
    }

    fn next(&self,request:&str)->Result<Vec<u8>,String>{
        if request.len()!=64 ||
            !request.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b)){
            return Err("Invalid remote session".into());
        }
        let mut q=self.state.lock().map_err(|_|"Desktop queue unavailable")?;
        let Some(queue)=q.sessions.get_mut(request) else{return Ok(Vec::new())};
        let Some(tile)=queue.tiles.pop_front() else{return Ok(Vec::new())};
        queue.bytes=queue.bytes.saturating_sub(tile.webp.len());
        self.ready.notify_all();
        drop(q);
        // Compact binary IPC; 39-byte ERS3 header matches E2E tile framing.
        let mut bytes=Vec::with_capacity(39+tile.webp.len());
        bytes.extend_from_slice(if tile.jpeg{b"ERS4"}else{b"ERS3"});
        bytes.extend_from_slice(&tile.sequence.to_be_bytes());
        bytes.extend_from_slice(&tile.timestamp_us.to_be_bytes());
        for value in [tile.screen_width,tile.screen_height,tile.x,tile.y,tile.width,tile.height]{
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes.push(u8::from(tile.reset));
        bytes.extend_from_slice(&tile.monitor_id.to_be_bytes());
        bytes.extend_from_slice(&(tile.webp.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&tile.webp);
        Ok(bytes)
    }
}

#[tauri::command]
pub(super) fn product_screen_next(state:State<'_,FrameStore>,request_id:String)
    ->Result<Response,String>{
    if cfg!(feature="host-only"){
        return Err("Host-версия не принимает удалённый экран других компьютеров".into());
    }
    Ok(Response::new(state.next(&request_id)?))
}
