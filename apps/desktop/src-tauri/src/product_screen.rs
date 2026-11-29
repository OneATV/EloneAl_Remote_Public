//! Bounded, lossless desktop-tile handoff from the verified E2E owner to UI.
//! Never discard a tile silently: a dropped rectangle permanently corrupts
//! the reconstructed desktop. The producer waits for the consumer instead.
//! The server and the Vue event bus only see metadata/wakeup notifications.
use eloneal_agent::ProductScreenTile;
use std::{collections::VecDeque,sync::{Condvar,Mutex}};
use tauri::{ipc::Response,AppHandle,Emitter,State};

const MAX_TILE:usize=1024*1024;
const MAX_QUEUE:usize=256;
const MAX_QUEUED_BYTES:usize=64*1024*1024;

#[derive(Default)]
struct Queue {
    tiles:VecDeque<ProductScreenTile>,
    bytes:usize,
    request:Option<String>,
    closed:bool,
}

#[derive(Default)]
pub(super) struct FrameStore {
    state:Mutex<Queue>,
    ready:Condvar,
}

impl FrameStore{
    pub(super) fn open(&self){
        if let Ok(mut q)=self.state.lock(){
            q.tiles.clear();
            q.bytes=0;
            q.request=None;
            q.closed=false;
            self.ready.notify_all();
        }
    }
    pub(super) fn publish(&self,app:&AppHandle,tile:ProductScreenTile){
        let bytes=tile.webp.len();
        if bytes==0 || bytes>MAX_TILE{return;}
        let Ok(mut q)=self.state.lock() else{return};
        loop {
            if q.closed {return;}
            if let Some(id)=q.request.as_deref(){
                if id!=tile.request_id {return;}
            }
            if q.tiles.len()<MAX_QUEUE && q.bytes+bytes<=MAX_QUEUED_BYTES {break;}
            // Backpressure, not lossy latest-frame replacement. A stop or
            // end action closes/clears this queue and wakes the producer.
            let Ok(next)=self.ready.wait(q) else{return};
            q=next;
        }
        if q.request.is_none(){q.request=Some(tile.request_id.clone());}
        q.bytes+=bytes;
        q.tiles.push_back(tile);
        drop(q);
        let _=app.emit("er-screen",());
    }
    pub(super) fn clear(&self,request:Option<&str>){
        if let Ok(mut q)=self.state.lock(){
            if request.is_none() || q.request.as_deref()==request {
                q.tiles.clear();
                q.bytes=0;
                q.request=None;
                self.ready.notify_all();
            }
        }
    }
    pub(super) fn close(&self){
        if let Ok(mut q)=self.state.lock(){
            q.tiles.clear();
            q.bytes=0;
            q.request=None;
            q.closed=true;
            self.ready.notify_all();
        }
    }
    fn next(&self,request:&str)->Result<Vec<u8>,String>{
        if request.len()!=64 ||
            !request.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err("Invalid remote session".into());
        }
        let mut q=self.state.lock().map_err(|_|"Desktop queue unavailable")?;
        if q.request.as_deref()!=Some(request) {return Ok(Vec::new())}
        let Some(tile)=q.tiles.pop_front() else{return Ok(Vec::new())};
        q.bytes=q.bytes.saturating_sub(tile.webp.len());
        self.ready.notify_one();
        drop(q);
        // Compact binary IPC; 39-byte ERS3 header is identical to the E2E
        // tile framing (no JSON/base64 copies of image data).
        let mut bytes=Vec::with_capacity(39+tile.webp.len());
        bytes.extend_from_slice(b"ERS3");
        bytes.extend_from_slice(&tile.sequence.to_be_bytes());
        bytes.extend_from_slice(&tile.timestamp_us.to_be_bytes());
        for value in [tile.screen_width,tile.screen_height,tile.x,tile.y,tile.width,tile.height] {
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
    Ok(Response::new(state.next(&request_id)?))
}
