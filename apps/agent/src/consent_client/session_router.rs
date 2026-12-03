//! Route already authorized local input/file commands to their exact E2E
//! session. No command can be consumed by a worker for a different Host.
//! Native permission and session checks remain in ConsentControl.
use super::{ProductFileWork,ProductInputEvent};
use crate::consent_control::ConsentControl;
use serde_json::{json,Value};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool,Ordering},
        mpsc::{self,Receiver,RecvTimeoutError,SyncSender,TrySendError},
        Arc,Mutex,
    },
    time::Duration,
};

const INPUT_ROUTE_CAPACITY:usize=256;
const FILE_ROUTE_CAPACITY:usize=64;
const MAX_ROUTES:usize=5;

#[derive(Default)]
pub(super) struct Routes {
    inputs:Mutex<HashMap<String,SyncSender<ProductInputEvent>>>,
    files:Mutex<HashMap<String,SyncSender<ProductFileWork>>>,
}

impl Routes {
    pub(super) fn register(&self,request:&str)
        ->Option<(Arc<Mutex<Receiver<ProductInputEvent>>>,
                   Arc<Mutex<Receiver<ProductFileWork>>>)> {
        let mut inputs=self.inputs.lock().ok()?;
        let mut files=self.files.lock().ok()?;
        if inputs.contains_key(request) || files.contains_key(request) ||
            inputs.len()>=MAX_ROUTES || files.len()>=MAX_ROUTES{return None}
        let (input_tx,input_rx)=mpsc::sync_channel(INPUT_ROUTE_CAPACITY);
        let (file_tx,file_rx)=mpsc::sync_channel(FILE_ROUTE_CAPACITY);
        inputs.insert(request.to_owned(),input_tx);
        files.insert(request.to_owned(),file_tx);
        Some((Arc::new(Mutex::new(input_rx)),Arc::new(Mutex::new(file_rx))))
    }

    pub(super) fn unregister(&self,request:&str) {
        if let Ok(mut routes)=self.inputs.lock(){routes.remove(request);}
        if let Ok(mut routes)=self.files.lock(){routes.remove(request);}
    }

    pub(super) fn input_loop(
        &self,received:&Arc<Mutex<Receiver<ProductInputEvent>>>,
        shutdown:&AtomicBool,stop:&AtomicBool,control:&ConsentControl,
        events:&mpsc::Sender<Value>,
    ){
        while !shutdown.load(Ordering::Acquire) &&
            !stop.load(Ordering::Acquire) && !control.stopped(){
            let item=match received.lock(){
                Ok(rx)=>rx.recv_timeout(Duration::from_millis(100)),
                Err(_)=>return,
            };
            let command=match item{
                Ok(command)=>command,
                Err(RecvTimeoutError::Timeout)=>continue,
                Err(RecvTimeoutError::Disconnected)=>return,
            };
            let request=command.request_id.clone();
            let sender=self.inputs.lock().ok()
                .and_then(|routes|routes.get(&request).cloned());
            if let Some(sender)=sender {
                match sender.try_send(command) {
                    Ok(())=>{},
                    // Pointer moves are lossy by nature; state changes such
                    // as key/button down/up are not. Revoke on saturation.
                    Err(TrySendError::Full(command))=>{
                        if command.kind!=1 {
                            control.withdraw(&request);
                            let _=events.send(json!({"type":"input_status",
                                "request_id":request,"ok":false,
                                "message":"Переполнена очередь ввода отдельного сеанса"}));
                        }
                    },
                    Err(TrySendError::Disconnected(_))=>self.unregister(&request),
                }
            }
        }
    }

    pub(super) fn file_loop(
        &self,received:&Arc<Mutex<Receiver<ProductFileWork>>>,
        shutdown:&AtomicBool,stop:&AtomicBool,control:&ConsentControl,
        events:&mpsc::Sender<Value>,
    ){
        while !shutdown.load(Ordering::Acquire) &&
            !stop.load(Ordering::Acquire) && !control.stopped(){
            let item=match received.lock(){
                Ok(rx)=>rx.recv_timeout(Duration::from_millis(100)),
                Err(_)=>return,
            };
            let work=match item {
                Ok(work)=>work,
                Err(RecvTimeoutError::Timeout)=>continue,
                Err(RecvTimeoutError::Disconnected)=>return,
            };
            let request=match &work {
                ProductFileWork::Send{request_id,..} |
                ProductFileWork::ManagerRequest{request_id,..} |
                ProductFileWork::ManagerUpload{request_id,..} |
                ProductFileWork::ManagerDownload{request_id,..} |
                ProductFileWork::Decision{request_id,..} |
                ProductFileWork::Cancel{request_id,..}=>request_id.clone(),
            };
            let sender=self.files.lock().ok()
                .and_then(|routes|routes.get(&request).cloned());
            if let Some(sender)=sender {
                match sender.try_send(work) {
                    Ok(())=>{},
                    Err(TrySendError::Full(_))=>{
                        control.withdraw(&request);
                        let _=events.send(json!({"type":"file_error",
                            "request_id":request,
                            "detail":"Переполнена очередь файлов отдельного сеанса"}));
                    },
                    Err(TrySendError::Disconnected(_))=>self.unregister(&request),
                }
            }
        }
    }
}

pub(super) struct Shutdown(pub(super) Arc<AtomicBool>);
impl Drop for Shutdown {
    fn drop(&mut self){self.0.store(true,Ordering::Release);}
}
