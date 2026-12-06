//! Operator product session. Native authorization and socket cancellation
//! remain independent of WebView rendering. No host capture or injection.
use super::{Event, ProductScreenTile, ProductInputEvent, ProductFileWork};
use crate::{consent_control::ConsentControl, identity::tls_desktop::{TrustedMaterial,ProductE2e,InputCommand},link::product_data};
use serde_json::{json,Value};
use std::{net::{Shutdown,TcpStream},sync::{atomic::{AtomicBool,Ordering},mpsc::{self,SyncSender,TrySendError,Receiver,RecvTimeoutError},Mutex,Arc},thread,time::{Duration,Instant}};

pub(super) fn run(trusted:&TrustedMaterial,event:Event,deadline:Instant,
    cancelled:&AtomicBool,stop:&AtomicBool,control:&ConsentControl,
    events:&mpsc::Sender<Value>,origin:Option<&str>,frames:Option<&SyncSender<ProductScreenTile>>,input_events:Option<&Arc<Mutex<Receiver<ProductInputEvent>>>>,file_events:Option<&Arc<Mutex<Receiver<ProductFileWork>>>>){
    let live=|| !cancelled.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) &&
        control.live(&event.request_id,Instant::now());
    let report=|ok:bool,message:&str| { let _=events.send(json!({"type":"product_session","request_id":event.request_id,"ok":ok,"message":message})); };
    let result=(||->Result<(),String>{
        let origin=origin.ok_or("Relay unavailable")?;
        let output=frames.ok_or("Viewer output unavailable")?;
        let commands=input_events.ok_or("Input queue unavailable")?;
        if !live() || Instant::now()>=deadline{return Err("Request expired".into())}
        // Both roles require the same consent and independent Authority.
        let pins=trusted.current_pins(&event.request_id,&event.requester_id,&event.target_id)
            .map_err(|e|format!("Peer pins: {e}"))?;
        let mut authority=trusted.prepare_session_authority(&event.request_id,&event.requester_id,&event.target_id,&pins)
            .map_err(|e|format!("Authority: {e}"))?;
        let admission=control.begin(&event.request_id,Some(deadline)).ok_or("Request withdrawn")?;
        let joined=authority.join().map_err(|e|e.to_string());
        if !admission.finish(joined.is_ok(),authority.paired_until(Instant::now()),Some(deadline)){
            let _=authority.stop();
            return Err(joined.err().unwrap_or_else(||"Authority join rejected".into()));
        }
        let cancel=AtomicBool::new(false);
        let refresh=AtomicBool::new(false);
        let media_socket=Mutex::new(None::<TcpStream>);
        let input_socket=Mutex::new(None::<TcpStream>);
        let file_socket=Mutex::new(None::<TcpStream>);
        let lease_live=|| !cancel.load(Ordering::Acquire) && live() &&
            control.paired_remaining_ms(&event.request_id)>0;
        let result=thread::scope(|scope|->Result<(),String>{
            let mut media=None;
            let mut input=None;
            let mut files=None;
            let outcome=loop {
                if !live(){break Ok(())}
                let paired=authority.paired_until(Instant::now()).is_some();
                if media.is_none() && Instant::now()>=deadline {break Err("Authority pairing timed out".into())}
                if paired && media.is_none(){
                    report(true,"Authority confirmed; establishing E2E");
                    media=Some(scope.spawn(||->Result<(),String>{
                        if !lease_live(){return Ok(())}
                        let wire=product_data::connect(origin,&event.request_id).map_err(|e|format!("Data transport: {e:?}"))?;
                        *media_socket.lock().map_err(|_|"Media cancellation unavailable")?=Some(wire.cancellation_socket().map_err(|e|e.to_string())?);
                        if !lease_live(){return Ok(())}
                        let mut stream=ProductE2e::connect(trusted,&event.request_id,&event.requester_id,&event.target_id,&pins,wire).map_err(|e|format!("E2E media: {e}"))?;
                        if !stream.is_viewer(){let r=crate::macos_capture::send_screen(&mut stream,&lease_live,&refresh);stream.shutdown();return r; }
                        while lease_live(){
                            let frame=stream.receive_tile().map_err(|e|format!("Desktop tile: {e}"))?;
                            if !lease_live(){break}
                            let mut tile=ProductScreenTile{request_id:event.request_id.clone(),sender_id:event.target_id.clone(),viewer_id:event.requester_id.clone(),
                                sequence:frame.sequence,timestamp_us:frame.timestamp_us,monitor_id:frame.monitor_id,
                                screen_width:frame.screen_width,screen_height:frame.screen_height,x:frame.x,y:frame.y,width:frame.width,height:frame.height,reset:frame.reset,jpeg:frame.codec==crate::identity::tls_desktop::TileCodec::Jpeg,webp:frame.webp};
                            loop {
                                if !lease_live(){break}
                                match output.try_send(tile){
                                    Ok(())=>break,
                                    Err(TrySendError::Full(t))=>{tile=t;thread::sleep(Duration::from_millis(8));},
                                    Err(TrySendError::Disconnected(_))=>return Ok(()),
                                }
                            }
                        }
                        stream.shutdown();Ok(())
                    }));
                    if let Some(rx)=file_events{
                        files=Some(scope.spawn(||->Result<(),String>{
                            let result=(||->Result<(),String>{
                                if !lease_live(){return Ok(())}
                                let wire=product_data::connect_files(origin,&event.request_id).map_err(|e|format!("File transport: {e:?}"))?;
                                *file_socket.lock().map_err(|_|"File cancellation unavailable")?=Some(wire.cancellation_socket().map_err(|e|e.to_string())?);
                                if !lease_live(){return Ok(())}
                                let mut stream=ProductE2e::connect_files(trusted,&event.request_id,&event.requester_id,&event.target_id,&pins,wire).map_err(|e|e.to_string())?;
                                let result=crate::product_files::run(&mut stream,&event.request_id,events,rx,&lease_live);
                                stream.shutdown();result
                            })();
                            if let Err(ref detail)=result{if lease_live(){let _=events.send(json!({"type":"file_error","request_id":event.request_id,"detail":detail}));}}
                            result
                        }));
                    }
                    // Windows requires its separate input channel to stay alive.
                    // Remote input stays within the independently authorized channel.
                    input=Some(scope.spawn(||->Result<(),String>{
                        if !lease_live(){return Ok(())}
                        let wire=product_data::connect_input(origin,&event.request_id).map_err(|e|format!("Monitor transport: {e:?}"))?;
                        *input_socket.lock().map_err(|_|"Input cancellation unavailable")?=Some(wire.cancellation_socket().map_err(|e|e.to_string())?);
                        if !lease_live(){return Ok(())}
                        let mut stream=ProductE2e::connect_input(trusted,&event.request_id,&event.requester_id,&event.target_id,&pins,wire).map_err(|e|format!("E2E monitor: {e}"))?;
                        if !stream.is_viewer(){let r=crate::macos_capture::monitor_channel(&mut stream,&lease_live,&refresh);stream.shutdown();return r;}
                        let mut next_query=Instant::now();
                        let mut clipboard=crate::macos_clipboard::Clipboard::new();
                        let mut had_focus=false;
                        let mut next_clip=Instant::now();
                        while lease_live(){
                            if Instant::now()>=next_query {
                                stream.send_input(&InputCommand{seq:0,screen_width:2,screen_height:2,x:0,y:0,kind:10,code:0,flags:0,value:0,monitor_id:0}).map_err(|e|e.to_string())?;
                                let _=stream.receive_monitor_catalog().map_err(|e|e.to_string())?;
                                next_query=Instant::now()+Duration::from_secs(5);
                            }
                            let focused=crate::macos_clipboard::focused(&event.request_id);
                            if focused!=had_focus{clipboard.baseline();had_focus=focused;}
                            if focused && Instant::now()>=next_clip {
                                let changed=clipboard.changed();
                                if !lease_live(){break}
                                if crate::macos_clipboard::focused(&event.request_id){
                                    stream.send_clipboard(changed.as_ref().map(|s|s.as_str())).map_err(|e|e.to_string())?;
                                    let reply=stream.receive_clipboard().map_err(|e|e.to_string())?;
                                    if !lease_live(){break}
                                    if crate::macos_clipboard::focused(&event.request_id){if let Some(text)=reply{clipboard.apply(&text);}}
                                }
                                next_clip=Instant::now()+Duration::from_millis(400);
                            }
                            let received=commands.lock().map_err(|_|"Input queue unavailable")?.recv_timeout(Duration::from_millis(20));
                            let e=match received {Ok(e)=>e,Err(RecvTimeoutError::Timeout)=>continue,Err(RecvTimeoutError::Disconnected)=>break};
                            if !lease_live(){break}
                            if e.request_id!=event.request_id {continue}
                            if e.kind==5 && e.code==0x2f && e.flags&1!=0 && crate::macos_clipboard::focused(&event.request_id){
                                if let Some(text)=clipboard.changed(){
                                    if !lease_live(){break}
                                    stream.send_clipboard(Some(text.as_str())).map_err(|e|e.to_string())?;
                                    let reply=stream.receive_clipboard().map_err(|e|e.to_string())?;
                                    if !lease_live(){break}
                                    if crate::macos_clipboard::focused(&event.request_id){if let Some(value)=reply{clipboard.apply(&value);}}
                                }
                            }
                            stream.send_input(&InputCommand{seq:0,screen_width:e.screen_width,screen_height:e.screen_height,
                                x:e.x,y:e.y,kind:e.kind,code:e.code,flags:e.flags,value:e.value,monitor_id:e.monitor_id}).map_err(|e|e.to_string())?;
                        }
                        stream.shutdown();Ok(())
                    }));
                }else if !paired && media.is_some(){break Err("Authority lease expired".into())}
                if media.as_ref().is_some_and(|w|w.is_finished()) || input.as_ref().is_some_and(|w|w.is_finished()){break Ok(())}
                for _ in 0..20 {if !live(){break}thread::sleep(Duration::from_millis(100));}
                if !live(){break Ok(())}
                let setup=if media.is_some(){None}else{Some(deadline)};
                let Some(admission)=control.begin(&event.request_id,setup) else{break Err("Authority withdrawn".into())};
                let renewed=authority.renew().map_err(|e|e.to_string());
                if !admission.finish(renewed.is_ok(),authority.paired_until(Instant::now()),setup){break Err(renewed.err().unwrap_or_else(||"Authority renewal rejected".into()))}
            };
            cancel.store(true,Ordering::Release);
            for slot in [&media_socket,&input_socket,&file_socket]{
                if let Ok(mut s)=slot.lock(){if let Some(tcp)=s.take(){let _=tcp.shutdown(Shutdown::Both);}}
            }
            if let Some(w)=files{let _=w.join();}
            let mut worker_error=None;
            for worker in [media,input].into_iter().flatten(){
                match worker.join(){Ok(Err(e))=>{worker_error.get_or_insert(e);},Err(_)=>{worker_error.get_or_insert("E2E worker stopped".into());},_=>{}}
            }
            outcome.and_then(|_|worker_error.map_or(Ok(()),Err))
        });
        control.withdraw(&event.request_id);
        let _=authority.stop();
        result
    })();
    report(false,&result.err().unwrap_or_else(||"Session ended".into()));
}
