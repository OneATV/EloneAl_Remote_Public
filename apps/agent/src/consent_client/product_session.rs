//! The product session owner: independent Authority renewal and one
//! long-lived mutually authenticated E2E stream. Neither acceptance nor
//! a Relay data ticket alone grants media. Only the host captures, only
//! the viewer receives. On revocation the TCP stream is shut down.
use super::{Event, ProductScreenTile,ProductInputEvent,ProductFileWork};
use crate::{
    consent_control::ConsentControl,
    identity::{self, tls_desktop::{ProductE2e,TrustedMaterial,InputCommand,InputMessage}},
    product_input::Injector,
    product_clipboard::ClipboardSync,
    product_files,
    link::product_data,
    product_media::CaptureUpdates,
    product_monitors::{self,MonitorDetails},
};
use serde_json::{json,Value};
use std::{
    net::{Shutdown,TcpStream},
    sync::{
        atomic::{AtomicBool,Ordering},
        mpsc::{self,SyncSender,TrySendError,Receiver,RecvTimeoutError},
        Arc,Mutex,
    },
    thread,
    time::{Duration,Instant},
};

const AUTHORITY_RENEW:Duration=Duration::from_secs(2);
const CAPTURE_WAIT:Duration=Duration::from_millis(8);
const CLIPBOARD_TICK:Duration=Duration::from_millis(400);

fn paired_live(expiry:&Mutex<Option<Instant>>)->bool{
    expiry.lock().is_ok_and(|current|current.is_some_and(|t|Instant::now()<t))
}
fn abort_socket(slot:&Mutex<Option<TcpStream>>){
    if let Ok(mut socket)=slot.lock(){
        if let Some(tcp)=socket.take(){let _=tcp.shutdown(Shutdown::Both);}
    }
}

#[allow(clippy::too_many_arguments)]
fn media_worker(
    trusted:&TrustedMaterial,
    event:&Event,
    pins:&identity::tls_pins::PeerPins,
    origin:&str,
    cancelled:&AtomicBool,
    stop:&AtomicBool,
    control:&ConsentControl,
    expiry:&Mutex<Option<Instant>>,
    shutdown:&Mutex<Option<TcpStream>>,
    frames:Option<&SyncSender<ProductScreenTile>>,
    geometry:&Mutex<Option<(u16,u16)>>,
    monitor:&Mutex<MonitorDetails>,
)->Result<(),String>{
    let live=|| !cancelled.load(Ordering::Acquire) &&
        !stop.load(Ordering::Acquire) &&
        control.live(&event.request_id,Instant::now()) &&
        paired_live(expiry);
    if !live(){return Err("no live product session grant".into())}
    let wire=product_data::connect(origin,&event.request_id)
        .map_err(|_|"product data authentication failed")?;
    *shutdown.lock().map_err(|_|"media cancellation unavailable")?=
        Some(wire.cancellation_socket().map_err(|_|"media shutdown handle unavailable")?);
    if !live(){return Err("product session cancelled before E2E".into())}
    let mut stream=ProductE2e::connect(
        trusted,&event.request_id,&event.requester_id,&event.target_id,pins,wire)
        .map_err(|_|"mutual E2E TLS or request binding failed")?;
    if !live(){stream.shutdown();return Err("product E2E session withdrawn".into())}
    if stream.is_viewer(){
        loop {
            if !live(){break;}
            let frame=stream.receive_tile().map_err(|_|"E2E desktop tile receive failed")?;
            if !live(){break;}
            if let Some(output)=frames {
                let rendered=ProductScreenTile{
                    request_id:event.request_id.clone(),
                    sender_id:event.target_id.clone(),
                    viewer_id:event.requester_id.clone(),
                    sequence:frame.sequence,timestamp_us:frame.timestamp_us,
                    monitor_id:frame.monitor_id,
                    screen_width:frame.screen_width,screen_height:frame.screen_height,
                    x:frame.x,y:frame.y,width:frame.width,height:frame.height,
                    reset:frame.reset,webp:frame.webp,
                };
                // Unlike H.264 preview frames, a delta cannot be discarded:
                // later tiles would leave permanent holes in the desktop.
                let mut pending=rendered;
                loop {
                    if !live(){break}
                    match output.try_send(pending) {
                        Ok(())=>break,
                        Err(TrySendError::Full(tile))=>{
                            pending=tile;
                            thread::sleep(CAPTURE_WAIT);
                        },
                        Err(TrySendError::Disconnected(_))=>return Ok(()),
                    }
                }
            }
        }
    }else{
        let initial=monitor.lock().map_err(|_|"Monitor state unavailable")?.clone();
        let mut capture=CaptureUpdates::new(30,&initial)
            .map_err(|_|"Windows DXGI/WebP desktop capture unavailable")?;
        loop {
            if !live(){break;}
            let requested=monitor.lock().map_err(|_|"Monitor state unavailable")?.clone();
            if capture.needs_monitor_update(&requested){
                if let Ok(mut size)=geometry.lock(){*size=None;}
                capture.select_monitor(&requested)
                    .map_err(|_|"Selected Windows monitor capture unavailable")?;
            }
            match capture.next().map_err(|_|"DXGI/WebP tile capture failed")? {
                Some(tile)=>{
                    if !live(){break;}
                    if let Ok(mut size)=geometry.lock(){*size=Some((tile.screen_width,tile.screen_height));}
                    stream.send_tile(&tile).map_err(|_|"E2E WebP tile send failed")?;
                },
                None=>thread::sleep(CAPTURE_WAIT),
            }
        }
    }
    stream.shutdown();
    Ok(())
}

// Independent E2E input transport. The Relay does not see coordinates or
// keyboard codes; only the verified viewer writes and the verified host injects.
#[allow(clippy::too_many_arguments)]
fn input_worker(
    trusted:&TrustedMaterial,
    event:&Event,
    pins:&identity::tls_pins::PeerPins,
    origin:&str,
    cancelled:&AtomicBool,
    stop:&AtomicBool,
    control:&ConsentControl,
    expiry:&Mutex<Option<Instant>>,
    shutdown:&Mutex<Option<TcpStream>>,
    geometry:&Mutex<Option<(u16,u16)>>,
    monitor:&Mutex<MonitorDetails>,
    events:&mpsc::Sender<Value>,
    input_events:Option<&Arc<Mutex<Receiver<ProductInputEvent>>>>,
)->Result<(),String>{
    let live=|| !cancelled.load(Ordering::Acquire) &&
        !stop.load(Ordering::Acquire) &&
        control.live(&event.request_id,Instant::now()) &&
        paired_live(expiry);
    if !live(){return Ok(())}
    let wire=product_data::connect_input(origin,&event.request_id)
        .map_err(|_|"input transport authentication failed")?;
    *shutdown.lock().map_err(|_|"input cancellation unavailable")?=
        Some(wire.cancellation_socket().map_err(|_|"input shutdown handle unavailable")?);
    if !live(){return Ok(())}
    let mut stream=ProductE2e::connect_input(
        trusted,&event.request_id,&event.requester_id,&event.target_id,pins,wire)
        .map_err(|_|"mutual E2E input channel unavailable")?;
    if !live(){stream.shutdown();return Ok(())}
    if stream.is_viewer(){
        let Some(rx)=input_events else{stream.shutdown();return Ok(())};
        let session_request=&event.request_id;
        // The host supplies its own active monitor list after authenticated
        // E2E establishment; the operator's local displays are irrelevant.
        let initial=InputCommand{seq:0,screen_width:2,screen_height:2,
            x:0,y:0,kind:10,code:0,flags:0,value:0,monitor_id:0};
        stream.send_input(&initial).map_err(|_|"E2E monitor request failed")?;
        let catalog=stream.receive_monitor_catalog()
            .map_err(|_|"E2E monitor list unavailable")?;
        let _=events.send(json!({"type":"product_monitors",
            "request_id":event.request_id,"catalog":catalog}));
        let mut clipboard=ClipboardSync::new();
        let mut next_clipboard=Instant::now()+CLIPBOARD_TICK;
        loop{
            if !live(){break}
            if clipboard.is_some() && Instant::now()>=next_clipboard {
                let changed=clipboard.as_mut().and_then(ClipboardSync::take_local_change);
                // Poll and change uploads receive one ordered E2E response.
                // Both operations use the existing independent input channel.
                stream.send_clipboard(changed.as_deref())
                    .map_err(|_|"E2E clipboard request failed")?;
                let reply=stream.receive_clipboard()
                    .map_err(|_|"E2E clipboard reply failed")?;
                if !live(){break}
                if let (Some(sync),Some(text))=(clipboard.as_mut(),reply.as_deref()){
                    sync.apply_remote(text);
                }
                next_clipboard=Instant::now()+CLIPBOARD_TICK;
            }
            let result=rx.lock().map_err(|_|"input queue unavailable")?
                .recv_timeout(Duration::from_millis(25));
            let event=match result{
                Ok(e)=>e,
                Err(RecvTimeoutError::Timeout)=>continue,
                Err(RecvTimeoutError::Disconnected)=>break,
            };
            if !live(){break}
            if event.request_id.as_str()!=session_request.as_str(){continue}
            if event.screen_width<2 || event.screen_height<2{continue}
            if event.kind==9 || event.kind==10 {
                let cmd=InputCommand{seq:0,screen_width:2,screen_height:2,x:0,y:0,
                    kind:event.kind,code:event.code,flags:0,value:0,monitor_id:0};
                stream.send_input(&cmd).map_err(|_|"E2E display selection failed")?;
                let catalog=stream.receive_monitor_catalog()
                    .map_err(|_|"E2E display selection reply unavailable")?;
                if !live(){break}
                let _=events.send(json!({"type":"product_monitors",
                    "request_id":event.request_id,"catalog":catalog}));
                continue
            }
            if event.monitor_id==0{continue}
            // A paste can follow a local copy before the next 400ms poll.
            // Flush changed text first so remote Ctrl+V sees the right value.
            if event.kind==5 && event.code==0x2f && event.flags&1==1 {
                if let Some(text)=clipboard.as_mut().and_then(ClipboardSync::take_local_change) {
                    stream.send_clipboard(Some(&text))
                        .map_err(|_|"E2E clipboard paste synchronization failed")?;
                    let reply=stream.receive_clipboard()
                        .map_err(|_|"E2E clipboard paste confirmation failed")?;
                    if !live(){break}
                    if let (Some(sync),Some(value))=(clipboard.as_mut(),reply.as_deref()){
                        sync.apply_remote(value);
                    }
                }
            }
            let c=InputCommand{
                seq:0,screen_width:event.screen_width,screen_height:event.screen_height,
                x:event.x,y:event.y,kind:event.kind,code:event.code,
                flags:event.flags,value:event.value,monitor_id:event.monitor_id,
            };
            stream.send_input(&c).map_err(|_|"E2E input send failed")?;
        }
    } else {
        let mut injector=Injector::default();
        let mut clipboard=ClipboardSync::new();
        loop {
            if !live(){break}
            let message=stream.receive_input().map_err(|_|"E2E input receive failed")?;
            if !live(){break}
            match message{
                InputMessage::Remote(c)=>{
                    match c.kind{
                        9=>{
                            // The selected DISPLAY number must exist on THIS
                            // host, not in a list supplied by the operator.
                            if let Ok(chosen)=product_monitors::resolve(c.code){
                                injector.release_all();
                                *monitor.lock().map_err(|_|"Monitor state unavailable")?=chosen;
                                if let Ok(mut size)=geometry.lock(){*size=None;}
                            }
                            let id=monitor.lock().map_err(|_|"Monitor state unavailable")?.id;
                            stream.send_monitor_catalog(&product_monitors::catalog(id)?)
                                .map_err(|_|"E2E monitor response failed")?;
                        },
                        10=>{
                            let id=monitor.lock().map_err(|_|"Monitor state unavailable")?.id;
                            // Refresh the physical bounds too (display layout
                            // can change while the user remains connected).
                            let catalog=product_monitors::catalog(id)?;
                            if let Some(current)=catalog.screens.iter()
                                .find(|entry|entry.id==catalog.selected){
                                *monitor.lock().map_err(|_|"Monitor state unavailable")?=
                                    current.clone();
                            }
                            stream.send_monitor_catalog(&catalog)
                                .map_err(|_|"E2E monitor list failed")?;
                        },
                        6=>injector.release_all(),
                        _=>{
                            let selected=monitor.lock().map_err(|_|"Monitor state unavailable")?
                                .clone();
                            let geometry_ok=geometry.lock().ok().and_then(|g|*g)
                                ==Some((c.screen_width,c.screen_height));
                            if !geometry_ok || c.monitor_id!=selected.id {continue}
                            injector.apply(&c,&selected)?;
                        },
                    }
                },
                InputMessage::Monitors(_)=>return Err("Unexpected monitor catalog from viewer".into()),
                InputMessage::Clipboard(text)=>{
                    if let Some(ref value)=text{
                        if let Some(sync)=clipboard.as_mut(){sync.apply_remote(value);}
                    }
                    let changed=if text.is_none(){
                        clipboard.as_mut().and_then(ClipboardSync::take_local_change)
                    }else{None};
                    if !live(){break}
                    stream.send_clipboard(changed.as_deref())
                        .map_err(|_|"E2E clipboard reply failed")?;
                },
            }
        }
        // Drop releases any synthetic held keys/buttons on disconnect.
    }
    stream.shutdown();
    Ok(())
}

// A third E2E TLS stream keeps file backpressure away from the screen and
// mouse. The same local consent and independent Authority lease gate it.
#[allow(clippy::too_many_arguments)]
fn file_worker(
    trusted:&TrustedMaterial,
    event:&Event,
    pins:&identity::tls_pins::PeerPins,
    origin:&str,
    cancelled:&AtomicBool,
    stop:&AtomicBool,
    control:&ConsentControl,
    expiry:&Mutex<Option<Instant>>,
    shutdown:&Mutex<Option<TcpStream>>,
    events:&mpsc::Sender<Value>,
    rx:&Arc<Mutex<Receiver<ProductFileWork>>>,
)->Result<(),String>{
    let live=|| !cancelled.load(Ordering::Acquire) &&
        !stop.load(Ordering::Acquire) &&
        control.live(&event.request_id,Instant::now()) &&
        paired_live(expiry);
    if !live(){return Ok(())}
    let wire=product_data::connect_files(origin,&event.request_id)
        .map_err(|_|"file transport authentication failed")?;
    *shutdown.lock().map_err(|_|"file cancellation unavailable")?=
        Some(wire.cancellation_socket().map_err(|_|"file shutdown socket unavailable")?);
    if !live(){return Ok(())}
    let mut stream=ProductE2e::connect_files(
        trusted,&event.request_id,&event.requester_id,&event.target_id,pins,wire)
        .map_err(|_|"mutual E2E file channel unavailable")?;
    if !live(){stream.shutdown();return Ok(())}
    let outcome=product_files::run(&mut stream,&event.request_id,events,rx,live);
    stream.shutdown();
    outcome
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run(
    trusted:&TrustedMaterial,event:Event,setup_deadline:Instant,
    cancelled:&AtomicBool,stop:&AtomicBool,control:&ConsentControl,
    events:&mpsc::Sender<Value>,origin:Option<&str>,
    frames:Option<&SyncSender<ProductScreenTile>>,
    input_events:Option<&Arc<Mutex<Receiver<ProductInputEvent>>>>,
    file_events:Option<&Arc<Mutex<Receiver<ProductFileWork>>>>,
){
    let live=|| !cancelled.load(Ordering::Acquire) &&
        !stop.load(Ordering::Acquire) &&
        control.live(&event.request_id,Instant::now());
    let report=|ok:bool,message:&str|{
        if live(){
            let _=events.send(json!({
                "type":"product_session","request_id":event.request_id,
                "ok":ok,"message":message
            }));
        }
    };
    let Some(origin)=origin else{report(false,"product server unavailable");return;};
    if !live() || Instant::now()>=setup_deadline{return;}
    let pins=match trusted.current_pins(
        &event.request_id,&event.requester_id,&event.target_id){
        Ok(pins)=>pins,
        Err(_)=>{report(false,"peer identity verification failed");return;}
    };
    if !live() || Instant::now()>=setup_deadline{return;}
    let mut authority=match trusted.prepare_session_authority(
        &event.request_id,&event.requester_id,&event.target_id,&pins){
        Ok(a)=>a,
        Err(_)=>{report(false,"independent Authority unavailable");return;}
    };
    if !live() || Instant::now()>=setup_deadline{return;}
    let Some(admission)=control.begin(&event.request_id,Some(setup_deadline))
        else{return;};
    let joined=authority.join().is_ok();
    if !admission.finish(joined,authority.paired_until(Instant::now()),Some(setup_deadline)){
        report(false,"session authorization denied");
        let _=authority.stop();
        return;
    }
    let expiry=Arc::new(Mutex::new(None::<Instant>));
    let shutdown=Arc::new(Mutex::new(None::<TcpStream>));
    let input_shutdown=Arc::new(Mutex::new(None::<TcpStream>));
    let files_shutdown=Arc::new(Mutex::new(None::<TcpStream>));
    let geometry=Arc::new(Mutex::new(None::<(u16,u16)>));
    let initial_monitor=match product_monitors::primary(){
        Ok(m)=>m,
        Err(reason)=>{report(false,&reason);let _=authority.stop();return;},
    };
    let selected_monitor=Arc::new(Mutex::new(initial_monitor));
    let cancel_media=AtomicBool::new(false);
    thread::scope(|scope|{
        let mut started=false;
        let mut worker:Option<thread::ScopedJoinHandle<'_,Result<(),String>>>=None;
        let mut input_handle:Option<thread::ScopedJoinHandle<'_,Result<(),String>>>=None;
        let mut file_handle:Option<thread::ScopedJoinHandle<'_,Result<(),String>>>=None;
        loop{
            if !live() || (!started && Instant::now()>=setup_deadline){break;}
            let now=Instant::now();
            if let Some(until)=authority.paired_until(now) {
                if let Ok(mut expiry)=expiry.lock(){*expiry=Some(until);}else{break}
                if !started {
                    started=true;
                    report(true,"E2E session authorized; connecting desktop updates");
                    let expiry_ref=&*expiry;
                    let shutdown_ref=&*shutdown;
                    let geometry_ref=&*geometry;
                    let monitor_ref=&*selected_monitor;
                    worker=Some(scope.spawn(||{
                        media_worker(trusted,&event,&pins,origin,&cancel_media,stop,
                            control,expiry_ref,shutdown_ref,frames,geometry_ref,monitor_ref)
                    }));
                    let input_shutdown_ref=&*input_shutdown;
                    input_handle=Some(scope.spawn(||{
                        input_worker(trusted,&event,&pins,origin,&cancel_media,stop,
                            control,expiry_ref,input_shutdown_ref,geometry_ref,monitor_ref,
                            events,input_events)
                    }));
                    let files_shutdown_ref=&*files_shutdown;
                    if let Some(file_rx)=file_events{
                        file_handle=Some(scope.spawn(||{
                            file_worker(trusted,&event,&pins,origin,&cancel_media,stop,
                                control,expiry_ref,files_shutdown_ref,events,file_rx)
                        }));
                    }
                }
            } else if started {
                report(false,"Authority lease expired or was revoked");
                break;
            }
            if worker.as_ref().is_some_and(|w|w.is_finished()){break;}
            for _ in 0..(AUTHORITY_RENEW.as_millis()/100) {
                if !live(){break}
                thread::sleep(Duration::from_millis(100));
            }
            if !live() || (!started && Instant::now()>=setup_deadline){break;}
            let setup=if started{None}else{Some(setup_deadline)};
            let Some(admission)=control.begin(&event.request_id,setup) else{break};
            let renewed=authority.renew().is_ok();
            if !admission.finish(renewed,authority.paired_until(Instant::now()),setup){
                report(false,"Authority renewal rejected");
                break;
            }
        }
        cancel_media.store(true,Ordering::Release);
        if let Ok(mut grant)=expiry.lock(){*grant=None;}
        abort_socket(&shutdown);
        abort_socket(&input_shutdown);
        abort_socket(&files_shutdown);
        if let Some(join)=file_handle{
            if let Ok(Err(reason))=join.join(){
                let _=events.send(json!({"type":"file_error",
                    "request_id":event.request_id,"detail":reason}));
            }
        }
        if let Some(join)=input_handle{
            if let Ok(Err(reason))=join.join(){
                let _=events.send(json!({"type":"input_status",
                    "request_id":event.request_id,"ok":false,"message":reason}));
            }
        }
        if let Some(join)=worker{
            match join.join(){
                Ok(Err(reason))=>report(false,&reason),
                Err(_)=>report(false,"desktop update worker stopped unexpectedly"),
                Ok(Ok(()))=>{},
            }
        }
    });
    control.withdraw(&event.request_id);
    let _=authority.stop();
    let _=events.send(json!({
        "type":"product_session","request_id":event.request_id,
        "ok":false,"message":"session ended"
    }));
}
