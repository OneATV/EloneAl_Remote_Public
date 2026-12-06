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
    product_media::{CaptureUpdates,expected_capture_dimensions},
    product_monitors::{self,MonitorCatalog,MonitorDetails},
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
const LOCK_STATUS_TICK:Duration=Duration::from_secs(5);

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
    refresh_requested:&AtomicBool,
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
                    reset:frame.reset,jpeg:frame.codec==crate::identity::tls_desktop::TileCodec::Jpeg,webp:frame.webp,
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
        // A Windows lock/unlock or display-mode transition can invalidate the
        // DXGI duplication. Restore only the screen source, keeping this
        // already authorized E2E stream and its monotonically ordered tiles.
        let mut capture:Option<CaptureUpdates>=None;
        const CAPTURE_RETRY:Duration=Duration::from_millis(500);
        loop {
            if !live(){break;}
            let requested=monitor.lock().map_err(|_|"Monitor state unavailable")?.clone();
            if refresh_requested.swap(false,Ordering::AcqRel){
                // The authenticated viewer lost tile synchronization while
                // Windows switched desktops. Only reset the capture source;
                // keep the E2E socket, consent grant and tile sequence intact.
                if let Some(desktop)=capture.as_mut(){desktop.suspend();}
                if let Ok(mut size)=geometry.lock(){*size=None;}
            }
            if crate::secure_input::winlogon_active(){
                // Only an installed, explicitly opted-in Host can provide
                // frames from the protected Winlogon desktop. The service
                // never touches Relay, E2E keys or the Authority grant.
                // This entire worker is already guarded by live() above.
                if capture.is_none(){
                    capture=Some(CaptureUpdates::new_secure(&requested));
                }
                let desktop=capture.as_mut().ok_or("Protected capture unavailable")?;
                match crate::secure_input::snapshot(&requested){
                    Some(frame)=>{
                        if desktop.secure_frame(&requested,frame.width,frame.height,
                            &frame.pixels).is_err(){
                            if let Ok(mut size)=geometry.lock(){*size=None;}
                            thread::sleep(CAPTURE_RETRY);
                            continue
                        }
                        loop{
                            if !live(){break}
                            match desktop.next(){
                                Ok(Some(tile))=>{
                                    if let Ok(mut size)=geometry.lock(){
                                        *size=Some((tile.screen_width,tile.screen_height));
                                    }
                                    stream.send_tile(&tile)
                                        .map_err(|_|"E2E Winlogon tile send failed")?;
                                },
                                Ok(None)=>break,
                                Err(_)=>return Err("Protected WebP frame encoding failed".into()),
                            }
                        }
                    },
                    None=>{
                        if let Ok(mut size)=geometry.lock(){*size=None;}
                    },
                }
                thread::sleep(Duration::from_millis(250));
                continue
            }
            if capture.is_none(){
                match CaptureUpdates::new(30,&requested){
                    Ok(ready)=>capture=Some(ready),
                    Err(crate::product_media::MediaError::Capture)=>{
                        if let Ok(mut size)=geometry.lock(){*size=None;}
                        thread::sleep(CAPTURE_RETRY);
                        continue;
                    },
                    Err(_)=>return Err("Windows DXGI/WebP desktop capture unavailable".into()),
                }
            }
            let desktop=capture.as_mut().ok_or("Windows desktop capture unavailable")?;
            if desktop.needs_monitor_update(&requested) || desktop.suspended(){
                if let Ok(mut size)=geometry.lock(){*size=None;}
                match desktop.select_monitor(&requested){
                    Ok(())=>{},
                    Err(crate::product_media::MediaError::Capture)=>{
                        thread::sleep(CAPTURE_RETRY);
                        continue;
                    },
                    Err(_)=>return Err("Selected Windows monitor capture unavailable".into()),
                }
            }
            match desktop.next(){
                Ok(Some(tile))=>{
                    if !live(){break;}
                    if let Ok(mut size)=geometry.lock(){*size=Some((tile.screen_width,tile.screen_height));}
                    stream.send_tile(&tile).map_err(|_|"E2E WebP tile send failed")?;
                },
                Ok(None)=>thread::sleep(CAPTURE_WAIT),
                Err(crate::product_media::MediaError::Capture)=>{
                    // No stale geometry while ordinary DXGI capture fails.
                    // Protected Winlogon capture is a separate installed path.
                    if let Ok(mut size)=geometry.lock(){*size=None;}
                    desktop.suspend();
                    thread::sleep(CAPTURE_RETRY);
                },
                Err(_)=>return Err("DXGI/WebP tile capture failed".into()),
            }
        }
    }
    stream.shutdown();
    Ok(())
}

// A lock/unlock transition can briefly make monitor enumeration unavailable.
// The E2E control channel must still answer periodic screen-status queries,
// otherwise one transient Windows error permanently strands the operator
// watching a healthy video stream without any input channel.
fn resilient_catalog(selected:&MonitorDetails,
    last:&mut Option<MonitorCatalog>,input_status:Option<&str>)->MonitorCatalog{
    if let Ok(mut catalog)=product_monitors::catalog(selected.id){
        catalog.input_status=input_status.map(str::to_owned);
        *last=Some(catalog.clone());
        return catalog
    }
    let mut catalog=last.clone().unwrap_or_else(||MonitorCatalog{
        selected:selected.id,
        screens:vec![selected.clone()],
        session_locked:None,
        secure_desktop:None,
        secure_desktop_status:None,
        secure_capture_status:None,
        input_status:None,
    });
    catalog.selected=selected.id;
    if !catalog.screens.iter().any(|screen|screen.id==selected.id){
        catalog.screens.push(selected.clone());
    }
    let (broker,frame)=crate::secure_input::diagnostics();
    catalog.session_locked=crate::session_lock::is_locked();
    catalog.secure_desktop=Some(crate::secure_input::winlogon_active());
    catalog.secure_desktop_status=Some(broker.to_owned());
    catalog.secure_capture_status=Some(frame.to_owned());
    catalog.input_status=input_status.map(str::to_owned);
    catalog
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
    refresh_requested:&AtomicBool,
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
        let mut had_focus=false;
        let mut next_clipboard=Instant::now()+CLIPBOARD_TICK;
        let mut next_lock_status=Instant::now()+LOCK_STATUS_TICK;
        loop{
            if !live(){break}
            // The operator's Windows clipboard belongs to the foreground
            // session only. A window switch must never auto-copy one Host's
            // text into another Host's clipboard via background polling.
            let focused=crate::product_clipboard::session_focused(session_request);
            if focused!=had_focus {
                if let Some(sync)=clipboard.as_mut(){sync.refresh_baseline();}
                had_focus=focused;
            }
            if Instant::now()>=next_lock_status {
                // Use the existing E2E monitor channel, not a new public API
                // or a server-readable lock-state report.
                let query=InputCommand{seq:0,screen_width:2,screen_height:2,
                    x:0,y:0,kind:10,code:0,flags:0,value:0,monitor_id:0};
                stream.send_input(&query)
                    .map_err(|_|"E2E screen status request failed")?;
                let catalog=stream.receive_monitor_catalog()
                    .map_err(|_|"E2E screen status response failed")?;
                if !live(){break}
                let _=events.send(json!({"type":"product_monitors",
                    "request_id":event.request_id,"catalog":catalog}));
                next_lock_status=Instant::now()+LOCK_STATUS_TICK;
            }
            if focused && clipboard.is_some() && Instant::now()>=next_clipboard {
                let changed=clipboard.as_mut().and_then(ClipboardSync::take_local_change);
                // Poll and change uploads receive one ordered E2E response.
                // Both operations use the existing independent input channel.
                stream.send_clipboard(changed.as_deref())
                    .map_err(|_|"E2E clipboard request failed")?;
                let reply=stream.receive_clipboard()
                    .map_err(|_|"E2E clipboard reply failed")?;
                if !live(){break}
                if crate::product_clipboard::session_focused(session_request){
                    if let (Some(sync),Some(text))=(clipboard.as_mut(),reply.as_deref()){
                        sync.apply_remote(text);
                    }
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
            if crate::product_clipboard::session_focused(session_request) &&
                event.kind==5 && event.code==0x2f && event.flags&1==1 {
                if let Some(text)=clipboard.as_mut().and_then(ClipboardSync::take_local_change) {
                    stream.send_clipboard(Some(&text))
                        .map_err(|_|"E2E clipboard paste synchronization failed")?;
                    let reply=stream.receive_clipboard()
                        .map_err(|_|"E2E clipboard paste confirmation failed")?;
                    if !live(){break}
                    if crate::product_clipboard::session_focused(session_request){
                        if let (Some(sync),Some(value))=(clipboard.as_mut(),reply.as_deref()){
                            sync.apply_remote(value);
                        }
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
        let privileged_input=crate::secure_input::KeyQueue::for_installed_client();
        let mut privileged_keys=std::collections::HashSet::<(u16,bool)>::new();
        let mut last_secure_desktop=false;
        let mut last_catalog:Option<MonitorCatalog>=None;
        // Only this Host owns this input stream. Report non-sensitive failures
        // inside the existing authenticated E2E monitor/status reply.
        let mut input_warning:Option<String>=None;
        let mut next_geometry_refresh=Instant::now();
        let mut clipboard=ClipboardSync::new();
        loop {
            if !live(){break}
            let message=stream.receive_input().map_err(|_|"E2E input receive failed")?;
            if !live(){break}
            match message{
                InputMessage::Remote(c)=>{
                    match c.kind{
                        9=>{
                            // Re-selecting the CURRENT display from the E2E
                            // viewer also requests an immediate full-frame
                            // resynchronization, not just a catalog update.
                            // This is still governed by the existing consent
                            // and Authority lease, not an unauthenticated RPC.
                            let selected_before=monitor.lock()
                                .map_err(|_|"Monitor state unavailable")?.clone();
                            // Re-request of the *already selected* monitor
                            // remains valid if a lock/unlock transition
                            // temporarily prevents Windows enumeration.
                            // A different monitor still needs real discovery.
                            let resolved=product_monitors::resolve(c.code).ok();
                            if c.code==selected_before.id || resolved.is_some(){
                                injector.release_all();
                                if let Some(chosen)=resolved{
                                    *monitor.lock()
                                        .map_err(|_|"Monitor state unavailable")?=chosen;
                                }
                                refresh_requested.store(true,Ordering::Release);
                                if let Ok(mut size)=geometry.lock(){*size=None;}
                            }
                            let selected=monitor.lock()
                                .map_err(|_|"Monitor state unavailable")?.clone();
                            let catalog=resilient_catalog(&selected,&mut last_catalog,input_warning.as_deref());
                            stream.send_monitor_catalog(&catalog)
                                .map_err(|_|"E2E monitor response failed")?;
                        },
                        10=>{
                            let selected=monitor.lock()
                                .map_err(|_|"Monitor state unavailable")?.clone();
                            // Refresh physical bounds when possible, but
                            // preserve a responsive E2E input channel if the
                            // display enumeration temporarily fails on lock.
                            let catalog=resilient_catalog(&selected,&mut last_catalog,input_warning.as_deref());
                            if let Some(current)=catalog.screens.iter()
                                .find(|entry|entry.id==catalog.selected){
                                *monitor.lock().map_err(|_|"Monitor state unavailable")?=
                                    current.clone();
                            }
                            stream.send_monitor_catalog(&catalog)
                                .map_err(|_|"E2E monitor list failed")?;
                        },
                        6=>{
                            injector.release_all();
                            privileged_keys.clear();
                            if let Some(queue)=privileged_input.as_ref(){queue.invalidate();}
                        },
                        // Android-only command: on a Windows Host it must
                        // never be translated into SendInput/keyboard input.
                        12=>{},
                        _=>{
                            let selected=monitor.lock().map_err(|_|"Monitor state unavailable")?
                                .clone();
                            let captured_geometry=geometry.lock().ok().and_then(|g|*g);
                            // A DXGI capture interruption is not a consent
                            // revocation. Keep input alive when the actual
                            // Windows display still has the same bounds and
                            // the viewer's last decoded canvas has the same
                            // expected (potentially 4K-capped) dimensions.
                            // A real monitor resize or a mismatched live
                            // capture remains a hard stop for pointer input.
                            let geometry_ok=captured_geometry
                                ==Some((c.screen_width,c.screen_height));
                            let pointer_geometry_ok=if !matches!(c.kind,1..=4) || geometry_ok {
                                true
                            }else if captured_geometry.is_none() {
                                product_monitors::resolve(selected.id).is_ok_and(|actual| {
                                    actual.width==selected.width &&
                                    actual.height==selected.height &&
                                    actual.left==selected.left &&
                                    actual.top==selected.top &&
                                    actual.rotation==selected.rotation &&
                                    expected_capture_dimensions(&actual)
                                        ==Some((c.screen_width,c.screen_height))
                                })
                            }else{
                                false
                            };
                            // WTS lock flags can be delayed or even disagree
                            // with the active input desktop on some systems.
                            // The SYSTEM broker is authoritative for deciding
                            // where keyboard input is delivered.
                            let secure=crate::secure_input::winlogon_active();
                            if secure!=last_secure_desktop {
                                // Do not carry held regular keys or remembered
                                // privileged modifiers across a desktop switch.
                                injector.release_all();
                                privileged_keys.clear();
                                if let Some(queue)=privileged_input.as_ref(){
                                    queue.invalidate();
                                }
                                last_secure_desktop=secure;
                            }
                            if c.monitor_id!=selected.id{continue}
                            // A hypervisor restore or guest display resize can
                            // change DXGI geometry without ending the authorized
                            // session. Stale pointer coordinates MUST NOT be
                            // injected into a different screen. Ask media to
                            // reacquire the source, preserving E2E/Authority.
                            if matches!(c.kind,1..=4) && !pointer_geometry_ok {
                                input_warning=Some(
                                    "Изменились размеры экрана: обновляем изображение и координаты мыши".to_owned()
                                );
                                let now=Instant::now();
                                if now>=next_geometry_refresh {
                                    refresh_requested.store(true,Ordering::Release);
                                    next_geometry_refresh=now+Duration::from_secs(3);
                                }
                                continue
                            }
                            // Keyboard scan codes carry no screen coordinates.
                            // Do not disable keyboard control merely because
                            // DXGI cannot currently acquire a frame. Consent,
                            // the Authority lease, E2E identity and the
                            // Winlogon/privileged-input boundary are still
                            // enforced independently below.
                            if secure && matches!(c.kind,1|2){
                                // The normal user-mode SendInput cannot
                                // reach the Winlogon input desktop. Relay
                                // only pointer movement and bounded atomic
                                // clicks through the installed SYSTEM helper
                                // after the existing E2E grant validation.
                                if !privileged_input.as_ref()
                                    .is_some_and(|queue|queue.enqueue_pointer(c,&selected)){
                                    input_warning=Some(
                                        "Системный канал Windows не принял указатель Winlogon".to_owned()
                                    );
                                } else {
                                    input_warning=None;
                                }
                                continue;
                            }
                            if secure && matches!(c.kind,3|4){
                                // No scrolling on the protected login desktop.
                                continue;
                            }
                            if secure && c.kind==5 {
                                // An installed Host can queue only allowlisted
                                // PIN taps. The service independently verifies
                                // the locked console and the installed image.
                                // Do not block this E2E input/clipboard worker
                                // on a Winlogon operation or slow service.
                                let key=(c.code,c.flags&2!=0);
                                if c.flags&1==1 {
                                    if privileged_input.as_ref()
                                        .is_some_and(|queue|queue.enqueue(c)){
                                        privileged_keys.insert(key);
                                        continue;
                                    }
                                }else if privileged_keys.remove(&key){
                                    // Key releases clear only the Host's
                                    // modifier state; no stuck SYSTEM keys.
                                    if let Some(queue)=privileged_input.as_ref(){
                                        let _=queue.enqueue(c);
                                    }
                                    continue;
                                }
                                // Portable and service-unavailable fallback.
                                match injector.apply(&c,&selected) {
                                    Ok(())=>input_warning=None,
                                    Err(reason)=>input_warning=Some(reason),
                                }
                                continue;
                            }
                            // Windows can reject SendInput during a desktop
                            // switch (UIPI / Winlogon). That is an input-event
                            // failure, NOT an E2E transport failure. Exiting
                            // this worker permanently stranded the operator
                            // in view-only mode after Windows was unlocked.
                            // Keep the authorized socket alive and retry on
                            // subsequent input events once Default returns.
                            match injector.apply(&c,&selected) {
                                // A successful MOVE cannot prove that the
                                // preceding keyboard/button error recovered.
                                Ok(()) if c.kind!=1=>input_warning=None,
                                Ok(())=>{},
                                Err(reason)=>input_warning=Some(reason),
                            }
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
    // Session-local only. The E2E input owner signals the E2E media
    // producer to emit a fresh reset frame after a desktop transition.
    let refresh_requested=AtomicBool::new(false);
    thread::scope(|scope|{
        let mut started=false;
        let mut worker:Option<thread::ScopedJoinHandle<'_,Result<(),String>>>=None;
        let mut input_handle:Option<thread::ScopedJoinHandle<'_,Result<(),String>>>=None;
        let mut file_handle:Option<thread::ScopedJoinHandle<'_,Result<(),String>>>=None;
        // The image stream can stay alive after input transport exits.
        // Never present a screen-only zombie as an interactive E2E session.
        let mut input_terminated_early=false;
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
                    let refresh_ref=&refresh_requested;
                    worker=Some(scope.spawn(||{
                        media_worker(trusted,&event,&pins,origin,&cancel_media,stop,
                            control,expiry_ref,shutdown_ref,frames,geometry_ref,monitor_ref,
                            refresh_ref)
                    }));
                    let input_shutdown_ref=&*input_shutdown;
                    input_handle=Some(scope.spawn(||{
                        input_worker(trusted,&event,&pins,origin,&cancel_media,stop,
                            control,expiry_ref,input_shutdown_ref,geometry_ref,monitor_ref,
                            refresh_ref,events,input_events)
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
            if input_handle.as_ref().is_some_and(|w|w.is_finished()){
                input_terminated_early=true;
                break;
            }
            for _ in 0..(AUTHORITY_RENEW.as_millis()/100) {
                if !live(){break}
                if input_handle.as_ref().is_some_and(|w|w.is_finished()){
                    input_terminated_early=true;
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            if input_terminated_early || !live() ||
                (!started && Instant::now()>=setup_deadline){break;}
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
            let error=match join.join(){
                Ok(Err(reason))=>Some(reason),
                Ok(Ok(())) if input_terminated_early=>
                    Some("Защищённый канал ввода завершился, хотя видеопоток был активен".to_owned()),
                Err(_)=>Some("Поток управления мышью и клавиатурой аварийно завершился".to_owned()),
                _=>None,
            };
            if let Some(reason)=error{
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
