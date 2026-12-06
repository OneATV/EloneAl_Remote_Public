use tauri::{Manager,WebviewWindowBuilder,WebviewUrl};
use eloneal_agent::consent_control::ConsentControl;
use serde_json::{json, Value};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use eloneal_agent::link::{ProductScreenTile,ProductInputEvent,ProductFileWork,ProductPasswordAttempt};
use std::{sync::{Arc, Mutex, mpsc}, time::Instant};

struct Worker {
    actions: mpsc::SyncSender<(String, Instant)>,
    events: mpsc::Receiver<Value>,
    frames: mpsc::Receiver<ProductScreenTile>,
    commands: mpsc::SyncSender<ProductInputEvent>,
    files:mpsc::SyncSender<ProductFileWork>,
    passwords:mpsc::SyncSender<ProductPasswordAttempt>,
    pending_request:Option<String>,
    local_id:String,
    book_target:Option<(String,String)>,
    book_recorded:Option<String>,
    book_notification:Option<Value>,
    geometry: Option<(String,u16,u16,u16)>,
    accepted: Option<String>,
    control: Arc<ConsentControl>,
    thread: std::thread::JoinHandle<()>,
}
impl Drop for Worker {
    fn drop(&mut self) { self.control.stop(); }
}

#[derive(Default)]
pub struct OperatorState(Mutex<Option<Worker>>);

#[tauri::command]
pub fn operator_start(state: tauri::State<'_, OperatorState>, server: String, device_id: String) -> Result<(), String> {
    if server.len() > 256 || server.trim() != server || !valid_id(&device_id) {
        return Err("Некорректный адрес или ID".into());
    }
    // The Host-only IPC must match the server deliberately saved on this
    // Mac. The UI cannot use a registration for a different Relay.
    if cfg!(feature="host-only") &&
        crate::host_relay::load()?.as_deref()!=Some(server.as_str()) {
        return Err("Адрес Host-only не совпадает с сохранённым сервером".into());
    }
    let mut slot = state.0.lock().map_err(|_| "Ошибка состояния")?;
    if slot.as_ref().is_some_and(|w| !w.thread.is_finished()) {
        return Err("Канал уже запущен или завершается".into());
    }
    let (actions, input) = mpsc::sync_channel(1);
    let (tx, events) = mpsc::channel();
    let (frame_tx, frames) = mpsc::sync_channel(32);
    let (commands, command_rx) = mpsc::sync_channel(64);
    let (files,file_rx)=mpsc::sync_channel(32);
    let (passwords,password_rx)=mpsc::sync_channel(1);
    let local_id=device_id.clone();
    let control = Arc::new(ConsentControl::default());
    let owner = control.clone();
    let thread = std::thread::spawn(move || {
        let result = eloneal_agent::macos_identity::run_operator_control(
            &server, &device_id, input, tx.clone(), &owner, frame_tx, command_rx,file_rx,password_rx);
        owner.stop();
        let _ = tx.send(json!({"type":"disconnected", "error":result.err().map(|e|e.to_string())}));
    });
    *slot = Some(Worker { actions, events, frames, commands, files, passwords, pending_request:None, local_id, book_target:None, book_recorded:None, book_notification:None, geometry:None, accepted:None, control, thread });
    Ok(())
}

fn valid_id(id: &str) -> bool {
    id.len() == 9 && !id.starts_with('0') && id.bytes().all(|b| b.is_ascii_digit())
}
fn valid_request(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[tauri::command]
pub fn operator_action(state: tauri::State<'_, OperatorState>, action: String, id: String) -> Result<(), String> {
    if cfg!(feature="host-only") && !matches!(action.as_str(),"accept"|"decline"|"end") {
        return Err("Host-only cannot initiate outgoing sessions".into());
    }
    match action.as_str() {
        "request" if valid_id(&id) => {},
        "cancel" | "end" if valid_request(&id) => {},
        "decline" if valid_request(&id) => {},
        "accept" if valid_request(&id) && eloneal_agent::macos_screen_permission(false) && eloneal_agent::macos_accessibility(false) => {},
        _ => return Err("Недопустимое действие".into()),
    }
    let slot = state.0.lock().map_err(|_| "Ошибка состояния")?;
    let worker = slot.as_ref().ok_or("Канал не запущен")?;
    if worker.control.stopped() { return Err("Канал завершён".into()); }
    if action == "end" || action == "cancel" { worker.control.withdraw(&id); }
    worker.actions.try_send((format!("{action} {id}"), Instant::now()))
        .map_err(|_| "Команда не отправлена; повторите".into())
}

#[tauri::command]
pub fn operator_events(state: tauri::State<'_, OperatorState>) -> Result<Vec<Value>, String> {
    let mut slot = state.0.lock().map_err(|_| "Ошибка состояния")?;
    let Some(w)=slot.as_mut() else{return Ok(vec![])};
    let mut events:Vec<Value>=w.events.try_iter().take(128).collect();
    if let Some(notification)=w.book_notification.take(){events.push(notification);}
    for e in &events {
        if e["type"]=="pending" {
            w.pending_request=if e["requester_id"].as_str()==Some(w.local_id.as_str()){e["request_id"].as_str().map(str::to_owned)}else{None};
        }
        if e["type"]=="idle" || e["type"]=="disconnected" || (e["type"]=="terminal" && e["request_id"].as_str()==w.pending_request.as_deref()){w.pending_request=None;}
        if e["type"]=="terminal" && e["state"]=="accepted" {w.accepted=e["request_id"].as_str().map(str::to_owned);}
        else if e["type"]=="disconnected" || (e["request_id"].as_str()==w.accepted.as_deref() && (e["type"]=="terminal" || (e["type"]=="product_session" && e["ok"]==false))) {w.accepted=None;}
    }
    Ok(events)
}

#[tauri::command]
pub fn operator_stop(state: tauri::State<'_, OperatorState>) -> Result<(), String> {
    let slot = state.0.lock().map_err(|_| "Ошибка состояния")?;
    if let Some(worker) = slot.as_ref() { worker.control.stop(); }
    Ok(())
}

#[tauri::command]
pub fn operator_frames(window:tauri::WebviewWindow,state:tauri::State<'_,OperatorState>) -> Result<Vec<Value>,String> {
    let Some(id)=window.label().strip_prefix("session-") else{return Err("Session window required".into())};
    if cfg!(feature="host-only"){return Err("Host-only cannot view remote screens".into())}
    // Drain in sequence under a short lock. Format conversion (needed only
    // on legacy macOS) and JSON/base64 work MUST NOT block mouse/key input
    // or other session events through the shared OperatorState mutex.
    let tiles={
        let mut slot=state.0.lock().map_err(|_|"Ошибка состояния")?;
        let Some(w)=slot.as_mut() else{return Ok(vec![])};
        if w.accepted.as_deref()!=Some(id){return Ok(vec![])}
        w.frames.try_iter().take(16).collect::<Vec<_>>()
    };
    let mut result=Vec::with_capacity(tiles.len());
    let legacy=!eloneal_agent::macos_webkit_supports_webp();
    for tile in tiles {
        if tile.request_id!=id {continue}
        // Modern WKWebView: pass original WebP/JPEG bytes straight through.
        // macOS 10.x: no reliable WebP in WKWebView. Convert incoming WebP
        // (including from Windows Hosts) into universally supported JPEG.
        // The Relay and E2E wire payload remain untouched by the conversion.
        let (mime,encoded)=if tile.jpeg {
            ("image/jpeg",tile.webp.as_slice().to_vec())
        }else if !legacy{
            ("image/webp",tile.webp.as_slice().to_vec())
        }else{
            use image::ImageDecoder;
            let decoder=image::codecs::webp::WebPDecoder::new(
                std::io::Cursor::new(tile.webp.as_slice())).map_err(|e|e.to_string())?;
            if decoder.dimensions()!=(u32::from(tile.width),u32::from(tile.height)){
                return Err("Tile dimensions mismatch".into())
            }
            let rgb=image::DynamicImage::from_decoder(decoder)
                .map_err(|e|e.to_string())?.to_rgb8();
            let mut jpeg=Vec::new();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg,92)
                .encode(rgb.as_raw(),u32::from(tile.width),u32::from(tile.height),
                    image::ExtendedColorType::Rgb8).map_err(|e|e.to_string())?;
            ("image/jpeg",jpeg)
        };

        // Recheck the current request/lease AFTER any conversion, before
        // exposing pixels or updating geometry. No stale tile may escape.
        let first_peer={
            let mut slot=state.0.lock().map_err(|_|"Ошибка состояния")?;
            let Some(w)=slot.as_mut() else{return Ok(vec![])};
            if w.accepted.as_deref()!=Some(id) ||
               w.control.paired_remaining_ms(&tile.request_id)==0 {
                return Ok(vec![])
            }
            w.geometry=Some((tile.request_id.clone(),tile.monitor_id,tile.screen_width,tile.screen_height));
            if w.book_recorded.as_deref()!=Some(id){
                let peer=w.book_target.as_ref().filter(|(request,_)|request==id)
                    .map(|(_,peer)|peer.clone());
                if peer.is_some(){w.book_recorded=Some(id.to_owned())}
                peer
            }else{None}
        };
        // Address-book persistence can hit disk; keep it outside the lock too.
        if let Some(peer)=first_peer {
            let notification=match crate::address_book::remember_connected(&peer){
                Ok(())=>json!({"type":"book_updated"}),
                Err(message)=>json!({"type":"book_error","message":message}),
            };
            let mut slot=state.0.lock().map_err(|_|"Ошибка состояния")?;
            if let Some(w)=slot.as_mut(){
                if w.accepted.as_deref()==Some(id){w.book_notification=Some(notification)}
            }
        }
        result.push(json!({"monitor_id":tile.monitor_id,"request_id":tile.request_id,
            "sequence":tile.sequence,"screen_width":tile.screen_width,
            "screen_height":tile.screen_height,"x":tile.x,"y":tile.y,
            "width":tile.width,"height":tile.height,"reset":tile.reset,
            "mime":mime,"data":STANDARD.encode(encoded)}));
    }
    Ok(result)
}

#[tauri::command]
pub fn operator_input(window:tauri::WebviewWindow,state:tauri::State<'_,OperatorState>,request_id:String,monitor_id:u16,
    screen_width:u16,screen_height:u16,x:u16,y:u16,kind:u8,code:u16,flags:u8,value:i16)->Result<(),String>{
    if cfg!(feature="host-only"){return Err("Host-only cannot control remote devices".into())}
    let slot=state.0.lock().map_err(|_|"Ошибка состояния")?;
    let w=slot.as_ref().ok_or("Канал не запущен")?;
    if window.label().strip_prefix("session-")!=Some(request_id.as_str()) || w.accepted.as_deref()!=Some(request_id.as_str()) || !valid_request(&request_id) || w.control.paired_remaining_ms(&request_id)==0 {
        return Err("Сеанс больше не авторизован".into())
    }
    if w.geometry.as_ref()!=Some(&(request_id.clone(),monitor_id,screen_width,screen_height)) && kind!=6 {
        return Err("Геометрия удалённого экрана изменилась".into())
    }
    let point=x<screen_width && y<screen_height && monitor_id>0;
    let valid=match kind {
        1=>point && code==0 && flags==0 && value==0,
        2=>point && (1..=3).contains(&code) && flags<=1 && value==0,
        3|4=>point && code==0 && flags==0 && value!=0,
        5=>monitor_id>0 && x==0 && y==0 && (1..=0x7f).contains(&code) && flags<=3 && value==0,
        6=>x==0 && y==0 && code==0 && flags==0 && value==0,
        _=>false,
    };
    if !valid || !(2..=3840).contains(&screen_width) || !(2..=2160).contains(&screen_height){return Err("Недопустимый ввод".into())}
    match w.commands.try_send(ProductInputEvent{request_id:request_id.clone(),monitor_id,screen_width,screen_height,x,y,kind,code,flags,value}){
        Ok(())=>Ok(()),
        Err(mpsc::TrySendError::Full(_)) if kind==1=>Ok(()),
        Err(_)=>{w.control.withdraw(&request_id);Err("Канал ввода остановлен: очередь недоступна".into())}
    }
}

#[tauri::command]
pub async fn session_open(app:tauri::AppHandle,state:tauri::State<'_,OperatorState>,request_id:String,target_id:String)->Result<(),String>{
    if cfg!(feature="host-only"){return Err("Host-only cannot open operator sessions".into())}
    if !valid_request(&request_id)||!valid_id(&target_id){return Err("Invalid session".into())}
    {
        let mut slot=state.0.lock().map_err(|_|"Ошибка состояния")?;
        let w=slot.as_mut().ok_or("Session unavailable")?;
        if w.accepted.as_deref()!=Some(request_id.as_str()){return Err("Session not accepted".into())}
        if w.book_target.as_ref()!=Some(&(request_id.clone(),target_id.clone())){
            w.book_target=Some((request_id.clone(),target_id.clone()));
            w.book_recorded=None;
        }
    }
    let label=format!("session-{request_id}");
    if let Some(w)=app.get_webview_window(&label){return w.set_focus().map_err(|e|e.to_string())}
    WebviewWindowBuilder::new(&app,&label,WebviewUrl::App(format!("index.html?request={request_id}").into()))
        .title(format!("EloneAl Remote — {target_id}")).inner_size(1100.0,720.0).min_inner_size(480.0,300.0)
        .build().map_err(|e|e.to_string())?;
    Ok(())
}
#[tauri::command]
pub fn session_fullscreen(window:tauri::WebviewWindow)->Result<bool,String>{
    if !window.label().starts_with("session-"){return Err("Session window required".into())}
    let next=!window.is_fullscreen().map_err(|e|e.to_string())?;
    window.set_fullscreen(next).map_err(|e|e.to_string())?;
    Ok(next)
}
fn retire(state:&OperatorState,id:&str){
    if let Ok(slot)=state.0.lock(){
        if let Some(w)=slot.as_ref(){
            if w.accepted.as_deref()==Some(id){
                w.control.withdraw(id);
                if w.actions.try_send((format!("end {id}"),Instant::now())).is_err(){w.control.stop();}
            }
        }
    }
}
#[tauri::command]
pub fn session_end(window:tauri::WebviewWindow,state:tauri::State<'_,OperatorState>,request_id:String)->Result<(),String>{
    if window.label().strip_prefix("session-")!=Some(request_id.as_str()){return Err("Wrong session".into())}
    retire(&state,&request_id);
    window.destroy().map_err(|e|e.to_string())
}
#[tauri::command]
pub fn session_close(app:tauri::AppHandle,request_id:String)->Result<(),String>{
    if !valid_request(&request_id){return Err("Invalid session".into())}
    if let Some(w)=app.get_webview_window(&format!("session-{request_id}")){w.destroy().map_err(|e|e.to_string())?;}
    Ok(())
}
pub fn window_event(window:&tauri::Window,event:&tauri::WindowEvent){
    if let Some(id)=window.label().strip_prefix("session-"){
        match event{
            tauri::WindowEvent::Focused(focused)=>eloneal_agent::macos_clipboard_focus(id,*focused),
            tauri::WindowEvent::CloseRequested{..}|tauri::WindowEvent::Destroyed=>eloneal_agent::macos_clipboard_focus(id,false),
            _=>{}
        }
    }
    if matches!(event,tauri::WindowEvent::CloseRequested{..}|tauri::WindowEvent::Destroyed){
        let state=window.state::<OperatorState>();
        if let Some(id)=window.label().strip_prefix("session-"){retire(&state,id);}
        else if window.label()=="main" {if let Ok(slot)=state.0.lock(){if let Some(w)=slot.as_ref(){w.control.stop();}}}
    }
}

#[tauri::command]
pub fn host_permission(request:bool)->bool{eloneal_agent::macos_screen_permission(request)}

#[tauri::command]
pub fn host_accessibility(request:bool)->bool{eloneal_agent::macos_accessibility(request)}

#[tauri::command]
pub async fn file_choose_send(app:tauri::AppHandle,request_id:String)->Result<(),String>{
    use tauri_plugin_dialog::DialogExt;
    let (tx,rx)=tokio::sync::oneshot::channel();
    app.dialog().file().pick_file(move |path|{let _=tx.send(path);});
    let Some(path)=rx.await.map_err(|_|"File selection cancelled")? else{return Ok(())};
    let path=path.into_path().map_err(|e|e.to_string())?;
    let state=app.state::<OperatorState>();
    let slot=state.0.lock().map_err(|_|"File queue unavailable")?;
    let w=slot.as_ref().ok_or("Session unavailable")?;
    if w.accepted.as_deref()!=Some(request_id.as_str()) || w.control.paired_remaining_ms(&request_id)==0{return Err("Session ended".into())}
    w.files.try_send(ProductFileWork::Send{request_id,path}).map_err(|_|"File queue full".into())
}
#[tauri::command]
pub fn file_decision(state:tauri::State<'_,OperatorState>,request_id:String,id:u64,accept:bool)->Result<(),String>{
    let slot=state.0.lock().map_err(|_|"File queue unavailable")?;
    let w=slot.as_ref().ok_or("Session unavailable")?;
    if w.accepted.as_deref()!=Some(request_id.as_str()) || w.control.paired_remaining_ms(&request_id)==0{return Err("Session ended".into())}
    w.files.try_send(ProductFileWork::Decision{request_id,id,accept}).map_err(|_|"File queue full".into())
}
#[tauri::command]
pub fn file_cancel(state:tauri::State<'_,OperatorState>,request_id:String,id:u64,direction:String)->Result<(),String>{
    if !matches!(direction.as_str(),"send"|"receive"){return Err("Invalid direction".into())}
    let slot=state.0.lock().map_err(|_|"File queue unavailable")?;
    let w=slot.as_ref().ok_or("Session unavailable")?;
    if w.accepted.as_deref()!=Some(request_id.as_str()) || w.control.paired_remaining_ms(&request_id)==0{return Err("Session ended".into())}
    w.files.try_send(ProductFileWork::Cancel{request_id,id,direction}).map_err(|_|"File queue full".into())
}

#[tauri::command]
pub fn password_status(window:tauri::WebviewWindow)->Result<bool,String>{
    if window.label()!="main"{return Err("Main window required".into())}
    eloneal_agent::product_password::enabled()
}
#[tauri::command]
pub async fn password_set(window:tauri::WebviewWindow,password:String)->Result<(),String>{
    if window.label()!="main"{return Err("Main window required".into())}
    tauri::async_runtime::spawn_blocking(move||{
        let password=zeroize::Zeroizing::new(password);
        eloneal_agent::product_password::set(&password)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
pub fn password_disable(window:tauri::WebviewWindow)->Result<(),String>{
    if window.label()!="main"{return Err("Main window required".into())}
    eloneal_agent::product_password::disable()
}
#[tauri::command]
pub fn operator_password(window:tauri::WebviewWindow,state:tauri::State<'_,OperatorState>,request_id:String,password:String)->Result<(),String>{
    if window.label()!="main"{return Err("Main window required".into())}
    if cfg!(feature="host-only"){return Err("Host-only cannot submit outgoing passwords".into())}
    let password=zeroize::Zeroizing::new(password);
    if !valid_request(&request_id)||password.len()<12||password.len()>256{return Err("Invalid password or request".into())}
    let slot=state.0.lock().map_err(|_|"Channel unavailable")?;
    let w=slot.as_ref().ok_or("Channel unavailable")?;
    if w.control.stopped() || w.pending_request.as_deref()!=Some(request_id.as_str()){return Err("No matching outgoing request".into())}
    w.passwords.try_send(ProductPasswordAttempt{request_id,password}).map_err(|_|"Password request already pending".into())
}
