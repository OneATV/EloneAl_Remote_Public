//! Native Windows Tauri frontend for the existing restricted consent pilot.
//! Remote desktop input is admitted only for an explicitly consented E2E session.
#[cfg(not(windows))]
compile_error!("The current EloneAl Remote Desktop pilot supports Windows only.");

use serde_json::{json, Value};
use std::{
    fs,
    io::ErrorKind,
    path::PathBuf,
    sync::{
        mpsc::{self, SyncSender},
        Arc, Mutex,
    },
    thread,
    time::Instant,
};
use tauri::{AppHandle, Emitter, Manager, State};

#[cfg(all(feature="product-runtime", feature="stage7-native-candidate"))]
compile_error!("product runtime and diagnostic Stage7 are mutually exclusive");

// Offline integration: commands are feature-selected; the agent
// independently denies network start in this revision.
#[cfg(feature="stage7-native-candidate")]
mod stage7_candidate;
mod product_screen;

type TimedAction = (String, Instant);

// The explicit candidate package must never fall through to legacy
// auto-registration or OS-trusted diagnostic networking.
fn legacy_allowed()->Result<(),String>{
    if cfg!(feature="stage7-native-candidate"){
        Err("В этой пилотной сборке прежний режим подключения отключён".into())
    }else{Ok(())}
}
#[tauri::command]
async fn package_status()->Value{
    #[cfg(feature="stage7-native-candidate")]
    {tauri::async_runtime::spawn_blocking(eloneal_agent::stage7_package_status).await
        .unwrap_or_else(|_|json!({"mode":"stage7_candidate","state":"profile_unavailable","network_admitted":false}))}
    #[cfg(all(not(feature="stage7-native-candidate"), feature="product-runtime"))]
    {json!({"mode":"product"})}
    #[cfg(all(not(feature="stage7-native-candidate"), not(feature="product-runtime")))]
    {json!({"mode":"legacy"})}
}

#[derive(Default)]
struct ConsentState {
    actions: Mutex<Option<ConnectionOwner>>,
}

struct ConnectionOwner {
    sender: SyncSender<TimedAction>,
    input: SyncSender<eloneal_agent::ProductInputEvent>,
    files: SyncSender<eloneal_agent::ProductFileWork>,
    control: Arc<eloneal_agent::consent_control::ConsentControl>,
    #[cfg(feature="product-runtime")]
    password:SyncSender<eloneal_agent::ProductPasswordAttempt>,
}

impl Drop for ConnectionOwner {
    fn drop(&mut self) { self.control.stop(); }
}

fn valid_device_id(id: &str) -> bool {
    id.len() == 9 && !id.starts_with('0') && id.bytes().all(|b| b.is_ascii_digit())
}

fn valid_request_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_server(server: &str) -> Result<(), String> {
    if server.is_empty() || server.len() > 256 || server.trim() != server {
        return Err("Укажите HTTPS-адрес сервера без пробелов".to_owned());
    }
    let url = url::Url::parse(server)
        .map_err(|_| "Укажите корректный HTTPS-адрес сервера".to_owned())?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || !matches!(
            url.host(),
            Some(url::Host::Domain(host)) if !host.is_empty() && !host.ends_with('.')
        )
    {
        return Err("Нужен HTTPS-адрес с DNS-именем, без пути, логина и параметров".to_owned());
    }
    Ok(())
}

// The origin is not a secret. It is persisted only after the native agent
// emits a verified WSS 'connected' event, never on failed registration.
fn settings_path() -> Result<PathBuf, String> {
    let root = std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .ok_or("Не удалось найти каталог LOCALAPPDATA")?;
    Ok(PathBuf::from(root)
        .join("EloneAl")
        .join("Remote")
        .join("desktop-settings.json"))
}

// Only public, non-authoritative metadata: the actual Windows registration
// key remains DPAPI-protected and the relay reauthenticates it on every WSS.
// Pair the cached ID with the exact server and current Ed25519 fingerprint.
fn registered_device_path() -> Result<PathBuf, String> {
    Ok(settings_path()?.with_file_name("registered-device.json"))
}

fn remembered_device_id(server: &str, fingerprint: &str) -> Option<String> {
    let bytes = fs::read(registered_device_path().ok()?).ok()?;
    if bytes.len() > 1024 { return None; }
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let id = value.get("device_id")?.as_str()?;
    (value.get("server")?.as_str()? == server
        && value.get("fingerprint")?.as_str()? == fingerprint
        && valid_device_id(id)).then(|| id.to_owned())
}

fn remember_device_id(server: &str, fingerprint: &str, id: &str) -> Result<(), String> {
    validate_server(server)?;
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|c| c.is_ascii_hexdigit())
        || !valid_device_id(id) {
        return Err("Недопустимая регистрация устройства".into());
    }
    let path = registered_device_path()?;
    fs::create_dir_all(path.parent().ok_or("Неверный каталог регистрации")?)
        .map_err(|e| format!("Не удалось создать каталог регистрации: {e}"))?;
    let bytes = serde_json::to_vec(&json!({
        "server": server, "fingerprint": fingerprint, "device_id": id
    })).map_err(|e| e.to_string())?;
    fs::write(path, bytes)
        .map_err(|e| format!("Не удалось сохранить ID устройства: {e}"))
}

#[tauri::command]
fn load_saved_server() -> Result<Option<String>, String> {
    legacy_allowed()?;
    let path = settings_path()?;
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Не удалось прочитать настройки: {error}")),
    };
    if bytes.len() > 1024 {
        return Err("Размер файла настроек превышает допустимый".to_owned());
    }
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| "Неверный формат сохранённых настроек".to_owned())?;
    let server = value
        .get("server")
        .and_then(Value::as_str)
        .ok_or("Сохранённые настройки не содержат адрес сервера")?;
    validate_server(server)?;
    Ok(Some(server.to_owned()))
}

fn remember_verified_server(server: &str) -> Result<(), String> {
    validate_server(server)?;
    let path = settings_path()?;
    fs::create_dir_all(path.parent().ok_or("Неверный каталог настроек")?)
        .map_err(|error| format!("Не удалось создать каталог настроек: {error}"))?;
    let data = serde_json::to_vec(&json!({"server":server}))
        .map_err(|error| format!("Не удалось сохранить адрес: {error}"))?;
    fs::write(path, data).map_err(|error| format!("Не удалось записать настройки: {error}"))
}

fn command_line(kind: &str, id: &str) -> Result<String, String> {
    match kind {
        "request" if valid_device_id(id) => Ok(format!("request {id}")),
        "accept" | "decline" | "cancel" | "end" if valid_request_id(id) => {
            Ok(format!("{kind} {id}"))
        }
        "quit" if id.is_empty() => Ok("quit".to_owned()),
        _ => Err("Недопустимое действие или формат ID".to_owned()),
    }
}

/// Local-only first-run preparation: no network registration and no private key in IPC.
#[tauri::command]
fn prepare_identity() -> Result<Value, String> {
    legacy_allowed()?;
    let identity = eloneal_agent::identity::prepare_local()
        .map_err(|error| format!("Не удалось подготовить идентичность Windows: {error}"))?;
    // Prepare the separate endpoint-owned TLS key without exposing it in IPC.
    eloneal_agent::identity::tls_identity::prepare_local()
        .map_err(|error| format!("Не удалось подготовить ключ TLS: {error}"))?;
    Ok(json!({
        "fingerprint": identity.fingerprint,
        "created": identity.created,
    }))
}

// First-run enrollment occurs only after the user explicitly clicks Connect.
// It never changes the server's admission policy.

#[tauri::command]
fn start_consent(
    app: AppHandle,
    state: State<'_, ConsentState>,
    server: String,
) -> Result<(), String> {
    legacy_allowed()?;
    validate_server(&server)?;
    let mut active = state
        .actions
        .lock()
        .map_err(|_| "Consent state unavailable")?;
    if active.is_some() {
        return Err("Диагностическое соединение уже запущено".to_owned());
    }
    let (sender, receiver) = mpsc::sync_channel::<TimedAction>(2);
    let (input_tx,input_rx)=mpsc::sync_channel::<eloneal_agent::ProductInputEvent>(128);
    let input_rx=Arc::new(Mutex::new(input_rx));
    let (file_tx,file_rx)=mpsc::sync_channel::<eloneal_agent::ProductFileWork>(32);
    #[cfg(feature="product-runtime")]
    let (password_tx,password_rx)=mpsc::sync_channel::<eloneal_agent::ProductPasswordAttempt>(2);
    let file_rx=Arc::new(Mutex::new(file_rx));
    let control=Arc::new(eloneal_agent::consent_control::ConsentControl::default());
    *active = Some(ConnectionOwner { sender, input:input_tx,files:file_tx,
        control: control.clone(),
        #[cfg(feature="product-runtime")]
        password:password_tx,
    });
    // A single worker owns the complete authenticated consent state.
    // It never reconnects automatically after a disconnect or failure.
    thread::spawn(move || {
        let (events_tx, events_rx) = mpsc::channel::<Value>();
        // The UI receives a wakeup event only; WebP pixel tiles are fetched
        // through bounded binary IPC, never JSON/base64 event payloads.
        app.state::<product_screen::FrameStore>().open();
        let (video_tx, video_rx)=mpsc::sync_channel::<eloneal_agent::ProductScreenTile>(2);
        let frame_app=app.clone();
        let frame_forwarder=thread::spawn(move || {
            for frame in video_rx {
                frame_app.state::<product_screen::FrameStore>().publish(&frame_app,frame);
            }
        });
        let emitter = app.clone();
        let verified_origin = server.clone();
        let forward_control=control.clone();
        let forwarder = thread::spawn(move || {
            for event in events_rx {
                if forward_control.stopped() { continue; }
                if matches!(event.get("type").and_then(Value::as_str),Some("authorization_probe" | "peer_pins"))
                    && event.get("ok").and_then(Value::as_bool)==Some(true)
                    && !event.get("request_id").and_then(Value::as_str).is_some_and(|id|forward_control.live(id,Instant::now()))
                { continue; }
                if event.get("type").and_then(Value::as_str) == Some("connected") {
                    let result = remember_verified_server(&verified_origin);
                    match result {
                        Ok(()) => {
                            let _ = emitter.emit("er-consent", json!({"type":"server_saved"}));
                        }
                        Err(error) => {
                            let _ = emitter.emit(
                                "er-consent",
                                json!({"type":"server_save_failed","error":error}),
                            );
                        }
                    }
                }
                if event.get("type").and_then(Value::as_str)==Some("terminal") &&
                    event.get("state").and_then(Value::as_str)!=Some("accepted"){
                    emitter.state::<product_screen::FrameStore>()
                        .clear(event.get("request_id").and_then(Value::as_str));
                }
                let _ = emitter.emit("er-consent", event);
            }
        });
        // The user explicitly requested connection. Verify TLS and complete
        // the existing Ed25519 proof-of-possession registration first, then
        // authenticate the consent WebSocket. Never synthesize a device ID.
        let result: Result<(), Box<dyn std::error::Error>> = (|| {
            let fingerprint = eloneal_agent::identity::prepare_local()?.fingerprint;
            // Registration is not a reconnect heartbeat. Reuse the server ID
            // assigned to this exact DPAPI identity, rather than exhausting
            // the enrollment rate limit after a transient link interruption.
            let device_id = if let Some(id) = remembered_device_id(&server, &fingerprint) {
                let _ = events_tx.send(json!({
                    "type":"registered", "device_id":id, "created":false
                }));
                id
            } else {
                let registration = eloneal_agent::registration::register(&server)?;
                let id = registration.device_id;
                remember_device_id(&server, &fingerprint, &id)?;
                let _ = events_tx.send(json!({
                    "type":"registered", "device_id":id,
                    "created":registration.created
                }));
                id
            };
            // Current deployment trust and endpoint TLS certificate are still
            // verified on reconnect. Cached ID alone grants no privileges.
            let tls_material = eloneal_agent::identity::tls_desktop::prepare_registered(
                &server, &device_id,
            )?;
            eloneal_agent::run_gui_consent(&server, receiver, events_tx, device_id, tls_material.as_ref(), &control, Some(video_tx.clone()),Some(input_rx),Some(file_rx),
                #[cfg(feature="product-runtime")]
                Some(password_rx))
        })();
        control.stop();
        // Wake a backpressured tile producer before joining its thread.
        app.state::<product_screen::FrameStore>().close();
        drop(video_tx);
        let _ = frame_forwarder.join();
        let _ = forwarder.join();
        app.state::<product_screen::FrameStore>().clear(None);
        let error = result.err().map(|err| err.to_string());
        let state = app.state::<ConsentState>();
        if let Ok(mut active) = state.actions.lock() {
            *active = None;
        }
        let _ = app.emit("er-consent", json!({"type":"stopped","error":error}));
    });
    Ok(())
}

#[tauri::command]
fn consent_action(
    state: State<'_, ConsentState>,
    kind: String,
    request_id: String,
) -> Result<(), String> {
    legacy_allowed()?;
    let line = command_line(&kind, &request_id)?;
    let active = state
        .actions
        .lock()
        .map_err(|_| "Consent state unavailable")?;
    let owner = active
        .as_ref()
        .ok_or("Диагностическое соединение не запущено")?;
    dispatch(owner,&kind,&request_id,line)
}

fn dispatch(owner:&ConnectionOwner,kind:&str,request_id:&str,line:String)->Result<(),String>{
    // Local retirement precedes queue admission, including a full queue.
    if kind=="quit" {
        owner.control.stop();
        return Ok(());
    }
    if matches!(kind,"end" | "cancel" | "decline") {
        owner.control.withdraw(request_id);
    }
    owner.sender.try_send((line,Instant::now()))
        .map_err(|_|"Команда не принята: очередь занята или соединение завершено".to_owned())
}

/// Password settings are explicit and local to the interactive Windows
/// account. Never send a stored verifier over the network.
#[tauri::command]
fn product_password_status()->Result<bool,String>{
    #[cfg(feature="product-runtime")]
    {eloneal_agent::product_password::enabled()}
    #[cfg(not(feature="product-runtime"))]
    {Ok(false)}
}
#[tauri::command]
fn product_password_set(password:String)->Result<(),String>{
    #[cfg(feature="product-runtime")]
    {eloneal_agent::product_password::set(&password)}
    #[cfg(not(feature="product-runtime"))]
    {let _=password;Err("Постоянный пароль недоступен".into())}
}
#[tauri::command]
fn product_password_disable()->Result<(),String>{
    #[cfg(feature="product-runtime")]
    {eloneal_agent::product_password::disable()}
    #[cfg(not(feature="product-runtime"))]
    {Err("Постоянный пароль недоступен".into())}
}
#[tauri::command]
fn product_password_submit(
    state:State<'_,ConsentState>,request_id:String,password:String,
)->Result<(),String>{
    #[cfg(feature="product-runtime")]
    {
        if !valid_request_id(&request_id) || password.len()<12 ||
           password.len()>256{return Err("Некорректный пароль".into())}
        let lock=state.actions.lock().map_err(|_|"Сеанс недоступен")?;
        let owner=lock.as_ref().ok_or("Нет соединения с сервером")?;
        if owner.control.stopped(){return Err("Соединение завершено".into())}
        owner.password.try_send(eloneal_agent::ProductPasswordAttempt{
            request_id,password:zeroize::Zeroizing::new(password),
        }).map_err(|_|"Очередь проверки пароля занята".to_owned())
    }
    #[cfg(not(feature="product-runtime"))]
    {let _=(state,request_id,password);Err("Постоянный пароль недоступен".into())}
}

/// Untrusted UI can only queue bounded input for the exact live, separately
/// authorized E2E session. The host independently checks consent, identity and
/// current DXGI geometry before invoking SendInput.
#[tauri::command]
fn product_input(
    state:State<'_,ConsentState>,request_id:String,
    screen_width:u16,screen_height:u16,x:u16,y:u16,
    kind:u8,code:u16,flags:u8,value:i16,monitor_id:u16,
)->Result<(),String>{
    if !cfg!(feature="product-runtime") || !valid_request_id(&request_id){
        return Err("Remote input unavailable".into());
    }
    if screen_width<2 || screen_width>3840 || screen_height<2 || screen_height>2160 ||
       x>=screen_width || y>=screen_height {
        return Err("Invalid remote screen coordinates".into());
    }
    if !matches!(kind,1..=6) || flags>3 || monitor_id==0 {
        return Err("Invalid input event".into());
    }
    let active=state.actions.lock().map_err(|_|"Connection unavailable")?;
    let owner=active.as_ref().ok_or("Remote session unavailable")?;
    if !owner.control.live(&request_id,Instant::now()) ||
       owner.control.paired_remaining_ms(&request_id)==0{
        return Err("Remote control is no longer authorized".into());
    }
    owner.input.try_send(eloneal_agent::ProductInputEvent{
        request_id,screen_width,screen_height,monitor_id,x,y,kind,code,flags,value,
    }).map_err(|_|"Remote input queue is full or closed".into())
}

/// A selection/query is queued in the SAME ordered E2E control stream as
/// keyboard/mouse commands. The host independently checks the requested
/// DISPLAY number and replies with its current monitor catalog.
#[tauri::command]
fn product_monitor_select(
    state:State<'_,ConsentState>,request_id:String,monitor_id:u16,
)->Result<(),String>{
    if !cfg!(feature="product-runtime") || !valid_request_id(&request_id){
        return Err("Выбор монитора недоступен".into())
    }
    let active=state.actions.lock().map_err(|_|"Соединение недоступно")?;
    let owner=active.as_ref().ok_or("Нет активного сеанса")?;
    if !owner.control.live(&request_id,Instant::now()) ||
       owner.control.paired_remaining_ms(&request_id)==0{
        return Err("Сеанс не разрешён".into())
    }
    owner.input.try_send(eloneal_agent::ProductInputEvent{
        request_id,screen_width:2,screen_height:2,
        monitor_id:0,x:0,y:0,
        kind:if monitor_id==0 {10}else{9},
        code:monitor_id,flags:0,value:0,
    }).map_err(|_|"Очередь смены монитора занята".into())
}

#[tauri::command]
async fn product_file_pick(
    state:State<'_,ConsentState>,request_id:String,
)->Result<(),String>{
    if !cfg!(feature="product-runtime") || !valid_request_id(&request_id){
        return Err("Передача файлов недоступна".into());
    }
    let (sender,control)={
        let active=state.actions.lock().map_err(|_|"Сеанс недоступен")?;
        let owner=active.as_ref().ok_or("Нет активного подключения")?;
        if !owner.control.live(&request_id,Instant::now()) ||
           owner.control.paired_remaining_ms(&request_id)==0{
            return Err("Сеанс не разрешён".into())
        }
        (owner.files.clone(),owner.control.clone())
    };
    let path=tauri::async_runtime::spawn_blocking(||
        rfd::FileDialog::new().set_title("Отправить файл через EloneAl Remote").pick_file()
    ).await.map_err(|_|"Диалог выбора файла недоступен")?;
    if let Some(path)=path{
        if !control.live(&request_id,Instant::now()) ||
           control.paired_remaining_ms(&request_id)==0{
            return Err("Сеанс завершён".into());
        }
        sender.try_send(eloneal_agent::ProductFileWork::Send{request_id,path})
            .map_err(|_|"Очередь передачи файлов занята".to_owned())?;
    }
    Ok(())
}

#[tauri::command]
fn product_file_decide(
    state:State<'_,ConsentState>,request_id:String,id:u64,accept:bool,
)->Result<(),String>{
    if !cfg!(feature="product-runtime") || !valid_request_id(&request_id) || id==0{
        return Err("Недопустимый запрос передачи файла".into());
    }
    let active=state.actions.lock().map_err(|_|"Сеанс недоступен")?;
    let owner=active.as_ref().ok_or("Нет активного подключения")?;
    if !owner.control.live(&request_id,Instant::now()) ||
       owner.control.paired_remaining_ms(&request_id)==0{
        return Err("Сеанс уже завершён".into());
    }
    owner.files.try_send(eloneal_agent::ProductFileWork::Decision{request_id,id,accept})
        .map_err(|_|"Не удалось передать решение получателя".to_owned())
}

/// File paths arrive only from the native Windows file-drop gesture on the
/// active remote viewer. The local session owner still gates this operation.
#[tauri::command]
fn product_file_drop(
    state:State<'_,ConsentState>,request_id:String,paths:Vec<String>,
)->Result<usize,String>{
    if !cfg!(feature="product-runtime") || !valid_request_id(&request_id){
        return Err("Перетаскивание файлов недоступно".into())
    }
    if paths.is_empty() || paths.len()>16{
        return Err("Перетащите от 1 до 16 файлов за один раз".into())
    }
    // No directories; each path is checked again by the native sender.
    let mut selected=Vec::with_capacity(paths.len());
    for raw in paths{
        if raw.is_empty() || raw.len()>32767{return Err("Недопустимое имя файла".into())}
        let path=PathBuf::from(raw);
        let metadata=fs::metadata(&path).map_err(|e|format!("Не удалось прочитать файл: {e}"))?;
        if !metadata.is_file(){return Err("Папки пока не передаются; выберите файлы".into())}
        selected.push(path);
    }
    let active=state.actions.lock().map_err(|_|"Сеанс недоступен")?;
    let owner=active.as_ref().ok_or("Нет активного подключения")?;
    if !owner.control.live(&request_id,Instant::now()) ||
       owner.control.paired_remaining_ms(&request_id)==0{
        return Err("Сеанс уже завершён".into())
    }
    let mut queued=0usize;
    for path in selected{
        match owner.files.try_send(eloneal_agent::ProductFileWork::Send{
            request_id:request_id.clone(),path
        }){
            Ok(())=>queued+=1,
            Err(_)=>return Err(format!("Очередь переполнена: поставлено {queued} файлов")),
        }
    }
    Ok(queued)
}

/// Cancel the exact active direction without dropping the connection or
/// revoking the other screen, input or clipboard streams.
#[tauri::command]
fn product_file_cancel(
    state:State<'_,ConsentState>,request_id:String,id:u64,direction:String,
)->Result<(),String>{
    if !cfg!(feature="product-runtime") || !valid_request_id(&request_id) ||
       id==0 || (direction!="send" && direction!="receive"){
        return Err("Недопустимая отмена файла".into())
    }
    let active=state.actions.lock().map_err(|_|"Сеанс недоступен")?;
    let owner=active.as_ref().ok_or("Нет активного подключения")?;
    if !owner.control.live(&request_id,Instant::now()) ||
       owner.control.paired_remaining_ms(&request_id)==0{
        return Err("Сеанс уже завершён".into())
    }
    owner.files.try_send(eloneal_agent::ProductFileWork::Cancel{request_id,id,direction})
        .map_err(|_|"Очередь отмены файла недоступна".to_owned())
}

#[tauri::command]
fn authorization_status(state:State<'_,ConsentState>,request_id:String)->Result<u64,String>{
    legacy_allowed()?;
    if !valid_request_id(&request_id){return Err("Недопустимый ID".to_owned());}
    let active=state.actions.lock().map_err(|_|"Consent state unavailable")?;
    Ok(active.as_ref().map_or(0,|owner|owner.control.paired_remaining_ms(&request_id)))
}

pub fn run() {
    let builder=tauri::Builder::default()
        .manage(ConsentState::default())
        .manage(product_screen::FrameStore::default())
        .on_window_event(|window,event| {
            if matches!(event,tauri::WindowEvent::CloseRequested { .. } | tauri::WindowEvent::Destroyed) {
                #[cfg(feature="stage7-native-candidate")]
                window.state::<stage7_candidate::Stage7State>().stop();
                let state=window.state::<ConsentState>();
                if let Ok(active)=state.actions.lock() {
                    if let Some(owner)=active.as_ref() { owner.control.stop(); }
                };
            }
        });
    #[cfg(feature="stage7-native-candidate")]
    let builder=builder.manage(stage7_candidate::Stage7State::default())
        .invoke_handler(tauri::generate_handler![
            package_status, prepare_identity, load_saved_server, start_consent,
            consent_action, authorization_status, product_input,product_monitor_select,
            product_file_pick, product_file_decide, product_file_drop,
            product_file_cancel,
            product_password_status,product_password_set,product_password_disable,
            product_password_submit,
            stage7_candidate::stage7_start, stage7_candidate::stage7_request,
            stage7_candidate::stage7_stop, stage7_candidate::stage7_status,
            stage7_candidate::stage7_screen, stage7_candidate::stage7_collect,
            product_screen::product_screen_next
        ]);
    #[cfg(not(feature="stage7-native-candidate"))]
    let builder=builder.invoke_handler(tauri::generate_handler![
        package_status, prepare_identity, load_saved_server, start_consent,
        consent_action, authorization_status, product_input,product_monitor_select, product_file_pick,
        product_file_decide, product_file_drop, product_file_cancel,
        product_password_status,product_password_set,product_password_disable,
        product_password_submit,
        product_screen::product_screen_next
    ]);
    builder.build(tauri::generate_context!())
        .expect("failed to build EloneAl Remote desktop")
        .run(|app,event|{
            if matches!(event,tauri::RunEvent::Exit){
                #[cfg(feature="stage7-native-candidate")]
                app.state::<stage7_candidate::Stage7State>().shutdown();
                #[cfg(not(feature="stage7-native-candidate"))]
                let _=app;
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_mode_never_selects_legacy(){
        assert_eq!(legacy_allowed().is_err(),cfg!(feature="stage7-native-candidate"));
    }

    #[test]
    fn quit_bypasses_full_queue_and_end_does_not_wait(){
        let (sender,_receiver)=mpsc::sync_channel(1);
        let (input,_input_rx)=mpsc::sync_channel(1);
        let (files,_files_rx)=mpsc::sync_channel(1);
        let owner=ConnectionOwner{sender,input,files,
            control:Arc::new(eloneal_agent::consent_control::ConsentControl::default())};
        owner.sender.try_send(("queued".into(),Instant::now())).unwrap();
        let id="a".repeat(64);
        assert!(dispatch(&owner,"end",&id,format!("end {id}")).is_err());
        assert_eq!(owner.control.paired_remaining_ms(&id),0);
        assert!(dispatch(&owner,"quit","","quit".into()).is_ok());
        assert!(owner.control.stopped());
    }

    #[test]
    fn rejects_blank_or_padded_server_inputs() {
        assert!(validate_server("").is_err());
        assert!(validate_server(" https://example.test:43871").is_err());
        assert!(validate_server("https://example.test:43871 ").is_err());
        assert!(validate_server("https://example.test:43871").is_ok());
        for bad in [
            "http://example.test:43871",
            "https://127.0.0.1:43871",
            "https://user:pass@example.test",
            "https://example.test/path",
            "https://example.test/?x=1",
            "https://example.test/#frag",
        ] {
            assert!(validate_server(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_exact_local_actions_are_exposed() {
        assert_eq!(
            command_line("request", "241420740").unwrap(),
            "request 241420740"
        );
        assert!(command_line("request", "041420740").is_err());
        assert!(command_line("request", "241420740\nquit").is_err());
        assert!(command_line("accept", &"a".repeat(64)).is_ok());
        assert_eq!(
            command_line("end", &"a".repeat(64)).unwrap(),
            format!("end {}", "a".repeat(64))
        );
        assert!(command_line("end", "a").is_err());
        assert!(command_line("accept", &"A".repeat(64)).is_err());
        assert!(command_line("quit", "").is_ok());
        assert!(command_line("accept", "").is_err());
        assert!(command_line("start_remote", "").is_err());
    }
}
