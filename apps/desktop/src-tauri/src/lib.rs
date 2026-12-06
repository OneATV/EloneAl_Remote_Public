//! Native Windows Tauri frontend for the existing restricted consent pilot.
//! Remote desktop input is admitted only for an explicitly consented E2E session.
#[cfg(not(windows))]
compile_error!("The current EloneAl Remote Desktop pilot supports Windows only.");

use serde_json::{json, Value};
use std::{
    collections::HashMap,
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
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};

#[cfg(all(feature="product-runtime", feature="stage7-native-candidate"))]
compile_error!("product runtime and diagnostic Stage7 are mutually exclusive");
#[cfg(all(feature="host-only", feature="embedded-host-template"))]
compile_error!("A Host-only build cannot embed the operator Host package generator");

// Offline integration: commands are feature-selected; the agent
// independently denies network start in this revision.
#[cfg(feature="stage7-native-candidate")]
mod stage7_candidate;
mod product_screen;
mod address_book;
pub mod installed_service;
mod service_pipe;
pub mod secure_desktop;
mod secure_desktop_capture;
#[cfg(feature="embedded-host-template")]
mod host_package;

type TimedAction = (String, Instant);

// A per-profile Windows kernel mutex prevents two GUI processes from
// advertising the same DPAPI-backed device identity at the same time.
// The service runs in session 0 and never acquires this user-session lock.
#[cfg(feature="product-runtime")]
struct ProfileOwner(isize);
#[cfg(feature="product-runtime")]
impl Drop for ProfileOwner {
    fn drop(&mut self){
        unsafe { CloseHandle(self.0 as *mut std::ffi::c_void); }
    }
}
#[cfg(feature="product-runtime")]
#[link(name="kernel32")]
unsafe extern "system" {
    fn CreateMutexW(attributes:*const std::ffi::c_void,
        initial_owner:i32,name:*const u16)->*mut std::ffi::c_void;
    fn GetLastError()->u32;
    fn CloseHandle(handle:*mut std::ffi::c_void)->i32;
}
#[cfg(feature="product-runtime")]
fn acquire_profile_owner()->Result<ProfileOwner,String>{
    let profile=eloneal_agent::host_profile::data_root()
        .map_err(|e|format!("Не удалось определить профиль компьютера: {e}"))?;
    // Stable case-folded FNV-1a key; the mutex is process coordination,
    // not a security principal or an authentication token.
    let mut hash=0xcbf29ce484222325u64;
    for byte in profile.to_string_lossy().to_lowercase().bytes(){
        hash^=u64::from(byte);
        hash=hash.wrapping_mul(0x100000001b3);
    }
    let name=format!("Local\\EloneAlRemote.DeviceOwner.{hash:016x}");
    let wide:Vec<u16>=name.encode_utf16().chain(std::iter::once(0)).collect();
    let handle=unsafe {CreateMutexW(std::ptr::null(),0,wide.as_ptr())};
    if handle.is_null(){
        return Err("Не удалось создать локальную защиту от повторного запуска Host".into())
    }
    if unsafe{GetLastError()}==183 {
        unsafe{CloseHandle(handle);}
        return Err("Этот ID уже обслуживается другим экземпляром EloneAl Remote. Закройте второй Host и повторите подключение.".into())
    }
    Ok(ProfileOwner(handle as isize))
}

/// The installed component is opt-in and deliberately does not own the
/// portable session's DPAPI keys or any remote-control capability.
// Windows SCM/sc.exe and UAC ShellExecute can block independently of Relay.
// NEVER run them as synchronous Tauri commands on the operator's UI path.
#[tauri::command]
async fn installed_service_status()->Result<bool,String>{
    tauri::async_runtime::spawn_blocking(installed_service::installed)
        .await.map_err(|_|"Не удалось выполнить проверку системной службы".to_owned())?
}
// Wait for elevation on a worker; retire the portable image only once the
// installed service is alive and the interactive user has a desktop shortcut.
#[tauri::command]
async fn installed_service_request(app:AppHandle)->Result<(),String>{
    tauri::async_runtime::spawn_blocking(||{
        installed_service::request_install()?;
        installed_service::finish_install()
    }).await.map_err(|_|"Не удалось завершить установку системной службы".to_owned())??;
    // Do not launch a second GUI until this process has released the ID lock.
    app.exit(0);
    Ok(())
}

// The same transition is available for services installed by an older build.
#[tauri::command]
async fn installed_service_finish(app:AppHandle)->Result<(),String>{
    tauri::async_runtime::spawn_blocking(installed_service::finish_install)
        .await.map_err(|_|"Не удалось завершить перенос в Program Files".to_owned())??;
    app.exit(0);
    Ok(())
}
#[tauri::command]
async fn installed_service_update()->Result<(),String>{
    tauri::async_runtime::spawn_blocking(installed_service::request_upgrade)
        .await.map_err(|_|"Не удалось запустить обновление системной службы".to_owned())?
}
#[tauri::command]
async fn installed_service_uninstall()->Result<(),String>{
    tauri::async_runtime::spawn_blocking(installed_service::request_uninstall)
        .await.map_err(|_|"Не удалось запустить удаление системной службы".to_owned())?
}
#[tauri::command]
async fn installed_service_launch(state:State<'_,ConsentState>)->Result<(),String>{
    // Never start a second process while this one owns a live session.
    // Scope the lock so it cannot be held across an await.
    {
        if state.actions.lock().map_err(|_|"Состояние сеанса недоступно")?.is_some(){
            return Err("Сначала отключитесь от сервера в текущем окне".into())
        }
    }
    tauri::async_runtime::spawn_blocking(installed_service::launch_gui)
        .await.map_err(|_|"Не удалось запустить установленный клиент".to_owned())?
}
#[tauri::command]
async fn installed_service_ready()->Result<bool,String>{
    tauri::async_runtime::spawn_blocking(installed_service::ready)
        .await.map_err(|_|"Не удалось проверить локальный канал службы".to_owned())?
}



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
    {json!({"mode":"product","host_only":cfg!(feature="host-only"),
            "host_standard":cfg!(feature="host-standard"),
            "host_configured":packaged_host_server().ok().flatten().is_some(),
            "host_build_marker":if cfg!(feature="host-standard") {"ELONEAL_HOST_STANDARD_EDITION_V1"} else if cfg!(feature="host-only") {"ELONEAL_HOST_ONLY_EDITION_V1"} else {"operator"},
            "installed_copy":installed_service::is_installed_image()})}
    #[cfg(all(not(feature="stage7-native-candidate"), not(feature="product-runtime")))]
    {json!({"mode":"legacy"})}
}

#[derive(Default)]
struct ConsentState {
    actions: Mutex<Option<ConnectionOwner>>,
}

// Each remote E2E session owns a separate native window. The underlying
// authenticated server connection is still shared by the single Operator.
#[derive(Default)]
struct SessionWindowState(Mutex<HashMap<String,SessionWindowContext>>);

#[derive(Clone, serde::Serialize)]
struct SessionWindowContext {
    request_id: String,
    viewer_id: String,
    host_id: String,
}

fn session_window_label(request_id:&str)->String {
    format!("session-{request_id}")
}

#[tauri::command]
async fn product_session_window_open(
    app: AppHandle,
    state: State<'_, SessionWindowState>,
    request_id: String,
    viewer_id: String,
    host_id: String,
) -> Result<(), String> {
    if !cfg!(feature="product-runtime") || cfg!(feature="host-only") ||
        !valid_request_id(&request_id) || !valid_device_id(&viewer_id) ||
        !valid_device_id(&host_id) || viewer_id == host_id {
        return Err("Недопустимый сеанс оператора".into());
    }
    let label=session_window_label(&request_id);
    let mut current=state.0.lock().map_err(|_|"Окна сеансов недоступны")?;
    if let Some(ctx)=current.get(&request_id) {
        if ctx.viewer_id!=viewer_id || ctx.host_id!=host_id {
            return Err("Участники удалённого сеанса не совпадают".into());
        }
        drop(current);
        if let Some(window)=app.get_webview_window(&label) {
            let _=window.unminimize();
            window.set_focus().map_err(|e|e.to_string())?;
        }
        return Ok(());
    }
    if current.len()>=5 {
        return Err("Одновременно допускается не более пяти удалённых сеансов".into());
    }
    current.insert(request_id.clone(),SessionWindowContext {
        request_id:request_id.clone(),viewer_id,host_id:host_id.clone()
    });
    drop(current);
    // This command MUST be async on Windows: constructing a second WebView2
    // inside a synchronous Tauri command deadlocks its UI thread.
    let result=WebviewWindowBuilder::new(
        &app,label.clone(),WebviewUrl::App("index.html".into()))
        .title(format!("EloneAl Remote — {host_id}"))
        .inner_size(1280.0,800.0)
        .min_inner_size(640.0,440.0)
        .center()
        .build();
    match result {
        Ok(window)=>{
            let still_active=state.0.lock().map_err(|_|"Окна сеансов недоступны")?
                .contains_key(&request_id);
            if !still_active {
                let _=window.close();
                return Err("Сеанс завершился во время открытия окна".into());
            }
            let _=window.set_focus();
            Ok(())
        },
        Err(error)=>{
            if let Ok(mut current)=state.0.lock(){current.remove(&request_id);}
            Err(format!("Не удалось открыть окно удалённого рабочего стола: {error}"))
        },
    }
}

#[tauri::command]
fn product_session_window_context(
    window:tauri::WebviewWindow,
    state:State<'_,SessionWindowState>,
)->Result<SessionWindowContext,String>{
    let request_id=window.label().strip_prefix("session-")
        .ok_or("Недоступно в главном окне")?;
    if !valid_request_id(request_id){
        return Err("Недопустимое окно удалённого сеанса".into());
    }
    state.0.lock().map_err(|_|"Сеанс недоступен")?
        .get(request_id).cloned().ok_or("Сеанс уже завершён".into())
}

#[tauri::command]
fn product_session_window_close(
    app:AppHandle,
    state:State<'_,SessionWindowState>,
    request_id:String,
)->Result<(),String>{
    if !valid_request_id(&request_id){return Err("Недопустимый сеанс".into())}
    let mut current=state.0.lock().map_err(|_|"Окно сеанса недоступно")?;
    if current.remove(&request_id).is_none(){return Ok(())}
    #[cfg(feature="product-runtime")]
    eloneal_agent::set_clipboard_focus(&request_id,false);
    // Clear BEFORE close: the native CloseRequested handler must not
    // send another End for a window already retired by its own request.
    drop(current);
    if let Some(window)=app.get_webview_window(&session_window_label(&request_id)){
        window.close().map_err(|e|e.to_string())?;
    }
    if let Some(window)=app.get_webview_window(&manager_window_label(&request_id)){
        let _=window.close();
    }
    Ok(())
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
    let _=root;
    Ok(eloneal_agent::host_profile::data_root()
        .map_err(|e|e.to_string())?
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

// Host packages store only a server origin and a unique random namespace.
// Device identity, certificates and passwords remain locally generated.
fn packaged_host_server() -> Result<Option<String>, String> {
    let profile=eloneal_agent::host_profile::read().map_err(|e|e.to_string())?;
    if let Some(profile)=profile {
        validate_server(&profile.server)?;
        Ok(Some(profile.server))
    }else{Ok(None)}
}
#[tauri::command]
async fn generate_host_package(server:String)->Result<Option<String>,String>{
    if cfg!(feature="host-only") {return Err("Host не может создавать клиентские пакеты".into())}
    validate_server(&server)?;
    #[cfg(feature="embedded-host-template")]
    {host_package::export(server).await}
    #[cfg(not(feature="embedded-host-template"))]
    {let _=server;Err("Сборка не содержит Host-шаблон. Используйте scripts/build-support-distribution.ps1".into())}
}

#[tauri::command]
fn load_saved_server() -> Result<Option<String>, String> {
    legacy_allowed()?;
    if let Some(server)=packaged_host_server()? {return Ok(Some(server))}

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
    // The Host edition must reject new outgoing sessions in native code,
    // even if someone invokes Tauri commands without the visible UI.
    if cfg!(feature="host-only") && kind=="request" {
        return Err("Эта версия EloneAl Remote только принимает подключения".into());
    }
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
    if let Some(expected)=packaged_host_server()? {
        if server!=expected {return Err("Host привязан к другому адресу сервера".into())}
    }
    #[cfg(feature="product-runtime")]
    if eloneal_agent::host_profile::portable_superseded_by_installed()
        .map_err(|e|format!("Не удалось проверить установленный Host: {e}"))? {
        return Err("Этот ID перенесён в установленный Host. Портативная копия больше не подключается с ним; запустите версию из Program Files.".into())
    }
    let mut active = state
        .actions
        .lock()
        .map_err(|_| "Consent state unavailable")?;
    if active.is_some() {
        return Err("Диагностическое соединение уже запущено".to_owned());
    }
    #[cfg(feature="product-runtime")]
    let profile_owner=acquire_profile_owner()?;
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
        // Hold the mutex until all network and E2E session workers terminate.
        #[cfg(feature="product-runtime")]
        let _profile_owner=profile_owner;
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
    if cfg!(feature="host-only") {
        return Err("В Host-версии нельзя подключаться по паролю к другим компьютерам".into());
    }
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
    if !cfg!(feature="product-runtime") || cfg!(feature="host-only") || !valid_request_id(&request_id){
        return Err("Remote input unavailable".into());
    }
    if screen_width<2 || screen_width>3840 || screen_height<2 || screen_height>2160 ||
       x>=screen_width || y>=screen_height {
        return Err("Invalid remote screen coordinates".into());
    }
    // Android navigation has a dedicated, tightly bounded E2E command.
    // It is not a keyboard event, and requires the same live control grant.
    let android_nav=kind==12 && monitor_id==1 && screen_width==2 &&
        screen_height==2 && x==0 && y==0 &&
        (1..=3).contains(&code) && flags==0 && value==0;
    if !(matches!(kind,1..=6) && flags<=3 && monitor_id>0 || android_nav) {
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
    if !cfg!(feature="product-runtime") || cfg!(feature="host-only") || !valid_request_id(&request_id){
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

// File-manager window is a sibling of the remote viewer, never a new E2E
// session or a separate Relay connection. Closing it does NOT end consent.
fn manager_window_label(request:&str)->String{format!("manager-{request}")}

#[tauri::command]
async fn product_file_manager_window_open(
    app:AppHandle,
    sessions:State<'_,SessionWindowState>,
    state:State<'_,ConsentState>,
    request_id:String,
)->Result<(),String>{
    if !cfg!(feature="product-runtime") || cfg!(feature="host-only") ||
       !valid_request_id(&request_id){
        return Err("Файловый менеджер доступен только оператору".into())
    }
    let ctx=sessions.0.lock().map_err(|_|"Окна сеансов недоступны")?
        .get(&request_id).cloned().ok_or("Сеанс уже завершён")?;
    {
        let active=state.actions.lock().map_err(|_|"Сеанс недоступен")?;
        let owner=active.as_ref().ok_or("Нет активного подключения")?;
        if !owner.control.live(&request_id,Instant::now()) ||
           owner.control.paired_remaining_ms(&request_id)==0 {
            return Err("Сеанс больше не разрешён".into())
        }
    }
    let label=manager_window_label(&request_id);
    if let Some(window)=app.get_webview_window(&label){
        let _=window.unminimize();
        return window.set_focus().map_err(|e|e.to_string())
    }
    let window=WebviewWindowBuilder::new(
        &app,label.clone(),WebviewUrl::App("index.html".into()))
        .title(format!("EloneAl Remote — Файлы · {}",ctx.host_id))
        .inner_size(1150.0,720.0).min_inner_size(720.0,480.0)
        .center().build().map_err(|e|e.to_string())?;
    if !sessions.0.lock().map_err(|_|"Окна сеансов недоступны")?
        .contains_key(&request_id){
        let _=window.close();
        return Err("Сеанс завершился во время открытия менеджера".into())
    }
    let _=window.set_focus();
    Ok(())
}

#[tauri::command]
fn product_file_manager_window_context(
    window:tauri::WebviewWindow,
    sessions:State<'_,SessionWindowState>,
)->Result<SessionWindowContext,String>{
    let request=window.label().strip_prefix("manager-")
        .ok_or("Контекст доступен только окну файлового менеджера")?;
    if !valid_request_id(request){return Err("Недопустимый сеанс".into())}
    sessions.0.lock().map_err(|_|"Сеанс недоступен")?
        .get(request).cloned().ok_or("Сеанс уже завершён".into())
}

fn manager_sender(state:&ConsentState,request:&str)
    ->Result<SyncSender<eloneal_agent::ProductFileWork>,String>{
    if !valid_request_id(request){return Err("Недопустимый запрос".into())}
    let active=state.actions.lock().map_err(|_|"Сеанс недоступен")?;
    let owner=active.as_ref().ok_or("Нет активного подключения")?;
    if !owner.control.live(request,Instant::now()) ||
        owner.control.paired_remaining_ms(request)==0{
        return Err("Нет разрешённого E2E-сеанса".into())
    }
    Ok(owner.files.clone())
}

// Filesystem access must originate from the exact per-session manager
// webview, not an arbitrary Tauri window supplying a different request ID.
fn active_manager_request(window:&tauri::WebviewWindow,
    sessions:&SessionWindowState,state:&ConsentState)->Result<String,String>{
    let request=window.label().strip_prefix("manager-")
        .ok_or("Недопустимый источник файловой операции")?;
    if !valid_request_id(request){
        return Err("Недопустимое окно файлового менеджера".into())
    }
    if !sessions.0.lock().map_err(|_|"Окна сеансов недоступны")?
        .contains_key(request){
        return Err("Сеанс уже завершён".into())
    }
    let _=manager_sender(state,request)?;
    Ok(request.to_string())
}
#[tauri::command]
async fn product_manager_local_list(
    window:tauri::WebviewWindow,
    sessions:State<'_,SessionWindowState>,
    state:State<'_,ConsentState>,
    path:String,offset:Option<u32>,
)->Result<Value,String>{
    if !cfg!(feature="product-runtime") || cfg!(feature="host-only"){
        return Err("Локальный файловый менеджер недоступен".into())
    }
    active_manager_request(&window,&sessions,&state)?;
    tauri::async_runtime::spawn_blocking(move||
        eloneal_agent::product_file_manager::browse_page(&path,
            offset.unwrap_or(0).min(1_000_000) as usize))
        .await.map_err(|_|"Не удалось прочитать локальный каталог".to_owned())?
}

#[tauri::command]
async fn product_manager_local_edit(
    window:tauri::WebviewWindow,
    sessions:State<'_,SessionWindowState>,
    state:State<'_,ConsentState>,
    op:String,path:String,new_name:Option<String>,
)->Result<Value,String>{
    if !cfg!(feature="product-runtime") || cfg!(feature="host-only"){
        return Err("Локальные файловые операции недоступны".into())
    }
    active_manager_request(&window,&sessions,&state)?;
    tauri::async_runtime::spawn_blocking(move||
        eloneal_agent::product_file_manager::mutate(&op,&path,new_name.as_deref()))
        .await.map_err(|_|"Локальная файловая операция завершилась с ошибкой".to_owned())?
}

#[tauri::command]
fn product_manager_remote(
    window:tauri::WebviewWindow,
    sessions:State<'_,SessionWindowState>,
    state:State<'_,ConsentState>,request_id:String,serial:u64,
    op:String,path:String,new_name:Option<String>,offset:Option<u32>,
)->Result<(),String>{
    if !cfg!(feature="product-runtime") || cfg!(feature="host-only") || serial==0 ||
       !matches!(op.as_str(),"list"|"mkdir"|"rename"|"remove"){
        return Err("Недопустимая команда файлового менеджера".into())
    }
    if active_manager_request(&window,&sessions,&state)?!=request_id{
        return Err("Операция направлена другому сеансу".into())
    }
    let sender=manager_sender(&state,&request_id)?;
    sender.try_send(eloneal_agent::ProductFileWork::ManagerRequest{
        request_id,serial,command:json!({"op":op,"path":path,
            "new_name":new_name,"offset":offset.unwrap_or(0).min(1_000_000)})
    }).map_err(|_|"Очередь файлового менеджера занята".into())
}
// The remote manager accepts native Windows absolute paths and Android
// session-scoped opaque object IDs. Do not interpret Android IDs with the
// operator's Windows PathBuf parser; they are resolved only by the Host.
fn product_manager_remote_path(path:&str)->bool{
    if path.is_empty() || path.len()>4096 || path.contains('\0'){return false}
    if PathBuf::from(path).is_absolute(){return true}
    let Some(token)=path.strip_prefix("/android/") else{return false};
    token.len()==32 && token.bytes().all(|byte|
        byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[tauri::command]
fn product_manager_upload(
    window:tauri::WebviewWindow,
    sessions:State<'_,SessionWindowState>,
    state:State<'_,ConsentState>,request_id:String,
    path:String,destination:String,
)->Result<(),String>{
    if !cfg!(feature="product-runtime") || cfg!(feature="host-only") ||
       !product_manager_remote_path(&destination){
        return Err("Недопустимый каталог на удалённом компьютере".into())
    }
    if active_manager_request(&window,&sessions,&state)?!=request_id{
        return Err("Операция направлена другому сеансу".into())
    }
    let source=eloneal_agent::product_file_manager::source_file(&path)?;
    manager_sender(&state,&request_id)?.try_send(
        eloneal_agent::ProductFileWork::ManagerUpload{
            request_id,path:source,destination
        }).map_err(|_|"Очередь отправки файлов занята".into())
}
#[tauri::command]
fn product_manager_download(
    window:tauri::WebviewWindow,
    sessions:State<'_,SessionWindowState>,
    state:State<'_,ConsentState>,request_id:String,serial:u64,
    path:String,destination:String,
)->Result<(),String>{
    if !cfg!(feature="product-runtime") || cfg!(feature="host-only") || serial==0 ||
       !product_manager_remote_path(&path) {
        return Err("Недопустимый файл на удалённом компьютере".into())
    }
    if active_manager_request(&window,&sessions,&state)?!=request_id{
        return Err("Операция направлена другому сеансу".into())
    }
    let folder=eloneal_agent::product_file_manager::directory(&destination)?;
    manager_sender(&state,&request_id)?.try_send(
        eloneal_agent::ProductFileWork::ManagerDownload{
            request_id,serial,path,destination:folder.to_string_lossy().to_string()
        }).map_err(|_|"Очередь загрузки файлов занята".into())
}

#[tauri::command]
async fn product_file_pick(
    state:State<'_,ConsentState>,request_id:String,
)->Result<(),String>{
    if !cfg!(feature="product-runtime") || cfg!(feature="host-only") || !valid_request_id(&request_id){
        return Err("Отправка файлов из Host-версии недоступна".into());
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
    if !cfg!(feature="product-runtime") || cfg!(feature="host-only") || !valid_request_id(&request_id){
        return Err("Перетаскивание файлов из Host-версии недоступно".into())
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
        .manage(SessionWindowState::default())
        .manage(product_screen::FrameStore::default())
        .on_window_event(|window,event| {
            if let Some(request)=window.label().strip_prefix("session-"){
                // Only the foreground session may exchange local OS clipboard
                // text. Focusing one viewer never authorizes other sessions.
                if let tauri::WindowEvent::Focused(focused)=event {
                    #[cfg(feature="product-runtime")]
                    eloneal_agent::set_clipboard_focus(request,*focused);
                }
                if let tauri::WindowEvent::CloseRequested{api,..}=event {
                    let state=window.state::<SessionWindowState>();
                    if let Ok(current)=state.0.lock(){
                        if let Some(ctx)=current.get(request){
                            // Close only this exact session, never another
                            // viewer window or the server link.
                            api.prevent_close();
                            let _=window.app_handle().emit_to(
                                "main","er-session-window-close-requested",
                                json!({"request_id":ctx.request_id}));
                        }
                    };
                } else if matches!(event,tauri::WindowEvent::Destroyed) {
                    #[cfg(feature="product-runtime")]
                    eloneal_agent::set_clipboard_focus(request,false);
                    // Unexpected OS/WebView teardown must not leave a ghost
                    // session slot that cannot be reopened from the Operator.
                    let state=window.state::<SessionWindowState>();
                    let retired=state.0.lock().ok()
                        .and_then(|mut current|current.remove(request));
                    if let Some(ctx)=retired {
                        let _=window.app_handle().emit_to(
                            "main","er-session-window-close-requested",
                            json!({"request_id":ctx.request_id}));
                    }
                }
                return;
            }
            if window.label()=="main" &&
               matches!(event,tauri::WindowEvent::CloseRequested { .. } | tauri::WindowEvent::Destroyed) {
                #[cfg(feature="stage7-native-candidate")]
                window.state::<stage7_candidate::Stage7State>().stop();
                let state=window.state::<ConsentState>();
                if let Ok(active)=state.actions.lock(){
                    if let Some(owner)=active.as_ref(){owner.control.stop();}
                }
                if matches!(event,tauri::WindowEvent::CloseRequested { .. }){
                    // The main window owns the process; never leave an orphan
                    // viewer running after the operator closes the application.
                    window.app_handle().exit(0);
                }
            }
        });
    #[cfg(feature="stage7-native-candidate")]
    let builder=builder.manage(stage7_candidate::Stage7State::default())
        .invoke_handler(tauri::generate_handler![
            package_status, prepare_identity, load_saved_server, start_consent,
        product_session_window_open, product_session_window_context, product_session_window_close,
        installed_service_status, installed_service_request, installed_service_finish, installed_service_update, installed_service_uninstall, installed_service_launch, installed_service_ready,
        product_file_manager_window_open,product_file_manager_window_context,
        product_manager_local_list,product_manager_local_edit,product_manager_remote,
        product_manager_upload,product_manager_download,
            generate_host_package, address_book::book_list, address_book::book_add, address_book::book_edit,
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
        product_session_window_open, product_session_window_context, product_session_window_close,
        installed_service_status, installed_service_request, installed_service_finish, installed_service_update, installed_service_uninstall, installed_service_launch, installed_service_ready,
        product_file_manager_window_open,product_file_manager_window_context,
        product_manager_local_list,product_manager_local_edit,product_manager_remote,
        product_manager_upload,product_manager_download,
        generate_host_package, address_book::book_list, address_book::book_add, address_book::book_edit,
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
    fn host_package_origin_is_not_a_credential() {
        assert!(validate_server("https://remote.example.com:43871").is_ok());
        assert!(validate_server("https://user:pass@remote.example.com:43871").is_err());
        assert!(validate_server("http://remote.example.com:43871").is_err());
    }

    #[test]
    fn only_exact_local_actions_are_exposed() {
        if cfg!(feature="host-only") {
            assert!(command_line("request", "241420740").is_err());
        } else {
            assert_eq!(
                command_line("request", "241420740").unwrap(),
                "request 241420740"
            );
        }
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
