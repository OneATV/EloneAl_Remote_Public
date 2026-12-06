//! macOS platform boundary: diagnostic connection and device registration.
//! No Windows DPAPI, Windows input APIs, or Host permissions are enabled.
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeResult {
    identity: String,
    version: String,
    registration_enabled: bool,
}

#[tauri::command]
async fn server_probe(server: String) -> Result<ProbeResult, String> {
    // Network I/O is blocking in the portable Hello client. Never block
    // WKWebView or Tauri's main thread while contacting a self-hosted Relay.
    if server.len() > 256 || server.trim() != server {
        return Err("Недопустимый HTTPS-адрес Relay".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let reply = eloneal_agent::hello::probe(&server)
            .map_err(|e| format!("TLS/Hello: {e}"))?;
        Ok(ProbeResult {
            identity: reply.server_identity,
            version: reply.version,
            registration_enabled: reply.registration_enabled,
        })
    })
    .await
    .map_err(|e| format!("Проверка прервана: {e}"))?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegistrationResult {
    device_id: String,
    created: bool,
}

#[tauri::command]
async fn register_device(server: String) -> Result<RegistrationResult, String> {
    if server.len() > 256 || server.trim() != server {
        return Err("Недопустимый HTTPS-адрес Relay".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        let reply = eloneal_agent::registration::register(&server)
            .map_err(|e| format!("Регистрация: {e}"))?;
        Ok(RegistrationResult { device_id: reply.device_id, created: reply.created })
    })
    .await
    .map_err(|e| format!("Регистрация прервана: {e}"))?
}

#[tauri::command]
async fn prepare_certificate(server: String) -> Result<String, String> {
    if server.len() > 256 || server.trim() != server {
        return Err("Недопустимый HTTPS-адрес Relay".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        eloneal_agent::macos_identity::prepare_certificate(&server)
            .map_err(|e| format!("Authority: {e}"))
    }).await.map_err(|e| format!("Authority: {e}"))?
}

mod operator;
mod address_book;
mod host_relay;

#[derive(Serialize)]
#[serde(rename_all="camelCase")]
struct HostBootstrap { server:String, device_id:String }

fn require_host_window(window:&tauri::WebviewWindow)->Result<(),String>{
    if !cfg!(feature="host-only") || window.label()!="main" {
        return Err("Команда доступна только главному окну Host-only".into());
    }
    Ok(())
}

/// Read the selected server from the Host-only profile, not from JS storage.
#[tauri::command]
fn host_relay_get(window:tauri::WebviewWindow)->Result<Option<String>,String>{
    require_host_window(&window)?;
    host_relay::load()
}

/// A changed server revokes the existing session before persisting a new
/// origin. A saved address never grants remote control or screen capture.
#[tauri::command]
fn host_relay_set(
    window:tauri::WebviewWindow,
    state:tauri::State<'_,operator::OperatorState>,
    server:String,
)->Result<String,String>{
    require_host_window(&window)?;
    let canonical=host_relay::validate(&server)?;
    let previous=host_relay::load()?;
    if previous.as_deref()==Some(canonical.as_str()) { return Ok(canonical) }
    operator::operator_stop(state)?;
    host_relay::save(&canonical)
}

/// In the receiving-only edition, device identity and TLS trust are bound to
/// the persisted HTTPS origin and prepared without granting OS permissions.
#[tauri::command]
async fn host_bootstrap(window:tauri::WebviewWindow)->Result<HostBootstrap,String>{
    require_host_window(&window)?;
    let server=host_relay::load()?.ok_or("Укажи адрес Relay в настройках Host-only")?;
    tauri::async_runtime::spawn_blocking(move||{
        let device_id=eloneal_agent::macos_identity::prepare_certificate(&server)
            .map_err(|e|format!("Host registration / Authority: {e}"))?;
        // Never return the old server's ID if the address changed during
        // network registration or certificate provisioning.
        if host_relay::load()?.as_deref()!=Some(server.as_str()){
            return Err("Адрес Relay изменился, повтори подключение".into());
        }
        Ok(HostBootstrap{server,device_id})
    }).await.map_err(|e|format!("Host initialization interrupted: {e}"))?
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(operator::OperatorState::default())
        .on_window_event(operator::window_event)
        .invoke_handler(tauri::generate_handler![server_probe, register_device, prepare_certificate, operator::operator_start, operator::operator_action, operator::operator_events, operator::operator_frames, operator::operator_input, operator::operator_stop, operator::session_open, operator::session_fullscreen, operator::session_end, operator::session_close, operator::host_permission, operator::host_accessibility,operator::file_choose_send,operator::file_decision,operator::file_cancel,operator::password_status,operator::password_set,operator::password_disable,operator::operator_password,address_book::book_list,address_book::book_add,address_book::book_edit,host_relay_get,host_relay_set,host_bootstrap])
        .run(tauri::generate_context!())
        .expect("Не удалось запустить EloneAl Remote для macOS");
}
