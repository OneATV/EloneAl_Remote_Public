//! Shared Windows diagnostic agent entry points for the Tauri desktop.
//! Native product screen updates are private to authenticated E2E sessions.
pub mod hello;
#[cfg(any(windows, target_os = "macos"))]
pub mod consent_control;
#[cfg(windows)]
pub mod identity;
#[cfg(windows)]
pub mod host_profile;
#[cfg(any(windows, target_os = "macos"))]
pub mod link;
#[cfg(windows)]
pub use link::{ProductScreenTile,ProductInputEvent,ProductFileWork};
#[cfg(any(all(windows,feature="product-session"),target_os="macos"))]
pub use link::ProductPasswordAttempt;
#[cfg(target_os = "macos")]
pub mod macos_identity;
#[cfg(target_os = "macos")]
use macos_identity as identity;
#[cfg(any(windows, target_os = "macos"))]
pub mod registration;
// Cursor composition works in the normal Host and installed Winlogon helper.
#[cfg(windows)]
pub mod cursor_overlay;

// Native Windows DXGI desktop tile capture and lossless WebP encoder.
// Kept native-private: only a granted, cancellable session owner may drive it.
#[cfg(all(windows, feature="product-media"))]
mod product_media;
#[cfg(all(windows,feature="product-media"))]
mod product_monitors;
// Read-only Windows session lock status; no privileges or login input.
#[cfg(all(windows,feature="product-media"))]
mod session_lock;
#[cfg(all(windows,feature="product-session"))]
mod secure_input;
#[cfg(all(windows, feature="product-session"))]
mod product_input;
#[cfg(all(windows, feature="product-session"))]
mod product_clipboard;
#[cfg(any(all(windows,feature="product-session"),target_os="macos"))]
mod product_files;
#[cfg(target_os="macos")]
#[path="macos_file_manager_disabled.rs"]
mod product_file_manager;
#[cfg(target_os="macos")]
pub use link::ProductFileWork;
#[cfg(windows)]
pub mod product_file_manager;
#[cfg(all(windows,feature="product-session"))]
pub mod product_password;
#[cfg(target_os="macos")]
#[path="macos_password.rs"]
pub mod product_password;

// Called only by the owning Operator's native Tauri window focus events.
// The E2E input workers independently enforce active request authorization.
#[cfg(all(windows,feature="product-session"))]
pub fn set_clipboard_focus(request:&str,focused:bool){
    if request.len()==64 && request.bytes().all(|b|b.is_ascii_hexdigit()) {
        product_clipboard::set_focused_session(request,focused);
    }
}

#[cfg(windows)]
pub fn run_gui_consent(
    server: &str,
    actions: std::sync::mpsc::Receiver<(String, std::time::Instant)>,
    events: std::sync::mpsc::Sender<serde_json::Value>,
    expected_id: String,
    trusted: Option<&identity::tls_desktop::TrustedMaterial>,
    control: &consent_control::ConsentControl,
    frames: Option<std::sync::mpsc::SyncSender<ProductScreenTile>>,
    input_events: Option<std::sync::Arc<std::sync::Mutex<std::sync::mpsc::Receiver<ProductInputEvent>>>>,
    file_events: Option<std::sync::Arc<std::sync::Mutex<std::sync::mpsc::Receiver<ProductFileWork>>>>,
    #[cfg(feature="product-session")]
    password_attempts: Option<std::sync::mpsc::Receiver<ProductPasswordAttempt>>,
) -> Result<(), Box<dyn std::error::Error>> {
    link::run_consent_ui(server, actions, events, &expected_id, trusted, control, frames, input_events, file_events,
        #[cfg(feature="product-session")]
        password_attempts)
}

// Native diagnostic integration for the owner's development network.
#[cfg(all(windows, feature = "stage7-native-candidate"))]
mod stage7_native_owner;

// Explicitly read-only pilot package status for the desktop. Does not
// create or enroll an identity, start bootstrap, or grant a session.
#[cfg(all(windows,feature="stage7-native-candidate"))]
pub fn stage7_package_status()->serde_json::Value{
    let mut status=stage7_native_owner::inspect();
    status["network_admitted"]=serde_json::Value::Bool(true);
    status
}

// Diagnostic composition API. The existing native profile, registration,
// TLS, Authority and consent checks remain mandatory.
// All ownership is native, with no externally supplied trust parameters.
#[cfg(all(windows,feature="stage7-native-candidate"))]
pub struct Stage7DesktopRun(stage7_native_owner::DesktopRun);

#[cfg(all(windows,feature="stage7-native-candidate"))]
impl Stage7DesktopRun{
    pub fn start()->Result<Self,&'static str>{
        stage7_native_owner::DesktopRun::start().map(Self).map_err(|_|"stage7_start_denied")
    }
    pub fn request(&self,id:&str)->Result<(),&'static str>{
        self.0.request(id).map_err(|_|"stage7_request_denied")
    }
    pub fn stop(&self){self.0.stop();}
    pub fn finished(&self)->bool{self.0.finished()}
    pub fn status(&self)->Result<&'static str,&'static str>{
        self.0.status().map_err(|_|"stage7_status_unavailable")
    }
    pub fn screen_after(&self,after:u64)->Result<serde_json::Value,&'static str>{
        self.0.screen_after(after).map_err(|_|"stage7_frame_unavailable")
    }
    pub fn collect(self)->Result<serde_json::Value,&'static str>{
        self.0.collect().map_err(|_|"stage7_result_unavailable")
    }
}

#[cfg(target_os = "macos")]
#[path = "macos_monitors.rs"]
mod product_monitors;

#[cfg(target_os = "macos")]
mod macos_capture;

#[cfg(target_os = "macos")]
pub fn macos_screen_permission(request:bool)->bool{macos_capture::permission(request)}

#[cfg(target_os="macos")]
pub fn macos_webkit_supports_webp()->bool{macos_capture::webkit_supports_webp()}

#[cfg(target_os = "macos")]
pub fn macos_accessibility(request:bool)->bool{macos_capture::accessibility(request)}

#[cfg(target_os="macos")]
mod macos_clipboard;
#[cfg(target_os="macos")]
pub fn macos_clipboard_focus(id:&str,focused:bool){macos_clipboard::set_focus(id,focused);}
