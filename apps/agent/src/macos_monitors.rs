//! Shared wire-compatible monitor metadata for the macOS viewer.
use serde::{Serialize,Deserialize};
#[derive(Debug,Clone,Serialize,Deserialize)]
pub(crate) struct MonitorDetails{
    pub id:u16,
    pub name:String,
    pub width:u32,
    pub height:u32,
    pub left:i32,
    pub top:i32,
    pub primary:bool,
    /// Current Windows display rotation in clockwise degrees: 0/90/180/270.
    pub rotation:u16,
}
#[derive(Debug,Clone,Serialize,Deserialize)]
pub(crate) struct MonitorCatalog{
    pub selected:u16,
    pub screens:Vec<MonitorDetails>,
    // Windows lock state is observational; the portable Host cannot inject
    // input into Winlogon. Unknown is not silently reported as unlocked.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub session_locked:Option<bool>,
    // True when the installed SYSTEM broker sees Winlogon, including UAC
    // on an otherwise unlocked Windows console session.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub secure_desktop:Option<bool>,
    // Non-sensitive operational state of the installed SYSTEM broker.
    // Useful when service liveness is green but secure KVM is unavailable.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub secure_desktop_status:Option<String>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub secure_capture_status:Option<String>,
    // Optional Host-only diagnostic from the E2E input worker. Informational;
    // never a permission grant, and never forwarded through Relay plaintext.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub input_status:Option<String>,
}
