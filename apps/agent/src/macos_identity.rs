//! Persistent per-user Ed25519 seed in the macOS login Keychain.
//! Uses the classic Security.framework API available on High Sierra.
use ring::{rand::{SecureRandom, SystemRandom}, signature::Ed25519KeyPair};
use std::{error::Error, ffi::c_void, ptr};
use zeroize::{Zeroize, Zeroizing};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
#[cfg(not(feature="macos-host-only"))]
const SERVICE: &[u8] = b"ru.eloneal.remote";
#[cfg(feature="macos-host-only")]
const SERVICE: &[u8] = b"ru.eloneal.remote.host";
const ACCOUNT: &[u8] = b"device-ed25519-v1";
const PASSWORD_ACCOUNT: &[u8] = b"unattended-password-argon2id-v1";
const NOT_FOUND: i32 = -25300;
const DUPLICATE: i32 = -25299;

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecKeychainFindGenericPassword(
        keychain: *const c_void, service_len: u32, service: *const u8,
        account_len: u32, account: *const u8, password_len: *mut u32,
        password_data: *mut *mut c_void, item: *mut *mut c_void,
    ) -> i32;
    fn SecKeychainAddGenericPassword(
        keychain: *const c_void, service_len: u32, service: *const u8,
        account_len: u32, account: *const u8, password_len: u32,
        password_data: *const c_void, item: *mut *mut c_void,
    ) -> i32;
    fn SecKeychainItemFreeContent(attributes: *mut c_void, data: *mut c_void) -> i32;
    fn SecKeychainItemModifyAttributesAndData(item:*mut c_void,attributes:*const c_void,len:u32,data:*const c_void)->i32;
    fn SecKeychainItemDelete(item:*mut c_void)->i32;
}

#[link(name="CoreFoundation",kind="framework")]
extern "C"{fn CFRelease(item:*const c_void);}
struct KeychainItem(*mut c_void);
impl Drop for KeychainItem{fn drop(&mut self){if !self.0.is_null(){unsafe{CFRelease(self.0);}}}}
fn find_item(account:&[u8])->Result<Option<KeychainItem>>{
    let mut item=ptr::null_mut();
    let status=unsafe{SecKeychainFindGenericPassword(ptr::null(),SERVICE.len() as u32,SERVICE.as_ptr(),
        account.len() as u32,account.as_ptr(),ptr::null_mut(),ptr::null_mut(),&mut item)};
    if status==NOT_FOUND{return Ok(None)}
    if status!=0{return Err(format!("Keychain lookup failed (OSStatus {status})").into())}
    if item.is_null(){return Err("Keychain item missing".into())}
    Ok(Some(KeychainItem(item)))
}
pub(crate) fn password_verifier()->Result<Option<Zeroizing<Vec<u8>>>>{
    load_item(PASSWORD_ACCOUNT,4096)
}
pub(crate) fn store_password_verifier(bytes:&[u8])->Result<()>{
    if bytes.is_empty()||bytes.len()>4096{return Err("Invalid password verifier".into())}
    let modify=|item:&KeychainItem|->Result<()>{
        let status=unsafe{SecKeychainItemModifyAttributesAndData(item.0,ptr::null(),
            u32::try_from(bytes.len())?,bytes.as_ptr().cast())};
        if status!=0{return Err(format!("Keychain update failed (OSStatus {status})").into())}
        Ok(())
    };
    if let Some(item)=find_item(PASSWORD_ACCOUNT)?{return modify(&item)}
    let status=unsafe{SecKeychainAddGenericPassword(ptr::null(),SERVICE.len() as u32,SERVICE.as_ptr(),
        PASSWORD_ACCOUNT.len() as u32,PASSWORD_ACCOUNT.as_ptr(),u32::try_from(bytes.len())?,
        bytes.as_ptr().cast(),ptr::null_mut())};
    if status==0{return Ok(())}
    if status==DUPLICATE{
        return modify(&find_item(PASSWORD_ACCOUNT)?.ok_or("Keychain password item missing")?);
    }
    Err(format!("Keychain password creation failed (OSStatus {status})").into())
}
pub(crate) fn delete_password_verifier()->Result<()>{
    let Some(item)=find_item(PASSWORD_ACCOUNT)? else{return Ok(())};
    let status=unsafe{SecKeychainItemDelete(item.0)};
    if status!=0{return Err(format!("Keychain password deletion failed (OSStatus {status})").into())}
    Ok(())
}
struct PasswordBuffer {
    data: *mut c_void,
    len: u32,
}
impl Drop for PasswordBuffer {
    fn drop(&mut self) {
        if !self.data.is_null() {
            unsafe {
                std::slice::from_raw_parts_mut(self.data.cast::<u8>(), self.len as usize).zeroize();
                SecKeychainItemFreeContent(ptr::null_mut(), self.data);
            }
        }
    }
}

fn load_item(account: &[u8], max: usize) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut buffer = PasswordBuffer { data: ptr::null_mut(), len: 0 };
    let status = unsafe {
        SecKeychainFindGenericPassword(
            ptr::null(), SERVICE.len() as u32, SERVICE.as_ptr(),
            account.len() as u32, account.as_ptr(), &mut buffer.len,
            &mut buffer.data, ptr::null_mut(),
        )
    };
    if status == NOT_FOUND { return Ok(None); }
    if status != 0 { return Err(format!("Keychain read failed (OSStatus {status})").into()); }
    if buffer.len == 0 || buffer.len as usize > max || buffer.data.is_null() {
        return Err("Invalid Keychain identity; existing item preserved".into());
    }
    Ok(Some(Zeroizing::new(unsafe { std::slice::from_raw_parts(buffer.data.cast::<u8>(), buffer.len as usize) }.to_vec())))
}

fn add_item(account: &[u8], data: &[u8]) -> Result<()> {
    let status = unsafe {
        SecKeychainAddGenericPassword(
            ptr::null(), SERVICE.len() as u32, SERVICE.as_ptr(),
            account.len() as u32, account.as_ptr(), u32::try_from(data.len())?,
            data.as_ptr().cast(), ptr::null_mut(),
        )
    };
    match status {
        0 | DUPLICATE => Ok(()),
        _ => Err(format!("Keychain creation failed (OSStatus {status})").into()),
    }
}

pub(crate) fn registration_key() -> Result<Ed25519KeyPair> {
    let seed = load_item(ACCOUNT, 32)?.ok_or("Registration identity missing")?;
    Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| "Invalid Ed25519 seed".into())
}

pub(crate) fn prepare_registration_key() -> Result<Ed25519KeyPair> {
    if load_item(ACCOUNT, 32)?.is_none() {
        let seed = random::<32>()?;
        add_item(ACCOUNT, &*seed)?;
    }
    registration_key()
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0u8; N]);
    SystemRandom::new().fill(&mut *bytes).map_err(|_| "OS random generator failed")?;
    Ok(bytes)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
}

// Only public deployment and certificate caches live here.
fn identity_path() -> Result<std::path::PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let home = std::env::var_os("HOME").ok_or("HOME unavailable")?;
    let base=if cfg!(feature="macos-host-only") {
        "Library/Application Support/EloneAl/RemoteHost"
    }else{
        "Library/Application Support/EloneAl/Remote"
    };
    let dir = std::path::PathBuf::from(home).join(base);
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    Ok(dir.join("identity"))
}

#[path = "identity/tls_provisioning.rs"]
mod tls_provisioning;
#[path = "identity/tls_desktop.rs"]
pub(crate) mod tls_desktop;
mod tls_identity;
#[path = "identity/tls_pins.rs"]
pub(crate) mod tls_pins;
#[path = "identity/session_authority.rs"]
mod session_authority;

/// Repeat verified registration and prepare native client certificate.
/// No session permission, private material or certificate bytes cross IPC.
pub fn prepare_certificate(relay: &str) -> Result<String> {
    let device = crate::registration::register(relay)?;
    tls_desktop::prepare_registered(relay, &device.device_id)?
        .ok_or("Authority certificate unavailable")?;
    Ok(device.device_id)
}

pub fn run_operator_control(
    relay: &str, expected_id: &str,
    input: std::sync::mpsc::Receiver<(String, std::time::Instant)>,
    events: std::sync::mpsc::Sender<serde_json::Value>,
    control: &crate::consent_control::ConsentControl,
    frames: std::sync::mpsc::SyncSender<crate::link::ProductScreenTile>,
    commands: std::sync::mpsc::Receiver<crate::link::ProductInputEvent>,
    files: std::sync::mpsc::Receiver<crate::link::ProductFileWork>,
    passwords:std::sync::mpsc::Receiver<crate::link::ProductPasswordAttempt>,
) -> Result<()> {
    let device = crate::registration::register(relay)?;
    if device.device_id != expected_id { return Err("Registered ID changed".into()); }
    let trusted = tls_desktop::prepare_registered(relay, expected_id)?
        .ok_or("Authority certificate unavailable")?;
    crate::link::run_consent_ui(relay, input, events, expected_id, Some(&trusted),
        control, Some(frames), Some(std::sync::Arc::new(std::sync::Mutex::new(commands))), Some(std::sync::Arc::new(std::sync::Mutex::new(files))),Some(passwords))
}
