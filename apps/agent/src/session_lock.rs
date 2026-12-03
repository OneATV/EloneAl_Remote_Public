//! Observational state of the current interactive Windows session.
//! No elevation, secure-desktop capture, password handling, or service is
//! performed here. WTS_SESSIONSTATE_UNKNOWN remains unknown.
use std::{mem::size_of,ptr::null_mut};
use windows_sys::Win32::System::RemoteDesktop::{
    WTSFreeMemory,WTSQuerySessionInformationW,WTSINFOEXW,WTSSessionInfoEx,
};

/// Some(true): locked, Some(false): unlocked, None: unobservable.
/// The current process runs in the interactive user's session. Windows 7's
/// historically reversed flags are intentionally not interpreted here.
pub(crate) fn is_locked()->Option<bool>{
    let mut buffer:*mut u16=null_mut();
    let mut bytes=0u32;
    let ok=unsafe{WTSQuerySessionInformationW(
        null_mut(),u32::MAX,WTSSessionInfoEx,&mut buffer,&mut bytes
    )};
    if ok==0 || buffer.is_null(){return None}
    let state=if (bytes as usize)>=size_of::<WTSINFOEXW>(){
        let info=unsafe{&*(buffer.cast::<WTSINFOEXW>())};
        if info.Level!=1 {None} else {
            let flag=unsafe{info.Data.WTSInfoExLevel1.SessionFlags};
            match flag {0=>Some(true),1=>Some(false),_=>None}
        }
    }else{None};
    unsafe{WTSFreeMemory(buffer.cast())};
    state
}
