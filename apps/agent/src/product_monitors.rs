//! Session-local monitor discovery and desktop geometry. Names and layouts
//! are sent only inside the separately authorized, peer-pinned E2E input TLS.
//! The selected monitor is a Windows DISPLAY number, not enumeration order.
use serde::{Serialize,Deserialize};
use std::{ffi::c_void,mem::size_of};
use windows_capture::monitor::Monitor;
use windows_sys::Win32::Graphics::Gdi::{DEVMODEW,EnumDisplaySettingsW};

const MONITORINFOF_PRIMARY:u32=1;
const MAX_MONITORS:usize=16;
#[repr(C)]
#[derive(Clone,Copy,Default)]
struct Rect{left:i32,top:i32,right:i32,bottom:i32}
#[repr(C)]
#[derive(Clone,Copy,Default)]
struct WinMonitorInfo{size:u32,monitor:Rect,work:Rect,flags:u32}
#[link(name="user32")]
unsafe extern "system" {
    fn GetMonitorInfoW(handle:*mut c_void,info:*mut WinMonitorInfo)->i32;
    fn GetSystemMetrics(index:i32)->i32;
}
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
/// Read the actual Windows display orientation. Portrait dimensions alone
/// are not evidence of a rotated DXGI texture (e.g. a native portrait panel).
/// EnumDisplaySettingsW uses the exact GDI name of this selected monitor.
fn display_rotation(monitor:&Monitor)->Result<u16,String>{
    let device=monitor.device_name()
        .map_err(|_|"Unable to read Windows display device name")?;
    let mut name:Vec<u16>=device.encode_utf16().collect();
    name.push(0);
    let mut mode=DEVMODEW::default();
    mode.dmSize=std::mem::size_of::<DEVMODEW>() as u16;
    let ok=unsafe{EnumDisplaySettingsW(name.as_ptr(),0xFFFF_FFFF,&mut mode)};
    if ok==0{return Err("Unable to read current monitor orientation".into())}
    let rotation=unsafe{mode.Anonymous1.Anonymous2.dmDisplayOrientation};
    match rotation{
        0=>Ok(0),1=>Ok(90),2=>Ok(180),3=>Ok(270),
        _=>Err("Windows reported unsupported monitor orientation".into()),
    }
}

pub(crate) fn enumerate()->Result<Vec<MonitorDetails>,String>{
    let available=Monitor::enumerate().map_err(|_|"Windows monitor enumeration failed")?;
    if available.is_empty() || available.len()>MAX_MONITORS{
        return Err("Unsupported number of active monitors".into())
    }
    let mut list=Vec::with_capacity(available.len());
    for monitor in available{
        let id=monitor.index().map_err(|_|"Windows display ID unavailable")?;
        if id==0 || id>u16::MAX as usize{return Err("Unsupported monitor number".into())}
        let mut info=WinMonitorInfo{size:size_of::<WinMonitorInfo>() as u32,
            ..WinMonitorInfo::default()};
        if unsafe{GetMonitorInfoW(monitor.as_raw_hmonitor(),&mut info)}==0{
            return Err("Windows monitor coordinates unavailable".into())
        }
        let width=(i64::from(info.monitor.right)-i64::from(info.monitor.left))
            .try_into().map_err(|_|"Invalid monitor width")?;
        let height=(i64::from(info.monitor.bottom)-i64::from(info.monitor.top))
            .try_into().map_err(|_|"Invalid monitor height")?;
        if width<2 || height<2 || width>16384 || height>16384 {
            return Err("Unsupported monitor dimensions".into())
        }
        let name=monitor.name().ok().filter(|s|!s.trim().is_empty())
            .or_else(||monitor.device_name().ok())
            .unwrap_or_else(||format!("Экран {id}"));
        if list.iter().any(|entry:&MonitorDetails|entry.id==id as u16){
            return Err("Duplicate Windows monitor ID".into())
        }
        let rotation=display_rotation(&monitor)?;
        list.push(MonitorDetails{id:id as u16,name,width,height,
            left:info.monitor.left,top:info.monitor.top,
            primary:info.flags&MONITORINFOF_PRIMARY!=0,rotation});
    }
    list.sort_by_key(|entry|entry.id);
    Ok(list)
}
pub(crate) fn primary()->Result<MonitorDetails,String>{
    enumerate()?.into_iter().find(|entry|entry.primary)
        .ok_or_else(||"No primary display available".into())
}
pub(crate) fn resolve(id:u16)->Result<MonitorDetails,String>{
    enumerate()?.into_iter().find(|entry|entry.id==id)
        .ok_or_else(||"Selected monitor is disconnected".into())
}
pub(crate) fn capture_monitor(id:u16)->Result<Monitor,String>{
    Monitor::enumerate().map_err(|_|"Display enumeration failed".to_owned())?
        .into_iter().find(|monitor|monitor.index().ok()==Some(id as usize))
        .ok_or_else(||"Display was disconnected".into())
}
pub(crate) fn catalog(selected:u16)->Result<MonitorCatalog,String>{
    let screens=enumerate()?;
    let selected=if screens.iter().any(|item|item.id==selected){selected}
        else{screens.iter().find(|item|item.primary).map_or(screens[0].id,|m|m.id)};
    let (broker,capture)=crate::secure_input::diagnostics();
    Ok(MonitorCatalog{selected,screens,
        session_locked:crate::session_lock::is_locked(),
        secure_desktop:Some(crate::secure_input::winlogon_active()),
        secure_desktop_status:Some(broker.to_owned()),
        secure_capture_status:Some(capture.to_owned()),
        input_status:None})
}
/// Normalized MOUSEEVENTF_ABSOLUTE coordinates for the entire Windows virtual
/// desktop, not only primary display. Screen dimensions may be downscaled by
/// the media encoder; geometry is mapped back to the physical display.
pub(crate) fn virtual_point(m:&MonitorDetails,px:u16,py:u16,
    encoded_width:u16,encoded_height:u16)->Result<(i32,i32),String>{
    if encoded_width<2 || encoded_height<2 || px>=encoded_width || py>=encoded_height {
        return Err("Invalid screen pointer geometry".into())
    }
    let vx=unsafe{GetSystemMetrics(76)}; // SM_XVIRTUALSCREEN
    let vy=unsafe{GetSystemMetrics(77)}; // SM_YVIRTUALSCREEN
    let vw=unsafe{GetSystemMetrics(78)}; // SM_CXVIRTUALSCREEN
    let vh=unsafe{GetSystemMetrics(79)}; // SM_CYVIRTUALSCREEN
    if vw<2 || vh<2{return Err("Windows virtual desktop unavailable".into())}
    let x=i64::from(m.left)+i64::from(px)*(i64::from(m.width)-1)
        /i64::from(encoded_width-1);
    let y=i64::from(m.top)+i64::from(py)*(i64::from(m.height)-1)
        /i64::from(encoded_height-1);
    let nx=(x-i64::from(vx))*65535/i64::from(vw-1);
    let ny=(y-i64::from(vy))*65535/i64::from(vh-1);
    if !(0..=65535).contains(&nx) || !(0..=65535).contains(&ny){
        return Err("Pointer is outside current virtual desktop".into())
    }
    Ok((nx as i32,ny as i32))
}
