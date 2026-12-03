//! Installed console-session bridge for protected desktop status, input, and
//! bounded screen pixels. Every operation requires an installed Host image.
//! Service-side callers must prove they are the installed client from a
//! protected image path and the active console session. Only the E2E host
//! invokes this bridge during a live E2E grant. UAC does NOT imply WTS lock.
//! No credential values, arbitrary commands or network sockets are accepted.
use std::{
    ffi::{c_void,OsStr},mem::size_of,os::windows::ffi::OsStrExt,
    path::PathBuf,ptr::{null,null_mut},thread,time::{Duration,Instant},
    cell::Cell,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput,INPUT,INPUT_0,KEYBDINPUT,INPUT_KEYBOARD,MOUSEINPUT,INPUT_MOUSE,
    KEYEVENTF_SCANCODE,KEYEVENTF_KEYUP,KEYEVENTF_EXTENDEDKEY,
    MOUSEEVENTF_MOVE,MOUSEEVENTF_ABSOLUTE,MOUSEEVENTF_VIRTUALDESK,
    MOUSEEVENTF_LEFTDOWN,MOUSEEVENTF_LEFTUP,
    MOUSEEVENTF_RIGHTDOWN,MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_MIDDLEDOWN,MOUSEEVENTF_MIDDLEUP,
};
const BAD:*mut c_void=-1isize as *mut c_void;
const PIPE_ACCESS_DUPLEX:u32=3;
const PIPE_TYPE_MESSAGE:u32=4;
const PIPE_READMODE_MESSAGE:u32=2;
const PIPE_REJECT_REMOTE_CLIENTS:u32=8;
const FILE_FLAG_FIRST_PIPE_INSTANCE:u32=0x80000;
const OPEN_EXISTING:u32=3;
const PROCESS_QUERY_LIMITED_INFORMATION:u32=0x1000;
const TOKEN_ACCESS:u32=0x000F01FF;
const TOKEN_PRIMARY:u32=1;
const SECURITY_IMPERSONATION:u32=2;
const TOKEN_SESSION_ID:u32=12;
const STILL_ACTIVE:u32=259;
const GENERIC_READ_WRITE:u32=0xC0000000;
const DESKTOP_ALL_ACCESS:u32=0x000F01FF;
const DESKTOP_READOBJECTS:u32=0x0001;
const UOI_NAME:i32=2;
const FRAME_CHUNK:usize=32768;
pub(super) type CaptureFrame=super::secure_desktop_capture::Frame;
fn pipe_write(handle:*mut c_void,payload:&[u8])->bool{
    for part in payload.chunks(FRAME_CHUNK){
        let mut wrote=0u32;
        if unsafe{WriteFile(handle,part.as_ptr().cast(),part.len() as u32,
            &mut wrote,null_mut())}==0 || wrote!=part.len() as u32{return false}
    }
    true
}
fn pipe_read(handle:*mut c_void,buffer:&mut [u8],deadline:Instant)->bool{
    // Framed message-mode pipe. The peer sends at most 32 KiB per message.
    for part in buffer.chunks_mut(FRAME_CHUNK){
        while Instant::now()<deadline{
            let mut available=0u32;
            if unsafe{PeekNamedPipe(handle,null_mut(),0,null_mut(),
                &mut available,null_mut())}==0{return false}
            if available as usize>=part.len(){break}
            // The protected frame is split into many 32KiB messages;
            // do not impose a Windows scheduler tick for every chunk.
            thread::yield_now();
        }
        if Instant::now()>=deadline{return false}
        let mut received=0u32;
        if unsafe{ReadFile(handle,part.as_mut_ptr().cast(),part.len() as u32,
            &mut received,null_mut())}==0 || received!=part.len() as u32{
            return false
        }
    }
    true
}
#[repr(C)]
struct SecurityAttributes{len:u32,descriptor:*mut c_void,inherit:i32}
#[repr(C)]
struct StartupInfo{
    cb:u32,reserved:*mut u16,desktop:*mut u16,title:*mut u16,
    x:u32,y:u32,x_size:u32,y_size:u32,x_chars:u32,y_chars:u32,
    fill:u32,flags:u32,show:u16,reserved2:u16,bytes:*mut u8,
    stdin:*mut c_void,stdout:*mut c_void,stderr:*mut c_void,
}
#[repr(C)]
struct ProcessInfo{process:*mut c_void,thread:*mut c_void,pid:u32,thread_id:u32}
#[repr(C)]
#[derive(Clone,Copy)]
struct Luid{low:u32,high:i32}
#[repr(C)]
struct LuidAttr{luid:Luid,attributes:u32}
#[repr(C)]
struct TokenPrivileges{count:u32,entry:LuidAttr}
#[link(name="advapi32")]
unsafe extern "system"{
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl:*const u16,revision:u32,out:*mut *mut c_void,size:*mut u32)->i32;
    fn OpenProcessToken(process:*mut c_void,access:u32,token:*mut *mut c_void)->i32;
    fn LookupPrivilegeValueW(system:*const u16,name:*const u16,luid:*mut Luid)->i32;
    fn AdjustTokenPrivileges(token:*mut c_void,disable:i32,
        new:*const TokenPrivileges,length:u32,previous:*mut c_void,
        returned:*mut u32)->i32;
    fn DuplicateTokenEx(token:*mut c_void,access:u32,security:*const c_void,
        level:u32,kind:u32,duplicate:*mut *mut c_void)->i32;
    fn SetTokenInformation(token:*mut c_void,kind:u32,
        data:*const c_void,length:u32)->i32;
    fn CreateProcessAsUserW(token:*mut c_void,exe:*const u16,command:*mut u16,
        process_security:*const c_void,thread_security:*const c_void,
        inherit:i32,flags:u32,environment:*const c_void,dir:*const u16,
        startup:*const StartupInfo,info:*mut ProcessInfo)->i32;
}
#[link(name="kernel32")]
unsafe extern "system"{
    fn GetCurrentProcess()->*mut c_void;
    fn GetCurrentProcessId()->u32;
    fn WTSGetActiveConsoleSessionId()->u32;
    fn ProcessIdToSessionId(pid:u32,session:*mut u32)->i32;
    fn OpenProcess(access:u32,inherit:i32,pid:u32)->*mut c_void;
    fn QueryFullProcessImageNameW(process:*mut c_void,flags:u32,
        buf:*mut u16,size:*mut u32)->i32;
    fn GetExitCodeProcess(handle:*mut c_void,exit_code:*mut u32)->i32;
    fn CreateNamedPipeW(name:*const u16,open:u32,mode:u32,instances:u32,
        out_size:u32,in_size:u32,timeout:u32,security:*const SecurityAttributes)->*mut c_void;
    fn ConnectNamedPipe(handle:*mut c_void,overlapped:*mut c_void)->i32;
    fn GetNamedPipeServerProcessId(handle:*mut c_void,pid:*mut u32)->i32;
    fn GetNamedPipeClientProcessId(handle:*mut c_void,pid:*mut u32)->i32;
    fn PeekNamedPipe(pipe:*mut c_void,buffer:*mut c_void,length:u32,
        read:*mut u32,available:*mut u32,left:*mut u32)->i32;
    fn CreateFileW(name:*const u16,access:u32,share:u32,security:*const c_void,
        disposition:u32,flags:u32,template:*mut c_void)->*mut c_void;
    fn WriteFile(handle:*mut c_void,data:*const c_void,length:u32,
        written:*mut u32,overlapped:*mut c_void)->i32;
    fn ReadFile(handle:*mut c_void,data:*mut c_void,length:u32,
        read:*mut u32,overlapped:*mut c_void)->i32;
    fn GetLastError()->u32;
    fn CloseHandle(handle:*mut c_void)->i32;
    fn LocalFree(mem:*mut c_void)->*mut c_void;
}
#[link(name="user32")]
unsafe extern "system"{
    fn OpenInputDesktop(flags:u32,inherit:i32,access:u32)->*mut c_void;
    fn SetThreadDesktop(desktop:*mut c_void)->i32;
    fn CloseDesktop(desktop:*mut c_void)->i32;
    fn GetUserObjectInformationW(handle:*mut c_void,index:i32,
        buffer:*mut c_void,length:u32,needed:*mut u32)->i32;
}
fn wide(text:&OsStr)->Vec<u16>{text.encode_wide().chain(std::iter::once(0)).collect()}
fn text_wide(text:&str)->Vec<u16>{wide(OsStr::new(text))}
struct Handle(*mut c_void);
impl Handle{
    fn valid(ptr:*mut c_void)->Option<Self>{
        (!ptr.is_null()&&ptr!=BAD).then_some(Self(ptr))
    }
}
impl Drop for Handle{
    fn drop(&mut self){if !self.0.is_null() && self.0!=BAD{unsafe{CloseHandle(self.0);}}}
}
fn enable_privilege(token:*mut c_void,name:&str)->bool{
    let mut luid=Luid{low:0,high:0};
    let name=text_wide(name);
    if unsafe{LookupPrivilegeValueW(null(),name.as_ptr(),&mut luid)}==0{return false}
    let privileges=TokenPrivileges{count:1,
        entry:LuidAttr{luid,attributes:0x2}}; // SE_PRIVILEGE_ENABLED
    if unsafe{AdjustTokenPrivileges(token,0,&privileges,0,null_mut(),null_mut())}==0{
        return false
    }
    // AdjustTokenPrivileges may return success when nothing was assigned.
    (unsafe{GetLastError()}!=1300) // ERROR_NOT_ALL_ASSIGNED
}
fn worker_pipe(session:u32,service_pid:u32)->String{
    format!(r"\\.\pipe\EloneAlRemoteSecureInput.{session}.{service_pid}")
}
// UAC may switch the input desktop to Winlogon WITHOUT locking the user
// session. WTS lock state is therefore not an authorization condition.
// The SYSTEM helper validates the active desktop name immediately before
// every privileged key event, refusing ordinary Default-desktop input.
/// Only the protected installed copy, not the downloaded portable binary,
/// may send privileged keystrokes. Native consent and E2E are checked above.
pub(super) fn trusted_client(pipe:*mut c_void)->Option<u32>{
    let installed=super::installed_service::installed_image().ok()?.canonicalize().ok()?;
    let self_image=std::env::current_exe().ok()?.canonicalize().ok()?;
    if self_image!=installed{return None}
    let mut pid=0;
    if unsafe{GetNamedPipeClientProcessId(pipe,&mut pid)}==0 || pid==0{return None}
    let handle=Handle::valid(unsafe{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,pid)})?;
    let mut path=vec![0u16;32768];
    let mut size=path.len() as u32;
    if unsafe{QueryFullProcessImageNameW(handle.0,0,path.as_mut_ptr(),&mut size)}==0{return None}
    let image=PathBuf::from(String::from_utf16(&path[..size as usize]).ok()?)
        .canonicalize().ok()?;
    if image.to_string_lossy().to_lowercase()
        !=installed.to_string_lossy().to_lowercase(){return None}
    let mut session=0;
    if unsafe{ProcessIdToSessionId(pid,&mut session)}==0{return None}
    let console=unsafe{WTSGetActiveConsoleSessionId()};
    (session!=0 && console!=u32::MAX && session==console).then_some(session)
}
/// No modifier chords, text commands, mouse, SAS or general purpose keys.
pub(crate) fn allowed_scan(scan:u16)->bool{
    matches!(scan,0x01..=0x3a | 0x47..=0x53 | 0x5b | 0x5c)
}
fn worker_alive(handle:*mut c_void)->bool{
    let mut code=0u32;
    (unsafe{GetExitCodeProcess(handle,&mut code)}!=0) && code==STILL_ACTIVE
}
pub(super) struct Worker{session:u32,process:Handle,pipe:Handle}
impl Worker {
    fn start(session:u32)->Result<Self,&'static [u8;4]>{
        let self_exe=std::env::current_exe().map_err(|_|b"EPTH")?;
        let pid=unsafe{GetCurrentProcessId()};
        let mut token=null_mut();
        if unsafe{OpenProcessToken(GetCurrentProcess(),TOKEN_ACCESS,&mut token)}==0{
            return Err(b"ETOK")
        }
        let token=Handle::valid(token).ok_or(b"ETOK")?;
        for privilege in ["SeTcbPrivilege","SeAssignPrimaryTokenPrivilege","SeIncreaseQuotaPrivilege"]{
            if !enable_privilege(token.0,privilege){return Err(b"EPRV")}
        }
        let mut copied=null_mut();
        if unsafe{DuplicateTokenEx(token.0,TOKEN_ACCESS,null(),
            SECURITY_IMPERSONATION,TOKEN_PRIMARY,&mut copied)}==0{
            return Err(b"ETOK")
        }
        let copied=Handle::valid(copied).ok_or(b"ETOK")?;
        if unsafe{SetTokenInformation(copied.0,TOKEN_SESSION_ID,
            (&session as *const u32).cast(),size_of::<u32>() as u32)}==0{
            return Err(b"ESES")
        }
        let mut desk=text_wide(r"winsta0\default");
        let exe=wide(self_exe.as_os_str());
        let command=format!("\"{}\" --eloneal-secure-helper {session} {pid}",
            self_exe.display());
        let mut args=text_wide(&command);
        let startup=StartupInfo{cb:size_of::<StartupInfo>() as u32,
            reserved:null_mut(),desktop:desk.as_mut_ptr(),title:null_mut(),
            x:0,y:0,x_size:0,y_size:0,x_chars:0,y_chars:0,fill:0,flags:0,
            show:0,reserved2:0,bytes:null_mut(),stdin:null_mut(),
            stdout:null_mut(),stderr:null_mut()};
        let mut created=ProcessInfo{process:null_mut(),thread:null_mut(),pid:0,thread_id:0};
        if unsafe{CreateProcessAsUserW(copied.0,exe.as_ptr(),args.as_mut_ptr(),
            null(),null(),0,0,null(),null(),&startup,&mut created)}==0{
            return Err(b"EPRC")
        }
        let _thread=Handle::valid(created.thread).ok_or(b"EPRC")?;
        let process=Handle::valid(created.process).ok_or(b"EPRC")?;
        let name=text_wide(&worker_pipe(session,pid));
        // A SYSTEM-only pipe is created by the helper. The service checks
        // its actual server process PID before trusting any reply.
        let until=Instant::now()+Duration::from_secs(4);
        while Instant::now()<until && worker_alive(process.0){
            if let Some(pipe)=Handle::valid(unsafe{CreateFileW(name.as_ptr(),
                GENERIC_READ_WRITE,0,null(),OPEN_EXISTING,0,null_mut())}){
                let mut actual=0u32;
                if unsafe{GetNamedPipeServerProcessId(pipe.0,&mut actual)}!=0 &&
                    actual==created.pid{
                    return Ok(Self{session,process,pipe})
                }
                return Err(b"EIPC")
            }
            thread::sleep(Duration::from_millis(50));
        }
        Err(b"EIPC")
    }
    // The only helper command permitted beyond keyboard taps is a bounded
    // desktop-kind query. Never capture pixels or credentials in this channel.
    fn exchange(&mut self,message:[u8;4])->Option<[u8;4]>{
        let mut written=0;
        if unsafe{WriteFile(self.pipe.0,message.as_ptr().cast(),4,&mut written,null_mut())}==0 ||
            written!=4{return None}
        self.read_reply()
    }
    fn desktop_status(&mut self)->Option<[u8;4]>{
        self.exchange(*b"STAT")
    }
    fn capture(&mut self,rect:&[u8;16])->Result<CaptureFrame,&'static [u8;4]>{
        // Non-sensitive four-byte errors distinguish desktop attachment,
        // GDI capture, and IPC. No credentials or raw pixels enter diagnostics.
        if !pipe_write(self.pipe.0,b"SHOT") || !pipe_write(self.pipe.0,rect){
            return Err(b"EIPC")
        }
        let deadline=Instant::now()+Duration::from_secs(4);
        let mut kind=[0u8;4];
        if !pipe_read(self.pipe.0,&mut kind,deadline){return Err(b"EIPC")}
        match &kind{
            b"DATA"=>{},
            b"NDES"=>return Err(b"NDES"),
            b"NATT"=>return Err(b"NATT"),
            b"NGDI"=>return Err(b"NGDI"),
            _=>return Err(b"EIPC"),
        }
        let mut metadata=[0u8;8];
        if !pipe_read(self.pipe.0,&mut metadata,deadline){return Err(b"EIPC")}
        let width=u16::from_be_bytes([metadata[0],metadata[1]]);
        let height=u16::from_be_bytes([metadata[2],metadata[3]]);
        let length=u32::from_be_bytes(metadata[4..8].try_into().map_err(|_|b"EIPC")?) as usize;
        if width<2 || height<2 || width>1280 || height>720 ||
            length!=width as usize*height as usize*4{return Err(b"EIPC")}
        let mut pixels=zeroize::Zeroizing::new(vec![0u8;length]);
        if !pipe_read(self.pipe.0,&mut pixels,deadline){return Err(b"EIPC")}
        Ok(CaptureFrame{width,height,pixels})
    }
    fn pointer(&mut self,frame:&[u8;8])->bool{
        let opcode=b"MPTR";
        let mut written=0;
        if unsafe{WriteFile(self.pipe.0,opcode.as_ptr().cast(),4,
            &mut written,null_mut())}==0 || written!=4{return false}
        if !pipe_write(self.pipe.0,frame){return false}
        self.read_reply()==Some(*b"OKAY")
    }
    fn read_reply(&mut self)->Option<[u8;4]>{
        let deadline=Instant::now()+Duration::from_secs(2);
        while Instant::now()<deadline{
            let mut available=0u32;
            if unsafe{PeekNamedPipe(self.pipe.0,null_mut(),0,null_mut(),
                &mut available,null_mut())}==0{return None}
            if available>=4{
                let mut response=[0u8;4];
                let mut read=0;
                if unsafe{ReadFile(self.pipe.0,response.as_mut_ptr().cast(),4,
                    &mut read,null_mut())}==0 || read!=4{return None}
                return Some(response)
            }
            thread::yield_now();
        }
        None
    }
    fn key(&mut self,scan:u16,extended:bool,mods:u8)->bool{
        let mut message=[0u8;4];
        message[..2].copy_from_slice(&scan.to_be_bytes());
        message[2]=u8::from(extended);
        message[3]=mods;
        self.exchange(message)==Some(*b"OKAY")
    }
}
/// Report the actual interactive desktop after the same canonical installed
/// image/session checks used for keyboard requests. Never trust WTS lock state
/// for UAC; this probe runs inside the active session SYSTEM helper.
pub(super) fn status(pipe:*mut c_void,worker:&mut Option<Worker>)->&'static [u8;4]{
    // Four-byte stage codes are intentionally credential-free. An ER?1
    // service liveness response does not prove that the SYSTEM broker,
    // the console helper, or Winlogon are accessible.
    let Some(session)=trusted_client(pipe) else{return b"EIDT"};
    if worker.as_ref().is_some_and(|w|w.session!=session || !worker_alive(w.process.0)){
        *worker=None;
    }
    if worker.is_none(){
        match Worker::start(session){
            Ok(ready)=>*worker=Some(ready),
            Err(stage)=>return stage,
        }
    }
    let Some(active)=worker.as_mut() else{return b"EWRK"};
    match active.desktop_status(){
        Some(state) if &state==b"DWIN"=>b"DWIN",
        Some(state) if &state==b"DDEF"=>b"DDEF",
        Some(state) if &state==b"DUNK"=>b"DUNK",
        Some(_)=>b"EIPC",
        None=>{*worker=None;b"EIPC"}
    }
}
/// Read bounded pixels from the current Winlogon desktop only. The installed
/// client image and its active console session must both match.
pub(super) fn capture(pipe:*mut c_void,rect:&[u8;16],
    worker:&mut Option<Worker>)->Result<CaptureFrame,&'static [u8;4]>{
    let session=trusted_client(pipe).ok_or(b"EIDT")?;
    if worker.as_ref().is_some_and(|w|w.session!=session || !worker_alive(w.process.0)){
        *worker=None;
    }
    if worker.is_none(){*worker=Some(Worker::start(session)?);}
    let active=worker.as_mut().ok_or(b"EWRK")?;
    let result=active.capture(rect);
    // A transient Winlogon->Default switch isn't a broken IPC channel.
    if result.as_ref().err().is_some_and(|stage|*stage==b"EIPC"){
        *worker=None;
    }
    result
}
/// Service-side entry point. The E2E Host is the only caller in product code.
pub(super) fn input(pipe:*mut c_void,frame:&[u8;8],worker:&mut Option<Worker>)->bool{
    let Some(session)=trusted_client(pipe) else{return false};
    let scan=u16::from_be_bytes([frame[0],frame[1]]);
    if !allowed_scan(scan) || frame[2]>3 || frame[3]>15 ||
       frame[4..].iter().any(|&b|b!=0) ||
       (frame[3]&8!=0 && scan!=0x39) ||
       (frame[3]&6==6 && scan==0x53 && frame[2]&2!=0){
        return false
    }
    if frame[2]&1==0{return true}
    if worker.as_ref().is_some_and(|w|w.session!=session || !worker_alive(w.process.0)){
        *worker=None;
    }
    if worker.is_none(){*worker=Worker::start(session).ok();}
    let Some(active)=worker.as_mut() else{return false};
    // The helper separately checks that the current desktop is Winlogon
    // at the exact moment it injects. Ordinary Default desktop is denied.
    let delivered=active.key(scan,frame[2]&2!=0,frame[3]);
    if !delivered {
        // A failed desktop attach or stale input desktop must not poison
        // every later key: a fresh process retries on the next keypress.
        *worker=None;
    }
    delivered
}
/// Authenticated installed Host pointer input on Winlogon. No global
/// desktop input, wheel, arbitrary messages or external process commands.
pub(super) fn pointer(pipe:*mut c_void,frame:&[u8;8],
    worker:&mut Option<Worker>)->bool{
    let Some(session)=trusted_client(pipe) else{return false};
    if !valid_pointer(frame){return false}
    if worker.as_ref().is_some_and(|w|w.session!=session || !worker_alive(w.process.0)){
        *worker=None;
    }
    if worker.is_none(){*worker=Worker::start(session).ok();}
    let Some(active)=worker.as_mut() else{return false};
    let delivered=active.pointer(frame);
    if !delivered{*worker=None;}
    delivered
}
fn valid_pointer(frame:&[u8;8])->bool{
    if frame[7]!=0{return false}
    match frame[4]{
        1=>frame[5]==0 && frame[6]==0,
        2=>(1..=3).contains(&frame[5]) && frame[6]==1,
        _=>false,
    }
}
fn service_pipe()->Option<Handle>{
    let session=std::env::args().nth(2)?.parse::<u32>().ok()?;
    let service_pid=std::env::args().nth(3)?.parse::<u32>().ok()?;
    let name=text_wide(&worker_pipe(session,service_pid));
    let sddl=text_wide("D:P(A;;GA;;;SY)");
    let mut descriptor=null_mut();
    if unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl.as_ptr(),1,&mut descriptor,null_mut())}==0{return None}
    let security=SecurityAttributes{len:size_of::<SecurityAttributes>() as u32,
        descriptor,inherit:0};
    let handle=Handle::valid(unsafe{CreateNamedPipeW(
        name.as_ptr(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_REJECT_REMOTE_CLIENTS,
        // Framed Winlogon image chunks need space beyond liveness bytes.
        1,65536,65536,1000,&security,
    )});
    unsafe{LocalFree(descriptor);}
    handle
}
thread_local!{
    // Dedicated helper thread; no GUI windows/hooks may be created here.
    static INPUT_DESKTOP:Cell<*mut c_void>=const{Cell::new(null_mut())};
}
fn desktop_name(desktop:*mut c_void)->Option<String>{
    let mut name=[0u16;64];
    let mut needed=0u32;
    if unsafe{GetUserObjectInformationW(desktop,UOI_NAME,
        name.as_mut_ptr().cast(),(name.len()*size_of::<u16>()) as u32,&mut needed)}==0{
        return None
    }
    let count=name.iter().position(|&w|w==0)?;
    Some(String::from_utf16_lossy(&name[..count]))
}
fn active_desktop_kind()->&'static [u8;4]{
    let desktop=unsafe{OpenInputDesktop(0,0,DESKTOP_READOBJECTS)};
    if desktop.is_null(){return b"DUNK"}
    let name=desktop_name(desktop);
    unsafe{CloseDesktop(desktop);}
    match name.as_deref(){
        Some(value) if value.eq_ignore_ascii_case("Winlogon")=>b"DWIN",
        Some(value) if value.eq_ignore_ascii_case("Default")=>b"DDEF",
        _=>b"DUNK",
    }
}
fn attach_secure_desktop()->bool{
    let desktop=unsafe{OpenInputDesktop(0,0,DESKTOP_ALL_ACCESS)};
    if desktop.is_null(){return false}
    // Avoid privilege crossover on the ordinary user's desktop.
    let secure=desktop_name(desktop).as_deref()
        .is_some_and(|name|name.eq_ignore_ascii_case("Winlogon"));
    if !secure || unsafe{SetThreadDesktop(desktop)}==0{
        unsafe{CloseDesktop(desktop);}
        return false
    }
    INPUT_DESKTOP.with(|slot|{
        let old=slot.replace(desktop);
        if !old.is_null(){unsafe{CloseDesktop(old);}}
    });
    true
}
fn inject_key(scan:u16,extended:bool,mods:u8)->bool{
    if !allowed_scan(scan) || mods>15 ||
       (mods&8!=0 && scan!=0x39) ||
       (mods&6==6 && scan==0x53 && extended) {return false}
    if !attach_secure_desktop(){return false}
    let event=|s:u16,e:bool,up:bool|{
        let flags=KEYEVENTF_SCANCODE |
            (if e{KEYEVENTF_EXTENDEDKEY}else{0}) |
            (if up{KEYEVENTF_KEYUP}else{0});
        INPUT{r#type:INPUT_KEYBOARD,Anonymous:INPUT_0{
            ki:KEYBDINPUT{wVk:0,wScan:s,dwFlags:flags,time:0,dwExtraInfo:0}
        }}
    };
    let mut inputs=Vec::<INPUT>::with_capacity(10);
    // A single atomic SendInput batch preserves every modifier chord
    // without keeping privileged keys held between local RPCs.
    let modifiers=[(1,0x2a,false),(2,0x1d,false),
        (4,0x38,false),(8,0x5b,true)];
    for &(bit,key,ext) in &modifiers{
        if mods&bit!=0{inputs.push(event(key,ext,false))}
    }
    inputs.push(event(scan,extended,false));
    inputs.push(event(scan,extended,true));
    for &(bit,key,ext) in modifiers.iter().rev(){
        if mods&bit!=0{inputs.push(event(key,ext,true))}
    }
    (unsafe{SendInput(inputs.len() as u32,inputs.as_ptr(),
        size_of::<INPUT>() as i32)}==inputs.len() as u32)
}
fn inject_pointer(frame:[u8;8])->bool{
    if !valid_pointer(&frame) || !attach_secure_desktop(){return false}
    let x=u16::from_be_bytes([frame[0],frame[1]]) as i32;
    let y=u16::from_be_bytes([frame[2],frame[3]]) as i32;
    let mouse=|dx:i32,dy:i32,flags:u32|INPUT{
        r#type:INPUT_MOUSE,Anonymous:INPUT_0{mi:MOUSEINPUT{
            dx,dy,mouseData:0,dwFlags:flags,time:0,dwExtraInfo:0
        }}
    };
    let movement=mouse(x,y,MOUSEEVENTF_MOVE|MOUSEEVENTF_ABSOLUTE|
        MOUSEEVENTF_VIRTUALDESK);
    // Atomic click, not a held SYSTEM mouse button. An interrupted E2E
    // session cannot leave Winlogon dragging indefinitely.
    let mut inputs=vec![movement];
    if frame[4]==2 {
        let flags=match frame[5]{
            1=>(MOUSEEVENTF_LEFTDOWN,MOUSEEVENTF_LEFTUP),
            2=>(MOUSEEVENTF_RIGHTDOWN,MOUSEEVENTF_RIGHTUP),
            3=>(MOUSEEVENTF_MIDDLEDOWN,MOUSEEVENTF_MIDDLEUP),
            _=>return false,
        };
        inputs.push(mouse(0,0,flags.0));
        inputs.push(mouse(0,0,flags.1));
    }
    let injected=unsafe{
        SendInput(inputs.len() as u32,inputs.as_ptr(),size_of::<INPUT>() as i32)
    };
    injected==inputs.len() as u32
}
/// The helper exits if the service-owned pipe is closed. No credentials
/// are printed, saved, forwarded or passed on the command line.
pub fn helper_main()->i32{
    let Some(pipe)=service_pipe() else{return 1};
    let connected=unsafe{ConnectNamedPipe(pipe.0,null_mut())}!=0
        || unsafe{GetLastError()}==535;
    if !connected{return 1}
    loop{
        let mut message=[0u8;4];
        let mut read=0;
        if unsafe{ReadFile(pipe.0,message.as_mut_ptr().cast(),4,&mut read,null_mut())}==0
            || read!=4{break}
        if &message==b"MPTR"{
            let mut packet=[0u8;8];
            if !pipe_read(pipe.0,&mut packet,
                Instant::now()+Duration::from_secs(2)){break}
            let answer=if inject_pointer(packet){b"OKAY"}else{b"NOPE"};
            if !pipe_write(pipe.0,answer){break}
            continue
        }
        if &message==b"SHOT"{
            let mut rect=[0u8;16];
            if !pipe_read(pipe.0,&mut rect,
                Instant::now()+Duration::from_secs(2)){break}
            if active_desktop_kind()!=b"DWIN"{
                if !pipe_write(pipe.0,b"NDES"){break}
                continue
            }
            if !attach_secure_desktop(){
                if !pipe_write(pipe.0,b"NATT"){break}
                continue
            }
            if let Some(frame)=super::secure_desktop_capture::capture(rect){
                let len=frame.pixels.len() as u32;
                let mut header=[0u8;8];
                header[..2].copy_from_slice(&frame.width.to_be_bytes());
                header[2..4].copy_from_slice(&frame.height.to_be_bytes());
                header[4..8].copy_from_slice(&len.to_be_bytes());
                if !pipe_write(pipe.0,b"DATA") ||
                   !pipe_write(pipe.0,&header) ||
                   !pipe_write(pipe.0,&frame.pixels){break}
            }else if !pipe_write(pipe.0,b"NGDI"){break}
            continue
        }
        let answer:&[u8;4]=if &message==b"STAT"{
            active_desktop_kind()
        }else{
            let scan=u16::from_be_bytes([message[0],message[1]]);
            let valid=message[2]<=1 && message[3]<=15;
            let ok=valid && inject_key(scan,message[2]==1,message[3]);
            if ok{b"OKAY"}else{b"NOPE"}
        };
        let mut written=0;
        if unsafe{WriteFile(pipe.0,answer.as_ptr().cast(),4,&mut written,null_mut())}==0{break}
    }
    0
}
