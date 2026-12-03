//! Local-only installed-service liveness channel (protocol v1).
//!
//! This channel is NOT an authorization channel. It accepts only a fixed
//! read-only ping, never a request ID, password, token, input or screen data.
//! Future privileged requests must be separately bound to an authenticated,
//! time-limited consent owner. No remote clients may connect to this pipe.
use std::{
    ffi::{c_void,OsStr},
    os::windows::ffi::OsStrExt,
    ptr::null_mut,
    sync::atomic::{AtomicBool,Ordering},
    thread,
    time::{Duration,Instant},
};

const PIPE_NAME:&str=r"\\.\pipe\EloneAlRemoteService.v1";
const REQUEST:&[u8;4]=b"ER?1";
const RESPONSE:&[u8;4]=b"ER!1";
const ACK:&[u8;4]=b"ERA1";
const INVALID_HANDLE:*mut c_void=-1isize as *mut c_void;
const PIPE_ACCESS_DUPLEX:u32=0x0000_0003;
const FILE_FLAG_FIRST_PIPE_INSTANCE:u32=0x0008_0000;
const PIPE_TYPE_MESSAGE:u32=0x0000_0004;
const PIPE_READMODE_MESSAGE:u32=0x0000_0002;
const PIPE_REJECT_REMOTE_CLIENTS:u32=0x0000_0008;
const ERROR_PIPE_CONNECTED:u32=535;
const OPEN_EXISTING:u32=3;
// Client requests only data read/write, attributes and synchronization.
// Importantly, it does NOT receive FILE_CREATE_PIPE_INSTANCE (0x4).
const CLIENT_ACCESS:u32=0x0010_0083;

#[repr(C)]
struct SecurityAttributes{
    length:u32,
    security_descriptor:*mut c_void,
    inherit:i32,
}
#[link(name="advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl:*const u16,version:u32,
        descriptor:*mut *mut c_void,size:*mut u32,
    )->i32;
}
#[link(name="kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(name:*const u16,open_mode:u32,pipe_mode:u32,
        max_instances:u32,out_size:u32,in_size:u32,
        default_timeout:u32,attributes:*const SecurityAttributes)->*mut c_void;
    fn ConnectNamedPipe(pipe:*mut c_void,overlapped:*mut c_void)->i32;
    fn DisconnectNamedPipe(pipe:*mut c_void)->i32;
    fn PeekNamedPipe(pipe:*mut c_void,buffer:*mut c_void,
        len:u32,read:*mut u32,available:*mut u32,left:*mut u32)->i32;
    fn CreateFileW(name:*const u16,access:u32,share:u32,
        attributes:*const c_void,disposition:u32,flags:u32,
        template:*mut c_void)->*mut c_void;
    fn ReadFile(handle:*mut c_void,buffer:*mut c_void,length:u32,
        read:*mut u32,overlapped:*mut c_void)->i32;
    fn WriteFile(handle:*mut c_void,buffer:*const c_void,length:u32,
        written:*mut u32,overlapped:*mut c_void)->i32;
    fn GetLastError()->u32;
    fn CloseHandle(handle:*mut c_void)->i32;
    fn LocalFree(mem:*mut c_void)->*mut c_void;
}

fn wide(text:&str)->Vec<u16>{
    OsStr::new(text).encode_wide().chain(std::iter::once(0)).collect()
}
struct Handle(*mut c_void);
impl Drop for Handle{
    fn drop(&mut self){
        if !self.0.is_null() && self.0!=INVALID_HANDLE{
            unsafe{CloseHandle(self.0);}
        }
    }
}
fn pipe_handle()->Result<Handle,String>{
    // Full control only to LocalSystem and Administrators; interactive
    // users have just pipe read/write and no right to create server instances.
    let sddl=wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100083;;;IU)");
    let mut descriptor=null_mut();
    if unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl.as_ptr(),1,&mut descriptor,null_mut()
    )}==0 || descriptor.is_null(){
        return Err("Не удалось настроить права локального канала".into())
    }
    let attributes=SecurityAttributes{
        length:std::mem::size_of::<SecurityAttributes>() as u32,
        security_descriptor:descriptor,inherit:0,
    };
    let name=wide(PIPE_NAME);
    let handle=unsafe{CreateNamedPipeW(
        name.as_ptr(),PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE|PIPE_REJECT_REMOTE_CLIENTS,
        // Keep one complete 32 KiB frame-chunk buffered. A 64-byte pipe
        // buffer could deadlock a synchronous screenshot WriteFile while the
        // reader waits for a complete message.
        1,65536,65536,1000,&attributes,
    )};
    unsafe{LocalFree(descriptor);}
    if handle==INVALID_HANDLE{
        return Err("Не удалось открыть локальный канал службы".into())
    }
    Ok(Handle(handle))
}

fn wait_for_message(handle:*mut c_void,stop:&AtomicBool,deadline:Instant)->bool{
    while !stop.load(Ordering::Acquire) && Instant::now()<deadline{
        let mut available=0u32;
        if unsafe{PeekNamedPipe(handle,null_mut(),0,null_mut(),&mut available,null_mut())}==0{
            return false
        }
        if available>=4{return true}
        thread::sleep(Duration::from_millis(20));
    }
    false
}

fn write_payload(handle:*mut c_void,data:&[u8])->bool{
    for chunk in data.chunks(32768){
        let mut wrote=0u32;
        if unsafe{WriteFile(handle,chunk.as_ptr().cast(),chunk.len() as u32,
            &mut wrote,null_mut())}==0 || wrote!=chunk.len() as u32{return false}
    }
    true
}
fn process_client(handle:*mut c_void,stop:&AtomicBool,
    worker:&mut Option<super::secure_desktop::Worker>){
    // A local process holding a pipe open without sending a frame must not
    // prevent the service from stopping or starve other clients indefinitely.
    if !wait_for_message(handle,stop,Instant::now()+Duration::from_millis(800)){return}
    let mut request=[0u8;4];
    let mut bytes=0;
    if unsafe{ReadFile(handle,request.as_mut_ptr().cast(),4,&mut bytes,null_mut())}==0
        || bytes!=4{return}
    let mut image:Option<super::secure_desktop::CaptureFrame>=None;
    let mut capture_failure:&[u8;4]=b"ERNO";
    let reply:&[u8;4]=if &request==REQUEST{RESPONSE}
    else if &request==b"ERF1"{
        // The user-owned Host supplies an exact monitor rectangle; the
        // SYSTEM helper validates it against the virtual desktop bounds.
        if !wait_for_message(handle,stop,Instant::now()+Duration::from_millis(800)){return}
        let mut rect=[0u8;16];
        let mut count=0u32;
        if unsafe{ReadFile(handle,rect.as_mut_ptr().cast(),16,
            &mut count,null_mut())}==0 || count!=16{return}
        if cfg!(feature="product-runtime"){
            match super::secure_desktop::capture(handle,&rect,worker){
                Ok(frame)=>image=Some(frame),
                Err(stage)=>capture_failure=stage,
            }
        }
        if image.is_some(){b"ERF!"}else{capture_failure}
    }
    else if &request==b"ERD1"{
        // Desktop detection must run in the interactive console session.
        // Querying WTS lock flags alone cannot detect an elevated UAC prompt.
        if cfg!(feature="product-runtime"){
            super::secure_desktop::status(handle,worker)
        }else{b"EDIS"}
    }
    else if &request==b"ERM1"{
        // Fixed-size pointer packet. Canonical installed image, interactive
        // console session and active Winlogon desktop are checked by the
        // same SYSTEM broker as restricted keyboard input.
        if !wait_for_message(handle,stop,Instant::now()+Duration::from_millis(800)){return}
        let mut frame=[0u8;8];
        let mut count=0;
        if unsafe{ReadFile(handle,frame.as_mut_ptr().cast(),8,&mut count,null_mut())}==0
            || count!=8{return}
        if cfg!(feature="product-runtime") &&
            super::secure_desktop::pointer(handle,&frame,worker){RESPONSE}
        else{b"ERNO"}
    }
    else if &request==b"ERK1"{
        // Restricted keyboard, only from the installed local Host binary.
        if !wait_for_message(handle,stop,Instant::now()+Duration::from_millis(800)){return}
        let mut frame=[0u8;8];
        let mut count=0;
        if unsafe{ReadFile(handle,frame.as_mut_ptr().cast(),8,&mut count,null_mut())}==0
            || count!=8{return}
        // The installed executable and active console session must pass
        // privileged image and per-keystroke Winlogon desktop checks.
        if cfg!(feature="product-runtime") &&
            super::secure_desktop::input(handle,&frame,worker){RESPONSE}
        else{b"ERNO"}
    }else{return};
    let mut written=0;
    if unsafe{WriteFile(handle,reply.as_ptr().cast(),4,&mut written,null_mut())}==0
        || written!=4{return}
    if let Some(frame)=image{
        let mut header=[0u8;8];
        header[..2].copy_from_slice(&frame.width.to_be_bytes());
        header[2..4].copy_from_slice(&frame.height.to_be_bytes());
        header[4..8].copy_from_slice(&(frame.pixels.len() as u32).to_be_bytes());
        if !write_payload(handle,&header) || !write_payload(handle,&frame.pixels){
            return
        }
    }
    // Do NOT DisconnectNamedPipe immediately after WriteFile: Windows can
    // discard unread reply bytes. Wait for a small client acknowledgement
    // before disconnecting. An uncooperative client can stall this one
    // instance for at most 800 ms.
    if !wait_for_message(handle,stop,Instant::now()+Duration::from_millis(800)){return}
    let mut ack=[0u8;4];
    let mut received=0;
    if unsafe{ReadFile(handle,ack.as_mut_ptr().cast(),4,&mut received,null_mut())}==0
        || received!=4 || &ack!=ACK{return}
}

/// Run in the SCM-managed SYSTEM service process. No network/DPAPI access.
pub(super) fn serve(stop:&AtomicBool)->Result<(),String>{
    let mut worker:Option<super::secure_desktop::Worker>=None;
    while !stop.load(Ordering::Acquire){
        let handle=pipe_handle()?;
        let connected=unsafe{ConnectNamedPipe(handle.0,null_mut())}!=0
            || unsafe{GetLastError()}==ERROR_PIPE_CONNECTED;
        if connected && !stop.load(Ordering::Acquire){
            process_client(handle.0,stop,&mut worker);
        }
        unsafe{DisconnectNamedPipe(handle.0);}
    }
    Ok(())
}
// Keep the exact minimum access: do not request GENERIC_WRITE, because it
// grants FILE_CREATE_PIPE_INSTANCE and would require widening the pipe ACL.
// ERROR_PIPE_BUSY (231) is expected while the one-instance service handles
// another client. Retry briefly without changing security permissions.
fn connect_pipe()->Result<Handle,u32>{
    let name=wide(PIPE_NAME);
    let until=Instant::now()+Duration::from_millis(1200);
    loop{
        let handle=unsafe{CreateFileW(name.as_ptr(),CLIENT_ACCESS,0,
            null_mut(),OPEN_EXISTING,0,null_mut())};
        if handle!=INVALID_HANDLE{return Ok(Handle(handle))}
        let error=unsafe{GetLastError()};
        if error!=231 || Instant::now()>=until{return Err(error)}
        thread::sleep(Duration::from_millis(40));
    }
}
/// Wake a blocking ConnectNamedPipe during a Windows SCM stop request.
pub(super) fn wake(){
    let _=connect_pipe();
}
/// Diagnostic only; never use pipe liveness as proof of E2E consent.
pub(super) fn ping()->Result<(),String>{
    let handle=connect_pipe().map_err(|code|
        format!("Не удалось открыть локальный канал службы (ошибка Windows {code})")
    )?;
    let mut written=0;
    if unsafe{WriteFile(handle.0,REQUEST.as_ptr().cast(),4,&mut written,null_mut())}==0{
        return Err(format!("Ошибка записи в локальный канал службы (Windows {})",
            unsafe{GetLastError()}))
    }
    if written!=4{return Err("Не удалось передать запрос состояния службе".into())}
    let never_stop=AtomicBool::new(false);
    let until=Instant::now()+Duration::from_millis(800);
    loop{
        let mut available=0u32;
        if unsafe{PeekNamedPipe(handle.0,null_mut(),0,null_mut(),&mut available,null_mut())}==0{
            return Err(format!("Ошибка ожидания ответа от службы (Windows {})",
                unsafe{GetLastError()}))
        }
        if available>=4{break}
        if Instant::now()>=until{
            return Err("Служба открыла канал, но не ответила за 800 мс".into())
        }
        thread::sleep(Duration::from_millis(20));
    }
    let mut answer=[0u8;4];
    let mut read=0;
    if unsafe{ReadFile(handle.0,answer.as_mut_ptr().cast(),4,&mut read,null_mut())}==0{
        return Err(format!("Ошибка чтения ответа службы (Windows {})",
            unsafe{GetLastError()}))
    }
    if read!=4 || &answer!=RESPONSE{
        return Err("Служба вернула неожиданный ответ на запрос состояния".into())
    }
    // Tell the service that the response was consumed; only then may
    // it disconnect the named pipe without discarding reply bytes.
    let mut acknowledged=0;
    if unsafe{WriteFile(handle.0,ACK.as_ptr().cast(),4,&mut acknowledged,null_mut())}==0
        || acknowledged!=4{
        return Err(format!("Не удалось подтвердить ответ службы (Windows {})",
            unsafe{GetLastError()}))
    }
    Ok(())
}
