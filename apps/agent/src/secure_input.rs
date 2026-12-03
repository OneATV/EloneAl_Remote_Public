//! Native host-only installed Windows PIN keyboard bridge.
//! Called only after the existing E2E grant and Authority lease checks.
use crate::identity::tls_desktop::InputCommand;
use crate::product_monitors::MonitorDetails;
use zeroize::Zeroizing;
use std::{collections::HashSet,fs::File,io::{Read,Write},os::windows::io::{AsRawHandle,FromRawHandle},
    ptr::null_mut,thread,time::{Duration,Instant},
    sync::{Arc,atomic::{AtomicBool,AtomicU64,AtomicU8,Ordering},
        mpsc::{self,SyncSender,TrySendError,RecvTimeoutError}}};
use std::ffi::{c_void,OsStr};
use std::os::windows::ffi::OsStrExt;
const PIPE:&str=r"\\.\pipe\EloneAlRemoteService.v1";
const CLIENT_ACCESS:u32=0x0010_0083;
const OPEN_EXISTING:u32=3;
const BAD:*mut c_void=-1isize as *mut c_void;
// Observational status of this installed Host E2E session:
// 0 inactive, 1 Default, 2 Winlogon, 3 pipe unresponsive,
// 4 installed-image/session rejected, 5 helper not launched,
// 6 helper communication error, 7 unknown input desktop, 8 feature off.
// No passwords, PINs, keycodes, or desktop pixels are reported.
static DESKTOP_KIND:AtomicU8=AtomicU8::new(0);
// 0 waiting, 1 last screenshot received, 2 screenshot request failed.
static CAPTURE_KIND:AtomicU8=AtomicU8::new(0);
pub(crate) fn winlogon_active()->bool{
    DESKTOP_KIND.load(Ordering::Acquire)==2
}
// Do not equate an installed Windows service with the process that owns the
// live E2E input stream. Portable and installed Hosts may share the same
// preserved device identity; only the installed image is service-eligible.
fn installed_client_image()->bool{
    let Ok(exe)=std::env::current_exe() else{return false};
    exe.file_name().is_some_and(|v|v.eq_ignore_ascii_case("EloneAlRemoteService.exe")) &&
    exe.parent().and_then(|p|p.file_name())
        .is_some_and(|v|v.eq_ignore_ascii_case("EloneAl Remote")) &&
    exe.parent().and_then(|p|p.parent()).and_then(|p|p.file_name())
        .is_some_and(|v|v.eq_ignore_ascii_case("Program Files"))
}
pub(crate) fn diagnostics()->(&'static str,&'static str){
    let state=match DESKTOP_KIND.load(Ordering::Acquire){
        1=>"Default — обычный рабочий стол",
        2=>"Winlogon — защищённый рабочий стол обнаружен",
        3=>"Нет ответа от локальной службы",
        4=>"Служба отклонила установленный Host/сеанс",
        5=>"SYSTEM-помощник не смог запуститься",
        6=>"Нет связи с SYSTEM-помощником",
        7=>"Windows не предоставила имя активного рабочего стола",
        8=>"Экспериментальная поддержка выключена в службе",
        9=>"Не удалось открыть SYSTEM-токен службы",
        10=>"Недостаточно привилегий для SYSTEM-помощника",
        11=>"Не удалось привязать помощник к пользовательскому сеансу",
        12=>"Windows отказала в запуске SYSTEM-помощника",
        13=>"Запуск помощника не смог определить установленный EXE",
        14=>"Подключение обслуживает портативный Host, а не установленный",
        15=>"Не удалось запустить локальный поток системного ввода",
        16=>"Ожидаем первый ответ от системной службы",
        _=>if installed_client_image(){
            "Установленный Host не создал E2E-канал системного ввода"
        }else{
            "Подключение обслуживает портативный Host, а не установленный"
        },
    };
    let frame=match CAPTURE_KIND.load(Ordering::Acquire){
        1=>"Кадры Winlogon получены",
        2=>"Нет ответа на запрос кадра Winlogon",
        3=>"Рабочий стол сменился во время захвата",
        4=>"SYSTEM-помощник не смог присоединить поток к Winlogon",
        5=>"GDI не смог получить кадр Winlogon",
        6=>"Служба отклонила запрос защищённого кадра",
        _=>"Захват Winlogon не запрашивался",
    };
    (state,frame)
}
fn service_exchange(request:&[u8;4],frame:Option<&[u8;8]>)->Option<[u8;4]>{
    // Do not request GENERIC_WRITE, which includes FILE_CREATE_PIPE_INSTANCE.
    let mut pipe=open_service_pipe(Duration::from_millis(600))?;
    if pipe.write_all(request).is_err(){return None}
    if let Some(frame)=frame{
        if pipe.write_all(frame).is_err(){return None}
    }
    // Helper startup can take four seconds. This routine runs exclusively
    // in the bounded local worker, never on a UI or E2E socket thread.
    let until=Instant::now()+Duration::from_secs(5);
    while Instant::now()<until{
        let mut available=0u32;
        if unsafe{PeekNamedPipe(pipe.as_raw_handle().cast(),null_mut(),
            0,null_mut(),&mut available,null_mut())}==0{return None}
        if available>=4{
            let mut answer=[0u8;4];
            if pipe.read_exact(&mut answer).is_err(){return None}
            let _=pipe.write_all(b"ERA1");
            return Some(answer)
        }
        thread::sleep(Duration::from_millis(20));
    }
    None
}
fn sample_desktop()->u8{
    match service_exchange(b"ERD1",None).as_ref(){
        Some(value) if value==b"DWIN"=>2,
        Some(value) if value==b"DDEF"=>1,
        Some(value) if value==b"EIDT"=>4,
        Some(value) if value==b"EWRK"=>5,
        Some(value) if value==b"EIPC"=>6,
        Some(value) if value==b"DUNK"=>7,
        Some(value) if value==b"EDIS"=>8,
        Some(value) if value==b"ETOK"=>9,
        Some(value) if value==b"EPRV"=>10,
        Some(value) if value==b"ESES"=>11,
        Some(value) if value==b"EPRC"=>12,
        Some(value) if value==b"EPTH"=>13,
        _=>3,
    }
}
#[link(name="kernel32")]
unsafe extern "system"{
    fn CreateFileW(name:*const u16,access:u32,share:u32,
        security:*const c_void,disposition:u32,flags:u32,
        template:*mut c_void)->*mut c_void;
    fn PeekNamedPipe(pipe:*mut std::ffi::c_void,buffer:*mut std::ffi::c_void,
        size:u32,read:*mut u32,available:*mut u32,left:*mut u32)->i32;
    fn GetLastError()->u32;
}
pub(crate) struct DesktopFrame{
    pub width:u16,
    pub height:u16,
    pub pixels:Zeroizing<Vec<u8>>,
}
fn open_service_pipe(retry:Duration)->Option<File>{
    let name:Vec<u16>=OsStr::new(PIPE).encode_wide()
        .chain(std::iter::once(0)).collect();
    let deadline=Instant::now()+retry;
    loop{
        let handle=unsafe{CreateFileW(name.as_ptr(),CLIENT_ACCESS,0,
            null_mut(),OPEN_EXISTING,0,null_mut())};
        if !handle.is_null() && handle!=BAD{
            return Some(unsafe{File::from_raw_handle(handle)})
        }
        let error=unsafe{GetLastError()};
        if error!=231 || Instant::now()>=deadline{return None}
        thread::sleep(Duration::from_millis(30));
    }
}
fn read_bounded(pipe:&mut File,buffer:&mut [u8],deadline:Instant)->bool{
    for part in buffer.chunks_mut(32768){
        loop{
            if Instant::now()>=deadline{return false}
            let mut available=0u32;
            if unsafe{PeekNamedPipe(pipe.as_raw_handle().cast(),null_mut(),
                0,null_mut(),&mut available,null_mut())}==0{return false}
            if available as usize>=part.len(){break}
            // No artificial 10ms delay per 32KiB screenshot chunk. A
            // 1280x720 BGRA frame has 113 such chunks on EACH local hop.
            thread::yield_now();
        }
        if pipe.read_exact(part).is_err(){return false}
    }
    true
}
/// Return a bounded BGRA snapshot of the CURRENT Winlogon desktop only.
/// Caller owns a live, independent Authority+E2E grant. No image bytes ever
/// pass through the Relay outside the existing encrypted media transport.
pub(crate) fn snapshot(monitor:&MonitorDetails)->Option<DesktopFrame>{
    // Treat any early return as a frame failure, then report success
    // only after the complete bounded screenshot has been received.
    CAPTURE_KIND.store(2,Ordering::Release);
    let mut pipe=open_service_pipe(Duration::from_millis(400))?;
    let mut rect=[0u8;16];
    rect[..4].copy_from_slice(&monitor.left.to_be_bytes());
    rect[4..8].copy_from_slice(&monitor.top.to_be_bytes());
    rect[8..12].copy_from_slice(&monitor.width.to_be_bytes());
    rect[12..16].copy_from_slice(&monitor.height.to_be_bytes());
    if pipe.write_all(b"ERF1").is_err() || pipe.write_all(&rect).is_err(){
        return None
    }
    let deadline=Instant::now()+Duration::from_secs(6);
    let mut status=[0u8;4];
    if !read_bounded(&mut pipe,&mut status,deadline){return None}
    if &status!=b"ERF!"{
        let stage=match &status{
            b"NDES"=>3,b"NATT"=>4,b"NGDI"=>5,b"EIDT" | b"EWRK"=>6,
            _=>2,
        };
        CAPTURE_KIND.store(stage,Ordering::Release);
        let _=pipe.write_all(b"ERA1");
        return None
    }
    let mut metadata=[0u8;8];
    if !read_bounded(&mut pipe,&mut metadata,deadline){return None}
    let width=u16::from_be_bytes([metadata[0],metadata[1]]);
    let height=u16::from_be_bytes([metadata[2],metadata[3]]);
    let length=u32::from_be_bytes(metadata[4..8].try_into().ok()?) as usize;
    if width<2 || height<2 || width>1280 || height>720 ||
        length!=width as usize*height as usize*4{return None}
    let mut pixels=Zeroizing::new(vec![0u8;length]);
    if !read_bounded(&mut pipe,&mut pixels,deadline){return None}
    let _=pipe.write_all(b"ERA1");
    CAPTURE_KIND.store(1,Ordering::Release);
    Some(DesktopFrame{width,height,pixels})
}
fn supported(scan:u16)->bool{
    // Standard physical keys required by Windows sign-in: letters, digits,
    // punctuation, arrows, numeric pad and common layout modifiers.
    matches!(scan,0x01..=0x3a | 0x47..=0x53 | 0x5b | 0x5c)
}
fn modifier(scan:u16,extended:bool)->u8{
    match (scan,extended){
        (0x2a|0x36,_)=>1, // Shift
        (0x1d,_)=>2,      // Ctrl
        (0x38,_)=>4,      // Alt
        (0x5b|0x5c,true)=>8, // Win
        _=>0,
    }
}
fn modifiers_down(held:&HashSet<(u16,bool)>)->u8{
    held.iter().fold(0,|bits,&(scan,extended)|bits|modifier(scan,extended))
}

/// The secure desktop service can take seconds to start a console helper.
/// NEVER execute its blocking Windows pipe I/O on the host's E2E input
/// receive thread. Other input, clipboard, and monitor operations must
/// continue even when the installed service is unresponsive.
struct PendingTap{
    command:InputCommand,
    // Secure-pointer payload is normalized to the Windows virtual desktop
    // using the selected monitor's authenticated physical bounds.
    pointer:Option<[u8;8]>,
    admitted:Instant,
    epoch:u64,
}
pub(crate) struct KeyQueue{
    sender:SyncSender<PendingTap>,
    active:Arc<AtomicBool>,
    epoch:Arc<AtomicU64>,
}
impl KeyQueue{
    pub(crate) fn for_installed_client()->Option<Self>{
        // The privileged helper is part of the installed product, never
        // enabled by a build flag or launched by a portable/temporary EXE.
        // Standalone/temporary Host executables retain their normal,
        // service-independent input path. The SYSTEM service additionally
        // checks the canonical protected image path and console session.
        if !installed_client_image(){
            DESKTOP_KIND.store(14,Ordering::Release);
            return None
        }
        DESKTOP_KIND.store(16,Ordering::Release);
        CAPTURE_KIND.store(0,Ordering::Release);
        let (sender,receiver)=mpsc::sync_channel::<PendingTap>(16);
        let active=Arc::new(AtomicBool::new(true));
        let epoch=Arc::new(AtomicU64::new(0));
        let live=active.clone();
        let current=epoch.clone();
        let spawned=thread::Builder::new().name("eloneal-secure-input".to_owned())
            .spawn(move||{
                let mut last_verified=Instant::now();
                let mut last_sample=Instant::now()-Duration::from_secs(1);
                let mut carried:Option<PendingTap>=None;
                // Modifiers are tracked ONLY in this unprivileged queue.
                // The SYSTEM helper receives complete, atomic key chords,
                // never a held modifier that might survive session loss.
                let mut held=HashSet::<(u16,bool)>::new();
                let mut held_epoch=current.load(Ordering::Acquire);
                while live.load(Ordering::Acquire){
                    let now_epoch=current.load(Ordering::Acquire);
                    if held_epoch!=now_epoch{
                        held.clear();
                        held_epoch=now_epoch;
                    }
                    // A continuous mouse/keyboard stream must not starve
                    // the Winlogon status probe. Detect Default promptly
                    // after sign-in even while pointer events are arriving.
                    if last_sample.elapsed()>=Duration::from_secs(1){
                        last_sample=Instant::now();
                        let kind=sample_desktop();
                        if live.load(Ordering::Acquire){
                            if kind==1 || kind==2{
                                last_verified=Instant::now();
                                DESKTOP_KIND.store(kind,Ordering::Release);
                                if kind==1{CAPTURE_KIND.store(0,Ordering::Release);}
                            }else if last_verified.elapsed()>Duration::from_secs(3){
                                DESKTOP_KIND.store(kind,Ordering::Release);
                            }
                        }
                    }
                    let received=if let Some(tap)=carried.take(){
                        Ok(tap)
                    }else{
                        receiver.recv_timeout(Duration::from_millis(200))
                    };
                    match received{
                        Ok(mut tap)=>{
                            if !live.load(Ordering::Acquire){break}
                            // Collapse queued pointer MOVEs, but stop before
                            // the first button/key transition: clicks always
                            // retain their order and are never coalesced.
                            if tap.pointer.is_some() && tap.command.kind==1{
                                while let Ok(next)=receiver.try_recv(){
                                    if next.pointer.is_some() && next.command.kind==1 &&
                                       next.epoch==tap.epoch{
                                        tap=next;
                                    }else{
                                        carried=Some(next);
                                        break;
                                    }
                                }
                            }
                            if tap.epoch!=current.load(Ordering::Acquire) ||
                                tap.admitted.elapsed()>Duration::from_secs(2){
                                continue
                            }
                            if let Some(pointer)=tap.pointer{
                                let _=service_exchange(b"ERM1",Some(&pointer));
                                continue;
                            }
                            let scan=tap.command.code;
                            let extended=tap.command.flags&2!=0;
                            let down=tap.command.flags&1!=0;
                            let mod_bit=modifier(scan,extended);
                            if mod_bit!=0{
                                let prior=modifiers_down(&held);
                                if down {
                                    if !held.insert((scan,extended)){continue}
                                    // OS layout switch combinations:
                                    // Alt+Shift and Ctrl+Shift (if configured).
                                    if (mod_bit==1 && prior&(2|4)!=0) ||
                                       ((mod_bit==2 || mod_bit==4) && prior&1!=0){
                                        let partner=if mod_bit==1{prior&(2|4)}
                                            else{1};
                                        let _=key(&tap.command,partner);
                                    }
                                }else{
                                    held.remove(&(scan,extended));
                                }
                                continue
                            }
                            if !down{continue}
                            let mods=modifiers_down(&held);
                            // Never synthesize SAS. Only Win+Space is needed
                            // for the standard Windows keyboard layout switch.
                            if (mods&8!=0 && scan!=0x39) ||
                               (mods&6==6 && scan==0x53 && extended){
                                continue
                            }
                            // No join, wait or pipe write on the E2E thread.
                            let _=key(&tap.command,mods);
                        },
                        Err(RecvTimeoutError::Timeout)=>{},
                        Err(RecvTimeoutError::Disconnected)=>break,
                    }
                }
                DESKTOP_KIND.store(0,Ordering::Release);
            });
        if spawned.is_err(){
            DESKTOP_KIND.store(15,Ordering::Release);
            return None
        }
        Some(Self{sender,active,epoch})
    }
    pub(crate) fn enqueue(&self,command:InputCommand)->bool{
        if !self.active.load(Ordering::Acquire) ||
           !supported(command.code) || command.flags>3{return false}
        let tap=PendingTap{
            command,pointer:None,admitted:Instant::now(),
            epoch:self.epoch.load(Ordering::Acquire),
        };
        match self.sender.try_send(tap){
            Ok(())=>true,
            Err(TrySendError::Full(_)|TrySendError::Disconnected(_))=>false,
        }
    }
    pub(crate) fn enqueue_pointer(&self,command:InputCommand,
        monitor:&MonitorDetails)->bool{
        if !self.active.load(Ordering::Acquire) ||
            !matches!(command.kind,1|2) ||
            (command.kind==1 && (command.code!=0 || command.flags!=0)) ||
            (command.kind==2 && (!(1..=3).contains(&command.code) ||
                command.flags>1)){return false}
        // Winlogon receives complete atomic clicks, avoiding any mouse-down
        // state surviving an E2E disconnect. A matching button-up is already
        // covered by the preceding click and needs no privileged RPC.
        if command.kind==2 && command.flags==0{return true}
        let Ok((x,y))=crate::product_monitors::virtual_point(
            monitor,command.x,command.y,
            command.screen_width,command.screen_height) else{return false};
        let (Ok(x),Ok(y))=(u16::try_from(x),u16::try_from(y)) else{return false};
        let mut pointer=[0u8;8];
        pointer[..2].copy_from_slice(&x.to_be_bytes());
        pointer[2..4].copy_from_slice(&y.to_be_bytes());
        pointer[4]=command.kind;
        pointer[5]=u8::try_from(command.code).unwrap_or(0);
        pointer[6]=command.flags;
        let tap=PendingTap{command,pointer:Some(pointer),
            admitted:Instant::now(),
            epoch:self.epoch.load(Ordering::Acquire)};
        self.sender.try_send(tap).is_ok()
    }
    pub(crate) fn invalidate(&self){
        self.epoch.fetch_add(1,Ordering::AcqRel);
    }
}
impl Drop for KeyQueue{
    fn drop(&mut self){
        self.active.store(false,Ordering::Release);
        DESKTOP_KIND.store(0,Ordering::Release);
        CAPTURE_KIND.store(0,Ordering::Release);
        self.invalidate();
    }
}
pub(crate) fn key(command:&InputCommand,mods:u8)->bool{
    if command.kind!=5 || command.flags>3 || !supported(command.code) ||
        command.flags&1==0 || mods>15{return false}
    // The service validates these bits and the SYSTEM helper injects the
    // modifier/key-down/key-up/reverse-release chord in one SendInput call.
    let mut packet=[0u8;8];
    packet[..2].copy_from_slice(&command.code.to_be_bytes());
    packet[2]=command.flags;
    packet[3]=mods;
    service_exchange(b"ERK1",Some(&packet))==Some(*b"ER!1")
}
