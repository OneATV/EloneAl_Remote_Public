//! Local OS invalidation notifications; no IPC, input, capture or service.
//! Ordinary nonvisible top-level window on a dedicated native thread so
//! broadcast time/end-session and WTS/power messages can be delivered.
//! An OS event can only deny; it cannot authorize or restore a run.
use super::*;
use std::{cell::RefCell, sync::{atomic::AtomicBool,mpsc}};
use windows_sys::Win32::{
    Foundation::{HWND,LPARAM,LRESULT,WPARAM,WAIT_OBJECT_0,WAIT_TIMEOUT},
    System::{
        LibraryLoader::GetModuleHandleW,
        Power::{RegisterSuspendResumeNotification,UnregisterSuspendResumeNotification},
        RemoteDesktop::{WTSRegisterSessionNotification,WTSUnRegisterSessionNotification,NOTIFY_FOR_THIS_SESSION},
    },
    UI::WindowsAndMessaging::{
        CreateWindowExW,DefWindowProcW,DestroyWindow,DispatchMessageW,
        MsgWaitForMultipleObjectsEx,PeekMessageW,RegisterClassW,UnregisterClassW,
        MSG,MWMO_INPUTAVAILABLE,PM_REMOVE,QS_ALLINPUT,WNDCLASSW,
        WM_CLOSE,WM_DESTROY,WM_ENDSESSION,WM_POWERBROADCAST,WM_QUERYENDSESSION,
        WM_QUIT,WM_TIMECHANGE,WM_WTSSESSION_CHANGE,WS_OVERLAPPED,
    },
};

const WAIT_MS:u32=20;
const MESSAGE_BATCH:usize=32;
// WinUser PBT_APMSUSPEND / PBT_APMRESUMESUSPEND /
// PBT_APMRESUMEAUTOMATIC. Unknown power-setting reports do not grant.
const SUSPEND:usize=4;
const RESUME_USER:usize=7;
const RESUME_AUTO:usize=18;
const DEVICE_NOTIFY_WINDOW:u32=0;

thread_local!{
    static REGISTRY:RefCell<Option<Arc<Registry>>>=const{RefCell::new(None)};
}

fn invalidates(message:u32,wp:usize,signed_time:bool)->bool{
    matches!(message,WM_WTSSESSION_CHANGE|WM_QUERYENDSESSION|WM_ENDSESSION|
        WM_CLOSE|WM_DESTROY) || (message==WM_TIMECHANGE && !signed_time) ||
        (message==WM_POWERBROADCAST && matches!(wp,SUSPEND|RESUME_USER|RESUME_AUTO))
}

// No network call, waiting for WTS, or join in the callback. Invalidate
// the exact current process run under the same registry/cell boundary.
// WTS messages (including unlock/reconnect) never rearm it.
unsafe extern "system" fn window_proc(hwnd:HWND,msg:u32,wp:WPARAM,lp:LPARAM)->LRESULT{
    let signed_time=REGISTRY.try_with(|r|r.try_borrow().ok()
        .and_then(|v|v.as_ref().map(|registry|registry.signed_time))).ok().flatten().unwrap_or(false);
    if invalidates(msg,wp,signed_time){
        let _=REGISTRY.try_with(|r|{
            if let Ok(value)=r.try_borrow(){
                if let Some(registry)=value.as_ref(){let _=registry.invalidate(true);}
            }
        });
        return match msg{
            WM_QUERYENDSESSION|WM_POWERBROADCAST=>1,
            _=>0,
        };
    }
    unsafe{DefWindowProcW(hwnd,msg,wp,lp)}
}

fn pump(registry:&Registry,stop:&AtomicBool)->Result<()>{
    loop{
        if stop.load(SeqCst) || registry.monitor_generation().is_err(){return Ok(());}
        if !sample_monotonic().is_ok_and(|s|registry.run_until.live(s.after)){
            return Err(Denied::Clock);
        }
        for _ in 0..MESSAGE_BATCH{
            let mut message=MSG::default();
            // Also dispatches delivered synchronous messages.
            if unsafe{PeekMessageW(&mut message,ptr::null_mut(),0,0,PM_REMOVE)}==0{break;}
            if message.message==WM_QUIT{return Err(Denied::State);}
            unsafe{DispatchMessageW(&message)};
            if stop.load(SeqCst) || registry.monitor_generation().is_err(){return Ok(());}
        }
        let wait=unsafe{MsgWaitForMultipleObjectsEx(0,ptr::null(),WAIT_MS,QS_ALLINPUT,MWMO_INPUTAVAILABLE)};
        if wait!=WAIT_OBJECT_0 && wait!=WAIT_TIMEOUT{return Err(Denied::Io);}
    }
}

// Window and all registrations are created and removed by their sole
// owning thread. No HWND or OS callback handle crosses to a worker.
fn run(registry:&Arc<Registry>,stop:&AtomicBool,ready:mpsc::SyncSender<()>) ->Result<()>{
    REGISTRY.with(|r|*r.borrow_mut()=Some(Arc::clone(registry)));
    let class:Vec<u16>="EloneAl.Stage7.LocalInvalidation".encode_utf16().chain(Some(0)).collect();
    let module=unsafe{GetModuleHandleW(ptr::null())};
    if module.is_null(){return Err(Denied::Io);}
    let mut wc=WNDCLASSW::default();
    wc.hInstance=module;wc.lpfnWndProc=Some(window_proc);wc.lpszClassName=class.as_ptr();
    if unsafe{RegisterClassW(&wc)}==0{return Err(Denied::Io);}
    let hwnd=unsafe{CreateWindowExW(0,class.as_ptr(),class.as_ptr(),WS_OVERLAPPED,
        0,0,0,0,ptr::null_mut(),ptr::null_mut(),module,ptr::null())};
    let result=(||{
        if hwnd.is_null(){return Err(Denied::Io);}
        if unsafe{WTSRegisterSessionNotification(hwnd,NOTIFY_FOR_THIS_SESSION)}==0{
            return Err(Denied::Io);
        }
        let power=unsafe{RegisterSuspendResumeNotification(hwnd,DEVICE_NOTIFY_WINDOW)};
        let result=if power as usize==0{Err(Denied::Io)}else{
            let result=(||{
                if stop.load(SeqCst){return Err(Denied::Cancelled);}
                registry.monitor_generation()?;
                ready.send(()).map_err(|_|Denied::State)?;
                pump(registry,stop)
            })();
            // Cancellation precedes deregistration/cleanup, regardless
            // of whether pump returned normally or on an error.
            let _=registry.invalidate(true);
            if unsafe{UnregisterSuspendResumeNotification(power)}==0{Err(Denied::Io)}else{result}
        };
        let _=registry.invalidate(true);
        if unsafe{WTSUnRegisterSessionNotification(hwnd)}==0{Err(Denied::Io)}else{result}
    })();
    let _=registry.invalidate(true);
    let destroyed=hwnd.is_null() || unsafe{DestroyWindow(hwnd)}!=0;
    let unregistered=unsafe{UnregisterClassW(class.as_ptr(),module)}!=0;
    REGISTRY.with(|r|*r.borrow_mut()=None);
    if !destroyed || !unregistered{Err(Denied::Io)}else{result}
}

// Also deny on an unexpected unwind out of the worker. No new
// notification worker is admitted in this process generation.
struct ExitGuard(Arc<Registry>);
impl Drop for ExitGuard{
    fn drop(&mut self){let _=self.0.invalidate(true);}
}

pub(super) struct NotificationWorker{
    registry:Arc<Registry>,
    stop:Arc<AtomicBool>,
    thread:Option<JoinHandle<Result<()>>>,
}
impl NotificationWorker{
    pub(super) fn start(registry:Arc<Registry>)->Result<Self>{
        let stop=Arc::new(AtomicBool::new(false));
        let (tx,rx)=mpsc::sync_channel(1);
        let r=Arc::clone(&registry);
        let flag=Arc::clone(&stop);
        let thread=thread::Builder::new().name("stage7-os-notifications".into()).spawn(move||{
            let _exit=ExitGuard(Arc::clone(&r));
            run(&r,&flag,tx)
        }).map_err(|_|Denied::State)?;
        let worker=Self{registry,stop,thread:Some(thread)};
        // The timeout is a refusal bound, not a guarantee that Windows
        // returns from a stuck OS call. Join remains separate from Stop.
        if rx.recv_timeout(Duration::from_secs(1)).is_err() ||
            worker.registry.monitor_generation().is_err(){
            drop(worker);
            return Err(Denied::State);
        }
        Ok(worker)
    }
    pub(super) fn request_stop(&self){
        let _=self.registry.invalidate(true);
        self.stop.store(true,SeqCst);
    }
    pub(super) fn join(mut self)->Result<()>{
        self.request_stop();
        self.thread.take().ok_or(Denied::State)?.join().map_err(|_|Denied::State)?
    }
}
impl Drop for NotificationWorker{
    fn drop(&mut self){
        self.request_stop();
        if let Some(t)=self.thread.take(){let _=t.join();}
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn os_notifications_only_invalidate(){
        for message in [WM_WTSSESSION_CHANGE,WM_QUERYENDSESSION,WM_ENDSESSION,WM_TIMECHANGE,WM_CLOSE,WM_DESTROY]{
            for wp in [0,1,7,8,18,usize::MAX]{assert!(invalidates(message,wp,false));}
        }
        for wp in [SUSPEND,RESUME_USER,RESUME_AUTO]{assert!(invalidates(WM_POWERBROADCAST,wp,false));}
        assert!(!invalidates(WM_POWERBROADCAST,0x8013,false));
        assert!(!invalidates(0,0,false));
        assert!(!invalidates(WM_TIMECHANGE,0,true));
        assert!(invalidates(WM_WTSSESSION_CHANGE,0,true));
        assert!(invalidates(WM_POWERBROADCAST,SUSPEND,true));
    }
}
