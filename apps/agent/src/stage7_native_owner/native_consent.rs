//! Native-only incoming consent window, owned by the serialized control
//! thread. No IPC, network or independent worker. The ordinary action
//! gate still checks the exact prompt and both original deadlines.
use super::*;
use super::local_ingress::{LocalIngress,PromptView};
use std::{cell::RefCell,ptr};
use windows_sys::Win32::{
    Foundation::{HWND,LPARAM,LRESULT,WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::{
        CreateWindowExW,DefWindowProcW,DestroyWindow,DispatchMessageW,
        GetForegroundWindow,IsWindowVisible,PeekMessageW,RegisterClassW,
        ShowWindow,TranslateMessage,UnregisterClassW,MSG,WNDCLASSW,
        PM_REMOVE,SW_SHOW,WM_CLOSE,WM_COMMAND,WM_DESTROY,WM_QUIT,
        WS_CAPTION,WS_SYSMENU,WS_CHILD,WS_VISIBLE,WS_TABSTOP,
    },
};

const YES:usize=101;
const NO:usize=102;
const BATCH:usize=32;

#[derive(Clone,Copy,PartialEq,Eq)]
enum Decision{Accept,Decline}
struct WindowState{
    window:HWND,
    yes:HWND,
    no:HWND,
    armed:bool,
    decision:Option<Decision>,
}
thread_local!{
    static WINDOW:RefCell<Option<WindowState>>=const{RefCell::new(None)};
}
fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(Some(0)).collect()}
fn decide(s:&mut WindowState,msg:u32,wp:usize,lp:isize,foreground:bool){
    if msg==WM_CLOSE || msg==WM_DESTROY{
        s.decision=Some(Decision::Decline);return;
    }
    if s.decision==Some(Decision::Decline){return;}
    if msg!=WM_COMMAND || !s.armed || !foreground || wp>>16!=0{return;}
    // BN_CLICKED only, from the precise native child control.
    if wp==YES && lp==s.yes as isize && !s.yes.is_null() && s.decision.is_none(){
        s.decision=Some(Decision::Accept);
    }else if wp==NO && lp==s.no as isize && !s.no.is_null(){
        s.decision=Some(Decision::Decline);
    }
}
unsafe extern "system" fn proc(hwnd:HWND,msg:u32,wp:WPARAM,lp:LPARAM)->LRESULT{
    if matches!(msg,WM_CLOSE|WM_DESTROY|WM_COMMAND){
        let handled=WINDOW.try_with(|slot|{
            if let Ok(mut slot)=slot.try_borrow_mut(){
                if let Some(s)=slot.as_mut(){
                    if s.window==hwnd{
                        let foreground=unsafe{GetForegroundWindow()==hwnd && IsWindowVisible(hwnd)!=0};
                        decide(s,msg,wp,lp,foreground);
                        return true;
                    }
                }
            }
            false
        }).unwrap_or(false);
        if handled{return 0;}
    }
    unsafe{DefWindowProcW(hwnd,msg,wp,lp)}
}

struct PromptWindow{
    hwnd:HWND,
    class:Vec<u16>,
    module:windows_sys::Win32::Foundation::HINSTANCE,
    view:PromptView,
}
impl PromptWindow{
    fn open(view:&PromptView)->Result<Self>{
        if !view.incoming || Instant::now()>=view.until || WINDOW.with(|s|s.borrow().is_some()){
            return Err(Denied::State);
        }
        let class=wide("EloneAl.Stage7.NativeConsent");
        let module=unsafe{GetModuleHandleW(ptr::null())};
        if module.is_null(){return Err(Denied::Io);}
        let mut wc=WNDCLASSW::default();
        wc.hInstance=module;wc.lpfnWndProc=Some(proc);wc.lpszClassName=class.as_ptr();
        if unsafe{RegisterClassW(&wc)}==0{return Err(Denied::Io);}
        let title=wide("EloneAl Remote — подтверждение запроса");
        let hwnd=unsafe{CreateWindowExW(0,class.as_ptr(),title.as_ptr(),WS_CAPTION|WS_SYSMENU,
            100,100,480,200,ptr::null_mut(),ptr::null_mut(),module,ptr::null())};
        let window=Self{hwnd,class,module,view:view.clone()};
        if hwnd.is_null(){return Err(Denied::Io);}
        let label=wide(&format!("Компьютер {} запрашивает подключение к {}.\r\nРазрешить передачу изображения экрана?\r\nУправление мышью и клавиатурой отключено.",view.viewer,view.host));
        let static_class=wide("STATIC");
        let button=wide("BUTTON");
        let yes_label=wide("Разрешить");
        let no_label=wide("Отклонить");
        let text=unsafe{CreateWindowExW(0,static_class.as_ptr(),label.as_ptr(),WS_CHILD|WS_VISIBLE,
            20,12,430,72,hwnd,ptr::null_mut(),module,ptr::null())};
        let yes=unsafe{CreateWindowExW(0,button.as_ptr(),yes_label.as_ptr(),WS_CHILD|WS_VISIBLE|WS_TABSTOP,
            250,95,170,34,hwnd,YES as _,module,ptr::null())};
        let no=unsafe{CreateWindowExW(0,button.as_ptr(),no_label.as_ptr(),WS_CHILD|WS_VISIBLE|WS_TABSTOP,
            20,95,170,34,hwnd,NO as _,module,ptr::null())};
        if text.is_null() || yes.is_null() || no.is_null(){return Err(Denied::Io);}
        WINDOW.with(|s|*s.borrow_mut()=Some(WindowState{window:hwnd,yes,no,armed:false,decision:None}));
        unsafe{ShowWindow(hwnd,SW_SHOW)};
        if unsafe{IsWindowVisible(hwnd)}==0{return Err(Denied::Io);}
        // No positive input is processed during creation/show.
        WINDOW.with(|s|{if let Some(s)=s.borrow_mut().as_mut(){s.armed=true;}});
        Ok(window)
    }
    fn decision(&self)->Result<Option<Decision>>{
        for _ in 0..BATCH{
            let mut msg=MSG::default();
            if unsafe{PeekMessageW(&mut msg,ptr::null_mut(),0,0,PM_REMOVE)}==0{break;}
            if msg.message==WM_QUIT{return Err(Denied::Cancelled);}
            unsafe{TranslateMessage(&msg);DispatchMessageW(&msg);}
        }
        WINDOW.with(|s|s.borrow().as_ref().filter(|s|s.window==self.hwnd)
            .map(|s|s.decision).ok_or(Denied::State))
    }
}
impl Drop for PromptWindow{
    fn drop(&mut self){
        WINDOW.with(|s|*s.borrow_mut()=None);
        if !self.hwnd.is_null(){unsafe{DestroyWindow(self.hwnd)};}
        unsafe{UnregisterClassW(self.class.as_ptr(),self.module)};
    }
}

// At most one exact incoming prompt, never auto-accept. Replacing or
// expiring a prompt destroys its old native window before any action.
pub(super) struct Presenter{window:Option<PromptWindow>}
impl Presenter{
    pub(super) fn new()->Self{Self{window:None}}
    pub(super) fn step(&mut self,input:&LocalIngress)->Result<()>{
        if input.control().stopped(){self.window=None;return Err(Denied::Cancelled);}
        let view=input.incoming_for_display()?;
        if self.window.as_ref().map(|w|&w.view)!=view.as_ref(){
            self.window=None;
            if let Some(p)=&view{self.window=Some(PromptWindow::open(p)?);}
        }
        let Some(window)=self.window.as_ref() else{return Ok(());};
        let Some(decision)=window.decision()? else{return Ok(());};
        let exact=window.view.clone();
        self.window=None;
        match decision{
            Decision::Decline=>{input.stop();Err(Denied::Cancelled)}
            Decision::Accept=>input.native_accept(&exact),
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn only_exact_foreground_armed_button_can_accept(){
        let mut s=WindowState{window:1usize as HWND,yes:2usize as HWND,
            no:3usize as HWND,armed:false,decision:None};
        decide(&mut s,WM_COMMAND,YES,2,true);
        assert!(s.decision.is_none());
        s.armed=true;
        for (wp,lp,fg) in [(YES,2,false),(YES,3,true),(YES,0,true),(YES|(1<<16),2,true)]{
            decide(&mut s,WM_COMMAND,wp,lp,fg);
            assert!(s.decision.is_none());
        }
        decide(&mut s,WM_COMMAND,YES,2,true);
        assert!(s.decision==Some(Decision::Accept));
        decide(&mut s,WM_CLOSE,0,0,true);
        assert!(s.decision==Some(Decision::Decline));
        decide(&mut s,WM_COMMAND,YES,2,true);
        assert!(s.decision==Some(Decision::Decline));
    }
}
