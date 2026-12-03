//! Windows CF_UNICODETEXT clipboard bridge for an explicitly consented
//! product session. Access is native on the user desktop; the Relay never sees
//! plaintext. Do not synchronize pre-existing contents when a session starts.
use std::{ffi::c_void,ptr,thread,time::Duration,sync::Mutex};

// Only the foreground Operator session may exchange local clipboard text.
// A second remote window must never read or rewrite another Host's clipboard.
static FOCUSED_VIEWER:Mutex<Option<String>>=Mutex::new(None);

pub(crate) fn set_focused_session(request:&str,focused:bool){
    if let Ok(mut owner)=FOCUSED_VIEWER.lock(){
        if focused {*owner=Some(request.to_owned());}
        else if owner.as_deref()==Some(request){*owner=None;}
    }
}

pub(crate) fn session_focused(request:&str)->bool{
    FOCUSED_VIEWER.lock().is_ok_and(|owner|owner.as_deref()==Some(request))
}


pub(crate) const MAX_TEXT_BYTES:usize=256*1024;
const CF_UNICODETEXT:u32=13;
const GMEM_MOVEABLE:u32=0x0002;
const GMEM_ZEROINIT:u32=0x0040;

#[link(name="user32")]
unsafe extern "system" {
    fn CreateWindowExW(exstyle:u32,class:*const u16,name:*const u16,style:u32,
        x:i32,y:i32,w:i32,h:i32,parent:*mut c_void,menu:*mut c_void,
        instance:*mut c_void,param:*const c_void)->*mut c_void;
    fn DestroyWindow(hwnd:*mut c_void)->i32;
    fn OpenClipboard(hwnd:*mut c_void)->i32;
    fn CloseClipboard()->i32;
    fn IsClipboardFormatAvailable(format:u32)->i32;
    fn GetClipboardData(format:u32)->*mut c_void;
    fn EmptyClipboard()->i32;
    fn SetClipboardData(format:u32,handle:*mut c_void)->*mut c_void;
}
#[link(name="kernel32")]
unsafe extern "system" {
    fn GlobalAlloc(flags:u32,bytes:usize)->*mut c_void;
    fn GlobalLock(handle:*mut c_void)->*mut c_void;
    fn GlobalUnlock(handle:*mut c_void)->i32;
    fn GlobalSize(handle:*mut c_void)->usize;
    fn GlobalFree(handle:*mut c_void)->*mut c_void;
}
struct ClipboardOpen;
impl Drop for ClipboardOpen {
    fn drop(&mut self){unsafe{CloseClipboard();}}
}
fn open_clipboard(hwnd:*mut c_void)->Option<ClipboardOpen>{
    for _ in 0..3 {
        if unsafe{OpenClipboard(hwnd)}!=0{return Some(ClipboardOpen)}
        thread::sleep(Duration::from_millis(5));
    }
    None
}

pub(crate) struct ClipboardSync {
    hwnd:*mut c_void,
    last:Option<String>,
}
impl ClipboardSync{
    /// Create a private, hidden owner window on the SAME worker thread that
    /// reads and writes the Windows clipboard.
    pub(crate) fn new()->Option<Self>{
        let name:Vec<u16>="STATIC\0".encode_utf16().collect();
        let hwnd=unsafe{CreateWindowExW(0,name.as_ptr(),ptr::null(),0,
            0,0,0,0,ptr::null_mut(),ptr::null_mut(),ptr::null_mut(),ptr::null())};
        if hwnd.is_null(){return None}
        let mut result=Self{hwnd,last:None};
        // Snapshot, not a transmission. Users can copy new text afterwards.
        result.last=result.read_text();
        Some(result)
    }
    fn read_text(&self)->Option<String>{
        let _open=open_clipboard(self.hwnd)?;
        if unsafe{IsClipboardFormatAvailable(CF_UNICODETEXT)}==0{return None}
        let handle=unsafe{GetClipboardData(CF_UNICODETEXT)};
        if handle.is_null(){return None}
        let bytes=unsafe{GlobalSize(handle)};
        if bytes<2 || bytes%2!=0 || bytes>MAX_TEXT_BYTES*2+2{return None}
        let block=unsafe{GlobalLock(handle)} as *const u16;
        if block.is_null(){return None}
        // Read only inside the locked global allocation, stop at the terminator.
        let units=unsafe{std::slice::from_raw_parts(block,bytes/2)};
        let result=units.iter().position(|v|*v==0)
            .and_then(|end|String::from_utf16(&units[..end]).ok())
            .filter(|s|s.len()<=MAX_TEXT_BYTES);
        unsafe{GlobalUnlock(handle);}
        result
    }
    fn write_text(&self,text:&str)->bool{
        if text.len()>MAX_TEXT_BYTES || text.contains('\0'){return false}
        let utf16:Vec<u16>=text.encode_utf16().chain(std::iter::once(0)).collect();
        let size=utf16.len()*std::mem::size_of::<u16>();
        let handle=unsafe{GlobalAlloc(GMEM_MOVEABLE|GMEM_ZEROINIT,size)};
        if handle.is_null(){return false}
        let data=unsafe{GlobalLock(handle)} as *mut u16;
        if data.is_null(){unsafe{GlobalFree(handle);}return false}
        unsafe{
            ptr::copy_nonoverlapping(utf16.as_ptr(),data,utf16.len());
            GlobalUnlock(handle);
        }
        // Open AFTER allocation. If SetClipboardData succeeds, Windows owns
        // the handle; otherwise our code retains/free it.
        let Some(_open)=open_clipboard(self.hwnd) else{
            unsafe{GlobalFree(handle);}
            return false;
        };
        if unsafe{EmptyClipboard()}==0{
            unsafe{GlobalFree(handle);}
            return false;
        }
        if unsafe{SetClipboardData(CF_UNICODETEXT,handle)}.is_null(){
            unsafe{GlobalFree(handle);}
            return false;
        }
        true
    }
    // When focus changes, do not automatically forward clipboard text left
    // by ANOTHER remote session into the newly selected Host.
    pub(crate) fn refresh_baseline(&mut self){self.last=self.read_text();}

    pub(crate) fn take_local_change(&mut self)->Option<String>{
        let current=self.read_text()?;
        if self.last.as_deref()==Some(current.as_str()){return None}
        self.last=Some(current.clone());
        Some(current)
    }
    pub(crate) fn apply_remote(&mut self,text:&str){
        if self.last.as_deref()==Some(text){return}
        if self.write_text(text){self.last=Some(text.to_owned());}
    }
}
impl Drop for ClipboardSync{
    fn drop(&mut self){unsafe{DestroyWindow(self.hwnd);}}
}
