//! Session-scoped text clipboard. No startup contents are transmitted.
use std::sync::Mutex;
use zeroize::Zeroizing;
const MAX_TEXT:usize=256*1024;
static FOCUSED:Mutex<Option<String>>=Mutex::new(None);
pub(crate) fn set_focus(id:&str,focused:bool){
    if let Ok(mut owner)=FOCUSED.lock(){
        if focused{*owner=Some(id.to_owned());}
        else if owner.as_deref()==Some(id){*owner=None;}
    }
}
pub(crate) fn focused(id:&str)->bool{FOCUSED.lock().is_ok_and(|v|v.as_deref()==Some(id))}
unsafe extern "C"{
    fn er_clip_count()->i64;
    fn er_clip_read(out:*mut u8,capacity:usize,count:*mut i64)->i32;
    fn er_clip_write(bytes:*const u8,len:usize)->i64;
}
pub(crate) struct Clipboard{count:i64}
impl Clipboard{
    pub(crate) fn new()->Self{Self{count:unsafe{er_clip_count()}}}
    pub(crate) fn baseline(&mut self){self.count=unsafe{er_clip_count()};}
    pub(crate) fn changed(&mut self)->Option<Zeroizing<String>>{
        let now=unsafe{er_clip_count()};
        if now<0||now==self.count{return None}
        let mut bytes=Zeroizing::new(vec![0u8;MAX_TEXT]);
        let mut count=now;
        let len=unsafe{er_clip_read(bytes.as_mut_ptr(),bytes.len(),&mut count)};
        self.count=count;
        if len<0||len as usize>MAX_TEXT{return None}
        let text=std::str::from_utf8(&bytes[..len as usize]).ok()?;
        if text.contains('\0'){return None}
        Some(Zeroizing::new(text.to_owned()))
    }
    pub(crate) fn apply(&mut self,text:&str){
        if text.len()>MAX_TEXT||text.contains('\0'){return}
        let count=unsafe{er_clip_write(text.as_ptr(),text.len())};
        if count>=0{self.count=count;}
    }
}
