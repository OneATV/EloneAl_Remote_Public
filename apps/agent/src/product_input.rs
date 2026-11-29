//! Injection is host-only, session-scoped, and must be called exclusively
//! after the local consent gate AND independent Authority lease remain live.
//! Keyboard scan codes preserve the operator's physical keys; Unicode/IME
//! composition requires a separate clipboard/text input feature.
use std::collections::HashSet;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput,INPUT,INPUT_0,MOUSEINPUT,KEYBDINPUT,INPUT_MOUSE,INPUT_KEYBOARD,
    MOUSEEVENTF_MOVE,MOUSEEVENTF_ABSOLUTE,MOUSEEVENTF_LEFTDOWN,MOUSEEVENTF_LEFTUP,
    MOUSEEVENTF_RIGHTDOWN,MOUSEEVENTF_RIGHTUP,MOUSEEVENTF_MIDDLEDOWN,MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_WHEEL,MOUSEEVENTF_HWHEEL,MOUSEEVENTF_VIRTUALDESK,KEYEVENTF_SCANCODE,
    KEYEVENTF_KEYUP,KEYEVENTF_EXTENDEDKEY,
};
use crate::identity::tls_desktop::InputCommand;
use crate::product_monitors::{self,MonitorDetails};

fn mouse(flags:u32,dx:i32,dy:i32,data:u32)->INPUT{
    INPUT{r#type:INPUT_MOUSE,Anonymous:INPUT_0{mi:MOUSEINPUT{
        dx,dy,mouseData:data,dwFlags:flags,time:0,dwExtraInfo:0
    }}}
}
fn key(scan:u16,up:bool,extended:bool)->INPUT{
    let mut flags=KEYEVENTF_SCANCODE;
    if up {flags|=KEYEVENTF_KEYUP;}
    if extended {flags|=KEYEVENTF_EXTENDEDKEY;}
    INPUT{r#type:INPUT_KEYBOARD,Anonymous:INPUT_0{ki:KEYBDINPUT{
        wVk:0,wScan:scan,dwFlags:flags,time:0,dwExtraInfo:0
    }}}
}
fn send(inputs:&[INPUT])->Result<(),String>{
    if inputs.is_empty(){return Ok(())}
    let injected=unsafe {SendInput(inputs.len() as u32,inputs.as_ptr(),
        std::mem::size_of::<INPUT>() as i32)};
    if injected!=inputs.len() as u32 {
        return Err("Windows rejected remote input (desktop/UIPI restrictions)".into());
    }
    Ok(())
}
fn button_flags(button:u16,pressed:bool)->Option<u32>{
    match (button,pressed) {
        (1,true)=>Some(MOUSEEVENTF_LEFTDOWN),
        (1,false)=>Some(MOUSEEVENTF_LEFTUP),
        (2,true)=>Some(MOUSEEVENTF_RIGHTDOWN),
        (2,false)=>Some(MOUSEEVENTF_RIGHTUP),
        (3,true)=>Some(MOUSEEVENTF_MIDDLEDOWN),
        (3,false)=>Some(MOUSEEVENTF_MIDDLEUP),
        _=>None,
    }
}

#[derive(Default)]
pub(crate) struct Injector {
    keys:HashSet<(u16,bool)>,
    buttons:[bool;3],
}

impl Injector {
    pub(crate) fn apply(&mut self,c:&InputCommand,monitor:&MonitorDetails)->Result<(),String>{
        // DXGI may downscale 5K/8K capture. Reproject decoded tile
        // coordinates to the real selected monitor position in the Windows
        // virtual desktop, including negative left/top origins.
        let (dx,dy)=if matches!(c.kind,1..=4){
            product_monitors::virtual_point(monitor,c.x,c.y,
                c.screen_width,c.screen_height)?
        }else{(0,0)};
        let movement=MOUSEEVENTF_MOVE|MOUSEEVENTF_ABSOLUTE|MOUSEEVENTF_VIRTUALDESK;
        match c.kind {
            1=>send(&[mouse(movement,dx,dy,0)]),
            2=>{
                let Some(flags)=button_flags(c.code,c.flags==1) else{
                    return Err("unsupported mouse button".into());
                };
                send(&[mouse(movement,dx,dy,0),
                    mouse(flags,0,0,0)])?;
                self.buttons[(c.code-1) as usize]=c.flags==1;
                Ok(())
            },
            3|4=>{
                let flags=if c.kind==3{MOUSEEVENTF_WHEEL}else{MOUSEEVENTF_HWHEEL};
                send(&[mouse(movement,dx,dy,0),
                    mouse(flags,0,0,i32::from(c.value) as u32)])
            },
            5=>{
                let down=c.flags&1==1;
                let extended=c.flags&2==2;
                send(&[key(c.code,!down,extended)])?;
                if down {self.keys.insert((c.code,extended));}
                else {self.keys.remove(&(c.code,extended));}
                Ok(())
            },
            6=>{self.release_all();Ok(())},
            _=>Err("unsupported input".into()),
        }
    }
    pub(crate) fn release_all(&mut self){
        let mut events:Vec<INPUT>=self.keys.drain().map(|(code,extended)|
            key(code,true,extended)).collect();
        for (i,pressed) in self.buttons.iter_mut().enumerate() {
            if *pressed{
                if let Some(flags)=button_flags((i+1) as u16,false){
                    events.push(mouse(flags,0,0,0));
                }
                *pressed=false;
            }
        }
        let _=send(&events);
    }
}
impl Drop for Injector {
    fn drop(&mut self){self.release_all();}
}
