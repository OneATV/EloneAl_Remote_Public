//! Strictly ordered, fixed-size remote input frames over a separate
//! consent-scoped, peer-pinned E2E TLS connection (never plaintext at Relay).
use std::io::{self,Read,Write};
use crate::product_monitors::MonitorCatalog;

const MAGIC:&[u8;4]=b"ERI1";
const LEN:usize=28;
pub(crate) const MOVE:u8=1;
pub(crate) const BUTTON:u8=2;
pub(crate) const WHEEL:u8=3;
pub(crate) const HWHEEL:u8=4;
pub(crate) const KEY:u8=5;
pub(crate) const RELEASE_ALL:u8=6;
pub(crate) const MONITOR_SELECT:u8=9;
pub(crate) const MONITOR_QUERY:u8=10;
// Three Android system-navigation actions, not keyboard scan codes.
const ANDROID_NAV:u8=12;
const MONITOR_CATALOG:u8=11;
const MAX_CATALOG:usize=16384;
const CLIPBOARD_POLL:u8=7;
const CLIPBOARD_TEXT:u8=8;
const CLIPBOARD_MAX:usize=256*1024;

pub(crate) enum InputMessage{
    Remote(InputCommand),
    /// None = request/response with no new text; Some = UTF-8 text including empty.
    Clipboard(Option<String>),
    Monitors(MonitorCatalog),
}

#[derive(Debug,Clone,Copy)]
pub(crate) struct InputCommand {
    pub seq:u64,
    pub screen_width:u16,
    pub screen_height:u16,
    pub x:u16,
    pub y:u16,
    pub kind:u8,
    pub code:u16,
    pub flags:u8,
    pub value:i16,
    /// Exact Windows DISPLAY number. Prevents input crossing monitors when
    /// two displays have the same resolution or selection is still in flight.
    pub monitor_id:u16,
}
fn error()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid E2E remote input")}
fn valid(c:&InputCommand)->bool{
    if c.seq==0 || c.screen_width<2 || c.screen_width>3840 ||
       c.screen_height<2 || c.screen_height>2160 {return false}
    match c.kind {
        MOVE=>c.monitor_id>0 && c.x<c.screen_width && c.y<c.screen_height &&
            c.code==0 && c.flags==0 && c.value==0,
        BUTTON=>c.monitor_id>0 && c.x<c.screen_width && c.y<c.screen_height &&
            (1..=3).contains(&c.code) && c.flags<=1 && c.value==0,
        WHEEL|HWHEEL=>c.monitor_id>0 && c.x<c.screen_width && c.y<c.screen_height &&
            c.code==0 && c.flags==0 && c.value!=0,
        KEY=>c.monitor_id>0 && c.x==0 && c.y==0 && (1..=0x7f).contains(&c.code) &&
            c.flags<=3 && c.value==0,
        RELEASE_ALL=>c.x==0 && c.y==0 && c.code==0 && c.flags==0 && c.value==0,
        ANDROID_NAV=>c.monitor_id==1 && c.screen_width==2 && c.screen_height==2 &&
            c.x==0 && c.y==0 && (1..=3).contains(&c.code) &&
            c.flags==0 && c.value==0,
        CLIPBOARD_POLL|CLIPBOARD_TEXT|MONITOR_QUERY|MONITOR_CATALOG=>
            c.monitor_id==0 && c.x==0 && c.y==0 && c.code==0 && c.flags==0 && c.value==0,
        MONITOR_SELECT=>c.monitor_id==0 && c.code>0 &&
            c.x==0 && c.y==0 && c.flags==0 && c.value==0,
        _=>false,
    }
}
#[derive(Default)]
pub(crate) struct InputSequence {last:u64}
impl InputSequence {
    pub(crate) fn next(&self)->io::Result<u64>{
        self.last.checked_add(1).filter(|seq|*seq>0).ok_or_else(error)
    }
    pub(crate) fn write(&mut self,dst:&mut impl Write,command:&InputCommand)->io::Result<()>{
        if !valid(command) || command.seq!=self.last.checked_add(1).ok_or_else(error)?{
            return Err(error())
        }
        let mut frame=[0u8;LEN];
        frame[0..4].copy_from_slice(MAGIC);
        frame[4..12].copy_from_slice(&command.seq.to_be_bytes());
        frame[12..14].copy_from_slice(&command.screen_width.to_be_bytes());
        frame[14..16].copy_from_slice(&command.screen_height.to_be_bytes());
        frame[16..18].copy_from_slice(&command.x.to_be_bytes());
        frame[18..20].copy_from_slice(&command.y.to_be_bytes());
        frame[20]=command.kind;
        frame[21..23].copy_from_slice(&command.code.to_be_bytes());
        frame[23]=command.flags;
        frame[24..26].copy_from_slice(&command.value.to_be_bytes());
        frame[26..28].copy_from_slice(&command.monitor_id.to_be_bytes());
        dst.write_all(&frame)?;
        dst.flush()?;
        self.last=command.seq;
        Ok(())
    }
    pub(crate) fn write_clipboard(&mut self,dst:&mut impl Write,text:Option<&str>)->io::Result<()>{
        if text.is_some_and(|s|s.len()>CLIPBOARD_MAX){return Err(error())}
        let command=InputCommand{seq:self.next()?,screen_width:2,screen_height:2,
            x:0,y:0,kind:if text.is_some(){CLIPBOARD_TEXT}else{CLIPBOARD_POLL},
            code:0,flags:0,value:0,monitor_id:0};
        // write() validates and advances the common ordered E2E message sequence.
        self.write(dst, &command)?;
        if let Some(data)=text{
            let bytes=data.as_bytes();
            dst.write_all(&(bytes.len() as u32).to_be_bytes())?;
            dst.write_all(bytes)?;
        }
        dst.flush()
    }
    pub(crate) fn write_catalog(&mut self,dst:&mut impl Write,
        catalog:&MonitorCatalog)->io::Result<()>{
        let bytes=serde_json::to_vec(catalog).map_err(|_|error())?;
        if bytes.len()>MAX_CATALOG || bytes.is_empty(){return Err(error())}
        let header=InputCommand{seq:self.next()?,screen_width:2,screen_height:2,
            x:0,y:0,kind:MONITOR_CATALOG,code:0,flags:0,value:0,monitor_id:0};
        self.write(dst,&header)?;
        dst.write_all(&(bytes.len() as u32).to_be_bytes())?;
        dst.write_all(&bytes)?;
        dst.flush()
    }
    pub(crate) fn read(&mut self,src:&mut impl Read)->io::Result<InputMessage>{
        let mut frame=[0u8;LEN];
        src.read_exact(&mut frame)?;
        if &frame[0..4]!=MAGIC{return Err(error())}
        let c=InputCommand{
            seq:u64::from_be_bytes(frame[4..12].try_into().map_err(|_|error())?),
            screen_width:u16::from_be_bytes([frame[12],frame[13]]),
            screen_height:u16::from_be_bytes([frame[14],frame[15]]),
            x:u16::from_be_bytes([frame[16],frame[17]]),
            y:u16::from_be_bytes([frame[18],frame[19]]),
            kind:frame[20],
            code:u16::from_be_bytes([frame[21],frame[22]]),
            flags:frame[23],
            value:i16::from_be_bytes([frame[24],frame[25]]),
            monitor_id:u16::from_be_bytes([frame[26],frame[27]]),
        };
        if !valid(&c) || c.seq!=self.last.checked_add(1).ok_or_else(error)?{
            return Err(error())
        }
        let message=match c.kind{
            CLIPBOARD_POLL=>InputMessage::Clipboard(None),
            CLIPBOARD_TEXT=>{
                let mut length=[0u8;4];
                src.read_exact(&mut length)?;
                let count=u32::from_be_bytes(length) as usize;
                if count>CLIPBOARD_MAX{return Err(error())}
                let mut bytes=vec![0u8;count];
                src.read_exact(&mut bytes)?;
                let value=String::from_utf8(bytes).map_err(|_|error())?;
                InputMessage::Clipboard(Some(value))
            },
            MONITOR_CATALOG=>{
                let mut len=[0u8;4];
                src.read_exact(&mut len)?;
                let size=u32::from_be_bytes(len) as usize;
                if size==0 || size>MAX_CATALOG{return Err(error())}
                let mut bytes=vec![0u8;size];
                src.read_exact(&mut bytes)?;
                let catalog:MonitorCatalog=serde_json::from_slice(&bytes).map_err(|_|error())?;
                if catalog.screens.is_empty() || catalog.screens.len()>16 ||
                   !catalog.screens.iter().any(|s|s.id==catalog.selected) ||
                   catalog.screens.iter().any(|s|s.id==0 || s.width<2 || s.height<2 ||
                       s.width>16384 || s.height>16384 || s.name.len()>512) {
                    return Err(error())
                }
                InputMessage::Monitors(catalog)
            },
            _=>InputMessage::Remote(c),
        };
        self.last=c.seq;
        Ok(message)
    }
}
