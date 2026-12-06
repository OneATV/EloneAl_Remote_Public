use crate::{identity::tls_desktop::{ProductE2e,TileFrame,TileCodec,InputMessage},product_monitors::{MonitorCatalog,MonitorDetails}};
use image::{ImageEncoder,ExtendedColorType};
use std::time::{Duration,Instant};
use zeroize::Zeroizing;
unsafe extern "C"{
    fn er_screen_permission(request:i32)->i32;
    fn er_webkit_webp()->i32;
    fn er_accessibility(request:i32)->i32;
    fn er_post_mouse(x:u16,y:u16,w:u16,h:u16,kind:i32,button:i32,value:i32,drag:i32)->i32;
    fn er_post_key(code:u16,down:i32,flags:u64)->i32;
    fn er_screen_width()->u32;
    fn er_screen_height()->u32;
    fn er_capture(out:*mut u8,width:usize,height:usize)->i32;
}
pub fn permission(request:bool)->bool{unsafe{er_screen_permission(i32::from(request))!=0}}
pub fn webkit_supports_webp()->bool{unsafe{er_webkit_webp()!=0}}
fn dimensions()->Result<(u32,u32),String>{
    let (w,h)=unsafe{(er_screen_width(),er_screen_height())};
    if w<2||h<2{return Err("Main display unavailable".into())}
    let scale=(3840.0/w as f64).min(2160.0/h as f64).min(1.0);
    Ok((((w as f64*scale) as u32 & !1).max(2),((h as f64*scale) as u32 & !1).max(2)))
}
pub(crate) fn send_screen(stream:&mut ProductE2e,live:impl Fn()->bool,refresh:&std::sync::atomic::AtomicBool)->Result<(),String>{
    use std::sync::atomic::Ordering;
    let start=Instant::now();
    let mut seq=0u64;let mut stamp=0u64;
    let mut previous=Zeroizing::new(Vec::<u8>::new());let mut old=(0,0);
    let mut capture_failures=0u8;
    let codec=if webkit_supports_webp(){TileCodec::WebP}else{TileCodec::Jpeg};
    while live(){
        if !permission(false){return Err("Screen Recording permission required".into())}
        let (w,h)=dimensions()?;
        let mut pixels=Zeroizing::new(vec![0u8;w as usize*h as usize*4]);
        if unsafe{er_capture(pixels.as_mut_ptr(),w as usize,h as usize)}==0{
            // A transient ScreenCaptureKit failure is not a failed E2E lease.
            capture_failures=capture_failures.saturating_add(1);
            if capture_failures>=5{return Err("macOS screen capture unavailable".into())}
            std::thread::sleep(Duration::from_millis(180));
            continue;
        }
        if capture_failures!=0 {
            refresh.store(true,Ordering::Release);
            capture_failures=0;
        }
        let reset=old!=(w,h)||previous.is_empty()||refresh.swap(false,Ordering::AcqRel);
        if !reset && pixels.as_slice()==previous.as_slice(){
            // Idle frame: no tile comparison, RGB extraction or encoding.
            std::thread::sleep(Duration::from_millis(90));
            continue;
        }
        for y in (0..h).step_by(256){for x in (0..w).step_by(256){
            if !live(){return Ok(())}
            let tw=(w-x).min(256);let th=(h-y).min(256);
            if !reset{
                let mut changed=false;
                for row in y..y+th{
                    let begin=((row*w+x)*4) as usize;let end=begin+(tw*4) as usize;
                    if pixels[begin..end]!=previous[begin..end]{changed=true;break}
                }
                if !changed{continue}
            }
            // Only changed tiles incur RGB extraction and image encoding.
            // A legacy macOS Host sends JPEG, modern macOS sends lossless WebP.
            // Send all deltas in order; never discard a delta.
            let mut rgb=Zeroizing::new(Vec::with_capacity((tw*th*3) as usize));
            for row in y..y+th{
                let begin=((row*w+x)*4) as usize;let end=begin+(tw*4) as usize;
                for p in pixels[begin..end].chunks_exact(4){rgb.extend_from_slice(&p[..3]);}
            }
            let mut webp=Zeroizing::new(Vec::new());
            match codec {
                TileCodec::WebP => image::codecs::webp::WebPEncoder::new_lossless(&mut *webp)
                    .write_image(&rgb,tw,th,ExtendedColorType::Rgb8).map_err(|e|e.to_string())?,
                TileCodec::Jpeg => image::codecs::jpeg::JpegEncoder::new_with_quality(&mut *webp,92)
                    .encode(&rgb,tw,th,ExtendedColorType::Rgb8).map_err(|e|e.to_string())?,
            }
            if !live(){return Ok(())}
            seq=seq.checked_add(1).ok_or("Tile sequence exhausted")?;
            stamp=(start.elapsed().as_micros() as u64).max(stamp+1);
            stream.send_mac_tile(&TileFrame{sequence:seq,monitor_id:1,timestamp_us:stamp,screen_width:w as u16,screen_height:h as u16,x:x as u16,y:y as u16,width:tw as u16,height:th as u16,reset:reset&&x==0&&y==0,codec,webp}).map_err(|e|e.to_string())?;
        }}
        previous=pixels;old=(w,h);
        std::thread::sleep(Duration::from_millis(35));
    }
    Ok(())
}
pub(crate) fn monitor_channel(stream:&mut ProductE2e,live:impl Fn()->bool,refresh:&std::sync::atomic::AtomicBool)->Result<(),String>{
    let mut input=MacInput::default();
    let mut clipboard=crate::macos_clipboard::Clipboard::new();
    while live(){
        let message=stream.receive_input().map_err(|e|e.to_string())?;
        if !live(){break}
        match message{
            InputMessage::Remote(c) if c.kind==9||c.kind==10=>{
                if c.kind==9 && c.code==1{refresh.store(true,std::sync::atomic::Ordering::Release);}
                let (w,h)=dimensions()?;
                stream.send_monitor_catalog(&MonitorCatalog{selected:1,screens:vec![MonitorDetails{id:1,name:"Mac main display".into(),width:w,height:h,left:0,top:0,primary:true,rotation:0}],session_locked:None,secure_desktop:None,secure_desktop_status:None,secure_capture_status:None,input_status:if accessibility(false){None}else{Some("macOS Host: Accessibility permission required".into())}}).map_err(|e|e.to_string())?;
            }
            InputMessage::Clipboard(text)=>{
                if !live(){break}
                let changed=if let Some(value)=text{clipboard.apply(&value);None}else{clipboard.changed()};
                if !live(){break}
                stream.send_clipboard(changed.as_ref().map(|s|s.as_str())).map_err(|e|e.to_string())?;
            }
            InputMessage::Remote(c)=>{if !live(){break} input.apply(c)?;}
            _=>{}
        }
    }
    Ok(())
}

pub fn accessibility(request:bool)->bool{unsafe{er_accessibility(i32::from(request))!=0}}
fn mac_key(scan:u16,extended:bool)->Option<u16>{
    Some(if extended {match scan{
        0x1c=>76,0x1d=>62,0x35=>75,0x38=>61,0x47=>115,0x48=>126,0x49=>116,
        0x4b=>123,0x4d=>124,0x4f=>119,0x50=>125,0x51=>121,0x52=>114,0x53=>117,0x5b=>55,0x5c=>54,_=>return None
    }}else{match scan{
        0x01=>53,0x02=>18,0x03=>19,0x04=>20,0x05=>21,0x06=>23,0x07=>22,0x08=>26,0x09=>28,0x0a=>25,0x0b=>29,0x0c=>27,0x0d=>24,0x0e=>51,
        0x0f=>48,0x10=>12,0x11=>13,0x12=>14,0x13=>15,0x14=>17,0x15=>16,0x16=>32,0x17=>34,0x18=>31,0x19=>35,0x1a=>33,0x1b=>30,0x1c=>36,0x1d=>59,
        0x1e=>0,0x1f=>1,0x20=>2,0x21=>3,0x22=>5,0x23=>4,0x24=>38,0x25=>40,0x26=>37,0x27=>41,0x28=>39,0x29=>50,0x2a=>56,0x2b=>42,
        0x2c=>6,0x2d=>7,0x2e=>8,0x2f=>9,0x30=>11,0x31=>45,0x32=>46,0x33=>43,0x34=>47,0x35=>44,0x36=>60,0x37=>67,0x38=>58,0x39=>49,0x3a=>57,
        0x3b=>122,0x3c=>120,0x3d=>99,0x3e=>118,0x3f=>96,0x40=>97,0x41=>98,0x42=>100,0x43=>101,0x44=>109,0x47=>89,0x48=>91,0x49=>92,0x4a=>78,0x4b=>86,0x4c=>87,0x4d=>88,0x4e=>69,0x4f=>83,0x50=>84,0x51=>85,0x52=>82,0x53=>65,0x57=>103,0x58=>111,_=>return None
    }})
}
#[derive(Default)]
struct MacInput{keys:std::collections::BTreeSet<u16>,buttons:[bool;3],point:Option<(u16,u16,u16,u16)>}
impl MacInput{
    fn flags(&self)->u64{
        let mut f=0;
        for (a,b,flag) in [(56,60,1<<17),(59,62,1<<18),(58,61,1<<19),(55,54,1<<20)]{
            if self.keys.contains(&a)||self.keys.contains(&b){f|=flag;}
        } f
    }
    fn release(&mut self){
        for key in self.keys.clone(){self.keys.remove(&key);unsafe{er_post_key(key,0,self.flags());}}
        if let Some((x,y,w,h))=self.point{
            for i in 0..3{if self.buttons[i]{unsafe{er_post_mouse(x,y,w,h,2,(i+1) as i32,0,0);}}}
        }
        self.buttons=[false;3];
    }
    fn apply(&mut self,c:crate::identity::tls_desktop::InputCommand)->Result<(),String>{
        if c.kind==6{self.release();return Ok(())}
        if !accessibility(false){return Err("Accessibility permission required".into())}
        if c.monitor_id!=1{return Ok(())}
        if c.kind==5{
            let Some(key)=mac_key(c.code,c.flags&2!=0)else{return Ok(())};
            let down=c.flags&1!=0;
            if down{self.keys.insert(key);}else{self.keys.remove(&key);}
            if unsafe{er_post_key(key,i32::from(down),self.flags())}==0{return Err("macOS keyboard unavailable".into())}
        }else if matches!(c.kind,1..=4){
            let (w,h)=dimensions()?;
            if (w,h)!=(c.screen_width as u32,c.screen_height as u32){self.release();return Ok(())}
            self.point=Some((c.x,c.y,c.screen_width,c.screen_height));
            let drag=self.buttons.iter().position(|v|*v).map_or(0,|i|i as i32+1);
            let value=if c.kind==2{i32::from(c.flags)}else{i32::from(c.value)};
            if unsafe{er_post_mouse(c.x,c.y,c.screen_width,c.screen_height,i32::from(c.kind),i32::from(c.code),value,drag)}==0{return Err("macOS pointer unavailable".into())}
            if c.kind==2 && (1..=3).contains(&c.code){self.buttons[(c.code-1) as usize]=c.flags==1;}
        }
        Ok(())
    }
}
impl Drop for MacInput{fn drop(&mut self){self.release();}}
