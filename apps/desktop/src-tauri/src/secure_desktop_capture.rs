//! Winlogon-only screen source for the installed SYSTEM console helper.
//! No network, user credentials, consent decisions, or server APIs here.
//! Input coordinates come from the already authenticated local Host;
//! the service validates the caller and the helper validates the desktop.
//! The caller owns E2E encryption and the original session lifecycle.
use std::{ffi::c_void,mem::size_of,ptr::{null_mut,copy_nonoverlapping}};
use zeroize::Zeroizing;

const MAX_WIDTH:u32=1280;
const MAX_HEIGHT:u32=720;
const MAX_SOURCE:u32=16384;
const SRCCOPY:u32=0x00CC_0020;
const DIB_RGB_COLORS:u32=0;
const COLORONCOLOR:i32=3;

#[repr(C)]
struct BitmapInfoHeader{
    size:u32,width:i32,height:i32,planes:u16,bit_count:u16,
    compression:u32,size_image:u32,x_pels:i32,y_pels:i32,
    clr_used:u32,clr_important:u32,
}
#[repr(C)]
struct BitmapInfo{header:BitmapInfoHeader,colors:[u32;1]}

#[link(name="user32")]
unsafe extern "system"{
    fn GetDC(hwnd:*mut c_void)->*mut c_void;
    fn ReleaseDC(hwnd:*mut c_void,dc:*mut c_void)->i32;
    fn GetSystemMetrics(index:i32)->i32;
}
#[link(name="gdi32")]
unsafe extern "system"{
    fn CreateCompatibleDC(dc:*mut c_void)->*mut c_void;
    fn DeleteDC(dc:*mut c_void)->i32;
    fn CreateDIBSection(dc:*mut c_void,info:*const BitmapInfo,usage:u32,
        bits:*mut *mut c_void,section:*mut c_void,offset:u32)->*mut c_void;
    fn SelectObject(dc:*mut c_void,object:*mut c_void)->*mut c_void;
    fn DeleteObject(object:*mut c_void)->i32;
    fn SetStretchBltMode(dc:*mut c_void,mode:i32)->i32;
    fn StretchBlt(dest:*mut c_void,dx:i32,dy:i32,dw:i32,dh:i32,
        source:*mut c_void,sx:i32,sy:i32,sw:i32,sh:i32,op:u32)->i32;
}
/// Only a bounded, downscaled BGRA frame may leave the SYSTEM helper.
/// Existing 256x256 WebP tile encoding happens in the user-owned E2E agent.
pub(super) struct Frame{
    pub width:u16,
    pub height:u16,
    pub pixels:Zeroizing<Vec<u8>>,
}
pub(super) fn capture(rect:[u8;16])->Option<Frame>{
    let x=i32::from_be_bytes(rect[0..4].try_into().ok()?);
    let y=i32::from_be_bytes(rect[4..8].try_into().ok()?);
    let sw=u32::from_be_bytes(rect[8..12].try_into().ok()?);
    let sh=u32::from_be_bytes(rect[12..16].try_into().ok()?);
    if sw<2 || sh<2 || sw>MAX_SOURCE || sh>MAX_SOURCE{return None}
    let vx=i64::from(unsafe{GetSystemMetrics(76)}); // SM_XVIRTUALSCREEN
    let vy=i64::from(unsafe{GetSystemMetrics(77)}); // SM_YVIRTUALSCREEN
    let vw=i64::from(unsafe{GetSystemMetrics(78)}); // SM_CXVIRTUALSCREEN
    let vh=i64::from(unsafe{GetSystemMetrics(79)}); // SM_CYVIRTUALSCREEN
    if vw<2 || vh<2 || i64::from(x)<vx || i64::from(y)<vy ||
       i64::from(x)+i64::from(sw)>vx+vw ||
       i64::from(y)+i64::from(sh)>vy+vh{return None}

    let (width,height)=if sw<=MAX_WIDTH && sh<=MAX_HEIGHT {(sw,sh)}
    else if u64::from(sw)*u64::from(MAX_HEIGHT)>
        u64::from(sh)*u64::from(MAX_WIDTH) {
        (MAX_WIDTH,(u64::from(sh)*u64::from(MAX_WIDTH)/u64::from(sw)) as u32)
    }else{
        ((u64::from(sw)*u64::from(MAX_HEIGHT)/u64::from(sh)) as u32,MAX_HEIGHT)
    };
    let width=width&!1;
    let height=height&!1;
    if width<2 || height<2{return None}
    let count=(width as usize).checked_mul(height as usize)?.checked_mul(4)?;
    if count>MAX_WIDTH as usize*MAX_HEIGHT as usize*4{return None}
    let info=BitmapInfo{
        header:BitmapInfoHeader{
            size:size_of::<BitmapInfoHeader>() as u32,
            width:width as i32,height:-(height as i32),planes:1,
            bit_count:32,compression:0,size_image:count as u32,
            x_pels:0,y_pels:0,clr_used:0,clr_important:0,
        },colors:[0],
    };
    let screen=unsafe{GetDC(null_mut())};
    if screen.is_null(){return None}
    let memory=unsafe{CreateCompatibleDC(screen)};
    if memory.is_null(){
        unsafe{ReleaseDC(null_mut(),screen);}
        return None
    }
    let mut bits=null_mut();
    let bitmap=unsafe{CreateDIBSection(memory,&info,DIB_RGB_COLORS,
        &mut bits,null_mut(),0)};
    if bitmap.is_null() || bits.is_null(){
        if !bitmap.is_null(){unsafe{DeleteObject(bitmap);}}
        unsafe{DeleteDC(memory);ReleaseDC(null_mut(),screen);}
        return None
    }
    let old=unsafe{SelectObject(memory,bitmap)};
    let valid=!old.is_null() && (old as isize)!=-1;
    let succeeded=valid && {
        unsafe{SetStretchBltMode(memory,COLORONCOLOR);}
        (unsafe{StretchBlt(memory,0,0,width as i32,height as i32,screen,
            x,y,sw as i32,sh as i32,SRCCOPY)}!=0)
    };
    let result=if succeeded{
        let mut pixels=Zeroizing::new(vec![0u8;count]);
        unsafe{copy_nonoverlapping(bits.cast::<u8>(),pixels.as_mut_ptr(),count);}
        // This runs inside the already attached Winlogon SYSTEM helper.
        // GetCursorInfo here sees that desktop's real cursor (and hotspot),
        // unlike a user-mode Host running on the Default desktop.
        let _ = eloneal_agent::cursor_overlay::compose(&mut pixels[..],
            width as usize, height as usize, sw as usize, sh as usize, x, y);
        Some(Frame{width:width as u16,height:height as u16,pixels})
    }else{None};
    if valid{unsafe{SelectObject(memory,old);}}
    unsafe{
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(null_mut(),screen);
    }
    result
}
