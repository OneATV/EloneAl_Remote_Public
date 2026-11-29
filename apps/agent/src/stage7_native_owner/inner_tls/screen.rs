//! Primary display capture into an explicit top-down 32-bit DIB.
//! A fixed bounded envelope carries a variable-length full-colour JPEG
//! inside the already authenticated and consented inner TLS exchange.
use super::{Denied,Result};
use std::{mem,ptr,slice};
use windows_sys::Win32::{
    Graphics::Gdi::{GetDC,ReleaseDC,CreateCompatibleDC,DeleteDC,CreateDIBSection,
        SelectObject,DeleteObject,StretchBlt,SetStretchBltMode,SetBrushOrgEx,GdiFlush,
        BITMAPINFO,BITMAPINFOHEADER,BI_RGB,DIB_RGB_COLORS,SRCCOPY,HALFTONE},
    UI::WindowsAndMessaging::{GetSystemMetrics,SM_CXSCREEN,SM_CYSCREEN},
};
use jpeg_encoder::{ColorType,Encoder};
use zeroize::Zeroizing;

// Keep the deployed relay and its current ciphertext budget compatible.
pub(super) const FRAME_BYTES:usize=320*180*2;
const HEADER:usize=4;

fn fit(w:i32,h:i32,max_w:i32,max_h:i32)->(i32,i32){
    if w<=max_w && h<=max_h{return (w,h);}
    if i64::from(w)*i64::from(max_h)>i64::from(h)*i64::from(max_w){
        (max_w,((i64::from(h)*i64::from(max_w)/i64::from(w)) as i32).max(1))
    }else{
        (((i64::from(w)*i64::from(max_h)/i64::from(h)) as i32).max(1),max_h)
    }
}

fn rgb_from_bgra(bgra:&[u8],rgb:&mut[u8]){
    for (src,dst) in bgra.chunks_exact(4).zip(rgb.chunks_exact_mut(3)){
        dst.copy_from_slice(&[src[2],src[1],src[0]]);
    }
}

fn capture_rgb(w:i32,h:i32,width:i32,height:i32)->Result<Zeroizing<Vec<u8>>>{
    unsafe{
        let src=GetDC(ptr::null_mut());
        if src.is_null(){return Err(Denied::Io);}
        let dst=CreateCompatibleDC(src);
        if dst.is_null(){ReleaseDC(ptr::null_mut(),src);return Err(Denied::Io);}
        let mut info:BITMAPINFO=mem::zeroed();
        info.bmiHeader.biSize=mem::size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth=width;info.bmiHeader.biHeight=-height;
        info.bmiHeader.biPlanes=1;info.bmiHeader.biBitCount=32;
        info.bmiHeader.biCompression=BI_RGB;
        let mut bits: *mut core::ffi::c_void=ptr::null_mut();
        let bitmap=CreateDIBSection(src,&info,DIB_RGB_COLORS,&mut bits,ptr::null_mut(),0);
        if bitmap.is_null() || bits.is_null(){
            if !bitmap.is_null(){DeleteObject(bitmap);}
            DeleteDC(dst);ReleaseDC(ptr::null_mut(),src);return Err(Denied::Io);
        }
        let previous=SelectObject(dst,bitmap);
        let selected=!previous.is_null() && previous as isize != -1;
        let result=(||{
            if !selected || SetStretchBltMode(dst,HALFTONE)==0 ||
                SetBrushOrgEx(dst,0,0,ptr::null_mut())==0{return Err(Denied::Io);}
            if StretchBlt(dst,0,0,width,height,src,0,0,w,h,SRCCOPY)==0 || GdiFlush()==0{
                return Err(Denied::Io);
            }
            let count=width as usize*height as usize;
            let bgra=slice::from_raw_parts(bits.cast::<u8>(),count*4);
            let mut rgb=Zeroizing::new(vec![0u8;count*3]);
            rgb_from_bgra(bgra,&mut rgb);
            Ok(rgb)
        })();
        if selected{SelectObject(dst,previous);}
        DeleteDC(dst);
        // DIB memory is owned by the bitmap; erase the captured pixels before release.
        ptr::write_bytes(bits.cast::<u8>(),0,width as usize*height as usize*4);
        DeleteObject(bitmap);
        ReleaseDC(ptr::null_mut(),src);
        result
    }
}

fn encode(rgb:&[u8],width:i32,height:i32)->Result<Option<Zeroizing<Vec<u8>>>>{
    for quality in [85,70,55,40,25]{
        let mut jpeg=Zeroizing::new(Vec::new());
        Encoder::new(&mut *jpeg,quality).encode(rgb,width as u16,height as u16,ColorType::Rgb)
            .map_err(|_|Denied::Io)?;
        if jpeg.len()<=FRAME_BYTES-HEADER{
            let mut out=Zeroizing::new(vec![0u8;FRAME_BYTES]);
            out[..HEADER].copy_from_slice(&(jpeg.len() as u32).to_le_bytes());
            out[HEADER..HEADER+jpeg.len()].copy_from_slice(&jpeg);
            return Ok(Some(out));
        }
    }
    Ok(None)
}

pub(super) fn capture()->Result<Zeroizing<Vec<u8>>>{
    let (w,h)=unsafe{(GetSystemMetrics(SM_CXSCREEN),GetSystemMetrics(SM_CYSCREEN))};
    if w<=0 || h<=0{return Err(Denied::Io);}
    // Preserve aspect ratio; lower resolution only when complex content
    // cannot fit the current bounded envelope at the supported qualities.
    for (mw,mh) in [(1280,720),(960,540),(640,360),(320,180)]{
        let (width,height)=fit(w,h,mw,mh);
        let rgb=capture_rgb(w,h,width,height)?;
        if let Some(frame)=encode(&rgb,width,height)?{return Ok(frame);}
    }
    Err(Denied::Io)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn colour_conversion_preserves_channels(){
        let mut out=[0;9];
        rgb_from_bgra(&[0,0,255,0, 0,255,0,0, 255,0,0,0],&mut out);
        assert_eq!(out,[255,0,0,0,255,0,0,0,255]);
    }
    #[test]
    fn screen_aspect_and_jpeg_envelope(){
        assert_eq!(fit(1920,1080,1280,720),(1280,720));
        assert_eq!(fit(1920,1200,1280,720),(1152,720));
        assert_eq!(fit(1080,1920,1280,720),(405,720));
        let rgb=vec![127;64*32*3];
        let frame=encode(&rgb,64,32).unwrap().unwrap();
        let n=u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(&frame[4..6],&[0xff,0xd8]);
        assert_eq!(&frame[2+n..4+n],&[0xff,0xd9]);
        assert!(frame[4+n..].iter().all(|b|*b==0));
    }
}
