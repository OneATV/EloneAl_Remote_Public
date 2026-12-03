//! Native Windows desktop delta capture: tiles encoded as lossless WebP.
//! Driven only by an independently consented and authorized E2E session.
//! No raw desktop pixels or WebP images ever reach the Relay in plaintext.
use std::{collections::VecDeque, time::{Duration, Instant}};
use webp::{Encoder, WebPConfig};
use windows_capture::{
    dxgi_duplication_api::{DxgiDuplicationApi, DxgiDuplicationFormat, Error as DxgiError},

};
use zeroize::{Zeroize, Zeroizing};
use crate::product_monitors::{self,MonitorDetails};

const MAX_WIDTH: usize = 3840;
const MAX_HEIGHT: usize = 2160;
// 256x256 balances WebP encoding throughput and tile message overhead.
// Smaller 128x128 tiles increased work during ordinary remote desktop use.
const TILE: usize = 256;
const MAX_TILE_BYTES: usize = 1024 * 1024;
const REFRESH_INTERVAL: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MediaError { Capture, InvalidImage, Encoder, Limit, Sequence }

/// One ordered, bounded, independently decodable update of a desktop region.
pub(super) struct ScreenTile {
    pub sequence: u64,
    pub monitor_id:u16,
    pub timestamp_us: u64,
    pub screen_width: u16,
    pub screen_height: u16,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub reset: bool,
    pub webp: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy)]
struct Region { x:usize, y:usize, width:usize, height:usize, reset:bool }

pub(super) struct CaptureUpdates {
    desktop: Option<DxgiDuplicationApi>,
    secure_mode:bool,
    monitor_id:u16,
    monitor_width:u32,
    monitor_height:u32,
    monitor_rotation:u16,
    monitor_left:i32,
    monitor_top:i32,
    previous: Vec<u8>,
    current: Vec<u8>,
    scratch: Vec<u8>,
    oriented: Vec<u8>,
    rgba: Vec<u8>,
    pending: VecDeque<Region>,
    dimensions: Option<(usize,usize)>,
    started: Instant,
    last_capture: Option<Instant>,
    last_refresh: Instant,
    next_sequence: u64,
    cadence: Duration,
}

fn dimensions(sw:usize,sh:usize)->Result<(usize,usize),MediaError> {
    if sw<2 || sh<2 || sw>16384 || sh>16384 {return Err(MediaError::InvalidImage)}
    let (w,h)=if sw<=MAX_WIDTH && sh<=MAX_HEIGHT {(sw,sh)}
    else if sw*MAX_HEIGHT > sh*MAX_WIDTH {
        (MAX_WIDTH,sh*MAX_WIDTH/sw)
    } else {
        (sw*MAX_HEIGHT/sh,MAX_HEIGHT)
    };
    let (w,h)=(w&!1,h&!1);
    if w<2 || h<2 || w*h>MAX_WIDTH*MAX_HEIGHT {return Err(MediaError::InvalidImage)}
    Ok((w,h))
}

/// Predicted size of a normal DXGI frame for the current Windows display.
/// This is independent of whether Desktop Duplication can produce a frame
/// right now (for example while a GPU-backed VM window changes focus).
pub(crate) fn expected_capture_dimensions(monitor:&MonitorDetails)->Option<(u16,u16)> {
    let (width,height)=dimensions(monitor.width as usize,monitor.height as usize).ok()?;
    Some((u16::try_from(width).ok()?,u16::try_from(height).ok()?))
}

fn resize_bgra(src:&[u8],sw:usize,sh:usize,dw:usize,dh:usize,dst:&mut Vec<u8>)
    ->Result<(),MediaError> {
    if src.len()!=sw.checked_mul(sh).and_then(|n|n.checked_mul(4)).ok_or(MediaError::InvalidImage)? {
        return Err(MediaError::InvalidImage);
    }
    dst.resize(dw*dh*4,0);
    for y in 0..dh {
        let from_row=(y*sh/dh)*sw*4;
        let to_row=y*dw*4;
        for x in 0..dw {
            let p=from_row+(x*sw/dw)*4;
            dst[to_row+x*4..to_row+x*4+4].copy_from_slice(&src[p..p+4]);
        }
    }
    Ok(())
}

/// DXGI Desktop Duplication supplies an unrotated texture, but with the
/// desktop pixels rotated inside it. Compare the ACTUAL texture dimensions to
/// the Windows monitor bounds before rotating. A driver that already returns
/// logical-orientation pixels must not get rotated a second time.
fn correction(rotation:u16,raw_width:usize,raw_height:usize,
    logical_width:usize,logical_height:usize)->Result<u16,MediaError>{
    let aligned=raw_width==logical_width && raw_height==logical_height;
    let transposed=raw_width==logical_height && raw_height==logical_width;
    match rotation {
        0 if aligned=>Ok(0),
        90|270 if transposed && !aligned=>Ok(rotation),
        90|270 if aligned && !transposed=>Ok(0),
        // Square screens have no dimensional clue, so the Windows orientation
        // is authoritative, matching Microsoft's DXGI duplication contract.
        90|270 if aligned && transposed=>Ok(rotation),
        180 if aligned=>Ok(180),
        _=>Err(MediaError::InvalidImage),
    }
}

/// Rotate BGRA into its logical Windows desktop orientation, preserving native
/// pixels. Only called when the captured DXGI surface actually needs it.
fn rotate_bgra(src:&[u8],sw:usize,sh:usize,angle:u16,
    dst:&mut Vec<u8>)->Result<(usize,usize),MediaError>{
    let pixels=sw.checked_mul(sh).and_then(|n|n.checked_mul(4))
        .ok_or(MediaError::InvalidImage)?;
    if src.len()!=pixels{return Err(MediaError::InvalidImage)}
    let (w,h)=match angle{90|270=>(sh,sw),180=>(sw,sh),
        _=>return Err(MediaError::InvalidImage)};
    dst.resize(pixels,0);
    for y in 0..h {
        for x in 0..w {
            let (sx,sy)=match angle {
                90=>(y,sh-1-x),
                180=>(sw-1-x,sh-1-y),
                270=>(sw-1-y,x),
                _=>unreachable!(),
            };
            let from=(sy*sw+sx)*4;
            let to=(y*w+x)*4;
            dst[to..to+4].copy_from_slice(&src[from..from+4]);
        }
    }
    Ok((w,h))
}

fn tile_changed(current:&[u8],previous:&[u8],screen_width:usize,r:Region)->bool {
    for y in r.y..r.y+r.height {
        let from=(y*screen_width+r.x)*4;
        let to=from+r.width*4;
        if current[from..to]!=previous[from..to] {return true}
    }
    false
}

impl CaptureUpdates {
    fn blank(fps:u32,monitor:&MonitorDetails,
        desktop:Option<DxgiDuplicationApi>)->Self{
        let now=Instant::now();
        Self{secure_mode:desktop.is_none(),desktop,monitor_id:monitor.id,
            monitor_width:monitor.width,monitor_height:monitor.height,
            monitor_rotation:monitor.rotation,
            monitor_left:monitor.left,monitor_top:monitor.top,
            previous:Vec::new(),current:Vec::new(),
            scratch:Vec::new(),oriented:Vec::new(),rgba:Vec::new(),
            pending:VecDeque::new(),dimensions:None,started:now,
            last_capture:None,last_refresh:now,next_sequence:1,
            cadence:Duration::from_secs_f64(1.0/fps as f64)}
    }
    pub(super) fn new(fps:u32,monitor:&MonitorDetails)->Result<Self,MediaError> {
        if !(5..=60).contains(&fps){return Err(MediaError::Limit)}
        let selected=product_monitors::capture_monitor(monitor.id).map_err(|_|MediaError::Capture)?;
        let desktop=DxgiDuplicationApi::new_options(
            selected,&[DxgiDuplicationFormat::Bgra8],
        ).map_err(|_|MediaError::Capture)?;
        Ok(Self::blank(fps,monitor,Some(desktop)))
    }
    pub(super) fn new_secure(monitor:&MonitorDetails)->Self{
        Self::blank(30,monitor,None)
    }
    pub(super) fn secure_mode(&self)->bool{self.secure_mode}
    /// Replace the DXGI source with a Winlogon frame supplied by the
    /// installed SYSTEM helper. Pixels remain inside the E2E Host process.
    /// The same monotonic tile sequence is retained across desktop switches.
    pub(super) fn secure_frame(&mut self,monitor:&MonitorDetails,
        width:u16,height:u16,bgra:&[u8])->Result<(),MediaError>{
        let (w,h)=(width as usize,height as usize);
        if w<2 || h<2 || w>1280 || h>720 ||
            bgra.len()!=w.checked_mul(h).and_then(|n|n.checked_mul(4))
                .ok_or(MediaError::InvalidImage)?{
            return Err(MediaError::InvalidImage)
        }
        if !self.secure_mode || self.needs_monitor_update(monitor){
            self.suspend();
            self.monitor_id=monitor.id;
            self.monitor_width=monitor.width;
            self.monitor_height=monitor.height;
            self.monitor_rotation=monitor.rotation;
            self.monitor_left=monitor.left;
            self.monitor_top=monitor.top;
            self.secure_mode=true;
        }
        let now=Instant::now();
        self.current.clear();
        self.current.extend_from_slice(bgra);
        let refresh=self.dimensions!=Some((w,h)) ||
            self.previous.len()!=self.current.len() ||
            now.duration_since(self.last_refresh)>=REFRESH_INTERVAL;
        self.pending.clear();
        for y in (0..h).step_by(TILE){
            for x in (0..w).step_by(TILE){
                let region=Region{x,y,width:(w-x).min(TILE),
                    height:(h-y).min(TILE),reset:false};
                if refresh || tile_changed(&self.current,&self.previous,w,region){
                    self.pending.push_back(region);
                }
            }
        }
        if refresh{
            if let Some(first)=self.pending.front_mut(){first.reset=true}
            self.last_refresh=now;
        }
        self.dimensions=Some((w,h));
        std::mem::swap(&mut self.previous,&mut self.current);
        Ok(())
    }
    pub(super) fn needs_monitor_update(&self,monitor:&MonitorDetails)->bool{
        self.monitor_id!=monitor.id || self.monitor_width!=monitor.width ||
        self.monitor_height!=monitor.height ||
        self.monitor_rotation!=monitor.rotation ||
        self.monitor_left!=monitor.left || self.monitor_top!=monitor.top
    }
    // Drop the invalid DXGI duplication before attempting to acquire it
    // again. Keep the E2E sequence and timestamp origin: a replacement
    // capture must begin with a reset tile, not a new wire session.
    pub(super) fn suspended(&self)->bool{self.desktop.is_none()}
    pub(super) fn suspend(&mut self){
        self.desktop=None;
        self.secure_mode=false;
        self.previous.zeroize();
        self.previous.clear();
        self.current.zeroize();
        self.current.clear();
        self.oriented.zeroize();
        self.oriented.clear();
        self.pending.clear();
        self.dimensions=None;
        self.last_capture=None;
    }
    /// Switch or restore DXGI without resetting the monotonic E2E sequence.
    /// The next emitted tile is a full-frame reset even for the same monitor.
    pub(super) fn select_monitor(&mut self,monitor:&MonitorDetails)->Result<(),MediaError>{
        if !self.needs_monitor_update(monitor) && !self.suspended(){return Ok(())}
        self.suspend();
        let selected=product_monitors::capture_monitor(monitor.id)
            .map_err(|_|MediaError::Capture)?;
        let desktop=DxgiDuplicationApi::new_options(
            selected,&[DxgiDuplicationFormat::Bgra8]
        ).map_err(|_|MediaError::Capture)?;
        self.desktop=Some(desktop);
        self.secure_mode=false;
        self.monitor_id=monitor.id;
        self.monitor_width=monitor.width;
        self.monitor_height=monitor.height;
        self.monitor_rotation=monitor.rotation;
        self.monitor_left=monitor.left;
        self.monitor_top=monitor.top;
        Ok(())
    }

    fn capture_changes(&mut self)->Result<(),MediaError>{
        let now=Instant::now();
        if self.last_capture.is_some_and(|t|now.duration_since(t)<self.cadence){
            return Ok(())
        }
        let (w,h)={
            let mut frame=match self.desktop.as_mut().ok_or(MediaError::Capture)?.acquire_next_frame(33){
                Ok(f)=>f,
                Err(DxgiError::Timeout)=>return Ok(()),
                Err(_)=>return Err(MediaError::Capture),
            };
            let buffer=frame.buffer().map_err(|_|MediaError::Capture)?;
            if buffer.format()!=DxgiDuplicationFormat::Bgra8{return Err(MediaError::InvalidImage)}
            let (sw,sh)=(buffer.width() as usize,buffer.height() as usize);
            let mw=self.monitor_width as usize;
            let mh=self.monitor_height as usize;
            let rotate=correction(self.monitor_rotation,sw,sh,mw,mh)?;
            let (logical_width,logical_height)=if rotate==90 || rotate==270{
                (sh,sw)
            }else{(sw,sh)};
            let (w,h)=dimensions(logical_width,logical_height)?;
            let pixels=buffer.as_nopadding_buffer(&mut self.scratch);
            if rotate==0 {
                // Common landscape case: zero extra rotation/copy passes.
                if sw==w && sh==h {
                    self.current.clear();
                    self.current.extend_from_slice(pixels);
                }else{
                    resize_bgra(pixels,sw,sh,w,h,&mut self.current)?;
                }
            }else{
                let (ow,oh)=rotate_bgra(pixels,sw,sh,rotate,&mut self.oriented)?;
                if (ow,oh)==(w,h){
                    self.current.clear();
                    self.current.extend_from_slice(&self.oriented);
                }else{
                    resize_bgra(&self.oriented,ow,oh,w,h,&mut self.current)?;
                }
            }
            (w,h)
        };
        // DXGI captures desktop pixels but omits the hardware pointer.
        // Draw the real Windows cursor before tile differencing so old
        // pointer positions are automatically restored on the next frame.
        let _ = crate::cursor_overlay::compose(&mut self.current, w, h,
            self.monitor_width as usize, self.monitor_height as usize,
            self.monitor_left, self.monitor_top);
        self.last_capture=Some(now);
        let refresh=self.dimensions!=Some((w,h)) ||
            self.previous.len()!=self.current.len() ||
            now.duration_since(self.last_refresh)>=REFRESH_INTERVAL;
        self.pending.clear();
        for y in (0..h).step_by(TILE){
            for x in (0..w).step_by(TILE){
                let region=Region{x,y,width:(w-x).min(TILE),height:(h-y).min(TILE),
                    reset:false};
                if refresh || tile_changed(&self.current,&self.previous,w,region){
                    self.pending.push_back(region);
                }
            }
        }
        if refresh {
            if let Some(first)=self.pending.front_mut(){first.reset=true}
            self.last_refresh=now;
        }
        self.dimensions=Some((w,h));
        // Pending tile encoder always reads this one complete captured snapshot.
        std::mem::swap(&mut self.previous,&mut self.current);
        Ok(())
    }

    pub(super) fn next(&mut self)->Result<Option<ScreenTile>,MediaError>{
        if self.next_sequence==u64::MAX {return Err(MediaError::Sequence)}
        if self.pending.is_empty(){
            if self.secure_mode{return Ok(None)}
            self.capture_changes()?;
        }
        let Some(region)=self.pending.pop_front() else{return Ok(None)};
        let (w,h)=self.dimensions.ok_or(MediaError::InvalidImage)?;
        self.rgba.resize(region.width*region.height*4,0);
        for row in 0..region.height {
            let src=((region.y+row)*w+region.x)*4;
            let dst=row*region.width*4;
            for col in 0..region.width {
                let i=src+col*4;
                let j=dst+col*4;
                self.rgba[j]=self.previous[i+2];
                self.rgba[j+1]=self.previous[i+1];
                self.rgba[j+2]=self.previous[i];
                self.rgba[j+3]=255;
            }
        }
        // Near-lossless 70: slightly stronger RGB preprocessing to reduce
        // desktop tile size while preserving sharp UI text and low latency.
        // A 10-point change is not a guaranteed 10% reduction in bytes.
        // Keep method=0 to favor responsive screen updates at 4K.
        let mut config=WebPConfig::new().map_err(|_|MediaError::Encoder)?;
        config.lossless=1;
        config.near_lossless=70;
        config.method=0;
        config.quality=75.0;
        config.thread_level=0;
        let encoded=Encoder::from_rgba(&self.rgba,region.width as u32,region.height as u32)
            .encode_advanced(&config).map_err(|_|MediaError::Encoder)?;
        if encoded.is_empty() || encoded.len()>MAX_TILE_BYTES{return Err(MediaError::Limit)}
        let timestamp_us=self.started.elapsed().as_micros().max(1) as u64;
        let tile=ScreenTile{
            sequence:self.next_sequence,monitor_id:self.monitor_id,timestamp_us,
            screen_width:w as u16,screen_height:h as u16,
            x:region.x as u16,y:region.y as u16,
            width:region.width as u16,height:region.height as u16,
            reset:region.reset,webp:Zeroizing::new(encoded.to_vec()),
        };
        self.next_sequence+=1;
        Ok(Some(tile))
    }
}

impl Drop for CaptureUpdates {
    fn drop(&mut self){
        self.previous.zeroize();
        self.current.zeroize();
        self.scratch.zeroize();
        self.oriented.zeroize();
        self.rgba.zeroize();
    }
}
