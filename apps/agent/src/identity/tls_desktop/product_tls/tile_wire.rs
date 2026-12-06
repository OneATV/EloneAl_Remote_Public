//! Framed WebP (ERS3) and JPEG (ERS4) desktop tile updates over pinned E2E TLS.
//! The header, sequence, timestamp, geometry and authorization are unchanged;
//! no JPEG/WebP payload is sent to the Relay in plaintext.
use std::io::{self,Read,Write};
use zeroize::Zeroizing;
#[cfg(windows)]
use crate::product_media::ScreenTile;
#[cfg(target_os = "macos")]
use TileFrame as ScreenTile;

const MAGIC_WEBP:&[u8;4]=b"ERS3";
const MAGIC_JPEG:&[u8;4]=b"ERS4";
const HEADER_LEN:usize=39;
pub(crate) const MAX_TILE_BYTES:usize=1024*1024;
const MAX_WIDTH:u16=3840;
const MAX_HEIGHT:u16=2160;
const MAX_REGION:u16=256;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum TileCodec { WebP, Jpeg }
impl TileCodec {
    fn magic(self)->&'static [u8;4] {
        match self { Self::WebP=>MAGIC_WEBP, Self::Jpeg=>MAGIC_JPEG }
    }
    fn parse(magic:&[u8])->io::Result<Self> {
        if magic==MAGIC_WEBP {Ok(Self::WebP)}
        else if magic==MAGIC_JPEG {Ok(Self::Jpeg)}
        else {Err(bad())}
    }
    fn matches(self,data:&[u8])->bool {
        match self {
            Self::WebP=>data.len()>=12 && data.starts_with(b"RIFF") &&
                &data[8..12]==b"WEBP",
            Self::Jpeg=>data.len()>=4 && data.starts_with(&[0xff,0xd8,0xff]) &&
                data.ends_with(&[0xff,0xd9]),
        }
    }
}
pub(crate) struct TileFrame {
    pub sequence:u64,
    pub monitor_id:u16,
    pub timestamp_us:u64,
    pub screen_width:u16,
    pub screen_height:u16,
    pub x:u16,
    pub y:u16,
    pub width:u16,
    pub height:u16,
    pub reset:bool,
    pub codec:TileCodec,
    // Legacy field name: stores encoded payload (WebP or JPEG).
    pub webp:Zeroizing<Vec<u8>>,
}

#[derive(Default)]
pub(crate) struct TileSequence { last_seq:u64, last_time:u64, last_monitor:u16 }

fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid E2E image tile")}

fn valid(seq:u64,time:u64,monitor:u16,sw:u16,sh:u16,x:u16,y:u16,w:u16,h:u16,reset:bool,len:usize)->bool{
    seq>0 && time>0 && monitor>0 && sw>=2 && sh>=2 && sw<=MAX_WIDTH && sh<=MAX_HEIGHT &&
    sw%2==0 && sh%2==0 &&
    w>0 && h>0 && w<=MAX_REGION && h<=MAX_REGION &&
    (x as u32+w as u32)<=sw as u32 && (y as u32+h as u32)<=sh as u32 &&
    len>=4 && len<=MAX_TILE_BYTES && (!reset || x==0 && y==0)
}

fn header(codec:TileCodec,seq:u64,time:u64,monitor:u16,sw:u16,sh:u16,x:u16,y:u16,w:u16,h:u16,reset:bool,len:usize)
    ->io::Result<[u8;HEADER_LEN]>{
    if !valid(seq,time,monitor,sw,sh,x,y,w,h,reset,len){return Err(bad())}
    let mut out=[0u8;HEADER_LEN];
    out[0..4].copy_from_slice(codec.magic());
    out[4..12].copy_from_slice(&seq.to_be_bytes());
    out[12..20].copy_from_slice(&time.to_be_bytes());
    out[20..22].copy_from_slice(&sw.to_be_bytes());
    out[22..24].copy_from_slice(&sh.to_be_bytes());
    out[24..26].copy_from_slice(&x.to_be_bytes());
    out[26..28].copy_from_slice(&y.to_be_bytes());
    out[28..30].copy_from_slice(&w.to_be_bytes());
    out[30..32].copy_from_slice(&h.to_be_bytes());
    out[32]=u8::from(reset);
    out[33..35].copy_from_slice(&monitor.to_be_bytes());
    out[35..39].copy_from_slice(&(len as u32).to_be_bytes());
    Ok(out)
}

fn parse(h:&[u8;HEADER_LEN])->io::Result<(TileCodec,u64,u64,u16,u16,u16,u16,u16,u16,u16,bool,usize)>{
    let codec=TileCodec::parse(&h[0..4])?;
    if h[32]>1{return Err(bad())}
    let seq=u64::from_be_bytes(h[4..12].try_into().map_err(|_|bad())?);
    let time=u64::from_be_bytes(h[12..20].try_into().map_err(|_|bad())?);
    let sw=u16::from_be_bytes(h[20..22].try_into().map_err(|_|bad())?);
    let sh=u16::from_be_bytes(h[22..24].try_into().map_err(|_|bad())?);
    let x=u16::from_be_bytes(h[24..26].try_into().map_err(|_|bad())?);
    let y=u16::from_be_bytes(h[26..28].try_into().map_err(|_|bad())?);
    let w=u16::from_be_bytes(h[28..30].try_into().map_err(|_|bad())?);
    let hh=u16::from_be_bytes(h[30..32].try_into().map_err(|_|bad())?);
    let reset=h[32]==1;
    let monitor=u16::from_be_bytes([h[33],h[34]]);
    let len=u32::from_be_bytes(h[35..39].try_into().map_err(|_|bad())?) as usize;
    if !valid(seq,time,monitor,sw,sh,x,y,w,hh,reset,len){return Err(bad())}
    Ok((codec,seq,time,monitor,sw,sh,x,y,w,hh,reset,len))
}
impl TileSequence {
    fn advance(&mut self,seq:u64,time:u64,monitor:u16,reset:bool)->io::Result<()>{
        if seq!=self.last_seq.checked_add(1).ok_or_else(bad)? ||
           time<=self.last_time || (self.last_seq==0 && !reset) ||
           (self.last_monitor!=0 && self.last_monitor!=monitor && !reset) {return Err(bad())}
        self.last_seq=seq;
        self.last_time=time;
        self.last_monitor=monitor;
        Ok(())
    }
    pub(crate) fn read(&mut self,source:&mut impl Read)->io::Result<TileFrame>{
        let mut h=[0u8;HEADER_LEN];
        source.read_exact(&mut h)?;
        let (codec,sequence,timestamp_us,monitor_id,screen_width,screen_height,x,y,width,height,reset,len)=parse(&h)?;
        let mut data=Zeroizing::new(vec![0u8;len]);
        source.read_exact(&mut data)?;
        if !codec.matches(&data){return Err(bad())}
        self.advance(sequence,timestamp_us,monitor_id,reset)?;
        Ok(TileFrame{sequence,timestamp_us,monitor_id,screen_width,screen_height,
            x,y,width,height,reset,codec,webp:data})
    }
    #[cfg(any(windows,target_os="macos"))]
    pub(crate) fn write(&mut self,dst:&mut impl Write,tile:&ScreenTile)->io::Result<()>{
        #[cfg(windows)]
        let codec=TileCodec::WebP;
        #[cfg(target_os="macos")]
        let codec=tile.codec;
        if !codec.matches(&tile.webp){return Err(bad())}
        let h=header(codec,tile.sequence,tile.timestamp_us,tile.monitor_id,tile.screen_width,tile.screen_height,
            tile.x,tile.y,tile.width,tile.height,tile.reset,tile.webp.len())?;
        if tile.sequence!=self.last_seq.checked_add(1).ok_or_else(bad)? ||
           tile.timestamp_us<=self.last_time ||
           (self.last_seq==0 && !tile.reset) ||
           (self.last_monitor!=0 && self.last_monitor!=tile.monitor_id && !tile.reset){
            return Err(bad())}
        dst.write_all(&h)?;
        dst.write_all(&tile.webp)?;
        dst.flush()?;
        self.advance(tile.sequence,tile.timestamp_us,tile.monitor_id,tile.reset)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn both_codecs_share_ordered_bounded_tile_header(){
        assert!(header(TileCodec::WebP,1,1,1,3840,2160,0,0,256,256,true,100).is_ok());
        assert!(header(TileCodec::Jpeg,1,1,1,3840,2160,0,0,256,256,true,100).is_ok());
        assert!(header(TileCodec::WebP,1,1,1,3840,2160,3750,2100,100,60,false,100).is_err());
        assert!(header(TileCodec::Jpeg,1,1,1,3840,2160,0,0,256,256,true,MAX_TILE_BYTES+1).is_err());
        assert!(TileCodec::WebP.matches(b"RIFFabcdWEBPmore"));
        assert!(TileCodec::Jpeg.matches(&[0xff,0xd8,0xff,0xdb,0xff,0xd9]));
        assert!(!TileCodec::Jpeg.matches(b"RIFFabcdWEBPmore"));
        let mut seq=TileSequence::default();
        assert!(seq.advance(1,1,1,true).is_ok());
        assert!(seq.advance(3,2,1,false).is_err());
        assert!(seq.advance(2,2,1,false).is_ok());
    }
}
