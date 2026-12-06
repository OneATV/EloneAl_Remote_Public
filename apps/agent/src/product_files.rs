//! Bounded, consent-scoped E2E file transfers, separate from input and WebP.
//! One file at a time per session. Existing ordinary transfers keep manual
//! acceptance. Manager transfers use the explicitly selected destination.
use std::{
    collections::{HashMap,VecDeque},
    fs::{self,File,OpenOptions},
    io::{self,Read,Write},
    path::{Path,PathBuf},
    sync::{mpsc::{Receiver,TryRecvError,RecvTimeoutError,Sender},Arc,Mutex},
    time::{Duration,Instant},
    thread,
};
use serde_json::{json,Value};
use crate::identity::tls_desktop::ProductE2e;
use crate::product_file_manager as manager;

const MAGIC:&[u8;4]=b"ERF1";
const MAX_CHUNK:usize=32*1024;
// Acknowledgements every 1 MiB allow two-sided cancellation without
// a per-chunk round trip; the E2E channel stays independent of mouse/video.
const WINDOW_BYTES:usize=1024*1024;
const MAX_PACKET:usize=MAX_CHUNK+512;
const MAX_FILE:u64=16*1024*1024*1024;
const MAX_NAME:usize=240;
pub(crate) const POLL:u8=1;
pub(crate) const IDLE:u8=2;
pub(crate) const OFFER:u8=3;
pub(crate) const ACCEPT:u8=4;
pub(crate) const REJECT:u8=5;
pub(crate) const DATA:u8=6;
pub(crate) const DONE:u8=7;
pub(crate) const ACK:u8=8;
pub(crate) const CANCEL:u8=9;
const MANAGER_COMMAND:u8=10;
const MANAGER_RESULT:u8=11;
const MANAGER_UPLOAD:u8=12;
const MANAGER_DOWNLOAD:u8=13;
const MAX_MANAGER_PAYLOAD:usize=28*1024;

use crate::ProductFileWork as FileWork;
pub(crate) struct Packet{pub kind:u8,pub id:u64,pub payload:Vec<u8>}
enum OutMode {
    Regular,
    Upload(String),
    Download(u64),
}
impl Packet{
    fn new(kind:u8,id:u64,payload:Vec<u8>)->Self{Self{kind,id,payload}}
    fn plain(kind:u8,id:u64)->Self{Self::new(kind,id,Vec::new())}
}
pub(crate) fn write_packet(dst:&mut impl Write,p:&Packet)->io::Result<()>{
    let manager_kind=matches!(p.kind,MANAGER_COMMAND|MANAGER_RESULT|
        MANAGER_UPLOAD|MANAGER_DOWNLOAD);
    if p.kind<POLL || p.kind>MANAGER_DOWNLOAD || p.payload.len()>MAX_PACKET ||
       ((p.kind!=POLL && p.kind!=IDLE) && p.id==0) ||
       ((p.kind==POLL || p.kind==IDLE) && p.id!=0) ||
       (p.kind!=DATA && p.kind!=OFFER && !manager_kind && !p.payload.is_empty()) ||
       (p.kind==DATA && (p.payload.is_empty() || p.payload.len()>MAX_CHUNK)) ||
       (p.kind==OFFER && (p.payload.len()<11 || p.payload.len()>MAX_NAME+10)) ||
       (manager_kind && (p.payload.is_empty() || p.payload.len()>MAX_MANAGER_PAYLOAD)){
        return Err(io::Error::new(io::ErrorKind::InvalidData,"invalid E2E file packet"));
    }
    let mut header=[0u8;17];
    header[0..4].copy_from_slice(MAGIC);
    header[4]=p.kind;
    header[5..13].copy_from_slice(&p.id.to_be_bytes());
    header[13..17].copy_from_slice(&(p.payload.len() as u32).to_be_bytes());
    dst.write_all(&header)?;
    dst.write_all(&p.payload)?;
    dst.flush()
}
pub(crate) fn read_packet(src:&mut impl Read)->io::Result<Packet>{
    let mut header=[0u8;17];
    src.read_exact(&mut header)?;
    if &header[0..4]!=MAGIC{return Err(io::Error::new(io::ErrorKind::InvalidData,"wrong E2E file magic"))}
    let kind=header[4];
    let id=u64::from_be_bytes(header[5..13].try_into().map_err(|_|io::ErrorKind::InvalidData)?);
    let len=u32::from_be_bytes(header[13..17].try_into().map_err(|_|io::ErrorKind::InvalidData)?) as usize;
    if len>MAX_PACKET{return Err(io::Error::new(io::ErrorKind::InvalidData,"oversize E2E file frame"))}
    let mut payload=vec![0u8;len];
    src.read_exact(&mut payload)?;
    let p=Packet{kind,id,payload};
    // Validate received header and payload with the SAME structural rules
    // as transmitted packets, without reflecting anything into the stream.
    let mut sink=io::sink();
    write_packet(&mut sink,&p)?;
    Ok(p)
}
fn filename_ok(name:&str)->bool{
    if name.is_empty() || name.len()>MAX_NAME || name=="." || name==".." ||
       name.ends_with('.') || name.ends_with(' ') ||
       name.chars().any(|c|c<' ' || "\\/:\"<>|?*".contains(c)){
        return false
    }
    let stem=name.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(stem.as_str(),"CON"|"PRN"|"AUX"|"NUL"|"COM1"|"COM2"|"COM3"|"COM4"|"COM5"|"COM6"|"COM7"|"COM8"|"COM9"|"LPT1"|"LPT2"|"LPT3"|"LPT4"|"LPT5"|"LPT6"|"LPT7"|"LPT8"|"LPT9"){return false}
    true
}
fn offer_data(name:&str,len:u64)->Option<Vec<u8>>{
    if !filename_ok(name) || len>MAX_FILE{return None}
    let mut buf=Vec::with_capacity(10+name.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&(name.len() as u16).to_be_bytes());
    buf.extend_from_slice(name.as_bytes());
    Some(buf)
}
fn parse_offer(buf:&[u8])->Option<(String,u64)>{
    if buf.len()<11 || buf.len()>MAX_NAME+10{return None}
    let len=u64::from_be_bytes(buf[0..8].try_into().ok()?);
    let namesize=u16::from_be_bytes(buf[8..10].try_into().ok()?) as usize;
    if buf.len()!=10+namesize || len>MAX_FILE{return None}
    let name=std::str::from_utf8(&buf[10..]).ok()?.to_owned();
    filename_ok(&name).then_some((name,len))
}
fn send(stream:&mut ProductE2e,p:Packet)->Result<(),String>{
    stream.send_file_packet(&p).map_err(|e|format!("File channel send: {e}"))
}
fn recv(stream:&mut ProductE2e)->Result<Packet,String>{
    stream.receive_file_packet().map_err(|e|format!("File channel receive: {e}"))
}
fn event(tx:&Sender<Value>,request:&str,kind:&str,id:u64,name:&str,
         size:u64,done:u64,direction:&str,detail:&str){
    let _=tx.send(json!({"type":kind,"request_id":request,"id":id,
        "name":name,"size":size,"done":done,"direction":direction,
        "detail":detail}));
}
fn downloads()->Result<PathBuf,String>{
    let home=std::env::var_os(if cfg!(windows){"USERPROFILE"}else{"HOME"}).ok_or("Home unavailable")?;
    let mut path=PathBuf::from(home).join("Downloads").join("EloneAl Remote");
    #[cfg(windows)]
    if let Some(package)=crate::host_profile::host_namespace().map_err(|e|e.to_string())? {
        path=path.join("Hosts").join(package);
    }
    fs::create_dir_all(&path).map_err(|e|e.to_string())?;
    Ok(path)
}
struct Incomplete{
    file:Option<File>,path:PathBuf,saved:bool,
}
impl Incomplete{
    fn create(dir:&Path,id:u64,name:&str)->Result<Self,String>{
        // Never follow remote paths; use the basename already validated.
        for n in 0..100u32{
            let path=dir.join(format!(".eloneal-{id}-{n}-{name}.partial"));
            match OpenOptions::new().write(true).create_new(true).open(&path){
                Ok(file)=>return Ok(Self{file:Some(file),path,saved:false}),
                Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>continue,
                Err(e)=>return Err(e.to_string()),
            }
        }
        Err("Unable to reserve temporary download name".into())
    }
    fn write(&mut self,bytes:&[u8])->Result<(),String>{
        self.file.as_mut().ok_or("Temporary file closed")?
            .write_all(bytes).map_err(|e|e.to_string())
    }
    fn finish(mut self,dir:&Path,name:&str)->Result<PathBuf,String>{
        if let Some(file)=self.file.take(){file.sync_all().map_err(|e|e.to_string())?}
        for n in 0..1000u32{
            let path=if n==0 {dir.join(name)}else{
                let src=Path::new(name);
                let stem=src.file_stem().and_then(|x|x.to_str()).unwrap_or("file");
                let ext=src.extension().and_then(|x|x.to_str()).unwrap_or("");
                dir.join(if ext.is_empty(){format!("{stem} ({n})")}
                    else{format!("{stem} ({n}).{ext}")})
            };
            if path.exists(){continue}
            // Explicit Win32 move WITHOUT REPLACE_EXISTING; destination
            // cannot be overwritten even if created after the exists() check.
            match manager::move_no_overwrite(&self.path,&path){
                Ok(())=>{self.saved=true;return Ok(path)},
                Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>continue,
                Err(e)=>return Err(e.to_string()),
            }
        }
        Err("All destination filenames are occupied".into())
    }
}
impl Drop for Incomplete{
    fn drop(&mut self){
        self.file.take();
        if !self.saved{let _=fs::remove_file(&self.path);}
    }
}
fn enqueue(work:FileWork,request:&str,pending:&mut VecDeque<FileWork>){
    let target=match &work {
        FileWork::Send{request_id,..} |
        FileWork::ManagerRequest{request_id,..} |
        FileWork::ManagerUpload{request_id,..} |
        FileWork::ManagerDownload{request_id,..}=>Some(request_id),
        _=>None,
    };
    if target.is_some_and(|target|target==request) && pending.len()<16{
        pending.push_back(work);
    }
}
fn drain_queue(rx:&Arc<Mutex<Receiver<FileWork>>>,request:&str,
               pending:&mut VecDeque<FileWork>)->Result<(),String>{
    loop{
        let work=rx.lock().map_err(|_|"File queue unavailable")?.try_recv();
        match work{
            Ok(work)=>enqueue(work,request,pending),
            Err(TryRecvError::Empty)=>return Ok(()),
            Err(TryRecvError::Disconnected)=>return Ok(()),
        }
    }
}
/// Consume native file commands between E2E data chunks. Enqueued sends are
/// retained for the next transfer. A cancellation is scoped to request, ID and
/// direction so a stale button click cannot cancel a different transfer.
fn cancel_requested(
    rx:&Arc<Mutex<Receiver<FileWork>>>,request:&str,id:u64,direction:&str,
    pending:&mut VecDeque<FileWork>,
)->Result<bool,String>{
    let mut cancelled=false;
    loop{
        let command=rx.lock().map_err(|_|"File queue unavailable")?.try_recv();
        match command{
            Ok(FileWork::Cancel{request_id,id:got,direction:side})
                if request_id==request && got==id && side==direction=>cancelled=true,
            Ok(work)=>enqueue(work,request,pending),
            Err(TryRecvError::Empty|TryRecvError::Disconnected)=>return Ok(cancelled),
        }
    }
}
fn decision<F:Fn()->bool>(rx:&Arc<Mutex<Receiver<FileWork>>>,
    request:&str,id:u64,pending:&mut VecDeque<FileWork>,live:&F)->bool{
    while live(){
        let result=match rx.lock(){Ok(lock)=>lock.recv_timeout(Duration::from_millis(100)),
            Err(_)=>return false};
        match result{
            Ok(FileWork::Decision{request_id,id:got,accept})
                if request_id==request && got==id=>return accept,
            Ok(FileWork::Cancel{request_id,id:got,direction})
                if request_id==request && got==id && direction=="receive"=>return false,
            Ok(work)=>enqueue(work,request,pending),
            Err(RecvTimeoutError::Disconnected)=>return false,
            _=>{}
        }
    }
    false
}
fn offer_in<F:Fn()->bool>(stream:&mut ProductE2e,packet:Packet,request:&str,
    tx:&Sender<Value>,rx:&Arc<Mutex<Receiver<FileWork>>>,
    pending:&mut VecDeque<FileWork>,
    expected:&mut HashMap<u64,PathBuf>,live:&F)->Result<(),String>{
    // Ordinary OFFER keeps its explicit local consent. Manager offers are
    // admitted automatically only with an operator-selected destination.
    #[cfg(target_os="macos")]
    if packet.kind!=OFFER {return send(stream,Packet::plain(REJECT,packet.id));}
    let (name,size,chosen)=if packet.kind==OFFER{
        let (name,size)=parse_offer(&packet.payload)
            .ok_or("Invalid incoming file offer")?;
        event(tx,request,"file_offer",packet.id,&name,size,0,"receive","");
        (name,size,None)
    }else{
        let metadata:Value=serde_json::from_slice(&packet.payload)
            .map_err(|_|"Invalid manager file offer")?;
        let name=metadata["name"].as_str().ok_or("Missing manager file name")?;
        let size=metadata["size"].as_u64().ok_or("Missing manager file size")?;
        if !manager::valid_name(name) || size>MAX_FILE{
            return Err("Invalid manager file properties".into())
        }
        let target=if packet.kind==MANAGER_UPLOAD{
            metadata["directory"].as_str()
                .ok_or_else(||"Missing remote destination".to_owned())
                .and_then(manager::directory)
        }else if packet.kind==MANAGER_DOWNLOAD{
            let seq=metadata["serial"].as_u64().ok_or("Missing download sequence")?;
            expected.remove(&seq)
                .ok_or_else(||"Unsolicited manager download".to_owned())
                .and_then(|path|manager::directory(&path.to_string_lossy()))
        }else{return Err("Invalid manager file packet".into())};
        (name.to_owned(),size,Some(target))
    };
    let accepted=chosen.is_some() || decision(rx,request,packet.id,pending,live);
    if !accepted{
        send(stream,Packet::plain(REJECT,packet.id))?;
        event(tx,request,"file_complete",packet.id,&name,size,0,"receive","rejected");
        return Ok(())
    }
    let folder=match chosen.unwrap_or_else(downloads){
        Ok(dir)=>dir,
        Err(reason)=>{
            send(stream,Packet::plain(REJECT,packet.id))?;
            event(tx,request,"file_complete",packet.id,&name,size,0,"receive",&reason);
            return Ok(())
        }
    };
    let mut temp=match Incomplete::create(&folder,packet.id,&name){
        Ok(tmp)=>tmp,
        Err(reason)=>{
            send(stream,Packet::plain(REJECT,packet.id))?;
            event(tx,request,"file_complete",packet.id,&name,size,0,"receive",&reason);
            return Ok(())
        }
    };
    send(stream,Packet::plain(ACCEPT,packet.id))?;
    event(tx,request,"file_progress",packet.id,&name,size,0,"receive","");
    let mut total=0u64;
    let mut window=0usize;
    let mut cancelled=false;
    let mut last_progress=Instant::now();
    loop{
        if !live(){return Err("File session ended".into())}
        let p=recv(stream)?;
        if p.id!=packet.id{return Err("File transfer ID changed".into())}
        match p.kind{
            DATA=>{
                let next=total.checked_add(p.payload.len() as u64)
                    .ok_or("File size overflow")?;
                if next>size{return Err("File exceeded declared size".into())}
                temp.write(&p.payload)?;
                total=next;
                window+=p.payload.len();
                if last_progress.elapsed()>=Duration::from_millis(250) || total==size{
                    event(tx,request,"file_progress",packet.id,&name,size,total,"receive","");
                    last_progress=Instant::now();
                }
                // A receiver can reject further bytes at the next bounded
                // window checkpoint. Sender must read this response BEFORE
                // transmitting another window, so no packet desynchronizes.
                cancelled |= cancel_requested(rx,request,packet.id,"receive",pending)?;
                if window>=WINDOW_BYTES || total==size{
                    send(stream,Packet::plain(if cancelled {CANCEL}else{ACK},packet.id))?;
                    if cancelled{
                        event(tx,request,"file_complete",packet.id,&name,size,total,"receive","cancelled");
                        return Ok(())
                    }
                    window=0;
                }
            },
            CANCEL=>{
                // Sender cancelled before the next window: acknowledge it and
                // drop the incomplete temporary download automatically.
                send(stream,Packet::plain(ACK,packet.id))?;
                event(tx,request,"file_complete",packet.id,&name,size,total,"receive","cancelled");
                return Ok(())
            },
            DONE=>{
                if total!=size{return Err("Incomplete file stream".into())}
                if cancelled || cancel_requested(rx,request,packet.id,"receive",pending)?{
                    send(stream,Packet::plain(CANCEL,packet.id))?;
                    event(tx,request,"file_complete",packet.id,&name,size,total,"receive","cancelled");
                    return Ok(())
                }
                let path=temp.finish(&folder,&name)?;
                send(stream,Packet::plain(ACK,packet.id))?;
                event(tx,request,"file_complete",packet.id,&name,size,total,"receive",
                    &path.to_string_lossy());
                return Ok(());
            },
            _=>return Err("Unexpected packet during download".into()),
        }
    }
}
fn offer_out<F:Fn()->bool>(stream:&mut ProductE2e,path:PathBuf,id:u64,
    request:&str,tx:&Sender<Value>,rx:&Arc<Mutex<Receiver<FileWork>>>,
    pending:&mut VecDeque<FileWork>,mode:OutMode,live:&F)->Result<(),String>{
    let metadata=fs::metadata(&path).map_err(|e|e.to_string())?;
    if !metadata.is_file(){return Err("Only regular files may be sent".into())}
    let size=metadata.len();
    let name=path.file_name().and_then(|x|x.to_str()).ok_or("Invalid file name")?;
    let (kind,payload)=match mode{
        OutMode::Regular=>(OFFER,
            offer_data(name,size).ok_or("Unsupported file name or size")?),
        OutMode::Upload(directory)=>{
            if !manager::valid_name(name) || size>MAX_FILE{
                return Err("Unsupported manager upload file".into())
            }
            (MANAGER_UPLOAD,serde_json::to_vec(&json!({
                "name":name,"size":size,"directory":directory
            })).map_err(|e|e.to_string())?)
        },
        OutMode::Download(serial)=>{
            if !manager::valid_name(name) || size>MAX_FILE{
                return Err("Unsupported manager download file".into())
            }
            (MANAGER_DOWNLOAD,serde_json::to_vec(&json!({
                "name":name,"size":size,"serial":serial
            })).map_err(|e|e.to_string())?)
        },
    };
    send(stream,Packet::new(kind,id,payload))?;
    event(tx,request,"file_progress",id,name,size,0,"send","");
    let answer=recv(stream)?;
    if answer.id!=id || !matches!(answer.kind,ACCEPT|REJECT){
        return Err("Missing receiver decision".into())
    }
    if answer.kind==REJECT{
        event(tx,request,"file_complete",id,name,size,0,"send","rejected");
        return Ok(())
    }
    let mut file=File::open(&path).map_err(|e|e.to_string())?;
    let mut buffer=vec![0u8;MAX_CHUNK];
    let mut copied=0u64;
    let mut window=0usize;
    let mut last_progress=Instant::now();
    while copied<size{
        if !live(){return Err("File session ended".into())}
        if cancel_requested(rx,request,id,"send",pending)?{
            send(stream,Packet::plain(CANCEL,id))?;
            let ack=recv(stream)?;
            if ack.id!=id || ack.kind!=ACK{return Err("Cancellation not acknowledged".into())}
            event(tx,request,"file_complete",id,name,size,copied,"send","cancelled");
            return Ok(())
        }
        let count=((size-copied) as usize).min(MAX_CHUNK);
        file.read_exact(&mut buffer[..count]).map_err(|e|e.to_string())?;
        send(stream,Packet::new(DATA,id,buffer[..count].to_vec()))?;
        copied+=count as u64;
        window+=count;
        if last_progress.elapsed()>=Duration::from_millis(250) || copied==size{
            event(tx,request,"file_progress",id,name,size,copied,"send","");
            last_progress=Instant::now();
        }
        if window>=WINDOW_BYTES || copied==size{
            let response=recv(stream)?;
            if response.id!=id{return Err("File checkpoint ID changed".into())}
            if response.kind==CANCEL{
                event(tx,request,"file_complete",id,name,size,copied,"send","cancelled");
                return Ok(())
            }
            if response.kind!=ACK{return Err("File checkpoint not acknowledged".into())}
            window=0;
        }
    }
    if cancel_requested(rx,request,id,"send",pending)?{
        send(stream,Packet::plain(CANCEL,id))?;
        let ack=recv(stream)?;
        if ack.id!=id || ack.kind!=ACK{return Err("Cancellation not acknowledged".into())}
        event(tx,request,"file_complete",id,name,size,copied,"send","cancelled");
        return Ok(())
    }
    send(stream,Packet::plain(DONE,id))?;
    let ack=recv(stream)?;
    if ack.id!=id{return Err("Remote file save not acknowledged".into())}
    if ack.kind==CANCEL{
        event(tx,request,"file_complete",id,name,size,copied,"send","cancelled");
        return Ok(())
    }
    if ack.kind!=ACK{return Err("Remote file save not acknowledged".into())}
    event(tx,request,"file_complete",id,name,size,copied,"send","saved");
    Ok(())
}
/// A bounded request/result exchange in the existing authenticated file
/// stream. Remote filesystem errors are returned to UI, not fatal to E2E.
fn manager_request(stream:&mut ProductE2e,serial:u64,command:Value,
    request:&str,events:&Sender<Value>)->Result<bool,String>{
    let payload=serde_json::to_vec(&command).map_err(|e|e.to_string())?;
    send(stream,Packet::new(MANAGER_COMMAND,serial,payload))?;
    let response=recv(stream)?;
    if response.kind!=MANAGER_RESULT || response.id!=serial{
        return Err("Invalid file-manager response".into())
    }
    let result:Value=serde_json::from_slice(&response.payload)
        .map_err(|_|"Invalid file-manager result")?;
    let ok=result["ok"].as_bool().ok_or("Missing file-manager status")?;
    let _=events.send(json!({"type":"fm_result","request_id":request,
        "serial":serial,"result":result}));
    Ok(ok)
}
fn serve_manager(stream:&mut ProductE2e,packet:Packet,
    hosted:&mut VecDeque<(PathBuf,u64)>)->Result<(),String>{
    let command:Value=serde_json::from_slice(&packet.payload)
        .map_err(|_|"Invalid remote filesystem command")?;
    let operation=command["op"].as_str().unwrap_or("");
    let path=command["path"].as_str().unwrap_or("");
    let result=match operation{
        "list"=>manager::browse_page(path,
            command["offset"].as_u64().unwrap_or(0).min(1_000_000) as usize),
        "download"=>{
            if hosted.len()>=16{
                Err("Слишком много ожидающих загрузок".into())
            }else{
                manager::source_file(path).and_then(|file|{
                    let size=fs::metadata(&file).map_err(|e|e.to_string())?.len();
                    if size>MAX_FILE{return Err("Файл слишком большой".into())}
                    hosted.push_back((file,packet.id));
                    Ok(json!({"scheduled":true}))
                })
            }
        },
        "mkdir"|"rename"|"remove"=>
            manager::mutate(operation,path,command["new_name"].as_str()),
        _=>Err("Неизвестная команда файлового менеджера".into()),
    };
    let reply=match result{
        Ok(data)=>json!({"ok":true,"data":data}),
        Err(error)=>json!({"ok":false,"error":error}),
    };
    let payload=serde_json::to_vec(&reply).map_err(|e|e.to_string())?;
    if payload.len()>MAX_MANAGER_PAYLOAD{
        let error=json!({"ok":false,"error":"Каталог слишком большой для ответа"});
        send(stream,Packet::new(MANAGER_RESULT,packet.id,
            serde_json::to_vec(&error).map_err(|e|e.to_string())?))
    }else{
        send(stream,Packet::new(MANAGER_RESULT,packet.id,payload))
    }
}
/// Viewer is the sole turn scheduler; host responds to POLL with either IDLE
/// or an OFFER. Thus neither endpoint can write an unsolicited frame into
/// another transfer, while both endpoints can originate files.
pub(crate) fn run<F:Fn()->bool>(stream:&mut ProductE2e,request:&str,
    events:&Sender<Value>,rx:&Arc<Mutex<Receiver<FileWork>>>,live:F)->Result<(),String>{
    let viewer=stream.is_viewer();
    let mut pending=VecDeque::<FileWork>::new();
    let mut hosted=VecDeque::<(PathBuf,u64)>::new();
    let mut expected=HashMap::<u64,PathBuf>::new();
    let mut id=0u64;
    loop{
        if !live(){return Ok(())}
        drain_queue(rx,request,&mut pending)?;
        if viewer {
            if let Some(work)=pending.pop_front(){
                let result=match work{
                    FileWork::Send{path,..}=>{
                        id=id.checked_add(1).ok_or("File sequence exhausted")?;
                        offer_out(stream,path,id,request,events,rx,
                            &mut pending,OutMode::Regular,&live)
                    },
                    FileWork::ManagerUpload{path,destination,..}=>{
                        id=id.checked_add(1).ok_or("File sequence exhausted")?;
                        offer_out(stream,path,id,request,events,rx,
                            &mut pending,OutMode::Upload(destination),&live)
                    },
                    FileWork::ManagerRequest{serial,command,..}=>{
                        manager_request(stream,serial,command,request,events).map(|_|())
                    },
                    FileWork::ManagerDownload{serial,path,destination,..}=>{
                        let command=json!({"op":"download","path":path});
                        let success=manager_request(stream,serial,command,request,events)?;
                        if success {
                            let dest=manager::directory(&destination)?;
                            if expected.insert(serial,dest).is_some(){
                                return Err("Duplicate manager download request".into())
                            }
                        }
                        Ok(())
                    },
                    _=>Ok(()),
                };
                if let Err(error)=result{
                    let _=events.send(json!({"type":"file_error",
                        "request_id":request,"detail":error}));
                    return Err("File manager or transfer failed".into())
                }
            }else{
                send(stream,Packet::plain(POLL,0))?;
                match recv(stream)?{
                    p if p.kind==IDLE && p.id==0=>
                        thread::sleep(Duration::from_millis(120)),
                    p if matches!(p.kind,OFFER|MANAGER_DOWNLOAD)=>
                        offer_in(stream,p,request,events,rx,&mut pending,
                            &mut expected,&live)?,
                    _=>return Err("Invalid host file response".into()),
                }
            }
        }else{
            let p=recv(stream)?;
            match p.kind{
                POLL if p.id==0=>{
                    if let Some((path,serial))=hosted.pop_front(){
                        id=id.checked_add(1).ok_or("File sequence exhausted")?;
                        if let Err(error)=offer_out(stream,path,id,request,events,rx,
                            &mut pending,OutMode::Download(serial),&live){
                            let _=events.send(json!({"type":"file_error",
                                "request_id":request,"detail":error}));
                            return Err("File send failed".into())
                        }
                    }else if let Some(work)=pending.pop_front(){
                        if let FileWork::Send{path,..}=work{
                            id=id.checked_add(1).ok_or("File sequence exhausted")?;
                            if let Err(error)=offer_out(stream,path,id,request,events,rx,
                                &mut pending,OutMode::Regular,&live){
                                let _=events.send(json!({"type":"file_error",
                                    "request_id":request,"detail":error}));
                                return Err("File send failed".into())
                            }
                        }else{send(stream,Packet::plain(IDLE,0))?;}
                    }else{send(stream,Packet::plain(IDLE,0))?;}
                },
                MANAGER_COMMAND=>serve_manager(stream,p,&mut hosted)?,
                OFFER|MANAGER_UPLOAD=>offer_in(stream,p,request,events,rx,
                    &mut pending,&mut expected,&live)?,
                _=>return Err("Invalid viewer file request".into()),
            }
        }
    }
}
