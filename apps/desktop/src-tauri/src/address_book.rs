//! A local list of remote computers for the full Windows operator.
//! The user's existing server setting is the only server: cards hold just ID,
//! optional label, last successful screen connection, and favorite state.
//! This is an address book, not a security audit log or authentication cache.
use serde::{Deserialize,Serialize};
use std::{
    fs::{self,OpenOptions},
    io::{ErrorKind,Write},
    path::Path,
    sync::Mutex,
    time::{SystemTime,UNIX_EPOCH},
};
const MAX_ENTRIES:usize=250;
const MAX_BYTES:usize=128*1024;
static ACCESS:Mutex<()>=Mutex::new(());

#[derive(Clone,Serialize,Deserialize)]
pub(super) struct Computer{
    device_id:String,
    label:String,
    favorite:bool,
    last_connected_ms:Option<u64>,
}
#[derive(Serialize,Deserialize)]
struct Book{
    version:u8,
    computers:Vec<Computer>,
}
fn operator_only()->Result<(),String>{
    if cfg!(feature="host-only") || !cfg!(feature="product-runtime"){
        return Err("Адресная книга доступна только в полной версии".into())
    }
    Ok(())
}
fn path()->Result<std::path::PathBuf,String>{
    Ok(super::settings_path()?.with_file_name("address-book.json"))
}
fn validate_name(label:&str)->Result<(),String>{
    if label.chars().count()>80 || label.chars().any(char::is_control) || label.trim()!=label {
        return Err("Название: не более 80 символов без управляющих знаков".into())
    }
    Ok(())
}
fn read(path:&Path)->Result<Vec<Computer>,String>{
    let data=match fs::read(path){
        Ok(data)=>data,
        Err(e) if e.kind()==ErrorKind::NotFound =>return Ok(Vec::new()),
        Err(e)=>return Err(format!("Не удалось прочитать адресную книгу: {e}")),
    };
    if data.len()>MAX_BYTES{return Err("Адресная книга слишком большая".into())}
    let book:Book=serde_json::from_slice(&data)
        .map_err(|_|"Повреждён формат адресной книги".to_owned())?;
    if book.version!=1 || book.computers.len()>MAX_ENTRIES {
        return Err("Неподдерживаемая версия адресной книги".into())
    }
    for entry in &book.computers{
        if !super::valid_device_id(&entry.device_id) {return Err("Недопустимый ID в адресной книге".into())}
        validate_name(&entry.label)?;
    }
    Ok(book.computers)
}
fn save(path:&Path,items:&[Computer])->Result<(),String>{
    if items.len()>MAX_ENTRIES{return Err("Адресная книга заполнена".into())}
    let data=serde_json::to_vec_pretty(&Book{version:1,computers:items.to_vec()})
        .map_err(|e|format!("Не удалось сформировать адресную книгу: {e}"))?;
    if data.len()>MAX_BYTES{return Err("Превышен размер адресной книги".into())}
    let parent=path.parent().ok_or("Недопустимый путь адресной книги")?;
    fs::create_dir_all(parent).map_err(|e|format!("Каталог адресной книги недоступен: {e}"))?;
    // Never truncate existing user data on a failed write.
    let stamp=SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_|"Неверное системное время")?.as_nanos();
    let temp=parent.join(format!("address-book-{}-{stamp}.tmp",std::process::id()));
    let result=(||->Result<(),String>{
        let mut file=OpenOptions::new().create_new(true).write(true).open(&temp)
            .map_err(|e|format!("Не удалось создать временный файл: {e}"))?;
        file.write_all(&data).and_then(|()|file.sync_all())
            .map_err(|e|format!("Не удалось записать адресную книгу: {e}"))?;
        drop(file);
        fs::rename(&temp,path)
            .map_err(|e|format!("Не удалось сохранить адресную книгу: {e}"))
    })();
    if result.is_err(){let _=fs::remove_file(&temp);}
    result
}
fn sort_entries(items:&mut [Computer]){
    items.sort_by(|a,b|b.last_connected_ms.cmp(&a.last_connected_ms)
        .then_with(||b.favorite.cmp(&a.favorite))
        .then_with(||a.device_id.cmp(&b.device_id)));
}
fn make(device_id:&str)->Computer{
    Computer{device_id:device_id.into(),label:String::new(),
        favorite:false,last_connected_ms:None}
}
fn ensure_slot(items:&mut Vec<Computer>)->Result<(),String>{
    if items.len()<MAX_ENTRIES{return Ok(())}
    // Do not silently evict favorites.
    let index=items.iter().enumerate().filter(|(_,c)|!c.favorite)
        .min_by_key(|(_,c)|c.last_connected_ms)
        .map(|(i,_)|i).ok_or("Адресная книга заполнена избранными компьютерами")?;
    items.remove(index);
    Ok(())
}
fn milliseconds()->Result<u64,String>{
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_|"Неверное время Windows")?.as_millis())
        .map_err(|_|"Неверное время Windows".into())
}

/// A completed E2E transport delivers its first actual remote desktop tile.
/// Called only by the native screen receiver on that exact event.
pub(super) fn remember_connected(device_id:&str)->Result<(),String>{
    operator_only()?;
    if !super::valid_device_id(device_id){return Err("Некорректный ID компьютера".into())}
    let _guard=ACCESS.lock().map_err(|_|"Адресная книга недоступна")?;
    let file=path()?;
    let mut items=read(&file)?;
    let at=milliseconds()?;
    if let Some(item)=items.iter_mut().find(|c|c.device_id==device_id){
        item.last_connected_ms=Some(at);
    }else{
        ensure_slot(&mut items)?;
        let mut entry=make(device_id);
        entry.last_connected_ms=Some(at);
        items.push(entry);
    }
    sort_entries(&mut items);
    save(&file,&items)
}
#[tauri::command]
pub(super) fn book_list()->Result<Vec<Computer>,String>{
    operator_only()?;
    let _guard=ACCESS.lock().map_err(|_|"Адресная книга недоступна")?;
    let mut items=read(&path()?)?;
    sort_entries(&mut items);
    Ok(items)
}
#[tauri::command]
pub(super) fn book_add(device_id:String)->Result<(),String>{
    operator_only()?;
    if !super::valid_device_id(&device_id){return Err("Некорректный ID компьютера".into())}
    let _guard=ACCESS.lock().map_err(|_|"Адресная книга недоступна")?;
    let file=path()?;
    let mut items=read(&file)?;
    if items.iter().any(|c|c.device_id==device_id){return Ok(())}
    ensure_slot(&mut items)?;
    items.push(make(&device_id));
    sort_entries(&mut items);
    save(&file,&items)
}
#[tauri::command]
pub(super) fn book_edit(device_id:String,action:String,value:String)->Result<(),String>{
    operator_only()?;
    if !super::valid_device_id(&device_id){return Err("Некорректный ID компьютера".into())}
    if !matches!(action.as_str(),"rename"|"favorite"|"remove"){
        return Err("Недопустимое действие".into())
    }
    if action=="rename"{validate_name(&value)?}
    if action=="favorite" && !matches!(value.as_str(),"true"|"false"){
        return Err("Недопустимое значение избранного".into())
    }
    if action=="remove" && !value.is_empty(){return Err("Недопустимый параметр удаления".into())}
    let _guard=ACCESS.lock().map_err(|_|"Адресная книга недоступна")?;
    let file=path()?;
    let mut items=read(&file)?;
    let idx=items.iter().position(|c|c.device_id==device_id)
        .ok_or("Компьютер не найден")?;
    match action.as_str(){
        "rename"=>items[idx].label=value,
        "favorite"=>items[idx].favorite=value=="true",
        "remove"=>{items.remove(idx);},
        _=>unreachable!(),
    }
    sort_entries(&mut items);
    save(&file,&items)
}
