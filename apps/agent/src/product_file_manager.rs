//! Windows file-manager operations used by both local UI and remote E2E peer.
 //! All operations run with the INTERACTIVE USER token of the approved session,
 //! never through the elevated Windows service. No shell execution.
 use std::{fs, io, os::windows::ffi::OsStrExt, path::{Path,PathBuf}};
 use serde_json::{json,Value};

 const LIMIT:usize=120;
 const MAX_PATH:usize=4096;

 #[link(name="kernel32")]
 unsafe extern "system" {
     fn GetLogicalDrives()->u32;
     fn MoveFileExW(source:*const u16,destination:*const u16,flags:u32)->i32;
 }
 /// Windows MOVEFILE_REPLACE_EXISTING is deliberately NOT enabled.
 /// A different process must never lose a file in a name collision.
 pub fn move_no_overwrite(source:&Path,destination:&Path)->io::Result<()>{
     let source_w=source.as_os_str().encode_wide()
         .chain(std::iter::once(0)).collect::<Vec<_>>();
     let target_w=destination.as_os_str().encode_wide()
         .chain(std::iter::once(0)).collect::<Vec<_>>();
     if unsafe{MoveFileExW(source_w.as_ptr(),target_w.as_ptr(),0)}!=0 {
         Ok(())
     }else{Err(io::Error::last_os_error())}
 }

 pub fn valid_name(name:&str)->bool{
     !name.is_empty() && name.len()<=240 && name!="." && name!=".." &&
     !name.ends_with(' ') && !name.ends_with('.') &&
     !name.chars().any(|c|c<' ' || "\\/:\"<>|?*".contains(c)) &&
     !matches!(name.split('.').next().unwrap_or("").to_ascii_uppercase().as_str(),
         "CON"|"PRN"|"AUX"|"NUL"|"COM1"|"COM2"|"COM3"|"COM4"|
         "COM5"|"COM6"|"COM7"|"COM8"|"COM9"|"LPT1"|"LPT2"|
         "LPT3"|"LPT4"|"LPT5"|"LPT6"|"LPT7"|"LPT8"|"LPT9")
 }
 fn checked(path:&str)->Result<PathBuf,String>{
     if path.is_empty() || path.len()>MAX_PATH || path.contains('\0'){
         return Err("Недопустимый путь".into())
     }
     let value=PathBuf::from(path);
     if !value.is_absolute(){return Err("Укажите полный путь".into())}
     Ok(value)
 }
 pub fn directory(path:&str)->Result<PathBuf,String>{
     let value=checked(path)?;
     if !value.is_dir(){return Err("Каталог не существует или недоступен".into())}
     Ok(value)
 }
 pub fn source_file(path:&str)->Result<PathBuf,String>{
     let value=checked(path)?;
     let metadata=fs::metadata(&value).map_err(|e|format!("Файл недоступен: {e}"))?;
     if !metadata.is_file(){return Err("Выбран не обычный файл".into())}
     Ok(value)
 }
 pub fn browse(path:&str)->Result<Value,String>{browse_page(path,0)}
 pub fn browse_page(path:&str,offset:usize)->Result<Value,String>{
     if path.is_empty(){
         let drives=unsafe{GetLogicalDrives()};
         if drives==0{return Err("Не удалось прочитать список дисков".into())}
         let entries=(0..26).filter(|i|drives & (1u32<<i)!=0)
             .map(|i|{
                 let letter=(b'A'+i as u8) as char;
                 let root=format!("{letter}:\\");
                 json!({"name":root,"path":root,"dir":true,"size":0})
             }).collect::<Vec<_>>();
         let total=entries.len();
         return Ok(json!({"path":"","parent":null,"roots":true,
             "truncated":false,"offset":0,"total":total,"entries":entries}))
     }
     let dir=directory(path)?;
     let entries=fs::read_dir(&dir)
         .map_err(|e|format!("Не удалось открыть каталог: {e}"))?;
     let mut found=Vec::new();
     for entry in entries {
         let Ok(entry)=entry else{continue};
         let name=entry.file_name().to_string_lossy().to_string();
         if name.is_empty(){continue}
         let Ok(meta)=entry.metadata() else{continue};
         if !meta.is_dir() && !meta.is_file(){continue}
         found.push(json!({"name":name,
             "path":entry.path().to_string_lossy(),
             "dir":meta.is_dir(),
             "size":if meta.is_file(){meta.len()}else{0}}));
     }
     found.sort_by(|a,b|{
         let dir_a=a["dir"].as_bool().unwrap_or(false);
         let dir_b=b["dir"].as_bool().unwrap_or(false);
         dir_b.cmp(&dir_a).then_with(||
             a["name"].as_str().unwrap_or("").to_lowercase()
                 .cmp(&b["name"].as_str().unwrap_or("").to_lowercase()))
     });
     let all=found.len();
     let start=offset.min(all);
     let mut page=found.into_iter().skip(start).take(LIMIT).collect::<Vec<_>>();
     // Keep the entire response inside one E2E packet, including long names.
     while page.len()>1 && serde_json::to_vec(&page).map_or(true,|v|v.len()>24_000) {
         page.pop();
     }
     let parent=dir.parent().map(|p|p.to_string_lossy().to_string())
         .filter(|p|!p.is_empty());
     let shown=page.len();
     Ok(json!({"path":dir.to_string_lossy(),"parent":parent,"roots":false,
         "truncated":start+shown<all,"offset":start,"total":all,"entries":page}))
 }
 /// Deliberately nonrecursive delete, and never an overwrite or executable
 /// operation. Unapproved filesystem privileges are not elevated.
 pub fn mutate(op:&str,path:&str,new_name:Option<&str>)->Result<Value,String>{
     match op{
         "mkdir"=>{
             let parent=directory(path)?;
             let name=new_name.ok_or("Не указано имя новой папки")?;
             if !valid_name(name){return Err("Недопустимое имя папки".into())}
             fs::create_dir(parent.join(name))
                 .map_err(|e|format!("Не удалось создать каталог: {e}"))?;
         },
         "rename"=>{
             let source=checked(path)?;
             if !source.exists(){return Err("Файл или папка отсутствует".into())}
             let parent=source.parent().ok_or("Недопустимый исходный путь")?;
             let name=new_name.ok_or("Не указано новое имя")?;
             if !valid_name(name){return Err("Недопустимое новое имя".into())}
             let dest=parent.join(name);
             if dest.exists(){return Err("Файл с таким именем уже существует".into())}
             move_no_overwrite(&source,&dest)
                 .map_err(|e|format!("Не удалось переименовать: {e}"))?;
         },
         "remove"=>{
             let path=checked(path)?;
             let meta=fs::symlink_metadata(&path)
                 .map_err(|e|format!("Файл или каталог недоступен: {e}"))?;
             if meta.file_type().is_symlink(){
                 return Err("Удаление ссылок и точек повторного анализа не поддерживается".into())
             }
             if meta.is_file(){
                 fs::remove_file(path).map_err(|e|format!("Удаление файла: {e}"))?;
             }else if meta.is_dir(){
                 // Empty directories only: never recursively wipe a remote tree.
                 fs::remove_dir(path)
                     .map_err(|e|format!("Каталог должен быть пустым: {e}"))?;
             }else{return Err("Неподдерживаемый тип файла".into())}
         },
         _=>return Err("Недопустимая операция файлового менеджера".into()),
     }
     Ok(json!({"ok":true}))
 }
