//! Explicitly enabled, current-user unattended password. No password or
//! verifier ever goes to Relay or Authority; only an E2E-authenticated host
//! evaluates a password supplied for its exact pending consent request.
use crate::identity;
use argon2::{Argon2,PasswordHasher,PasswordVerifier,
    password_hash::{PasswordHash,SaltString}};
use ring::rand::{SecureRandom,SystemRandom};
use std::{fs::{self,OpenOptions},io::Write,path::PathBuf};
use zeroize::Zeroizing;

// Temporary, generated Host packages require consent for every incoming
// session. Permanent-password access is unavailable in that edition,
// regardless of whether the UI is modified or a verifier is placed on disk.
fn allow_unattended_password()->Result<bool,String>{
    if cfg!(feature="host-isolation") && !cfg!(feature="host-standard") {
        return crate::host_profile::read()
            .map(|profile|profile.is_none())
            .map_err(|e|format!("Host profile unavailable: {e}"));
    }
    Ok(true)
}

fn path()->Result<PathBuf,String>{
    let mut path=identity::password_storage_path().map_err(|e|e.to_string())?;
    path.set_file_name("unattended-password.dpapi");
    Ok(path)
}
pub fn enabled()->Result<bool,String>{
    if !allow_unattended_password()? {return Ok(false)}
    let path=path()?;
    if !path.exists(){return Ok(false)}
    // A damaged DPAPI record must never be treated as a valid credential.
    let _=load_hash()?;
    Ok(true)
}
fn load_hash()->Result<Option<Zeroizing<String>>,String>{
    let path=path()?;
    let bytes=match fs::read(&path){
        Ok(b)=>b,
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(format!("Password storage unavailable: {e}")),
    };
    if bytes.len()<32 || bytes.len()>4096{return Err("Invalid password storage".into())}
    let plain=identity::unprotect_password_blob(&bytes)
        .map_err(|_|"Password protection unavailable".to_owned())?;
    let hash=String::from_utf8(plain.to_vec())
        .map_err(|_|"Invalid password storage format".to_owned())?;
    PasswordHash::new(&hash).map_err(|_|"Invalid password verifier".to_owned())?;
    Ok(Some(Zeroizing::new(hash)))
}
pub fn set(password:&str)->Result<(),String>{
    if !allow_unattended_password()?{
        return Err("Во временном Host нельзя установить постоянный пароль".into())
    }
    if password.chars().count()<12 || password.len()>256 ||
       password.chars().any(char::is_control){
        return Err("Пароль должен содержать 12–256 символов без управляющих знаков".into())
    }
    let mut salt=[0u8;16];
    SystemRandom::new().fill(&mut salt).map_err(|_|"OS randomness unavailable")?;
    let salt=SaltString::encode_b64(&salt).map_err(|_|"Salt encoding failed")?;
    let hash=Argon2::default().hash_password(password.as_bytes(),&salt)
        .map_err(|_|"Password derivation failed")?.to_string();
    let encrypted=identity::protect_password_blob(hash.as_bytes())
        .map_err(|_|"Windows DPAPI password protection failed")?;
    let target=path()?;
    fs::create_dir_all(target.parent().ok_or("Invalid data directory")?)
        .map_err(|_|"Password folder unavailable")?;
    let temp=target.with_extension("dpapi.tmp");
    let result=(||->Result<(),String>{
        let mut file=OpenOptions::new().write(true).create_new(true).open(&temp)
            .map_err(|_|"Temporary password file unavailable")?;
        file.write_all(&encrypted).map_err(|_|"Password write failed")?;
        file.sync_all().map_err(|_|"Password sync failed")?;
        fs::rename(&temp,&target).map_err(|_|"Password replacement failed")?;
        Ok(())
    })();
    if result.is_err(){let _=fs::remove_file(&temp);}
    result
}
pub fn disable()->Result<(),String>{
    let file=path()?;
    match fs::remove_file(file){
        Ok(())=>Ok(()),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        Err(_)=>Err("Не удалось отключить постоянный пароль".into()),
    }
}
pub(crate) fn verify(password:&str)->bool{
    if !matches!(allow_unattended_password(),Ok(true)){return false}
    let Ok(Some(encoded))=load_hash() else{return false};
    let Ok(hash)=PasswordHash::new(&encoded) else{return false};
    Argon2::default().verify_password(password.as_bytes(),&hash).is_ok()
}
