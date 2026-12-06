//! Local opt-in password verifier only. No raw password persists or enters signaling.
use argon2::{Argon2,PasswordHasher,PasswordVerifier,
    password_hash::{PasswordHash,SaltString}};
use ring::rand::{SecureRandom,SystemRandom};
use zeroize::Zeroizing;

pub fn enabled()->Result<bool,String>{
    let Some(bytes)=crate::macos_identity::password_verifier().map_err(|e|e.to_string())? else{return Ok(false)};
    let text=std::str::from_utf8(&bytes).map_err(|_|"Invalid Keychain verifier")?;
    PasswordHash::new(text).map_err(|_|"Invalid Keychain password hash")?;
    Ok(true)
}
pub fn set(password:&str)->Result<(),String>{
    if password.chars().count()<12||password.len()>256||password.chars().any(char::is_control){
        return Err("Пароль должен содержать 12–256 символов без управляющих знаков".into());
    }
    let mut salt=[0u8;16];
    SystemRandom::new().fill(&mut salt).map_err(|_|"OS randomness unavailable")?;
    let encoded=SaltString::encode_b64(&salt).map_err(|e|e.to_string())?;
    let hash=Zeroizing::new(Argon2::default().hash_password(password.as_bytes(),&encoded)
        .map_err(|e|e.to_string())?.to_string());
    crate::macos_identity::store_password_verifier(hash.as_bytes()).map_err(|e|e.to_string())
}
pub fn disable()->Result<(),String>{
    crate::macos_identity::delete_password_verifier().map_err(|e|e.to_string())
}
pub(crate) fn verify(password:&str)->bool{
    let Ok(Some(bytes))=crate::macos_identity::password_verifier() else{return false};
    let Ok(text)=std::str::from_utf8(&bytes) else{return false};
    let Ok(hash)=PasswordHash::new(text) else{return false};
    Argon2::default().verify_password(password.as_bytes(),&hash).is_ok()
}
