//! Saved Relay origin for the standalone macOS Host-only edition.
//! User-owned configuration, not an authentication grant or private key.
//! The live TLS/Authority trust profile remains bound to the exact origin.
use std::{
    fs::{self,OpenOptions},
    io::{ErrorKind,Write},
    os::unix::fs::{DirBuilderExt,OpenOptionsExt,PermissionsExt},
    path::PathBuf,
    time::{SystemTime,UNIX_EPOCH},
};
use url::{Host,Url};

const MAX_ORIGIN:usize=256;

pub(crate) fn validate(input:&str)->Result<String,String>{
    if input.is_empty() || input.len()>MAX_ORIGIN ||
        input.trim()!=input || input.chars().any(|c|c.is_control() || c.is_whitespace()) {
        return Err("Укажи один HTTPS-адрес Relay (не более 256 символов)".into());
    }
    let url=Url::parse(input).map_err(|_|"Некорректный адрес сервера")?;
    if url.scheme()!="https" || !url.username().is_empty() ||
        url.password().is_some() || url.query().is_some() || url.fragment().is_some() ||
        url.path()!="/" ||
        !matches!(url.host(),Some(Host::Domain(name)) if !name.is_empty() && !name.ends_with('.')) {
        return Err("Нужен HTTPS-адрес с DNS-именем без пути, логина и параметров".into());
    }
    Ok(url.origin().ascii_serialization())
}

fn config_path()->Result<PathBuf,String>{
    let home=std::env::var_os("HOME").ok_or("Домашний каталог недоступен")?;
    // Separate from the Operator profile, exactly like the Host-only
    // Keychain service and Authority certificate cache.
    Ok(PathBuf::from(home).join(
        "Library/Application Support/EloneAl/RemoteHost/relay-origin.txt"))
}

pub(crate) fn load()->Result<Option<String>,String>{
    let path=config_path()?;
    let data=match fs::read(&path){
        Ok(bytes)=>bytes,
        Err(e) if e.kind()==ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(format!("Не удалось прочитать адрес Relay: {e}")),
    };
    if data.is_empty() || data.len()>MAX_ORIGIN {
        return Err("Сохранённый адрес Relay повреждён".into());
    }
    let server=std::str::from_utf8(&data)
        .map_err(|_|"Адрес Relay содержит недопустимые символы")?;
    let canonical=validate(server)?;
    if canonical!=server {
        return Err("Сохранённый адрес Relay имеет неправильный формат".into());
    }
    Ok(Some(canonical))
}

pub(crate) fn save(server:&str)->Result<String,String>{
    let canonical=validate(server)?;
    let path=config_path()?;
    let dir=path.parent().ok_or("Каталог настроек недоступен")?;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
        .map_err(|e|format!("Не удалось создать каталог настроек: {e}"))?;
    // Ensure local settings cannot be read by unrelated system users.
    fs::set_permissions(dir,fs::Permissions::from_mode(0o700))
        .map_err(|e|format!("Не удалось защитить каталог настроек: {e}"))?;
    let stamp=SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_|"Неверное системное время")?.as_nanos();
    let tmp=dir.join(format!("relay-{}-{stamp}.tmp",std::process::id()));
    let result=(||->Result<(),String>{
        let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600)
            .open(&tmp).map_err(|e|format!("Не удалось открыть настройки: {e}"))?;
        file.write_all(canonical.as_bytes()).and_then(|()|file.sync_all())
            .map_err(|e|format!("Не удалось сохранить адрес Relay: {e}"))?;
        drop(file);
        fs::rename(&tmp,&path)
            .map_err(|e|format!("Не удалось заменить адрес Relay: {e}"))?;
        Ok(())
    })();
    let _=fs::remove_file(&tmp);
    result?;
    Ok(canonical)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn only_origin_is_accepted(){
        assert_eq!(validate("https://remote.example.com:43871").unwrap(),
            "https://remote.example.com:43871");
        assert_eq!(validate("https://remote.example.com:43871/").unwrap(),
            "https://remote.example.com:43871");
        for bad in ["","http://remote.example.com","https://127.0.0.1",
            "https://remote.example.com/private","https://user@remote.example.com",
            "https://remote.example.com?key=1","https://remote.example.com/#x",
            "https://remote.example.com\n","https://remote.example.com:invalid"] {
            assert!(validate(bad).is_err(),"{bad}");
        }
    }
}
