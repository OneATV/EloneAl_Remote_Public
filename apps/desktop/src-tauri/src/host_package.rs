//! One-click creation of an individually configured, self-contained Host EXE.
//! The operator already carries a separately compiled incoming-only Windows
//! binary. Per-recipient server + package ID are appended inside that PE,
//! without a sidecar JSON, README, ZIP or a compiler at the recipient.
const HOST_EXE: &[u8] = include_bytes!("../resources/host-template.exe");
const HOST_MARKER: &[u8] = b"ELONEAL_HOST_ONLY_EDITION_V1";
const MAX_EXE_BYTES: usize = 128 * 1024 * 1024;

fn configured_host(server:&str,template:&[u8])->Result<Vec<u8>,String> {
    super::validate_server(server)?;
    if template.len()<1024 || template.len()>MAX_EXE_BYTES
        || !template.starts_with(b"MZ")
        || !template.windows(HOST_MARKER.len()).any(|w|w==HOST_MARKER){
        return Err("Шаблон не является настоящей сборкой Windows Host-only".into())
    }
    eloneal_agent::host_profile::embed_host_template(template,server)
        .map_err(|e|format!("Не удалось встроить настройки в Host: {e}"))
}

pub(super) async fn export(server:String)->Result<Option<String>,String>{
    tauri::async_runtime::spawn_blocking(move ||{
        let bytes=configured_host(&server,HOST_EXE)?;
        let selected=rfd::FileDialog::new()
            .set_title("Сохранить готовый Host EXE")
            .add_filter("Приложение Windows", &["exe"])
            .set_file_name("EloneAl-Remote-Host.exe")
            .save_file();
        let Some(path)=selected else {return Ok(None)};
        if !path.extension().is_some_and(|ext|ext.eq_ignore_ascii_case("exe")){
            return Err("Укажите имя файла с расширением .exe".into());
        }
        std::fs::write(&path,bytes)
            .map_err(|e|format!("Не удалось сохранить Host EXE: {e}"))?;
        Ok(Some(path.to_string_lossy().into_owned()))
    }).await.map_err(|e|format!("Не удалось завершить создание Host EXE: {e}"))?
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_host_is_single_executable_with_embedded_profile() {
        let output=configured_host("https://remote.example.com:43871",HOST_EXE).unwrap();
        assert!(output.starts_with(b"MZ"));
        assert!(output.ends_with(b"ELONEAL_REMOTE_HOST_PACKAGE_V1\x00"));
        assert!(!output.ends_with(b"PK\x05\x06"));
    }

    #[test]
    fn invalid_exe_or_server_is_rejected() {
        assert!(configured_host("http://remote.example.com:43871",HOST_EXE).is_err());
        assert!(configured_host("https://remote.example.com:43871",&[0u8;1024]).is_err());
    }
}
