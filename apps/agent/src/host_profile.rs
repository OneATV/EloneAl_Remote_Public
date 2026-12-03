//! Installation-scoped Windows Host configuration.
//! Generated support EXEs carry a small JSON profile inside the EXE itself:
//!   [original PE image][JSON][SHA-256][JSON size: u32 LE][magic]
//! Nothing is written beside the EXE by the generator. Local credentials,
//! DPAPI identity, TLS bindings and passwords are NEVER embedded.
use std::{error::Error, fs, io::{ErrorKind,Read,Seek,SeekFrom}, path::PathBuf};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const EMBEDDED_MAGIC: &[u8] = b"ELONEAL_REMOTE_HOST_PACKAGE_V1\x00";
const HASH_BYTES: usize = 32;
const MAX_JSON_BYTES: usize = 1024;
const MAX_EXE_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone)]
pub struct PackageProfile {
    pub package_id: String,
    pub server: String,
}

pub fn random_package_id() -> Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf=[0u8;16];
    SystemRandom::new().fill(&mut buf).map_err(|_|"OS randomness unavailable")?;
    Ok(buf.iter().map(|b|format!("{b:02x}")).collect())
}

fn parse_profile(bytes:&[u8])->Result<PackageProfile> {
    if bytes.len()>MAX_JSON_BYTES{return Err("Host profile is too large".into());}
    let data:serde_json::Value=serde_json::from_slice(bytes)?;
    let object=data.as_object().ok_or("Invalid Host profile")?;
    if object.len()!=3 || data.get("schema").and_then(|v|v.as_u64())!=Some(1) {
        return Err("Invalid Host profile schema".into());
    }
    let package_id=data.get("package_id").and_then(|v|v.as_str())
        .ok_or("Host profile lacks package_id")?;
    if package_id.len()!=32 || !package_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("Invalid Host package identifier".into());
    }
    let server=data.get("server").and_then(|v|v.as_str())
        .ok_or("Host profile lacks server origin")?;
    if server.len()>256 || !server.starts_with("https://") || server.chars().any(char::is_control) {
        return Err("Invalid Host server origin".into());
    }
    Ok(PackageProfile{package_id:package_id.to_owned(),server:server.to_owned()})
}

/// This function runs in the operator (at ZIP/EXE export time), not on the
/// recipient PC. The exact same parser reads the generated profile from disk.
pub fn embed_host_template(template:&[u8],server:&str)->Result<Vec<u8>> {
    if template.len()<1024 || template.len()>MAX_EXE_BYTES || !template.starts_with(b"MZ") {
        return Err("Invalid Windows Host executable template".into());
    }
    if template.ends_with(EMBEDDED_MAGIC){
        return Err("Refusing to embed another profile into an already configured Host".into());
    }
    let profile=serde_json::to_vec(&serde_json::json!({
        "schema":1,"server":server,"package_id":random_package_id()?
    }))?;
    let _=parse_profile(&profile)?;
    let length=u32::try_from(profile.len())?;
    use ring::digest::{digest,SHA256};
    let checksum=digest(&SHA256,&profile);
    let mut output=Vec::with_capacity(template.len()+profile.len()+HASH_BYTES+4+EMBEDDED_MAGIC.len());
    output.extend_from_slice(template);
    output.extend_from_slice(&profile);
    output.extend_from_slice(checksum.as_ref());
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(EMBEDDED_MAGIC);
    Ok(output)
}

#[cfg(feature="host-isolation")]
fn read_embedded(exe:&PathBuf)->Result<Option<PackageProfile>> {
    use ring::digest::{digest,SHA256};
    let mut file=fs::File::open(exe)?;
    let length=file.seek(SeekFrom::End(0))?;
    let footer_size=(HASH_BYTES+4+EMBEDDED_MAGIC.len()) as u64;
    if length<footer_size{return Ok(None);}
    file.seek(SeekFrom::End(-(footer_size as i64)))?;
    let mut footer=vec![0u8;footer_size as usize];
    file.read_exact(&mut footer)?;
    if &footer[HASH_BYTES+4..]!=EMBEDDED_MAGIC{return Ok(None);}
    let json_size=u32::from_le_bytes(footer[HASH_BYTES..HASH_BYTES+4].try_into()?) as usize;
    if json_size==0 || json_size>MAX_JSON_BYTES || (json_size as u64)>length-footer_size {
        return Err("Invalid embedded Host profile size".into());
    }
    file.seek(SeekFrom::Start(length-footer_size-json_size as u64))?;
    let mut body=vec![0u8;json_size];
    file.read_exact(&mut body)?;
    if digest(&SHA256,&body).as_ref()!=&footer[..HASH_BYTES] {
        return Err("Damaged embedded Host profile".into());
    }
    Ok(Some(parse_profile(&body)?))
}

// Older ZIP-based Host packages keep working. New exports do not create or
// require a sidecar JSON; an embedded profile always takes precedence.
#[cfg(feature="host-isolation")]
fn read_old_sidecar(exe:&PathBuf)->Result<Option<PackageProfile>> {
    let path=exe.with_file_name("eloneal-host.json");
    let bytes=match fs::read(path){
        Ok(b)=>b,
        Err(e) if e.kind()==ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(e.into()),
    };
    Ok(Some(parse_profile(&bytes)?))
}

pub fn read() -> Result<Option<PackageProfile>> {
    #[cfg(not(feature="host-isolation"))]
    {Ok(None)}
    #[cfg(feature="host-isolation")]
    {
        let exe=std::env::current_exe()?;
        if let Some(profile)=read_embedded(&exe)? {return Ok(Some(profile));}
        read_old_sidecar(&exe)
    }
}

// For an independently built Host without an embedded profile, isolate by
// canonical EXE folder. Same folder retains identity across upgrades.
#[cfg(feature="host-isolation")]
fn standalone_id() -> Result<String> {
    use ring::digest::{digest,SHA256};
    let exe=std::env::current_exe()?;
    let folder=exe.parent().ok_or("Executable has no parent")?;
    let full=fs::canonicalize(folder)?;
    let text=full.to_string_lossy().to_lowercase();
    let domain=if cfg!(feature="host-standard") {"EloneAl/host-standard/"} else {""};
    let hash=digest(&SHA256,format!("{domain}{text}").as_bytes());
    let prefix=if cfg!(feature="host-standard") {"standalone-standard-"} else {"standalone-"};
    Ok(format!("{prefix}{}",hash.as_ref()[..16].iter().map(|b|format!("{b:02x}")).collect::<String>()))
}

// Keep a standalone Host's original user-owned namespace after its EXE is
// copied into Program Files as an installed service. The DPAPI secret and
// server-issued device ID stay in place; only a non-secret namespace pointer
// is persisted for the SAME Windows account before UAC elevation.
#[cfg(feature="host-isolation")]
fn installation_marker() -> Result<PathBuf> {
    let local=std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set")?;
    let local=PathBuf::from(local);
    if !local.is_absolute(){return Err("LOCALAPPDATA must be absolute".into())}
    Ok(local.join("EloneAl").join("Remote").join("installed-host-namespace.json"))
}
#[cfg(feature="host-isolation")]
fn installed_image()->Result<bool>{
    let exe=std::env::current_exe()?;
    let same=exe.file_name().is_some_and(|x|x.eq_ignore_ascii_case("EloneAlRemoteService.exe"))
        && exe.parent().and_then(|p|p.file_name())
            .is_some_and(|x|x.eq_ignore_ascii_case("EloneAl Remote"))
        && exe.parent().and_then(|p|p.parent()).and_then(|p|p.file_name())
            .is_some_and(|x|x.eq_ignore_ascii_case("Program Files"));
    Ok(same)
}
#[cfg(feature="host-isolation")]
fn namespace_valid(value:&str)->bool{
    let prefix=if cfg!(feature="host-standard"){
        "standalone-standard-"
    }else{"standalone-"};
    value.strip_prefix(prefix).is_some_and(|v|
        v.len()==32 && v.bytes().all(|b|b.is_ascii_hexdigit()))
}
#[cfg(feature="host-isolation")]
fn installed_origin_marker()->Result<Option<String>>{
    let bytes=match fs::read(installation_marker()?){
        Ok(bytes)=>bytes,
        Err(e) if e.kind()==ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(e.into()),
    };
    if bytes.len()>256{return Err("Invalid installed Host mapping length".into())}
    let value:serde_json::Value=serde_json::from_slice(&bytes)?;
    let ns=value.get("namespace").and_then(|v|v.as_str())
        .ok_or("Installed Host mapping has no namespace")?;
    if value.get("schema").and_then(|v|v.as_u64())!=Some(1) ||
        value.as_object().is_none_or(|obj|obj.len()!=2) ||
        !namespace_valid(ns){
        return Err("Invalid installed Host namespace mapping".into())
    }
    Ok(Some(ns.to_owned()))
}
#[cfg(feature="host-isolation")]
fn installed_origin()->Result<Option<String>>{
    if !installed_image()?{return Ok(None)}
    installed_origin_marker()
}
/// A user may still have the original portable EXE after migrating its
/// standalone ID to Program Files. Do not let that copy register the same ID
/// concurrently and steal the operator's connection. The marker is scoped to
/// the current Windows user; an unrelated Quick Host keeps its own identity.
/// This is a startup routing decision, never an elevation authorization.
pub fn portable_superseded_by_installed()->Result<bool>{
    #[cfg(feature="host-isolation")]
    {
        if installed_image()? || read()?.is_some(){return Ok(false)}
        if installed_origin_marker()?.as_deref()!=Some(standalone_id()?.as_str()){
            return Ok(false)
        }
        let Some(program_files)=std::env::var_os("ProgramFiles") else{return Ok(false)};
        Ok(PathBuf::from(program_files).join("EloneAl Remote")
            .join("EloneAlRemoteService.exe").is_file())
    }
    #[cfg(not(feature="host-isolation"))]
    {Ok(false)}
}
/// Persist ONLY the original standalone namespace before asking Windows UAC
/// to install/replace the EXE. An installed GUI never rewrites this mapping.
pub fn remember_installed_origin() -> Result<()> {
    #[cfg(feature="host-isolation")]
    {
        if installed_image()?{return Ok(())}
        // Generated one-time packages cannot install; this helper should
        // never bind their package-scoped profiles to a permanent service.
        if read()?.is_some(){return Err("Temporary Host cannot be installed".into())}
        let ns=standalone_id()?;
        if !namespace_valid(&ns){return Err("Invalid source Host namespace".into())}
        let path=installation_marker()?;
        fs::create_dir_all(path.parent().ok_or("Invalid installation marker path")?)?;
        let body=serde_json::to_vec(&serde_json::json!({"schema":1,"namespace":ns}))?;
        let temporary=path.with_extension("tmp");
        fs::write(&temporary,body)?;
        fs::rename(&temporary,&path)?;
    }
    Ok(())
}
pub fn host_namespace() -> Result<Option<String>> {
    #[cfg(feature="host-isolation")]
    {
        if let Some(p)=read()? {
            if cfg!(feature="host-standard") {Ok(Some(format!("standard-{}",p.package_id)))}
            else {Ok(Some(p.package_id))}
        }
        else if let Some(existing)=installed_origin()?{
            Ok(Some(existing))
        }else{Ok(Some(standalone_id()?))}
    }
    #[cfg(not(feature="host-isolation"))]
    {Ok(None)}
}

pub fn data_root() -> Result<PathBuf> {
    let root=std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set")?;
    let root=PathBuf::from(root);
    if !root.is_absolute() {return Err("LOCALAPPDATA must be absolute".into());}
    let mut base=root.join("EloneAl").join("Remote");
    if let Some(namespace)=host_namespace()? {
        base=base.join("Hosts").join(namespace);
    }
    Ok(base)
}
