//! Opt-in installed Windows Service foundation. The portable GUI, its DPAPI
//! identity, peer pins, consent owner and E2E sockets stay in the user session.
//!
//! IMPORTANT: This service deliberately does NOT connect to the Relay,
//! capture Winlogon, or inject any input. A future authenticated local broker
//! is required before any privileged capability is enabled.
use std::{
    ffi::{c_void,OsStr},
    fs,
    os::windows::ffi::OsStrExt,
    path::{Path,PathBuf},
    process::{Command,Stdio},
    ptr::{null,null_mut},
    sync::atomic::{AtomicBool,Ordering},
    thread,
    time::Duration,
    io::{self,Read},
};
const SERVICE_NAME:&str="EloneAlRemoteService";
const SERVICE_DISPLAY:&str="EloneAl Remote Service";
const SERVICE_EXE:&str="EloneAlRemoteService.exe";
const OWN_PROCESS:u32=0x10;
const STOPPED:u32=1;
const RUNNING:u32=4;
const CONTROL_STOP:u32=1;
const ACCEPT_STOP:u32=1;
static STOP_REQUESTED:AtomicBool=AtomicBool::new(false);

#[repr(C)]
struct ServiceTableEntryW{
    name:*mut u16,
    main:Option<unsafe extern "system" fn(u32,*mut *mut u16)>,
}
#[repr(C)]
struct ServiceStatus{
    service_type:u32,
    current_state:u32,
    controls_accepted:u32,
    win32_exit_code:u32,
    service_specific_exit_code:u32,
    checkpoint:u32,
    wait_hint:u32,
}
#[link(name="advapi32")]
unsafe extern "system" {
    fn StartServiceCtrlDispatcherW(table:*const ServiceTableEntryW)->i32;
    fn RegisterServiceCtrlHandlerW(name:*const u16,handler:Option<unsafe extern "system" fn(u32)>)->*mut c_void;
    fn SetServiceStatus(handle:*mut c_void,status:*const ServiceStatus)->i32;
}
#[link(name="kernel32")]
unsafe extern "system"{
    fn GetWindowsDirectoryW(buffer:*mut u16,size:u32)->u32;
    fn MoveFileExW(existing:*const u16,replacement:*const u16,flags:u32)->i32;
    fn WaitForSingleObject(handle:*mut c_void,millis:u32)->u32;
    fn GetExitCodeProcess(handle:*mut c_void,code:*mut u32)->i32;
    fn CloseHandle(handle:*mut c_void)->i32;
}
#[link(name="shell32")]
unsafe extern "system"{
    fn ShellExecuteW(window:*mut c_void,verb:*const u16,file:*const u16,
        parameters:*const u16,directory:*const u16,show:i32)->*mut c_void;
    fn ShellExecuteExW(info:*mut ShellExecuteInfoW)->i32;
}
#[link(name="user32")]
unsafe extern "system"{
    fn MessageBoxW(window:*mut c_void,text:*const u16,title:*const u16,flags:u32)->i32;
}
fn wide(value:&OsStr)->Vec<u16>{
    value.encode_wide().chain(std::iter::once(0)).collect()
}
fn str_wide(value:&str)->Vec<u16>{wide(OsStr::new(value))}

/// Resolve a trusted Windows system path, not the untrusted caller's PATH
/// or inherited ProgramFiles environment variable.
fn windows_dir()->Result<PathBuf,String>{
    let mut buffer=vec![0u16;32768];
    let size=unsafe{GetWindowsDirectoryW(buffer.as_mut_ptr(),buffer.len() as u32)} as usize;
    if size==0 || size>=buffer.len(){return Err("Не удалось определить каталог Windows".into())}
    buffer.truncate(size);
    Ok(PathBuf::from(String::from_utf16(&buffer)
        .map_err(|_|"Некорректный путь Windows")?))
}
fn sc_path()->Result<PathBuf,String>{
    let path=windows_dir()?.join("System32").join("sc.exe");
    if !path.is_file(){return Err("Системная утилита управления службами недоступна".into())}
    Ok(path)
}
fn sc(arguments:&[&str])->Result<bool,String>{
    let result=Command::new(sc_path()?).args(arguments).output()
        .map_err(|e|format!("Не удалось запустить Windows SCM: {e}"))?;
    Ok(result.status.success())
}
fn prohibited_package()->Result<bool,String>{
    // No permanent SYSTEM process from a generated 24-hour Quick Support EXE.
    if !cfg!(feature="product-runtime") || cfg!(feature="stage7-native-candidate"){
        return Ok(true)
    }
    if cfg!(feature="host-only") && !cfg!(feature="host-standard"){
        return Ok(eloneal_agent::host_profile::read()
            .map_err(|e|format!("Профиль Host недоступен: {e}"))?.is_some())
    }
    Ok(false)
}
pub(crate) fn installed()->Result<bool,String>{
    if prohibited_package()?{return Ok(false)}
    sc(&["query",SERVICE_NAME])
}
pub(crate) fn ready()->Result<bool,String>{
    if prohibited_package()?{return Ok(false)}
    super::service_pipe::ping()?;
    Ok(true)
}
fn elevate(argument:&str)->Result<(),String>{
    let executable=std::env::current_exe()
        .map_err(|e|format!("Не удалось определить EXE: {e}"))?;
    let file=wide(executable.as_os_str());
    let verb=str_wide("runas");
    let args=str_wide(argument);
    let result=unsafe{ShellExecuteW(null_mut(),verb.as_ptr(),file.as_ptr(),
        args.as_ptr(),null(),1)};
    if (result as usize)<=32{
        return Err("Запрос прав администратора отменён или отклонён Windows".into())
    }
    // UAC launch is asynchronous. Status is checked separately through SCM.
    Ok(())
}

#[repr(C)]
struct ShellExecuteInfoW {
    cb_size:u32,mask:u32,window:*mut c_void,
    verb:*const u16,file:*const u16,parameters:*const u16,
    directory:*const u16,show:i32,instance:*mut c_void,
    id_list:*mut c_void,class:*const u16,class_key:*mut c_void,
    hot_key:u32,icon_or_monitor:*mut c_void,process:*mut c_void,
}
struct ProcessHandle(*mut c_void);
impl Drop for ProcessHandle {
    fn drop(&mut self){if !self.0.is_null(){unsafe{CloseHandle(self.0);}}}
}

/// Only installation waits for the elevated child: a successful UAC launch
/// is NOT evidence that file copy, SCM registration and service start worked.
/// This function is called from Tauri's blocking worker, never the UI thread.
fn elevate_install_and_wait()->Result<(),String>{
    let executable=std::env::current_exe()
        .map_err(|e|format!("Не удалось определить EXE: {e}"))?;
    let file=wide(executable.as_os_str());
    let verb=str_wide("runas");
    let args=str_wide("--eloneal-install-service");
    let mut info=ShellExecuteInfoW {
        cb_size:std::mem::size_of::<ShellExecuteInfoW>() as u32,
        mask:0x0000_0040, // SEE_MASK_NOCLOSEPROCESS
        window:null_mut(),verb:verb.as_ptr(),file:file.as_ptr(),
        parameters:args.as_ptr(),directory:null(),show:1,
        instance:null_mut(),id_list:null_mut(),class:null(),
        class_key:null_mut(),hot_key:0,icon_or_monitor:null_mut(),
        process:null_mut(),
    };
    if unsafe{ShellExecuteExW(&mut info)}==0 || info.process.is_null(){
        return Err("Запрос администратора отменён или не удалось запустить установщик".into())
    }
    let child=ProcessHandle(info.process);
    match unsafe{WaitForSingleObject(child.0,300_000)}{
        0=>{},
        0x102=>return Err("Установщик ещё работает. Портативное приложение не удалено. Проверьте состояние службы.".into()),
        _=>return Err("Не удалось дождаться результата установки. Портативное приложение сохранено.".into()),
    }
    let mut exit_code=1;
    if unsafe{GetExitCodeProcess(child.0,&mut exit_code)}==0 || exit_code!=0{
        return Err("Установщик не завершился успешно. Портативное приложение сохранено.".into())
    }
    if !installed()? || !destination()?.is_file(){
        return Err("Служба не подтверждена или EXE не найден в Program Files. Портативная копия сохранена.".into())
    }
    Ok(())
}

/// Shortcut must be created by the original interactive user, NOT by the
/// elevated installer: UAC can use a different admin account/desktop.
fn create_desktop_shortcut(target:&Path)->Result<(),String>{
    let powershell=windows_dir()?.join("System32")
        .join("WindowsPowerShell").join("v1.0").join("powershell.exe");
    if !powershell.is_file(){
        return Err("Windows PowerShell недоступен: ярлык не создан, исходный EXE сохранён".into())
    }
    let script=r#"
$ErrorActionPreference = 'Stop'
$target = $env:ELONEAL_INSTALLED_EXE
$shell = New-Object -ComObject WScript.Shell
$desktop = $shell.SpecialFolders.Item('Desktop')
if ([string]::IsNullOrWhiteSpace($desktop)) { throw 'Desktop folder unavailable' }
$linkPath = $null
foreach ($name in @('EloneAl Remote.lnk', 'EloneAl Remote (installed).lnk')) {
    $candidate = Join-Path $desktop $name
    if (-not [System.IO.File]::Exists($candidate)) {
        $linkPath = $candidate
        break
    }
    $existing = $shell.CreateShortcut($candidate)
    if ($existing.TargetPath -ieq $target) {
        $linkPath = $candidate
        break
    }
}
if (-not $linkPath) { throw 'Desktop shortcuts have conflicting targets' }
$link = $shell.CreateShortcut($linkPath)
$link.TargetPath = $target
$link.WorkingDirectory = Split-Path -Parent $target
$link.IconLocation = "$target,0"
$link.Description = 'EloneAl Remote installed application'
$link.Save()
if (-not [System.IO.File]::Exists($linkPath)) { throw 'Shortcut was not saved' }
"#;
    let result=Command::new(powershell)
        .args(["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-Command",script])
        .env("ELONEAL_INSTALLED_EXE",target)
        .stdin(Stdio::null()).output()
        .map_err(|e|format!("Не удалось создать ярлык рабочего стола: {e}"))?;
    if !result.status.success(){
        let detail=String::from_utf8_lossy(&result.stderr);
        return Err(format!("Ярлык не создан: {}. Исходный EXE сохранён.",
            detail.trim()))
    }
    Ok(())
}

/// Returns true only for the canonical Program Files service executable.
pub(crate) fn is_installed_image()->bool{
    let (Ok(current),Ok(target))=(std::env::current_exe(),destination())
        else{return false};
    // Compare canonical paths: the system drive may be expressed through
    // case differences, short names or filesystem junctions on Windows.
    let (Ok(current),Ok(target))=(fs::canonicalize(current),fs::canonicalize(target))
        else{return false};
    current==target
}

/// Finish an already successful installation, including an installation
/// completed by an older build or after a failed shortcut operation.
/// User profile, credentials, settings, and other source-folder files are
/// intentionally untouched.
pub(crate) fn finish_install()->Result<(),String>{
    if prohibited_package()? {
        return Err("Для этой редакции завершение установки недоступно".into())
    }
    if is_installed_image(){
        return Err("Вы уже запустили установленную версию".into())
    }
    if !installed()? {
        return Err("Служба не зарегистрирована. Портативный EXE сохранён".into())
    }
    let target=destination()?;
    if !target.is_file(){
        return Err("Установленная программа не найдена. Портативный EXE сохранён".into())
    }
    // A verified, running local service is required before retiring the
    // portable app. A registered-but-broken service is not enough.
    let mut ready_now=false;
    for _ in 0..15 {
        if ready().unwrap_or(false){ready_now=true;break}
        thread::sleep(Duration::from_millis(200));
    }
    if !ready_now{
        return Err("Установленная служба не отвечает. Портативный EXE сохранён".into())
    }
    let source=std::env::current_exe()
        .map_err(|e|format!("Не удалось определить портативный EXE: {e}"))?;
    // An older installation may contain another build or edition.
    // Never retire the portable copy unless the installed executable
    // is identical. The existing "Обновить службу" path handles that case.
    if !same_image(&source,&target).unwrap_or(false){
        return Err("Установлена другая сборка EloneAl Remote. Сначала обновите службу из текущего EXE и проверьте её работу, затем завершите перенос. Портативный EXE сохранён.".into())
    }
    create_desktop_shortcut(&target)?;
    // The helper runs as this user from Program Files. It waits until the
    // GUI releases the image and deletes exactly the former executable.
    // No directory, ID, keys, or settings are ever deleted.
    Command::new(&target)
        .arg("--eloneal-retire-portable").arg(&source)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn()
        .map_err(|e|format!("Ярлык создан, но не удалось запустить очистку исходного EXE: {e}"))?;
    Ok(())
}

/// Never accept an arbitrary cleanup path. The file must contain the exact
/// installed binary and must not be the installed binary itself. The helper
/// runs unelevated and retries only while the original GUI still has it open.
fn same_image(a:&Path,b:&Path)->io::Result<bool>{
    let mut first=fs::File::open(a)?;
    let mut second=fs::File::open(b)?;
    if first.metadata()?.len()!=second.metadata()?.len(){return Ok(false)}
    let mut left=[0u8;65536];
    let mut right=[0u8;65536];
    loop{
        let count=first.read(&mut left)?;
        if count==0{return Ok(second.read(&mut right[..1])?==0)}
        second.read_exact(&mut right[..count])?;
        if left[..count]!=right[..count]{return Ok(false)}
    }
}
pub fn retire_portable_main(path:&OsStr)->i32{
    if !is_installed_image() || prohibited_package().unwrap_or(true){return 1}
    let source=PathBuf::from(path);
    let Ok(target)=destination() else{return 1};
    if !source.is_absolute() || source.extension()
        .is_none_or(|e|!e.eq_ignore_ascii_case("exe")) || source==target{
        return 1
    }
    // Refuse to delete another program even if someone invokes this mode
    // directly. The installed EXE must be an exact copy of the retired one.
    if !same_image(&source,&target).unwrap_or(false){return 1}
    for _ in 0..200 {
        match fs::remove_file(&source){
            Ok(())=>return 0,
            Err(error) if error.kind()==io::ErrorKind::NotFound=>return 0,
            Err(_)=>thread::sleep(Duration::from_millis(300)),
        }
    }
    1
}

pub(crate) fn request_install()->Result<(),String>{
    if prohibited_package()?{
        return Err("Одноразовый Host не поддерживает установку системной службы".into())
    }
    if installed()?{return Err("Служба уже зарегистрирована в Windows".into())}
    eloneal_agent::host_profile::remember_installed_origin()
        .map_err(|e|format!("Не удалось сохранить существующий профиль Host: {e}"))?;
    elevate_install_and_wait()
}
pub(crate) fn request_upgrade()->Result<(),String>{
    if prohibited_package()?{
        return Err("Обновление службы запрещено для этой редакции".into())
    }
    if !installed()?{return Err("Служба ещё не установлена".into())}
    eloneal_agent::host_profile::remember_installed_origin()
        .map_err(|e|format!("Не удалось сохранить существующий профиль Host: {e}"))?;
    elevate("--eloneal-upgrade-service")
}
pub(crate) fn request_uninstall()->Result<(),String>{
    if prohibited_package()?{
        return Err("Удаление системной службы недоступно для этой редакции".into())
    }
    if !installed()?{return Err("Системная служба не установлена".into())}
    elevate("--eloneal-uninstall-service")
}
pub(crate) fn installed_image()->Result<PathBuf,String>{ destination() }
pub(crate) fn launch_gui()->Result<(),String>{
    if prohibited_package()?{
        return Err("Для этой редакции установленный режим недоступен".into())
    }
    if !installed()?{
        return Err("Сначала установите системную службу".into())
    }
    let target=destination()?;
    if !target.is_file(){
        return Err("Установленная копия EloneAl Remote не найдена".into())
    }
    // Regular interactive-user token: the GUI keeps its existing DPAPI ID.
    // SYSTEM privileges belong only to the service and the PIN helper.
    Command::new(&target).spawn()
        .map_err(|e|format!("Не удалось запустить установленный клиент: {e}"))?;
    Ok(())
}
fn destination()->Result<PathBuf,String>{
    let win=windows_dir()?;
    let drive_root=win.parent().ok_or("Не удалось определить системный диск")?;
    let program_files=drive_root.join("Program Files");
    if !program_files.is_dir(){
        return Err("Защищённый каталог Program Files недоступен".into())
    }
    Ok(program_files.join("EloneAl Remote").join(SERVICE_EXE))
}
fn do_install()->Result<(),String>{
    if prohibited_package()?{
        return Err("Установка службы запрещена для этой редакции".into())
    }
    if sc(&["query",SERVICE_NAME])? {
        return Err("Служба уже установлена. Повторная установка не нужна".into())
    }
    let source=std::env::current_exe()
        .map_err(|e|format!("Не удалось прочитать EXE: {e}"))?;
    let target=destination()?;
    let parent=target.parent().ok_or("Неверный путь службы")?;
    fs::create_dir_all(parent).map_err(|e|format!("Не удалось создать Program Files: {e}"))?;
    if source==target{return Err("Исполняемый файл уже расположен в каталоге службы".into())}
    fs::copy(&source,&target).map_err(|e|format!("Не удалось скопировать EXE: {e}"))?;
    // SCM must own the installed SYSTEM executable in a protected directory,
    // never in Downloads, TEMP or another user-controlled location.
    let bin_path=format!("\"{}\" --eloneal-service",target.display());
    let created=sc(&["create",SERVICE_NAME,"type=","own","start=","auto",
        "obj=","LocalSystem","binPath=",&bin_path,"displayname=",SERVICE_DISPLAY])?;
    if !created {
        let _=fs::remove_file(&target);
        return Err("Windows отказала в регистрации службы".into())
    }
    let _=sc(&["description",SERVICE_NAME,
        "System integration foundation. No remote control or network transport is enabled."]);
    if !sc(&["start",SERVICE_NAME])? {
        let _=sc(&["delete",SERVICE_NAME]);
        return Err("Windows зарегистрировала службу, но не смогла запустить её".into())
    }
    Ok(())
}
fn do_upgrade()->Result<(),String>{
    if prohibited_package()?{
        return Err("Обновление службы запрещено для этой редакции".into())
    }
    if !installed()?{return Err("Служба не установлена".into())}
    let source=std::env::current_exe()
        .map_err(|e|format!("Не удалось прочитать EXE: {e}"))?;
    let target=destination()?;
    if source==target{
        return Err("Нельзя обновить службу из её собственного каталога".into())
    }
    // Stop the existing SYSTEM process before replacing its executable.
    // A stopped service may reject 'stop'; copy still requires the file lock
    // to be released before any bytes can be replaced.
    let _=sc(&["stop",SERVICE_NAME]);
    let mut last_error=None;
    let mut updated=false;
    for _ in 0..30{
        match fs::copy(&source,&target){
            Ok(_)=>{updated=true;break;},
            Err(error)=>{
                last_error=Some(error.to_string());
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
    if !updated{
        let _=sc(&["start",SERVICE_NAME]);
        return Err(format!("Не удалось заменить файл службы: {}",
            last_error.unwrap_or_else(||"файл занят".into())))
    }
    if !sc(&["start",SERVICE_NAME])?{
        return Err("Файл службы обновлён, но Windows не смогла её запустить".into())
    }
    Ok(())
}
/// Remove the Windows service and its installed executable only.
// The DPAPI identity, address book, settings and user data are untouched.
fn do_uninstall()->Result<bool,String>{
    if prohibited_package()?{
        return Err("Удаление службы запрещено для этой редакции".into())
    }
    if !sc(&["query",SERVICE_NAME])?{
        return Err("Служба уже отсутствует".into())
    }
    // STOP is best-effort: a stopped service can reject STOP.
    let _=sc(&["stop",SERVICE_NAME]);
    if !sc(&["delete",SERVICE_NAME])?{
        return Err("Windows отказала в удалении регистрации службы".into())
    }
    // If a GUI is currently running from Program Files, its EXE cannot
    // be removed immediately. Windows will remove it at next reboot.
    let executable=destination()?;
    match fs::remove_file(&executable){
        Ok(())=>{
            if let Some(dir)=executable.parent(){let _=fs::remove_dir(dir);}
            Ok(false)
        },
        Err(error) if error.kind()==std::io::ErrorKind::NotFound=>Ok(false),
        Err(_)=>{
            let path=wide(executable.as_os_str());
            const MOVEFILE_DELAY_UNTIL_REBOOT:u32=0x0000_0004;
            if unsafe{MoveFileExW(path.as_ptr(),null(),MOVEFILE_DELAY_UNTIL_REBOOT)}!=0{
                Ok(true)
            }else{
                Err("Регистрация службы удалена, но Windows не смогла удалить исполняемый файл или отложить удаление до перезагрузки".into())
            }
        },
    }
}
fn elevated_main(result:Result<(),String>,operation:&str)->i32{
    match result{
        Ok(())=>0,
        Err(error)=>{
            let title=str_wide("EloneAl Remote");
            let msg=str_wide(&format!("{operation}:\n{error}"));
            unsafe{MessageBoxW(null_mut(),msg.as_ptr(),title.as_ptr(),0x10);}
            1
        }
    }
}
pub fn elevated_install_main()->i32{
    elevated_main(do_install(),"Установка службы не завершена")
}
pub fn elevated_upgrade_main()->i32{
    elevated_main(do_upgrade(),"Обновление службы не завершено")
}
pub fn elevated_uninstall_main()->i32{
    match do_uninstall(){
        Ok(restart_required)=>{
            let title=str_wide("EloneAl Remote");
            let message=if restart_required{
                "Служба удалена из Windows. Файл установленной версии будет удалён после перезагрузки. Личные настройки и ID сохранены."
            }else{
                "Служба удалена. Личные настройки и ID сохранены."
            };
            let wide_message=str_wide(message);
            unsafe{MessageBoxW(null_mut(),wide_message.as_ptr(),title.as_ptr(),0x40);}
            0
        },
        Err(error)=>elevated_main(Err(error),"Удаление службы не завершено"),
    }
}
unsafe extern "system" fn control_handler(code:u32){
    if code==CONTROL_STOP {
        STOP_REQUESTED.store(true,Ordering::Release);
        super::service_pipe::wake();
    }
}
unsafe extern "system" fn service_main(_:u32,_:*mut *mut u16){
    let name=str_wide(SERVICE_NAME);
    let handle=RegisterServiceCtrlHandlerW(name.as_ptr(),Some(control_handler));
    if handle.is_null(){return}
    let mut state=ServiceStatus{service_type:OWN_PROCESS,current_state:RUNNING,
        controls_accepted:ACCEPT_STOP,win32_exit_code:0,service_specific_exit_code:0,
        checkpoint:0,wait_hint:0};
    if SetServiceStatus(handle,&state)==0{return}
    // Read-only local liveness. No trusted command, screen or keyboard path.
    let result=super::service_pipe::serve(&STOP_REQUESTED);
    state.current_state=STOPPED;
    state.controls_accepted=0;
    state.win32_exit_code=if result.is_ok(){0}else{1};
    let _=SetServiceStatus(handle,&state);
}
pub fn service_entry_main()->i32{
    let mut name=str_wide(SERVICE_NAME);
    let entries=[
        ServiceTableEntryW{name:name.as_mut_ptr(),main:Some(service_main)},
        ServiceTableEntryW{name:null_mut(),main:None},
    ];
    if unsafe{StartServiceCtrlDispatcherW(entries.as_ptr())}==0{1}else{0}
}
