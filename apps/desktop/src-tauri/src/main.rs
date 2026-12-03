#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--eloneal-service") => {
            std::process::exit(eloneal_desktop::installed_service::service_entry_main());
        }
        Some("--eloneal-install-service") => {
            std::process::exit(eloneal_desktop::installed_service::elevated_install_main());
        }
        Some("--eloneal-upgrade-service") => {
            std::process::exit(eloneal_desktop::installed_service::elevated_upgrade_main());
        }
        Some("--eloneal-uninstall-service") => {
            std::process::exit(eloneal_desktop::installed_service::elevated_uninstall_main());
        }
        Some("--eloneal-retire-portable") => {
            let path=std::env::args_os().nth(2);
            let result=path.as_deref().map_or(1,
                eloneal_desktop::installed_service::retire_portable_main);
            std::process::exit(result);
        }
        Some("--eloneal-secure-helper") => {
            if !cfg!(feature="product-runtime"){
                std::process::exit(1);
            }
            std::process::exit(eloneal_desktop::secure_desktop::helper_main());
        }
        _ => eloneal_desktop::run(),
    }
}
