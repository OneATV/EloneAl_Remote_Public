use eloneal_agent::hello;
#[cfg(windows)]
use eloneal_agent::{identity, link, registration};

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Machine-readable public-only observation, before the ordinary
    // banner. No fallback into registration or identity preparation.
    #[cfg(all(windows,feature="stage7-native-candidate"))]
    if matches!(args.first().map(String::as_str),Some("--stage7-observe")){
        return match args.as_slice(){
            [_,relay,id]=>match identity::tls_desktop::stage7_observe_existing(relay,id){
                Ok(value)=>{println!("{value}");ExitCode::SUCCESS}
                Err(_)=>{eprintln!("Stage 7 existing public observation denied");ExitCode::FAILURE}
            },
            _=>{eprintln!("Use --stage7-observe https://HOST:43871 DEVICE_ID");ExitCode::FAILURE}
        };
    }
    println!("EloneAl Remote Agent v{}", env!("CARGO_PKG_VERSION"));

    match args.as_slice() {
        [flag] if flag == "--version" => ExitCode::SUCCESS,
        [flag] if flag == "--help" || flag == "-h" => {
            print_usage();
            ExitCode::SUCCESS
        }
        #[cfg(windows)]
        [flag] if flag == "--identity" => match identity::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Identity failed: {error}");
                ExitCode::FAILURE
            }
        },
        #[cfg(not(windows))]
        [flag] if flag == "--identity" => {
            eprintln!("Local identity is currently supported only on Windows.");
            ExitCode::FAILURE
        }
        #[cfg(windows)]
        [flag, address] if flag == "--register" => match registration::run(address) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Registration failed: {error}");
                ExitCode::FAILURE
            }
        },
        #[cfg(windows)]
        [flag, address] if flag == "--connect" => match link::run(address) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Link failed: {error}");
                ExitCode::FAILURE
            }
        },
        #[cfg(windows)]
        [flag, address] if flag == "--consent" => match link::run_consent(address) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Consent pilot failed: {error}");
                ExitCode::FAILURE
            }
        },
        [flag, address] if flag == "--server" => match hello::probe(address) {
            Ok(reply) => {
                println!("Connection: HTTPS (TLS 1.3 minimum)");
                println!("Server certificate: verified");
                println!("Server identity: {}", reply.server_identity);
                println!("Server version: {}", reply.version);
                println!("Remote access: DISABLED");
                println!(
                    "Registration: {}",
                    if reply.registration_enabled {
                        "PILOT ENABLED"
                    } else {
                        "DISABLED"
                    }
                );
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("Hello failed: {error}");
                ExitCode::FAILURE
            }
        },
        _ => {
            print_usage();
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!("Usage: eloneal-agent --server https://HOST:PORT");
    println!("One-shot TLS diagnostic only; never starts remote access.");
    println!("Use --connect https://HOST:PORT for the Windows foreground link pilot.");
    println!("Use --consent https://HOST:PORT for the Windows diagnostic consent pilot.");
    println!("Use --register https://HOST:PORT for explicit Windows pilot registration.");
    println!("Use --identity to create or load a local Windows user identity.");
    #[cfg(all(windows,feature="stage7-native-candidate"))]
    println!("Use --stage7-observe https://HOST:43871 DEVICE_ID to inspect existing public pins offline.");
    println!("Use --version to show the agent version.");
}
