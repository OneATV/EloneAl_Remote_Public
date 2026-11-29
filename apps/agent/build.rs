//! Candidate build-time public trust material only. No network, keys,
//! signing or certificate installation. Empty output for ordinary builds.
use std::{env, fs, io::Read, path::PathBuf};

const MAX_PROFILE: u64 = 96 * 1024;
const PROFILE_VAR: &str = "ELONEAL_STAGE7_PROFILE_FILE";
const PIN_VAR: &str = "ELONEAL_STAGE7_PROFILE_SHA256";

fn decode_pin(s: &str) -> [u8; 32] {
    assert!(s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "Stage 7 profile SHA-256 must be 64 lowercase hex digits");
    let mut pin = [0u8; 32];
    for (i, v) in pin.iter_mut().enumerate() {
        *v = u8::from_str_radix(&s[i*2..i*2+2], 16).expect("validated hex");
    }
    assert!(pin != [0; 32], "Stage 7 profile SHA-256 is zero");
    pin
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed={PROFILE_VAR}");
    println!("cargo:rerun-if-env-changed={PIN_VAR}");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_STAGE7_NATIVE_CANDIDATE");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let candidate = env::var_os("CARGO_FEATURE_STAGE7_NATIVE_CANDIDATE").is_some()
        && matches!(env::var("CARGO_CFG_TARGET_OS").as_deref(), Ok("windows"));
    let (bytes, pin) = if candidate {
        match (env::var_os(PROFILE_VAR), env::var_os(PIN_VAR)) {
            (None, None) => (Vec::new(), [0; 32]),
            (Some(path), Some(pin)) => {
                let path = PathBuf::from(path);
                assert!(path.is_absolute(), "Stage 7 profile path must be absolute");
                let supplied = path.to_str().expect("Stage 7 profile path must be Unicode");
                assert!(!supplied.contains('\r') && !supplied.contains('\n'), "invalid Stage 7 profile path");
                println!("cargo:rerun-if-changed={supplied}");
                let path = fs::canonicalize(&path).expect("Stage 7 public profile path");
                let watched = path.to_str().expect("Stage 7 profile path must be Unicode");
                assert!(!watched.contains('\r') && !watched.contains('\n'), "invalid Stage 7 profile path");
                println!("cargo:rerun-if-changed={watched}");
                let pin = decode_pin(pin.to_str().expect("Stage 7 profile SHA-256 must be Unicode"));
                let file = fs::File::open(&path).expect("open Stage 7 public profile");
                let metadata = file.metadata().expect("Stage 7 profile metadata");
                assert!(metadata.is_file() && metadata.len() > 0 && metadata.len() <= MAX_PROFILE,
                    "invalid Stage 7 public profile file size or type");
                let mut bytes = Vec::new();
                file.take(MAX_PROFILE + 1).read_to_end(&mut bytes).expect("read Stage 7 public profile");
                assert!(!bytes.is_empty() && bytes.len() as u64 <= MAX_PROFILE,
                    "invalid Stage 7 public profile byte count");
                (bytes, pin)
            }
            _ => panic!("Stage 7 profile and independently approved SHA-256 must be supplied together"),
        }
    } else { (Vec::new(), [0; 32]) };
    // Rewrite both outputs, including the absent case: no stale profile
    // after removing build inputs. Never compute an approval from bytes.
    fs::write(out.join("stage7-profile.bin"), bytes).expect("write Stage 7 profile");
    fs::write(out.join("stage7-profile-pin.bin"), pin).expect("write Stage 7 profile pin");
}
