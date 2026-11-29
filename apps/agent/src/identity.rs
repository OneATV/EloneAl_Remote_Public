//! Windows interactive-user identity. No network access.
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use zeroize::{Zeroize, Zeroizing};

mod session_authority;
#[cfg(feature = "stage7-native-candidate")]
pub(crate) use session_authority::{Stage7Authority, Stage7Lease};
pub mod tls_desktop;
pub mod tls_identity;
pub mod tls_provisioning;
#[cfg(windows)]
pub mod tls_pins;

const MAX_BLOB: usize = 16384;
const MAGIC: &[u8] = b"EloneAlRemoteIdentity/1";
type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct DpapiOutput(CRYPT_INTEGER_BLOB);

impl Drop for DpapiOutput {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // SAFETY: DPAPI owns this allocation until LocalFree is called.
            unsafe {
                std::slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                LocalFree(self.0.pbData.cast());
            }
        }
    }
}

fn dpapi(input: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
    let source = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input.len())?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut output = DpapiOutput(CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    });
    // SAFETY: source is alive, output is writable, optional arguments are null.
    // No LOCAL_MACHINE flag: protection is scoped to the current Windows user.
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &source,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        } else {
            CryptUnprotectData(
                &source,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if output.0.pbData.is_null() || output.0.cbData == 0 || output.0.cbData as usize > MAX_BLOB {
        return Err("invalid DPAPI output length".into());
    }
    // SAFETY: success returned a non-null buffer of cbData bytes.
    let bytes = unsafe { std::slice::from_raw_parts(output.0.pbData, output.0.cbData as usize) };
    Ok(Zeroizing::new(bytes.to_vec()))
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    SystemRandom::new()
        .fill(&mut *bytes)
        .map_err(|_| "OS random generator failed")?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(DIGITS[(byte >> 4) as usize] as char);
        result.push(DIGITS[(byte & 15) as usize] as char);
    }
    result
}

fn load_seed(file: File) -> Result<Zeroizing<Vec<u8>>> {
    if !file.metadata()?.is_file() {
        return Err("identity is not a regular file".into());
    }
    let mut blob = Vec::new();
    file.take(MAX_BLOB as u64 + 1).read_to_end(&mut blob)?;
    if blob.len() > MAX_BLOB || !blob.starts_with(MAGIC) {
        return Err("invalid identity file format; existing identity preserved".into());
    }
    let seed = dpapi(&blob[MAGIC.len()..], false)?;
    if seed.len() != 32 {
        return Err("invalid Ed25519 seed length".into());
    }
    Ok(seed)
}

fn load(file: File) -> Result<String> {
    let seed = load_seed(file)?;
    fingerprint(&seed)
}

fn fingerprint(seed: &[u8]) -> Result<String> {
    if seed.len() != 32 {
        return Err("invalid Ed25519 seed length".into());
    }
    let key = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| "invalid Ed25519 seed")?;
    let digest = ring::digest::digest(&ring::digest::SHA256, key.public_key().as_ref());
    Ok(hex(digest.as_ref()))
}

fn load_or_create(path: &Path) -> Result<(String, bool)> {
    match File::open(path) {
        Ok(file) => return Ok((load(file)?, false)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let parent = path.parent().ok_or("identity has no parent directory")?;
    fs::create_dir_all(parent)?;
    let seed = random::<32>()?;
    let fingerprint = fingerprint(&*seed)?;
    let encrypted = dpapi(&*seed, true)?;
    if MAGIC.len() + encrypted.len() > MAX_BLOB {
        return Err("encrypted identity exceeds size limit".into());
    }

    // Publish a fully flushed ciphertext file without replacing an existing key.
    // NTFS hard-link creation is atomic and fails if the destination exists.
    let temp_path = parent.join(format!("identity-{}.tmp", hex(&*random::<16>()?)));
    let mut temp = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)?;
    let written = (|| -> io::Result<()> {
        temp.write_all(MAGIC)?;
        temp.write_all(&encrypted)?;
        temp.sync_all()
    })();
    drop(temp);
    let published = written.and_then(|()| fs::hard_link(&temp_path, path));
    let cleanup = fs::remove_file(&temp_path);
    if let Err(error) = cleanup {
        eprintln!("Encrypted temporary identity cleanup failed: {error}");
    }
    match published {
        Ok(()) => Ok((fingerprint, true)),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            Ok((load(File::open(path)?)?, false))
        }
        Err(error) => Err(error.into()),
    }
}

/// Public fingerprint only. Private Ed25519 material is never returned to the UI.
#[derive(Debug, PartialEq, Eq)]
pub struct LocalIdentity {
    pub fingerprint: String,
    pub created: bool,
}

fn prepare_at(path: &Path) -> Result<LocalIdentity> {
    let (fingerprint, created) = load_or_create(path)?;
    Ok(LocalIdentity {
        fingerprint,
        created,
    })
}

/// Idempotent first-run initialization for the interactive Windows user.
/// A present but damaged or unreadable identity is never replaced.
pub fn prepare_local() -> Result<LocalIdentity> {
    prepare_at(&identity_path()?)
}

pub(crate) fn password_storage_path()->Result<PathBuf>{
    identity_path()
}
pub(crate) fn protect_password_blob(input:&[u8])->Result<Zeroizing<Vec<u8>>>{
    dpapi(input,true)
}
pub(crate) fn unprotect_password_blob(input:&[u8])->Result<Zeroizing<Vec<u8>>>{
    dpapi(input,false)
}
fn identity_path() -> Result<PathBuf> {
    let root = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set")?;
    let root = PathBuf::from(root);
    if !root.is_absolute() {
        return Err("LOCALAPPDATA must be an absolute path".into());
    }
    Ok(root.join("EloneAl").join("Remote").join("identity.dpapi"))
}

pub(crate) fn registration_key() -> Result<Ed25519KeyPair> {
    let seed = load_seed(File::open(identity_path()?)?)?;
    Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|_| "invalid Ed25519 seed".into())
}

pub fn run() -> Result<()> {
    let path = identity_path()?;
    let identity = prepare_at(&path)?;
    println!(
        "Identity: {}",
        if identity.created {
            "CREATED"
        } else {
            "LOADED"
        }
    );
    println!("Public key fingerprint (SHA-256): {}", identity.fingerprint);
    println!("Key protection: Windows DPAPI (current user)");
    println!("Identity file: {}", path.display());
    println!("Registration: DISABLED");
    println!("Remote access: DISABLED");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip() {
        let seed = random::<32>().unwrap();
        let encrypted = dpapi(&*seed, true).unwrap();
        assert_ne!(encrypted.as_slice(), &*seed);
        assert_eq!(dpapi(&encrypted, false).unwrap().as_slice(), &*seed);
        let mut tampered = encrypted.to_vec();
        tampered[0] ^= 1;
        assert!(dpapi(&tampered, false).is_err());
    }

    #[test]
    fn identity_persists_and_corruption_does_not_replace_it() {
        let dir = std::env::temp_dir().join(format!(
            "eloneal-identity-test-{}",
            hex(&*random::<16>().unwrap())
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("identity.dpapi");
        let (first, created) = load_or_create(&path).unwrap();
        assert!(created);
        let (second, created) = load_or_create(&path).unwrap();
        assert!(!created);
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
        fs::write(&path, b"corrupted").unwrap();
        assert!(load_or_create(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"corrupted");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn gui_preparation_is_idempotent_and_preserves_damaged_identity() {
        let dir = std::env::temp_dir().join(format!(
            "eloneal-gui-identity-test-{}",
            hex(&*random::<16>().unwrap())
        ));
        let path = dir.join("EloneAl").join("Remote").join("identity.dpapi");
        let first = prepare_at(&path).unwrap();
        assert!(first.created);
        assert_eq!(first.fingerprint.len(), 64);
        assert!(path.is_file());

        let second = prepare_at(&path).unwrap();
        assert!(!second.created);
        assert_eq!(second.fingerprint, first.fingerprint);

        let ciphertext = fs::read(&path).unwrap();
        fs::write(&path, b"invalid protected identity").unwrap();
        assert!(prepare_at(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"invalid protected identity");
        fs::write(&path, ciphertext).unwrap();

        let restored = prepare_at(&path).unwrap();
        assert!(!restored.created);
        assert_eq!(restored.fingerprint, first.fingerprint);
        fs::remove_dir_all(dir).unwrap();
    }
}
