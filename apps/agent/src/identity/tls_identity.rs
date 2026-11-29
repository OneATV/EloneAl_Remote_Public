//! Native TLS key ownership for the trusted-device prototype.
//! No network call, certificate issuance, consent or UI command here.
//! The registration key is kept separate and never replaced.

use super::{dpapi, hex, identity_path, random, registration_key, Result, MAX_BLOB};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"EloneAlRemoteTlsIdentity/1";
const DOMAIN: &[u8] = b"EloneAlRemote/TLS-enrollment/1\0";

/// Endpoint-owned, DPAPI-protected Ed25519 key, not a certificate.
/// Deliberately not Debug, Clone or Serialize.
pub struct LocalTlsIdentity {
    registration_public: [u8; 32],
    tls_public: [u8; 32],
    pkcs8: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy)]
pub struct EnrollmentProof {
    pub registration_public: [u8; 32],
    pub tls_public: [u8; 32],
    pub registration_signature: [u8; 64],
    pub tls_signature: [u8; 64],
}

fn public(key: &Ed25519KeyPair) -> Result<[u8; 32]> {
    Ok(key.public_key().as_ref().try_into()?)
}

fn parse_key(bytes: &[u8]) -> Result<Ed25519KeyPair> {
    Ed25519KeyPair::from_pkcs8(bytes).map_err(|_| "invalid TLS PKCS8 key".into())
}

fn load(file: File, registration_public: [u8; 32]) -> Result<LocalTlsIdentity> {
    if !file.metadata()?.is_file() {
        return Err("TLS identity is not a regular file".into());
    }
    let mut blob = Vec::new();
    file.take(MAX_BLOB as u64 + 1).read_to_end(&mut blob)?;
    if blob.len() > MAX_BLOB || !blob.starts_with(MAGIC) {
        return Err("invalid TLS identity; existing file preserved".into());
    }
    let plaintext = dpapi(&blob[MAGIC.len()..], false)?;
    if plaintext.len() <= 32 || plaintext[..32] != registration_public {
        return Err("TLS identity belongs to a different registration".into());
    }
    let pkcs8 = Zeroizing::new(plaintext[32..].to_vec());
    let key = parse_key(&pkcs8)?;
    let tls_public = public(&key)?;
    if tls_public == registration_public {
        return Err("registration and TLS keys must differ".into());
    }
    Ok(LocalTlsIdentity {
        registration_public,
        tls_public,
        pkcs8,
    })
}

fn prepare_at(path: &Path, registration_public: [u8; 32]) -> Result<LocalTlsIdentity> {
    match File::open(path) {
        Ok(file) => return load(file, registration_public),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let parent = path.parent().ok_or("missing TLS identity directory")?;
    // Registration must already exist; do not create a new registration.
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "TLS key generation failed")?;
    let mut plain = Zeroizing::new(Vec::with_capacity(32 + key.as_ref().len()));
    plain.extend_from_slice(&registration_public);
    plain.extend_from_slice(key.as_ref());
    let encrypted = dpapi(&plain, true)?;
    if MAGIC.len() + encrypted.len() > MAX_BLOB {
        return Err("protected TLS identity too large".into());
    }
    let tmp = parent.join(format!("tls-{}.tmp", hex(&*random::<16>()?)));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let written = (|| -> io::Result<()> {
        file.write_all(MAGIC)?;
        file.write_all(&encrypted)?;
        file.sync_all()
    })();
    drop(file);
    let published = written.and_then(|()| fs::hard_link(&tmp, path));
    let _ = fs::remove_file(&tmp);
    match published {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err.into()),
    }
    load(File::open(path)?, registration_public)
}

/// Intended to be called automatically by the native provisioning worker.
/// No new identity is created if the registration key is missing or damaged.
pub fn prepare_local() -> Result<LocalTlsIdentity> {
    let registration = registration_key()?;
    let path = identity_path()?.with_file_name("tls-identity.dpapi");
    prepare_at(&path, public(&registration)?)
}

// Stage 7 consumes the same already-loaded registration key that
// will authenticate control. No second registration read or key creation.
#[cfg(feature = "stage7-native-candidate")]
pub(super) fn load_existing_stage7(registration:&Ed25519KeyPair)->Result<LocalTlsIdentity>{
    let path=identity_path()?.with_file_name("tls-identity.dpapi");
    load(File::open(path)?,public(registration)?)
}

// Explicitly invoked ignored acceptance test only. Never create or replace keys.
#[cfg(test)]
pub(super) fn load_existing_for_replay() -> Result<LocalTlsIdentity> {
    let registration = registration_key()?;
    let path = identity_path()?.with_file_name("tls-identity.dpapi");
    load(File::open(path)?, public(&registration)?)
}

fn message(
    device_id: [u8; 9],
    deployment: [u8; 32],
    challenge: [u8; 32],
    registration_public: [u8; 32],
    tls_public: [u8; 32],
) -> Result<Vec<u8>> {
    if !matches!(device_id[0], b'1'..=b'9')
        || !device_id.iter().all(u8::is_ascii_digit)
        || deployment == [0; 32]
        || challenge == [0; 32]
        || registration_public == tls_public
        || registration_public == [0; 32]
        || tls_public == [0; 32]
    {
        return Err("invalid enrollment context".into());
    }
    let mut out = Vec::with_capacity(DOMAIN.len() + 137);
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(&device_id);
    out.extend_from_slice(&deployment);
    out.extend_from_slice(&challenge);
    out.extend_from_slice(&registration_public);
    out.extend_from_slice(&tls_public);
    Ok(out)
}

impl LocalTlsIdentity {
    pub fn registration_public(&self) -> [u8; 32] {
        self.registration_public
    }

    pub fn tls_public(&self) -> [u8; 32] {
        self.tls_public
    }

    pub(super) fn copy_tls_private_key(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.pkcs8.to_vec()).into()
    }

    /// Native rustls key only. Never serialize or export this to the UI.
    pub fn into_tls_private_key(mut self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(std::mem::take(&mut *self.pkcs8)).into()
    }

    /// Caller must obtain the one-use challenge and deployment ID from
    /// the independently authenticated authority, never from the relay.
    /// Proof is not a session grant or certificate issuance request by itself.
    pub fn enrollment_proof(
        &self,
        device_id: [u8; 9],
        deployment: [u8; 32],
        challenge: [u8; 32],
    ) -> Result<EnrollmentProof> {
        let registration = registration_key()?;
        self.proof_with(&registration, device_id, deployment, challenge)
    }

    pub(super) fn proof_with(
        &self,
        registration: &Ed25519KeyPair,
        device_id: [u8; 9],
        deployment: [u8; 32],
        challenge: [u8; 32],
    ) -> Result<EnrollmentProof> {
        if public(registration)? != self.registration_public {
            return Err("registration changed".into());
        }
        let key = parse_key(&self.pkcs8)?;
        let msg = message(device_id, deployment, challenge, self.registration_public, self.tls_public)?;
        Ok(EnrollmentProof {
            registration_public: self.registration_public,
            tls_public: self.tls_public,
            registration_signature: registration.sign(&msg).as_ref().try_into()?,
            tls_signature: key.sign(&msg).as_ref().try_into()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{UnparsedPublicKey, ED25519};

    #[test]
    fn tls_identity_persists_and_binds_registration() {
        let dir = std::env::temp_dir().join(format!(
            "eloneal-tls-test-{}",
            hex(&*random::<16>().unwrap())
        ));
        fs::create_dir(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let path = dir.join("tls-identity.dpapi");
        let registration = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let reg_public = public(&registration).unwrap();
        let first = prepare_at(&path, reg_public).unwrap();
        let ciphertext = fs::read(&path).unwrap();
        let second = prepare_at(&path, reg_public).unwrap();
        assert_eq!(first.tls_public(), second.tls_public());
        assert_ne!(first.tls_public(), reg_public);
        assert_eq!(ciphertext, fs::read(&path).unwrap());
        let proof = second.proof_with(&registration, *b"123456789", [8; 32], [9; 32]).unwrap();
        let msg = message(*b"123456789", [8; 32], [9; 32], proof.registration_public, proof.tls_public).unwrap();
        UnparsedPublicKey::new(&ED25519, proof.registration_public)
            .verify(&msg, &proof.registration_signature).unwrap();
        UnparsedPublicKey::new(&ED25519, proof.tls_public)
            .verify(&msg, &proof.tls_signature).unwrap();
        assert!(second.proof_with(&registration, *b"123456789", [8; 32], [0; 32]).is_err());
        assert!(prepare_at(&path, [4; 32]).is_err());
        assert_eq!(ciphertext, fs::read(&path).unwrap());
        fs::write(&path, b"corrupt").unwrap();
        assert!(prepare_at(&path, reg_public).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"corrupt");
    }
}

#[cfg(feature="stage7-native-candidate")]
pub(super) fn prepare_stage7(registration:&Ed25519KeyPair)->Result<LocalTlsIdentity>{
    let path=identity_path()?.with_file_name("tls-identity.dpapi");
    prepare_at(&path,public(registration)?)
}
