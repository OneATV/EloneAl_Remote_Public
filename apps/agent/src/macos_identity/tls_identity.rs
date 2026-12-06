//! Keychain-backed independent TLS identity, bound to registration.
use super::{add_item, load_item, registration_key, Result};
use ring::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;
const ACCOUNT: &[u8] = b"device-tls-pkcs8-v1";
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


pub fn prepare_local() -> Result<LocalTlsIdentity> {
    let registration_public = public(&registration_key()?)?;
    if load_item(ACCOUNT, 16384)?.is_none() {
        let generated = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| "TLS key generation failed")?;
        let key = Zeroizing::new(generated.as_ref().to_vec());
        let mut data = Zeroizing::new(registration_public.to_vec());
        data.extend_from_slice(&key);
        add_item(ACCOUNT, &data)?;
    }
    let data = load_item(ACCOUNT, 16384)?.ok_or("TLS Keychain item missing")?;
    if data.len() <= 32 || data[..32] != registration_public {
        return Err("TLS identity belongs to a different registration; existing key preserved".into());
    }
    let pkcs8 = Zeroizing::new(data[32..].to_vec());
    let tls_public = public(&parse_key(&pkcs8)?)?;
    if tls_public == registration_public { return Err("TLS and registration keys must differ".into()); }
    Ok(LocalTlsIdentity { registration_public, tls_public, pkcs8 })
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

