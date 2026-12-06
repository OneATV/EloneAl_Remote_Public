//! Explicit, allowlisted pilot registration. No remote session is created.
use crate::hello;
#[cfg(windows)]
use crate::identity;
#[cfg(target_os = "macos")]
use crate::macos_identity as identity;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use reqwest::{blocking::Client, StatusCode};
use ring::signature::KeyPair;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use std::{error::Error, io::Read};
use url::Url;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    challenge_id: String,
    nonce: String,
    server_identity: String,
    expires_in_seconds: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    device_id: String,
    created: bool,
}

fn post<T: DeserializeOwned>(
    client: &Client,
    mut url: Url,
    path: &str,
    body: serde_json::Value,
) -> Result<(StatusCode, T)> {
    url.set_path(path);
    let response = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .body(serde_json::to_vec(&body)?)
        .send()?;
    let status = response.status();
    if status != StatusCode::OK && status != StatusCode::CREATED {
        return Err(format!("registration pilot returned HTTP {status}").into());
    }
    let mut bytes = Vec::new();
    response.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err("registration response exceeds limit".into());
    }
    Ok((status, serde_json::from_slice(&bytes)?))
}

fn transcript(ch: &Challenge, hostname: &str, pk: &str) -> Result<String> {
    if ch.server_identity != hostname
        || ch.expires_in_seconds != 60
        || ch.challenge_id.len() != 32
        || !ch
            .challenge_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid challenge identity, ID or lifetime".into());
    }
    let nonce = URL_SAFE_NO_PAD.decode(&ch.nonce)?;
    if nonce.len() != 32 || URL_SAFE_NO_PAD.encode(&nonce) != ch.nonce {
        return Err("invalid challenge nonce".into());
    }
    Ok(format!(
        "EloneAl-Remote/quick-register/v1\n{}\n{}\n{}\n{}",
        hostname, ch.challenge_id, ch.nonce, pk
    ))
}

fn validate_registration(status: StatusCode, reply: &Registration) -> Result<()> {
    let id = reply.device_id.as_bytes();
    if id.len() != 9
        || id[0] == b'0'
        || !id.iter().all(u8::is_ascii_digit)
        || (reply.created && status != StatusCode::CREATED)
        || (!reply.created && status != StatusCode::OK)
    {
        return Err("invalid device ID or registration status".into());
    }
    Ok(())
}

/// Verified registration response, never a proof of consent or remote access.
#[derive(Debug, PartialEq, Eq)]
pub struct RegisteredDevice {
    pub device_id: String,
    pub created: bool,
}

/// Explicit server-side pilot enrollment using an existing local DPAPI identity.
/// A missing identity is NOT generated here. The server's fingerprint/IP
/// admission policy and proof-of-possession checks remain authoritative.
pub fn register(address: &str) -> Result<RegisteredDevice> {
    let (url, hostname) = hello::endpoint(address)?;
    let client = hello::client()?;
    let verified = hello::probe_with(&client, url.clone(), &hostname)?;
    if !matches!(
        verified.version.as_str(),
        "0.1.0-alpha.6" | "0.1.0-alpha.7" | "0.1.0-alpha.8" | "0.1.0-alpha.9"
    ) || !verified.registration_enabled
    {
        return Err("server has not enabled the compatible registration pilot".into());
    }
    // Windows loads an existing DPAPI identity; macOS initializes Keychain on explicit registration.
    #[cfg(windows)]
    let key = identity::registration_key()?;
    #[cfg(target_os = "macos")]
    let key = identity::prepare_registration_key()?;
    let pk = URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
    let (status, challenge): (_, Challenge) = post(
        &client,
        url.clone(),
        "/v1/devices/challenge",
        json!({"public_key": pk}),
    )?;
    if status != StatusCode::OK {
        return Err("unexpected challenge status".into());
    }
    let message = transcript(&challenge, &hostname, &pk)?;
    let signature = URL_SAFE_NO_PAD.encode(key.sign(message.as_bytes()).as_ref());
    // Only purpose-made support ZIPs have a seven-day ID.
    // Normal operator, standalone Host-only and Host Standard registrations
    // use the original permanent-ID request shape (no "temporary" key).
    // Host-only controls access rights independently of ID lifetime.
    #[cfg(windows)]
    let is_temporary_host = cfg!(feature = "host-isolation")
        && !cfg!(feature = "host-standard")
        && crate::host_profile::read()?.is_some();
    #[cfg(target_os = "macos")]
    let is_temporary_host = false;
    let mut registration_body = json!({
        "challenge_id": challenge.challenge_id,
        "public_key": pk,
        "signature": signature,
    });
    if is_temporary_host {
        registration_body["temporary"] = json!(true);
    }
    let (status, reply): (_, Registration) = post(
        &client,
        url,
        "/v1/devices/register",
        registration_body,
    )?;
    validate_registration(status, &reply)?;
    Ok(RegisteredDevice {
        device_id: reply.device_id,
        created: reply.created,
    })
}

/// Keep the existing CLI behavior by using the same verified registration.
pub fn run(address: &str) -> Result<()> {
    let (_, hostname) = hello::endpoint(address)?;
    let device = register(address)?;
    println!("Server certificate: verified");
    println!("Server identity: {hostname}");
    println!("Device ID: {}", device.device_id);
    println!("New registration: {}", device.created);
    println!("Remote access: DISABLED");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_binds_server_and_has_no_trailing_lf() {
        let mut ch = Challenge {
            challenge_id: "0123456789abcdef0123456789abcdef".into(),
            nonce: URL_SAFE_NO_PAD.encode([0u8; 32]),
            server_identity: "test.example".into(),
            expires_in_seconds: 60,
        };
        let pk = URL_SAFE_NO_PAD.encode([1u8; 32]);
        let expected = [
            "EloneAl-Remote/quick-register/v1",
            "test.example",
            &ch.challenge_id,
            &ch.nonce,
            &pk,
        ]
        .join("\n");
        assert_eq!(transcript(&ch, "test.example", &pk).unwrap(), expected);
        assert!(transcript(&ch, "other.example", &pk).is_err());
        ch.nonce.push('=');
        assert!(transcript(&ch, "test.example", &pk).is_err());
    }

    #[test]
    fn validates_id_and_http_status() {
        let mut reply = Registration {
            device_id: "847291563".into(),
            created: true,
        };
        assert!(validate_registration(StatusCode::CREATED, &reply).is_ok());
        assert!(validate_registration(StatusCode::OK, &reply).is_err());
        reply.created = false;
        assert!(validate_registration(StatusCode::OK, &reply).is_ok());
        reply.device_id = "047291563".into();
        assert!(validate_registration(StatusCode::OK, &reply).is_err());
    }
}

#[cfg(feature="stage7-native-candidate")]
pub(crate) fn register_stage7(address:&str,roots:Vec<rustls::pki_types::CertificateDer<'static>>,
    time:std::sync::Arc<crate::stage7_native_owner::Stage7Time>,
    key:&ring::signature::Ed25519KeyPair)->Result<RegisteredDevice>{
    let (url,hostname)=hello::endpoint(address)?;
    let (client,verifier)=identity::tls_desktop::stage7_http_client(roots,time)?;
    verifier.begin_exchange().map_err(|_|"registration clock denied")?;
    let verified=hello::probe_with(&client,url.clone(),&hostname)?;
    verifier.check(true).map_err(|_|"registration server denied")?;
    if !verified.registration_enabled{return Err("registration disabled on server".into());}
    let pk=URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
    verifier.begin_exchange().map_err(|_|"registration clock denied")?;
    let (status,ch):(_,Challenge)=post(&client,url.clone(),"/v1/devices/challenge",json!({"public_key":pk}))?;
    verifier.check(true).map_err(|_|"registration server denied")?;
    if status!=StatusCode::OK{return Err("unexpected challenge status".into());}
    let message=transcript(&ch,&hostname,&pk)?;
    let signature=URL_SAFE_NO_PAD.encode(key.sign(message.as_bytes()).as_ref());
    verifier.begin_exchange().map_err(|_|"registration clock denied")?;
    let (status,reply):(_,Registration)=post(&client,url,"/v1/devices/register",
        json!({"challenge_id":ch.challenge_id,"public_key":pk,"signature":signature}))?;
    verifier.check(true).map_err(|_|"registration server denied")?;
    validate_registration(status,&reply)?;
    Ok(RegisteredDevice{device_id:reply.device_id,created:reply.created})
}
