use reqwest::blocking::Client;
use reqwest::{redirect::Policy, StatusCode};
use serde::Deserialize;
use std::error::Error;
use std::io::Read;
use std::time::Duration;
use url::{Host, Url};

const MAX_BODY: u64 = 4096;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub name: String,
    pub version: String,
    pub server_identity: String,
    pub remote_access_enabled: bool,
    pub registration_enabled: bool,
}

pub(crate) fn endpoint(address: &str) -> Result<(Url, String), Box<dyn Error>> {
    let mut url = Url::parse(address)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("expected an HTTPS origin without credentials, path, query or fragment".into());
    }
    let hostname = match url.host() {
        Some(Host::Domain(name)) if !name.is_empty() && !name.ends_with('.') => name.to_owned(),
        _ => return Err("server address must use a DNS hostname".into()),
    };
    url.set_path("/v1/hello");
    Ok((url, hostname))
}

fn validate_reply(body: &[u8], hostname: &str) -> Result<Hello, Box<dyn Error>> {
    if body.len() as u64 > MAX_BODY {
        return Err("hello response exceeds the 4096-byte limit".into());
    }
    let hello: Hello = serde_json::from_slice(body)?;
    if hello.name != "eloneal-remote" {
        return Err("unexpected server name".into());
    }
    if !matches!(
        hello.version.as_str(),
        "0.1.0-alpha.3"
            | "0.1.0-alpha.4"
            | "0.1.0-alpha.5"
            | "0.1.0-alpha.6"
            | "0.1.0-alpha.7"
            | "0.1.0-alpha.8"
            | "0.1.0-alpha.9"
    ) {
        return Err("unsupported diagnostic server version".into());
    }
    if hello.server_identity != hostname {
        return Err("hello server identity does not match the configured hostname".into());
    }
    if hello.remote_access_enabled
        || (hello.registration_enabled
            && !matches!(
                hello.version.as_str(),
                "0.1.0-alpha.6" | "0.1.0-alpha.7" | "0.1.0-alpha.8" | "0.1.0-alpha.9"
            ))
    {
        return Err("server advertises capabilities unsupported by this diagnostic agent".into());
    }
    Ok(hello)
}

pub(crate) fn client() -> Result<Client, Box<dyn Error>> {
    Ok(Client::builder()
        .https_only(true)
        .use_rustls_tls()
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()?)
}

pub fn probe(address: &str) -> Result<Hello, Box<dyn Error>> {
    let (url, hostname) = endpoint(address)?;
    probe_with(&client()?, url, &hostname)
}

pub(crate) fn probe_with(
    client: &Client,
    url: Url,
    hostname: &str,
) -> Result<Hello, Box<dyn Error>> {
    let response = client
        .get(url)
        .header("Accept", "application/json")
        .send()?;
    if response.status() != StatusCode::OK {
        return Err(format!("unexpected HTTP status: {}", response.status()).into());
    }
    let mut body = Vec::new();
    response.take(MAX_BODY + 1).read_to_end(&mut body)?;
    validate_reply(&body, hostname)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "example.com";
    const GOOD: &str = r#"{"name":"eloneal-remote","version":"0.1.0-alpha.3","server_identity":"example.com","remote_access_enabled":false,"registration_enabled":false}"#;

    #[test]
    fn endpoint_is_https_origin() {
        let (url, host) = endpoint("https://example.com:43871").unwrap();
        assert_eq!(host, HOST);
        assert_eq!(url.as_str(), "https://example.com:43871/v1/hello");
        for input in [
            "http://example.com:43871",
            "https://127.0.0.1:43871",
            "https://[::1]:43871",
            "https://user:pass@example.com",
            "https://example.com/other",
            "https://example.com/?q=1",
            "https://example.com/#fragment",
        ] {
            assert!(endpoint(input).is_err(), "{input}");
        }
    }

    #[test]
    fn accepts_known_diagnostic_servers() {
        assert!(validate_reply(GOOD.as_bytes(), HOST).is_ok());
        for version in [
            "alpha.4", "alpha.5", "alpha.6", "alpha.7", "alpha.8", "alpha.9",
        ] {
            let next = GOOD.replace("alpha.3", version);
            assert!(validate_reply(next.as_bytes(), HOST).is_ok());
        }
    }

    #[test]
    fn alpha9_registration_capability_is_compatible() {
        let next = GOOD.replace("alpha.3", "alpha.9").replace(
            "\"registration_enabled\":false",
            "\"registration_enabled\":true",
        );
        assert!(validate_reply(next.as_bytes(), HOST).is_ok());
        let unsafe_reply = next.replace(
            "\"remote_access_enabled\":false",
            "\"remote_access_enabled\":true",
        );
        assert!(validate_reply(unsafe_reply.as_bytes(), HOST).is_err());
    }

    #[test]
    fn rejects_invalid_identity_and_capabilities() {
        assert!(validate_reply(GOOD.as_bytes(), "other.example.com").is_err());
        for input in [
            GOOD.replace("eloneal-remote", "other"),
            GOOD.replace("alpha.3", "alpha.99"),
            GOOD.replace(
                "remote_access_enabled\":false",
                "remote_access_enabled\":true",
            ),
            GOOD.replace(
                "registration_enabled\":false",
                "registration_enabled\":true",
            ),
            GOOD.replace(",\"registration_enabled\":false", ""),
            GOOD.replace("\"name\":", "\"unexpected\":0,\"name\":"),
            String::from("not JSON"),
        ] {
            assert!(validate_reply(input.as_bytes(), HOST).is_err(), "{input}");
        }
        assert!(validate_reply(&vec![b' '; MAX_BODY as usize + 1], HOST).is_err());
    }
}
