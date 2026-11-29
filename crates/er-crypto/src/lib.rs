//! Cryptographic building blocks. The Quick Access entry remains fail closed.
//! DO NOT replace with hand-written AEAD/PAKE implementations.
pub mod trusted_tls;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    NotImplemented,
}

/// Intentionally rejects session establishment until reviewed handshake exists.
pub fn establish_secure_session() -> Result<(), CryptoError> {
    Err(CryptoError::NotImplemented)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_access_disabled_by_default() {
        assert_eq!(establish_secure_session(), Err(CryptoError::NotImplemented));
    }
}

#[cfg(test)]
mod e2e_lab;
