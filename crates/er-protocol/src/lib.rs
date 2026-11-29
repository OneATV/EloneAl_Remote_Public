//! Draft ERDP/1 wire constants and an offline bounded record decoder.
//! No network relay, decryption, E2E authorization or capture is enabled.
pub const ERDP_MAGIC: [u8; 4] = *b"ELRM";
pub const ERDP_MAJOR: u8 = 1;
pub const ERDP_MINOR: u8 = 0;
pub const ERDP_HEADER_LEN: usize = 36;

pub mod media_assembly;
pub mod media_layout;
pub mod record;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_header_constants() {
        assert_eq!(ERDP_MAGIC, *b"ELRM");
        assert_eq!(ERDP_HEADER_LEN, 4 + 1 + 1 + 2 + 2 + 2 + 8 + 4 + 8 + 4);
    }
}
