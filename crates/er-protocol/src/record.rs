//! Pure, allocation-free ERDP/1 record decoder (DRAFT, OFFLINE ONLY).
//!
//! Parses lengths and public routing metadata. It does NOT authenticate
//! endpoints, verify E2E ciphertext, decide capabilities, track replay,
//! negotiate versions, or authorize media/input. Even a structurally valid
//! record MUST be rejected by the eventual live pipeline unless separate
//! independently reviewed identity, cryptographic and consent gates pass.

use crate::{ERDP_HEADER_LEN, ERDP_MAGIC, ERDP_MAJOR, ERDP_MINOR};

/// Conservative first-version limit per opaque ciphertext *chunk*, not frame.
/// Larger media frames must be chunked under a separately reviewed contract.
pub const MAX_OPAQUE_PAYLOAD: usize = 64 * 1024;

/// Reserved v1.0 record kinds. This is a draft wire mapping; no live sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum RecordKind {
    SessionControl = 1,
    Input = 2,
    Video = 3,
    Cursor = 4,
}

impl TryFrom<u16> for RecordKind {
    type Error = RecordError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::SessionControl),
            2 => Ok(Self::Input),
            3 => Ok(Self::Video),
            4 => Ok(Self::Cursor),
            _ => Err(RecordError::UnknownKind),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    HeaderLength,
    Magic,
    Version,
    UnknownKind,
    Flags,
    SessionTag,
    StreamId,
    Sequence,
    PayloadLength,
    RecordLength,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordHeader {
    pub kind: RecordKind,
    /// Non-secret routing discriminator. Not proof of peer identity.
    pub session_tag: u64,
    pub stream_id: u32,
    /// Zero forbidden. Replay tracking must be enforced outside this codec.
    pub sequence: u64,
    pub payload_len: u32,
}

/// Borrows the exact, unmodified opaque payload; never decrypts or copies it.
#[derive(Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub header: RecordHeader,
    pub opaque_payload: &'a [u8],
}

fn read_u16(bytes: &[u8], start: usize) -> u16 {
    u16::from_be_bytes([bytes[start], bytes[start + 1]])
}

fn read_u32(bytes: &[u8], start: usize) -> u32 {
    u32::from_be_bytes([
        bytes[start],
        bytes[start + 1],
        bytes[start + 2],
        bytes[start + 3],
    ])
}

fn read_u64(bytes: &[u8], start: usize) -> u64 {
    u64::from_be_bytes([
        bytes[start],
        bytes[start + 1],
        bytes[start + 2],
        bytes[start + 3],
        bytes[start + 4],
        bytes[start + 5],
        bytes[start + 6],
        bytes[start + 7],
    ])
}

/// Only an exact 36-byte v1.0 header is accepted; extensions are not
/// negotiated in this draft. Size is checked before any indexed access.
pub fn parse_header(bytes: &[u8]) -> Result<RecordHeader, RecordError> {
    if bytes.len() != ERDP_HEADER_LEN {
        return Err(RecordError::HeaderLength);
    }
    if bytes[..4] != ERDP_MAGIC {
        return Err(RecordError::Magic);
    }
    if bytes[4] != ERDP_MAJOR || bytes[5] != ERDP_MINOR {
        return Err(RecordError::Version);
    }
    let kind = RecordKind::try_from(read_u16(bytes, 6))?;
    if read_u16(bytes, 8) != 0 {
        return Err(RecordError::Flags);
    }
    if usize::from(read_u16(bytes, 10)) != ERDP_HEADER_LEN {
        return Err(RecordError::HeaderLength);
    }
    let session_tag = read_u64(bytes, 12);
    if session_tag == 0 {
        return Err(RecordError::SessionTag);
    }
    let stream_id = read_u32(bytes, 20);
    if stream_id == 0 {
        return Err(RecordError::StreamId);
    }
    let sequence = read_u64(bytes, 24);
    if sequence == 0 {
        return Err(RecordError::Sequence);
    }
    let payload_len = read_u32(bytes, 32);
    if payload_len == 0 || u64::from(payload_len) > MAX_OPAQUE_PAYLOAD as u64 {
        return Err(RecordError::PayloadLength);
    }
    Ok(RecordHeader {
        kind,
        session_tag,
        stream_id,
        sequence,
        payload_len,
    })
}

/// Rejects incomplete, trailing, overlarge and incompatible records.
/// No packet buffers are allocated here. The caller owns transport framing,
/// AEAD authentication, peer binding, capability checks and replay state.
pub fn parse_record(bytes: &[u8]) -> Result<Record<'_>, RecordError> {
    if bytes.len() < ERDP_HEADER_LEN {
        return Err(RecordError::HeaderLength);
    }
    let header = parse_header(&bytes[..ERDP_HEADER_LEN])?;
    let wanted = ERDP_HEADER_LEN + header.payload_len as usize;
    if bytes.len() != wanted {
        return Err(RecordError::RecordLength);
    }
    Ok(Record {
        header,
        opaque_payload: &bytes[ERDP_HEADER_LEN..],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(kind: u16, body_size: usize) -> Vec<u8> {
        let mut record = vec![0u8; ERDP_HEADER_LEN + body_size];
        record[..4].copy_from_slice(&ERDP_MAGIC);
        record[4] = ERDP_MAJOR;
        record[5] = ERDP_MINOR;
        record[6..8].copy_from_slice(&kind.to_be_bytes());
        record[10..12].copy_from_slice(&(ERDP_HEADER_LEN as u16).to_be_bytes());
        record[12..20].copy_from_slice(&0x1122_3344_5566_7788_u64.to_be_bytes());
        record[20..24].copy_from_slice(&3_u32.to_be_bytes());
        record[24..32].copy_from_slice(&1_u64.to_be_bytes());
        record[32..36].copy_from_slice(&(body_size as u32).to_be_bytes());
        for (i, b) in record[ERDP_HEADER_LEN..].iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        record
    }

    #[test]
    fn canonical_header_and_borrowed_payload() {
        let bytes = candidate(3, 17);
        let parsed = parse_record(&bytes).unwrap();
        assert_eq!(parsed.header.kind, RecordKind::Video);
        assert_eq!(parsed.header.session_tag, 0x1122_3344_5566_7788);
        assert_eq!(parsed.header.stream_id, 3);
        assert_eq!(parsed.header.sequence, 1);
        assert_eq!(parsed.header.payload_len, 17);
        assert_eq!(parsed.opaque_payload, &bytes[ERDP_HEADER_LEN..]);
        assert!(std::ptr::eq(
            parsed.opaque_payload.as_ptr(),
            bytes[ERDP_HEADER_LEN..].as_ptr()
        ));
        assert_eq!(
            parse_header(&bytes[..ERDP_HEADER_LEN]).unwrap(),
            parsed.header
        );
        assert_eq!(bytes.len(), 53);
    }

    #[test]
    fn each_known_kind_is_structurally_valid_but_not_authorized() {
        for (number, expected) in [
            (1, RecordKind::SessionControl),
            (2, RecordKind::Input),
            (3, RecordKind::Video),
            (4, RecordKind::Cursor),
        ] {
            assert_eq!(
                parse_record(&candidate(number, 1)).unwrap().header.kind,
                expected
            );
        }
        for number in [0, 5, u16::MAX] {
            assert_eq!(
                parse_record(&candidate(number, 1)),
                Err(RecordError::UnknownKind)
            );
        }
    }

    #[test]
    fn rejects_wrong_versions_flags_extensions_and_identifiers() {
        let original = candidate(3, 8);
        let cases: &[(usize, u8, RecordError)] = &[
            (0, 0, RecordError::Magic),
            (4, 2, RecordError::Version),
            (5, 1, RecordError::Version),
            (8, 1, RecordError::Flags),
            (11, 37, RecordError::HeaderLength),
        ];
        for &(offset, value, expected) in cases {
            let mut bytes = original.clone();
            bytes[offset] = value;
            assert_eq!(parse_record(&bytes), Err(expected), "offset {offset}");
        }
        for (start, end, expected) in [
            (12, 20, RecordError::SessionTag),
            (20, 24, RecordError::StreamId),
            (24, 32, RecordError::Sequence),
        ] {
            let mut bytes = original.clone();
            bytes[start..end].fill(0);
            assert_eq!(parse_record(&bytes), Err(expected));
        }
    }

    #[test]
    fn declared_length_is_bounded_before_payload_access() {
        let max = candidate(3, MAX_OPAQUE_PAYLOAD);
        assert_eq!(
            parse_record(&max).unwrap().opaque_payload.len(),
            MAX_OPAQUE_PAYLOAD
        );

        let mut too_large = candidate(3, 1);
        too_large[32..36].copy_from_slice(&((MAX_OPAQUE_PAYLOAD as u32) + 1).to_be_bytes());
        assert_eq!(parse_record(&too_large), Err(RecordError::PayloadLength));

        let mut impossible = candidate(3, 1);
        impossible[32..36].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(parse_record(&impossible), Err(RecordError::PayloadLength));

        let mut empty = candidate(3, 1);
        empty[32..36].fill(0);
        assert_eq!(parse_record(&empty), Err(RecordError::PayloadLength));

        let mut short = candidate(3, 17);
        short.pop();
        assert_eq!(parse_record(&short), Err(RecordError::RecordLength));

        let mut trailing = candidate(3, 17);
        trailing.push(42);
        assert_eq!(parse_record(&trailing), Err(RecordError::RecordLength));

        for len in 0..ERDP_HEADER_LEN {
            assert_eq!(parse_record(&max[..len]), Err(RecordError::HeaderLength));
            assert_eq!(parse_header(&max[..len]), Err(RecordError::HeaderLength));
        }
        assert_eq!(parse_header(&max), Err(RecordError::HeaderLength));
    }

    #[test]
    fn byte_order_and_nonzero_sequence_do_not_imply_replay_protection() {
        let mut bytes = candidate(1, 1);
        bytes[24..32].copy_from_slice(&u64::MAX.to_be_bytes());
        let once = parse_record(&bytes).unwrap();
        let twice = parse_record(&bytes).unwrap();
        assert_eq!(once.header.sequence, u64::MAX);
        assert_eq!(once, twice); // Stateful replay checking MUST happen after authenticated E2E.
        bytes[24..32].fill(0);
        assert_eq!(parse_record(&bytes), Err(RecordError::Sequence));
    }

    #[test]
    fn deterministic_untrusted_byte_corpus_never_panics() {
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        for n in 0..3000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = ((state as usize) ^ n) % (ERDP_HEADER_LEN + 257);
            let mut bytes = vec![0u8; len];
            for value in &mut bytes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *value = state as u8;
            }
            let _ = parse_record(&bytes);
        }
    }

    #[test]
    fn rust_go_shared_structural_vectors() {
        // Identical source bytes and expected structural errors for both
        // languages. These bytes are synthetic and offer NO E2E auth.
        let fixture = include_str!("../../../protocol/testdata/erdp1_structural_v1.tsv");
        let mut seen = std::collections::HashSet::new();
        for (index, raw) in fixture.lines().enumerate() {
            let line = raw.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), 3, "fixture line {}", index + 1);
            assert!(seen.insert(fields[0]), "repeated fixture {}", fields[0]);
            let encoded = fields[2].as_bytes();
            assert_eq!(encoded.len() % 2, 0, "odd hex for {}", fields[0]);
            let mut data = Vec::with_capacity(encoded.len() / 2);
            for pair in encoded.as_chunks::<2>().0 {
                let hex = std::str::from_utf8(pair).expect("fixture ASCII");
                data.push(u8::from_str_radix(hex, 16).expect("fixture hex"));
            }
            match (fields[1], parse_record(&data)) {
                ("OK", Ok(record)) => assert!(!record.opaque_payload.is_empty()),
                (expected, Err(error)) if expected == format!("{error:?}") => {}
                (expected, observed) => {
                    panic!(
                        "fixture {} expected {expected}, got {observed:?}",
                        fields[0]
                    );
                }
            }
        }
        assert_eq!(seen.len(), 25);
    }
}
