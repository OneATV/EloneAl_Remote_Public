//! Synthetic diagnostic fixture. Not a TLS implementation or an authorization API.

mod pki;
mod state;

const BINDING_LEN: usize = 254;
const OFFER_LEN: usize = 286;
const CONTEXT_LEN: usize = 318;
const PREFIX: &[u8; 12] = b"EAL10CTX\x00\x01\x01\x00";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rejected;

type LabResult<T> = Result<T, Rejected>;

fn valid_id(id: &[u8]) -> bool {
    id.len() == 9 && id[0] != b'0' && id.iter().all(u8::is_ascii_digit)
}

fn nonzero(bytes: &[u8]) -> bool {
    bytes.iter().any(|&byte| byte != 0)
}

// Constructed from the independent local binding snapshot, not peer input.
struct Binding([u8; BINDING_LEN]);

impl Binding {
    fn from_local(bytes: [u8; BINDING_LEN]) -> LabResult<Self> {
        if &bytes[..12] != PREFIX
            || !valid_id(&bytes[12..21])
            || !valid_id(&bytes[21..30])
            || bytes[12..21] == bytes[21..30]
            || bytes[30..62] == bytes[62..94]
            || bytes[94..126] == bytes[126..158]
            || !bytes[30..]
                .as_chunks::<32>()
                .0
                .iter()
                .all(|chunk| nonzero(chunk))
        {
            return Err(Rejected);
        }
        Ok(Self(bytes))
    }

    // Nonces supplied by the eventual endpoint RNG; synthetic in codec tests.
    fn offer(&self, nonce: [u8; 32]) -> LabResult<Offer> {
        if !nonzero(&nonce) {
            return Err(Rejected);
        }
        let mut bytes = [0; OFFER_LEN];
        bytes[..BINDING_LEN].copy_from_slice(&self.0);
        bytes[BINDING_LEN..].copy_from_slice(&nonce);
        Ok(Offer(bytes))
    }

    fn accept_offer(&self, body: &[u8]) -> LabResult<Offer> {
        let bytes: [u8; OFFER_LEN] = body.try_into().map_err(|_| Rejected)?;
        if bytes[..BINDING_LEN] != self.0 || !nonzero(&bytes[BINDING_LEN..]) {
            return Err(Rejected);
        }
        Ok(Offer(bytes))
    }
}

struct Offer([u8; OFFER_LEN]);

impl Offer {
    fn challenge(&self, nonce: [u8; 32]) -> LabResult<Context> {
        if !nonzero(&nonce) || self.0[BINDING_LEN..] == nonce {
            return Err(Rejected);
        }
        let mut bytes = [0; CONTEXT_LEN];
        bytes[..OFFER_LEN].copy_from_slice(&self.0);
        bytes[OFFER_LEN..].copy_from_slice(&nonce);
        Ok(Context(bytes))
    }

    fn accept_challenge(&self, body: &[u8]) -> LabResult<Context> {
        let bytes: [u8; CONTEXT_LEN] = body.try_into().map_err(|_| Rejected)?;
        if bytes[..OFFER_LEN] != self.0
            || !nonzero(&bytes[OFFER_LEN..])
            || bytes[BINDING_LEN..OFFER_LEN] == bytes[OFFER_LEN..]
        {
            return Err(Rejected);
        }
        Ok(Context(bytes))
    }
}

// No mutable access or peer replacement once frozen.
struct Context([u8; CONTEXT_LEN]);

impl Context {
    fn verify(&self, body: &[u8]) -> LabResult<()> {
        if body != self.0 {
            return Err(Rejected);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Kind {
    Offer = 1,
    Challenge = 2,
    Confirm = 3,
    Decision = 4,
    Receipt = 5,
    Complete = 6,
}

impl Kind {
    fn len(self) -> usize {
        match self {
            Self::Offer => OFFER_LEN,
            Self::Decision => 1,
            Self::Challenge | Self::Confirm | Self::Receipt | Self::Complete => CONTEXT_LEN,
        }
    }

    fn header(self) -> [u8; 3] {
        let len = (self.len() as u16).to_be_bytes();
        [self as u8, len[0], len[1]]
    }

    fn validate_body(self, body: &[u8]) -> LabResult<()> {
        if body.len() != self.len() || (matches!(self, Self::Decision) && body[0] > 1) {
            return Err(Rejected);
        }
        Ok(())
    }
}

// One expected frame per receive state. The later TLS driver must drain
// the entire successful TLS processing batch before using finish().
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameError {
    Malformed,
    Tail,
}

struct Decoder {
    kind: Kind,
    header: [u8; 3],
    header_used: usize,
    body: [u8; CONTEXT_LEN],
    body_used: usize,
    failed: Option<FrameError>,
}

impl Decoder {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            header: [0; 3],
            header_used: 0,
            body: [0; CONTEXT_LEN],
            body_used: 0,
            failed: None,
        }
    }

    fn feed(&mut self, input: &[u8]) -> Result<(), FrameError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let result = self.consume(input);
        if let Err(error) = result {
            self.failed = Some(error);
        }
        result
    }

    fn consume(&mut self, input: &[u8]) -> Result<(), FrameError> {
        let n = (3 - self.header_used).min(input.len());
        self.header[self.header_used..self.header_used + n].copy_from_slice(&input[..n]);
        self.header_used += n;
        if self.header_used < 3 {
            return Ok(());
        }
        if self.header != self.kind.header() {
            return Err(FrameError::Malformed);
        }
        let rest = &input[n..];
        if rest.len() > self.kind.len() - self.body_used {
            return Err(FrameError::Tail);
        }
        self.body[self.body_used..self.body_used + rest.len()].copy_from_slice(rest);
        self.body_used += rest.len();
        if self.body_used == self.kind.len() {
            self.kind
                .validate_body(&self.body[..self.body_used])
                .map_err(|_| FrameError::Malformed)?;
        }
        Ok(())
    }

    fn finish(&self) -> LabResult<&[u8]> {
        if self.failed.is_some() || self.header_used != 3 || self.body_used != self.kind.len() {
            return Err(Rejected);
        }
        Ok(&self.body[..self.body_used])
    }
}

// All values are synthetic; full TLS, RNG, local prompts, deadlines and close
// rules are intentionally not exercised by these codec-only tests.
fn vector() -> [u8; CONTEXT_LEN] {
    let mut bytes = [0; CONTEXT_LEN];
    bytes[..12].copy_from_slice(PREFIX);
    bytes[12..21].copy_from_slice(b"123456789");
    bytes[21..30].copy_from_slice(b"987654321");
    for (chunk, value) in bytes[30..]
        .as_chunks_mut::<32>()
        .0
        .iter_mut()
        .zip([0x11, 0x22, 0x33, 0x44, 0x88, 0x99, 0x55, 0x66, 0x77])
    {
        chunk.fill(value);
    }
    bytes
}

fn binding() -> Binding {
    Binding::from_local(vector()[..BINDING_LEN].try_into().unwrap()).unwrap()
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn context_vector() {
    let expected = vector();
    let initiator = binding().offer([0x66; 32]).unwrap();
    assert_eq!(initiator.0, expected[..OFFER_LEN]);
    let target = binding().accept_offer(&initiator.0).unwrap();
    let challenge = target.challenge([0x77; 32]).unwrap();
    assert_eq!(challenge.0, expected);
    let context = initiator.accept_challenge(&challenge.0).unwrap();
    assert!(context.verify(&expected).is_ok());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn rejects_invalid_local_bindings() {
    let original = binding().0;
    for offset in [0, 8, 9, 10, 11] {
        let mut wrong = original;
        wrong[offset] ^= 1;
        assert!(Binding::from_local(wrong).is_err());
    }
    for (offset, value) in [(12, b'0'), (21, b'0'), (15, b'a'), (25, 0xff)] {
        let mut wrong = original;
        wrong[offset] = value;
        assert!(Binding::from_local(wrong).is_err());
    }
    for offset in (30..BINDING_LEN).step_by(32) {
        let mut wrong = original;
        wrong[offset..offset + 32].fill(0);
        assert!(Binding::from_local(wrong).is_err());
    }
    for (start, len) in [(12, 9), (30, 32), (94, 32)] {
        let mut wrong = original;
        wrong.copy_within(start..start + len, start + len);
        assert!(Binding::from_local(wrong).is_err());
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn rejects_every_changed_binding_and_frozen_byte() {
    let expected = vector();
    let local = binding();
    let offer = local.offer([0x66; 32]).unwrap();
    let context = offer.accept_challenge(&expected).unwrap();
    for i in 0..CONTEXT_LEN {
        let mut wrong = expected;
        wrong[i] ^= 1;
        if i < BINDING_LEN {
            assert!(local.accept_offer(&wrong[..OFFER_LEN]).is_err());
        }
        if i < OFFER_LEN {
            assert!(offer.accept_challenge(&wrong).is_err());
        }
        assert!(context.verify(&wrong).is_err());
    }
    assert!(local.accept_offer(&expected[..OFFER_LEN - 1]).is_err());
    assert!(local.accept_offer(&expected[..OFFER_LEN + 1]).is_err());
    assert!(offer
        .accept_challenge(&expected[..CONTEXT_LEN - 1])
        .is_err());
    assert!(context.verify(&expected[..CONTEXT_LEN - 1]).is_err());
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn rejects_zero_and_reflected_nonces() {
    let local = binding();
    assert!(local.offer([0; 32]).is_err());
    let mut wrong = vector();
    wrong[BINDING_LEN..OFFER_LEN].fill(0);
    assert!(local.accept_offer(&wrong[..OFFER_LEN]).is_err());
    let offer = local.offer([0x66; 32]).unwrap();
    assert!(offer.challenge([0; 32]).is_err());
    assert!(offer.challenge([0x66; 32]).is_err());
    for value in [0, 0x66] {
        let mut wrong = vector();
        wrong[OFFER_LEN..].fill(value);
        assert!(offer.accept_challenge(&wrong).is_err());
    }
}

fn frames() -> [(Kind, Vec<u8>); 7] {
    let expected = vector();
    [
        (Kind::Offer, expected[..OFFER_LEN].to_vec()),
        (Kind::Challenge, expected.to_vec()),
        (Kind::Confirm, expected.to_vec()),
        (Kind::Decision, vec![0]),
        (Kind::Decision, vec![1]),
        (Kind::Receipt, expected.to_vec()),
        (Kind::Complete, expected.to_vec()),
    ]
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn exact_frame_headers_and_all_split_points() {
    let headers = [
        [1, 1, 0x1e],
        [2, 1, 0x3e],
        [3, 1, 0x3e],
        [4, 0, 1],
        [4, 0, 1],
        [5, 1, 0x3e],
        [6, 1, 0x3e],
    ];
    for ((kind, body), header) in frames().into_iter().zip(headers) {
        assert_eq!(kind.header(), header);
        let wire = [header.as_slice(), body.as_slice()].concat();
        for split in 0..=wire.len() {
            let mut decoder = Decoder::new(kind);
            decoder.feed(&wire[..split]).unwrap();
            if split < wire.len() {
                assert!(decoder.finish().is_err());
            }
            decoder.feed(&wire[split..]).unwrap();
            assert_eq!(decoder.finish().unwrap(), body);
        }
        let mut decoder = Decoder::new(kind);
        for byte in &wire {
            decoder.feed(std::slice::from_ref(byte)).unwrap();
        }
        assert_eq!(decoder.finish().unwrap(), body);
    }
}

#[test]
#[ignore = "isolated G0-LAB runner only"]
fn malformed_frames_are_sticky_failures() {
    for (kind, body) in frames() {
        let header = kind.header();
        let wire = [header.as_slice(), body.as_slice()].concat();
        for wrong_type in 0..=u8::MAX {
            if wrong_type == kind as u8 {
                continue;
            }
            let mut decoder = Decoder::new(kind);
            assert!(decoder.feed(&[wrong_type, header[1], header[2]]).is_err());
            assert!(decoder.feed(&wire).is_err());
            assert!(decoder.finish().is_err());
        }
        for len in [0_u16, 2, 285, 287, 317, 319, u16::MAX] {
            let [hi, lo] = len.to_be_bytes();
            let mut decoder = Decoder::new(kind);
            assert!(decoder.feed(&[kind as u8, hi, lo]).is_err());
            assert!(decoder.finish().is_err());
        }
        let mut decoder = Decoder::new(kind);
        let with_tail = [wire.as_slice(), &[0]].concat();
        assert!(decoder.feed(&with_tail).is_err());
        assert!(decoder.finish().is_err());
        let mut decoder = Decoder::new(kind);
        decoder.feed(&wire).unwrap();
        assert!(decoder.feed(&wire).is_err());
        assert!(decoder.finish().is_err());
    }
    for value in 2..=u8::MAX {
        let mut decoder = Decoder::new(Kind::Decision);
        assert!(decoder.feed(&[4, 0, 1, value]).is_err());
        assert!(decoder.finish().is_err());
    }
}
