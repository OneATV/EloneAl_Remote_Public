//! Bounded local fragmentation and assembly of one encoded image.
//!
//! This is a native media building block, not a wire format, codec, session
//! authority or authentication mechanism. A future authenticated native
//! owner must validate phase, peer, stream, freshness and resource charges
//! before calling it. It is not connected to the diagnostic runtime.
//! No allocations, I/O, callbacks, clocks or crypto operations occur here.

pub const MAX_ENCODED_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_FRAME_FRAGMENTS: usize = 128;
pub const MAX_FRAGMENT_BYTES: usize = crate::record::MAX_OPAQUE_PAYLOAD;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssemblyError {
    InvalidFrame,
    WrongFrame,
    WrongOffset,
    FragmentLength,
    TooManyFragments,
    FrameOverflow,
    Incomplete,
    Failed,
}

/// Owns an exclusive borrow of exactly one pre-reserved encoded frame buffer.
/// The caller accounts for its actual capacity and all external allocations.
/// No Clone/Debug implementation exposes or duplicates the image.
pub struct FrameAssembly<'a> {
    buffer: Option<&'a mut [u8]>,
    frame_id: u64,
    written: usize,
    fragments: usize,
    failed: bool,
}

impl<'a> FrameAssembly<'a> {
    /// The slice length is the already validated exact encoded frame length.
    /// It may not exceed the local presentation budget. No wire schema is
    /// implied by this API. A rejected constructor does not touch the slice.
    pub fn new(frame_id: u64, buffer: &'a mut [u8]) -> Result<Self, AssemblyError> {
        if frame_id == 0 || buffer.is_empty() || buffer.len() > MAX_ENCODED_FRAME_BYTES {
            return Err(AssemblyError::InvalidFrame);
        }
        Ok(Self {
            buffer: Some(buffer),
            frame_id,
            written: 0,
            fragments: 0,
            failed: false,
        })
    }

    /// Append only the next contiguous fragment of this exact frame.
    /// Any error is terminal for this assembler; no resynchronization.
    pub fn append(
        &mut self,
        frame_id: u64,
        offset: usize,
        bytes: &[u8],
    ) -> Result<(), AssemblyError> {
        if self.failed {
            return Err(AssemblyError::Failed);
        }
        let result = self.append_checked(frame_id, offset, bytes);
        if result.is_err() {
            self.failed = true;
            self.clear();
        }
        result
    }

    fn append_checked(
        &mut self,
        frame_id: u64,
        offset: usize,
        bytes: &[u8],
    ) -> Result<(), AssemblyError> {
        if frame_id != self.frame_id {
            return Err(AssemblyError::WrongFrame);
        }
        if offset != self.written {
            return Err(AssemblyError::WrongOffset);
        }
        if bytes.is_empty() || bytes.len() > MAX_FRAGMENT_BYTES {
            return Err(AssemblyError::FragmentLength);
        }
        if self.fragments >= MAX_FRAME_FRAGMENTS {
            return Err(AssemblyError::TooManyFragments);
        }
        let end = offset
            .checked_add(bytes.len())
            .ok_or(AssemblyError::FrameOverflow)?;
        let buffer = self.buffer.as_deref_mut().ok_or(AssemblyError::Failed)?;
        if end > buffer.len() {
            return Err(AssemblyError::FrameOverflow);
        }
        buffer[offset..end].copy_from_slice(bytes);
        self.written = end;
        self.fragments += 1;
        Ok(())
    }

    /// Consume the assembler and transfer the borrow only on exact completion.
    /// The returned bytes are still encoded, not decoded/authorized pixels.
    /// Their owner retains the original resource charge until released.
    pub fn finish(mut self) -> Result<&'a [u8], AssemblyError> {
        if self.failed {
            return Err(AssemblyError::Failed);
        }
        if self.buffer.as_ref().map(|b| b.len()) != Some(self.written) {
            return Err(AssemblyError::Incomplete);
        }
        let buffer = self.buffer.take().ok_or(AssemblyError::Failed)?;
        Ok(buffer)
    }

    fn clear(&mut self) {
        if let Some(buffer) = self.buffer.as_deref_mut() {
            buffer.fill(0);
        }
    }
}

impl Drop for FrameAssembly<'_> {
    fn drop(&mut self) {
        // Discard incomplete/failed/abandoned frame bytes in this buffer.
        // Ordinary clearing, not a guarantee of cryptographic zeroization
        // or erasure of caller/OS/codec copies.
        self.clear();
    }
}

/// Errors before any fragment can be emitted by the local iterator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentPlanError {
    InvalidFrame,
    InvalidLimit,
    TooManyFragments,
}

/// A borrowed local fragment, not a serialized or authenticated record.
/// Deliberately neither Clone nor Debug: no implicit image duplication/logging.
pub struct FrameFragment<'a> {
    pub frame_id: u64,
    pub offset: usize,
    pub bytes: &'a [u8],
}

/// Split a caller-owned encoded frame without allocation or copying.
/// The caller supplies the usable content ceiling after accounting for
/// any future transport overhead. This iterator grants no send authority;
/// authorization, deadlines, resource charges and transport remain external.
pub struct FrameFragments<'a> {
    frame_id: u64,
    encoded: &'a [u8],
    limit: usize,
    offset: usize,
}

impl<'a> FrameFragments<'a> {
    pub fn new(
        frame_id: u64,
        encoded: &'a [u8],
        max_content_bytes: usize,
    ) -> Result<Self, FragmentPlanError> {
        if frame_id == 0 || encoded.is_empty() || encoded.len() > MAX_ENCODED_FRAME_BYTES {
            return Err(FragmentPlanError::InvalidFrame);
        }
        if max_content_bytes == 0 || max_content_bytes > MAX_FRAGMENT_BYTES {
            return Err(FragmentPlanError::InvalidLimit);
        }
        let count = 1 + (encoded.len() - 1) / max_content_bytes;
        if count > MAX_FRAME_FRAGMENTS {
            return Err(FragmentPlanError::TooManyFragments);
        }
        Ok(Self {
            frame_id,
            encoded,
            limit: max_content_bytes,
            offset: 0,
        })
    }
}

impl<'a> Iterator for FrameFragments<'a> {
    type Item = FrameFragment<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset == self.encoded.len() {
            return None;
        }
        let start = self.offset;
        let end = start + (self.encoded.len() - start).min(self.limit);
        self.offset = end;
        Some(FrameFragment {
            frame_id: self.frame_id,
            offset: start,
            bytes: &self.encoded[start..end],
        })
    }
}

impl std::iter::FusedIterator for FrameFragments<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_fragments_return_original_bytes() {
        let mut storage = [0; 6];
        let mut frame = FrameAssembly::new(7, &mut storage).unwrap();
        frame.append(7, 0, &[1, 2]).unwrap();
        frame.append(7, 2, &[3, 4, 5, 6]).unwrap();
        assert_eq!(frame.finish().unwrap(), &[1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn invalid_constructor_does_not_touch_storage() {
        let mut storage = [42];
        assert!(matches!(
            FrameAssembly::new(0, &mut storage),
            Err(AssemblyError::InvalidFrame)
        ));
        assert_eq!(storage, [42]);
        assert!(matches!(
            FrameAssembly::new(1, &mut []),
            Err(AssemblyError::InvalidFrame)
        ));
        let mut oversized = vec![0; MAX_ENCODED_FRAME_BYTES + 1];
        assert!(matches!(
            FrameAssembly::new(1, &mut oversized),
            Err(AssemblyError::InvalidFrame)
        ));
    }

    #[test]
    fn mixed_frame_is_terminal_and_clears_buffer() {
        let mut storage = [99; 4];
        let mut frame = FrameAssembly::new(7, &mut storage).unwrap();
        frame.append(7, 0, &[1, 2]).unwrap();
        assert_eq!(frame.append(8, 2, &[3, 4]), Err(AssemblyError::WrongFrame));
        assert_eq!(frame.append(7, 2, &[3, 4]), Err(AssemblyError::Failed));
        assert_eq!(frame.finish(), Err(AssemblyError::Failed));
        assert_eq!(storage, [0; 4]);
    }

    #[test]
    fn gaps_duplicates_overflow_and_empty_fragments_are_rejected() {
        for (offset, bytes, expected) in [
            (0, &[3][..], AssemblyError::WrongOffset),
            (3, &[3][..], AssemblyError::WrongOffset),
            (usize::MAX, &[3][..], AssemblyError::WrongOffset),
            (2, &[3, 4, 5][..], AssemblyError::FrameOverflow),
            (2, &[][..], AssemblyError::FragmentLength),
        ] {
            let mut storage = [99; 4];
            let mut frame = FrameAssembly::new(1, &mut storage).unwrap();
            frame.append(1, 0, &[1, 2]).unwrap();
            assert_eq!(frame.append(1, offset, bytes), Err(expected));
            drop(frame);
            assert_eq!(storage, [0; 4]);
        }
        let mut storage = vec![0; MAX_FRAGMENT_BYTES + 1];
        let bytes = vec![1; MAX_FRAGMENT_BYTES + 1];
        let mut frame = FrameAssembly::new(1, &mut storage).unwrap();
        assert_eq!(
            frame.append(1, 0, &bytes),
            Err(AssemblyError::FragmentLength)
        );
    }

    #[test]
    fn incomplete_or_abandoned_frame_is_discarded() {
        let mut storage = [99; 4];
        let mut frame = FrameAssembly::new(1, &mut storage).unwrap();
        frame.append(1, 0, &[1]).unwrap();
        assert_eq!(frame.finish(), Err(AssemblyError::Incomplete));
        assert_eq!(storage, [0; 4]);
        {
            let mut frame = FrameAssembly::new(2, &mut storage).unwrap();
            frame.append(2, 0, &[7, 8]).unwrap();
        }
        assert_eq!(storage, [0; 4]);
    }

    #[test]
    fn fragment_count_boundary() {
        let mut storage = [0; MAX_FRAME_FRAGMENTS];
        let mut frame = FrameAssembly::new(1, &mut storage).unwrap();
        for offset in 0..MAX_FRAME_FRAGMENTS {
            frame.append(1, offset, &[1]).unwrap();
        }
        assert_eq!(frame.finish().unwrap().len(), MAX_FRAME_FRAGMENTS);

        let mut storage = [0; MAX_FRAME_FRAGMENTS + 1];
        let mut frame = FrameAssembly::new(2, &mut storage).unwrap();
        for offset in 0..MAX_FRAME_FRAGMENTS {
            frame.append(2, offset, &[1]).unwrap();
        }
        assert_eq!(
            frame.append(2, MAX_FRAME_FRAGMENTS, &[1]),
            Err(AssemblyError::TooManyFragments)
        );
    }

    #[test]
    fn exact_frame_and_fragment_size_boundaries() {
        let mut storage = vec![0; MAX_ENCODED_FRAME_BYTES];
        let fragment = vec![42; MAX_FRAGMENT_BYTES];
        let mut frame = FrameAssembly::new(1, &mut storage).unwrap();
        for offset in (0..MAX_ENCODED_FRAME_BYTES).step_by(MAX_FRAGMENT_BYTES) {
            frame.append(1, offset, &fragment).unwrap();
        }
        let encoded = frame.finish().unwrap();
        assert_eq!(encoded.len(), MAX_ENCODED_FRAME_BYTES);
        assert!(encoded.iter().all(|&b| b == 42));
    }

    #[test]
    fn trailing_fragment_after_completion_invalidates_frame() {
        let mut storage = [0; 1];
        let mut frame = FrameAssembly::new(1, &mut storage).unwrap();
        frame.append(1, 0, &[1]).unwrap();
        assert_eq!(frame.append(1, 1, &[2]), Err(AssemblyError::FrameOverflow));
        assert_eq!(frame.finish(), Err(AssemblyError::Failed));
    }
}

#[cfg(test)]
mod fragment_tests {
    use super::*;

    #[test]
    fn fragment_round_trip_with_non_divisible_size() {
        let encoded = [1, 2, 3, 4, 5, 6, 7];
        let mut storage = [0; 7];
        let mut receiver = FrameAssembly::new(19, &mut storage).unwrap();
        let mut sender = FrameFragments::new(19, &encoded, 3).unwrap();
        for (offset, length) in [(0, 3), (3, 3), (6, 1)] {
            let fragment = sender.next().unwrap();
            assert_eq!(fragment.frame_id, 19);
            assert_eq!(fragment.offset, offset);
            assert_eq!(fragment.bytes.len(), length);
            assert_eq!(fragment.bytes.as_ptr(), encoded[offset..].as_ptr());
            receiver
                .append(fragment.frame_id, fragment.offset, fragment.bytes)
                .unwrap();
        }
        assert!(sender.next().is_none());
        assert!(sender.next().is_none());
        assert_eq!(receiver.finish().unwrap(), &encoded);
    }

    #[test]
    fn invalid_frame_and_content_limits_are_rejected_before_iteration() {
        assert!(matches!(
            FrameFragments::new(0, &[1], 1),
            Err(FragmentPlanError::InvalidFrame)
        ));
        assert!(matches!(
            FrameFragments::new(1, &[], 1),
            Err(FragmentPlanError::InvalidFrame)
        ));
        let oversized = vec![0; MAX_ENCODED_FRAME_BYTES + 1];
        assert!(matches!(
            FrameFragments::new(1, &oversized, MAX_FRAGMENT_BYTES),
            Err(FragmentPlanError::InvalidFrame)
        ));
        for limit in [0, MAX_FRAGMENT_BYTES + 1, usize::MAX] {
            assert!(matches!(
                FrameFragments::new(1, &[1], limit),
                Err(FragmentPlanError::InvalidLimit)
            ));
        }
    }

    #[test]
    fn fragment_count_limit_is_checked_before_iteration() {
        let encoded = [1; MAX_FRAME_FRAGMENTS];
        assert_eq!(
            FrameFragments::new(1, &encoded, 1).unwrap().count(),
            MAX_FRAME_FRAGMENTS
        );
        let oversized = [1; MAX_FRAME_FRAGMENTS + 1];
        assert!(matches!(
            FrameFragments::new(1, &oversized, 1),
            Err(FragmentPlanError::TooManyFragments)
        ));
    }

    #[test]
    fn maximum_frame_round_trip_with_reserved_overhead() {
        let encoded = vec![42; MAX_ENCODED_FRAME_BYTES];
        let mut storage = vec![0; MAX_ENCODED_FRAME_BYTES];
        let limit = MAX_FRAGMENT_BYTES - 64;
        let mut receiver = FrameAssembly::new(7, &mut storage).unwrap();
        for fragment in FrameFragments::new(7, &encoded, limit).unwrap() {
            assert!(!fragment.bytes.is_empty());
            assert!(fragment.bytes.len() <= limit);
            receiver
                .append(fragment.frame_id, fragment.offset, fragment.bytes)
                .unwrap();
        }
        assert_eq!(receiver.finish().unwrap(), encoded.as_slice());
    }

    #[test]
    fn exact_multiple_has_no_empty_trailing_fragment() {
        let encoded = [1; 8];
        let mut fragments = FrameFragments::new(3, &encoded, 4).unwrap();
        assert_eq!(fragments.next().unwrap().offset, 0);
        assert_eq!(fragments.next().unwrap().offset, 4);
        assert!(fragments.next().is_none());
    }
}
