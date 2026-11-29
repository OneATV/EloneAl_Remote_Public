//! Local packed BGRA8 staging geometry, following candidate 23.092D.
//! No allocation, codec, capture, network, presentation or authorization.
//! These checks do not validate native surface capacity or decoder output
//! ownership. Actual allocations and all external resources remain charged
//! by a future authorized native owner.

pub const MAX_WIDTH: usize = 1920;
pub const MAX_HEIGHT: usize = 1080;
pub const BYTES_PER_PIXEL: usize = 4;
pub const MAX_PACKED_BYTES: usize = MAX_WIDTH * MAX_HEIGHT * BYTES_PER_PIXEL;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    Dimensions,
    Stride,
    Length,
}

/// Validated dense CPU-plane geometry; not a native padded surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackedBgraLayout {
    width: usize,
    height: usize,
    stride: usize,
    byte_len: usize,
}

impl PackedBgraLayout {
    pub fn new(width: usize, height: usize) -> Result<Self, LayoutError> {
        if width == 0 || width > MAX_WIDTH || height == 0 || height > MAX_HEIGHT {
            return Err(LayoutError::Dimensions);
        }
        // The dimension bounds above make both products fit usize on
        // supported 32-bit and 64-bit targets.
        let stride = width * BYTES_PER_PIXEL;
        let byte_len = stride * height;
        Ok(Self {
            width,
            height,
            stride,
            byte_len,
        })
    }

    pub fn width(&self) -> usize {
        self.width
    }

    pub fn height(&self) -> usize {
        self.height
    }

    pub fn stride(&self) -> usize {
        self.stride
    }

    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    /// Check the logical plane only. This does not establish allocation
    /// capacity, pixel provenance, alpha semantics or permission to display.
    pub fn validate_plane(&self, stride: usize, bytes: &[u8]) -> Result<(), LayoutError> {
        if stride != self.stride {
            return Err(LayoutError::Stride);
        }
        if bytes.len() != self.byte_len {
            return Err(LayoutError::Length);
        }
        Ok(())
    }

    /// Reorder a caller-owned dense BGRA8 plane to RGBA8 in place.
    /// Validate the entire logical plane before changing any byte.
    /// Alpha is preserved byte-for-byte; this does not resolve straight
    /// versus premultiplied alpha or authorize presentation. On success
    /// the caller must treat the plane as RGBA8, not BGRA8.
    pub fn bgra_to_rgba_in_place(
        &self,
        stride: usize,
        bytes: &mut [u8],
    ) -> Result<(), LayoutError> {
        self.validate_plane(stride, bytes)?;
        let (pixels, remainder) = bytes.as_chunks_mut::<BYTES_PER_PIXEL>();
        debug_assert!(remainder.is_empty());
        for pixel in pixels {
            pixel.swap(0, 2);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimum_and_full_hd_geometry() {
        let tiny = PackedBgraLayout::new(1, 1).unwrap();
        assert_eq!(tiny.stride(), 4);
        assert_eq!(tiny.byte_len(), 4);
        let full = PackedBgraLayout::new(1920, 1080).unwrap();
        assert_eq!(full.width(), 1920);
        assert_eq!(full.height(), 1080);
        assert_eq!(full.stride(), 7680);
        assert_eq!(full.byte_len(), 8_294_400);
        assert_eq!(full.byte_len(), MAX_PACKED_BYTES);
    }

    #[test]
    fn invalid_and_extreme_dimensions_are_rejected() {
        for (width, height) in [
            (0, 1),
            (1, 0),
            (1921, 1080),
            (1920, 1081),
            (usize::MAX, 1),
            (1, usize::MAX),
        ] {
            assert_eq!(
                PackedBgraLayout::new(width, height),
                Err(LayoutError::Dimensions)
            );
        }
    }

    #[test]
    fn exact_dense_plane_is_accepted() {
        let layout = PackedBgraLayout::new(3, 2).unwrap();
        assert_eq!(layout.validate_plane(12, &[0; 24]), Ok(()));
    }

    #[test]
    fn padded_and_undersized_strides_are_rejected() {
        let layout = PackedBgraLayout::new(3, 2).unwrap();
        assert_eq!(
            layout.validate_plane(16, &[0; 32]),
            Err(LayoutError::Stride)
        );
        assert_eq!(layout.validate_plane(8, &[0; 16]), Err(LayoutError::Stride));
    }

    #[test]
    fn truncated_and_trailing_bytes_are_rejected() {
        let layout = PackedBgraLayout::new(3, 2).unwrap();
        for bytes in [&[0; 23][..], &[0; 25][..], &[][..]] {
            assert_eq!(layout.validate_plane(12, bytes), Err(LayoutError::Length));
        }
    }

    #[test]
    fn channel_conversion_preserves_green_alpha_and_pixel_order() {
        let layout = PackedBgraLayout::new(2, 2).unwrap();
        let mut plane = [255, 0, 0, 255, 0, 255, 0, 128, 0, 0, 255, 0, 17, 42, 93, 64];
        layout.bgra_to_rgba_in_place(8, &mut plane).unwrap();
        assert_eq!(
            plane,
            [0, 0, 255, 255, 0, 255, 0, 128, 255, 0, 0, 0, 93, 42, 17, 64]
        );
    }

    #[test]
    fn channel_conversion_rejects_bad_stride_without_mutation() {
        let layout = PackedBgraLayout::new(2, 1).unwrap();
        let original = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut plane = original;
        assert_eq!(
            layout.bgra_to_rgba_in_place(12, &mut plane),
            Err(LayoutError::Stride)
        );
        assert_eq!(plane, original);
    }

    #[test]
    fn channel_conversion_rejects_wrong_length_without_mutation() {
        let layout = PackedBgraLayout::new(2, 1).unwrap();
        let mut short = [1, 2, 3, 4, 5, 6, 7];
        let mut long = [1, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(
            layout.bgra_to_rgba_in_place(8, &mut short),
            Err(LayoutError::Length)
        );
        assert_eq!(
            layout.bgra_to_rgba_in_place(8, &mut long),
            Err(LayoutError::Length)
        );
        assert_eq!(short, [1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(long, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn channel_conversion_full_hd_uses_same_plane() {
        let layout = PackedBgraLayout::new(MAX_WIDTH, MAX_HEIGHT).unwrap();
        let mut plane = vec![0; layout.byte_len()];
        let (pixels, remainder) = plane.as_chunks_mut::<BYTES_PER_PIXEL>();
        assert!(remainder.is_empty());
        for pixel in pixels {
            pixel.copy_from_slice(&[5, 17, 91, 255]);
        }
        let address = plane.as_ptr();
        layout
            .bgra_to_rgba_in_place(layout.stride(), &mut plane)
            .unwrap();
        assert_eq!(plane.as_ptr(), address);
        let (pixels, remainder) = plane.as_chunks::<BYTES_PER_PIXEL>();
        assert!(remainder.is_empty());
        assert!(pixels.iter().all(|pixel| *pixel == [91, 17, 5, 255]));
    }
}
