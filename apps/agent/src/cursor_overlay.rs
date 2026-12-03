//! Draw the cursor that Windows normally keeps separate from captured pixels.
//! No input, privileges or transport changes: only a bounded local BGRA patch.
//! The caller must be on the desktop it is capturing (the installed Winlogon
//! helper has already attached to the protected desktop before calling this).
use std::{ffi::c_void, mem::size_of, ptr::{copy_nonoverlapping, null_mut}};

const CURSOR_SHOWING: u32 = 1;
const DI_NORMAL: u32 = 3;
const DIB_RGB_COLORS: u32 = 0;
const MAX_CURSOR: usize = 512;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point { x: i32, y: i32 }

#[repr(C)]
struct CursorInfo {
    size: u32,
    flags: u32,
    cursor: *mut c_void,
    position: Point,
}

#[repr(C)]
struct IconInfo {
    is_icon: i32,
    hotspot_x: u32,
    hotspot_y: u32,
    mask: *mut c_void,
    color: *mut c_void,
}

#[repr(C)]
struct Bitmap {
    kind: i32,
    width: i32,
    height: i32,
    width_bytes: i32,
    planes: u16,
    bit_count: u16,
    bits: *mut c_void,
}

#[repr(C)]
struct BitmapInfoHeader {
    size: u32, width: i32, height: i32, planes: u16, bit_count: u16,
    compression: u32, size_image: u32, x_pels: i32, y_pels: i32,
    clr_used: u32, clr_important: u32,
}
#[repr(C)]
struct BitmapInfo { header: BitmapInfoHeader, colors: [u32; 1] }

#[link(name = "user32")]
unsafe extern "system" {
    fn GetCursorInfo(info: *mut CursorInfo) -> i32;
    fn GetIconInfo(cursor: *mut c_void, info: *mut IconInfo) -> i32;
    fn DrawIconEx(dc: *mut c_void, x: i32, y: i32, icon: *mut c_void,
        width: i32, height: i32, step: u32, brush: *mut c_void, flags: u32) -> i32;
}
#[link(name = "gdi32")]
unsafe extern "system" {
    fn GetObjectW(object: *mut c_void, size: i32, out: *mut c_void) -> i32;
    fn DeleteObject(object: *mut c_void) -> i32;
    fn CreateCompatibleDC(dc: *mut c_void) -> *mut c_void;
    fn DeleteDC(dc: *mut c_void) -> i32;
    fn CreateDIBSection(dc: *mut c_void, info: *const BitmapInfo, usage: u32,
        bits: *mut *mut c_void, section: *mut c_void, offset: u32) -> *mut c_void;
    fn SelectObject(dc: *mut c_void, object: *mut c_void) -> *mut c_void;
}

/// Overlay the actual Windows pointer shape and hotspot on an existing BGRA
/// capture. Output dimensions may be smaller than the source monitor.
/// Failure is intentionally non-fatal: it must never interrupt video capture.
pub fn compose(
    pixels: &mut [u8], width: usize, height: usize,
    source_width: usize, source_height: usize,
    source_left: i32, source_top: i32,
) -> bool {
    if width < 2 || height < 2 || source_width < 2 || source_height < 2 ||
        pixels.len() != width.saturating_mul(height).saturating_mul(4) {
        return false;
    }
    let mut cursor = CursorInfo {
        size: size_of::<CursorInfo>() as u32,
        flags: 0, cursor: null_mut(), position: Point::default(),
    };
    if unsafe { GetCursorInfo(&mut cursor) } == 0 ||
        cursor.flags & CURSOR_SHOWING == 0 || cursor.cursor.is_null() {
        return false;
    }
    let mut icon = IconInfo {
        is_icon: 0, hotspot_x: 0, hotspot_y: 0,
        mask: null_mut(), color: null_mut(),
    };
    if unsafe { GetIconInfo(cursor.cursor, &mut icon) } == 0 { return false; }
    // GetIconInfo allocates both bitmaps. Release them even on failure.
    let shape_bitmap = if !icon.color.is_null() { icon.color } else { icon.mask };
    let mut shape = Bitmap {
        kind: 0, width: 0, height: 0, width_bytes: 0,
        planes: 0, bit_count: 0, bits: null_mut(),
    };
    let known_shape = !shape_bitmap.is_null() &&
        unsafe { GetObjectW(shape_bitmap, size_of::<Bitmap>() as i32,
            (&mut shape as *mut Bitmap).cast()) } != 0;
    unsafe {
        if !icon.color.is_null() { DeleteObject(icon.color); }
        if !icon.mask.is_null() { DeleteObject(icon.mask); }
    }
    if !known_shape || shape.width <= 0 || shape.height <= 0 { return false; }
    // Monochrome cursors store AND and XOR masks one above the other.
    let shape_height = if icon.color.is_null() { shape.height / 2 } else { shape.height };
    if shape_height <= 0 { return false; }
    let native_w = shape.width as usize;
    let native_h = shape_height as usize;
    if native_w > MAX_CURSOR || native_h > MAX_CURSOR { return false; }
    let draw_w = (native_w * width / source_width).max(1);
    let draw_h = (native_h * height / source_height).max(1);
    if draw_w > MAX_CURSOR || draw_h > MAX_CURSOR { return false; }
    // Use i64 for virtual-desktop coordinates, including monitors left of 0.
    let sx = i64::from(cursor.position.x) - i64::from(source_left);
    let sy = i64::from(cursor.position.y) - i64::from(source_top);
    let left = sx * width as i64 / source_width as i64 -
        (icon.hotspot_x as i64 * width as i64 / source_width as i64);
    let top = sy * height as i64 / source_height as i64 -
        (icon.hotspot_y as i64 * height as i64 / source_height as i64);
    let x0 = left.max(0).min(width as i64) as usize;
    let y0 = top.max(0).min(height as i64) as usize;
    let x1 = (left + draw_w as i64).max(0).min(width as i64) as usize;
    let y1 = (top + draw_h as i64).max(0).min(height as i64) as usize;
    if x0 >= x1 || y0 >= y1 { return false; }
    let patch_w = x1 - x0;
    let patch_h = y1 - y0;
    let patch_bytes = patch_w * patch_h * 4;
    let info = BitmapInfo {
        header: BitmapInfoHeader {
            size: size_of::<BitmapInfoHeader>() as u32,
            width: patch_w as i32, height: -(patch_h as i32),
            planes: 1, bit_count: 32, compression: 0,
            size_image: patch_bytes as u32,
            x_pels: 0, y_pels: 0, clr_used: 0, clr_important: 0,
        },
        colors: [0],
    };
    let dc = unsafe { CreateCompatibleDC(null_mut()) };
    if dc.is_null() { return false; }
    let mut bits = null_mut();
    let bitmap = unsafe {
        CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0)
    };
    if bitmap.is_null() || bits.is_null() {
        unsafe {
            if !bitmap.is_null() { DeleteObject(bitmap); }
            DeleteDC(dc);
        }
        return false;
    }
    let old = unsafe { SelectObject(dc, bitmap) };
    let selected = !old.is_null() && old as isize != -1;
    let mut drawn = false;
    if selected {
        // Copy only the cursor's small region, not the whole 4K framebuffer.
        for row in 0..patch_h {
            unsafe {
                copy_nonoverlapping(
                    pixels.as_ptr().add(((y0 + row) * width + x0) * 4),
                    (bits as *mut u8).add(row * patch_w * 4), patch_w * 4);
            }
        }
        drawn = unsafe {
            DrawIconEx(dc, (left - x0 as i64) as i32,
                (top - y0 as i64) as i32, cursor.cursor,
                draw_w as i32, draw_h as i32, 0, null_mut(), DI_NORMAL)
        } != 0;
        if drawn {
            for row in 0..patch_h {
                unsafe {
                    copy_nonoverlapping(
                        (bits as *const u8).add(row * patch_w * 4),
                        pixels.as_mut_ptr().add(((y0 + row) * width + x0) * 4),
                        patch_w * 4);
                }
            }
        }
        unsafe { SelectObject(dc, old); }
    }
    unsafe {
        DeleteObject(bitmap);
        DeleteDC(dc);
    }
    drawn
}
