//! Notification-area icon: the classic numeric `%` badge, tooltip and balloon.

use super::ffi::*;
use super::paint::{create_font, fill, rgb, text, Canvas};
use std::ptr;

pub const CALLBACK: u32 = WM_APP + 1;
const ICON_ID: u32 = 1;

/// Sentinel pixel turned fully transparent by `into_icon`.
const CLEAR: u32 = rgb(0xFF, 0x00, 0xFF);

fn into_icon(mut canvas: Canvas) -> Handle {
    let size = canvas.width;
    for p in canvas.pixels() {
        *p = if *p & 0x00FF_FFFF == CLEAR {
            0
        } else {
            *p | 0xFF00_0000
        };
    }
    // Monochrome AND mask, rows padded to 16 bits; all zero because alpha does the masking.
    let mask_bits = vec![0u8; (((size + 15) / 16) * 2 * size) as usize];
    unsafe {
        let mask = CreateBitmap(size, size, 1, 1, mask_bits.as_ptr().cast());
        let info = IconInfo {
            is_icon: 1,
            x_hotspot: 0,
            y_hotspot: 0,
            mask,
            color: canvas.bitmap,
        };
        let icon = CreateIconIndirect(&info);
        DeleteObject(mask);
        icon
    }
}

/// Solid colour badge with a white number.
pub fn badge_icon(size: i32, percent: u32, color: u32) -> Handle {
    let Some(canvas) = Canvas::new(size, size) else {
        return ptr::null_mut();
    };
    let label = percent.to_string();
    let height = if label.len() > 2 {
        size * 10 / 16
    } else {
        size * 13 / 16
    };
    let font = create_font("Tahoma", -height, 400);
    let rect = Rect::new(0, 0, size, size);
    fill(canvas.dc, rect, color);
    unsafe {
        SetBkMode(canvas.dc, TRANSPARENT);
        let old = SelectObject(canvas.dc, font);
        text(
            canvas.dc,
            &label,
            rect,
            rgb(0xFF, 0xFF, 0xFF),
            DT_CENTER | DT_NOCLIP,
        );
        SelectObject(canvas.dc, old);
        DeleteObject(font);
    }
    into_icon(canvas)
}

/// RamZero's window icon: a memory module drawn on a 16x16 grid.
pub fn app_icon(size: i32) -> Handle {
    let Some(canvas) = Canvas::new(size, size) else {
        return ptr::null_mut();
    };
    let r = |l: i32, t: i32, rt: i32, b: i32| {
        Rect::new(l * size / 16, t * size / 16, rt * size / 16, b * size / 16)
    };
    fill(canvas.dc, r(0, 0, 16, 16), CLEAR);
    fill(canvas.dc, r(0, 3, 16, 12), rgb(0x1E, 0xA0, 0x55));
    for x in [2, 7, 12] {
        fill(canvas.dc, r(x, 5, x + 3, 10), rgb(0x16, 0x1B, 0x22));
    }
    for x in [1, 4, 7, 10, 13] {
        fill(canvas.dc, r(x, 12, x + 2, 14), rgb(0xF2, 0xC1, 0x4E));
    }
    into_icon(canvas)
}

fn copy_wide<const N: usize>(target: &mut [u16; N], value: &str) {
    let mut len = 0;
    for (slot, unit) in target.iter_mut().take(N - 1).zip(value.encode_utf16()) {
        *slot = unit;
        len += 1;
    }
    target[len] = 0;
}

fn data(hwnd: Handle) -> NotifyIconDataW {
    // SAFETY: an all-zero NOTIFYICONDATAW is a valid empty value for every field.
    let mut data: NotifyIconDataW = unsafe { std::mem::zeroed() };
    data.cb_size = std::mem::size_of::<NotifyIconDataW>() as u32;
    data.hwnd = hwnd;
    data.id = ICON_ID;
    data
}

#[derive(Default)]
pub struct Tray {
    pub added: bool,
    icon: Option<Handle>,
    badge: (u32, u32),
}

impl Tray {
    /// Add or refresh the icon. The badge is only redrawn when its number or colour changes.
    pub fn update(&mut self, hwnd: Handle, size: i32, percent: u32, color: u32, tip: &str) {
        if self.icon.is_none() || self.badge != (percent, color) {
            let icon = badge_icon(size, percent, color);
            if let Some(old) = self.icon.replace(icon) {
                unsafe {
                    DestroyIcon(old);
                }
            }
            self.badge = (percent, color);
        }

        let mut d = data(hwnd);
        d.flags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        d.callback_message = CALLBACK;
        d.icon = self.icon.unwrap_or(ptr::null_mut());
        copy_wide(&mut d.tip, tip);

        unsafe {
            if self.added && Shell_NotifyIconW(NIM_MODIFY, &d) != 0 {
                return;
            }
            self.added = Shell_NotifyIconW(NIM_ADD, &d) != 0;
            if self.added {
                d.version = NOTIFYICON_VERSION_4;
                Shell_NotifyIconW(NIM_SETVERSION, &d);
            }
        }
    }

    pub fn balloon(&self, hwnd: Handle, title: &str, message: &str, warning: bool) {
        if !self.added {
            return;
        }
        let mut d = data(hwnd);
        d.flags = NIF_INFO | NIF_SHOWTIP;
        d.info_flags = if warning { NIIF_WARNING } else { NIIF_INFO };
        copy_wide(&mut d.info_title, title);
        copy_wide(&mut d.info, message);
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &d);
        }
    }

    /// Forget the current registration (Explorer restarted), so the next update re-adds it.
    pub fn reset(&mut self) {
        self.added = false;
    }

    pub fn remove(&mut self, hwnd: Handle) {
        unsafe {
            if self.added {
                Shell_NotifyIconW(NIM_DELETE, &data(hwnd));
                self.added = false;
            }
            if let Some(icon) = self.icon.take() {
                DestroyIcon(icon);
            }
        }
    }
}
