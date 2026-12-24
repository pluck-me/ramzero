//! Notification-area icon: the classic numeric `%` badge, tooltip and balloon.

use super::ffi::*;
use super::paint::{create_font, fill, rgb, text, Canvas};
use std::ptr;

pub const CALLBACK: u32 = WM_APP + 1;
const ICON_ID: u32 = 1;
/// Seconds until the tooltip is refreshed although the number on the icon is still the same.
const TIP_EVERY: u32 = 10;

/// Sentinel pixel turned fully transparent by `into_icon`.
const CLEAR: u32 = rgb(0xFF, 0x00, 0xFF);

/// Convert a drawing into an icon; null on failure.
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
            color: canvas.deselect(),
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

/// Copy whole characters into a NUL-terminated buffer, never splitting a surrogate pair.
pub fn copy_wide(target: &mut [u16], value: &str) {
    let mut len = 0;
    for ch in value.chars() {
        let mut units = [0u16; 2];
        let units = ch.encode_utf16(&mut units);
        if len + units.len() >= target.len() {
            break;
        }
        target[len..len + units.len()].copy_from_slice(units);
        len += units.len();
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
    badge: (i32, u32, u32),
    /// Balloon that the next update shows: the text, and whether it is a warning.
    pub balloon: Option<(String, bool)>,
    /// Seconds since the tooltip was refreshed.
    tip_age: u32,
    /// Seconds in which the tooltip stays live, because the pointer was over the icon.
    watched: u32,
    /// The last press of the left button was the second one of a double click.
    pub double_click: bool,
}

impl Tray {
    /// Asked every second: does the icon need an update? Each one makes Explorer work more than a
    /// whole second of RamZero does, so a new tooltip that nobody looks at can wait.
    pub fn due(&mut self, percent: u32, color: u32) -> bool {
        self.tip_age += 1;
        let watched = self.watched > 0;
        self.watched = self.watched.saturating_sub(1);
        watched
            || !self.added
            || (self.badge.1, self.badge.2) != (percent, color)
            || self.balloon.is_some()
            || self.tip_age >= TIP_EVERY
    }

    /// The pointer moves over the icon. Returns whether the tooltip is out of date.
    pub fn watch(&mut self) -> bool {
        self.watched = TIP_EVERY;
        self.tip_age > 0
    }

    /// Add or refresh the icon. The badge is only redrawn when its size, number or
    /// colour changes.
    pub fn update(&mut self, hwnd: Handle, size: i32, percent: u32, color: u32, tip: &str) {
        // Shell_NotifyIconW waits without a limit, so while Explorer hangs, the window, the hotkey
        // and the automatic cleanups would hang too. The next update tries again.
        if hangs(taskbar(), 100) {
            return;
        }
        self.tip_age = 0;
        let badge = (size, percent, color);
        let mut retired = None;
        if self.icon.is_none() || self.badge != badge {
            let icon = badge_icon(size, percent, color);
            // Out of GDI memory: keep showing the old badge and retry on the next update.
            if !icon.is_null() {
                retired = self.icon.replace(icon);
                self.badge = badge;
            }
        }

        let mut d = data(hwnd);
        d.flags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        d.callback_message = CALLBACK;
        d.icon = self.icon.unwrap_or(ptr::null_mut());
        copy_wide(&mut d.tip, tip);

        unsafe {
            if !self.added || Shell_NotifyIconW(NIM_MODIFY, &d) == 0 {
                // NIM_ADD fails while the icon still exists: Explorer also broadcasts
                // TaskbarCreated on DPI changes, and a timed-out add may have gone through.
                self.added = Shell_NotifyIconW(NIM_ADD, &d) != 0
                    || Shell_NotifyIconW(NIM_MODIFY, &d) != 0;
                if self.added {
                    d.version = NOTIFYICON_VERSION_4;
                    Shell_NotifyIconW(NIM_SETVERSION, &d);
                }
            }
            if let Some(old) = retired {
                DestroyIcon(old);
            }
        }

        if let Some((message, warning)) = self.balloon.take_if(|_| self.added) {
            let mut d = data(hwnd);
            d.flags = NIF_INFO | NIF_SHOWTIP;
            d.info_flags = if warning { NIIF_WARNING } else { NIIF_INFO };
            copy_wide(&mut d.info_title, super::TITLE);
            copy_wide(&mut d.info, &message);
            unsafe {
                Shell_NotifyIconW(NIM_MODIFY, &d);
            }
        }
    }

    /// Forget the current registration (Explorer restarted), so the next update re-adds it.
    pub fn reset(&mut self) {
        self.added = false;
    }

    pub fn remove(&mut self, hwnd: Handle) {
        unsafe {
            // If Explorer hangs now, it drops the icon of the closed window later by itself.
            if self.added && !hangs(taskbar(), 2000) {
                Shell_NotifyIconW(NIM_DELETE, &data(hwnd));
            }
            self.added = false;
            if let Some(icon) = self.icon.take() {
                DestroyIcon(icon);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltips_are_cut_between_characters_and_terminated() {
        // The emoji would occupy units 126 and 127, leaving no room for the terminator.
        let mut tip = [0xFFFFu16; 128];
        copy_wide(&mut tip, &format!("{}\u{1F4BE}tail", "a".repeat(126)));
        assert_eq!(tip[125], u16::from(b'a'));
        assert_eq!(tip[126], 0);

        let mut tip = [0xFFFFu16; 128];
        copy_wide(&mut tip, &format!("{}\u{1F4BE}tail", "a".repeat(125)));
        assert_eq!(tip[127], 0);
        assert!(String::from_utf16(&tip[..127]).unwrap().ends_with('\u{1F4BE}'));

        let mut tip = [0xFFFFu16; 128];
        copy_wide(&mut tip, &"b".repeat(400));
        assert_eq!((tip[126], tip[127]), (u16::from(b'b'), 0));

        let mut empty = [0xFFFFu16; 4];
        copy_wide(&mut empty, "");
        assert_eq!(empty[0], 0);
    }

    #[test]
    fn explorer_is_only_called_for_news_or_a_watched_tooltip() {
        let mut tray = Tray {
            added: true,
            badge: (16, 50, COLOR),
            ..Tray::default()
        };
        const COLOR: u32 = 7;
        // Seconds out of `count` in which the icon is updated.
        let updates = |tray: &mut Tray, percent, count| {
            let mut updates = Vec::new();
            for second in 1..=count {
                if tray.due(percent, COLOR) {
                    updates.push(second);
                    tray.tip_age = 0;
                    tray.badge.1 = percent;
                    tray.balloon = None;
                }
            }
            updates
        };
        assert_eq!(updates(&mut tray, 50, 25), [10, 20]);
        assert_eq!(updates(&mut tray, 51, 9), [1]);

        assert!(tray.watch());
        assert_eq!(updates(&mut tray, 51, 15), Vec::from_iter(1..=10));
        // One more move in the second of an update finds a fresh tooltip.
        tray.tip_age = 0;
        assert!(!tray.watch());
        tray.watched = 0;

        tray.balloon = Some((String::new(), false));
        assert_eq!(updates(&mut tray, 51, 5), [1]);
        tray.reset();
        assert!(tray.due(51, COLOR) && tray.due(51, COLOR));
    }

    #[test]
    fn redrawing_the_badge_releases_every_gdi_object() {
        let before = gui_object_count();
        for i in 0..200u32 {
            let icon = badge_icon([16, 20, 24, 32][i as usize % 4], i % 101, rgb(0, 0x80, 0x40));
            assert!(!icon.is_null());
            unsafe {
                DestroyIcon(icon);
            }
        }
        // Tests run in parallel, so other tests may hold a few objects of their own.
        assert!(gui_object_count() < before + 50);
    }
}
