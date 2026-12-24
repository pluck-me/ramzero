//! The `Settings... (F2)` window: custom drawn so it follows the light and dark themes.

use super::ffi::*;
use super::paint::{fill, frame, paint_buffered, scale, text, Fonts, Theme};
use super::prefs::Prefs;
use crate::winapi::to_wide;
use std::ptr;

const CLASS: &str = "RamZeroSettingsWindow";
const WIDTH: i32 = 340;
const ROW_H: i32 = 24;
const SECTION_H: i32 = 22;
const PAD: i32 = 12;
const STEP_W: i32 = 24;
const VALUE_W: i32 = 64;

#[derive(Clone, Copy)]
enum Flag {
    Confirm,
    Balloon,
    CloseToTray,
    StartMinimized,
    HardTrim,
    ProtectForeground,
}

#[derive(Clone, Copy)]
enum Number {
    Above,
    Every,
    StandbyGuard,
    Cooldown,
    Warning,
    Danger,
}

#[derive(Clone, Copy)]
enum Item {
    Section(&'static str),
    Check(Flag, &'static str),
    Step(Number, &'static str),
}

const ITEMS: &[Item] = &[
    Item::Section("Memory management"),
    Item::Step(Number::Above, "Clean when above"),
    Item::Step(Number::Every, "Clean every"),
    Item::Step(Number::StandbyGuard, "Standby bloat guard"),
    Item::Step(Number::Cooldown, "Auto-clean cooldown"),
    Item::Check(Flag::ProtectForeground, "Protect foreground app"),
    Item::Check(Flag::HardTrim, "Hard double-tap trim"),
    Item::Section("Color indication"),
    Item::Step(Number::Warning, "Warning level"),
    Item::Step(Number::Danger, "Danger level"),
    Item::Section("General"),
    Item::Check(Flag::Confirm, "Confirm memory cleaning"),
    Item::Check(Flag::Balloon, "Show cleaning results in the tray"),
    Item::Check(Flag::CloseToTray, "Minimize and close to tray"),
    Item::Check(Flag::StartMinimized, "Start minimized"),
];

impl Flag {
    fn get(self, p: &mut Prefs) -> &mut bool {
        match self {
            Self::Confirm => &mut p.confirm,
            Self::Balloon => &mut p.balloon,
            Self::CloseToTray => &mut p.close_to_tray,
            Self::StartMinimized => &mut p.start_minimized,
            Self::HardTrim => &mut p.hard_trim,
            Self::ProtectForeground => &mut p.protect_foreground,
        }
    }
}

impl Number {
    fn get(self, p: &mut Prefs) -> &mut u32 {
        match self {
            Self::Above => &mut p.above,
            Self::Every => &mut p.every,
            Self::StandbyGuard => &mut p.standby_guard_mb,
            Self::Cooldown => &mut p.cooldown_secs,
            Self::Warning => &mut p.warning,
            Self::Danger => &mut p.danger,
        }
    }

    fn steps(self) -> &'static [u32] {
        match self {
            Self::Above => &[0, 50, 55, 60, 65, 70, 75, 80, 85, 90, 95],
            Self::Every => &[0, 1, 5, 10, 15, 30, 45, 60, 90, 120, 180, 240, 360, 720, 1440],
            Self::StandbyGuard => &[0, 256, 512, 1024, 2048, 3072, 4096, 6144, 8192, 16384],
            Self::Cooldown => &[0, 10, 30, 60, 120, 300, 600, 1800],
            Self::Warning => &[50, 55, 60, 65, 70, 75, 80, 85, 90, 95],
            Self::Danger => &[60, 65, 70, 75, 80, 85, 90, 95, 100],
        }
    }

    fn format(self, v: u32) -> String {
        match (self, v) {
            (Self::Above | Self::Every | Self::StandbyGuard, 0) => "Off".to_string(),
            (Self::Above | Self::Warning | Self::Danger, v) => format!("{v}%"),
            (Self::Every, v) => format!("{v} min"),
            (Self::StandbyGuard, v) => format!("{v} MiB"),
            (Self::Cooldown, v) => format!("{v} s"),
        }
    }
}

/// Next entry of `steps` above (or below) `current`, saturating at the ends.
fn step_value(steps: &[u32], current: u32, up: bool) -> u32 {
    let next = if up {
        steps.iter().find(|&&v| v > current)
    } else {
        steps.iter().rev().find(|&&v| v < current)
    };
    next.copied().unwrap_or(current)
}

fn item_rects(dpi: u32) -> (Vec<Rect>, i32) {
    let s = |v| scale(v, dpi);
    let mut y = 6;
    let rects = ITEMS
        .iter()
        .map(|item| {
            let h = match item {
                Item::Section(_) => SECTION_H,
                _ => ROW_H,
            };
            let r = Rect::new(s(PAD), s(y), s(WIDTH - PAD), s(y + h));
            y += h;
            r
        })
        .collect();
    (rects, s(y + 8))
}

/// The "-" and "+" boxes of a stepper row.
fn step_buttons(row: Rect, dpi: u32) -> (Rect, Rect) {
    let s = |v| scale(v, dpi);
    let plus = Rect::new(row.right - s(STEP_W), row.top + s(2), row.right, row.bottom - s(2));
    let left = plus.left - s(VALUE_W) - s(STEP_W);
    let minus = Rect::new(left, plus.top, left + s(STEP_W), plus.bottom);
    (minus, plus)
}

fn render(hdc: Handle, prefs: &mut Prefs, client: Rect, dpi: u32) {
    let theme = Theme::of(prefs.dark);
    let fonts = Fonts::new(dpi);
    let s = |v| scale(v, dpi);
    let line = s(1).max(1);
    fill(hdc, client, theme.bg);
    let old = unsafe {
        SetBkMode(hdc, TRANSPARENT);
        SelectObject(hdc, fonts.text)
    };
    let (rects, _) = item_rects(dpi);
    for (item, &row) in ITEMS.iter().zip(&rects) {
        match *item {
            Item::Section(title) => {
                let strip = Rect::new(row.left, row.top + s(2), row.right, row.bottom - s(1));
                fill(hdc, strip, theme.strip);
                let area = Rect::new(strip.left + s(8), strip.top, strip.right, strip.bottom);
                text(hdc, title, area, theme.text, DT_LEFT);
            }
            Item::Check(flag, label) => {
                let size = s(13);
                let top = (row.top + row.bottom - size) / 2;
                let square = Rect::new(row.left + s(8), top, row.left + s(8) + size, top + size);
                fill(hdc, square, theme.button);
                frame(hdc, square, theme.button_border, line);
                if *flag.get(prefs) {
                    let inner = Rect::new(
                        square.left + s(3),
                        square.top + s(3),
                        square.right - s(3),
                        square.bottom - s(3),
                    );
                    fill(hdc, inner, theme.text);
                }
                let area = Rect::new(square.right + s(8), row.top, row.right, row.bottom);
                text(hdc, label, area, theme.text, DT_LEFT);
            }
            Item::Step(number, label) => {
                let (minus, plus) = step_buttons(row, dpi);
                let area = Rect::new(row.left + s(8), row.top, minus.left, row.bottom);
                text(hdc, label, area, theme.text, DT_LEFT);
                for (r, glyph) in [(minus, "\u{2212}"), (plus, "+")] {
                    fill(hdc, r, theme.button);
                    frame(hdc, r, theme.button_border, line);
                    text(hdc, glyph, r, theme.text, DT_CENTER);
                }
                let value = Rect::new(minus.right, row.top, plus.left, row.bottom);
                let shown = number.format(*number.get(prefs));
                text(hdc, &shown, value, theme.text, DT_CENTER);
            }
        }
    }
    unsafe {
        SelectObject(hdc, old);
    }
}

/// Apply a click to `prefs`; returns whether anything changed.
fn click(prefs: &mut Prefs, x: i32, y: i32, dpi: u32) -> bool {
    let (rects, _) = item_rects(dpi);
    let Some((item, &row)) = ITEMS.iter().zip(&rects).find(|(_, r)| r.contains(x, y)) else {
        return false;
    };
    match *item {
        Item::Section(_) => false,
        Item::Check(flag, _) => {
            let value = flag.get(prefs);
            *value = !*value;
            true
        }
        Item::Step(number, _) => {
            let (minus, plus) = step_buttons(row, dpi);
            let up = plus.contains(x, y);
            if !up && !minus.contains(x, y) {
                return false;
            }
            let value = number.get(prefs);
            let next = step_value(number.steps(), *value, up);
            let changed = next != *value;
            *value = next;
            changed
        }
    }
}

unsafe extern "system" fn wnd_proc(hwnd: Handle, msg: u32, w: usize, l: isize) -> isize {
    match msg {
        WM_PAINT => {
            let prefs = super::with(|app| app.prefs.clone());
            paint_buffered(hwnd, |hdc| {
                if let Some(mut prefs) = prefs {
                    let mut client = Rect::default();
                    GetClientRect(hwnd, &mut client);
                    render(hdc, &mut prefs, client, window_dpi(hwnd));
                }
            });
            0
        }
        WM_ERASEBKGND => 1,
        WM_LBUTTONDOWN => {
            let x = i32::from(l as u16 as i16);
            let y = i32::from((l >> 16) as u16 as i16);
            let dpi = window_dpi(hwnd);
            let changed = super::with(|app| click(&mut app.prefs, x, y, dpi)).unwrap_or(false);
            if changed {
                super::prefs_changed();
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }
        WM_KEYDOWN if w == VK_ESCAPE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DPICHANGED => {
            resize(hwnd, window_dpi(hwnd));
            0
        }
        WM_DESTROY => {
            super::with(|app| app.settings = ptr::null_mut());
            0
        }
        _ => DefWindowProcW(hwnd, msg, w, l),
    }
}

fn resize(hwnd: Handle, dpi: u32) {
    let (_, height) = item_rects(dpi);
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
    let (w, h) = outer_size(scale(WIDTH, dpi), height, style, false, dpi);
    unsafe {
        SetWindowPos(
            hwnd,
            ptr::null_mut(),
            0,
            0,
            w,
            h,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
        InvalidateRect(hwnd, ptr::null(), 0);
    }
}

pub fn register(instance: Handle, cursor: Handle) {
    let name = to_wide(CLASS);
    let class = WndClassExW {
        cb_size: std::mem::size_of::<WndClassExW>() as u32,
        style: 0,
        wnd_proc,
        cls_extra: 0,
        wnd_extra: 0,
        instance,
        icon: ptr::null_mut(),
        cursor,
        background: ptr::null_mut(),
        menu_name: ptr::null(),
        class_name: name.as_ptr(),
        icon_sm: super::tray::app_icon(16),
    };
    unsafe {
        RegisterClassExW(&class);
    }
}

/// Create the window next to `owner`. The caller tracks the returned handle.
pub fn open(owner: Handle, dark: bool, on_top: bool) -> Handle {
    let class = to_wide(CLASS);
    let title = to_wide("Settings");
    let mut anchor = Rect::default();
    unsafe {
        GetWindowRect(owner, &mut anchor);
        let hwnd = CreateWindowExW(
            if on_top { WS_EX_TOPMOST } else { 0 },
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
            anchor.left + 24,
            anchor.top + 40,
            100,
            100,
            owner,
            ptr::null_mut(),
            GetModuleHandleW(ptr::null()),
            ptr::null_mut(),
        );
        if !hwnd.is_null() {
            set_dark_title_bar(hwnd, dark);
            resize(hwnd, window_dpi(hwnd));
            ShowWindow(hwnd, SW_SHOW);
        }
        hwnd
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steppers_walk_their_tables_from_any_value() {
        let steps = Number::Above.steps();
        assert_eq!(step_value(steps, 0, true), 50);
        assert_eq!(step_value(steps, 77, true), 80);
        assert_eq!(step_value(steps, 77, false), 75);
        assert_eq!(step_value(steps, 95, true), 95);
        assert_eq!(step_value(steps, 0, false), 0);
        assert_eq!(Number::Every.format(0), "Off");
        assert_eq!(Number::Danger.format(90), "90%");
    }
}
