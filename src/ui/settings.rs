//! The `Settings... (F2)` window: custom drawn so it follows the light and dark themes.
//! Changes apply immediately. Tab or Up/Down move between rows, Space toggles, Left/Right step,
//! Enter and Esc close.

use super::access::{self, Access, Part};
use super::ffi::*;
use super::menu::IDLE_VALUES;
use super::paint::{fill, frame, paint_buffered, scale, text, Fonts, Hit, Theme};
use super::prefs::Prefs;
use crate::winapi::to_wide;
use std::cell::Cell;
use std::ptr;

const CLASS: &str = "RamZeroSettingsWindow";
const STYLE: u32 = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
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
    TrimIdle,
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
    Item::Step(Number::TrimIdle, "Trim idle apps after"),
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

thread_local! {
    /// Dots per inch of the content.
    static DPI: Cell<u32> = const { Cell::new(96) };
    /// Row outlined for keyboard use; `None` until the keyboard is used.
    static FOCUS: Cell<Option<usize>> = const { Cell::new(None) };
}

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
            Self::TrimIdle => &mut p.trim_idle,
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
            Self::TrimIdle => &IDLE_VALUES,
            Self::StandbyGuard => &[0, 256, 512, 1024, 2048, 3072, 4096, 6144, 8192, 16384],
            Self::Cooldown => &[0, 10, 30, 60, 120, 300, 600, 1800],
            Self::Warning => &[50, 55, 60, 65, 70, 75, 80, 85, 90, 95],
            Self::Danger => &[60, 65, 70, 75, 80, 85, 90, 95, 100],
        }
    }

    fn format(self, v: u32) -> String {
        match (self, v) {
            (Self::Above | Self::Every | Self::TrimIdle | Self::StandbyGuard, 0) => "Off".to_string(),
            (Self::Above | Self::Warning | Self::Danger, v) => format!("{v}%"),
            (Self::Every | Self::TrimIdle, v) => format!("{v} min"),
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

/// Next focusable row in the given direction, wrapping around and skipping section titles.
fn move_focus(current: Option<usize>, forward: bool) -> usize {
    let count = ITEMS.len();
    let step = if forward { 1 } else { count - 1 };
    let mut index = current.unwrap_or(if forward { count - 1 } else { 0 });
    loop {
        index = (index + step) % count;
        if !matches!(ITEMS[index], Item::Section(_)) {
            return index;
        }
    }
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

fn render(hdc: Handle, prefs: &mut Prefs, client: Rect, dpi: u32, focus: Option<usize>) {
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
    for (i, (item, &row)) in ITEMS.iter().zip(&rects).enumerate() {
        if focus == Some(i) {
            frame(hdc, row, theme.dim, line);
        }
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
                frame(hdc, square, theme.check_border, line);
                if *flag.get(prefs) {
                    let inner = Rect::new(
                        square.left + s(3),
                        square.top + s(3),
                        square.right - s(3),
                        square.bottom - s(3),
                    );
                    fill(hdc, inner, theme.button_text);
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
                    text(hdc, glyph, r, theme.button_text, DT_CENTER);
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

/// Move a stepper to its neighbouring value; returns whether it changed.
fn step(prefs: &mut Prefs, number: Number, up: bool) -> bool {
    let value = number.get(prefs);
    let next = step_value(number.steps(), *value, up);
    std::mem::replace(value, next) != next
}

/// Apply Space (toggle) or Left/Right (step) to row `index`; returns whether anything changed.
fn press(prefs: &mut Prefs, index: usize, key: usize) -> bool {
    match (ITEMS[index], key) {
        (Item::Check(flag, _), VK_SPACE) => {
            let value = flag.get(prefs);
            *value = !*value;
            true
        }
        (Item::Step(number, _), VK_LEFT | VK_RIGHT) => step(prefs, number, key == VK_RIGHT),
        _ => false,
    }
}

/// Space or Left/Right on the row with the focus.
fn on_press(hwnd: Handle, key: usize) {
    let Some(index) = FOCUS.get() else {
        return;
    };
    if super::with(|app| press(&mut app.prefs, index, key)) == Some(true) {
        super::prefs_changed();
        unsafe {
            InvalidateRect(hwnd, ptr::null(), 0);
        }
        tell(if key == VK_SPACE { access::EVENT_STATE } else { access::EVENT_VALUE });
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
            step(prefs, number, up)
        }
    }
}

/// The window in words.
fn describe(prefs: &mut Prefs, dpi: u32, focus: Option<usize>) -> Vec<Part> {
    let (rects, _) = item_rects(dpi);
    let mut parts = Vec::with_capacity(32);
    for (row, (item, &area)) in ITEMS.iter().zip(&rects).enumerate() {
        let is_focused = if focus == Some(row) { access::FOCUSED } else { 0 };
        let mut add = |key, name: &str, value, role, state, action, area| {
            parts.push(Part { name: name.to_string(), value, role, state, action, area, hit: Hit::Row(row, key) });
        };
        let state = access::FOCUSABLE | is_focused;
        match *item {
            Item::Section(title) => add(0, title, String::new(), access::TEXT, 0, "", area),
            Item::Check(flag, label) => {
                let state = if *flag.get(prefs) { state | access::CHECKED } else { state };
                add(VK_SPACE, label, String::new(), access::CHECK_BOX, state, "Toggle", area);
            }
            Item::Step(number, label) => {
                let (minus, plus) = step_buttons(area, dpi);
                add(0, label, number.format(*number.get(prefs)), access::SLIDER, state, "", area);
                for (key, verb, area) in [(VK_LEFT, "less", minus), (VK_RIGHT, "more", plus)] {
                    let name = format!("{label}: {verb}");
                    add(key, &name, String::new(), access::BUTTON, access::FOCUSABLE, "Press", area);
                }
            }
        }
    }
    parts
}

fn parts() -> Option<(Handle, Vec<Part>)> {
    let (window, mut prefs) = super::with(|app| (app.settings, app.prefs.clone()))?;
    Some((window, describe(&mut prefs, DPI.get(), FOCUS.get())))
}

static ACCESS: Access = Access::new("Settings", parts);

/// Tell screen readers that something happened to the row with the focus.
fn tell(event: u32) {
    if let (Some((window, parts)), Some(focus)) = (parts(), FOCUS.get()) {
        let index = parts.iter().position(|part| matches!(part.hit, Hit::Row(row, _) if row == focus));
        access::notify(window, event, index);
    }
}

unsafe extern "system" fn wnd_proc(hwnd: Handle, msg: u32, w: usize, l: isize) -> isize {
    match msg {
        WM_SETFOCUS => {
            tell(access::EVENT_FOCUS);
            0
        }
        WM_GETOBJECT => access::answer(&ACCESS, hwnd, w, l),
        access::WM_APP_ACT => {
            if let Some(Hit::Row(row, key)) = parts().and_then(|(_, parts)| Some(parts.get(w)?.hit)) {
                FOCUS.set(Some(row));
                tell(access::EVENT_FOCUS);
                if l != 1 {
                    on_press(hwnd, key);
                }
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }
        WM_PAINT => {
            let Some(mut prefs) = super::with(|app| app.prefs.clone()) else {
                return DefWindowProcW(hwnd, msg, w, l);
            };
            paint_buffered(hwnd, &mut |hdc| {
                let mut client = Rect::default();
                GetClientRect(hwnd, &mut client);
                render(hdc, &mut prefs, client, DPI.get(), FOCUS.get());
            });
            0
        }
        WM_ERASEBKGND => 1,
        WM_LBUTTONDOWN => {
            let x = i32::from(l as u16 as i16);
            let y = i32::from((l >> 16) as u16 as i16);
            let changed = super::with(|app| click(&mut app.prefs, x, y, DPI.get())).unwrap_or(false);
            if changed {
                super::prefs_changed();
                InvalidateRect(hwnd, ptr::null(), 0);
            }
            0
        }
        WM_KEYDOWN => {
            match w {
                VK_ESCAPE | VK_RETURN => {
                    DestroyWindow(hwnd);
                }
                VK_TAB | VK_UP | VK_DOWN => {
                    let forward = w == VK_DOWN || (w == VK_TAB && GetKeyState(VK_SHIFT) >= 0);
                    FOCUS.set(Some(move_focus(FOCUS.get(), forward)));
                    InvalidateRect(hwnd, ptr::null(), 0);
                    tell(access::EVENT_FOCUS);
                }
                VK_SPACE | VK_LEFT | VK_RIGHT => on_press(hwnd, w),
                _ => {}
            }
            0
        }
        WM_EXITSIZEMOVE => {
            refit(hwnd);
            0
        }
        WM_DPICHANGED => {
            // Follow the suggested position, or the window can bounce between two monitors.
            let suggested = *(l as *const Rect);
            SetWindowPos(
                hwnd,
                ptr::null_mut(),
                suggested.left,
                suggested.top,
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
            resize(hwnd, (w & 0xFFFF) as u32);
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
    DPI.set(fit_window(hwnd, STYLE, false, dpi, (WIDTH, item_rects(96).1)));
    unsafe {
        InvalidateRect(hwnd, ptr::null(), 0);
    }
}

/// Follow a new text size, or a monitor with less room.
pub fn refit(hwnd: Handle) {
    let before = DPI.get();
    resize(hwnd, window_dpi(hwnd));
    if DPI.get() != before {
        move_inside(hwnd, hwnd);
    }
}

/// Move a window into the work area of the monitor where `near` is.
pub fn move_inside(hwnd: Handle, near: Handle) {
    let (mut rect, mut anchor) = (Rect::default(), Rect::default());
    unsafe {
        GetWindowRect(hwnd, &mut rect);
        GetWindowRect(near, &mut anchor);
    }
    if let Some(area) = work_area(&anchor) {
        let size = (rect.right - rect.left, rect.bottom - rect.top);
        let (x, y) = keep_inside(area, rect.left, rect.top, size);
        let flags = SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE;
        unsafe {
            SetWindowPos(hwnd, ptr::null_mut(), x, y, 0, 0, flags);
        }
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
        icon_sm: super::tray::app_icon(unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16)),
    };
    unsafe {
        RegisterClassExW(&class);
    }
}

/// Shift a window of `size` at (`x`, `y`) so it stays inside `area`; the top left corner wins.
pub fn keep_inside(area: Rect, x: i32, y: i32, size: (i32, i32)) -> (i32, i32) {
    (
        x.min(area.right - size.0).max(area.left),
        y.min(area.bottom - size.1).max(area.top),
    )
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
            STYLE,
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
            FOCUS.set(None);
            set_dark_title_bar(hwnd, dark);
            resize(hwnd, window_dpi(hwnd));
            // The main window often sits in the corner above the tray.
            move_inside(hwnd, owner);
            ShowWindow(hwnd, SW_SHOW);
        }
        hwnd
    }
}

#[cfg(test)]
mod tests {
    use super::super::paint::{rgb, Canvas};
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
        assert_eq!((Number::TrimIdle.format(0), Number::TrimIdle.format(10)), ("Off".into(), "10 min".into()));
        assert_eq!(Number::Danger.format(90), "90%");
    }

    #[test]
    fn keyboard_reaches_every_control_and_changes_it() {
        let mut seen = Vec::new();
        let mut focus = move_focus(None, true);
        while !seen.contains(&focus) {
            assert!(!matches!(ITEMS[focus], Item::Section(_)));
            assert_eq!(move_focus(Some(move_focus(Some(focus), true)), false), focus);
            seen.push(focus);
            focus = move_focus(Some(focus), true);
        }
        let controls = ITEMS.iter().filter(|i| !matches!(i, Item::Section(_)));
        assert_eq!(seen.len(), controls.count());
        assert_eq!(move_focus(None, false), ITEMS.len() - 1);

        let mut prefs = Prefs::defaults(&crate::config::AppConfig::default());
        for index in seen {
            let before = prefs.clone();
            match ITEMS[index] {
                Item::Check(..) => {
                    assert!(!press(&mut prefs, index, VK_RIGHT));
                    assert!(press(&mut prefs, index, VK_SPACE));
                }
                _ => {
                    assert!(!press(&mut prefs, index, VK_SPACE));
                    let moved = press(&mut prefs, index, VK_RIGHT);
                    assert!(moved || press(&mut prefs, index, VK_LEFT));
                }
            }
            assert_ne!(prefs, before);
        }
    }

    #[test]
    fn clicks_land_on_the_drawn_controls_at_any_dpi() {
        for dpi in [96, 120, 144, 192] {
            let mut prefs = Prefs::defaults(&crate::config::AppConfig::default());
            let (rects, height) = item_rects(dpi);
            assert!(rects.last().unwrap().bottom <= height);
            let (minus, plus) = step_buttons(rects[1], dpi);
            assert!(click(&mut prefs, plus.left + 1, plus.top + 1, dpi));
            assert_eq!(prefs.above, 50);
            assert!(click(&mut prefs, minus.left + 1, minus.top + 1, dpi));
            assert_eq!(prefs.above, 0);
            assert!(!click(&mut prefs, rects[0].left + 1, rects[0].top + 1, dpi));
        }
    }

    #[test]
    fn an_empty_check_box_is_easy_to_see() {
        for dark in [true, false] {
            let mut prefs = Prefs::defaults(&crate::config::AppConfig::default());
            (prefs.dark, prefs.confirm) = (dark, false);
            let (rects, height) = item_rects(96);
            let mut canvas = Canvas::new(WIDTH, height).unwrap();
            render(canvas.dc, &mut prefs, Rect::new(0, 0, WIDTH, height), 96, None);
            let row = ITEMS.iter().position(|item| matches!(item, Item::Check(Flag::Confirm, _))).unwrap();
            let left = (rects[row].top + rects[row].bottom) / 2 * WIDTH + rects[row].left + 8;
            let [blue, green, red, _] = canvas.pixels()[left as usize].to_le_bytes();
            assert_eq!(rgb(red, green, blue), Theme::of(dark).check_border);
        }
    }

    #[test]
    fn a_screen_reader_can_change_what_the_mouse_changes() {
        let mut prefs = Prefs::defaults(&crate::config::AppConfig::default());
        prefs.every = 30;
        let parts = describe(&mut prefs, 144, None);
        let controls = ITEMS.iter().filter(|item| !matches!(item, Item::Section(_))).count();
        assert_eq!(parts.iter().filter(|part| part.role != access::TEXT && part.role != access::BUTTON).count(), controls);
        for part in &parts {
            let Hit::Row(row, key) = part.hit else {
                panic!("no row");
            };
            let (mut by_mouse, mut by_key) = (prefs.clone(), prefs.clone());
            let (x, y) = ((part.area.left + part.area.right) / 2, (part.area.top + part.area.bottom) / 2);
            if !part.action.is_empty() {
                assert_eq!(click(&mut by_mouse, x, y, 144), press(&mut by_key, row, key), "{}", part.name);
                assert_eq!(by_mouse, by_key, "{}", part.name);
            }
            let after = describe(&mut by_key, 144, Some(row));
            let same = after.iter().find(|other| other.name == part.name).unwrap();
            let is_checked = |part: &Part| part.state & access::CHECKED != 0;
            assert_eq!(is_checked(same) != is_checked(part), key == VK_SPACE, "{}", part.name);
        }
        let value = |name| parts.iter().find(|part| part.name == name).unwrap().value.as_str();
        assert_eq!((value("Clean every"), value("Clean when above")), ("30 min", "Off"));
    }

    #[test]
    fn window_is_kept_inside_the_work_area() {
        let area = Rect::new(-1920, 0, 0, 1040);
        assert_eq!(keep_inside(area, -300, 900, (360, 400)), (-360, 640));
        assert_eq!(keep_inside(area, -1000, 100, (360, 400)), (-1000, 100));
        assert_eq!(keep_inside(area, -5000, -9, (360, 2000)), (-1920, 0));
    }
}
