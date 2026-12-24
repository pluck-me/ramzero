//! The `Memory by app... (F3)` window: one row for each app, and a menu to trim one app or to keep it
//! out of the cleanups. Left/Right choose the column to sort by, Space turns the order around, Enter
//! or the menu key opens the menu and Esc closes the window.
//!
//! The rows are in a native list view for its scrolling, keyboard and screen reader support. It keeps
//! no data: it asks for the text and the drawing of the rows that it shows.

use super::access;
use super::ffi::*;
use super::menu;
use super::paint::{fill, frame, scale, text, text_width, triangle, Fonts, Theme};
use super::settings::keep_inside;
use super::tray::copy_wide;
use crate::config::{AppConfig, CleanConfig, ProcessList};
use crate::error::Result;
use crate::format::format_bytes;
use crate::winapi::privileges::{enable_all_memory_privileges, is_elevated};
use crate::winapi::processes::{
    is_listed, trim_processes, ProcessMemoryInfo, ProcessScanner, TrimOptions,
};
use crate::winapi::{from_wide_slice, to_wide};
use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::ptr;
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard, PoisonError};

const CLASS: &str = "RamZeroAppsWindow";
const STYLE: u32 = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
/// Client size, and the dots per inch of the content for which it was chosen.
type Size = (i32, i32, u32);
/// Client size of the first window, and the smallest one that still shows every column.
const SIZE: Size = (420, 460, 96);
const MIN_SIZE: (i32, i32) = (320, 180);
const ROW_H: i32 = 22;
const STATUS_H: i32 = 25;
const PAD: i32 = 12;
/// Titles of the columns, and how far each one ends from the right edge of the list.
const COLUMNS: [(&str, i32); 3] = [("App", 176), ("Processes", 92), ("Memory", 0)];
const APP: usize = 0;
const PROCESSES: usize = 1;
const MEMORY: usize = 2;

const TIMER_ID: usize = 1;
const REFRESH_MS: u32 = 2000;
/// Sent by a worker thread that put something into the inbox.
const WM_APP_FOUND: u32 = WM_APP + 5;

const TRIM: u32 = 1;
const NEVER_CLEAN: u32 = 2;
const PAUSE: u32 = 3;

struct AppRow {
    name: String,
    processes: u32,
    bytes: u64,
}

struct State {
    hwnd: Handle,
    list: Cell<Handle>,
    /// The text below the list. It is a control, so that a screen reader can read it at any time.
    line: Cell<Handle>,
    /// Window procedure of the list view.
    list_proc: Cell<Option<WndProc>>,
    fonts: RefCell<Fonts>,
    dark: Cell<bool>,
    rows: RefCell<Vec<AppRow>>,
    /// Column that the rows are sorted by, and whether their order is turned around.
    sort: Cell<(usize, bool)>,
    scanning: Cell<bool>,
    trimming: Cell<bool>,
    /// The size that the user wants. The screen can be too small for it.
    size: Cell<Size>,
    /// Dots per inch of the content when the window got its size.
    fitted: Cell<u32>,
}

thread_local! {
    static STATE: RefCell<Option<Rc<State>>> = const { RefCell::new(None) };
    /// Where the window was when it was closed.
    static PLACE: Cell<Option<(Rect, Size)>> = const { Cell::new(None) };
}

fn state() -> Option<Rc<State>> {
    STATE.with(|state| state.borrow().clone())
}

/// Hand-off from the worker threads.
#[derive(Default)]
struct Inbox {
    /// The open window, or 0. A thread that ends later must not reach a recycled handle.
    window: usize,
    rows: Option<Vec<AppRow>>,
    /// What came out of "Trim now".
    trimmed: Option<String>,
}

static INBOX: Mutex<Inbox> = Mutex::new(Inbox {
    window: 0,
    rows: None,
    trimmed: None,
});

fn inbox() -> MutexGuard<'static, Inbox> {
    INBOX.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One row for each executable name.
fn group(processes: Vec<ProcessMemoryInfo>) -> Vec<AppRow> {
    let mut rows: Vec<AppRow> = Vec::new();
    for p in processes {
        let bytes = p.private_working_set_bytes;
        if let Some(row) = rows.iter_mut().find(|row| row.name.eq_ignore_ascii_case(&p.name)) {
            row.processes += 1;
            row.bytes += bytes;
        } else if !p.name.is_empty() {
            rows.push(AppRow { name: p.name, processes: 1, bytes });
        }
    }
    rows
}

/// Names from A to Z and numbers from the largest, or the other way around.
fn compare<'a>(a: &'a AppRow, b: &'a AppRow, (column, reversed): (usize, bool)) -> Ordering {
    let order = match column {
        APP => Ordering::Equal,
        PROCESSES => b.processes.cmp(&a.processes),
        _ => b.bytes.cmp(&a.bytes),
    };
    let letters = |row: &'a AppRow| row.name.bytes().map(|b| b.to_ascii_lowercase());
    let order = order.then_with(|| letters(a).cmp(letters(b)));
    if reversed {
        order.reverse()
    } else {
        order
    }
}

/// Sort by insertion. That is fast enough for the apps of one PC, and it saves the 3 KB that the
/// sort of the standard library would add to the program.
fn sorted(rows: Vec<AppRow>, sort: (usize, bool)) -> Vec<AppRow> {
    let mut sorted: Vec<AppRow> = Vec::with_capacity(rows.len());
    for row in rows {
        let at = sorted.partition_point(|other| compare(other, &row, sort).is_lt());
        sorted.insert(at, row);
    }
    sorted
}

/// Trim every process of one app and say in one line what came out of it.
fn trim_app(scanner: &mut ProcessScanner, name: &str, hard_trim: bool) -> Result<String> {
    let _ = enable_all_memory_privileges();
    let mut memory = |pids: &mut Vec<u32>| -> Result<u64> {
        let mut bytes = 0;
        for p in scanner.scan()? {
            if p.name.eq_ignore_ascii_case(name) {
                pids.push(p.pid);
                bytes += p.private_working_set_bytes;
            }
        }
        Ok(bytes)
    };
    let mut pids = Vec::new();
    let before = memory(&mut pids)?;
    let report = trim_processes(&TrimOptions::only(pids, hard_trim))?;
    let denied = report.items.iter().filter(|item| {
        item.skipped_reason.as_deref().is_some_and(|why| why.starts_with("Access denied"))
    });
    let released = format_bytes(before.saturating_sub(memory(&mut Vec::new())?));
    let why = if is_elevated() { "protected by Windows" } else { "denied by Windows, elevate RamZero" };
    Ok(match (denied.count(), report.trimmed_count) {
        (0, _) => format!("{name}: {released} released"),
        (_, 0) => format!("{name}: {why}"),
        (denied, _) => format!("{name}: {released} released, {denied} {why}"),
    })
}

/// List the processes on a worker thread, because that can take longer than one frame. If the name of
/// an app comes with it, trim that app first, with a hard trim or not.
fn start_worker(window: usize, trim: Option<(String, bool)>) -> bool {
    let job = move || {
        let mut scanner = ProcessScanner::new();
        let trimmed = trim.map(|(name, hard_trim)| {
            trim_app(&mut scanner, &name, hard_trim).unwrap_or_else(|e| format!("{name}: {e}"))
        });
        let rows = scanner.scan().map(group).unwrap_or_default();
        let mut inbox = inbox();
        if inbox.window == window {
            inbox.rows = Some(rows);
            if trimmed.is_some() {
                inbox.trimmed = trimmed;
            }
            unsafe {
                PostMessageW(window as Handle, WM_APP_FOUND, 0, 0);
            }
        }
    };
    super::spawn(Box::new(job)).is_ok()
}

fn send(list: Handle, msg: u32, w: usize, l: isize) -> isize {
    unsafe { SendMessageW(list, msg, w, l) }
}

/// Left and right edge of a column in a row or a title bar that is `width` wide.
fn column(index: usize, width: i32, dpi: u32) -> (i32, i32) {
    let end = |index: usize| width - scale(COLUMNS[index].1, dpi);
    (index.checked_sub(1).map_or(0, end), end(index))
}

/// Whether an app is on each of the two lists.
fn marks(name: &str) -> [bool; 2] {
    super::with(|app| {
        [ProcessList::Excluded, ProcessList::PauseWhenRunning]
            .map(|list| is_listed(list.of(&mut app.cfg), name))
    })
    .unwrap_or_default()
}

/// What the marks of an app mean for the cleanups.
fn note(name: &str) -> &'static str {
    match marks(name) {
        [true, true] => "never cleaned, pauses",
        [true, false] => "never cleaned",
        [false, true] => "pauses cleanups",
        [false, false] => "",
    }
}

impl State {
    fn dpi(&self) -> u32 {
        self.fonts.borrow().dpi
    }

    fn redraw_list(&self) {
        unsafe {
            InvalidateRect(self.list.get(), ptr::null(), 0);
        }
    }

    fn set_status(&self, status: String) {
        send(self.line.get(), WM_SETTEXT, 0, to_wide(&status).as_ptr() as isize);
        access::say(self.line.get(), 0);
    }

    fn refresh(&self) {
        if !self.scanning.replace(true) {
            self.scanning.set(start_worker(self.hwnd as usize, None));
        }
    }

    fn trim(&self, name: String) {
        let hard_trim = super::with(|app| app.prefs.hard_trim).unwrap_or(false);
        self.set_status(format!("Trimming {name}..."));
        self.trimming.set(start_worker(self.hwnd as usize, Some((name, hard_trim))));
        if !self.trimming.get() {
            self.set_status("The trim could not start".to_string());
        }
    }

    fn on_found(&self) {
        let (rows, trimmed) = {
            let mut inbox = inbox();
            (inbox.rows.take(), inbox.trimmed.take())
        };
        if let Some(result) = trimmed {
            self.trimming.set(false);
            self.set_status(result);
        }
        if let Some(rows) = rows {
            self.scanning.set(false);
            // An empty list means that the scan failed. The next one is due soon.
            if !rows.is_empty() {
                let is_first = self.rows.borrow().is_empty();
                self.show(Some(rows));
                // The keys. By now, a screen reader has begun with the window and the list.
                if is_first {
                    access::say(self.line.get(), 0);
                }
            }
        }
    }

    fn selected(&self) -> Option<usize> {
        const LVM_GETNEXTITEM: u32 = 0x100C;
        const LVNI_SELECTED: isize = 2;
        usize::try_from(send(self.list.get(), LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED)).ok()
    }

    /// Select one row, or none.
    fn select(&self, row: Option<usize>) {
        const LVM_SETITEMSTATE: u32 = 0x102B;
        const LVIS_FOCUSED: u32 = 1;
        const LVIS_SELECTED: u32 = 2;
        // SAFETY: an all-zero LVITEMW is a valid empty value for every field.
        let mut item: LvItemW = unsafe { std::mem::zeroed() };
        item.state_mask = LVIS_SELECTED;
        if row.is_some() {
            item.state_mask |= LVIS_FOCUSED;
            item.state = item.state_mask;
        }
        let row = row.unwrap_or(usize::MAX);
        send(self.list.get(), LVM_SETITEMSTATE, row, ptr::addr_of!(item) as isize);
    }

    /// Show other rows, or the same ones in the order that is chosen now. The same app stays
    /// selected, and the view does not scroll.
    fn show(&self, rows: Option<Vec<AppRow>>) {
        const LVM_SETITEMCOUNT: u32 = 0x102F;
        const LVSICF_KEEP_VIEW: isize = 3;
        let before = self.selected();
        let old = self.rows.take();
        let is_first = old.is_empty();
        let name = before.and_then(|i| old.get(i)).map(|row| row.name.clone());
        let rows = sorted(rows.unwrap_or(old), self.sort.get());
        let after = name.and_then(|name| rows.iter().position(|row| row.name.eq_ignore_ascii_case(&name)));
        let count = rows.len();
        self.rows.replace(rows);
        send(self.list.get(), LVM_SETITEMCOUNT, count, LVSICF_KEEP_VIEW);
        if is_first {
            self.select(Some(0));
        } else if after != before {
            self.select(after);
        }
        self.fit_columns();
        self.redraw_list();
    }

    fn sort_by(&self, column: usize, reversed: bool) {
        self.sort.set((column, reversed));
        self.show(None);
    }

    /// Let the columns fill the list, also when the scroll bar comes or goes.
    fn fit_columns(&self) {
        const LVM_SETCOLUMNWIDTH: u32 = 0x101E;
        let mut client = Rect::default();
        unsafe {
            GetClientRect(self.list.get(), &mut client);
        }
        for index in 0..COLUMNS.len() {
            let (left, right) = column(index, client.right, self.dpi());
            send(self.list.get(), LVM_SETCOLUMNWIDTH, index, (right - left) as isize);
        }
    }

    fn layout(&self) {
        let mut client = Rect::default();
        unsafe {
            GetClientRect(self.hwnd, &mut client);
            let (line, margin) = (scale(STATUS_H, self.dpi()), scale(PAD, self.dpi()));
            let height = (client.bottom - line).max(0);
            let flags = SWP_NOZORDER | SWP_NOACTIVATE;
            SetWindowPos(self.list.get(), ptr::null_mut(), 0, 0, client.right, height, flags);
            SetWindowPos(self.line.get(), ptr::null_mut(), margin, height, client.right - 2 * margin, line, flags);
            InvalidateRect(self.hwnd, ptr::null(), 1);
            InvalidateRect(self.line.get(), ptr::null(), 1);
        }
        self.fit_columns();
    }

    /// Dots per inch of the content on a monitor with `dpi`.
    fn content_dpi(&self, dpi: u32) -> u32 {
        let mut rect = Rect::default();
        unsafe {
            GetWindowRect(self.hwnd, &mut rect);
        }
        fitting_dpi(&rect, dpi, MIN_SIZE, outer_size(0, 0, STYLE, false, dpi))
    }

    fn set_dpi(&self, dpi: u32) {
        let old = self.fonts.replace(Fonts::new(self.content_dpi(dpi)));
        let font = self.fonts.borrow().text;
        send(self.list.get(), WM_SETFONT, font as usize, 0);
        send(self.line.get(), WM_SETFONT, self.fonts.borrow().small as usize, 0);
        // Only now, because the list was still using them.
        drop(old);
        self.layout();
    }

    /// Outer size of the window for the size that the user wants, but not larger than the screen.
    fn wanted(&self) -> (i32, i32) {
        let (mut outer, mut client) = (Rect::default(), Rect::default());
        unsafe {
            GetWindowRect(self.hwnd, &mut outer);
            GetClientRect(self.hwnd, &mut client);
        }
        let area = work_area(&outer).unwrap_or(outer);
        let (width, height, chosen_for) = self.size.get();
        let fit = |length: i32, frame: i32, room: i32| {
            let (dpi, chosen_for) = (self.dpi() as i32, chosen_for as i32);
            ((length * dpi + chosen_for / 2) / chosen_for + frame).min(room)
        };
        (
            fit(width, outer.right - outer.left - client.right, area.right - area.left),
            fit(height, outer.bottom - outer.top - client.bottom, area.bottom - area.top),
        )
    }

    /// Size the window for its content, once for each size of the text. A window that is maximized,
    /// minimized or snapped stays like that, and gets its size when it is free again.
    fn fit(&self) {
        if self.fitted.get() == self.dpi() || !is_free(self.hwnd) {
            return;
        }
        self.fitted.set(self.dpi());
        let (width, height) = self.wanted();
        let flags = SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE;
        unsafe {
            SetWindowPos(self.hwnd, ptr::null_mut(), 0, 0, width, height, flags);
        }
        super::settings::move_inside(self.hwnd, self.hwnd);
    }

    /// Remember the size of the window, unless it has the one that follows from the last choice.
    fn keep_size(&self) {
        let (mut outer, mut client) = (Rect::default(), Rect::default());
        unsafe {
            GetWindowRect(self.hwnd, &mut outer);
            GetClientRect(self.hwnd, &mut client);
        }
        if (outer.right - outer.left, outer.bottom - outer.top) != self.wanted() {
            self.size.set((client.right, client.bottom, self.dpi()));
        }
    }

    fn set_theme(&self, dark: bool) {
        const LVM_SETBKCOLOR: u32 = 0x1001;
        self.dark.set(dark);
        set_scroll_bar_theme(self.list.get(), dark);
        send(self.list.get(), LVM_SETBKCOLOR, 0, Theme::of(dark).bg as isize);
        self.redraw_list();
    }

    /// The text of a cell.
    fn cell(&self, row: usize, column: usize) -> Option<String> {
        let rows = self.rows.borrow();
        let row = rows.get(row)?;
        Some(match column {
            APP => row.name.clone(),
            PROCESSES => row.processes.to_string(),
            _ => format_bytes(row.bytes),
        })
    }

    fn draw_row(&self, item: &DrawItemStruct) {
        let index = item.item_id as usize;
        let Some(app) = self.cell(index, APP) else {
            return;
        };
        let (theme, fonts) = (Theme::of(self.dark.get()), self.fonts.borrow());
        let (hdc, row) = (item.hdc, item.rc_item);
        let s = |v| scale(v, fonts.dpi);
        let is_selected = item.item_state & ODS_SELECTED != 0;
        let (back, color, dim) = if is_selected {
            (theme.button_hot, theme.hot_text, theme.hot_dim)
        } else {
            (theme.bg, theme.text, theme.dim)
        };
        fill(hdc, row, back);
        if is_selected && item.item_state & ODS_FOCUS != 0 {
            frame(hdc, row, theme.button_border, s(1).max(1));
        }
        let area = |index: usize| {
            let (left, right) = column(index, row.right - row.left, fonts.dpi);
            Rect::new(row.left + left + s(PAD), row.top, row.left + right - s(PAD), row.bottom)
        };
        let mut rest = area(APP);
        unsafe {
            SetBkMode(hdc, TRANSPARENT);
            let old = SelectObject(hdc, fonts.text);
            text(hdc, &app, rest, color, DT_LEFT | DT_END_ELLIPSIS);
            rest.left += text_width(hdc, &app) + s(8);
            for column in [PROCESSES, MEMORY] {
                let value = self.cell(index, column).unwrap_or_default();
                text(hdc, &value, area(column), color, DT_RIGHT);
            }
            SelectObject(hdc, fonts.small);
            if rest.left < rest.right {
                text(hdc, note(&app), rest, dim, DT_RIGHT | DT_END_ELLIPSIS);
            }
            SelectObject(hdc, old);
        }
    }

    /// Draw a column title when Windows asks for one.
    fn draw_title(&self, draw: &NmCustomDraw) -> isize {
        const CDDS_PREPAINT: u32 = 0x1;
        const CDDS_ITEMPREPAINT: u32 = 0x1_0001;
        const CDRF_DODEFAULT: isize = 0;
        const CDRF_SKIPDEFAULT: isize = 0x4;
        const CDRF_NOTIFYITEMDRAW: isize = 0x20;
        const CDIS_SELECTED: u32 = 0x01;
        const CDIS_HOT: u32 = 0x40;
        match draw.stage {
            CDDS_PREPAINT => return CDRF_NOTIFYITEMDRAW,
            CDDS_ITEMPREPAINT => {}
            _ => return CDRF_DODEFAULT,
        }
        let (theme, fonts) = (Theme::of(self.dark.get()), self.fonts.borrow());
        let (hdc, s) = (draw.hdc, |v| scale(v, fonts.dpi));
        let (back, color) = if draw.state & CDIS_SELECTED != 0 {
            (theme.button_down, theme.hot_text)
        } else if draw.state & CDIS_HOT != 0 {
            (theme.button_hot, theme.hot_text)
        } else {
            (theme.strip, theme.text)
        };
        fill(hdc, draw.rc, back);
        let title = COLUMNS[draw.item].0;
        let mut area = draw.rc;
        area.left += s(PAD);
        area.right -= s(PAD);
        unsafe {
            SetBkMode(hdc, TRANSPARENT);
            let old = SelectObject(hdc, fonts.text);
            text(hdc, title, area, color, if draw.item == APP { DT_LEFT } else { DT_RIGHT });
            let (sorted, reversed) = self.sort.get();
            if draw.item == sorted {
                let beside = text_width(hdc, title) + s(9);
                let x = if sorted == APP { area.left + beside } else { area.right - beside };
                let is_up = (sorted == APP) != reversed;
                triangle(hdc, x, (area.top + area.bottom) / 2, s(3), is_up, theme.dim);
            }
            SelectObject(hdc, old);
        }
        CDRF_SKIPDEFAULT
    }

    /// Give a cell to the list, which passes it on to screen readers.
    unsafe fn describe(&self, item: &LvItemW) {
        const LVIF_TEXT: u32 = 1;
        if item.mask & LVIF_TEXT == 0 || item.text.is_null() || item.text_max <= 0 {
            return;
        }
        let column = item.sub_item as usize;
        let mut value = self.cell(item.item as usize, column).unwrap_or_default();
        let note = if column == APP { note(&value) } else { "" };
        if !note.is_empty() {
            value = format!("{value}, {note}");
        }
        copy_wide(std::slice::from_raw_parts_mut(item.text, item.text_max as usize), &value);
    }

    /// The next app whose name starts with the letters that the user typed, or -1.
    unsafe fn find(&self, request: &NmLvFindItemW) -> isize {
        // LVFI_STRING, LVFI_SUBSTRING and LVFI_PARTIAL. Each one alone asks for a text.
        const LVFI_TEXT: u32 = 0x2 | 0x4 | 0x8;
        let LvFindInfoW { flags, text, .. } = request.find;
        if flags & LVFI_TEXT == 0 || text.is_null() {
            return -1;
        }
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        let typed = from_wide_slice(std::slice::from_raw_parts(text, length));
        let rows = self.rows.borrow();
        let start = request.start.max(0) as usize;
        let mut order = (start..rows.len()).chain(0..start.min(rows.len()));
        let found = order.find(|&i| {
            rows[i].name.get(..typed.len()).is_some_and(|name| name.eq_ignore_ascii_case(&typed))
        });
        found.map_or(-1, |i| i as isize)
    }

    /// Put the app on one of the lists in the config file, or take it off. From then on this program
    /// uses the list as it is in the file.
    fn set_mark(&self, list: ProcessList, name: &str, marked: bool) {
        let Some(path) = super::with(|app| AppConfig::resolve_path(app.options.config.as_deref())) else {
            return;
        };
        self.set_status(match AppConfig::set_listed(&path, list, name, marked) {
            Ok(names) => {
                super::with(|app| *list.of(&mut app.cfg) = names);
                let effect = match (list, marked) {
                    (ProcessList::Excluded, true) => "is never cleaned",
                    (ProcessList::Excluded, false) => "is cleaned again",
                    (_, true) => "pauses automatic cleanups while it runs",
                    (_, false) => "does not pause automatic cleanups any more",
                };
                format!("{name} {effect}")
            }
            Err(e) => format!("Config not saved: {e}"),
        });
        self.redraw_list();
    }

    /// Show the menu of the selected app at a point on the screen, or at its row.
    fn show_menu(&self, point: Option<(i32, i32)>) {
        const LVM_GETITEMRECT: u32 = 0x100E;
        const LVM_ENSUREVISIBLE: u32 = 0x1013;
        let list = self.list.get();
        let Some((index, name)) = self.selected().and_then(|i| Some((i, self.cell(i, APP)?))) else {
            return;
        };
        let (x, y) = point.unwrap_or_else(|| {
            let mut row = Rect::default();
            send(list, LVM_ENSUREVISIBLE, index, 0);
            send(list, LVM_GETITEMRECT, index, ptr::addr_of_mut!(row) as isize);
            let mut corner = Point { x: row.left + scale(PAD, self.dpi()), y: row.bottom };
            unsafe {
                ClientToScreen(list, &mut corner);
            }
            (corner.x, corner.y)
        });
        let [excluded, pauses] = marks(&name);
        // Windows itself runs on these, so they stay on the list.
        let is_built_in = is_listed(&CleanConfig::default().excluded_processes, &name);
        let choice = unsafe {
            let popup = CreatePopupMenu();
            menu::item(popup, TRIM, "&Trim now");
            menu::separator(popup);
            menu::item(popup, NEVER_CLEAN, "&Never clean");
            menu::item(popup, PAUSE, "&Pause automatic cleanups while it runs");
            for (id, on) in [(NEVER_CLEAN, excluded), (PAUSE, pauses)] {
                CheckMenuItem(popup, id, if on { MF_CHECKED } else { 0 });
            }
            for (id, off) in [(TRIM, self.trimming.get()), (NEVER_CLEAN, excluded && is_built_in)] {
                EnableMenuItem(popup, id, if off { MF_GRAYED } else { 0 });
            }
            // The rows must not move under an open menu.
            KillTimer(self.hwnd, TIMER_ID);
            let flags = TPM_RETURNCMD | TPM_RIGHTBUTTON;
            let choice = TrackPopupMenu(popup, flags, x, y, 0, self.hwnd, ptr::null());
            DestroyMenu(popup);
            SetTimer(self.hwnd, TIMER_ID, REFRESH_MS, ptr::null());
            choice as u32
        };
        match choice {
            TRIM => self.trim(name),
            NEVER_CLEAN => self.set_mark(ProcessList::Excluded, &name, !excluded),
            PAUSE => self.set_mark(ProcessList::PauseWhenRunning, &name, !pauses),
            _ => {}
        }
    }

    fn on_key(&self, key: usize) {
        let (column, reversed) = self.sort.get();
        match key {
            VK_ESCAPE => unsafe {
                // Not at once, because the list is still busy with this key.
                PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
            },
            VK_LEFT if column > 0 => self.sort_by(column - 1, false),
            VK_RIGHT if column + 1 < COLUMNS.len() => self.sort_by(column + 1, false),
            VK_SPACE => self.sort_by(column, !reversed),
            _ => {}
        }
    }

    unsafe fn on_notify(&self, l: isize) -> isize {
        const LVN_COLUMNCLICK: u32 = -108i32 as u32;
        const LVN_ITEMACTIVATE: u32 = -114i32 as u32;
        const LVN_KEYDOWN: u32 = -155i32 as u32;
        const LVN_GETDISPINFOW: u32 = -177i32 as u32;
        const LVN_ODFINDITEMW: u32 = -179i32 as u32;
        let header = &*(l as *const NmHdr);
        let details = (header as *const NmHdr).add(1);
        match header.code {
            LVN_GETDISPINFOW => self.describe(&*details.cast()),
            LVN_ODFINDITEMW => return self.find(&*(l as *const NmLvFindItemW)),
            // Enter, or a double click. Not at once, because the list is still busy with it.
            LVN_ITEMACTIVATE => {
                PostMessageW(self.hwnd, WM_CONTEXTMENU, header.from as usize, -1);
            }
            LVN_COLUMNCLICK => {
                // NMLISTVIEW goes on with the item, which is not used here, and the column.
                let clicked = *details.cast::<i32>().add(1) as usize;
                self.sort_by(clicked, self.sort.get() == (clicked, false));
            }
            // NMLVKEYDOWN goes on with the key.
            LVN_KEYDOWN => self.on_key(usize::from(*details.cast::<u16>())),
            _ => {}
        }
        0
    }

}

/// The column titles belong to the list view, which does not pass on their requests to draw them.
unsafe extern "system" fn list_proc(list: Handle, msg: u32, w: usize, l: isize) -> isize {
    const NM_CUSTOMDRAW: u32 = -12i32 as u32;
    let Some(state) = state() else {
        return DefWindowProcW(list, msg, w, l);
    };
    match msg {
        WM_NOTIFY if (*(l as *const NmHdr)).code == NM_CUSTOMDRAW => {
            state.draw_title(&*(l as *const NmCustomDraw))
        }
        // A right click on a column title does not mean the selected app.
        WM_CONTEXTMENU if w as Handle != list => 0,
        _ => CallWindowProcW(state.list_proc.get(), list, msg, w, l),
    }
}

unsafe extern "system" fn wnd_proc(hwnd: Handle, msg: u32, w: usize, l: isize) -> isize {
    let Some(state) = state() else {
        return DefWindowProcW(hwnd, msg, w, l);
    };
    match msg {
        // Only what the list and the line leave free.
        WM_ERASEBKGND => {
            let mut area = Rect::default();
            GetClientRect(hwnd, &mut area);
            fill(w as Handle, area, Theme::of(state.dark.get()).bg);
            return 1;
        }
        WM_GETOBJECT => {
            access::mark_live(state.line.get(), 0);
            return DefWindowProcW(hwnd, msg, w, l);
        }
        WM_CTLCOLORSTATIC => {
            const DC_BRUSH: i32 = 18;
            let theme = Theme::of(state.dark.get());
            SetBkMode(w as Handle, TRANSPARENT);
            SetTextColor(w as Handle, theme.dim);
            SetDCBrushColor(w as Handle, theme.bg);
            return GetStockObject(DC_BRUSH) as isize;
        }
        WM_TIMER => state.refresh(),
        WM_APP_FOUND => state.on_found(),
        WM_NOTIFY => return state.on_notify(l),
        WM_MEASUREITEM => {
            (*(l as *mut MeasureItemStruct)).item_height = scale(ROW_H, state.dpi()) as u32;
        }
        WM_DRAWITEM => state.draw_row(&*(l as *const DrawItemStruct)),
        WM_CONTEXTMENU => {
            if w as Handle == state.list.get() {
                state.show_menu((l != -1).then(|| super::mouse_point(l)));
            }
        }
        WM_SETFOCUS => {
            SetFocus(state.list.get());
        }
        WM_SIZE => {
            const SIZE_MINIMIZED: usize = 1;
            if w == SIZE_MINIMIZED {
                KillTimer(hwnd, TIMER_ID);
            } else {
                state.layout();
                state.fit();
                SetTimer(hwnd, TIMER_ID, REFRESH_MS, ptr::null());
            }
        }
        WM_EXITSIZEMOVE if is_free(hwnd) => state.keep_size(),
        WM_GETMINMAXINFO => {
            let dpi = state.dpi();
            let (width, height) = (scale(MIN_SIZE.0, dpi), scale(MIN_SIZE.1, dpi));
            let (x, y) = outer_size(width, height, STYLE, false, window_dpi(hwnd));
            (*(l as *mut MinMaxInfo)).min_track_size = Point { x, y };
        }
        WM_DPICHANGED => {
            // First, because the smallest size of the window depends on it.
            state.set_dpi((w & 0xFFFF) as u32);
            state.fitted.set(state.dpi());
            let area = *(l as *const Rect);
            let (width, height) = (area.right - area.left, area.bottom - area.top);
            let flags = SWP_NOZORDER | SWP_NOACTIVATE;
            SetWindowPos(hwnd, ptr::null_mut(), area.left, area.top, width, height, flags);
            if is_free(hwnd) {
                state.keep_size();
            }
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_ID);
            let mut area = Rect::default();
            if IsIconic(hwnd) == 0 && IsZoomed(hwnd) == 0 && GetWindowRect(hwnd, &mut area) != 0 {
                state.keep_size();
                PLACE.set(Some((area, state.size.get())));
            }
            *inbox() = Inbox::default();
            super::with(|app| app.apps = ptr::null_mut());
        }
        // The list is gone now, so its fonts can go too.
        WM_NCDESTROY => {
            STATE.take();
            return DefWindowProcW(hwnd, msg, w, l);
        }
        _ => return DefWindowProcW(hwnd, msg, w, l),
    }
    0
}

/// Register the window class, with the icons of the main window.
pub fn register(main: &WndClassExW) {
    let name = to_wide(CLASS);
    let class = WndClassExW {
        wnd_proc,
        class_name: name.as_ptr(),
        ..*main
    };
    unsafe {
        RegisterClassExW(&class);
    }
}

/// Whether a "Trim now" is still running.
pub fn is_trimming() -> bool {
    state().is_some_and(|state| state.trimming.get())
}

/// Follow a new text size. The window grows with its content, but not over the screen.
pub fn refit() {
    let Some(state) = state() else {
        return;
    };
    let dpi = window_dpi(state.hwnd);
    if state.content_dpi(dpi) != state.dpi() {
        state.set_dpi(dpi);
        state.fit();
    }
}

pub fn set_theme(dark: bool) {
    if let Some(state) = state() {
        state.set_theme(dark);
    }
}

/// Create the hidden window where it was the last time, or else next to `near`, a window on a
/// monitor with this `dpi`.
fn create(near: Rect, dpi: u32, dark: bool, on_top: bool) -> Option<Rc<State>> {
    const GWLP_WNDPROC: i32 = -4;
    const LVS_REPORT: u32 = 0x0001;
    const LVS_SINGLESEL: u32 = 0x0004;
    const LVS_SHOWSELALWAYS: u32 = 0x0008;
    const LVS_OWNERDRAWFIXED: u32 = 0x0400;
    const LVS_OWNERDATA: u32 = 0x1000;
    const LVM_SETEXTENDEDLISTVIEWSTYLE: u32 = 0x1036;
    const LVS_EX_FULLROWSELECT: isize = 0x0000_0020;
    const LVS_EX_DOUBLEBUFFER: isize = 0x0001_0000;
    const LVM_INSERTCOLUMNW: u32 = 0x1061;
    const LVCF_TEXT: u32 = 4;
    const SS_CENTER: u32 = 0x0001;
    const SS_NOPREFIX: u32 = 0x0080;
    const SS_CENTERIMAGE: u32 = 0x0200;
    const SS_ENDELLIPSIS: u32 = 0x4000;

    let (area, size) = PLACE.get().unwrap_or_else(|| {
        let (left, top) = (near.left + 24, near.top + 40);
        let (w, h) = outer_size(scale(SIZE.0, dpi), scale(SIZE.1, dpi), STYLE, false, dpi);
        (Rect::new(left, top, left + w, top + h), SIZE)
    });
    let (w, h) = (area.right - area.left, area.bottom - area.top);
    let (x, y) = keep_inside(work_area(&area).unwrap_or(area), area.left, area.top, (w, h));
    let (class, title) = (to_wide(CLASS), to_wide("Memory by app"));
    let none = ptr::null_mut();
    unsafe {
        let top = if on_top { WS_EX_TOPMOST } else { 0 };
        let module = GetModuleHandleW(ptr::null());
        // Not moved there later: on a monitor with another DPI, Windows would scale the size again.
        let hwnd = CreateWindowExW(
            top, class.as_ptr(), title.as_ptr(), STYLE, x, y, w, h, none, none, module, none,
        );
        if hwnd.is_null() {
            return None;
        }
        let dpi = window_dpi(hwnd);
        let state = Rc::new(State {
            hwnd,
            list: Cell::new(none),
            line: Cell::new(none),
            list_proc: Cell::new(None),
            fonts: RefCell::new(Fonts::new(dpi)),
            dark: Cell::new(dark),
            rows: RefCell::default(),
            sort: Cell::new((MEMORY, false)),
            scanning: Cell::new(false),
            trimming: Cell::new(false),
            size: Cell::new(size),
            fitted: Cell::new(0),
        });
        STATE.set(Some(state.clone()));
        let style = LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_OWNERDRAWFIXED | LVS_OWNERDATA;
        let list = create_list_view(hwnd, title.as_ptr(), WS_CHILD | WS_VISIBLE | style);
        if list.is_null() {
            DestroyWindow(hwnd);
            return None;
        }
        state.list.set(list);
        let (class, keys) = (to_wide("STATIC"), to_wide("Right-click or Enter: options, Left/Right: sort"));
        let style = WS_CHILD | WS_VISIBLE | SS_CENTER | SS_NOPREFIX | SS_CENTERIMAGE | SS_ENDELLIPSIS;
        state.line.set(CreateWindowExW(
            0, class.as_ptr(), keys.as_ptr(), style, 0, 0, 0, 0, hwnd, none, none, none,
        ));
        let previous = SetWindowLongPtrW(list, GWLP_WNDPROC, list_proc as *const () as isize);
        state.list_proc.set(std::mem::transmute::<isize, Option<WndProc>>(previous));
        inbox().window = hwnd as usize;
        let look = LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER;
        send(list, LVM_SETEXTENDEDLISTVIEWSTYLE, look as usize, look);
        for (index, (title, _)) in COLUMNS.iter().enumerate() {
            let title = to_wide(title);
            let mut column: LvColumnW = std::mem::zeroed();
            column.mask = LVCF_TEXT;
            column.text = title.as_ptr();
            send(list, LVM_INSERTCOLUMNW, index, ptr::addr_of!(column) as isize);
        }
        set_dark_title_bar(hwnd, dark);
        state.set_theme(dark);
        state.set_dpi(dpi);
        state.fit();
        Some(state)
    }
}

/// Open the window. The caller tracks the returned handle.
pub fn open(owner: Handle, dark: bool, on_top: bool) -> Handle {
    let mut near = Rect::default();
    unsafe {
        GetWindowRect(owner, &mut near);
    }
    let Some(state) = create(near, window_dpi(owner), dark, on_top) else {
        return ptr::null_mut();
    };
    state.refresh();
    unsafe {
        ShowWindow(state.hwnd, SW_SHOW);
        SetForegroundWindow(state.hwnd);
    }
    state.hwnd
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(apps: &[(&str, u64)]) -> Vec<AppRow> {
        let row = |&(name, bytes): &(&str, u64)| AppRow { name: name.into(), processes: 1, bytes };
        apps.iter().map(row).collect()
    }

    #[test]
    fn one_row_for_each_app_in_the_chosen_order() {
        let shown = |sort| -> Vec<(String, u32, u64)> {
            let process = |&(name, bytes): &(&str, u64)| ProcessMemoryInfo {
                name: name.to_string(),
                private_working_set_bytes: bytes,
                ..Default::default()
            };
            let processes = [("b.exe", 5), ("a.exe", 3), ("", 99), ("B.EXE", 4), ("C.exe", 9)];
            let rows = sorted(group(processes.iter().map(process).collect()), sort);
            rows.into_iter().map(|row| (row.name, row.processes, row.bytes)).collect()
        };
        let [a, b, c] = [("a.exe", 1, 3), ("b.exe", 2, 9), ("C.exe", 1, 9)]
            .map(|(name, processes, bytes)| (name.to_string(), processes, bytes));
        assert_eq!(shown((APP, false)), [a.clone(), b.clone(), c.clone()]);
        assert_eq!(shown((APP, true)), [c.clone(), b.clone(), a.clone()]);
        // The same number: by name.
        assert_eq!(shown((PROCESSES, false)), [b.clone(), a.clone(), c.clone()]);
        assert_eq!(shown((MEMORY, false)), [b.clone(), c.clone(), a.clone()]);
        assert_eq!(shown((MEMORY, true)), [a, c, b]);
    }

    #[test]
    fn window_follows_its_app_and_scaling_and_leaves_nothing_behind() {
        const LVM_GETITEMCOUNT: u32 = 0x1004;
        const LVM_GETITEMRECT: u32 = 0x100E;
        let null = ptr::null_mut();
        register(&WndClassExW {
            cb_size: size_of::<WndClassExW>() as u32,
            style: 0,
            wnd_proc,
            cls_extra: 0,
            wnd_extra: 0,
            instance: unsafe { GetModuleHandleW(ptr::null()) },
            icon: null,
            cursor: null,
            background: null,
            menu_name: ptr::null(),
            class_name: ptr::null(),
            icon_sm: null,
        });
        let before = gui_object_count();
        for _ in 0..30 {
            let window = create(Rect::new(0, 0, 9, 9), 96, true, false).unwrap();
            let (hwnd, list, line) = (window.hwnd, window.list.get(), window.line.get());
            let found = |rows| {
                inbox().rows = Some(rows);
                window.on_found();
            };
            let selected = || window.selected().and_then(|i| window.cell(i, APP));
            found(rows(&[("a", 1), ("b", 2), ("c", 3)]));
            assert_eq!(send(list, LVM_GETITEMCOUNT, 0, 0), 3);
            assert_eq!(selected().as_deref(), Some("c"), "the largest one");
            // A failed scan changes nothing.
            found(Vec::new());
            found(rows(&[("c", 0), ("b", 2), ("a", 1), ("d", 9)]));
            assert_eq!((window.selected(), selected().as_deref()), (Some(3), Some("c")));
            window.on_key(VK_LEFT);
            window.on_key(VK_LEFT);
            window.on_key(VK_LEFT);
            window.on_key(VK_SPACE);
            assert_eq!(window.sort.get(), (APP, true));
            assert_eq!((window.selected(), selected().as_deref()), (Some(1), Some("c")));
            found(rows(&[("b", 2), ("d", 9)]));
            assert_eq!(selected(), None, "it has ended");

            for dpi in [192, 144, 96] {
                let area = Rect::new(0, 0, 400 * dpi / 96, 300 * dpi / 96);
                let mut row = Rect::default();
                let mut client = Rect::default();
                let (mut all, mut above, mut below) = (Rect::default(), Rect::default(), Rect::default());
                unsafe {
                    SendMessageW(hwnd, WM_DPICHANGED, dpi as usize, ptr::addr_of!(area) as isize);
                    GetClientRect(list, &mut client);
                    GetClientRect(hwnd, &mut all);
                    GetWindowRect(list, &mut above);
                    GetWindowRect(line, &mut below);
                }
                // The line is right below the list and ends with the window.
                let ends = (above.bottom - above.top, below.top - above.top, below.bottom - above.top);
                let height = all.bottom - scale(STATUS_H, dpi as u32);
                assert_eq!(ends, (height, height, all.bottom));
                send(list, LVM_GETITEMRECT, 0, ptr::addr_of_mut!(row) as isize);
                assert_eq!((row.bottom - row.top, row.right), (ROW_H * dpi / 96, client.right));
            }
            unsafe {
                DestroyWindow(hwnd);
            }
            assert!(state().is_none());
            assert_eq!(PLACE.get().map(|(area, _)| area.right), Some(400));
        }

        let client = |window: &State| {
            let mut client = Rect::default();
            unsafe {
                GetClientRect(window.hwnd, &mut client);
            }
            (client.right, client.bottom)
        };
        let scaled = |window: &State, times| {
            window.set_dpi(window_dpi(window.hwnd) * times);
            window.fit();
            let mut outer = Rect::default();
            unsafe {
                GetWindowRect(window.hwnd, &mut outer);
            }
            let area = work_area(&outer).unwrap();
            assert!(outer.right - outer.left <= area.right - area.left, "{outer:?}");
            assert!(outer.bottom - outer.top <= area.bottom - area.top, "{outer:?}");
            client(window)
        };
        let window = create(Rect::new(0, 0, 9, 9), 96, true, false).unwrap();
        let first = client(&window);
        assert_eq!(scaled(&window, 2), (first.0 * 2, first.1 * 2));
        // Too large for most screens. It still knows the size that it had.
        scaled(&window, 4);
        assert_eq!(scaled(&window, 1), first);
        unsafe {
            SetWindowPos(window.hwnd, null, 0, 0, 500, 333, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
            SendMessageW(window.hwnd, WM_EXITSIZEMOVE, 0, 0);
        }
        let chosen = client(&window);
        scaled(&window, 4);
        unsafe {
            DestroyWindow(window.hwnd);
        }
        let again = create(Rect::new(0, 0, 9, 9), 96, true, false).unwrap();
        assert_eq!((client(&again), chosen == first), (chosen, false));
        unsafe {
            DestroyWindow(again.hwnd);
        }
        // Tests run in parallel, so other tests may hold a few objects of their own.
        assert!(gui_object_count() < before + 50);
    }
}
