//! Compact Win32 GUI in the classic Mem Reduct style: grouped two-column memory view,
//! split "Clean memory" button, numeric tray icon and auto-clean. Pure `std` + FFI.
//!
//! All state lives in one thread-local [`App`]. It is only ever borrowed through [`with`],
//! and never across a call that runs a modal loop (menus, message boxes, UAC).

mod access;
mod apps;
mod ffi;
mod idle;
mod menu;
mod paint;
mod prefs;
mod settings;
mod tray;

use crate::config::{while_locked, with_user_rights, AppConfig, ConfigWatch};
use crate::engine::{execute_clean, CleanReport};
use crate::error::{MemError, Result};
use crate::format::{format_bytes, format_duration_ms};
use crate::history::HistoryStore;
use crate::winapi::elevate::relaunch_exe_elevated_detached;
use crate::winapi::memory::{query_memory_snapshot, MemorySnapshot};
use crate::winapi::memory_pressure::{analyze_memory_health, analyze_with_snapshot};
use crate::winapi::nt_ext::EcoLedger;
use crate::winapi::privileges::is_elevated;
use crate::winapi::processes::{get_foreground_pid, ProcessScanner};
use crate::winapi::protected_copy::version_number;
use crate::winapi::scheduler::{
    gui_task_installed, gui_task_is_outdated, install_gui_task, uninstall_gui_task, update_gui_copy,
};
use crate::winapi::{self_trim_footprint, to_wide};
use access::{Access, Part};
use ffi::*;
use idle::IdleTrim;
use paint::{
    paint_buffered, render, Canvas, Fonts, Group, Hit, Layout, Level, Row, Theme, View,
    COLOR_DANGER, COLOR_OK, COLOR_WARNING,
};
use prefs::{build_request, AutoClean, CleanWhat, Prefs, PrefsFile};
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::ptr;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tray::Tray;

const CLASS: &str = "RamZeroGuiWindow";
const TITLE: &str = "RamZero";
const MUTEX: &str = "Local\\RamZeroGui";
const STYLE: u32 = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;

const WM_APP_CLEAN_DONE: u32 = WM_APP + 2;
/// Sent by a second launch: bring the running window forward, or make room for a newer version.
const WM_APP_SHOW: u32 = WM_APP + 3;
/// Sent by an elevated launch: a non-elevated instance makes room for it too.
const WM_APP_TAKEOVER: u32 = WM_APP + 4;
/// `wParam` of both. The version of the new launch comes above these flags.
const QUIET: usize = 1;
const REPLACE: usize = 2;
const VERSION_SHIFT: u32 = 8;
const VERSION: u32 = version_number(env!("CARGO_PKG_VERSION").as_bytes());
/// Answers to both. 3.0.0 has only the first one, and 0 for everything else.
const EXITING: usize = 1;
const SHOWN: usize = 2;
const NEEDS_ADMIN: usize = 3;

const TIMER_ID: usize = 1;
const REFIT_TIMER: usize = 2;
const HOTKEY_ID: i32 = 1;
const TICK_MS: u32 = 1000;
/// Health analysis walks every process, so it runs less often than the memory counters.
const HEALTH_EVERY_TICKS: u32 = 5;
/// A look for a new config every two seconds, as in the daemon.
const CONFIG_EVERY_TICKS: u32 = 2;
/// Another program may still be releasing Ctrl+F1 when we start, so wait before we call it taken.
const HOTKEY_GRACE_TICKS: u32 = 5;
/// How long a hidden window waits for the taskbar (logon, Explorer restart) before reappearing.
const TRAY_GRACE_TICKS: u32 = 30;

/// Executable name of the windowed front end, installed beside `ramzero.exe`.
pub const GUI_EXE: &str = "ramzero-gui.exe";

/// Command-line options shared by `ramzero gui` and `ramzero-gui.exe`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GuiOptions {
    pub minimized: bool,
    pub screenshot: Option<PathBuf>,
    pub config: Option<PathBuf>,
    /// Hidden: the user agreed that this version replaces the copy that starts with Windows.
    pub update_startup: bool,
}

impl GuiOptions {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut out = Self::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((f, v)) => (f, Some(v.to_string())),
                None => (arg.as_str(), None),
            };
            if flag == "--minimized" {
                out.minimized = true;
                continue;
            }
            if flag == "--update-startup" {
                out.update_startup = true;
                continue;
            }
            let slot = match flag {
                "--config" => &mut out.config,
                "--screenshot-bmp" => &mut out.screenshot,
                _ => {
                    return Err(MemError::InvalidInput(format!(
                        "Unknown argument '{arg}'. Supported: --minimized, --config <PATH>, --screenshot-bmp <PATH>"
                    )))
                }
            };
            let value = inline
                .or_else(|| args.next().cloned())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| MemError::InvalidInput(format!("Missing value for '{flag}'")))?;
            *slot = Some(PathBuf::from(value));
        }
        Ok(out)
    }

    /// Arguments to hand to `ramzero-gui.exe`.
    pub fn to_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        if self.minimized {
            args.push("--minimized".to_string());
        }
        if self.update_startup {
            args.push("--update-startup".to_string());
        }
        if let Some(config) = &self.config {
            // The elevated or detached child may start in a different directory.
            let full = std::path::absolute(config).unwrap_or_else(|_| config.clone());
            args.push("--config".to_string());
            args.push(full.to_string_lossy().into_owned());
        }
        args
    }
}

/// Path of the `ramzero-gui.exe` installed next to the running executable.
pub fn gui_exe_path() -> Result<PathBuf> {
    let path = std::env::current_exe()?.with_file_name(GUI_EXE);
    if !path.is_file() {
        return Err(MemError::InvalidInput(format!(
            "'{}' not found. Build or copy {GUI_EXE} next to ramzero.exe.",
            path.display()
        )));
    }
    Ok(path)
}

/// Start `ramzero-gui.exe` detached from this console.
pub fn spawn_gui(options: &GuiOptions) -> Result<()> {
    let exe = gui_exe_path()?;
    // A long-lived GUI must not keep the caller's pipes open.
    stop_inheriting_std_handles();
    std::process::Command::new(exe)
        .args(options.to_args())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

pub fn error_box(message: &str) {
    message_box(
        ptr::null_mut(),
        message,
        MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
    );
}

fn message_box(owner: Handle, message: &str, kind: u32) -> i32 {
    let message = to_wide(message);
    let title = to_wide(TITLE);
    unsafe { MessageBoxW(owner, message.as_ptr(), title.as_ptr(), kind) }
}

#[derive(Clone)]
struct Health {
    grade: &'static str,
    score: u8,
    reclaimable: u64,
}

struct Readings {
    snap: MemorySnapshot,
    health: Option<Health>,
}

struct App {
    hwnd: Handle,
    cfg: AppConfig,
    /// What is wrong with the config file.
    config_mistake: Option<String>,
    /// The file is refused, so the programs to leave alone are not known. Clean nothing then.
    config_refused: bool,
    config_watch: ConfigWatch,
    options: GuiOptions,
    prefs: Prefs,
    prefs_file: PrefsFile,
    admin: bool,
    /// Dots per inch of the monitor. The content can have more or less, see [`fit_window`].
    dpi: u32,
    /// Shared so a frame can be drawn without keeping the app state borrowed.
    fonts: Rc<Fonts>,
    readings: Option<Readings>,
    scanner: ProcessScanner,
    /// Process of the app that the user worked with last.
    last_app: Option<u32>,
    ticks: u32,
    auto: AutoClean,
    /// `None` while "Trim idle apps after" is off.
    idle: Option<IdleTrim>,
    eco: EcoLedger,
    /// Thread of the last cleanup, which may still be running.
    worker: Option<JoinHandle<()>>,
    cleaning: bool,
    /// A message box of ours is open; ignore further requests from the user.
    modal: bool,
    /// The UAC prompt is open, or the elevated copy is starting.
    elevating: bool,
    /// Ticks spent hidden without a tray icon, when nothing on screen leads back to the window.
    unreachable_ticks: u32,
    status: String,
    /// What the status line has shown last. A screen reader says each new text once, but not the first.
    said: String,
    hover: Hit,
    pressed: Hit,
    /// The part of the window that Space and Enter press.
    focus: Hit,
    /// The user has moved the focus with the keyboard, so show where it is.
    shows_focus: bool,
    tray: Tray,
    hotkey: bool,
    startup_task: Option<bool>,
    settings: Handle,
    /// The `Memory by app` window.
    apps: Handle,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
    /// Whether Windows draws its parts of our windows dark.
    static DARK: Cell<bool> = const { Cell::new(true) };
}

static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

type Outcome = std::result::Result<CleanReport, String>;

/// Hand-off from the cleaning thread; the window message carries no pointer.
struct Handoff {
    /// Window to notify, 0 once it is gone. The thread holds the lock while it writes the history
    /// and posts, so it can neither reach a recycled handle nor be killed halfway through a write.
    window: usize,
    outcome: Option<(Outcome, EcoLedger)>,
}

static HANDOFF: Mutex<Handoff> = Mutex::new(Handoff {
    window: 0,
    outcome: None,
});

fn handoff() -> MutexGuard<'static, Handoff> {
    HANDOFF.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Run `f` on the app state. Returns `None` before creation or during re-entrant messages.
fn with<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|cell| cell.try_borrow_mut().ok()?.as_mut().map(f))
}

fn hwnd() -> Handle {
    with(|app| app.hwnd).unwrap_or(ptr::null_mut())
}

fn invalidate() {
    let handle = hwnd();
    if !handle.is_null() {
        unsafe {
            InvalidateRect(handle, ptr::null(), 0);
        }
    }
}

fn percent_text(value: f64) -> String {
    format!("{value:.1}%")
}

fn memory_rows(usage: f64, available: u64, total: u64) -> Vec<Row> {
    vec![
        Row {
            label: "Usage",
            value: percent_text(usage),
        },
        Row {
            label: "Available",
            value: format_bytes(available),
        },
        Row {
            label: "Total available",
            value: format_bytes(total),
        },
    ]
}

/// System working set usage against its peak, as the classic tool reports it.
fn cache_usage(snap: &MemorySnapshot) -> (f64, u64, u64) {
    let cache = &snap.system_cache;
    let total = cache.peak_bytes.max(cache.current_bytes);
    let percent = if total == 0 {
        0.0
    } else {
        cache.current_bytes as f64 * 100.0 / total as f64
    };
    (percent, total - cache.current_bytes, total)
}

fn build_view(
    readings: Option<&Readings>,
    prefs: &Prefs,
    admin: bool,
    cleaning: bool,
    status: &str,
) -> View {
    let level = |p: f64| Level::of(p, f64::from(prefs.warning), f64::from(prefs.danger));
    let group = |index: usize, title, percent: Option<f64>, rows| Group {
        title,
        level: percent.map_or(Level::Normal, level),
        collapsed: prefs.collapsed[index],
        rows,
    };

    let mut groups = match readings {
        Some(Readings { snap, .. }) => {
            let phys = &snap.physical;
            let commit = &snap.commit;
            let (cache_pct, cache_free, cache_total) = cache_usage(snap);
            vec![
                group(
                    0,
                    "Physical memory",
                    Some(phys.percent),
                    memory_rows(phys.percent, phys.available_bytes, phys.total_bytes),
                ),
                group(
                    1,
                    "Pagefile / Commit",
                    Some(commit.percent),
                    memory_rows(commit.percent, commit.available_bytes, commit.limit_bytes),
                ),
                group(
                    2,
                    "System working set",
                    Some(cache_pct),
                    memory_rows(cache_pct, cache_free, cache_total),
                ),
            ]
        }
        None => ["Physical memory", "Pagefile / Commit", "System working set"]
            .into_iter()
            .enumerate()
            .map(|(i, title)| group(i, title, None, memory_rows(0.0, 0, 0)))
            .collect(),
    };

    if prefs.show_health {
        let standby = readings
            .and_then(|r| r.snap.page_lists.as_ref())
            .map_or_else(
                || "n/a".to_string(),
                |pl| {
                    format!(
                        "{} / {}",
                        format_bytes(pl.standby_total_bytes),
                        format_bytes(pl.modified_bytes)
                    )
                },
            );
        let health = readings.and_then(|r| r.health.as_ref());
        let rows = vec![
            Row {
                label: "Standby / Mod",
                value: standby,
            },
            Row {
                label: "Health",
                value: health.map_or_else(
                    || "...".to_string(),
                    |h| format!("Grade {} ({}/100)", h.grade, h.score),
                ),
            },
            Row {
                label: "Reclaimable",
                value: health.map_or_else(
                    || "...".to_string(),
                    |h| format!("~{}", format_bytes(h.reclaimable)),
                ),
            },
        ];
        groups.push(group(3, "Standby & Health", None, rows));
    }

    View {
        theme: Theme::of(prefs.dark),
        groups,
        button: if cleaning {
            "Cleaning..."
        } else {
            "Clean memory"
        },
        shield: !admin,
        status: status.to_string(),
        status_opens: false,
        hover: Hit::None,
        pressed: Hit::None,
        focus: Hit::None,
        shows_focus: false,
    }
}

fn idle_status(admin: bool, hotkey_taken: bool) -> &'static str {
    match (admin, hotkey_taken) {
        (true, false) => "Administrator \u{b7} Ctrl+F1 cleans memory",
        (false, false) => "Standard user \u{b7} elevate for a full clean",
        (true, true) => "Administrator \u{b7} Ctrl+F1 is taken by another program",
        (false, true) => "Standard user \u{b7} Ctrl+F1 is taken by another program",
    }
}

fn health_of(report: &crate::winapi::memory_pressure::MemoryHealthReport) -> Health {
    Health {
        grade: report.grade,
        score: report.score,
        reclaimable: report.estimated_reclaimable_bytes,
    }
}

impl App {
    fn view(&self) -> View {
        let mut view = build_view(
            self.readings.as_ref(),
            &self.prefs,
            self.admin,
            self.cleaning,
            &self.status,
        );
        view.status_opens = self.config_mistake.is_some();
        view.hover = self.hover;
        view.pressed = self.pressed;
        let is_there = match self.focus {
            Hit::Header(i) => i < view.groups.len(),
            Hit::Status => view.status_opens,
            _ => true,
        };
        view.focus = if is_there { self.focus } else { Hit::Button };
        view.shows_focus = self.shows_focus;
        if let Some(name) = &self.auto.paused_by {
            view.status = format!("Auto-clean paused while {name} runs");
        }
        if self.prefs_file.is_unread() {
            view.status = "Cannot read gui.ini yet, changes are not saved".to_string();
        }
        view
    }

    fn layout(&self) -> Layout {
        Layout::for_view(&self.view(), self.fonts.dpi)
    }

    fn parts(&self) -> Vec<Part> {
        self.view().parts(&self.layout())
    }

    /// What the user points at. The status line only counts if it has more to say.
    fn hit(&self, x: i32, y: i32) -> Hit {
        match self.layout().hit(x, y) {
            Hit::Status if self.config_mistake.is_none() => Hit::None,
            hit => hit,
        }
    }

    fn visible(&self) -> bool {
        unsafe { IsWindowVisible(self.hwnd) != 0 && IsIconic(self.hwnd) == 0 }
    }

    /// Read the memory counters, and periodically the health analysis.
    fn sample(&mut self, force_health: bool) {
        let Ok(snap) = query_memory_snapshot() else {
            return;
        };
        let mut health = self.readings.take().and_then(|r| r.health);
        let due = force_health || health.is_none() || self.ticks.is_multiple_of(HEALTH_EVERY_TICKS);
        if self.prefs.show_health && due && (force_health || self.visible()) {
            if let Ok(procs) = self.scanner.scan() {
                health = Some(health_of(&analyze_with_snapshot(&snap, &procs)));
            }
        }
        self.readings = Some(Readings { snap, health });
    }

    fn update_tray(&mut self) {
        // A late TaskbarCreated must not add an icon for a window that is being destroyed.
        if self.hwnd.is_null() {
            return;
        }
        let Some(Readings { snap, .. }) = &self.readings else {
            return;
        };
        let percent = snap.physical.percent;
        let color = match Level::of(
            percent,
            f64::from(self.prefs.warning),
            f64::from(self.prefs.danger),
        ) {
            Level::Normal => COLOR_OK,
            Level::Warning => COLOR_WARNING,
            Level::Danger => COLOR_DANGER,
        };
        if !self.tray.due(percent as u32, color) {
            return;
        }
        let mut tip = format!(
            "Physical: {:.1}%\nPagefile: {:.1}%\nSystem cache: {:.1}%",
            percent,
            snap.commit.percent,
            cache_usage(snap).0
        );
        if let Some(pl) = &snap.page_lists {
            tip.push_str("\nStandby: ");
            tip.push_str(&format_bytes(pl.standby_total_bytes));
        }
        self.tray
            .update(self.hwnd, tray_icon_size(), percent as u32, color, &tip);
    }

    fn auto_trigger(&mut self) -> Option<CleanWhat> {
        // An open message box must not silently pause the timer.
        if self.cleaning || self.elevating || self.config_refused {
            return None;
        }
        let snap = &self.readings.as_ref()?.snap;
        let ram_percent = snap.physical.percent;
        self.auto
            .decide(
                &self.prefs,
                self.cfg.daemon.hysteresis_percent,
                Instant::now(),
                snap.physical.percent,
                // Only an administrator can purge the standby list.
                snap.page_lists.as_ref().filter(|_| self.admin).map(|pl| pl.standby_total_bytes),
            )
            .filter(|&trigger| {
                let rules = &self.cfg.daemon.pause_when_running;
                self.auto.may_start(trigger, Instant::now(), ram_percent, rules, &mut self.scanner)
            })
            .map(CleanWhat::Auto)
    }

    /// Trim the apps that nobody uses, unless a cleanup runs or `starts` now. Like the daemon, this
    /// starts neither the cooldown nor the interval of the cleanups over, because it does not touch
    /// the apps in use.
    fn trim_idle_apps(&mut self, starts: bool) {
        let minutes = if self.config_refused { 0 } else { self.prefs.trim_idle };
        if minutes == 0 {
            self.idle = None;
            return;
        }
        let idle = match &mut self.idle {
            Some(idle) if idle.minutes == minutes => idle,
            idle => idle.insert(IdleTrim::new(minutes, Duration::from_millis(TICK_MS.into()))),
        };
        let foreground = get_foreground_pid().filter(|_| self.prefs.protect_foreground);
        let busy = starts || self.cleaning || self.elevating || apps::is_trimming();
        let rules = || idle::Rules::new(&self.prefs, &self.cfg);
        let result = idle.tick(Instant::now(), foreground, busy, rules);
        if let Some(text) = result.filter(|_| !self.cleaning) {
            self.status = text;
        }
    }

    fn register_hotkey(&mut self) {
        if !self.hotkey {
            const VK_F1_CODE: u32 = VK_F1 as u32;
            self.hotkey = unsafe {
                RegisterHotKey(self.hwnd, HOTKEY_ID, MOD_CONTROL | MOD_NOREPEAT, VK_F1_CODE) != 0
            };
        }
    }

    fn set_dpi(&mut self, dpi: u32) {
        if self.fonts.dpi != dpi {
            self.fonts = Rc::new(Fonts::new(dpi));
        }
    }

    /// Whether the window has been hidden without a tray icon for too long.
    fn stranded(&mut self) -> bool {
        let reachable = self.tray.added || unsafe { IsWindowVisible(self.hwnd) } != 0;
        self.unreachable_ticks = if reachable {
            0
        } else {
            self.unreachable_ticks + 1
        };
        self.unreachable_ticks >= TRAY_GRACE_TICKS
    }

    /// Show a mistake in the config file as a balloon, but only once and not at every logon.
    fn announce_mistake(&mut self) {
        let mistake = self.config_mistake.clone().unwrap_or_default();
        if without_line(&self.prefs.known_mistake) != without_line(&mistake) {
            if !mistake.is_empty() {
                self.tray.balloon = Some((mistake.clone(), true));
            }
            self.prefs.known_mistake = mistake;
            self.save_prefs();
        }
    }

    /// Read the config file again and go on with it. If it is refused, the settings stay as they are.
    fn reload_config(&mut self) {
        let (cfg, mistake, refused) = load_config(&self.options);
        if mistake == self.config_mistake && (refused || cfg == self.cfg) {
            return;
        }
        if !refused {
            self.prefs = self.prefs_file.follow(&cfg, &self.prefs);
            self.cfg = cfg;
        }
        let known = self.config_mistake.as_deref().map(without_line);
        let is_new = mistake.is_some() && mistake.as_deref().map(without_line) != known;
        let before = self.first_status();
        self.config_mistake = mistake;
        self.config_refused = refused;
        if self.status == before || (is_new && !self.cleaning) {
            self.status = self.first_status().to_string();
        }
        if !self.settings.is_null() {
            unsafe {
                InvalidateRect(self.settings, ptr::null(), 0);
            }
        }
    }

    fn first_status(&self) -> &'static str {
        first_status(self.config_mistake.as_deref(), self.config_refused, self.admin)
    }

    fn save_prefs(&mut self) {
        if let Err(e) = self.prefs_file.save(&self.prefs) {
            self.status = format!("Could not save settings: {e}");
        }
    }

    fn remember_position(&mut self) {
        let mut rect = Rect::default();
        unsafe {
            if IsIconic(self.hwnd) == 0 && GetWindowRect(self.hwnd, &mut rect) != 0 {
                self.prefs.position = Some((rect.left, rect.top));
            }
        }
    }
}

fn on_tick() {
    // Another program locked the settings at the start.
    if let Some(prefs) = with(|app| app.prefs_file.read_again()).flatten() {
        with(|app| app.prefs = prefs);
        place_window();
        prefs_changed();
    }
    let Some((auto, stranded)) = with(|app| {
        app.ticks = app.ticks.wrapping_add(1);
        let changed = app.ticks.is_multiple_of(CONFIG_EVERY_TICKS) && app.config_watch.has_changed();
        // A file with a mistake may also be gone now, or was in use by another program.
        if changed || (app.config_mistake.is_some() && app.ticks.is_multiple_of(HEALTH_EVERY_TICKS)) {
            app.reload_config();
        }
        if changed {
            app.announce_mistake();
        }
        app.eco.restore_foreground();
        app.last_app = app_in_front().or(app.last_app);
        app.sample(false);
        app.update_tray();
        // The program that owns the hotkey can be closed at any time.
        app.register_hotkey();
        let taken = !app.hotkey && app.ticks >= HOTKEY_GRACE_TICKS;
        if app.status == idle_status(app.admin, !taken) {
            app.status = idle_status(app.admin, taken).to_string();
        }
        let auto = app.auto_trigger();
        app.trim_idle_apps(auto.is_some());
        (auto, app.stranded())
    }) else {
        return;
    };
    if stranded {
        show_window();
    }
    if let Some(what) = auto {
        start_clean(what);
    }
    if with(|app| app.visible()) == Some(true) {
        invalidate();
    }
    self_trim_footprint();
}

/// Process of the app in the foreground. `None` if that is RamZero itself, or Explorer, because
/// the way to RamZero leads through its taskbar.
fn app_in_front() -> Option<u32> {
    let mut shell = 0;
    unsafe {
        GetWindowThreadProcessId(GetShellWindow(), &mut shell);
    }
    get_foreground_pid().filter(|&pid| pid != std::process::id() && pid != shell)
}

/// Start a worker thread. The job is boxed, so that the program has the code for this only once.
fn spawn(job: Box<dyn FnOnce() + Send>) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new().spawn(job)
}

/// Run a cleanup on a worker thread so the window stays responsive.
fn start_clean(what: CleanWhat) {
    let job = with(|app| {
        if app.cleaning {
            return None;
        }
        app.cleaning = true;
        app.auto.paused_by = None;
        app.status = "Cleaning memory...".to_string();
        let history = (app.prefs.log_results).then_some(app.cfg.general.max_history_entries);
        let mut request = build_request(&app.prefs, &app.cfg, what);
        // With our own window or menu in front, the user means the app that they came from.
        if app.prefs.protect_foreground && app_in_front().is_none() {
            request.last_app = app.last_app;
        }
        Some((request, history))
    })
    .flatten();
    let Some((request, history)) = job else {
        return;
    };
    invalidate();

    let worker = spawn(Box::new(move || {
        let mut eco = EcoLedger::default();
        let outcome = execute_clean(&request, Some(&mut eco)).map_err(|e| e.to_string());
        let mut handoff = handoff();
        if handoff.window == 0 {
            return;
        }
        if let (Ok(report), Some(max_entries)) = (&outcome, history) {
            let _ = HistoryStore::open(max_entries).append(report);
        }
        handoff.outcome = Some((outcome, eco));
        unsafe {
            PostMessageW(handoff.window as Handle, WM_APP_CLEAN_DONE, 0, 0);
        }
    }));
    match worker {
        Ok(worker) => {
            with(|app| app.worker = Some(worker));
        }
        // Starting a thread can fail when memory is exhausted, which is when people clean it.
        Err(e) => finish_clean(Err(e.to_string()), EcoLedger::default()),
    }
}

fn on_clean_done() {
    let outcome = handoff().outcome.take();
    if let Some((outcome, eco)) = outcome {
        finish_clean(outcome, eco);
    }
}

/// Result of a cleanup, short enough for the status line, which cuts off the end.
fn result_text(released: u64, before: f64, after: f64, ms: u64, failed: usize) -> String {
    let (released, duration) = (format_bytes(released), format_duration_ms(ms));
    let mut text = format!("Released {released} ({before:.1}% -> {after:.1}%) in {duration}");
    if failed > 0 {
        text.push_str(&format!(" \u{b7} {failed} failed"));
    }
    text
}

fn finish_clean(outcome: Outcome, eco: EcoLedger) {
    with(|app| {
        app.eco.absorb(eco);
        app.cleaning = false;
        app.auto.cleaned(Instant::now());
        let (message, warning) = match outcome {
            Ok(report) => {
                let failed = report
                    .steps
                    .iter()
                    .filter(|s| !s.succeeded && !s.skipped)
                    .count();
                let message = result_text(
                    report.physical_reclaimed_bytes,
                    report.before.physical.percent,
                    report.after.physical.percent,
                    report.total_duration_ms,
                    failed,
                );
                (message, failed > 0)
            }
            Err(e) => (format!("Cleaning failed: {e}"), true),
        };
        app.status = message.clone();
        let shown = app.visible();
        app.sample(shown);
        if app.prefs.balloon {
            app.tray.balloon = Some((message, warning));
        }
        app.update_tray();
    });
    invalidate();
    self_trim_footprint();
}

/// Show a modal message box without letting a second request slip in behind it. Returns 0 if
/// another one is already open.
fn ask(message: &str, kind: u32) -> i32 {
    let owner = hwnd();
    if with(|app| std::mem::replace(&mut app.modal, true)) == Some(true) {
        return 0;
    }
    let answer = message_box(owner, message, kind | MB_SETFOREGROUND);
    with(|app| app.modal = false);
    answer
}

/// Show the whole text of a mistake in the config, which is too long for the status line.
fn show_mistake() {
    let mistake = with(|app| Some((app.config_mistake.clone()?, app.config_refused))).flatten();
    if let Some((mistake, refused)) = mistake {
        let effect = if refused {
            "This file says which programs RamZero must leave alone. Cleaning is possible again a few seconds after the file is correct."
        } else {
            "RamZero uses a corrected file a few seconds after you save it."
        };
        ask(&format!("{mistake}\n\n{effect}"), MB_OK | MB_ICONWARNING);
    }
}

/// A user-initiated cleanup, with the elevation and confirmation prompts it needs.
fn request_clean(what: CleanWhat, may_confirm: bool) {
    let Some((admin, busy, confirm, areas)) = with(|app| {
        (
            app.admin,
            app.cleaning || app.modal || app.elevating,
            app.prefs.confirm,
            app.prefs.regions.len(),
        )
    }) else {
        return;
    };
    if busy {
        return;
    }
    if with(|app| app.config_refused) == Some(true) {
        show_mistake();
        return;
    }
    if let CleanWhat::Region(region) = what {
        if region.requires_admin() && !admin {
            let question = format!(
                "\"{}\" requires Administrator privileges.\n\nElevate RamZero now?",
                region.display_name()
            );
            if ask(&question, MB_YESNO | MB_ICONQUESTION) == IDYES {
                elevate();
            }
            return;
        }
    }
    if what == CleanWhat::Selected && areas == 0 {
        ask(
            "No memory areas are selected. Pick some under Settings > Clean areas.",
            MB_OK | MB_ICONINFORMATION,
        );
        return;
    }
    if may_confirm && confirm {
        let question = "Are you sure you want to clean the memory?";
        if ask(question, MB_YESNO | MB_ICONQUESTION) != IDYES {
            return;
        }
    }
    start_clean(what);
}

/// Relaunch this executable through UAC and close only if the new instance started. Until then
/// this one keeps its hotkey and mutex; `claim_instance` in the new one waits for them.
fn elevate() {
    let Some((owner, args)) = with(|app| {
        if app.admin || app.elevating {
            return None;
        }
        app.remember_position();
        app.save_prefs();
        let options = GuiOptions {
            config: app.options.config.clone(),
            ..GuiOptions::default()
        };
        app.elevating = true;
        Some((app.hwnd, options.to_args()))
    })
    .flatten() else {
        return;
    };

    let launched = std::env::current_exe()
        .map_err(MemError::from)
        .and_then(|exe| relaunch_exe_elevated_detached(&exe, &args, owner, SW_SHOW));

    match launched {
        Ok(()) => quit(),
        Err(e) => {
            with(|app| {
                app.elevating = false;
                app.status = match e {
                    MemError::InsufficientPrivileges { .. } => "Elevation cancelled".to_string(),
                    other => format!("Elevation failed: {other}"),
                };
            });
            invalidate();
        }
    }
}

fn quit() {
    let owner = hwnd();
    if !owner.is_null() {
        unsafe {
            DestroyWindow(owner);
        }
    }
}

/// Returns `false` if the app state was busy and nothing happened.
fn show_window() -> bool {
    let Some(owner) = with(|app| {
        app.sample(true);
        if app.config_mistake.is_some() && !app.cleaning {
            app.status = app.first_status().to_string();
        }
        app.hwnd
    }) else {
        return false;
    };
    unsafe {
        // The monitor it was hidden on may be gone by now.
        let mut rect = Rect::default();
        if IsIconic(owner) == 0 && GetWindowRect(owner, &mut rect) != 0 {
            let (w, h) = (rect.right - rect.left, rect.bottom - rect.top);
            let (x, y) = initial_position(Some((rect.left, rect.top)), w, h);
            if (x, y) != (rect.left, rect.top) {
                move_window(owner, x, y);
            }
        }
        ShowWindow(owner, SW_SHOW);
        ShowWindow(owner, SW_RESTORE);
        SetForegroundWindow(owner);
    }
    invalidate();
    true
}

/// Size, then move to the saved position, using the DPI of the monitor the window lands on.
fn place_window() {
    resize_window();
    let Some((window, saved)) = with(|app| (app.hwnd, app.prefs.position)) else {
        return;
    };
    let mut rect = Rect::default();
    unsafe {
        GetWindowRect(window, &mut rect);
    }
    let (x, y) = initial_position(saved, rect.right - rect.left, rect.bottom - rect.top);
    move_window(window, x, y);
    with(|app| app.dpi = window_dpi(window));
    resize_window();
    // The saved position can be from a smaller text size.
    if with(|app| app.fonts.dpi != app.dpi) == Some(true) {
        settings::move_inside(window, window);
    }
}

fn move_window(window: Handle, x: i32, y: i32) {
    unsafe {
        SetWindowPos(
            window,
            ptr::null_mut(),
            x,
            y,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

fn hide_window() {
    let Some((owner, settings)) = with(|app| {
        app.remember_position();
        app.save_prefs();
        (app.hwnd, app.settings)
    }) else {
        return;
    };
    unsafe {
        // An owned window stays on screen when its owner is merely hidden.
        if !settings.is_null() {
            DestroyWindow(settings);
        }
        ShowWindow(owner, SW_HIDE);
    }
    self_trim_footprint();
}

fn toggle_window() {
    if with(|app| app.visible()) == Some(true) {
        hide_window();
    } else {
        show_window();
    }
}

/// Fit the window to the current number of groups, the monitor and the text size.
fn resize_window() {
    let Some((owner, size, dpi)) = with(|app| {
        let layout = Layout::for_view(&app.view(), 96);
        (app.hwnd, (layout.width, layout.height), app.dpi)
    }) else {
        return;
    };
    let content = fit_window(owner, STYLE, true, dpi, size);
    with(|app| app.set_dpi(content));
    unsafe {
        InvalidateRect(owner, ptr::null(), 0);
    }
}

/// Follow a new text size, or another work area.
fn refit_windows() {
    let Some((owner, settings, before)) = with(|app| (app.hwnd, app.settings, app.fonts.dpi)) else {
        return;
    };
    resize_window();
    if with(|app| app.fonts.dpi) != Some(before) {
        settings::move_inside(owner, owner);
    }
    if !settings.is_null() {
        settings::refit(settings);
    }
    apps::refit();
}

/// A contrast theme has its own look for the title bars, menus and scroll bars.
fn looks_dark(prefs: &Prefs) -> bool {
    prefs.dark && contrast().is_none()
}

fn apply_theme() {
    let Some((owner, settings, apps, dark)) =
        with(|app| (app.hwnd, app.settings, app.apps, looks_dark(&app.prefs)))
    else {
        return;
    };
    DARK.set(dark);
    set_menu_theme(dark);
    apps::set_theme(dark);
    for window in [owner, settings, apps] {
        if window.is_null() {
            continue;
        }
        set_dark_title_bar(window, dark);
        unsafe {
            SetWindowPos(
                window,
                ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
            // Windows 10 keeps the old color until the title bar is drawn for the other state.
            let active = usize::from(GetActiveWindow() == window);
            SendMessageW(window, WM_NCACTIVATE, 1 - active, 0);
            SendMessageW(window, WM_NCACTIVATE, active, 0);
            InvalidateRect(window, ptr::null(), 0);
        }
    }
    unsafe {
        DrawMenuBar(owner);
    }
}

fn apply_on_top() {
    let Some((windows, on_top)) = with(|app| ([app.hwnd, app.apps], app.prefs.on_top)) else {
        return;
    };
    for window in windows {
        unsafe {
            SetWindowPos(
                window,
                if on_top { HWND_TOPMOST } else { HWND_NOTOPMOST },
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }
}

/// Persist and re-apply everything after any preference change.
fn prefs_changed() {
    with(|app| {
        app.save_prefs();
        app.update_tray();
    });
    apply_theme();
    apply_on_top();
    resize_window();
}

fn change(f: impl FnOnce(&mut Prefs)) {
    with(|app| f(&mut app.prefs));
    prefs_changed();
}

/// Whether the logon task exists. `schtasks.exe` is only queried once, on demand.
fn startup_task_installed() -> bool {
    if let Some(known) = with(|app| app.startup_task).flatten() {
        return known;
    }
    let queried = gui_task_installed().ok();
    with(|app| app.startup_task = queried);
    queried.unwrap_or(false)
}

/// Arguments of the logon task: start in the tray, with the config this instance was given.
fn startup_task_args(options: &GuiOptions) -> Vec<String> {
    let options = GuiOptions {
        minimized: true,
        config: options.config.clone(),
        ..GuiOptions::default()
    };
    options.to_args()
}

fn toggle_startup_task() {
    let installed = startup_task_installed();
    if with(|app| app.admin) != Some(true) {
        let question = "Changing the Skip-UAC startup task requires Administrator privileges.\n\nElevate RamZero now?";
        if ask(question, MB_YESNO | MB_ICONQUESTION) == IDYES {
            elevate();
        }
        return;
    }
    let result = if installed {
        uninstall_gui_task()
    } else {
        std::env::current_exe()
            .map_err(MemError::from)
            .and_then(|exe| {
                let args = with(|app| startup_task_args(&app.options)).unwrap_or_default();
                install_gui_task(&exe, &args)
            })
    };
    match result {
        Ok(()) => {
            with(|app| {
                app.startup_task = Some(!installed);
                app.status = if installed {
                    "Startup task removed".to_string()
                } else {
                    "Starts elevated in the tray at logon".to_string()
                };
            });
            invalidate();
        }
        Err(e) => {
            // The task may have been changed elsewhere, so look again next time.
            with(|app| app.startup_task = None);
            ask(&format!("Startup task: {e}"), MB_OK | MB_ICONERROR);
        }
    }
}

fn open_settings() {
    let Some((owner, existing, on_top)) = with(|app| (app.hwnd, app.settings, app.prefs.on_top)) else {
        return;
    };
    if existing.is_null() {
        let window = settings::open(owner, DARK.get(), on_top);
        with(|app| app.settings = window);
    } else {
        unsafe {
            SetForegroundWindow(existing);
        }
    }
}

fn open_apps() {
    let Some((owner, existing, on_top)) = with(|app| (app.hwnd, app.apps, app.prefs.on_top)) else {
        return;
    };
    if existing.is_null() {
        let window = apps::open(owner, DARK.get(), on_top);
        with(|app| app.apps = window);
    } else {
        unsafe {
            if IsIconic(existing) != 0 {
                ShowWindow(existing, SW_RESTORE);
            }
            SetForegroundWindow(existing);
        }
    }
}

fn about() {
    let message = format!(
        "RamZero {}\n\
         Zero-dependency Windows memory cleaner written in Rust.\n\n\
         Inspired by Mem Reduct by Henry++\n\
         https://github.com/henrypp/memreduct\n\
         for its Native NT API cleaning approach and compact classic layout.\n\
         RamZero is an independent project and is not affiliated with Henry++.\n\n\
         Ctrl+F1 cleans memory \u{b7} F2 settings \u{b7} F3 memory by app",
        env!("CARGO_PKG_VERSION")
    );
    ask(&message, MB_OK | MB_ICONINFORMATION);
}

/// Freeze-prone areas ask before being switched on.
fn toggle_area(index: usize) {
    let region = menu::AREAS[index].0;
    let enabling = with(|app| !app.prefs.regions.contains(&region)) == Some(true);
    if enabling && region.is_freeze_risk() {
        let question = "Enabling \"Standby list\" or \"Modified page list\" may freeze your computer for a while during cleaning.\n\nEnable it anyway?";
        if ask(question, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES {
            return;
        }
    }
    change(|p| p.toggle_region(region));
}

fn command(id: u32) {
    let index = |base: u32, len: usize| {
        id.checked_sub(base)
            .map(|i| i as usize)
            .filter(|&i| i < len)
    };

    match id {
        menu::SETTINGS => open_settings(),
        menu::APPS => open_apps(),
        menu::ELEVATE => elevate(),
        menu::EXIT => quit(),
        menu::ON_TOP => change(|p| p.on_top = !p.on_top),
        menu::DARK => change(|p| p.dark = !p.dark),
        menu::HEALTH => {
            change(|p| p.show_health = !p.show_health);
            with(|app| app.sample(true));
            invalidate();
        }
        menu::CONFIRM => change(|p| p.confirm = !p.confirm),
        menu::PROTECT_FG => change(|p| p.protect_foreground = !p.protect_foreground),
        menu::HARD_TRIM => change(|p| p.hard_trim = !p.hard_trim),
        menu::STARTUP_TASK => toggle_startup_task(),
        menu::LOG => change(|p| p.log_results = !p.log_results),
        menu::ABOUT => about(),
        menu::TRAY_SHOW => toggle_window(),
        menu::TRAY_CLEAN => request_clean(CleanWhat::Selected, true),
        _ => {
            if let Some(i) = index(menu::AREA, menu::AREAS.len()) {
                toggle_area(i);
            } else if let Some(i) = index(menu::PRESET, menu::PRESETS.len()) {
                change(|p| p.select_preset(menu::PRESETS[i].0));
            } else if let Some(i) = index(menu::ABOVE, menu::ABOVE_VALUES.len()) {
                change(|p| p.above = menu::ABOVE_VALUES[i]);
            } else if let Some(i) = index(menu::EVERY, menu::EVERY_VALUES.len()) {
                change(|p| p.every = menu::EVERY_VALUES[i]);
            } else if let Some(i) = index(menu::IDLE, menu::IDLE_VALUES.len()) {
                change(|p| p.trim_idle = menu::IDLE_VALUES[i]);
            } else if let Some(i) = index(menu::ONCE_PRESET, menu::PRESETS.len()) {
                request_clean(CleanWhat::Preset(menu::PRESETS[i].0), true);
            } else if let Some(i) = index(menu::ONCE_AREA, menu::AREAS.len()) {
                request_clean(CleanWhat::Region(menu::AREAS[i].0), true);
            }
        }
    }
}

/// Track a popup menu at (`x`, `y`) and run the chosen command.
fn popup(menu_handle: Handle, x: i32, y: i32, flags: u32) {
    let owner = hwnd();
    let choice = unsafe {
        // Required so the menu closes when the user clicks elsewhere.
        SetForegroundWindow(owner);
        let choice = TrackPopupMenu(
            menu_handle,
            flags | TPM_RETURNCMD | TPM_RIGHTBUTTON,
            x,
            y,
            0,
            owner,
            ptr::null(),
        );
        PostMessageW(owner, WM_NULL, 0, 0);
        DestroyMenu(menu_handle);
        choice
    };
    if choice > 0 {
        command(choice as u32);
    }
}

fn show_tray_menu(x: i32, y: i32) {
    let Some((admin, prefs)) = with(|app| (app.admin, app.prefs.clone())) else {
        return;
    };
    let handle = menu::tray_menu(admin);
    menu::sync(handle, &prefs, false); // The startup task item is menu-bar only.
    popup(handle, x, y, TPM_BOTTOMALIGN);
}

fn show_dropdown() {
    let Some((owner, admin, anchor)) = with(|app| {
        let layout = app.layout();
        (app.hwnd, app.admin, (layout.button.left, layout.button.bottom))
    }) else {
        return;
    };
    let mut point = Point {
        x: anchor.0,
        y: anchor.1,
    };
    unsafe {
        ClientToScreen(owner, &mut point);
    }
    popup(menu::dropdown_menu(admin), point.x, point.y, 0);
}

fn mouse_point(l: isize) -> (i32, i32) {
    (
        i32::from(l as u16 as i16),
        i32::from((l >> 16) as u16 as i16),
    )
}

fn on_mouse_move(owner: Handle, l: isize) {
    const TME_LEAVE: u32 = 2;
    let (x, y) = mouse_point(l);
    let changed = with(|app| {
        let hit = app.hit(x, y);
        std::mem::replace(&mut app.hover, hit) != hit
    });
    let mut track = TrackMouseEventData {
        cb_size: std::mem::size_of::<TrackMouseEventData>() as u32,
        flags: TME_LEAVE,
        hwnd: owner,
        hover_time: 0,
    };
    unsafe {
        TrackMouseEvent(&mut track);
    }
    if changed == Some(true) {
        invalidate();
    }
}

fn on_left_down(owner: Handle, l: isize) {
    let (x, y) = mouse_point(l);
    let Some(hit) = with(|app| {
        let hit = app.hit(x, y);
        app.pressed = hit;
        hit
    }) else {
        return;
    };
    invalidate();
    if hit == Hit::Arrow {
        show_dropdown();
        with(|app| {
            app.pressed = Hit::None;
            app.hover = Hit::None;
        });
        invalidate();
    } else if hit != Hit::None {
        unsafe {
            SetCapture(owner);
        }
    }
}

fn on_left_up(l: isize) {
    let (x, y) = mouse_point(l);
    let clicked = with(|app| {
        let pressed = std::mem::replace(&mut app.pressed, Hit::None);
        (pressed == app.hit(x, y)).then_some(pressed)
    });
    // Only now: this sends WM_CAPTURECHANGED, which clears `pressed`.
    unsafe {
        ReleaseCapture();
    }
    invalidate();
    if let Some(clicked) = clicked.flatten() {
        press(clicked);
    }
}

/// What a click on a part of the window does, or a key while it has the focus.
fn press(part: Hit) {
    match part {
        Hit::Button => request_clean(CleanWhat::Selected, true),
        Hit::Arrow => show_dropdown(),
        Hit::Header(i) => {
            with(|app| {
                app.prefs.collapsed[i] = !app.prefs.collapsed[i];
                app.save_prefs();
            });
            invalidate();
            tell(access::EVENT_VALUE, part);
        }
        Hit::Status => show_mistake(),
        Hit::Row(..) | Hit::None => {}
    }
}

fn parts() -> Option<(Handle, Vec<Part>)> {
    with(|app| (app.hwnd, app.parts()))
}

/// Number of the last part for a screen reader, which is the status line.
fn last_part() -> usize {
    parts().map_or(0, |(_, parts)| parts.len())
}

static ACCESS: Access = Access::new(TITLE, parts);

/// Tell screen readers that something happened to a part of the window.
fn tell(event: u32, hit: Hit) {
    if let Some((window, parts)) = parts() {
        access::notify(window, event, parts.iter().position(|part| part.hit == hit));
    }
}

fn focus_on(hit: Hit) {
    with(|app| (app.focus, app.shows_focus) = (hit, true));
    invalidate();
    tell(access::EVENT_FOCUS, hit);
}

/// The next part that can be pressed, or the one before.
fn next_part(parts: &[Part], focus: Hit, forward: bool) -> Hit {
    let step = if forward { 1 } else { parts.len() - 1 };
    let mut index = parts.iter().position(|part| part.hit == focus).unwrap_or(0);
    loop {
        index = (index + step) % parts.len();
        if parts[index].hit != Hit::None {
            return parts[index].hit;
        }
    }
}

/// Paint the menu bar dark via the `WM_UAHDRAWMENU*` messages; light mode stays native.
unsafe fn draw_dark_menu_bar(owner: Handle, msg: u32, l: isize) {
    let theme = paint::Theme::DARK;
    if msg == WM_UAHDRAWMENU {
        let info = &*(l as *const UahMenu);
        let mut bar: MenuBarInfo = std::mem::zeroed();
        bar.cb_size = std::mem::size_of::<MenuBarInfo>() as u32;
        const OBJID_MENU: i32 = -3;
        let mut window = Rect::default();
        if GetMenuBarInfo(owner, OBJID_MENU, 0, &mut bar) != 0
            && GetWindowRect(owner, &mut window) != 0
        {
            let r = Rect::new(
                bar.bar.left - window.left,
                bar.bar.top - window.top,
                bar.bar.right - window.left,
                bar.bar.bottom - window.top,
            );
            paint::fill(info.hdc, r, theme.bg);
        }
        return;
    }

    let info = &*(l as *const UahDrawMenuItem);
    let mut label = [0u16; 64];
    let len = GetMenuStringW(
        info.menu.menu,
        info.position as u32,
        label.as_mut_ptr(),
        label.len() as i32,
        MF_BYPOSITION,
    );
    let state = info.dis.item_state;
    let background = if state & (ODS_HOTLIGHT | ODS_SELECTED) != 0 {
        theme.button_hot
    } else {
        theme.bg
    };
    paint::fill(info.menu.hdc, info.dis.rc_item, background);
    SetBkMode(info.menu.hdc, TRANSPARENT);
    SetTextColor(
        info.menu.hdc,
        if state & ODS_GRAYED != 0 {
            theme.dim
        } else {
            theme.text
        },
    );
    let mut rect = info.dis.rc_item;
    let mut format = DT_CENTER | DT_VCENTER | DT_SINGLELINE;
    if state & ODS_NOACCEL != 0 {
        format |= DT_HIDEPREFIX;
    }
    DrawTextW(info.menu.hdc, label.as_ptr(), len, &mut rect, format);
}

/// Cover the bright 1px line Windows draws between a menu bar and the client area.
unsafe fn cover_menu_line(owner: Handle) {
    let mut client = Rect::default();
    let mut window = Rect::default();
    GetClientRect(owner, &mut client);
    GetWindowRect(owner, &mut window);
    let mut corners = [
        Point {
            x: client.left,
            y: client.top,
        },
        Point {
            x: client.right,
            y: client.bottom,
        },
    ];
    MapWindowPoints(owner, ptr::null_mut(), corners.as_mut_ptr(), 2);
    let top = corners[0].y - window.top;
    let line = Rect::new(
        corners[0].x - window.left,
        top - 1,
        corners[1].x - window.left,
        top,
    );
    let hdc = GetWindowDC(owner);
    paint::fill(hdc, line, paint::Theme::DARK.bg);
    ReleaseDC(owner, hdc);
}

unsafe extern "system" fn wnd_proc(owner: Handle, msg: u32, w: usize, l: isize) -> isize {
    if msg != 0 && msg == TASKBAR_CREATED.load(Ordering::Relaxed) {
        with(|app| {
            app.tray.reset();
            app.update_tray();
        });
        return 0;
    }
    match msg {
        WM_PAINT => {
            let frame = with(|app| {
                let view = app.view();
                let layout = Layout::for_view(&view, app.fonts.dpi);
                let is_new = app.said != view.status;
                app.said.clone_from(&view.status);
                (view, layout, app.fonts.clone(), is_new)
            });
            let Some((view, layout, fonts, is_new)) = frame else {
                return DefWindowProcW(owner, msg, w, l);
            };
            paint_buffered(owner, &mut |hdc| render(hdc, &view, &layout, &fonts));
            if is_new {
                access::say(owner, last_part());
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_TIMER if w == REFIT_TIMER => {
            KillTimer(owner, REFIT_TIMER);
            refit_windows();
            0
        }
        WM_TIMER => {
            on_tick();
            0
        }
        WM_APP_CLEAN_DONE => {
            on_clean_done();
            0
        }
        WM_APP_SHOW | WM_APP_TAKEOVER => {
            let answer = answer_to_launch(msg == WM_APP_TAKEOVER, w, is_elevated());
            if answer == EXITING {
                PostMessageW(owner, WM_COMMAND, menu::EXIT as usize, 0);
            } else if answer == SHOWN && w & QUIET == 0 && !show_window() {
                // Sent while the app state was in use; try again from the message loop.
                PostMessageW(owner, WM_APP_SHOW, 0, 0);
            }
            answer as isize
        }
        WM_COMMAND => {
            command((w & 0xFFFF) as u32);
            0
        }
        WM_INITMENUPOPUP => {
            // Only the menu bar needs syncing here; popups are synced before tracking.
            // The scheduled task is queried only when the popup that lists it opens.
            let lists_task =
                GetMenuState(w as Handle, menu::STARTUP_TASK, MF_BYCOMMAND) != u32::MAX;
            let installed = if lists_task {
                startup_task_installed()
            } else {
                with(|app| app.startup_task).flatten().unwrap_or(false)
            };
            if let Some(prefs) = with(|app| app.prefs.clone()) {
                let bar = GetMenu(owner);
                if !bar.is_null() {
                    menu::sync(bar, &prefs, installed);
                }
            }
            0
        }
        WM_HOTKEY => {
            request_clean(CleanWhat::Selected, false);
            0
        }
        tray::CALLBACK => {
            let event = (l as u32) & 0xFFFF;
            if event == WM_MOUSEMOVE {
                with(|app| {
                    if app.tray.watch() {
                        app.update_tray();
                    }
                });
            }
            if matches!(event, WM_LBUTTONDOWN | WM_LBUTTONDBLCLK) {
                with(|app| app.tray.double_click = event == WM_LBUTTONDBLCLK);
            }
            if !matches!(
                event,
                NIN_SELECT | NIN_KEYSELECT | WM_MBUTTONUP | WM_CONTEXTMENU
            ) {
                return 0;
            }
            if with(|app| app.modal) == Some(true) {
                // Answer the open message box first.
                SetForegroundWindow(GetLastActivePopup(owner));
                return 0;
            }
            match event {
                NIN_SELECT => {
                    // A double click sends this twice, and the second one would undo the first.
                    if with(|app| std::mem::take(&mut app.tray.double_click)) != Some(true) {
                        toggle_window();
                    }
                }
                // Explorer sends this twice for Enter, so toggling would undo itself.
                NIN_KEYSELECT => {
                    show_window();
                }
                WM_MBUTTONUP => request_clean(CleanWhat::Selected, true),
                _ => {
                    // The icon position when opened from the keyboard.
                    let (x, y) = mouse_point(w as isize);
                    show_tray_menu(x, y);
                }
            }
            0
        }
        WM_MOUSEMOVE => {
            on_mouse_move(owner, l);
            0
        }
        WM_MOUSELEAVE => {
            with(|app| app.hover = Hit::None);
            invalidate();
            0
        }
        WM_LBUTTONDOWN => {
            on_left_down(owner, l);
            0
        }
        WM_LBUTTONUP => {
            on_left_up(l);
            0
        }
        WM_CAPTURECHANGED => {
            // A message box took over mid-click; do not leave the button drawn as pressed.
            with(|app| app.pressed = Hit::None);
            invalidate();
            0
        }
        WM_KEYDOWN => {
            // A held key must not answer the confirmation it just opened.
            let repeated = l & (1 << 30) != 0;
            match w {
                VK_F1 => about(),
                VK_F2 => open_settings(),
                VK_F3 => open_apps(),
                VK_ESCAPE => {
                    if with(|app| app.tray.added) == Some(true) {
                        hide_window();
                    }
                }
                VK_TAB | VK_UP | VK_DOWN => {
                    let forward = w == VK_DOWN || (w == VK_TAB && GetKeyState(VK_SHIFT) >= 0);
                    if let Some(next) = with(|app| next_part(&app.parts(), app.view().focus, forward)) {
                        focus_on(next);
                    }
                }
                VK_RETURN | VK_SPACE if !repeated => {
                    press(with(|app| app.view().focus).unwrap_or_default());
                }
                _ => {}
            }
            0
        }
        WM_SETFOCUS => {
            if let Some(focus) = with(|app| app.view().focus) {
                tell(access::EVENT_FOCUS, focus);
            }
            0
        }
        WM_GETOBJECT => {
            access::mark_live(owner, last_part());
            access::answer(&ACCESS, owner, w, l)
        }
        access::WM_APP_ACT => {
            // The window does not answer to the mouse either while a question is open.
            let hit = with(|app| app.parts().get(w).filter(|_| !app.modal).map(|part| part.hit));
            match hit.flatten() {
                Some(hit) if l == 1 => focus_on(hit),
                Some(hit) => press(hit),
                None => {}
            }
            0
        }
        WM_SYSCOMMAND
            if (w & 0xFFF0) == SC_MINIMIZE
                && with(|app| app.prefs.close_to_tray && app.tray.added) == Some(true) =>
        {
            hide_window();
            0
        }
        WM_CLOSE => {
            if with(|app| app.prefs.close_to_tray && app.tray.added) == Some(true) {
                hide_window();
            } else {
                quit();
            }
            0
        }
        WM_QUERYENDSESSION => {
            with(|app| {
                app.remember_position();
                app.save_prefs();
            });
            1
        }
        WM_ENDSESSION => {
            // The process can be ended as soon as this returns, so clean up now.
            if w != 0 {
                DestroyWindow(owner);
            }
            0
        }
        WM_DPICHANGED => {
            let suggested = *(l as *const Rect);
            with(|app| app.dpi = (w & 0xFFFF) as u32);
            move_window(owner, suggested.left, suggested.top);
            resize_window();
            0
        }
        // The text size, the taskbar or something else, because Windows does not say which. For a new
        // text size it sends this several times, and it sizes all windows itself in between.
        WM_SETTINGCHANGE => {
            const UNTIL_WINDOWS_IS_DONE_MS: u32 = 250;
            SetTimer(owner, REFIT_TIMER, UNTIL_WINDOWS_IS_DONE_MS, ptr::null());
            DefWindowProcW(owner, msg, w, l)
        }
        // The user has moved the window, maybe to a monitor with less room.
        WM_EXITSIZEMOVE => {
            refit_windows();
            DefWindowProcW(owner, msg, w, l)
        }
        // The user turned a contrast theme on or off, or picked another one.
        WM_SYSCOLORCHANGE | WM_THEMECHANGED => {
            apply_theme();
            0
        }
        WM_UAHDRAWMENU | WM_UAHDRAWMENUITEM if DARK.get() => {
            draw_dark_menu_bar(owner, msg, l);
            0
        }
        WM_NCPAINT | WM_NCACTIVATE if DARK.get() => {
            let result = DefWindowProcW(owner, msg, w, l);
            cover_menu_line(owner);
            result
        }
        WM_DESTROY => {
            KillTimer(owner, TIMER_ID);
            if let Some(apps) = with(|app| app.apps) {
                DestroyWindow(apps);
            }
            // Waits for a history write in progress; a clean that ends later is dropped.
            let unread = {
                let mut handoff = handoff();
                handoff.window = 0;
                handoff.outcome.take()
            };
            drop(unread);
            with(|app| {
                app.remember_position();
                app.save_prefs();
                app.tray.remove(app.hwnd);
                // The app state itself is never dropped, so restore lowered priorities here.
                app.eco = EcoLedger::default();
                if app.hotkey {
                    UnregisterHotKey(app.hwnd, HOTKEY_ID);
                    app.hotkey = false;
                }
                app.hwnd = ptr::null_mut();
            });
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(owner, msg, w, l),
    }
}

/// `(handle, already_exists)`. A null handle with `true` means an elevated instance owns it.
fn create_mutex() -> (Handle, bool) {
    let name = to_wide(MUTEX);
    unsafe {
        let handle = CreateMutexW(ptr::null(), 0, name.as_ptr());
        let error = GetLastError();
        let exists = error == ERROR_ALREADY_EXISTS || (handle.is_null() && error == ERROR_ACCESS_DENIED);
        (handle, exists)
    }
}

/// What a running instance answers to a second launch: from an elevated one or not, with these
/// flags and version.
fn answer_to_launch(from_admin: bool, w: usize, elevated: bool) -> usize {
    let is_newer = (w >> VERSION_SHIFT) as u32 > VERSION && w & QUIET == 0;
    match (from_admin, elevated) {
        (true, false) => EXITING,
        (true, true) if is_newer || w & REPLACE != 0 => EXITING,
        (false, false) if is_newer => EXITING,
        // Without administrator rights, the new one could do less than this one.
        (false, true) if is_newer => NEEDS_ADMIN,
        _ => SHOWN,
    }
}

enum Claim {
    /// This is the only instance now, and it owns this mutex.
    Mine(Handle),
    Taken,
    /// An older version runs as administrator. Only an elevated launch can take its place.
    NeedsAdmin,
}

/// Claim the single-instance mutex, or surface the running window. `quiet` leaves the running
/// window alone (`--minimized`). An instance that is older than `version` makes room.
fn claim_instance(admin: bool, quiet: bool, replace: bool, version: u32) -> Claim {
    const SMTO_ABORTIFHUNG: u32 = 2;
    const ASFW_ANY: u32 = u32::MAX;
    const ERROR_ACCESS_DENIED: i32 = 5;
    let class = to_wide(CLASS);
    let mut message = if admin { WM_APP_TAKEOVER } else { WM_APP_SHOW };
    let flags = if quiet { QUIET } else { 0 } | if replace { REPLACE } else { 0 };
    let w = flags | (version as usize) << VERSION_SHIFT;
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let (handle, exists) = create_mutex();
        if !exists {
            return Claim::Mine(handle);
        }
        let mut reply = 0usize;
        unsafe {
            if !handle.is_null() {
                CloseHandle(handle);
            }
            // No window, or one that does not answer: the other instance is starting, exiting or
            // still waiting for the UAC launch that created this process. Try again.
            let other = FindWindowW(class.as_ptr(), ptr::null());
            if !other.is_null() {
                AllowSetForegroundWindow(ASFW_ANY);
                let answered =
                    SendMessageTimeoutW(other, message, w, 0, SMTO_ABORTIFHUNG, 2000, &mut reply);
                let error = std::io::Error::last_os_error().raw_os_error();
                match reply {
                    _ if answered == 0 && error == Some(ERROR_ACCESS_DENIED) => return Claim::NeedsAdmin,
                    _ if answered == 0 => {}
                    EXITING => {}
                    NEEDS_ADMIN => return Claim::NeedsAdmin,
                    // 3.0.0 does not look at versions. It exits for an elevated launch or, if it is
                    // elevated itself, for the command in its menu.
                    0 if version != 0 && !quiet => {
                        if admin {
                            PostMessageW(other, WM_COMMAND, menu::EXIT as usize, 0);
                        }
                        message = WM_APP_TAKEOVER;
                    }
                    _ => return Claim::Taken,
                }
            }
        }
        if Instant::now() >= deadline {
            return Claim::Taken;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Saved position if it is still on a monitor, else the centre of the primary work area.
fn initial_position(saved: Option<(i32, i32)>, width: i32, height: i32) -> (i32, i32) {
    if let Some((x, y)) = saved {
        let title = Rect::new(x + 20, y + 5, x + width - 20, y + 25);
        if !unsafe { MonitorFromRect(&title, 0) }.is_null() {
            return (x, y);
        }
    }
    const SPI_GETWORKAREA: u32 = 0x30;
    let mut area = Rect::default();
    unsafe {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, ptr::addr_of_mut!(area).cast(), 0);
    }
    (
        area.left + (area.right - area.left - width) / 2,
        area.top + (area.bottom - area.top - height) / 2,
    )
}

fn create_window(instance: Handle, admin: bool, dark: bool) -> Result<Handle> {
    const IDC_ARROW: usize = 32512;
    let class_name = to_wide(CLASS);
    let title = to_wide(TITLE);
    set_menu_theme(dark);
    let cursor = unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) };
    settings::register(instance, cursor);
    let class = WndClassExW {
        cb_size: std::mem::size_of::<WndClassExW>() as u32,
        style: 0,
        wnd_proc,
        cls_extra: 0,
        wnd_extra: 0,
        instance,
        icon: tray::app_icon(unsafe { GetSystemMetrics(SM_CXICON) }.max(32)),
        cursor,
        background: ptr::null_mut(),
        menu_name: ptr::null(),
        class_name: class_name.as_ptr(),
        icon_sm: tray::app_icon(unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16)),
    };
    apps::register(&class);
    let window = unsafe {
        RegisterClassExW(&class);
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            STYLE,
            0,
            0,
            360,
            440,
            ptr::null_mut(),
            menu::menu_bar(admin),
            instance,
            ptr::null_mut(),
        )
    };
    if window.is_null() {
        return Err(MemError::Win32 {
            operation: "CreateWindowExW",
            code: unsafe { GetLastError() },
        });
    }
    set_dark_title_bar(window, dark);
    Ok(window)
}

/// The config, what is wrong with its file, and whether the file is refused. There is no console
/// for an error, and a message box would come back at every logon, so the app starts anyway.
fn load_config(options: &GuiOptions) -> (AppConfig, Option<String>, bool) {
    let path = AppConfig::resolve_path(options.config.as_deref());
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let loaded = with_user_rights(&path, || {
        // A virus scanner may hold the file for a moment.
        let _ = while_locked(|| std::fs::File::open(&path));
        AppConfig::load(options.config.as_deref())
            .map(|(cfg, _, warnings)| (cfg, warnings))
            .or_else(|_| AppConfig::load_usable(&path))
    });
    match loaded {
        Ok((cfg, mistakes)) => (cfg, mistakes.first().map(|m| format!("{name}: {m}")), false),
        Err(e) => {
            let reason = match e {
                MemError::Parse(reason) => reason,
                other => other.to_string(),
            };
            let mistake = format!("Cleaning is off. {name}: {reason}");
            (AppConfig::default(), Some(mistake), true)
        }
    }
}

/// The status line until something happens, and again when the window opens.
fn first_status(config_mistake: Option<&str>, config_refused: bool, admin: bool) -> &'static str {
    match config_mistake {
        Some(_) if config_refused => "Cleaning is off \u{b7} click here to see why",
        Some(_) => "Mistake in the config \u{b7} click here to see it",
        None => idle_status(admin, false),
    }
}

/// What is wrong in a text like "config.toml: line 3: unknown key". The number of the line changes
/// when a list above it grows.
fn without_line(mistake: &str) -> Option<&str> {
    mistake.splitn(3, ": ").last()
}

const ASKS_FOR_RIGHTS: &str = " Windows will ask for administrator rights.";

fn agrees(question: &str) -> bool {
    message_box(ptr::null_mut(), question, MB_YESNO | MB_ICONQUESTION | MB_SETFOREGROUND) == IDYES
}

/// Offer to replace an older startup copy with this version. Returns the options to go on with and
/// the version that an older instance makes room for, or `None` when an elevated launch of this
/// version takes over.
fn offer_startup_update(exe: &Path, options: GuiOptions, admin: bool) -> Option<(GuiOptions, u32)> {
    if options.minimized || options.update_startup || !gui_task_is_outdated(exe) {
        return Some((options, VERSION));
    }
    let question = concat!(
        "RamZero starts with Windows from a copy in Program Files, and that copy is another version.",
        "\n\nReplace it with version ",
        env!("CARGO_PKG_VERSION"),
        "?"
    );
    // After "No", the running copy stays too.
    if !agrees(&format!("{question}{}", if admin { "" } else { ASKS_FOR_RIGHTS })) {
        return Some((options, 0));
    }
    let update = GuiOptions {
        update_startup: true,
        ..options.clone()
    };
    if admin {
        return Some((update, VERSION));
    }
    match relaunch_exe_elevated_detached(exe, &update.to_args(), ptr::null_mut(), SW_SHOW) {
        Ok(()) => None,
        // The UAC prompt was canceled, so start without the update.
        Err(_) => Some((options, 0)),
    }
}

/// Offer to take the place of an older version that runs as administrator, or bring that one
/// forward.
fn offer_takeover(exe: &Path, options: &GuiOptions) {
    let question = concat!(
        "An older version of RamZero runs as administrator.",
        "\n\nClose it and start version ",
        env!("CARGO_PKG_VERSION"),
        "?"
    );
    let is_replaced = agrees(&format!("{question}{ASKS_FOR_RIGHTS}"))
        && relaunch_exe_elevated_detached(exe, &options.to_args(), ptr::null_mut(), SW_SHOW).is_ok();
    if !is_replaced {
        claim_instance(false, false, false, 0);
    }
}

/// Run the GUI until the user exits, or export one frame when `options.screenshot` is set.
pub fn run(options: GuiOptions) -> Result<()> {
    if let Some(path) = &options.screenshot {
        return export_screenshot(&options, path);
    }
    enable_dpi_awareness();
    let admin = is_elevated();
    let exe = std::env::current_exe()?;
    let Some((options, version)) = offer_startup_update(&exe, options, admin) else {
        return Ok(());
    };
    let update = options.update_startup && admin;
    let updated = update.then(|| update_gui_copy(&exe));
    let instance_mutex = match claim_instance(admin, options.minimized, update, version) {
        Claim::Mine(mutex) => mutex,
        Claim::Taken => return Ok(()),
        Claim::NeedsAdmin => {
            offer_takeover(&exe, &options);
            return Ok(());
        }
    };

    // Before the file is read, so that no change goes unnoticed.
    let config_watch = ConfigWatch::new(&AppConfig::resolve_path(options.config.as_deref()));
    let (cfg, config_mistake, config_refused) = load_config(&options);
    let usable_config = (!config_refused).then_some(&cfg);
    let (prefs_file, prefs) = PrefsFile::open(Prefs::path(), usable_config);
    DARK.set(looks_dark(&prefs));

    let module = unsafe { GetModuleHandleW(ptr::null()) };
    let window = create_window(module, admin, DARK.get())?;
    let minimized = options.minimized || prefs.start_minimized;
    let status = match updated {
        None => first_status(config_mistake.as_deref(), config_refused, admin).to_string(),
        Some(Ok(())) => "This version starts with Windows now".to_string(),
        Some(Err(e)) => format!("Startup task: {e}"),
    };

    let app = App {
        hwnd: window,
        cfg,
        config_mistake,
        config_refused,
        config_watch,
        options,
        prefs,
        prefs_file,
        admin,
        dpi: window_dpi(window),
        fonts: Rc::new(Fonts::new(window_dpi(window))),
        readings: None,
        scanner: ProcessScanner::new(),
        last_app: None,
        ticks: 0,
        auto: AutoClean::new(Instant::now()),
        idle: None,
        eco: EcoLedger::default(),
        worker: None,
        cleaning: false,
        modal: false,
        elevating: false,
        unreachable_ticks: 0,
        said: status.clone(),
        status,
        hover: Hit::None,
        pressed: Hit::None,
        focus: Hit::Button,
        shows_focus: false,
        tray: Tray::default(),
        hotkey: false,
        startup_task: None,
        settings: ptr::null_mut(),
        apps: ptr::null_mut(),
    };
    APP.with(|cell| *cell.borrow_mut() = Some(app));
    handoff().window = window as usize;

    let name = to_wide("TaskbarCreated");
    let taskbar = unsafe { RegisterWindowMessageW(name.as_ptr()) };
    TASKBAR_CREATED.store(taskbar, Ordering::Relaxed);
    const MSGFLT_ALLOW: u32 = 1;
    unsafe {
        // Let unprivileged Explorer and second launches reach an elevated window.
        ChangeWindowMessageFilterEx(window, taskbar, MSGFLT_ALLOW, ptr::null_mut());
        ChangeWindowMessageFilterEx(window, WM_APP_SHOW, MSGFLT_ALLOW, ptr::null_mut());
    }

    place_window();
    apply_on_top();

    with(|app| {
        app.announce_mistake();
        app.sample(!minimized);
        app.update_tray();
        app.register_hotkey();
    });
    unsafe {
        SetTimer(window, TIMER_ID, TICK_MS, ptr::null());
        // At logon the taskbar may not exist yet; `App::stranded` covers it never appearing.
        if !minimized {
            ShowWindow(window, SW_SHOW);
            UpdateWindow(window);
            SetForegroundWindow(window);
        }
    }
    self_trim_footprint();

    let mut msg: Msg = unsafe { std::mem::zeroed() };
    loop {
        match unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) } {
            0 => break,
            -1 => {
                return Err(MemError::Win32 {
                    operation: "GetMessageW",
                    code: unsafe { GetLastError() },
                })
            }
            _ => unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            },
        }
    }
    let app = APP.with(|cell| cell.borrow_mut().take());
    // A waiting elevated copy starts, and reads the saved settings, once this is released.
    unsafe {
        CloseHandle(instance_mutex);
    }
    // A cleanup that is still running restores the memory priorities it lowered, but not before it
    // ends. The window is gone and another RamZero can already start.
    if let Some(worker) = app.and_then(|app| app.worker) {
        let _ = worker.join();
    }
    Ok(())
}

/// Render one live frame of the window's client area to a BMP file without showing a window.
pub fn export_screenshot(options: &GuiOptions, path: &Path) -> Result<()> {
    enable_dpi_awareness();
    let cfg = AppConfig::load(options.config.as_deref())?.0;
    let (_, prefs) = PrefsFile::open(Prefs::path(), Some(&cfg));
    let admin = is_elevated();
    let readings = Readings {
        snap: query_memory_snapshot()?,
        health: analyze_memory_health().ok().map(|r| health_of(&r)),
    };
    let view = build_view(
        Some(&readings),
        &prefs,
        admin,
        false,
        idle_status(admin, false),
    );
    // At least 150% scale so the exported image stays crisp.
    let fonts = Fonts::new(system_dpi().max(144));
    let layout = Layout::for_view(&view, fonts.dpi);
    let mut canvas = Canvas::new(layout.width, layout.height).ok_or_else(|| MemError::Win32 {
        operation: "CreateDIBSection",
        code: unsafe { GetLastError() },
    })?;
    render(canvas.dc, &view, &layout, &fonts);
    canvas.save_bmp(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn gui_options_parse_and_forward() {
        let opts = GuiOptions::parse(&args(&["--minimized", "--screenshot-bmp=a.bmp"])).unwrap();
        assert!(opts.minimized);
        assert_eq!(opts.screenshot, Some(PathBuf::from("a.bmp")));
        assert_eq!(opts.to_args(), args(&["--minimized"]));
        assert!(GuiOptions::parse(&args(&["--config"])).is_err());
        assert!(GuiOptions::parse(&args(&["--bogus"])).is_err());
    }

    #[test]
    fn startup_task_keeps_the_config_the_gui_was_started_with() {
        assert_eq!(startup_task_args(&GuiOptions::default()), ["--minimized"]);

        let options = GuiOptions::parse(&args(&["--config", r"my dir\ram.toml"])).unwrap();
        let full = std::path::absolute(r"my dir\ram.toml").unwrap();
        let task = startup_task_args(&options);
        assert_eq!(task, args(&["--minimized", "--config", full.to_str().unwrap()]));
        assert_eq!(GuiOptions::parse(&task).unwrap().config, Some(full));
    }

    #[test]
    fn a_running_instance_makes_room_for_a_newer_version() {
        let w = |flags: usize, version: u32| flags | (version as usize) << VERSION_SHIFT;
        let (older, newer) = (VERSION - 1, VERSION + 1);
        // Each launch, and the answers of an instance without and with administrator rights.
        for (from_admin, w, answers) in [
            (false, w(0, newer), [EXITING, NEEDS_ADMIN]),
            (true, w(0, newer), [EXITING, EXITING]),
            (false, w(0, VERSION), [SHOWN, SHOWN]),
            (true, w(0, VERSION), [EXITING, SHOWN]),
            (false, w(0, older), [SHOWN, SHOWN]),
            (true, w(0, older), [EXITING, SHOWN]),
            (true, w(REPLACE, VERSION), [EXITING, EXITING]),
            // At logon, and after "No".
            (false, w(QUIET, newer), [SHOWN, SHOWN]),
            (true, w(QUIET, newer), [EXITING, SHOWN]),
            (false, 0, [SHOWN, SHOWN]),
        ] {
            let answer = |elevated| answer_to_launch(from_admin, w, elevated);
            assert_eq!([answer(false), answer(true)], answers, "{from_admin} {w:#x}");
        }
    }

    #[test]
    fn the_longest_texts_fit_in_the_status_line() {
        let fonts = Fonts::new(96);
        let canvas = Canvas::new(1, 1).unwrap();
        let cleanup = result_text(1023 << 20, 100.0, 88.8, 88_880, 10);
        assert!(cleanup.ends_with(" 10 failed"), "{cleanup}");
        let idle = idle::result_text(1023 << 20, "100 idle apps (a.exe, b.exe, c.exe, ...)");
        assert_eq!(idle, "Released 1023.0 MiB from 100 idle apps");
        let mistakes = [true, false].map(|refused| first_status(Some(""), refused, false).to_string());
        let status = Layout::new(&[(3, false); 4], 96).status;
        for text in [cleanup, idle].into_iter().chain(mistakes) {
            unsafe {
                let old = SelectObject(canvas.dc, fonts.small);
                let width = paint::text_width(canvas.dc, &text);
                SelectObject(canvas.dc, old);
                assert!(width <= status.right - status.left, "{text}: {width}");
            }
        }
    }

    #[test]
    fn view_matches_layout_and_state_before_the_first_reading() {
        let mut prefs = Prefs::defaults(&AppConfig::default());
        prefs.collapsed = [true; 4];
        for (show_health, groups) in [(true, 4), (false, 3)] {
            prefs.show_health = show_health;
            let view = build_view(None, &prefs, false, true, "busy");
            assert_eq!(view.groups.len(), groups);
            // Every header index is used to index `prefs.collapsed`.
            assert!(view.groups.len() <= prefs.collapsed.len());
            assert!(view.groups.iter().all(|g| g.collapsed && g.level == Level::Normal));
            assert!(view.shield);
            assert_eq!((view.button, view.status.as_str()), ("Cleaning...", "busy"));
            assert_eq!(Layout::for_view(&view, 96).headers.len(), groups);
        }
        assert!(!build_view(None, &prefs, true, false, "").shield);
    }

    #[test]
    fn keyboard_and_screen_reader_reach_what_the_mouse_reaches() {
        let mut prefs = Prefs::defaults(&AppConfig::default());
        prefs.collapsed = [false, true, false, false];
        let mut view = build_view(None, &prefs, false, false, "a mistake");
        (view.status_opens, view.focus) = (true, Hit::Button);
        let layout = Layout::for_view(&view, 96);
        let parts = view.parts(&layout);
        let mut focus = Hit::Button;
        let mut around = vec![Hit::Arrow, Hit::Status];
        around.extend((0..4).map(Hit::Header).chain([Hit::Button]));
        for &expected in &around {
            assert_eq!(next_part(&parts, expected, false), focus);
            focus = next_part(&parts, focus, true);
            assert_eq!(focus, expected);
            let part = parts.iter().find(|part| part.hit == focus).unwrap();
            assert_eq!(layout.hit(part.area.left + 4, part.area.top + 4), focus);
            assert!(!part.name.is_empty() && !part.action.is_empty());
        }
        let words: Vec<&str> = parts.iter().map(|part| part.name.as_str()).collect();
        assert_eq!(words[..5], ["Physical memory", "Usage: 0.0%", "Available: 0 B", "Total available: 0 B", "Pagefile / Commit"]);
        // The second group is collapsed, so its rows are not there.
        assert_eq!((words[5], words[12..].len()), ("System working set", 4));
        assert_eq!((parts[0].value.as_str(), parts[4].value.as_str()), ("expanded", "collapsed"));

        // A status line that opens nothing is only a text.
        view.status_opens = false;
        assert_eq!(next_part(&view.parts(&layout), Hit::Arrow, true), Hit::Header(0));
    }

    #[test]
    fn a_mistake_in_the_config_is_shown_and_never_stops_the_app() {
        let path = std::env::temp_dir().join(format!("ramzero-mistake-{}.toml", std::process::id()));
        let options = GuiOptions {
            config: Some(path.clone()),
            ..GuiOptions::default()
        };
        let name = path.file_name().unwrap().to_string_lossy();
        let load = |raw: &str| {
            std::fs::write(&path, raw).unwrap();
            let (cfg, mistake, refused) = load_config(&options);
            (cfg.clean.passes, mistake.unwrap_or_default().replace(&*name, "FILE"), refused)
        };
        assert_eq!(load("[clean]\npasses = 2\n"), (2, String::new(), false));
        let typo = "FILE: line 3: unknown key 'pases' in [clean]".to_string();
        assert_eq!(load("[clean]\npasses = 2\npases = 3\n"), (2, typo, false));
        let value = "FILE: Line 2: 'ram_threshold_percent' must be between 1 and 100, not 850";
        let raw = "[daemon]\nram_threshold_percent = 850\n[clean]\npasses = 2\n";
        assert_eq!(load(raw), (2, value.to_string(), false));
        let list = "Cleaning is off. FILE: Line 3: unclosed array for key 'excluded_processes'";
        let raw = "[clean]\npasses = 2\nexcluded_processes = [\"game.exe\",\n";
        assert_eq!(load(raw), (1, list.to_string(), true));
        std::fs::remove_file(&path).unwrap();

        let (_, mistake, refused) = load_config(&options);
        assert!(mistake.unwrap().ends_with("file not found, using the default settings") && !refused);

        // Not announced again when a line is added above it.
        assert_eq!(without_line(list), without_line(&list.replace("Line 3", "Line 12")));
        assert_ne!(without_line(value), without_line(&value.replace("not 850", "not 950")));
    }

    #[test]
    fn a_contrast_theme_colors_the_whole_window() {
        let [window, text, selected, selected_text, button, button_text, link] = [1, 2, 3, 4, 5, 6, 7];
        let user = Contrast { window, text, selected, selected_text, button, button_text, link };
        let prefs = Prefs::defaults(&AppConfig::default());
        for (hover, face) in [(Hit::None, button), (Hit::Button, selected)] {
            let mut view = build_view(None, &prefs, true, false, "");
            (view.theme, view.hover) = (Theme::choose(prefs.dark, Some(user)), hover);
            let layout = Layout::for_view(&view, 96);
            let mut canvas = Canvas::new(layout.width, layout.height).unwrap();
            render(canvas.dc, &view, &layout, &Fonts::new(96));
            let (title, area, width) = (layout.headers[0], layout.button, layout.width);
            let pixels = canvas.pixels();
            // The colors above only have red, which is the third byte here.
            let at = |x: i32, y: i32| pixels[(y * width + x) as usize] >> 16 & 0xFF;
            let seen = [
                at(1, 1),
                at(title.right - 30, title.top + 2),
                at(width / 2, title.top + 2),
                at(area.left + 3, area.top + 3),
                at(area.left, area.top + 3),
            ];
            assert_eq!(seen, [window, window, text, face, button_text]);
        }
    }

    #[test]
    fn menu_command_ranges_do_not_overlap() {
        let ranges = [
            (menu::AREA, menu::AREAS.len()),
            (menu::PRESET, menu::PRESETS.len()),
            (menu::ABOVE, menu::ABOVE_VALUES.len()),
            (menu::EVERY, menu::EVERY_VALUES.len()),
            (menu::IDLE, menu::IDLE_VALUES.len()),
            (menu::ONCE_PRESET, menu::PRESETS.len()),
            (menu::ONCE_AREA, menu::AREAS.len()),
        ];
        let singles = [
            menu::SETTINGS,
            menu::ELEVATE,
            menu::EXIT,
            menu::ON_TOP,
            menu::DARK,
            menu::HEALTH,
            menu::CONFIRM,
            menu::APPS,
            menu::PROTECT_FG,
            menu::HARD_TRIM,
            menu::STARTUP_TASK,
            menu::LOG,
            menu::ABOUT,
            menu::TRAY_SHOW,
            menu::TRAY_CLEAN,
        ];
        let mut ids: Vec<u32> = ranges
            .iter()
            .flat_map(|&(base, len)| base..base + len as u32)
            .chain(singles)
            .collect();
        let total = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), total);
    }
}
