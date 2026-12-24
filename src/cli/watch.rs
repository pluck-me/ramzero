//! Zero-dependency, flicker-free, zero-allocation real-time interactive terminal monitor.
//! Reuses a single `String` frame buffer and a single `ProcessScanner`, writes every
//! styled bar/sparkline/metric directly into `frame` without temporary heap allocations,
//! flushes once per tick over a locked stdout handle, and calls `self_trim_footprint()`
//! after each frame to keep RamZero's resident working set minimal.

use crate::cli::commands::DisplayTrunc;
use crate::cli::WatchArgs;
use crate::config::AppConfig;
use crate::engine::{execute_clean, CleanPreset, CleanRequest};
use crate::error::{MemError, Result};
use crate::format::{level_ansi, BOLD, CYAN, DIM, GREEN, MAGENTA, RED, RESET, YELLOW};
use crate::history::HistoryStore;
use crate::winapi::console::{poll_key, Key, RawConsoleGuard};
use crate::winapi::memory::{query_memory_snapshot, MemorySnapshot};
use crate::winapi::memory_pressure::{
    analyze_with_snapshot, MemoryHealthReport, PressureSeverity,
};
use crate::winapi::nt_ext::EcoLedger;
use crate::winapi::privileges::enable_all_memory_privileges;
use crate::winapi::processes::{ProcessMemoryInfo, ProcessScanner};
use crate::winapi::{
    get_self_memory_bytes, install_ctrl_c_handler, local_time_now, self_trim_footprint,
};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::fmt::{self, Write as FmtWrite};
use std::io::{stdin, stdout, Write};
use std::os::windows::io::AsRawHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// `CONSOLE_SCREEN_BUFFER_INFO`.
#[repr(C)]
#[derive(Default)]
struct ScreenBufferInfo {
    size: [i16; 2],
    cursor: [i16; 2],
    attributes: u16,
    /// Visible window as left, top, right, bottom (inclusive).
    window: [i16; 4],
    max_window: [i16; 2],
}

#[link(name = "kernel32")]
extern "system" {
    fn GetConsoleMode(h_console_handle: *mut c_void, lp_mode: *mut u32) -> i32;
    fn GetConsoleScreenBufferInfo(
        h_console_output: *mut c_void,
        lp_console_screen_buffer_info: *mut ScreenBufferInfo,
    ) -> i32;
}

/// Visible console size as `(columns, rows)`, or `None` when stdout is not a console.
fn console_size() -> Option<(usize, usize)> {
    let mut info = ScreenBufferInfo::default();
    if unsafe { GetConsoleScreenBufferInfo(stdout().as_raw_handle().cast(), &mut info) } == 0 {
        return None;
    }
    let [left, top, right, bottom] = info.window.map(i32::from);
    let span = |from: i32, to: i32| usize::try_from(to - from + 1).unwrap_or(0).max(1);
    Some((span(left, right), span(top, bottom)))
}

fn stdin_is_console() -> bool {
    let mut mode = 0;
    unsafe { GetConsoleMode(stdin().as_raw_handle().cast(), &mut mode) != 0 }
}

fn hotkey_preset(key: char) -> Option<CleanPreset> {
    match key.to_ascii_lowercase() {
        's' => Some(CleanPreset::Safe),
        'c' => Some(CleanPreset::Default),
        'g' => Some(CleanPreset::Gaming),
        'f' => Some(CleanPreset::Full),
        'm' => Some(CleanPreset::Max),
        'u' => Some(CleanPreset::Ultra),
        _ => None,
    }
}

fn is_quit_key(key: Key) -> bool {
    matches!(key, Key::CtrlC | Key::Esc | Key::Char('q' | 'Q'))
}

/// Discard keys typed while a clean blocked the loop, so that they cannot start another one.
/// Returns whether one of them asked to quit.
fn drain_pending_keys(mut next: impl FnMut() -> Option<Key>) -> bool {
    let mut quit = false;
    // Read to the end even after a quit key, or the rest would be typed into the shell.
    while let Some(key) = next() {
        quit |= is_quit_key(key);
    }
    quit
}

/// Interactive real-time terminal dashboard with live Health Grade, sparkline,
/// page lists, top processes, and instant clean hotkeys.
pub fn cmd_watch(args: &WatchArgs, cfg: &AppConfig, use_color: bool) -> Result<()> {
    // Without a console there are no keys to quit with, and waiting for them would spin.
    let Some(mut size) = console_size().filter(|_| stdin_is_console()) else {
        return Err(MemError::InvalidInput(
            "'watch' needs an interactive console; use 'ramzero status' when redirecting input or output"
                .into(),
        ));
    };

    let privs = enable_all_memory_privileges();
    // Ctrl+Break is delivered as a signal even in raw mode. Leave the loop normally so that
    // the guard restores the screen.
    let running = Arc::new(AtomicBool::new(true));
    let stop = running.clone();
    install_ctrl_c_handler(move || stop.store(false, Ordering::SeqCst));
    let _guard = RawConsoleGuard::enter()?;

    let stdout_handle = stdout();
    let mut out = stdout_handle.lock();
    let mut frame = String::with_capacity(4096);
    let mut screen = String::with_capacity(4096);
    let mut scanner = ProcessScanner::new();
    let mut eco = EcoLedger::default();

    let refresh = Duration::from_millis(args.interval_ms.max(250));
    // `None` requests a sample right away, even while paused.
    let mut last_tick: Option<Instant> = None;
    let mut paused = false;
    let mut force_redraw = true;
    let mut history_samples: VecDeque<f64> = VecDeque::with_capacity(48);
    let mut banner_msg: Option<Cow<'static, str>> = None;

    let mut last_snap: Option<MemorySnapshot> = None;
    let mut last_health: Option<MemoryHealthReport> = None;
    let mut last_procs: Vec<ProcessMemoryInfo> = Vec::new();

    // Pre-build the dimmed horizontal divider once so rendering allocates nothing per tick.
    let mut dim_rule = String::with_capacity(96 * 3 + 16);
    if use_color {
        dim_rule.push_str(DIM);
    }
    for _ in 0..96 {
        dim_rule.push('─');
    }
    if use_color {
        dim_rule.push_str(RESET);
    }

    while running.load(Ordering::Relaxed) {
        eco.restore_foreground();
        if last_tick.is_none_or(|t| !paused && t.elapsed() >= refresh) {
            last_tick = Some(Instant::now());
            let sample = query_memory_snapshot();
            if last_snap.is_none() {
                if let Err(e) = sample {
                    return Err(e);
                }
            }
            if let Ok(snap) = sample {
                if history_samples.len() >= 48 {
                    history_samples.pop_front();
                }
                history_samples.push_back(snap.physical.percent);

                let mut procs = scanner.scan().unwrap_or_default();
                // Compute health report on the full process list (0 extra syscalls) before truncating
                let health = analyze_with_snapshot(&snap, &procs);

                let top_n = args.top;
                if top_n == 0 {
                    procs.clear();
                } else if procs.len() > top_n {
                    procs.select_nth_unstable_by(top_n, |a, b| {
                        b.working_set_bytes.cmp(&a.working_set_bytes)
                    });
                    procs.truncate(top_n);
                    procs.sort_unstable_by_key(|p| std::cmp::Reverse(p.working_set_bytes));
                } else {
                    procs.sort_unstable_by_key(|p| std::cmp::Reverse(p.working_set_bytes));
                }

                last_snap = Some(snap);
                last_health = Some(health);
                last_procs = procs;
                force_redraw = true;
            }
        }

        let current_size = console_size().unwrap_or(size);
        if current_size != size {
            size = current_size;
            force_redraw = true;
            out.write_all(b"\x1b[2J")?;
        }

        if force_redraw {
            force_redraw = false;
            if let Some(ref snap) = last_snap {
                let (self_ws, _) = get_self_memory_bytes();
                render_frame(
                    &mut frame,
                    snap,
                    last_health.as_ref(),
                    &last_procs,
                    &history_samples,
                    &dim_rule,
                    privs.is_elevated,
                    paused,
                    self_ws,
                    banner_msg.as_deref(),
                    cfg,
                    use_color,
                    size.1,
                );
                fit_frame(&frame, size.0, size.1, &mut screen);
                out.write_all(screen.as_bytes())?;
                out.flush()?;
                self_trim_footprint();
            }
        }

        if let Some(key) = poll_key(100) {
            if is_quit_key(key) {
                break;
            }
            match key {
                Key::Char('p') | Key::Char('P') => {
                    paused = !paused;
                    banner_msg = Some(Cow::Borrowed(if paused {
                        "Updates PAUSED (press 'p' to resume)"
                    } else {
                        "Updates resumed"
                    }));
                    if !paused {
                        last_tick = None;
                    }
                    force_redraw = true;
                }
                Key::Char(c) => {
                    if let Some(preset) = hotkey_preset(c) {
                        banner_msg = Some(Cow::Owned(run_inline_clean(preset, cfg, &mut eco)));
                        last_tick = None;
                        force_redraw = true;
                        if drain_pending_keys(|| poll_key(0)) {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(())
}

fn run_inline_clean(preset: CleanPreset, cfg: &AppConfig, eco: &mut EcoLedger) -> String {
    let req = CleanRequest {
        source: "watch".to_string(),
        preset_label: preset.name().to_string(),
        regions: cfg.clean.honor_exclusions(preset.regions()),
        dry_run: false,
        allow_freeze_regions: preset.allows_freeze(),
        protect_foreground: cfg.clean.protect_foreground,
        last_app: None,
        excluded_processes: cfg.clean.excluded_processes.clone(),
        trim_min_mb: cfg.clean.trim_min_mb,
        hard_trim: preset.default_hard_trim() || cfg.clean.hard_trim,
        passes: preset.default_passes(),
        non_admin_fallback: true,
        adaptive_drain_ms: preset.default_adaptive_drain_ms(),
    };

    match execute_clean(&req, Some(eco)) {
        Ok(rep) => {
            if cfg.general.log_history {
                let store = HistoryStore::open(cfg.general.max_history_entries);
                let _ = store.append(&rep);
            }
            let mut msg = String::with_capacity(112);
            let _ = write!(msg, "Cleaned ({}", preset.name());
            if rep.passes > 1 {
                let _ = write!(msg, ", {}-pass", rep.passes);
            }
            let _ = write!(
                msg,
                "): freed {} ({:.1}% -> {:.1}%) in {}",
                DisplayBytes(rep.physical_reclaimed_bytes),
                rep.before.physical.percent,
                rep.after.physical.percent,
                DisplayDuration(rep.total_duration_ms),
            );
            msg
        }
        Err(e) => format!("Clean failed: {}", e),
    }
}

fn severity_color(severity: PressureSeverity) -> &'static str {
    match severity {
        PressureSeverity::Healthy => GREEN,
        PressureSeverity::Moderate => YELLOW,
        PressureSeverity::High | PressureSeverity::Critical => RED,
    }
}

// ---------------------------------------------------------------------------
// Zero-allocation frame formatting helpers
// ---------------------------------------------------------------------------

struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    #[inline]
    fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    #[inline]
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let avail = N - self.len;
        let mut end = s.len().min(avail);
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        self.buf[self.len..self.len + end].copy_from_slice(&s.as_bytes()[..end]);
        self.len += end;
        Ok(())
    }
}

struct DisplayBytes(u64);

impl fmt::Display for DisplayBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const KIB: f64 = 1024.0;
        const MIB: f64 = KIB * 1024.0;
        const GIB: f64 = MIB * 1024.0;
        const TIB: f64 = GIB * 1024.0;

        let mut sb = StackBuf::<32>::new();
        let b = self.0 as f64;
        if b >= TIB {
            let _ = write!(sb, "{:.2} TiB", b / TIB);
        } else if b >= GIB {
            let _ = write!(sb, "{:.2} GiB", b / GIB);
        } else if b >= MIB {
            let _ = write!(sb, "{:.1} MiB", b / MIB);
        } else if b >= KIB {
            let _ = write!(sb, "{:.1} KiB", b / KIB);
        } else {
            let _ = write!(sb, "{} B", self.0);
        }
        f.pad(sb.as_str())
    }
}

struct DisplayDuration(u64);

impl fmt::Display for DisplayDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut sb = StackBuf::<24>::new();
        if self.0 >= 1000 {
            let _ = write!(sb, "{:.2}s", self.0 as f64 / 1000.0);
        } else {
            let _ = write!(sb, "{}ms", self.0);
        }
        f.pad(sb.as_str())
    }
}

/// Terminal columns taken by `c`: two for East Asian wide characters and emoji.
pub(super) fn char_width(c: char) -> usize {
    match u32::from(c) {
        0x1100..=0x115F
        | 0x2E80..=0xA4CF
        | 0xAC00..=0xD7A3
        | 0xF900..=0xFAFF
        | 0xFE30..=0xFE6F
        | 0xFF00..=0xFF60
        | 0xFFE0..=0xFFE6
        | 0x1F300..=0x1FAFF
        | 0x20000..=0x3FFFD => 2,
        _ => 1,
    }
}

/// Copy `frame` into `out`, cut to `cols` x `rows`. A longer line would wrap and extra lines
/// would scroll the screen, breaking every following repaint. Escape sequences are kept.
fn fit_frame(frame: &str, cols: usize, rows: usize, out: &mut String) {
    out.clear();
    // The last column stays free: clearing to end of line there would erase its character.
    let limit = cols.saturating_sub(1).max(1);
    let (mut row, mut width) = (1, 0);
    let mut chars = frame.chars();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => {
                out.push(c);
                for part in chars.by_ref() {
                    out.push(part);
                    if part != '[' && ('\x40'..='\x7e').contains(&part) {
                        break;
                    }
                }
            }
            '\n' => {
                if row >= rows {
                    return;
                }
                out.push_str("\r\n");
                row += 1;
                width = 0;
            }
            _ if c.is_control() => {}
            _ if width + char_width(c) <= limit => {
                out.push(c);
                width += char_width(c);
            }
            // Do not let a later narrow character slip in after a cut wide one.
            _ => width = limit,
        }
    }
}

#[inline]
fn write_paint(out: &mut String, text: &str, code: &str, use_color: bool) {
    if use_color {
        out.push_str(code);
        out.push_str(text);
        out.push_str(RESET);
    } else {
        out.push_str(text);
    }
}

#[inline]
fn write_styled(out: &mut String, code: &str, use_color: bool, args: fmt::Arguments<'_>) {
    if use_color {
        out.push_str(code);
        let _ = out.write_fmt(args);
        out.push_str(RESET);
    } else {
        let _ = out.write_fmt(args);
    }
}

fn write_progress_bar(
    out: &mut String,
    percent: f64,
    width: usize,
    warn_pct: f64,
    danger_pct: f64,
    use_color: bool,
) {
    let clamped = percent.clamp(0.0, 100.0);
    let filled = ((clamped / 100.0) * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);

    out.push('[');
    if use_color {
        out.push_str(level_ansi(clamped, warn_pct, danger_pct));
    }
    for _ in 0..filled {
        out.push('█');
    }
    if use_color {
        out.push_str(DIM);
    }
    for _ in 0..empty {
        out.push('░');
    }
    if use_color {
        out.push_str(RESET);
    }
    out.push(']');
}

fn write_sparkline(out: &mut String, samples: &VecDeque<f64>, code: &str, use_color: bool) {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if use_color {
        out.push_str(code);
    }
    for &v in samples {
        let norm = (v.clamp(0.0, 100.0) / 100.0 * 7.0).round() as usize;
        out.push(BLOCKS[norm.min(7)]);
    }
    if use_color {
        out.push_str(RESET);
    }
}

fn write_proc_label(
    out: &mut String,
    name: &str,
    is_foreground: bool,
    is_suspended: bool,
    use_color: bool,
) {
    let tag = match (is_foreground, is_suspended) {
        (true, true) => " [FG][SUSP]",
        (true, false) => " [FG]",
        (false, true) => " [SUSP]",
        (false, false) => "",
    };
    let max_name = 32usize.saturating_sub(tag.len());
    let mut sb = StackBuf::<160>::new();
    let _ = write!(sb, "{}{}", DisplayTrunc(name, max_name), tag);

    let color = if is_foreground {
        Some(CYAN)
    } else if is_suspended {
        Some(MAGENTA)
    } else {
        None
    };

    if let (true, Some(c)) = (use_color, color) {
        out.push_str(c);
        let _ = write!(out, "{:<32}", DisplayTrunc(sb.as_str(), 32));
        out.push_str(RESET);
    } else {
        let _ = write!(out, "{:<32}", DisplayTrunc(sb.as_str(), 32));
    }
}

#[allow(clippy::too_many_arguments)]
fn render_frame(
    frame: &mut String,
    snap: &MemorySnapshot,
    health: Option<&MemoryHealthReport>,
    top_procs: &[ProcessMemoryInfo],
    samples: &VecDeque<f64>,
    dim_rule: &str,
    is_elevated: bool,
    paused: bool,
    self_ws_bytes: u64,
    banner: Option<&str>,
    cfg: &AppConfig,
    use_color: bool,
    rows: usize,
) {
    frame.clear();
    // Move cursor to top-left without full-screen flash
    frame.push_str("\x1b[H");

    let w = cfg.display.warning_percent;
    let d = cfg.display.danger_percent;

    write_styled(
        frame,
        BOLD,
        use_color,
        format_args!("RamZero Live Monitor v{}", env!("CARGO_PKG_VERSION")),
    );
    frame.push_str("  ");
    if is_elevated {
        write_paint(frame, "[ADMIN]", GREEN, use_color);
    } else {
        write_paint(frame, "[USER]", YELLOW, use_color);
    }
    if paused {
        frame.push(' ');
        write_paint(frame, "[PAUSED]", YELLOW, use_color);
    }
    frame.push_str("   ");
    write_styled(
        frame,
        CYAN,
        use_color,
        format_args!("RamZero RAM: {}", DisplayBytes(self_ws_bytes)),
    );
    frame.push_str("   ");
    let (_, _, _, h, mi, s) = local_time_now();
    write_styled(
        frame,
        DIM,
        use_color,
        format_args!("{:02}:{:02}:{:02}", h, mi, s),
    );
    frame.push_str("\x1b[K\r\n");

    if let Some(health) = health {
        frame.push_str("Health: ");
        write_styled(
            frame,
            severity_color(health.severity),
            use_color,
            format_args!(
                "Grade {} ({}/100) [{}]",
                health.grade,
                health.score,
                health.severity.as_str()
            ),
        );
        frame.push_str("   Est. Reclaimable: ");
        write_styled(
            frame,
            CYAN,
            use_color,
            format_args!("{}", DisplayBytes(health.estimated_reclaimable_bytes)),
        );
        let _ = write!(frame, "   Bottlenecks: {}\x1b[K\r\n", health.bottlenecks.len());
    }

    write_paint(
        frame,
        // Short enough for a window with 80 columns.
        "[s] Safe [c] Default [g] Gaming [f] Full [m] Max [u] Ultra [p] Pause [q] Quit",
        DIM,
        use_color,
    );
    frame.push_str("\x1b[K\r\n");
    frame.push_str(dim_rule);
    frame.push_str("\x1b[K\r\n");

    // Physical RAM
    frame.push_str("Physical RAM  ");
    write_progress_bar(frame, snap.physical.percent, 28, w, d, use_color);
    frame.push(' ');
    write_styled(
        frame,
        level_ansi(snap.physical.percent, w, d),
        use_color,
        format_args!("{:>5.1}%", snap.physical.percent),
    );
    let _ = write!(
        frame,
        "  {} / {} (Avail: {})\x1b[K\r\n",
        DisplayBytes(snap.physical.used_bytes),
        DisplayBytes(snap.physical.total_bytes),
        DisplayBytes(snap.physical.available_bytes),
    );

    // Commit Charge
    frame.push_str("Commit Charge ");
    write_progress_bar(frame, snap.commit.percent, 28, w, d, use_color);
    frame.push(' ');
    write_styled(
        frame,
        level_ansi(snap.commit.percent, w, d),
        use_color,
        format_args!("{:>5.1}%", snap.commit.percent),
    );
    let _ = write!(
        frame,
        "  {} / {} (Peak: {})\x1b[K\r\n",
        DisplayBytes(snap.commit.total_bytes),
        DisplayBytes(snap.commit.limit_bytes),
        DisplayBytes(snap.commit.peak_bytes),
    );

    // System Cache
    frame.push_str("System Cache  ");
    write_progress_bar(frame, snap.system_cache.percent, 28, w, d, use_color);
    frame.push(' ');
    write_styled(
        frame,
        level_ansi(snap.system_cache.percent, w, d),
        use_color,
        format_args!("{:>5.1}%", snap.system_cache.percent),
    );
    let _ = write!(
        frame,
        "  {} (Kernel Paged: {} | Non-Paged: {})\x1b[K\r\n",
        DisplayBytes(snap.system_cache.current_bytes),
        DisplayBytes(snap.kernel.paged_bytes),
        DisplayBytes(snap.kernel.nonpaged_bytes),
    );

    // Sparkline (direct from VecDeque, zero allocation)
    frame.push_str("RAM History   [");
    write_sparkline(frame, samples, level_ansi(snap.physical.percent, w, d), use_color);
    frame.push_str("]\x1b[K\r\n");

    if let Some(ref pl) = snap.page_lists {
        frame.push_str(dim_rule);
        frame.push_str("\x1b[K\r\nPage Lists    Standby: ");
        write_styled(
            frame,
            CYAN,
            use_color,
            format_args!("{:<10}", DisplayBytes(pl.standby_total_bytes)),
        );
        frame.push_str(" Modified: ");
        write_styled(
            frame,
            YELLOW,
            use_color,
            format_args!("{:<10}", DisplayBytes(pl.modified_bytes)),
        );
        let _ = write!(
            frame,
            " Zeroed: {:<10} Free: {}\x1b[K\r\n",
            DisplayBytes(pl.zeroed_bytes),
            DisplayBytes(pl.free_bytes),
        );
        let _ = write!(
            frame,
            "Standby P0-P7 P0:{}  P1:{}  P2:{}  P3:{}  P4:{}  P5:{}  P6:{}  P7:{}\x1b[K\r\n",
            DisplayBytes(pl.standby_by_priority_bytes[0]),
            DisplayBytes(pl.standby_by_priority_bytes[1]),
            DisplayBytes(pl.standby_by_priority_bytes[2]),
            DisplayBytes(pl.standby_by_priority_bytes[3]),
            DisplayBytes(pl.standby_by_priority_bytes[4]),
            DisplayBytes(pl.standby_by_priority_bytes[5]),
            DisplayBytes(pl.standby_by_priority_bytes[6]),
            DisplayBytes(pl.standby_by_priority_bytes[7]),
        );
    }

    frame.push_str(dim_rule);
    frame.push_str("\x1b[K\r\n");
    write_styled(frame, BOLD, use_color, format_args!("{:>7}", "PID"));
    frame.push_str("  ");
    write_styled(frame, BOLD, use_color, format_args!("{:<32}", "Top Processes"));
    frame.push(' ');
    write_styled(frame, BOLD, use_color, format_args!("{:>11}", "WorkingSet"));
    frame.push(' ');
    write_styled(frame, BOLD, use_color, format_args!("{:>6}", "%RAM"));
    frame.push(' ');
    write_styled(frame, BOLD, use_color, format_args!("{:>11}", "Private"));
    frame.push(' ');
    write_styled(frame, BOLD, use_color, format_args!("{:>11}", "Peak WS"));
    frame.push_str("\x1b[K\r\n");

    // Drop processes rather than the banner when the window is short.
    let used_rows = frame.matches('\n').count() + if banner.is_some() { 2 } else { 0 };
    let total_ram = snap.physical.total_bytes as f64;
    for p in top_procs.iter().take(rows.saturating_sub(used_rows)) {
        let pct = if total_ram > 0.0 {
            (p.working_set_bytes as f64 / total_ram) * 100.0
        } else {
            0.0
        };
        let _ = write!(frame, "{:>7}  ", p.pid);
        write_proc_label(frame, &p.name, p.is_foreground, p.is_suspended, use_color);
        let _ = write!(
            frame,
            " {:>11} {:>5.1}% {:>11} {:>11}\x1b[K\r\n",
            DisplayBytes(p.working_set_bytes),
            pct,
            DisplayBytes(p.private_bytes),
            DisplayBytes(p.peak_working_set_bytes),
        );
    }

    if let Some(msg) = banner {
        frame.push_str(dim_rule);
        frame.push_str("\x1b[K\r\nLast Action: ");
        write_paint(frame, msg, CYAN, use_color);
        frame.push_str("\x1b[K\r\n");
    }

    // Clear any leftover lines below the frame
    frame.push_str("\x1b[J");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fit(frame: &str, cols: usize, rows: usize) -> String {
        let mut out = String::new();
        fit_frame(frame, cols, rows, &mut out);
        out
    }

    #[test]
    fn screen_buffer_info_layout_is_22_bytes() {
        assert_eq!(std::mem::size_of::<ScreenBufferInfo>(), 22);
    }

    #[test]
    fn fit_frame_cuts_columns_but_keeps_escapes() {
        assert_eq!(fit("abcdef\x1b[K\r\nxy", 4, 9), "abc\x1b[K\r\nxy");
        assert_eq!(fit("\x1b[31mabcdef\x1b[0m!", 4, 9), "\x1b[31mabc\x1b[0m");
        // A wide character that does not fit is dropped whole.
        assert_eq!(fit("a漢b", 3, 9), "a");
        assert_eq!(fit("a漢b", 4, 9), "a漢");
        assert_eq!(fit("███", 3, 9), "██");
    }

    #[test]
    fn fit_frame_cuts_rows_without_trailing_newline() {
        assert_eq!(fit("a\r\nb\r\nc\r\n", 80, 2), "a\r\nb");
        assert_eq!(fit("a\r\nb\r\n", 80, 3), "a\r\nb\r\n");
        assert_eq!(fit("ab", 0, 0), "a");
        assert_eq!(fit("a\x1b[", 80, 1), "a\x1b[");
    }

    #[test]
    fn rendered_frame_fits_any_window() {
        let snap = query_memory_snapshot().unwrap();
        let mut procs = ProcessScanner::new().scan().unwrap();
        procs[0].name = "漢字\x1b[2Jé".repeat(20);
        procs.truncate(40);
        let health = analyze_with_snapshot(&snap, &procs);
        let samples = VecDeque::from([0.0, f64::NAN, 50.0, 250.0]);
        let (mut frame, mut screen) = (String::new(), String::new());

        for (cols, rows) in [(1, 1), (10, 3), (80, 24), (120, 30), (400, 200)] {
            render_frame(
                &mut frame,
                &snap,
                Some(&health),
                &procs,
                &samples,
                "────",
                false,
                true,
                123,
                Some("banner"),
                &AppConfig::default(),
                true,
                rows,
            );
            fit_frame(&frame, cols, rows, &mut screen);
            // Rows are separated by newlines, so more than `rows - 1` would scroll.
            assert!(screen.matches('\n').count() < rows, "{cols}x{rows}");
            assert_eq!(screen.contains("Last Action"), rows >= 24 && cols >= 80);
            assert_eq!(screen.contains("[q] Quit"), cols >= 80);
            assert_eq!(screen.matches("\x1b[2J").count(), 0);
        }
    }

    #[test]
    fn wide_names_keep_the_columns_aligned() {
        let mut label = String::new();
        write_proc_label(&mut label, "\u{5fae}\u{4fe1}.exe", true, false, false);
        assert_eq!(label.chars().map(char_width).sum::<usize>(), 32, "{label}");
    }

    #[test]
    fn keys_queued_during_a_clean_are_dropped_except_quit() {
        let drain = |keys: &[Key]| {
            let mut queue = VecDeque::from(keys.to_vec());
            let quit = drain_pending_keys(|| queue.pop_front());
            assert!(queue.is_empty(), "{keys:?} left {queue:?}");
            quit
        };
        assert!(!drain(&[]));
        assert!(!drain(&[Key::Char('m'), Key::Char('u'), Key::Char('p'), Key::Char('m')]));
        for quit in [Key::CtrlC, Key::Esc, Key::Char('q'), Key::Char('Q')] {
            assert!(drain(&[Key::Char('m'), quit, Key::Char('u')]));
        }
    }

    #[test]
    fn hotkeys_cover_every_preset_in_both_cases() {
        for (key, preset) in [
            ('s', CleanPreset::Safe),
            ('c', CleanPreset::Default),
            ('g', CleanPreset::Gaming),
            ('f', CleanPreset::Full),
            ('m', CleanPreset::Max),
            ('u', CleanPreset::Ultra),
        ] {
            assert_eq!(hotkey_preset(key), Some(preset));
            assert_eq!(hotkey_preset(key.to_ascii_uppercase()), Some(preset));
        }
        assert_eq!(hotkey_preset('x'), None);
    }
}
