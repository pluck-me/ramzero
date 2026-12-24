use crate::cli::watch::char_width;
use crate::cli::{
    AnalyzeArgs, BenchArgs, CleanArgs, ConfigAction, ConfigArgs, DaemonArgs, DoctorArgs,
    HistoryArgs, ProcessSort, StatusArgs, TaskAction, TaskArgs, TopArgs, TrimArgs,
};
use crate::config::{while_locked, AppConfig, ConfigWatch};
use crate::engine::daemon::{run_daemon, DaemonEvent};
use crate::engine::{
    execute_clean, use_smart_working_set, CleanReport, CleanRequest, CleanStepResult,
};
use crate::error::{MemError, Result};
use crate::format::{
    level_ansi, parse_duration_secs, BOLD, CYAN, DIM, GREEN, MAGENTA, RED, RESET, YELLOW,
};
use crate::history::{HistoryEntry, HistoryStats, HistoryStore};
use crate::ui::{self, GuiOptions};
use crate::winapi::memory::{query_memory_snapshot, MemorySnapshot};
use crate::winapi::memory_pressure::{
    analyze_memory_health, analyze_with_snapshot, Bottleneck, MemoryHealthReport, PressureSeverity,
};
use crate::winapi::nt::{get_os_version, OsVersion};
use crate::winapi::privileges::{enable_all_memory_privileges, PrivilegeReport, PrivilegeStatus};
use crate::winapi::processes::{
    list_processes_memory, trim_processes, ProcessMemoryInfo, ProcessScanner, ProcessTrimReport,
    TrimOptions,
};
use crate::winapi::scheduler::{
    install_task, query_task_status, run_task_now, task_is_outdated, uninstall_task, TaskMode,
    TaskStatus, TASK_NAME,
};
use crate::winapi::stop_event::StopEvent;
use crate::winapi::{
    get_self_memory_bytes, install_ctrl_c_handler, local_time_now, self_trim_footprint,
};
use std::cmp::Ordering;
use std::fmt::{self, Write as FmtWrite};
use std::io::{ErrorKind, Write as IoWrite};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Zero-allocation stack formatters & single-buffer stdout helpers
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

struct DisplayBytesSigned(i64);

impl fmt::Display for DisplayBytesSigned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut sb = StackBuf::<32>::new();
        if self.0 > 0 {
            let _ = write!(sb, "+{}", DisplayBytes(self.0 as u64));
        } else if self.0 < 0 {
            let _ = write!(sb, "-{}", DisplayBytes(self.0.unsigned_abs()));
        } else {
            let _ = sb.write_str("0 B");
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

/// Text cut to at most `.1` terminal columns, and padded on the right to the width of the format
/// specifier. Control characters are replaced, so a process name cannot inject terminal escape
/// sequences.
pub(super) struct DisplayTrunc<'a>(pub(super) &'a str, pub(super) usize);

impl fmt::Display for DisplayTrunc<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cut = self.0.chars().map(char_width).sum::<usize>() > self.1;
        let limit = self.1.saturating_sub(usize::from(cut));
        let mut columns = 0;
        for c in self.0.chars() {
            if columns + char_width(c) > limit {
                break;
            }
            columns += char_width(c);
            f.write_char(if c.is_control() { '?' } else { c })?;
        }
        if cut && self.1 > 0 {
            columns += 1;
            f.write_char('\u{2026}')?;
        }
        // `Formatter::pad` counts characters, but a wide one takes two columns.
        for _ in columns..f.width().unwrap_or(0) {
            f.write_char(' ')?;
        }
        Ok(())
    }
}

#[inline]
fn flush_stdout(buf: &str) -> Result<()> {
    write_output(std::io::stdout().lock(), buf)
}

/// A reader that has seen enough is no error: `ramzero top | more`, then quit.
fn write_output(mut out: impl IoWrite, text: &str) -> Result<()> {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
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

fn write_rule(out: &mut String, width: usize, use_color: bool) {
    if use_color {
        out.push_str(DIM);
    }
    for _ in 0..width {
        out.push('─');
    }
    if use_color {
        out.push_str(RESET);
    }
    out.push('\n');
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

fn write_bar_row(
    out: &mut String,
    label: &str,
    percent: f64,
    detail: fmt::Arguments<'_>,
    warn_pct: f64,
    danger_pct: f64,
    use_color: bool,
) {
    let _ = write!(out, "  {:<15} ", label);
    write_progress_bar(out, percent, 24, warn_pct, danger_pct, use_color);
    out.push(' ');
    write_styled(
        out,
        level_ansi(percent, warn_pct, danger_pct),
        use_color,
        format_args!("{:>5.1}%", percent),
    );
    out.push_str("  ");
    let _ = out.write_fmt(detail);
    out.push('\n');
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

#[inline]
fn write_local_hms(out: &mut String) {
    let (_, _, _, h, mi, s) = local_time_now();
    let _ = write!(out, "{:02}:{:02}:{:02}", h, mi, s);
}

fn cmp_ascii_ci(a: &str, b: &str) -> Ordering {
    for (x, y) in a.bytes().zip(b.bytes()) {
        let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| {
        w.iter()
            .zip(n.iter())
            .all(|(&hb, &nb)| hb.to_ascii_lowercase() == nb)
    })
}

fn write_yes_no(out: &mut String, val: bool, use_color: bool) {
    if val {
        write_paint(out, "Supported / Available", GREEN, use_color);
    } else {
        write_paint(out, "Unavailable", YELLOW, use_color);
    }
}

fn severity_ansi(severity: PressureSeverity) -> &'static str {
    match severity {
        PressureSeverity::Healthy => GREEN,
        PressureSeverity::Moderate => YELLOW,
        PressureSeverity::High | PressureSeverity::Critical => RED,
    }
}

fn handle_task_priv_error(operation: &'static str, subcmd: &str, use_color: bool) -> MemError {
    let mut err_buf = String::with_capacity(160);
    write_paint(&mut err_buf, "!", YELLOW, use_color);
    let _ = writeln!(err_buf, " {} requires Administrator privileges.", operation);
    err_buf.push_str("  Tip: re-run with ");
    write_styled(
        &mut err_buf,
        CYAN,
        use_color,
        format_args!("ramzero --elevate task {}", subcmd),
    );
    err_buf.push('\n');
    let stderr = std::io::stderr();
    let mut lock = stderr.lock();
    let _ = lock.write_all(err_buf.as_bytes());
    let _ = lock.flush();

    MemError::InsufficientPrivileges {
        operation,
        required: "Administrator privileges (run with --elevate / -E)",
    }
}

// ---------------------------------------------------------------------------
// Subcommand handlers
// ---------------------------------------------------------------------------

pub fn cmd_status(args: &StatusArgs, cfg: &AppConfig, use_color: bool) -> Result<()> {
    let privs = enable_all_memory_privileges();
    let snap = query_memory_snapshot()?;
    let os = get_os_version();
    self_trim_footprint();
    let (self_ws, self_priv) = get_self_memory_bytes();

    if args.json {
        let mut out = String::with_capacity(2048);
        out.push_str("{\n  \"os\": ");
        write_json_os_version(&mut out, &os, 2);
        let _ = writeln!(out, ",");
        let _ = writeln!(out, "  \"elevated\": {},", privs.is_elevated);
        let _ = writeln!(out, "  \"self_working_set_bytes\": {},", self_ws);
        let _ = writeln!(out, "  \"self_private_bytes\": {},", self_priv);
        out.push_str("  \"snapshot\": ");
        write_json_snapshot(&mut out, &snap, 2);
        out.push_str("\n}\n");
        return flush_stdout(&out);
    }

    let w = cfg.display.warning_percent;
    let d = cfg.display.danger_percent;
    let mut out = String::with_capacity(2560);

    write_styled(
        &mut out,
        BOLD,
        use_color,
        format_args!("RamZero v{} — {}", env!("CARGO_PKG_VERSION"), os.display_name),
    );
    out.push_str("  ");
    if privs.is_elevated {
        write_paint(&mut out, "[ADMIN]", GREEN, use_color);
    } else {
        write_paint(
            &mut out,
            "[USER — run as Admin for full kernel regions]",
            YELLOW,
            use_color,
        );
    }
    out.push('\n');
    write_rule(&mut out, 78, use_color);

    write_bar_row(
        &mut out,
        "Physical RAM",
        snap.physical.percent,
        format_args!(
            "{} / {}  (Avail: {})",
            DisplayBytes(snap.physical.used_bytes),
            DisplayBytes(snap.physical.total_bytes),
            DisplayBytes(snap.physical.available_bytes),
        ),
        w,
        d,
        use_color,
    );

    write_bar_row(
        &mut out,
        "Commit Charge",
        snap.commit.percent,
        format_args!(
            "{} / {}  (Peak: {})",
            DisplayBytes(snap.commit.total_bytes),
            DisplayBytes(snap.commit.limit_bytes),
            DisplayBytes(snap.commit.peak_bytes),
        ),
        w,
        d,
        use_color,
    );

    write_bar_row(
        &mut out,
        "System Cache",
        snap.system_cache.percent,
        format_args!(
            "{}  (Peak: {}, Faults: {})",
            DisplayBytes(snap.system_cache.current_bytes),
            DisplayBytes(snap.system_cache.peak_bytes),
            snap.system_cache.page_fault_count,
        ),
        w,
        d,
        use_color,
    );

    out.push_str("  ");
    write_styled(&mut out, BOLD, use_color, format_args!("{:<15}", "Kernel Pools"));
    let _ = writeln!(
        out,
        " Total: {:<11} Paged: {:<11} Non-Paged: {}",
        DisplayBytes(snap.kernel.total_bytes),
        DisplayBytes(snap.kernel.paged_bytes),
        DisplayBytes(snap.kernel.nonpaged_bytes),
    );

    if !snap.pagefiles.is_empty() {
        out.push('\n');
        write_paint(&mut out, "Pagefiles (On-Disk)", BOLD, use_color);
        out.push('\n');
        for pf in &snap.pagefiles {
            let _ = writeln!(
                out,
                "  {:<28} {:>5.1}%  {} / {} (Peak: {})",
                pf.path,
                pf.percent,
                DisplayBytes(pf.used_bytes),
                DisplayBytes(pf.total_bytes),
                DisplayBytes(pf.peak_bytes),
            );
        }
    }

    out.push('\n');
    if let Some(ref pl) = snap.page_lists {
        write_paint(&mut out, "Windows Memory Manager Page Lists", BOLD, use_color);
        out.push_str("\n  Standby Total: ");
        write_styled(
            &mut out,
            CYAN,
            use_color,
            format_args!("{:<11}", DisplayBytes(pl.standby_total_bytes)),
        );
        out.push_str(" Modified: ");
        write_styled(
            &mut out,
            YELLOW,
            use_color,
            format_args!("{:<11}", DisplayBytes(pl.modified_bytes)),
        );
        let _ = writeln!(
            out,
            " Zeroed: {:<11} Free: {}",
            DisplayBytes(pl.zeroed_bytes),
            DisplayBytes(pl.free_bytes),
        );
        let _ = writeln!(
            out,
            "  Mod No-Write:  {:<11} Mod Pagefile: {:<11} Bad: {}",
            DisplayBytes(pl.modified_no_write_bytes),
            DisplayBytes(pl.modified_pagefile_bytes),
            DisplayBytes(pl.bad_bytes),
        );
        out.push_str("  Standby by Priority (0 = lowest/safest to purge → 7 = highest):\n");
        let max_p = pl
            .standby_by_priority_bytes
            .iter()
            .copied()
            .max()
            .unwrap_or(1)
            .max(1);
        for (prio, (&bytes, &repurposed)) in pl
            .standby_by_priority_bytes
            .iter()
            .zip(pl.repurposed_by_priority_bytes.iter())
            .enumerate()
        {
            let ratio = (bytes as f64 / max_p as f64) * 100.0;
            let _ = write!(out, "    P{}  ", prio);
            write_progress_bar(&mut out, ratio, 22, 85.0, 95.0, use_color);
            let _ = writeln!(
                out,
                "  {:>10}  (Repurposed: {})",
                DisplayBytes(bytes),
                DisplayBytes(repurposed),
            );
        }
    } else {
        write_paint(&mut out, "Page Lists", BOLD, use_color);
        out.push_str("  ");
        write_paint(
            &mut out,
            "Unavailable without Administrator privileges (SeProfileSingleProcessPrivilege)",
            DIM,
            use_color,
        );
        out.push('\n');
    }

    out.push('\n');
    write_styled(
        &mut out,
        DIM,
        use_color,
        format_args!(
            "System: {} processes · {} threads · {} handles · {} KiB pages · RamZero WS: {}",
            snap.counts.processes,
            snap.counts.threads,
            snap.counts.handles,
            snap.counts.page_size / 1024,
            DisplayBytes(self_ws),
        ),
    );
    out.push('\n');

    flush_stdout(&out)
}

pub fn cmd_analyze(args: &AnalyzeArgs, cfg: &AppConfig, use_color: bool) -> Result<()> {
    let privs = enable_all_memory_privileges();
    let report = analyze_memory_health()?;
    self_trim_footprint();

    if args.json {
        let mut out = String::with_capacity(2560);
        write_json_health_report(&mut out, &report, privs.is_elevated);
        out.push('\n');
        return flush_stdout(&out);
    }

    let w = cfg.display.warning_percent;
    let d = cfg.display.danger_percent;
    let mut out = String::with_capacity(2048);

    write_styled(
        &mut out,
        BOLD,
        use_color,
        format_args!("RamZero Memory Health Analyzer v{}", env!("CARGO_PKG_VERSION")),
    );
    out.push_str("  ");
    if privs.is_elevated {
        write_paint(&mut out, "[ADMIN]", GREEN, use_color);
    } else {
        write_paint(
            &mut out,
            "[USER — use -E for full Page List diagnostics]",
            YELLOW,
            use_color,
        );
    }
    out.push('\n');
    write_rule(&mut out, 82, use_color);

    out.push_str("\n  Memory Health     : ");
    if use_color {
        out.push_str(BOLD);
        out.push_str(severity_ansi(report.severity));
    }
    let _ = write!(
        out,
        "Grade {} · {}/100 [{}]",
        report.grade,
        report.score,
        report.severity.as_str()
    );
    if use_color {
        out.push_str(RESET);
    }
    out.push_str("\n  Est. Reclaimable  : ");
    write_styled(
        &mut out,
        CYAN,
        use_color,
        format_args!("{}", DisplayBytes(report.estimated_reclaimable_bytes)),
    );
    let _ = writeln!(
        out,
        "\n  Suspended Apps    : {} app(s) ({})",
        report.suspended_app_count,
        DisplayBytes(report.suspended_app_bytes),
    );
    let _ = writeln!(
        out,
        "  Memory Compression: {}\n",
        DisplayBytes(report.memory_compression_bytes),
    );

    write_bar_row(
        &mut out,
        "Physical RAM",
        report.snapshot.physical.percent,
        format_args!(
            "{} / {}  (Avail: {})",
            DisplayBytes(report.snapshot.physical.used_bytes),
            DisplayBytes(report.snapshot.physical.total_bytes),
            DisplayBytes(report.snapshot.physical.available_bytes),
        ),
        w,
        d,
        use_color,
    );
    write_bar_row(
        &mut out,
        "Commit Charge",
        report.snapshot.commit.percent,
        format_args!(
            "{} / {}  (Peak: {})",
            DisplayBytes(report.snapshot.commit.total_bytes),
            DisplayBytes(report.snapshot.commit.limit_bytes),
            DisplayBytes(report.snapshot.commit.peak_bytes),
        ),
        w,
        d,
        use_color,
    );

    out.push('\n');
    write_paint(&mut out, "Detected Bottlenecks", BOLD, use_color);
    out.push('\n');
    if report.bottlenecks.is_empty() {
        out.push_str("  ");
        write_paint(&mut out, "OK", GREEN, use_color);
        out.push_str(" No memory bottlenecks detected — system memory is in great shape.\n");
    } else {
        for bn in &report.bottlenecks {
            let sev_upper = match bn.severity {
                PressureSeverity::Healthy => "HEALTHY",
                PressureSeverity::Moderate => "MODERATE",
                PressureSeverity::High => "HIGH",
                PressureSeverity::Critical => "CRITICAL",
            };
            out.push_str("  ");
            write_styled(
                &mut out,
                severity_ansi(bn.severity),
                use_color,
                format_args!("[{:^8}]", sev_upper),
            );
            let _ = write!(out, " {:<22} ", bn.category);
            write_styled(
                &mut out,
                BOLD,
                use_color,
                format_args!("{:>10}", DisplayBytes(bn.bytes_affected)),
            );
            let _ = writeln!(out, "  {}", bn.summary);
        }
    }

    out.push('\n');
    write_paint(&mut out, "Recommended Command", BOLD, use_color);
    out.push_str("\n  ");
    let rec_color = if report.severity == PressureSeverity::Healthy {
        GREEN
    } else {
        CYAN
    };
    write_paint(&mut out, &report.recommended_command, rec_color, use_color);
    out.push('\n');

    flush_stdout(&out)
}

/// `config` is an explicitly given `--config`, which an installed task keeps using.
pub fn cmd_task(args: &TaskArgs, config: Option<&Path>, use_color: bool) -> Result<()> {
    let mut out = String::with_capacity(512);
    match &args.action {
        TaskAction::Install { mode, extra_args } => {
            let mode_label = match mode {
                TaskMode::LogonDaemon => "daemon (runs elevated at logon)",
                TaskMode::OnDemandClean => "clean (on-demand elevated clean)",
            };
            match install_task(*mode, extra_args, config) {
                Ok(msg) => {
                    write_paint(&mut out, "OK", GREEN, use_color);
                    let _ = writeln!(
                        out,
                        " Installed Skip-UAC task '{}' — mode: {}",
                        TASK_NAME, mode_label
                    );
                    if !msg.is_empty() {
                        let _ = writeln!(out, "  {}", msg);
                    }
                    out.push_str("  ");
                    write_paint(
                        &mut out,
                        "Tip: trigger anytime via 'ramzero task run' or inspect with 'ramzero task status'.",
                        DIM,
                        use_color,
                    );
                    out.push('\n');
                    flush_stdout(&out)
                }
                Err(MemError::InsufficientPrivileges { operation, .. }) => {
                    Err(handle_task_priv_error(operation, "install", use_color))
                }
                Err(e) => Err(e),
            }
        }
        TaskAction::Uninstall => match uninstall_task() {
            Ok(msg) => {
                write_paint(&mut out, "OK", GREEN, use_color);
                let _ = writeln!(out, " Removed Skip-UAC task '{}'", TASK_NAME);
                if !msg.is_empty() {
                    let _ = writeln!(out, "  {}", msg);
                }
                flush_stdout(&out)
            }
            Err(MemError::InsufficientPrivileges { operation, .. }) => {
                Err(handle_task_priv_error(operation, "uninstall", use_color))
            }
            Err(e) => Err(e),
        },
        TaskAction::Status => match query_task_status() {
            Ok(st) => {
                write_paint(&mut out, "RamZero Skip-UAC Scheduled Task", BOLD, use_color);
                out.push('\n');
                write_rule(&mut out, 78, use_color);
                let _ = writeln!(out, "  Task Name : {}", st.task_name);
                out.push_str("  Installed : ");
                if st.installed {
                    write_paint(&mut out, "YES", GREEN, use_color);
                } else {
                    write_paint(&mut out, "NO", YELLOW, use_color);
                }
                let _ = writeln!(out, "\n  State     : {}", st.state);
                if st.installed {
                    let _ = writeln!(out, "  Next Run  : {}", st.next_run);
                    let _ = writeln!(out, "  Last Run  : {}", st.last_run);
                    if std::env::current_exe().is_ok_and(|exe| task_is_outdated(&exe)) {
                        out.push_str("\n  It starts another version of RamZero. Install it again to update it.\n");
                    }
                } else {
                    out.push_str("\n  Install with: ");
                    write_paint(
                        &mut out,
                        "ramzero --elevate task install --mode daemon",
                        CYAN,
                        use_color,
                    );
                    out.push('\n');
                }
                flush_stdout(&out)
            }
            Err(MemError::InsufficientPrivileges { operation, .. }) => {
                Err(handle_task_priv_error(operation, "status", use_color))
            }
            Err(e) => Err(e),
        },
        TaskAction::Run => match run_task_now() {
            Ok(msg) => {
                write_paint(&mut out, "OK", GREEN, use_color);
                let _ = writeln!(out, " Triggered Skip-UAC task '{}'", TASK_NAME);
                if !msg.is_empty() {
                    let _ = writeln!(out, "  {}", msg);
                }
                flush_stdout(&out)
            }
            Err(MemError::InsufficientPrivileges { operation, .. }) => {
                Err(handle_task_priv_error(operation, "run", use_color))
            }
            Err(e) => Err(e),
        },
    }
}

/// Export a frame in-process, or hand off to the windowless `ramzero-gui.exe` and return.
pub fn cmd_gui(args: &GuiOptions, config: Option<&Path>) -> Result<()> {
    let options = GuiOptions {
        config: config.map(Path::to_path_buf),
        ..args.clone()
    };
    if let Some(path) = &options.screenshot {
        ui::export_screenshot(&options, path)?;
        return flush_stdout(&format!("Saved screenshot to {}\n", path.display()));
    }
    ui::spawn_gui(&options)
}

fn clean_request(args: &CleanArgs, cfg: &AppConfig) -> CleanRequest {
    let (
        preset_label,
        mut regions,
        preset_allows_freeze,
        default_passes,
        default_hard_trim,
        default_adaptive_drain_ms,
    ) = if !args.regions.is_empty() {
        (
            "custom".to_string(),
            args.regions.clone(),
            true,
            cfg.clean.passes,
            cfg.clean.hard_trim,
            cfg.clean.adaptive_drain_ms,
        )
    } else {
        let preset = args.preset.unwrap_or(cfg.clean.default_preset);
        let passes = if args.preset.is_some() {
            preset.default_passes()
        } else {
            preset.default_passes().max(cfg.clean.passes)
        };
        let hard = preset.default_hard_trim() || (args.preset.is_none() && cfg.clean.hard_trim);
        let drain_ms = if args.preset.is_some() {
            preset.default_adaptive_drain_ms()
        } else {
            preset
                .default_adaptive_drain_ms()
                .max(cfg.clean.adaptive_drain_ms)
        };
        (
            preset.name().to_string(),
            preset.regions(),
            preset.allows_freeze(),
            passes,
            hard,
            drain_ms,
        )
    };

    let protect_foreground = if args.protect_foreground {
        true
    } else if args.no_protect_foreground {
        false
    } else {
        cfg.clean.protect_foreground
    };

    let mut excluded = cfg.clean.excluded_processes.clone();
    for ex in &args.exclude {
        if !excluded.iter().any(|e| e.eq_ignore_ascii_case(ex)) {
            excluded.push(ex.clone());
        }
    }

    // If user explicitly asked for foreground protection, exclusions or a minimum size alongside
    // global WorkingSet, upgrade WorkingSet -> SmartWorkingSet so those are honored.
    if args.protect_foreground || !args.exclude.is_empty() || args.min_mb.is_some() {
        use_smart_working_set(&mut regions);
    } else if args.regions.is_empty() {
        regions = cfg.clean.honor_exclusions(regions);
    }

    CleanRequest {
        source: "cli".to_string(),
        preset_label,
        regions,
        dry_run: args.dry_run,
        allow_freeze_regions: args.allow_freeze || preset_allows_freeze,
        protect_foreground,
        last_app: None,
        excluded_processes: excluded,
        trim_min_mb: args.min_mb.unwrap_or(cfg.clean.trim_min_mb),
        hard_trim: args.hard_trim || default_hard_trim,
        // Same range as `--passes`; the configured value is not range-checked on load.
        passes: args.passes.unwrap_or(default_passes).clamp(1, 10),
        non_admin_fallback: !args.no_fallback,
        adaptive_drain_ms: args.adaptive_drain_ms.unwrap_or(default_adaptive_drain_ms),
    }
}

pub fn cmd_clean(args: &CleanArgs, cfg: &AppConfig, use_color: bool) -> Result<()> {
    let report = execute_clean(&clean_request(args, cfg), None)?;
    // Returned only after the report is printed, so the details are never lost.
    let outcome = report.ensure_any_succeeded();

    if !args.dry_run && !args.no_log && cfg.general.log_history {
        let store = HistoryStore::open(cfg.general.max_history_entries);
        let _ = store.append(&report);
    }

    if args.json {
        let mut out = String::with_capacity(4096 + report.steps.len() * 256);
        write_json_clean_report(&mut out, &report);
        out.push('\n');
        return flush_stdout(&out).and(outcome);
    }

    if args.quiet {
        let mut out = String::with_capacity(96);
        let _ = writeln!(
            out,
            "Reclaimed {} ({:.1}% -> {:.1}%) in {}",
            DisplayBytes(report.physical_reclaimed_bytes),
            report.before.physical.percent,
            report.after.physical.percent,
            DisplayDuration(report.total_duration_ms),
        );
        return flush_stdout(&out).and(outcome);
    }

    let multi_pass = report.passes > 1;
    let rule_width = if multi_pass { 98 } else { 92 };
    let mut out = String::with_capacity(2048 + report.steps.len() * 140);

    if report.dry_run {
        write_styled(
            &mut out,
            BOLD,
            use_color,
            format_args!("RamZero Clean [DRY-RUN] — preset: {}", report.preset),
        );
    } else {
        write_styled(
            &mut out,
            BOLD,
            use_color,
            format_args!("RamZero Clean — preset: {}", report.preset),
        );
    }
    if multi_pass {
        out.push_str("  ");
        write_styled(
            &mut out,
            MAGENTA,
            use_color,
            format_args!("[{} PASSES]", report.passes),
        );
    }
    out.push('\n');
    write_rule(&mut out, rule_width, use_color);

    for warn in &report.warnings {
        write_paint(&mut out, "!", YELLOW, use_color);
        let _ = writeln!(out, " {}", warn);
    }
    if !report.warnings.is_empty() {
        out.push('\n');
    }

    if multi_pass {
        write_styled(&mut out, BOLD, use_color, format_args!("{:<6}", "Pass"));
        out.push(' ');
    }
    write_styled(&mut out, BOLD, use_color, format_args!("{:<32}", "Region"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:<8}", "Status"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>12}", "RAM Delta"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>8}", "Time"));
    out.push_str("  ");
    write_paint(&mut out, "Detail", BOLD, use_color);
    out.push('\n');
    write_rule(&mut out, rule_width, use_color);

    for step in &report.steps {
        if multi_pass {
            let mut pb = StackBuf::<12>::new();
            let _ = write!(pb, "[P{}]", step.pass);
            write_styled(&mut out, CYAN, use_color, format_args!("{:<6}", pb.as_str()));
            out.push(' ');
        }

        let _ = write!(out, "{:<32} ", DisplayTrunc(&step.region_name, 32));

        let (status_raw, status_color) = if step.skipped {
            ("SKIP", DIM)
        } else if step.succeeded {
            ("OK", GREEN)
        } else {
            ("FAIL", RED)
        };
        write_styled(
            &mut out,
            status_color,
            use_color,
            format_args!("{:<8}", status_raw),
        );
        out.push(' ');

        if step.skipped || !step.succeeded {
            write_styled(&mut out, DIM, use_color, format_args!("{:>12}", "—"));
        } else if step.delta_reclaimed_bytes > 0 {
            write_styled(
                &mut out,
                GREEN,
                use_color,
                format_args!("{:>12}", DisplayBytesSigned(step.delta_reclaimed_bytes)),
            );
        } else {
            let _ = write!(out, "{:>12}", DisplayBytesSigned(step.delta_reclaimed_bytes));
        }

        let _ = writeln!(
            out,
            " {:>8}  {}",
            DisplayDuration(step.duration_ms),
            step.detail
        );
    }

    write_rule(&mut out, rule_width, use_color);
    let w = cfg.display.warning_percent;
    let d = cfg.display.danger_percent;

    write_bar_row(
        &mut out,
        "Before",
        report.before.physical.percent,
        format_args!(
            "{} / {}",
            DisplayBytes(report.before.physical.used_bytes),
            DisplayBytes(report.before.physical.total_bytes),
        ),
        w,
        d,
        use_color,
    );
    write_bar_row(
        &mut out,
        "After",
        report.after.physical.percent,
        format_args!(
            "{} / {}",
            DisplayBytes(report.after.physical.used_bytes),
            DisplayBytes(report.after.physical.total_bytes),
        ),
        w,
        d,
        use_color,
    );

    out.push('\n');
    if report.dry_run {
        write_paint(
            &mut out,
            "Dry-run complete — no memory was modified.",
            CYAN,
            use_color,
        );
        out.push('\n');
    } else {
        let summary_color = if report.physical_reclaimed_bytes > 0 {
            GREEN
        } else {
            CYAN
        };
        out.push_str("Total Reclaimed: ");
        write_styled(
            &mut out,
            summary_color,
            use_color,
            format_args!("{}", DisplayBytes(report.physical_reclaimed_bytes)),
        );
        let _ = write!(out, "  (in {})", DisplayDuration(report.total_duration_ms));
        if let Some(sb_delta) = report.standby_reclaimed_bytes {
            if sb_delta > 0 {
                out.push_str("  ·  Standby Purged: ");
                write_styled(
                    &mut out,
                    CYAN,
                    use_color,
                    format_args!("{}", DisplayBytes(sb_delta as u64)),
                );
            }
        }
        out.push('\n');
    }

    flush_stdout(&out).and(outcome)
}

/// An error when Windows refused every process that was tried. If nothing matched, or if rules
/// skipped every match, there was nothing to do.
fn ensure_any_trimmed(report: &ProcessTrimReport) -> Result<()> {
    if report.trimmed_count > 0 || report.failed_count == 0 {
        return Ok(());
    }
    let first = report.items.iter().find_map(|it| {
        let why = it.skipped_reason.as_deref()?;
        // Not one that a rule skipped.
        (why.starts_with("Access denied") || why.starts_with("Win32 error"))
            .then(|| format!("{} (PID {}): {why}", DisplayTrunc(&it.name, 32), it.pid))
    });
    Err(MemError::TrimFailed {
        failed: report.failed_count,
        first: first.unwrap_or_default(),
    })
}

pub fn cmd_trim(args: &TrimArgs, cfg: &AppConfig, use_color: bool) -> Result<()> {
    let _ = enable_all_memory_privileges();

    let mut exclude = if args.pid.is_empty() && args.name.is_empty() {
        cfg.clean.excluded_processes.clone()
    } else {
        Vec::new()
    };
    exclude.extend(args.exclude.iter().cloned());

    let opts = TrimOptions {
        pids: args.pid.clone(),
        names: args.name.clone(),
        exclude_names: exclude,
        protect_foreground: !args.include_foreground,
        last_app: None,
        min_ws_bytes: args
            .min_mb
            .unwrap_or(cfg.clean.trim_min_mb)
            .saturating_mul(1024 * 1024),
        // The configured minimum is not meant for processes that the user picked.
        min_ws_for_picked: args.min_mb.is_some(),
        suspended_only: args.suspended_only,
        hard_trim: args.hard_trim || cfg.clean.hard_trim,
        passes: args.passes.unwrap_or(1).max(1),
        dry_run: args.dry_run,
    };

    let report = trim_processes(&opts)?;
    // Returned only after the report is printed, as for `clean`.
    let outcome = ensure_any_trimmed(&report);

    if args.json {
        let mut out = String::with_capacity(1024 + report.items.len() * 200);
        write_json_trim_report(&mut out, &report);
        out.push('\n');
        return flush_stdout(&out).and(outcome);
    }

    let title = if args.dry_run {
        "Surgical Process Working-Set Trim [DRY-RUN]"
    } else if opts.hard_trim {
        "Surgical Process Working-Set Trim [HARD]"
    } else {
        "Surgical Process Working-Set Trim"
    };

    let mut out = String::with_capacity(1024 + report.items.len() * 96);
    write_paint(&mut out, title, BOLD, use_color);
    out.push('\n');
    write_rule(&mut out, 88, use_color);

    write_styled(&mut out, BOLD, use_color, format_args!("{:>7}", "PID"));
    out.push_str("  ");
    write_styled(&mut out, BOLD, use_color, format_args!("{:<28}", "Process"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>11}", "Before WS"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>11}", "After WS"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>11}", "Freed"));
    out.push_str("  ");
    write_paint(&mut out, "Status", BOLD, use_color);
    out.push('\n');
    write_rule(&mut out, 88, use_color);

    let shown_iter = report.items.iter().filter(|it| {
        args.all
            || it.succeeded
            || it.skipped_reason.as_deref() == Some("Protected (foreground window)")
    });

    let mut shown = 0usize;
    for item in shown_iter {
        shown += 1;
        let _ = write!(
            out,
            "{:>7}  {:<28} {:>11} {:>11} ",
            item.pid,
            DisplayTrunc(&item.name, 28),
            DisplayBytes(item.before_ws_bytes),
            DisplayBytes(item.after_ws_bytes),
        );
        if item.reclaimed_bytes > 0 {
            write_styled(
                &mut out,
                GREEN,
                use_color,
                format_args!("{:>11}", DisplayBytes(item.reclaimed_bytes)),
            );
        } else {
            let _ = write!(out, "{:>11}", DisplayBytes(item.reclaimed_bytes));
        }
        out.push_str("  ");
        match item.skipped_reason.as_deref() {
            None => write_paint(&mut out, "TRIMMED", GREEN, use_color),
            Some(r) if item.succeeded => write_paint(&mut out, r, CYAN, use_color),
            Some(r) if r.contains("Protected") => write_paint(&mut out, r, YELLOW, use_color),
            Some(r) => write_paint(&mut out, r, DIM, use_color),
        }
        out.push('\n');
    }

    if shown == 0 && report.items.is_empty() {
        out.push_str("  (No matching processes met the criteria)\n");
    } else if shown == 0 {
        out.push_str("  (Nothing trimmed; use --all to list skipped and denied processes)\n");
    }

    write_rule(&mut out, 88, use_color);
    let _ = write!(
        out,
        "Trimmed: {}  ·  Skipped: {}  ·  Access Denied: {}  ·  Total WS Reclaimed: ",
        report.trimmed_count, report.skipped_count, report.failed_count,
    );
    write_styled(
        &mut out,
        GREEN,
        use_color,
        format_args!("{}", DisplayBytes(report.total_reclaimed_bytes)),
    );
    out.push('\n');

    flush_stdout(&out).and(outcome)
}

pub fn cmd_top(args: &TopArgs, _cfg: &AppConfig, use_color: bool) -> Result<()> {
    let _ = enable_all_memory_privileges();
    let snap = query_memory_snapshot()?;
    let mut procs = list_processes_memory()?;

    if args.suspended_only {
        procs.retain(|p| p.is_suspended);
    }

    if let Some(ref f) = args.filter {
        let low = f.to_ascii_lowercase();
        let filter_pid = low.parse::<u32>().ok();
        procs.retain(|p| {
            filter_pid == Some(p.pid) || contains_ascii_ci(&p.name, &low)
        });
    }

    let total_matching = procs.len();
    let total_shown = total_matching.min(args.limit);
    let cmp = |a: &ProcessMemoryInfo, b: &ProcessMemoryInfo| match args.sort {
        ProcessSort::Ws => b.working_set_bytes.cmp(&a.working_set_bytes),
        ProcessSort::Private => b.private_bytes.cmp(&a.private_bytes),
        ProcessSort::Peak => b.peak_working_set_bytes.cmp(&a.peak_working_set_bytes),
        ProcessSort::Faults => b.page_fault_count.cmp(&a.page_fault_count),
        ProcessSort::Name => cmp_ascii_ci(&a.name, &b.name),
    };

    if total_shown > 0 {
        if total_shown < procs.len() {
            procs.select_nth_unstable_by(total_shown, cmp);
        }
        procs[..total_shown].sort_unstable_by(cmp);
    }
    let top_slice = &procs[..total_shown];

    if args.json {
        let mut out = String::with_capacity(top_slice.len() * 200 + 8);
        write_json_process_list(&mut out, top_slice);
        out.push('\n');
        return flush_stdout(&out);
    }

    let title = if args.suspended_only {
        "Top Suspended Processes"
    } else {
        "Top Memory Consumers"
    };

    let mut out = String::with_capacity(1024 + top_slice.len() * 112);
    write_paint(&mut out, title, BOLD, use_color);
    let _ = writeln!(
        out,
        "  (Total RAM: {} | Matching processes: {})",
        DisplayBytes(snap.physical.total_bytes),
        total_matching
    );
    write_rule(&mut out, 96, use_color);

    write_styled(&mut out, BOLD, use_color, format_args!("{:>7}", "PID"));
    out.push_str("  ");
    write_styled(&mut out, BOLD, use_color, format_args!("{:<32}", "Process"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>11}", "WorkingSet"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>6}", "%RAM"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>11}", "Private"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>11}", "Peak WS"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>10}", "Faults"));
    out.push('\n');
    write_rule(&mut out, 96, use_color);

    let total_ram = snap.physical.total_bytes as f64;
    for p in top_slice {
        let pct_ram = if total_ram > 0.0 {
            (p.working_set_bytes as f64 / total_ram) * 100.0
        } else {
            0.0
        };

        let _ = write!(out, "{:>7}  ", p.pid);
        write_proc_label(&mut out, &p.name, p.is_foreground, p.is_suspended, use_color);
        let _ = writeln!(
            out,
            " {:>11} {:>5.1}% {:>11} {:>11} {:>10}",
            DisplayBytes(p.working_set_bytes),
            pct_ram,
            DisplayBytes(p.private_bytes),
            DisplayBytes(p.peak_working_set_bytes),
            p.page_fault_count,
        );
    }

    flush_stdout(&out)
}

/// `daemon --stop`: ask the daemon of this session to end, and wait until it has.
fn stop_daemon() -> Result<()> {
    let Some(event) = StopEvent::open()? else {
        return flush_stdout("No RamZero daemon is running.\n");
    };
    event.set();
    // The event disappears with its last handle, so with the daemon.
    drop(event);
    let start = Instant::now();
    while StopEvent::open()?.is_some() {
        if start.elapsed() >= Duration::from_secs(10) {
            return flush_stdout("The RamZero daemon stops after the current cleanup.\n");
        }
        thread::sleep(Duration::from_millis(50));
    }
    flush_stdout("Stopped the RamZero daemon.\n")
}

/// The config of the daemon: the file, and the options of the command line on top of it.
fn daemon_config(args: &DaemonArgs, mut cfg: AppConfig) -> Result<AppConfig> {
    if args.no_threshold {
        cfg.daemon.ram_threshold_percent = None;
    } else if let Some(th) = args.threshold {
        if !(1.0..=100.0).contains(&th) {
            return Err(MemError::InvalidInput(
                "Threshold must be between 1 and 100".into(),
            ));
        }
        cfg.daemon.ram_threshold_percent = Some(th);
    }

    if let Some(sb) = args.standby_threshold_mb {
        cfg.daemon.standby_threshold_mb = Some(sb);
    }
    if let Some(mod_mb) = args.modified_threshold_mb {
        cfg.daemon.modified_threshold_mb = Some(mod_mb);
    }
    if args.no_escalate {
        cfg.daemon.auto_escalate = false;
    }
    if let Some(ref iv) = args.interval {
        cfg.daemon.interval_secs = Some(parse_duration_secs(iv).map_err(MemError::InvalidInput)?);
    }
    if let Some(ref idle) = args.trim_idle {
        cfg.daemon.trim_idle_secs = Some(parse_duration_secs(idle).map_err(MemError::InvalidInput)?);
    }
    if let Some(ref cd) = args.cooldown {
        cfg.daemon.cooldown_secs = parse_duration_secs(cd).map_err(MemError::InvalidInput)?;
    }
    if let Some(ref pl) = args.poll {
        cfg.daemon.poll_interval_secs = parse_duration_secs(pl).map_err(MemError::InvalidInput)?;
    }
    if let Some(preset) = args.preset {
        cfg.daemon.preset = preset;
    }
    if args.allow_freeze {
        cfg.daemon.allow_freeze_regions = true;
    }
    if !args.pause_when_running.is_empty() {
        cfg.daemon.pause_when_running = args.pause_when_running.clone();
    }
    Ok(cfg)
}

pub fn cmd_daemon(args: &DaemonArgs, base_cfg: &AppConfig, path: &Path, use_color: bool) -> Result<()> {
    if args.stop {
        return stop_daemon();
    }
    let cfg = daemon_config(args, base_cfg.clone())?;
    let mut watch = ConfigWatch::new(path);
    let reload = || {
        watch.has_changed().then(|| {
            // A virus scanner may hold the new file for a moment.
            let _ = while_locked(|| std::fs::File::open(path));
            let (base, _, warnings) = AppConfig::load(Some(path))?;
            for warning in warnings {
                eprintln!("Warning: {}: {warning}", path.display());
            }
            daemon_config(args, base)
        })
    };

    let stop = Arc::new(StopEvent::create()?.ok_or(MemError::DaemonRunning)?);
    let on_ctrl_c = stop.clone();
    install_ctrl_c_handler(move || on_ctrl_c.set());

    let verbose = args.verbose;
    let mut line = String::with_capacity(384);

    run_daemon(cfg, &stop, reload, move |ev| {
        line.clear();
        match ev {
            DaemonEvent::Started {
                is_elevated,
                ram_threshold,
                standby_threshold_mb,
                modified_threshold_mb,
                interval_secs,
                trim_idle_secs,
                cooldown_secs,
                auto_escalate,
                lists_need_admin,
                config_changed,
                self_ws_bytes,
            } => {
                if config_changed {
                    line.push('[');
                    write_local_hms(&mut line);
                    line.push_str("] The config was changed. It is in use now.");
                } else {
                    write_paint(&mut line, "RamZero Daemon started", BOLD, use_color);
                    line.push_str("  ");
                    if is_elevated {
                        write_paint(&mut line, "[ADMIN]", GREEN, use_color);
                    } else {
                        write_paint(&mut line, "[USER — fallback mode]", YELLOW, use_color);
                    }
                    line.push_str("  ");
                    write_styled(
                        &mut line,
                        DIM,
                        use_color,
                        format_args!("(RamZero WS: {})", DisplayBytes(self_ws_bytes)),
                    );
                }
                line.push_str("\n  Triggers: RAM >= ");
                match ram_threshold {
                    Some(v) => {
                        let _ = write!(line, "{:.0}%", v);
                    }
                    None => line.push_str("off"),
                }
                line.push_str(" | Standby >= ");
                match standby_threshold_mb {
                    Some(v) => {
                        let _ = write!(line, "{} MiB", v);
                    }
                    None => line.push_str("off"),
                }
                line.push_str(" | Modified >= ");
                match modified_threshold_mb {
                    Some(v) => {
                        let _ = write!(line, "{} MiB", v);
                    }
                    None => line.push_str("off"),
                }
                line.push_str(" | Interval: ");
                match interval_secs {
                    Some(v) => {
                        let _ = write!(line, "{}s", v);
                    }
                    None => line.push_str("off"),
                }
                line.push_str(" | Idle apps: ");
                match trim_idle_secs {
                    Some(v) => {
                        let _ = write!(line, "{}s", v);
                    }
                    None => line.push_str("off"),
                }
                let _ = writeln!(
                    line,
                    " | Cooldown: {}s | Auto-Escalate: {}",
                    cooldown_secs,
                    if auto_escalate { "on" } else { "off" }
                );
                if lists_need_admin {
                    line.push_str("  Standby and Modified triggers are off: only an administrator can purge these lists (ramzero -E daemon).\n");
                }
                if !config_changed {
                    line.push_str("  Press Ctrl+C to stop.\n\n");
                }
                let _ = flush_stdout(&line);
            }
            DaemonEvent::PausedByProcess { processes } => {
                line.push('[');
                write_local_hms(&mut line);
                line.push_str("] ");
                write_paint(&mut line, "PAUSED", YELLOW, use_color);
                line.push_str(" Auto-clean paused while running: ");
                for (i, p) in processes.iter().enumerate() {
                    if i > 0 {
                        line.push_str(", ");
                    }
                    line.push_str(p);
                }
                line.push('\n');
                let _ = flush_stdout(&line);
            }
            DaemonEvent::Triggered {
                reason,
                report,
                self_ws_bytes,
            } => {
                line.push('[');
                write_local_hms(&mut line);
                line.push_str("] ");
                write_paint(&mut line, "CLEANED", GREEN, use_color);
                let _ = write!(line, " {} -> freed ", reason);
                write_styled(
                    &mut line,
                    GREEN,
                    use_color,
                    format_args!("{}", DisplayBytes(report.physical_reclaimed_bytes)),
                );
                let _ = write!(
                    line,
                    " ({:.1}% -> {:.1}%) in {} ",
                    report.before.physical.percent,
                    report.after.physical.percent,
                    DisplayDuration(report.total_duration_ms),
                );
                write_styled(
                    &mut line,
                    DIM,
                    use_color,
                    format_args!("[WS: {}]", DisplayBytes(self_ws_bytes)),
                );
                line.push('\n');
                let _ = flush_stdout(&line);
            }
            DaemonEvent::Tick {
                snapshot,
                self_ws_bytes,
            } => {
                if verbose {
                    line.push('[');
                    write_local_hms(&mut line);
                    let _ = write!(
                        line,
                        "] RAM: {:.1}% ({} / {})",
                        snapshot.physical.percent,
                        DisplayBytes(snapshot.physical.used_bytes),
                        DisplayBytes(snapshot.physical.total_bytes),
                    );
                    if let Some(ref p) = snapshot.page_lists {
                        let _ = write!(line, " | Standby: {}", DisplayBytes(p.standby_total_bytes));
                    }
                    let _ = writeln!(line, " | RamZero WS: {}", DisplayBytes(self_ws_bytes));
                    let _ = flush_stdout(&line);
                }
            }
            DaemonEvent::Error(e) => {
                line.push('[');
                write_local_hms(&mut line);
                line.push_str("] ");
                write_paint(&mut line, "ERROR", RED, use_color);
                let _ = writeln!(line, " {}", e);
                let stderr = std::io::stderr();
                let mut lock = stderr.lock();
                let _ = lock.write_all(line.as_bytes());
                let _ = lock.flush();
            }
            DaemonEvent::Stopped => {
                line.push_str("\n[");
                write_local_hms(&mut line);
                line.push_str("] RamZero Daemon stopped cleanly.\n");
                let _ = flush_stdout(&line);
            }
        }
    })
}

pub fn cmd_history(args: &HistoryArgs, cfg: &AppConfig, use_color: bool) -> Result<()> {
    let store = HistoryStore::open(cfg.general.max_history_entries);

    if args.clear {
        store.clear()?;
        let mut out = String::with_capacity(128);
        if args.json {
            write_json_history_cleared(&mut out, store.path());
        } else {
            let _ = writeln!(out, "Cleared cleanup history ({}).", store.path().display());
        }
        return flush_stdout(&out);
    }

    let entries = store.read_all()?;
    let stats = store.stats()?;

    if args.json {
        let count = entries.len().min(args.limit);
        let mut out = String::with_capacity(count * 220 + 256);
        write_json_history(&mut out, &stats, &entries, count);
        out.push('\n');
        return flush_stdout(&out);
    }

    let count = entries.len().min(args.limit);
    let mut out = String::with_capacity(1024 + count * 96);
    write_paint(&mut out, "RamZero Cleanup History", BOLD, use_color);
    out.push('\n');
    write_rule(&mut out, 88, use_color);

    if stats.total_runs == 0 {
        out.push_str("No cleanups recorded yet. Run `ramzero clean` to get started.\n");
        return flush_stdout(&out);
    }

    let _ = write!(out, "Total Runs: {}  ·  Lifetime Reclaimed: ", stats.total_runs);
    write_styled(
        &mut out,
        GREEN,
        use_color,
        format_args!("{}", DisplayBytes(stats.total_reclaimed_bytes)),
    );
    let _ = writeln!(
        out,
        "  ·  Avg: {}  ·  Best: {}  ·  Avg Time: {}\n",
        DisplayBytes(stats.avg_reclaimed_bytes),
        DisplayBytes(stats.max_reclaimed_bytes),
        DisplayDuration(stats.avg_duration_ms),
    );

    write_styled(&mut out, BOLD, use_color, format_args!("{:<20}", "Timestamp"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:<10}", "Preset"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>12}", "Reclaimed"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>16}", "RAM % Change"));
    out.push(' ');
    write_styled(&mut out, BOLD, use_color, format_args!("{:>8}", "Time"));
    out.push_str("  ");
    write_paint(&mut out, "Source", BOLD, use_color);
    out.push('\n');
    write_rule(&mut out, 88, use_color);

    for e in entries.iter().rev().take(count) {
        let _ = write!(
            out,
            "{:<20} {:<10} ",
            DisplayTrunc(&e.timestamp, 20),
            DisplayTrunc(&e.preset, 10),
        );
        write_styled(
            &mut out,
            GREEN,
            use_color,
            format_args!("{:>12}", DisplayBytes(e.reclaimed_bytes)),
        );
        let _ = writeln!(
            out,
            " {:>5.1}% -> {:>5.1}% {:>8}  {}",
            e.before_percent,
            e.after_percent,
            DisplayDuration(e.duration_ms),
            e.source,
        );
    }

    flush_stdout(&out)
}

pub fn cmd_config(
    args: &ConfigArgs,
    cfg: &AppConfig,
    cfg_path: &Path,
    use_color: bool,
) -> Result<()> {
    let mut out = String::with_capacity(512);
    match args.action {
        ConfigAction::Show => {
            let _ = writeln!(
                out,
                "# Active config path: {} ({})\n",
                cfg_path.display(),
                if cfg_path.exists() {
                    "loaded"
                } else {
                    "defaults (not yet saved)"
                }
            );
            out.push_str(&cfg.to_toml());
            out.push('\n');
        }
        ConfigAction::Path => {
            let _ = writeln!(out, "Config file : {}", cfg_path.display());
            let _ = writeln!(out, "Exists      : {}", cfg_path.exists());
            let _ = writeln!(out, "Portable    : {}", AppConfig::is_portable(cfg_path));
            let _ = writeln!(out, "Data dir    : {}", AppConfig::default_data_dir().display());
        }
        ConfigAction::Init { portable } => {
            let target = if portable {
                std::env::current_exe()?
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join("ramzero.toml")
            } else {
                cfg_path.to_path_buf()
            };
            if target.exists() {
                write_paint(&mut out, "!", YELLOW, use_color);
                let _ = writeln!(out, " Config already exists at {}", target.display());
                return flush_stdout(&out);
            }
            AppConfig::default().save(&target)?;
            write_paint(&mut out, "OK", GREEN, use_color);
            let _ = writeln!(out, " Created config file at {}", target.display());
        }
        ConfigAction::Reset => {
            AppConfig::default().save(cfg_path)?;
            write_paint(&mut out, "OK", GREEN, use_color);
            let _ = writeln!(out, " Reset config to defaults at {}", cfg_path.display());
        }
    }
    flush_stdout(&out)
}

/// JSON value of `scheduled_task_status`: `installed`, `not_installed` or `unknown`.
fn task_status_slug(task: &Result<TaskStatus>) -> &'static str {
    match task {
        Ok(st) if st.installed => "installed",
        Ok(_) => "not_installed",
        Err(_) => "unknown",
    }
}

/// Task fields of `doctor --json`. `scheduled_task_installed` stays a plain boolean for existing
/// readers; `scheduled_task_status` tells a missing task from one that could not be queried.
fn write_json_task_fields(out: &mut String, task: &Result<TaskStatus>) {
    let (state, error) = match task {
        Ok(st) => (st.state.as_str(), None),
        Err(MemError::InsufficientPrivileges { .. }) => (
            "Unknown (elevation required to query)",
            Some("access_denied".to_string()),
        ),
        Err(e) => ("Unknown (query failed)", Some(e.to_string())),
    };
    out.push_str("  \"scheduled_task_name\": ");
    write_json_str(out, TASK_NAME);
    let installed = task.as_ref().is_ok_and(|t| t.installed);
    let _ = writeln!(out, ",\n  \"scheduled_task_installed\": {installed},");
    out.push_str("  \"scheduled_task_status\": ");
    write_json_str(out, task_status_slug(task));
    out.push_str(",\n  \"scheduled_task_state\": ");
    write_json_str(out, state);
    out.push_str(",\n  \"scheduled_task_error\": ");
    write_json_opt_str(out, error.as_deref());
    out.push_str(",\n");
}

pub fn cmd_doctor(args: &DoctorArgs, _cfg: &AppConfig, use_color: bool) -> Result<()> {
    let os = get_os_version();
    let privs = enable_all_memory_privileges();
    let snap = query_memory_snapshot()?;
    let task_status = query_task_status();
    self_trim_footprint();
    let (self_ws, self_priv) = get_self_memory_bytes();

    let mut recs = Vec::new();
    if !privs.is_elevated {
        recs.push(
            "Run with `ramzero --elevate` (or in an Administrator terminal) to unlock kernel memory list commands (Standby, Modified, File Cache, Registry, Combine) and live Standby P0-P7 inspection."
                .to_string(),
        );
        recs.push(
            "Without Administrator privileges, `ramzero trim` and `ramzero clean --preset safe` still work for trimming your own processes and suspended apps."
                .to_string(),
        );
    } else if !privs.has_memory_list_priv() {
        recs.push(
            "Elevated, but SeProfileSingleProcessPrivilege was not assigned by local security policy."
                .to_string(),
        );
    }

    if let Some(ref pl) = snap.page_lists {
        let standby_gb = pl.standby_total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        if standby_gb >= 4.0 {
            recs.push(format!(
                "Standby List is currently {:.2} GiB — consider `ramzero -E clean --preset gaming` or `ramzero -E daemon --standby-threshold-mb 4096` if experiencing stutter.",
                standby_gb
            ));
        }
    }

    let registry_supported = os.is_win8_1_or_greater();
    let combine_supported = os.is_win10_or_greater();
    let page_lists_ok = snap.page_lists.is_some();


    if args.json {
        let mut out = String::with_capacity(1536);
        out.push_str("{\n  \"os\": ");
        write_json_os_version(&mut out, &os, 2);
        let _ = writeln!(out, ",");
        let _ = writeln!(out, "  \"is_elevated\": {},", privs.is_elevated);
        out.push_str("  \"privileges\": ");
        write_json_privilege_list(&mut out, &privs.privileges, 2);
        let _ = writeln!(out, ",");
        let _ = writeln!(out, "  \"registry_cache_supported\": {},", registry_supported);
        let _ = writeln!(out, "  \"combine_lists_supported\": {},", combine_supported);
        let _ = writeln!(out, "  \"page_lists_queryable\": {},", page_lists_ok);
        write_json_task_fields(&mut out, &task_status);
        let _ = writeln!(out, "  \"page_size_bytes\": {},", snap.counts.page_size);
        let _ = writeln!(out, "  \"self_working_set_bytes\": {},", self_ws);
        let _ = writeln!(out, "  \"self_private_bytes\": {},", self_priv);
        out.push_str("  \"recommendations\": ");
        write_json_str_list(&mut out, &recs, 2);
        out.push_str("\n}\n");
        return flush_stdout(&out);
    }

    let mut out = String::with_capacity(1536);
    write_paint(&mut out, "RamZero System & Privilege Doctor", BOLD, use_color);
    out.push('\n');
    write_rule(&mut out, 78, use_color);
    let _ = writeln!(out, "  OS Version        : {}", os.display_name);
    let _ = writeln!(out, "  Page Size         : {} bytes", snap.counts.page_size);
    out.push_str("  Elevated (Admin)  : ");
    if privs.is_elevated {
        write_paint(&mut out, "YES", GREEN, use_color);
    } else {
        write_paint(&mut out, "NO", YELLOW, use_color);
    }
    out.push_str("\n  Registry Cache API: ");
    write_yes_no(&mut out, registry_supported, use_color);
    out.push_str("\n  Combine Lists API : ");
    write_yes_no(&mut out, combine_supported, use_color);
    out.push_str("\n  Live Page Lists   : ");
    write_yes_no(&mut out, page_lists_ok, use_color);
    out.push_str("\n  Skip-UAC Task     : ");
    match task_status {
        Ok(ref st) if st.installed => write_styled(
            &mut out,
            GREEN,
            use_color,
            format_args!("Installed ({} — {})", st.task_name, st.state),
        ),
        Ok(ref st) => write_styled(
            &mut out,
            DIM,
            use_color,
            format_args!(
                "Not Installed ({}; run 'ramzero -E task install')",
                st.task_name
            ),
        ),
        Err(MemError::InsufficientPrivileges { .. }) => write_paint(
            &mut out,
            "Unknown (access denied; run with -E to query)",
            YELLOW,
            use_color,
        ),
        Err(ref e) => write_styled(
            &mut out,
            YELLOW,
            use_color,
            format_args!("Unknown (query failed: {e})"),
        ),
    }
    let _ = writeln!(
        out,
        "\n  RamZero Footprint : {} WS / {} Private\n",
        DisplayBytes(self_ws),
        DisplayBytes(self_priv),
    );

    write_paint(&mut out, "Process Token Privileges", BOLD, use_color);
    out.push('\n');
    for p in &privs.privileges {
        out.push_str("  [");
        if p.enabled {
            write_paint(&mut out, "ENABLED ", GREEN, use_color);
        } else {
            write_paint(&mut out, "DISABLED", RED, use_color);
        }
        let _ = writeln!(out, "] {:<32} — {}", p.name, p.purpose);
    }

    if !recs.is_empty() {
        out.push('\n');
        write_paint(&mut out, "Recommendations", BOLD, use_color);
        out.push('\n');
        for r in &recs {
            let _ = writeln!(out, "  • {}", r);
        }
    } else {
        out.push('\n');
        write_paint(&mut out, "OK", GREEN, use_color);
        out.push_str(" All checks passed — full kernel memory engine is ready!\n");
    }

    flush_stdout(&out)
}

pub fn cmd_bench(args: &BenchArgs, _cfg: &AppConfig, use_color: bool) -> Result<()> {
    const ITERATIONS: usize = 10;

    let _ = enable_all_memory_privileges();

    // Benchmark 10 iterations of single-syscall ProcessScanner::scan()
    let mut scanner = ProcessScanner::new();
    let mut last_procs = Vec::new();
    let scan_start = Instant::now();
    for _ in 0..ITERATIONS {
        last_procs = scanner.scan()?;
    }
    let proc_count = last_procs.len();
    let scan_avg_us = scan_start.elapsed().as_nanos() as f64 / 1000.0 / ITERATIONS as f64;

    // Benchmark 10 iterations of query_memory_snapshot()
    let mut last_snap = None;
    let snap_start = Instant::now();
    for _ in 0..ITERATIONS {
        last_snap = Some(query_memory_snapshot()?);
    }
    let snap_avg_us = snap_start.elapsed().as_nanos() as f64 / 1000.0 / ITERATIONS as f64;
    let last_snap = last_snap.expect("ITERATIONS > 0");

    // Benchmark 10 iterations of analyze_with_snapshot()
    let mut last_health = None;
    let analyze_start = Instant::now();
    for _ in 0..ITERATIONS {
        last_health = Some(analyze_with_snapshot(&last_snap, &last_procs));
    }
    let analyze_avg_us = analyze_start.elapsed().as_nanos() as f64 / 1000.0 / ITERATIONS as f64;
    let last_health = last_health.expect("ITERATIONS > 0");

    // Drop scratch allocations before measuring post-trim resident footprint
    drop(last_procs);
    scanner.shrink();

    // Measure RamZero's own footprint before and after self_trim_footprint()
    let (before_ws, before_priv) = get_self_memory_bytes();
    self_trim_footprint();
    let (after_ws, after_priv) = get_self_memory_bytes();
    let trimmed_ws = before_ws.saturating_sub(after_ws);

    if args.json {
        let mut out = String::with_capacity(640);
        let _ = writeln!(out, "{{");
        let _ = writeln!(out, "  \"iterations\": {},", ITERATIONS);
        let _ = writeln!(out, "  \"process_count\": {},", proc_count);
        let _ = writeln!(
            out,
            "  \"process_scanner_avg_us\": {:.2},",
            clean_f64(scan_avg_us)
        );
        let _ = writeln!(
            out,
            "  \"memory_snapshot_avg_us\": {:.2},",
            clean_f64(snap_avg_us)
        );
        let _ = writeln!(
            out,
            "  \"analyze_health_avg_us\": {:.2},",
            clean_f64(analyze_avg_us)
        );
        out.push_str("  \"health_grade\": ");
        write_json_str(&mut out, last_health.grade);
        let _ = writeln!(out, ",");
        let _ = writeln!(out, "  \"health_score\": {},", last_health.score);
        let _ = writeln!(out, "  \"self_memory\": {{");
        let _ = writeln!(out, "    \"before_working_set_bytes\": {},", before_ws);
        let _ = writeln!(out, "    \"before_private_bytes\": {},", before_priv);
        let _ = writeln!(out, "    \"after_working_set_bytes\": {},", after_ws);
        let _ = writeln!(out, "    \"after_private_bytes\": {},", after_priv);
        let _ = writeln!(out, "    \"trimmed_working_set_bytes\": {}", trimmed_ws);
        let _ = writeln!(out, "  }}");
        out.push_str("}\n");
        return flush_stdout(&out);
    }

    let mut out = String::with_capacity(1024);
    write_styled(
        &mut out,
        BOLD,
        use_color,
        format_args!(
            "RamZero v{} — Self-Footprint & Latency Benchmark",
            env!("CARGO_PKG_VERSION")
        ),
    );
    out.push('\n');
    write_rule(&mut out, 78, use_color);

    write_paint(&mut out, "Self Memory Footprint", BOLD, use_color);
    let _ = writeln!(
        out,
        "\n  Before self-trim  : {:>10} WS  |  {:>10} Private",
        DisplayBytes(before_ws),
        DisplayBytes(before_priv),
    );
    let after_ws_color = if after_ws < 1024 * 1024 { GREEN } else { CYAN };
    out.push_str("  After self-trim   : ");
    write_styled(
        &mut out,
        after_ws_color,
        use_color,
        format_args!("{:>10}", DisplayBytes(after_ws)),
    );
    let _ = writeln!(out, " WS  |  {:>10} Private", DisplayBytes(after_priv));
    out.push_str("  Self WS Trimmed   : ");
    write_styled(
        &mut out,
        GREEN,
        use_color,
        format_args!("{}", DisplayBytes(trimmed_ws)),
    );
    out.push_str("\n\n");

    write_styled(
        &mut out,
        BOLD,
        use_color,
        format_args!("Engine Latency ({}-iteration average)", ITERATIONS),
    );
    out.push_str("\n  ProcessScanner::scan()   : ");
    write_styled(
        &mut out,
        CYAN,
        use_color,
        format_args!("{:>8.1} µs", scan_avg_us),
    );
    let _ = writeln!(out, "  ({} processes via single NT syscall)", proc_count);

    out.push_str("  query_memory_snapshot()  : ");
    write_styled(
        &mut out,
        CYAN,
        use_color,
        format_args!("{:>8.1} µs", snap_avg_us),
    );
    out.push('\n');

    out.push_str("  analyze_with_snapshot()  : ");
    write_styled(
        &mut out,
        CYAN,
        use_color,
        format_args!("{:>8.1} µs", analyze_avg_us),
    );
    let _ = writeln!(
        out,
        "  (Grade {}, {}/100)",
        last_health.grade, last_health.score
    );

    flush_stdout(&out)
}

// ---------------------------------------------------------------------------
// Zero-allocation direct-buffer JSON serializers
// ---------------------------------------------------------------------------

#[inline]
fn clean_f64(v: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

#[inline]
fn write_indent(out: &mut String, mut spaces: usize) {
    const SPACES: &str = "                ";
    while spaces > 0 {
        let chunk = spaces.min(SPACES.len());
        out.push_str(&SPACES[..chunk]);
        spaces -= chunk;
    }
}

fn write_json_str(out: &mut String, s: &str) {
    crate::json::write_escaped(out, s);
}

#[inline]
fn write_json_opt_str(out: &mut String, v: Option<&str>) {
    match v {
        Some(s) => write_json_str(out, s),
        None => out.push_str("null"),
    }
}

#[inline]
fn write_json_opt_i64(out: &mut String, v: Option<i64>) {
    match v {
        Some(n) => {
            let _ = write!(out, "{}", n);
        }
        None => out.push_str("null"),
    }
}

#[inline]
fn write_json_opt_u32(out: &mut String, v: Option<u32>) {
    match v {
        Some(n) => {
            let _ = write!(out, "{}", n);
        }
        None => out.push_str("null"),
    }
}

fn write_json_str_list(out: &mut String, items: &[String], indent: usize) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (i, item) in items.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_str(out, item);
        if i + 1 < items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_json_u64_array(out: &mut String, items: &[u64]) {
    out.push('[');
    for (i, v) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}", v);
    }
    out.push(']');
}

fn write_json_os_version(out: &mut String, os: &OsVersion, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"major\": {},", os.major);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"minor\": {},", os.minor);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"build\": {},", os.build);
    write_indent(out, indent + 2);
    out.push_str("\"display_name\": ");
    write_json_str(out, &os.display_name);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_json_privilege_list(out: &mut String, privs: &[PrivilegeStatus], indent: usize) {
    if privs.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (i, p) in privs.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");
        write_indent(out, indent + 4);
        out.push_str("\"name\": ");
        write_json_str(out, &p.name);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"enabled\": {},", p.enabled);
        write_indent(out, indent + 4);
        out.push_str("\"purpose\": ");
        write_json_str(out, &p.purpose);
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if i + 1 < privs.len() {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_json_privilege_report(out: &mut String, rep: &PrivilegeReport, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"is_elevated\": {},", rep.is_elevated);
    write_indent(out, indent + 2);
    out.push_str("\"privileges\": ");
    write_json_privilege_list(out, &rep.privileges, indent + 2);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_json_snapshot(out: &mut String, snap: &MemorySnapshot, indent: usize) {
    let i1 = indent + 2;
    let i2 = indent + 4;
    let i3 = indent + 6;

    out.push_str("{\n");

    write_indent(out, i1);
    out.push_str("\"physical\": {\n");
    write_indent(out, i2);
    let _ = writeln!(out, "\"total_bytes\": {},", snap.physical.total_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"available_bytes\": {},", snap.physical.available_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"used_bytes\": {},", snap.physical.used_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"percent\": {:.2}", clean_f64(snap.physical.percent));
    write_indent(out, i1);
    out.push_str("},\n");

    write_indent(out, i1);
    out.push_str("\"commit\": {\n");
    write_indent(out, i2);
    let _ = writeln!(out, "\"total_bytes\": {},", snap.commit.total_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"limit_bytes\": {},", snap.commit.limit_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"peak_bytes\": {},", snap.commit.peak_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"available_bytes\": {},", snap.commit.available_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"percent\": {:.2}", clean_f64(snap.commit.percent));
    write_indent(out, i1);
    out.push_str("},\n");

    write_indent(out, i1);
    out.push_str("\"system_cache\": {\n");
    write_indent(out, i2);
    let _ = writeln!(out, "\"current_bytes\": {},", snap.system_cache.current_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"peak_bytes\": {},", snap.system_cache.peak_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"total_bytes\": {},", snap.system_cache.total_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"percent\": {:.2},", clean_f64(snap.system_cache.percent));
    write_indent(out, i2);
    let _ = writeln!(out, "\"page_fault_count\": {}", snap.system_cache.page_fault_count);
    write_indent(out, i1);
    out.push_str("},\n");

    write_indent(out, i1);
    out.push_str("\"kernel\": {\n");
    write_indent(out, i2);
    let _ = writeln!(out, "\"total_bytes\": {},", snap.kernel.total_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"paged_bytes\": {},", snap.kernel.paged_bytes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"nonpaged_bytes\": {}", snap.kernel.nonpaged_bytes);
    write_indent(out, i1);
    out.push_str("},\n");

    write_indent(out, i1);
    if snap.pagefiles.is_empty() {
        out.push_str("\"pagefiles\": [],\n");
    } else {
        out.push_str("\"pagefiles\": [\n");
        for (idx, pf) in snap.pagefiles.iter().enumerate() {
            write_indent(out, i2);
            out.push_str("{\n");
            write_indent(out, i3);
            out.push_str("\"path\": ");
            write_json_str(out, &pf.path);
            out.push_str(",\n");
            write_indent(out, i3);
            let _ = writeln!(out, "\"total_bytes\": {},", pf.total_bytes);
            write_indent(out, i3);
            let _ = writeln!(out, "\"used_bytes\": {},", pf.used_bytes);
            write_indent(out, i3);
            let _ = writeln!(out, "\"peak_bytes\": {},", pf.peak_bytes);
            write_indent(out, i3);
            let _ = writeln!(out, "\"percent\": {:.2}", clean_f64(pf.percent));
            write_indent(out, i2);
            out.push('}');
            if idx + 1 < snap.pagefiles.len() {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, i1);
        out.push_str("],\n");
    }

    write_indent(out, i1);
    match &snap.page_lists {
        None => {
            out.push_str("\"page_lists\": null,\n");
        }
        Some(pl) => {
            out.push_str("\"page_lists\": {\n");
            write_indent(out, i2);
            let _ = writeln!(out, "\"zeroed_bytes\": {},", pl.zeroed_bytes);
            write_indent(out, i2);
            let _ = writeln!(out, "\"free_bytes\": {},", pl.free_bytes);
            write_indent(out, i2);
            let _ = writeln!(out, "\"modified_bytes\": {},", pl.modified_bytes);
            write_indent(out, i2);
            let _ = writeln!(out, "\"modified_no_write_bytes\": {},", pl.modified_no_write_bytes);
            write_indent(out, i2);
            let _ = writeln!(out, "\"modified_pagefile_bytes\": {},", pl.modified_pagefile_bytes);
            write_indent(out, i2);
            let _ = writeln!(out, "\"bad_bytes\": {},", pl.bad_bytes);
            write_indent(out, i2);
            let _ = writeln!(out, "\"standby_total_bytes\": {},", pl.standby_total_bytes);
            write_indent(out, i2);
            out.push_str("\"standby_by_priority_bytes\": ");
            write_json_u64_array(out, &pl.standby_by_priority_bytes);
            out.push_str(",\n");
            write_indent(out, i2);
            out.push_str("\"repurposed_by_priority_bytes\": ");
            write_json_u64_array(out, &pl.repurposed_by_priority_bytes);
            out.push('\n');
            write_indent(out, i1);
            out.push_str("},\n");
        }
    }

    write_indent(out, i1);
    out.push_str("\"counts\": {\n");
    write_indent(out, i2);
    let _ = writeln!(out, "\"page_size\": {},", snap.counts.page_size);
    write_indent(out, i2);
    let _ = writeln!(out, "\"processes\": {},", snap.counts.processes);
    write_indent(out, i2);
    let _ = writeln!(out, "\"threads\": {},", snap.counts.threads);
    write_indent(out, i2);
    let _ = writeln!(out, "\"handles\": {}", snap.counts.handles);
    write_indent(out, i1);
    out.push_str("}\n");

    write_indent(out, indent);
    out.push('}');
}

fn write_json_bottlenecks(out: &mut String, items: &[Bottleneck], indent: usize) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, b) in items.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");
        write_indent(out, indent + 4);
        out.push_str("\"category\": ");
        write_json_str(out, &b.category);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"severity\": ");
        write_json_str(out, b.severity.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"bytes_affected\": {},", b.bytes_affected);
        write_indent(out, indent + 4);
        out.push_str("\"summary\": ");
        write_json_str(out, &b.summary);
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_json_health_report(out: &mut String, rep: &MemoryHealthReport, is_elevated: bool) {
    out.push_str("{\n");
    let _ = writeln!(out, "  \"score\": {},", rep.score);
    out.push_str("  \"grade\": ");
    write_json_str(out, rep.grade);
    out.push_str(",\n  \"severity\": ");
    write_json_str(out, rep.severity.as_str());
    let _ = writeln!(out, ",\n  \"elevated\": {},", is_elevated);
    let _ = writeln!(
        out,
        "  \"estimated_reclaimable_bytes\": {},",
        rep.estimated_reclaimable_bytes
    );
    let _ = writeln!(out, "  \"suspended_app_count\": {},", rep.suspended_app_count);
    let _ = writeln!(out, "  \"suspended_app_bytes\": {},", rep.suspended_app_bytes);
    let _ = writeln!(
        out,
        "  \"memory_compression_bytes\": {},",
        rep.memory_compression_bytes
    );
    out.push_str("  \"bottlenecks\": ");
    write_json_bottlenecks(out, &rep.bottlenecks, 2);
    out.push_str(",\n  \"recommended_command\": ");
    write_json_str(out, &rep.recommended_command);
    out.push_str(",\n  \"snapshot\": ");
    write_json_snapshot(out, &rep.snapshot, 2);
    out.push_str("\n}");
}

fn write_json_clean_steps(out: &mut String, steps: &[CleanStepResult], indent: usize) {
    if steps.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, s) in steps.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"pass\": {},", s.pass);
        write_indent(out, indent + 4);
        out.push_str("\"region\": ");
        write_json_str(out, s.region.slug());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"region_name\": ");
        write_json_str(out, &s.region_name);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"freeze_risk\": {},", s.freeze_risk);
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"succeeded\": {},", s.succeeded);
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"skipped\": {},", s.skipped);
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"duration_ms\": {},", s.duration_ms);
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"before_used_bytes\": {},", s.before_used_bytes);
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"after_used_bytes\": {},", s.after_used_bytes);
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"delta_reclaimed_bytes\": {},", s.delta_reclaimed_bytes);
        write_indent(out, indent + 4);
        out.push_str("\"detail\": ");
        write_json_str(out, &s.detail);
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < steps.len() {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_json_clean_report(out: &mut String, rep: &CleanReport) {
    out.push_str("{\n  \"timestamp\": ");
    write_json_str(out, &rep.timestamp);
    out.push_str(",\n  \"source\": ");
    write_json_str(out, &rep.source);
    out.push_str(",\n  \"preset\": ");
    write_json_str(out, &rep.preset);
    let _ = writeln!(out, ",\n  \"dry_run\": {},", rep.dry_run);
    let _ = writeln!(out, "  \"passes\": {},", rep.passes);
    out.push_str("  \"privileges\": ");
    write_json_privilege_report(out, &rep.privileges, 2);
    out.push_str(",\n  \"before\": ");
    write_json_snapshot(out, &rep.before, 2);
    out.push_str(",\n  \"after\": ");
    write_json_snapshot(out, &rep.after, 2);
    let _ = writeln!(
        out,
        ",\n  \"physical_reclaimed_bytes\": {},",
        rep.physical_reclaimed_bytes
    );
    out.push_str("  \"standby_reclaimed_bytes\": ");
    write_json_opt_i64(out, rep.standby_reclaimed_bytes);
    let _ = writeln!(out, ",\n  \"total_duration_ms\": {},", rep.total_duration_ms);
    out.push_str("  \"steps\": ");
    write_json_clean_steps(out, &rep.steps, 2);
    out.push_str(",\n  \"warnings\": ");
    write_json_str_list(out, &rep.warnings, 2);
    out.push_str("\n}");
}

fn write_json_trim_report(out: &mut String, rep: &ProcessTrimReport) {
    out.push_str("{\n");
    let _ = writeln!(out, "  \"trimmed_count\": {},", rep.trimmed_count);
    let _ = writeln!(out, "  \"skipped_count\": {},", rep.skipped_count);
    let _ = writeln!(out, "  \"failed_count\": {},", rep.failed_count);
    let _ = writeln!(
        out,
        "  \"total_reclaimed_bytes\": {},",
        rep.total_reclaimed_bytes
    );
    out.push_str("  \"foreground_pid\": ");
    write_json_opt_u32(out, rep.foreground_pid);
    out.push_str(",\n");
    if rep.items.is_empty() {
        out.push_str("  \"items\": []\n}");
        return;
    }
    out.push_str("  \"items\": [\n");
    for (i, it) in rep.items.iter().enumerate() {
        let _ = writeln!(out, "    {{");
        let _ = writeln!(out, "      \"pid\": {},", it.pid);
        out.push_str("      \"name\": ");
        write_json_str(out, &it.name);
        let _ = writeln!(out, ",\n      \"before_ws_bytes\": {},", it.before_ws_bytes);
        let _ = writeln!(out, "      \"after_ws_bytes\": {},", it.after_ws_bytes);
        let _ = writeln!(out, "      \"reclaimed_bytes\": {},", it.reclaimed_bytes);
        let _ = writeln!(out, "      \"succeeded\": {},", it.succeeded);
        let _ = writeln!(out, "      \"is_suspended\": {},", it.is_suspended);
        out.push_str("      \"skipped_reason\": ");
        write_json_opt_str(out, it.skipped_reason.as_deref());
        out.push_str("\n    }");
        if i + 1 < rep.items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}");
}

fn write_json_process_list(out: &mut String, procs: &[ProcessMemoryInfo]) {
    if procs.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (i, p) in procs.iter().enumerate() {
        let _ = writeln!(out, "  {{");
        let _ = writeln!(out, "    \"pid\": {},", p.pid);
        out.push_str("    \"name\": ");
        write_json_str(out, &p.name);
        let _ = writeln!(out, ",\n    \"working_set_bytes\": {},", p.working_set_bytes);
        let _ = writeln!(out, "    \"private_bytes\": {},", p.private_bytes);
        let _ = writeln!(
            out,
            "    \"peak_working_set_bytes\": {},",
            p.peak_working_set_bytes
        );
        let _ = writeln!(out, "    \"page_fault_count\": {},", p.page_fault_count);
        let _ = writeln!(out, "    \"thread_count\": {},", p.thread_count);
        let _ = writeln!(out, "    \"handle_count\": {},", p.handle_count);
        let _ = writeln!(out, "    \"is_foreground\": {},", p.is_foreground);
        let _ = writeln!(out, "    \"is_suspended\": {}", p.is_suspended);
        out.push_str("  }");
        if i + 1 < procs.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push(']');
}

fn write_json_history_cleared(out: &mut String, path: &Path) {
    out.push_str("{\n  \"cleared\": true,\n  \"path\": ");
    write_json_str(out, &path.to_string_lossy());
    out.push_str("\n}\n");
}

fn write_json_history(
    out: &mut String,
    stats: &HistoryStats,
    entries: &[HistoryEntry],
    count: usize,
) {
    out.push_str("{\n  \"stats\": {\n");
    let _ = writeln!(out, "    \"total_runs\": {},", stats.total_runs);
    let _ = writeln!(
        out,
        "    \"total_reclaimed_bytes\": {},",
        stats.total_reclaimed_bytes
    );
    let _ = writeln!(
        out,
        "    \"avg_reclaimed_bytes\": {},",
        stats.avg_reclaimed_bytes
    );
    let _ = writeln!(
        out,
        "    \"max_reclaimed_bytes\": {},",
        stats.max_reclaimed_bytes
    );
    let _ = writeln!(out, "    \"avg_duration_ms\": {},", stats.avg_duration_ms);
    out.push_str("    \"last_run\": ");
    write_json_opt_str(out, stats.last_run.as_deref());
    out.push_str("\n  },\n");
    if count == 0 {
        out.push_str("  \"entries\": []\n}");
        return;
    }
    out.push_str("  \"entries\": [\n");
    for (i, e) in entries.iter().rev().take(count).enumerate() {
        out.push_str("    {\"timestamp\":");
        write_json_str(out, &e.timestamp);
        out.push_str(",\"source\":");
        write_json_str(out, &e.source);
        out.push_str(",\"preset\":");
        write_json_str(out, &e.preset);
        let _ = write!(
            out,
            ",\"reclaimed_bytes\":{},\"before_used_bytes\":{},\"after_used_bytes\":{},\"before_percent\":{:.2},\"after_percent\":{:.2},\"duration_ms\":{},\"regions_succeeded\":{},\"regions_failed\":{}}}",
            e.reclaimed_bytes,
            e.before_used_bytes,
            e.after_used_bytes,
            clean_f64(e.before_percent),
            clean_f64(e.after_percent),
            e.duration_ms,
            e.regions_succeeded,
            e.regions_failed,
        );
        if i + 1 < count {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::MemoryRegion;
    use crate::winapi::processes::ProcessTrimItem;

    /// Strict JSON syntax check: consumes one value and returns what follows it.
    fn json_value(s: &str) -> Option<&str> {
        let s = s.trim_start();
        let rest = match s.chars().next()? {
            '{' => json_items(&s[1..], '}', |item| {
                let rest = json_string(item.trim_start())?.trim_start();
                json_value(rest.strip_prefix(':')?)
            })?,
            '[' => json_items(&s[1..], ']', json_value)?,
            '"' => json_string(s)?,
            '-' | '0'..='9' => {
                let end = s
                    .find(|c: char| !matches!(c, '-' | '+' | '.' | 'e' | 'E' | '0'..='9'))
                    .unwrap_or(s.len());
                s[..end].parse::<f64>().ok()?;
                &s[end..]
            }
            _ => ["true", "false", "null"]
                .iter()
                .find_map(|word| s.strip_prefix(word))?,
        };
        Some(rest)
    }

    fn json_items<'a>(
        s: &'a str,
        close: char,
        item: impl Fn(&'a str) -> Option<&'a str>,
    ) -> Option<&'a str> {
        let mut rest = s.trim_start();
        if let Some(done) = rest.strip_prefix(close) {
            return Some(done);
        }
        loop {
            rest = item(rest)?.trim_start();
            match rest.strip_prefix(',') {
                Some(next) => rest = next,
                None => return rest.strip_prefix(close),
            }
        }
    }

    fn json_string(s: &str) -> Option<&str> {
        let body = s.strip_prefix('"')?;
        let mut chars = body.char_indices();
        while let Some((idx, c)) = chars.next() {
            match c {
                '"' => return Some(&body[idx + 1..]),
                '\\' => match chars.next()?.1 {
                    '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't' => {}
                    'u' => {
                        for _ in 0..4 {
                            chars.next().filter(|(_, h)| h.is_ascii_hexdigit())?;
                        }
                    }
                    _ => return None,
                },
                c if u32::from(c) < 0x20 => return None,
                _ => {}
            }
        }
        None
    }

    #[track_caller]
    fn assert_json(text: &str) {
        assert_eq!(json_value(text).map(str::trim), Some(""), "invalid JSON:\n{text}");
    }

    const WEIRD: &str = "a\"b\\c\n\t\u{1}\u{7f}é\u{202e}.exe";

    #[test]
    fn json_checker_rejects_broken_documents() {
        for bad in ["[1,]", "{\"a\":1,}", "{\"a\" 1}", "[NaN]", "\"\n\"", "{\"a\":+}", "[", "\"\\x\""] {
            assert_ne!(json_value(bad).map(str::trim), Some(""), "{bad}");
        }
    }

    #[test]
    fn process_and_trim_json_survive_empty_lists_and_weird_names() {
        let mut out = String::new();
        write_json_process_list(&mut out, &[]);
        assert_json(&out);

        let mut procs = ProcessScanner::new().scan().unwrap();
        procs.truncate(3);
        procs[0].name = WEIRD.to_string();
        out.clear();
        write_json_process_list(&mut out, &procs);
        assert_json(&out);

        let mut report = trim_processes(&TrimOptions {
            pids: Vec::new(),
            names: Vec::new(),
            exclude_names: Vec::new(),
            protect_foreground: true,
            last_app: None,
            suspended_only: false,
            hard_trim: false,
            passes: 1,
            min_ws_bytes: 0,
            min_ws_for_picked: false,
            dry_run: true,
        })
        .unwrap();
        report.items[0].name = WEIRD.to_string();
        report.items[0].skipped_reason = Some(WEIRD.to_string());
        out.clear();
        write_json_trim_report(&mut out, &report);
        assert_json(&out);

        report.items.clear();
        report.foreground_pid = None;
        out.clear();
        write_json_trim_report(&mut out, &report);
        assert_json(&out);
    }

    #[test]
    fn clean_health_and_history_json_survive_extreme_values() {
        let request = CleanRequest {
            source: WEIRD.to_string(),
            preset_label: WEIRD.to_string(),
            regions: vec![MemoryRegion::DnsCache],
            dry_run: true,
            allow_freeze_regions: false,
            protect_foreground: true,
            last_app: None,
            excluded_processes: Vec::new(),
            trim_min_mb: 32,
            hard_trim: false,
            passes: 1,
            non_admin_fallback: false,
            adaptive_drain_ms: 0,
        };
        let mut report = execute_clean(&request, None).unwrap();
        report.steps[0].delta_reclaimed_bytes = i64::MIN;
        report.steps[0].detail = WEIRD.to_string();
        report.standby_reclaimed_bytes = Some(-4096);
        report.warnings = vec![WEIRD.to_string()];
        report.before.physical.percent = f64::NAN;
        report.after.physical.percent = f64::INFINITY;
        report.before.pagefiles.clear();
        report.before.page_lists = None;

        let mut out = String::new();
        write_json_clean_report(&mut out, &report);
        assert_json(&out);
        assert!(out.contains("\"delta_reclaimed_bytes\": -9223372036854775808"));

        let entry = HistoryEntry::from_report(&report);
        let missing = std::env::temp_dir().join("ramzero-no-such-dir").join("h.jsonl");
        let stats = HistoryStore::open_at(missing.clone(), 1).stats().unwrap();
        for (entries, count) in [(&[][..], 0), (&[entry.clone(), entry][..], 2)] {
            out.clear();
            write_json_history(&mut out, &stats, entries, count);
            assert_json(&out);
        }
        out.clear();
        write_json_history_cleared(&mut out, &missing);
        assert_json(&out);

        report.steps.clear();
        report.warnings.clear();
        out.clear();
        write_json_clean_report(&mut out, &report);
        assert_json(&out);

        let snap = query_memory_snapshot().unwrap();
        out.clear();
        write_json_health_report(&mut out, &analyze_with_snapshot(&snap, &[]), false);
        assert_json(&out);
    }

    #[test]
    fn a_trim_fails_only_when_windows_refused_every_process() {
        const DENIED: &str = "Access denied (needs Admin / PPL)";
        const RULE: &str = "Protected (foreground window)";
        let outcome = |reasons: &[Option<&str>]| {
            let count = |pick: fn(&Option<&str>) -> bool| reasons.iter().filter(|r| pick(r)).count();
            let item = |(i, reason): (usize, &Option<&str>)| ProcessTrimItem {
                pid: i as u32 + 8,
                name: format!("app{i}.exe"),
                before_ws_bytes: 0,
                after_ws_bytes: 0,
                reclaimed_bytes: 0,
                succeeded: reason.is_none(),
                is_suspended: false,
                skipped_reason: reason.map(str::to_string),
            };
            ensure_any_trimmed(&ProcessTrimReport {
                trimmed_count: count(|r| r.is_none()),
                skipped_count: count(|r| *r == Some(RULE)),
                failed_count: count(|r| *r == Some(DENIED)),
                total_reclaimed_bytes: 0,
                foreground_pid: None,
                items: reasons.iter().enumerate().map(item).collect(),
            })
            .map_err(|e| e.to_string())
        };
        for fine in [&[][..], &[Some(RULE)], &[Some(DENIED), None]] {
            assert_eq!(outcome(fine), Ok(()), "{fine:?}");
        }
        let error = outcome(&[Some(RULE), Some(DENIED), Some(DENIED)]).unwrap_err();
        assert!(error.contains("2 failed") && error.contains("app1.exe (PID 9): Access denied"), "{error}");
    }

    #[test]
    fn a_minimum_size_replaces_the_global_flush() {
        let flushes = |min_mb| {
            let args = CleanArgs {
                min_mb,
                ..Default::default()
            };
            let regions = clean_request(&args, &AppConfig::default()).regions;
            let has = |r| regions.contains(&r);
            (has(MemoryRegion::WorkingSet), has(MemoryRegion::SmartWorkingSet))
        };
        assert_eq!(flushes(None), (true, false));
        assert_eq!(flushes(Some(500)), (false, true));
    }

    #[test]
    fn doctor_json_tells_a_denied_task_query_from_a_missing_task() {
        let status = |installed: bool, state: &str| {
            Ok(TaskStatus {
                installed,
                task_name: TASK_NAME.to_string(),
                state: state.to_string(),
                next_run: String::new(),
                last_run: String::new(),
                raw_info: String::new(),
            })
        };
        let denied = MemError::InsufficientPrivileges {
            operation: "op",
            required: "admin",
        };
        let failed = MemError::InvalidInput(WEIRD.to_string());
        for (task, installed, slug, state, error) in [
            (status(true, "Ready"), "true", "installed", "Ready", "null"),
            (status(false, "Not Installed"), "false", "not_installed", "Not Installed", "null"),
            (
                Err(denied),
                "false",
                "unknown",
                "Unknown (elevation required to query)",
                "\"access_denied\"",
            ),
            (Err(failed), "false", "unknown", "Unknown (query failed)", "\"Invalid input: a"),
        ] {
            let mut out = String::from("{\n");
            write_json_task_fields(&mut out, &task);
            out.push_str("  \"end\": 0\n}");
            assert_json(&out);
            for expected in [
                format!("\"scheduled_task_installed\": {installed},"),
                format!("\"scheduled_task_status\": \"{slug}\","),
                format!("\"scheduled_task_state\": \"{state}\","),
                format!("\"scheduled_task_error\": {error}"),
            ] {
                assert!(out.contains(&expected), "missing {expected} in {out}");
            }
        }
    }

    #[test]
    fn truncated_names_fit_and_cannot_emit_escapes() {
        assert_eq!(DisplayTrunc("abc", 3).to_string(), "abc");
        assert_eq!(DisplayTrunc("abcd", 3).to_string(), "ab…");
        assert_eq!(DisplayTrunc("ééééé", 3).to_string(), "éé…");
        assert_eq!(DisplayTrunc("abcd", 0).to_string(), "");
        assert_eq!(DisplayTrunc("a\x1b[2J\u{9b}", 9).to_string(), "a?[2J?");
        assert_eq!(format!("{:<5}|", DisplayTrunc("ab", 3)), "ab   |");
    }

    #[test]
    fn wide_names_keep_the_columns_aligned() {
        const NAME: &str = "\u{5fae}\u{4fe1}\u{6d4b}";
        assert_eq!(format!("{:<8}|", DisplayTrunc(NAME, 6)), format!("{NAME}  |"));
        assert_eq!(DisplayTrunc(NAME, 5).to_string(), "\u{5fae}\u{4fe1}\u{2026}");
        assert_eq!(format!("{:<4}|", DisplayTrunc(NAME, 4)), "\u{5fae}\u{2026} |");

        for name in ["a.exe", NAME, &NAME.repeat(9)] {
            let mut label = String::new();
            write_proc_label(&mut label, name, true, true, false);
            assert_eq!(label.chars().map(char_width).sum::<usize>(), 32, "{label}");
        }
    }

    #[test]
    fn a_reader_that_leaves_early_is_no_error() {
        struct Failing(ErrorKind);
        impl IoWrite for Failing {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(self.0.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(write_output(Failing(ErrorKind::BrokenPipe), "x").is_ok());
        assert!(write_output(Failing(ErrorKind::StorageFull), "x").is_err());
    }

    #[test]
    fn signed_bytes_handle_extremes() {
        assert_eq!(DisplayBytesSigned(0).to_string(), "0 B");
        assert_eq!(DisplayBytesSigned(-2048).to_string(), "-2.0 KiB");
        assert_eq!(DisplayBytesSigned(i64::MIN).to_string(), "-8388608.00 TiB");
    }
}
