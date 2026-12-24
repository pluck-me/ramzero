//! Finds the apps that nobody uses, so that only their memory is trimmed.

use crate::config::CleanConfig;
use crate::engine::{CleanReport, CleanStepResult, MemoryRegion};
use crate::error::Result;
use crate::format::{fmt_local_timestamp, format_bytes};
use crate::winapi::memory::query_memory_snapshot;
use crate::winapi::privileges::enable_all_memory_privileges;
use crate::winapi::processes::{
    is_listed, trim_processes, AppTree, ProcessMemoryInfo, ProcessTrimItem, TrimOptions,
};
use std::time::{Duration, Instant};

/// A process is in use if it needs this many processor cycles, bytes or wakeups a second.
///
/// The cycles are 0.3 % of a core with 3 GHz. In 14 minutes on a PC with 430 processes, the ones
/// that waited for the user stayed below 0.25 %, and the same ones are idle with any limit from 0.3
/// to 1 %. The processor alone misses a download (0.03 %, but 150 KiB) and a simple audio player
/// (0.2 %, but 100 wakeups to fill its buffer).
const ACTIVE_CYCLES: f64 = 1e7;
const ACTIVE_BYTES: f64 = 10.0 * 1024.0;
const ACTIVE_WAKEUPS: f64 = 50.0;

/// One process, as of the last list.
#[derive(Debug)]
struct Tracked {
    created: i64,
    cycles: u64,
    io_bytes: u64,
    context_switches: u64,
    active_at: Instant,
    /// Handed out for trimming since `active_at`.
    trimmed: bool,
}

/// Decides which processes nobody uses, for the daemon and the tray app.
#[derive(Debug)]
pub struct IdleTracker {
    after: Duration,
    every: Duration,
    next_list: Option<Instant>,
    last_list: Option<Instant>,
    /// In the order of the last list, as in `tree`.
    processes: Vec<Tracked>,
    tree: AppTree,
}

impl IdleTracker {
    /// `after` is how long nobody must have used a process. `poll` is the time between two calls
    /// of [`Self::due`].
    pub fn new(after: Duration, poll: Duration) -> Self {
        // Processor time is counted in clock ticks of 16 ms, so a shorter interval says little.
        let every = (after / 10).clamp(Duration::from_secs(10), Duration::from_secs(60));
        Self {
            after,
            every: every.max(poll),
            next_list: None,
            last_list: None,
            processes: Vec::new(),
            tree: AppTree::default(),
        }
    }

    /// Whether it is time to list the processes for [`Self::update`]. The next time comes a full
    /// interval later, also if there is no memory for the list now.
    pub fn due(&mut self, now: Instant) -> bool {
        let due = self.next_list.is_none_or(|next| now >= next);
        if due {
            self.next_list = Some(now + self.every);
        }
        due
    }

    /// The app of process `pid` is in the foreground. Call it on every poll, or a short visit
    /// between two lists goes unnoticed. What belongs to the app is known from the last list.
    pub fn see_foreground(&mut self, pid: u32, now: Instant) {
        let in_use = self.tree.parts_of(&[Some(pid)]);
        for (process, _) in self.processes.iter_mut().zip(in_use).filter(|(_, in_use)| *in_use) {
            process.active_at = now;
            process.trimmed = false;
        }
    }

    /// Compare a new list of all processes with the last one. Returns the ids of those that nobody
    /// used for the whole time, each only once until it is used again.
    pub fn update(
        &mut self,
        now: Instant,
        list: &[ProcessMemoryInfo],
        rules: &CleanConfig,
    ) -> Vec<u32> {
        let elapsed = self.last_list.map_or(Duration::ZERO, |last| now.saturating_duration_since(last));
        self.last_list = Some(now);
        // The PC slept, or `pause_when_running` held the lists back. Start over, or everything
        // would be trimmed just when the user comes back.
        if elapsed > self.every * 3 {
            self.tree = AppTree::default();
        }

        // A counter can also go down: the wakeups of a thread are gone when it ends.
        let below = |count: u64, before: u64, limit_per_sec: f64| {
            (count.saturating_sub(before) as f64) < limit_per_sec * elapsed.as_secs_f64()
        };
        let tree = AppTree::new(list);
        let foreground = list.iter().find(|p| p.is_foreground && rules.protect_foreground);
        let in_use = tree.parts_of(&[foreground.map(|p| p.pid)]);
        let min_ws_bytes = rules.trim_min_mb.saturating_mul(1024 * 1024);
        let own_pid = std::process::id();
        let mut idle = Vec::new();
        let mut processes = Vec::with_capacity(list.len());
        for (p, in_use) in list.iter().zip(in_use) {
            let quiet = self
                .tree
                .position(p.pid)
                .map(|at| &self.processes[at])
                .filter(|t| {
                    t.created == p.created
                        && !in_use
                        && below(p.cycles, t.cycles, ACTIVE_CYCLES)
                        && below(p.io_bytes, t.io_bytes, ACTIVE_BYTES)
                        && below(p.context_switches, t.context_switches, ACTIVE_WAKEUPS)
                });
            let mut tracked = Tracked {
                created: p.created,
                cycles: p.cycles,
                io_bytes: p.io_bytes,
                context_switches: p.context_switches,
                active_at: quiet.map_or(now, |t| t.active_at),
                trimmed: quiet.is_some_and(|t| t.trimmed),
            };
            if !tracked.trimmed
                && now.saturating_duration_since(tracked.active_at) >= self.after
                && p.working_set_bytes >= min_ws_bytes
                && p.pid != own_pid
                // Parts of Windows such as "Memory Compression" keep pages of all apps.
                && p.name.contains('.')
                && !is_listed(&rules.excluded_processes, &p.name)
            {
                tracked.trimmed = true;
                idle.push(p.pid);
            }
            processes.push(tracked);
        }
        self.processes = processes;
        self.tree = tree;
        idle
    }
}

/// Trim the processes that [`IdleTracker::update`] returned. The `source` of the report names the
/// apps, such as "2 idle apps (a.exe, b.exe)". `None` if Windows refused all of them.
///
/// The report counts what left the working sets. Free RAM grows some seconds later, when Windows
/// has written the changed pages to disk.
pub fn trim_idle(pids: Vec<u32>, hard_trim: bool) -> Result<Option<CleanReport>> {
    let start = Instant::now();
    let before = query_memory_snapshot()?;
    let trim = trim_processes(&TrimOptions::only(pids, hard_trim))?;
    if trim.trimmed_count == 0 {
        return Ok(None);
    }
    let after = query_memory_snapshot()?;
    let duration_ms = start.elapsed().as_millis() as u64;
    let freed = trim.total_reclaimed_bytes;
    let step = CleanStepResult {
        pass: 1,
        region: MemoryRegion::SmartWorkingSet,
        region_name: MemoryRegion::SmartWorkingSet.display_name().to_string(),
        freeze_risk: false,
        succeeded: true,
        skipped: false,
        duration_ms,
        before_used_bytes: before.physical.used_bytes,
        after_used_bytes: after.physical.used_bytes,
        delta_reclaimed_bytes: i64::try_from(freed).unwrap_or(i64::MAX),
        detail: format!(
            "Trimmed {} idle proc(s), freed {} WS ({} denied)",
            trim.trimmed_count,
            format_bytes(freed),
            trim.failed_count
        ),
    };
    Ok(Some(CleanReport {
        timestamp: fmt_local_timestamp(),
        source: describe(&trim.items),
        preset: "idle-trim".to_string(),
        dry_run: false,
        passes: 1,
        privileges: enable_all_memory_privileges(),
        before,
        after,
        physical_reclaimed_bytes: freed,
        standby_reclaimed_bytes: None,
        total_duration_ms: duration_ms,
        steps: vec![step],
        warnings: Vec::new(),
    }))
}

/// The trimmed apps, the ones that gave back the most first.
fn describe(items: &[ProcessTrimItem]) -> String {
    const SHOWN: usize = 3;
    let mut names: Vec<&str> = Vec::new();
    for item in items.iter().filter(|item| item.succeeded) {
        if !names.iter().any(|name| name.eq_ignore_ascii_case(&item.name)) {
            names.push(&item.name);
        }
    }
    let mut out = format!("{} idle app{} (", names.len(), if names.len() == 1 { "" } else { "s" });
    let shown = names[..names.len().min(SHOWN)].join(", ");
    // A name must not reach the terminal as an escape sequence.
    out.extend(shown.chars().map(|c| if c.is_control() { '?' } else { c }));
    if names.len() > SHOWN {
        out.push_str(", ...");
    }
    out.push(')');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    /// A PC with made-up processes.
    struct Pc {
        start: Instant,
        list: Vec<ProcessMemoryInfo>,
        tracker: IdleTracker,
        rules: CleanConfig,
    }

    impl Pc {
        /// Real process ids are multiples of 4, so none of `apps` is the test itself.
        fn new(after_secs: u64, apps: &[(u32, &str)]) -> Self {
            let mut pc = Self {
                start: Instant::now(),
                list: Vec::new(),
                tracker: IdleTracker::new(Duration::from_secs(after_secs), Duration::from_secs(2)),
                rules: CleanConfig::default(),
            };
            apps.iter().for_each(|&(pid, name)| pc.run(pid, name));
            pc
        }

        fn run(&mut self, pid: u32, name: &str) {
            self.list.push(ProcessMemoryInfo {
                pid,
                name: name.into(),
                created: i64::from(pid) * 1000,
                working_set_bytes: 200 * MIB,
                ..Default::default()
            });
        }

        fn app(&mut self, pid: u32) -> &mut ProcessMemoryInfo {
            self.list.iter_mut().find(|p| p.pid == pid).unwrap()
        }

        fn work(&mut self, pid: u32, million_cycles: u64) {
            self.app(pid).cycles += million_cycles * 1_000_000;
        }

        fn foreground(&mut self, pid: u32) {
            self.list.iter_mut().for_each(|p| p.is_foreground = p.pid == pid);
        }

        /// List the processes each minute from `from` to `to`, after `step` changed the PC. Returns
        /// the minutes and ids of the processes to trim.
        fn minutes(&mut self, from: u64, to: u64, mut step: impl FnMut(&mut Self, u64)) -> Vec<(u64, u32)> {
            let mut out = Vec::new();
            for minute in from..=to {
                step(self, minute);
                let now = self.start + Duration::from_secs(60 * minute);
                assert!(self.tracker.due(now));
                let idle = self.tracker.update(now, &self.list, &self.rules);
                out.extend(idle.into_iter().map(|pid| (minute, pid)));
            }
            out
        }
    }

    #[test]
    fn an_idle_process_is_trimmed_once_until_it_is_used_again() {
        let mut pc = Pc::new(600, &[(11, "editor.exe"), (13, "game.exe")]);
        // The game works all the time. The editor is used in minute 25.
        let trimmed = pc.minutes(0, 60, |pc, minute| {
            pc.work(13, 60_000);
            if minute == 25 {
                pc.work(11, 4_000);
            }
        });
        assert_eq!(trimmed, [(10, 11), (35, 11)]);
    }

    #[test]
    fn little_but_steady_work_is_not_idle() {
        let apps = [(11, "converter.exe"), (13, "download.exe"), (15, "player.exe"), (17, "chat.exe")];
        let mut pc = Pc::new(600, &apps);
        let trimmed = pc.minutes(0, 30, |pc, _| {
            // 12 million cycles, 150 KiB, and 100 wakeups a second.
            pc.work(11, 60 * 12);
            pc.app(13).io_bytes += 60 * 150 * 1024;
            pc.app(15).context_switches += 60 * 100;
            // An app that only looks for messages now and then.
            pc.work(17, 60 * 6);
            pc.app(17).io_bytes += 60 * 1024;
            pc.app(17).context_switches += 60 * 30;
        });
        assert_eq!(trimmed, [(10, 17)]);
    }

    #[test]
    fn the_app_in_the_foreground_keeps_all_its_processes() {
        let apps = [(11, "Browser.exe"), (13, "browser.exe"), (15, "notes.exe"), (17, "mail.exe")];
        let mut pc = Pc::new(600, &apps);
        let trimmed = pc.minutes(0, 40, |pc, minute| {
            pc.foreground(if minute < 20 { 11 } else { 15 });
            if minute == 25 {
                // A look at the mail between two lists.
                let now = pc.start + Duration::from_secs(60 * minute - 30);
                pc.tracker.see_foreground(17, now);
            }
        });
        // The browser was last seen in minute 19, the notes are still open.
        assert_eq!(trimmed, [(10, 15), (10, 17), (29, 11), (29, 13), (35, 17)]);

        let mut pc = Pc::new(600, &apps);
        pc.rules.protect_foreground = false;
        let trimmed = pc.minutes(0, 40, |pc, _| pc.foreground(11));
        assert_eq!(trimmed, [(10, 11), (10, 13), (10, 15), (10, 17)]);
    }

    #[test]
    fn helpers_with_another_name_are_used_with_their_app() {
        let mut pc = Pc::new(600, &[(11, "mail.exe"), (13, "chat.exe"), (15, "webview.exe")]);
        pc.run(17, "webview.exe");
        pc.app(15).parent_pid = 11;
        pc.app(17).parent_pid = 13;
        let trimmed = pc.minutes(0, 40, |pc, minute| {
            pc.foreground(if minute < 20 { 11 } else { 0 });
            if minute == 25 {
                // A look at the chat between two lists.
                let now = pc.start + Duration::from_secs(60 * minute - 30);
                pc.tracker.see_foreground(13, now);
            }
        });
        // The mail was last seen in minute 19.
        assert_eq!(trimmed, [(10, 13), (10, 17), (29, 11), (29, 15), (35, 13), (35, 17)]);
    }

    #[test]
    fn a_reused_id_is_a_new_process_and_ended_ones_are_forgotten() {
        let mut pc = Pc::new(600, &[(11, "old.exe"), (13, "stays.exe")]);
        let trimmed = pc.minutes(0, 30, |pc, minute| {
            if minute == 5 {
                *pc.app(11) = ProcessMemoryInfo {
                    created: 77,
                    name: "new.exe".into(),
                    ..pc.app(11).clone()
                };
            }
        });
        assert_eq!(trimmed, [(10, 13), (15, 11)]);
        pc.list.pop();
        pc.minutes(31, 31, |_, _| {});
        assert_eq!(pc.tracker.processes.len(), 1);
    }

    #[test]
    fn rules_and_parts_of_windows_are_left_alone() {
        let apps = [(11, "game.exe"), (13, "small.exe"), (15, "Memory Compression"), (17, "app.exe")];
        let mut pc = Pc::new(600, &apps);
        pc.rules.excluded_processes = vec!["GAME".into()];
        pc.app(13).working_set_bytes = 31 * MIB;
        assert_eq!(pc.minutes(0, 30, |_, _| {}), [(10, 17)]);
    }

    #[test]
    fn time_without_lists_does_not_count_as_idle() {
        let mut pc = Pc::new(600, &[(11, "app.exe")]);
        assert_eq!(pc.minutes(0, 5, |_, _| {}), []);
        // The PC slept for the night, or `pause_when_running` held everything back.
        assert_eq!(pc.minutes(500, 520, |_, _| {}), [(510, 11)]);
    }

    #[test]
    fn lists_are_as_rare_as_the_duration_allows() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        for (after, poll, every) in
            [(600, 2, 60), (3600, 2, 60), (300, 2, 30), (60, 2, 10), (5, 2, 10), (600, 90, 90)]
        {
            let mut tracker = IdleTracker::new(Duration::from_secs(after), Duration::from_secs(poll));
            // Nothing calls `update` here, as if Windows had no memory for the list.
            let due: Vec<u64> = (0..=2 * every).filter(|&t| tracker.due(at(t))).collect();
            assert_eq!(due, [0, every, 2 * every], "{after}");
        }
    }

    #[test]
    fn the_text_names_each_app_once() {
        let item = |name: &str, succeeded| ProcessTrimItem {
            pid: 8,
            name: name.into(),
            before_ws_bytes: 0,
            after_ws_bytes: 0,
            reclaimed_bytes: 0,
            succeeded,
            is_suspended: false,
            skipped_reason: None,
        };
        let text = |names: &[&str]| describe(&names.iter().map(|n| item(n, *n != "denied.exe")).collect::<Vec<_>>());
        assert_eq!(text(&["a.exe", "denied.exe", "A.EXE"]), "1 idle app (a.exe)");
        assert_eq!(text(&["a.exe", "b\x1b[2J.exe", "c.exe"]), "3 idle apps (a.exe, b?[2J.exe, c.exe)");
        assert_eq!(text(&["d.exe", "a.exe", "b.exe", "c.exe"]), "4 idle apps (d.exe, a.exe, b.exe, ...)");
    }
}
