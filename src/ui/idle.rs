//! Trims the apps that nobody uses while the tray app runs, as `ramzero daemon --trim-idle` does.

use super::prefs::Prefs;
use crate::config::{AppConfig, CleanConfig};
use crate::engine::idle::{trim_idle, IdleTracker};
use crate::format::format_bytes;
use crate::history::HistoryStore;
use crate::winapi::processes::{find_running_matching_with, ProcessMemoryInfo, ProcessScanner};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Used by the ticks of the window and by the worker thread.
struct Shared {
    tracker: IdleTracker,
    /// Text for the status line, until the next tick takes it.
    result: Option<String>,
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The settings that a round follows, as they are when it starts.
pub struct Rules {
    clean: CleanConfig,
    pause_when_running: Vec<String>,
    hard_trim: bool,
    /// Entries that the history keeps, if the result goes there.
    history: Option<usize>,
}

impl Rules {
    pub fn new(prefs: &Prefs, cfg: &AppConfig) -> Self {
        Self {
            clean: CleanConfig {
                protect_foreground: prefs.protect_foreground,
                ..cfg.clean.clone()
            },
            pause_when_running: cfg.daemon.pause_when_running.clone(),
            hard_trim: prefs.hard_trim || prefs.preset.is_some_and(|p| p.default_hard_trim()),
            history: prefs.log_results.then_some(cfg.general.max_history_entries),
        }
    }
}

pub struct IdleTrim {
    pub minutes: u32,
    shared: Arc<Mutex<Shared>>,
    worker: Option<JoinHandle<()>>,
}

impl IdleTrim {
    /// `minutes` is how long nobody must have used an app, and `tick` the time between two calls
    /// of [`Self::tick`].
    pub fn new(minutes: u32, tick: Duration) -> Self {
        let after = Duration::from_secs(u64::from(minutes) * 60);
        Self {
            minutes,
            shared: Arc::new(Mutex::new(Shared {
                tracker: IdleTracker::new(after, tick),
                result: None,
            })),
            worker: None,
        }
    }

    /// Start a round on a worker thread if it is time for one, because to list the processes can
    /// take longer than a frame. Returns the result of the last one.
    pub fn tick(
        &mut self,
        now: Instant,
        foreground: Option<u32>,
        busy: bool,
        rules: impl FnOnce() -> Rules,
    ) -> Option<String> {
        let mut shared = lock(&self.shared);
        if let Some(pid) = foreground {
            shared.tracker.see_foreground(pid, now);
        }
        let running = self.worker.as_ref().is_some_and(|worker| !worker.is_finished());
        if !busy && !running && shared.tracker.due(now) {
            let (shared, rules) = (Arc::clone(&self.shared), rules());
            self.worker = super::spawn(Box::new(move || run(&shared, &rules))).ok();
        }
        shared.result.take()
    }
}

/// All processes, or `None` while a program from `pause_when_running` runs.
fn list(rules: &Rules) -> Option<Vec<ProcessMemoryInfo>> {
    let mut scanner = ProcessScanner::for_rare_scans();
    let paused = !find_running_matching_with(&mut scanner, &rules.pause_when_running).is_empty();
    if paused {
        return None;
    }
    scanner.scan().ok()
}

fn run(shared: &Mutex<Shared>, rules: &Rules) {
    let now = Instant::now();
    let Some(list) = list(rules) else {
        return;
    };
    let pids = lock(shared).tracker.update(now, &list, &rules.clean);
    drop(list);
    if pids.is_empty() {
        return;
    }
    let Ok(Some(mut report)) = trim_idle(pids, rules.hard_trim) else {
        return;
    };
    let text = result_text(report.physical_reclaimed_bytes, &report.source);
    report.source = format!("gui (auto: {})", report.source);
    // As for a cleanup, the app does not end in the middle of a write.
    let handoff = super::handoff();
    if handoff.window == 0 {
        return;
    }
    if let Some(max_entries) = rules.history {
        let _ = HistoryStore::open(max_entries).append(&report);
    }
    drop(handoff);
    lock(shared).result = Some(text);
}

/// `apps` looks like "2 idle apps (a.exe, b.exe)". The names are too long for the status line.
pub fn result_text(released: u64, apps: &str) -> String {
    let count = apps.split(" (").next().unwrap_or(apps);
    format!("Released {} from {count}", format_bytes(released))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::CleanPreset;

    #[test]
    fn a_round_waits_for_a_cleanup_and_the_foreground_always_counts() {
        let cfg = AppConfig::default();
        let rules = || Rules::new(&Prefs::defaults(&cfg), &cfg);
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut idle = IdleTrim::new(5, Duration::from_secs(1));
        assert!(idle.tick(at(0), None, true, rules).is_none() && idle.worker.is_none());
        idle.tick(at(1), None, false, rules);
        // It only lists the processes, because nothing is idle for five minutes yet.
        idle.worker.take().unwrap().join().unwrap();
        idle.tick(at(2), None, false, rules);
        assert!(idle.worker.is_none(), "the next round is not due");
        let (end, ended) = std::sync::mpsc::channel::<()>();
        let slow = std::thread::spawn(move || ended.recv().unwrap_or_default());
        let id = slow.thread().id();
        idle.worker = Some(slow);
        idle.tick(at(100), None, false, rules);
        assert_eq!(idle.worker.unwrap().thread().id(), id, "the last round still runs");
        drop(end);

        // Real process ids are multiples of 4, so these are not on this PC.
        let list = [(11, "mail.exe"), (13, "notes.exe")].map(|(pid, name)| ProcessMemoryInfo {
            pid,
            name: name.into(),
            working_set_bytes: 200 << 20,
            ..Default::default()
        });
        let mut idle = IdleTrim::new(5, Duration::from_secs(1));
        let mut trimmed = Vec::new();
        for secs in (0..=300).step_by(30) {
            let mut shared = lock(&idle.shared);
            trimmed.extend(shared.tracker.update(at(secs), &list, &cfg.clean));
            drop(shared);
            if secs == 150 {
                // A short visit to the mail, while a cleanup runs.
                idle.tick(at(secs + 10), Some(11), true, rules);
            }
        }
        assert_eq!(trimmed, [13]);
    }

    #[test]
    fn a_program_from_the_pause_list_holds_a_round_back() {
        let mut cfg = AppConfig::default();
        assert!(!list(&Rules::new(&Prefs::defaults(&cfg), &cfg)).unwrap().is_empty());
        // The only program that surely runs here is this test.
        let exe = std::env::current_exe().unwrap();
        cfg.daemon.pause_when_running = vec![exe.file_name().unwrap().to_string_lossy().into()];
        assert!(list(&Rules::new(&Prefs::defaults(&cfg), &cfg)).is_none());
    }

    #[test]
    fn the_choices_in_the_app_win_over_the_config() {
        let toml = "[general]\nmax_history_entries = 7\n[clean]\ntrim_min_mb = 9\n\
                    excluded_processes = [\"game.exe\"]\n";
        let cfg = AppConfig::from_toml(toml).unwrap();
        let mut prefs = Prefs::defaults(&cfg);
        let rules = Rules::new(&prefs, &cfg);
        assert_eq!((rules.clean.trim_min_mb, rules.history), (9, Some(7)));
        assert_eq!(rules.clean.excluded_processes, ["game.exe"]);
        assert!(rules.clean.protect_foreground && !rules.hard_trim);

        prefs.protect_foreground = false;
        prefs.log_results = false;
        prefs.select_preset(CleanPreset::Max);
        let rules = Rules::new(&prefs, &cfg);
        assert!(!rules.clean.protect_foreground && rules.hard_trim && rules.history.is_none());
        prefs.select_preset(CleanPreset::Safe);
        prefs.hard_trim = true;
        assert!(Rules::new(&prefs, &cfg).hard_trim);
    }
}
