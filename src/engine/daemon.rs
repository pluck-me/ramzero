//! Self-trimming autonomous memory watchdog daemon.
//! Reuses a single `ProcessScanner` and calls `winapi::self_trim_footprint()` after startup
//! and every tick/cleanup so `ramzero` stays under 1 MiB resident working set.

use crate::config::{AppConfig, CleanConfig, DaemonConfig};
use crate::engine::idle::{trim_idle, IdleTracker};
use crate::engine::{execute_clean, CleanPreset, CleanReport, CleanRequest, MemoryRegion};
use crate::error::Result;
use crate::history::HistoryStore;
use crate::winapi::memory::{query_memory_snapshot, MemorySnapshot};
use crate::winapi::nt_ext::EcoLedger;
use crate::winapi::privileges::enable_all_memory_privileges;
use crate::winapi::processes::{
    find_running_matching_with, get_foreground_pid, ProcessScanner,
};
use crate::winapi::stop_event::StopEvent;
use crate::winapi::{get_self_memory_bytes, self_trim_footprint};
use std::time::{Duration, Instant};

// Events are moved once into the callback, never stored in bulk; boxing would only add allocations.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum DaemonEvent {
    Started {
        is_elevated: bool,
        ram_threshold: Option<f64>,
        standby_threshold_mb: Option<u64>,
        modified_threshold_mb: Option<u64>,
        interval_secs: Option<u64>,
        trim_idle_secs: Option<u64>,
        cooldown_secs: u64,
        auto_escalate: bool,
        /// The standby or modified trigger is set, but Windows allows it only to administrators.
        lists_need_admin: bool,
        /// The daemon was running already and goes on with a changed config.
        config_changed: bool,
        self_ws_bytes: u64,
    },
    PausedByProcess {
        processes: Vec<String>,
    },
    Triggered {
        reason: String,
        report: CleanReport,
        self_ws_bytes: u64,
    },
    Tick {
        snapshot: MemorySnapshot,
        self_ws_bytes: u64,
    },
    Error(String),
    Stopped,
}

/// Longest wait between cleanups that don't help, unless the configured cooldown is longer.
const MAX_BACKOFF: Duration = Duration::from_secs(30 * 60);

/// Decides when the RAM threshold may start the next cleanup, for the daemon and the tray app.
///
/// If RAM is over the threshold again as soon as the cooldown ends, running apps need that memory.
/// Another cleanup would only make them read it back from disk, so the wait doubles each time. It
/// returns to the cooldown once RAM has stayed below the hysteresis band for that long, or when
/// RAM has grown by the hysteresis since the last cleanup started, or by half of what was free.
#[derive(Debug, Default)]
pub(crate) struct ThresholdGate {
    threshold: f64,
    /// Cleanups in a row without lasting relief.
    repeats: u32,
    /// RAM % that started the last one, and when that was.
    fired_percent: f64,
    fired: Option<Instant>,
    calm_since: Option<Instant>,
}

impl ThresholdGate {
    /// Take a reading and tell whether a cleanup is due. Call [`Self::fired`] if it is started.
    pub fn due(
        &mut self,
        now: Instant,
        ram_percent: f64,
        threshold: f64,
        hysteresis: f64,
        last_clean: Option<Instant>,
        cooldown: Duration,
    ) -> bool {
        if threshold != self.threshold {
            *self = Self {
                threshold,
                ..Self::default()
            };
        }
        let relieved = if ram_percent < (threshold - hysteresis).max(0.0) {
            let calm_since = *self.calm_since.get_or_insert(now);
            now.saturating_duration_since(calm_since) >= self.wait(cooldown)
        } else {
            self.calm_since = None;
            // At 96 % there are no 5 points left to grow.
            let growth = hysteresis.min((100.0 - self.fired_percent) / 2.0);
            ram_percent >= self.fired_percent + growth
        };
        if relieved {
            self.repeats = 0;
        }
        let passed = |since: Option<Instant>, wait| {
            since.is_none_or(|t| now.saturating_duration_since(t) >= wait)
        };
        // Other cleanups only start the cooldown. If they restarted the longer wait too, a busy
        // standby guard would hold this trigger back forever.
        ram_percent >= threshold
            && passed(last_clean, cooldown)
            && passed(self.fired, self.wait(cooldown))
    }

    pub fn fired(&mut self, now: Instant, ram_percent: f64) {
        self.repeats = self.repeats.saturating_add(1);
        self.fired_percent = ram_percent;
        self.fired = Some(now);
    }

    fn wait(&self, cooldown: Duration) -> Duration {
        // The first repeat comes after the plain cooldown.
        let doublings = self.repeats.saturating_sub(1).min(20);
        let wait = cooldown.max(Duration::from_secs(1)).saturating_mul(1 << doublings);
        if doublings == 0 {
            cooldown
        } else {
            wait.min(MAX_BACKOFF).max(cooldown)
        }
    }
}

/// Autonomous memory watchdog daemon with threshold hysteresis, standby-bloat and
/// modified-list backlog triggers, critical-RAM auto-escalation, interval scheduling, trimming of
/// idle apps, cooldown protection, process-aware pausing, and continuous self-trimming. Runs until
/// `stop` is set.
///
/// `reload` is asked on every poll and returns the new config once the file has changed.
pub fn run_daemon<F: FnMut(DaemonEvent)>(
    mut config: AppConfig,
    stop: &StopEvent,
    mut reload: impl FnMut() -> Option<Result<AppConfig>>,
    mut on_event: F,
) -> Result<()> {
    let privs = enable_all_memory_privileges();
    let can_purge = privs.has_memory_list_priv();
    let mut limits = Limits::new(&config.daemon, can_purge);
    let mut history = open_history(&config);

    // Single reusable process scanner across the lifetime of the daemon.
    let mut scanner = ProcessScanner::new();
    let mut eco = EcoLedger::default();

    // Immediately shed startup working-set pages so resident footprint starts < 1 MiB.
    self_trim_footprint();
    let (startup_ws, _) = get_self_memory_bytes();

    on_event(limits.started(&config.daemon, privs.is_elevated, false, startup_ws));

    let mut last_clean: Option<Instant> = None;
    let mut last_interval_clean = Instant::now();
    let mut threshold_gate = ThresholdGate::default();
    let mut last_pause_notified = false;

    const MIB: u64 = 1024 * 1024;
    const CRITICAL_RAM_PERCENT: f64 = 92.0;
    const STANDBY_GUARD_REGIONS: &[MemoryRegion] =
        &[MemoryRegion::StandbyPriority0, MemoryRegion::StandbyList];
    const MODIFIED_DRAIN_REGIONS: &[MemoryRegion] =
        &[MemoryRegion::ModifiedList, MemoryRegion::StandbyList];

    let mut idle = limits.idle_tracker();

    while !stop.is_set() {
        match reload() {
            Some(Ok(new)) => {
                let before = std::mem::replace(&mut limits, Limits::new(&new.daemon, can_purge));
                config = new;
                history = open_history(&config);
                if (before.trim_idle_secs, before.poll) != (limits.trim_idle_secs, limits.poll) {
                    idle = limits.idle_tracker();
                }
                let (ws, _) = get_self_memory_bytes();
                on_event(limits.started(&config.daemon, privs.is_elevated, true, ws));
            }
            Some(Err(e)) => {
                on_event(DaemonEvent::Error(format!("The config was changed, but the old one stays in use: {e}")));
            }
            None => {}
        }
        let dcfg = &config.daemon;
        let Limits {
            ram_threshold,
            standby_threshold,
            modified_threshold,
            interval: interval_cfg,
            cooldown: cooldown_dur,
            poll,
            ..
        } = limits;
        let modified_drain_ms = dcfg.adaptive_drain_ms.max(500);
        let snap = match query_memory_snapshot() {
            Ok(s) => s,
            Err(e) => {
                on_event(DaemonEvent::Error(e.to_string()));
                self_trim_footprint();
                wait_for_next_poll(poll, stop, &mut eco);
                continue;
            }
        };

        // Extract scalar metrics before moving `snap` into `DaemonEvent::Tick` (avoids cloning `MemorySnapshot`).
        let phys_percent = snap.physical.percent;
        let (standby_bytes, modified_bytes) = match snap.page_lists {
            Some(ref pl) => (Some(pl.standby_total_bytes), Some(pl.modified_bytes)),
            None => (None, None),
        };

        let (tick_ws, _) = get_self_memory_bytes();
        on_event(DaemonEvent::Tick {
            snapshot: snap,
            self_ws_bytes: tick_ws,
        });

        // Every reading counts for the hysteresis, also while paused.
        let threshold_due = ram_threshold.filter(|&th| {
            threshold_gate.due(
                Instant::now(),
                phys_percent,
                th,
                dcfg.hysteresis_percent,
                last_clean,
                cooldown_dur,
            )
        });

        // Check pause-when-running process list (e.g., games, DAWs, OBS) using the reusable scanner.
        // Keep `scanner`'s internal buffer warm across polls to avoid alloc/free churn; `self_trim_footprint()`
        // still evicts its physical pages from WS before sleeping.
        if !dcfg.pause_when_running.is_empty() {
            let matching = find_running_matching_with(&mut scanner, &dcfg.pause_when_running);
            if !matching.is_empty() {
                if !last_pause_notified {
                    on_event(DaemonEvent::PausedByProcess {
                        processes: matching,
                    });
                    last_pause_notified = true;
                }
                self_trim_footprint();
                wait_for_next_poll(poll, stop, &mut eco);
                continue;
            }
            last_pause_notified = false;
        }

        let now = if last_clean.is_some() || interval_cfg.is_some() {
            Some(Instant::now())
        } else {
            None
        };
        let cooldown_ok = match (last_clean, now) {
            (Some(t), Some(now)) => now.saturating_duration_since(t) >= cooldown_dur,
            _ => true,
        };

        let mut trigger_reason: Option<String> = None;
        let mut custom_trigger: Option<(&'static str, &'static [MemoryRegion], u64)> = None;

        // 1. RAM % threshold trigger (respects cooldown and hysteresis)
        if let Some(th) = threshold_due {
            trigger_reason = Some(format!(
                "Physical RAM {:.1}% >= threshold {:.1}%",
                phys_percent, th
            ));
            threshold_gate.fired(Instant::now(), phys_percent);
        }

        // 2. Standby list bloat trigger (fixes Windows standby-list stutter)
        if trigger_reason.is_none() && cooldown_ok {
            if let (Some((sb_mb, sb_bytes)), Some(cur_standby)) = (standby_threshold, standby_bytes)
            {
                if cur_standby >= sb_bytes {
                    trigger_reason = Some(format!(
                        "Standby List {} MiB >= threshold {} MiB",
                        cur_standby / MIB,
                        sb_mb
                    ));
                    custom_trigger = Some(("standby-guard", STANDBY_GUARD_REGIONS, 0));
                }
            }
        }

        // 3. Modified Page List backlog trigger (flushes dirty pages & drains into free RAM)
        if trigger_reason.is_none() && cooldown_ok {
            if let (Some((mod_mb, mod_bytes)), Some(cur_modified)) =
                (modified_threshold, modified_bytes)
            {
                if cur_modified >= mod_bytes {
                    trigger_reason = Some(format!(
                        "Modified List {} MiB >= threshold {} MiB",
                        cur_modified / MIB,
                        mod_mb
                    ));
                    custom_trigger =
                        Some(("modified-drain", MODIFIED_DRAIN_REGIONS, modified_drain_ms));
                }
            }
        }

        // 4. Periodic interval trigger
        let mut interval_due: Option<Duration> = None;
        if trigger_reason.is_none() {
            if let (Some((iv_secs, iv_dur)), Some(now)) = (interval_cfg, now) {
                if now.saturating_duration_since(last_interval_clean) >= iv_dur {
                    trigger_reason = Some(format!("Scheduled interval ({}s) elapsed", iv_secs));
                    interval_due = Some(iv_dur);
                }
            }
        }

        // A closing console leaves only seconds to exit, so don't start a cleanup after a stop.
        if stop.is_set() {
            break;
        }

        if let Some(mut reason) = trigger_reason {
            let is_critical_escalate = dcfg.auto_escalate && phys_percent >= CRITICAL_RAM_PERCENT;

            let (preset_label, regions, allow_freeze_regions, hard_trim, passes, adaptive_drain_ms) =
                if is_critical_escalate {
                    let escalated_preset =
                        if dcfg.allow_freeze_regions || dcfg.preset == CleanPreset::Ultra {
                            CleanPreset::Ultra
                        } else {
                            CleanPreset::Max
                        };

                    if custom_trigger.is_some() || escalated_preset != dcfg.preset {
                        reason.push_str(" [auto-escalated to ");
                        reason.push_str(escalated_preset.name());
                        reason.push(']');
                    }

                    let (regions, allow_freeze) = escalated_regions(
                        escalated_preset,
                        dcfg.allow_freeze_regions,
                        custom_trigger.map_or(&[], |(_, targeted, _)| targeted),
                    );
                    (
                        escalated_preset.name(),
                        regions,
                        allow_freeze,
                        config.clean.hard_trim || escalated_preset.default_hard_trim(),
                        config.clean.passes.max(escalated_preset.default_passes()),
                        dcfg.adaptive_drain_ms
                            .max(escalated_preset.default_adaptive_drain_ms()),
                    )
                } else if let Some((label, regions, drain_ms)) = custom_trigger {
                    (
                        label,
                        regions.to_vec(),
                        true,
                        config.clean.hard_trim || dcfg.preset.default_hard_trim(),
                        1,
                        drain_ms,
                    )
                } else {
                    let adaptive_drain_ms = if dcfg.adaptive_drain_ms == 0 {
                        0
                    } else {
                        dcfg.adaptive_drain_ms
                            .max(dcfg.preset.default_adaptive_drain_ms())
                    };
                    (
                        dcfg.preset.name(),
                        dcfg.preset.regions(),
                        dcfg.allow_freeze_regions,
                        config.clean.hard_trim || dcfg.preset.default_hard_trim(),
                        config.clean.passes.max(dcfg.preset.default_passes()),
                        adaptive_drain_ms,
                    )
                };

            let req = CleanRequest {
                source: build_daemon_source(&reason),
                preset_label: preset_label.to_string(),
                regions: config.clean.honor_exclusions(regions),
                dry_run: false,
                allow_freeze_regions,
                protect_foreground: config.clean.protect_foreground,
                last_app: None,
                excluded_processes: config.clean.excluded_processes.clone(),
                trim_min_mb: config.clean.trim_min_mb,
                hard_trim,
                passes,
                non_admin_fallback: true,
                adaptive_drain_ms,
            };

            let result = execute_clean(&req, Some(&mut eco));
            // Back off after a failure too, or a persistent error would retry on every poll.
            let done_at = Instant::now();
            last_clean = Some(done_at);
            last_interval_clean = match interval_due {
                Some(every) => advance_interval(last_interval_clean, every, done_at),
                None => done_at,
            };

            match result {
                Ok(report) => on_event(finish_clean(reason, report, history.as_ref())),
                Err(e) => {
                    on_event(DaemonEvent::Error(e.to_string()));
                }
            }
        } else if let Some((tracker, scanner)) = idle.as_mut() {
            // This does not touch the apps in use, so neither the cooldown nor the interval
            // starts over.
            let hard_trim = config.clean.hard_trim || dcfg.preset.default_hard_trim();
            match poll_idle_apps(tracker, scanner, &config.clean, hard_trim) {
                Ok(Some(mut report)) => {
                    let reason = std::mem::take(&mut report.source);
                    report.source = build_daemon_source(&reason);
                    on_event(finish_clean(reason, report, history.as_ref()));
                }
                Ok(None) => {}
                Err(e) => on_event(DaemonEvent::Error(e.to_string())),
            }
        }

        // Shed any pages faulted in during this poll tick before sleeping.
        self_trim_footprint();
        wait_for_next_poll(poll, stop, &mut eco);
    }

    on_event(DaemonEvent::Stopped);
    Ok(())
}

/// The triggers of a config, ready for the poll loop.
#[derive(Clone, Copy)]
struct Limits {
    ram_threshold: Option<f64>,
    /// In MiB and in bytes, like the next one.
    standby_threshold: Option<(u64, u64)>,
    modified_threshold: Option<(u64, u64)>,
    lists_need_admin: bool,
    interval: Option<(u64, Duration)>,
    trim_idle_secs: Option<u64>,
    cooldown: Duration,
    poll: Duration,
}

impl Limits {
    fn new(dcfg: &DaemonConfig, can_purge: bool) -> Self {
        // Zero (or a non-finite percentage) means "disabled", as in the GUI. Taken literally, a
        // zero threshold is always exceeded and would clean on every cooldown expiry.
        let list = |mb: Option<u64>| {
            mb.filter(|&mb| mb > 0).map(|mb| (mb, mb.saturating_mul(1024 * 1024)))
        };
        let (standby, modified) = (list(dcfg.standby_threshold_mb), list(dcfg.modified_threshold_mb));
        Self {
            ram_threshold: dcfg.ram_threshold_percent.filter(|th| th.is_finite() && *th > 0.0),
            // Without the right to purge these lists a cleanup falls back to trimming every app.
            // The lists stay over the threshold, or grow by the trimmed pages, so it would repeat
            // on each cooldown.
            standby_threshold: standby.filter(|_| can_purge),
            modified_threshold: modified.filter(|_| can_purge),
            lists_need_admin: !can_purge && standby.or(modified).is_some(),
            interval: dcfg.interval_secs.filter(|&iv| iv > 0).map(|iv| (iv, Duration::from_secs(iv))),
            trim_idle_secs: dcfg.trim_idle_secs.filter(|&secs| secs > 0),
            cooldown: Duration::from_secs(dcfg.cooldown_secs),
            poll: Duration::from_secs(dcfg.poll_interval_secs.max(1)),
        }
    }

    fn idle_tracker(&self) -> Option<(IdleTracker, ProcessScanner)> {
        let after = Duration::from_secs(self.trim_idle_secs?);
        Some((IdleTracker::new(after, self.poll), ProcessScanner::for_rare_scans()))
    }

    fn started(
        &self,
        dcfg: &DaemonConfig,
        is_elevated: bool,
        config_changed: bool,
        self_ws_bytes: u64,
    ) -> DaemonEvent {
        DaemonEvent::Started {
            is_elevated,
            ram_threshold: self.ram_threshold,
            standby_threshold_mb: self.standby_threshold.map(|(mb, _)| mb),
            modified_threshold_mb: self.modified_threshold.map(|(mb, _)| mb),
            interval_secs: self.interval.map(|(secs, _)| secs),
            trim_idle_secs: self.trim_idle_secs,
            cooldown_secs: dcfg.cooldown_secs,
            auto_escalate: dcfg.auto_escalate,
            lists_need_admin: self.lists_need_admin,
            config_changed,
            self_ws_bytes,
        }
    }
}

fn open_history(config: &AppConfig) -> Option<HistoryStore> {
    let general = &config.general;
    general.log_history.then(|| HistoryStore::open(general.max_history_entries))
}

/// Save a finished cleanup in the history and turn it into an event.
fn finish_clean(reason: String, report: CleanReport, history: Option<&HistoryStore>) -> DaemonEvent {
    if let Some(store) = history {
        let _ = store.append(&report);
    }
    self_trim_footprint();
    let (self_ws_bytes, _) = get_self_memory_bytes();
    DaemonEvent::Triggered {
        reason,
        report,
        self_ws_bytes,
    }
}

/// Look for apps that nobody uses, if it is time for that, and trim them.
fn poll_idle_apps(
    tracker: &mut IdleTracker,
    scanner: &mut ProcessScanner,
    rules: &CleanConfig,
    hard_trim: bool,
) -> Result<Option<CleanReport>> {
    let now = Instant::now();
    if let Some(pid) = get_foreground_pid().filter(|_| rules.protect_foreground) {
        tracker.see_foreground(pid, now);
    }
    if !tracker.due(now) {
        return Ok(None);
    }
    let list = scanner.scan();
    scanner.shrink();
    match tracker.update(now, &list?, rules) {
        pids if pids.is_empty() => Ok(None),
        pids => trim_idle(pids, hard_trim),
    }
}

/// New interval anchor after a scheduled run that was due at `anchor + every` finished at `now`.
///
/// Stays on the fixed `anchor + n * every` grid so poll granularity and cleanup time don't
/// accumulate as drift. Missed slots are skipped, and a run ending in the second half of a slot
/// (long pause, sleep) restarts the grid so the next one is never less than `every / 2` away.
fn advance_interval(anchor: Instant, every: Duration, now: Instant) -> Instant {
    let elapsed = now.saturating_duration_since(anchor);
    if every.is_zero() || elapsed < every {
        return now;
    }
    let past_slot = elapsed.as_nanos() % every.as_nanos();
    match u64::try_from(past_slot) {
        Ok(nanos) if past_slot < every.as_nanos() / 2 => now - Duration::from_nanos(nanos),
        _ => now,
    }
}

/// Regions for a critical-RAM escalation, plus whether freeze-risk regions may run. The regions of
/// a targeted trigger (standby / modified guard) stay enabled even without the global freeze
/// opt-in; otherwise escalating would skip the very list that fired the trigger.
fn escalated_regions(
    preset: CleanPreset,
    allow_freeze: bool,
    targeted: &[MemoryRegion],
) -> (Vec<MemoryRegion>, bool) {
    let mut regions = preset.regions();
    if allow_freeze || targeted.is_empty() {
        return (regions, allow_freeze);
    }
    regions.retain(|r| !r.is_freeze_risk() || targeted.contains(r));
    (regions, true)
}

fn build_daemon_source(reason: &str) -> String {
    let mut source = String::with_capacity(reason.len() + 9);
    source.push_str("daemon (");
    source.push_str(reason);
    source.push(')');
    source
}

/// Wait for the next poll, or until the daemon has to stop. An app at Eco priority is restored as
/// soon as the user switches to it, however long the poll interval is.
fn wait_for_next_poll(total: Duration, stop: &StopEvent, eco: &mut EcoLedger) {
    const ECO_STEP: Duration = Duration::from_millis(200);
    let start = Instant::now();
    loop {
        eco.restore_foreground();
        let remaining = total.saturating_sub(start.elapsed());
        // Without an app to restore, one wait covers the whole interval.
        let step = if eco.is_empty() { remaining } else { remaining.min(ECO_STEP) };
        if remaining.is_zero() || stop.wait(step) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::MemError;
    use crate::winapi::stop_event::tests::private_event;

    /// Seconds at which an hour of polling every 2 s cleans. `ram` gets the time and the seconds
    /// since the last cleanup.
    fn cleanups(hysteresis: f64, ram: impl Fn(u64, Option<u64>) -> f64) -> Vec<u64> {
        cleanups_beside_a_guard(None, hysteresis, ram)
    }

    /// The same while the standby guard also cleans every `guard` seconds.
    fn cleanups_beside_a_guard(
        guard: Option<u64>,
        hysteresis: f64,
        ram: impl Fn(u64, Option<u64>) -> f64,
    ) -> Vec<u64> {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut gate = ThresholdGate::default();
        let mut runs: Vec<u64> = Vec::new();
        let mut last_clean = None;
        for t in (0..3600).step_by(2) {
            let percent = ram(t, runs.last().map(|l| t - l));
            let cooldown = Duration::from_secs(60);
            if gate.due(at(t), percent, 85.0, hysteresis, last_clean, cooldown) {
                gate.fired(at(t), percent);
                runs.push(t);
                last_clean = Some(at(t));
            } else if guard.is_some_and(|every| t % every == 0) {
                last_clean = Some(at(t));
            }
        }
        runs
    }

    #[test]
    fn cleanups_that_do_not_help_get_rarer() {
        let backed_off = [0, 60, 180, 420, 900, 1860];
        // Apps that need the memory: a cleanup changes nothing, or only for half a minute.
        assert_eq!(cleanups(5.0, |_, _| 90.0), backed_off);
        let rebound = |_, since: Option<u64>| if since.is_some_and(|s| s < 30) { 60.0 } else { 88.0 };
        assert_eq!(cleanups(5.0, rebound), backed_off);
        // No hysteresis keeps the plain cooldown.
        assert_eq!(cleanups(0.0, |_, _| 90.0).len(), 60);
    }

    #[test]
    fn cleanups_that_help_and_new_growth_are_not_delayed() {
        // Ten minutes of relief each time: every new rise is cleaned at once.
        let relief = |_, since: Option<u64>| if since.is_some_and(|s| s < 600) { 60.0 } else { 88.0 };
        assert_eq!(cleanups(5.0, relief), [0, 600, 1200, 1800, 2400, 3000]);
        // Backed off at 87 % until 1860 s, but RAM climbs to 95 % at 1000 s.
        let climb = |t, _| if t < 1000 { 87.0 } else { 95.0 };
        assert_eq!(cleanups(5.0, climb), [0, 60, 180, 420, 900, 1000, 1060, 1180, 1420, 1900, 2860]);
        // The same when RAM is nearly full and cannot grow by 5 points any more.
        let full = |t, _| if t < 1000 { 96.0 } else { 99.0 };
        assert_eq!(cleanups(5.0, full), cleanups(5.0, climb));
    }

    #[test]
    fn a_busy_standby_guard_does_not_hold_the_threshold_back() {
        let backed_off = [0, 60, 180, 420, 900, 1860];
        assert_eq!(cleanups_beside_a_guard(Some(60), 5.0, |_, _| 90.0), backed_off);
    }

    #[test]
    fn a_new_threshold_starts_over_and_long_cooldowns_stay() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let hour = Duration::from_secs(3600);
        let mut gate = ThresholdGate::default();
        for _ in 0..40 {
            gate.fired(at(0), 90.0);
        }
        assert!(!gate.due(at(1801), 80.0, 70.0, 5.0, Some(at(0)), hour));
        assert!(gate.due(at(3600), 80.0, 70.0, 5.0, Some(at(0)), hour));

        for _ in 0..40 {
            gate.fired(at(0), 80.0);
        }
        let minute = Duration::from_secs(60);
        assert!(!gate.due(at(1799), 80.0, 70.0, 5.0, Some(at(0)), minute));
        assert!(gate.due(at(1800), 80.0, 70.0, 5.0, Some(at(0)), minute));
        assert!(gate.due(at(60), 80.0, 75.0, 5.0, Some(at(0)), minute));
    }

    #[test]
    fn interval_stays_on_its_grid_and_skips_missed_slots() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let every = Duration::from_secs(10);

        // Each run finishes late, but the schedule does not slide.
        let mut anchor = start;
        for n in 1..=50u64 {
            anchor = advance_interval(anchor, every, at(n * 10_000 + 1_900));
            assert_eq!(anchor, at(n * 10_000));
        }
        // A long pause fires once and resumes on the grid, unless the next slot is imminent.
        assert_eq!(advance_interval(start, every, at(92_000)), at(90_000));
        assert_eq!(advance_interval(start, every, at(99_000)), at(99_000));
        assert_eq!(advance_interval(start, every, at(10_000)), at(10_000));
        assert_eq!(advance_interval(start, Duration::ZERO, at(5)), at(5));
        assert_eq!(advance_interval(at(9), every, start), start);
        assert_eq!(advance_interval(start, Duration::from_secs(u64::MAX), at(7)), at(7));
    }

    #[test]
    fn escalation_keeps_the_list_that_triggered_it() {
        use MemoryRegion::{ModifiedList, StandbyList, StandbyPriority0};

        let guard = [StandbyPriority0, StandbyList];
        let (regions, allow) = escalated_regions(CleanPreset::Max, false, &guard);
        assert!(allow && regions.contains(&StandbyList));
        assert!(!regions.contains(&ModifiedList), "not opted into");

        // Without a targeted trigger the global opt-in alone decides.
        let max = CleanPreset::Max.regions();
        assert_eq!(escalated_regions(CleanPreset::Max, false, &[]), (max.clone(), false));
        assert_eq!(escalated_regions(CleanPreset::Max, true, &guard), (max, true));
    }

    #[test]
    fn stopped_daemon_never_cleans_and_reports_zero_thresholds_as_disabled() {
        let mut cfg = AppConfig::default();
        cfg.general.log_history = false;
        cfg.daemon.ram_threshold_percent = Some(0.0);
        cfg.daemon.standby_threshold_mb = Some(0);
        cfg.daemon.interval_secs = Some(0);

        let mut events = Vec::new();
        let stop = private_event();
        stop.set();
        run_daemon(cfg, &stop, || None, |ev| events.push(ev)).unwrap();
        assert!(matches!(
            events.as_slice(),
            [
                DaemonEvent::Started {
                    ram_threshold: None,
                    standby_threshold_mb: None,
                    interval_secs: None,
                    ..
                },
                DaemonEvent::Stopped
            ]
        ));
    }

    #[test]
    fn list_triggers_need_the_right_to_purge_the_list() {
        let mut cfg = AppConfig::default();
        cfg.general.log_history = false;
        cfg.daemon.standby_threshold_mb = Some(4096);
        cfg.daemon.modified_threshold_mb = Some(512);

        let can_purge = enable_all_memory_privileges().has_memory_list_priv();
        let mut active = None;
        let stop = private_event();
        stop.set();
        run_daemon(cfg, &stop, || None, |ev| {
            if let DaemonEvent::Started {
                standby_threshold_mb,
                modified_threshold_mb,
                lists_need_admin,
                ..
            } = ev
            {
                active = Some((standby_threshold_mb, modified_threshold_mb, lists_need_admin));
            }
        })
        .unwrap();
        let expected = if can_purge { (Some(4096), Some(512), false) } else { (None, None, true) };
        assert_eq!(active, Some(expected));
    }

    #[test]
    fn a_changed_config_is_used_without_a_restart() {
        let mut cfg = AppConfig::default();
        cfg.general.log_history = false;
        cfg.daemon.ram_threshold_percent = None;
        // One poll, in which the config has changed.
        let run = |new: Result<AppConfig>| {
            let stop = private_event();
            let (mut new, mut events) = (Some(new), Vec::new());
            run_daemon(cfg.clone(), &stop, || new.take(), |ev| match ev {
                DaemonEvent::Tick { .. } => stop.set(),
                ev => events.push(ev),
            })
            .unwrap();
            events
        };

        let mut changed = cfg.clone();
        changed.daemon.interval_secs = Some(3600);
        let own = std::env::current_exe().unwrap();
        changed.daemon.pause_when_running = vec![own.file_name().unwrap().to_string_lossy().into()];
        let events = run(Ok(changed));
        assert!(
            matches!(
                events.as_slice(),
                [
                    DaemonEvent::Started { config_changed: false, interval_secs: None, .. },
                    DaemonEvent::Started { config_changed: true, interval_secs: Some(3600), .. },
                    DaemonEvent::PausedByProcess { .. },
                    DaemonEvent::Stopped
                ]
            ),
            "{events:?}"
        );

        let events = run(Err(MemError::Parse("Line 1: typo".into())));
        assert!(
            matches!(
                events.as_slice(),
                [DaemonEvent::Started { .. }, DaemonEvent::Error(text), DaemonEvent::Stopped]
                    if text.ends_with("Line 1: typo")
            ),
            "{events:?}"
        );
    }

    #[test]
    fn stop_during_a_poll_skips_the_due_cleanup_and_still_reports_stopped() {
        let mut cfg = AppConfig::default();
        cfg.general.log_history = false;
        // Any machine is above this, so the first poll would clean.
        cfg.daemon.ram_threshold_percent = Some(0.001);

        let stop = private_event();
        let mut events = Vec::new();
        run_daemon(cfg, &stop, || None, |ev| {
            if matches!(ev, DaemonEvent::Tick { .. }) {
                stop.set();
            }
            events.push(ev);
        })
        .unwrap();
        assert!(matches!(
            events.as_slice(),
            [
                DaemonEvent::Started { .. },
                DaemonEvent::Tick { .. },
                DaemonEvent::Stopped
            ]
        ));
    }

    #[test]
    fn sleep_is_cut_short_when_stopped() {
        let start = Instant::now();
        let mut eco = EcoLedger::default();
        let stop = private_event();
        wait_for_next_poll(Duration::from_millis(20), &stop, &mut eco);
        stop.set();
        wait_for_next_poll(Duration::MAX, &stop, &mut eco);
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(20) && elapsed < Duration::from_secs(5));
    }
}
