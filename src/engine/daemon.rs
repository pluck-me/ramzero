//! Self-trimming autonomous memory watchdog daemon.
//! Reuses a single `ProcessScanner` and calls `winapi::self_trim_footprint()` after startup
//! and every tick/cleanup so `ramzero` stays under 1 MiB resident working set.

use crate::config::AppConfig;
use crate::engine::{execute_clean, CleanPreset, CleanReport, CleanRequest, MemoryRegion};
use crate::error::Result;
use crate::history::HistoryStore;
use crate::winapi::memory::{query_memory_snapshot, MemorySnapshot};
use crate::winapi::privileges::enable_all_memory_privileges;
use crate::winapi::processes::{find_running_matching_with, ProcessScanner};
use crate::winapi::{get_self_memory_bytes, self_trim_footprint};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub enum DaemonEvent {
    Started {
        is_elevated: bool,
        ram_threshold: Option<f64>,
        standby_threshold_mb: Option<u64>,
        interval_secs: Option<u64>,
        cooldown_secs: u64,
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

/// Autonomous memory watchdog daemon with threshold hysteresis, standby-bloat and
/// modified-list backlog triggers, critical-RAM auto-escalation, interval scheduling,
/// cooldown protection, process-aware pausing, and continuous self-trimming.
pub fn run_daemon<F: FnMut(DaemonEvent)>(
    config: &AppConfig,
    running: Arc<AtomicBool>,
    mut on_event: F,
) -> Result<()> {
    let privs = enable_all_memory_privileges();
    let dcfg = &config.daemon;
    let history = if config.general.log_history {
        Some(HistoryStore::open(config.general.max_history_entries))
    } else {
        None
    };

    // Single reusable process scanner across the lifetime of the daemon.
    let mut scanner = ProcessScanner::new();

    // Immediately shed startup working-set pages so resident footprint starts < 1 MiB.
    self_trim_footprint();
    let (startup_ws, _) = get_self_memory_bytes();

    on_event(DaemonEvent::Started {
        is_elevated: privs.is_elevated,
        ram_threshold: dcfg.ram_threshold_percent,
        standby_threshold_mb: dcfg.standby_threshold_mb,
        interval_secs: dcfg.interval_secs,
        cooldown_secs: dcfg.cooldown_secs,
        self_ws_bytes: startup_ws,
    });

    let mut last_clean: Option<Instant> = None;
    let mut last_interval_clean = Instant::now();
    let mut threshold_armed = true;
    let mut last_pause_notified = false;

    const MIB: u64 = 1024 * 1024;
    const CRITICAL_RAM_PERCENT: f64 = 92.0;
    const STANDBY_GUARD_REGIONS: &[MemoryRegion] =
        &[MemoryRegion::StandbyPriority0, MemoryRegion::StandbyList];
    const MODIFIED_DRAIN_REGIONS: &[MemoryRegion] =
        &[MemoryRegion::ModifiedList, MemoryRegion::StandbyList];

    // Hoist loop-invariant thresholds and durations out of the steady-state poll loop.
    let poll = Duration::from_secs(dcfg.poll_interval_secs.max(1));
    let cooldown_dur = Duration::from_secs(dcfg.cooldown_secs);
    let retrigger_dur = Duration::from_secs(dcfg.cooldown_secs.max(1));
    let rearm_threshold = dcfg
        .ram_threshold_percent
        .map(|th| (th - dcfg.hysteresis_percent).max(0.0));
    let standby_threshold = dcfg
        .standby_threshold_mb
        .map(|mb| (mb, mb.saturating_mul(MIB)));
    let modified_threshold = dcfg
        .modified_threshold_mb
        .map(|mb| (mb, mb.saturating_mul(MIB)));
    let interval_cfg = dcfg
        .interval_secs
        .filter(|&iv| iv > 0)
        .map(|iv| (iv, Duration::from_secs(iv)));
    let has_pause_rules = !dcfg.pause_when_running.is_empty();
    let modified_drain_ms = dcfg.adaptive_drain_ms.max(500);

    while running.load(Ordering::Relaxed) {
        let snap = match query_memory_snapshot() {
            Ok(s) => s,
            Err(e) => {
                on_event(DaemonEvent::Error(e.to_string()));
                self_trim_footprint();
                sleep_interruptible(poll, &running);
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

        // Re-arm hysteresis when RAM drops below (threshold - hysteresis)
        if let Some(rearm) = rearm_threshold {
            if phys_percent < rearm {
                threshold_armed = true;
            }
        }

        // Check pause-when-running process list (e.g., games, DAWs, OBS) using the reusable scanner.
        // Keep `scanner`'s internal buffer warm across polls to avoid alloc/free churn; `self_trim_footprint()`
        // still evicts its physical pages from WS before sleeping.
        if has_pause_rules {
            let matching = find_running_matching_with(&mut scanner, &dcfg.pause_when_running);
            if !matching.is_empty() {
                if !last_pause_notified {
                    on_event(DaemonEvent::PausedByProcess {
                        processes: matching,
                    });
                    last_pause_notified = true;
                }
                self_trim_footprint();
                sleep_interruptible(poll, &running);
                continue;
            }
            last_pause_notified = false;
        }

        let now = if last_clean.is_some() || interval_cfg.is_some() {
            Some(Instant::now())
        } else {
            None
        };
        let (cooldown_ok, retrigger_fallback_ok) = match (last_clean, now) {
            (Some(t), Some(now)) => {
                let elapsed = now.saturating_duration_since(t);
                (elapsed >= cooldown_dur, elapsed >= retrigger_dur)
            }
            _ => (true, true),
        };

        let mut trigger_reason: Option<String> = None;
        let mut custom_trigger: Option<(&'static str, &'static [MemoryRegion], u64)> = None;

        // 1. RAM % threshold trigger (respects cooldown and hysteresis)
        if cooldown_ok {
            if let Some(th) = dcfg.ram_threshold_percent {
                if phys_percent >= th && (threshold_armed || retrigger_fallback_ok) {
                    trigger_reason = Some(format!(
                        "Physical RAM {:.1}% >= threshold {:.1}%",
                        phys_percent, th
                    ));
                    threshold_armed = false;
                }
            }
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
        if trigger_reason.is_none() {
            if let (Some((iv_secs, iv_dur)), Some(now)) = (interval_cfg, now) {
                if now.saturating_duration_since(last_interval_clean) >= iv_dur {
                    trigger_reason = Some(format!("Scheduled interval ({}s) elapsed", iv_secs));
                }
            }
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

                    (
                        escalated_preset.name(),
                        escalated_preset.regions(),
                        dcfg.allow_freeze_regions,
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
                regions,
                dry_run: false,
                allow_freeze_regions,
                protect_foreground: config.clean.protect_foreground,
                excluded_processes: config.clean.excluded_processes.clone(),
                trim_min_mb: config.clean.trim_min_mb,
                hard_trim,
                passes,
                non_admin_fallback: true,
                adaptive_drain_ms,
            };

            match execute_clean(&req) {
                Ok(report) => {
                    if let Some(ref store) = history {
                        let _ = store.append(&report);
                    }
                    let done_at = Instant::now();
                    last_clean = Some(done_at);
                    last_interval_clean = done_at;
                    self_trim_footprint();
                    let (post_ws, _) = get_self_memory_bytes();
                    on_event(DaemonEvent::Triggered {
                        reason,
                        report,
                        self_ws_bytes: post_ws,
                    });
                }
                Err(e) => {
                    on_event(DaemonEvent::Error(e.to_string()));
                }
            }
        }

        // Shed any pages faulted in during this poll tick before sleeping.
        self_trim_footprint();
        sleep_interruptible(poll, &running);
    }

    on_event(DaemonEvent::Stopped);
    Ok(())
}

fn build_daemon_source(reason: &str) -> String {
    let mut source = String::with_capacity(reason.len() + 9);
    source.push_str("daemon (");
    source.push_str(reason);
    source.push(')');
    source
}

fn sleep_interruptible(total: Duration, running: &AtomicBool) {
    const STEP: Duration = Duration::from_millis(200);
    let mut elapsed = Duration::ZERO;
    while elapsed < total && running.load(Ordering::Relaxed) {
        let remaining = total.saturating_sub(elapsed);
        let s = remaining.min(STEP);
        thread::sleep(s);
        elapsed += s;
    }
}
