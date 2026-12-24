//! Multi-stage Windows Native API memory reclamation engine.
//! Zero external dependencies; UI-agnostic by design.

pub mod daemon;
pub mod idle;

use crate::error::{MemError, Result};
use crate::format::{fmt_local_timestamp, format_bytes};
use crate::winapi::memory::{query_memory_snapshot, MemorySnapshot};
use crate::winapi::nt::{
    combine_memory_lists, execute_memory_list_command, flush_dns_cache, flush_registry_cache,
    flush_system_file_cache, MEMORY_EMPTY_WORKING_SETS, MEMORY_FLUSH_MODIFIED_LIST,
    MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST, MEMORY_PURGE_STANDBY_LIST,
};
use crate::winapi::nt_ext::{
    lower_background_memory_priority, wait_for_modified_drain, EcoLedger,
};
use crate::winapi::privileges::{enable_all_memory_privileges, PrivilegeReport};
use crate::winapi::processes::{trim_processes, TrimOptions};
use crate::winapi::volumes::flush_all_volume_caches;
use std::fmt::{self, Write as _};
use std::time::{Duration, Instant};

/// Upper bound on reclamation passes, matching the CLI's `--passes` range. Config values are
/// unchecked, so the engine enforces it too.
pub(crate) const MAX_PASSES: u32 = 10;

/// Individual memory regions supported by RamZero, ordered in optimal kernel execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryRegion {
    /// Deduplicate identical physical memory pages (Win 10+)
    CombineMemoryLists,
    /// Reconcile & flush Windows Registry Cache (Win 8.1+)
    RegistryCache,
    /// Flush modified file cache buffers across mounted disk volumes
    ModifiedFileCache,
    /// Windows System File Cache working set flush
    SystemFileCache,
    /// Flush Windows DNS Client Resolver Cache (no Admin required)
    DnsCache,
    /// Lower memory priority of background processes to Eco until they are used again
    /// (no Admin required for user apps)
    LowPriorityBackground,
    /// Kernel-wide working set empty (all processes)
    WorkingSet,
    /// Smart per-process working set trim (respects exclusions & foreground protection; works without Admin for user apps)
    SmartWorkingSet,
    /// Trim suspended UWP / idle background apps (works without Admin for user apps)
    SuspendedApps,
    /// Flush Modified Page List to disk/pagefile (may cause brief pause)
    ModifiedList,
    /// Purge Priority-0 (lowest priority) Standby Page List (safe)
    StandbyPriority0,
    /// Purge entire Standby Page List (may cause brief pause / cold cache)
    StandbyList,
}

impl MemoryRegion {
    #[inline]
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::CombineMemoryLists => "Combine Memory Lists (Win10+)",
            Self::RegistryCache => "Registry Cache (Win8.1+)",
            Self::ModifiedFileCache => "Modified File Cache (Volumes)",
            Self::SystemFileCache => "System File Cache",
            Self::DnsCache => "DNS Resolver Cache",
            Self::LowPriorityBackground => "Background Memory Priority (Eco)",
            Self::WorkingSet => "Working Set (All Processes)",
            Self::SmartWorkingSet => "Smart Working Set (Per-Process)",
            Self::SuspendedApps => "Suspended Apps (UWP/Idle)",
            Self::ModifiedList => "Modified Page List*",
            Self::StandbyPriority0 => "Standby List (Priority 0)",
            Self::StandbyList => "Standby Page List*",
        }
    }

    #[inline]
    pub fn slug(&self) -> &'static str {
        match self {
            Self::CombineMemoryLists => "combine-memory-lists",
            Self::RegistryCache => "registry-cache",
            Self::ModifiedFileCache => "modified-file-cache",
            Self::SystemFileCache => "system-file-cache",
            Self::DnsCache => "dns-cache",
            Self::LowPriorityBackground => "low-prio-bg",
            Self::WorkingSet => "working-set",
            Self::SmartWorkingSet => "smart-working-set",
            Self::SuspendedApps => "suspended-apps",
            Self::ModifiedList => "modified-list",
            Self::StandbyPriority0 => "standby-priority0",
            Self::StandbyList => "standby-list",
        }
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        let bytes = s.trim().as_bytes();
        if bytes.is_empty() || bytes.len() > 24 {
            return None;
        }
        let mut buf = [0u8; 24];
        for (dst, &b) in buf.iter_mut().zip(bytes) {
            *dst = b.to_ascii_lowercase();
        }
        match &buf[..bytes.len()] {
            b"combine-memory-lists" | b"combine" => Some(Self::CombineMemoryLists),
            b"registry-cache" | b"registry" => Some(Self::RegistryCache),
            b"modified-file-cache" | b"vol-cache" => Some(Self::ModifiedFileCache),
            b"system-file-cache" | b"file-cache" => Some(Self::SystemFileCache),
            b"dns-cache" | b"dns" => Some(Self::DnsCache),
            b"low-prio-bg" | b"eco-mem" | b"bg-prio" => Some(Self::LowPriorityBackground),
            b"working-set" | b"ws" => Some(Self::WorkingSet),
            b"smart-working-set" | b"smart-ws" => Some(Self::SmartWorkingSet),
            b"suspended-apps" | b"suspended" => Some(Self::SuspendedApps),
            b"modified-list" | b"modified" => Some(Self::ModifiedList),
            b"standby-priority0" | b"standby-p0" => Some(Self::StandbyPriority0),
            b"standby-list" | b"standby" => Some(Self::StandbyList),
            _ => None,
        }
    }

    #[inline]
    pub fn is_freeze_risk(&self) -> bool {
        matches!(self, Self::ModifiedList | Self::StandbyList)
    }

    #[inline]
    pub fn requires_admin(&self) -> bool {
        !matches!(
            self,
            Self::DnsCache
                | Self::LowPriorityBackground
                | Self::SmartWorkingSet
                | Self::SuspendedApps
        )
    }

    /// All kernel-level (Admin-required) memory regions in optimal execution order.
    pub fn all_kernel() -> Vec<Self> {
        const KERNEL: &[MemoryRegion] = &[
            MemoryRegion::CombineMemoryLists,
            MemoryRegion::RegistryCache,
            MemoryRegion::ModifiedFileCache,
            MemoryRegion::SystemFileCache,
            MemoryRegion::WorkingSet,
            MemoryRegion::ModifiedList,
            MemoryRegion::StandbyPriority0,
            MemoryRegion::StandbyList,
        ];
        KERNEL.to_vec()
    }

    /// Static slice of all 12 supported memory region variants in optimal execution order.
    #[inline]
    pub fn all_variants() -> &'static [Self] {
        const ALL: &[MemoryRegion] = &[
            MemoryRegion::CombineMemoryLists,
            MemoryRegion::RegistryCache,
            MemoryRegion::ModifiedFileCache,
            MemoryRegion::SystemFileCache,
            MemoryRegion::DnsCache,
            MemoryRegion::LowPriorityBackground,
            MemoryRegion::WorkingSet,
            MemoryRegion::SmartWorkingSet,
            MemoryRegion::SuspendedApps,
            MemoryRegion::ModifiedList,
            MemoryRegion::StandbyPriority0,
            MemoryRegion::StandbyList,
        ];
        ALL
    }
}

impl fmt::Display for MemoryRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

/// Curated cleaning presets for different workloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanPreset {
    /// Zero-stutter safe cleanup: Combine, Registry, DNS, Suspended Apps, Smart WS (protects FG), Standby P0
    Safe,
    /// Standard non-freeze cleanup across kernel caches, DNS, Working Set, and Standby P0
    Default,
    /// Gaming / low-latency preset: purges bloated Standby list & suspended apps without emptying active game WS
    Gaming,
    /// Full single-pass reclamation including Modified & Standby Page Lists
    Full,
    /// Maximum multi-pass hard reclamation (2 passes with async Modified writer settle + hard WS trim)
    Max,
    /// Ultra multi-pass adaptive reclamation (up to 3 passes with Eco priority sweep, adaptive Modified drain, and early-stop)
    Ultra,
}

impl CleanPreset {
    #[inline]
    fn region_slice(self) -> &'static [MemoryRegion] {
        const SAFE: &[MemoryRegion] = &[
            MemoryRegion::CombineMemoryLists,
            MemoryRegion::RegistryCache,
            MemoryRegion::DnsCache,
            MemoryRegion::SuspendedApps,
            MemoryRegion::SmartWorkingSet,
            MemoryRegion::StandbyPriority0,
        ];
        const DEFAULT: &[MemoryRegion] = &[
            MemoryRegion::CombineMemoryLists,
            MemoryRegion::RegistryCache,
            MemoryRegion::ModifiedFileCache,
            MemoryRegion::SystemFileCache,
            MemoryRegion::DnsCache,
            MemoryRegion::WorkingSet,
            MemoryRegion::StandbyPriority0,
        ];
        const GAMING: &[MemoryRegion] = &[
            MemoryRegion::CombineMemoryLists,
            MemoryRegion::DnsCache,
            MemoryRegion::SuspendedApps,
            MemoryRegion::StandbyPriority0,
            MemoryRegion::StandbyList,
        ];
        const FULL: &[MemoryRegion] = &[
            MemoryRegion::CombineMemoryLists,
            MemoryRegion::RegistryCache,
            MemoryRegion::ModifiedFileCache,
            MemoryRegion::SystemFileCache,
            MemoryRegion::DnsCache,
            MemoryRegion::WorkingSet,
            MemoryRegion::ModifiedList,
            MemoryRegion::StandbyPriority0,
            MemoryRegion::StandbyList,
        ];
        const MAX: &[MemoryRegion] = &[
            MemoryRegion::CombineMemoryLists,
            MemoryRegion::RegistryCache,
            MemoryRegion::ModifiedFileCache,
            MemoryRegion::SystemFileCache,
            MemoryRegion::DnsCache,
            MemoryRegion::WorkingSet,
            MemoryRegion::SmartWorkingSet,
            MemoryRegion::ModifiedList,
            MemoryRegion::StandbyPriority0,
            MemoryRegion::StandbyList,
        ];
        match self {
            Self::Safe => SAFE,
            Self::Default => DEFAULT,
            Self::Gaming => GAMING,
            Self::Full => FULL,
            Self::Max => MAX,
            Self::Ultra => MemoryRegion::all_variants(),
        }
    }

    pub fn regions(&self) -> Vec<MemoryRegion> {
        self.region_slice().to_vec()
    }

    #[inline]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Default => "default",
            Self::Gaming => "gaming",
            Self::Full => "full",
            Self::Max => "max",
            Self::Ultra => "ultra",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        let bytes = s.trim().as_bytes();
        if bytes.is_empty() || bytes.len() > 8 {
            return None;
        }
        let mut buf = [0u8; 8];
        for (dst, &b) in buf.iter_mut().zip(bytes) {
            *dst = b.to_ascii_lowercase();
        }
        match &buf[..bytes.len()] {
            b"safe" => Some(Self::Safe),
            b"default" => Some(Self::Default),
            b"gaming" => Some(Self::Gaming),
            b"full" => Some(Self::Full),
            b"max" => Some(Self::Max),
            b"ultra" => Some(Self::Ultra),
            _ => None,
        }
    }

    #[inline]
    pub fn default_passes(&self) -> u32 {
        match self {
            Self::Ultra => 3,
            Self::Max => 2,
            _ => 1,
        }
    }

    #[inline]
    pub fn default_hard_trim(&self) -> bool {
        matches!(self, Self::Max | Self::Ultra)
    }

    #[inline]
    pub fn allows_freeze(&self) -> bool {
        matches!(self, Self::Gaming | Self::Full | Self::Max | Self::Ultra)
    }

    #[inline]
    pub fn default_adaptive_drain_ms(&self) -> u64 {
        match self {
            Self::Ultra => 1200,
            Self::Max => 500,
            Self::Full => 300,
            Self::Safe | Self::Default | Self::Gaming => 0,
        }
    }
}

impl fmt::Display for CleanPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Request parameters for executing a memory cleanup run.
#[derive(Debug, Clone)]
pub struct CleanRequest {
    pub source: String,
    pub preset_label: String,
    pub regions: Vec<MemoryRegion>,
    pub dry_run: bool,
    pub allow_freeze_regions: bool,
    pub protect_foreground: bool,
    /// Process of the app that the user came from, if RamZero itself is in the foreground.
    pub last_app: Option<u32>,
    pub excluded_processes: Vec<String>,
    pub trim_min_mb: u64,
    pub hard_trim: bool,
    pub passes: u32,
    pub non_admin_fallback: bool,
    pub adaptive_drain_ms: u64,
}

/// Per-region execution telemetry.
#[derive(Debug, Clone)]
pub struct CleanStepResult {
    pub pass: u32,
    pub region: MemoryRegion,
    pub region_name: String,
    pub freeze_risk: bool,
    pub succeeded: bool,
    pub skipped: bool,
    pub duration_ms: u64,
    pub before_used_bytes: u64,
    pub after_used_bytes: u64,
    /// Positive means RAM was freed; negative means system allocated slightly more during this step.
    pub delta_reclaimed_bytes: i64,
    pub detail: String,
}

/// Full report returned by `execute_clean`.
#[derive(Debug, Clone)]
pub struct CleanReport {
    pub timestamp: String,
    pub source: String,
    pub preset: String,
    pub dry_run: bool,
    pub passes: u32,
    pub privileges: PrivilegeReport,
    pub before: MemorySnapshot,
    pub after: MemorySnapshot,
    pub physical_reclaimed_bytes: u64,
    pub standby_reclaimed_bytes: Option<i64>,
    pub total_duration_ms: u64,
    pub steps: Vec<CleanStepResult>,
    pub warnings: Vec<String>,
}

impl CleanReport {
    /// An error when steps were executed and every one of them failed. Skipped steps, and so
    /// dry runs, don't count as executed.
    pub fn ensure_any_succeeded(&self) -> Result<()> {
        let executed = || self.steps.iter().filter(|s| !s.skipped);
        match executed().next() {
            Some(first) if executed().all(|s| !s.succeeded) => Err(MemError::CleanFailed {
                failed: executed().count(),
                first: format!("{}: {}", first.region_name, first.detail),
            }),
            _ => Ok(()),
        }
    }
}

/// Lightweight `Copy` snapshot cursor carried between consecutive steps and passes
/// so skipped steps make zero kernel queries and executed steps query only once (after).
#[derive(Clone, Copy)]
struct SnapCursor {
    used_bytes: u64,
    standby_bytes: Option<u64>,
    page_size: u64,
}

impl SnapCursor {
    #[inline]
    fn from_snapshot(snap: &MemorySnapshot) -> Self {
        Self {
            used_bytes: snap.physical.used_bytes,
            standby_bytes: snap.page_lists.as_ref().map(|pl| pl.standby_total_bytes),
            page_size: snap.counts.page_size,
        }
    }

    #[inline]
    fn update_from(&mut self, snap: &MemorySnapshot) {
        self.used_bytes = snap.physical.used_bytes;
        self.standby_bytes = snap.page_lists.as_ref().map(|pl| pl.standby_total_bytes);
    }
}

/// `before - after` as a signed value, clamped instead of wrapping.
#[inline]
fn signed_delta(before: u64, after: u64) -> i64 {
    let magnitude = i64::try_from(before.abs_diff(after)).unwrap_or(i64::MAX);
    if before >= after {
        magnitude
    } else {
        -magnitude
    }
}

/// Replace the global WorkingSet region, which empties every process, with the per-process
/// trim that honors exclusions and foreground protection.
pub(crate) fn use_smart_working_set(regions: &mut Vec<MemoryRegion>) {
    let mut has_smart = regions.contains(&MemoryRegion::SmartWorkingSet);
    regions.retain_mut(|region| {
        if *region != MemoryRegion::WorkingSet {
            return true;
        }
        *region = MemoryRegion::SmartWorkingSet;
        !std::mem::replace(&mut has_smart, true)
    });
}

/// Regions repeated on passes 2..=N. Only regions that pass 1 was asked to touch qualify: emptying
/// every working set here would bypass the foreground and exclusion rules of a request that chose
/// `SmartWorkingSet` (or no working-set region at all).
fn drain_regions(
    requested: &[MemoryRegion],
    is_elevated: bool,
    use_fallback: bool,
    allow_freeze: bool,
) -> Vec<MemoryRegion> {
    let has = |r: MemoryRegion| requested.contains(&r);
    if !is_elevated {
        return if use_fallback || has(MemoryRegion::SmartWorkingSet) {
            vec![MemoryRegion::SmartWorkingSet]
        } else {
            Vec::new()
        };
    }
    let working_set = if has(MemoryRegion::WorkingSet) {
        MemoryRegion::WorkingSet
    } else {
        MemoryRegion::SmartWorkingSet
    };
    [
        working_set,
        MemoryRegion::ModifiedList,
        MemoryRegion::StandbyList,
        MemoryRegion::CombineMemoryLists,
    ]
    .into_iter()
    .filter(|&r| has(r) && (allow_freeze || !r.is_freeze_risk()))
    .collect()
}

/// Execute a multi-stage memory reclamation run with per-step telemetry.
///
/// `eco` receives the processes that `LowPriorityBackground` lowers. A caller that exits right
/// after the run cannot restore them later and passes `None`, which skips that region.
pub fn execute_clean(req: &CleanRequest, mut eco: Option<&mut EcoLedger>) -> Result<CleanReport> {
    const NON_ADMIN_FALLBACKS: [MemoryRegion; 3] = [
        MemoryRegion::DnsCache,
        MemoryRegion::SuspendedApps,
        MemoryRegion::SmartWorkingSet,
    ];

    let privileges = enable_all_memory_privileges();
    let total_start = Instant::now();
    let before = query_memory_snapshot()?;
    let mut cursor = SnapCursor::from_snapshot(&before);
    let mut warnings = Vec::new();
    let effective_passes = req.passes.clamp(1, MAX_PASSES);

    // Regions that work without elevation need no replacement. Running the fallbacks anyway would
    // turn `--regions dns-cache` into a trim of every app.
    let use_fallback = !privileges.is_elevated
        && req.non_admin_fallback
        && req.regions.iter().any(MemoryRegion::requires_admin);
    let fallback_count = if use_fallback {
        warnings.push(
            "Not running as Administrator: kernel-level regions require elevation. Falling back to user-space DNS cache, Suspended Apps, and Smart Working Set trim."
                .to_string(),
        );
        NON_ADMIN_FALLBACKS
            .iter()
            .filter(|fb| !req.regions.contains(fb))
            .count()
    } else {
        0
    };

    let drain = if effective_passes >= 2 && !req.dry_run {
        drain_regions(
            &req.regions,
            privileges.is_elevated,
            use_fallback,
            req.allow_freeze_regions,
        )
    } else {
        Vec::new()
    };
    let mut steps = Vec::with_capacity(
        req.regions.len() + fallback_count + drain.len() * (effective_passes as usize - 1),
    );

    // Pass 1: run all requested regions without cloning `req.regions`
    for &region in &req.regions {
        let eco = eco.as_deref_mut();
        steps.push(execute_region_step(1, region, req, &privileges, &mut cursor, eco));
    }
    if use_fallback {
        for fb in NON_ADMIN_FALLBACKS {
            if !req.regions.contains(&fb) {
                steps.push(execute_region_step(1, fb, req, &privileges, &mut cursor, None));
            }
        }
    }

    // Pass 2..=N: wait for Modified page writer drain (or yield), then perform targeted drain passes
    // with adaptive early-stop when diminishing returns are reached.
    let mut executed_passes: u32 = if req.dry_run { effective_passes } else { 1 };
    if !drain.is_empty() {
        const EARLY_STOP_PHYS_BYTES: u64 = 16 * 1024 * 1024;
        const EARLY_STOP_STANDBY_BYTES: u64 = 32 * 1024 * 1024;

        let mut prev_pass_start = SnapCursor::from_snapshot(&before);

        for pass in 2..=effective_passes {
            let prev_phys_freed = prev_pass_start
                .used_bytes
                .saturating_sub(cursor.used_bytes);
            let prev_standby_freed = match (prev_pass_start.standby_bytes, cursor.standby_bytes) {
                (Some(b), Some(a)) => b.saturating_sub(a),
                _ => 0,
            };

            if prev_phys_freed < EARLY_STOP_PHYS_BYTES
                && prev_standby_freed < EARLY_STOP_STANDBY_BYTES
            {
                break;
            }

            prev_pass_start = cursor;

            if privileges.is_elevated {
                if req.adaptive_drain_ms > 0 {
                    let _ = wait_for_modified_drain(req.adaptive_drain_ms.min(600));
                } else {
                    std::thread::sleep(Duration::from_millis(60));
                }
            } else {
                std::thread::sleep(Duration::from_millis(40));
            }

            for &region in &drain {
                steps.push(execute_region_step(
                    pass,
                    region,
                    req,
                    &privileges,
                    &mut cursor,
                    None,
                ));
            }

            executed_passes = pass;
        }
    }

    let after = if req.dry_run {
        before.clone()
    } else {
        // Trim RamZero's own working set before capturing the post-clean snapshot
        crate::winapi::self_trim_footprint();
        query_memory_snapshot()?
    };

    let total_duration_ms = total_start.elapsed().as_millis() as u64;
    let physical_reclaimed_bytes = if req.dry_run {
        0
    } else {
        before
            .physical
            .used_bytes
            .saturating_sub(after.physical.used_bytes)
    };

    let standby_reclaimed_bytes = if req.dry_run {
        Some(0)
    } else {
        match (&before.page_lists, &after.page_lists) {
            (Some(b), Some(a)) => {
                Some(signed_delta(b.standby_total_bytes, a.standby_total_bytes))
            }
            _ => None,
        }
    };

    Ok(CleanReport {
        timestamp: fmt_local_timestamp(),
        source: req.source.clone(),
        preset: req.preset_label.clone(),
        dry_run: req.dry_run,
        passes: executed_passes,
        privileges,
        before,
        after,
        physical_reclaimed_bytes,
        standby_reclaimed_bytes,
        total_duration_ms,
        steps,
        warnings,
    })
}

fn skipped_step(
    pass: u32,
    region: MemoryRegion,
    used_bytes: u64,
    succeeded: bool,
    detail: &'static str,
) -> CleanStepResult {
    CleanStepResult {
        pass,
        region,
        region_name: region.display_name().to_string(),
        freeze_risk: region.is_freeze_risk(),
        succeeded,
        skipped: true,
        duration_ms: 0,
        before_used_bytes: used_bytes,
        after_used_bytes: used_bytes,
        delta_reclaimed_bytes: 0,
        detail: detail.to_string(),
    }
}

fn execute_region_step(
    pass: u32,
    region: MemoryRegion,
    req: &CleanRequest,
    privileges: &PrivilegeReport,
    cursor: &mut SnapCursor,
    eco: Option<&mut EcoLedger>,
) -> CleanStepResult {
    if region.is_freeze_risk() && !req.allow_freeze_regions {
        return skipped_step(
            pass,
            region,
            cursor.used_bytes,
            false,
            "Skipped (freeze-risk region disabled)",
        );
    }

    if region.requires_admin() && !privileges.is_elevated {
        return skipped_step(
            pass,
            region,
            cursor.used_bytes,
            false,
            "Requires Administrator privileges",
        );
    }

    if region == MemoryRegion::LowPriorityBackground && eco.is_none() {
        return skipped_step(
            pass,
            region,
            cursor.used_bytes,
            false,
            "Only in watch, daemon and the tray app, which restore it later",
        );
    }

    if req.dry_run {
        return skipped_step(
            pass,
            region,
            cursor.used_bytes,
            true,
            "Dry-run (would execute)",
        );
    }

    let before_used = cursor.used_bytes;
    let step_start = Instant::now();
    let mut exec_res = run_single_region(region, req, cursor.page_size, eco);

    // Right after ModifiedList succeeds, adaptively wait for MiModifiedPageWriter to drain
    // dirty pages into Standby so StandbyList immediately converts them into Free/Zeroed RAM.
    if region == MemoryRegion::ModifiedList && req.adaptive_drain_ms > 0 {
        if let Ok(ref mut detail) = exec_res {
            let drain_budget = if pass == 1 {
                req.adaptive_drain_ms
            } else {
                req.adaptive_drain_ms.min(400)
            };
            let drain = wait_for_modified_drain(drain_budget);
            if drain.settled {
                let _ = write!(
                    detail,
                    " (drained {} in {}ms)",
                    format_bytes(drain.drained_bytes),
                    drain.wait_ms
                );
            } else {
                let _ = write!(
                    detail,
                    " (drained {} in {}ms, {} remaining)",
                    format_bytes(drain.drained_bytes),
                    drain.wait_ms,
                    format_bytes(drain.final_modified_bytes)
                );
            }
        }
    }

    let duration_ms = step_start.elapsed().as_millis() as u64;
    if let Ok(snap_after) = query_memory_snapshot() {
        cursor.update_from(&snap_after);
    }
    let after_used = cursor.used_bytes;
    let delta = signed_delta(before_used, after_used);

    let (succeeded, detail) = match exec_res {
        Ok(detail) => (true, detail),
        Err(err) => (false, err.to_string()),
    };

    CleanStepResult {
        pass,
        region,
        region_name: region.display_name().to_string(),
        freeze_risk: region.is_freeze_risk(),
        succeeded,
        skipped: false,
        duration_ms,
        before_used_bytes: before_used,
        after_used_bytes: after_used,
        delta_reclaimed_bytes: delta,
        detail,
    }
}

fn run_single_region(
    region: MemoryRegion,
    req: &CleanRequest,
    page_size: u64,
    eco: Option<&mut EcoLedger>,
) -> std::result::Result<String, MemError> {
    match region {
        MemoryRegion::CombineMemoryLists => {
            let pages = combine_memory_lists()?;
            let saved_bytes = (pages as u64).saturating_mul(page_size);
            Ok(format!(
                "Combined {} identical page(s) ({})",
                pages,
                format_bytes(saved_bytes)
            ))
        }
        MemoryRegion::RegistryCache => {
            flush_registry_cache()?;
            Ok("Reconciled & flushed registry cache".to_string())
        }
        MemoryRegion::ModifiedFileCache => {
            let vrep = flush_all_volume_caches()?;
            let mut out = String::with_capacity(64);
            let _ = write!(out, "Flushed {} volume(s)", vrep.flushed_count);
            let mut any_mount = false;
            for m in vrep
                .items
                .iter()
                .filter(|v| v.flushed)
                .flat_map(|v| v.mount_points.iter())
            {
                out.push_str(if any_mount { ", " } else { " [" });
                out.push_str(m);
                any_mount = true;
            }
            if any_mount {
                out.push(']');
            }
            let _ = write!(
                out,
                ", {} skipped, {} failed",
                vrep.skipped_count, vrep.failed_count
            );
            Ok(out)
        }
        MemoryRegion::SystemFileCache => {
            flush_system_file_cache()?;
            Ok("Flushed system file cache working set".to_string())
        }
        MemoryRegion::DnsCache => {
            flush_dns_cache()?;
            Ok("Flushed DNS resolver cache".to_string())
        }
        MemoryRegion::LowPriorityBackground => {
            let rep = lower_background_memory_priority(
                &req.excluded_processes,
                req.protect_foreground,
                req.last_app,
                req.trim_min_mb.saturating_mul(1024 * 1024),
                eco.unwrap_or(&mut EcoLedger::default()),
            )?;
            Ok(format!(
                "Lowered memory priority on {} background proc(s) ({} skipped, {} denied)",
                rep.lowered_count, rep.skipped_count, rep.failed_count
            ))
        }
        MemoryRegion::WorkingSet => {
            execute_memory_list_command(MEMORY_EMPTY_WORKING_SETS, "MemoryEmptyWorkingSets")?;
            Ok("Emptied global working sets".to_string())
        }
        MemoryRegion::SmartWorkingSet => {
            let trim_opts = TrimOptions {
                pids: Vec::new(),
                names: Vec::new(),
                exclude_names: req.excluded_processes.clone(),
                protect_foreground: req.protect_foreground,
                last_app: req.last_app,
                min_ws_bytes: req.trim_min_mb.saturating_mul(1024 * 1024),
                min_ws_for_picked: false,
                suspended_only: false,
                hard_trim: req.hard_trim,
                passes: 1,
                dry_run: req.dry_run,
            };
            let rep = trim_processes(&trim_opts)?;
            let mode_note = if req.hard_trim { " [hard]" } else { "" };
            let mut out = String::with_capacity(96);
            let _ = write!(
                out,
                "Trimmed {} proc(s){}, freed {} WS ({} skipped, {} denied",
                rep.trimmed_count,
                mode_note,
                format_bytes(rep.total_reclaimed_bytes),
                rep.skipped_count,
                rep.failed_count,
            );
            if req.protect_foreground {
                if let Some(pid) = rep.foreground_pid {
                    let _ = write!(out, ", protected FG PID {}", pid);
                }
            }
            out.push(')');
            Ok(out)
        }
        MemoryRegion::SuspendedApps => {
            let trim_opts = TrimOptions {
                pids: Vec::new(),
                names: Vec::new(),
                exclude_names: req.excluded_processes.clone(),
                protect_foreground: req.protect_foreground,
                last_app: req.last_app,
                min_ws_bytes: 0,
                min_ws_for_picked: false,
                suspended_only: true,
                hard_trim: req.hard_trim,
                passes: 1,
                dry_run: req.dry_run,
            };
            let rep = trim_processes(&trim_opts)?;
            Ok(format!(
                "Trimmed {} suspended app(s), freed {} WS ({} skipped, {} denied)",
                rep.trimmed_count,
                format_bytes(rep.total_reclaimed_bytes),
                rep.skipped_count,
                rep.failed_count
            ))
        }
        MemoryRegion::ModifiedList => {
            execute_memory_list_command(MEMORY_FLUSH_MODIFIED_LIST, "MemoryFlushModifiedList")?;
            Ok("Flushed modified page list".to_string())
        }
        MemoryRegion::StandbyPriority0 => {
            execute_memory_list_command(
                MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST,
                "MemoryPurgeLowPriorityStandbyList",
            )?;
            Ok("Purged priority-0 standby list".to_string())
        }
        MemoryRegion::StandbyList => {
            execute_memory_list_command(MEMORY_PURGE_STANDBY_LIST, "MemoryPurgeStandbyList")?;
            Ok("Purged standby page list".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_region_slugs_and_aliases() {
        for &region in MemoryRegion::all_variants() {
            assert_eq!(MemoryRegion::from_slug(region.slug()), Some(region));
        }
        assert_eq!(MemoryRegion::from_slug("ws"), Some(MemoryRegion::WorkingSet));
        assert_eq!(
            MemoryRegion::from_slug("smart-ws"),
            Some(MemoryRegion::SmartWorkingSet)
        );
        assert_eq!(
            MemoryRegion::from_slug("file-cache"),
            Some(MemoryRegion::SystemFileCache)
        );
        assert_eq!(
            MemoryRegion::from_slug("vol-cache"),
            Some(MemoryRegion::ModifiedFileCache)
        );
        assert_eq!(MemoryRegion::from_slug("dns"), Some(MemoryRegion::DnsCache));
        assert_eq!(
            MemoryRegion::from_slug("low-prio-bg"),
            Some(MemoryRegion::LowPriorityBackground)
        );
        assert_eq!(
            MemoryRegion::from_slug("eco-mem"),
            Some(MemoryRegion::LowPriorityBackground)
        );
        assert_eq!(
            MemoryRegion::from_slug("bg-prio"),
            Some(MemoryRegion::LowPriorityBackground)
        );
        assert!(!MemoryRegion::LowPriorityBackground.is_freeze_risk());
        assert!(!MemoryRegion::LowPriorityBackground.requires_admin());
        assert_eq!(
            MemoryRegion::LowPriorityBackground.display_name(),
            "Background Memory Priority (Eco)"
        );
        assert_eq!(MemoryRegion::all_variants().len(), 12);
        assert_eq!(
            MemoryRegion::from_slug("suspended"),
            Some(MemoryRegion::SuspendedApps)
        );
        assert_eq!(
            MemoryRegion::from_slug("modified"),
            Some(MemoryRegion::ModifiedList)
        );
        assert_eq!(
            MemoryRegion::from_slug("standby"),
            Some(MemoryRegion::StandbyList)
        );
        assert_eq!(
            MemoryRegion::from_slug("standby-p0"),
            Some(MemoryRegion::StandbyPriority0)
        );
        assert_eq!(
            MemoryRegion::from_slug("registry"),
            Some(MemoryRegion::RegistryCache)
        );
        assert_eq!(
            MemoryRegion::from_slug("combine"),
            Some(MemoryRegion::CombineMemoryLists)
        );
        assert_eq!(
            MemoryRegion::from_slug("  COMBINE-MEMORY-LISTS  "),
            Some(MemoryRegion::CombineMemoryLists)
        );
        assert_eq!(MemoryRegion::from_slug(""), None);
        assert_eq!(
            MemoryRegion::from_slug("definitely-not-a-valid-memory-region-slug"),
            None
        );
    }

    #[test]
    fn test_preset_properties() {
        assert_eq!(CleanPreset::from_name("max"), Some(CleanPreset::Max));
        assert_eq!(CleanPreset::from_name("ultra"), Some(CleanPreset::Ultra));
        assert_eq!(CleanPreset::from_name("  DEFAULT "), Some(CleanPreset::Default));
        assert_eq!(CleanPreset::from_name(""), None);
        assert_eq!(CleanPreset::from_name("extremely-long-invalid-preset"), None);
        assert_eq!(CleanPreset::Ultra.name(), "ultra");
        assert_eq!(CleanPreset::Ultra.default_passes(), 3);
        assert!(CleanPreset::Ultra.default_hard_trim());
        assert!(CleanPreset::Ultra.allows_freeze());
        assert_eq!(CleanPreset::Ultra.default_adaptive_drain_ms(), 1200);
        assert_eq!(CleanPreset::Ultra.regions(), MemoryRegion::all_variants());

        assert_eq!(CleanPreset::Max.default_passes(), 2);
        assert!(CleanPreset::Max.default_hard_trim());
        assert!(CleanPreset::Max.allows_freeze());
        assert_eq!(CleanPreset::Max.default_adaptive_drain_ms(), 500);

        assert_eq!(CleanPreset::Full.default_adaptive_drain_ms(), 300);
        assert_eq!(CleanPreset::Safe.default_adaptive_drain_ms(), 0);
        assert_eq!(CleanPreset::Default.default_adaptive_drain_ms(), 0);
        assert_eq!(CleanPreset::Gaming.default_adaptive_drain_ms(), 0);

        assert!(!CleanPreset::Safe.allows_freeze());
        assert!(!CleanPreset::Default.allows_freeze());
        assert!(CleanPreset::Gaming.allows_freeze());
        assert!(CleanPreset::Full.allows_freeze());
    }

    #[test]
    fn signed_delta_clamps_instead_of_wrapping() {
        assert_eq!(signed_delta(10, 4), 6);
        assert_eq!(signed_delta(4, 10), -6);
        assert_eq!(signed_delta(7, 7), 0);
        assert_eq!(signed_delta(u64::MAX, 0), i64::MAX);
        assert_eq!(signed_delta(0, u64::MAX), -i64::MAX);
    }

    #[test]
    fn extra_passes_only_repeat_requested_regions() {
        use MemoryRegion::*;
        let elevated = |regions: &[MemoryRegion], freeze| drain_regions(regions, true, false, freeze);

        // Presets that request everything keep the full drain.
        let full = [WorkingSet, ModifiedList, StandbyList, CombineMemoryLists];
        for preset in [CleanPreset::Full, CleanPreset::Max, CleanPreset::Ultra] {
            assert_eq!(elevated(&preset.regions(), true), full, "{preset}");
            assert_eq!(elevated(&preset.regions(), false), [WorkingSet, CombineMemoryLists]);
        }
        // Presets and custom requests that avoid the global working-set flush never get one.
        assert_eq!(
            elevated(&CleanPreset::Gaming.regions(), true),
            [StandbyList, CombineMemoryLists]
        );
        assert_eq!(
            elevated(&CleanPreset::Safe.regions(), false),
            [SmartWorkingSet, CombineMemoryLists]
        );
        assert_eq!(elevated(&[SmartWorkingSet], true), [SmartWorkingSet]);
        assert!(elevated(&[DnsCache, StandbyPriority0], true).is_empty());

        assert_eq!(drain_regions(&[DnsCache], false, true, true), [SmartWorkingSet]);
        assert!(drain_regions(&[DnsCache, WorkingSet], false, false, true).is_empty());
    }

    #[test]
    fn exclusions_remove_every_global_working_set_step() {
        use MemoryRegion::{DnsCache, SmartWorkingSet, WorkingSet};
        for (mut regions, expected) in [
            (vec![WorkingSet, DnsCache], vec![SmartWorkingSet, DnsCache]),
            (vec![WorkingSet, SmartWorkingSet], vec![SmartWorkingSet]),
            (vec![SmartWorkingSet, WorkingSet], vec![SmartWorkingSet]),
            (vec![WorkingSet, WorkingSet], vec![SmartWorkingSet]),
            (vec![DnsCache], vec![DnsCache]),
        ] {
            use_smart_working_set(&mut regions);
            assert_eq!(regions, expected);
        }
    }

    #[test]
    fn a_clean_fails_only_when_every_executed_step_failed() {
        let req = CleanRequest {
            source: "test".into(),
            preset_label: "custom".into(),
            regions: vec![MemoryRegion::DnsCache; 3],
            dry_run: true,
            allow_freeze_regions: false,
            protect_foreground: true,
            last_app: None,
            excluded_processes: Vec::new(),
            trim_min_mb: 0,
            hard_trim: false,
            passes: 1,
            non_admin_fallback: false,
            adaptive_drain_ms: 0,
        };
        let mut report = execute_clean(&req, None).unwrap();
        assert!(report.ensure_any_succeeded().is_ok(), "dry run");

        // `(skipped, succeeded)` for each of the three steps.
        let mut outcome = |steps: [(bool, bool); 3]| {
            for (step, (skipped, succeeded)) in report.steps.iter_mut().zip(steps) {
                (step.skipped, step.succeeded) = (skipped, succeeded);
                step.detail = "access denied".into();
            }
            report.ensure_any_succeeded().map_err(|e| e.to_string())
        };
        const FAILED: (bool, bool) = (false, false);
        const OK: (bool, bool) = (false, true);
        const SKIPPED: (bool, bool) = (true, false);
        assert!(outcome([FAILED, OK, FAILED]).is_ok());
        assert!(outcome([SKIPPED; 3]).is_ok());
        assert!(outcome([SKIPPED, OK, SKIPPED]).is_ok());
        assert!(outcome([FAILED; 3]).is_err());
        // A step that was only skipped does not rescue the run.
        let error = outcome([SKIPPED, FAILED, (true, true)]).unwrap_err();
        assert!(error.contains("1 failed") && error.contains("access denied"), "{error}");

        report.steps.clear();
        assert!(report.ensure_any_succeeded().is_ok());
    }

    #[test]
    fn a_selection_that_needs_no_admin_is_not_extended() {
        let req = CleanRequest {
            source: "test".into(),
            preset_label: "custom".into(),
            regions: vec![MemoryRegion::DnsCache, MemoryRegion::SuspendedApps],
            dry_run: true,
            allow_freeze_regions: false,
            protect_foreground: true,
            last_app: None,
            excluded_processes: Vec::new(),
            trim_min_mb: 0,
            hard_trim: false,
            passes: 1,
            non_admin_fallback: true,
            adaptive_drain_ms: 0,
        };
        let report = execute_clean(&req, None).unwrap();
        let regions: Vec<_> = report.steps.iter().map(|s| s.region).collect();
        assert_eq!(regions, req.regions);
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn dry_run_reports_every_region_as_skipped_and_bounds_passes() {
        let req = CleanRequest {
            source: "test".into(),
            preset_label: "ultra".into(),
            regions: CleanPreset::Ultra.regions(),
            dry_run: true,
            allow_freeze_regions: true,
            protect_foreground: true,
            last_app: None,
            excluded_processes: Vec::new(),
            trim_min_mb: u64::MAX,
            hard_trim: true,
            passes: u32::MAX,
            non_admin_fallback: true,
            adaptive_drain_ms: u64::MAX,
        };
        let mut eco = EcoLedger::default();
        let report = execute_clean(&req, Some(&mut eco)).unwrap();
        assert_eq!(report.passes, MAX_PASSES);
        assert_eq!(report.steps.len(), 12);
        assert!(report
            .steps
            .iter()
            .all(|s| s.skipped && s.pass == 1 && s.delta_reclaimed_bytes == 0));
        assert_eq!(report.physical_reclaimed_bytes, 0);
        assert_eq!(report.standby_reclaimed_bytes, Some(0));
    }
}
