//! Real-time Memory Health scoring, bottleneck diagnostics, and reclaimability estimation.

use crate::error::Result;
use crate::winapi::memory::{query_memory_snapshot, MemorySnapshot};
use crate::winapi::processes::{ProcessMemoryInfo, ProcessScanner};
use std::fmt;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const LARGE_PROCESS_WS_THRESHOLD: u64 = 64 * MIB;
const MAX_BOTTLENECKS: usize = 7;

/// Zero-allocation byte formatter matching `crate::format::format_bytes`.
struct DisplayBytes(u64);

impl fmt::Display for DisplayBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const KIB: f64 = 1024.0;
        const MIB_F: f64 = KIB * 1024.0;
        const GIB_F: f64 = MIB_F * 1024.0;
        const TIB_F: f64 = GIB_F * 1024.0;

        let b = self.0 as f64;
        if b >= TIB_F {
            write!(f, "{:.2} TiB", b / TIB_F)
        } else if b >= GIB_F {
            write!(f, "{:.2} GiB", b / GIB_F)
        } else if b >= MIB_F {
            write!(f, "{:.1} MiB", b / MIB_F)
        } else if b >= KIB {
            write!(f, "{:.1} KiB", b / KIB)
        } else {
            write!(f, "{} B", self.0)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressureSeverity {
    Healthy,
    Moderate,
    High,
    Critical,
}

impl PressureSeverity {
    #[inline]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Moderate => "Moderate",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    #[inline]
    fn rank(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Moderate => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Bottleneck {
    pub category: String,
    pub severity: PressureSeverity,
    pub bytes_affected: u64,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct MemoryHealthReport {
    pub score: u8,
    pub grade: &'static str,
    pub severity: PressureSeverity,
    pub estimated_reclaimable_bytes: u64,
    pub suspended_app_count: usize,
    pub suspended_app_bytes: u64,
    pub memory_compression_bytes: u64,
    pub bottlenecks: Vec<Bottleneck>,
    pub recommended_command: String,
    pub snapshot: MemorySnapshot,
}

#[inline]
fn pct(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 / total as f64) * 100.0
    }
}

#[inline]
fn grade_for_score(score: u8) -> &'static str {
    match score {
        85.. => "A",
        70..=84 => "B",
        55..=69 => "C",
        40..=54 => "D",
        _ => "F",
    }
}

fn analyze_owned(snap: MemorySnapshot, procs: &[ProcessMemoryInfo]) -> MemoryHealthReport {
    let phys_total = snap.physical.total_bytes;
    let phys_pct = snap.physical.percent.clamp(0.0, 100.0);
    let commit_pct = snap.commit.percent.clamp(0.0, 100.0);

    let mut penalty: f64 = 0.0;
    let mut bottlenecks: Vec<Bottleneck> = Vec::with_capacity(MAX_BOTTLENECKS);

    // 1. Physical RAM pressure
    if phys_pct >= 90.0 {
        penalty += 30.0 + (phys_pct - 90.0).min(10.0);
        bottlenecks.push(Bottleneck {
            category: String::from("Physical RAM"),
            severity: PressureSeverity::Critical,
            bytes_affected: snap.physical.used_bytes,
            summary: format!(
                "Physical RAM critically full at {:.1}% ({} / {}, only {} available)",
                phys_pct,
                DisplayBytes(snap.physical.used_bytes),
                DisplayBytes(phys_total),
                DisplayBytes(snap.physical.available_bytes),
            ),
        });
    } else if phys_pct >= 80.0 {
        penalty += 18.0 + (phys_pct - 80.0) * 1.2;
        bottlenecks.push(Bottleneck {
            category: String::from("Physical RAM"),
            severity: PressureSeverity::High,
            bytes_affected: snap.physical.used_bytes,
            summary: format!(
                "High physical RAM usage at {:.1}% ({} used, {} available)",
                phys_pct,
                DisplayBytes(snap.physical.used_bytes),
                DisplayBytes(snap.physical.available_bytes),
            ),
        });
    } else if phys_pct >= 65.0 {
        penalty += 6.0 + (phys_pct - 65.0) * 0.8;
        bottlenecks.push(Bottleneck {
            category: String::from("Physical RAM"),
            severity: PressureSeverity::Moderate,
            bytes_affected: snap.physical.used_bytes,
            summary: format!(
                "Elevated physical RAM load at {:.1}% ({} used)",
                phys_pct,
                DisplayBytes(snap.physical.used_bytes),
            ),
        });
    } else if phys_pct >= 50.0 {
        penalty += (phys_pct - 50.0) * 0.4;
    }

    // 2. Commit Charge pressure (> 85% = severe virtual commit pressure)
    if commit_pct > 85.0 {
        penalty += 22.0 + ((commit_pct - 85.0) * 1.2).min(18.0);
        bottlenecks.push(Bottleneck {
            category: String::from("Commit Charge"),
            severity: PressureSeverity::Critical,
            bytes_affected: snap.commit.total_bytes,
            summary: format!(
                "Severe commit charge pressure at {:.1}% ({} / {}) — risk of allocation failures",
                commit_pct,
                DisplayBytes(snap.commit.total_bytes),
                DisplayBytes(snap.commit.limit_bytes),
            ),
        });
    } else if commit_pct >= 75.0 {
        penalty += 10.0 + (commit_pct - 75.0);
        bottlenecks.push(Bottleneck {
            category: String::from("Commit Charge"),
            severity: PressureSeverity::High,
            bytes_affected: snap.commit.total_bytes,
            summary: format!(
                "High commit charge at {:.1}% ({} / {})",
                commit_pct,
                DisplayBytes(snap.commit.total_bytes),
                DisplayBytes(snap.commit.limit_bytes),
            ),
        });
    } else if commit_pct >= 65.0 {
        penalty += (commit_pct - 65.0) * 0.6;
        bottlenecks.push(Bottleneck {
            category: String::from("Commit Charge"),
            severity: PressureSeverity::Moderate,
            bytes_affected: snap.commit.total_bytes,
            summary: format!(
                "Moderate commit charge at {:.1}% ({} committed)",
                commit_pct,
                DisplayBytes(snap.commit.total_bytes),
            ),
        });
    }

    // 3. Standby List bloat & 4. Modified Page List backlog
    let mut reclaimable_bytes: u64 = 0;

    if let Some(ref pl) = snap.page_lists {
        let standby_bytes = pl.standby_total_bytes;
        let standby_pct = pct(standby_bytes, phys_total);
        let free_and_zero = pl.free_bytes.saturating_add(pl.zeroed_bytes);
        let ram_tight = phys_pct >= 65.0 || (free_and_zero < 512 * MIB && phys_pct >= 50.0);

        // Windows counts this cache as available, so it only matters when little else is left.
        if ram_tight && (standby_pct > 45.0 || standby_bytes > 4 * GIB) {
            penalty += 12.0;
            bottlenecks.push(Bottleneck {
                category: String::from("Standby List"),
                severity: PressureSeverity::High,
                bytes_affected: standby_bytes,
                summary: format!(
                    "Heavy Standby List bloat: {} ({:.1}% of RAM) cached while memory is under load",
                    DisplayBytes(standby_bytes),
                    standby_pct,
                ),
            });
        } else if ram_tight && (standby_pct > 30.0 || standby_bytes > 2 * GIB) {
            penalty += 7.0;
            bottlenecks.push(Bottleneck {
                category: String::from("Standby List"),
                severity: PressureSeverity::Moderate,
                bytes_affected: standby_bytes,
                summary: format!(
                    "Standby List holding {} ({:.1}% of RAM)",
                    DisplayBytes(standby_bytes),
                    standby_pct,
                ),
            });
        }

        let modified_bytes = pl.modified_bytes;
        if modified_bytes > GIB {
            penalty += 15.0;
            bottlenecks.push(Bottleneck {
                category: String::from("Modified Page List"),
                severity: PressureSeverity::Critical,
                bytes_affected: modified_bytes,
                summary: format!(
                    "Severe Modified Page List backlog: {} waiting to flush to disk",
                    DisplayBytes(modified_bytes),
                ),
            });
        } else if modified_bytes > 512 * MIB {
            penalty += 10.0;
            bottlenecks.push(Bottleneck {
                category: String::from("Modified Page List"),
                severity: PressureSeverity::High,
                bytes_affected: modified_bytes,
                summary: format!(
                    "Large Modified Page List backlog: {} dirty pages pending writeback",
                    DisplayBytes(modified_bytes),
                ),
            });
        } else if modified_bytes > 256 * MIB {
            penalty += 6.0;
            bottlenecks.push(Bottleneck {
                category: String::from("Modified Page List"),
                severity: PressureSeverity::Moderate,
                bytes_affected: modified_bytes,
                summary: format!(
                    "Modified Page List backlog of {} (> 256 MiB)",
                    DisplayBytes(modified_bytes),
                ),
            });
        }

        let standby_p0 = pl.standby_by_priority_bytes[0];
        let standby_higher = standby_bytes.saturating_sub(standby_p0);
        reclaimable_bytes = standby_p0
            .saturating_add(standby_higher / 2)
            .saturating_add(modified_bytes);
    }

    // 5. Kernel Non-Paged Pool bloat (> 15% of RAM -> potential driver leak)
    let nonpaged_bytes = snap.kernel.nonpaged_bytes;
    let nonpaged_pct = pct(nonpaged_bytes, phys_total);
    if nonpaged_pct > 25.0 {
        penalty += 18.0;
        bottlenecks.push(Bottleneck {
            category: String::from("Kernel Non-Paged Pool"),
            severity: PressureSeverity::Critical,
            bytes_affected: nonpaged_bytes,
            summary: format!(
                "Kernel Non-Paged Pool at {} ({:.1}% of RAM) — strong indicator of a kernel driver memory leak",
                DisplayBytes(nonpaged_bytes),
                nonpaged_pct,
            ),
        });
    } else if nonpaged_pct > 15.0 {
        penalty += 12.0;
        bottlenecks.push(Bottleneck {
            category: String::from("Kernel Non-Paged Pool"),
            severity: PressureSeverity::High,
            bytes_affected: nonpaged_bytes,
            summary: format!(
                "Kernel Non-Paged Pool elevated at {} ({:.1}% of RAM) — potential driver memory leak",
                DisplayBytes(nonpaged_bytes),
                nonpaged_pct,
            ),
        });
    }

    // 6. Suspended UWP/idle apps & 7. Memory Compression process footprint (single pass)
    let mut suspended_app_count: usize = 0;
    let mut suspended_app_bytes: u64 = 0;
    let mut memory_compression_bytes: u64 = 0;
    let mut background_large_ws_bytes: u64 = 0;

    for p in procs {
        if p.name.eq_ignore_ascii_case("Memory Compression") {
            let footprint = if p.working_set_bytes > 0 {
                p.working_set_bytes
            } else {
                p.private_bytes
            };
            memory_compression_bytes = memory_compression_bytes.saturating_add(footprint);
        } else if p.is_suspended {
            suspended_app_count += 1;
            suspended_app_bytes = suspended_app_bytes.saturating_add(p.working_set_bytes);
        } else if p.working_set_bytes >= LARGE_PROCESS_WS_THRESHOLD && !p.is_foreground && p.pid > 4
        {
            background_large_ws_bytes =
                background_large_ws_bytes.saturating_add(p.working_set_bytes);
        }
    }

    if suspended_app_bytes >= GIB {
        penalty += 9.0;
        bottlenecks.push(Bottleneck {
            category: String::from("Suspended Apps"),
            severity: PressureSeverity::High,
            bytes_affected: suspended_app_bytes,
            summary: format!(
                "{} suspended app(s) hoarding {} of working set",
                suspended_app_count,
                DisplayBytes(suspended_app_bytes),
            ),
        });
    } else if suspended_app_bytes >= 256 * MIB
        || (suspended_app_count >= 5 && suspended_app_bytes >= 128 * MIB)
    {
        penalty += 5.0;
        bottlenecks.push(Bottleneck {
            category: String::from("Suspended Apps"),
            severity: PressureSeverity::Moderate,
            bytes_affected: suspended_app_bytes,
            summary: format!(
                "{} suspended app(s) retaining {} of idle working set",
                suspended_app_count,
                DisplayBytes(suspended_app_bytes),
            ),
        });
    }

    if memory_compression_bytes > 0 {
        let compression_pct = pct(memory_compression_bytes, phys_total);
        if memory_compression_bytes >= 2 * GIB || compression_pct >= 15.0 {
            penalty += 10.0;
            bottlenecks.push(Bottleneck {
                category: String::from("Memory Compression"),
                severity: PressureSeverity::High,
                bytes_affected: memory_compression_bytes,
                summary: format!(
                    "Memory Compression store grew to {} ({:.1}% of RAM), indicating sustained memory pressure",
                    DisplayBytes(memory_compression_bytes),
                    compression_pct,
                ),
            });
        } else if memory_compression_bytes >= 512 * MIB || compression_pct >= 8.0 {
            penalty += 5.0;
            bottlenecks.push(Bottleneck {
                category: String::from("Memory Compression"),
                severity: PressureSeverity::Moderate,
                bytes_affected: memory_compression_bytes,
                summary: format!(
                    "Memory Compression holding {} ({:.1}% of RAM) of compressed pages",
                    DisplayBytes(memory_compression_bytes),
                    compression_pct,
                ),
            });
        }
    }

    // Add suspended app WS + ~35% of non-foreground large process WS
    let bg_trim_estimate = ((background_large_ws_bytes as u128 * 35) / 100) as u64;
    reclaimable_bytes = reclaimable_bytes
        .saturating_add(suspended_app_bytes)
        .saturating_add(bg_trim_estimate);
    if phys_total > 0 {
        reclaimable_bytes = reclaimable_bytes.min(phys_total);
    }

    // Sort bottlenecks: highest severity first, then largest affected footprint
    if bottlenecks.len() > 1 {
        bottlenecks.sort_unstable_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| b.bytes_affected.cmp(&a.bytes_affected))
        });
    }

    let score = (100.0 - penalty).round().clamp(0.0, 100.0) as u8;
    let grade = grade_for_score(score);

    let top_severity = bottlenecks.first().map(|b| b.severity);
    let has_critical = top_severity == Some(PressureSeverity::Critical);
    let has_high = top_severity == Some(PressureSeverity::High);

    let severity = if score < 45 || (score < 60 && has_critical) {
        PressureSeverity::Critical
    } else if score < 65 || has_critical || (score < 75 && has_high) {
        PressureSeverity::High
    } else if score < 85 || !bottlenecks.is_empty() {
        PressureSeverity::Moderate
    } else {
        PressureSeverity::Healthy
    };

    // The command has to change something that the report lists. No cleanup lowers the commit
    // charge, the kernel pool or the compressed memory.
    let listed = |category: &str| bottlenecks.iter().any(|b| b.category == category);
    let ram = listed("Physical RAM");
    let standby = listed("Standby List");
    let modified = listed("Modified Page List");
    let recommended_command = String::from(if severity == PressureSeverity::Healthy {
        "No cleanup needed — memory is healthy"
    } else if !(ram || standby || modified || listed("Suspended Apps")) {
        "Close unused apps or restart Windows: a cleanup cannot lower any of these"
    } else if severity == PressureSeverity::Critical {
        "ramzero --elevate clean --preset ultra"
    } else if ram && severity == PressureSeverity::High {
        "ramzero --elevate clean --preset full"
    } else if modified {
        "ramzero --elevate clean --regions modified-list,standby-list"
    } else if standby {
        "ramzero --elevate clean --preset gaming"
    } else {
        "ramzero clean --preset safe"
    });

    MemoryHealthReport {
        score,
        grade,
        severity,
        estimated_reclaimable_bytes: reclaimable_bytes,
        suspended_app_count,
        suspended_app_bytes,
        memory_compression_bytes,
        bottlenecks,
        recommended_command,
        snapshot: snap,
    }
}

/// Analyze a pre-captured `MemorySnapshot` and process list to compute a 0–100 health score,
/// detected bottlenecks, estimated reclaimable memory, and an actionable recommendation.
pub fn analyze_with_snapshot(
    snap: &MemorySnapshot,
    procs: &[ProcessMemoryInfo],
) -> MemoryHealthReport {
    analyze_owned(snap.clone(), procs)
}

/// Capture live system memory and process state, then run full health & bottleneck analysis.
pub fn analyze_memory_health() -> Result<MemoryHealthReport> {
    let snap = query_memory_snapshot()?;
    let procs = ProcessScanner::new().scan()?;
    Ok(analyze_owned(snap, &procs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::format_bytes;
    use crate::winapi::memory::{
        CommitMemory, KernelMemory, PageListInfo, PhysicalMemory, SystemCacheMemory, SystemCounts,
    };

    fn make_snapshot(
        total_gib: u64,
        phys_used_pct: f64,
        commit_pct: f64,
        standby_mib: u64,
        modified_mib: u64,
        nonpaged_mib: u64,
    ) -> MemorySnapshot {
        let total_bytes = total_gib * GIB;
        let used_bytes = ((total_bytes as f64) * (phys_used_pct / 100.0)) as u64;
        let available_bytes = total_bytes.saturating_sub(used_bytes);
        let commit_limit = total_bytes + 4 * GIB;
        let commit_total = ((commit_limit as f64) * (commit_pct / 100.0)) as u64;
        let standby_bytes = standby_mib * MIB;
        let mut standby_by_priority_bytes = [0u64; 8];
        standby_by_priority_bytes[0] = standby_bytes / 4;
        standby_by_priority_bytes[5] = standby_bytes - standby_by_priority_bytes[0];

        MemorySnapshot {
            physical: PhysicalMemory {
                total_bytes,
                available_bytes,
                used_bytes,
                percent: phys_used_pct,
            },
            commit: CommitMemory {
                total_bytes: commit_total,
                limit_bytes: commit_limit,
                peak_bytes: commit_total,
                available_bytes: commit_limit.saturating_sub(commit_total),
                percent: commit_pct,
            },
            system_cache: SystemCacheMemory {
                current_bytes: 512 * MIB,
                peak_bytes: GIB,
                total_bytes,
                percent: pct(512 * MIB, total_bytes),
                page_fault_count: 100,
            },
            kernel: KernelMemory {
                total_bytes: nonpaged_mib * MIB + 512 * MIB,
                paged_bytes: 512 * MIB,
                nonpaged_bytes: nonpaged_mib * MIB,
            },
            pagefiles: Vec::new(),
            page_lists: Some(PageListInfo {
                zeroed_bytes: 2 * GIB,
                free_bytes: 512 * MIB,
                modified_bytes: modified_mib * MIB,
                modified_no_write_bytes: 0,
                modified_pagefile_bytes: 0,
                bad_bytes: 0,
                standby_total_bytes: standby_bytes,
                standby_by_priority_bytes,
                repurposed_by_priority_bytes: [0u64; 8],
            }),
            counts: SystemCounts {
                page_size: 4096,
                processes: 150,
                threads: 2000,
                handles: 60_000,
            },
        }
    }

    fn make_proc(
        pid: u32,
        name: &str,
        ws_mib: u64,
        is_foreground: bool,
        is_suspended: bool,
    ) -> ProcessMemoryInfo {
        ProcessMemoryInfo {
            pid,
            name: name.to_string(),
            working_set_bytes: ws_mib * MIB,
            private_bytes: ws_mib * MIB,
            peak_working_set_bytes: ws_mib * MIB,
            page_fault_count: 10,
            thread_count: 4,
            handle_count: 100,
            is_foreground,
            is_suspended,
        }
    }

    #[test]
    fn display_bytes_matches_format_bytes() {
        for &val in &[0, 512, 1024, 1536, MIB, 512 * MIB, GIB, 16 * GIB, 2 * 1024 * GIB] {
            assert_eq!(DisplayBytes(val).to_string(), format_bytes(val));
        }
    }

    #[test]
    fn healthy_snapshot_gets_grade_a_and_no_cleanup_recommendation() {
        let snap = make_snapshot(16, 35.0, 40.0, 1500, 48, 400);
        let procs = vec![
            make_proc(100, "Memory Compression", 120, false, false),
            make_proc(200, "game.exe", 2048, true, false),
            make_proc(300, "editor.exe", 400, false, false),
        ];

        let report = analyze_with_snapshot(&snap, &procs);
        assert!(report.score >= 85, "expected score >= 85, got {}", report.score);
        assert_eq!(report.grade, "A");
        assert_eq!(report.severity, PressureSeverity::Healthy);
        assert_eq!(report.severity.as_str(), "Healthy");
        assert!(report.bottlenecks.is_empty());
        assert_eq!(report.memory_compression_bytes, 120 * MIB);
        assert_eq!(report.suspended_app_count, 0);
        assert_eq!(
            report.recommended_command,
            "No cleanup needed — memory is healthy"
        );
    }

    #[test]
    fn critical_pressure_scores_f_and_recommends_ultra() {
        let snap = make_snapshot(16, 94.0, 91.0, 5000, 700, 600);
        let procs = vec![
            make_proc(100, "Memory Compression", 1536, false, false),
            make_proc(200, "uwp_app.exe", 600, false, true),
            make_proc(201, "browser.exe", 2000, false, false),
        ];

        let report = analyze_with_snapshot(&snap, &procs);
        assert!(report.score < 40, "expected score < 40, got {}", report.score);
        assert_eq!(report.grade, "F");
        assert_eq!(report.severity, PressureSeverity::Critical);
        assert_eq!(report.severity.as_str(), "Critical");
        assert_eq!(
            report.recommended_command,
            "ramzero --elevate clean --preset ultra"
        );
        assert_eq!(report.suspended_app_count, 1);
        assert_eq!(report.suspended_app_bytes, 600 * MIB);
        assert_eq!(report.memory_compression_bytes, 1536 * MIB);
        assert!(report.estimated_reclaimable_bytes > 0);

        let categories: Vec<&str> = report.bottlenecks.iter().map(|b| b.category.as_str()).collect();
        assert!(categories.contains(&"Physical RAM"));
        assert!(categories.contains(&"Commit Charge"));
        assert!(categories.contains(&"Standby List"));
        assert!(categories.contains(&"Modified Page List"));
        assert!(categories.contains(&"Suspended Apps"));
        assert!(categories.contains(&"Memory Compression"));
    }

    #[test]
    fn detects_kernel_nonpaged_pool_driver_leak() {
        // 3 GiB non-paged pool on a 16 GiB machine = 18.75% (> 15%)
        let snap = make_snapshot(16, 55.0, 50.0, 1000, 32, 3072);
        let report = analyze_with_snapshot(&snap, &[]);

        let pool_bn = report
            .bottlenecks
            .iter()
            .find(|b| b.category == "Kernel Non-Paged Pool")
            .expect("expected Kernel Non-Paged Pool bottleneck");
        assert_eq!(pool_bn.severity, PressureSeverity::High);
        assert_eq!(pool_bn.bytes_affected, 3072 * MIB);
        assert!(pool_bn.summary.to_ascii_lowercase().contains("driver"));
    }

    #[test]
    fn detects_modified_list_and_standby_bloat_and_estimates_reclaimable() {
        // 16 GiB RAM, 70% physical, 3 GiB standby, 400 MiB modified
        let snap = make_snapshot(16, 70.0, 60.0, 3072, 400, 300);
        let procs = vec![
            make_proc(101, "suspended1.exe", 300, false, true),
            make_proc(102, "bg_electron.exe", 1000, false, false),
            make_proc(103, "active_game.exe", 4000, true, false),
        ];

        let report = analyze_with_snapshot(&snap, &procs);
        assert!(report.bottlenecks.iter().any(|b| b.category == "Standby List"));
        assert!(report
            .bottlenecks
            .iter()
            .any(|b| b.category == "Modified Page List"));
        assert!(report.bottlenecks.iter().any(|b| b.category == "Suspended Apps"));

        // Reclaimable:
        // standby P0 (768 MiB) + 50% of higher standby (1152 MiB) + modified (400 MiB)
        // + suspended (300 MiB) + 35% of bg_electron (350 MiB) = 2970 MiB
        assert_eq!(report.estimated_reclaimable_bytes, 2970 * MIB);
    }

    #[test]
    fn a_large_cache_is_no_bottleneck_while_memory_is_available() {
        // 32 GiB RAM, half of it cache.
        let listed = |ram, commit| -> Vec<String> {
            let snap = make_snapshot(32, ram, commit, 16 * 1024, 100, 500);
            let report = analyze_with_snapshot(&snap, &[]);
            report.bottlenecks.into_iter().map(|b| b.category).collect()
        };
        assert!(listed(45.0, 60.0).is_empty());
        assert_eq!(listed(45.0, 80.0), ["Commit Charge"]);
        assert_eq!(listed(70.0, 60.0), ["Standby List", "Physical RAM"]);
    }

    #[test]
    fn recommended_command_changes_what_is_listed() {
        const NONE_HELPS: &str =
            "Close unused apps or restart Windows: a cleanup cannot lower any of these";
        // Physical RAM %, commit %, standby MiB and modified MiB on a PC with 16 GiB.
        for (ram, commit, standby, modified, command) in [
            (40.0, 78.0, 1000, 100, NONE_HELPS),
            (55.0, 50.0, 6000, 100, "ramzero --elevate clean --preset gaming"),
            (55.0, 50.0, 6000, 600, "ramzero --elevate clean --regions modified-list,standby-list"),
            (55.0, 50.0, 1000, 300, "ramzero --elevate clean --regions modified-list,standby-list"),
            (68.0, 50.0, 1000, 100, "ramzero clean --preset safe"),
            (85.0, 78.0, 1000, 100, "ramzero --elevate clean --preset full"),
        ] {
            let mut snap = make_snapshot(16, ram, commit, standby, modified, 400);
            if let Some(lists) = snap.page_lists.as_mut() {
                (lists.zeroed_bytes, lists.free_bytes) = (0, 0);
            }
            let report = analyze_with_snapshot(&snap, &[]);
            assert_eq!(report.recommended_command, command, "{:?}", report.bottlenecks);
        }
        let suspended = [make_proc(1, "a.exe", 300, false, true)];
        let report = analyze_with_snapshot(&make_snapshot(16, 40.0, 50.0, 1000, 100, 400), &suspended);
        assert_eq!(report.recommended_command, "ramzero clean --preset safe");
    }

    #[test]
    fn grade_boundaries_match_contract() {
        assert_eq!(grade_for_score(100), "A");
        assert_eq!(grade_for_score(85), "A");
        assert_eq!(grade_for_score(84), "B");
        assert_eq!(grade_for_score(70), "B");
        assert_eq!(grade_for_score(69), "C");
        assert_eq!(grade_for_score(55), "C");
        assert_eq!(grade_for_score(54), "D");
        assert_eq!(grade_for_score(40), "D");
        assert_eq!(grade_for_score(39), "F");
        assert_eq!(grade_for_score(0), "F");
    }

    #[test]
    fn zeroed_and_missing_data_scores_healthy_without_dividing_by_zero() {
        let mut snap = make_snapshot(0, 0.0, 0.0, 0, 0, 0);
        snap.commit.limit_bytes = 0;
        snap.page_lists = None;
        let report = analyze_with_snapshot(&snap, &[]);
        assert_eq!((report.score, report.grade), (100, "A"));
        assert_eq!(report.severity, PressureSeverity::Healthy);
        assert_eq!(report.estimated_reclaimable_bytes, 0);
    }

    #[test]
    fn saturated_inputs_clamp_score_and_reclaimable() {
        let mut snap = make_snapshot(16, 250.0, 100.0, 16 * 1024, 4096, 8192);
        if let Some(pl) = snap.page_lists.as_mut() {
            pl.modified_bytes = u64::MAX;
            pl.standby_total_bytes = u64::MAX;
        }
        let mut huge = make_proc(9, "Memory Compression", 0, false, false);
        huge.private_bytes = u64::MAX;
        let mut suspended = make_proc(10, "a.exe", 0, false, true);
        suspended.working_set_bytes = u64::MAX;
        let mut large = make_proc(11, "b.exe", 0, false, false);
        large.working_set_bytes = u64::MAX;

        let procs = [huge.clone(), huge, suspended.clone(), suspended, large.clone(), large];
        let report = analyze_with_snapshot(&snap, &procs);
        assert_eq!((report.score, report.grade), (0, "F"));
        assert_eq!(report.severity, PressureSeverity::Critical);
        assert_eq!(report.estimated_reclaimable_bytes, 16 * GIB);
        assert_eq!(report.bottlenecks.len(), MAX_BOTTLENECKS);
        assert_eq!(report.bottlenecks[0].severity, PressureSeverity::Critical);
    }

    #[test]
    fn full_commit_alone_is_at_least_high_severity() {
        let mut snap = make_snapshot(16, 40.0, 100.0, 0, 0, 0);
        snap.page_lists = None;
        let report = analyze_with_snapshot(&snap, &[]);
        assert_eq!(report.score, 60);
        assert_eq!(report.severity, PressureSeverity::High);
    }
}
