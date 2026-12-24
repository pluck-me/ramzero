//! Extended Windows NT / Kernel32 memory control primitives:
//! - Adaptive Modified Page List drain polling (`wait_for_modified_drain`)
//! - Eco-deprioritization via `SetProcessInformation(ProcessMemoryPriority)`

use crate::error::{MemError, Result};
use crate::winapi::nt::{
    nt_query_system_information, nt_success, SystemMemoryListInformation,
    STATUS_INFO_LENGTH_MISMATCH, SYSTEM_MEMORY_LIST_INFORMATION,
};
use crate::winapi::processes::ProcessScanner;
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const MODIFIED_SETTLED_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
const MIN_MEANINGFUL_DROP_BYTES: u64 = 1024 * 1024;
const DRAIN_POLL_INTERVAL_MS: u64 = 20;
const PLATEAU_POLL_LIMIT: u32 = 3;

const PROCESS_SET_INFORMATION: u32 = 0x0200;
const PROCESS_MEMORY_PRIORITY: u32 = 0;
const MEMORY_PRIORITY_VERY_LOW: u32 = 1;
const MEMORY_PRIORITY_NORMAL: u32 = 5;

const KERNEL32_W: &[u16] = &[
    b'k' as u16,
    b'e' as u16,
    b'r' as u16,
    b'n' as u16,
    b'e' as u16,
    b'l' as u16,
    b'3' as u16,
    b'2' as u16,
    b'.' as u16,
    b'd' as u16,
    b'l' as u16,
    b'l' as u16,
    0,
];

#[repr(C)]
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
struct MemoryPriorityInformation {
    memory_priority: u32,
}

#[repr(C)]
#[allow(dead_code)]
#[derive(Default)]
struct SystemInfo {
    dw_oem_id: u32,
    dw_page_size: u32,
    lp_minimum_application_address: usize,
    lp_maximum_application_address: usize,
    dw_active_processor_mask: usize,
    dw_number_of_processors: u32,
    dw_processor_type: u32,
    dw_allocation_granularity: u32,
    w_processor_level: u16,
    w_processor_revision: u16,
}

type SetProcessInformationFn = unsafe extern "system" fn(
    h_process: *mut c_void,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_size: u32,
) -> i32;

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    fn GetSystemInfo(lp_system_info: *mut SystemInfo);
    fn OpenProcess(
        dw_desired_access: u32,
        b_inherit_handle: i32,
        dw_process_id: u32,
    ) -> *mut c_void;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

static SET_PROCESS_INFO_FN: OnceLock<Option<SetProcessInformationFn>> = OnceLock::new();
static SYSTEM_PAGE_SIZE: OnceLock<u64> = OnceLock::new();
static MEM_LIST_INFO_SIZE: AtomicU32 =
    AtomicU32::new(size_of::<SystemMemoryListInformation>() as u32);

#[inline]
fn system_page_size() -> u64 {
    *SYSTEM_PAGE_SIZE.get_or_init(|| {
        let mut info = SystemInfo::default();
        unsafe {
            GetSystemInfo(&mut info);
        }
        if info.dw_page_size > 0 {
            info.dw_page_size as u64
        } else {
            4096
        }
    })
}

/// Lightweight single-syscall query of the Modified Page List size in bytes.
/// Queries `SystemMemoryListInformation` directly instead of building a full memory snapshot.
fn query_modified_list_bytes(page_size: u64) -> Option<u64> {
    let mut info = SystemMemoryListInformation::default();
    let mut ret_len = 0u32;
    let query_size = MEM_LIST_INFO_SIZE.load(Ordering::Relaxed);

    let mut status = unsafe {
        nt_query_system_information(
            SYSTEM_MEMORY_LIST_INFORMATION,
            &mut info as *mut SystemMemoryListInformation as *mut c_void,
            query_size,
            &mut ret_len,
        )
        .ok()?
    };

    // Fallback for Windows 7 where ModifiedPageCountPageFile did not exist (1 usize smaller)
    if status == STATUS_INFO_LENGTH_MISMATCH {
        let win7_size = (size_of::<SystemMemoryListInformation>() - size_of::<usize>()) as u32;
        if query_size != win7_size {
            status = unsafe {
                nt_query_system_information(
                    SYSTEM_MEMORY_LIST_INFORMATION,
                    &mut info as *mut SystemMemoryListInformation as *mut c_void,
                    win7_size,
                    &mut ret_len,
                )
                .ok()?
            };
            if nt_success(status) {
                MEM_LIST_INFO_SIZE.store(win7_size, Ordering::Relaxed);
            }
        }
    }

    if !nt_success(status) {
        return None;
    }

    Some((info.modified_page_count as u64).saturating_mul(page_size))
}

fn resolve_set_process_information() -> Result<SetProcessInformationFn> {
    let func = *SET_PROCESS_INFO_FN.get_or_init(|| unsafe {
        let hmod = GetModuleHandleW(KERNEL32_W.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let proc_ptr = GetProcAddress(hmod, c"SetProcessInformation".as_ptr().cast());
        if proc_ptr.is_null() {
            None
        } else {
            Some(std::mem::transmute::<*const c_void, SetProcessInformationFn>(proc_ptr))
        }
    });

    func.ok_or(MemError::UnsupportedOs {
        feature: "SetProcessInformation (ProcessMemoryPriority)",
        min_version: "Windows 8+",
    })
}

/// Outcome of polling the Windows Modified Page List until it drains or plateaus.
#[derive(Debug, Clone)]
pub struct DrainResult {
    pub initial_modified_bytes: u64,
    pub final_modified_bytes: u64,
    pub drained_bytes: u64,
    pub wait_ms: u64,
    pub settled: bool,
}

/// Evaluate a single drain polling step. Returns `true` when the modified list has settled.
#[inline]
fn evaluate_drain_step(prev_modified: u64, current_modified: u64, plateau_polls: &mut u32) -> bool {
    if current_modified <= MODIFIED_SETTLED_THRESHOLD_BYTES {
        return true;
    }

    let drop_bytes = prev_modified.saturating_sub(current_modified);
    if drop_bytes < MIN_MEANINGFUL_DROP_BYTES {
        *plateau_polls += 1;
        *plateau_polls >= PLATEAU_POLL_LIMIT
    } else {
        *plateau_polls = 0;
        false
    }
}

/// Poll the Modified Page List every 20 ms up to `max_wait_ms` until it drops to <= 64 MiB
/// or plateaus for 3 consecutive polls (< 1 MiB decrease per poll).
pub fn wait_for_modified_drain(max_wait_ms: u64) -> DrainResult {
    if max_wait_ms == 0 {
        return DrainResult {
            initial_modified_bytes: 0,
            final_modified_bytes: 0,
            drained_bytes: 0,
            wait_ms: 0,
            settled: true,
        };
    }

    let page_size = system_page_size();
    let Some(initial_modified_bytes) = query_modified_list_bytes(page_size) else {
        return DrainResult {
            initial_modified_bytes: 0,
            final_modified_bytes: 0,
            drained_bytes: 0,
            wait_ms: 0,
            settled: true,
        };
    };

    if initial_modified_bytes <= MODIFIED_SETTLED_THRESHOLD_BYTES {
        return DrainResult {
            initial_modified_bytes,
            final_modified_bytes: initial_modified_bytes,
            drained_bytes: 0,
            wait_ms: 0,
            settled: true,
        };
    }

    let start = Instant::now();
    let max_wait = Duration::from_millis(max_wait_ms);
    let poll_interval = Duration::from_millis(DRAIN_POLL_INTERVAL_MS);
    let mut prev_modified = initial_modified_bytes;
    let mut final_modified = initial_modified_bytes;
    let mut plateau_polls: u32 = 0;
    let mut settled = false;

    loop {
        let elapsed = start.elapsed();
        if elapsed >= max_wait {
            break;
        }

        let remaining = max_wait.saturating_sub(elapsed);
        std::thread::sleep(remaining.min(poll_interval));

        let Some(current_modified) = query_modified_list_bytes(page_size) else {
            settled = true;
            break;
        };

        final_modified = current_modified;

        if evaluate_drain_step(prev_modified, current_modified, &mut plateau_polls) {
            settled = true;
            break;
        }

        prev_modified = current_modified;
    }

    let wait_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let drained_bytes = initial_modified_bytes.saturating_sub(final_modified);

    DrainResult {
        initial_modified_bytes,
        final_modified_bytes: final_modified,
        drained_bytes,
        wait_ms,
        settled,
    }
}

/// Summary of a background process memory priority deprioritization sweep.
#[derive(Debug, Clone)]
pub struct PrioritySweepReport {
    pub lowered_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub targets: Vec<(u32, String)>,
}

#[inline]
fn strip_exe_suffix(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
        &s[..bytes.len() - 4]
    } else {
        s
    }
}

#[inline]
fn is_excluded(name: &str, excluded: &[String]) -> bool {
    if excluded.is_empty() {
        return false;
    }
    let name_stem = strip_exe_suffix(name);
    excluded
        .iter()
        .any(|ex| strip_exe_suffix(ex).eq_ignore_ascii_case(name_stem))
}

fn set_pid_memory_priority(
    set_info: SetProcessInformationFn,
    pid: u32,
    priority: u32,
) -> std::result::Result<(), (&'static str, u32)> {
    unsafe {
        let handle = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        if handle.is_null() {
            return Err(("OpenProcess(PROCESS_SET_INFORMATION)", GetLastError()));
        }

        let mut info = MemoryPriorityInformation {
            memory_priority: priority,
        };

        let ok = set_info(
            handle,
            PROCESS_MEMORY_PRIORITY,
            &mut info as *mut MemoryPriorityInformation as *mut c_void,
            size_of::<MemoryPriorityInformation>() as u32,
        );
        let err = if ok == 0 { GetLastError() } else { 0 };

        CloseHandle(handle);

        if ok != 0 {
            Ok(())
        } else {
            Err(("SetProcessInformation(ProcessMemoryPriority)", err))
        }
    }
}

/// Lower the Windows memory priority of idle/background processes to `MEMORY_PRIORITY_VERY_LOW`
/// so the Memory Manager evicts background pages before active foreground apps or games.
pub fn lower_background_memory_priority(
    excluded: &[String],
    protect_foreground: bool,
    min_ws_bytes: u64,
    dry_run: bool,
) -> Result<PrioritySweepReport> {
    let set_info = if dry_run {
        None
    } else {
        Some(resolve_set_process_information()?)
    };

    let self_pid = std::process::id();
    let procs = ProcessScanner::new().scan()?;

    let mut report = PrioritySweepReport {
        lowered_count: 0,
        skipped_count: 0,
        failed_count: 0,
        targets: Vec::with_capacity(procs.len().min(32)),
    };

    for proc_info in procs {
        if proc_info.pid <= 4 || proc_info.pid == self_pid {
            continue;
        }

        if !proc_info.is_suspended && proc_info.working_set_bytes < min_ws_bytes {
            continue;
        }

        if protect_foreground && proc_info.is_foreground {
            report.skipped_count += 1;
            continue;
        }

        if is_excluded(&proc_info.name, excluded) {
            report.skipped_count += 1;
            continue;
        }

        if let Some(func) = set_info {
            match set_pid_memory_priority(func, proc_info.pid, MEMORY_PRIORITY_VERY_LOW) {
                Ok(()) => {
                    report.lowered_count += 1;
                    report.targets.push((proc_info.pid, proc_info.name));
                }
                Err(_) => {
                    report.failed_count += 1;
                }
            }
        } else {
            report.lowered_count += 1;
            report.targets.push((proc_info.pid, proc_info.name));
        }
    }

    Ok(report)
}

/// Restore a specific process's memory priority back to `MEMORY_PRIORITY_NORMAL` (5).
pub fn restore_process_memory_priority(pid: u32) -> Result<()> {
    let set_info = resolve_set_process_information()?;
    set_pid_memory_priority(set_info, pid, MEMORY_PRIORITY_NORMAL).map_err(|(operation, code)| {
        MemError::Win32 { operation, code }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_priority_info_layout_is_4_bytes() {
        assert_eq!(size_of::<MemoryPriorityInformation>(), 4);
    }

    #[test]
    fn kernel32_wide_constant_matches_utf16_nul_terminated() {
        let expected: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        assert_eq!(KERNEL32_W, expected.as_slice());
    }

    #[test]
    fn zero_max_wait_returns_settled_immediately() {
        let res = wait_for_modified_drain(0);
        assert!(res.settled);
        assert_eq!(res.wait_ms, 0);
        assert_eq!(res.drained_bytes, 0);
    }

    #[test]
    fn drain_step_settles_at_or_below_64_mib() {
        let mut plateau = 0;
        assert!(evaluate_drain_step(
            128 * 1024 * 1024,
            64 * 1024 * 1024,
            &mut plateau
        ));
        assert!(evaluate_drain_step(
            128 * 1024 * 1024,
            32 * 1024 * 1024,
            &mut plateau
        ));
    }

    #[test]
    fn drain_step_settles_after_three_plateau_polls_and_resets_on_progress() {
        let mib = 1024 * 1024;
        let mut plateau = 0;

        // 2 plateau polls (< 1 MiB drop)
        assert!(!evaluate_drain_step(
            200 * mib,
            200 * mib - 512 * 1024,
            &mut plateau
        ));
        assert_eq!(plateau, 1);
        assert!(!evaluate_drain_step(200 * mib, 200 * mib, &mut plateau));
        assert_eq!(plateau, 2);

        // Meaningful drop (>= 1 MiB) resets plateau counter
        assert!(!evaluate_drain_step(200 * mib, 195 * mib, &mut plateau));
        assert_eq!(plateau, 0);

        // 3 consecutive plateau polls trigger settlement
        assert!(!evaluate_drain_step(195 * mib, 195 * mib, &mut plateau));
        assert!(!evaluate_drain_step(
            195 * mib,
            195 * mib - 100,
            &mut plateau
        ));
        assert!(evaluate_drain_step(195 * mib, 195 * mib, &mut plateau));
        assert_eq!(plateau, 3);
    }

    #[test]
    fn exclusion_matching_is_case_and_extension_insensitive() {
        let excluded = vec!["Discord.EXE".to_string(), "steam".to_string()];
        assert!(is_excluded("Discord.exe", &excluded));
        assert!(is_excluded("STEAM.EXE", &excluded));
        assert!(is_excluded("discord", &excluded));
        assert!(!is_excluded("chrome.exe", &excluded));
        assert_eq!(strip_exe_suffix("アプリ.ExE"), "アプリ");
        assert_eq!(strip_exe_suffix("ab"), "ab");
    }
}
