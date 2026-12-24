//! Extended Windows NT / Kernel32 memory control primitives:
//! - Adaptive Modified Page List drain polling (`wait_for_modified_drain`)
//! - Eco-deprioritization via `SetProcessInformation(ProcessMemoryPriority)`, undone by `EcoLedger`

use crate::error::{MemError, Result};
use crate::winapi::nt::{
    nt_query_system_information, nt_success, SystemMemoryListInformation,
    STATUS_INFO_LENGTH_MISMATCH, SYSTEM_MEMORY_LIST_INFORMATION,
};
use crate::winapi::processes::{get_foreground_pid, ProcessScanner};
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
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const PROCESS_MEMORY_PRIORITY: u32 = 0;
const STILL_ACTIVE: u32 = 259;
const MEMORY_PRIORITY_VERY_LOW: u32 = 1;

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

/// `GetProcessInformation` and `SetProcessInformation` share this signature.
type ProcessInformationFn = unsafe extern "system" fn(
    h_process: *mut c_void,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_size: u32,
) -> i32;

#[derive(Clone, Copy)]
struct PriorityApi {
    get: ProcessInformationFn,
    set: ProcessInformationFn,
}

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
    fn GetProcessTimes(
        h_process: *mut c_void,
        lp_creation_time: *mut u64,
        lp_exit_time: *mut u64,
        lp_kernel_time: *mut u64,
        lp_user_time: *mut u64,
    ) -> i32;
    fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    fn QueryFullProcessImageNameW(
        h_process: *mut c_void,
        dw_flags: u32,
        lp_exe_name: *mut u16,
        lpdw_size: *mut u32,
    ) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

static PRIORITY_API: OnceLock<Option<PriorityApi>> = OnceLock::new();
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

fn priority_api() -> Result<PriorityApi> {
    let api = *PRIORITY_API.get_or_init(|| unsafe {
        let hmod = GetModuleHandleW(KERNEL32_W.as_ptr());
        if hmod.is_null() {
            return None;
        }
        let resolve = |name: &std::ffi::CStr| {
            let address = GetProcAddress(hmod, name.as_ptr().cast());
            (!address.is_null())
                .then(|| std::mem::transmute::<*const c_void, ProcessInformationFn>(address))
        };
        Some(PriorityApi {
            get: resolve(c"GetProcessInformation")?,
            set: resolve(c"SetProcessInformation")?,
        })
    });

    api.ok_or(MemError::UnsupportedOs {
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

/// An open process, closed on drop.
struct Process(*mut c_void);

impl Drop for Process {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

impl Process {
    fn open(access: u32, pid: u32) -> Option<Self> {
        let handle = unsafe { OpenProcess(access, 0, pid) };
        (!handle.is_null()).then_some(Self(handle))
    }

    /// Creation time, which tells a process from a later one that got the same id.
    fn created(&self) -> Option<u64> {
        let [mut created, mut exited, mut kernel, mut user] = [0u64; 4];
        let ok =
            unsafe { GetProcessTimes(self.0, &mut created, &mut exited, &mut kernel, &mut user) };
        (ok != 0).then_some(created)
    }

    /// An ended process can still be opened while another program holds a handle to it.
    fn has_ended(&self) -> bool {
        let mut code = 0;
        unsafe { GetExitCodeProcess(self.0, &mut code) != 0 && code != STILL_ACTIVE }
    }

    /// File name of the executable, such as `chrome.exe`.
    fn name(&self) -> Option<String> {
        let mut path = [0u16; 1024];
        let mut len = path.len() as u32;
        if unsafe { QueryFullProcessImageNameW(self.0, 0, path.as_mut_ptr(), &mut len) } == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(path.get(..len as usize)?);
        path.rsplit('\\').next().map(str::to_string)
    }

    fn memory_priority(&self, api: PriorityApi) -> Option<u32> {
        let mut info = MemoryPriorityInformation { memory_priority: 0 };
        let info_ptr = (&mut info as *mut MemoryPriorityInformation).cast();
        let size = size_of::<MemoryPriorityInformation>() as u32;
        let ok = unsafe { (api.get)(self.0, PROCESS_MEMORY_PRIORITY, info_ptr, size) };
        (ok != 0).then_some(info.memory_priority)
    }

    fn set_memory_priority(&self, api: PriorityApi, priority: u32) -> bool {
        let mut info = MemoryPriorityInformation {
            memory_priority: priority,
        };
        let info_ptr = (&mut info as *mut MemoryPriorityInformation).cast();
        let size = size_of::<MemoryPriorityInformation>() as u32;
        unsafe { (api.set)(self.0, PROCESS_MEMORY_PRIORITY, info_ptr, size) != 0 }
    }
}

/// A process at Eco priority and the priority it had before.
#[derive(Debug)]
struct Lowered {
    pid: u32,
    created: u64,
    name: String,
    priority: u32,
}

impl Lowered {
    /// Undo the change, unless the process is gone or has picked another priority itself.
    fn restore(&self) {
        let Ok(api) = priority_api() else {
            return;
        };
        let access = PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION;
        if let Some(process) = Process::open(access, self.pid) {
            if process.created() == Some(self.created)
                && process.memory_priority(api) == Some(MEMORY_PRIORITY_VERY_LOW)
            {
                process.set_memory_priority(api, self.priority);
            }
        }
    }
}

/// Processes that are at Eco memory priority because of RamZero. Windows never raises the priority
/// again by itself, so whoever cleans keeps this for as long as it runs: an app is restored once
/// the user switches to it, and dropping the ledger restores the rest.
#[derive(Debug, Default)]
pub struct EcoLedger(Vec<Lowered>);

impl EcoLedger {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Take over the processes of another ledger.
    pub fn absorb(&mut self, mut other: Self) {
        self.forget_exited();
        self.0.append(&mut other.0);
    }

    /// Drop the entries of processes that have ended, so a long run does not collect them.
    fn forget_exited(&mut self) {
        self.0.retain(|lowered| {
            Process::open(PROCESS_QUERY_LIMITED_INFORMATION, lowered.pid)
                .is_some_and(|p| p.created() == Some(lowered.created) && !p.has_ended())
        });
    }

    /// Restore the app in the foreground, including its helper processes of the same name.
    pub fn restore_foreground(&mut self) {
        if self.0.is_empty() {
            return;
        }
        let name = get_foreground_pid()
            .and_then(|pid| Process::open(PROCESS_QUERY_LIMITED_INFORMATION, pid)?.name());
        if let Some(name) = name {
            self.restore_named(&name);
        }
    }

    fn restore_named(&mut self, name: &str) {
        self.0.retain(|lowered| {
            let other = !lowered.name.eq_ignore_ascii_case(name);
            if !other {
                lowered.restore();
            }
            other
        });
    }

    /// Lower one process. `Some(false)` when it already is at the lowest priority, by an earlier
    /// cleanup or its own choice, and `None` when it cannot be changed.
    fn lower(&mut self, api: PriorityApi, pid: u32, name: &str) -> Option<bool> {
        let access = PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION;
        let process = Process::open(access, pid)?;
        let priority = process.memory_priority(api)?;
        if priority <= MEMORY_PRIORITY_VERY_LOW {
            return Some(false);
        }
        let created = process.created()?;
        if !process.set_memory_priority(api, MEMORY_PRIORITY_VERY_LOW) {
            return None;
        }
        self.0.push(Lowered {
            pid,
            created,
            name: name.to_string(),
            priority,
        });
        Some(true)
    }
}

impl Drop for EcoLedger {
    fn drop(&mut self) {
        for lowered in &self.0 {
            lowered.restore();
        }
    }
}

/// Lower the Windows memory priority of idle/background processes to `MEMORY_PRIORITY_VERY_LOW`
/// so the Memory Manager evicts background pages before active foreground apps or games.
/// `ledger` restores them later.
pub fn lower_background_memory_priority(
    excluded: &[String],
    protect_foreground: bool,
    min_ws_bytes: u64,
    ledger: &mut EcoLedger,
) -> Result<PrioritySweepReport> {
    let api = priority_api()?;
    let self_pid = std::process::id();
    let procs = ProcessScanner::new().scan()?;
    // Browsers and many other apps do most of their work in helper processes of the same name.
    let foreground = procs
        .iter()
        .find(|p| protect_foreground && p.is_foreground)
        .map(|p| p.name.as_str());

    ledger.forget_exited();
    let mut report = PrioritySweepReport {
        lowered_count: 0,
        skipped_count: 0,
        failed_count: 0,
    };

    for proc_info in &procs {
        if proc_info.pid <= 4 || proc_info.pid == self_pid {
            continue;
        }

        if !proc_info.is_suspended && proc_info.working_set_bytes < min_ws_bytes {
            continue;
        }

        if foreground.is_some_and(|name| proc_info.name.eq_ignore_ascii_case(name))
            || is_excluded(&proc_info.name, excluded)
        {
            report.skipped_count += 1;
            continue;
        }

        match ledger.lower(api, proc_info.pid, &proc_info.name) {
            Some(true) => report.lowered_count += 1,
            Some(false) => report.skipped_count += 1,
            None => report.failed_count += 1,
        }
    }

    Ok(report)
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

    /// `cmd /c pause` waits quietly until its input closes.
    struct Idle(std::process::Child);

    impl Idle {
        fn start() -> Self {
            use std::os::windows::process::CommandExt;
            use std::process::{Command, Stdio};
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let child = Command::new("cmd.exe")
                .args(["/c", "pause"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
            Self(child.unwrap())
        }

        fn open(&self) -> Process {
            let access = PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION;
            Process::open(access, self.0.id()).unwrap()
        }

        fn priority(&self) -> u32 {
            self.open().memory_priority(priority_api().unwrap()).unwrap()
        }

        fn set_priority(&self, priority: u32) {
            assert!(self.open().set_memory_priority(priority_api().unwrap(), priority));
        }
    }

    impl Drop for Idle {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn eco_priority_is_undone_per_app_and_on_drop() {
        let api = priority_api().unwrap();
        let (first, second) = (Idle::start(), Idle::start());
        let normal = first.priority();
        assert!(normal > MEMORY_PRIORITY_VERY_LOW);
        assert_eq!(first.open().name().unwrap().to_ascii_lowercase(), "cmd.exe");

        let mut ledger = EcoLedger::default();
        assert_eq!(ledger.lower(api, first.0.id(), "first.exe"), Some(true));
        let mut later = EcoLedger::default();
        assert_eq!(later.lower(api, second.0.id(), "second.exe"), Some(true));
        // A second cleanup must not take the lowered priority for the original one.
        assert_eq!(later.lower(api, first.0.id(), "first.exe"), Some(false));
        ledger.absorb(later);
        let low = MEMORY_PRIORITY_VERY_LOW;
        assert_eq!((first.priority(), second.priority()), (low, low));

        ledger.restore_named("FIRST.EXE");
        assert_eq!((first.priority(), second.priority()), (normal, low));
        drop(ledger);
        assert_eq!((first.priority(), second.priority()), (normal, normal));
    }

    #[test]
    fn eco_restore_leaves_other_processes_and_choices_alone() {
        let api = priority_api().unwrap();
        let idle = Idle::start();
        let normal = idle.priority();

        // The app picked a priority of its own in the meantime.
        let mut ledger = EcoLedger::default();
        ledger.lower(api, idle.0.id(), "idle.exe").unwrap();
        idle.set_priority(3);
        drop(ledger);
        assert_eq!(idle.priority(), 3);

        // The id now belongs to a process that started later and is low by its own choice.
        idle.set_priority(normal);
        let mut ledger = EcoLedger::default();
        ledger.lower(api, idle.0.id(), "idle.exe").unwrap();
        ledger.0[0].created -= 1;
        drop(ledger);
        assert_eq!(idle.priority(), MEMORY_PRIORITY_VERY_LOW);
    }

    #[test]
    fn eco_ledger_forgets_processes_that_ended() {
        let api = priority_api().unwrap();
        let (ended, running) = (Idle::start(), Idle::start());
        let mut ledger = EcoLedger::default();
        ledger.lower(api, ended.0.id(), "ended.exe").unwrap();
        ledger.lower(api, running.0.id(), "running.exe").unwrap();
        drop(ended);
        ledger.absorb(EcoLedger::default());
        let names: Vec<&str> = ledger.0.iter().map(|lowered| lowered.name.as_str()).collect();
        assert_eq!(names, ["running.exe"]);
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
