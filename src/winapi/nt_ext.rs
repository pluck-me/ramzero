//! Extended Windows NT / Kernel32 memory control primitives:
//! - Adaptive Modified Page List drain polling (`wait_for_modified_drain`)
//! - Eco-deprioritization via `SetProcessInformation(ProcessMemoryPriority)`, undone by `EcoLedger`

use crate::error::{MemError, Result};
use crate::winapi::nt::{
    nt_query_system_information, nt_success, process_io_priority, SystemMemoryListInformation,
    STATUS_INFO_LENGTH_MISMATCH, SYSTEM_MEMORY_LIST_INFORMATION,
};
use crate::winapi::processes::{
    app_of, get_foreground_pid, is_listed, list_processes_memory, AppTree, ProcessMemoryInfo,
};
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
        lp_creation_time: *mut i64,
        lp_exit_time: *mut i64,
        lp_kernel_time: *mut i64,
        lp_user_time: *mut i64,
    ) -> i32;
    fn GetSystemTimeAsFileTime(lp_system_time_as_file_time: *mut i64);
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
    fn created(&self) -> Option<i64> {
        let [mut created, mut exited, mut kernel, mut user] = [0i64; 4];
        let ok =
            unsafe { GetProcessTimes(self.0, &mut created, &mut exited, &mut kernel, &mut user) };
        (ok != 0).then_some(created)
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

    /// Whether it is at the lowest priority without its own doing. A program that switches to the
    /// background mode of Windows gets that priority too, together with the lowest I/O priority.
    fn is_at_eco(&self, api: PriorityApi) -> bool {
        self.memory_priority(api) == Some(MEMORY_PRIORITY_VERY_LOW)
            && process_io_priority(self.0) != Some(0)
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

/// Give a process its memory priority back, unless it is gone or has picked one itself.
fn restore(pid: u32, created: i64, priority: u32) {
    let Ok(api) = priority_api() else {
        return;
    };
    let access = PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION;
    if let Some(process) = Process::open(access, pid) {
        if process.created() == Some(created) && process.is_at_eco(api) {
            process.set_memory_priority(api, priority);
        }
    }
}

/// A process at Eco priority and the priority it had before.
#[derive(Debug)]
struct Lowered {
    pid: u32,
    created: i64,
    /// The apps that it is a part of, itself first.
    apps: Vec<u64>,
    priority: u32,
    /// When it was lowered.
    since: i64,
}

/// The processes in `procs` that got Eco priority from a lowered one, and the priority to give
/// back. Windows starts a process with the memory priority of its parent, so this is everything
/// that a lowered process has started since then, directly or through other processes.
fn heirs<'a>(
    lowered: &[Lowered],
    procs: &'a [ProcessMemoryInfo],
) -> Vec<(&'a ProcessMemoryInfo, u32)> {
    let first = lowered.iter().map(|l| l.since).min().unwrap_or(i64::MAX);
    let mut heirs: Vec<(&ProcessMemoryInfo, u32)> = Vec::new();
    loop {
        let known = heirs.len();
        for p in procs.iter().filter(|p| p.created >= first) {
            if heirs.iter().any(|(heir, _)| heir.pid == p.pid)
                || lowered.iter().any(|l| (l.pid, l.created) == (p.pid, p.created))
            {
                continue;
            }
            // If a newer process has the id of the parent, the parent has ended.
            let parent = procs.iter().find(|q| q.pid == p.parent_pid && q.created <= p.created);
            let lowered_parent = lowered.iter().find(|l| {
                l.pid == p.parent_pid
                    && parent.map_or(l.created <= p.created, |q| q.created == l.created)
            });
            let priority = match (lowered_parent, parent) {
                (Some(l), _) => (p.created >= l.since).then_some(l.priority),
                (None, Some(q)) => heirs.iter().find(|(heir, _)| heir.pid == q.pid).map(|h| h.1),
                // Nothing tells who started a parent that has ended. Hardly any program picks the
                // lowest priority itself, but launchers and installers often end like this.
                (None, None) => Some(MEMORY_PRIORITY_NORMAL),
            };
            if let Some(priority) = priority {
                heirs.push((p, priority));
            }
        }
        // A child can be in the list before its parent.
        if heirs.len() == known {
            return heirs;
        }
    }
}

/// Processes that are at Eco memory priority because of RamZero. Windows never raises the priority
/// again by itself, so whoever cleans keeps this for as long as it runs: an app is restored once
/// the user switches to it, and dropping the ledger restores the rest.
#[derive(Debug, Default)]
pub struct EcoLedger {
    lowered: Vec<Lowered>,
    /// Start time of the last app in front that was at Eco without being in the ledger.
    looked_up: Option<i64>,
}

impl EcoLedger {
    pub fn is_empty(&self) -> bool {
        self.lowered.is_empty()
    }

    /// Take over the processes of another ledger.
    pub fn absorb(&mut self, mut other: Self) {
        self.lowered.append(&mut other.lowered);
        if self.is_empty() {
            return;
        }
        if let Ok(procs) = list_processes_memory() {
            self.settle(&procs);
        }
    }

    /// Restore the heirs, and drop the entries of processes that have ended, so a long run does
    /// not collect them.
    fn settle(&mut self, procs: &[ProcessMemoryInfo]) {
        self.restore_heirs(procs);
        self.lowered.retain(|l| procs.iter().any(|p| (p.pid, p.created) == (l.pid, l.created)));
    }

    /// Eco is for the processes that a cleanup picked, not for what those start later.
    fn restore_heirs(&self, procs: &[ProcessMemoryInfo]) {
        for (heir, priority) in heirs(&self.lowered, procs) {
            restore(heir.pid, heir.created, priority);
        }
    }

    /// Restore the entries that `pick` selects, then all heirs, and drop these entries. Returns
    /// whether there were any.
    fn restore_picked(&mut self, pick: impl Fn(&Lowered) -> bool) -> bool {
        let mut any = false;
        for l in self.lowered.iter().filter(|l| pick(l)) {
            restore(l.pid, l.created, l.priority);
            any = true;
        }
        if any {
            // The scan comes second. What they start after their restore is no heir any more.
            if let Ok(procs) = list_processes_memory() {
                self.restore_heirs(&procs);
            }
            self.lowered.retain(|l| !pick(l));
        }
        any
    }

    /// Restore the app in the foreground with all its processes.
    pub fn restore_foreground(&mut self) {
        if self.is_empty() {
            return;
        }
        let process = get_foreground_pid()
            .and_then(|pid| Process::open(PROCESS_QUERY_LIMITED_INFORMATION, pid));
        if let Some(process) = process {
            self.restore_app(&process);
        }
    }

    fn restore_app(&mut self, process: &Process) {
        if process.name().is_some_and(|name| self.restore_named(&name)) {
            return;
        }
        // Explorer starts most programs, so the app can be the heir of one that is not in front.
        // One scan is enough. If the app is still at Eco after that, it has picked this itself.
        let at_eco = priority_api().is_ok_and(|api| process.is_at_eco(api));
        if at_eco && self.looked_up != process.created() {
            self.looked_up = process.created();
            if let Ok(procs) = list_processes_memory() {
                self.restore_heirs(&procs);
            }
        }
    }

    fn restore_named(&mut self, name: &str) -> bool {
        let app = app_of(name);
        self.restore_picked(|l| l.apps.contains(&app))
    }

    /// Lower one process. `Some(false)` when it already is at the lowest priority, by an earlier
    /// cleanup or its own choice, and `None` when it cannot be changed.
    fn lower(&mut self, api: PriorityApi, pid: u32, apps: Vec<u64>) -> Option<bool> {
        let access = PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION;
        let process = Process::open(access, pid)?;
        let priority = process.memory_priority(api)?;
        if priority <= MEMORY_PRIORITY_VERY_LOW {
            return Some(false);
        }
        let created = process.created()?;
        let mut since = 0;
        unsafe {
            GetSystemTimeAsFileTime(&mut since);
        }
        if !process.set_memory_priority(api, MEMORY_PRIORITY_VERY_LOW) {
            return None;
        }
        self.lowered.push(Lowered {
            pid,
            created,
            apps,
            priority,
            since,
        });
        Some(true)
    }
}

impl Drop for EcoLedger {
    fn drop(&mut self) {
        self.restore_picked(|_| true);
    }
}

/// Lower the Windows memory priority of idle/background processes to `MEMORY_PRIORITY_VERY_LOW`
/// so the Memory Manager evicts background pages before active foreground apps or games.
/// `last_app` is protected like the app in the foreground. `ledger` restores them later.
pub fn lower_background_memory_priority(
    excluded: &[String],
    protect_foreground: bool,
    last_app: Option<u32>,
    min_ws_bytes: u64,
    ledger: &mut EcoLedger,
) -> Result<PrioritySweepReport> {
    let procs = list_processes_memory()?;
    lower_listed(&procs, excluded, protect_foreground, last_app, min_ws_bytes, ledger)
}

fn lower_listed(
    procs: &[ProcessMemoryInfo],
    excluded: &[String],
    protect_foreground: bool,
    last_app: Option<u32>,
    min_ws_bytes: u64,
    ledger: &mut EcoLedger,
) -> Result<PrioritySweepReport> {
    let api = priority_api()?;
    let self_pid = std::process::id();
    let tree = AppTree::new(procs);
    let foreground = procs.iter().find(|p| protect_foreground && p.is_foreground).map(|p| p.pid);
    let in_use = tree.parts_of(&[foreground, last_app]);

    ledger.settle(procs);
    let mut report = PrioritySweepReport {
        lowered_count: 0,
        skipped_count: 0,
        failed_count: 0,
    };

    for (position, proc_info) in procs.iter().enumerate() {
        if proc_info.pid <= 4 || proc_info.pid == self_pid {
            continue;
        }

        if !proc_info.is_suspended && proc_info.working_set_bytes < min_ws_bytes {
            continue;
        }

        if in_use[position] || is_listed(excluded, &proc_info.name) {
            report.skipped_count += 1;
            continue;
        }

        match ledger.lower(api, proc_info.pid, tree.apps(position).collect()) {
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

    struct Idle(std::process::Child);

    impl Idle {
        /// `cmd /c pause` waits quietly until its input closes.
        fn start() -> Self {
            Self::cmd(&["/c", "pause"])
        }

        fn cmd(args: &[&str]) -> Self {
            use std::os::windows::process::CommandExt;
            use std::process::{Command, Stdio};
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let child = Command::new("cmd.exe")
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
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
        assert_eq!(ledger.lower(api, first.0.id(), vec![app_of("first.exe")]), Some(true));
        let mut later = EcoLedger::default();
        assert_eq!(later.lower(api, second.0.id(), vec![app_of("second.exe")]), Some(true));
        // A second cleanup must not take the lowered priority for the original one.
        assert_eq!(later.lower(api, first.0.id(), vec![app_of("first.exe")]), Some(false));
        ledger.absorb(later);
        let low = MEMORY_PRIORITY_VERY_LOW;
        assert_eq!((first.priority(), second.priority()), (low, low));

        ledger.restore_named("FIRST.EXE");
        assert_eq!((first.priority(), second.priority()), (normal, low));
        drop(ledger);
        assert_eq!((first.priority(), second.priority()), (normal, normal));
    }

    #[test]
    fn eco_spares_and_restores_the_helpers_of_an_app() {
        let views = [Idle::start(), Idle::start()];
        views.iter().for_each(|view| view.set_priority(MEMORY_PRIORITY_NORMAL));
        let priorities = || [views[0].priority(), views[1].priority()];
        // No process has such an id, so nothing is done to the two apps.
        const MAIL: u32 = u32::MAX - 1;
        let [mail, chat] = [(MAIL, "mail.exe"), (MAIL - 4, "chat.exe")].map(|(pid, name)| {
            ProcessMemoryInfo {
                pid,
                name: name.to_string(),
                created: 1,
                ..Default::default()
            }
        });
        let list = |foreground| {
            let view = |view: &Idle, app: &ProcessMemoryInfo| ProcessMemoryInfo {
                pid: view.0.id(),
                parent_pid: app.pid,
                name: "webview.exe".to_string(),
                created: view.open().created().unwrap(),
                ..Default::default()
            };
            let mut mail = mail.clone();
            mail.is_foreground = foreground;
            [view(&views[0], &mail), view(&views[1], &chat), mail, chat.clone()]
        };
        let (normal, low) = (MEMORY_PRIORITY_NORMAL, MEMORY_PRIORITY_VERY_LOW);

        let mut ledger = EcoLedger::default();
        lower_listed(&list(true), &[], true, None, 0, &mut ledger).unwrap();
        assert_eq!(priorities(), [normal, low]);
        // The mail was in front before RamZero.
        lower_listed(&list(false), &[], true, Some(MAIL), 0, &mut ledger).unwrap();
        assert_eq!(priorities(), [normal, low]);
        lower_listed(&list(false), &[], true, None, 0, &mut ledger).unwrap();
        assert_eq!(priorities(), [low, low]);

        assert!(ledger.restore_named("Mail.exe"));
        assert_eq!(priorities(), [normal, low]);
    }

    #[test]
    fn eco_restore_leaves_other_processes_and_choices_alone() {
        let api = priority_api().unwrap();
        let idle = Idle::start();
        let normal = idle.priority();

        // The app picked a priority of its own in the meantime.
        let mut ledger = EcoLedger::default();
        ledger.lower(api, idle.0.id(), vec![app_of("idle.exe")]).unwrap();
        idle.set_priority(3);
        drop(ledger);
        assert_eq!(idle.priority(), 3);

        // Or it switched to the background mode of Windows, which sets both of these priorities.
        #[link(name = "ntdll")]
        extern "system" {
            fn NtSetInformationProcess(h: *mut c_void, class: u32, info: *const u32, len: u32) -> i32;
        }
        let set_io_priority = |priority: u32| {
            let status = unsafe { NtSetInformationProcess(idle.open().0, 33, &priority, 4) };
            assert!(nt_success(status));
        };
        idle.set_priority(normal);
        let mut ledger = EcoLedger::default();
        ledger.lower(api, idle.0.id(), vec![app_of("idle.exe")]).unwrap();
        set_io_priority(0);
        drop(ledger);
        assert_eq!(idle.priority(), MEMORY_PRIORITY_VERY_LOW);
        set_io_priority(2);

        // The id now belongs to a process that started later and is low by its own choice.
        idle.set_priority(normal);
        let mut ledger = EcoLedger::default();
        ledger.lower(api, idle.0.id(), vec![app_of("idle.exe")]).unwrap();
        ledger.lowered[0].created -= 1;
        drop(ledger);
        assert_eq!(idle.priority(), MEMORY_PRIORITY_VERY_LOW);
    }

    #[test]
    fn eco_ledger_forgets_processes_that_ended() {
        let api = priority_api().unwrap();
        let (ended, running) = (Idle::start(), Idle::start());
        let mut ledger = EcoLedger::default();
        ledger.lower(api, ended.0.id(), vec![app_of("ended.exe")]).unwrap();
        ledger.lower(api, running.0.id(), vec![app_of("running.exe")]).unwrap();
        let pid = ended.0.id();
        drop(ended);
        wait_until_gone(pid);
        ledger.absorb(EcoLedger::default());
        let pids: Vec<u32> = ledger.lowered.iter().map(|l| l.pid).collect();
        assert_eq!(pids, [running.0.id()]);
    }

    fn entry(pid: u32, created: i64, since: i64) -> Lowered {
        Lowered {
            pid,
            created,
            apps: Vec::new(),
            priority: 4,
            since,
        }
    }

    #[test]
    fn eco_ledger_restores_heirs_before_it_forgets_a_process() {
        let idle = Idle::start();
        idle.set_priority(MEMORY_PRIORITY_VERY_LOW);
        // No process has the id 3, so the lowered one has ended.
        let mut ledger = EcoLedger {
            lowered: vec![entry(3, 1, 2)],
            looked_up: None,
        };
        ledger.settle(&[ProcessMemoryInfo {
            pid: idle.0.id(),
            parent_pid: 3,
            created: idle.open().created().unwrap(),
            ..Default::default()
        }]);
        assert!(ledger.is_empty());
        assert_eq!(idle.priority(), 4);
    }

    #[test]
    fn heirs_are_found_by_parent_and_start_time() {
        let lowered =
            [entry(10, 100, 500), entry(20, 100, 600), entry(30, 100, 600), entry(40, 650, 700)];
        // Id, parent, start time, and the priority to give back.
        let family = [
            (1, 0, 1, None),
            (10, 1, 100, None),
            (11, 10, 499, None),
            // A child and a grandchild, in the wrong order.
            (13, 12, 550, Some(4)),
            (12, 10, 500, Some(4)),
            (14, 11, 560, None),
            (15, 1, 560, None),
            // The parent has ended and is unknown.
            (16, 99, 570, Some(MEMORY_PRIORITY_NORMAL)),
            (17, 16, 580, Some(MEMORY_PRIORITY_NORMAL)),
            (18, 99, 499, None),
            // The lowered process 20 has ended.
            (21, 20, 600, Some(4)),
            (22, 20, 599, None),
            // Another process has the id of the lowered process 30 now.
            (30, 1, 620, None),
            (31, 30, 610, Some(4)),
            (32, 30, 630, None),
            // An heir of 10 that a later cleanup lowered itself.
            (40, 10, 650, None),
            (41, 40, 700, Some(4)),
        ];
        let procs = family.map(|(pid, parent_pid, created, _)| ProcessMemoryInfo {
            pid,
            parent_pid,
            created,
            ..Default::default()
        });
        let found = heirs(&lowered, &procs);
        for (pid, _, _, expected) in family {
            let priority = found.iter().find(|(p, _)| p.pid == pid).map(|&(_, priority)| priority);
            assert_eq!(priority, expected, "process {pid}");
        }
        assert!(heirs(&[], &procs).is_empty());
    }

    /// Look at all processes until `find` has an answer.
    fn wait_for<T>(find: impl Fn(&[ProcessMemoryInfo]) -> Option<T>) -> T {
        let start = Instant::now();
        loop {
            if let Some(answer) = find(&list_processes_memory().unwrap()) {
                return answer;
            }
            assert!(start.elapsed() < Duration::from_secs(30));
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Windows lists a process for a moment after its end.
    fn wait_until_gone(pid: u32) {
        wait_for(|procs| (!procs.iter().any(|p| p.pid == pid)).then_some(()));
    }

    /// A shell that was lowered and then started `cmd`, which started `ping`.
    struct Family {
        ledger: EcoLedger,
        shell: Idle,
        child: u32,
        grandchild: u32,
    }

    impl Family {
        fn start() -> Self {
            use std::io::{BufRead, BufReader, Write};

            let mut shell = Idle::cmd(&["/d", "/q"]);
            shell.set_priority(MEMORY_PRIORITY_NORMAL);
            let mut ledger = EcoLedger::default();
            ledger.lower(priority_api().unwrap(), shell.0.id(), vec![app_of("shell.exe")]).unwrap();
            let line = b"cmd /d /c ping -n 60 127.0.0.1\r\n";
            shell.0.stdin.as_mut().unwrap().write_all(line).unwrap();
            let child_of = |parent, name: &str| {
                wait_for(|procs| {
                    let is_child = |p: &&ProcessMemoryInfo| {
                        p.parent_pid == parent && is_listed(&[name.to_string()], &p.name)
                    };
                    procs.iter().find(is_child).map(|p| p.pid)
                })
            };
            let child = child_of(shell.0.id(), "cmd");
            let grandchild = child_of(child, "ping");
            // `cmd` may still be starting it until it writes its first line.
            let mut output = BufReader::new(shell.0.stdout.take().unwrap());
            let mut text = Vec::new();
            while !text.ends_with(b"127.0.0.1") {
                assert_ne!(output.read_until(b'1', &mut text).unwrap(), 0);
            }
            shell.0.stdout = Some(output.into_inner());
            let family = Self {
                ledger,
                shell,
                child,
                grandchild,
            };
            assert_eq!(family.priorities(), [Some(MEMORY_PRIORITY_VERY_LOW); 3]);
            family
        }

        /// Of the shell, its child and its grandchild.
        fn priorities(&self) -> [Option<u32>; 3] {
            [self.shell.0.id(), self.child, self.grandchild].map(|pid| {
                let process = Process::open(PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
                process.memory_priority(priority_api().unwrap())
            })
        }

        fn end(pid: u32) {
            #[link(name = "kernel32")]
            extern "system" {
                fn TerminateProcess(h_process: *mut c_void, exit_code: u32) -> i32;
            }
            const PROCESS_TERMINATE: u32 = 1;
            if let Some(process) = Process::open(PROCESS_TERMINATE, pid) {
                unsafe {
                    TerminateProcess(process.0, 0);
                }
            }
            wait_until_gone(pid);
        }
    }

    impl Drop for Family {
        fn drop(&mut self) {
            Self::end(self.child);
            Self::end(self.grandchild);
        }
    }

    const NORMAL: Option<u32> = Some(MEMORY_PRIORITY_NORMAL);
    const LOW: Option<u32> = Some(MEMORY_PRIORITY_VERY_LOW);

    #[test]
    fn eco_restore_reaches_what_an_app_has_started_since() {
        let mut family = Family::start();
        assert!(!family.ledger.restore_named("other.exe"));
        assert_eq!(family.priorities(), [LOW; 3]);
        assert!(family.ledger.restore_named("Shell.exe"));
        assert_eq!(family.priorities(), [NORMAL; 3]);
    }

    #[test]
    fn eco_restore_reaches_a_process_whose_parent_has_ended() {
        let mut family = Family::start();
        Family::end(family.child);
        family.ledger = EcoLedger::default();
        let [shell, _, grandchild] = family.priorities();
        assert_eq!((shell, grandchild), (NORMAL, NORMAL));
    }

    #[test]
    fn an_app_in_front_is_restored_if_it_got_eco_from_another() {
        let mut family = Family::start();
        let open = |pid| Process::open(PROCESS_QUERY_LIMITED_INFORMATION, pid).unwrap();
        let app = open(family.child);
        family.ledger.restore_app(&app);
        assert_eq!(family.priorities(), [LOW, NORMAL, NORMAL]);

        // An app that is still low after a look at all processes is not looked up on every tick.
        let api = priority_api().unwrap();
        let access = PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION;
        let set_low = |pid| Process::open(access, pid).unwrap().set_memory_priority(api, MEMORY_PRIORITY_VERY_LOW);
        assert!(set_low(family.child));
        family.ledger.restore_app(&app);
        assert_eq!(family.priorities(), [LOW, LOW, NORMAL]);
    }
}
