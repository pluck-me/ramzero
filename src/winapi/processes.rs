use crate::error::{MemError, Result};
use crate::winapi::nt::{
    next_entry, nt_query_system_information, nt_success, unicode_in_buffer, UnicodeString,
    STATUS_INFO_LENGTH_MISMATCH, SYSTEM_BASIC_PROCESS_INFORMATION, SYSTEM_PROCESS_INFORMATION,
};
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::time::Duration;

const PROCESS_SET_QUOTA: u32 = 0x0100;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

const KTHREAD_STATE_WAITING: u32 = 5;
const KWAIT_REASON_SUSPENDED: u32 = 5;

const INITIAL_SCAN_BUFFER: usize = 256 * 1024;
/// `HeapCreate` documents that blocks of more than 1 MiB come from `VirtualAlloc`. Only those go
/// back to Windows when they are freed, while the heap keeps the memory of smaller ones.
const RELEASED_SCAN_BUFFER: usize = 1100 * 1024;
const SCAN_BUFFER_PADDING: usize = 16 * 1024;
const MAX_SCAN_BUFFER: usize = 64 * 1024 * 1024;
const INITIAL_PROCESS_CAPACITY: usize = 256;
const MIN_RECLAIM_POTENTIAL_BYTES: u64 = 64 * 1024;
const PROCESS_ENTRY_SIZE: usize = size_of::<SystemProcessInformation>();

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32)
        -> *mut c_void;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn K32EmptyWorkingSet(h_process: *mut c_void) -> i32;
    fn SetProcessWorkingSetSizeEx(
        h_process: *mut c_void,
        dw_minimum_working_set_size: usize,
        dw_maximum_working_set_size: usize,
        flags: u32,
    ) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn GetForegroundWindow() -> *mut c_void;
    fn GetWindowThreadProcessId(h_wnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
    fn FindWindowExW(
        h_wnd_parent: *mut c_void,
        h_wnd_child_after: *mut c_void,
        lpsz_class: *const u16,
        lpsz_window: *const u16,
    ) -> *mut c_void;
    fn GetShellWindow() -> *mut c_void;
    fn EnumWindows(
        lp_enum_func: unsafe extern "system" fn(*mut c_void, isize) -> i32,
        l_param: isize,
    ) -> i32;
    fn IsWindowVisible(h_wnd: *mut c_void) -> i32;
    fn GetWindow(h_wnd: *mut c_void, u_cmd: u32) -> *mut c_void;
    fn GetWindowLongW(h_wnd: *mut c_void, n_index: i32) -> i32;
}

/// Exact Windows x64 `SYSTEM_PROCESS_INFORMATION` layout (256 bytes).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct SystemProcessInformation {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeString,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
    read_operation_count: i64,
    write_operation_count: i64,
    other_operation_count: i64,
    read_transfer_count: i64,
    write_transfer_count: i64,
    other_transfer_count: i64,
}

/// Exact Windows x64 `SYSTEM_THREAD_INFORMATION` layout (80 bytes).
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct SystemThreadInformation {
    kernel_time: i64,
    user_time: i64,
    create_time: i64,
    wait_time: u32,
    start_address: usize,
    client_id_unique_process: usize,
    client_id_unique_thread: usize,
    priority: i32,
    base_priority: i32,
    context_switches: u32,
    thread_state: u32,
    wait_reason: u32,
}

#[derive(Debug, Clone, Default)]
pub struct ProcessMemoryInfo {
    pub pid: u32,
    pub name: String,
    pub working_set_bytes: u64,
    /// The part of the working set that no other process shares, as Task Manager shows it.
    pub private_working_set_bytes: u64,
    pub private_bytes: u64,
    pub peak_working_set_bytes: u64,
    pub page_fault_count: u32,
    pub thread_count: u32,
    pub handle_count: u32,
    pub is_foreground: bool,
    /// Has a window that the user can switch to.
    pub has_window: bool,
    /// Runs the desktop and the taskbar.
    pub is_shell: bool,
    pub is_suspended: bool,
    /// Process that started this one. A later process can have the same id.
    pub parent_pid: u32,
    /// Start time. Windows uses an id again, so only both together name one process.
    pub created: i64,
    /// Processor cycles of its threads. The processor times are counted in clock ticks and can miss
    /// a program that works in short bursts.
    pub cycles: u64,
    /// Bytes of all reads, writes and other transfers, which include the network.
    pub io_bytes: u64,
    /// How often its threads started to run.
    pub context_switches: u64,
}

/// Grow `buf` to `target` bytes. Without `try_reserve_exact`, the program would end if Windows has
/// no memory left, which is just when it is needed.
#[inline]
fn grow_buf_exact(buf: &mut Vec<u8>, target: usize) -> Result<()> {
    if target > buf.len() {
        buf.try_reserve_exact(target - buf.len()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "not enough memory for the list of processes",
            )
        })?;
        buf.resize(target, 0);
    }
    Ok(())
}

/// Reusable single-syscall process scanner backed by `NtQuerySystemInformation(SystemProcessInformation)`.
pub struct ProcessScanner {
    buf: Vec<u8>,
    desired_buf_len: usize,
    last_count: usize,
}

impl Default for ProcessScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessScanner {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            desired_buf_len: INITIAL_SCAN_BUFFER,
            last_count: 0,
        }
    }

    /// For a scan now and then in a program that runs for days: the buffer does not stay in its
    /// memory after [`Self::shrink`] or drop.
    pub fn for_rare_scans() -> Self {
        Self {
            desired_buf_len: RELEASED_SCAN_BUFFER,
            ..Self::new()
        }
    }

    /// Release the internal scratch buffer back to the allocator.
    pub fn shrink(&mut self) {
        self.buf.clear();
        self.buf.shrink_to_fit();
    }

    /// Populate `self.buf` via `NtQuerySystemInformation(class)` and return the valid byte length.
    /// Grows cleanly to exact `return_length + 16384` so subsequent scans avoid `STATUS_INFO_LENGTH_MISMATCH`.
    fn query_raw(&mut self, class: u32) -> Result<usize> {
        let min_len = self.desired_buf_len.max(INITIAL_SCAN_BUFFER);
        if self.buf.len() < min_len {
            grow_buf_exact(&mut self.buf, min_len)?;
        }

        let mut ret_len: u32 = 0;
        loop {
            let status = unsafe {
                nt_query_system_information(
                    class,
                    self.buf.as_mut_ptr() as *mut c_void,
                    self.buf.len() as u32,
                    &mut ret_len,
                )?
            };

            if status == STATUS_INFO_LENGTH_MISMATCH {
                let req = ret_len as usize;
                if req > MAX_SCAN_BUFFER || self.buf.len() >= MAX_SCAN_BUFFER {
                    return Err(MemError::nt(
                        "NtQuerySystemInformation(SystemProcessInformation)",
                        status,
                    ));
                }
                let padded = req.saturating_add(SCAN_BUFFER_PADDING);
                let target = if padded > self.buf.len() {
                    padded.min(MAX_SCAN_BUFFER)
                } else {
                    self.buf.len().saturating_mul(2).min(MAX_SCAN_BUFFER)
                };
                grow_buf_exact(&mut self.buf, target)?;
                self.desired_buf_len = target;
                continue;
            }

            if !nt_success(status) {
                return Err(MemError::nt(
                    "NtQuerySystemInformation(SystemProcessInformation)",
                    status,
                ));
            }
            break;
        }

        if ret_len > 0 {
            let padded = (ret_len as usize)
                .saturating_add(SCAN_BUFFER_PADDING)
                .min(MAX_SCAN_BUFFER);
            if padded > self.desired_buf_len {
                self.desired_buf_len = padded;
            }
            Ok((ret_len as usize).min(self.buf.len()))
        } else {
            Ok(self.buf.len())
        }
    }

    /// Enumerate all processes, their memory counters, and suspended state in a single NT syscall.
    pub fn scan(&mut self) -> Result<Vec<ProcessMemoryInfo>> {
        let valid_len = self.query_raw(SYSTEM_PROCESS_INFORMATION)?;
        let buf = &self.buf[..valid_len];
        let fg_pid = get_foreground_pid().unwrap_or(0);
        let shell_pid = window_pid(unsafe { GetShellWindow() });
        let window_pids = app_window_pids();

        let mut result = Vec::with_capacity(self.last_count.max(INITIAL_PROCESS_CAPACITY));
        let mut cursor = (valid_len >= PROCESS_ENTRY_SIZE).then_some(0usize);

        while let Some(offset) = cursor {
            // SAFETY: `offset + PROCESS_ENTRY_SIZE <= valid_len` (checked above / by `next_entry`).
            let spi = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const SystemProcessInformation)
            };
            cursor = next_entry(offset, spi.next_entry_offset, PROCESS_ENTRY_SIZE, valid_len);
            let entry_end = cursor.unwrap_or(valid_len);

            let pid = spi.unique_process_id as u32;
            if pid > 0 {
                let name = extract_image_name(&spi.image_name, pid, buf);

                let is_suspended = detect_suspended(
                    buf,
                    offset + PROCESS_ENTRY_SIZE,
                    entry_end,
                    spi.number_of_threads,
                );

                let private_bytes = if spi.private_page_count > 0 {
                    spi.private_page_count as u64
                } else {
                    spi.pagefile_usage as u64
                };

                result.push(ProcessMemoryInfo {
                    pid,
                    name,
                    working_set_bytes: spi.working_set_size as u64,
                    private_working_set_bytes: spi.working_set_private_size as u64,
                    private_bytes,
                    peak_working_set_bytes: spi.peak_working_set_size as u64,
                    page_fault_count: spi.page_fault_count,
                    thread_count: spi.number_of_threads,
                    handle_count: spi.handle_count,
                    is_foreground: pid == fg_pid,
                    has_window: window_pids.contains(&pid),
                    is_shell: pid == shell_pid,
                    is_suspended,
                    parent_pid: spi.inherited_from_unique_process_id as u32,
                    created: spi.create_time,
                    cycles: spi.cycle_time,
                    io_bytes: (spi.read_transfer_count as u64)
                        .wrapping_add(spi.write_transfer_count as u64)
                        .wrapping_add(spi.other_transfer_count as u64),
                    context_switches: thread_entries(
                        buf,
                        offset + PROCESS_ENTRY_SIZE,
                        entry_end,
                        spi.number_of_threads,
                    )
                    .map(|t| u64::from(t.context_switches))
                    .sum(),
                });
            }
        }

        self.last_count = result.len();
        Ok(result)
    }

    /// Lightweight single-syscall scan collecting only `(pid, working_set_bytes)` sorted by PID
    /// for `O(log N)` binary-search lookups with zero `String` or `HashMap` allocations.
    fn scan_working_sets_into(&mut self, out: &mut Vec<(u32, u64)>) -> Result<()> {
        out.clear();
        let min_cap = self.last_count.max(INITIAL_PROCESS_CAPACITY);
        if out.capacity() < min_cap {
            out.reserve(min_cap);
        }
        let valid_len = self.query_raw(SYSTEM_PROCESS_INFORMATION)?;
        let buf = &self.buf[..valid_len];
        let mut cursor = (valid_len >= PROCESS_ENTRY_SIZE).then_some(0usize);

        while let Some(offset) = cursor {
            // SAFETY: `offset + PROCESS_ENTRY_SIZE <= valid_len` (checked above / by `next_entry`).
            let entry_ptr = unsafe { buf.as_ptr().add(offset) as *const SystemProcessInformation };
            let next_entry_offset =
                unsafe { std::ptr::addr_of!((*entry_ptr).next_entry_offset).read_unaligned() };
            let pid =
                unsafe { std::ptr::addr_of!((*entry_ptr).unique_process_id).read_unaligned() }
                    as u32;

            if pid > 0 {
                let ws =
                    unsafe { std::ptr::addr_of!((*entry_ptr).working_set_size).read_unaligned() }
                        as u64;
                out.push((pid, ws));
            }
            cursor = next_entry(offset, next_entry_offset, PROCESS_ENTRY_SIZE, valid_len);
        }

        self.last_count = out.len();
        sort_by_pid(out);
        Ok(())
    }
}

/// Every table goes through here, because each sort of its own would add 4 KB to the program.
fn sort_by_pid(table: &mut [(u32, u64)]) {
    table.sort_unstable_by_key(|&(pid, _)| pid);
}

/// Which processes of a list are parts of the same app.
///
/// An app is often more than the process with the window. Browsers run many processes of one name,
/// and Outlook, Teams and others do most of their work in `msedgewebview2.exe`. So a process is a
/// part of the program that started it, with two exceptions. The shell starts nearly everything,
/// and nothing is a part of it. And a program with a window of its own is an app of its own, like
/// a game below its launcher, or a browser that a link in a chat has opened.
#[derive(Debug, Default)]
pub(crate) struct AppTree {
    /// Id and position in the list, sorted by id.
    positions: Vec<(u32, u64)>,
    /// Name of each process, and the position of the one that it is a part of.
    nodes: Vec<(u64, Option<usize>)>,
}

impl AppTree {
    pub fn new(procs: &[ProcessMemoryInfo]) -> Self {
        let mut positions: Vec<_> = procs.iter().zip(0..).map(|(p, at)| (p.pid, at)).collect();
        sort_by_pid(&mut positions);
        let mut tree = Self {
            positions,
            nodes: Vec::with_capacity(procs.len()),
        };
        let shell = procs.iter().find(|p| p.is_shell).map(|p| app_of(&p.name));
        for p in procs {
            let app = app_of(&p.name);
            let above = tree.position(p.parent_pid).filter(|&at| {
                let parent = &procs[at];
                // Ids are used again. Only an older process can be the parent, so the way up ends.
                parent.created < p.created
                    && !p.has_window
                    && shell.is_none_or(|shell| shell != app && shell != app_of(&parent.name))
            });
            tree.nodes.push((app, above));
        }
        tree
    }

    /// Position of a process in the list.
    pub fn position(&self, pid: u32) -> Option<usize> {
        lookup_ws(&self.positions, pid).map(|at| at as usize)
    }

    /// The apps that the process at `position` is a part of, itself first.
    pub fn apps(&self, position: usize) -> impl Iterator<Item = u64> + '_ {
        std::iter::successors(Some(position), |&at| self.nodes[at].1).map(|at| self.nodes[at].0)
    }

    /// For each process of the list, whether it is a part of an app with the name of one of `pids`.
    pub fn parts_of(&self, pids: &[Option<u32>]) -> Vec<bool> {
        let positions = pids.iter().flatten().filter_map(|&pid| self.position(pid));
        let named: Vec<u64> = positions.map(|at| self.nodes[at].0).collect();
        let is_part = |at| self.apps(at).any(|app| named.contains(&app));
        (0..self.nodes.len()).map(is_part).collect()
    }
}

/// The name of a program without case, as a hash (FNV-1a).
pub(crate) fn app_of(name: &str) -> u64 {
    name.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte.to_ascii_lowercase())).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Fast-path UTF-16 -> `String` decoding: uses a branchless ASCII check and single-allocation
/// narrowing copy when all code units are `< 128`, falling back to `String::from_utf16_lossy`.
#[inline]
fn decode_utf16_fast(slice: &[u16]) -> String {
    let mut or_all: u16 = 0;
    for &unit in slice {
        or_all |= unit;
    }
    if or_all < 0x80 {
        let bytes: Vec<u8> = slice.iter().map(|&u| u as u8).collect();
        // SAFETY: `or_all < 0x80` guarantees every narrowed byte is valid 7-bit ASCII (valid UTF-8).
        return unsafe { String::from_utf8_unchecked(bytes) };
    }
    String::from_utf16_lossy(slice)
}

/// Decode UTF-16 `slice` into a reusable `String` scratch buffer using the ASCII fast path.
#[inline]
fn decode_utf16_into(slice: &[u16], out: &mut String) {
    out.clear();
    let mut or_all: u16 = 0;
    for &unit in slice {
        or_all |= unit;
    }
    out.reserve(slice.len());
    if or_all < 0x80 {
        // SAFETY: `or_all < 0x80` guarantees every narrowed byte is valid 7-bit ASCII (valid UTF-8).
        let bytes = unsafe { out.as_mut_vec() };
        bytes.extend(slice.iter().map(|&u| u as u8));
    } else {
        for ch in char::decode_utf16(slice.iter().copied()) {
            out.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
        }
    }
}

#[inline]
fn extract_image_name(us: &UnicodeString, pid: u32, buf: &[u8]) -> String {
    if let Some(slice) = unicode_in_buffer(us, buf) {
        return decode_utf16_fast(slice);
    }
    if pid == 4 {
        "System".to_string()
    } else {
        String::new()
    }
}

/// The thread entries that follow a process entry, or none if they would not fit.
fn thread_entries(
    buf: &[u8],
    threads_offset: usize,
    entry_end: usize,
    num_threads: u32,
) -> impl Iterator<Item = SystemThreadInformation> + '_ {
    const STRIDE: usize = size_of::<SystemThreadInformation>();
    let end = threads_offset.saturating_add((num_threads as usize).saturating_mul(STRIDE));
    let bytes = if end <= entry_end.min(buf.len()) { &buf[threads_offset..end] } else { &[] };
    // SAFETY: every chunk has the size of one entry, which is valid for any bytes.
    bytes
        .as_chunks::<STRIDE>()
        .0
        .iter()
        .map(|entry| unsafe { entry.as_ptr().cast::<SystemThreadInformation>().read_unaligned() })
}

fn detect_suspended(buf: &[u8], threads_offset: usize, entry_end: usize, num_threads: u32) -> bool {
    let mut threads = thread_entries(buf, threads_offset, entry_end, num_threads).peekable();
    threads.peek().is_some()
        && threads.all(|t| {
            t.thread_state == KTHREAD_STATE_WAITING && t.wait_reason == KWAIT_REASON_SUSPENDED
        })
}

#[inline]
fn strip_exe_suffix_ascii(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
        &s[..bytes.len() - 4]
    } else {
        s
    }
}

#[inline]
fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    let first = n[0].to_ascii_lowercase();
    let tail = &n[1..];
    h.windows(n.len())
        .any(|w| w[0].to_ascii_lowercase() == first && w[1..].eq_ignore_ascii_case(tail))
}

#[inline]
fn matches_target_name(proc_name: &str, proc_stem: &str, target: &str) -> bool {
    let target = target.trim();
    let target_stem = strip_exe_suffix_ascii(target);
    // Every name contains "", so a blank (or bare ".exe") filter would select all processes.
    !target_stem.is_empty()
        && (target_stem.eq_ignore_ascii_case(proc_stem)
            || contains_ignore_ascii_case(proc_name, target))
}

/// Whether the program `name` is on a list from the config or the command line. Case, ".exe" and
/// spaces around the name make no difference. A blank entry stands for nothing.
pub(crate) fn is_listed(list: &[String], name: &str) -> bool {
    let stem = strip_exe_suffix_ascii(name.trim());
    !stem.is_empty()
        && list.iter().any(|entry| strip_exe_suffix_ascii(entry.trim()).eq_ignore_ascii_case(stem))
}

#[inline]
fn lookup_ws(sorted_ws: &[(u32, u64)], pid: u32) -> Option<u64> {
    sorted_ws
        .binary_search_by_key(&pid, |&(p, _)| p)
        .ok()
        .map(|idx| sorted_ws[idx].1)
}

#[inline]
fn should_retrim_next_pass(cur_ws: u64, pass_reclaimed: u64, min_ws_bytes: u64) -> bool {
    let exceeds_threshold = min_ws_bytes > 0 && cur_ws >= min_ws_bytes;
    let showed_reclaim_potential =
        cur_ws > MIN_RECLAIM_POTENTIAL_BYTES && pass_reclaimed >= MIN_RECLAIM_POTENTIAL_BYTES;
    exceeds_threshold || showed_reclaim_potential
}

/// Enumerate all processes along with their memory footprint in a single NT syscall.
pub fn list_processes_memory() -> Result<Vec<ProcessMemoryInfo>> {
    let mut scanner = ProcessScanner::new();
    scanner.scan()
}

/// `SYSTEM_BASICPROCESS_INFORMATION`, a list of names and ids in newer Windows 11 versions.
#[repr(C)]
#[allow(dead_code)]
struct SystemBasicProcessInformation {
    next_entry_offset: u32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    sequence_number: u64,
    image_name: UnicodeString,
}

/// A query that returns process names, and where they are in its entries.
struct NameQuery {
    class: u32,
    entry_size: usize,
    pid_offset: usize,
    name_offset: usize,
}

/// Cheapest first. The second one also copies every thread in the system, about 25 times as much
/// data, but every Windows version has it.
const NAME_QUERIES: [NameQuery; 2] = [
    NameQuery {
        class: SYSTEM_BASIC_PROCESS_INFORMATION,
        entry_size: size_of::<SystemBasicProcessInformation>(),
        pid_offset: offset_of!(SystemBasicProcessInformation, unique_process_id),
        name_offset: offset_of!(SystemBasicProcessInformation, image_name),
    },
    NameQuery {
        class: SYSTEM_PROCESS_INFORMATION,
        entry_size: PROCESS_ENTRY_SIZE,
        pid_offset: offset_of!(SystemProcessInformation, unique_process_id),
        name_offset: offset_of!(SystemProcessInformation, image_name),
    },
];

/// Check if any of the given process names (case-insensitive) are currently running using an existing scanner.
pub fn find_running_matching_with(scanner: &mut ProcessScanner, names: &[String]) -> Vec<String> {
    if names.is_empty() {
        return Vec::new();
    }
    for query in &NAME_QUERIES {
        let Ok(valid_len) = scanner.query_raw(query.class) else {
            continue;
        };
        if let Some(found) = matching_names(&scanner.buf[..valid_len], query, names) {
            return found;
        }
    }
    Vec::new()
}

/// Names of the processes in `buf`, the result of `query`, that match one of `names`. `None` if no
/// entry has a readable name, which means that Windows changed the layout.
fn matching_names(buf: &[u8], query: &NameQuery, names: &[String]) -> Option<Vec<String>> {
    let mut readable = false;
    let mut found: Vec<String> = Vec::new();
    let mut name_buf = String::with_capacity(64);
    let mut cursor = (buf.len() >= query.entry_size).then_some(0usize);

    while let Some(offset) = cursor {
        // SAFETY: `offset + entry_size <= buf.len()` (checked above / by `next_entry`), and every
        // entry starts with its `NextEntryOffset`.
        let entry = unsafe { buf.as_ptr().add(offset) };
        let next_entry_offset = unsafe { entry.cast::<u32>().read_unaligned() };
        let pid = unsafe { entry.add(query.pid_offset).cast::<usize>().read_unaligned() } as u32;

        if pid > 0 {
            let us = unsafe { entry.add(query.name_offset).cast::<UnicodeString>().read_unaligned() };
            let proc_name: &str = if let Some(slice) = unicode_in_buffer(&us, buf) {
                readable = true;
                decode_utf16_into(slice, &mut name_buf);
                name_buf.as_str()
            } else if pid == 4 {
                "System"
            } else {
                ""
            };

            if is_listed(names, proc_name) && !found.iter().any(|existing| existing == proc_name) {
                found.push(proc_name.to_string());
            }
        }
        cursor = next_entry(offset, next_entry_offset, query.entry_size, buf.len());
    }

    readable.then_some(found)
}

/// Id of the process that owns a window, 0 without one.
fn window_pid(hwnd: *mut c_void) -> u32 {
    let mut pid = 0;
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    pid
}

/// Whether the user can switch to a window. It is visible, has no owner like a dialog, and is not
/// a tool window like a floating toolbar.
fn is_app_window(hwnd: *mut c_void) -> bool {
    const GW_OWNER: u32 = 4;
    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_TOOLWINDOW: i32 = 0x80;
    unsafe {
        IsWindowVisible(hwnd) != 0
            && GetWindow(hwnd, GW_OWNER).is_null()
            && GetWindowLongW(hwnd, GWL_EXSTYLE) & WS_EX_TOOLWINDOW == 0
    }
}

/// The processes that own such windows, once for each window.
fn app_window_pids() -> Vec<u32> {
    unsafe extern "system" fn add(hwnd: *mut c_void, pids: isize) -> i32 {
        if is_app_window(hwnd) {
            // SAFETY: `pids` points to the vector below, which nothing else uses meanwhile.
            unsafe { &mut *(pids as *mut Vec<u32>) }.push(window_pid(hwnd));
        }
        1
    }
    let mut pids: Vec<u32> = Vec::new();
    unsafe {
        EnumWindows(add, &mut pids as *mut Vec<u32> as isize);
    }
    pids
}

/// The window that belongs to the app itself. ApplicationFrameHost.exe owns the frame around
/// every Store app, and the app only a child window in it.
fn app_window(hwnd: *mut c_void) -> *mut c_void {
    let class = crate::winapi::to_wide("Windows.UI.Core.CoreWindow");
    let app = unsafe {
        FindWindowExW(hwnd, std::ptr::null_mut(), class.as_ptr(), std::ptr::null())
    };
    if app.is_null() {
        hwnd
    } else {
        app
    }
}

/// Get the PID of the app in the currently focused foreground window, if any.
pub fn get_foreground_pid() -> Option<u32> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(app_window(hwnd), &mut pid);
        if pid > 0 {
            Some(pid)
        } else {
            None
        }
    }
}

/// Options for surgical per-process working set trimming.
#[derive(Debug, Clone, Default)]
pub struct TrimOptions {
    pub pids: Vec<u32>,
    pub names: Vec<String>,
    pub exclude_names: Vec<String>,
    pub protect_foreground: bool,
    /// Process of another app to protect like the one in the foreground.
    pub last_app: Option<u32>,
    pub suspended_only: bool,
    pub hard_trim: bool,
    pub passes: u32,
    pub min_ws_bytes: u64,
    /// Hold processes picked by `pids` or `names` to `min_ws_bytes` as well.
    pub min_ws_for_picked: bool,
    pub dry_run: bool,
}

impl TrimOptions {
    /// Trim these processes only. Without any id, options select every process that has the minimum
    /// size, so that is set to a size that none has.
    pub fn only(pids: Vec<u32>, hard_trim: bool) -> Self {
        Self {
            pids,
            hard_trim,
            passes: 1,
            min_ws_bytes: u64::MAX,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessTrimItem {
    pub pid: u32,
    pub name: String,
    pub before_ws_bytes: u64,
    pub after_ws_bytes: u64,
    pub reclaimed_bytes: u64,
    pub succeeded: bool,
    pub is_suspended: bool,
    pub skipped_reason: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ProcessTrimReport {
    pub trimmed_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub total_reclaimed_bytes: u64,
    pub foreground_pid: Option<u32>,
    pub items: Vec<ProcessTrimItem>,
}

/// Return the processes to trim. The ones that `opts` protects or excludes, and everything in a
/// dry run, go straight into `report`.
fn select_eligible(
    opts: &TrimOptions,
    before_procs: Vec<ProcessMemoryInfo>,
    report: &mut ProcessTrimReport,
) -> Vec<ProcessMemoryInfo> {
    let self_pid = std::process::id();
    let has_explicit_filter = !opts.pids.is_empty() || !opts.names.is_empty();
    let mut eligible: Vec<ProcessMemoryInfo> = Vec::new();

    let fg_pid = report.foreground_pid;
    // The user can ask for a helper by name, so only the process with the window is safe then.
    let protected = if has_explicit_filter { [None; 2] } else { [fg_pid, opts.last_app] };
    let in_use = AppTree::new(&before_procs).parts_of(&protected);

    for (p, in_use) in before_procs.into_iter().zip(in_use) {
        if p.pid == self_pid || p.pid <= 4 {
            continue;
        }

        if opts.suspended_only && !p.is_suspended {
            continue;
        }

        if opts.min_ws_for_picked && p.working_set_bytes < opts.min_ws_bytes {
            continue;
        }

        let explicit_pid = !opts.pids.is_empty() && opts.pids.contains(&p.pid);

        if has_explicit_filter {
            if !explicit_pid {
                let p_stem = strip_exe_suffix_ascii(&p.name);
                if !opts
                    .names
                    .iter()
                    .any(|target| matches_target_name(&p.name, p_stem, target))
                {
                    continue;
                }
            }
        } else if p.working_set_bytes < opts.min_ws_bytes {
            continue;
        }

        // Foreground protection
        let in_foreground = fg_pid == Some(p.pid) || in_use;
        if opts.protect_foreground && in_foreground && !explicit_pid {
            report.skipped_count += 1;
            report.items.push(ProcessTrimItem {
                pid: p.pid,
                name: p.name,
                before_ws_bytes: p.working_set_bytes,
                after_ws_bytes: p.working_set_bytes,
                reclaimed_bytes: 0,
                succeeded: false,
                is_suspended: p.is_suspended,
                skipped_reason: Some("Protected (foreground window)".into()),
            });
            continue;
        }

        // Exclusion list (zero-alloc ASCII stem matching)
        if is_listed(&opts.exclude_names, &p.name) {
            report.skipped_count += 1;
            report.items.push(ProcessTrimItem {
                pid: p.pid,
                name: p.name,
                before_ws_bytes: p.working_set_bytes,
                after_ws_bytes: p.working_set_bytes,
                reclaimed_bytes: 0,
                succeeded: false,
                is_suspended: p.is_suspended,
                skipped_reason: Some("Excluded by rule".into()),
            });
            continue;
        }

        if opts.dry_run {
            report.trimmed_count += 1;
            report.items.push(ProcessTrimItem {
                pid: p.pid,
                name: p.name,
                before_ws_bytes: p.working_set_bytes,
                after_ws_bytes: p.working_set_bytes,
                reclaimed_bytes: 0,
                succeeded: true,
                is_suspended: p.is_suspended,
                skipped_reason: Some("Dry-run (would trim)".into()),
            });
            continue;
        }

        eligible.push(p);
    }

    eligible
}

/// Surgically trim working sets of matching processes using 1 syscall before and 1 syscall after.
pub fn trim_processes(opts: &TrimOptions) -> Result<ProcessTrimReport> {
    let mut scanner = ProcessScanner::for_rare_scans();
    let before_procs = scanner.scan()?;

    let mut report = ProcessTrimReport {
        foreground_pid: get_foreground_pid(),
        ..Default::default()
    };
    let eligible = select_eligible(opts, before_procs, &mut report);

    if !opts.dry_run && !eligible.is_empty() {
        let passes = opts.passes.clamp(1, crate::engine::MAX_PASSES);
        let mut results: Vec<std::result::Result<(), u32>> = vec![Err(0); eligible.len()];
        let mut ws_table: Vec<(u32, u64)> = Vec::new();
        let mut ws_table_fresh = false;

        if passes == 1 {
            for (res, p) in results.iter_mut().zip(&eligible) {
                *res = trim_pid_once(p.pid, opts.hard_trim);
            }
        } else {
            let mut prev_ws: Vec<u64> = eligible.iter().map(|p| p.working_set_bytes).collect();
            let mut active: Vec<bool> = vec![true; eligible.len()];

            for pass in 0..passes {
                if pass > 0 {
                    if !active.contains(&true) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));

                    if scanner.scan_working_sets_into(&mut ws_table).is_ok() {
                        ws_table_fresh = true;
                        let mut any_remaining = false;
                        for (idx, p) in eligible.iter().enumerate() {
                            if !active[idx] {
                                continue;
                            }
                            match lookup_ws(&ws_table, p.pid) {
                                Some(cur_ws) => {
                                    let pass_reclaimed = prev_ws[idx].saturating_sub(cur_ws);
                                    prev_ws[idx] = cur_ws;
                                    if should_retrim_next_pass(
                                        cur_ws,
                                        pass_reclaimed,
                                        opts.min_ws_bytes,
                                    ) {
                                        any_remaining = true;
                                    } else {
                                        active[idx] = false;
                                    }
                                }
                                None => {
                                    active[idx] = false;
                                }
                            }
                        }
                        if !any_remaining {
                            break;
                        }
                    }
                }

                let mut trimmed_any = false;
                for (idx, p) in eligible.iter().enumerate() {
                    if !active[idx] {
                        continue;
                    }
                    trimmed_any = true;
                    match trim_pid_once(p.pid, opts.hard_trim) {
                        Ok(()) => results[idx] = Ok(()),
                        Err(code) => {
                            if results[idx].is_err() {
                                results[idx] = Err(code);
                            }
                            if matches!(code, 5 | 87) {
                                active[idx] = false;
                            }
                        }
                    }
                }
                if trimmed_any {
                    ws_table_fresh = false;
                }
            }
        }

        // Single lightweight NT syscall after trimming (sorted Vec<(u32, u64)> + O(log N) binary search)
        if !ws_table_fresh && results.iter().any(std::result::Result::is_ok) {
            let _ = scanner.scan_working_sets_into(&mut ws_table);
        }

        report.items.reserve(eligible.len());
        for (p, res) in eligible.into_iter().zip(results) {
            match res {
                Ok(()) => {
                    let after_ws = lookup_ws(&ws_table, p.pid).unwrap_or(p.working_set_bytes);
                    let reclaimed = p.working_set_bytes.saturating_sub(after_ws);
                    report.trimmed_count += 1;
                    report.total_reclaimed_bytes =
                        report.total_reclaimed_bytes.saturating_add(reclaimed);
                    report.items.push(ProcessTrimItem {
                        pid: p.pid,
                        name: p.name,
                        before_ws_bytes: p.working_set_bytes,
                        after_ws_bytes: after_ws,
                        reclaimed_bytes: reclaimed,
                        succeeded: true,
                        is_suspended: p.is_suspended,
                        skipped_reason: None,
                    });
                }
                Err(code) => {
                    report.failed_count += 1;
                    report.items.push(ProcessTrimItem {
                        pid: p.pid,
                        name: p.name,
                        before_ws_bytes: p.working_set_bytes,
                        after_ws_bytes: p.working_set_bytes,
                        reclaimed_bytes: 0,
                        succeeded: false,
                        is_suspended: p.is_suspended,
                        skipped_reason: Some(if code == 5 {
                            "Access denied (needs Admin / PPL)".into()
                        } else {
                            format!("Win32 error {}", code)
                        }),
                    });
                }
            }
        }
    }

    // Sort items by reclaimed descending, then before_ws descending
    report.items.sort_unstable_by(|a, b| {
        b.reclaimed_bytes
            .cmp(&a.reclaimed_bytes)
            .then_with(|| b.before_ws_bytes.cmp(&a.before_ws_bytes))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    Ok(report)
}

fn trim_pid_once(pid: u32, hard_trim: bool) -> std::result::Result<(), u32> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, 0, pid);
        if h.is_null() {
            return Err(GetLastError());
        }

        let ok1 = K32EmptyWorkingSet(h);
        let err1 = if ok1 == 0 { GetLastError() } else { 0 };

        let ok2 = SetProcessWorkingSetSizeEx(h, usize::MAX, usize::MAX, 0);
        let err2 = if ok1 == 0 && ok2 == 0 {
            GetLastError()
        } else {
            0
        };

        let succeeded = ok1 != 0 || ok2 != 0;
        if hard_trim && succeeded {
            K32EmptyWorkingSet(h);
            SetProcessWorkingSetSizeEx(h, usize::MAX, usize::MAX, 0);
        }

        CloseHandle(h);

        if succeeded {
            Ok(())
        } else if err1 != 0 {
            Err(err1)
        } else {
            Err(err2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        contains_ignore_ascii_case, decode_utf16_fast, decode_utf16_into, detect_suspended,
        find_running_matching_with, grow_buf_exact, lookup_ws, matches_target_name,
        should_retrim_next_pass, strip_exe_suffix_ascii, trim_processes, ProcessScanner,
        SystemThreadInformation, TrimOptions, KTHREAD_STATE_WAITING, KWAIT_REASON_SUSPENDED,
        MIN_RECLAIM_POTENTIAL_BYTES,
    };
    use std::mem::size_of;
    use std::process::{Command, Stdio};

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn nt_process_and_thread_struct_sizes_match_x64_abi() {
        use super::SystemProcessInformation;

        assert_eq!(size_of::<SystemProcessInformation>(), 256);
        assert_eq!(size_of::<super::SystemBasicProcessInformation>(), 48);
        assert_eq!(size_of::<SystemThreadInformation>(), 80);
    }

    #[test]
    fn helpers_are_parts_of_the_app_that_started_them() {
        use super::{AppTree, ProcessMemoryInfo};

        // Id, parent, start time and name. A "+" marks a window.
        let list = [
            // A terminal started the shell again after a crash.
            (1, 0, 5, "terminal.exe +"),
            (2, 1, 10, "Explorer.exe"),
            (3, 2, 100, "mail.exe +"),
            (4, 2, 100, "chat.exe +"),
            (5, 2, 100, "sync.exe"),
            // The view of the mail, and what works for it.
            (13, 12, 120, "webview.exe"),
            (12, 3, 110, "webview.exe"),
            (14, 4, 110, "webview.exe"),
            // Another process of the mail, and its helper.
            (15, 2, 130, "MAIL.EXE"),
            (16, 15, 140, "spelling.exe"),
            // A link in the mail opened the browser.
            (17, 3, 150, "browser.exe +"),
            (18, 17, 160, "browser.exe"),
            // The parent has ended, and a newer helper of the mail has its id.
            (19, 20, 170, "other.exe"),
            (20, 3, 180, "webview.exe"),
            (21, 99, 190, "orphan.exe"),
        ];
        let procs = list.map(|(pid, parent_pid, created, name)| ProcessMemoryInfo {
            pid,
            parent_pid,
            created,
            name: name.trim_end_matches(" +").to_string(),
            has_window: name.ends_with('+'),
            is_shell: pid == 2,
            ..Default::default()
        });
        let tree = AppTree::new(&procs);
        let parts = |pids: &[Option<u32>]| -> Vec<u32> {
            let parts = tree.parts_of(pids).into_iter().zip(&procs);
            parts.filter(|(is_part, _)| *is_part).map(|(_, p)| p.pid).collect()
        };
        assert_eq!(parts(&[Some(3)]), [3, 13, 12, 15, 16, 20]);
        assert_eq!(parts(&[None, Some(4)]), [4, 14]);
        assert_eq!(parts(&[Some(17)]), [17, 18]);
        assert_eq!(parts(&[Some(17), Some(4)]), [4, 14, 17, 18]);
        // Only itself, although nearly everything here is below it.
        assert_eq!(parts(&[Some(2)]), [2]);
        assert_eq!(parts(&[Some(1)]), [1]);
        // A helper in front stands for all of its name, as a browser does.
        assert_eq!(parts(&[Some(14)]), [13, 12, 14, 20]);
        assert!(parts(&[None, Some(98)]).is_empty());
    }

    #[test]
    fn foreground_protection_covers_the_helpers_of_the_app() {
        use super::{select_eligible, ProcessMemoryInfo, ProcessTrimReport, TrimOptions};

        // Real process ids are multiples of 4, so none of these is the test itself.
        let procs = [
            (11, 1, "browser.exe"),
            (13, 1, "Browser.exe"),
            (15, 1, "editor.exe"),
            (17, 13, "video.exe"),
            (19, 15, "spelling.exe"),
        ];
        let trimmed = |names: &[&str], protect_foreground, last_app| -> Vec<u32> {
            let opts = TrimOptions {
                names: names.iter().map(|name| name.to_string()).collect(),
                protect_foreground,
                last_app,
                ..Default::default()
            };
            let procs = procs.map(|(pid, parent_pid, name)| ProcessMemoryInfo {
                pid,
                parent_pid,
                created: pid.into(),
                name: name.to_string(),
                ..Default::default()
            });
            let mut report = ProcessTrimReport {
                foreground_pid: Some(11),
                ..Default::default()
            };
            let eligible = select_eligible(&opts, procs.to_vec(), &mut report);
            eligible.iter().map(|p| p.pid).collect()
        };
        assert_eq!(trimmed(&[], true, None), [15, 19]);
        assert_eq!(trimmed(&[], false, None), [11, 13, 15, 17, 19]);
        // The app that the user came from counts too.
        assert_eq!(trimmed(&[], true, Some(15)), []);
        // Asked for by name: only the process that owns the window is left alone.
        assert_eq!(trimmed(&["browser"], true, None), [13]);
        assert_eq!(trimmed(&["video"], true, None), [17]);
        assert_eq!(trimmed(&["editor", "spelling"], true, Some(15)), [15, 19]);
    }

    #[test]
    fn dialogs_and_tool_windows_do_not_make_an_app() {
        use super::{is_app_window, list_processes_memory};
        use crate::winapi::to_wide;
        use std::ffi::c_void;
        use std::ptr::null_mut;

        #[link(name = "user32")]
        extern "system" {
            fn CreateWindowExW(
                ex_style: u32,
                class: *const u16,
                title: *const u16,
                style: u32,
                x: i32,
                y: i32,
                width: i32,
                height: i32,
                parent: *mut c_void,
                menu: *mut c_void,
                instance: *mut c_void,
                param: *mut c_void,
            ) -> *mut c_void;
            fn DestroyWindow(hwnd: *mut c_void) -> i32;
        }
        const POPUP: u32 = 0x8000_0000;
        const VISIBLE: u32 = 0x1000_0000;
        const TOOL: u32 = 0x80;
        const NO_ACTIVATE: u32 = 0x0800_0000;
        let class = to_wide("STATIC");
        // Without a size, nobody sees them.
        let window = |ex_style, style, owner| unsafe {
            let (class, ex_style, none) = (class.as_ptr(), ex_style | NO_ACTIVATE, null_mut());
            CreateWindowExW(ex_style, class, class, POPUP | style, 0, 0, 0, 0, owner, none, none, none)
        };
        let app = window(0, VISIBLE, null_mut());
        assert!(is_app_window(app));
        for other in [window(0, 0, null_mut()), window(0, VISIBLE, app), window(TOOL, VISIBLE, null_mut())] {
            assert!(!other.is_null() && !is_app_window(other));
            unsafe {
                DestroyWindow(other);
            }
        }
        let procs = list_processes_memory().unwrap();
        assert!(procs.iter().any(|p| p.pid == std::process::id() && p.has_window));
        unsafe {
            DestroyWindow(app);
        }
    }

    #[test]
    fn trimming_only_an_app_that_has_ended_selects_nothing() {
        use super::{select_eligible, ProcessMemoryInfo, ProcessTrimReport, TrimOptions};

        let selected = |pids: &[u32]| -> Vec<u32> {
            let procs = [11, 13].map(|pid| ProcessMemoryInfo {
                pid,
                name: format!("app{pid}.exe"),
                working_set_bytes: 1 << 40,
                ..Default::default()
            });
            let opts = TrimOptions::only(pids.to_vec(), false);
            let eligible = select_eligible(&opts, procs.to_vec(), &mut ProcessTrimReport::default());
            eligible.iter().map(|p| p.pid).collect()
        };
        assert_eq!(selected(&[13]), [13]);
        assert_eq!(selected(&[15]), []);
        assert_eq!(selected(&[]), []);
    }

    #[test]
    fn store_app_is_found_inside_its_frame() {
        use super::app_window;
        use crate::winapi::to_wide;
        use std::ffi::c_void;
        use std::ptr::{null, null_mut};

        type Hwnd = *mut c_void;
        #[repr(C)]
        struct WndClassW {
            style: u32,
            wnd_proc: unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize,
            extra_bytes: [i32; 2],
            handles: [*mut c_void; 4],
            menu_name: *const u16,
            class_name: *const u16,
        }
        #[link(name = "user32")]
        extern "system" {
            fn DefWindowProcW(hwnd: Hwnd, message: u32, w: usize, l: isize) -> isize;
            fn RegisterClassW(class: *const WndClassW) -> u16;
            fn CreateWindowExW(
                ex_style: u32,
                class: *const u16,
                title: *const u16,
                style: u32,
                x: i32,
                y: i32,
                width: i32,
                height: i32,
                parent: Hwnd,
                menu: *mut c_void,
                instance: *mut c_void,
                param: *mut c_void,
            ) -> Hwnd;
            fn DestroyWindow(hwnd: Hwnd) -> i32;
        }
        const WS_CHILD: u32 = 0x4000_0000;

        let (frame_class, app_class) = (to_wide("STATIC"), to_wide("Windows.UI.Core.CoreWindow"));
        let window = |class: &[u16], style, parent| unsafe {
            let (class, none) = (class.as_ptr(), null_mut());
            let hwnd = CreateWindowExW(0, class, null(), style, 0, 0, 9, 9, parent, none, none, none);
            assert!(!hwnd.is_null());
            hwnd
        };
        unsafe {
            RegisterClassW(&WndClassW {
                style: 0,
                wnd_proc: DefWindowProcW,
                extra_bytes: [0; 2],
                handles: [null_mut(); 4],
                menu_name: null(),
                class_name: app_class.as_ptr(),
            });
        }
        let frame = window(&frame_class, 0, null_mut());
        assert_eq!(app_window(frame), frame);
        let app = window(&app_class, WS_CHILD, frame);
        assert_eq!(app_window(frame), app);
        unsafe {
            DestroyWindow(frame);
        }
    }

    #[test]
    fn decode_utf16_handles_ascii_unicode_and_unpaired_surrogates() {
        let ascii: Vec<u16> = "svchost.exe".encode_utf16().collect();
        assert_eq!(decode_utf16_fast(&ascii), "svchost.exe");

        let unicode: Vec<u16> = "アプリ_über.exe".encode_utf16().collect();
        assert_eq!(decode_utf16_fast(&unicode), "アプリ_über.exe");

        let invalid = [b'a' as u16, 0xD800, b'b' as u16];
        assert_eq!(decode_utf16_fast(&invalid), "a\u{FFFD}b");

        let mut scratch = String::with_capacity(32);
        decode_utf16_into(&ascii, &mut scratch);
        assert_eq!(scratch, "svchost.exe");
        decode_utf16_into(&unicode, &mut scratch);
        assert_eq!(scratch, "アプリ_über.exe");
        decode_utf16_into(&invalid, &mut scratch);
        assert_eq!(scratch, "a\u{FFFD}b");
    }

    #[test]
    fn zero_alloc_ascii_name_matching_matches_case_and_stems() {
        assert_eq!(strip_exe_suffix_ascii("Chrome.EXE"), "Chrome");
        assert_eq!(strip_exe_suffix_ascii("System"), "System");
        assert!(contains_ignore_ascii_case("SvcHost.exe", "host"));
        assert!(!contains_ignore_ascii_case("svchost.exe", "chrome"));

        let stem = strip_exe_suffix_ascii("MsMpEng.EXE");
        assert!(matches_target_name("MsMpEng.EXE", stem, "msmpeng"));
        assert!(matches_target_name("MsMpEng.EXE", stem, "MSMPENG.exe"));
        assert!(matches_target_name("MsMpEng.EXE", stem, "mpeng"));
        assert!(!matches_target_name("MsMpEng.EXE", stem, "explorer"));
        assert!(matches_target_name("MsMpEng.EXE", stem, " msmpeng.exe "));
    }

    #[test]
    fn names_on_a_list_match_in_any_case_and_without_extension() {
        use super::is_listed;

        let list = ["Discord.EXE", "steam", " game.exe ", "アプリ", "", " ", ".exe"];
        let list = list.map(String::from);
        for name in ["Discord.exe", "discord", "STEAM.EXE", "Game.exe", "アプリ.ExE"] {
            assert!(is_listed(&list, name), "{name}");
        }
        // A blank entry must not stand for a process whose name is unavailable.
        for name in ["chrome.exe", "endgame.exe", ""] {
            assert!(!is_listed(&list, name), "{name}");
        }
    }

    #[test]
    fn blank_name_filters_match_nothing() {
        for blank in ["", "  ", ".exe", " .EXE "] {
            assert!(!matches_target_name("chrome.exe", "chrome", blank), "{blank:?}");
            assert!(!matches_target_name("", "", blank), "{blank:?}");
        }
        let mut scanner = ProcessScanner::new();
        let blanks = [String::new(), " ".into(), ".exe".into()];
        assert!(find_running_matching_with(&mut scanner, &blanks).is_empty());
    }

    #[test]
    fn picked_processes_are_held_to_an_explicit_minimum_only() {
        // Waits for input until its stdin is closed.
        let mut child = Command::new("findstr").arg("x").stdin(Stdio::piped()).spawn().unwrap();
        let matches = |min_ws_for_picked| {
            let report = trim_processes(&TrimOptions {
                pids: vec![child.id()],
                names: Vec::new(),
                exclude_names: Vec::new(),
                protect_foreground: true,
                last_app: None,
                suspended_only: false,
                hard_trim: false,
                passes: 1,
                min_ws_bytes: u64::MAX,
                min_ws_for_picked,
                dry_run: true,
            });
            report.unwrap().trimmed_count
        };
        let found = (matches(false), matches(true));
        drop(child.stdin.take());
        child.wait().unwrap();
        assert_eq!(found, (1, 0));
    }

    #[test]
    fn suspended_detection_respects_bounds_and_requires_every_thread() {
        const STRIDE: usize = size_of::<SystemThreadInformation>();
        let state = std::mem::offset_of!(SystemThreadInformation, thread_state);
        let reason = std::mem::offset_of!(SystemThreadInformation, wait_reason);
        let mut buf = vec![0u8; 3 * STRIDE];
        for t in 0..2 {
            buf[t * STRIDE + state] = KTHREAD_STATE_WAITING as u8;
            buf[t * STRIDE + reason] = KWAIT_REASON_SUSPENDED as u8;
        }
        let end = buf.len();
        assert!(detect_suspended(&buf, 0, end, 2));
        assert!(!detect_suspended(&buf, 0, end, 3), "third thread is running");
        assert!(!detect_suspended(&buf, 0, end, 0));
        assert!(!detect_suspended(&buf, 0, 2 * STRIDE - 1, 2), "past entry end");
        assert!(!detect_suspended(&buf, STRIDE, usize::MAX, 3), "past buffer end");
        assert!(!detect_suspended(&buf, usize::MAX, end, u32::MAX));
    }

    #[test]
    fn live_scans_agree_and_find_this_process() {
        use super::{window_pid, GetShellWindow};

        let mut scanner = ProcessScanner::new();
        let procs = scanner.scan().unwrap();
        let me = procs
            .iter()
            .find(|p| p.pid == std::process::id())
            .expect("own process listed");
        assert!(me.working_set_bytes > 0 && me.thread_count > 0 && !me.is_suspended);
        let shell = procs.iter().find(|p| p.is_shell).map_or(0, |p| p.pid);
        assert_eq!(shell, window_pid(unsafe { GetShellWindow() }));
        assert!(me.created > 0 && me.cycles > 0 && me.context_switches > 0);

        let names = [me.name.to_uppercase()];
        let found = find_running_matching_with(&mut scanner, &names);
        assert_eq!(found, std::slice::from_ref(&me.name));

        let mut table = Vec::new();
        scanner.scan_working_sets_into(&mut table).unwrap();
        assert!(lookup_ws(&table, std::process::id()).is_some_and(|ws| ws > 0));
        assert!(table.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn both_name_queries_find_this_process() {
        use super::{matching_names, NAME_QUERIES};

        let exe = std::env::current_exe().unwrap();
        let names = vec![exe.file_name().unwrap().to_string_lossy().into_owned()];
        let mut scanner = ProcessScanner::new();
        let [short, full] = &NAME_QUERIES;
        // Only newer Windows versions have the short one.
        if let Ok(len) = scanner.query_raw(short.class) {
            assert_eq!(matching_names(&scanner.buf[..len], short, &names), Some(names.clone()));
        }
        let len = scanner.query_raw(full.class).unwrap();
        assert_eq!(matching_names(&scanner.buf[..len], full, &names), Some(names.clone()));
        // Entries that are not laid out as expected are noticed.
        assert_eq!(matching_names(&scanner.buf[..len], short, &names), None);
    }

    #[test]
    fn binary_search_ws_lookup_and_exact_buffer_growth() {
        let table = [(4u32, 1024u64), (120, 4096), (9000, 8192)];
        assert_eq!(lookup_ws(&table, 4), Some(1024));
        assert_eq!(lookup_ws(&table, 120), Some(4096));
        assert_eq!(lookup_ws(&table, 9000), Some(8192));
        assert_eq!(lookup_ws(&table, 500), None);
        assert_eq!(lookup_ws(&[], 4), None);

        let mut buf = Vec::new();
        grow_buf_exact(&mut buf, 1024).unwrap();
        assert_eq!(buf.len(), 1024);
        assert!(buf.capacity() >= 1024);
        grow_buf_exact(&mut buf, 1024 + 16_384).unwrap();
        assert_eq!(buf.len(), 17_408);
        assert!(buf.capacity() >= 17_408);
        // More than Windows can give is an error, and what is there stays usable.
        let error = grow_buf_exact(&mut buf, isize::MAX as usize).unwrap_err();
        assert!(error.to_string().contains("not enough memory"), "{error}");
        assert_eq!(buf.len(), 17_408);
    }

    #[test]
    fn multipass_retrim_predicate_filters_exhausted_processes() {
        let min_ws = 10 * 1024 * 1024;
        // Still exceeds threshold -> retrim
        assert!(should_retrim_next_pass(12 * 1024 * 1024, 0, min_ws));
        // Below threshold, but showed reclaim potential and still above floor -> retrim
        assert!(should_retrim_next_pass(
            2 * 1024 * 1024,
            MIN_RECLAIM_POTENTIAL_BYTES,
            min_ws
        ));
        // Below threshold and negligible reclaim -> stop
        assert!(!should_retrim_next_pass(2 * 1024 * 1024, 4096, min_ws));
        // Already drained below floor -> stop
        assert!(!should_retrim_next_pass(
            32 * 1024,
            MIN_RECLAIM_POTENTIAL_BYTES * 4,
            min_ws
        ));
        // Zero threshold with zero reclaim -> stop
        assert!(!should_retrim_next_pass(2 * 1024 * 1024, 0, 0));
    }
}
