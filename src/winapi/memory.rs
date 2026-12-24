use crate::error::{MemError, Result};
use crate::winapi::nt::{
    next_entry, nt_query_system_information, nt_success, unicode_in_buffer,
    SystemFilecacheInformation, SystemMemoryListInformation, SystemPagefileInformation,
    STATUS_INFO_LENGTH_MISMATCH, SYSTEM_FILECACHE_INFORMATION, SYSTEM_MEMORY_LIST_INFORMATION,
    SYSTEM_PAGEFILE_INFORMATION,
};
use std::ffi::c_void;
use std::mem::{size_of, MaybeUninit};
use std::ptr;

#[repr(C)]
#[allow(dead_code)]
struct MemoryStatusEx {
    dw_length: u32,
    dw_memory_load: u32,
    ull_total_phys: u64,
    ull_avail_phys: u64,
    ull_total_page_file: u64,
    ull_avail_page_file: u64,
    ull_total_virtual: u64,
    ull_avail_virtual: u64,
    ull_avail_extended_virtual: u64,
}

#[repr(C)]
#[allow(dead_code)]
struct PerformanceInformation {
    cb: u32,
    commit_total: usize,
    commit_limit: usize,
    commit_peak: usize,
    physical_total: usize,
    physical_available: usize,
    system_cache: usize,
    kernel_total: usize,
    kernel_paged: usize,
    kernel_nonpaged: usize,
    page_size: usize,
    handle_count: u32,
    process_count: u32,
    thread_count: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
    fn K32GetPerformanceInfo(
        p_performance_information: *mut PerformanceInformation,
        cb: u32,
    ) -> i32;
    fn GetLastError() -> u32;
}

#[derive(Debug, Clone)]
pub struct PhysicalMemory {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub percent: f64,
}

#[derive(Debug, Clone)]
pub struct CommitMemory {
    pub total_bytes: u64,
    pub limit_bytes: u64,
    pub peak_bytes: u64,
    pub available_bytes: u64,
    pub percent: f64,
}

#[derive(Debug, Clone)]
pub struct SystemCacheMemory {
    pub current_bytes: u64,
    pub peak_bytes: u64,
    pub total_bytes: u64,
    pub percent: f64,
    pub page_fault_count: u32,
}

#[derive(Debug, Clone)]
pub struct KernelMemory {
    pub total_bytes: u64,
    pub paged_bytes: u64,
    pub nonpaged_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct PagefileEntry {
    pub path: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub peak_bytes: u64,
    pub percent: f64,
}

#[derive(Debug, Clone)]
pub struct PageListInfo {
    pub zeroed_bytes: u64,
    pub free_bytes: u64,
    pub modified_bytes: u64,
    pub modified_no_write_bytes: u64,
    pub modified_pagefile_bytes: u64,
    pub bad_bytes: u64,
    pub standby_total_bytes: u64,
    pub standby_by_priority_bytes: [u64; 8],
    pub repurposed_by_priority_bytes: [u64; 8],
}

#[derive(Debug, Clone)]
pub struct SystemCounts {
    pub page_size: u64,
    pub processes: u32,
    pub threads: u32,
    pub handles: u32,
}

/// Complete real-time snapshot of Windows memory state.
#[derive(Debug, Clone)]
pub struct MemorySnapshot {
    pub physical: PhysicalMemory,
    pub commit: CommitMemory,
    pub system_cache: SystemCacheMemory,
    pub kernel: KernelMemory,
    pub pagefiles: Vec<PagefileEntry>,
    pub page_lists: Option<PageListInfo>,
    pub counts: SystemCounts,
}

#[inline(always)]
fn pct(used: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (used as f64 / total as f64) * 100.0
    }
}

/// Capture a complete system memory snapshot.
pub fn query_memory_snapshot() -> Result<MemorySnapshot> {
    // 1. GlobalMemoryStatusEx (accurate physical RAM)
    let mut mem_ex = MaybeUninit::<MemoryStatusEx>::uninit();
    unsafe {
        ptr::addr_of_mut!((*mem_ex.as_mut_ptr()).dw_length)
            .write(size_of::<MemoryStatusEx>() as u32);
    }

    let ok = unsafe { GlobalMemoryStatusEx(mem_ex.as_mut_ptr()) };
    if ok == 0 {
        return Err(MemError::Win32 {
            operation: "GlobalMemoryStatusEx",
            code: unsafe { GetLastError() },
        });
    }
    let mem_ex = unsafe { mem_ex.assume_init() };

    let phys_total = mem_ex.ull_total_phys;
    let phys_avail = mem_ex.ull_avail_phys;
    let phys_used = phys_total.saturating_sub(phys_avail);

    // 2. K32GetPerformanceInfo (Commit, Kernel Pools, System Cache, Handles/Procs/Threads without psapi.dll)
    const PERF_SIZE: u32 = size_of::<PerformanceInformation>() as u32;
    let mut perf_uninit = MaybeUninit::<PerformanceInformation>::uninit();
    unsafe {
        ptr::addr_of_mut!((*perf_uninit.as_mut_ptr()).cb).write(PERF_SIZE);
    }

    let perf_ok = unsafe { K32GetPerformanceInfo(perf_uninit.as_mut_ptr(), PERF_SIZE) };
    let (
        page_size,
        commit_total,
        commit_limit,
        commit_peak,
        kernel,
        perf_cache_bytes,
        processes,
        threads,
        handles,
    ) = if perf_ok != 0 {
        let perf = unsafe { perf_uninit.assume_init() };
        let ps = if perf.page_size > 0 {
            perf.page_size as u64
        } else {
            4096
        };
        let c_limit = if perf.commit_limit > 0 {
            (perf.commit_limit as u64).saturating_mul(ps)
        } else {
            mem_ex.ull_total_page_file
        };
        (
            ps,
            (perf.commit_total as u64).saturating_mul(ps),
            c_limit,
            (perf.commit_peak as u64).saturating_mul(ps),
            KernelMemory {
                total_bytes: (perf.kernel_total as u64).saturating_mul(ps),
                paged_bytes: (perf.kernel_paged as u64).saturating_mul(ps),
                nonpaged_bytes: (perf.kernel_nonpaged as u64).saturating_mul(ps),
            },
            (perf.system_cache as u64).saturating_mul(ps),
            perf.process_count,
            perf.thread_count,
            perf.handle_count,
        )
    } else {
        (
            4096,
            0,
            mem_ex.ull_total_page_file,
            0,
            KernelMemory {
                total_bytes: 0,
                paged_bytes: 0,
                nonpaged_bytes: 0,
            },
            0,
            0,
            0,
            0,
        )
    };
    let commit_avail = commit_limit.saturating_sub(commit_total);

    // 3. SystemFileCacheInformation (detailed cache stats)
    let (cache_cur, cache_peak, cache_faults) =
        query_file_cache_info().unwrap_or((perf_cache_bytes, perf_cache_bytes, 0));

    let cache_effective = if cache_cur > 0 {
        cache_cur
    } else {
        perf_cache_bytes
    };
    let system_cache = SystemCacheMemory {
        current_bytes: cache_effective,
        peak_bytes: cache_peak.max(cache_effective),
        total_bytes: phys_total,
        percent: pct(cache_effective, phys_total),
        page_fault_count: cache_faults,
    };

    // 4. Actual on-disk pagefiles (SystemPagefileInformation)
    let pagefiles = query_pagefiles(page_size);

    // 5. Detailed Windows Memory Manager Page Lists (Zeroed, Free, Modified, Standby P0-P7)
    let page_lists = query_page_lists(page_size);

    Ok(MemorySnapshot {
        physical: PhysicalMemory {
            total_bytes: phys_total,
            available_bytes: phys_avail,
            used_bytes: phys_used,
            percent: pct(phys_used, phys_total),
        },
        commit: CommitMemory {
            total_bytes: commit_total,
            limit_bytes: commit_limit,
            peak_bytes: commit_peak,
            available_bytes: commit_avail,
            percent: pct(commit_total, commit_limit),
        },
        system_cache,
        kernel,
        pagefiles,
        page_lists,
        counts: SystemCounts {
            page_size,
            processes,
            threads,
            handles,
        },
    })
}

#[inline]
fn query_file_cache_info() -> Option<(u64, u64, u32)> {
    let mut info = MaybeUninit::<SystemFilecacheInformation>::uninit();
    let mut ret_len = 0u32;
    let status = unsafe {
        nt_query_system_information(
            SYSTEM_FILECACHE_INFORMATION,
            info.as_mut_ptr() as *mut c_void,
            size_of::<SystemFilecacheInformation>() as u32,
            &mut ret_len,
        )
        .ok()?
    };
    if nt_success(status) {
        let p = info.as_ptr();
        unsafe {
            Some((
                (*p).current_size as u64,
                (*p).peak_size as u64,
                (*p).page_fault_count,
            ))
        }
    } else {
        None
    }
}

#[inline]
fn query_page_lists(page_size: u64) -> Option<PageListInfo> {
    const FULL_SIZE: u32 = size_of::<SystemMemoryListInformation>() as u32;
    const WIN7_SIZE: u32 = (size_of::<SystemMemoryListInformation>() - size_of::<usize>()) as u32;

    let mut info = MaybeUninit::<SystemMemoryListInformation>::uninit();
    let mut ret_len = 0u32;

    let mut status = unsafe {
        nt_query_system_information(
            SYSTEM_MEMORY_LIST_INFORMATION,
            info.as_mut_ptr() as *mut c_void,
            FULL_SIZE,
            &mut ret_len,
        )
        .ok()?
    };

    // Fallback for Windows 7 where ModifiedPageCountPageFile didn't exist (1 usize smaller)
    if status == STATUS_INFO_LENGTH_MISMATCH {
        unsafe {
            ptr::addr_of_mut!((*info.as_mut_ptr()).modified_page_count_page_file).write(0);
        }
        status = unsafe {
            nt_query_system_information(
                SYSTEM_MEMORY_LIST_INFORMATION,
                info.as_mut_ptr() as *mut c_void,
                WIN7_SIZE,
                &mut ret_len,
            )
            .ok()?
        };
    }

    if !nt_success(status) {
        return None;
    }

    let info = unsafe { info.assume_init() };

    let mut standby_by_priority_bytes = [0u64; 8];
    let mut repurposed_by_priority_bytes = [0u64; 8];
    let mut standby_total_bytes = 0u64;

    for (((dst_s, dst_r), &src_s), &src_r) in standby_by_priority_bytes
        .iter_mut()
        .zip(repurposed_by_priority_bytes.iter_mut())
        .zip(&info.page_count_by_priority)
        .zip(&info.repurposed_pages_by_priority)
    {
        let s = (src_s as u64).saturating_mul(page_size);
        *dst_s = s;
        *dst_r = (src_r as u64).saturating_mul(page_size);
        standby_total_bytes = standby_total_bytes.saturating_add(s);
    }

    Some(PageListInfo {
        zeroed_bytes: (info.zero_page_count as u64).saturating_mul(page_size),
        free_bytes: (info.free_page_count as u64).saturating_mul(page_size),
        modified_bytes: (info.modified_page_count as u64).saturating_mul(page_size),
        modified_no_write_bytes: (info.modified_no_write_page_count as u64)
            .saturating_mul(page_size),
        modified_pagefile_bytes: (info.modified_page_count_page_file as u64)
            .saturating_mul(page_size),
        bad_bytes: (info.bad_page_count as u64).saturating_mul(page_size),
        standby_total_bytes,
        standby_by_priority_bytes,
        repurposed_by_priority_bytes,
    })
}

fn query_pagefiles(page_size: u64) -> Vec<PagefileEntry> {
    const STACK_U64S: usize = 2048 / size_of::<u64>();
    const STACK_BYTES: usize = STACK_U64S * size_of::<u64>();

    let mut stack_buf = [0u64; STACK_U64S];
    let mut ret_len: u32 = 0;

    let status = match unsafe {
        nt_query_system_information(
            SYSTEM_PAGEFILE_INFORMATION,
            stack_buf.as_mut_ptr() as *mut c_void,
            STACK_BYTES as u32,
            &mut ret_len,
        )
    } {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };

    if nt_success(status) {
        let valid_len = (ret_len as usize).min(STACK_BYTES);
        if valid_len == 0 {
            return Vec::new();
        }
        // SAFETY: `valid_len` is within the initialized `stack_buf`.
        let buf = unsafe { std::slice::from_raw_parts(stack_buf.as_ptr().cast::<u8>(), valid_len) };
        return parse_pagefiles(buf, page_size);
    }

    if status == STATUS_INFO_LENGTH_MISMATCH {
        return query_pagefiles_heap(ret_len as usize, page_size);
    }

    Vec::new()
}

#[cold]
#[inline(never)]
fn query_pagefiles_heap(initial_hint: usize, page_size: u64) -> Vec<PagefileEntry> {
    const MAX_BUF_BYTES: usize = 1024 * 1024;
    const MIN_HEAP_BYTES: usize = 4096;

    let mut buf_bytes = initial_hint.max(MIN_HEAP_BYTES);
    if buf_bytes > MAX_BUF_BYTES {
        return Vec::new();
    }

    loop {
        let mut heap_buf = vec![0u64; buf_bytes.div_ceil(size_of::<u64>())];
        let call_bytes = (heap_buf.len() * size_of::<u64>()).min(MAX_BUF_BYTES);
        let mut ret_len: u32 = 0;

        let status = match unsafe {
            nt_query_system_information(
                SYSTEM_PAGEFILE_INFORMATION,
                heap_buf.as_mut_ptr() as *mut c_void,
                call_bytes as u32,
                &mut ret_len,
            )
        } {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        if status == STATUS_INFO_LENGTH_MISMATCH {
            let required = ret_len as usize;
            if required > MAX_BUF_BYTES || call_bytes >= MAX_BUF_BYTES {
                return Vec::new();
            }
            buf_bytes = required
                .max(call_bytes.saturating_mul(2))
                .min(MAX_BUF_BYTES);
            continue;
        }

        if !nt_success(status) || ret_len == 0 {
            return Vec::new();
        }

        let valid_len = (ret_len as usize).min(call_bytes);
        // SAFETY: `valid_len` is within the initialized `heap_buf`.
        let buf = unsafe { std::slice::from_raw_parts(heap_buf.as_ptr().cast::<u8>(), valid_len) };
        return parse_pagefiles(buf, page_size);
    }
}

fn parse_pagefiles(buf: &[u8], page_size: u64) -> Vec<PagefileEntry> {
    const ENTRY_SIZE: usize = size_of::<SystemPagefileInformation>();
    const NT_PREFIX: [u16; 4] = [b'\\' as u16, b'?' as u16, b'?' as u16, b'\\' as u16];

    let mut entries = Vec::with_capacity(1);
    let mut cursor = (buf.len() >= ENTRY_SIZE).then_some(0usize);

    while let Some(offset) = cursor {
        // SAFETY: `offset + ENTRY_SIZE <= buf.len()` for the first entry (checked above) and for
        // every later one (guaranteed by `next_entry`).
        let item = unsafe {
            ptr::read_unaligned(buf.as_ptr().add(offset).cast::<SystemPagefileInformation>())
        };

        let path = match unicode_in_buffer(&item.page_file_name, buf) {
            Some(mut name) => {
                while let Some(rest) = name.strip_prefix(&NT_PREFIX) {
                    name = rest;
                }
                String::from_utf16_lossy(name)
            }
            None => String::from("<unknown>"),
        };

        let total_bytes = u64::from(item.total_size).saturating_mul(page_size);
        let used_bytes = u64::from(item.total_in_use).saturating_mul(page_size);
        let peak_bytes = u64::from(item.peak_usage).saturating_mul(page_size);

        entries.push(PagefileEntry {
            path,
            total_bytes,
            used_bytes,
            peak_bytes,
            percent: pct(used_bytes, total_bytes),
        });

        cursor = next_entry(offset, item.next_entry_offset, ENTRY_SIZE, buf.len());
    }

    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::winapi::nt::UnicodeString;

    const ENTRY: usize = size_of::<SystemPagefileInformation>();

    /// Two entries laid out as the kernel does: header, name, header, name.
    fn build(names: [&str; 2], links: [u32; 2]) -> Vec<u64> {
        let mut buf = vec![0u64; 32];
        let base = buf.as_mut_ptr().cast::<u8>();
        for (i, (name, link)) in names.iter().zip(links).enumerate() {
            let wide: Vec<u16> = name.encode_utf16().collect();
            assert!(wide.len() * 2 <= 128 - ENTRY);
            unsafe {
                let entry = base.add(i * 128);
                let text = entry.add(ENTRY).cast::<u16>();
                ptr::copy_nonoverlapping(wide.as_ptr(), text, wide.len());
                entry
                    .cast::<SystemPagefileInformation>()
                    .write(SystemPagefileInformation {
                        next_entry_offset: link,
                        total_size: 1000,
                        total_in_use: 250,
                        peak_usage: u32::MAX,
                        page_file_name: UnicodeString {
                            length: (wide.len() * 2) as u16,
                            maximum_length: (wide.len() * 2) as u16,
                            buffer: text,
                        },
                    });
            }
        }
        buf
    }

    fn bytes(buf: &[u64]) -> &[u8] {
        unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len() * 8) }
    }

    #[test]
    fn parses_linked_pagefiles_and_strips_nt_prefix() {
        let buf = build([r"\??\C:\pagefile.sys", r"D:\swap.sys"], [128, 0]);
        let files = parse_pagefiles(bytes(&buf), 4096);
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].path, r"C:\pagefile.sys");
        assert_eq!(files[1].path, r"D:\swap.sys");
        assert_eq!(files[0].total_bytes, 4_096_000);
        assert_eq!(files[0].percent, 25.0);
        assert_eq!(parse_pagefiles(bytes(&buf), u64::MAX)[0].peak_bytes, u64::MAX);
    }

    #[test]
    fn corrupt_pagefile_buffers_are_not_followed() {
        // Self-overlapping, out-of-range and maximal links end the walk after the first entry.
        for link in [4, 16, 250, u32::MAX] {
            let buf = build(["a", "b"], [link, 0]);
            assert_eq!(parse_pagefiles(bytes(&buf), 4096).len(), 1, "link {link}");
        }
        // A name pointing outside the returned bytes is never dereferenced.
        let buf = build(["a", "b"], [0, 0]);
        assert_eq!(parse_pagefiles(&bytes(&buf)[..ENTRY], 4096)[0].path, "<unknown>");
        assert!(parse_pagefiles(&bytes(&buf)[..ENTRY - 1], 4096).is_empty());
        assert!(parse_pagefiles(&[], 4096).is_empty());
    }

    #[test]
    fn live_snapshot_is_internally_consistent() {
        let snap = query_memory_snapshot().unwrap();
        assert!(snap.physical.total_bytes > 0);
        assert!(snap.physical.used_bytes <= snap.physical.total_bytes);
        assert!((0.0..=100.0).contains(&snap.physical.percent));
        assert!(snap.pagefiles.iter().all(|p| p.path != "<unknown>"));
        assert_eq!(pct(5, 0), 0.0);
    }
}
