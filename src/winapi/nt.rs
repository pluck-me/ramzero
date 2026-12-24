use crate::error::{MemError, Result};
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::OnceLock;

// SYSTEM_INFORMATION_CLASS values
pub const SYSTEM_PROCESS_INFORMATION: u32 = 5;
pub const SYSTEM_PAGEFILE_INFORMATION: u32 = 18;
pub const SYSTEM_FILECACHE_INFORMATION: u32 = 21;
pub const SYSTEM_MEMORY_LIST_INFORMATION: u32 = 80;
pub const SYSTEM_FILECACHE_INFORMATION_EX: u32 = 81;
pub const SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION: u32 = 130;
pub const SYSTEM_REGISTRY_RECONCILIATION_INFORMATION: u32 = 155;

// SYSTEM_MEMORY_LIST_COMMAND values
pub const MEMORY_EMPTY_WORKING_SETS: u32 = 2;
pub const MEMORY_FLUSH_MODIFIED_LIST: u32 = 3;
pub const MEMORY_PURGE_STANDBY_LIST: u32 = 4;
pub const MEMORY_PURGE_LOW_PRIORITY_STANDBY_LIST: u32 = 5;

pub const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC0000004u32 as i32;

/// Encode an ASCII literal into a NUL-terminated UTF-16 array at compile time.
const fn ascii_wide<const N: usize>(s: &[u8]) -> [u16; N] {
    assert!(s.len() + 1 == N);
    let mut buf = [0u16; N];
    let mut i = 0;
    while i < s.len() {
        assert!(s[i].is_ascii());
        buf[i] = s[i] as u16;
        i += 1;
    }
    buf
}

const NTDLL_W: [u16; 10] = ascii_wide(b"ntdll.dll");
const DNSAPI_W: [u16; 11] = ascii_wide(b"dnsapi.dll");

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    fn GetLastError() -> u32;
}

#[inline]
pub fn nt_success(status: i32) -> bool {
    status >= 0
}

type NtQuerySystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

type NtSetSystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
) -> i32;

type RtlGetVersionFn = unsafe extern "system" fn(lp_version_information: *mut OsVersionInfoW) -> i32;

type DnsFlushResolverCacheFn = unsafe extern "system" fn() -> i32;

struct NtApi {
    query_system_information: NtQuerySystemInformationFn,
    set_system_information: NtSetSystemInformationFn,
    rtl_get_version: RtlGetVersionFn,
}

static NT_API: OnceLock<std::result::Result<NtApi, &'static str>> = OnceLock::new();
static OS_VERSION: OnceLock<OsVersion> = OnceLock::new();

#[inline]
fn api() -> Result<&'static NtApi> {
    let res = NT_API.get_or_init(|| unsafe {
        let hmod = GetModuleHandleW(NTDLL_W.as_ptr());
        if hmod.is_null() {
            return Err("Failed to get handle to ntdll.dll");
        }

        let q_ptr = GetProcAddress(hmod, b"NtQuerySystemInformation\0".as_ptr());
        let s_ptr = GetProcAddress(hmod, b"NtSetSystemInformation\0".as_ptr());
        let v_ptr = GetProcAddress(hmod, b"RtlGetVersion\0".as_ptr());

        if !q_ptr.is_null() && !s_ptr.is_null() && !v_ptr.is_null() {
            Ok(NtApi {
                query_system_information: std::mem::transmute::<
                    *const c_void,
                    NtQuerySystemInformationFn,
                >(q_ptr),
                set_system_information: std::mem::transmute::<
                    *const c_void,
                    NtSetSystemInformationFn,
                >(s_ptr),
                rtl_get_version: std::mem::transmute::<*const c_void, RtlGetVersionFn>(v_ptr),
            })
        } else {
            Err("Failed to resolve required functions from ntdll.dll")
        }
    });

    res.as_ref()
        .map_err(|&msg| MemError::InvalidInput(msg.to_string()))
}

struct LibraryGuard(*mut c_void);

impl Drop for LibraryGuard {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemFilecacheInformation {
    pub current_size: usize,
    pub peak_size: usize,
    pub page_fault_count: u32,
    pub minimum_working_set: usize,
    pub maximum_working_set: usize,
    pub current_size_including_transition_in_pages: usize,
    pub peak_size_including_transition_in_pages: usize,
    pub transition_repurpose_count: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemMemoryListInformation {
    pub zero_page_count: usize,
    pub free_page_count: usize,
    pub modified_page_count: usize,
    pub modified_no_write_page_count: usize,
    pub bad_page_count: usize,
    pub page_count_by_priority: [usize; 8],
    pub repurposed_pages_by_priority: [usize; 8],
    pub modified_page_count_page_file: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct MemoryCombineInformationEx {
    pub handle: *mut c_void,
    pub pages_combined: usize,
    pub flags: u32,
}

impl Default for MemoryCombineInformationEx {
    fn default() -> Self {
        Self {
            handle: std::ptr::null_mut(),
            pages_combined: 0,
            flags: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SystemPagefileInformation {
    pub next_entry_offset: u32,
    pub total_size: u32,
    pub total_in_use: u32,
    pub peak_usage: u32,
    pub page_file_name: UnicodeString,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct OsVersionInfoW {
    pub dw_os_version_info_size: u32,
    pub dw_major_version: u32,
    pub dw_minor_version: u32,
    pub dw_build_number: u32,
    pub dw_platform_id: u32,
    pub sz_csd_version: [u16; 128],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsVersion {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub display_name: String,
}

impl OsVersion {
    #[inline]
    pub fn is_win8_1_or_greater(&self) -> bool {
        (self.major, self.minor) >= (6, 3)
    }

    #[inline]
    pub fn is_win10_or_greater(&self) -> bool {
        self.major >= 10
    }
}

fn format_os_display_name(major: u32, minor: u32, build: u32) -> String {
    match (major, minor, build) {
        (10, _, b) if b >= 22000 => format!("Windows 11 (Build {b})"),
        (10, _, b) => format!("Windows 10 (Build {b})"),
        (6, 3, b) => format!("Windows 8.1 (Build {b})"),
        (6, 2, b) => format!("Windows 8 (Build {b})"),
        (6, 1, b) => format!("Windows 7 (Build {b})"),
        (maj, min, b) => format!("Windows {maj}.{min} (Build {b})"),
    }
}

fn query_os_version() -> OsVersion {
    let mut info = OsVersionInfoW {
        dw_os_version_info_size: size_of::<OsVersionInfoW>() as u32,
        dw_major_version: 0,
        dw_minor_version: 0,
        dw_build_number: 0,
        dw_platform_id: 0,
        sz_csd_version: [0; 128],
    };

    if let Ok(nt) = api() {
        unsafe {
            let _ = (nt.rtl_get_version)(&mut info);
        }
    }

    OsVersion {
        major: info.dw_major_version,
        minor: info.dw_minor_version,
        build: info.dw_build_number,
        display_name: format_os_display_name(
            info.dw_major_version,
            info.dw_minor_version,
            info.dw_build_number,
        ),
    }
}

/// Return a cached reference to the detected Windows OS version without
/// re-invoking `RtlGetVersion` or re-allocating the display string.
#[inline]
pub fn get_os_version_cached() -> &'static OsVersion {
    OS_VERSION.get_or_init(query_os_version)
}

/// Return the Windows OS version (backed by a process-wide `OnceLock<OsVersion>` cache).
pub fn get_os_version() -> OsVersion {
    get_os_version_cached().clone()
}

/// Invoke `NtQuerySystemInformation` dynamically resolved from `ntdll.dll`.
///
/// # Safety
/// `buffer` must be valid for writes of at least `length` bytes (or null if `length == 0`),
/// and `return_length`, if non-null, must point to a valid writable `u32`.
#[inline]
pub unsafe fn nt_query_system_information(
    info_class: u32,
    buffer: *mut c_void,
    length: u32,
    return_length: *mut u32,
) -> Result<i32> {
    let nt = api()?;
    Ok((nt.query_system_information)(
        info_class,
        buffer,
        length,
        return_length,
    ))
}

/// Invoke `NtSetSystemInformation` dynamically resolved from `ntdll.dll`.
///
/// # Safety
/// `buffer` must be valid for reads/writes of `length` bytes matching `info_class`
/// (or null if `length == 0`).
#[inline]
pub unsafe fn nt_set_system_information(
    info_class: u32,
    buffer: *mut c_void,
    length: u32,
) -> Result<i32> {
    let nt = api()?;
    Ok((nt.set_system_information)(info_class, buffer, length))
}

/// Execute a SYSTEM_MEMORY_LIST_COMMAND (WorkingSet, ModifiedList, StandbyList, StandbyPriority0).
pub fn execute_memory_list_command(command: u32, op_name: &'static str) -> Result<()> {
    let mut cmd = command;
    let status = unsafe {
        nt_set_system_information(
            SYSTEM_MEMORY_LIST_INFORMATION,
            (&mut cmd as *mut u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        )?
    };
    if nt_success(status) {
        Ok(())
    } else {
        Err(MemError::nt(op_name, status))
    }
}

/// Flush the Windows System File Cache via SystemFileCacheInformationEx (with fallback to SystemFileCacheInformation).
pub fn flush_system_file_cache() -> Result<()> {
    let nt = api()?;
    let mut sfci = SystemFilecacheInformation {
        minimum_working_set: usize::MAX,
        maximum_working_set: usize::MAX,
        ..Default::default()
    };
    let ptr = (&mut sfci as *mut SystemFilecacheInformation).cast::<c_void>();
    let len = size_of::<SystemFilecacheInformation>() as u32;

    let status = unsafe { (nt.set_system_information)(SYSTEM_FILECACHE_INFORMATION_EX, ptr, len) };
    if nt_success(status) {
        return Ok(());
    }

    // Fallback to SystemFileCacheInformation (class 21)
    let status_fallback =
        unsafe { (nt.set_system_information)(SYSTEM_FILECACHE_INFORMATION, ptr, len) };

    if nt_success(status_fallback) {
        Ok(())
    } else {
        Err(MemError::nt("SystemFileCacheInformationEx", status))
    }
}

/// Flush the Registry Cache (Windows 8.1+).
pub fn flush_registry_cache() -> Result<()> {
    if !get_os_version_cached().is_win8_1_or_greater() {
        return Err(MemError::UnsupportedOs {
            feature: "Registry Cache flush",
            min_version: "Windows 8.1+",
        });
    }

    let status = unsafe {
        nt_set_system_information(
            SYSTEM_REGISTRY_RECONCILIATION_INFORMATION,
            std::ptr::null_mut(),
            0,
        )?
    };

    if nt_success(status) {
        Ok(())
    } else {
        Err(MemError::nt(
            "SystemRegistryReconciliationInformation",
            status,
        ))
    }
}

/// Combine identical physical memory pages (Windows 10+) and return the exact number of pages combined.
pub fn combine_memory_lists() -> Result<usize> {
    if !get_os_version_cached().is_win10_or_greater() {
        return Err(MemError::UnsupportedOs {
            feature: "Combine Memory Lists",
            min_version: "Windows 10+",
        });
    }

    let mut info = MemoryCombineInformationEx::default();
    let status = unsafe {
        nt_set_system_information(
            SYSTEM_COMBINE_PHYSICAL_MEMORY_INFORMATION,
            (&mut info as *mut MemoryCombineInformationEx).cast::<c_void>(),
            size_of::<MemoryCombineInformationEx>() as u32,
        )?
    };

    if nt_success(status) {
        Ok(info.pages_combined)
    } else {
        Err(MemError::nt(
            "SystemCombinePhysicalMemoryInformation",
            status,
        ))
    }
}

/// Flush the Windows DNS Resolver Cache by dynamically loading `dnsapi.dll` on-demand
/// and immediately unloading it with `FreeLibrary` for zero resident RAM overhead.
pub fn flush_dns_cache() -> Result<()> {
    let hmod = unsafe { LoadLibraryW(DNSAPI_W.as_ptr()) };
    if hmod.is_null() {
        return Err(MemError::Win32 {
            operation: "LoadLibraryW(dnsapi.dll)",
            code: unsafe { GetLastError() },
        });
    }
    let _guard = LibraryGuard(hmod);

    let proc_ptr = unsafe { GetProcAddress(hmod, b"DnsFlushResolverCache\0".as_ptr()) };
    if proc_ptr.is_null() {
        return Err(MemError::Win32 {
            operation: "GetProcAddress(DnsFlushResolverCache)",
            code: unsafe { GetLastError() },
        });
    }

    let flush_fn: DnsFlushResolverCacheFn =
        unsafe { std::mem::transmute::<*const c_void, DnsFlushResolverCacheFn>(proc_ptr) };
    if unsafe { flush_fn() } != 0 {
        Ok(())
    } else {
        Err(MemError::Win32 {
            operation: "DnsFlushResolverCache",
            code: unsafe { GetLastError() },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::winapi::to_wide;

    #[test]
    fn wide_dll_constants_match_utf16_encoding() {
        assert_eq!(NTDLL_W.as_slice(), to_wide("ntdll.dll").as_slice());
        assert_eq!(DNSAPI_W.as_slice(), to_wide("dnsapi.dll").as_slice());
        assert_eq!(*NTDLL_W.last().unwrap(), 0);
        assert_eq!(*DNSAPI_W.last().unwrap(), 0);
        assert!(!NTDLL_W[..NTDLL_W.len() - 1].contains(&0));
        assert!(!DNSAPI_W[..DNSAPI_W.len() - 1].contains(&0));
    }

    #[test]
    fn nt_success_checks_sign_bit() {
        assert!(nt_success(0));
        assert!(nt_success(0x0000_0103));
        assert!(!nt_success(STATUS_INFO_LENGTH_MISMATCH));
        assert!(!nt_success(0xC000_0022u32 as i32));
    }

    #[test]
    fn os_version_comparisons_and_formatting() {
        let win7 = OsVersion {
            major: 6,
            minor: 1,
            build: 7601,
            display_name: format_os_display_name(6, 1, 7601),
        };
        assert_eq!(win7.display_name, "Windows 7 (Build 7601)");
        assert!(!win7.is_win8_1_or_greater());
        assert!(!win7.is_win10_or_greater());

        let win8 = OsVersion {
            major: 6,
            minor: 2,
            build: 9200,
            display_name: format_os_display_name(6, 2, 9200),
        };
        assert_eq!(win8.display_name, "Windows 8 (Build 9200)");
        assert!(!win8.is_win8_1_or_greater());
        assert!(!win8.is_win10_or_greater());

        let win81 = OsVersion {
            major: 6,
            minor: 3,
            build: 9600,
            display_name: format_os_display_name(6, 3, 9600),
        };
        assert_eq!(win81.display_name, "Windows 8.1 (Build 9600)");
        assert!(win81.is_win8_1_or_greater());
        assert!(!win81.is_win10_or_greater());

        let win10 = OsVersion {
            major: 10,
            minor: 0,
            build: 19045,
            display_name: format_os_display_name(10, 0, 19045),
        };
        assert_eq!(win10.display_name, "Windows 10 (Build 19045)");
        assert!(win10.is_win8_1_or_greater());
        assert!(win10.is_win10_or_greater());

        let win11 = OsVersion {
            major: 10,
            minor: 0,
            build: 26100,
            display_name: format_os_display_name(10, 0, 26100),
        };
        assert_eq!(win11.display_name, "Windows 11 (Build 26100)");
        assert!(win11.is_win8_1_or_greater());
        assert!(win11.is_win10_or_greater());

        assert_eq!(format_os_display_name(5, 1, 2600), "Windows 5.1 (Build 2600)");
    }

    #[test]
    fn get_os_version_is_cached_via_once_lock() {
        let first = get_os_version_cached();
        let second = get_os_version_cached();
        assert!(std::ptr::eq(first, second));
        assert_eq!(get_os_version(), *first);
        assert!(first.major > 0);
        assert!(!first.display_name.is_empty());
    }

    #[test]
    fn os_version_info_w_layout_is_276_bytes() {
        assert_eq!(size_of::<OsVersionInfoW>(), 276);
    }
}
