use crate::error::{MemError, Result};
use std::ffi::c_void;
use std::ptr;

const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
const GENERIC_WRITE_ACCESS: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;
const DRIVE_REMOVABLE_TYPE: u32 = 2;
const DRIVE_FIXED_TYPE: u32 = 3;
const DRIVE_RAMDISK_TYPE: u32 = 6;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_WRITE_PROTECT: u32 = 19;
const ERROR_NOT_READY: u32 = 21;
const ERROR_SHARING_VIOLATION: u32 = 32;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MEDIA_IN_DRIVE: u32 = 1112;

#[link(name = "kernel32")]
extern "system" {
    fn FindFirstVolumeW(lpsz_volume_name: *mut u16, cch_buffer_length: u32) -> *mut c_void;
    fn FindNextVolumeW(
        h_find_volume: *mut c_void,
        lpsz_volume_name: *mut u16,
        cch_buffer_length: u32,
    ) -> i32;
    fn FindVolumeClose(h_find_volume: *mut c_void) -> i32;
    fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    fn GetVolumePathNamesForVolumeNameW(
        lpsz_volume_name: *const u16,
        lpsz_volume_path_names: *mut u16,
        cch_buffer_length: u32,
        lpcch_return_length: *mut u32,
    ) -> i32;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const c_void,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: *mut c_void,
    ) -> *mut c_void;
    fn FlushFileBuffers(h_file: *mut c_void) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

struct VolumeFindGuard(*mut c_void);

impl Drop for VolumeFindGuard {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            FindVolumeClose(self.0);
        }
    }
}

struct HandleGuard(*mut c_void);

impl Drop for HandleGuard {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[derive(Debug, Clone)]
pub struct VolumeFlushItem {
    pub volume_guid: String,
    pub mount_points: Vec<String>,
    pub flushed: bool,
    pub skipped_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VolumeFlushReport {
    pub flushed_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub items: Vec<VolumeFlushItem>,
}

/// The volume has nothing to flush right now (read-only, empty reader, locked): skip, don't fail.
fn is_unavailable(err: u32) -> bool {
    matches!(
        err,
        ERROR_WRITE_PROTECT | ERROR_NOT_READY | ERROR_SHARING_VIOLATION | ERROR_NO_MEDIA_IN_DRIVE
    )
}

/// Error for a run in which no volume could be flushed; only a real access denial blames elevation.
fn all_failed_error(first_failure: u32) -> MemError {
    if first_failure == ERROR_ACCESS_DENIED {
        MemError::InsufficientPrivileges {
            operation: "Flush Volume Cache",
            required: "Administrator access to raw volume handles",
        }
    } else {
        MemError::Win32 {
            operation: "Flush Volume Cache",
            code: first_failure,
        }
    }
}

/// Enumerate all mounted fixed/removable/ramdisk volumes and flush their modified file cache buffers.
pub fn flush_all_volume_caches() -> Result<VolumeFlushReport> {
    let mut volume_buf = [0u16; 1024];
    let find_handle = unsafe { FindFirstVolumeW(volume_buf.as_mut_ptr(), volume_buf.len() as u32) };

    if find_handle == INVALID_HANDLE_VALUE || find_handle.is_null() {
        return Err(MemError::Win32 {
            operation: "FindFirstVolumeW",
            code: unsafe { GetLastError() },
        });
    }
    let find_guard = VolumeFindGuard(find_handle);

    let mut report = VolumeFlushReport {
        flushed_count: 0,
        skipped_count: 0,
        failed_count: 0,
        items: Vec::with_capacity(8),
    };

    let mut first_failure: Option<u32> = None;

    // Reusable stack buffer for GetVolumePathNamesForVolumeNameW (avoids heap alloc per volume)
    let mut mount_buf = [0u16; 512];

    loop {
        volume_buf[volume_buf.len() - 1] = 0;
        let vol_len = volume_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(volume_buf.len() - 1);
        let vol_with_slash = String::from_utf16_lossy(&volume_buf[..vol_len]);
        let drive_type = unsafe { GetDriveTypeW(volume_buf.as_ptr()) };
        let mount_points = get_mount_points(&volume_buf, &mut mount_buf);

        let is_flushable_type = matches!(
            drive_type,
            DRIVE_FIXED_TYPE | DRIVE_REMOVABLE_TYPE | DRIVE_RAMDISK_TYPE
        );

        if !is_flushable_type {
            report.skipped_count += 1;
            report.items.push(VolumeFlushItem {
                volume_guid: vol_with_slash,
                mount_points,
                flushed: false,
                skipped_reason: Some(format!("Non-disk drive type ({drive_type})")),
            });
        } else {
            // CreateFileW on a volume requires NO trailing backslash: \\?\Volume{GUID}
            // Trim trailing '\' directly in-place in the stack UTF-16 buffer (zero heap alloc).
            let mut trimmed_len = vol_len;
            while trimmed_len > 0 && volume_buf[trimmed_len - 1] == b'\\' as u16 {
                trimmed_len -= 1;
            }
            volume_buf[trimmed_len] = 0;

            let hvol = unsafe {
                CreateFileW(
                    volume_buf.as_ptr(),
                    GENERIC_WRITE_ACCESS,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };

            if hvol == INVALID_HANDLE_VALUE || hvol.is_null() {
                let err = unsafe { GetLastError() };
                if is_unavailable(err) {
                    report.skipped_count += 1;
                } else {
                    report.failed_count += 1;
                    first_failure.get_or_insert(err);
                }
                report.items.push(VolumeFlushItem {
                    volume_guid: vol_with_slash,
                    mount_points,
                    flushed: false,
                    skipped_reason: Some(format!("Open failed (Win32 error {err})")),
                });
            } else {
                let vol_guard = HandleGuard(hvol);
                let ok = unsafe { FlushFileBuffers(vol_guard.0) };
                let err = if ok == 0 {
                    unsafe { GetLastError() }
                } else {
                    0
                };
                drop(vol_guard);

                if ok != 0 {
                    report.flushed_count += 1;
                    report.items.push(VolumeFlushItem {
                        volume_guid: vol_with_slash,
                        mount_points,
                        flushed: true,
                        skipped_reason: None,
                    });
                } else {
                    if is_unavailable(err) {
                        report.skipped_count += 1;
                    } else {
                        report.failed_count += 1;
                        first_failure.get_or_insert(err);
                    }
                    report.items.push(VolumeFlushItem {
                        volume_guid: vol_with_slash,
                        mount_points,
                        flushed: false,
                        skipped_reason: Some(format!("Flush failed (Win32 error {err})")),
                    });
                }
            }
        }

        let has_next = unsafe {
            FindNextVolumeW(find_guard.0, volume_buf.as_mut_ptr(), volume_buf.len() as u32)
        };
        if has_next == 0 {
            break;
        }
    }

    drop(find_guard);

    match first_failure {
        Some(err) if report.flushed_count == 0 => Err(all_failed_error(err)),
        _ => Ok(report),
    }
}

fn get_mount_points(volume_name_wide: &[u16], buf: &mut [u16; 512]) -> Vec<String> {
    let mut returned = 0u32;
    let ok = unsafe {
        GetVolumePathNamesForVolumeNameW(
            volume_name_wide.as_ptr(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut returned,
        )
    };
    if ok != 0 {
        let len = (returned as usize).min(buf.len());
        return parse_mount_points(&buf[..len]);
    }
    if unsafe { GetLastError() } == ERROR_MORE_DATA && returned > buf.len() as u32 {
        return get_mount_points_heap(volume_name_wide, returned as usize);
    }
    Vec::new()
}

#[cold]
#[inline(never)]
fn get_mount_points_heap(volume_name_wide: &[u16], needed: usize) -> Vec<String> {
    const MAX_MOUNT_CHARS: usize = 65_536;
    if needed > MAX_MOUNT_CHARS {
        return Vec::new();
    }
    let mut heap_buf = vec![0u16; needed];
    let mut returned = 0u32;
    let ok = unsafe {
        GetVolumePathNamesForVolumeNameW(
            volume_name_wide.as_ptr(),
            heap_buf.as_mut_ptr(),
            heap_buf.len() as u32,
            &mut returned,
        )
    };
    if ok == 0 || returned == 0 {
        return Vec::new();
    }
    let len = (returned as usize).min(heap_buf.len());
    parse_mount_points(&heap_buf[..len])
}

#[inline]
fn parse_mount_points(slice: &[u16]) -> Vec<String> {
    if slice.is_empty() || slice[0] == 0 {
        return Vec::new();
    }
    let mut mounts = Vec::with_capacity(1);
    for part in slice.split(|&c| c == 0) {
        if part.is_empty() {
            break;
        }
        mounts.push(String::from_utf16_lossy(part));
    }
    mounts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_point_multi_sz_parsing_is_bounded() {
        let wide = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        assert_eq!(parse_mount_points(&wide("C:\\\0D:\\m\\\0\0junk")), ["C:\\", "D:\\m\\"]);
        assert_eq!(parse_mount_points(&wide("C:\\")), ["C:\\"]);
        assert!(parse_mount_points(&[]).is_empty());
        assert!(parse_mount_points(&[0, 0]).is_empty());
    }

    #[test]
    fn failures_are_classified_by_their_real_cause() {
        for code in [19, 21, 32, 1112] {
            assert!(is_unavailable(code), "{code}");
        }
        assert!(!is_unavailable(ERROR_ACCESS_DENIED));
        assert!(matches!(
            all_failed_error(ERROR_ACCESS_DENIED),
            MemError::InsufficientPrivileges { .. }
        ));
        // ERROR_IO_DEVICE must surface instead of being reported as a missing-admin problem.
        assert!(matches!(all_failed_error(1117), MemError::Win32 { code: 1117, .. }));
    }
}
