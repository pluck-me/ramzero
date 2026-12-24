use crate::winapi::to_wide;
use std::ffi::{c_void, OsStr};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::OnceLock;

pub const SE_PROF_SINGLE_PROCESS_NAME: &str = "SeProfileSingleProcessPrivilege";
pub const SE_INCREASE_QUOTA_NAME: &str = "SeIncreaseQuotaPrivilege";
pub const SE_DEBUG_NAME: &str = "SeDebugPrivilege";

const ERROR_SUCCESS: u32 = 0;
const ERROR_NOT_ALL_ASSIGNED: u32 = 1300;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
const TOKEN_ELEVATION_CLASS: u32 = 20;
const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;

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

static SE_PROF_SINGLE_PROCESS_W: [u16; 32] = ascii_wide(SE_PROF_SINGLE_PROCESS_NAME.as_bytes());
static SE_INCREASE_QUOTA_W: [u16; 25] = ascii_wide(SE_INCREASE_QUOTA_NAME.as_bytes());
static SE_DEBUG_W: [u16; 17] = ascii_wide(SE_DEBUG_NAME.as_bytes());

#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy, Default)]
struct Luid {
    low_part: u32,
    high_part: i32,
}

#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy, Default)]
struct LuidAndAttributes {
    luid: Luid,
    attributes: u32,
}

#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy)]
struct TokenPrivilegesBatch<const N: usize> {
    privilege_count: u32,
    privileges: [LuidAndAttributes; N],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TokenElevation {
    token_is_elevated: u32,
}

struct PrivilegeSpec {
    name: &'static str,
    wide: &'static [u16],
    luid_cache: OnceLock<Luid>,
    purpose: &'static str,
}

static MEMORY_PRIVILEGE_SPECS: [PrivilegeSpec; 3] = [
    PrivilegeSpec {
        name: SE_PROF_SINGLE_PROCESS_NAME,
        wide: &SE_PROF_SINGLE_PROCESS_W,
        luid_cache: OnceLock::new(),
        purpose: "Memory list inspection, Working Set, Standby, Modified, Registry & Combine",
    },
    PrivilegeSpec {
        name: SE_INCREASE_QUOTA_NAME,
        wide: &SE_INCREASE_QUOTA_W,
        luid_cache: OnceLock::new(),
        purpose: "System File Cache flushing & per-process quota adjustments",
    },
    PrivilegeSpec {
        name: SE_DEBUG_NAME,
        wide: &SE_DEBUG_W,
        luid_cache: OnceLock::new(),
        purpose: "Inspecting & trimming protected/other-session processes",
    },
];

struct HandleGuard(*mut c_void);

impl Drop for HandleGuard {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(
        process_handle: *mut c_void,
        desired_access: u32,
        token_handle: *mut *mut c_void,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: *mut c_void,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn LookupPrivilegeValueW(
        lp_system_name: *const u16,
        lp_name: *const u16,
        lp_luid: *mut Luid,
    ) -> i32;
    fn AdjustTokenPrivileges(
        token_handle: *mut c_void,
        disable_all_privileges: i32,
        new_state: *const c_void,
        buffer_length: u32,
        previous_state: *mut c_void,
        return_length: *mut u32,
    ) -> i32;
    fn CreateRestrictedToken(
        existing_token: *mut c_void,
        flags: u32,
        disable_sid_count: u32,
        sids_to_disable: *const SidAndAttributes,
        delete_privilege_count: u32,
        privileges_to_delete: *const c_void,
        restricted_sid_count: u32,
        sids_to_restrict: *const c_void,
        new_token: *mut *mut c_void,
    ) -> i32;
    fn SetTokenInformation(
        token_handle: *mut c_void,
        token_information_class: u32,
        token_information: *const c_void,
        token_information_length: u32,
    ) -> i32;
    fn ImpersonateLoggedOnUser(token: *mut c_void) -> i32;
    fn RevertToSelf() -> i32;
}

#[repr(C)]
struct SidAndAttributes {
    sid: *const u32,
    attributes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegeStatus {
    pub name: String,
    pub enabled: bool,
    pub purpose: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegeReport {
    pub is_elevated: bool,
    pub privileges: Vec<PrivilegeStatus>,
}

impl PrivilegeReport {
    #[inline]
    pub fn has_memory_list_priv(&self) -> bool {
        self.privileges
            .iter()
            .any(|p| p.name == SE_PROF_SINGLE_PROCESS_NAME && p.enabled)
    }

    #[inline]
    pub fn has_file_cache_priv(&self) -> bool {
        self.privileges
            .iter()
            .any(|p| p.name == SE_INCREASE_QUOTA_NAME && p.enabled)
    }

    #[inline]
    pub fn has_debug_priv(&self) -> bool {
        self.privileges
            .iter()
            .any(|p| p.name == SE_DEBUG_NAME && p.enabled)
    }
}

#[inline]
unsafe fn query_token_elevation(token: *mut c_void) -> bool {
    let mut elevation = TokenElevation::default();
    let mut ret_len: u32 = 0;
    let ok = GetTokenInformation(
        token,
        TOKEN_ELEVATION_CLASS,
        (&mut elevation as *mut TokenElevation).cast::<c_void>(),
        size_of::<TokenElevation>() as u32,
        &mut ret_len,
    );
    ok != 0 && elevation.token_is_elevated != 0
}

#[inline]
unsafe fn lookup_privilege_luid(wide_name: *const u16) -> Option<Luid> {
    let mut luid = Luid::default();
    if LookupPrivilegeValueW(std::ptr::null(), wide_name, &mut luid) != 0 {
        Some(luid)
    } else {
        None
    }
}

#[inline]
fn lookup_spec_luid(spec: &PrivilegeSpec) -> Option<Luid> {
    if let Some(&luid) = spec.luid_cache.get() {
        return Some(luid);
    }
    let luid = unsafe { lookup_privilege_luid(spec.wide.as_ptr()) }?;
    let _ = spec.luid_cache.set(luid);
    Some(luid)
}

fn with_wide_privilege_name<R>(name: &str, f: impl FnOnce(*const u16) -> R) -> R {
    match name {
        SE_PROF_SINGLE_PROCESS_NAME => f(SE_PROF_SINGLE_PROCESS_W.as_ptr()),
        SE_INCREASE_QUOTA_NAME => f(SE_INCREASE_QUOTA_W.as_ptr()),
        SE_DEBUG_NAME => f(SE_DEBUG_W.as_ptr()),
        _ => {
            let mut stack_buf = [0u16; 128];
            let mut len = 0usize;
            let mut fits = true;
            for unit in OsStr::new(name).encode_wide() {
                if len + 1 >= stack_buf.len() {
                    fits = false;
                    break;
                }
                stack_buf[len] = unit;
                len += 1;
            }
            if fits {
                stack_buf[len] = 0;
                f(stack_buf.as_ptr())
            } else {
                let wide = to_wide(name);
                f(wide.as_ptr())
            }
        }
    }
}

#[inline]
unsafe fn enable_luid_on_token(token: *mut c_void, luid: Luid) -> bool {
    let tp = TokenPrivilegesBatch {
        privilege_count: 1,
        privileges: [LuidAndAttributes {
            luid,
            attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    let ok = AdjustTokenPrivileges(
        token,
        0,
        (&tp as *const TokenPrivilegesBatch<1>).cast::<c_void>(),
        0,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    // AdjustTokenPrivileges returns nonzero even when ERROR_NOT_ALL_ASSIGNED (1300) occurs.
    ok != 0 && GetLastError() == ERROR_SUCCESS
}

/// Check whether the current process is running with elevated Administrator privileges.
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let _guard = HandleGuard(token);
        query_token_elevation(token)
    }
}

/// Run `job` with the rights that this program would have without administrator rights.
pub fn as_normal_user<T, E: From<io::Error>>(job: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    const TOKEN_DUPLICATE: u32 = 0x0002;
    const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
    const DISABLE_MAX_PRIVILEGE: u32 = 1;
    const TOKEN_INTEGRITY_LEVEL: u32 = 25;
    const SE_GROUP_INTEGRITY: u32 = 0x20;
    // S-1-5-32-544 and S-1-16-8192
    const ADMINISTRATORS: [u32; 4] = [0x0000_0201, 0x0500_0000, 32, 544];
    const MEDIUM_INTEGRITY: [u32; 3] = [0x0000_0101, 0x1000_0000, 8192];

    if !is_elevated() {
        return job();
    }
    let check = |ok: i32| if ok != 0 { Ok(()) } else { Err(io::Error::last_os_error()) };
    let access = TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
    let group = SidAndAttributes { sid: ADMINISTRATORS.as_ptr(), attributes: 0 };
    let level = SidAndAttributes { sid: MEDIUM_INTEGRITY.as_ptr(), attributes: SE_GROUP_INTEGRITY };
    let (mut own, mut limited) = (ptr::null_mut(), ptr::null_mut());
    unsafe {
        check(OpenProcessToken(GetCurrentProcess(), access, &mut own))?;
        let own = HandleGuard(own);
        check(CreateRestrictedToken(
            own.0,
            DISABLE_MAX_PRIVILEGE,
            1,
            &group,
            0,
            ptr::null(),
            0,
            ptr::null(),
            &mut limited,
        ))?;
        let limited = HandleGuard(limited);
        let size = size_of::<SidAndAttributes>() as u32;
        check(SetTokenInformation(limited.0, TOKEN_INTEGRITY_LEVEL, ptr::addr_of!(level).cast(), size))?;
        check(ImpersonateLoggedOnUser(limited.0))?;
        let result = job();
        RevertToSelf();
        result
    }
}

/// Attempt to enable a single named privilege on the current process token.
/// Returns `true` only if the privilege was genuinely assigned and enabled.
pub fn enable_privilege(privilege_name: &str) -> bool {
    if privilege_name.is_empty() {
        return false;
    }

    let luid = if let Some(spec) = MEMORY_PRIVILEGE_SPECS
        .iter()
        .find(|spec| spec.name == privilege_name)
    {
        lookup_spec_luid(spec)
    } else {
        with_wide_privilege_name(privilege_name, |wide_ptr| unsafe {
            lookup_privilege_luid(wide_ptr)
        })
    };

    let Some(luid) = luid else {
        return false;
    };

    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return false;
        }
        let _guard = HandleGuard(token);
        enable_luid_on_token(token, luid)
    }
}

/// Enable all privileges needed for full Windows memory inspection and reduction
/// using a single `OpenProcessToken`/`CloseHandle` cycle.
pub fn enable_all_memory_privileges() -> PrivilegeReport {
    let mut token: *mut c_void = std::ptr::null_mut();
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };

    let (elevated, enabled) = if opened == 0 {
        // Fallback: a restricted token may still allow TOKEN_QUERY for elevation inspection.
        (is_elevated(), [false; 3])
    } else {
        let _guard = HandleGuard(token);
        let elevated = unsafe { query_token_elevation(token) };

        let luids = [
            lookup_spec_luid(&MEMORY_PRIVILEGE_SPECS[0]),
            lookup_spec_luid(&MEMORY_PRIVILEGE_SPECS[1]),
            lookup_spec_luid(&MEMORY_PRIVILEGE_SPECS[2]),
        ];

        let enabled = match luids {
            [Some(l0), Some(l1), Some(l2)] => unsafe {
                let batch = TokenPrivilegesBatch {
                    privilege_count: 3,
                    privileges: [
                        LuidAndAttributes {
                            luid: l0,
                            attributes: SE_PRIVILEGE_ENABLED,
                        },
                        LuidAndAttributes {
                            luid: l1,
                            attributes: SE_PRIVILEGE_ENABLED,
                        },
                        LuidAndAttributes {
                            luid: l2,
                            attributes: SE_PRIVILEGE_ENABLED,
                        },
                    ],
                };
                let ok = AdjustTokenPrivileges(
                    token,
                    0,
                    (&batch as *const TokenPrivilegesBatch<3>).cast::<c_void>(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                if ok == 0 {
                    [false; 3]
                } else {
                    match GetLastError() {
                        ERROR_SUCCESS => [true; 3],
                        ERROR_NOT_ALL_ASSIGNED => [
                            enable_luid_on_token(token, l0),
                            enable_luid_on_token(token, l1),
                            enable_luid_on_token(token, l2),
                        ],
                        _ => [false; 3],
                    }
                }
            },
            _ => [
                luids[0].is_some_and(|l| unsafe { enable_luid_on_token(token, l) }),
                luids[1].is_some_and(|l| unsafe { enable_luid_on_token(token, l) }),
                luids[2].is_some_and(|l| unsafe { enable_luid_on_token(token, l) }),
            ],
        };

        (elevated, enabled)
    };

    let privileges = MEMORY_PRIVILEGE_SPECS
        .iter()
        .zip(enabled)
        .map(|(spec, is_enabled)| PrivilegeStatus {
            name: spec.name.to_string(),
            enabled: is_enabled,
            purpose: spec.purpose.to_string(),
        })
        .collect();

    PrivilegeReport {
        is_elevated: elevated,
        privileges,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_privilege_constants_match_utf16_encoding() {
        assert_eq!(
            SE_PROF_SINGLE_PROCESS_W.as_slice(),
            to_wide(SE_PROF_SINGLE_PROCESS_NAME).as_slice()
        );
        assert_eq!(
            SE_INCREASE_QUOTA_W.as_slice(),
            to_wide(SE_INCREASE_QUOTA_NAME).as_slice()
        );
        assert_eq!(SE_DEBUG_W.as_slice(), to_wide(SE_DEBUG_NAME).as_slice());
        assert_eq!(*SE_PROF_SINGLE_PROCESS_W.last().unwrap(), 0);
        assert_eq!(*SE_INCREASE_QUOTA_W.last().unwrap(), 0);
        assert_eq!(*SE_DEBUG_W.last().unwrap(), 0);
    }

    #[test]
    fn a_normal_user_can_write_own_files_but_not_those_of_windows() {
        let id = std::process::id();
        let own = std::env::temp_dir().join(format!("ramzero-own-{id}"));
        let other = format!(r"{}\ramzero-other-{id}", std::env::var("SystemRoot").unwrap());
        as_normal_user(|| std::fs::write(&own, "x")).unwrap();
        std::fs::remove_file(own).unwrap();

        let denied = as_normal_user(|| std::fs::write(&other, "x")).unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        // After that, the program has its rights again.
        assert_eq!(std::fs::write(&other, "x").is_ok(), is_elevated());
        let _ = std::fs::remove_file(other);
    }

    #[test]
    fn with_wide_privilege_name_uses_const_stack_and_heap_paths() {
        with_wide_privilege_name(SE_DEBUG_NAME, |ptr| {
            assert_eq!(ptr, SE_DEBUG_W.as_ptr());
        });

        let short_custom = "SeBackupPrivilege";
        let expected_short = to_wide(short_custom);
        with_wide_privilege_name(short_custom, |ptr| {
            let slice = unsafe { std::slice::from_raw_parts(ptr, expected_short.len()) };
            assert_eq!(slice, expected_short.as_slice());
        });

        let long_custom = "S".repeat(200);
        let expected_long = to_wide(&long_custom);
        with_wide_privilege_name(&long_custom, |ptr| {
            let slice = unsafe { std::slice::from_raw_parts(ptr, expected_long.len()) };
            assert_eq!(slice, expected_long.as_slice());
        });
    }

    #[test]
    fn token_struct_layouts_match_win32_abi() {
        assert_eq!(size_of::<Luid>(), 8);
        assert_eq!(size_of::<LuidAndAttributes>(), 12);
        assert_eq!(size_of::<TokenPrivilegesBatch<1>>(), 16);
        assert_eq!(size_of::<TokenPrivilegesBatch<3>>(), 40);
        assert_eq!(size_of::<TokenElevation>(), 4);
    }

    #[test]
    fn privilege_report_helpers_check_individual_flags() {
        let report = PrivilegeReport {
            is_elevated: true,
            privileges: vec![
                PrivilegeStatus {
                    name: SE_PROF_SINGLE_PROCESS_NAME.to_string(),
                    enabled: true,
                    purpose: String::new(),
                },
                PrivilegeStatus {
                    name: SE_INCREASE_QUOTA_NAME.to_string(),
                    enabled: false,
                    purpose: String::new(),
                },
                PrivilegeStatus {
                    name: SE_DEBUG_NAME.to_string(),
                    enabled: true,
                    purpose: String::new(),
                },
            ],
        };

        assert!(report.has_memory_list_priv());
        assert!(!report.has_file_cache_priv());
        assert!(report.has_debug_priv());
    }

    #[test]
    fn unknown_and_empty_privilege_names_return_false() {
        assert!(!enable_privilege(""));
        assert!(!enable_privilege("SeNonExistentRamZeroTestPrivilege"));
    }

    #[test]
    fn enable_all_memory_privileges_reports_all_three_specs() {
        let report = enable_all_memory_privileges();
        assert_eq!(report.is_elevated, is_elevated());
        assert_eq!(report.privileges.len(), 3);
        assert_eq!(report.privileges[0].name, SE_PROF_SINGLE_PROCESS_NAME);
        assert_eq!(report.privileges[1].name, SE_INCREASE_QUOTA_NAME);
        assert_eq!(report.privileges[2].name, SE_DEBUG_NAME);
    }
}
