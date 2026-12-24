use crate::error::{MemError, Result};
use crate::winapi::to_wide;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Write};
use std::mem::{size_of, transmute};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
pub const SW_HIDE: i32 = 0;
pub const SW_SHOWNORMAL: i32 = 1;
const INFINITE: u32 = 0xFFFF_FFFF;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const WAIT_FAILED: u32 = 0xFFFF_FFFF;
const ERROR_CANCELLED: u32 = 1223;
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

/// NUL-terminated UTF-16 literal `"ole32.dll"`.
const OLE32_DLL_W: &[u16] = &[
    b'o' as u16,
    b'l' as u16,
    b'e' as u16,
    b'3' as u16,
    b'2' as u16,
    b'.' as u16,
    b'd' as u16,
    b'l' as u16,
    b'l' as u16,
    0,
];

/// NUL-terminated UTF-16 literal `"shell32.dll"`.
const SHELL32_DLL_W: &[u16] = &[
    b's' as u16,
    b'h' as u16,
    b'e' as u16,
    b'l' as u16,
    b'l' as u16,
    b'3' as u16,
    b'2' as u16,
    b'.' as u16,
    b'd' as u16,
    b'l' as u16,
    b'l' as u16,
    0,
];

/// NUL-terminated UTF-16 literal `"runas"`.
const RUNAS_W: &[u16] = &[
    b'r' as u16,
    b'u' as u16,
    b'n' as u16,
    b'a' as u16,
    b's' as u16,
    0,
];

#[repr(C)]
#[allow(dead_code)]
struct ShellExecuteInfoW {
    cb_size: u32,
    f_mask: u32,
    hwnd: *mut c_void,
    lp_verb: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    n_show: i32,
    h_inst_app: *mut c_void,
    lp_id_list: *mut c_void,
    lp_class: *const u16,
    hkey_class: *mut c_void,
    dw_hot_key: u32,
    h_icon_or_monitor: *mut c_void,
    h_process: *mut c_void,
}

type ShellExecuteExWFn = unsafe extern "system" fn(*mut ShellExecuteInfoW) -> i32;
type CoInitializeExFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type CoUninitializeFn = unsafe extern "system" fn();

struct ComGuard {
    _lib: Option<LibraryGuard>,
    uninit: Option<CoUninitializeFn>,
}

impl ComGuard {
    fn enter() -> Self {
        let Ok(lib) = LibraryGuard::load(OLE32_DLL_W, "LoadLibraryW(ole32.dll)") else {
            return Self {
                _lib: None,
                uninit: None,
            };
        };
        let Ok(init_ptr) = lib.get_proc_address(b"CoInitializeEx\0", "GetProcAddress(CoInitializeEx)")
        else {
            return Self {
                _lib: None,
                uninit: None,
            };
        };
        let Ok(uninit_ptr) =
            lib.get_proc_address(b"CoUninitialize\0", "GetProcAddress(CoUninitialize)")
        else {
            return Self {
                _lib: None,
                uninit: None,
            };
        };
        let co_init = unsafe { transmute::<*const c_void, CoInitializeExFn>(init_ptr) };
        let co_uninit = unsafe { transmute::<*const c_void, CoUninitializeFn>(uninit_ptr) };
        let hr = unsafe { co_init(ptr::null_mut(), COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        // S_OK (0) or S_FALSE (1) means we must balance with CoUninitialize.
        if hr == 0 || hr == 1 {
            Self {
                _lib: Some(lib),
                uninit: Some(co_uninit),
            }
        } else {
            Self {
                _lib: None,
                uninit: None,
            }
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if let Some(uninit) = self.uninit {
            unsafe {
                uninit();
            }
        }
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    fn GetLastError() -> u32;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

struct LibraryGuard(*mut c_void);

impl LibraryGuard {
    fn load(wide_name: &[u16], operation: &'static str) -> Result<Self> {
        let h_mod = unsafe { LoadLibraryW(wide_name.as_ptr()) };
        if h_mod.is_null() {
            return Err(MemError::Win32 {
                operation,
                code: unsafe { GetLastError() },
            });
        }
        Ok(Self(h_mod))
    }

    fn get_proc_address(
        &self,
        proc_name: &'static [u8],
        operation: &'static str,
    ) -> Result<*const c_void> {
        debug_assert!(proc_name.ends_with(b"\0"));
        let addr = unsafe { GetProcAddress(self.0, proc_name.as_ptr()) };
        if addr.is_null() {
            return Err(MemError::Win32 {
                operation,
                code: unsafe { GetLastError() },
            });
        }
        Ok(addr)
    }
}

impl Drop for LibraryGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

struct HandleGuard(*mut c_void);

impl HandleGuard {
    fn from_raw(handle: *mut c_void) -> Option<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }

    fn as_raw(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct TempFileGuard(PathBuf);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        let _ = std::fs::remove_file(&path);
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn path_to_wide(path: &Path) -> Vec<u16> {
    let os = path.as_os_str();
    let mut wide = Vec::with_capacity(os.len() + 1);
    wide.extend(os.encode_wide());
    wide.push(0);
    wide
}

fn is_elevate_flag(arg: &str) -> bool {
    arg == "--elevate" || arg == "-E"
}

/// Append a single command-line argument quoted per Windows `CommandLineToArgvW` / CRT rules.
pub(crate) fn push_quoted_win_arg(out: &mut String, arg: &str) {
    if arg.is_empty() {
        out.push_str("\"\"");
        return;
    }

    let needs_quotes = arg
        .bytes()
        .any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'"'));
    if !needs_quotes {
        out.push_str(arg);
        return;
    }

    out.reserve(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;

    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                out.push(ch);
                backslashes = 0;
            }
        }
    }

    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

/// Quote a single command-line argument according to Windows `CommandLineToArgvW` / CRT rules.
pub fn quote_win_arg(arg: &str) -> String {
    let mut out = String::new();
    push_quoted_win_arg(&mut out, arg);
    out
}

#[allow(dead_code)]
pub(crate) fn join_win_args(args: &[String]) -> String {
    if args.is_empty() {
        return String::new();
    }
    let capacity = args.iter().map(String::len).sum::<usize>() + args.len() - 1;
    let mut joined = String::with_capacity(capacity);
    for (idx, arg) in args.iter().enumerate() {
        if idx > 0 {
            joined.push(' ');
        }
        push_quoted_win_arg(&mut joined, arg);
    }
    joined
}

fn build_elevated_params(args: &[String], out_file: Option<&Path>) -> String {
    let out_file_cow = out_file.map(Path::to_string_lossy);
    let out_len = out_file_cow
        .as_ref()
        .map_or(0, |p| "--out-file ".len() + p.len() + 2);
    let args_len: usize = args
        .iter()
        .filter(|a| !is_elevate_flag(a))
        .map(|a| a.len() + 1)
        .sum();

    let mut params = String::with_capacity(out_len + args_len);

    if let Some(path_str) = out_file_cow.as_deref() {
        params.push_str("--out-file ");
        push_quoted_win_arg(&mut params, path_str);
    }

    for arg in args.iter().map(String::as_str).filter(|a| !is_elevate_flag(a)) {
        if !params.is_empty() {
            params.push(' ');
        }
        push_quoted_win_arg(&mut params, arg);
    }

    params
}

fn stream_file_to_writer<W: Write>(path: &Path, writer: &mut W) -> Result<u64> {
    match File::open(path) {
        Ok(mut file) => {
            let copied = io::copy(&mut file, writer)?;
            if copied > 0 {
                writer.flush()?;
            }
            Ok(copied)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(MemError::Io(e)),
    }
}

fn shell_execute_runas(
    exe_path: &Path,
    params: &str,
    parent_hwnd: *mut c_void,
    f_mask: u32,
    n_show: i32,
) -> Result<Option<HandleGuard>> {
    let _com = ComGuard::enter();
    let lib_guard = LibraryGuard::load(SHELL32_DLL_W, "LoadLibraryW(shell32.dll)")?;
    let proc_addr =
        lib_guard.get_proc_address(b"ShellExecuteExW\0", "GetProcAddress(ShellExecuteExW)")?;
    let shell_execute_ex = unsafe { transmute::<*const c_void, ShellExecuteExWFn>(proc_addr) };

    let file_w = path_to_wide(exe_path);
    let params_w = if params.is_empty() {
        None
    } else {
        Some(to_wide(params))
    };
    let dir_w = exe_path.parent().map(path_to_wide);

    let effective_mask = f_mask | SEE_MASK_NOASYNC;
    let mut sei = ShellExecuteInfoW {
        cb_size: size_of::<ShellExecuteInfoW>() as u32,
        f_mask: effective_mask,
        hwnd: parent_hwnd,
        lp_verb: RUNAS_W.as_ptr(),
        lp_file: file_w.as_ptr(),
        lp_parameters: params_w.as_ref().map_or(ptr::null(), Vec::as_ptr),
        lp_directory: dir_w.as_ref().map_or(ptr::null(), Vec::as_ptr),
        n_show,
        h_inst_app: ptr::null_mut(),
        lp_id_list: ptr::null_mut(),
        lp_class: ptr::null(),
        hkey_class: ptr::null_mut(),
        dw_hot_key: 0,
        h_icon_or_monitor: ptr::null_mut(),
        h_process: ptr::null_mut(),
    };

    let ok = unsafe { shell_execute_ex(&mut sei) };
    let last_err = if ok == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };
    let proc_guard = HandleGuard::from_raw(sei.h_process);

    if ok == 0 {
        if last_err == ERROR_CANCELLED {
            return Err(MemError::InsufficientPrivileges {
                operation: "UAC Elevation",
                required: "User canceled the Administrator UAC prompt",
            });
        }
        return Err(MemError::Win32 {
            operation: "ShellExecuteExW",
            code: last_err,
        });
    }

    if (effective_mask & SEE_MASK_NOCLOSEPROCESS) != 0 {
        Ok(proc_guard)
    } else {
        drop(proc_guard);
        Ok(None)
    }
}

/// Relaunch the current executable with UAC elevation (`runas`), wait for completion,
/// forward its captured output to stdout verbatim, and return its exit code.
pub fn relaunch_elevated(args: &[String]) -> Result<u32> {
    let exe_path = std::env::current_exe()?;
    let tmp_guard = TempFileGuard::new(
        std::env::temp_dir().join(format!("ramzero-elev-{}.out", std::process::id())),
    );

    let params = build_elevated_params(args, Some(tmp_guard.path()));
    let proc_handle = shell_execute_runas(
        &exe_path,
        &params,
        ptr::null_mut(),
        SEE_MASK_NOCLOSEPROCESS,
        SW_HIDE,
    )?
    .ok_or_else(|| MemError::Win32 {
        operation: "ShellExecuteExW(hProcess)",
        code: unsafe { GetLastError() },
    })?;

    let wait_res = unsafe { WaitForSingleObject(proc_handle.as_raw(), INFINITE) };
    if wait_res == WAIT_FAILED {
        return Err(MemError::Win32 {
            operation: "WaitForSingleObject",
            code: unsafe { GetLastError() },
        });
    }

    let mut exit_code: u32 = 0;
    if unsafe { GetExitCodeProcess(proc_handle.as_raw(), &mut exit_code) } == 0 {
        return Err(MemError::Win32 {
            operation: "GetExitCodeProcess",
            code: unsafe { GetLastError() },
        });
    }
    drop(proc_handle);

    let mut stdout = io::stdout().lock();
    stream_file_to_writer(tmp_guard.path(), &mut stdout)?;

    Ok(exit_code)
}

/// Relaunch a specific executable with UAC elevation (`runas`), verify it does not exit
/// immediately with an error, and detach cleanly.
pub fn relaunch_exe_elevated_detached(
    exe_path: &Path,
    args: &[String],
    parent_hwnd: *mut c_void,
    n_show: i32,
) -> Result<()> {
    let params = build_elevated_params(args, None);
    let proc_handle =
        shell_execute_runas(exe_path, &params, parent_hwnd, SEE_MASK_NOCLOSEPROCESS, n_show)?;

    if let Some(handle) = proc_handle {
        // Brief health check: make sure the elevated process did not crash immediately on startup.
        let wait_res = unsafe { WaitForSingleObject(handle.as_raw(), 250) };
        if wait_res == WAIT_OBJECT_0 {
            let mut exit_code: u32 = 0;
            if unsafe { GetExitCodeProcess(handle.as_raw(), &mut exit_code) } != 0
                && exit_code != 0
            {
                return Err(MemError::InvalidInput(format!(
                    "Elevated process exited immediately with code {} (0x{:08X})",
                    exit_code, exit_code
                )));
            }
        } else if wait_res != WAIT_TIMEOUT && wait_res == WAIT_FAILED {
            return Err(MemError::Win32 {
                operation: "WaitForSingleObject",
                code: unsafe { GetLastError() },
            });
        }
    }
    Ok(())
}

/// Relaunch the current executable with UAC elevation (`runas`) without waiting for exit.
pub fn relaunch_elevated_detached(args: &[String]) -> Result<()> {
    let exe_path = std::env::current_exe()?;
    let is_daemon = args
        .iter()
        .map(String::as_str)
        .find(|a| !is_elevate_flag(a))
        .is_some_and(|s| s.eq_ignore_ascii_case("daemon"));
    let n_show = if is_daemon { SW_HIDE } else { SW_SHOWNORMAL };

    relaunch_exe_elevated_detached(&exe_path, args, ptr::null_mut(), n_show)
}

#[cfg(test)]
mod tests {
    use super::{
        build_elevated_params, join_win_args, quote_win_arg, stream_file_to_writer, HandleGuard,
        ShellExecuteInfoW, TempFileGuard, INVALID_HANDLE_VALUE, RUNAS_W, SHELL32_DLL_W,
    };
    use crate::winapi::to_wide;
    use std::io::Write;
    use std::mem::size_of;
    use std::path::Path;
    use std::ptr;

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn shell_execute_info_w_size_is_112_bytes_on_x64() {
        assert_eq!(size_of::<ShellExecuteInfoW>(), 112);
    }

    #[test]
    fn const_wide_literals_match_to_wide() {
        assert_eq!(SHELL32_DLL_W, to_wide("shell32.dll").as_slice());
        assert_eq!(RUNAS_W, to_wide("runas").as_slice());
    }

    #[test]
    fn handle_guard_rejects_null_and_invalid_handle() {
        assert!(HandleGuard::from_raw(ptr::null_mut()).is_none());
        assert!(HandleGuard::from_raw(INVALID_HANDLE_VALUE).is_none());
    }

    #[test]
    fn quote_win_arg_handles_empty_and_plain() {
        assert_eq!(quote_win_arg(""), "\"\"");
        assert_eq!(quote_win_arg("clean"), "clean");
        assert_eq!(quote_win_arg("--preset=max"), "--preset=max");
        assert_eq!(
            quote_win_arg(r"C:\Tools\ramzero.exe"),
            r"C:\Tools\ramzero.exe"
        );
    }

    #[test]
    fn quote_win_arg_handles_spaces_tabs_quotes_and_backslashes() {
        assert_eq!(
            quote_win_arg(r"C:\Program Files\ramzero\ramzero.exe"),
            r#""C:\Program Files\ramzero\ramzero.exe""#
        );
        assert_eq!(
            quote_win_arg(r"C:\path with spaces\"),
            r#""C:\path with spaces\\""#
        );
        assert_eq!(quote_win_arg(r"C:\a b\\"), r#""C:\a b\\\\""#);
        assert_eq!(quote_win_arg(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote_win_arg(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quote_win_arg("tab\there"), "\"tab\there\"");
    }

    #[test]
    fn join_win_args_combines_quoted_arguments() {
        let args = vec![
            "--out-file".to_string(),
            r"C:\Users\Test User\AppData\Local\Temp\ramzero-elev-1.out".to_string(),
            "clean".to_string(),
            "--preset".to_string(),
            "max".to_string(),
        ];
        assert_eq!(
            join_win_args(&args),
            r#"--out-file "C:\Users\Test User\AppData\Local\Temp\ramzero-elev-1.out" clean --preset max"#
        );
        assert_eq!(join_win_args(&[]), "");
    }

    #[test]
    fn build_elevated_params_strips_both_elevate_flags() {
        let args = vec![
            "-E".to_string(),
            "--elevate".to_string(),
            "clean".to_string(),
            "--preset".to_string(),
            "max".to_string(),
            "-E".to_string(),
        ];
        let out_path = Path::new(r"C:\Users\Test User\Temp\ramzero-elev-42.out");
        assert_eq!(
            build_elevated_params(&args, Some(out_path)),
            r#"--out-file "C:\Users\Test User\Temp\ramzero-elev-42.out" clean --preset max"#
        );
        assert_eq!(build_elevated_params(&args, None), "clean --preset max");
        assert_eq!(
            build_elevated_params(&["-E".to_string(), "--elevate".to_string()], None),
            ""
        );
    }

    #[test]
    fn stream_file_to_writer_streams_large_output_and_cleans_up() {
        let tmp_path = std::env::temp_dir()
            .join(format!("ramzero-test-stream-{}.out", std::process::id()));

        {
            let guard = TempFileGuard::new(tmp_path.clone());
            let mut sink = Vec::new();
            assert_eq!(stream_file_to_writer(guard.path(), &mut sink).unwrap(), 0);
            assert!(sink.is_empty());

            let payload = vec![b'A'; 128 * 1024 + 37];
            {
                let mut f = std::fs::File::create(guard.path()).unwrap();
                f.write_all(&payload).unwrap();
                f.flush().unwrap();
            }

            let copied = stream_file_to_writer(guard.path(), &mut sink).unwrap();
            assert_eq!(copied as usize, payload.len());
            assert_eq!(sink, payload);
        }

        assert!(!tmp_path.exists());
    }
}
