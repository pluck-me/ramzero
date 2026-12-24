use crate::error::{MemError, Result};
use crate::winapi::to_wide;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::mem::{size_of, transmute};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
/// Suppress the shell's own error dialogs; failures are reported by the caller. UAC still prompts.
const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;
pub const SW_HIDE: i32 = 0;
pub const SW_SHOWNORMAL: i32 = 1;
const INFINITE: u32 = 0xFFFF_FFFF;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_FAILED: u32 = 0xFFFF_FFFF;
const ERROR_CANCELLED: u32 = 1223;
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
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

/// Only `S_OK` and `S_FALSE` add a COM reference. `RPC_E_CHANGED_MODE` and other failures
/// must not be balanced with `CoUninitialize`.
const fn com_init_needs_uninit(hr: i32) -> bool {
    hr == 0 || hr == 1
}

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
        if com_init_needs_uninit(hr) {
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
    fn LoadLibraryExW(
        lp_lib_file_name: *const u16,
        h_file: *mut c_void,
        dw_flags: u32,
    ) -> *mut c_void;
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
        let h_mod = unsafe {
            LoadLibraryExW(
                wide_name.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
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
    /// Create an empty capture file that no other launch can be using. `create_new` never opens
    /// a file or link somebody else planted under the same name.
    fn create() -> io::Result<Self> {
        static NEXT_ID: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir();
        loop {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = dir.join(format!(
                "ramzero-elev-{}-{stamp:x}-{}.out",
                std::process::id(),
                NEXT_ID.fetch_add(1, Ordering::Relaxed)
            ));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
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

/// Arguments for the elevated copy: `--elevate`/`-E` removed, everything after a `--`
/// separator (extra args for `task install`) kept verbatim.
fn forwarded_args(args: &[String]) -> impl Iterator<Item = &str> {
    let passthrough = args.iter().position(|a| a == "--").unwrap_or(args.len());
    args.iter()
        .enumerate()
        .filter(move |(idx, arg)| *idx >= passthrough || !is_elevate_flag(arg))
        .map(|(_, arg)| arg.as_str())
}

/// Make the values of path options absolute. Elevated and scheduled processes start in a
/// different directory, where a relative `--config` would silently load the defaults.
pub(crate) fn absolutize_path_args(args: &[String]) -> Vec<String> {
    const PATH_FLAGS: [&str; 3] = ["--config", "--out-file", "--screenshot-bmp"];
    let absolute = |value: &str| {
        std::path::absolute(value).map_or_else(
            |_| value.to_string(),
            |full| full.to_string_lossy().into_owned(),
        )
    };

    let mut out = Vec::with_capacity(args.len());
    let mut is_path_value = false;
    for arg in args {
        if is_path_value {
            out.push(absolute(arg));
            is_path_value = false;
            continue;
        }
        match arg.split_once('=') {
            Some((flag, value)) if PATH_FLAGS.contains(&flag) => {
                out.push(format!("{flag}={}", absolute(value)));
            }
            _ => {
                is_path_value = PATH_FLAGS.contains(&arg.as_str());
                out.push(arg.clone());
            }
        }
    }
    out
}

/// Window state for a detached copy of the console executable, from its subcommand.
fn detached_show_mode(args: &[String]) -> i32 {
    let mut args = forwarded_args(args);
    while let Some(arg) = args.next() {
        match arg {
            // Global options whose value is a separate argument.
            "--config" | "--out-file" => {
                args.next();
            }
            _ if arg.starts_with('-') => {}
            // The daemon has no window. `gui` only starts ramzero-gui.exe, which applies
            // `--minimized` to its own window, so its launcher console stays hidden too.
            "daemon" | "auto" | "d" | "gui" | "ui" | "tray" => return SW_HIDE,
            _ => return SW_SHOWNORMAL,
        }
    }
    SW_SHOWNORMAL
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

/// Join arguments into one command line, quoting each as needed.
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
    let args_len: usize = forwarded_args(args).map(|a| a.len() + 1).sum();

    let mut params = String::with_capacity(out_len + args_len);

    if let Some(path_str) = out_file_cow.as_deref() {
        params.push_str("--out-file ");
        push_quoted_win_arg(&mut params, path_str);
    }

    for arg in forwarded_args(args) {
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

    let effective_mask = f_mask | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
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
                required: "approval of the UAC prompt, which was canceled",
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
    let tmp_guard = TempFileGuard::create()?;

    let params = build_elevated_params(&absolutize_path_args(args), Some(tmp_guard.path()));
    let proc_handle = shell_execute_runas(
        &exe_path,
        &params,
        ptr::null_mut(),
        SEE_MASK_NOCLOSEPROCESS,
        SW_HIDE,
    )?
    .ok_or_else(|| {
        // Success without a handle sets no error code, so there is no GetLastError to report.
        io::Error::other("Windows started the elevated process but returned no handle to wait on")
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

    let copied = stream_file_to_writer(tmp_guard.path(), &mut io::stdout().lock())?;
    if copied == 0 && exit_code != 0 {
        let _ = writeln!(
            io::stderr(),
            "Error: the elevated process exited with code {exit_code} (0x{exit_code:08X}) and no output"
        );
    }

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
        } else if wait_res == WAIT_FAILED {
            return Err(MemError::Win32 {
                operation: "WaitForSingleObject",
                code: unsafe { GetLastError() },
            });
        }
    }
    Ok(())
}

/// Relaunch the current executable with UAC elevation (`runas`) without waiting for exit.
/// `watch` gets its own visible console, `daemon` runs hidden.
pub fn relaunch_elevated_detached(args: &[String]) -> Result<()> {
    let exe_path = std::env::current_exe()?;
    relaunch_exe_elevated_detached(
        &exe_path,
        &absolutize_path_args(args),
        ptr::null_mut(),
        detached_show_mode(args),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        absolutize_path_args, build_elevated_params, com_init_needs_uninit, detached_show_mode,
        join_win_args, quote_win_arg, stream_file_to_writer, HandleGuard, ShellExecuteInfoW,
        TempFileGuard, INVALID_HANDLE_VALUE, OLE32_DLL_W, RUNAS_W, SHELL32_DLL_W, SW_HIDE,
        SW_SHOWNORMAL,
    };
    use crate::winapi::to_wide;
    use std::io::Write;
    use std::mem::size_of;
    use std::path::Path;
    use std::ptr;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn com_is_only_uninitialized_after_successful_init() {
        const RPC_E_CHANGED_MODE: i32 = 0x8001_0106_u32 as i32;
        const E_OUTOFMEMORY: i32 = 0x8007_000E_u32 as i32;
        assert!(com_init_needs_uninit(0));
        assert!(com_init_needs_uninit(1));
        assert!(!com_init_needs_uninit(RPC_E_CHANGED_MODE));
        assert!(!com_init_needs_uninit(E_OUTOFMEMORY));
    }

    #[test]
    fn detached_window_follows_subcommand_past_global_options() {
        for hidden in [
            &["daemon"][..],
            &["-E", "daemon", "--threshold", "85"],
            &["--no-color", "auto"],
            &["--config", "watch", "d"],
            &["--config=a.toml", "-E", "daemon"],
            &["gui"],
            &["ui", "--minimized"],
            &["tray"],
        ] {
            assert_eq!(detached_show_mode(&args(hidden)), SW_HIDE, "{hidden:?}");
        }
        for visible in [
            &["watch"][..],
            &["-E", "w", "--top", "5"],
            &["mon"],
            &["--config", "daemon", "watch"],
            &[],
        ] {
            assert_eq!(detached_show_mode(&args(visible)), SW_SHOWNORMAL, "{visible:?}");
        }
    }

    #[test]
    fn elevate_flags_after_separator_are_preserved() {
        assert_eq!(
            build_elevated_params(&args(&["-E", "task", "install", "--", "clean", "-E"]), None),
            "task install -- clean -E"
        );
    }

    #[test]
    fn path_options_become_absolute_everywhere() {
        let cwd = std::env::current_dir().unwrap();
        let full = |name: &str| cwd.join(name).to_string_lossy().into_owned();
        assert_eq!(
            absolutize_path_args(&args(&[
                "--config", "a.toml", "gui", "--screenshot-bmp=b.bmp", "--", "--config", "c.toml",
            ])),
            vec![
                "--config".to_string(),
                full("a.toml"),
                "gui".into(),
                format!("--screenshot-bmp={}", full("b.bmp")),
                "--".into(),
                "--config".into(),
                full("c.toml"),
            ]
        );
        let untouched = args(&["--config", r"C:\x\y.toml", "clean", "--exclude=a.exe", "--config"]);
        assert_eq!(absolutize_path_args(&untouched), untouched);
    }

    #[test]
    fn capture_files_are_unique_and_removed() {
        let first = TempFileGuard::create().unwrap();
        let second = TempFileGuard::create().unwrap();
        assert_ne!(first.path(), second.path());
        assert!(first.path().is_file() && second.path().is_file());
        let kept = first.path().to_path_buf();
        drop(first);
        assert!(!kept.exists());
        assert!(second.path().is_file());
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn shell_execute_info_w_size_is_112_bytes_on_x64() {
        assert_eq!(size_of::<ShellExecuteInfoW>(), 112);
    }

    #[test]
    fn const_wide_literals_match_to_wide() {
        assert_eq!(OLE32_DLL_W, to_wide("ole32.dll").as_slice());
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
        let tmp_path;
        {
            let guard = TempFileGuard::create().unwrap();
            tmp_path = guard.path().to_path_buf();
            let mut sink = Vec::new();
            assert_eq!(
                stream_file_to_writer(Path::new(r"C:\ramzero-missing.out"), &mut sink).unwrap(),
                0
            );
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
