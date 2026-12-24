pub mod elevate;
pub mod memory;
pub mod memory_pressure;
pub mod named_mutex;
pub mod nt;
pub mod nt_ext;
pub mod output_pipe;
pub mod privileges;
pub mod processes;
pub mod protected_copy;
pub mod scheduler;
pub mod stop_event;
pub mod volumes;

use crate::error::{MemError, Result};
use std::ffi::c_void;
use std::mem::{size_of, MaybeUninit};
use std::ptr::{self, addr_of_mut};
use std::sync::OnceLock;
use std::time::Duration;

const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
const SDDL_REVISION_1: u32 = 1;

#[inline]
fn is_valid_handle(h: *mut c_void) -> bool {
    !h.is_null() && h != INVALID_HANDLE_VALUE
}

#[repr(C)]
struct SystemTime {
    w_year: u16,
    w_month: u16,
    _w_day_of_week: u16,
    w_day: u16,
    w_hour: u16,
    w_minute: u16,
    w_second: u16,
    _w_milliseconds: u16,
}

#[repr(C)]
struct ProcessMemoryCountersEx {
    cb: u32,
    _page_fault_count: u32,
    _peak_working_set_size: usize,
    working_set_size: usize,
    _quota_peak_paged_pool_usage: usize,
    _quota_paged_pool_usage: usize,
    _quota_peak_non_paged_pool_usage: usize,
    _quota_non_paged_pool_usage: usize,
    _pagefile_usage: usize,
    _peak_pagefile_usage: usize,
    private_usage: usize,
}

/// Decides who may open a new kernel object.
#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

impl SecurityAttributes {
    fn from_sddl(text: &str) -> Result<Self> {
        let text = to_wide(text);
        let mut descriptor = ptr::null_mut();
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            ) == 0
            {
                return Err(MemError::Win32 {
                    operation: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                    code: GetLastError(),
                });
            }
        }
        Ok(Self {
            length: size_of::<Self>() as u32,
            descriptor,
            inherit_handle: 0,
        })
    }
}

impl Drop for SecurityAttributes {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.descriptor);
        }
    }
}

type HandlerRoutine = unsafe extern "system" fn(dw_ctrl_type: u32) -> i32;

#[link(name = "kernel32")]
extern "system" {
    fn GetLocalTime(lp_system_time: *mut SystemTime);
    fn GetProcessHeap() -> *mut c_void;
    fn HeapCompact(h_heap: *mut c_void, dw_flags: u32) -> usize;
    fn GetCurrentProcess() -> *mut c_void;
    fn SetProcessWorkingSetSizeEx(
        h_process: *mut c_void,
        dw_minimum_working_set_size: usize,
        dw_maximum_working_set_size: usize,
        flags: u32,
    ) -> i32;
    fn K32EmptyWorkingSet(h_process: *mut c_void) -> i32;
    fn K32GetProcessMemoryInfo(
        process: *mut c_void,
        ppsmem_counters: *mut ProcessMemoryCountersEx,
        cb: u32,
    ) -> i32;
    fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
    fn GetConsoleMode(h_console_handle: *mut c_void, lp_mode: *mut u32) -> i32;
    fn SetConsoleMode(h_console_handle: *mut c_void, dw_mode: u32) -> i32;
    fn SetConsoleCtrlHandler(handler_routine: Option<HandlerRoutine>, add: i32) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}

/// Convert a Rust `&str` to a NUL-terminated UTF-16 `Vec<u16>` for Win32 wide APIs.
#[inline]
pub fn to_wide(s: &str) -> Vec<u16> {
    // Every UTF-8 string encodes to at most `s.len()` UTF-16 code units, so this never reallocates.
    let mut wide = Vec::with_capacity(s.len() + 1);
    wide.extend(s.encode_utf16());
    wide.push(0);
    wide
}

/// Convert a NUL-terminated UTF-16 slice to a Rust `String`.
#[inline]
pub fn from_wide_slice(slice: &[u16]) -> String {
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    if len == 0 {
        return String::new();
    }
    String::from_utf16_lossy(&slice[..len])
}

/// Return current local time as `(year, month, day, hour, minute, second)`.
#[inline]
pub fn local_time_now() -> (u16, u16, u16, u16, u16, u16) {
    let st = unsafe {
        let mut st = MaybeUninit::<SystemTime>::uninit();
        GetLocalTime(st.as_mut_ptr());
        st.assume_init()
    };
    (
        st.w_year,
        st.w_month,
        st.w_day,
        st.w_hour,
        st.w_minute,
        st.w_second,
    )
}

/// Compact the process heap and aggressively trim `ramzero`'s own working set to near-zero.
#[inline]
pub fn self_trim_footprint() {
    unsafe {
        let heap = GetProcessHeap();
        if !heap.is_null() {
            HeapCompact(heap, 0);
        }
        let current = GetCurrentProcess();
        SetProcessWorkingSetSizeEx(current, usize::MAX, usize::MAX, 0);
        K32EmptyWorkingSet(current);
    }
}

/// Return `(working_set_bytes, private_bytes)` for the current process.
#[inline]
pub fn get_self_memory_bytes() -> (u64, u64) {
    const CB: u32 = size_of::<ProcessMemoryCountersEx>() as u32;
    let mut pmc = MaybeUninit::<ProcessMemoryCountersEx>::uninit();
    unsafe {
        addr_of_mut!((*pmc.as_mut_ptr()).cb).write(CB);
        if K32GetProcessMemoryInfo(GetCurrentProcess(), pmc.as_mut_ptr(), CB) != 0 {
            let pmc = pmc.assume_init();
            return (pmc.working_set_size as u64, pmc.private_usage as u64);
        }
    }
    (0, 0)
}

/// Enable ANSI / VT100 escape sequence processing on `STD_OUTPUT_HANDLE`.
#[inline]
pub fn enable_vt_mode() -> bool {
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if !is_valid_handle(h) {
            return false;
        }
        let mut mode: u32 = 0;
        if GetConsoleMode(h, &mut mode) == 0 {
            return false;
        }
        if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0 {
            return true;
        }
        SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

static ON_CTRL_C: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
const CTRL_CLOSE_EVENT: u32 = 2;

/// Upper bound for a clean shutdown after the console was closed. Windows ends the process on
/// its own after about five seconds, so this only has to be longer than that.
const CLOSE_GRACE: Duration = Duration::from_secs(30);

unsafe extern "system" fn ctrl_c_trampoline(ctrl_type: u32) -> i32 {
    let on_stop = ON_CTRL_C.get().map(|action| &**action as &dyn Fn());
    i32::from(handle_ctrl_event(ctrl_type, on_stop, CLOSE_GRACE))
}

/// Request a stop for Ctrl+C, Ctrl+Break and a closed console. Returns whether the event was
/// handled; logoff and shutdown keep their default behavior.
fn handle_ctrl_event(ctrl_type: u32, on_stop: Option<&dyn Fn()>, close_grace: Duration) -> bool {
    let Some(on_stop) = on_stop else {
        return false;
    };
    if !matches!(ctrl_type, CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT) {
        return false;
    }
    on_stop();
    if ctrl_type == CTRL_CLOSE_EVENT {
        // Windows terminates the process as soon as this handler returns. It runs on its own
        // thread, so wait here while the main thread finishes; its exit ends this wait.
        std::thread::sleep(close_grace);
    }
    true
}

/// Install a Win32 console handler that calls `on_stop` on Ctrl+C, Ctrl+Break or when the console
/// window is closed.
pub fn install_ctrl_c_handler(on_stop: impl Fn() + Send + Sync + 'static) {
    if ON_CTRL_C.set(Box::new(on_stop)).is_ok() {
        unsafe {
            SetConsoleCtrlHandler(Some(ctrl_c_trampoline), 1);
        }
    }
}

pub mod console {
    use super::{
        is_valid_handle, GetConsoleMode, GetStdHandle, SetConsoleMode,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
    };
    use crate::error::{MemError, Result};
    use std::ffi::c_void;
    use std::io::Write;
    use std::time::{Duration, Instant};

    const STD_INPUT_HANDLE: u32 = -10i32 as u32;

    const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
    const ENABLE_LINE_INPUT: u32 = 0x0002;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    const KEY_EVENT: u16 = 0x0001;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const RIGHT_ALT_PRESSED: u32 = 0x0001;
    const LEFT_ALT_PRESSED: u32 = 0x0002;
    const RIGHT_CTRL_PRESSED: u32 = 0x0004;
    const LEFT_CTRL_PRESSED: u32 = 0x0008;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InputRecord {
        event_type: u16,
        _pad: u16,
        b_key_down: i32,
        _w_repeat_count: u16,
        w_virtual_key_code: u16,
        _w_virtual_scan_code: u16,
        u_char: u16,
        dw_control_key_state: u32,
    }

    impl InputRecord {
        const ZEROED: Self = Self {
            event_type: 0,
            _pad: 0,
            b_key_down: 0,
            _w_repeat_count: 0,
            w_virtual_key_code: 0,
            _w_virtual_scan_code: 0,
            u_char: 0,
            dw_control_key_state: 0,
        };
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
        fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
        fn GetNumberOfConsoleInputEvents(
            h_console_input: *mut c_void,
            lpc_number_of_events: *mut u32,
        ) -> i32;
        fn ReadConsoleInputW(
            h_console_input: *mut c_void,
            lp_buffer: *mut InputRecord,
            n_length: u32,
            lp_number_of_events_read: *mut u32,
        ) -> i32;
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Key {
        Char(char),
        Esc,
        CtrlC,
    }

    pub struct RawConsoleGuard {
        stdin_handle: *mut c_void,
        stdout_handle: *mut c_void,
        orig_in_mode: Option<u32>,
        orig_out_mode: Option<u32>,
        alt_screen_active: bool,
    }

    impl RawConsoleGuard {
        /// Enter raw console mode, enable VT output, switch to alternate screen, and hide cursor.
        pub fn enter() -> Result<Self> {
            let stdin_handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            if !is_valid_handle(stdin_handle) {
                return Err(MemError::Win32 {
                    operation: "GetStdHandle(STD_INPUT_HANDLE)",
                    code: unsafe { GetLastError() },
                });
            }

            let mut orig_in_mode = None;
            let mut in_mode: u32 = 0;
            if unsafe { GetConsoleMode(stdin_handle, &mut in_mode) } != 0 {
                let raw_in =
                    in_mode & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
                if raw_in != in_mode {
                    if unsafe { SetConsoleMode(stdin_handle, raw_in) } == 0 {
                        return Err(MemError::Win32 {
                            operation: "SetConsoleMode(stdin)",
                            code: unsafe { GetLastError() },
                        });
                    }
                    orig_in_mode = Some(in_mode);
                }
            }

            let stdout_handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
            let mut orig_out_mode = None;
            if is_valid_handle(stdout_handle) {
                let mut out_mode: u32 = 0;
                if unsafe { GetConsoleMode(stdout_handle, &mut out_mode) } != 0
                    && (out_mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0
                    && unsafe {
                        SetConsoleMode(stdout_handle, out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
                    } != 0
                {
                    orig_out_mode = Some(out_mode);
                }
            }

            let mut guard = Self {
                stdin_handle,
                stdout_handle,
                orig_in_mode,
                orig_out_mode,
                alt_screen_active: false,
            };

            {
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(b"\x1b[?1049h\x1b[?25l")?;
                guard.alt_screen_active = true;
                stdout.flush()?;
            }

            Ok(guard)
        }
    }

    impl Drop for RawConsoleGuard {
        fn drop(&mut self) {
            if self.alt_screen_active {
                let mut stdout = std::io::stdout().lock();
                let _ = stdout.write_all(b"\x1b[?25h\x1b[?1049l");
                let _ = stdout.flush();
            }
            if let Some(mode) = self.orig_in_mode {
                unsafe {
                    SetConsoleMode(self.stdin_handle, mode);
                }
            }
            if let Some(mode) = self.orig_out_mode {
                unsafe {
                    SetConsoleMode(self.stdout_handle, mode);
                }
            }
        }
    }

    #[inline]
    fn decode_key_event(rec: &InputRecord) -> Option<Key> {
        if rec.event_type != KEY_EVENT || rec.b_key_down == 0 {
            return None;
        }

        // AltGr is reported as LeftCtrl+RightAlt, so AltGr+C (`ć`, `©`, ...) is text, not Ctrl+C.
        let state = rec.dw_control_key_state;
        let ctrl = (state & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0
            && (state & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) == 0;
        if rec.u_char == 0x03
            || (ctrl
                && (rec.w_virtual_key_code == 0x43
                    || rec.u_char == u16::from(b'c')
                    || rec.u_char == u16::from(b'C')))
        {
            return Some(Key::CtrlC);
        }
        if rec.w_virtual_key_code == 0x1B || rec.u_char == 0x1B {
            return Some(Key::Esc);
        }
        if rec.u_char >= 0x20 {
            return char::from_u32(u32::from(rec.u_char)).map(Key::Char);
        }
        None
    }

    /// Wait up to `timeout_ms` for a console key-down event.
    ///
    /// Always blocks for the full timeout when no key arrives, including when stdin is missing or
    /// redirected (`< NUL`, a pipe), so callers may use it to pace a loop.
    pub fn poll_key(timeout_ms: u32) -> Option<Key> {
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        let key = poll_console_key(deadline);
        if key.is_none() {
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
        }
        key
    }

    /// Returns `None` early when stdin is not a readable console.
    fn poll_console_key(deadline: Instant) -> Option<Key> {
        let stdin = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        if !is_valid_handle(stdin) {
            return None;
        }
        let mut rec = InputRecord::ZEROED;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait_ms = u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX);
            if unsafe { WaitForSingleObject(stdin, wait_ms) } != WAIT_OBJECT_0 {
                return None;
            }

            let mut count: u32 = 0;
            if unsafe { GetNumberOfConsoleInputEvents(stdin, &mut count) } == 0 {
                return None;
            }

            for _ in 0..count {
                let mut read: u32 = 0;
                if unsafe { ReadConsoleInputW(stdin, &mut rec, 1, &mut read) } == 0 || read == 0 {
                    break;
                }
                if let Some(key) = decode_key_event(&rec) {
                    return Some(key);
                }
            }

            if Instant::now() >= deadline {
                return None;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{
            decode_key_event, poll_key, InputRecord, Key, KEY_EVENT, LEFT_CTRL_PRESSED,
            RIGHT_ALT_PRESSED, RIGHT_CTRL_PRESSED,
        };
        use std::mem::size_of;

        fn key_rec(vk: u16, u_char: u16, ctrl_state: u32, key_down: bool) -> InputRecord {
            InputRecord {
                event_type: KEY_EVENT,
                _pad: 0,
                b_key_down: i32::from(key_down),
                _w_repeat_count: 1,
                w_virtual_key_code: vk,
                _w_virtual_scan_code: 0,
                u_char,
                dw_control_key_state: ctrl_state,
            }
        }

        #[test]
        fn input_record_layout_is_20_bytes() {
            assert_eq!(size_of::<InputRecord>(), 20);
        }

        #[test]
        fn decode_key_event_handles_ctrl_c_esc_chars_and_filters() {
            let mut non_key = key_rec(0, u16::from(b'a'), 0, true);
            non_key.event_type = 0x0002;
            assert_eq!(decode_key_event(&non_key), None);
            assert_eq!(decode_key_event(&key_rec(0, u16::from(b'a'), 0, false)), None);

            assert_eq!(decode_key_event(&key_rec(0, 0x03, 0, true)), Some(Key::CtrlC));
            assert_eq!(
                decode_key_event(&key_rec(0x43, 0, LEFT_CTRL_PRESSED, true)),
                Some(Key::CtrlC)
            );
            assert_eq!(
                decode_key_event(&key_rec(0, u16::from(b'c'), RIGHT_CTRL_PRESSED, true)),
                Some(Key::CtrlC)
            );
            assert_eq!(decode_key_event(&key_rec(0x1B, 0, 0, true)), Some(Key::Esc));
            assert_eq!(decode_key_event(&key_rec(0, 0x1B, 0, true)), Some(Key::Esc));
            assert_eq!(
                decode_key_event(&key_rec(0, u16::from(b'q'), 0, true)),
                Some(Key::Char('q'))
            );
            assert_eq!(decode_key_event(&key_rec(0x0D, 0x0D, 0, true)), None);
            assert_eq!(decode_key_event(&key_rec(0, 0xD800, 0, true)), None);
        }

        #[test]
        fn altgr_c_is_text_not_ctrl_c() {
            let altgr = LEFT_CTRL_PRESSED | RIGHT_ALT_PRESSED;
            assert_eq!(
                decode_key_event(&key_rec(0x43, 0x0107, altgr, true)),
                Some(Key::Char('ć'))
            );
        }

        #[test]
        fn poll_key_without_input_waits_out_the_timeout() {
            // Holds for a console, a pipe, NUL or no stdin at all; a busy loop would return at once.
            let start = std::time::Instant::now();
            if poll_key(60).is_none() {
                assert!(start.elapsed() >= std::time::Duration::from_millis(59));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        from_wide_slice, get_self_memory_bytes, handle_ctrl_event, is_valid_handle,
        local_time_now, to_wide, ProcessMemoryCountersEx, SystemTime, CTRL_BREAK_EVENT,
        CTRL_CLOSE_EVENT, CTRL_C_EVENT, INVALID_HANDLE_VALUE,
    };
    use std::mem::size_of;
    use std::ptr::addr_of_mut;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    #[test]
    fn stop_events_clear_the_flag_and_only_close_waits() {
        let long = Duration::from_secs(60);
        for event in [CTRL_C_EVENT, CTRL_BREAK_EVENT] {
            let running = AtomicBool::new(true);
            let start = Instant::now();
            assert!(handle_ctrl_event(event, Some(&|| running.store(false, Ordering::SeqCst)), long));
            assert!(!running.load(Ordering::SeqCst));
            assert!(start.elapsed() < long);
        }

        let grace = Duration::from_millis(300);
        let running = AtomicBool::new(true);
        let start = Instant::now();
        let stop = || running.store(false, Ordering::SeqCst);
        assert!(handle_ctrl_event(CTRL_CLOSE_EVENT, Some(&stop), grace));
        assert!(!running.load(Ordering::SeqCst));
        assert!(start.elapsed() >= grace);
    }

    #[test]
    fn other_console_events_keep_their_default_handling() {
        let running = AtomicBool::new(true);
        let stop = || running.store(false, Ordering::SeqCst);
        for event in [5, 6, 99] {
            assert!(!handle_ctrl_event(event, Some(&stop), Duration::ZERO));
        }
        assert!(running.load(Ordering::SeqCst));
        assert!(!handle_ctrl_event(CTRL_C_EVENT, None, Duration::ZERO));
    }

    #[test]
    fn to_wide_preallocates_and_encodes() {
        let empty = to_wide("");
        assert_eq!(empty, [0]);
        assert_eq!(empty.capacity(), 1);

        let ascii = to_wide("ramzero");
        assert_eq!(
            ascii,
            [
                u16::from(b'r'),
                u16::from(b'a'),
                u16::from(b'm'),
                u16::from(b'z'),
                u16::from(b'e'),
                u16::from(b'r'),
                u16::from(b'o'),
                0
            ]
        );
        assert_eq!(ascii.capacity(), 8);

        let emoji = to_wide("🦀");
        assert_eq!(emoji, [0xD83E, 0xDD80, 0]);
        assert_eq!(emoji.capacity(), 5);
    }

    #[test]
    fn from_wide_slice_skips_alloc_when_empty_and_roundtrips() {
        let empty = from_wide_slice(&[]);
        assert!(empty.is_empty());
        assert_eq!(empty.capacity(), 0);

        let leading_nul = from_wide_slice(&[0, u16::from(b'x')]);
        assert!(leading_nul.is_empty());
        assert_eq!(leading_nul.capacity(), 0);

        assert_eq!(from_wide_slice(&to_wide("ramzero 🦀")), "ramzero 🦀");
        assert_eq!(
            from_wide_slice(&[u16::from(b'a'), u16::from(b'b')]),
            "ab"
        );
        assert_eq!(
            from_wide_slice(&[u16::from(b'a'), 0, u16::from(b'b')]),
            "a"
        );
    }

    #[test]
    fn structs_and_win32_helpers_sanity() {
        assert_eq!(size_of::<SystemTime>(), 16);
        assert_eq!(
            size_of::<ProcessMemoryCountersEx>(),
            8 + 9 * size_of::<usize>()
        );
        assert!(!is_valid_handle(std::ptr::null_mut()));
        assert!(!is_valid_handle(INVALID_HANDLE_VALUE));
        let mut dummy = 0u8;
        assert!(is_valid_handle(addr_of_mut!(dummy).cast()));

        let (year, month, day, hour, minute, second) = local_time_now();
        assert!(year >= 2000);
        assert!((1..=12).contains(&month));
        assert!((1..=31).contains(&day));
        assert!(hour < 24);
        assert!(minute < 60);
        assert!(second < 60);

        let (ws, _) = get_self_memory_bytes();
        assert!(ws > 0);
    }
}
