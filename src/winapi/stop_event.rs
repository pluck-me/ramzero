//! Named event that lets `ramzero daemon --stop` end a daemon that runs in another process.

use super::to_wide;
use crate::error::{MemError, Result};
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;
use std::time::Duration;

/// One daemon for each logon session.
const DAEMON_STOP: &str = "Local\\RamZeroDaemonStop";
/// By default only administrators could signal the event of an elevated daemon. This lets the
/// user of the session wait for it and set it, so stopping needs no UAC prompt.
const SESSION_USER_MAY_STOP: &str =
    "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x100002;;;IU)S:(ML;;NW;;;ME)";

const EVENT_MODIFY_STATE: u32 = 0x0002;
const SYNCHRONIZE: u32 = 0x0010_0000;
const CREATE_EVENT_MANUAL_RESET: u32 = 0x0001;
const WAIT_OBJECT_0: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ALREADY_EXISTS: u32 = 183;
const SDDL_REVISION_1: u32 = 1;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateEventExW(
        attributes: *const SecurityAttributes,
        name: *const u16,
        flags: u32,
        desired_access: u32,
    ) -> *mut c_void;
    fn OpenEventW(desired_access: u32, inherit_handle: i32, name: *const u16) -> *mut c_void;
    fn SetEvent(event: *mut c_void) -> i32;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn CloseHandle(object: *mut c_void) -> i32;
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

/// Stays set once somebody asked the daemon to stop.
#[derive(Debug)]
pub struct StopEvent(*mut c_void);

// Any thread may wait for an event or set it.
unsafe impl Send for StopEvent {}
unsafe impl Sync for StopEvent {}

impl StopEvent {
    /// The event for a new daemon. `None` when a daemon of this session already has it.
    pub fn create() -> Result<Option<Self>> {
        Self::create_named(DAEMON_STOP)
    }

    /// The event of the daemon that runs in this session, if there is one.
    pub fn open() -> Result<Option<Self>> {
        Self::open_named(DAEMON_STOP)
    }

    fn create_named(name: &str) -> Result<Option<Self>> {
        let sddl = to_wide(SESSION_USER_MAY_STOP);
        let name = to_wide(name);
        let mut descriptor = ptr::null_mut();
        let (handle, code) = unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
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
            let attributes = SecurityAttributes {
                length: size_of::<SecurityAttributes>() as u32,
                descriptor,
                inherit_handle: 0,
            };
            // Asking for more rights than the descriptor grants would fail when the event exists.
            let handle = CreateEventExW(
                &attributes,
                name.as_ptr(),
                CREATE_EVENT_MANUAL_RESET,
                EVENT_MODIFY_STATE | SYNCHRONIZE,
            );
            let code = GetLastError();
            LocalFree(descriptor);
            (handle, code)
        };
        if handle.is_null() {
            return Err(MemError::Win32 { operation: "CreateEventExW", code });
        }
        let event = Self(handle);
        Ok((code != ERROR_ALREADY_EXISTS).then_some(event))
    }

    fn open_named(name: &str) -> Result<Option<Self>> {
        let name = to_wide(name);
        let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, 0, name.as_ptr()) };
        if !handle.is_null() {
            return Ok(Some(Self(handle)));
        }
        match unsafe { GetLastError() } {
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => Err(MemError::Win32 { operation: "OpenEventW", code }),
        }
    }

    pub fn set(&self) {
        unsafe {
            SetEvent(self.0);
        }
    }

    pub fn is_set(&self) -> bool {
        self.wait(Duration::ZERO)
    }

    /// Wait until the event is set, `timeout` at most. Returns whether it is set.
    pub fn wait(&self, timeout: Duration) -> bool {
        // `u32::MAX` would mean "wait forever".
        let ms = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        unsafe { WaitForSingleObject(self.0, ms) == WAIT_OBJECT_0 }
    }
}

impl Drop for StopEvent {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::StopEvent;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    fn name() -> String {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        format!("Local\\RamZeroTest-stop-{}-{n}", std::process::id())
    }

    /// An event that no other test and no real daemon uses.
    pub(crate) fn private_event() -> StopEvent {
        StopEvent::create_named(&name()).unwrap().unwrap()
    }

    #[test]
    fn one_daemon_has_the_event_and_another_process_can_set_it() {
        let name = name();
        assert!(StopEvent::open_named(&name).unwrap().is_none(), "nothing runs");

        let daemon = StopEvent::create_named(&name).unwrap().unwrap();
        assert!(StopEvent::create_named(&name).unwrap().is_none(), "second daemon");
        assert!(!daemon.wait(Duration::from_millis(5)));

        StopEvent::open_named(&name).unwrap().unwrap().set();
        assert!(daemon.wait(Duration::MAX) && daemon.is_set());

        // A daemon that ended, also by a crash, leaves nothing behind.
        drop(daemon);
        assert!(StopEvent::open_named(&name).unwrap().is_none());
        assert!(StopEvent::create_named(&name).unwrap().is_some());
    }
}
