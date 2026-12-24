//! RAII guard over a Win32 named mutex, for state shared between RamZero processes.

use super::to_wide;
use std::ffi::c_void;
use std::ptr;
use std::time::Duration;

const SYNCHRONIZE: u32 = 0x0010_0000;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_ABANDONED: u32 = 0x80;

#[link(name = "kernel32")]
extern "system" {
    fn CreateMutexExW(
        lp_mutex_attributes: *const c_void,
        lp_name: *const u16,
        dw_flags: u32,
        dw_desired_access: u32,
    ) -> *mut c_void;
    fn WaitForSingleObject(h_handle: *mut c_void, dw_milliseconds: u32) -> u32;
    fn ReleaseMutex(h_mutex: *mut c_void) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

/// Ownership of a named mutex, released on drop. The raw handle keeps the guard on the thread
/// that acquired it, which is the only one allowed to release it.
#[derive(Debug)]
pub struct NamedMutexGuard(*mut c_void);

impl NamedMutexGuard {
    /// Wait up to `timeout` for the mutex. `None` when it stays busy or cannot be opened.
    pub fn acquire(name: &str, timeout: Duration) -> Option<Self> {
        let name = to_wide(name);
        // `CreateMutexW` always asks for full access, which an unelevated process is denied on a
        // mutex created by an elevated one. Waiting and releasing only need SYNCHRONIZE.
        let handle = unsafe { CreateMutexExW(ptr::null(), name.as_ptr(), 0, SYNCHRONIZE) };
        if handle.is_null() {
            return None;
        }
        // `u32::MAX` would mean "wait forever".
        let wait_ms = u32::try_from(timeout.as_millis()).map_or(u32::MAX - 1, |ms| ms.min(u32::MAX - 1));
        match unsafe { WaitForSingleObject(handle, wait_ms) } {
            // An abandoned mutex is owned too: its previous owner died without releasing it.
            WAIT_OBJECT_0 | WAIT_ABANDONED => Some(Self(handle)),
            _ => {
                unsafe {
                    CloseHandle(handle);
                }
                None
            }
        }
    }
}

impl Drop for NamedMutexGuard {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NamedMutexGuard;
    use std::thread;
    use std::time::Duration;

    const SHORT: Duration = Duration::from_millis(20);
    const LONG: Duration = Duration::from_secs(10);

    fn name(tag: &str) -> String {
        format!("Local\\RamZeroTest-{tag}-{}", std::process::id())
    }

    fn try_from_other_thread(name: &str) -> bool {
        let name = name.to_string();
        thread::spawn(move || NamedMutexGuard::acquire(&name, SHORT).is_some())
            .join()
            .unwrap()
    }

    #[test]
    fn mutex_excludes_others_until_dropped() {
        let name = name("exclusive");
        let guard = NamedMutexGuard::acquire(&name, LONG).unwrap();
        assert!(!try_from_other_thread(&name));
        drop(guard);
        assert!(try_from_other_thread(&name));
    }

    #[test]
    fn abandoned_mutex_is_taken_over_and_released_again() {
        let name = name("abandoned");
        let owned = name.clone();
        // The owner ends without releasing, as a crashed or killed process would.
        thread::spawn(move || std::mem::forget(NamedMutexGuard::acquire(&owned, LONG).unwrap()))
            .join()
            .unwrap();
        let guard = NamedMutexGuard::acquire(&name, LONG).expect("abandoned mutex is acquired");
        assert!(!try_from_other_thread(&name));
        drop(guard);
        assert!(try_from_other_thread(&name));
    }

    #[test]
    fn unusable_name_is_reported_instead_of_blocking() {
        assert!(NamedMutexGuard::acquire("Local\\no\\such\\namespace", LONG).is_none());
    }
}
