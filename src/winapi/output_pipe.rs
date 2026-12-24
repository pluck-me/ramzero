//! Pipe that brings the output of an elevated copy to the process that started it.
//!
//! The copy gets a console of its own, and an elevated process should not write to a file in the
//! user's temp folder.

use super::elevate::LibraryGuard;
use super::{is_valid_handle, to_wide, SecurityAttributes};
use crate::error::{MemError, Result};
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::mem::transmute;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

/// The elevated copy is an administrator, but not always the user who started it.
const THIS_USER_AND_ADMINS: &str = "D:(A;;GA;;;OW)(A;;GA;;;BA)";
/// Only for a copy that hangs before it opens the pipe. A start is slow when memory is full.
const CONNECT_TIMEOUT_MS: u32 = 60_000;
const BUFFER_SIZE: u32 = 64 * 1024;

const PIPE_ACCESS_INBOUND: u32 = 0x0000_0001;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const SECURITY_ANONYMOUS: u32 = 0;
const INFINITE: u32 = 0xFFFF_FFFF;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_NO_DATA: u32 = 232;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_OPERATION_ABORTED: u32 = 995;
const ERROR_IO_PENDING: u32 = 997;

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: [u32; 2],
    event: *mut c_void,
}

type ProcessPrngFn = unsafe extern "system" fn(*mut u8, usize) -> i32;

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer_size: u32,
        in_buffer_size: u32,
        default_timeout: u32,
        attributes: *const SecurityAttributes,
    ) -> *mut c_void;
    fn CreateEventW(
        attributes: *const SecurityAttributes,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn ConnectNamedPipe(pipe: *mut c_void, overlapped: *mut Overlapped) -> i32;
    fn ReadFile(
        file: *mut c_void,
        buffer: *mut u8,
        len: u32,
        read: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn GetOverlappedResult(
        file: *mut c_void,
        overlapped: *mut Overlapped,
        transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn CancelIoEx(file: *mut c_void, overlapped: *mut Overlapped) -> i32;
    fn WaitForMultipleObjects(
        count: u32,
        handles: *const *mut c_void,
        wait_all: i32,
        milliseconds: u32,
    ) -> u32;
    fn GetLastError() -> u32;
}

fn pipe_path(id: u128) -> String {
    format!(r"\\.\pipe\ramzero-{id:032x}")
}

/// Loads the library only here, because a normal start does not need it.
fn random_id() -> Result<u128> {
    let library = LibraryGuard::load(
        &to_wide("bcryptprimitives.dll"),
        "LoadLibraryW(bcryptprimitives.dll)",
    )?;
    let address = library.get_proc_address(b"ProcessPrng\0", "GetProcAddress(ProcessPrng)")?;
    let process_prng = unsafe { transmute::<*const c_void, ProcessPrngFn>(address) };
    let mut id = [0u8; 16];
    // Documented to always succeed.
    unsafe { process_prng(id.as_mut_ptr(), id.len()) };
    Ok(u128::from_ne_bytes(id))
}

fn last_error(operation: &'static str) -> MemError {
    MemError::Win32 {
        operation,
        code: unsafe { GetLastError() },
    }
}

/// Open the pipe that another process created with this `id`. That process cannot act with the
/// rights of this one.
pub fn open_output_pipe(id: u128) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .security_qos_flags(SECURITY_ANONYMOUS)
        .open(pipe_path(id))
}

/// The end that reads. It accepts one client.
pub(super) struct OutputPipe {
    pub(super) id: u128,
    pipe: OwnedHandle,
    /// Set when the running operation on `pipe` is done.
    done: OwnedHandle,
}

impl OutputPipe {
    pub(super) fn create() -> Result<Self> {
        Self::create_with_id(random_id()?)
    }

    fn create_with_id(id: u128) -> Result<Self> {
        let attributes = SecurityAttributes::from_sddl(THIS_USER_AND_ADMINS)?;
        let path = to_wide(&pipe_path(id));
        let pipe = unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_REJECT_REMOTE_CLIENTS,
                1,
                0,
                BUFFER_SIZE,
                0,
                &attributes,
            )
        };
        if !is_valid_handle(pipe) {
            return Err(last_error("CreateNamedPipeW"));
        }
        let pipe = unsafe { OwnedHandle::from_raw_handle(pipe) };
        let done = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if !is_valid_handle(done) {
            return Err(last_error("CreateEventW"));
        }
        let done = unsafe { OwnedHandle::from_raw_handle(done) };
        Ok(Self { id, pipe, done })
    }

    /// Write what the copy prints to `out` as it arrives, until the copy closes the pipe or its
    /// `process` ends. Returns how many bytes arrived.
    pub(super) fn forward(&self, process: *mut c_void, out: &mut impl Write) -> Result<u64> {
        if !self.connect(process, CONNECT_TIMEOUT_MS)? {
            return Ok(0);
        }
        let mut buf = [0u8; 8192];
        let mut arrived = 0;
        let mut written = Ok(());
        while let Some(len) = self.run(process, INFINITE, |pipe, overlapped| unsafe {
            ReadFile(pipe, buf.as_mut_ptr(), buf.len() as u32, ptr::null_mut(), overlapped)
        })? {
            arrived += len as u64;
            // Read on after an error: a full pipe would stop the copy in the middle of its work.
            if written.is_ok() {
                written = out.write_all(&buf[..len]).and_then(|()| out.flush());
            }
        }
        match written {
            // A reader that has seen enough is no error: `ramzero -E top | more`, then quit.
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.into()),
            _ => Ok(arrived),
        }
    }

    /// Whether the copy opened the pipe before `process` ended.
    fn connect(&self, process: *mut c_void, timeout_ms: u32) -> Result<bool> {
        let connected = self.run(process, timeout_ms, |pipe, overlapped| unsafe {
            ConnectNamedPipe(pipe, overlapped)
        })?;
        Ok(connected.is_some())
    }

    /// Start an operation on the pipe and wait for its end. `None` when nothing more can arrive,
    /// because the copy closed the pipe or `process` ended.
    fn run(
        &self,
        process: *mut c_void,
        timeout_ms: u32,
        start: impl FnOnce(*mut c_void, *mut Overlapped) -> i32,
    ) -> Result<Option<usize>> {
        const OPERATION: &str = "Reading from the elevated process";
        let pipe = self.pipe.as_raw_handle();
        let done = self.done.as_raw_handle();
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: [0; 2],
            event: done,
        };
        let overlapped = ptr::addr_of_mut!(overlapped);
        let mut waited = WAIT_OBJECT_0;
        if start(pipe, overlapped) == 0 {
            match unsafe { GetLastError() } {
                ERROR_IO_PENDING => unsafe {
                    waited = WaitForMultipleObjects(2, [done, process].as_ptr(), 0, timeout_ms);
                    if waited != WAIT_OBJECT_0 {
                        CancelIoEx(pipe, overlapped);
                    }
                },
                // The copy was faster. If it has already ended, its output is still in the pipe.
                ERROR_PIPE_CONNECTED | ERROR_NO_DATA => return Ok(Some(0)),
                ERROR_BROKEN_PIPE => return Ok(None),
                code => return Err(MemError::Win32 { operation: OPERATION, code }),
            }
        }
        // Waits after a cancel too, because Windows uses the buffers until the operation has ended.
        let mut len = 0;
        if unsafe { GetOverlappedResult(pipe, overlapped, &mut len, 1) } != 0 {
            return Ok(Some(len as usize));
        }
        match unsafe { GetLastError() } {
            ERROR_OPERATION_ABORTED if waited == WAIT_TIMEOUT => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the elevated process started but does not respond",
            )
            .into()),
            ERROR_OPERATION_ABORTED | ERROR_BROKEN_PIPE => Ok(None),
            code => Err(MemError::Win32 { operation: OPERATION, code }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        is_valid_handle, open_output_pipe, pipe_path, random_id, to_wide, CreateEventW,
        CreateNamedPipeW, GetLastError, OutputPipe, PIPE_ACCESS_INBOUND,
    };
    use std::ffi::c_void;
    use std::io::{self, ErrorKind, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::sync::mpsc;
    use std::time::Duration;
    use std::{ptr, thread};

    /// Stands in for the elevated process: a handle that is signaled once it has ended.
    fn process(ended: bool) -> OwnedHandle {
        unsafe {
            let event = CreateEventW(ptr::null(), 1, i32::from(ended), ptr::null());
            assert!(!event.is_null());
            OwnedHandle::from_raw_handle(event)
        }
    }

    fn output(pipe: &OutputPipe, process: &OwnedHandle) -> Vec<u8> {
        let mut out = Vec::new();
        let arrived = pipe.forward(process.as_raw_handle(), &mut out).unwrap();
        assert_eq!(arrived, out.len() as u64);
        out
    }

    #[test]
    fn output_arrives_while_the_copy_runs() {
        struct Screen(mpsc::Sender<Vec<u8>>);
        impl Write for Screen {
            fn write(&mut self, text: &[u8]) -> io::Result<usize> {
                self.0.send(text.to_vec()).unwrap();
                Ok(text.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let pipe = OutputPipe::create().unwrap();
        let running = process(false);
        let (screen, shown) = mpsc::channel();
        thread::scope(|scope| {
            let reader = scope.spawn(|| pipe.forward(running.as_raw_handle(), &mut Screen(screen)));
            let mut copy = open_output_pipe(pipe.id).unwrap();
            for text in [&b"one"[..], b"two"] {
                copy.write_all(text).unwrap();
                assert_eq!(shown.recv_timeout(Duration::from_secs(20)).unwrap(), text);
            }
            drop(copy);
            assert_eq!(reader.join().unwrap().unwrap(), 6);
        });
    }

    #[test]
    fn a_copy_that_ended_is_not_waited_for() {
        let pipe = OutputPipe::create().unwrap();
        assert!(output(&pipe, &process(true)).is_empty(), "never opened the pipe");

        let pipe = OutputPipe::create().unwrap();
        open_output_pipe(pipe.id).unwrap().write_all(b"quick").unwrap();
        assert_eq!(output(&pipe, &process(false)), b"quick", "ended before it was waited for");

        let pipe = OutputPipe::create().unwrap();
        let mut still_open = open_output_pipe(pipe.id).unwrap();
        still_open.write_all(b"last words").unwrap();
        assert_eq!(output(&pipe, &process(true)), b"last words", "left its handle to a child");
    }

    #[test]
    fn a_copy_that_hangs_at_the_start_is_given_up() {
        let pipe = OutputPipe::create().unwrap();
        let error = pipe.connect(process(false).as_raw_handle(), 0).unwrap_err();
        assert!(error.to_string().contains("does not respond"), "{error}");
    }

    #[test]
    fn the_copy_finishes_when_the_reader_has_left() {
        struct Failing(ErrorKind);
        impl Write for Failing {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(self.0.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // More than the pipe holds, so somebody has to read it.
        const LEN: usize = 1 << 20;
        for (kind, is_error) in [(ErrorKind::BrokenPipe, false), (ErrorKind::StorageFull, true)] {
            let pipe = OutputPipe::create().unwrap();
            let id = pipe.id;
            let copy = thread::spawn(move || open_output_pipe(id)?.write_all(&vec![b'x'; LEN]));
            let result = pipe.forward(process(false).as_raw_handle(), &mut Failing(kind));
            assert_eq!(result.is_err(), is_error, "{result:?}");
            drop(pipe);
            copy.join().unwrap().expect("everything was read");
        }
    }

    #[test]
    fn the_pipe_has_one_server_and_one_client() {
        let id = random_id().unwrap();
        let path = to_wide(&pipe_path(id));
        let other_server = || unsafe {
            CreateNamedPipeW(path.as_ptr(), PIPE_ACCESS_INBOUND, 0, 255, 0, 0, 0, ptr::null())
        };
        let earlier = unsafe { OwnedHandle::from_raw_handle(other_server()) };
        assert!(OutputPipe::create_with_id(id).is_err(), "another server was first");
        drop(earlier);

        let pipe = OutputPipe::create_with_id(id).unwrap();
        assert!(!is_valid_handle(other_server()), "another server joins");
        let copy = open_output_pipe(id).unwrap();
        assert!(open_output_pipe(id).is_err(), "second client");
        drop(copy);
        assert!(open_output_pipe(id).is_err(), "client after the first one");
        drop(pipe);
        assert!(open_output_pipe(id).is_err(), "no server");
    }

    #[test]
    fn the_server_gets_no_token_of_the_copy() {
        #[link(name = "advapi32")]
        extern "system" {
            fn ImpersonateNamedPipeClient(pipe: *mut c_void) -> i32;
            fn RevertToSelf() -> i32;
            fn OpenThreadToken(
                thread: *mut c_void,
                access: u32,
                open_as_self: i32,
                token: *mut *mut c_void,
            ) -> i32;
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentThread() -> *mut c_void;
        }
        const TOKEN_QUERY: u32 = 0x0008;
        const ERROR_CANT_OPEN_ANONYMOUS: u32 = 1347;

        let pipe = OutputPipe::create().unwrap();
        let mut copy = open_output_pipe(pipe.id).unwrap();
        // Windows refuses to impersonate before something was read.
        copy.write_all(b"x").unwrap();
        assert_eq!(output(&pipe, &process(true)), b"x");

        let mut token = ptr::null_mut();
        let (opened, code) = unsafe {
            assert_ne!(ImpersonateNamedPipeClient(pipe.pipe.as_raw_handle()), 0);
            let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
            let code = GetLastError();
            assert_ne!(RevertToSelf(), 0);
            (opened, code)
        };
        assert_eq!((opened, code), (0, ERROR_CANT_OPEN_ANONYMOUS));
    }
}
