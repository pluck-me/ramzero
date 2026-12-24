//! The copy of RamZero that a task with administrator rights starts.
//!
//! Every program of the user can replace files in a folder like Downloads. A task that started
//! RamZero from there would run the replacement with administrator rights at the next logon,
//! without a prompt. Only administrators can change files in Program Files.

use crate::winapi::{from_wide_slice, to_wide};
use std::ffi::c_void;
use std::fs;
use std::io;
use std::mem::size_of_val;
use std::path::{Path, PathBuf};
use std::ptr;

/// Below Program Files. Not `RamZero` itself, where users put RamZero on their own.
const FOLDER: &str = r"RamZero\startup";

#[link(name = "advapi32")]
extern "system" {
    fn RegGetValueW(
        key: isize,
        sub_key: *const u16,
        value: *const u16,
        flags: u32,
        kind: *mut u32,
        data: *mut c_void,
        size: *mut u32,
    ) -> i32;
}

/// The Program Files folder as set for the whole PC. The environment variable of the same name
/// can be changed by the user, and so by any program.
fn program_files() -> io::Result<PathBuf> {
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
    const RRF_RT_REG_SZ: u32 = 2;

    let key = to_wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion");
    let value = to_wide("ProgramFilesDir");
    let mut path = [0u16; 512];
    let mut size = size_of_val(&path) as u32;
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            path.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code));
    }
    Ok(PathBuf::from(from_wide_slice(&path)))
}

/// Whether only administrators can change `exe`, so that an elevated task may start it.
pub fn is_protected(exe: &Path) -> io::Result<bool> {
    is_below(&program_files()?, exe)
}

/// Copy `exe` to a protected place and return the path of the copy. Needs administrator rights.
pub fn create(exe: &Path, name: &str) -> io::Result<PathBuf> {
    create_in(&program_files()?, exe, name)
}

/// Remove the copy called `name` after its task was removed. A copy that still runs stays, and
/// does no harm there.
pub fn discard(name: &str) {
    if let Ok(program_files) = program_files() {
        discard_in(&program_files, name);
    }
}

fn is_below(program_files: &Path, exe: &Path) -> io::Result<bool> {
    Ok(fs::canonicalize(exe)?.starts_with(fs::canonicalize(program_files)?))
}

fn create_in(program_files: &Path, exe: &Path, name: &str) -> io::Result<PathBuf> {
    let copy = program_files.join(FOLDER).join(name);
    // Unlike `fs::copy`, this drops the mark that Windows gives to downloaded files.
    let program = fs::read(exe)?;
    if fs::read(&copy).is_ok_and(|current| current == program) {
        return Ok(copy);
    }
    fs::create_dir_all(program_files.join(FOLDER))?;

    // The copy of an older version may be running. Such a file cannot be written, only renamed.
    let old = copy.with_extension("old");
    let _ = fs::remove_file(&old);
    let had_copy = fs::rename(&copy, &old).is_ok();
    if let Err(e) = fs::write(&copy, &program) {
        let _ = fs::remove_file(&copy);
        if had_copy {
            let _ = fs::rename(&old, &copy);
        }
        return Err(e);
    }
    let _ = fs::remove_file(&old);
    Ok(copy)
}

fn discard_in(program_files: &Path, name: &str) {
    let folder = program_files.join(FOLDER);
    let copy = folder.join(name);
    let _ = fs::remove_file(copy.with_extension("old"));
    let _ = fs::remove_file(copy);
    // Folders with anything else in them stay.
    if let (Ok(()), Some(parent)) = (fs::remove_dir(&folder), folder.parent()) {
        let _ = fs::remove_dir(parent);
    }
}

#[cfg(test)]
mod tests {
    use super::{create_in, discard_in, is_below, program_files, FOLDER};
    use std::fs;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    fn folders(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("ramzero-copy-{tag}-{}", std::process::id()));
        let (program_files, downloads) = (root.join("Program Files"), root.join("Downloads"));
        fs::create_dir_all(&program_files).unwrap();
        fs::create_dir_all(&downloads).unwrap();
        (root, program_files, downloads)
    }

    #[test]
    fn program_files_folder_exists() {
        assert!(program_files().unwrap().is_dir());
    }

    #[test]
    fn a_copy_can_be_updated_while_it_runs_and_removed() {
        let (root, program_files, downloads) = folders("update");
        let exe = downloads.join("ramzero (1).exe");
        // Any small program that waits for input will do.
        let findstr = std::env::var("SystemRoot").unwrap() + r"\System32\findstr.exe";
        fs::write(&exe, fs::read(findstr).unwrap()).unwrap();

        let copy = create_in(&program_files, &exe, "ramzero.exe").unwrap();
        assert_eq!(copy, program_files.join(FOLDER).join("ramzero.exe"));
        assert_eq!(fs::read(&copy).unwrap(), fs::read(&exe).unwrap());
        assert!(is_below(&program_files, &copy).unwrap() && !is_below(&program_files, &exe).unwrap());

        let mut running = Command::new(&copy).arg("x").stdin(Stdio::piped()).spawn().unwrap();
        fs::write(&exe, "new version").unwrap();
        assert_eq!(create_in(&program_files, &exe, "ramzero.exe").unwrap(), copy);
        assert_eq!(fs::read(&copy).unwrap(), b"new version");
        drop(running.stdin.take());
        running.wait().unwrap();

        discard_in(&program_files, "ramzero.exe");
        assert!(!program_files.join("RamZero").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_ramzero_that_the_user_put_there_stays() {
        let (root, program_files, downloads) = folders("own");
        let own = program_files.join("RamZero");
        fs::create_dir_all(&own).unwrap();
        fs::write(own.join("ramzero.exe"), "v1").unwrap();
        fs::write(downloads.join("ramzero.exe"), "v2").unwrap();

        create_in(&program_files, &downloads.join("ramzero.exe"), "ramzero.exe").unwrap();
        discard_in(&program_files, "ramzero.exe");
        assert!(!program_files.join(FOLDER).exists());
        assert_eq!(fs::read(own.join("ramzero.exe")).unwrap(), b"v1");
        fs::remove_dir_all(root).unwrap();
    }
}
