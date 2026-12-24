//! The folder in Program Files for what a task with administrator rights needs.
//!
//! Every program of the user can replace files in a folder like Downloads. A task that started
//! RamZero from there would run the replacement with administrator rights at the next logon,
//! without a prompt. Only administrators can change files in Program Files.

use crate::config::while_locked;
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

fn program_files() -> io::Result<PathBuf> {
    folder_of_all_users("ProgramFilesDir")
}

/// A folder as set for the whole PC. The environment variables for these folders can be changed by
/// the user, and so by any program.
fn folder_of_all_users(name: &str) -> io::Result<PathBuf> {
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
    const RRF_RT_REG_SZ: u32 = 2;

    let key = to_wide(r"SOFTWARE\Microsoft\Windows\CurrentVersion");
    let value = to_wide(name);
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

/// The path of `exe` without links, if only administrators can change the file there. An elevated
/// task may start this path, but not one through a link that others can point elsewhere.
pub fn protected_path(exe: &Path) -> io::Result<Option<PathBuf>> {
    protected_path_in(&program_files()?, exe)
}

/// Whether `path` is in Program Files by its name alone. Only administrators can put a link there,
/// so this holds for the files behind that name too.
pub fn is_in_program_files(path: &Path) -> bool {
    let Ok(path) = std::path::absolute(path) else {
        return false;
    };
    ["ProgramFilesDir", "ProgramFilesDir (x86)"].into_iter().any(|name| {
        let mut parts = path.components();
        folder_of_all_users(name).is_ok_and(|folder| {
            folder.components().all(|part| {
                parts.next().is_some_and(|p| p.as_os_str().eq_ignore_ascii_case(part.as_os_str()))
            })
        })
    })
}

/// Copy `exe` to a protected place and return the path of the copy. Needs administrator rights.
pub fn create(exe: &Path, name: &str) -> io::Result<PathBuf> {
    create_in(&program_files()?, exe, name)
}

/// Whether there is a copy called `name` and it is another version than `exe`.
pub fn is_outdated(exe: &Path, name: &str) -> bool {
    program_files().is_ok_and(|program_files| is_outdated_in(&program_files, exe, name))
}

/// Remove the copy called `name`, unless a task starts it as `used`. A copy that still runs stays,
/// and does no harm there.
pub fn discard_unused(name: &str, used: &Path) {
    if !used.parent().is_some_and(|folder| folder.ends_with(FOLDER)) {
        discard(name);
    }
}

/// Remove the copy called `name` after its task was removed. A copy that still runs stays, and
/// does no harm there.
pub fn discard(name: &str) {
    if let Ok(program_files) = program_files() {
        discard_in(&program_files, name);
    }
}

/// Write `content` to a file that only administrators can change, pass its path to `read`, and
/// remove it again. Needs administrator rights.
pub fn with_file<T>(name: &str, content: &[u8], read: impl FnOnce(&Path) -> T) -> io::Result<T> {
    with_file_in(&program_files()?, name, content, read)
}

fn protected_path_in(program_files: &Path, exe: &Path) -> io::Result<Option<PathBuf>> {
    let real = fs::canonicalize(exe)?;
    if !real.starts_with(fs::canonicalize(program_files)?) {
        return Ok(None);
    }
    // Task Scheduler does not know the prefix that `canonicalize` adds.
    let text = real.to_string_lossy();
    Ok(Some(PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))))
}

fn with_file_in<T>(
    program_files: &Path,
    name: &str,
    content: &[u8],
    read: impl FnOnce(&Path) -> T,
) -> io::Result<T> {
    let folder = program_files.join(FOLDER);
    let path = folder.join(name);
    fs::create_dir_all(&folder)?;
    let result = fs::write(&path, content).map(|()| read(&path));
    discard_in(program_files, name);
    result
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
    // A virus scanner may read it in this moment.
    let had_copy = while_locked(|| fs::rename(&copy, &old)).is_ok();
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

fn is_outdated_in(program_files: &Path, exe: &Path, name: &str) -> bool {
    let copy = fs::read(program_files.join(FOLDER).join(name));
    matches!((copy, fs::read(exe)), (Ok(copy), Ok(program)) if copy != program)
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
    use super::{
        create_in, discard_in, is_in_program_files, is_outdated_in, program_files, protected_path_in,
        with_file_in, FOLDER,
    };
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt;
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

        let outdated = || is_outdated_in(&program_files, &exe, "ramzero.exe");
        assert!(!outdated(), "there is no copy yet");
        let copy = create_in(&program_files, &exe, "ramzero.exe").unwrap();
        assert_eq!(copy, program_files.join(FOLDER).join("ramzero.exe"));
        assert_eq!(fs::read(&copy).unwrap(), fs::read(&exe).unwrap());
        assert_eq!(protected_path_in(&program_files, &exe).unwrap(), None);
        let protected = protected_path_in(&program_files, &copy).unwrap().unwrap();
        assert!(protected.is_file() && !protected.to_string_lossy().starts_with(r"\\"));

        let mut running = Command::new(&copy).arg("x").stdin(Stdio::piped()).spawn().unwrap();
        assert!(!outdated());
        fs::write(&exe, "new version").unwrap();
        assert!(outdated());
        // Another program reads the copy for a moment and does not allow to rename it.
        let reader = fs::OpenOptions::new().read(true).share_mode(1).open(&copy).unwrap();
        let scan = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            drop(reader);
        });
        assert_eq!(create_in(&program_files, &exe, "ramzero.exe").unwrap(), copy);
        scan.join().unwrap();
        assert_eq!(fs::read(&copy).unwrap(), b"new version");
        drop(running.stdin.take());
        running.wait().unwrap();

        discard_in(&program_files, "ramzero.exe");
        assert!(!program_files.join("RamZero").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn program_files_are_known_by_name() {
        let folder = program_files().unwrap();
        let name = folder.to_string_lossy();
        assert!(is_in_program_files(&folder.join(r"RamZero\ramzero.toml")));
        assert!(is_in_program_files(name.to_uppercase().as_ref()));
        for other in [format!(r"{name} 2\x"), format!(r"{name}\..\x"), "x".into()] {
            assert!(!is_in_program_files(other.as_ref()), "{other}");
        }
    }

    #[test]
    fn a_file_exists_only_while_it_is_read() {
        let (root, program_files, _) = folders("file");
        let read = with_file_in(&program_files, "task.xml", b"<Task/>", |path| {
            (path.to_path_buf(), fs::read(path).unwrap())
        });
        let (path, content) = read.unwrap();
        assert_eq!(content, b"<Task/>");
        assert!(path.starts_with(&program_files) && !path.exists());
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
