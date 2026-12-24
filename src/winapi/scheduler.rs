use crate::error::{MemError, Result};
use crate::config::portable_exe_dir;
use crate::winapi::elevate::{absolutize_path_args, join_win_args};
use crate::winapi::protected_copy;
use std::borrow::Cow;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::ptr;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FILE_SHARE_READ: u32 = 1;
const CP_OEMCP: u32 = 1;
const E_ACCESSDENIED: i32 = 0x8007_0005_u32 as i32;
const HRESULT_FILE_NOT_FOUND: i32 = 0x8007_0002_u32 as i32;

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    fn MultiByteToWideChar(
        code_page: u32,
        dw_flags: u32,
        lp_multi_byte_str: *const u8,
        cb_multi_byte: i32,
        lp_wide_char_str: *mut u16,
        cch_wide_char: i32,
    ) -> i32;
}

/// Names of the copies that the tasks start, see [`protected_copy`].
const CLI_COPY: &str = "ramzero.exe";
const GUI_COPY: &str = "ramzero-gui.exe";

/// Windows Task Scheduler task name for Skip-UAC elevated execution.
pub const TASK_NAME: &str = "RamZeroElevated";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskMode {
    LogonDaemon,
    OnDemandClean,
}

#[derive(Debug, Clone)]
pub struct TaskStatus {
    pub installed: bool,
    pub task_name: String,
    pub state: String,
    pub next_run: String,
    pub last_run: String,
    pub raw_info: String,
}

/// Full path of `schtasks.exe`. A bare name would be searched next to our own executable
/// first, letting anything dropped there run elevated.
fn schtasks_path() -> Result<PathBuf> {
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(MemError::Io(io::Error::last_os_error()));
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..len])).join("schtasks.exe"))
}

fn run_schtasks(args: &[&str]) -> Result<Output> {
    Command::new(schtasks_path()?)
        .args(args)
        // Exit codes become HRESULTs, so errors are recognized in every display language.
        .arg("/HRESULT")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(MemError::Io)
}

/// Decode `schtasks.exe` output, which is written in the OEM code page.
fn decode_console(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Cow::Borrowed(text);
    }
    let Ok(len) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes);
    };
    unsafe {
        let needed = MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), len, ptr::null_mut(), 0);
        let mut wide = vec![0u16; usize::try_from(needed).unwrap_or(0)];
        if MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), needed) <= 0 {
            return String::from_utf8_lossy(bytes);
        }
        Cow::Owned(String::from_utf16_lossy(&wide))
    }
}

fn combine_output(output: &Output) -> String {
    let stdout_cow = decode_console(&output.stdout);
    let stderr_cow = decode_console(&output.stderr);
    let stdout = stdout_cow.trim();
    let stderr = stderr_cow.trim();

    match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.to_string(),
        (true, false) => stderr.to_string(),
        (false, false) => {
            let mut combined = String::with_capacity(stdout.len() + 1 + stderr.len());
            combined.push_str(stdout);
            combined.push('\n');
            combined.push_str(stderr);
            combined
        }
    }
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn is_access_denied(output: &Output, combined: &str) -> bool {
    matches!(output.status.code(), Some(5 | E_ACCESSDENIED))
        || contains_ascii_ignore_case(combined, "access is denied")
        || contains_ascii_ignore_case(combined, "0x80070005")
        || contains_ascii_ignore_case(combined, "requires elevation")
}

fn is_not_found(output: &Output) -> bool {
    output.status.code() == Some(HRESULT_FILE_NOT_FOUND)
}

fn check_schtasks_success(
    output: &Output,
    subcommand: &str,
    operation: &'static str,
    required: &'static str,
) -> Result<String> {
    let combined = combine_output(output);
    if !output.status.success() {
        if is_access_denied(output, &combined) {
            return Err(MemError::InsufficientPrivileges {
                operation,
                required,
            });
        }
        if is_not_found(output) && subcommand != "/Create" {
            return Err(MemError::InvalidInput(
                "the scheduled task is not installed".into(),
            ));
        }
        let msg = if combined.is_empty() {
            match output.status.code() {
                Some(code) => format!("schtasks.exe {subcommand} failed with code 0x{code:08X}"),
                None => format!("schtasks.exe {subcommand} terminated without an exit code"),
            }
        } else {
            combined
        };
        return Err(MemError::Io(io::Error::other(msg)));
    }
    Ok(combined)
}

/// Arguments the scheduled task passes to `ramzero.exe`. In clean mode, extra args that start
/// with a subcommand replace the default command.
pub(crate) fn build_task_args(mode: TaskMode, extra_args: &[String]) -> Vec<String> {
    let prefix: &[&str] = match mode {
        // Nobody reads its output here, and a daemon without any closes its console window.
        TaskMode::LogonDaemon => &["daemon", "--out-file", "NUL"],
        TaskMode::OnDemandClean => {
            let has_preset = extra_args.iter().any(|a| {
                matches!(a.split_once('=').map_or(a.as_str(), |(f, _)| f), "--preset" | "-p")
            });
            if extra_args.first().is_some_and(|a| !a.starts_with('-')) {
                &[]
            } else if has_preset {
                &["clean"]
            } else {
                &["clean", "--preset", "max"]
            }
        }
    };
    let mut args: Vec<String> = prefix.iter().map(|s| s.to_string()).collect();
    // The task starts in system32, so relative paths would not resolve there.
    args.extend(absolutize_path_args(extra_args));
    args
}

/// [`build_task_args`] plus the `--config` that `task install` itself was given, unless the
/// extra args already choose one. It goes first, where it is valid for every subcommand.
fn installed_task_args(mode: TaskMode, extra_args: &[String], config: Option<&Path>) -> Vec<String> {
    let mut args = build_task_args(mode, extra_args);
    let chosen = |a: &String| a == "--config" || a.starts_with("--config=");
    if let Some(config) = config.filter(|_| !extra_args.iter().any(chosen)) {
        let full = std::path::absolute(config).unwrap_or_else(|_| config.to_path_buf());
        let forwarded = ["--config".to_string(), full.to_string_lossy().into_owned()];
        args.splice(0..0, forwarded);
    }
    args
}

/// Install or overwrite the Skip-UAC scheduled task (`RamZeroElevated`) running with highest privileges.
/// `config` is the config file the task should use when `extra_args` don't name one.
pub fn install_task(
    mode: TaskMode,
    extra_args: &[String],
    config: Option<&Path>,
) -> Result<String> {
    let current_exe = std::env::current_exe()?;
    let exe_path = task_exe(
        &current_exe,
        CLI_COPY,
        "Install Elevated Task",
        "Administrator privileges (try `ramzero --elevate task install`)",
    )?;
    let arguments = join_win_args(&installed_task_args(mode, extra_args, config));
    let xml = build_task_xml(
        &exe_path,
        &arguments,
        &current_user()?,
        mode == TaskMode::LogonDaemon,
    );
    let combined = register_task(
        TASK_NAME,
        &xml,
        "Install Elevated Task",
        "Administrator privileges (try `ramzero --elevate task install`)",
    )?;

    let mut message = if combined.is_empty() {
        format!("Scheduled task `{TASK_NAME}` installed successfully.")
    } else {
        combined
    };
    if exe_path != current_exe {
        message.push_str("\n  It starts a copy that no other program can change: ");
        message.push_str(&exe_path.to_string_lossy());
    }
    Ok(message)
}

/// The program for a task that starts `exe` with administrator rights. In a folder like Downloads
/// any program could replace it, so the task gets a copy in Program Files.
fn task_exe(
    exe: &Path,
    copy_name: &str,
    operation: &'static str,
    required: &'static str,
) -> Result<PathBuf> {
    if protected_copy::is_protected(exe)? {
        return Ok(exe.to_path_buf());
    }
    // The copy would not find the settings next to the original.
    if portable_exe_dir().is_some() {
        return Err(MemError::InvalidInput(
            "a portable RamZero can only have a startup task if its folder is in Program Files"
                .into(),
        ));
    }
    protected_copy::create(exe, copy_name).map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => MemError::InsufficientPrivileges { operation, required },
        _ => e.into(),
    })
}

/// Remove the Skip-UAC scheduled task (`RamZeroElevated`).
pub fn uninstall_task() -> Result<String> {
    let output = run_schtasks(&["/Delete", "/TN", TASK_NAME, "/F"])?;
    let combined = check_schtasks_success(
        &output,
        "/Delete",
        "Uninstall Elevated Task",
        "Administrator privileges (try `ramzero --elevate task uninstall`)",
    )?;
    protected_copy::discard(CLI_COPY);

    if combined.is_empty() {
        Ok(format!(
            "Scheduled task `{TASK_NAME}` uninstalled successfully."
        ))
    } else {
        Ok(combined)
    }
}

/// Parse `schtasks.exe /Query /FO LIST /V` output into a structured [`TaskStatus`].
///
/// Field names are translated on non-English Windows but their order is fixed: the task name is
/// followed by next run, status, logon mode and last run. Position is the fallback.
fn parse_schtasks_list(output: &str) -> TaskStatus {
    let fields: Vec<(&str, &str)> = output
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(key, val)| (key.trim(), val.trim()))
        .collect();
    let after_name = fields
        .iter()
        .position(|(_, val)| val.strip_prefix('\\') == Some(TASK_NAME))
        .map(|idx| &fields[idx + 1..])
        .filter(|rest| rest.len() >= 4);
    let field = |name: &str, position: usize| {
        fields
            .iter()
            .find(|(key, val)| key.eq_ignore_ascii_case(name) && !val.is_empty())
            .or_else(|| after_name.map(|rest| &rest[position]))
            .map(|(_, val)| *val)
            .filter(|val| !val.is_empty())
    };
    let next_run = field("next run time", 0);
    let state = field("status", 1);
    let last_run = field("last run time", 3);

    TaskStatus {
        installed: true,
        task_name: TASK_NAME.to_string(),
        state: state.unwrap_or("Unknown").to_string(),
        next_run: next_run.unwrap_or("N/A").to_string(),
        last_run: last_run.unwrap_or("N/A").to_string(),
        raw_info: output.trim().to_string(),
    }
}

/// Query the status of the `RamZeroElevated` scheduled task.
pub fn query_task_status() -> Result<TaskStatus> {
    let output = run_schtasks(&["/Query", "/TN", TASK_NAME, "/FO", "LIST", "/V"])?;

    if !output.status.success() {
        let combined = combine_output(&output);
        if is_access_denied(&output, &combined) {
            return Err(MemError::InsufficientPrivileges {
                operation: "Query Elevated Task",
                required: "Administrator privileges (try `ramzero --elevate task status`)",
            });
        }
        if !is_not_found(&output) {
            return Err(MemError::Io(io::Error::other(combined)));
        }
        return Ok(TaskStatus {
            installed: false,
            task_name: TASK_NAME.to_string(),
            state: "Not Installed".to_string(),
            next_run: "N/A".to_string(),
            last_run: "N/A".to_string(),
            raw_info: combined,
        });
    }

    Ok(parse_schtasks_list(&decode_console(&output.stdout)))
}

/// Trigger the `RamZeroElevated` scheduled task immediately.
pub fn run_task_now() -> Result<String> {
    let output = run_schtasks(&["/Run", "/TN", TASK_NAME])?;
    let combined = check_schtasks_success(
        &output,
        "/Run",
        "Run Elevated Task",
        "Administrator privileges",
    )?;

    if combined.is_empty() {
        Ok(format!("Triggered scheduled task `{TASK_NAME}`."))
    } else {
        Ok(combined)
    }
}

/// Logon task that starts the GUI elevated in the tray. Separate from [`TASK_NAME`] so the
/// GUI toggle never overwrites or deletes a CLI daemon/clean task.
pub const GUI_TASK_NAME: &str = "RamZeroGui";

fn push_xml_escaped(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
}

/// Task definition XML. `schtasks /Create /SC ONLOGON` alone would kill the daemon or tray app
/// after three days and skip it on battery power, so the settings are spelled out here. XML also
/// avoids the 261-character `/TR` limit and the locale-dependent `/SD` date format.
fn build_task_xml(exe_path: &Path, arguments: &str, user: &str, at_logon: bool) -> String {
    let mut user_xml = String::new();
    push_xml_escaped(&mut user_xml, user);
    let mut exe_xml = String::new();
    push_xml_escaped(&mut exe_xml, &exe_path.to_string_lossy());
    let mut args_xml = String::new();
    push_xml_escaped(&mut args_xml, arguments);
    let triggers = if at_logon {
        format!(
            "<Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user_xml}</UserId>
    </LogonTrigger>
  </Triggers>"
        )
    } else {
        "<Triggers />".to_string()
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  {triggers}
  <Principals>
    <Principal id="Author">
      <UserId>{user_xml}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe_xml}</Command>
      <Arguments>{args_xml}</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// Whether the GUI logon task is registered.
pub fn gui_task_installed() -> Result<bool> {
    let output = run_schtasks(&["/Query", "/TN", GUI_TASK_NAME])?;
    // Access is only denied for a task that exists.
    Ok(output.status.success() || is_access_denied(&output, &combine_output(&output)))
}

fn current_user() -> Result<String> {
    match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
        (Ok(domain), Ok(name)) => Ok(format!("{domain}\\{name}")),
        (_, Ok(name)) => Ok(name),
        _ => Err(MemError::InvalidInput(
            "Cannot determine the current user name".into(),
        )),
    }
}

/// Register the GUI logon task, started with `args`, for the current user (requires
/// Administrator).
pub fn install_gui_task(exe_path: &Path, args: &[String]) -> Result<()> {
    const OPERATION: &str = "Install GUI startup task";
    const REQUIRED: &str = "Administrator privileges";
    let program = task_exe(exe_path, GUI_COPY, OPERATION, REQUIRED)?;
    let xml = build_task_xml(&program, &join_win_args(args), &current_user()?, true);
    register_task(GUI_TASK_NAME, &xml, OPERATION, REQUIRED).map(|_| ())
}

/// Create or overwrite task `name` from its XML definition.
fn register_task(
    name: &str,
    xml: &str,
    operation: &'static str,
    required: &'static str,
) -> Result<String> {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let xml_path = std::env::temp_dir().join(format!(
        "ramzero-task-{}-{stamp}.xml",
        std::process::id()
    ));
    let result = write_locked(&xml_path, &bytes)
        .map_err(MemError::Io)
        .and_then(|_locked| {
            let path = xml_path.to_string_lossy();
            run_schtasks(&["/Create", "/TN", name, "/XML", &path, "/F"])
        })
        .and_then(|output| check_schtasks_success(&output, "/Create", operation, required));
    let _ = std::fs::remove_file(&xml_path);
    result
}

/// Write a new file that nobody can change, replace or delete while the returned handle is open:
/// an unelevated process must not be able to swap the definition of an elevated task.
///
/// The handle has no write access, because schtasks does not share its read with a writer.
fn write_locked(path: &Path, bytes: &[u8]) -> io::Result<File> {
    let open = |options: &mut OpenOptions| options.share_mode(FILE_SHARE_READ).open(path);
    open(OpenOptions::new().write(true).create_new(true))?.write_all(bytes)?;
    let mut locked = open(OpenOptions::new().read(true))?;
    // The file was unprotected for a moment between the two handles.
    let mut content = Vec::with_capacity(bytes.len());
    locked.read_to_end(&mut content)?;
    if content != bytes {
        return Err(io::Error::other("the task definition was changed by another program"));
    }
    Ok(locked)
}

/// Remove the GUI logon task (requires Administrator).
pub fn uninstall_gui_task() -> Result<()> {
    let output = run_schtasks(&["/Delete", "/TN", GUI_TASK_NAME, "/F"])?;
    check_schtasks_success(
        &output,
        "/Delete",
        "Uninstall GUI startup task",
        "Administrator privileges",
    )?;
    protected_copy::discard(GUI_COPY);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        build_task_args, build_task_xml, check_schtasks_success, contains_ascii_ignore_case,
        decode_console, installed_task_args, parse_schtasks_list, schtasks_path, write_locked,
        TaskMode, E_ACCESSDENIED, FILE_SHARE_READ, HRESULT_FILE_NOT_FOUND, TASK_NAME,
    };
    use crate::cli::{Cli, ParseOutcome};
    use crate::error::MemError;
    use crate::winapi::elevate::join_win_args;
    use std::fs::{remove_file, OpenOptions};
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::process::ExitStatusExt;
    use std::path::Path;
    use std::process::{ExitStatus, Output};

    fn failed(code: i32, stderr: &[u8]) -> Output {
        Output {
            status: ExitStatus::from_raw(code as u32),
            stdout: Vec::new(),
            stderr: stderr.to_vec(),
        }
    }

    #[test]
    fn a_locked_definition_can_be_read_by_schtasks_but_not_changed() {
        let path = std::env::temp_dir().join(format!("ramzero-test-{}.xml", std::process::id()));
        let locked = write_locked(&path, b"<Task/>").unwrap();

        // schtasks shares its handle with other readers only.
        let mut schtasks = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .unwrap();
        let mut content = String::new();
        schtasks.read_to_string(&mut content).unwrap();
        assert_eq!(content, "<Task/>");
        drop(schtasks);

        assert!(OpenOptions::new().write(true).open(&path).is_err());
        assert!(remove_file(&path).is_err());
        drop(locked);
        remove_file(&path).unwrap();
    }

    #[test]
    fn schtasks_is_run_from_the_system_directory() {
        let path = schtasks_path().unwrap();
        assert!(path.is_absolute() && path.is_file(), "{}", path.display());
    }

    #[test]
    fn errors_are_recognized_by_code_in_any_language() {
        let check = |output: &Output| check_schtasks_success(output, "/Delete", "op", "admin");
        assert!(matches!(
            check(&failed(E_ACCESSDENIED, b"FEHLER: Zugriff verweigert")),
            Err(MemError::InsufficientPrivileges { .. })
        ));
        assert!(matches!(
            check(&failed(HRESULT_FILE_NOT_FOUND, b"FEHLER: nicht gefunden")),
            Err(MemError::InvalidInput(_))
        ));
        assert!(matches!(check(&failed(1, b"other")), Err(MemError::Io(_))));
        assert!(check(&failed(0, b"")).is_ok());
    }

    #[test]
    fn console_output_decodes_utf8_and_oem_bytes() {
        assert_eq!(decode_console(b"Ready"), "Ready");
        assert_eq!(decode_console("é".as_bytes()), "é");
        assert_eq!(decode_console(b""), "");
        // A lone 0x81 is invalid UTF-8, so the OEM path has to handle it.
        assert_eq!(decode_console(b"L\x81ft").chars().count(), 4);
    }

    #[test]
    fn parse_schtasks_list_reads_translated_fields_by_position() {
        let status = parse_schtasks_list(
            "Ordner: \\\r\nHostname: PC\r\nAufgabenname: \\RamZeroElevated\r\n\
             Nächste Laufzeit: 01.01.2027 08:30:00\r\nStatus: Bereit\r\n\
             Anmeldemodus: Nur interaktiv\r\nLetzte Laufzeit: 22.12.2026 21:15:30\r\n",
        );
        assert_eq!(status.next_run, "01.01.2027 08:30:00");
        assert_eq!(status.state, "Bereit");
        assert_eq!(status.last_run, "22.12.2026 21:15:30");
    }

    #[test]
    fn cli_task_xml_has_no_time_limit_and_escapes_arguments() {
        let exe = Path::new(r"C:\Program Files\RamZero\ramzero.exe");
        let extra = ["--pause-when-running".to_string(), "a b.exe".to_string()];
        let arguments = join_win_args(&build_task_args(TaskMode::LogonDaemon, &extra));
        let daemon = build_task_xml(exe, &arguments, r"PC\me", true);
        assert!(daemon.contains(
            "<Arguments>daemon --out-file NUL --pause-when-running &quot;a b.exe&quot;</Arguments>"
        ));
        assert!(daemon.contains("<LogonTrigger>"));
        assert!(daemon.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(daemon.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));

        let clean = build_task_xml(exe, "clean --preset max", r"PC\me", false);
        assert!(clean.contains("<Triggers />"));
        assert!(!clean.contains("LogonTrigger"));
    }

    #[test]
    fn gui_task_xml_escapes_and_disables_time_limit() {
        let exe = Path::new(r"C:\Tools & <Apps>\ramzero-gui.exe");
        let xml = build_task_xml(exe, "--minimized", r"PC\me", true);
        assert!(xml.contains(r"<Command>C:\Tools &amp; &lt;Apps&gt;\ramzero-gui.exe</Command>"));
        assert!(xml.contains("<Arguments>--minimized</Arguments>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert_eq!(xml.matches(r"<UserId>PC\me</UserId>").count(), 2);
    }

    #[test]
    fn parse_schtasks_list_extracts_fields_cleanly() {
        let sample = "\r\n\
Folder: \\\r\n\
HostName:                             WORKSTATION-01\r\n\
TaskName:                             \\RamZeroElevated\r\n\
Next Run Time:                        1/1/2099 12:00:00 AM\r\n\
Status:                               Ready\r\n\
Logon Mode:                           Interactive only\r\n\
Last Run Time:                        12/22/2026 9:15:30 PM\r\n\
Last Result:                          0\r\n\
Author:                               WORKSTATION-01\\Admin\r\n\
Task To Run:                          \"C:\\Program Files\\ramzero\\ramzero.exe\" clean --preset max\r\n";

        let status = parse_schtasks_list(sample);
        assert!(status.installed);
        assert_eq!(status.task_name, TASK_NAME);
        assert_eq!(status.state, "Ready");
        assert_eq!(status.next_run, "1/1/2099 12:00:00 AM");
        assert_eq!(status.last_run, "12/22/2026 9:15:30 PM");
        assert!(status.raw_info.contains("RamZeroElevated"));
    }

    #[test]
    fn parse_schtasks_list_handles_missing_fields() {
        let sample = "TaskName: \\RamZeroElevated\nStatus: Running\n";
        let status = parse_schtasks_list(sample);
        assert!(status.installed);
        assert_eq!(status.state, "Running");
        assert_eq!(status.next_run, "N/A");
        assert_eq!(status.last_run, "N/A");
    }

    #[test]
    fn parse_schtasks_list_handles_case_whitespace_and_first_match_wins() {
        let sample = "\
  STATUS :   \r\n\
  status :   Queued  \r\n\
  Status :   IgnoredLater  \r\n\
  NEXT RUN TIME :  1/2/2099 08:30:00 AM \r\n\
  last run time :  12/22/2026 10:00:00 PM \r\n";

        let status = parse_schtasks_list(sample);
        assert_eq!(status.state, "Queued");
        assert_eq!(status.next_run, "1/2/2099 08:30:00 AM");
        assert_eq!(status.last_run, "12/22/2026 10:00:00 PM");
    }

    #[test]
    fn contains_ascii_ignore_case_matches_error_patterns() {
        assert!(contains_ascii_ignore_case(
            "ERROR: Access is denied.",
            "access is denied"
        ));
        assert!(contains_ascii_ignore_case(
            "HRESULT 0X80070005",
            "0x80070005"
        ));
        assert!(contains_ascii_ignore_case(
            "The requested operation REQUIRES ELEVATION.",
            "requires elevation"
        ));
        assert!(!contains_ascii_ignore_case("short", "much longer needle"));
        assert!(!contains_ascii_ignore_case("Task not found", "access is denied"));
        assert!(contains_ascii_ignore_case("anything", ""));
    }

    #[test]
    fn build_task_args_formats_modes() {
        use TaskMode::{LogonDaemon, OnDemandClean};
        for (mode, extra, expected) in [
            (LogonDaemon, &["--interval", "300"][..], "daemon --out-file NUL --interval 300"),
            (OnDemandClean, &[], "clean --preset max"),
            (OnDemandClean, &["--quiet"], "clean --preset max --quiet"),
            (OnDemandClean, &["--preset", "full"], "clean --preset full"),
            (OnDemandClean, &["-p", "ultra"], "clean -p ultra"),
            (OnDemandClean, &["--preset=gaming"], "clean --preset=gaming"),
            (OnDemandClean, &["-p=safe"], "clean -p=safe"),
            (OnDemandClean, &["clean", "-p", "safe"], "clean -p safe"),
        ] {
            let extra: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
            assert_eq!(join_win_args(&build_task_args(mode, &extra)), expected);
        }
    }

    #[test]
    fn install_forwards_its_own_config_unless_extra_args_name_one() {
        use TaskMode::{LogonDaemon, OnDemandClean};
        let strings = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let config = Path::new(r"my dir\ram.toml");
        let full = std::path::absolute(config).unwrap();

        for (mode, extra) in [
            (LogonDaemon, &[][..]),
            (LogonDaemon, &["--threshold", "85"]),
            (OnDemandClean, &[]),
            (OnDemandClean, &["trim", "--name", "chrome"]),
        ] {
            let extra = strings(extra);
            let args = installed_task_args(mode, &extra, Some(config));
            let ParseOutcome::Run(cli) = Cli::parse_slice(&args).unwrap() else {
                panic!("{args:?} does not run");
            };
            assert_eq!(cli.config.as_deref(), Some(full.as_path()), "{args:?}");
            // Everything else is unchanged, and nothing is added without `--config`.
            assert_eq!(args[2..], build_task_args(mode, &extra));
            assert_eq!(installed_task_args(mode, &extra, None), args[2..]);
        }

        for extra in [&["--config", r"C:\own.toml"][..], &[r"--config=C:\own.toml"]] {
            let extra = strings(extra);
            assert_eq!(
                installed_task_args(LogonDaemon, &extra, Some(config)),
                build_task_args(LogonDaemon, &extra)
            );
        }
    }

    #[test]
    fn scheduled_config_path_is_absolute() {
        let args = build_task_args(
            TaskMode::LogonDaemon,
            &["--config".to_string(), "my.toml".to_string()],
        );
        assert!(Path::new(&args[4]).is_absolute(), "{}", args[4]);
    }

    #[test]
    fn logon_daemon_prints_nothing_unless_it_gets_a_file() {
        for (extra, file) in [(&[][..], "NUL"), (&["--out-file", r"C:\ram.log"], r"C:\ram.log")] {
            let extra: Vec<String> = extra.iter().map(|s| s.to_string()).collect();
            let args = build_task_args(TaskMode::LogonDaemon, &extra);
            let ParseOutcome::Run(cli) = Cli::parse_slice(&args).unwrap() else {
                panic!("{args:?} does not run");
            };
            assert_eq!(cli.out_file.as_deref(), Some(Path::new(file)));
        }
    }
}
