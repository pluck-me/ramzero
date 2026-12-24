use crate::error::{MemError, Result};
use crate::winapi::elevate::push_quoted_win_arg;
use std::io;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

fn run_schtasks(args: &[&str]) -> Result<Output> {
    Command::new("schtasks.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(MemError::Io)
}

fn combine_output(output: &Output) -> String {
    let stdout_cow = String::from_utf8_lossy(&output.stdout);
    let stderr_cow = String::from_utf8_lossy(&output.stderr);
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
    output.status.code() == Some(5)
        || contains_ascii_ignore_case(combined, "access is denied")
        || contains_ascii_ignore_case(combined, "0x80070005")
        || contains_ascii_ignore_case(combined, "requires elevation")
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
        let msg = if combined.is_empty() {
            match output.status.code() {
                Some(code) => format!("schtasks.exe {subcommand} failed with exit code {code}"),
                None => format!("schtasks.exe {subcommand} terminated without an exit code"),
            }
        } else {
            combined
        };
        return Err(MemError::Io(io::Error::other(msg)));
    }
    Ok(combined)
}

fn build_task_command(exe_path: &Path, mode: TaskMode, extra_args: &[String]) -> String {
    let exe_str = exe_path.to_string_lossy();
    let extra_len: usize = extra_args.iter().map(|a| a.len() + 3).sum();
    let mut cmd = String::with_capacity(exe_str.len() + 24 + extra_len);
    push_quoted_win_arg(&mut cmd, &exe_str);

    match mode {
        TaskMode::LogonDaemon => {
            cmd.push_str(" daemon");
            for arg in extra_args {
                cmd.push(' ');
                push_quoted_win_arg(&mut cmd, arg);
            }
        }
        TaskMode::OnDemandClean => match extra_args.first() {
            None => {
                cmd.push_str(" clean --preset max");
            }
            Some(first) if first.starts_with('-') => {
                let has_preset = extra_args
                    .iter()
                    .any(|a| a == "--preset" || a == "-p" || a.starts_with("--preset="));
                if has_preset {
                    cmd.push_str(" clean");
                } else {
                    cmd.push_str(" clean --preset max");
                }
                for arg in extra_args {
                    cmd.push(' ');
                    push_quoted_win_arg(&mut cmd, arg);
                }
            }
            Some(_) => {
                for arg in extra_args {
                    cmd.push(' ');
                    push_quoted_win_arg(&mut cmd, arg);
                }
            }
        },
    }

    cmd
}

/// Install or overwrite the Skip-UAC scheduled task (`RamZeroElevated`) running with highest privileges.
pub fn install_task(mode: TaskMode, extra_args: &[String]) -> Result<String> {
    let exe_path = std::env::current_exe()?;
    let task_cmd = build_task_command(&exe_path, mode, extra_args);

    let output = match mode {
        TaskMode::LogonDaemon => run_schtasks(&[
            "/Create", "/TN", TASK_NAME, "/TR", &task_cmd, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F",
        ])?,
        TaskMode::OnDemandClean => run_schtasks(&[
            "/Create",
            "/TN",
            TASK_NAME,
            "/TR",
            &task_cmd,
            "/SC",
            "ONCE",
            "/ST",
            "00:00",
            "/SD",
            "01/01/2099",
            "/RL",
            "HIGHEST",
            "/F",
        ])?,
    };

    let combined = check_schtasks_success(
        &output,
        "/Create",
        "Install Elevated Task",
        "Administrator privileges (try `ramzero --elevate task install`)",
    )?;

    if combined.is_empty() {
        Ok(format!(
            "Scheduled task `{TASK_NAME}` installed successfully."
        ))
    } else {
        Ok(combined)
    }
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

    if combined.is_empty() {
        Ok(format!(
            "Scheduled task `{TASK_NAME}` uninstalled successfully."
        ))
    } else {
        Ok(combined)
    }
}

/// Parse `schtasks.exe /Query /FO LIST /V` output into a structured [`TaskStatus`].
fn parse_schtasks_list(output: &str) -> TaskStatus {
    let mut state: Option<&str> = None;
    let mut next_run: Option<&str> = None;
    let mut last_run: Option<&str> = None;

    for raw_line in output.lines() {
        let Some((raw_key, raw_val)) = raw_line.split_once(':') else {
            continue;
        };
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        let key = raw_key.trim();

        if state.is_none() && key.eq_ignore_ascii_case("status") {
            state = Some(val);
        } else if next_run.is_none() && key.eq_ignore_ascii_case("next run time") {
            next_run = Some(val);
        } else if last_run.is_none() && key.eq_ignore_ascii_case("last run time") {
            last_run = Some(val);
        }

        if state.is_some() && next_run.is_some() && last_run.is_some() {
            break;
        }
    }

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
        return Ok(TaskStatus {
            installed: false,
            task_name: TASK_NAME.to_string(),
            state: "Not Installed".to_string(),
            next_run: "N/A".to_string(),
            last_run: "N/A".to_string(),
            raw_info: combined,
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_schtasks_list(&stdout))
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

/// Task definition XML. `schtasks /Create /SC ONLOGON` alone would kill the tray app after
/// three days and skip it on battery power, so the settings are spelled out here.
fn build_gui_task_xml(exe_path: &Path, user: &str) -> String {
    let mut user_xml = String::new();
    push_xml_escaped(&mut user_xml, user);
    let mut exe_xml = String::new();
    push_xml_escaped(&mut exe_xml, &exe_path.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user_xml}</UserId>
    </LogonTrigger>
  </Triggers>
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
      <Arguments>--minimized</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// Whether the GUI logon task is registered.
pub fn gui_task_installed() -> Result<bool> {
    let output = run_schtasks(&["/Query", "/TN", GUI_TASK_NAME])?;
    Ok(output.status.success())
}

/// Register the GUI logon task for the current user (requires Administrator).
pub fn install_gui_task(exe_path: &Path) -> Result<()> {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;

    let user = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
        (Ok(domain), Ok(name)) => format!("{domain}\\{name}"),
        (_, Ok(name)) => name,
        _ => {
            return Err(MemError::InvalidInput(
                "Cannot determine the current user name".into(),
            ))
        }
    };
    let mut bytes = vec![0xFF, 0xFE];
    for unit in build_gui_task_xml(exe_path, &user).encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let xml_path = std::env::temp_dir().join(format!(
        "ramzero-task-{}-{stamp}.xml",
        std::process::id()
    ));
    // The handle stays open, denying writes and deletes, until schtasks has read the file:
    // an unelevated process must not be able to swap the definition of an elevated task.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(FILE_SHARE_READ)
        .open(&xml_path)?;
    let result = file
        .write_all(&bytes)
        .and_then(|()| file.flush())
        .map_err(MemError::Io)
        .and_then(|()| {
            let path = xml_path.to_string_lossy();
            run_schtasks(&["/Create", "/TN", GUI_TASK_NAME, "/XML", &path, "/F"])
        })
        .and_then(|output| {
            check_schtasks_success(
                &output,
                "/Create",
                "Install GUI startup task",
                "Administrator privileges",
            )
        });
    drop(file);
    let _ = std::fs::remove_file(&xml_path);
    result.map(|_| ())
}

/// Remove the GUI logon task (requires Administrator).
pub fn uninstall_gui_task() -> Result<()> {
    let output = run_schtasks(&["/Delete", "/TN", GUI_TASK_NAME, "/F"])?;
    check_schtasks_success(
        &output,
        "/Delete",
        "Uninstall GUI startup task",
        "Administrator privileges",
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::{
        build_gui_task_xml, build_task_command, contains_ascii_ignore_case, parse_schtasks_list,
        TaskMode, TASK_NAME,
    };
    use std::path::Path;

    #[test]
    fn gui_task_xml_escapes_and_disables_time_limit() {
        let xml = build_gui_task_xml(Path::new(r"C:\Tools & <Apps>\ramzero-gui.exe"), r"PC\me");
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
    fn build_task_command_formats_modes_and_quotes_exe() {
        let exe = Path::new(r"C:\Program Files\RamZero\ramzero.exe");

        let logon = build_task_command(
            exe,
            TaskMode::LogonDaemon,
            &["--interval".to_string(), "300".to_string()],
        );
        assert_eq!(
            logon,
            r#""C:\Program Files\RamZero\ramzero.exe" daemon --interval 300"#
        );

        let default_clean = build_task_command(exe, TaskMode::OnDemandClean, &[]);
        assert_eq!(
            default_clean,
            r#""C:\Program Files\RamZero\ramzero.exe" clean --preset max"#
        );

        let extra_flags =
            build_task_command(exe, TaskMode::OnDemandClean, &["--quiet".to_string()]);
        assert_eq!(
            extra_flags,
            r#""C:\Program Files\RamZero\ramzero.exe" clean --preset max --quiet"#
        );

        let override_preset = build_task_command(
            exe,
            TaskMode::OnDemandClean,
            &["--preset".to_string(), "deep".to_string()],
        );
        assert_eq!(
            override_preset,
            r#""C:\Program Files\RamZero\ramzero.exe" clean --preset deep"#
        );

        let short_preset = build_task_command(
            exe,
            TaskMode::OnDemandClean,
            &["-p".to_string(), "ultra".to_string()],
        );
        assert_eq!(
            short_preset,
            r#""C:\Program Files\RamZero\ramzero.exe" clean -p ultra"#
        );

        let eq_preset = build_task_command(
            exe,
            TaskMode::OnDemandClean,
            &["--preset=gaming".to_string()],
        );
        assert_eq!(
            eq_preset,
            r#""C:\Program Files\RamZero\ramzero.exe" clean --preset=gaming"#
        );

        let custom_cmd = build_task_command(
            exe,
            TaskMode::OnDemandClean,
            &[
                "clean".to_string(),
                "--preset".to_string(),
                "balanced".to_string(),
            ],
        );
        assert_eq!(
            custom_cmd,
            r#""C:\Program Files\RamZero\ramzero.exe" clean --preset balanced"#
        );
    }
}
