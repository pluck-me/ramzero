use ramzero::cli::commands::{
    cmd_analyze, cmd_bench, cmd_clean, cmd_config, cmd_daemon, cmd_doctor, cmd_gui, cmd_history,
    cmd_status, cmd_task, cmd_top, cmd_trim,
};
use ramzero::cli::watch::cmd_watch;
use ramzero::cli::{Cli, Commands, ConfigAction, ParseOutcome, StatusArgs};
use ramzero::config::AppConfig;
use ramzero::error::MemError;
use ramzero::ui;
use ramzero::winapi::elevate::{
    relaunch_elevated, relaunch_elevated_detached, relaunch_exe_elevated_detached, SW_SHOWNORMAL,
};
use ramzero::winapi::enable_vt_mode;
use ramzero::winapi::output_pipe::open_output_pipe;
use ramzero::winapi::privileges::is_elevated;
use ramzero::winapi::stop_event::StopEvent;
use std::ffi::c_void;
use std::fs::File;
use std::io::Write;
use std::os::windows::io::IntoRawHandle;
use std::path::PathBuf;
use std::process::ExitCode;

const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const STD_ERROR_HANDLE: u32 = -12i32 as u32;

#[link(name = "kernel32")]
extern "system" {
    fn SetStdHandle(n_std_handle: u32, h_handle: *mut c_void) -> i32;
    fn GetConsoleProcessList(lpdw_process_list: *mut u32, dw_process_count: u32) -> u32;
    fn FreeConsole() -> i32;
}

/// Send stdout and stderr to `output`. The handle is deliberately never closed: the standard
/// library still flushes stdout through it after `main` returns.
fn redirect_stdio(output: File) -> std::io::Result<()> {
    let raw = output.into_raw_handle();
    for std_handle in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        if unsafe { SetStdHandle(std_handle, raw) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Close the console window if this is the only process in it. A terminal that the user typed the
/// command into also has a shell, and stays open.
fn leave_own_console() {
    let mut pids = [0u32; 2];
    unsafe {
        if GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) == 1 {
            FreeConsole();
        }
    }
}

/// Print without panicking when the reader is gone (`ramzero --help | more`, then quit).
fn print_text(text: &str) -> ExitCode {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{text}").and_then(|()| out.flush());
    ExitCode::SUCCESS
}

fn exit_code(result: ramzero::error::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // `eprintln!` panics when the process that started this elevated copy is gone.
            let _ = writeln!(std::io::stderr(), "Error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Whether `error` is already told by the JSON report on stdout. In an elevated copy stderr
/// goes to the same pipe, where an extra line would leave the caller with invalid JSON.
fn is_reported_as_json(error: &MemError, command: Option<&Commands>, captured: bool) -> bool {
    captured
        && match (error, command) {
            (MemError::CleanFailed { .. }, Some(Commands::Clean(args))) => args.json,
            (MemError::TrimFailed { .. }, Some(Commands::Trim(args))) => args.json,
            _ => false,
        }
}

/// Commands that keep running until stopped. Waiting for their output would hang forever.
fn runs_until_stopped(command: Option<&Commands>) -> bool {
    match command {
        Some(Commands::Watch(_)) => true,
        Some(Commands::Daemon(args)) => !args.stop,
        _ => false,
    }
}

fn ensure_no_second_daemon(command: Option<&Commands>) -> ramzero::error::Result<()> {
    if matches!(command, Some(Commands::Daemon(_))) && StopEvent::open()?.is_some() {
        return Err(MemError::DaemonRunning);
    }
    Ok(())
}

/// `config path|init|reset` must work on a broken file: they are how the user repairs it. A daemon
/// must also stop, whatever the file says by now.
fn tolerates_broken_config(command: Option<&Commands>) -> bool {
    match command {
        Some(Commands::Config(args)) => !matches!(args.action, ConfigAction::Show),
        Some(Commands::Daemon(args)) => args.stop,
        _ => false,
    }
}

/// Arguments for the elevated copy. `--no-color` goes first: appended, it would land behind
/// the `--` separator of `task install` and become part of the scheduled command.
fn elevated_args(mut args: Vec<String>, no_color: bool) -> Vec<String> {
    if no_color {
        args.insert(0, "--no-color".to_string());
    }
    args
}

/// Whether to tell about mistakes in the config. An elevated copy stays quiet: its stderr goes into
/// the same pipe as its JSON, and the process that started it has told already.
fn reports_config_mistakes(cli: &Cli) -> bool {
    !cli.is_captured() && !tolerates_broken_config(cli.command.as_ref())
}

fn load_config(cli: &Cli) -> ramzero::error::Result<(AppConfig, PathBuf)> {
    let (cfg, path, warnings) = AppConfig::load(cli.config.as_deref())?;
    if reports_config_mistakes(cli) {
        for warning in warnings {
            eprintln!("Warning: {}: {warning}", path.display());
        }
    }
    Ok((cfg, path))
}

fn main() -> ExitCode {
    let vt_ok = enable_vt_mode();
    let parsed = Cli::env_args().and_then(|args| Ok((Cli::parse_slice(&args)?, args)));
    let (cli, raw_args) = match parsed {
        Ok((ParseOutcome::Run(cli), args)) => (cli, args),
        Ok((ParseOutcome::Help(text) | ParseOutcome::Version(text), _)) => return print_text(&text),
        Err(e) => return exit_code(Err(e)),
    };

    // The elevated child of `--elevate` hands its output back through `--out-pipe`. If the user
    // also wants an `--out-file`, the process that started the child writes it.
    if let Some(id) = cli.out_pipe {
        if let Err(e) = open_output_pipe(id).and_then(redirect_stdio) {
            eprintln!("Error: failed to open the output pipe: {e}");
            return ExitCode::FAILURE;
        }
    } else if let Some(path) = cli.out_file.as_deref() {
        if let Err(e) = File::create(path).and_then(redirect_stdio) {
            eprintln!(
                "Error: failed to open output capture file '{}': {}",
                path.display(),
                e
            );
            return ExitCode::FAILURE;
        }
        // The logon task starts the daemon in a new console, whose window would stay open and empty.
        if runs_until_stopped(cli.command.as_ref()) {
            leave_own_console();
        }
    }

    // `-E gui` elevates the windowless GUI executable itself; no console child is involved.
    if let Some(Commands::Gui(ref args)) = cli.command {
        if cli.elevate && args.screenshot.is_none() && !is_elevated() {
            let mut options = args.clone();
            options.config = cli.config.clone();
            let launched = ui::gui_exe_path().and_then(|exe| {
                relaunch_exe_elevated_detached(
                    &exe,
                    &options.to_args(),
                    std::ptr::null_mut(),
                    SW_SHOWNORMAL,
                )
            });
            return exit_code(launched);
        }
    }

    // Seamless UAC elevation: relaunch elevated when `-E` / `--elevate` is set and not yet Admin.
    if cli.elevate && !is_elevated() {
        let detached = runs_until_stopped(cli.command.as_ref());
        // The elevated copy gets a fresh environment, so NO_COLOR has to travel as a flag.
        let plain = std::env::var_os("NO_COLOR").is_some() || (!detached && !vt_ok);
        let args = elevated_args(raw_args, plain);

        if detached {
            // The new process cannot report a problem in this terminal, so check for them first.
            return exit_code(
                load_config(&cli)
                    .and_then(|_| ensure_no_second_daemon(cli.command.as_ref()))
                    .and_then(|()| relaunch_elevated_detached(&args)),
            );
        }
        // An error is left to the elevated copy, which loads the config again.
        let _ = load_config(&cli);
        return match relaunch_elevated(&args) {
            Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(u8::MAX)),
            Err(e) => exit_code(Err(e)),
        };
    }

    let (cfg, cfg_path) = match load_config(&cli) {
        Ok(res) => res,
        Err(_) if tolerates_broken_config(cli.command.as_ref()) => (
            AppConfig::default(),
            AppConfig::resolve_path(cli.config.as_deref()),
        ),
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "Configuration error: {e}");
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            return ExitCode::FAILURE;
        }
    };

    let use_color = (vt_ok || cli.is_captured())
        && !cli.no_color
        && cfg.display.color
        && std::env::var_os("NO_COLOR").is_none();

    let res = match cli.command {
        None => cmd_status(&StatusArgs::default(), &cfg, use_color),
        Some(Commands::Status(ref args)) => cmd_status(args, &cfg, use_color),
        Some(Commands::Analyze(ref args)) => cmd_analyze(args, &cfg, use_color),
        Some(Commands::Clean(ref args)) => cmd_clean(args, &cfg, use_color),
        Some(Commands::Trim(ref args)) => cmd_trim(args, &cfg, use_color),
        Some(Commands::Top(ref args)) => cmd_top(args, &cfg, use_color),
        Some(Commands::Watch(ref args)) => cmd_watch(args, &cfg, use_color),
        Some(Commands::Daemon(ref args)) => cmd_daemon(args, &cfg, &cfg_path, use_color),
        Some(Commands::Task(ref args)) => cmd_task(args, cli.config.as_deref(), use_color),
        Some(Commands::History(ref args)) => cmd_history(args, &cfg, use_color),
        Some(Commands::Config(ref args)) => cmd_config(args, &cfg, &cfg_path, use_color),
        Some(Commands::Doctor(ref args)) => cmd_doctor(args, &cfg, use_color),
        Some(Commands::Bench(ref args)) => cmd_bench(args, &cfg, use_color),
        Some(Commands::Gui(ref args)) => cmd_gui(args, cli.config.as_deref()),
    };

    let code = match res {
        Err(ref e) if is_reported_as_json(e, cli.command.as_ref(), cli.is_captured()) => {
            ExitCode::FAILURE
        }
        res => exit_code(res),
    };
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    code
}

#[cfg(test)]
mod tests {
    use super::{
        elevated_args, is_reported_as_json, reports_config_mistakes, runs_until_stopped,
        tolerates_broken_config,
    };
    use ramzero::cli::{Cli, Commands, ParseOutcome};
    use ramzero::error::MemError;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn cli(items: &[&str]) -> Cli {
        match Cli::parse_slice(&args(items)).unwrap() {
            ParseOutcome::Run(cli) => cli,
            other => panic!("expected Run, got {other:?}"),
        }
    }

    fn command(items: &[&str]) -> Option<Commands> {
        cli(items).command
    }

    #[test]
    fn watch_and_daemon_are_never_waited_for() {
        for detached in [&["-E", "watch"][..], &["w", "-E"], &["-E", "mon"], &["-E", "d"]] {
            assert!(runs_until_stopped(command(detached).as_ref()), "{detached:?}");
        }
        for waited in [&["-E"][..], &["-E", "clean"], &["-E", "status"], &["-E", "daemon", "--stop"]] {
            assert!(!runs_until_stopped(command(waited).as_ref()), "{waited:?}");
        }
    }

    #[test]
    fn no_color_stays_out_of_task_passthrough_args() {
        let raw = args(&["-E", "task", "install", "--", "--threshold", "85"]);
        assert_eq!(elevated_args(raw.clone(), false), raw);
        let plain = elevated_args(raw, true);
        assert_eq!(plain[0], "--no-color");
        assert_eq!(plain.last().map(String::as_str), Some("85"));
    }

    #[test]
    fn failed_clean_adds_no_text_to_captured_json() {
        let failed = MemError::CleanFailed {
            failed: 1,
            first: String::new(),
        };
        let json = command(&["clean", "--json"]);
        assert!(is_reported_as_json(&failed, json.as_ref(), true));
        assert!(!is_reported_as_json(&failed, json.as_ref(), false));
        assert!(!is_reported_as_json(&failed, command(&["clean"]).as_ref(), true));
        let other = MemError::InvalidInput(String::new());
        assert!(!is_reported_as_json(&other, json.as_ref(), true));

        let failed = MemError::TrimFailed {
            failed: 1,
            first: String::new(),
        };
        let json = command(&["trim", "--pid", "8", "--json"]);
        assert!(is_reported_as_json(&failed, json.as_ref(), true));
        assert!(!is_reported_as_json(&failed, command(&["trim", "--pid", "8"]).as_ref(), true));
    }

    #[test]
    fn config_mistakes_stay_out_of_captured_output_and_repairs() {
        for told in [&["status", "--json"][..], &["config", "show"], &["-E", "clean"], &[]] {
            assert!(reports_config_mistakes(&cli(told)), "{told:?}");
        }
        for quiet in [
            &["--out-file", "x", "status", "--json"][..],
            &["--out-pipe", "1", "status", "--json"],
            &["config", "init"],
        ] {
            assert!(!reports_config_mistakes(&cli(quiet)), "{quiet:?}");
        }
    }

    #[test]
    fn broken_config_only_blocks_commands_that_need_it() {
        for repair in ["path", "init", "reset"] {
            assert!(tolerates_broken_config(command(&["config", repair]).as_ref()));
        }
        assert!(tolerates_broken_config(command(&["daemon", "--stop"]).as_ref()));
        for blocked in [&["config", "show"][..], &["daemon"], &["clean"]] {
            assert!(!tolerates_broken_config(command(blocked).as_ref()), "{blocked:?}");
        }
    }
}
