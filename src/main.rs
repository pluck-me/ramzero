use ramzero::cli::commands::{
    cmd_analyze, cmd_bench, cmd_clean, cmd_config, cmd_daemon, cmd_doctor, cmd_gui, cmd_history,
    cmd_status,
    cmd_task, cmd_top, cmd_trim,
};
use ramzero::cli::watch::cmd_watch;
use ramzero::cli::{Cli, Commands, ParseOutcome, StatusArgs};
use ramzero::config::AppConfig;
use ramzero::ui;
use ramzero::winapi::elevate::{
    relaunch_elevated, relaunch_elevated_detached, relaunch_exe_elevated_detached, SW_SHOWNORMAL,
};
use ramzero::winapi::enable_vt_mode;
use ramzero::winapi::privileges::is_elevated;
use std::ffi::c_void;
use std::fs::File;
use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::ExitCode;

const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const STD_ERROR_HANDLE: u32 = -12i32 as u32;

#[link(name = "kernel32")]
extern "system" {
    fn SetStdHandle(n_std_handle: u32, h_handle: *mut c_void) -> i32;
}

fn redirect_stdio_to_file(path: &Path) -> std::io::Result<File> {
    let file = File::create(path)?;
    let raw = file.as_raw_handle();
    unsafe {
        SetStdHandle(STD_OUTPUT_HANDLE, raw);
        SetStdHandle(STD_ERROR_HANDLE, raw);
    }
    Ok(file)
}

fn main() -> ExitCode {
    let vt_ok = enable_vt_mode();
    let raw_args: Vec<String> = std::env::args().skip(1).collect();

    let cli = match Cli::parse_slice(&raw_args) {
        Ok(ParseOutcome::Run(cli)) => cli,
        Ok(ParseOutcome::Help(text)) => {
            println!("{}", text);
            return ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Version(ver)) => {
            println!("{}", ver);
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            return ExitCode::FAILURE;
        }
    };

    // When running as the elevated child of `--elevate`, redirect stdout & stderr into `--out-file`.
    // Keep `_out_file_guard` alive until after flushing before exit.
    let _out_file_guard = match cli.out_file.as_deref() {
        Some(path) => match redirect_stdio_to_file(path) {
            Ok(f) => Some(f),
            Err(e) => {
                eprintln!(
                    "Error: failed to open output capture file '{}': {}",
                    path.display(),
                    e
                );
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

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
            return match launched {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            };
        }
    }

    // Seamless UAC elevation: relaunch elevated when `-E` / `--elevate` is set and not yet Admin.
    if cli.elevate && !is_elevated() {
        let mut elev_args: Vec<String> = raw_args
            .into_iter()
            .filter(|a| a != "--elevate" && a != "-E")
            .collect();

        let is_detached = matches!(cli.command, Some(Commands::Daemon(_)));

        return if is_detached {
            match relaunch_elevated_detached(&elev_args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            }
        } else {
            if !vt_ok && !cli.no_color {
                elev_args.push("--no-color".to_string());
            }
            match relaunch_elevated(&elev_args) {
                Ok(0) => ExitCode::SUCCESS,
                Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(u8::MAX)),
                Err(e) => {
                    eprintln!("Error: {}", e);
                    ExitCode::FAILURE
                }
            }
        };
    }

    let (cfg, cfg_path) = match AppConfig::load(cli.config.as_deref()) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("Configuration error: {}", e);
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            return ExitCode::FAILURE;
        }
    };

    let use_color = (vt_ok || cli.out_file.is_some())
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
        Some(Commands::Daemon(ref args)) => cmd_daemon(args, &cfg, use_color),
        Some(Commands::Task(ref args)) => cmd_task(args, use_color),
        Some(Commands::History(ref args)) => cmd_history(args, &cfg, use_color),
        Some(Commands::Config(ref args)) => cmd_config(args, &cfg, &cfg_path, use_color),
        Some(Commands::Doctor(ref args)) => cmd_doctor(args, &cfg, use_color),
        Some(Commands::Bench(ref args)) => cmd_bench(args, &cfg, use_color),
        Some(Commands::Gui(ref args)) => cmd_gui(args, cli.config.as_deref()),
    };

    let code = match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {}", e);
            ExitCode::FAILURE
        }
    };

    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    code
}
