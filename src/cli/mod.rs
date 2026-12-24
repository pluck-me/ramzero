pub mod commands;
pub mod watch;

use crate::engine::{CleanPreset, MemoryRegion};
use crate::error::{MemError, Result};
use crate::format::parse_duration_secs;
use crate::ui::GuiOptions;
use crate::winapi::scheduler::{build_task_args, TaskMode};
use std::fmt::Write as FmtWrite;
use std::path::PathBuf;

/// Result of parsing command-line arguments.
// There is one value per start, so boxing would only add an allocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum ParseOutcome {
    /// Execute the parsed CLI command.
    Run(Cli),
    /// Print help text and exit with success.
    Help(String),
    /// Print version string and exit with success.
    Version(String),
}

#[derive(Debug)]
pub struct Cli {
    pub config: Option<PathBuf>,
    pub no_color: bool,
    pub elevate: bool,
    pub out_file: Option<PathBuf>,
    pub out_pipe: Option<u128>,
    pub command: Option<Commands>,
}

#[derive(Debug)]
pub enum Commands {
    Status(StatusArgs),
    Analyze(AnalyzeArgs),
    Clean(CleanArgs),
    Trim(TrimArgs),
    Top(TopArgs),
    Watch(WatchArgs),
    Daemon(DaemonArgs),
    Task(TaskArgs),
    History(HistoryArgs),
    Config(ConfigArgs),
    Doctor(DoctorArgs),
    Bench(BenchArgs),
    Gui(GuiOptions),
}

#[derive(Debug, Default)]
pub struct StatusArgs {
    pub json: bool,
}

#[derive(Debug, Default)]
pub struct AnalyzeArgs {
    pub json: bool,
}

#[derive(Debug, Default)]
pub struct CleanArgs {
    pub preset: Option<CleanPreset>,
    pub regions: Vec<MemoryRegion>,
    pub allow_freeze: bool,
    pub protect_foreground: bool,
    pub no_protect_foreground: bool,
    pub exclude: Vec<String>,
    pub min_mb: Option<u64>,
    pub hard_trim: bool,
    pub passes: Option<u32>,
    pub adaptive_drain_ms: Option<u64>,
    pub dry_run: bool,
    pub no_fallback: bool,
    pub no_log: bool,
    pub quiet: bool,
    pub json: bool,
}

#[derive(Debug, Default)]
pub struct TrimArgs {
    pub pid: Vec<u32>,
    pub name: Vec<String>,
    pub exclude: Vec<String>,
    pub min_mb: Option<u64>,
    pub include_foreground: bool,
    pub suspended_only: bool,
    pub hard_trim: bool,
    pub passes: Option<u32>,
    pub dry_run: bool,
    pub all: bool,
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessSort {
    Ws,
    Private,
    Peak,
    Faults,
    Name,
}

impl ProcessSort {
    pub fn from_name(s: &str) -> Option<Self> {
        let t = s.trim();
        if t.eq_ignore_ascii_case("ws")
            || t.eq_ignore_ascii_case("working-set")
            || t.eq_ignore_ascii_case("workingset")
        {
            Some(Self::Ws)
        } else if t.eq_ignore_ascii_case("private") || t.eq_ignore_ascii_case("priv") {
            Some(Self::Private)
        } else if t.eq_ignore_ascii_case("peak") || t.eq_ignore_ascii_case("peak-ws") {
            Some(Self::Peak)
        } else if t.eq_ignore_ascii_case("faults") || t.eq_ignore_ascii_case("page-faults") {
            Some(Self::Faults)
        } else if t.eq_ignore_ascii_case("name") {
            Some(Self::Name)
        } else {
            None
        }
    }
}

#[derive(Debug)]
pub struct TopArgs {
    pub limit: usize,
    pub sort: ProcessSort,
    pub filter: Option<String>,
    pub suspended_only: bool,
    pub json: bool,
}

impl Default for TopArgs {
    fn default() -> Self {
        Self {
            limit: 15,
            sort: ProcessSort::Ws,
            filter: None,
            suspended_only: false,
            json: false,
        }
    }
}

#[derive(Debug)]
pub struct WatchArgs {
    pub interval_ms: u64,
    pub top: usize,
}

impl Default for WatchArgs {
    fn default() -> Self {
        Self {
            interval_ms: 1000,
            top: 8,
        }
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct DaemonArgs {
    pub stop: bool,
    pub threshold: Option<f64>,
    pub no_threshold: bool,
    pub standby_threshold_mb: Option<u64>,
    pub modified_threshold_mb: Option<u64>,
    pub no_escalate: bool,
    pub interval: Option<String>,
    pub trim_idle: Option<String>,
    pub cooldown: Option<String>,
    pub poll: Option<String>,
    pub preset: Option<CleanPreset>,
    pub allow_freeze: bool,
    pub pause_when_running: Vec<String>,
    pub verbose: bool,
}

#[derive(Debug)]
pub struct TaskArgs {
    pub action: TaskAction,
}

#[derive(Debug)]
pub enum TaskAction {
    Install {
        mode: TaskMode,
        extra_args: Vec<String>,
    },
    Uninstall,
    Status,
    Run,
}

#[derive(Debug)]
pub struct HistoryArgs {
    pub limit: usize,
    pub clear: bool,
    pub json: bool,
}

impl Default for HistoryArgs {
    fn default() -> Self {
        Self {
            limit: 20,
            clear: false,
            json: false,
        }
    }
}

#[derive(Debug)]
pub struct ConfigArgs {
    pub action: ConfigAction,
}

#[derive(Debug)]
pub enum ConfigAction {
    Show,
    Path,
    Init { portable: bool },
    Reset,
}

#[derive(Debug, Default)]
pub struct DoctorArgs {
    pub json: bool,
}

#[derive(Debug, Default)]
pub struct BenchArgs {
    pub json: bool,
}

#[derive(Default)]
struct GlobalOpts {
    config: Option<PathBuf>,
    no_color: bool,
    elevate: bool,
    out_file: Option<PathBuf>,
    out_pipe: Option<u128>,
}

impl Cli {
    /// Whether stdout and stderr go to the same file or pipe.
    pub fn is_captured(&self) -> bool {
        self.out_file.is_some() || self.out_pipe.is_some()
    }

    /// Command-line arguments without the program name. Unlike `std::env::args()`, arguments
    /// that are not valid Unicode are an error instead of a panic.
    pub fn env_args() -> Result<Vec<String>> {
        std::env::args_os()
            .skip(1)
            .map(|arg| {
                arg.into_string().map_err(|bad| {
                    MemError::InvalidInput(format!("Argument {bad:?} is not valid Unicode"))
                })
            })
            .collect()
    }

    /// Parse the arguments of the current process.
    pub fn parse_env() -> Result<ParseOutcome> {
        Self::parse_slice(&Self::env_args()?)
    }

    /// Parse arguments from a slice of strings (excluding program name).
    pub fn parse_slice(args: &[String]) -> Result<ParseOutcome> {
        let mut globals = GlobalOpts::default();
        let mut idx = 0;

        // Parse global options before the subcommand.
        while idx < args.len() {
            let raw = args[idx].as_str();
            if raw == "-h" || raw == "--help" {
                return Ok(ParseOutcome::Help(main_help()));
            }
            if raw == "-V" || raw == "--version" {
                return Ok(ParseOutcome::Version(version_string()));
            }
            if try_parse_global(args, &mut idx, &mut globals)? {
                continue;
            }
            if raw.starts_with('-') {
                return Err(MemError::InvalidInput(format!(
                    "Unknown global option '{}'. Run 'ramzero --help' for usage.",
                    raw
                )));
            }
            break;
        }

        if idx >= args.len() {
            return Ok(ParseOutcome::Run(Cli {
                config: globals.config,
                no_color: globals.no_color,
                elevate: globals.elevate,
                out_file: globals.out_file,
                out_pipe: globals.out_pipe,
                command: None,
            }));
        }

        let sub = args[idx].as_str();
        let rest = &args[idx + 1..];

        if sub == "help" {
            let topic = rest.first().map(String::as_str);
            return Ok(ParseOutcome::Help(match topic {
                None => main_help(),
                Some(t) => subcommand_help(t).unwrap_or_else(main_help),
            }));
        }

        // Handle `<subcmd> --help` / `-h` early (stopping before `--` passthrough)
        let help_slice = match rest.iter().position(|a| a == "--") {
            Some(pos) => &rest[..pos],
            None => rest,
        };
        if help_slice.iter().any(|a| a == "-h" || a == "--help") {
            if let Some(help) = subcommand_help(sub) {
                return Ok(ParseOutcome::Help(help));
            }
        }

        let command = match sub {
            "status" | "s" | "info" => Commands::Status(StatusArgs {
                json: parse_json_only_flag("status", rest, &mut globals)?,
            }),
            "analyze" | "a" | "health" => Commands::Analyze(AnalyzeArgs {
                json: parse_json_only_flag("analyze", rest, &mut globals)?,
            }),
            "clean" | "c" => Commands::Clean(parse_clean(rest, &mut globals)?),
            "trim" | "t" => Commands::Trim(parse_trim(rest, &mut globals)?),
            "top" | "procs" | "ps" => Commands::Top(parse_top(rest, &mut globals)?),
            "watch" | "w" | "mon" => Commands::Watch(parse_watch(rest, &mut globals)?),
            "daemon" | "auto" | "d" => Commands::Daemon(parse_daemon(rest, &mut globals)?),
            "task" | "sch" => Commands::Task(parse_task(rest, &mut globals)?),
            "history" | "h" | "log" => Commands::History(parse_history(rest, &mut globals)?),
            "config" | "cfg" => Commands::Config(parse_config(rest, &mut globals)?),
            "doctor" | "diag" => Commands::Doctor(DoctorArgs {
                json: parse_json_only_flag("doctor", rest, &mut globals)?,
            }),
            "gui" | "ui" => Commands::Gui(parse_gui(rest, &mut globals)?),
            "bench" | "b" => Commands::Bench(BenchArgs {
                json: parse_json_only_flag("bench", rest, &mut globals)?,
            }),
            other => {
                return Err(MemError::InvalidInput(format!(
                    "Unknown subcommand '{}'. Run 'ramzero --help' to see available commands.",
                    other
                )));
            }
        };

        Ok(ParseOutcome::Run(Cli {
            config: globals.config,
            no_color: globals.no_color,
            elevate: globals.elevate,
            out_file: globals.out_file,
            out_pipe: globals.out_pipe,
            command: Some(command),
        }))
    }
}

/// Split `--flag=value` or `-f=value` into `(flag, Some(value))`, otherwise `(arg, None)`.
#[inline]
fn split_flag(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with('-') {
        if let Some((flag, val)) = arg.split_once('=') {
            return (flag, Some(val));
        }
    }
    (arg, None)
}

/// Take a flag's value from either `inline` (`--flag=val`) or the next slice item (`--flag val`).
/// A following option is never taken as the value: `clean --exclude --dry-run` would otherwise
/// exclude a process named `--dry-run` and clean for real.
fn take_value<'a>(
    flag: &str,
    inline: Option<&'a str>,
    args: &'a [String],
    idx: &mut usize,
) -> Result<&'a str> {
    let (value, consumed) = match inline {
        Some(v) => (v, 1),
        None => (args.get(*idx + 1).map_or("", String::as_str), 2),
    };
    if value.is_empty() {
        return Err(MemError::InvalidInput(format!(
            "Missing value for '{}'",
            flag
        )));
    }
    if inline.is_none() && value.len() > 1 && value.starts_with('-') {
        return Err(MemError::InvalidInput(format!(
            "Missing value for '{flag}' (write '{flag}={value}' if '{value}' is the value)"
        )));
    }
    *idx += consumed;
    Ok(value)
}

/// Reject lists such as `","`. An empty filter would widen the command to every process or to
/// the default preset.
fn ensure_not_empty<T>(flag: &str, items: &[T]) -> Result<()> {
    if items.is_empty() {
        return Err(MemError::InvalidInput(format!(
            "'{flag}' needs at least one value"
        )));
    }
    Ok(())
}

/// Parse the command line a scheduled task would run, so that a typo is reported at install
/// time rather than failing unseen at every logon.
fn validate_task_args(mode: TaskMode, extra_args: &[String]) -> Result<()> {
    let reason = match Cli::parse_slice(&build_task_args(mode, extra_args)) {
        Ok(ParseOutcome::Run(_)) => return Ok(()),
        Ok(_) => "it would only print help".to_string(),
        Err(MemError::InvalidInput(msg)) => msg,
        Err(e) => e.to_string(),
    };
    Err(MemError::InvalidInput(format!(
        "The scheduled command would fail: {reason}"
    )))
}

#[inline]
fn ensure_no_inline_value(flag: &str, inline: Option<&str>) -> Result<()> {
    if inline.is_some() {
        return Err(MemError::InvalidInput(format!(
            "Flag '{}' does not take a value",
            flag
        )));
    }
    Ok(())
}

/// Try to consume a global option (`--config`, `--no-color`, `--elevate`/`-E`, `--out-file`,
/// `--out-pipe`).
fn try_parse_global(args: &[String], idx: &mut usize, globals: &mut GlobalOpts) -> Result<bool> {
    let (flag, inline) = split_flag(&args[*idx]);
    match flag {
        "--no-color" => {
            ensure_no_inline_value(flag, inline)?;
            globals.no_color = true;
            *idx += 1;
            Ok(true)
        }
        "-E" | "--elevate" => {
            ensure_no_inline_value(flag, inline)?;
            globals.elevate = true;
            *idx += 1;
            Ok(true)
        }
        "--config" => {
            let v = take_value(flag, inline, args, idx)?;
            globals.config = Some(PathBuf::from(v));
            Ok(true)
        }
        "--out-file" => {
            let v = take_value(flag, inline, args, idx)?;
            globals.out_file = Some(PathBuf::from(v));
            Ok(true)
        }
        "--out-pipe" => {
            let v = take_value(flag, inline, args, idx)?;
            let id = u128::from_str_radix(v, 16).map_err(|_| {
                MemError::InvalidInput(format!("Invalid number '{v}' for '{flag}'"))
            })?;
            globals.out_pipe = Some(id);
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn parse_csv_strings(val: &str, out: &mut Vec<String>) {
    for part in val.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
}

fn parse_u64_arg(flag: &str, val: &str) -> Result<u64> {
    val.trim().parse::<u64>().map_err(|_| {
        MemError::InvalidInput(format!("Invalid integer '{}' for '{}'", val, flag))
    })
}

fn parse_u32_arg(flag: &str, val: &str) -> Result<u32> {
    val.trim().parse::<u32>().map_err(|_| {
        MemError::InvalidInput(format!("Invalid integer '{}' for '{}'", val, flag))
    })
}

fn parse_usize_arg(flag: &str, val: &str) -> Result<usize> {
    val.trim().parse::<usize>().map_err(|_| {
        MemError::InvalidInput(format!("Invalid integer '{}' for '{}'", val, flag))
    })
}

fn parse_f64_arg(flag: &str, val: &str) -> Result<f64> {
    val.trim().parse::<f64>().map_err(|_| {
        MemError::InvalidInput(format!("Invalid number '{}' for '{}'", val, flag))
    })
}

fn parse_preset_arg(val: &str) -> Result<CleanPreset> {
    CleanPreset::from_name(val).ok_or_else(|| {
        MemError::InvalidInput(format!(
            "Invalid preset '{}'. Valid presets: safe, default, gaming, full, max, ultra",
            val
        ))
    })
}

/// Shared parser for subcommands that only accept `--json` (plus global options).
fn parse_json_only_flag(cmd: &str, args: &[String], globals: &mut GlobalOpts) -> Result<bool> {
    let mut json = false;
    let mut idx = 0;
    while idx < args.len() {
        if try_parse_global(args, &mut idx, globals)? {
            continue;
        }
        let (flag, inline) = split_flag(&args[idx]);
        match flag {
            "--json" => {
                ensure_no_inline_value(flag, inline)?;
                json = true;
                idx += 1;
            }
            _ => {
                return Err(MemError::InvalidInput(format!(
                    "Unknown argument '{}' for '{}'. Run 'ramzero {} --help'.",
                    args[idx], cmd, cmd
                )));
            }
        }
    }
    Ok(json)
}

fn parse_gui(args: &[String], globals: &mut GlobalOpts) -> Result<GuiOptions> {
    let mut out = GuiOptions::default();
    let mut idx = 0;
    while idx < args.len() {
        if try_parse_global(args, &mut idx, globals)? {
            continue;
        }
        let (flag, inline) = split_flag(&args[idx]);
        match flag {
            "--minimized" => {
                ensure_no_inline_value(flag, inline)?;
                out.minimized = true;
                idx += 1;
            }
            "--screenshot-bmp" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.screenshot = Some(PathBuf::from(v));
            }
            _ => {
                return Err(MemError::InvalidInput(format!(
                    "Unknown argument '{}' for 'gui'. Run 'ramzero gui --help'.",
                    args[idx]
                )));
            }
        }
    }
    Ok(out)
}

fn parse_clean(args: &[String], globals: &mut GlobalOpts) -> Result<CleanArgs> {
    let mut out = CleanArgs::default();
    let mut idx = 0;
    while idx < args.len() {
        if try_parse_global(args, &mut idx, globals)? {
            continue;
        }
        let (flag, inline) = split_flag(&args[idx]);
        match flag {
            "-p" | "--preset" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.preset = Some(parse_preset_arg(v)?);
            }
            "-r" | "--regions" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                for part in v.split(',') {
                    let s = part.trim();
                    if s.is_empty() {
                        continue;
                    }
                    let region = MemoryRegion::from_slug(s).ok_or_else(|| {
                        let mut msg = String::with_capacity(256);
                        let _ = write!(msg, "Unknown region '{}'. Valid regions: ", s);
                        for (i, r) in MemoryRegion::all_variants().iter().enumerate() {
                            if i > 0 {
                                msg.push_str(", ");
                            }
                            msg.push_str(r.slug());
                        }
                        MemError::InvalidInput(msg)
                    })?;
                    out.regions.push(region);
                }
                ensure_not_empty("--regions", &out.regions)?;
            }
            "--allow-freeze" => {
                ensure_no_inline_value(flag, inline)?;
                out.allow_freeze = true;
                idx += 1;
            }
            "--protect-foreground" => {
                ensure_no_inline_value(flag, inline)?;
                out.protect_foreground = true;
                idx += 1;
            }
            "--no-protect-foreground" => {
                ensure_no_inline_value(flag, inline)?;
                out.no_protect_foreground = true;
                idx += 1;
            }
            "-x" | "--exclude" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                parse_csv_strings(v, &mut out.exclude);
            }
            "--min-mb" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.min_mb = Some(parse_u64_arg(flag, v)?);
            }
            "--hard-trim" => {
                ensure_no_inline_value(flag, inline)?;
                out.hard_trim = true;
                idx += 1;
            }
            "--passes" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                let n = parse_u32_arg(flag, v)?;
                if !(1..=10).contains(&n) {
                    return Err(MemError::InvalidInput(
                        "'--passes' must be between 1 and 10".into(),
                    ));
                }
                out.passes = Some(n);
            }
            "--adaptive-drain-ms" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.adaptive_drain_ms = Some(parse_u64_arg(flag, v)?);
            }
            "--dry-run" => {
                ensure_no_inline_value(flag, inline)?;
                out.dry_run = true;
                idx += 1;
            }
            "--no-fallback" => {
                ensure_no_inline_value(flag, inline)?;
                out.no_fallback = true;
                idx += 1;
            }
            "--no-log" => {
                ensure_no_inline_value(flag, inline)?;
                out.no_log = true;
                idx += 1;
            }
            "-q" | "--quiet" => {
                ensure_no_inline_value(flag, inline)?;
                out.quiet = true;
                idx += 1;
            }
            "--json" => {
                ensure_no_inline_value(flag, inline)?;
                out.json = true;
                idx += 1;
            }
            _ => {
                return Err(MemError::InvalidInput(format!(
                    "Unknown argument '{}' for 'clean'. Run 'ramzero clean --help'.",
                    args[idx]
                )));
            }
        }
    }

    if out.protect_foreground && out.no_protect_foreground {
        return Err(MemError::InvalidInput(
            "'--protect-foreground' and '--no-protect-foreground' cannot be used together".into(),
        ));
    }

    Ok(out)
}

fn parse_trim(args: &[String], globals: &mut GlobalOpts) -> Result<TrimArgs> {
    let mut out = TrimArgs::default();
    let mut idx = 0;
    while idx < args.len() {
        if try_parse_global(args, &mut idx, globals)? {
            continue;
        }
        let (flag, inline) = split_flag(&args[idx]);
        match flag {
            "--pid" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                for part in v.split(',') {
                    let s = part.trim();
                    if !s.is_empty() {
                        out.pid.push(parse_u32_arg(flag, s)?);
                    }
                }
                ensure_not_empty(flag, &out.pid)?;
            }
            "-n" | "--name" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                parse_csv_strings(v, &mut out.name);
                ensure_not_empty(flag, &out.name)?;
            }
            "-x" | "--exclude" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                parse_csv_strings(v, &mut out.exclude);
            }
            "--min-mb" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.min_mb = Some(parse_u64_arg(flag, v)?);
            }
            "--include-foreground" => {
                ensure_no_inline_value(flag, inline)?;
                out.include_foreground = true;
                idx += 1;
            }
            "--suspended-only" => {
                ensure_no_inline_value(flag, inline)?;
                out.suspended_only = true;
                idx += 1;
            }
            "--hard-trim" => {
                ensure_no_inline_value(flag, inline)?;
                out.hard_trim = true;
                idx += 1;
            }
            "--passes" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                let n = parse_u32_arg(flag, v)?;
                if !(1..=10).contains(&n) {
                    return Err(MemError::InvalidInput(
                        "'--passes' must be between 1 and 10".into(),
                    ));
                }
                out.passes = Some(n);
            }
            "--dry-run" => {
                ensure_no_inline_value(flag, inline)?;
                out.dry_run = true;
                idx += 1;
            }
            "-a" | "--all" => {
                ensure_no_inline_value(flag, inline)?;
                out.all = true;
                idx += 1;
            }
            "--json" => {
                ensure_no_inline_value(flag, inline)?;
                out.json = true;
                idx += 1;
            }
            _ => {
                return Err(MemError::InvalidInput(format!(
                    "Unknown argument '{}' for 'trim'. Run 'ramzero trim --help'.",
                    args[idx]
                )));
            }
        }
    }
    Ok(out)
}

fn parse_top(args: &[String], globals: &mut GlobalOpts) -> Result<TopArgs> {
    let mut out = TopArgs::default();
    let mut idx = 0;
    while idx < args.len() {
        if try_parse_global(args, &mut idx, globals)? {
            continue;
        }
        let (flag, inline) = split_flag(&args[idx]);
        match flag {
            "-n" | "--limit" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.limit = parse_usize_arg(flag, v)?;
            }
            "-s" | "--sort" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.sort = ProcessSort::from_name(v).ok_or_else(|| {
                    MemError::InvalidInput(format!(
                        "Invalid sort key '{}'. Valid values: ws, private, peak, faults, name",
                        v
                    ))
                })?;
            }
            "-f" | "--filter" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.filter = Some(v.to_string());
            }
            "--suspended-only" => {
                ensure_no_inline_value(flag, inline)?;
                out.suspended_only = true;
                idx += 1;
            }
            "--json" => {
                ensure_no_inline_value(flag, inline)?;
                out.json = true;
                idx += 1;
            }
            _ => {
                return Err(MemError::InvalidInput(format!(
                    "Unknown argument '{}' for 'top'. Run 'ramzero top --help'.",
                    args[idx]
                )));
            }
        }
    }
    Ok(out)
}

fn parse_watch(args: &[String], globals: &mut GlobalOpts) -> Result<WatchArgs> {
    let mut out = WatchArgs::default();
    let mut idx = 0;
    while idx < args.len() {
        if try_parse_global(args, &mut idx, globals)? {
            continue;
        }
        let (flag, inline) = split_flag(&args[idx]);
        match flag {
            "-i" | "--interval-ms" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.interval_ms = parse_u64_arg(flag, v)?;
            }
            "-n" | "--top" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.top = parse_usize_arg(flag, v)?;
            }
            _ => {
                return Err(MemError::InvalidInput(format!(
                    "Unknown argument '{}' for 'watch'. Run 'ramzero watch --help'.",
                    args[idx]
                )));
            }
        }
    }
    Ok(out)
}

fn parse_daemon(args: &[String], globals: &mut GlobalOpts) -> Result<DaemonArgs> {
    let mut out = DaemonArgs::default();
    let mut idx = 0;
    while idx < args.len() {
        if try_parse_global(args, &mut idx, globals)? {
            continue;
        }
        let (flag, inline) = split_flag(&args[idx]);
        match flag {
            "--stop" => {
                ensure_no_inline_value(flag, inline)?;
                out.stop = true;
                idx += 1;
            }
            "--threshold" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.threshold = Some(parse_f64_arg(flag, v)?);
            }
            "--no-threshold" => {
                ensure_no_inline_value(flag, inline)?;
                out.no_threshold = true;
                idx += 1;
            }
            "--standby-threshold-mb" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.standby_threshold_mb = Some(parse_u64_arg(flag, v)?);
            }
            "--modified-threshold-mb" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.modified_threshold_mb = Some(parse_u64_arg(flag, v)?);
            }
            "--no-escalate" => {
                ensure_no_inline_value(flag, inline)?;
                out.no_escalate = true;
                idx += 1;
            }
            "--interval" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.interval = Some(v.to_string());
            }
            "--trim-idle" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.trim_idle = Some(v.to_string());
            }
            "--cooldown" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.cooldown = Some(v.to_string());
            }
            "--poll" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.poll = Some(v.to_string());
            }
            "-p" | "--preset" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.preset = Some(parse_preset_arg(v)?);
            }
            "--allow-freeze" => {
                ensure_no_inline_value(flag, inline)?;
                out.allow_freeze = true;
                idx += 1;
            }
            "--pause-when-running" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                parse_csv_strings(v, &mut out.pause_when_running);
            }
            "-v" | "--verbose" => {
                ensure_no_inline_value(flag, inline)?;
                out.verbose = true;
                idx += 1;
            }
            _ => {
                return Err(MemError::InvalidInput(format!(
                    "Unknown argument '{}' for 'daemon'. Run 'ramzero daemon --help'.",
                    args[idx]
                )));
            }
        }
    }

    if out.stop && out != (DaemonArgs { stop: true, ..DaemonArgs::default() }) {
        return Err(MemError::InvalidInput(
            "'--stop' cannot be used together with other daemon options".into(),
        ));
    }
    if out.no_threshold && out.threshold.is_some() {
        return Err(MemError::InvalidInput(
            "'--threshold' and '--no-threshold' cannot be used together".into(),
        ));
    }
    // Checked here as well as at startup: an elevated or scheduled daemon has no terminal.
    if out.threshold.is_some_and(|t| !(1.0..=100.0).contains(&t)) {
        return Err(MemError::InvalidInput(
            "'--threshold' must be between 1 and 100".into(),
        ));
    }
    let durations = [&out.interval, &out.trim_idle, &out.cooldown, &out.poll];
    for duration in durations.into_iter().flatten() {
        parse_duration_secs(duration).map_err(MemError::InvalidInput)?;
    }

    Ok(out)
}

fn parse_task(args: &[String], globals: &mut GlobalOpts) -> Result<TaskArgs> {
    let mut idx = 0;
    let mut action_str: Option<&str> = None;
    let mut mode: Option<TaskMode> = None;
    let mut extra_args: Vec<String> = Vec::new();

    while idx < args.len() {
        let raw = args[idx].as_str();
        if raw == "--" {
            extra_args.extend(args[idx + 1..].iter().cloned());
            break;
        }
        if try_parse_global(args, &mut idx, globals)? {
            continue;
        }
        let (flag, inline) = split_flag(raw);
        if raw.starts_with('-') {
            match flag {
                "-m" | "--mode" => {
                    let v = take_value(flag, inline, args, &mut idx)?;
                    let trimmed = v.trim();
                    let parsed = if trimmed.eq_ignore_ascii_case("daemon")
                        || trimmed.eq_ignore_ascii_case("logon")
                        || trimmed.eq_ignore_ascii_case("logon-daemon")
                    {
                        TaskMode::LogonDaemon
                    } else if trimmed.eq_ignore_ascii_case("clean")
                        || trimmed.eq_ignore_ascii_case("on-demand")
                        || trimmed.eq_ignore_ascii_case("ondemand")
                    {
                        TaskMode::OnDemandClean
                    } else {
                        return Err(MemError::InvalidInput(format!(
                            "Invalid task mode '{}'. Valid modes: daemon, clean",
                            v
                        )));
                    };
                    mode = Some(parsed);
                }
                _ => {
                    return Err(MemError::InvalidInput(format!(
                        "Unknown option '{}' for 'task'. Run 'ramzero task --help' (use '--' to pass extra args).",
                        raw
                    )));
                }
            }
        } else if action_str.is_none() {
            action_str = Some(raw);
            idx += 1;
        } else {
            return Err(MemError::InvalidInput(format!(
                "Unexpected argument '{}' for 'task'. Run 'ramzero task --help'.",
                raw
            )));
        }
    }

    let action = match action_str {
        Some("install") => {
            let mode = mode.unwrap_or(TaskMode::LogonDaemon);
            validate_task_args(mode, &extra_args)?;
            TaskAction::Install { mode, extra_args }
        }
        Some("uninstall") | Some("remove") => {
            if mode.is_some() || !extra_args.is_empty() {
                return Err(MemError::InvalidInput(
                    "'--mode' and extra args are only valid with 'task install'".into(),
                ));
            }
            TaskAction::Uninstall
        }
        Some("status") => {
            if mode.is_some() || !extra_args.is_empty() {
                return Err(MemError::InvalidInput(
                    "'--mode' and extra args are only valid with 'task install'".into(),
                ));
            }
            TaskAction::Status
        }
        Some("run") => {
            if mode.is_some() || !extra_args.is_empty() {
                return Err(MemError::InvalidInput(
                    "'--mode' and extra args are only valid with 'task install'".into(),
                ));
            }
            TaskAction::Run
        }
        Some(other) => {
            return Err(MemError::InvalidInput(format!(
                "Unknown task action '{}'. Valid actions: install, uninstall, status, run",
                other
            )));
        }
        None => {
            return Err(MemError::InvalidInput(
                "Missing task action. Valid actions: install [--mode daemon|clean], uninstall, status, run"
                    .into(),
            ));
        }
    };

    Ok(TaskArgs { action })
}

fn parse_history(args: &[String], globals: &mut GlobalOpts) -> Result<HistoryArgs> {
    let mut out = HistoryArgs::default();
    let mut idx = 0;
    while idx < args.len() {
        if try_parse_global(args, &mut idx, globals)? {
            continue;
        }
        let (flag, inline) = split_flag(&args[idx]);
        match flag {
            "-n" | "--limit" => {
                let v = take_value(flag, inline, args, &mut idx)?;
                out.limit = parse_usize_arg(flag, v)?;
            }
            "--clear" => {
                ensure_no_inline_value(flag, inline)?;
                out.clear = true;
                idx += 1;
            }
            "--json" => {
                ensure_no_inline_value(flag, inline)?;
                out.json = true;
                idx += 1;
            }
            _ => {
                return Err(MemError::InvalidInput(format!(
                    "Unknown argument '{}' for 'history'. Run 'ramzero history --help'.",
                    args[idx]
                )));
            }
        }
    }
    Ok(out)
}

fn parse_config(args: &[String], globals: &mut GlobalOpts) -> Result<ConfigArgs> {
    let mut idx = 0;
    let mut action_str: Option<&str> = None;
    let mut portable = false;

    while idx < args.len() {
        if try_parse_global(args, &mut idx, globals)? {
            continue;
        }
        let raw = args[idx].as_str();
        let (flag, inline) = split_flag(raw);
        if raw.starts_with('-') {
            match flag {
                "--portable" => {
                    ensure_no_inline_value(flag, inline)?;
                    portable = true;
                    idx += 1;
                }
                _ => {
                    return Err(MemError::InvalidInput(format!(
                        "Unknown option '{}' for 'config'. Run 'ramzero config --help'.",
                        raw
                    )));
                }
            }
        } else if action_str.is_none() {
            action_str = Some(raw);
            idx += 1;
        } else {
            return Err(MemError::InvalidInput(format!(
                "Unexpected argument '{}' for 'config'. Run 'ramzero config --help'.",
                raw
            )));
        }
    }

    let action = match action_str {
        Some("show") => {
            if portable {
                return Err(MemError::InvalidInput(
                    "'--portable' is only valid with 'config init'".into(),
                ));
            }
            ConfigAction::Show
        }
        Some("path") => {
            if portable {
                return Err(MemError::InvalidInput(
                    "'--portable' is only valid with 'config init'".into(),
                ));
            }
            ConfigAction::Path
        }
        Some("init") => ConfigAction::Init { portable },
        Some("reset") => {
            if portable {
                return Err(MemError::InvalidInput(
                    "'--portable' is only valid with 'config init'".into(),
                ));
            }
            ConfigAction::Reset
        }
        Some(other) => {
            return Err(MemError::InvalidInput(format!(
                "Unknown config action '{}'. Valid actions: show, path, init, reset",
                other
            )));
        }
        None => {
            return Err(MemError::InvalidInput(
                "Missing config action. Valid actions: show, path, init [--portable], reset".into(),
            ));
        }
    };

    Ok(ConfigArgs { action })
}

pub fn version_string() -> String {
    format!("ramzero {}", env!("CARGO_PKG_VERSION"))
}

pub fn main_help() -> String {
    format!(
        "\
RamZero v{ver} — Zero-dependency, ~72 KiB Windows memory inspection, diagnostics & deep reclamation engine

USAGE:
  ramzero [GLOBAL OPTIONS] [COMMAND] [OPTIONS]

GLOBAL OPTIONS:
  -E, --elevate         Elevate via UAC if not Admin and print the output in this terminal
                        (watch opens its own elevated window, daemon runs hidden)
  --config <PATH>       Path to a custom TOML configuration file
  --no-color            Disable ANSI colors in terminal output
  -h, --help            Print help information
  -V, --version         Print version information

COMMANDS (default: status):
  status  (s, info)     Real-time memory report (Physical, Commit, Pagefiles, Cache, Kernel, Standby P0-P7)
  analyze (a, health)   Memory Health Dashboard (Grade A-F, score /100, bottlenecks & recommended fix)
  clean   (c)           Deep multi-stage memory reclamation with per-region telemetry & adaptive drain
  trim    (t)           Surgical per-process working set trimming (works without Admin for your own apps)
  top     (procs, ps)   Inspect top memory-consuming & suspended processes
  watch   (w, mon)      Real-time interactive TUI monitor with health grade, sparkline & clean hotkeys
  daemon  (auto, d)     Autonomous memory watchdog (RAM %, Standby/Modified MiB, escalation, game pause)
  task    (sch)         Manage Skip-UAC elevated Windows Scheduled Task (RamZeroElevated)
  history (h, log)      View cleanup history and lifetime reclaimed statistics
  config  (cfg)         Show, locate, initialize (--portable), or reset TOML configuration
  doctor  (diag)        Diagnose Windows version, elevation, NT privileges, APIs & Skip-UAC task
  bench   (b)           Benchmark RamZero's own ~72 KiB footprint and engine latency (µs)
  gui     (ui)          Open the compact window and tray icon (ramzero-gui.exe)

Run 'ramzero <COMMAND> --help' for detailed options on any command.",
        ver = env!("CARGO_PKG_VERSION")
    )
}

pub fn subcommand_help(cmd: &str) -> Option<String> {
    let text = match cmd {
        "status" | "s" | "info" => "\
USAGE: ramzero status [OPTIONS]
ALIASES: s, info

Show detailed real-time Windows memory status including Physical RAM, Commit Charge,
System Cache, Kernel Pools, on-disk Pagefiles, and Standby Page Lists (P0-P7).

OPTIONS:
  --json                Output machine-readable JSON
  -E, --elevate         Elevate via UAC if not already Administrator
  --config <PATH>       Custom TOML configuration file
  --no-color            Disable ANSI colors
  -h, --help            Print help",

        "analyze" | "a" | "health" => "\
USAGE: ramzero analyze [OPTIONS]
ALIASES: a, health

Analyze system memory health and pressure: computes a 0-100 Health Score & Grade (A-F),
estimated reclaimable RAM, suspended apps footprint, Memory Compression footprint,
ranked memory bottlenecks, and a recommended copy-pasteable command.

OPTIONS:
  --json                Output machine-readable JSON health report
  -E, --elevate         Elevate via UAC if not already Administrator
  --config <PATH>       Custom TOML configuration file
  --no-color            Disable ANSI colors
  -h, --help            Print help",

        "clean" | "c" => "\
USAGE: ramzero clean [OPTIONS]
ALIASES: c

Clean memory using curated presets or explicit memory regions with per-region telemetry.

OPTIONS:
  -p, --preset <NAME>           Preset: safe | default | gaming | full | max | ultra
  -r, --regions <CSV>           Explicit comma-separated regions (overrides --preset):
                                  combine-memory-lists, registry-cache, modified-file-cache,
                                  system-file-cache, dns-cache, working-set, smart-working-set,
                                  suspended-apps, modified-list, standby-priority0, standby-list,
                                  low-prio-bg (only in watch, daemon and the tray app)
      --allow-freeze            Allow freeze-prone regions (standby-list, modified-list)
      --protect-foreground      Protect the app in the foreground and its helpers from trimming
      --no-protect-foreground   Do not protect the app in the foreground (overrides config)
  -x, --exclude <CSV>           Comma-separated process names to exclude from trimming
      --min-mb <N>              Minimum working set (MiB) for smart per-process trim
      --hard-trim               Use hard working-set trim (SetProcessWorkingSetSizeEx)
      --passes <N>              Number of multi-stage drain passes (1-10)
      --adaptive-drain-ms <MS>  Max adaptive wait (ms) for Modified Page List drain between passes
      --dry-run                 Preview what would be cleaned without modifying memory
      --no-fallback             Do not fall back to user-space smart trim when unprivileged
      --no-log                  Do not record this run in cleanup history
  -q, --quiet                   Print concise single-line summary only
      --json                    Output machine-readable JSON report
  -E, --elevate                 Elevate via UAC if not already Administrator
  -h, --help                    Print help",

        "trim" | "t" => "\
USAGE: ramzero trim [OPTIONS]
ALIASES: t

Surgically trim working sets of matching or large processes (works without Admin for your own apps).

OPTIONS:
      --pid <CSV>           Specific process ID(s) to trim
  -n, --name <CSV>          Process name(s) or substrings to trim (e.g. chrome,code.exe)
  -x, --exclude <CSV>       Process name(s) to exclude from trimming
      --min-mb <N>          Minimum working set (MiB) when trimming eligible processes
      --include-foreground  Also allow trimming the app in the foreground and its helpers
      --suspended-only      Only trim suspended UWP / modern background processes
      --hard-trim           Use hard working-set trim for deeper reclamation
      --passes <N>          Number of trim passes (1-10)
      --dry-run             Preview matching processes without trimming
  -a, --all                 Show all evaluated processes (including skipped & denied)
      --json                Output machine-readable JSON report
  -E, --elevate             Elevate via UAC if not already Administrator
  -h, --help                Print help",

        "top" | "procs" | "ps" => "\
USAGE: ramzero top [OPTIONS]
ALIASES: procs, ps

Inspect top memory-consuming processes via single-syscall NtQuerySystemInformation.

OPTIONS:
  -n, --limit <N>           Number of processes to display (default: 15)
  -s, --sort <KEY>          Sort column: ws | private | peak | faults | name (default: ws)
  -f, --filter <TEXT>       Filter processes by name substring or exact PID
      --suspended-only      Show only suspended processes
      --json                Output machine-readable JSON array
  -h, --help                Print help",

        "watch" | "w" | "mon" => "\
USAGE: ramzero watch [OPTIONS]
ALIASES: w, mon

Launch zero-allocation interactive real-time terminal monitor with live Health Grade,
sparkline, Standby P0-P7 breakdown, top processes, and instant cleanup hotkeys.

OPTIONS:
  -i, --interval-ms <N>     Refresh interval in milliseconds (default: 1000)
  -n, --top <N>             Number of top processes to display (default: 8)
  -E, --elevate             Open the monitor in a new Administrator window via UAC
  -h, --help                Print help

HOTKEYS:
  [s] Safe Clean    [c] Default Clean   [g] Gaming Standby   [f] Full Clean
  [m] Max 2-Pass    [u] Ultra 3-Pass    [p] Pause / Resume   [q] / Esc / Ctrl+C Quit",

        "daemon" | "auto" | "d" => "\
USAGE: ramzero daemon [OPTIONS]
ALIASES: auto, d

Run autonomous background memory watchdog with hysteresis, Standby & Modified bloat guards,
auto-escalation, periodic scheduling, cooldown protection, and process-aware pausing.

OPTIONS:
      --stop                         Stop the running daemon, also a hidden or elevated one
      --threshold <PCT>              Trigger when Physical RAM % >= PCT (1-100)
      --no-threshold                 Disable Physical RAM % threshold trigger
      --standby-threshold-mb <MIB>   Purge Standby List when Standby >= MIB (needs admin)
      --modified-threshold-mb <MIB>  Flush Modified List when Modified >= MIB (needs admin)
      --no-escalate                  Disable automatic preset escalation under sustained pressure
      --interval <DUR>               Periodic cleanup interval (e.g. 30m, 1h, 600s)
      --trim-idle <DUR>              Trim only the apps that nobody used for this time (e.g. 10m),
                                     each once until it is used again
      --cooldown <DUR>               Minimum cooldown between cleanups (e.g. 60s, 2m)
      --poll <DUR>                   Polling interval (e.g. 2s)
  -p, --preset <NAME>                Preset: safe | default | gaming | full | max | ultra
      --allow-freeze                 Allow freeze-prone regions during auto cleanups
      --pause-when-running <CSV>     Pause cleanups while these processes are running
  -v, --verbose                      Print status line on every poll tick
  -E, --elevate                      Launch elevated, hidden and detached via UAC
  -h, --help                         Print help",

        "task" | "sch" => "\
USAGE: ramzero task <ACTION> [OPTIONS]
ALIASES: sch

Manage the Skip-UAC Windows Scheduled Task (RamZeroElevated) to run RamZero with
highest privileges without UAC prompts.

ACTIONS:
  install [--mode daemon|clean] [-- <EXTRA_ARGS...>]
                            Register the elevated scheduled task (requires Admin or -E);
                            the task keeps using a --config <PATH> given here. It starts a
                            copy of RamZero in Program Files, so install it again after an update
  uninstall                 Remove the scheduled task (requires Admin or -E)
  status                    Show whether the scheduled task is installed and its state
  run                       Trigger the scheduled task immediately

OPTIONS:
  -m, --mode <MODE>         Task mode for install: daemon | clean (default: daemon)
  -E, --elevate             Elevate via UAC if not already Administrator
  -h, --help                Print help",

        "history" | "h" | "log" => "\
USAGE: ramzero history [OPTIONS]
ALIASES: h, log

View cleanup history and lifetime reclaimed memory statistics.

OPTIONS:
  -n, --limit <N>           Maximum recent entries to show (default: 20)
      --clear               Delete all recorded cleanup history
      --json                Output machine-readable JSON
  -h, --help                Print help",

        "config" | "cfg" => "\
USAGE: ramzero config <ACTION> [OPTIONS]
ALIASES: cfg

Inspect, initialize, or reset RamZero TOML configuration.

ACTIONS:
  show                      Print active configuration in TOML format
  path                      Show resolved config and data directory paths
  init [--portable]         Write default config (--portable places ramzero.toml next to exe)
  reset                     Overwrite active configuration with clean defaults",

        "doctor" | "diag" => "\
USAGE: ramzero doctor [OPTIONS]
ALIASES: diag

Diagnose Windows version, elevation, NT privileges, supported kernel memory APIs,
and Skip-UAC Scheduled Task status.

OPTIONS:
      --json                Output machine-readable JSON
  -E, --elevate             Elevate via UAC if not already Administrator
  -h, --help                Print help",

        "bench" | "b" => "\
USAGE: ramzero bench [OPTIONS]
ALIASES: b

Benchmark RamZero's own resident Working Set & Private bytes (before/after self-trim),
plus 10-iteration average latency of ProcessScanner::scan(), query_memory_snapshot(),
and analyze_with_snapshot().

OPTIONS:
      --json                Output machine-readable JSON
  -h, --help                Print help",

        "gui" | "ui" => "\
USAGE: ramzero gui [OPTIONS]
ALIASES: ui

Open the compact memory window with its numeric tray icon by launching ramzero-gui.exe
(installed beside ramzero.exe). Ctrl+F1 cleans memory while it is running.

OPTIONS:
      --minimized           Start hidden in the notification area
      --screenshot-bmp <PATH>
                            Render one frame of the window to a BMP file and exit
  -E, --elevate             Start the window as Administrator (one UAC prompt)
  -h, --help                Print help",

        _ => return None,
    };
    Some(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_parse_equals_and_space_flags() {
        let out = Cli::parse_slice(&vec_args(&[
            "--no-color",
            "--config=C:\\ramzero.toml",
            "clean",
            "--preset=max",
            "--passes",
            "2",
            "--hard-trim",
            "--exclude=obs64.exe,code.exe",
            "--dry-run",
        ]))
        .unwrap();

        match out {
            ParseOutcome::Run(cli) => {
                assert!(cli.no_color);
                assert!(!cli.elevate);
                assert_eq!(cli.config, Some(PathBuf::from("C:\\ramzero.toml")));
                match cli.command {
                    Some(Commands::Clean(a)) => {
                        assert_eq!(a.preset, Some(CleanPreset::Max));
                        assert_eq!(a.passes, Some(2));
                        assert!(a.hard_trim);
                        assert!(a.dry_run);
                        assert_eq!(a.exclude, vec!["obs64.exe", "code.exe"]);
                    }
                    _ => panic!("expected clean command"),
                }
            }
            _ => panic!("expected Run outcome"),
        }
    }

    #[test]
    fn test_parse_elevate_and_out_file() {
        let out = Cli::parse_slice(&vec_args(&[
            "-E",
            "--out-file",
            "C:\\temp\\out.txt",
            "status",
            "--json",
        ]))
        .unwrap();

        match out {
            ParseOutcome::Run(cli) => {
                assert!(cli.elevate);
                assert_eq!(cli.out_file, Some(PathBuf::from("C:\\temp\\out.txt")));
                assert!(matches!(
                    cli.command,
                    Some(Commands::Status(StatusArgs { json: true }))
                ));
            }
            _ => panic!("expected Run outcome"),
        }

        // Also allow --elevate after subcommand
        let out2 = Cli::parse_slice(&vec_args(&["clean", "--elevate", "-p", "ultra"])).unwrap();
        match out2 {
            ParseOutcome::Run(cli) => {
                assert!(cli.elevate);
                match cli.command {
                    Some(Commands::Clean(a)) => assert_eq!(a.preset, Some(CleanPreset::Ultra)),
                    _ => panic!("expected clean command"),
                }
            }
            _ => panic!("expected Run outcome"),
        }
    }

    #[test]
    fn out_pipe_takes_a_number_and_no_path() {
        let out = Cli::parse_slice(&vec_args(&["--out-pipe", "2a", "status"])).unwrap();
        assert!(matches!(out, ParseOutcome::Run(Cli { out_pipe: Some(0x2a), .. })));
        for path in [r"\\.\pipe\x", r"..\..\C:\x.txt", "x.txt"] {
            assert!(error_for(&["--out-pipe", path, "status"]).contains("Invalid number"));
        }
    }

    #[test]
    fn test_parse_ultra_and_adaptive_drain() {
        let out = Cli::parse_slice(&vec_args(&[
            "clean",
            "--preset",
            "ultra",
            "--adaptive-drain-ms",
            "750",
        ]))
        .unwrap();

        match out {
            ParseOutcome::Run(cli) => match cli.command {
                Some(Commands::Clean(a)) => {
                    assert_eq!(a.preset, Some(CleanPreset::Ultra));
                    assert_eq!(a.adaptive_drain_ms, Some(750));
                }
                _ => panic!("expected clean command"),
            },
            _ => panic!("expected Run outcome"),
        }
    }

    #[test]
    fn test_parse_analyze() {
        let out = Cli::parse_slice(&vec_args(&["health", "--json"])).unwrap();
        match out {
            ParseOutcome::Run(cli) => {
                assert!(matches!(
                    cli.command,
                    Some(Commands::Analyze(AnalyzeArgs { json: true }))
                ));
            }
            _ => panic!("expected Run outcome"),
        }
    }

    #[test]
    fn test_parse_task() {
        let out = Cli::parse_slice(&vec_args(&[
            "task",
            "install",
            "--mode",
            "clean",
            "--",
            "--preset",
            "ultra",
        ]))
        .unwrap();
        match out {
            ParseOutcome::Run(cli) => match cli.command {
                Some(Commands::Task(TaskArgs {
                    action: TaskAction::Install { mode, extra_args },
                })) => {
                    assert_eq!(mode, TaskMode::OnDemandClean);
                    assert_eq!(extra_args, vec!["--preset", "ultra"]);
                }
                _ => panic!("expected Task install command"),
            },
            _ => panic!("expected Run outcome"),
        }

        let status_out = Cli::parse_slice(&vec_args(&["sch", "status"])).unwrap();
        assert!(matches!(
            status_out,
            ParseOutcome::Run(Cli {
                command: Some(Commands::Task(TaskArgs {
                    action: TaskAction::Status
                })),
                ..
            })
        ));
    }

    #[test]
    fn test_parse_daemon_v3_flags() {
        let out = Cli::parse_slice(&vec_args(&[
            "daemon",
            "--modified-threshold-mb",
            "512",
            "--no-escalate",
            "-p",
            "ultra",
        ]))
        .unwrap();
        match out {
            ParseOutcome::Run(cli) => match cli.command {
                Some(Commands::Daemon(a)) => {
                    assert_eq!(a.modified_threshold_mb, Some(512));
                    assert!(a.no_escalate);
                    assert_eq!(a.preset, Some(CleanPreset::Ultra));
                }
                _ => panic!("expected Daemon command"),
            },
            _ => panic!("expected Run outcome"),
        }
    }

    #[test]
    fn test_parse_gui() {
        let args = vec_args(&["-E", "gui", "--minimized", "--screenshot-bmp", "a.bmp"]);
        match Cli::parse_slice(&args).unwrap() {
            ParseOutcome::Run(Cli {
                elevate: true,
                command: Some(Commands::Gui(gui)),
                ..
            }) => {
                assert!(gui.minimized);
                assert_eq!(gui.screenshot, Some(PathBuf::from("a.bmp")));
            }
            other => panic!("expected gui command, got {:?}", other),
        }
        assert!(Cli::parse_slice(&vec_args(&["gui", "--bogus"])).is_err());
    }

    fn error_for(items: &[&str]) -> String {
        match Cli::parse_slice(&vec_args(items)) {
            Err(e) => e.to_string(),
            Ok(outcome) => panic!("expected an error for {items:?}, got {outcome:?}"),
        }
    }

    #[test]
    fn options_are_not_swallowed_as_values() {
        assert!(error_for(&["clean", "--exclude", "--dry-run"]).contains("Missing value"));
        assert!(error_for(&["trim", "--name", "-E"]).contains("Missing value"));
        assert!(error_for(&["--config", "--json"]).contains("Missing value"));
        assert!(error_for(&["top", "--filter"]).contains("Missing value"));
        assert!(error_for(&["top", "--filter", ""]).contains("Missing value"));
        match Cli::parse_slice(&vec_args(&["top", "--filter=-x"])).unwrap() {
            ParseOutcome::Run(Cli {
                command: Some(Commands::Top(top)),
                ..
            }) => assert_eq!(top.filter.as_deref(), Some("-x")),
            other => panic!("expected top command, got {other:?}"),
        }
    }

    #[test]
    fn empty_lists_do_not_widen_the_selection() {
        for args in [
            &["trim", "--name", ","][..],
            &["trim", "--pid=, ,"],
            &["clean", "--regions", " , "],
        ] {
            assert!(error_for(args).contains("at least one value"), "{args:?}");
        }
    }

    #[test]
    fn daemon_values_are_checked_before_elevating() {
        for args in [
            &["daemon", "--threshold", "0"][..],
            &["daemon", "--threshold", "101"],
            &["daemon", "--threshold", "nan"],
            &["daemon", "--interval", "soon"],
            &["daemon", "--trim-idle", "later"],
            &["daemon", "--cooldown", "5x"],
            &["daemon", "--poll", "s"],
        ] {
            error_for(args);
        }
        assert!(Cli::parse_slice(&vec_args(&["daemon", "--interval", "30m"])).is_ok());
    }

    #[test]
    fn task_install_rejects_commands_that_cannot_run() {
        for args in [
            &["task", "install", "--", "daemon"][..],
            &["task", "install", "--", "--threshhold", "85"],
            &["task", "install", "-m", "clean", "--", "--preset", "deep"],
            &["task", "install", "--", "--help"],
        ] {
            assert!(error_for(args).contains("scheduled command"), "{args:?}");
        }
        for args in [
            &["task", "install"][..],
            &["task", "install", "--mode", "daemon", "--", "--threshold", "85"],
            &["task", "install", "-m", "clean", "--", "trim", "--name", "chrome"],
        ] {
            assert!(Cli::parse_slice(&vec_args(args)).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn test_process_sort_from_name() {
        assert_eq!(ProcessSort::from_name("WS"), Some(ProcessSort::Ws));
        assert_eq!(ProcessSort::from_name(" working-set "), Some(ProcessSort::Ws));
        assert_eq!(ProcessSort::from_name("Priv"), Some(ProcessSort::Private));
        assert_eq!(ProcessSort::from_name("Peak-WS"), Some(ProcessSort::Peak));
        assert_eq!(ProcessSort::from_name("FAULTS"), Some(ProcessSort::Faults));
        assert_eq!(ProcessSort::from_name("name"), Some(ProcessSort::Name));
        assert_eq!(ProcessSort::from_name("unknown"), None);
    }

    #[test]
    fn test_subcommand_help() {
        for sub in ["bench", "analyze", "task", "watch", "daemon", "clean", "gui"] {
            let out = Cli::parse_slice(&vec_args(&[sub, "--help"])).unwrap();
            assert!(
                matches!(out, ParseOutcome::Help(_)),
                "expected help for '{}'",
                sub
            );
        }
    }
}
