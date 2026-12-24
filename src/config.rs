//! Zero-dependency TOML configuration for RamZero.
//! Supports portable mode: if `ramzero.toml` exists next to the executable, it is used automatically.

use crate::engine::{use_smart_working_set, CleanPreset, MemoryRegion};
use crate::error::{MemError, Result};
use crate::winapi::privileges::as_normal_user;
use crate::winapi::processes::is_listed;
use crate::winapi::protected_copy::is_in_program_files;
use std::borrow::Cow;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::SystemTime;

/// Persistent configuration for RamZero (TOML format).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AppConfig {
    pub general: GeneralConfig,
    pub clean: CleanConfig,
    pub daemon: DaemonConfig,
    pub display: DisplayConfig,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GeneralConfig {
    /// Save cleanup results to the JSONL history log.
    pub log_history: bool,
    /// Maximum history entries to keep on disk.
    pub max_history_entries: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CleanConfig {
    /// Default preset when running `ramzero clean` without explicit regions.
    pub default_preset: CleanPreset,
    /// Protect the app in the foreground and its helpers when doing per-process trimming.
    pub protect_foreground: bool,
    /// Processes to never trim during per-process working set reduction (case-insensitive).
    /// A name added here also turns the global working set flush into the per-process one.
    pub excluded_processes: Vec<String>,
    /// Minimum working set (in MiB) for a process to be eligible during smart trim.
    pub trim_min_mb: u64,
    /// Use aggressive hard working-set trimming (`SetProcessWorkingSetSizeEx` / `EmptyWorkingSet`).
    pub hard_trim: bool,
    /// Default number of reclamation passes (e.g. 1 for standard, 2 for deep multi-stage drain).
    pub passes: u32,
    /// Maximum wait time (in ms) for adaptive Modified Page List drain before purging Standby.
    pub adaptive_drain_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DaemonConfig {
    /// Poll interval in seconds.
    pub poll_interval_secs: u64,
    /// Trigger cleanup when physical RAM usage % >= this value (None disables).
    pub ram_threshold_percent: Option<f64>,
    /// Trigger standby cleanup when Standby List >= this many MiB (fixes Windows standby gaming stutter).
    pub standby_threshold_mb: Option<u64>,
    /// Trigger targeted modified+standby drain when Modified Page List >= this many MiB (None disables).
    pub modified_threshold_mb: Option<u64>,
    /// Trigger periodic cleanup every N seconds (None disables).
    pub interval_secs: Option<u64>,
    /// Trim the apps that nobody used for N seconds, each once until it is used again (None
    /// disables).
    pub trim_idle_secs: Option<u64>,
    /// Minimum cooldown in seconds between automatic cleanups (prevents thrashing loops).
    pub cooldown_secs: u64,
    /// Hysteresis (%): the cooldown doubles, up to 30 minutes, while RAM returns to the threshold
    /// right after a cleanup. It is normal again once RAM stays this far below the threshold, or
    /// grows this much further, or by half of what was free. 0 disables the back-off.
    pub hysteresis_percent: f64,
    /// Preset to use for automatic daemon cleanups.
    pub preset: CleanPreset,
    /// Allow freeze-prone regions (full StandbyList / ModifiedList) during auto cleanups.
    pub allow_freeze_regions: bool,
    /// Automatically escalate cleanup preset to Max (or Ultra if freeze regions allowed) when physical RAM >= 92%.
    pub auto_escalate: bool,
    /// Maximum wait time (in ms) for adaptive Modified Page List drain during daemon cleanups.
    pub adaptive_drain_ms: u64,
    /// Pause automatic cleanups while any of these processes are running (e.g. games, DAWs, OBS).
    pub pause_when_running: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DisplayConfig {
    /// Warning threshold (%) for colorized output.
    pub warning_percent: f64,
    /// Danger threshold (%) for colorized output.
    pub danger_percent: f64,
    /// Enable ANSI colors in terminal output.
    pub color: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            log_history: true,
            max_history_entries: 500,
        }
    }
}

impl Default for CleanConfig {
    fn default() -> Self {
        Self {
            default_preset: CleanPreset::Default,
            protect_foreground: true,
            excluded_processes: vec![
                "System".into(),
                "Registry".into(),
                "smss.exe".into(),
                "csrss.exe".into(),
                "wininit.exe".into(),
                "services.exe".into(),
                "lsass.exe".into(),
                "dwm.exe".into(),
                "audiodg.exe".into(),
            ],
            trim_min_mb: 32,
            hard_trim: false,
            passes: 1,
            adaptive_drain_ms: 400,
        }
    }
}

impl CleanConfig {
    /// Keep the processes that the user excluded out of a cleanup. The global WorkingSet region
    /// cannot skip any, so it becomes the per-process trim. The built-in system names alone do
    /// not count: the presets are meant to flush those too.
    pub(crate) fn honor_exclusions(&self, mut regions: Vec<MemoryRegion>) -> Vec<MemoryRegion> {
        let built_in = Self::default().excluded_processes;
        let mut names = self.excluded_processes.iter().map(|name| name.trim());
        if names.any(|n| !n.is_empty() && !is_listed(&built_in, n)) {
            use_smart_working_set(&mut regions);
        }
        regions
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            poll_interval_secs: 2,
            ram_threshold_percent: Some(85.0),
            standby_threshold_mb: None,
            modified_threshold_mb: None,
            interval_secs: None,
            trim_idle_secs: None,
            cooldown_secs: 60,
            hysteresis_percent: 5.0,
            preset: CleanPreset::Default,
            allow_freeze_regions: false,
            auto_escalate: true,
            adaptive_drain_ms: 400,
            pause_when_running: Vec::new(),
        }
    }
}

impl Default for DisplayConfig {
    fn default() -> Self {
        Self {
            warning_percent: 70.0,
            danger_percent: 90.0,
            color: true,
        }
    }
}

/// The lists of process names that the tray app can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessList {
    /// `clean.excluded_processes`
    Excluded,
    /// `daemon.pause_when_running`
    PauseWhenRunning,
}

impl ProcessList {
    pub fn of(self, cfg: &mut AppConfig) -> &mut Vec<String> {
        match self {
            Self::Excluded => &mut cfg.clean.excluded_processes,
            Self::PauseWhenRunning => &mut cfg.daemon.pause_when_running,
        }
    }

    /// Names of its section and its key in the file.
    fn place(self) -> (&'static str, &'static str) {
        match self {
            Self::Excluded => ("clean", "excluded_processes"),
            Self::PauseWhenRunning => ("daemon", "pause_when_running"),
        }
    }
}

/// Where a list is in the text of a config file. If something is there twice, the last one counts.
#[derive(Default)]
struct ListPlace {
    /// Opening bracket of the array.
    array: Option<usize>,
    /// End of the title of its section.
    title: Option<usize>,
}

pub(crate) fn portable_exe_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    if dir.join("ramzero.toml").exists() {
        Some(dir.to_path_buf())
    } else {
        None
    }
}

fn env_data_dir() -> PathBuf {
    let dir = |name| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(appdata) = dir("APPDATA") {
        return appdata.join("ramzero");
    }
    if let Some(profile) = dir("USERPROFILE") {
        return profile.join(".ramzero");
    }
    PathBuf::from(".")
}

fn write_config(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    write_atomic(path, content)?;
    Ok(())
}

/// Replace `path` with `content` via a sibling temp file and rename, so a crash or full disk
/// mid-write leaves the previous file intact. Symlinks are followed, not replaced.
pub(crate) fn write_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    write_atomic_if(path, content, || true)
}

/// Read or write files at `path` with the rights of a normal user, also as administrator. These
/// files are the user's, so any program can put a link in their place that leads somewhere else. A
/// portable RamZero in Program Files needs its rights there.
pub(crate) fn with_user_rights<T, E: From<std::io::Error>>(
    path: &Path,
    job: impl FnOnce() -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    if is_in_program_files(path) {
        job()
    } else {
        as_normal_user(job)
    }
}

/// Tells a running program when its config file has changed.
pub struct ConfigWatch {
    path: PathBuf,
    /// Time of the last change that is in use, and of the one that the last call saw.
    used: Option<SystemTime>,
    seen: Option<SystemTime>,
}

impl ConfigWatch {
    pub fn new(path: &Path) -> Self {
        let mut watch = Self { path: path.to_path_buf(), used: None, seen: None };
        watch.seen = watch.modified();
        watch.used = watch.seen;
        watch
    }

    fn modified(&self) -> Option<SystemTime> {
        fs::metadata(&self.path).and_then(|file| file.modified()).ok()
    }

    /// Whether there is a new content. An editor may delete the file for a moment or write it in
    /// parts, so this waits until two calls in a row see the same change. Then it waits until no
    /// other program holds the file, such as a virus scanner.
    pub fn has_changed(&mut self) -> bool {
        let modified = self.modified();
        let is_settled = modified.is_some() && modified == self.seen;
        self.seen = modified;
        let is_new = is_settled && modified != self.used && fs::File::open(&self.path).is_ok();
        if is_new {
            self.used = modified;
        }
        is_new
    }
}

/// Try a file operation again for a moment while another program locks the file.
pub(crate) fn while_locked<T>(mut operation: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    const ACCESS_DENIED: i32 = 5;
    const SHARING_VIOLATION: i32 = 32;
    for _ in 0..5 {
        match operation() {
            Err(e) if matches!(e.raw_os_error(), Some(ACCESS_DENIED | SHARING_VIOLATION)) => {
                std::thread::sleep(std::time::Duration::from_millis(60));
            }
            done => return done,
        }
    }
    operation()
}

/// [`write_atomic`], but keep the previous file if `is_current` denies the replacement. It is
/// asked last, because writing the new content can take long on a busy disk.
pub(crate) fn write_atomic_if(
    path: &Path,
    content: &[u8],
    is_current: impl FnOnce() -> bool,
) -> std::io::Result<()> {
    static NEXT_ID: AtomicU32 = AtomicU32::new(0);

    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut name = target
        .file_name()
        .ok_or_else(|| std::io::Error::from(ErrorKind::InvalidInput))?
        .to_os_string();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    name.push(format!(".{}.{id}.tmp", std::process::id()));
    let tmp = target.with_file_name(name);

    let result = fs::File::create(&tmp)
        .and_then(|mut file| {
            file.write_all(content)?;
            file.sync_all()
        })
        .and_then(|()| {
            if is_current() {
                fs::rename(&tmp, &target)
            } else {
                Err(ErrorKind::ResourceBusy.into())
            }
        });
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

impl AppConfig {
    /// Resolve config file path.
    /// Checks portable mode (`<exe_dir>/ramzero.toml`) first, then `%APPDATA%\ramzero\config.toml`.
    pub fn resolve_path(override_path: Option<&Path>) -> PathBuf {
        if let Some(p) = override_path {
            return p.to_path_buf();
        }
        if let Some(dir) = portable_exe_dir() {
            return dir.join("ramzero.toml");
        }
        env_data_dir().join("config.toml")
    }

    /// Resolve base data directory (`%APPDATA%\ramzero` or exe dir in portable mode).
    pub fn default_data_dir() -> PathBuf {
        portable_exe_dir().unwrap_or_else(env_data_dir)
    }

    /// The rest of a file that [`Self::load`] refuses, for the tray app, and what is wrong with the
    /// file. Each refused line is left out.
    ///
    /// The file stays refused if a list of programs to leave alone may be lost with that line,
    /// because a cleanup would flush them.
    pub fn load_usable(path: &Path) -> Result<(Self, Vec<String>)> {
        const MAX_REFUSED: usize = 50;
        let text = decode_text(fs::read(path)?)?;
        let mut lines: Vec<&str> = text.trim_start_matches('\u{feff}').lines().collect();
        let mut mistakes = Vec::new();
        loop {
            let mut warnings = Vec::new();
            let mistake = match Self::parse(&lines.join("\n"), &mut warnings) {
                Err(MemError::Parse(mistake)) => mistake,
                parsed => {
                    mistakes.append(&mut warnings);
                    return Ok((parsed?, mistakes));
                }
            };
            let number = mistake.strip_prefix("Line ").and_then(|rest| rest.split(':').next());
            let line = number.and_then(|n| lines.get_mut(n.parse::<usize>().ok()?.checked_sub(1)?));
            match line {
                Some(line) if !may_hide_a_list(line) && mistakes.len() < MAX_REFUSED => *line = "",
                _ => return Err(MemError::Parse(mistake)),
            }
            mistakes.push(mistake);
        }
    }

    /// Returns the config, its path, and what the user should know about that file: parts of it
    /// that have no effect, or that it does not exist although it was asked for.
    pub fn load(override_path: Option<&Path>) -> Result<(Self, PathBuf, Vec<String>)> {
        let path = Self::resolve_path(override_path);
        let mut warnings = Vec::new();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if override_path.is_some() {
                    warnings.push("file not found, using the default settings".to_string());
                }
                return Ok((Self::default(), path, warnings));
            }
            Err(e) => {
                let named = format!("{}: {e}", path.display());
                return Err(std::io::Error::new(e.kind(), named).into());
            }
        };
        let cfg = decode_text(bytes)
            .and_then(|raw| Self::parse(&raw, &mut warnings))
            .map_err(|e| MemError::Parse(format!("{}: {e}", path.display())))?;
        Ok((cfg, path, warnings))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let write = || write_config(path, self.to_toml().as_bytes());
        // Another path was chosen on the command line, and may need administrator rights.
        if path == Self::resolve_path(None) {
            with_user_rights(path, write)
        } else {
            write()
        }
    }

    /// Put the program `name` on a list in the config file, or take it off, and return that list as
    /// the file has it now. The rest of the file stays the same, byte for byte.
    pub fn set_listed(path: &Path, list: ProcessList, name: &str, listed: bool) -> Result<Vec<String>> {
        let bytes = match fs::read(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
            read => read?,
        };
        let mark = bytes.first_chunk().copied().unwrap_or_default();
        let mut text = decode_text(bytes)?;
        let mut place = ListPlace::default();
        let mut cfg = Self::parse_and_find(&text, &mut Vec::new(), list, &mut place)?;
        let mut names = std::mem::take(list.of(&mut cfg));
        drop(cfg);
        if is_listed(&names, name) != listed {
            if listed {
                names.insert(0, name.to_string());
            } else {
                names.retain(|rule| !is_listed(std::slice::from_ref(rule), name));
            }
            edit_list(&mut text, &place, list, &names, name);
            if *list.of(&mut Self::from_toml(&text)?) != names {
                return Err(MemError::Parse("change this list in an editor".into()));
            }
            with_user_rights(path, || write_config(path, &encode_text(text, mark)))?;
        }
        Ok(names)
    }

    pub fn is_portable(path: &Path) -> bool {
        std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| path.parent() == Some(dir)))
            .unwrap_or(false)
    }

    /// Alias for `to_toml()` returning clean, human-readable TOML text.
    #[inline]
    pub fn to_toml_string(&self) -> String {
        self.to_toml()
    }

    /// Serialize configuration to clean, human-readable TOML.
    pub fn to_toml(&self) -> String {
        let array_est: usize = self
            .clean
            .excluded_processes
            .iter()
            .chain(self.daemon.pause_when_running.iter())
            .map(|s| s.len() + 4)
            .sum();
        let mut out = String::with_capacity(768 + array_est);

        out.push_str("[general]\n");
        let _ = writeln!(out, "log_history = {}", self.general.log_history);
        let _ = writeln!(
            out,
            "max_history_entries = {}",
            self.general.max_history_entries
        );
        out.push('\n');

        out.push_str("[clean]\n");
        out.push_str("default_preset = ");
        write_toml_quoted(&mut out, self.clean.default_preset.name());
        out.push('\n');
        let _ = writeln!(
            out,
            "protect_foreground = {}",
            self.clean.protect_foreground
        );
        out.push_str("excluded_processes = ");
        write_toml_str_array(&mut out, &self.clean.excluded_processes);
        out.push('\n');
        let _ = writeln!(out, "trim_min_mb = {}", self.clean.trim_min_mb);
        let _ = writeln!(out, "hard_trim = {}", self.clean.hard_trim);
        let _ = writeln!(out, "passes = {}", self.clean.passes);
        let _ = writeln!(out, "adaptive_drain_ms = {}", self.clean.adaptive_drain_ms);
        out.push('\n');

        out.push_str("[daemon]\n");
        let _ = writeln!(
            out,
            "poll_interval_secs = {}",
            self.daemon.poll_interval_secs
        );
        let defaults = Self::default();
        match self.daemon.ram_threshold_percent.filter(|v| v.is_finite()) {
            Some(v) => {
                out.push_str("ram_threshold_percent = ");
                write_f64(&mut out, v, v);
                out.push('\n');
            }
            None => {
                out.push_str("ram_threshold_percent = \"none\"\n");
            }
        }
        match self.daemon.standby_threshold_mb {
            Some(v) => {
                let _ = writeln!(out, "standby_threshold_mb = {}", v);
            }
            None => {
                out.push_str("# standby_threshold_mb = 4096\n");
            }
        }
        match self.daemon.modified_threshold_mb {
            Some(v) => {
                let _ = writeln!(out, "modified_threshold_mb = {}", v);
            }
            None => {
                out.push_str("# modified_threshold_mb = 1024\n");
            }
        }
        match self.daemon.interval_secs {
            Some(v) => {
                let _ = writeln!(out, "interval_secs = {}", v);
            }
            None => {
                out.push_str("# interval_secs = 1800\n");
            }
        }
        match self.daemon.trim_idle_secs {
            Some(v) => {
                let _ = writeln!(out, "trim_idle_secs = {}", v);
            }
            None => {
                out.push_str("# trim_idle_secs = 600\n");
            }
        }
        let _ = writeln!(out, "cooldown_secs = {}", self.daemon.cooldown_secs);
        out.push_str("hysteresis_percent = ");
        write_f64(
            &mut out,
            self.daemon.hysteresis_percent,
            defaults.daemon.hysteresis_percent,
        );
        out.push('\n');
        out.push_str("preset = ");
        write_toml_quoted(&mut out, self.daemon.preset.name());
        out.push('\n');
        let _ = writeln!(
            out,
            "allow_freeze_regions = {}",
            self.daemon.allow_freeze_regions
        );
        let _ = writeln!(out, "auto_escalate = {}", self.daemon.auto_escalate);
        let _ = writeln!(
            out,
            "adaptive_drain_ms = {}",
            self.daemon.adaptive_drain_ms
        );
        out.push_str("pause_when_running = ");
        write_toml_str_array(&mut out, &self.daemon.pause_when_running);
        out.push_str("\n\n");

        out.push_str("[display]\n");
        out.push_str("warning_percent = ");
        write_f64(
            &mut out,
            self.display.warning_percent,
            defaults.display.warning_percent,
        );
        out.push('\n');
        out.push_str("danger_percent = ");
        write_f64(
            &mut out,
            self.display.danger_percent,
            defaults.display.danger_percent,
        );
        out.push('\n');
        let _ = writeln!(out, "color = {}", self.display.color);

        out
    }

    /// Parse configuration from TOML text with zero external dependencies.
    /// Missing keys inherit defaults; unknown keys are ignored for forward compatibility, but not
    /// one that may be a list of programs to leave alone.
    pub fn from_toml(raw: &str) -> Result<Self> {
        Self::parse(raw, &mut Vec::new())
    }

    /// [`Self::from_toml`] that also lists the ignored keys and sections in `warnings`.
    fn parse(raw: &str, warnings: &mut Vec<String>) -> Result<Self> {
        Self::parse_and_find(raw, warnings, ProcessList::Excluded, &mut ListPlace::default())
    }

    /// [`Self::parse`] that also notes the `place` of a list.
    fn parse_and_find(
        raw: &str,
        warnings: &mut Vec<String>,
        list: ProcessList,
        place: &mut ListPlace,
    ) -> Result<Self> {
        let (list_section, list_key) = list.place();
        let offset = |part: &str| part.as_ptr() as usize - raw.as_ptr() as usize;
        let mut cfg = Self::default();
        let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        let mut lines = text.lines().enumerate();
        let mut section = Section::None;
        let mut section_name = "";
        let mut multi_buf = String::new();

        while let Some((idx, raw_line)) = lines.next() {
            let line_no = idx + 1;
            let stripped = strip_comment(raw_line).trim();
            if stripped.is_empty() {
                continue;
            }

            if stripped.starts_with('[') {
                if !stripped.ends_with(']') {
                    return Err(MemError::Parse(format!(
                        "Line {}: unclosed section header '{}'",
                        line_no, stripped
                    )));
                }
                section_name = stripped[1..stripped.len() - 1].trim();
                section = Section::parse(section_name);
                if section == Section::Unknown {
                    warnings.push(format!("line {line_no}: unknown section [{section_name}]"));
                }
                if section_name.eq_ignore_ascii_case(list_section) {
                    place.title = Some(offset(raw_line) + raw_line.len());
                }
                continue;
            }

            let Some((raw_key, raw_val_first)) = stripped.split_once('=') else {
                return Err(MemError::Parse(format!(
                    "Line {}: expected 'key = value', got '{}'",
                    line_no, stripped
                )));
            };

            let key = raw_key.trim();
            let first_val = raw_val_first.trim();

            // Support multi-line arrays like:
            // excluded_processes = [
            //   "System",
            //   "dwm.exe",
            // ]
            let val: &str = if first_val.starts_with('[') && !array_is_closed(first_val) {
                multi_buf.clear();
                multi_buf.push_str(first_val);
                for (_, cont_raw) in lines.by_ref() {
                    let cont = strip_comment(cont_raw).trim();
                    if !cont.is_empty() {
                        multi_buf.push(' ');
                        multi_buf.push_str(cont);
                    }
                    if array_is_closed(&multi_buf) {
                        break;
                    }
                }
                if !array_is_closed(&multi_buf) {
                    return Err(MemError::Parse(format!(
                        "Line {}: unclosed array for key '{}'",
                        line_no, key
                    )));
                }
                &multi_buf
            } else {
                first_val
            };

            if section_name.eq_ignore_ascii_case(list_section) && key.eq_ignore_ascii_case(list_key) {
                place.array = Some(offset(first_val));
            }
            let known = apply_kv(&mut cfg, section, key, val, line_no)?;
            if !known && may_be_a_list(key, val) {
                return Err(MemError::Parse(format!(
                    "Line {line_no}: '{key}' has no effect here. The lists of programs to leave alone are \
                     'excluded_processes' in [clean] and 'pause_when_running' in [daemon]"
                )));
            }
            match section {
                Section::None => warnings.push(format!("line {line_no}: '{key}' is not in a section")),
                Section::Unknown => {}
                _ if known => {}
                _ => warnings.push(format!("line {line_no}: unknown key '{key}' in [{section_name}]")),
            }
        }

        Ok(cfg)
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum Section {
    None,
    General,
    Clean,
    Daemon,
    Display,
    Unknown,
}

impl Section {
    #[inline]
    fn parse(name: &str) -> Self {
        if name.eq_ignore_ascii_case("general") {
            Self::General
        } else if name.eq_ignore_ascii_case("clean") {
            Self::Clean
        } else if name.eq_ignore_ascii_case("daemon") {
            Self::Daemon
        } else if name.eq_ignore_ascii_case("display") {
            Self::Display
        } else {
            Self::Unknown
        }
    }
}

#[inline]
fn lower_ascii_stack<'a>(s: &str, buf: &'a mut [u8; 32]) -> Option<&'a str> {
    if s.len() > buf.len() || !s.is_ascii() {
        return None;
    }
    for (dst, &src) in buf.iter_mut().zip(s.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    std::str::from_utf8(&buf[..s.len()]).ok()
}

/// Whether a list of programs that RamZero must leave alone can be missing without this line: the
/// list itself, or the title of its section.
fn may_hide_a_list(line: &str) -> bool {
    let line = line.trim_start();
    let (key, val) = line.split_once('=').unwrap_or((line, ""));
    line.starts_with('[') || may_be_a_list(key.trim_end(), val.trim_start())
}

/// Whether this is one of the two lists of programs that RamZero must leave alone, or may have been
/// meant as one. A cleanup would flush these programs if a typing mistake only gave a warning.
fn may_be_a_list(key: &str, val: &str) -> bool {
    let starts = |word: &str| key.get(..word.len()).is_some_and(|k| k.eq_ignore_ascii_case(word));
    let is_known = || {
        [Section::General, Section::Clean, Section::Daemon, Section::Display]
            .into_iter()
            .any(|section| !matches!(apply_kv(&mut AppConfig::default(), section, key, "", 0), Ok(false)))
    };
    // No other key has a list as its value.
    starts("exclud") || starts("pause") || (val.starts_with('[') && !is_known())
}

/// Set the value of one key. Returns whether `section` has such a key.
fn apply_kv(
    cfg: &mut AppConfig,
    section: Section,
    raw_key: &str,
    val: &str,
    line_no: usize,
) -> Result<bool> {
    let mut key_buf = [0u8; 32];
    let Some(key) = lower_ascii_stack(raw_key, &mut key_buf) else {
        return Ok(false);
    };

    match (section, key) {
        (Section::General, "log_history") => {
            cfg.general.log_history = parse_bool(val, key, line_no)?;
        }
        (Section::General, "max_history_entries") => {
            cfg.general.max_history_entries = parse_usize(val, key, line_no)?;
        }

        (Section::Clean, "default_preset") => {
            cfg.clean.default_preset = parse_preset(val, key, line_no)?;
        }
        (Section::Clean, "protect_foreground") => {
            cfg.clean.protect_foreground = parse_bool(val, key, line_no)?;
        }
        (Section::Clean, "excluded_processes") => {
            cfg.clean.excluded_processes = parse_str_array(val, key, line_no)?;
        }
        (Section::Clean, "trim_min_mb") => {
            cfg.clean.trim_min_mb = parse_u64(val, key, line_no)?;
        }
        (Section::Clean, "hard_trim") => {
            cfg.clean.hard_trim = parse_bool(val, key, line_no)?;
        }
        (Section::Clean, "passes") => {
            cfg.clean.passes = parse_u32(val, key, line_no)?.max(1);
        }
        (Section::Clean, "adaptive_drain_ms") => {
            cfg.clean.adaptive_drain_ms = parse_u64(val, key, line_no)?;
        }

        (Section::Daemon, "poll_interval_secs") => {
            cfg.daemon.poll_interval_secs = parse_u64(val, key, line_no)?;
        }
        (Section::Daemon, "ram_threshold_percent") => {
            cfg.daemon.ram_threshold_percent = match parse_opt_f64(val, key, line_no)? {
                // The same range as `--threshold`. 0 turns the trigger off, like "none".
                Some(v) if v != 0.0 => Some(parse_percent(val, key, line_no, 1.0)?),
                off => off,
            };
        }
        (Section::Daemon, "standby_threshold_mb") => {
            cfg.daemon.standby_threshold_mb = parse_opt_u64(val, key, line_no)?;
        }
        (Section::Daemon, "modified_threshold_mb") => {
            cfg.daemon.modified_threshold_mb = parse_opt_u64(val, key, line_no)?;
        }
        (Section::Daemon, "interval_secs") => {
            cfg.daemon.interval_secs = parse_opt_u64(val, key, line_no)?;
        }
        (Section::Daemon, "trim_idle_secs") => {
            cfg.daemon.trim_idle_secs = parse_opt_u64(val, key, line_no)?;
        }
        (Section::Daemon, "cooldown_secs") => {
            cfg.daemon.cooldown_secs = parse_u64(val, key, line_no)?;
        }
        (Section::Daemon, "hysteresis_percent") => {
            cfg.daemon.hysteresis_percent = parse_percent(val, key, line_no, 0.0)?;
        }
        (Section::Daemon, "preset") => {
            cfg.daemon.preset = parse_preset(val, key, line_no)?;
        }
        (Section::Daemon, "allow_freeze_regions") => {
            cfg.daemon.allow_freeze_regions = parse_bool(val, key, line_no)?;
        }
        (Section::Daemon, "auto_escalate") => {
            cfg.daemon.auto_escalate = parse_bool(val, key, line_no)?;
        }
        (Section::Daemon, "adaptive_drain_ms") => {
            cfg.daemon.adaptive_drain_ms = parse_u64(val, key, line_no)?;
        }
        (Section::Daemon, "pause_when_running") => {
            cfg.daemon.pause_when_running = parse_str_array(val, key, line_no)?;
        }

        (Section::Display, "warning_percent") => {
            cfg.display.warning_percent = parse_f64(val, key, line_no)?;
        }
        (Section::Display, "danger_percent") => {
            cfg.display.danger_percent = parse_f64(val, key, line_no)?;
        }
        (Section::Display, "color") => {
            cfg.display.color = parse_bool(val, key, line_no)?;
        }

        // Unknown keys / sections are ignored for forward/backward compatibility.
        _ => return Ok(false),
    }
    Ok(true)
}

/// Text of a config file. Windows PowerShell writes UTF-16 for `ramzero config show > file`, and
/// Notepad can save it too. Both mark it with the first two bytes.
fn decode_text(bytes: Vec<u8>) -> Result<String> {
    let utf16 = |unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes[2..].as_chunks().0.iter().map(|&pair| unit(pair)).collect();
        String::from_utf16(&units).ok()
    };
    let text = match bytes[..] {
        [0xff, 0xfe, ..] => utf16(u16::from_le_bytes),
        [0xfe, 0xff, ..] => utf16(u16::from_be_bytes),
        _ => String::from_utf8(bytes).ok(),
    };
    text.ok_or_else(|| MemError::Parse("not a UTF-8 file, save it with the encoding UTF-8".into()))
}

/// The reverse of [`decode_text`], with the first two bytes of the file as it was.
fn encode_text(text: String, mark: [u8; 2]) -> Vec<u8> {
    let bytes = match mark {
        [0xff, 0xfe] => u16::to_le_bytes,
        [0xfe, 0xff] => u16::to_be_bytes,
        _ => return text.into_bytes(),
    };
    let mut out = mark.to_vec();
    for unit in text.encode_utf16() {
        out.extend_from_slice(&bytes(unit));
    }
    out
}

/// Change a list in the text of a config file to `names`, which has `name` added in front or taken
/// off. Only that name changes, because people write comments between the others.
fn edit_list(text: &mut String, place: &ListPlace, list: ProcessList, names: &[String], name: &str) {
    let mut added = String::new();
    let Some(open) = place.array else {
        let (section, key) = list.place();
        let is_crlf = text.find('\n').is_some_and(|i| text[..i].ends_with('\r'));
        let eol = if is_crlf { "\r\n" } else { "\n" };
        if place.title.is_none() {
            if !text.is_empty() && !text.ends_with('\n') {
                added.push_str(eol);
            }
            for part in [if text.is_empty() { "" } else { eol }, "[", section, "]"] {
                added.push_str(part);
            }
        }
        for part in [eol, key, " = "] {
            added.push_str(part);
        }
        write_toml_str_array(&mut added, names);
        if place.title.is_none() {
            added.push_str(eol);
        }
        text.insert_str(place.title.unwrap_or(text.len()), &added);
        return;
    };
    if is_listed(names, name) {
        // On a line of its own if the first one has that, and indented like it.
        let rest = &text[open + 1..];
        let gap = &rest[..rest.len() - rest.trim_start().len()];
        let is_first = names.len() == 1;
        added.push_str(if is_first { "" } else { gap });
        write_toml_quoted(&mut added, name);
        added.push_str(match gap {
            _ if is_first => "",
            "" => ", ",
            _ => ",",
        });
        text.insert_str(open + 1, &added);
        return;
    }
    while let Some(elements) = array_elements(text, open) {
        let listed = |e: &Element| {
            parse_string(&text[e.text.clone()], "", 0).is_ok_and(|rule| is_listed(&[rule], name))
        };
        let Some(index) = elements.iter().position(listed) else {
            break;
        };
        remove_element(text, &elements, index);
    }
}

/// One element of an array in the text of a config file, and the comma behind it.
struct Element {
    text: Range<usize>,
    comma: Option<usize>,
}

/// The elements of the array that opens at `open`.
fn array_elements(text: &str, open: usize) -> Option<Vec<Element>> {
    let bytes = text.as_bytes();
    let mut elements = Vec::new();
    let mut current: Option<Range<usize>> = None;
    let mut depth = 0u32;
    let mut next = open;
    while next < bytes.len() {
        let at = next;
        next += 1;
        match bytes[at] {
            b'#' => {
                while next < bytes.len() && bytes[next] != b'\n' {
                    next += 1;
                }
                continue;
            }
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            b',' | b']' if depth == 1 => {
                let comma = (bytes[at] == b',').then_some(at);
                if let Some(text) = current.take() {
                    elements.push(Element { text, comma });
                }
                if comma.is_none() {
                    return Some(elements);
                }
                continue;
            }
            b'[' => {
                depth += 1;
                if depth == 1 {
                    continue;
                }
            }
            b']' => depth -= 1,
            quote @ (b'"' | b'\'') => {
                while next < bytes.len() && bytes[next] != quote {
                    next += if quote == b'"' && bytes[next] == b'\\' { 2 } else { 1 };
                }
                next += 1;
            }
            _ => {}
        }
        current = Some(current.map_or(at, |element| element.start)..next);
    }
    None
}

/// Take one element out of an array, with the comma behind it or else the one in front of it, and
/// with its line if nothing else is on it.
fn remove_element(text: &mut String, elements: &[Element], index: usize) {
    let is_blank = |b: &&u8| matches!(b, b' ' | b'\t');
    let Element { text: Range { mut start, mut end }, comma } = elements[index];
    if let Some(comma) = comma {
        text.drain(comma..comma + 1);
        end += text.as_bytes()[end..].iter().take_while(is_blank).count();
    } else {
        start -= text.as_bytes()[..start].iter().rev().take_while(is_blank).count();
    }
    text.drain(start..end);
    let is_break = |&b: &u8| b == b'\n';
    let line = text.as_bytes()[..start].iter().rposition(is_break).map_or(0, |i| i + 1);
    let next_line = text.as_bytes()[start..].iter().position(is_break).map_or(text.len(), |i| start + i + 1);
    if text[line..next_line].trim().is_empty() {
        text.drain(line..next_line);
    }
    if let (None, Some(comma)) = (comma, index.checked_sub(1).and_then(|i| elements[i].comma)) {
        text.drain(comma..comma + 1);
    }
}

fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    if !bytes.contains(&b'#') {
        return line;
    }
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..i],
                _ => {}
            }
        }
        i += 1;
    }
    line
}

fn array_is_closed(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut depth: i32 = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        return true;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    false
}

#[inline]
fn strip_underscores(s: &str) -> Cow<'_, str> {
    if s.as_bytes().contains(&b'_') {
        Cow::Owned(s.replace('_', ""))
    } else {
        Cow::Borrowed(s)
    }
}

fn parse_bool(val: &str, key: &str, line_no: usize) -> Result<bool> {
    match val.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(MemError::Parse(format!(
            "Line {}: invalid boolean '{}' for '{}'",
            line_no, other, key
        ))),
    }
}

fn parse_u64(val: &str, key: &str, line_no: usize) -> Result<u64> {
    let clean = strip_underscores(val.trim());
    clean.parse::<u64>().map_err(|_| {
        MemError::Parse(format!(
            "Line {}: invalid integer '{}' for '{}'",
            line_no, val, key
        ))
    })
}

fn parse_u32(val: &str, key: &str, line_no: usize) -> Result<u32> {
    let clean = strip_underscores(val.trim());
    clean.parse::<u32>().map_err(|_| {
        MemError::Parse(format!(
            "Line {}: invalid integer '{}' for '{}'",
            line_no, val, key
        ))
    })
}

fn parse_usize(val: &str, key: &str, line_no: usize) -> Result<usize> {
    let clean = strip_underscores(val.trim());
    clean.parse::<usize>().map_err(|_| {
        MemError::Parse(format!(
            "Line {}: invalid integer '{}' for '{}'",
            line_no, val, key
        ))
    })
}

fn parse_f64(val: &str, key: &str, line_no: usize) -> Result<f64> {
    let clean = strip_underscores(val.trim());
    let parsed = clean.parse::<f64>().map_err(|_| {
        MemError::Parse(format!(
            "Line {}: invalid float '{}' for '{}'",
            line_no, val, key
        ))
    })?;
    if !parsed.is_finite() {
        return Err(MemError::Parse(format!(
            "Line {}: non-finite float '{}' for '{}'",
            line_no, val, key
        )));
    }
    Ok(parsed)
}

/// Parse a percentage from `min` to 100, for settings that do harm outside that range.
fn parse_percent(val: &str, key: &str, line_no: usize, min: f64) -> Result<f64> {
    let parsed = parse_f64(val, key, line_no)?;
    if !(min..=100.0).contains(&parsed) {
        return Err(MemError::Parse(format!(
            "Line {line_no}: '{key}' must be between {min} and 100, not {val}"
        )));
    }
    Ok(parsed)
}

fn is_none_sentinel(val: &str) -> bool {
    let trimmed = val.trim();
    let unquoted = if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    let u = unquoted.trim();
    u.is_empty()
        || u.eq_ignore_ascii_case("none")
        || u.eq_ignore_ascii_case("off")
        || u.eq_ignore_ascii_case("null")
        || u.eq_ignore_ascii_case("disabled")
}

fn parse_opt_f64(val: &str, key: &str, line_no: usize) -> Result<Option<f64>> {
    if is_none_sentinel(val) {
        Ok(None)
    } else {
        parse_f64(val, key, line_no).map(Some)
    }
}

fn parse_opt_u64(val: &str, key: &str, line_no: usize) -> Result<Option<u64>> {
    if is_none_sentinel(val) {
        Ok(None)
    } else {
        parse_u64(val, key, line_no).map(Some)
    }
}

fn parse_preset(val: &str, key: &str, line_no: usize) -> Result<CleanPreset> {
    let s = parse_string_cow(val, key, line_no)?;
    CleanPreset::from_name(&s).ok_or_else(|| {
        MemError::Parse(format!(
            "Line {}: unknown preset '{}' for '{}' (expected safe, default, gaming, full, max, or ultra)",
            line_no, s, key
        ))
    })
}

fn parse_string_cow<'a>(val: &'a str, key: &str, line_no: usize) -> Result<Cow<'a, str>> {
    let t = val.trim();
    let Some(quote) = t.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        return Ok(Cow::Borrowed(t));
    };
    let body = &t[1..];
    let bytes = body.as_bytes();
    let mut end = 0usize;
    while end < bytes.len() && bytes[end] != quote as u8 {
        // Only basic strings have escapes; literal strings keep backslashes verbatim.
        end += if quote == '"' && bytes[end] == b'\\' { 2 } else { 1 };
    }
    if end >= bytes.len() {
        return Err(MemError::Parse(format!(
            "Line {line_no}: unclosed string {t} for '{key}'"
        )));
    }
    if end + 1 != bytes.len() {
        return Err(MemError::Parse(format!(
            "Line {line_no}: unexpected text after closing quote in {t} for '{key}'"
        )));
    }
    let inner = &body[..end];
    if quote == '"' && inner.contains('\\') {
        unescape_toml_string(inner, key, line_no).map(Cow::Owned)
    } else {
        Ok(Cow::Borrowed(inner))
    }
}

#[inline]
fn parse_string(val: &str, key: &str, line_no: usize) -> Result<String> {
    parse_string_cow(val, key, line_no).map(Cow::into_owned)
}

fn unescape_toml_string(inner: &str, key: &str, line_no: usize) -> Result<String> {
    let bytes = inner.as_bytes();
    let Some(first) = bytes.iter().position(|&b| b == b'\\') else {
        return Ok(inner.to_owned());
    };
    let mut out = String::with_capacity(inner.len());
    out.push_str(&inner[..first]);
    let mut last = first;
    let mut i = first;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i > last {
                out.push_str(&inner[last..i]);
            }
            if i + 1 >= bytes.len() {
                return Err(MemError::Parse(format!(
                    "Line {}: trailing backslash in '{}'",
                    line_no, key
                )));
            }
            match bytes[i + 1] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'b' => out.push('\u{8}'),
                b'f' => out.push('\u{c}'),
                kind @ (b'u' | b'U') => {
                    let end = i + 2 + if kind == b'u' { 4 } else { 8 };
                    let ch = inner
                        .get(i + 2..end)
                        .filter(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
                        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                        .and_then(char::from_u32)
                        .ok_or_else(|| {
                            MemError::Parse(format!(
                                "Line {}: invalid unicode escape in '{}'",
                                line_no, key
                            ))
                        })?;
                    out.push(ch);
                    i = end;
                    last = i;
                    continue;
                }
                _ => {
                    let other = inner[i + 1..].chars().next().unwrap_or('?');
                    return Err(MemError::Parse(format!(
                        "Line {}: unsupported escape '\\{}' in '{}'",
                        line_no, other, key
                    )));
                }
            }
            i += 2;
            last = i;
        } else {
            i += 1;
        }
    }
    if last < bytes.len() {
        out.push_str(&inner[last..]);
    }
    Ok(out)
}

fn parse_str_array(val: &str, key: &str, line_no: usize) -> Result<Vec<String>> {
    let t = val.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return Err(MemError::Parse(format!(
            "Line {}: expected array [...] for '{}'",
            line_no, key
        )));
    }
    let inner = t[1..t.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let bytes = inner.as_bytes();
    let est_items = bytes.iter().filter(|&&b| b == b',').count() + 1;
    let mut items = Vec::with_capacity(est_items);
    let mut start = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b',' => {
                    let elem = inner[start..i].trim();
                    if !elem.is_empty() {
                        items.push(parse_string(elem, key, line_no)?);
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }

    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(parse_string(tail, key, line_no)?);
    }

    Ok(items)
}

#[inline]
const fn is_toml_special(b: u8) -> bool {
    matches!(b, b'"' | b'\\' | 0x00..=0x1f | 0x7f)
}

fn write_toml_quoted(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    match bytes.iter().position(|&b| is_toml_special(b)) {
        None => out.push_str(s),
        Some(first) => {
            out.push_str(&s[..first]);
            let mut last = first;
            let mut i = first;
            while i < bytes.len() {
                let b = bytes[i];
                if is_toml_special(b) {
                    if i > last {
                        out.push_str(&s[last..i]);
                    }
                    match b {
                        b'"' => out.push_str("\\\""),
                        b'\\' => out.push_str("\\\\"),
                        b'\n' => out.push_str("\\n"),
                        b'\r' => out.push_str("\\r"),
                        b'\t' => out.push_str("\\t"),
                        _ => {
                            let _ = write!(out, "\\u{b:04x}");
                        }
                    }
                    last = i + 1;
                }
                i += 1;
            }
            if last < bytes.len() {
                out.push_str(&s[last..]);
            }
        }
    }
    out.push('"');
}

fn write_toml_str_array(out: &mut String, items: &[String]) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        write_toml_quoted(out, item);
    }
    out.push(']');
}

/// Write a float, substituting `fallback` for NaN/infinity, which the parser rejects
/// (one such value would make the whole saved file unloadable).
#[inline]
fn write_f64(out: &mut String, v: f64, fallback: f64) {
    let v = if v.is_finite() { v } else { fallback };
    if v.fract() == 0.0 {
        let _ = write!(out, "{:.1}", v);
    } else {
        let _ = write!(out, "{}", v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_toml_roundtrip_default() {
        let original = AppConfig::default();
        let serialized = original.to_toml();
        let parsed = AppConfig::from_toml(&serialized).expect("default config should parse");
        assert_eq!(parsed, original);
    }

    #[test]
    fn test_config_toml_roundtrip_custom() {
        let original = AppConfig {
            general: GeneralConfig {
                log_history: false,
                max_history_entries: 1234,
            },
            clean: CleanConfig {
                default_preset: CleanPreset::Max,
                protect_foreground: false,
                excluded_processes: vec![
                    "System".into(),
                    "obs64.exe".into(),
                    "path\\with \"quotes\".exe".into(),
                ],
                trim_min_mb: 64,
                hard_trim: true,
                passes: 2,
                adaptive_drain_ms: 850,
            },
            daemon: DaemonConfig {
                poll_interval_secs: 5,
                ram_threshold_percent: None,
                standby_threshold_mb: Some(4096),
                modified_threshold_mb: Some(1536),
                interval_secs: Some(900),
                trim_idle_secs: Some(600),
                cooldown_secs: 120,
                hysteresis_percent: 7.5,
                preset: CleanPreset::Ultra,
                allow_freeze_regions: true,
                auto_escalate: false,
                adaptive_drain_ms: 1200,
                pause_when_running: vec!["valorant.exe".into(), "cs2.exe".into()],
            },
            display: DisplayConfig {
                warning_percent: 65.5,
                danger_percent: 92.0,
                color: false,
            },
        };

        let serialized = original.to_toml_string();
        assert_eq!(serialized, original.to_toml());
        let parsed = AppConfig::from_toml(&serialized).expect("custom config should parse");
        assert_eq!(parsed, original);
    }

    #[test]
    fn test_config_toml_multiline_array_and_comments() {
        let sample = r#"
# RamZero config test
[clean]
default_preset = "ultra" # inline comment
excluded_processes = [
    "System", # keep kernel
    "dwm.exe",
    'audiodg.exe',
]
passes = 3
hard_trim = true
adaptive_drain_ms = 1200

[daemon]
ram_threshold_percent = 80.5
standby_threshold_mb = 2048
modified_threshold_mb = 1024
preset = "ultra"
auto_escalate = false
adaptive_drain_ms = 900
"#;
        let parsed = AppConfig::from_toml(sample).expect("multiline array config should parse");
        assert_eq!(parsed.clean.default_preset, CleanPreset::Ultra);
        assert_eq!(
            parsed.clean.excluded_processes,
            vec!["System", "dwm.exe", "audiodg.exe"]
        );
        assert_eq!(parsed.clean.passes, 3);
        assert!(parsed.clean.hard_trim);
        assert_eq!(parsed.clean.adaptive_drain_ms, 1200);
        assert_eq!(parsed.daemon.ram_threshold_percent, Some(80.5));
        assert_eq!(parsed.daemon.standby_threshold_mb, Some(2048));
        assert_eq!(parsed.daemon.modified_threshold_mb, Some(1024));
        assert_eq!(parsed.daemon.preset, CleanPreset::Ultra);
        assert!(!parsed.daemon.auto_escalate);
        assert_eq!(parsed.daemon.adaptive_drain_ms, 900);
        assert_eq!(parsed.daemon.interval_secs, None);
    }

    #[test]
    fn test_config_defaults_and_modified_none_sentinel() {
        let def = AppConfig::default();
        assert_eq!(def.clean.adaptive_drain_ms, 400);
        assert_eq!(def.daemon.modified_threshold_mb, None);
        assert!(def.daemon.auto_escalate);
        assert_eq!(def.daemon.adaptive_drain_ms, 400);

        let sample = r#"
[daemon]
modified_threshold_mb = "none"
"#;
        let parsed = AppConfig::from_toml(sample).expect("none sentinel should parse");
        assert_eq!(parsed.daemon.modified_threshold_mb, None);
    }

    #[test]
    fn entries_without_effect_are_reported() {
        let sample = "passes = 2\n[clean]\nprotect_foregound = true\npasses = 3\n[cleen]\n\
                      hard_trim = true\n[Daemon]\ntrim_min_mb = 9\nPoll_Interval_Secs = 7\nm\u{fc}ll = 1\n";
        let mut warnings = Vec::new();
        let cfg = AppConfig::parse(sample, &mut warnings).unwrap();
        assert_eq!((cfg.clean.passes, cfg.daemon.poll_interval_secs), (3, 7));
        assert_eq!(
            warnings,
            [
                "line 1: 'passes' is not in a section",
                "line 3: unknown key 'protect_foregound' in [clean]",
                "line 5: unknown section [cleen]",
                "line 8: unknown key 'trim_min_mb' in [Daemon]",
                "line 10: unknown key 'm\u{fc}ll' in [Daemon]",
            ]
        );

        warnings.clear();
        AppConfig::parse(&AppConfig::default().to_toml(), &mut warnings).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn the_tray_app_uses_the_rest_of_a_refused_file() {
        let path = std::env::temp_dir().join(format!("ramzero-usable-{}.toml", std::process::id()));
        let usable = |raw: &str| {
            fs::write(&path, raw).unwrap();
            AppConfig::load_usable(&path)
        };
        let raw = "[daemon]\nram_threshold_percent = 850\n[clean]\npasses two\ntypo = 1\n\
                   hard_trim = [maybe\nexcluded_processes = [\n  \"game.exe\",\n]\ntrim_min_mb = 9\n";
        assert!(AppConfig::from_toml(raw).is_err());
        let (cfg, mistakes) = usable(raw).unwrap();
        assert_eq!(cfg.clean.excluded_processes, ["game.exe"]);
        assert_eq!((cfg.daemon.ram_threshold_percent, cfg.clean.trim_min_mb), (Some(85.0), 9));
        assert_eq!(
            mistakes,
            [
                "Line 2: 'ram_threshold_percent' must be between 1 and 100, not 850",
                "Line 4: expected 'key = value', got 'passes two'",
                "Line 6: unclosed array for key 'hard_trim'",
                "line 5: unknown key 'typo' in [clean]",
            ]
        );

        // Not without the programs that must be left alone, and not a file of another kind.
        for raw in [
            "[clean]\n Excluded_Processes = \"game.exe\"\n",
            "[clean]\nexcluded_processes [\"game.exe\"]\n",
            "[clean]\nexcluded_processes = [\"game.exe\"\npasses = 2\n",
            "\u{feff}[clean\nexcluded_processes = [\"game.exe\"]\n",
            "[daemon]\npause_when_running = game.exe\n",
            &"some other text\n".repeat(60),
        ] {
            assert!(usable(raw).is_err(), "{raw}");
        }
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_list_that_would_be_ignored_is_refused() {
        let path = std::env::temp_dir().join(format!("ramzero-lost-{}.toml", std::process::id()));
        for raw in [
            "excluded_processes = [\"game.exe\"]\n[clean]\npasses = 2\n",
            "[cleen]\nexcluded_processes = [\"game.exe\"]\n",
            "[daemon]\nexcluded_processes = [\"game.exe\"]\n",
            "[clean]\nPause_when_running = [\"game.exe\"]\n",
            "[clean]\nexcluded_process = \"game.exe\"\n",
            "[clean]\nexlcuded_processes = [\n\"game.exe\"\n]\n",
            "[daemon]\npausewhenrunning = [\"game.exe\"]\n",
        ] {
            let error = AppConfig::from_toml(raw).unwrap_err().to_string();
            assert!(error.contains("has no effect here"), "{raw}: {error}");
            fs::write(&path, raw).unwrap();
            assert!(AppConfig::load_usable(&path).is_err(), "{raw}");
        }
        fs::remove_file(&path).unwrap();
        // Other keys at the wrong place are only ignored.
        for raw in ["[cleen]\npasses = 2\n", "[daemon]\nhard_trim = [maybe]\n", "[clean]\ntypo = 1\n"] {
            assert_eq!(AppConfig::from_toml(raw).unwrap(), AppConfig::default());
        }
    }

    #[test]
    fn a_changed_config_is_noticed_once_it_is_complete() {
        use std::os::windows::fs::OpenOptionsExt;
        let path = std::env::temp_dir().join(format!("ramzero-watch-{}.toml", std::process::id()));
        let write = |second| {
            let file = fs::File::create(&path).unwrap();
            file.set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(second)).unwrap();
        };
        write(1000);
        let mut watch = ConfigWatch::new(&path);
        assert!(!watch.has_changed());
        // The editor writes it in two parts.
        write(2000);
        assert!(!watch.has_changed());
        write(3000);
        assert_eq!([(); 3].map(|()| watch.has_changed()), [false, true, false]);
        // Another program holds the new file.
        write(3500);
        let held = while_locked(|| fs::OpenOptions::new().read(true).share_mode(0).open(&path)).unwrap();
        assert_eq!([(); 3].map(|()| watch.has_changed()), [false, false, false]);
        drop(held);
        assert_eq!([(); 2].map(|()| watch.has_changed()), [true, false]);
        // Without the file, the old content stays in use.
        fs::remove_file(&path).unwrap();
        assert_eq!([(); 2].map(|()| watch.has_changed()), [false, false]);
        write(4000);
        assert_eq!([(); 3].map(|()| watch.has_changed()), [false, true, false]);
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn percentages_that_the_daemon_cannot_use_are_refused() {
        let load = |key: &str, value: &str| AppConfig::from_toml(&format!("[daemon]\n{key} = {value}\n"));
        for (key, min, refused, accepted) in [
            ("ram_threshold_percent", 1, ["0.85", "850", "-5", "100.1"], ["1", "85.5", "100", "0"]),
            ("hysteresis_percent", 0, ["-5", "500", "-0.1", "100.1"], ["0", "0.5", "5", "100"]),
        ] {
            for value in refused {
                let expected = format!("Line 2: '{key}' must be between {min} and 100, not {value}");
                let error = load(key, value).unwrap_err().to_string();
                assert!(error.ends_with(&expected), "{error}");
            }
            for value in accepted {
                // What `config show` prints for such a file loads again.
                let cfg = load(key, value).unwrap();
                assert_eq!(AppConfig::from_toml(&cfg.to_toml()).unwrap(), cfg);
            }
        }
        assert_eq!(load("ram_threshold_percent", "0").unwrap().daemon.ram_threshold_percent, Some(0.0));
        assert_eq!(load("ram_threshold_percent", "\"none\"").unwrap().daemon.ram_threshold_percent, None);
        // The color limits only pick a color, so any number is fine.
        let colors = "[display]\nwarning_percent = 101\ndanger_percent = 0.9\n";
        assert_eq!(AppConfig::from_toml(colors).unwrap().display.warning_percent, 101.0);
    }

    #[test]
    fn load_reads_utf16_and_names_the_file_in_every_problem() {
        let name = format!("ramzero_cfg_load_{}.toml", std::process::id());
        let path = std::env::temp_dir().join(&name);
        let text = "\u{feff}[clean]\r\npasses = 4\r\n";
        let utf16 = |bytes: fn(u16) -> [u8; 2]| -> Vec<u8> {
            text.encode_utf16().flat_map(bytes).collect()
        };
        for bytes in [text.into(), utf16(u16::to_le_bytes), utf16(u16::to_be_bytes)] {
            fs::write(&path, bytes).unwrap();
            let (cfg, _, warnings) = AppConfig::load(Some(&path)).unwrap();
            assert_eq!((cfg.clean.passes, warnings.len()), (4, 0));
        }

        fs::write(&path, b"[clean] # f\xfcr\n").unwrap();
        let error = AppConfig::load(Some(&path)).unwrap_err().to_string();
        assert!(error.contains(&name) && error.contains("UTF-8"), "{error}");
        fs::remove_file(&path).unwrap();
        assert_eq!(AppConfig::load(Some(&path)).unwrap().2.len(), 1);

        // A directory cannot be read as a file.
        let dir = path.parent().unwrap();
        let error = AppConfig::load(Some(dir)).unwrap_err().to_string();
        assert!(error.contains(&*dir.to_string_lossy()), "{error}");
    }

    #[test]
    fn only_added_exclusions_replace_the_global_working_set_flush() {
        let flushes = |names: &[&str]| {
            let mut cfg = CleanConfig::default();
            cfg.excluded_processes.extend(names.iter().map(|n| n.to_string()));
            let regions = cfg.honor_exclusions(CleanPreset::Default.regions());
            let has = |r| regions.contains(&r);
            (has(MemoryRegion::WorkingSet), has(MemoryRegion::SmartWorkingSet))
        };
        assert_eq!(flushes(&[]), (true, false));
        assert_eq!(flushes(&["", " ", " DWM.EXE ", "lsass"]), (true, false));
        assert_eq!(flushes(&["game.exe"]), (false, true));
    }

    #[test]
    fn hash_and_brackets_inside_strings_are_not_syntax() {
        let sample = "[clean]\r\nexcluded_processes = [\"a#1.exe\", 'b]#2.exe', \"q\\\"#,x\"] # real\r\n\
                      passes = 2 # two\r\n[daemon]\r\npause_when_running = [ ]\r\n";
        let cfg = AppConfig::from_toml(sample).unwrap();
        assert_eq!(cfg.clean.excluded_processes, ["a#1.exe", "b]#2.exe", "q\"#,x"]);
        assert_eq!(cfg.clean.passes, 2);
        assert!(cfg.daemon.pause_when_running.is_empty());
    }

    #[test]
    fn text_after_a_closing_quote_is_an_error() {
        for bad in [
            r#"["a" "b"]"#,
            r#"["a"b"]"#,
            r#"['a' 'b']"#,
            r#"["a\"]"#,
            r#"["""a"""]"#,
            r#"["]"#,
        ] {
            let toml = format!("[clean]\nexcluded_processes = {bad}\n");
            assert!(AppConfig::from_toml(&toml).is_err(), "{bad}");
        }
    }

    #[test]
    fn control_and_unicode_escapes_roundtrip() {
        let mut cfg = AppConfig::default();
        cfg.clean.excluded_processes = vec!["\u{0}\u{8}\u{b}\u{c}\u{1b}\u{7f}é🦀.exe".into()];
        let toml = cfg.to_toml();
        assert!(toml.chars().all(|c| c == '\n' || !c.is_control()));
        assert_eq!(AppConfig::from_toml(&toml).unwrap(), cfg);

        let parsed =
            AppConfig::from_toml("[clean]\nexcluded_processes = [\"\\u00e9\\U0001F980\\b\"]").unwrap();
        assert_eq!(parsed.clean.excluded_processes, ["é🦀\u{8}"]);
        for bad in ["\\u12", "\\uD800", "\\U00110000", "\\u+123", "\\u12é"] {
            let toml = format!("[clean]\nexcluded_processes = [\"{bad}\"]");
            assert!(AppConfig::from_toml(&toml).is_err(), "{bad}");
        }
    }

    #[test]
    fn non_finite_floats_still_produce_a_loadable_file() {
        let mut cfg = AppConfig::default();
        cfg.daemon.ram_threshold_percent = Some(f64::NAN);
        cfg.daemon.hysteresis_percent = f64::INFINITY;
        cfg.display.warning_percent = f64::NAN;
        cfg.display.danger_percent = f64::NEG_INFINITY;
        let parsed = AppConfig::from_toml(&cfg.to_toml()).unwrap();
        assert_eq!(parsed.daemon.ram_threshold_percent, None);
        assert_eq!(parsed.daemon.hysteresis_percent, 5.0);
        assert_eq!(parsed.display, DisplayConfig::default());
    }

    /// `text` with the program `name` put on a list or taken off.
    fn edited(text: &str, list: ProcessList, name: &str, listed: bool) -> String {
        let mut text = text.to_string();
        let mut place = ListPlace::default();
        let mut cfg = AppConfig::parse_and_find(&text, &mut Vec::new(), list, &mut place).unwrap();
        let names = list.of(&mut cfg);
        names.retain(|rule| !is_listed(std::slice::from_ref(rule), name));
        if listed {
            names.insert(0, name.to_string());
        }
        edit_list(&mut text, &place, list, names, name);
        assert_eq!(AppConfig::from_toml(&text).unwrap(), cfg, "{text}");
        text
    }

    #[test]
    fn a_list_edit_keeps_the_rest_of_the_file() {
        use ProcessList::{Excluded, PauseWhenRunning};
        // Each pair is a file without and with "game.exe". Both directions are checked.
        for (without, with) in [
            (
                "# mine\r\n[Clean] # c\r\nExcluded_Processes = [\"a#1\", 'b]'] # why\r\nnew_key = 1\r\n",
                "# mine\r\n[Clean] # c\r\nExcluded_Processes = [\"game.exe\", \"a#1\", 'b]'] # why\r\nnew_key = 1\r\n",
            ),
            (
                "[clean]\nexcluded_processes = [\n\t\"a\", # keep, a ]\n\t\"b\" # and b\n]\n[daemon]",
                "[clean]\nexcluded_processes = [\n\t\"game.exe\",\n\t\"a\", # keep, a ]\n\t\"b\" # and b\n]\n[daemon]",
            ),
            (
                "[clean]\r\nexcluded_processes = [\r\n  # first\r\n  a,\r\n]\r\n",
                "[clean]\r\nexcluded_processes = [\r\n  \"game.exe\",\r\n  # first\r\n  a,\r\n]\r\n",
            ),
            ("[clean]\nexcluded_processes = []", "[clean]\nexcluded_processes = [\"game.exe\"]"),
            ("[clean]\nexcluded_processes=[ a ,b, ]", "[clean]\nexcluded_processes=[ \"game.exe\", a ,b, ]"),
            // The last one of a key counts.
            (
                "[clean]\nexcluded_processes = [\"x\"]\nexcluded_processes = [\"y\"]\n",
                "[clean]\nexcluded_processes = [\"x\"]\nexcluded_processes = [\"game.exe\", \"y\"]\n",
            ),
        ] {
            assert_eq!(edited(without, Excluded, "game.exe", true), with);
            assert_eq!(edited(with, Excluded, "GAME.EXE", false), without);
        }
        // Every spelling of the program goes, and the comments stay.
        let text = "[clean]\nexcluded_processes = ['Game', \"b\",\n  \"game.exe\", # mine\n  \" GAME\"]\n";
        let expected = "[clean]\nexcluded_processes = [\"b\"\n  # mine\n]\n";
        assert_eq!(edited(text, Excluded, "game.exe", false), expected);

        // Without the key, the names that are used by default are written too.
        let mut names = CleanConfig::default().excluded_processes;
        names.insert(0, "game.exe".to_string());
        let mut line = "excluded_processes = ".to_string();
        write_toml_str_array(&mut line, &names);
        for (text, expected) in [
            ("", format!("[clean]\n{line}\n")),
            ("[clean] # c", format!("[clean] # c\n{line}")),
            ("[clean]\r\npasses = 2\r\n", format!("[clean]\r\n{line}\r\npasses = 2\r\n")),
            ("[daemon]\r\npreset = 'max'", format!("[daemon]\r\npreset = 'max'\r\n\r\n[clean]\r\n{line}\r\n")),
            ("# excluded_processes = []\n", format!("# excluded_processes = []\n\n[clean]\n{line}\n")),
        ] {
            assert_eq!(edited(text, Excluded, "game.exe", true), expected);
        }
        let paused = "[daemon]\npause_when_running = [\"q\\\"#.exe\"]\npreset = \"max\"\n";
        assert_eq!(edited("[daemon]\npreset = \"max\"\n", PauseWhenRunning, "q\"#.exe", true), paused);
    }

    #[test]
    fn set_listed_keeps_the_encoding_and_reports_what_it_could_not_do() {
        let dir = std::env::temp_dir().join(format!("ramzero_cfg_list_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("config.toml");
        let set = |listed| AppConfig::set_listed(&path, ProcessList::PauseWhenRunning, "Spiel \u{fc}.exe", listed);

        // No file yet, and nothing to take off: nothing is written.
        assert!(set(false).unwrap().is_empty() && !path.exists());
        assert_eq!(set(true).unwrap(), ["Spiel \u{fc}.exe"]);
        assert_eq!(fs::read_to_string(&path).unwrap(), "[daemon]\npause_when_running = [\"Spiel \u{fc}.exe\"]\n");

        let text = "\u{feff}[daemon]\r\npause_when_running = [\"obs64\"] # \u{1f3ae}\r\n";
        let utf16 = |unit: fn(u16) -> [u8; 2]| -> Vec<u8> { text.encode_utf16().flat_map(unit).collect() };
        for bytes in [text.into(), utf16(u16::to_le_bytes), utf16(u16::to_be_bytes)] {
            fs::write(&path, &bytes).unwrap();
            assert_eq!(set(true).unwrap(), ["Spiel \u{fc}.exe", "obs64"]);
            assert_ne!(fs::read(&path).unwrap(), bytes);
            assert_eq!(set(false).unwrap(), ["obs64"]);
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }

        // A mistake in the file, or a list that would be broken after the change: it stays as it is.
        for (listed, value) in [(true, "5"), (false, "[\"\n# \", \"\nSpiel \u{fc}.exe\"]")] {
            let text = format!("[daemon]\npause_when_running = {value}\n");
            fs::write(&path, &text).unwrap();
            assert!(set(listed).is_err(), "{value}");
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_replaces_atomically_and_leaves_no_temp_files() {
        let dir = std::env::temp_dir().join(format!("ramzero_cfg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("config.toml");
        let mut cfg = AppConfig::default();
        cfg.save(&path).unwrap();
        cfg.clean.passes = 4;
        cfg.save(&path).unwrap();
        assert_eq!(AppConfig::load(Some(&path)).unwrap().0, cfg);
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);

        // A failed replacement (target is a directory) cleans up after itself.
        let blocked = dir.join("blocked");
        fs::create_dir_all(&blocked).unwrap();
        assert!(cfg.save(&blocked).is_err());
        assert!(blocked.is_dir());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }
}
