//! GUI preferences (`gui.ini` beside the RamZero data files) and the auto-clean decision logic.
//! Kept separate from the TOML config so the GUI never rewrites a hand-edited file.

use crate::config::{while_locked, with_user_rights, write_atomic, AppConfig};
use crate::engine::{use_smart_working_set, CleanPreset, CleanRequest, MemoryRegion};
use crate::winapi::processes::{find_running_matching_with, ProcessScanner};
use std::fmt::Write as _;
use std::io::{self, ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_GUARD_MB: u32 = 1_048_576;

#[derive(Debug, Clone, PartialEq)]
pub struct Prefs {
    pub dark: bool,
    pub on_top: bool,
    pub show_health: bool,
    pub confirm: bool,
    /// Checked "Clean areas".
    pub regions: Vec<MemoryRegion>,
    /// Preset the checked areas came from; `None` once the user customises them.
    pub preset: Option<CleanPreset>,
    /// Auto-clean at this physical RAM %, 0 = disabled.
    pub above: u32,
    /// Auto-clean every N minutes, 0 = disabled.
    pub every: u32,
    /// `daemon.interval_secs` (in minutes) last taken from the TOML config.
    pub config_every: u32,
    /// Trim the apps that nobody used for N minutes, 0 = disabled.
    pub trim_idle: u32,
    /// `daemon.trim_idle_secs` (in minutes) last taken from the TOML config.
    pub config_trim_idle: u32,
    /// Purge standby lists once they exceed this many MiB, 0 = disabled.
    pub standby_guard_mb: u32,
    pub cooldown_secs: u32,
    pub warning: u32,
    pub danger: u32,
    pub protect_foreground: bool,
    pub hard_trim: bool,
    pub log_results: bool,
    pub start_minimized: bool,
    pub balloon: bool,
    pub close_to_tray: bool,
    pub collapsed: [bool; 4],
    pub position: Option<(i32, i32)>,
    /// Mistake in the config file that a balloon has already shown.
    pub known_mistake: String,
}

impl Prefs {
    pub fn defaults(cfg: &AppConfig) -> Self {
        let percent = |v: f64| v.clamp(0.0, 100.0).round() as u32;
        Self {
            dark: true,
            on_top: false,
            show_health: true,
            confirm: true,
            regions: cfg.clean.default_preset.regions(),
            preset: Some(cfg.clean.default_preset),
            above: 0,
            every: minutes(cfg.daemon.interval_secs),
            config_every: minutes(cfg.daemon.interval_secs),
            trim_idle: minutes(cfg.daemon.trim_idle_secs),
            config_trim_idle: minutes(cfg.daemon.trim_idle_secs),
            standby_guard_mb: cfg
                .daemon
                .standby_threshold_mb
                .map_or(0, |v| v.min(MAX_GUARD_MB.into()) as u32),
            cooldown_secs: cfg.daemon.cooldown_secs.try_into().unwrap_or(u32::MAX),
            warning: percent(cfg.display.warning_percent),
            danger: percent(cfg.display.danger_percent),
            protect_foreground: cfg.clean.protect_foreground,
            hard_trim: cfg.clean.hard_trim,
            log_results: cfg.general.log_history,
            start_minimized: false,
            balloon: true,
            close_to_tray: true,
            collapsed: [false; 4],
            position: None,
            known_mistake: String::new(),
        }
    }

    pub fn path() -> PathBuf {
        AppConfig::default_data_dir().join("gui.ini")
    }

    /// The saved settings, or the defaults if there is no file yet. An error means that there are
    /// settings which could not be read. Without a usable config, its interval is not known, and the
    /// saved one stays.
    pub fn load(path: &Path, cfg: Option<&AppConfig>) -> io::Result<Self> {
        let mut prefs = Self::defaults(cfg.unwrap_or(&AppConfig::default()));
        match std::fs::read(path) {
            // Lossy, so one stray byte from an ANSI editor cannot discard every other setting.
            Ok(raw) => {
                let raw = String::from_utf8_lossy(&raw);
                match cfg {
                    Some(cfg) => prefs.restore(&raw, cfg),
                    None => prefs.apply(&raw),
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(prefs)
    }

    /// Layer a saved `gui.ini` over the defaults. A `daemon.interval_secs` or `trim_idle_secs` that
    /// changed in the TOML config since the last save wins; otherwise the choice made in the GUI is
    /// kept.
    fn restore(&mut self, raw: &str, cfg: &AppConfig) {
        self.config_every = 0;
        self.config_trim_idle = 0;
        self.apply(raw);
        for (setting, known, secs) in [
            (&mut self.every, &mut self.config_every, cfg.daemon.interval_secs),
            (&mut self.trim_idle, &mut self.config_trim_idle, cfg.daemon.trim_idle_secs),
        ] {
            let configured = minutes(secs);
            if *known != configured {
                *setting = configured;
                *known = configured;
            }
        }
    }

    /// Unknown keys and malformed values are ignored so a damaged file never blocks startup.
    pub fn apply(&mut self, raw: &str) {
        let mut listed_regions = false;
        let mut named_preset = false;
        for line in raw.trim_start_matches('\u{feff}').lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            let flag = |current: bool| value.parse().unwrap_or(current);
            let number = |current: u32, max: u32| value.parse::<u32>().map_or(current, |v| v.min(max));
            match key.trim() {
                "dark" => self.dark = flag(self.dark),
                "on_top" => self.on_top = flag(self.on_top),
                "show_health" => self.show_health = flag(self.show_health),
                "confirm" => self.confirm = flag(self.confirm),
                "regions" => {
                    let listed: Vec<MemoryRegion> =
                        value.split(',').filter_map(MemoryRegion::from_slug).collect();
                    // An empty list is a valid choice; an unreadable one is not.
                    if value.is_empty() || !listed.is_empty() {
                        self.regions = in_kernel_order(|r| listed.contains(&r));
                        listed_regions = true;
                    }
                }
                "preset" => {
                    self.preset = CleanPreset::from_name(value);
                    named_preset = true;
                }
                "above" => self.above = number(self.above, 99),
                "every" => self.every = number(self.every, u32::MAX),
                "config_every" => self.config_every = number(self.config_every, u32::MAX),
                "trim_idle" => self.trim_idle = number(self.trim_idle, u32::MAX),
                "config_trim_idle" => {
                    self.config_trim_idle = number(self.config_trim_idle, u32::MAX);
                }
                "standby_guard_mb" => {
                    self.standby_guard_mb = number(self.standby_guard_mb, MAX_GUARD_MB);
                }
                "cooldown_secs" => self.cooldown_secs = number(self.cooldown_secs, u32::MAX),
                "warning" => self.warning = number(self.warning, 100),
                "danger" => self.danger = number(self.danger, 100),
                "protect_foreground" => self.protect_foreground = flag(self.protect_foreground),
                "hard_trim" => self.hard_trim = flag(self.hard_trim),
                "log_results" => self.log_results = flag(self.log_results),
                "start_minimized" => self.start_minimized = flag(self.start_minimized),
                "balloon" => self.balloon = flag(self.balloon),
                "close_to_tray" => self.close_to_tray = flag(self.close_to_tray),
                "collapsed" => {
                    for (slot, c) in self.collapsed.iter_mut().zip(value.chars()) {
                        *slot = c == '1';
                    }
                }
                "position" => {
                    self.position = value
                        .split_once(',')
                        .and_then(|(x, y)| Some((x.trim().parse().ok()?, y.trim().parse().ok()?)));
                }
                "known_mistake" => self.known_mistake = value.to_string(),
                _ => {}
            }
        }
        // A preset label must always describe the checked areas.
        match self.preset {
            Some(preset) if named_preset => self.regions = preset.regions(),
            Some(_) if listed_regions => self.preset = None,
            _ => {}
        }
    }

    pub fn serialize(&self) -> String {
        let regions: Vec<&str> = self.regions.iter().map(MemoryRegion::slug).collect();
        let collapsed: String = self
            .collapsed
            .iter()
            .map(|&c| if c { '1' } else { '0' })
            .collect();
        let mut out = String::with_capacity(640);
        let _ = writeln!(out, "dark={}", self.dark);
        let _ = writeln!(out, "on_top={}", self.on_top);
        let _ = writeln!(out, "show_health={}", self.show_health);
        let _ = writeln!(out, "confirm={}", self.confirm);
        let _ = writeln!(out, "regions={}", regions.join(","));
        let _ = writeln!(out, "preset={}", self.preset.map_or("custom", |p| p.name()));
        let _ = writeln!(out, "above={}", self.above);
        let _ = writeln!(out, "every={}", self.every);
        let _ = writeln!(out, "config_every={}", self.config_every);
        let _ = writeln!(out, "trim_idle={}", self.trim_idle);
        let _ = writeln!(out, "config_trim_idle={}", self.config_trim_idle);
        let _ = writeln!(out, "standby_guard_mb={}", self.standby_guard_mb);
        let _ = writeln!(out, "cooldown_secs={}", self.cooldown_secs);
        let _ = writeln!(out, "warning={}", self.warning);
        let _ = writeln!(out, "danger={}", self.danger);
        let _ = writeln!(out, "protect_foreground={}", self.protect_foreground);
        let _ = writeln!(out, "hard_trim={}", self.hard_trim);
        let _ = writeln!(out, "log_results={}", self.log_results);
        let _ = writeln!(out, "start_minimized={}", self.start_minimized);
        let _ = writeln!(out, "balloon={}", self.balloon);
        let _ = writeln!(out, "close_to_tray={}", self.close_to_tray);
        let _ = writeln!(out, "collapsed={}", collapsed);
        if let Some((x, y)) = self.position {
            let _ = writeln!(out, "position={},{}", x, y);
        }
        if !self.known_mistake.is_empty() {
            let _ = writeln!(out, "known_mistake={}", self.known_mistake);
        }
        out
    }

    pub fn select_preset(&mut self, preset: CleanPreset) {
        self.preset = Some(preset);
        self.regions = preset.regions();
    }

    /// Check or uncheck one area, keeping kernel execution order.
    pub fn toggle_region(&mut self, region: MemoryRegion) {
        let checked = self.regions.contains(&region);
        self.regions = in_kernel_order(|r| {
            if r == region {
                !checked
            } else {
                self.regions.contains(&r)
            }
        });
        self.preset = None;
    }
}

fn in_kernel_order(keep: impl Fn(MemoryRegion) -> bool) -> Vec<MemoryRegion> {
    let all = MemoryRegion::all_variants().iter().copied();
    all.filter(|&r| keep(r)).collect()
}

/// A duration from the config as whole minutes (rounded up), 0 when unset.
fn minutes(secs: Option<u64>) -> u32 {
    secs.map_or(0, |secs| secs.div_ceil(60).try_into().unwrap_or(u32::MAX))
}

/// Replace the file in one step: the last save happens while Windows is shutting down, and
/// a half-written file would lose every setting.
fn replace_file(path: &Path, text: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // A scanner or sync client may hold the old file open without delete sharing. Write over the
    // old text then, and never empty the file first.
    let write_over = || {
        let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
        file.write_all(text.as_bytes())?;
        file.set_len(text.len() as u64)
    };
    while_locked(|| write_atomic(path, text.as_bytes()).or_else(|e| write_over().map_err(|_: io::Error| e)))
}

/// `gui.ini` and what is known about its content.
pub struct PrefsFile {
    path: PathBuf,
    /// The settings in the file. `None` if it exists but could not be read, and must be kept.
    saved: Option<String>,
}

impl PrefsFile {
    pub fn open(path: PathBuf, cfg: Option<&AppConfig>) -> (Self, Prefs) {
        let mut file = Self { path, saved: None };
        let prefs = while_locked(|| file.read(cfg))
            .unwrap_or_else(|_| Prefs::defaults(cfg.unwrap_or(&AppConfig::default())));
        (file, prefs)
    }

    pub fn read(&mut self, cfg: Option<&AppConfig>) -> io::Result<Prefs> {
        let prefs = Prefs::load(&self.path, cfg)?;
        self.saved = Some(prefs.serialize());
        Ok(prefs)
    }

    pub fn is_unread(&self) -> bool {
        self.saved.is_none()
    }

    /// Settings of a file that was locked before, once they can be read.
    pub fn read_again(&mut self, cfg: Option<&AppConfig>) -> Option<Prefs> {
        self.is_unread().then(|| self.read(cfg).ok()).flatten()
    }

    pub fn save(&mut self, prefs: &Prefs) -> io::Result<()> {
        let Some(saved) = &mut self.saved else {
            return Err(io::Error::other("gui.ini could not be read"));
        };
        let text = prefs.serialize();
        if *saved != text {
            with_user_rights(&self.path, || replace_file(&self.path, &text))?;
            *saved = text;
        }
        Ok(())
    }
}

/// What a cleanup run should cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanWhat {
    /// The checked "Clean areas".
    Selected,
    Preset(CleanPreset),
    Region(MemoryRegion),
    Auto(Trigger),
}

/// Translate a GUI action into an engine request, mirroring `ramzero clean` semantics.
pub fn build_request(prefs: &Prefs, cfg: &AppConfig, what: CleanWhat) -> CleanRequest {
    let preset = match what {
        CleanWhat::Preset(p) => Some(p),
        CleanWhat::Region(_) | CleanWhat::Auto(Trigger::Standby) => None,
        CleanWhat::Selected | CleanWhat::Auto(_) => prefs.preset,
    };
    let (label, mut regions) = match what {
        CleanWhat::Region(r) => (r.slug(), vec![r]),
        CleanWhat::Auto(Trigger::Standby) => (
            "standby-guard",
            vec![MemoryRegion::StandbyPriority0, MemoryRegion::StandbyList],
        ),
        CleanWhat::Preset(p) => (p.name(), p.regions()),
        CleanWhat::Selected | CleanWhat::Auto(_) => (
            preset.map_or("custom", |p| p.name()),
            prefs.regions.clone(),
        ),
    };

    if !matches!(what, CleanWhat::Region(_)) {
        if prefs.protect_foreground {
            use_smart_working_set(&mut regions);
        } else {
            regions = cfg.clean.honor_exclusions(regions);
        }
    }

    let allow_freeze_regions = match what {
        // Unattended threshold/interval runs honour the daemon's freeze-risk opt-in.
        CleanWhat::Auto(Trigger::Standby) => true,
        CleanWhat::Auto(_) => cfg.daemon.allow_freeze_regions,
        CleanWhat::Selected | CleanWhat::Region(_) => true,
        CleanWhat::Preset(p) => p.allows_freeze(),
    };

    // As in the CLI, a preset that is picked for one cleanup runs exactly as defined.
    let (passes, drain_ms) = match what {
        CleanWhat::Preset(_) | CleanWhat::Auto(Trigger::Standby) => (1, 0),
        _ => (cfg.clean.passes, cfg.clean.adaptive_drain_ms),
    };

    CleanRequest {
        source: match what {
            CleanWhat::Auto(t) => format!("gui (auto: {})", t.name()),
            _ => "gui".to_string(),
        },
        preset_label: label.to_string(),
        regions,
        dry_run: false,
        allow_freeze_regions,
        // The config only seeds the checkbox; what it shows is what happens.
        protect_foreground: prefs.protect_foreground,
        last_app: None,
        excluded_processes: cfg.clean.excluded_processes.clone(),
        trim_min_mb: cfg.clean.trim_min_mb,
        hard_trim: prefs.hard_trim || preset.is_some_and(|p| p.default_hard_trim()),
        passes: preset.map_or(1, |p| p.default_passes()).max(passes),
        // A single explicitly chosen region must never be swapped for something else.
        non_admin_fallback: !matches!(what, CleanWhat::Region(_)),
        adaptive_drain_ms: preset.map_or(0, |p| p.default_adaptive_drain_ms()).max(drain_ms),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    Threshold,
    Standby,
    Interval,
}

impl Trigger {
    pub fn name(self) -> &'static str {
        match self {
            Self::Threshold => "threshold",
            Self::Standby => "standby guard",
            Self::Interval => "interval",
        }
    }
}

/// Auto-clean state: cooldown, hysteresis and the interval anchor.
pub struct AutoClean {
    gate: crate::engine::daemon::ThresholdGate,
    last: Option<Instant>,
    interval_anchor: Instant,
    /// Interval the anchor belongs to; a different setting restarts the countdown.
    every: Option<u32>,
    /// Running program that holds back a cleanup which is due.
    pub paused_by: Option<String>,
    /// Calls of [`Self::may_start`], to space out the process lookups.
    checks: u32,
}

impl AutoClean {
    pub fn new(now: Instant) -> Self {
        Self {
            gate: Default::default(),
            last: None,
            interval_anchor: now,
            every: None,
            paused_by: None,
            checks: 0,
        }
    }

    /// Record any cleanup (manual or automatic) so automatic runs back off.
    pub fn cleaned(&mut self, now: Instant) {
        self.last = Some(now);
        self.interval_anchor = now;
    }

    pub fn decide(
        &mut self,
        prefs: &Prefs,
        hysteresis: f64,
        now: Instant,
        ram_percent: f64,
        standby_bytes: Option<u64>,
    ) -> Option<Trigger> {
        if self.every.replace(prefs.every).is_some_and(|old| old != prefs.every) {
            self.interval_anchor = now;
        }
        // With no area checked these runs would only report "0 B released" over and over.
        let has_areas = !prefs.regions.is_empty();
        let above = f64::from(prefs.above);
        let cooldown = Duration::from_secs(prefs.cooldown_secs.into());
        let due = self.gate.due(now, ram_percent, above, hysteresis, self.last, cooldown);
        if has_areas && prefs.above > 0 && due {
            return Some(Trigger::Threshold);
        }
        if self.last.is_none_or(|t| now.saturating_duration_since(t) >= cooldown) {
            let guard = u64::from(prefs.standby_guard_mb) * 1024 * 1024;
            if guard > 0 && standby_bytes.is_some_and(|b| b >= guard) {
                return Some(Trigger::Standby);
            }
        }
        let every = Duration::from_secs(u64::from(prefs.every) * 60);
        if has_areas && prefs.every > 0 && now.saturating_duration_since(self.interval_anchor) >= every {
            return Some(Trigger::Interval);
        }
        self.paused_by = None;
        None
    }

    /// Whether the cleanup from [`Self::decide`] can start now. A program from the config's
    /// `pause_when_running` holds it back, and it stays due.
    pub fn may_start(
        &mut self,
        trigger: Trigger,
        now: Instant,
        ram_percent: f64,
        pause_when_running: &[String],
        scanner: &mut ProcessScanner,
    ) -> bool {
        // Older Windows versions list every thread for this, which takes milliseconds: too long for
        // every second of a game.
        const LOOK_AGAIN: u32 = 5;
        self.checks = self.checks.wrapping_add(1);
        if self.paused_by.is_none() || self.checks.is_multiple_of(LOOK_AGAIN) {
            self.paused_by = find_running_matching_with(scanner, pause_when_running).pop();
        }
        let free = self.paused_by.is_none();
        if free && trigger == Trigger::Threshold {
            self.gate.fired(now, ram_percent);
        }
        free
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefs_roundtrip_and_ignore_garbage() {
        let cfg = AppConfig::default();
        let mut prefs = Prefs::defaults(&cfg);
        prefs.dark = false;
        prefs.above = 80;
        prefs.collapsed = [false, true, false, true];
        prefs.position = Some((-20, 40));
        prefs.trim_idle = 30;
        prefs.config_trim_idle = 10;
        prefs.known_mistake = "config.toml: line 2: expected 'key = value'".to_string();
        prefs.toggle_region(MemoryRegion::StandbyList);

        let mut loaded = Prefs::defaults(&cfg);
        loaded.apply(&prefs.serialize());
        assert_eq!(loaded, prefs);
        assert_eq!(loaded.preset, None);

        loaded.apply("above=banana\nwarning=900\nnonsense\nfuture_key=1\n");
        assert_eq!(loaded.above, 80);
        assert_eq!(loaded.warning, 100);
    }

    #[test]
    fn configured_interval_applies_on_startup_until_overridden_in_the_gui() {
        let cfg = AppConfig::from_toml("[daemon]\ninterval_secs = 60\n").unwrap();
        assert_eq!(Prefs::defaults(&cfg).every, 1);

        // A gui.ini saved before the config had an interval picks it up.
        let mut prefs = Prefs::defaults(&cfg);
        prefs.restore("every=0\n", &cfg);
        assert_eq!(prefs.every, 1);

        // A later choice in the GUI survives restarts while the config is unchanged.
        prefs.every = 30;
        let saved = prefs.serialize();
        let mut next = Prefs::defaults(&cfg);
        next.restore(&saved, &cfg);
        assert_eq!(next.every, 30);

        let edited = AppConfig::from_toml("[daemon]\ninterval_secs = 90\n").unwrap();
        let mut after_edit = Prefs::defaults(&edited);
        after_edit.restore(&saved, &edited);
        assert_eq!(after_edit.every, 2);

        let mut auto = AutoClean::new(Instant::now());
        let later = Instant::now() + Duration::from_secs(61);
        assert_eq!(
            auto.decide(&Prefs::defaults(&cfg), 5.0, later, 10.0, None),
            Some(Trigger::Interval)
        );
    }

    #[test]
    fn the_idle_time_follows_the_config_until_overridden_in_the_gui() {
        let config = |secs| AppConfig::from_toml(&format!("[daemon]\ntrim_idle_secs = {secs}\n")).unwrap();
        assert_eq!(Prefs::defaults(&AppConfig::default()).trim_idle, 0);
        assert_eq!(Prefs::defaults(&config(600)).trim_idle, 10);
        let restored = |raw: &str, cfg: &AppConfig| {
            let mut prefs = Prefs::defaults(cfg);
            prefs.restore(raw, cfg);
            prefs
        };
        // A gui.ini from before this setting picks it up.
        let mut prefs = restored("every=15\nconfig_every=0\n", &config(600));
        assert_eq!((prefs.trim_idle, prefs.every), (10, 15));
        // A choice in the GUI, also "off", stays as long as the config does.
        for chosen in [30, 0] {
            prefs.trim_idle = chosen;
            assert_eq!(restored(&prefs.serialize(), &config(600)).trim_idle, chosen);
        }
        let after_edit = restored(&prefs.serialize(), &config(1201));
        assert_eq!((after_edit.trim_idle, after_edit.every), (21, 15));
        assert_eq!(restored(&after_edit.serialize(), &AppConfig::default()).trim_idle, 0);
    }

    #[test]
    fn enabling_or_changing_the_interval_starts_a_fresh_countdown() {
        let mut prefs = Prefs::defaults(&AppConfig::default());
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut auto = AutoClean::new(start);
        assert_eq!(auto.decide(&prefs, 5.0, at(3600), 10.0, None), None);

        prefs.every = 1;
        assert_eq!(auto.decide(&prefs, 5.0, at(3601), 10.0, None), None);
        assert_eq!(auto.decide(&prefs, 5.0, at(3660), 10.0, None), None);
        assert_eq!(
            auto.decide(&prefs, 5.0, at(3661), 10.0, None),
            Some(Trigger::Interval)
        );

        prefs.regions.clear();
        prefs.above = 50;
        assert_eq!(auto.decide(&prefs, 5.0, at(9999), 99.0, None), None);
    }

    #[test]
    fn one_minute_interval_repeats_even_with_a_longer_cooldown() {
        let cfg =
            AppConfig::from_toml("[daemon]\ninterval_secs = 60\ncooldown_secs = 300\n").unwrap();
        let prefs = Prefs::defaults(&cfg);
        let start = Instant::now();
        let mut auto = AutoClean::new(start);
        for minute in 1..=5 {
            let now = start + Duration::from_secs(60 * minute);
            assert_eq!(
                auto.decide(&prefs, 5.0, now, 10.0, None),
                Some(Trigger::Interval)
            );
            auto.cleaned(now);
        }
    }

    #[test]
    fn saving_replaces_the_file_and_leaves_no_temporary_behind() {
        let dir = std::env::temp_dir().join(format!("ramzero-prefs-{}", std::process::id()));
        let path = dir.join("gui.ini");
        let cfg = AppConfig::from_toml("[daemon]\ninterval_secs = 60\n").unwrap();
        let (mut file, mut prefs) = PrefsFile::open(path.clone(), Some(&cfg));
        prefs.warning = 60;
        file.save(&prefs).unwrap();
        // Switching the configured timer off in the GUI must survive a restart.
        prefs.every = 0;
        prefs.warning = 55;
        file.save(&prefs).unwrap();
        assert_eq!(Prefs::load(&path, Some(&cfg)).unwrap(), prefs);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        // A byte order mark and a stray ANSI byte only affect the line they are on.
        let mut raw = b"\xEF\xBB\xBFdark=false\nnote=\xE9\n".to_vec();
        raw.extend_from_slice(b"every=15\nconfig_every=1\n");
        std::fs::write(&path, raw).unwrap();
        let loaded = Prefs::load(&path, Some(&cfg)).unwrap();
        assert_eq!((loaded.dark, loaded.every), (false, 15));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_in_use_is_read_later_and_never_lost() {
        use std::os::windows::fs::OpenOptionsExt;
        const SHARE_READ_AND_WRITE: u32 = 3;
        let dir = std::env::temp_dir().join(format!("ramzero-locked-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gui.ini");
        std::fs::write(&path, "above=80\nconfirm=false\nposition=1000,1000\n").unwrap();
        let cfg = AppConfig::default();
        let open = |share| {
            let mut options = std::fs::OpenOptions::new();
            options.read(true).share_mode(share).open(&path).unwrap()
        };

        let lock = open(0);
        let (mut file, defaults) = PrefsFile::open(path.clone(), Some(&cfg));
        assert!(file.is_unread() && file.read_again(Some(&cfg)).is_none());
        drop(lock);
        // Free again, but these are not the settings of the user.
        assert!(file.save(&defaults).is_err());
        let mut prefs = file.read_again(Some(&cfg)).unwrap();
        assert_eq!((prefs.above, prefs.confirm, prefs.position), (80, false, Some((1000, 1000))));
        assert!(!file.is_unread() && file.read_again(Some(&cfg)).is_none());

        // The interval that was picked in the app outlives a config that cannot be used.
        std::fs::write(&path, "every=15\nconfig_every=30\n").unwrap();
        assert_eq!(file.read(None).unwrap().every, 15);

        // This one allows to write, but not to replace the file. The last text is shorter.
        let reader = open(SHARE_READ_AND_WRITE);
        prefs.warning = 55;
        file.save(&prefs).unwrap();
        prefs.position = None;
        file.save(&prefs).unwrap();
        drop(reader);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), prefs.serialize());

        // Without a change there is nothing to write.
        std::fs::write(&path, "above=85\n").unwrap();
        file.save(&prefs).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "above=85\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_a_locked_file_is_tried_again() {
        let tries = |mut errors: Vec<i32>| {
            let mut tries = 0;
            let result = while_locked(|| {
                tries += 1;
                errors.pop().map_or(Ok(()), |code| Err(io::Error::from_raw_os_error(code)))
            });
            (tries, result.is_ok())
        };
        const FILE_NOT_FOUND: i32 = 2;
        assert_eq!(tries(vec![5, 32]), (3, true));
        assert_eq!(tries(vec![FILE_NOT_FOUND]), (1, false));
    }

    #[test]
    fn long_waits_from_the_config_are_not_shortened() {
        let toml = "[daemon]\ninterval_secs = 172800\ncooldown_secs = 7200\n";
        let prefs = Prefs::defaults(&AppConfig::from_toml(toml).unwrap());
        assert_eq!((prefs.every, prefs.cooldown_secs), (2880, 7200));
        let mut loaded = Prefs::defaults(&AppConfig::default());
        loaded.apply(&prefs.serialize());
        assert_eq!(loaded, prefs);
    }

    #[test]
    fn restored_areas_always_match_the_preset_label() {
        let fresh = || Prefs::defaults(&AppConfig::default());

        let mut prefs = fresh();
        prefs.apply("preset=full\n");
        assert_eq!(prefs.regions, CleanPreset::Full.regions());

        let mut prefs = fresh();
        prefs.apply("regions=standby-list,dns-cache,standby-list\npreset=custom\n");
        assert_eq!(prefs.preset, None);
        assert_eq!(
            prefs.regions,
            vec![MemoryRegion::DnsCache, MemoryRegion::StandbyList]
        );

        let mut prefs = fresh();
        prefs.apply("regions=???\n");
        assert_eq!(prefs, fresh());
        prefs.apply("regions=\npreset=custom\n");
        assert!(prefs.regions.is_empty());
    }

    #[test]
    fn toggling_regions_keeps_kernel_order() {
        let mut prefs = Prefs::defaults(&AppConfig::default());
        prefs.select_preset(CleanPreset::Safe);
        prefs.toggle_region(MemoryRegion::StandbyList);
        prefs.toggle_region(MemoryRegion::CombineMemoryLists);
        let expected: Vec<MemoryRegion> = MemoryRegion::all_variants()
            .iter()
            .copied()
            .filter(|r| prefs.regions.contains(r))
            .collect();
        assert_eq!(prefs.regions, expected);
        assert!(prefs.regions.contains(&MemoryRegion::StandbyList));
        assert!(!prefs.regions.contains(&MemoryRegion::CombineMemoryLists));
    }

    #[test]
    fn requests_match_cli_semantics() {
        let cfg = AppConfig::default();
        let mut prefs = Prefs::defaults(&cfg);

        let single = build_request(&prefs, &cfg, CleanWhat::Region(MemoryRegion::StandbyList));
        assert_eq!(single.regions, vec![MemoryRegion::StandbyList]);
        assert!(single.allow_freeze_regions);
        assert!(!single.non_admin_fallback);

        let ultra = build_request(&prefs, &cfg, CleanWhat::Preset(CleanPreset::Ultra));
        assert_eq!(ultra.passes, 3);
        assert!(ultra.hard_trim);

        let auto = build_request(&prefs, &cfg, CleanWhat::Auto(Trigger::Threshold));
        assert!(!auto.allow_freeze_regions);
        assert!(auto.source.starts_with("gui (auto"));

        prefs.protect_foreground = true;
        let guarded = build_request(&prefs, &cfg, CleanWhat::Selected);
        assert!(guarded.protect_foreground);
        assert!(!guarded.regions.contains(&MemoryRegion::WorkingSet));
        assert!(guarded.regions.contains(&MemoryRegion::SmartWorkingSet));
    }

    #[test]
    fn configured_passes_count_unless_a_preset_is_picked_for_one_cleanup() {
        let toml = "[clean]\npasses = 3\nadaptive_drain_ms = 900\n";
        let cfg = AppConfig::from_toml(toml).unwrap();
        let prefs = Prefs::defaults(&cfg);
        let passes = |what| {
            let request = build_request(&prefs, &cfg, what);
            (request.passes, request.adaptive_drain_ms)
        };
        assert_eq!(passes(CleanWhat::Selected), (3, 900));
        assert_eq!(passes(CleanWhat::Auto(Trigger::Interval)), (3, 900));
        assert_eq!(passes(CleanWhat::Preset(CleanPreset::Full)), (1, 300));
    }

    #[test]
    fn processes_excluded_in_the_config_survive_every_kind_of_clean() {
        let cfg = AppConfig::from_toml("[clean]\nexcluded_processes = [\"game.exe\"]\n").unwrap();
        let mut prefs = Prefs::defaults(&cfg);
        prefs.protect_foreground = false;
        for what in [
            CleanWhat::Selected,
            CleanWhat::Preset(CleanPreset::Ultra),
            CleanWhat::Auto(Trigger::Threshold),
        ] {
            let regions = build_request(&prefs, &cfg, what).regions;
            assert!(!regions.contains(&MemoryRegion::WorkingSet), "{what:?}");
            assert!(regions.contains(&MemoryRegion::SmartWorkingSet), "{what:?}");
        }
        // An area picked on its own is still cleaned as picked.
        let only = CleanWhat::Region(MemoryRegion::WorkingSet);
        assert_eq!(build_request(&prefs, &cfg, only).regions, [MemoryRegion::WorkingSet]);
    }

    #[test]
    fn foreground_checkbox_overrides_the_config_both_ways() {
        let every_kind = [
            CleanWhat::Selected,
            CleanWhat::Preset(CleanPreset::Safe),
            CleanWhat::Region(MemoryRegion::SmartWorkingSet),
            CleanWhat::Auto(Trigger::Threshold),
        ];
        for configured in [true, false] {
            let toml = format!("[clean]\nprotect_foreground = {configured}\n");
            let cfg = AppConfig::from_toml(&toml).unwrap();
            let mut prefs = Prefs::defaults(&cfg);
            assert_eq!(prefs.protect_foreground, configured, "seeded from the config");

            for checked in [true, false] {
                prefs.protect_foreground = checked;
                // The choice also has to survive a restart.
                let mut restored = Prefs::defaults(&cfg);
                restored.restore(&prefs.serialize(), &cfg);
                for what in every_kind {
                    let request = build_request(&restored, &cfg, what);
                    assert_eq!(request.protect_foreground, checked, "{configured} {what:?}");
                }
            }
        }
    }

    #[test]
    fn a_running_program_from_the_config_holds_cleanups_back() {
        let mut prefs = Prefs::defaults(&AppConfig::default());
        prefs.above = 80;
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut auto = AutoClean::new(start);
        let mut scanner = ProcessScanner::new();
        // The only program that surely runs here is this test.
        let exe = std::env::current_exe().unwrap();
        let game = [exe.file_name().unwrap().to_string_lossy().into_owned()];
        for s in 0..20 {
            let trigger = auto.decide(&prefs, 5.0, at(s), 85.0, None).unwrap();
            assert!(!auto.may_start(trigger, at(s), 85.0, &game, &mut scanner));
        }
        assert_eq!(auto.paused_by.as_deref(), Some(game[0].as_str()));

        // Without the game it starts at once. It is the first one, so the plain cooldown follows.
        let trigger = auto.decide(&prefs, 5.0, at(20), 85.0, None).unwrap();
        auto.paused_by = None;
        assert!(auto.may_start(trigger, at(20), 85.0, &[], &mut scanner));
        auto.cleaned(at(20));
        assert!(auto.decide(&prefs, 5.0, at(80), 85.0, None).is_some());

        // Nothing is due, so nothing is paused.
        auto.paused_by = Some(game[0].clone());
        assert_eq!(auto.decide(&prefs, 5.0, at(81), 50.0, None), None);
        assert_eq!(auto.paused_by, None);
    }

    #[test]
    fn auto_clean_respects_cooldown_hysteresis_and_interval() {
        let cfg = AppConfig::default();
        let mut prefs = Prefs::defaults(&cfg);
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut auto = AutoClean::new(start);
        assert_eq!(auto.decide(&prefs, 5.0, at(0), 99.0, None), None);

        prefs.above = 80;
        assert_eq!(
            auto.decide(&prefs, 5.0, at(1), 85.0, None),
            Some(Trigger::Threshold)
        );
        auto.cleaned(at(1));
        assert_eq!(auto.decide(&prefs, 5.0, at(30), 85.0, None), None);
        assert_eq!(
            auto.decide(&prefs, 5.0, at(61), 85.0, None),
            Some(Trigger::Threshold)
        );

        prefs.above = 0;
        prefs.standby_guard_mb = 1;
        auto.cleaned(at(100));
        assert_eq!(
            auto.decide(&prefs, 5.0, at(200), 10.0, Some(2 * 1024 * 1024)),
            Some(Trigger::Standby)
        );

        prefs.standby_guard_mb = 0;
        prefs.every = 5;
        auto.decide(&prefs, 5.0, at(100), 10.0, None);
        assert_eq!(auto.decide(&prefs, 5.0, at(399), 10.0, None), None);
        assert_eq!(
            auto.decide(&prefs, 5.0, at(400), 10.0, None),
            Some(Trigger::Interval)
        );
    }
}
