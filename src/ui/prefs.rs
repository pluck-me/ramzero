//! GUI preferences (`gui.ini` beside the RamZero data files) and the auto-clean decision logic.
//! Kept separate from the TOML config so the GUI never rewrites a hand-edited file.

use crate::config::AppConfig;
use crate::engine::{CleanPreset, CleanRequest, MemoryRegion};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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
            every: interval_minutes(cfg),
            config_every: interval_minutes(cfg),
            standby_guard_mb: cfg
                .daemon
                .standby_threshold_mb
                .map_or(0, |v| v.min(u64::from(u32::MAX)) as u32),
            cooldown_secs: cfg.daemon.cooldown_secs.min(3600) as u32,
            warning: percent(cfg.display.warning_percent),
            danger: percent(cfg.display.danger_percent),
            protect_foreground: false,
            hard_trim: cfg.clean.hard_trim,
            log_results: cfg.general.log_history,
            start_minimized: false,
            balloon: true,
            close_to_tray: true,
            collapsed: [false; 4],
            position: None,
        }
    }

    pub fn path() -> PathBuf {
        AppConfig::default_data_dir().join("gui.ini")
    }

    pub fn load(path: &Path, cfg: &AppConfig) -> Self {
        let mut prefs = Self::defaults(cfg);
        if let Ok(raw) = std::fs::read_to_string(path) {
            prefs.restore(&raw, cfg);
        }
        prefs
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.serialize())
    }

    /// Layer a saved `gui.ini` over the defaults. A `daemon.interval_secs` that changed in the
    /// TOML config since the last save wins; otherwise the choice made in the GUI is kept.
    fn restore(&mut self, raw: &str, cfg: &AppConfig) {
        let configured = interval_minutes(cfg);
        self.config_every = 0;
        self.apply(raw);
        if self.config_every != configured {
            self.every = configured;
            self.config_every = configured;
        }
    }

    /// Unknown keys and malformed values are ignored so a damaged file never blocks startup.
    pub fn apply(&mut self, raw: &str) {
        for line in raw.lines() {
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
                    self.regions = value.split(',').filter_map(MemoryRegion::from_slug).collect();
                }
                "preset" => self.preset = CleanPreset::from_name(value),
                "above" => self.above = number(self.above, 99),
                "every" => self.every = number(self.every, 1440),
                "config_every" => self.config_every = number(self.config_every, 1440),
                "standby_guard_mb" => {
                    self.standby_guard_mb = number(self.standby_guard_mb, 1_048_576);
                }
                "cooldown_secs" => self.cooldown_secs = number(self.cooldown_secs, 3600),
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
                        .and_then(|(x, y)| Some((x.parse().ok()?, y.parse().ok()?)));
                }
                _ => {}
            }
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
        out
    }

    pub fn select_preset(&mut self, preset: CleanPreset) {
        self.preset = Some(preset);
        self.regions = preset.regions();
    }

    /// Check or uncheck one area, keeping kernel execution order.
    pub fn toggle_region(&mut self, region: MemoryRegion) {
        let checked = self.regions.contains(&region);
        self.regions = MemoryRegion::all_variants()
            .iter()
            .copied()
            .filter(|r| {
                if *r == region {
                    !checked
                } else {
                    self.regions.contains(r)
                }
            })
            .collect();
        self.preset = None;
    }
}

/// The config's `daemon.interval_secs` as whole minutes (rounded up), 0 when unset.
fn interval_minutes(cfg: &AppConfig) -> u32 {
    cfg.daemon
        .interval_secs
        .map_or(0, |secs| secs.div_ceil(60).min(1440) as u32)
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

    if prefs.protect_foreground
        && !matches!(what, CleanWhat::Region(_))
        && regions.contains(&MemoryRegion::WorkingSet)
    {
        if regions.contains(&MemoryRegion::SmartWorkingSet) {
            regions.retain(|&r| r != MemoryRegion::WorkingSet);
        } else {
            for r in &mut regions {
                if *r == MemoryRegion::WorkingSet {
                    *r = MemoryRegion::SmartWorkingSet;
                }
            }
        }
    }

    let allow_freeze_regions = match what {
        // Unattended threshold/interval runs honour the daemon's freeze-risk opt-in.
        CleanWhat::Auto(Trigger::Standby) => true,
        CleanWhat::Auto(_) => cfg.daemon.allow_freeze_regions,
        CleanWhat::Selected | CleanWhat::Region(_) => true,
        CleanWhat::Preset(p) => p.allows_freeze(),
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
        protect_foreground: prefs.protect_foreground || cfg.clean.protect_foreground,
        excluded_processes: cfg.clean.excluded_processes.clone(),
        trim_min_mb: cfg.clean.trim_min_mb,
        hard_trim: prefs.hard_trim || preset.is_some_and(|p| p.default_hard_trim()),
        passes: preset.map_or(1, |p| p.default_passes()),
        // A single explicitly chosen region must never be swapped for something else.
        non_admin_fallback: !matches!(what, CleanWhat::Region(_)),
        adaptive_drain_ms: preset.map_or(cfg.clean.adaptive_drain_ms, |p| {
            p.default_adaptive_drain_ms()
        }),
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
    armed: bool,
    last: Option<Instant>,
    interval_anchor: Instant,
}

impl AutoClean {
    pub fn new(now: Instant) -> Self {
        Self {
            armed: true,
            last: None,
            interval_anchor: now,
        }
    }

    /// Record any cleanup (manual or automatic) so automatic runs back off.
    pub fn cleaned(&mut self, now: Instant) {
        self.last = Some(now);
        self.interval_anchor = now;
    }

    /// Restart the interval countdown after the interval setting changes.
    pub fn reset_interval(&mut self, now: Instant) {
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
        let above = f64::from(prefs.above);
        if ram_percent < (above - hysteresis).max(0.0) {
            self.armed = true;
        }
        let elapsed = self.last.map(|t| now.saturating_duration_since(t));
        let cooled = elapsed.is_none_or(|e| e >= Duration::from_secs(prefs.cooldown_secs.into()));
        let retrigger =
            elapsed.is_none_or(|e| e >= Duration::from_secs(prefs.cooldown_secs.max(1).into()));

        if cooled {
            if prefs.above > 0 && ram_percent >= above && (self.armed || retrigger) {
                self.armed = false;
                return Some(Trigger::Threshold);
            }
            let guard = u64::from(prefs.standby_guard_mb) * 1024 * 1024;
            if guard > 0 && standby_bytes.is_some_and(|b| b >= guard) {
                return Some(Trigger::Standby);
            }
        }
        let every = Duration::from_secs(u64::from(prefs.every) * 60);
        (prefs.every > 0 && now.saturating_duration_since(self.interval_anchor) >= every)
            .then_some(Trigger::Interval)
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
        assert_eq!(auto.decide(&prefs, 5.0, at(399), 10.0, None), None);
        assert_eq!(
            auto.decide(&prefs, 5.0, at(400), 10.0, None),
            Some(Trigger::Interval)
        );
    }
}
