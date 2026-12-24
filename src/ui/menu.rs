//! Native menus: top menu bar, tray menu and the split-button dropdown.

use super::ffi::*;
use super::prefs::Prefs;
use crate::engine::{CleanPreset, MemoryRegion};
use crate::winapi::to_wide;
use std::ptr;

pub const SETTINGS: u32 = 1;
pub const ELEVATE: u32 = 2;
pub const EXIT: u32 = 3;
pub const ON_TOP: u32 = 10;
pub const DARK: u32 = 11;
pub const HEALTH: u32 = 12;
pub const CONFIRM: u32 = 13;
pub const APPS: u32 = 14;
/// `AREA + i` toggles `AREAS[i]`.
pub const AREA: u32 = 20;
/// `PRESET + i` selects `PRESETS[i]`.
pub const PRESET: u32 = 40;
/// `ABOVE + i` sets the threshold to `ABOVE_VALUES[i]`.
pub const ABOVE: u32 = 50;
/// `EVERY + i` sets the interval to `EVERY_VALUES[i]`.
pub const EVERY: u32 = 60;
pub const PROTECT_FG: u32 = 70;
pub const HARD_TRIM: u32 = 71;
pub const STARTUP_TASK: u32 = 72;
pub const LOG: u32 = 73;
pub const ABOUT: u32 = 80;
pub const TRAY_SHOW: u32 = 90;
pub const TRAY_CLEAN: u32 = 91;
/// `ONCE_PRESET + i` cleans with `PRESETS[i]` without changing the checked areas.
pub const ONCE_PRESET: u32 = 100;
/// `ONCE_AREA + i` cleans only `AREAS[i]`.
pub const ONCE_AREA: u32 = 120;
/// `IDLE + i` trims the apps that nobody used for `IDLE_VALUES[i]`.
pub const IDLE: u32 = 140;

pub const ABOVE_VALUES: [u32; 8] = [0, 60, 70, 75, 80, 85, 90, 95];
pub const EVERY_VALUES: [u32; 8] = [0, 1, 5, 10, 15, 30, 60, 120];
pub const IDLE_VALUES: [u32; 5] = [0, 5, 10, 30, 60];

pub const AREAS: [(MemoryRegion, &str); 12] = [
    (MemoryRegion::WorkingSet, "Working set"),
    (MemoryRegion::SmartWorkingSet, "Smart working set"),
    (MemoryRegion::SystemFileCache, "System file cache"),
    (MemoryRegion::ModifiedFileCache, "Modified file cache"),
    (MemoryRegion::ModifiedList, "Modified page list*"),
    (MemoryRegion::StandbyList, "Standby list*"),
    (MemoryRegion::StandbyPriority0, "Standby list (Priority 0)"),
    (MemoryRegion::RegistryCache, "Registry cache"),
    (MemoryRegion::CombineMemoryLists, "Combine memory lists"),
    (MemoryRegion::DnsCache, "DNS cache"),
    (MemoryRegion::SuspendedApps, "Suspended apps"),
    (MemoryRegion::LowPriorityBackground, "Background Eco priority"),
];

pub const PRESETS: [(CleanPreset, &str); 6] = [
    (CleanPreset::Safe, "Safe"),
    (CleanPreset::Default, "Default"),
    (CleanPreset::Gaming, "Gaming"),
    (CleanPreset::Full, "Full"),
    (CleanPreset::Max, "Max (2-Pass)"),
    (CleanPreset::Ultra, "Ultra (3-Pass)"),
];

pub fn item(menu: Handle, id: u32, label: &str) {
    let label = to_wide(label);
    unsafe {
        AppendMenuW(menu, MF_STRING, id as usize, label.as_ptr());
    }
}

pub fn separator(menu: Handle) {
    unsafe {
        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
    }
}

fn popup(parent: Handle, label: &str, fill: impl FnOnce(Handle)) {
    let label = to_wide(label);
    unsafe {
        let menu = CreatePopupMenu();
        fill(menu);
        AppendMenuW(parent, MF_POPUP, menu as usize, label.as_ptr());
    }
}

fn areas(menu: Handle, base: u32) {
    for (i, (_, label)) in AREAS.iter().enumerate() {
        item(menu, base + i as u32, label);
    }
}

fn presets(menu: Handle, base: u32, prefix: &str) {
    for (i, (_, label)) in PRESETS.iter().enumerate() {
        item(menu, base + i as u32, &format!("{prefix}{label}"));
    }
}

fn above(menu: Handle) {
    for (i, v) in ABOVE_VALUES.iter().enumerate() {
        match v {
            0 => item(menu, ABOVE + i as u32, "Disable"),
            v => item(menu, ABOVE + i as u32, &format!("{v}%")),
        }
    }
}

fn minutes(menu: Handle, base: u32, values: &[u32]) {
    for (i, v) in values.iter().enumerate() {
        match v {
            0 => item(menu, base + i as u32, "Disable"),
            v => item(menu, base + i as u32, &format!("{v} min")),
        }
    }
}

fn cleaning_submenus(menu: Handle) {
    popup(menu, "Clean areas", |m| areas(m, AREA));
    popup(menu, "Clean when above", above);
    popup(menu, "Clean every", |m| minutes(m, EVERY, &EVERY_VALUES));
    popup(menu, "Trim idle apps after", |m| minutes(m, IDLE, &IDLE_VALUES));
    popup(menu, "Presets", |m| presets(m, PRESET, ""));
}

fn elevate_item(menu: Handle, admin: bool, label: &str) {
    item(menu, ELEVATE, label);
    if admin {
        unsafe {
            EnableMenuItem(menu, ELEVATE, MF_BYCOMMAND | MF_GRAYED);
        }
    }
}

pub fn menu_bar(admin: bool) -> Handle {
    let bar = unsafe { CreateMenu() };
    popup(bar, "&File", |m| {
        item(m, SETTINGS, "&Settings...\tF2");
        elevate_item(m, admin, "&Elevate as Administrator (UAC)");
        separator(m);
        item(m, EXIT, "E&xit");
    });
    popup(bar, "&View", |m| {
        item(m, ON_TOP, "Always on &top");
        item(m, DARK, "Use &dark theme");
        item(m, HEALTH, "Show Standby && &Health group");
        item(m, CONFIRM, "&Confirm memory cleaning");
        separator(m);
        item(m, APPS, "Memory by &app...\tF3");
    });
    popup(bar, "&Settings", |m| {
        cleaning_submenus(m);
        separator(m);
        item(m, PROTECT_FG, "Protect &foreground app");
        item(m, HARD_TRIM, "Hard double-tap &trim");
        item(m, STARTUP_TASK, "Skip-&UAC startup task");
        item(m, LOG, "&Log cleanup results");
    });
    popup(bar, "&Help", |m| item(m, ABOUT, "&About RamZero\tF1"));
    bar
}

pub fn tray_menu(admin: bool) -> Handle {
    let menu = unsafe { CreatePopupMenu() };
    item(menu, TRAY_SHOW, "Show/Hide");
    item(menu, APPS, "Memory by app...");
    separator(menu);
    item(menu, TRAY_CLEAN, "Clean memory...");
    separator(menu);
    cleaning_submenus(menu);
    separator(menu);
    elevate_item(menu, admin, "Elevate as Administrator");
    separator(menu);
    item(menu, EXIT, "Exit");
    menu
}

pub fn dropdown_menu(admin: bool) -> Handle {
    let menu = unsafe { CreatePopupMenu() };
    presets(menu, ONCE_PRESET, "Preset: ");
    separator(menu);
    areas(menu, ONCE_AREA);
    if !admin {
        separator(menu);
        item(menu, ELEVATE, "Elevate as Administrator");
    }
    menu
}

/// Refresh every check and radio mark in `menu` (searches submenus by command id).
pub fn sync(menu: Handle, prefs: &Prefs, startup_task: bool) {
    let check = |id: u32, on: bool| unsafe {
        CheckMenuItem(
            menu,
            id,
            MF_BYCOMMAND | if on { MF_CHECKED } else { 0 },
        );
    };
    check(ON_TOP, prefs.on_top);
    check(DARK, prefs.dark);
    check(HEALTH, prefs.show_health);
    check(CONFIRM, prefs.confirm);
    check(PROTECT_FG, prefs.protect_foreground);
    check(HARD_TRIM, prefs.hard_trim);
    check(STARTUP_TASK, startup_task);
    check(LOG, prefs.log_results);
    for (i, (region, _)) in AREAS.iter().enumerate() {
        check(AREA + i as u32, prefs.regions.contains(region));
    }

    let radio = |base: u32, count: usize, selected: Option<usize>| {
        for i in 0..count {
            check(base + i as u32, false);
        }
        if let Some(i) = selected {
            let id = base + i as u32;
            unsafe {
                CheckMenuRadioItem(menu, id, id, id, MF_BYCOMMAND);
            }
        }
    };
    radio(
        PRESET,
        PRESETS.len(),
        PRESETS.iter().position(|(p, _)| Some(*p) == prefs.preset),
    );
    radio(
        ABOVE,
        ABOVE_VALUES.len(),
        ABOVE_VALUES.iter().position(|&v| v == prefs.above),
    );
    radio(
        EVERY,
        EVERY_VALUES.len(),
        EVERY_VALUES.iter().position(|&v| v == prefs.every),
    );
    radio(
        IDLE,
        IDLE_VALUES.len(),
        IDLE_VALUES.iter().position(|&v| v == prefs.trim_idle),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_menus_mark_the_chosen_idle_time() {
        let mut prefs = Prefs::defaults(&crate::config::AppConfig::default());
        for menu in [menu_bar(false), tray_menu(false)] {
            for chosen in [0, 30] {
                prefs.trim_idle = chosen;
                sync(menu, &prefs, false);
                let is_marked = |&(i, _): &(usize, &u32)| unsafe {
                    GetMenuState(menu, IDLE + i as u32, MF_BYCOMMAND) & MF_CHECKED != 0
                };
                let marked: Vec<u32> = IDLE_VALUES.iter().enumerate().filter(is_marked).map(|(_, &v)| v).collect();
                assert_eq!(marked, [chosen]);
            }
            unsafe {
                DestroyMenu(menu);
            }
        }
    }
}
