//! `ramzero-gui.exe`: the windowed front end. Built for the Windows subsystem, so no console
//! (or Windows Terminal tab) is ever created, including across the UAC relaunch.

#![windows_subsystem = "windows"]

use ramzero::ui::{self, GuiOptions};
use std::process::ExitCode;

fn main() -> ExitCode {
    // There is no stderr to read, so surface panics and errors in a message box.
    std::panic::set_hook(Box::new(|info| {
        ui::error_box(&format!("RamZero crashed:\n\n{info}"));
    }));

    let args: Vec<String> = std::env::args().skip(1).collect();
    match GuiOptions::parse(&args).and_then(ui::run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ui::error_box(&format!("RamZero could not start:\n\n{e}"));
            ExitCode::FAILURE
        }
    }
}
