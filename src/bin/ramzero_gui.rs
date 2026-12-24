//! `ramzero-gui.exe`: the windowed front end. Built for the Windows subsystem, so no console
//! (or Windows Terminal tab) is ever created, including across the UAC relaunch.

#![windows_subsystem = "windows"]

use ramzero::ui::{self, GuiOptions};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

fn main() -> ExitCode {
    // There is no stderr to read, so surface panics and errors in a message box.
    // Only the first one: the box pumps messages, so a panic in a timer or paint handler could
    // otherwise recurse, and a second thread could stack another box on top.
    static REPORTED: AtomicBool = AtomicBool::new(false);
    std::panic::set_hook(Box::new(|info| {
        if !REPORTED.swap(true, Ordering::SeqCst) {
            ui::error_box(&format!("RamZero crashed:\n\n{info}"));
        }
    }));

    // `std::env::args` would panic on an argument that is not valid Unicode.
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    match GuiOptions::parse(&args).and_then(ui::run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ui::error_box(&format!("RamZero could not start:\n\n{e}"));
            ExitCode::FAILURE
        }
    }
}
