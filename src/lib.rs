//! # RamZero Core Library
//!
//! Zero-dependency, near-zero-footprint Windows memory inspection, single-syscall
//! process analysis, and multi-stage Native API memory reclamation engine.
//! The engine is UI-agnostic; [`ui`] is the native window and tray front end built on top of it.

pub mod cli;
pub mod config;
pub mod engine;
pub mod error;
pub mod format;
pub mod history;
pub mod json;
pub mod ui;
pub mod winapi;
