#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Entry point for the native Rust ASTAT Windows client.

fn main() {
    if let Err(err) = astat_windows_native::app::run() {
        eprintln!("astat-windows-native failed: {err}");
        std::process::exit(1);
    }
}
