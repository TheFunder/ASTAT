#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Entry point for the native Rust ASTAT Windows client.

use astat_windows_native::ipc::ServiceIpcClient;
use astat_windows_native::model::APP_VERSION;
use astat_windows_native::single_instance::{self, AcquireOutcome, CliArgs};

fn main() {
    let args = CliArgs::from_env();

    if args.show_version {
        println!("ASTAT {APP_VERSION}");
        return;
    }

    // Uninstall / emergency recovery hook: disengage persistent WFP Kill Switch
    // cleanly BEFORE acquiring the single-instance lock or initializing GPU UI.
    if args.disengage_ks {
        match ServiceIpcClient::shared().disengage_kill_switch() {
            Ok(true) => {
                println!("[ASTAT] Kill Switch (WFP) disengaged.");
                return;
            }
            Ok(false) => {
                eprintln!("[ASTAT] Kill Switch disengage reported still engaged.");
                std::process::exit(1);
            }
            Err(err) => {
                eprintln!("[ASTAT] Kill Switch disengage failed: {err}");
                std::process::exit(1);
            }
        }
    }

    // Enforce single running instance before the core engine touches proxy/WinDivert state.
    let _instance_guard = match single_instance::acquire() {
        AcquireOutcome::Acquired(guard) => guard,
        AcquireOutcome::AlreadyRunning => {
            if !args.start_minimized {
                let _ = single_instance::wake_existing_instance();
            }
            return;
        }
        AcquireOutcome::Error(err) => {
            eprintln!("astat-windows-native single-instance lock failed: {err}");
            std::process::exit(1);
        }
    };

    if let Err(err) = astat_windows_native::app::run(args.start_minimized) {
        eprintln!("astat-windows-native failed: {err}");
        std::process::exit(1);
    }
}
