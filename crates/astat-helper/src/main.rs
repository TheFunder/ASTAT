mod pipe;
mod protocol;
mod service;
mod wfp;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use protocol::{
    helper_install_dir, validate_allowed_ips, validate_citrus_launch_in,
    validate_zapret_launch_in, HelperCommand, HelperRequest, HelperResponse, ResponseData,
    PIPE_NAME,
};
use service::ProcessSupervisor;
use wfp::WfpKillSwitch;

const HELPER_VERSION: &str = env!("CARGO_PKG_VERSION");

struct HelperState {
    supervisor: ProcessSupervisor,
    kill_switch: WfpKillSwitch,
    /// When running as the SCM LocalSystem service, process-launch & shutdown pipe commands
    /// are disabled so a medium-IL client can never use the pipe for LPE or service DoS.
    allow_process_launch: bool,
    allow_pipe_shutdown: bool,
}

impl HelperState {
    fn new(service_mode: bool) -> Self {
        Self {
            supervisor: ProcessSupervisor::new(),
            kill_switch: WfpKillSwitch::new(),
            allow_process_launch: !service_mode,
            allow_pipe_shutdown: !service_mode,
        }
    }

    fn handle(&mut self, req: HelperRequest, shutdown: &Arc<AtomicBool>) -> HelperResponse {
        let id = req.id;
        match req.command {
            HelperCommand::Ping => HelperResponse::ok(
                id,
                ResponseData::Pong {
                    version: HELPER_VERSION.to_string(),
                    pid: std::process::id(),
                    pipe: PIPE_NAME.to_string(),
                },
            ),
            HelperCommand::Status => {
                let ks = self.kill_switch.status();
                HelperResponse::ok(
                    id,
                    ResponseData::Status {
                        version: HELPER_VERSION.to_string(),
                        citrus_pid: self.supervisor.citrus_pid(),
                        zapret_pid: self.supervisor.zapret_pid(),
                        kill_switch_active: ks.active,
                        kill_switch_filter_count: ks.filter_count,
                        kill_switch_tunnel_luid: ks.tunnel_luid,
                        kill_switch_allowed_ips: ks.allowed_ips,
                    },
                )
            }
            HelperCommand::StartCitrus {
                exe_path,
                config_path,
            } => {
                if !self.allow_process_launch {
                    return HelperResponse::err(
                        id,
                        "start_citrus over pipe is disabled in service mode",
                    );
                }
                let install_dir = match helper_install_dir() {
                    Ok(d) => d,
                    Err(e) => return HelperResponse::err(id, e),
                };
                match validate_citrus_launch_in(&install_dir, &exe_path, &config_path, true) {
                    Ok((exe, cfg)) => match self.supervisor.start_citrus(&exe, &cfg) {
                        Ok(pid) => HelperResponse::ok(
                            id,
                            ResponseData::Started {
                                process: "citrus".to_string(),
                                pid,
                            },
                        ),
                        Err(e) => HelperResponse::err(id, e),
                    },
                    Err(e) => HelperResponse::err(id, e),
                }
            }
            HelperCommand::StopCitrus => {
                if !self.allow_process_launch {
                    return HelperResponse::err(
                        id,
                        "stop_citrus over pipe is disabled in service mode",
                    );
                }
                let was_running = self.supervisor.stop_citrus();
                HelperResponse::ok(
                    id,
                    ResponseData::Stopped {
                        process: "citrus".to_string(),
                        was_running,
                    },
                )
            }
            HelperCommand::StartZapret {
                exe_path,
                zapret_dir,
                args,
            } => {
                if !self.allow_process_launch {
                    return HelperResponse::err(
                        id,
                        "start_zapret over pipe is disabled in service mode",
                    );
                }
                let install_dir = match helper_install_dir() {
                    Ok(d) => d,
                    Err(e) => return HelperResponse::err(id, e),
                };
                match validate_zapret_launch_in(&install_dir, &exe_path, &zapret_dir, &args, true) {
                    Ok((exe, zdir, clean_args)) => {
                        match self.supervisor.start_zapret(&exe, &zdir, &clean_args) {
                            Ok(pid) => HelperResponse::ok(
                                id,
                                ResponseData::Started {
                                    process: "zapret".to_string(),
                                    pid,
                                },
                            ),
                            Err(e) => HelperResponse::err(id, e),
                        }
                    }
                    Err(e) => HelperResponse::err(id, e),
                }
            }
            HelperCommand::StopZapret => {
                if !self.allow_process_launch {
                    return HelperResponse::err(
                        id,
                        "stop_zapret over pipe is disabled in service mode",
                    );
                }
                let was_running = self.supervisor.stop_zapret();
                HelperResponse::ok(
                    id,
                    ResponseData::Stopped {
                        process: "zapret".to_string(),
                        was_running,
                    },
                )
            }
            HelperCommand::EnableKillSwitch {
                tunnel_luid,
                allowed_ips,
                allow_lan,
                allow_dhcp,
            } => match validate_allowed_ips(&allowed_ips) {
                Ok(rules) => {
                    match self
                        .kill_switch
                        .enable(tunnel_luid, &rules, allow_lan, allow_dhcp)
                    {
                        Ok(filter_count) => HelperResponse::ok(
                            id,
                            ResponseData::KillSwitch {
                                active: true,
                                filter_count,
                            },
                        ),
                        Err(e) => HelperResponse::err(id, e),
                    }
                }
                Err(e) => HelperResponse::err(id, e),
            },
            HelperCommand::DisableKillSwitch => {
                self.kill_switch.disable();
                HelperResponse::ok(
                    id,
                    ResponseData::KillSwitch {
                        active: false,
                        filter_count: 0,
                    },
                )
            }
            HelperCommand::Shutdown => {
                if !self.allow_pipe_shutdown {
                    return HelperResponse::err(
                        id,
                        "shutdown over pipe is disabled in service mode (use SCM stop)",
                    );
                }
                self.kill_switch.disable();
                self.supervisor.stop_all();
                shutdown.store(true, Ordering::SeqCst);
                HelperResponse::ok(id, ResponseData::ShuttingDown)
            }
        }
    }
}

fn run_server_loop(
    user_sid: Option<String>,
    shutdown: Arc<AtomicBool>,
    service_mode: bool,
) -> Result<(), String> {
    let state = Arc::new(Mutex::new(HelperState::new(service_mode)));
    let state_for_handler = Arc::clone(&state);
    let shutdown_for_handler = Arc::clone(&shutdown);

    let res = pipe::run_pipe_server(user_sid.as_deref(), shutdown, move |req| {
        match state_for_handler.lock() {
            Ok(mut guard) => guard.handle(req, &shutdown_for_handler),
            Err(_) => HelperResponse::err(req.id, "helper state mutex poisoned"),
        }
    });

    // Always clean up dynamic WFP filters and supervised child processes on exit.
    if let Ok(mut guard) = state.lock() {
        guard.kill_switch.disable();
        guard.supervisor.stop_all();
    }

    res
}

#[cfg(windows)]
mod console_ctrl {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

    static SHUTDOWN_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

    unsafe extern "system" fn handler(_ctrl_type: u32) -> i32 {
        if let Some(flag) = SHUTDOWN_FLAG.get() {
            flag.store(true, Ordering::SeqCst);
        }
        crate::pipe::wake_pipe_listener();
        1
    }

    pub fn install(flag: Arc<AtomicBool>) {
        let _ = SHUTDOWN_FLAG.set(flag);
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(handler), 1);
        }
    }
}

fn print_usage() {
    eprintln!(
        "astat-helper {HELPER_VERSION}\n\
         Usage:\n\
         \x20 astat-helper --console [--user-sid <SID>]\n\
         \x20 astat-helper --install-service [user_sid]\n\
         \x20 astat-helper --uninstall-service\n\
         \x20 astat-helper --service\n\
         \x20 astat-helper --version"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    match args.first().map(String::as_str) {
        Some("--version") => {
            println!("astat-helper {HELPER_VERSION}");
        }
        Some("--help") | Some("-h") => {
            print_usage();
        }
        Some("--console") => {
            let mut user_sid = service::load_allowed_user_sid();
            let mut idx = 1usize;
            while idx < args.len() {
                if (args[idx] == "--user-sid" || args[idx] == "--sid") && idx + 1 < args.len() {
                    user_sid = Some(args[idx + 1].clone());
                    idx += 2;
                } else {
                    eprintln!("Unknown argument: {}", args[idx]);
                    print_usage();
                    std::process::exit(2);
                }
            }
            let shutdown = Arc::new(AtomicBool::new(false));
            #[cfg(windows)]
            console_ctrl::install(Arc::clone(&shutdown));

            eprintln!("astat-helper {HELPER_VERSION} listening on {PIPE_NAME} (console mode)");
            if let Err(err) = run_server_loop(user_sid, shutdown, false) {
                eprintln!("astat-helper failed: {err}");
                std::process::exit(1);
            }
        }
        Some("--install-service") => {
            let sid = match args.get(1).map(String::as_str) {
                Some("--user-sid") | Some("--sid") => args.get(2).map(String::as_str),
                other => other,
            };
            if let Err(err) = service::install_service(sid) {
                eprintln!("Failed to install {} service: {err}", service::SERVICE_NAME);
                std::process::exit(1);
            }
            println!("Service {} installed and started.", service::SERVICE_NAME);
        }
        Some("--uninstall-service") => {
            if let Err(err) = service::uninstall_service() {
                eprintln!(
                    "Failed to uninstall {} service: {err}",
                    service::SERVICE_NAME
                );
                std::process::exit(1);
            }
            println!("Service {} uninstalled.", service::SERVICE_NAME);
        }
        Some("--service") | None => match service::run_as_scm_service(|sid, shutdown| {
            run_server_loop(sid, shutdown, true)
        }) {
            Ok(true) => {}
            Ok(false) => {
                print_usage();
                std::process::exit(2);
            }
            Err(err) => {
                eprintln!("SCM service error: {err}");
                std::process::exit(1);
            }
        },
        Some(other) => {
            eprintln!("Unknown argument: {other}");
            print_usage();
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_mode_blocks_process_launch_and_pipe_shutdown() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut state = HelperState::new(true);

        let r1 = state.handle(
            HelperRequest {
                id: 1,
                command: HelperCommand::StartCitrus {
                    exe_path: r"C:\Temp\citrus.exe".to_string(),
                    config_path: r"C:\Temp\citrus.json".to_string(),
                },
            },
            &shutdown,
        );
        assert!(!r1.ok);

        let r2 = state.handle(
            HelperRequest {
                id: 2,
                command: HelperCommand::StartZapret {
                    exe_path: r"C:\Temp\winws2.exe".to_string(),
                    zapret_dir: r"C:\Temp".to_string(),
                    args: vec!["--wf-tcp=443".to_string()],
                },
            },
            &shutdown,
        );
        assert!(!r2.ok);

        let r3 = state.handle(
            HelperRequest {
                id: 3,
                command: HelperCommand::Shutdown,
            },
            &shutdown,
        );
        assert!(!r3.ok);
        assert!(!shutdown.load(Ordering::SeqCst));

        let r_ping = state.handle(
            HelperRequest {
                id: 4,
                command: HelperCommand::Ping,
            },
            &shutdown,
        );
        assert!(r_ping.ok);
    }
}
