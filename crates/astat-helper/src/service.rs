use std::path::Path;
use std::process::{Child, Command, Stdio};

/// Windows SCM service name.
pub const SERVICE_NAME: &str = "ASTATHelper";

/// Human-readable service display name.
pub const SERVICE_DISPLAY_NAME: &str = "ASTAT Helper Service";

/// Service description shown in Services MMC.
pub const SERVICE_DESCRIPTION: &str =
    "Least-privilege network helper for ASTAT (process supervision and dynamic WFP Kill Switch).";

/// Registry location where the authorized interactive client SID is stored (SYSTEM/Admin writable only).
#[cfg(windows)]
const HELPER_REG_KEY: &str = r"SOFTWARE\ASTAT\Helper";
#[cfg(windows)]
const HELPER_REG_SID_VALUE: &str = "AllowedUserSid";

/// Supervises `citrus.exe` and `winws2.exe` inside a Windows Job Object configured with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so children never survive helper termination/crash.
pub struct ProcessSupervisor {
    citrus: Option<Child>,
    zapret: Option<Child>,
    #[cfg(windows)]
    job: Option<imp::KillOnCloseJob>,
}

impl ProcessSupervisor {
    pub fn new() -> Self {
        Self {
            citrus: None,
            zapret: None,
            #[cfg(windows)]
            job: imp::KillOnCloseJob::new().ok(),
        }
    }

    pub fn citrus_pid(&mut self) -> Option<u32> {
        refresh_child_pid(&mut self.citrus)
    }

    pub fn zapret_pid(&mut self) -> Option<u32> {
        refresh_child_pid(&mut self.zapret)
    }

    pub fn start_citrus(&mut self, exe_path: &Path, config_path: &Path) -> Result<u32, String> {
        let _ = self.stop_citrus();
        let mut cmd = Command::new(exe_path);
        cmd.arg("-f").arg(config_path);
        if let Some(dir) = exe_path.parent() {
            cmd.current_dir(dir);
        }
        let child = spawn_supervised(&mut cmd, self.job_ref())?;
        let pid = child.id();
        self.citrus = Some(child);
        Ok(pid)
    }

    pub fn stop_citrus(&mut self) -> bool {
        stop_child(&mut self.citrus)
    }

    pub fn start_zapret(
        &mut self,
        exe_path: &Path,
        zapret_dir: &Path,
        args: &[String],
    ) -> Result<u32, String> {
        let _ = self.stop_zapret();
        let mut cmd = Command::new(exe_path);
        cmd.args(args).current_dir(zapret_dir);
        let child = spawn_supervised(&mut cmd, self.job_ref())?;
        let pid = child.id();
        self.zapret = Some(child);
        Ok(pid)
    }

    pub fn stop_zapret(&mut self) -> bool {
        stop_child(&mut self.zapret)
    }

    pub fn stop_all(&mut self) {
        let _ = self.stop_citrus();
        let _ = self.stop_zapret();
    }

    #[cfg(windows)]
    fn job_ref(&self) -> Option<&imp::KillOnCloseJob> {
        self.job.as_ref()
    }

    #[cfg(not(windows))]
    fn job_ref(&self) -> Option<&()> {
        None
    }
}

impl Default for ProcessSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ProcessSupervisor {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn refresh_child_pid(slot: &mut Option<Child>) -> Option<u32> {
    if let Some(child) = slot.as_mut() {
        match child.try_wait() {
            Ok(None) => return Some(child.id()),
            Ok(Some(_)) | Err(_) => {
                *slot = None;
            }
        }
    }
    None
}

fn stop_child(slot: &mut Option<Child>) -> bool {
    if let Some(mut child) = slot.take() {
        let was_running = matches!(child.try_wait(), Ok(None));
        if was_running {
            let _ = child.kill();
        }
        let _ = child.wait();
        return was_running;
    }
    false
}

#[cfg(windows)]
fn spawn_supervised(cmd: &mut Command, job: Option<&imp::KillOnCloseJob>) -> Result<Child, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn child process: {e}"))?;

    if let Some(j) = job {
        if let Err(err) = j.assign_child(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("failed to assign child to Job Object: {err}"));
        }
    }

    Ok(child)
}

#[cfg(not(windows))]
fn spawn_supervised(cmd: &mut Command, _job: Option<&()>) -> Result<Child, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn child process: {e}"))
}

/// Registers, configures, and starts the `ASTATHelper` Windows service.
pub fn install_service(user_sid: Option<&str>) -> Result<(), String> {
    #[cfg(windows)]
    {
        imp::install_service(user_sid)
    }
    #[cfg(not(windows))]
    {
        let _ = user_sid;
        Err("SCM service installation is only supported on Windows".to_string())
    }
}

/// Stops and deletes the `ASTATHelper` Windows service and removes its registry config.
pub fn uninstall_service() -> Result<(), String> {
    #[cfg(windows)]
    {
        imp::uninstall_service()
    }
    #[cfg(not(windows))]
    {
        Err("SCM service removal is only supported on Windows".to_string())
    }
}

/// Runs inside the Windows Service Control Manager dispatcher.
/// Returns `Ok(true)` if handled by SCM, `Ok(false)` if not launched by SCM.
pub fn run_as_scm_service<F>(run_server: F) -> Result<bool, String>
where
    F: FnOnce(Option<String>, std::sync::Arc<std::sync::atomic::AtomicBool>) -> Result<(), String>
        + Send
        + 'static,
{
    #[cfg(windows)]
    {
        imp::run_as_scm_service(run_server)
    }
    #[cfg(not(windows))]
    {
        let _ = run_server;
        Ok(false)
    }
}

/// Reads the persisted authorized interactive user SID from `HKLM\SOFTWARE\ASTAT\Helper`.
pub fn load_allowed_user_sid() -> Option<String> {
    #[cfg(windows)]
    {
        imp::read_allowed_sid_reg()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
        ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS, HANDLE,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE,
        REG_SZ,
    };
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
        CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        StartServiceW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS,
        SC_MANAGER_CONNECT, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
        SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW,
        SERVICE_NO_CHANGE, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_WIN32_OWN_PROCESS,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_TABLE_ENTRYW,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::pipe::{is_valid_sid, wake_pipe_listener};

    const SERVICE_ALL_ACCESS: u32 = 0xF01FF;

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct KillOnCloseJob(HANDLE);
    unsafe impl Send for KillOnCloseJob {}
    unsafe impl Sync for KillOnCloseJob {}

    impl KillOnCloseJob {
        pub fn new() -> Result<Self, String> {
            unsafe {
                let job = CreateJobObjectW(null(), null());
                if job.is_null() {
                    return Err(format!("CreateJobObjectW failed: {}", GetLastError()));
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 {
                    let err = GetLastError();
                    CloseHandle(job);
                    return Err(format!("SetInformationJobObject failed: {err}"));
                }
                Ok(Self(job))
            }
        }

        pub fn assign_child(&self, child: &Child) -> Result<(), String> {
            unsafe {
                let proc_handle = child.as_raw_handle() as HANDLE;
                let ok = AssignProcessToJobObject(self.0, proc_handle);
                if ok == 0 {
                    return Err(format!("AssignProcessToJobObject failed: {}", GetLastError()));
                }
                Ok(())
            }
        }
    }

    impl Drop for KillOnCloseJob {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn current_exe_path() -> Result<String, String> {
        let mut buf = vec![0u16; 1024];
        let len = unsafe { GetModuleFileNameW(null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
        if len == 0 || (len as usize) >= buf.len() {
            return Err(format!(
                "GetModuleFileNameW failed: {}",
                unsafe { GetLastError() }
            ));
        }
        Ok(String::from_utf16_lossy(&buf[..len as usize]))
    }

    fn current_process_user_sid() -> Option<String> {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return None;
            }
            let mut needed: u32 = 0;
            let _ = GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
            if needed == 0 {
                CloseHandle(token);
                return None;
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            );
            CloseHandle(token);
            if ok == 0 {
                return None;
            }
            let user = &*(buf.as_ptr().cast::<TOKEN_USER>());
            let mut sid_str: *mut u16 = null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut sid_str) == 0 || sid_str.is_null() {
                return None;
            }
            let mut len = 0usize;
            while *sid_str.add(len) != 0 {
                len += 1;
            }
            let out = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str, len));
            LocalFree(sid_str.cast::<c_void>());
            Some(out)
        }
    }

    fn write_allowed_sid_reg(sid: &str) -> Result<(), String> {
        let key_w = to_wide(HELPER_REG_KEY);
        let val_w = to_wide(HELPER_REG_SID_VALUE);
        let data_w = to_wide(sid);
        unsafe {
            let mut hkey: HKEY = null_mut();
            let rc = RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                key_w.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null(),
                &mut hkey,
                null_mut(),
            );
            if rc != 0 {
                return Err(format!("RegCreateKeyExW failed: {rc}"));
            }
            let rc2 = RegSetValueExW(
                hkey,
                val_w.as_ptr(),
                0,
                REG_SZ,
                data_w.as_ptr().cast::<u8>(),
                (data_w.len() * 2) as u32,
            );
            RegCloseKey(hkey);
            if rc2 != 0 {
                return Err(format!("RegSetValueExW failed: {rc2}"));
            }
            Ok(())
        }
    }

    pub fn read_allowed_sid_reg() -> Option<String> {
        let key_w = to_wide(HELPER_REG_KEY);
        let val_w = to_wide(HELPER_REG_SID_VALUE);
        unsafe {
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                return None;
            }
            let mut ty: u32 = 0;
            let mut buf = vec![0u16; 256];
            let mut bytes = (buf.len() * 2) as u32;
            let rc = RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                null_mut(),
                &mut ty,
                buf.as_mut_ptr().cast::<u8>(),
                &mut bytes,
            );
            RegCloseKey(hkey);
            if rc != 0 || ty != REG_SZ {
                return None;
            }
            let words = (bytes as usize) / 2;
            let end = buf[..words].iter().position(|&c| c == 0).unwrap_or(words);
            let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
            if is_valid_sid(&s) {
                Some(s)
            } else {
                None
            }
        }
    }

    fn delete_helper_reg() {
        let key_w = to_wide(HELPER_REG_KEY);
        unsafe {
            let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, key_w.as_ptr());
        }
    }

    struct ScHandle(SC_HANDLE);
    impl Drop for ScHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    fn configure_service_meta(svc: SC_HANDLE) {
        let mut desc_w = to_wide(SERVICE_DESCRIPTION);
        let desc = SERVICE_DESCRIPTIONW {
            lpDescription: desc_w.as_mut_ptr(),
        };
        unsafe {
            let _ = ChangeServiceConfig2W(
                svc,
                SERVICE_CONFIG_DESCRIPTION,
                (&desc as *const SERVICE_DESCRIPTIONW).cast::<c_void>(),
            );
        }

        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 15_000,
            },
        ];
        let failure = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: null_mut(),
            lpCommand: null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        unsafe {
            let _ = ChangeServiceConfig2W(
                svc,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                (&failure as *const SERVICE_FAILURE_ACTIONSW).cast::<c_void>(),
            );
        }
    }

    pub fn install_service(user_sid: Option<&str>) -> Result<(), String> {
        let resolved_sid = match user_sid.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => {
                if !is_valid_sid(s) {
                    return Err(format!("invalid user SID: {s}"));
                }
                Some(s.to_string())
            }
            None => current_process_user_sid().filter(|s| is_valid_sid(s)),
        };

        if let Some(ref sid) = resolved_sid {
            write_allowed_sid_reg(sid)?;
        }

        let exe = current_exe_path()?;
        let bin_path = format!("\"{exe}\" --service");
        let svc_name_w = to_wide(SERVICE_NAME);
        let disp_name_w = to_wide(SERVICE_DISPLAY_NAME);
        let bin_path_w = to_wide(&bin_path);

        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS);
            if scm.is_null() {
                return Err(format!(
                    "OpenSCManagerW failed (run elevated as Administrator): {}",
                    GetLastError()
                ));
            }
            let scm = ScHandle(scm);

            let created = CreateServiceW(
                scm.0,
                svc_name_w.as_ptr(),
                disp_name_w.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin_path_w.as_ptr(),
                null(),
                null_mut(),
                null(),
                null(), // LocalSystem
                null(),
            );

            let svc = if !created.is_null() {
                ScHandle(created)
            } else {
                let err = GetLastError();
                if err != ERROR_SERVICE_EXISTS {
                    return Err(format!("CreateServiceW failed: {err}"));
                }
                let existing = OpenServiceW(scm.0, svc_name_w.as_ptr(), SERVICE_ALL_ACCESS);
                if existing.is_null() {
                    return Err(format!("OpenServiceW failed: {}", GetLastError()));
                }
                let existing = ScHandle(existing);
                let ok = ChangeServiceConfigW(
                    existing.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin_path_w.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                    disp_name_w.as_ptr(),
                );
                if ok == 0 {
                    return Err(format!("ChangeServiceConfigW failed: {}", GetLastError()));
                }
                existing
            };

            configure_service_meta(svc.0);

            if StartServiceW(svc.0, 0, null()) == 0 {
                let err = GetLastError();
                if err != ERROR_SERVICE_ALREADY_RUNNING {
                    return Err(format!("StartServiceW failed: {err}"));
                }
            }
            Ok(())
        }
    }

    pub fn uninstall_service() -> Result<(), String> {
        let svc_name_w = to_wide(SERVICE_NAME);
        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return Err(format!(
                    "OpenSCManagerW failed (run elevated as Administrator): {}",
                    GetLastError()
                ));
            }
            let scm = ScHandle(scm);

            let svc = OpenServiceW(scm.0, svc_name_w.as_ptr(), SERVICE_ALL_ACCESS);
            if svc.is_null() {
                let err = GetLastError();
                if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    delete_helper_reg();
                    return Ok(());
                }
                return Err(format!("OpenServiceW failed: {err}"));
            }
            let svc = ScHandle(svc);

            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let _ = ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status);

            for _ in 0..40 {
                if QueryServiceStatus(svc.0, &mut status) == 0 {
                    break;
                }
                if status.dwCurrentState == SERVICE_STOPPED {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }

            if DeleteService(svc.0) == 0 {
                let err = GetLastError();
                if err != ERROR_SERVICE_DOES_NOT_EXIST {
                    return Err(format!("DeleteService failed: {err}"));
                }
            }
        }
        delete_helper_reg();
        Ok(())
    }

    struct ScmContext {
        status_handle: SERVICE_STATUS_HANDLE,
        shutdown: Arc<AtomicBool>,
        runner: Option<Box<dyn FnOnce(Option<String>, Arc<AtomicBool>) -> Result<(), String> + Send>>,
    }

    // SERVICE_STATUS_HANDLE is an opaque SCM handle safe to synchronize via Mutex.
    unsafe impl Send for ScmContext {}

    static SCM_CTX: Mutex<Option<ScmContext>> = Mutex::new(None);

    unsafe fn report_status(handle: SERVICE_STATUS_HANDLE, state: u32, exit_code: u32, wait_hint: u32) {
        if handle.is_null() {
            return;
        }
        let controls = if state == SERVICE_START_PENDING {
            0
        } else {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        let _ = SetServiceStatus(handle, &status);
    }

    unsafe extern "system" fn service_ctrl_handler(
        ctrl: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match ctrl {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Ok(guard) = SCM_CTX.lock() {
                    if let Some(ctx) = guard.as_ref() {
                        report_status(ctx.status_handle, SERVICE_STOP_PENDING, 0, 5_000);
                        ctx.shutdown.store(true, Ordering::SeqCst);
                    }
                }
                wake_pipe_listener();
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name_w = to_wide(SERVICE_NAME);
        let status_handle =
            RegisterServiceCtrlHandlerExW(name_w.as_ptr(), Some(service_ctrl_handler), null_mut());
        if status_handle.is_null() {
            return;
        }

        let (shutdown, runner) = {
            let mut guard = match SCM_CTX.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            let Some(ctx) = guard.as_mut() else {
                return;
            };
            ctx.status_handle = status_handle;
            (ctx.shutdown.clone(), ctx.runner.take())
        };

        report_status(status_handle, SERVICE_START_PENDING, 0, 5_000);
        let allowed_sid = read_allowed_sid_reg();
        report_status(status_handle, SERVICE_RUNNING, 0, 0);

        let exit_code = match runner {
            Some(f) => match f(allowed_sid, shutdown) {
                Ok(()) => 0,
                Err(_) => 1,
            },
            None => 1,
        };

        report_status(status_handle, SERVICE_STOPPED, exit_code, 0);
    }

    pub fn run_as_scm_service<F>(run_server: F) -> Result<bool, String>
    where
        F: FnOnce(Option<String>, Arc<AtomicBool>) -> Result<(), String> + Send + 'static,
    {
        let shutdown = Arc::new(AtomicBool::new(false));
        {
            let mut guard = SCM_CTX
                .lock()
                .map_err(|_| "SCM context mutex poisoned".to_string())?;
            *guard = Some(ScmContext {
                status_handle: null_mut(),
                shutdown,
                runner: Some(Box::new(run_server)),
            });
        }

        let mut name_w = to_wide(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name_w.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: null_mut(),
                lpServiceProc: None,
            },
        ];

        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
                if let Ok(mut guard) = SCM_CTX.lock() {
                    *guard = None;
                }
                return Ok(false);
            }
            return Err(format!("StartServiceCtrlDispatcherW failed: {err}"));
        }
        Ok(true)
    }

    // Silence unused import warning when referenced only in service config constants.
    #[allow(dead_code)]
    const _CHECK_NO_CHANGE: u32 = SERVICE_NO_CHANGE;
}
