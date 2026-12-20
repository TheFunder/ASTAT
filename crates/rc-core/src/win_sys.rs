use std::sync::atomic::{AtomicBool, Ordering};

use crate::{APP_DISPLAY_NAME, CLASH_API_ADDR, clash_api_secret, MIXED_PROXY_PORT};

static PROXY_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Synchronous TCP emergency teardown of Citrus TUN (`PATCH /configs` -> `tun.enable: false`
/// and `DELETE /connections`) safe to run inside panic hooks, console control handlers, and exit paths.
fn emergency_sync_disable_tun() {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let Ok(addr) = CLASH_API_ADDR.parse::<SocketAddr>() else {
        return;
    };
    let secret = clash_api_secret();
    let patch_body = "{\"tun\":{\"enable\":false}}";
    let req1 = format!(
        "PATCH /configs HTTP/1.1\r\nHost: {CLASH_API_ADDR}\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{patch_body}",
        patch_body.len()
    );
    if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(180)) {
        let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
        let _ = s.set_read_timeout(Some(Duration::from_millis(450)));
        let _ = s.write_all(req1.as_bytes());
        let _ = s.flush();
        let mut ack = [0u8; 256];
        let _ = s.read(&mut ack);
    }
    let req2 = format!(
        "DELETE /connections HTTP/1.1\r\nHost: {CLASH_API_ADDR}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n"
    );
    if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(150)) {
        let _ = s.set_write_timeout(Some(Duration::from_millis(150)));
        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
        let _ = s.write_all(req2.as_bytes());
        let _ = s.flush();
        let mut ack = [0u8; 128];
        let _ = s.read(&mut ack);
    }
}

fn terminate_pid_if_alive(pid: u32, expected_exe: &str) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        imp::terminate_pid(pid, expected_exe);
    }
    #[cfg(not(windows))]
    {
        let _ = expected_exe;
    }
}

/// Panic-safe, signal-safe & exit-safe rollback for Windows System Proxy settings,
/// active Citrus TUN routes, and child processes (`citrus.exe`, `winws2.exe`).
pub fn emergency_cleanup() {
    emergency_sync_disable_tun();
    if PROXY_ACTIVE.swap(false, Ordering::SeqCst) {
        let _ = disable_system_proxy();
    } else {
        cleanup_stale_proxy_on_startup();
    }
    let citrus_pid = CITRUS_PID.swap(0, Ordering::SeqCst);
    let zapret_pid = ZAPRET_PID.swap(0, Ordering::SeqCst);
    if citrus_pid != 0 || zapret_pid != 0 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        terminate_pid_if_alive(citrus_pid, "citrus.exe");
        terminate_pid_if_alive(zapret_pid, "winws2.exe");
    }
    remove_runtime_citrus_config();
}

/// Deletes temporary `runtime/citrus.json` (and any `.tmp`) so credentials don't linger at rest.
pub fn remove_runtime_citrus_config() {
    let p = crate::paths::citrus_runtime_config();
    let _ = std::fs::remove_file(&p);
    let _ = std::fs::remove_file(p.with_extension("json.tmp"));
}

/// Resolves a system executable strictly inside `%SystemRoot%\System32` via `GetSystemDirectoryW`
/// to eliminate app-directory binary shadowing when running elevated.
pub(crate) fn system32_exe(exe_name: &str) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        imp::system32_exe(exe_name)
    }
    #[cfg(not(windows))]
    {
        std::path::PathBuf::from(exe_name)
    }
}

static CITRUS_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static ZAPRET_PID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static POWER_CB: std::sync::Mutex<Option<std::sync::Arc<dyn Fn(bool) + Send + Sync>>> =
    std::sync::Mutex::new(None);

/// Registers a callback invoked on Windows suspend (`false`) and wake/resume (`true`).
pub fn register_power_callback(cb: std::sync::Arc<dyn Fn(bool) + Send + Sync>) {
    if let Ok(mut guard) = POWER_CB.lock() {
        *guard = Some(cb);
    }
}

#[cfg(windows)]
fn notify_power_event(resumed: bool) {
    if let Ok(guard) = POWER_CB.lock() {
        if let Some(cb) = guard.as_ref() {
            cb(resumed);
        }
    }
}

pub fn set_tracked_citrus_pid(pid: u32) {
    CITRUS_PID.store(pid, Ordering::SeqCst);
}

pub fn set_tracked_zapret_pid(pid: u32) {
    ZAPRET_PID.store(pid, Ordering::SeqCst);
}

/// Registers OS shutdown / logoff / Ctrl+C console control cleanup on Windows.
pub fn install_shutdown_handler() {
    #[cfg(windows)]
    {
        imp::install_console_ctrl_handler();
    }
}

/// Returns whether zero-delay Windows Task Scheduler autostart is enabled.
pub fn is_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        imp::is_autostart_enabled()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Enables or disables zero-delay Windows logon autostart (`ASTATAutostart` Task Scheduler task).
pub fn set_autostart(enable: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        imp::set_autostart(enable)
    }
    #[cfg(not(windows))]
    {
        let _ = enable;
        Ok(())
    }
}

/// Launches the downloaded Inno Setup update installer in silent upgrade + auto-restart mode.
/// Re-verifies version (`tag > APP_VERSION`), path confinement, PE header, and SHA-256 right before spawn (TOCTOU defense).
pub fn launch_update_installer(
    installer_path: &str,
    tag: &str,
    expected_sha256: Option<&str>,
) -> Result<(), String> {
    if crate::telemetry::parse_semver(tag) <= crate::telemetry::parse_semver(crate::APP_VERSION) {
        return Err("Установка более старой или текущей версии заблокирована.".to_string());
    }
    let expected = expected_sha256
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| "Отсутствует контрольная сумма SHA-256 установщика.".to_string())?;

    let updates_dir = crate::paths::runtime_dir().join("updates");
    let canon_dir = std::fs::canonicalize(&updates_dir)
        .map_err(|_| "Папка обновлений недоступна".to_string())?;
    let canon_file = std::fs::canonicalize(installer_path)
        .map_err(|_| "Файл установщика обновления не найден".to_string())?;
    let is_exe = canon_file
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if !canon_file.is_file() || !is_exe || !canon_file.starts_with(&canon_dir) {
        return Err("Некорректный путь к установщику обновления".to_string());
    }
    let meta = std::fs::metadata(&canon_file)
        .map_err(|_| "Не удалось прочитать метаданные установщика".to_string())?;
    if meta.len() < 1_000_000 {
        return Err("Файл установщика повреждён или неполный".to_string());
    }
    let actual_sha = crate::telemetry::verify_pe_and_sha256_sync(&canon_file)
        .map_err(|_| "Не удалось проверить целостность установщика".to_string())?;
    if !actual_sha.eq_ignore_ascii_case(expected) {
        let _ = std::fs::remove_file(&canon_file);
        return Err("Контрольная сумма SHA-256 установщика изменилась — запуск отменён.".to_string());
    }

    #[cfg(windows)]
    {
        if is_elevated() {
            use std::process::Command;
            Command::new(&canon_file)
                .args([
                    "/SP-",
                    "/SILENT",
                    "/CLOSEAPPLICATIONS",
                    "/RESTARTAPPLICATIONS",
                ])
                .spawn()
                .map_err(|e| format!("Не удалось запустить установщик обновления: {e}"))?;
            Ok(())
        } else {
            imp::launch_elevated_installer(&canon_file)
        }
    }
    #[cfg(not(windows))]
    {
        Err("Доступно только в поддерживаемой настольной системе".to_string())
    }
}

/// Clears stale `ProxyEnable` on cold start if it points to our local proxy port (`127.0.0.1:17890`),
/// protecting users whose previous session ended due to OS reboot or BSOD.
pub fn cleanup_stale_proxy_on_startup() {
    #[cfg(windows)]
    {
        if let Some((enabled, server)) = imp::read_system_proxy() {
            let expected = format!("127.0.0.1:{MIXED_PROXY_PORT}");
            if enabled && server.contains(&expected) {
                let _ = imp::disable_system_proxy();
            }
        }
    }
}

pub fn enable_system_proxy() -> Result<(), String> {
    #[cfg(windows)]
    {
        let addr = format!("127.0.0.1:{MIXED_PROXY_PORT}");
        imp::enable_system_proxy(&addr)?;
        PROXY_ACTIVE.store(true, Ordering::SeqCst);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

pub fn disable_system_proxy() -> Result<(), String> {
    #[cfg(windows)]
    {
        let res = imp::disable_system_proxy();
        PROXY_ACTIVE.store(false, Ordering::SeqCst);
        res
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        imp::is_elevated()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn relaunch_elevated() -> Result<(), String> {
    #[cfg(windows)]
    {
        imp::relaunch_elevated()
    }
    #[cfg(not(windows))]
    {
        Err("Доступно только в поддерживаемой настольной системе".to_string())
    }
}

/// Acquires the named single-instance Mutex.
/// If another instance is already running, focuses its main window (`APP_DISPLAY_NAME`) and returns `None`.
pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    #[cfg(windows)]
    {
        imp::acquire_single_instance(APP_DISPLAY_NAME)
    }
    #[cfg(not(windows))]
    {
        Some(SingleInstanceGuard { _raw: 0 })
    }
}

/// Releases the held single-instance mutex so an elevated child process can acquire it cleanly.
pub fn release_single_instance() {
    #[cfg(windows)]
    {
        imp::release_single_instance();
    }
}

/// Re-acquires the single-instance mutex if an elevated relaunch failed or was cancelled.
pub fn reacquire_single_instance() {
    #[cfg(windows)]
    {
        let _ = imp::acquire_single_instance(APP_DISPLAY_NAME);
    }
}

/// Restores and brings the main window to foreground (e.g. from system tray).
pub fn show_main_window() {
    #[cfg(windows)]
    {
        imp::focus_window_by_title(APP_DISPLAY_NAME);
    }
}

/// Requests Windows 11 native DWM rounded corners (`DWMWCP_ROUND = 2`) for the undecorated main window.
pub fn apply_window_rounding() {
    #[cfg(windows)]
    {
        imp::apply_window_rounding(APP_DISPLAY_NAME);
    }
}

/// Opens a directory in Windows Explorer.
pub fn open_folder(path: &std::path::Path) {
    #[cfg(windows)]
    {
        imp::open_folder(path);
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

pub struct SingleInstanceGuard {
    _raw: usize,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        release_single_instance();
        self._raw = 0;
    }
}

/// Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) ensuring all child processes
/// (`citrus.exe`, `winws2.exe`) terminate immediately when the app exits or crashes.
pub struct ProcessJob {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

unsafe impl Send for ProcessJob {}
unsafe impl Sync for ProcessJob {}

impl ProcessJob {
    pub fn new() -> Result<Self, String> {
        #[cfg(windows)]
        {
            imp::create_kill_on_close_job().map(|handle| Self { handle })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {})
        }
    }

    pub fn assign(&self, child: &std::process::Child) -> Result<(), String> {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            imp::assign_to_job(
                self.handle,
                child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE,
            )
        }
        #[cfg(not(windows))]
        {
            let _ = child;
            Ok(())
        }
    }
}

#[cfg(windows)]
impl Drop for ProcessJob {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::iter::once;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    use std::sync::Once;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, INVALID_HANDLE_VALUE,
        LPARAM, LRESULT, WPARAM,
    };
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegCloseKey,
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows_sys::Win32::System::Threading::{
        CreateMutexW, GetCurrentProcess, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, QueryFullProcessImageNameW,
        TerminateProcess,
    };
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, FindWindowW, GetMessageW, MSG,
        PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND, RegisterClassW, SW_RESTORE,
        SW_SHOW, SetForegroundWindow, ShowWindow, TranslateMessage, WM_ENDSESSION,
        WM_POWERBROADCAST, WM_QUERYENDSESSION, WNDCLASSW, WS_OVERLAPPED,
    };

    use super::SingleInstanceGuard;

    const INTERNET_SETTINGS_KEY: &str =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lpbuffer: *mut u16, usize: u32) -> u32;
    }

    pub fn system32_exe(exe_name: &str) -> std::path::PathBuf {
        let mut buf = [0u16; 520];
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        let base = if len > 0 && len < buf.len() {
            std::path::PathBuf::from(String::from_utf16_lossy(&buf[..len]))
        } else {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
            std::path::PathBuf::from(root).join("System32")
        };
        base.join(exe_name)
    }

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            hinternet: *mut core::ffi::c_void,
            dwoption: u32,
            lpbuffer: *mut core::ffi::c_void,
            dwbufferlength: u32,
        ) -> i32;
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: HWND,
            dwattribute: u32,
            pvattribute: *const core::ffi::c_void,
            cbattribute: u32,
        ) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(once(0)).collect()
    }

    fn notify_wininet() {
        unsafe {
            InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
            InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
        }
    }

    pub fn read_system_proxy() -> Option<(bool, String)> {
        unsafe {
            let subkey = wide(INTERNET_SETTINGS_KEY);
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                return None;
            }

            let val_en = wide("ProxyEnable");
            let mut ty: u32 = 0;
            let mut dword: u32 = 0;
            let mut size = size_of::<u32>() as u32;
            let enabled = RegQueryValueExW(
                hkey,
                val_en.as_ptr(),
                null_mut(),
                &mut ty,
                (&mut dword as *mut u32).cast::<u8>(),
                &mut size,
            ) == 0
                && dword != 0;

            let val_srv = wide("ProxyServer");
            let mut buf = vec![0u16; 512];
            let mut bytes = (buf.len() * 2) as u32;
            let mut server = String::new();
            if RegQueryValueExW(
                hkey,
                val_srv.as_ptr(),
                null_mut(),
                &mut ty,
                buf.as_mut_ptr().cast::<u8>(),
                &mut bytes,
            ) == 0
            {
                let words = (bytes as usize) / 2;
                let end = buf[..words].iter().position(|&c| c == 0).unwrap_or(words);
                server = String::from_utf16_lossy(&buf[..end]);
            }

            RegCloseKey(hkey);
            Some((enabled, server))
        }
    }

    pub fn enable_system_proxy(addr: &str) -> Result<(), String> {
        unsafe {
            let subkey = wide(INTERNET_SETTINGS_KEY);
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) != 0 {
                return Err("Не удалось открыть ветку реестра Internet Settings".to_string());
            }

            let k_srv = wide("ProxyServer");
            let v_srv = wide(addr);
            let s1 = RegSetValueExW(
                hkey,
                k_srv.as_ptr(),
                0,
                REG_SZ,
                v_srv.as_ptr().cast::<u8>(),
                (v_srv.len() * 2) as u32,
            );

            let k_ov = wide("ProxyOverride");
            let v_ov = wide("localhost;127.*;10.*;172.16.*;192.168.*;<local>");
            let _ = RegSetValueExW(
                hkey,
                k_ov.as_ptr(),
                0,
                REG_SZ,
                v_ov.as_ptr().cast::<u8>(),
                (v_ov.len() * 2) as u32,
            );

            let k_en = wide("ProxyEnable");
            let val: u32 = 1;
            let s2 = RegSetValueExW(
                hkey,
                k_en.as_ptr(),
                0,
                REG_DWORD,
                (&val as *const u32).cast::<u8>(),
                size_of::<u32>() as u32,
            );

            RegCloseKey(hkey);
            notify_wininet();

            if s1 != 0 || s2 != 0 {
                return Err("Не удалось записать параметры системного прокси".to_string());
            }
            Ok(())
        }
    }

    pub fn disable_system_proxy() -> Result<(), String> {
        unsafe {
            let subkey = wide(INTERNET_SETTINGS_KEY);
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) != 0 {
                return Err("Не удалось открыть ветку реестра Internet Settings".to_string());
            }
            let k_en = wide("ProxyEnable");
            let val: u32 = 0;
            let status = RegSetValueExW(
                hkey,
                k_en.as_ptr(),
                0,
                REG_DWORD,
                (&val as *const u32).cast::<u8>(),
                size_of::<u32>() as u32,
            );
            RegCloseKey(hkey);
            notify_wininet();
            if status != 0 {
                return Err("Не удалось отключить системный прокси".to_string());
            }
            Ok(())
        }
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elev: TOKEN_ELEVATION = zeroed();
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elev as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elev.TokenIsElevated != 0
        }
    }

    pub fn relaunch_elevated() -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| format!("Путь exe не найден: {e}"))?;
        let verb = wide("runas");
        let file = wide(&exe.to_string_lossy());
        let rc = unsafe { ShellExecuteW(null_mut(), verb.as_ptr(), file.as_ptr(), null(), null(), SW_SHOW) };
        if (rc as isize) <= 32 {
            return Err("Перезапуск от имени администратора отклонён".to_string());
        }
        Ok(())
    }

    pub fn launch_elevated_installer(path: &std::path::Path) -> Result<(), String> {
        let verb = wide("runas");
        let file = wide(&path.to_string_lossy());
        let args = wide("/SP- /SILENT /CLOSEAPPLICATIONS /RESTARTAPPLICATIONS");
        let rc = unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                args.as_ptr(),
                null(),
                SW_SHOW,
            )
        };
        if (rc as isize) <= 32 {
            return Err("Запуск установщика от имени администратора отклонён".to_string());
        }
        Ok(())
    }

    pub fn focus_window_by_title(window_title: &str) {
        unsafe {
            let title = wide(window_title);
            let hwnd = FindWindowW(null(), title.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
    }

    pub fn apply_window_rounding(window_title: &str) {
        unsafe {
            let title = wide(window_title);
            let hwnd = FindWindowW(null(), title.as_ptr());
            if !hwnd.is_null() {
                let pref: u32 = 2; // DWMWCP_ROUND
                DwmSetWindowAttribute(
                    hwnd,
                    33, // DWMWA_WINDOW_CORNER_PREFERENCE
                    (&pref as *const u32).cast(),
                    size_of::<u32>() as u32,
                );
            }
        }
    }

    pub fn open_folder(path: &std::path::Path) {
        let verb = wide("open");
        let file = wide(&path.to_string_lossy());
        unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                null(),
                null(),
                SW_SHOW,
            );
        }
    }

    static SINGLE_INSTANCE_HANDLE: AtomicUsize = AtomicUsize::new(0);

    pub fn acquire_single_instance(window_title: &str) -> Option<SingleInstanceGuard> {
        release_single_instance();
        unsafe {
            let name = wide("Local\\RemontyashRelay_SingleInstance_v2");
            let handle = CreateMutexW(null(), 1, name.as_ptr());
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Some(SingleInstanceGuard { _raw: 0 });
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                focus_window_by_title(window_title);
                return None;
            }
            SINGLE_INSTANCE_HANDLE.store(handle as usize, Ordering::SeqCst);
            Some(SingleInstanceGuard {
                _raw: handle as usize,
            })
        }
    }

    pub fn release_single_instance() {
        let raw = SINGLE_INSTANCE_HANDLE.swap(0, Ordering::SeqCst);
        if raw != 0 {
            unsafe {
                CloseHandle(raw as HANDLE);
            }
        }
    }

    pub fn create_kill_on_close_job() -> Result<HANDLE, String> {
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return Err("Не удалось создать системный Job Object".to_string());
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(job);
                return Err("Не удалось настроить JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE".to_string());
            }
            Ok(job)
        }
    }

    pub fn assign_to_job(job: HANDLE, proc_handle: HANDLE) -> Result<(), String> {
        unsafe {
            if AssignProcessToJobObject(job, proc_handle) == 0 {
                return Err("Не удалось привязать дочерний процесс к Job Object".to_string());
            }
            Ok(())
        }
    }

    const AUTOSTART_TASK_NAME: &str = "ASTATAutostart";
    const LEGACY_AUTOSTART_TASK_NAME: &str = "RemontyashRelayAutostart";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub fn terminate_pid(pid: u32, expected_exe: &str) {
        if pid == 0 {
            return;
        }
        let expected_suffix = format!("\\{}", expected_exe.to_ascii_lowercase());
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if !h.is_null() {
                let mut buf = [0u16; 1024];
                let mut len = buf.len() as u32;
                let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
                if ok != 0 {
                    let path = String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase();
                    if path.ends_with(&expected_suffix) {
                        let _ = TerminateProcess(h, 1);
                    }
                }
                CloseHandle(h);
            }
        }
    }

    unsafe extern "system" fn console_ctrl_cb(_ctrl_type: u32) -> i32 {
        super::emergency_cleanup();
        0
    }

    unsafe extern "system" fn session_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_QUERYENDSESSION => {
                super::emergency_cleanup();
                1
            }
            WM_ENDSESSION => {
                if wparam != 0 {
                    super::emergency_cleanup();
                }
                0
            }
            WM_POWERBROADCAST => {
                let event = wparam as u32;
                if event == PBT_APMSUSPEND {
                    super::notify_power_event(false);
                } else if event == PBT_APMRESUMEAUTOMATIC || event == PBT_APMRESUMESUSPEND {
                    super::notify_power_event(true);
                }
                1
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    static SESSION_WATCH_ONCE: Once = Once::new();

    pub fn install_console_ctrl_handler() {
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_cb), 1);
        }
        SESSION_WATCH_ONCE.call_once(|| {
            let _ = std::thread::Builder::new()
                .name("astat-session-watch".into())
                .spawn(|| unsafe {
                    let hinst = GetModuleHandleW(null());
                    let cls = wide("ASTATSessionWatchClass");
                    let wc = WNDCLASSW {
                        style: 0,
                        lpfnWndProc: Some(session_wnd_proc),
                        cbClsExtra: 0,
                        cbWndExtra: 0,
                        hInstance: hinst,
                        hIcon: null_mut(),
                        hCursor: null_mut(),
                        hbrBackground: null_mut(),
                        lpszMenuName: null(),
                        lpszClassName: cls.as_ptr(),
                    };
                    if RegisterClassW(&wc) == 0 {
                        return;
                    }
                    let hwnd = CreateWindowExW(
                        0,
                        cls.as_ptr(),
                        cls.as_ptr(),
                        WS_OVERLAPPED,
                        0,
                        0,
                        0,
                        0,
                        null_mut(),
                        null_mut(),
                        hinst,
                        null(),
                    );
                    if hwnd.is_null() {
                        return;
                    }
                    let mut msg: MSG = zeroed();
                    while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                });
        });
    }

    pub fn is_autostart_enabled() -> bool {
        use std::os::windows::process::CommandExt;
        let schtasks = system32_exe("schtasks.exe");
        [AUTOSTART_TASK_NAME, LEGACY_AUTOSTART_TASK_NAME]
            .into_iter()
            .any(|tn| {
                std::process::Command::new(&schtasks)
                    .args(["/Query", "/TN", tn])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .is_ok_and(|o| o.status.success())
            })
    }

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    pub fn set_autostart(enable: bool) -> Result<(), String> {
        use std::os::windows::process::CommandExt;
        let schtasks = system32_exe("schtasks.exe");
        let reg = system32_exe("reg.exe");

        // Clean up legacy task name in either mode to avoid duplicates on seamless upgrade.
        let _ = std::process::Command::new(&schtasks)
            .args(["/Delete", "/TN", LEGACY_AUTOSTART_TASK_NAME, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        if !enable {
            let out = std::process::Command::new(&schtasks)
                .args(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            // Clear any legacy Run registry entry as well.
            let _ = std::process::Command::new(&reg)
                .args([
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "RemontyashRelay",
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            if let Ok(o) = out {
                if !o.status.success() {
                    let err = String::from_utf8_lossy(&o.stderr);
                    if !err.contains("cannot find") && !err.contains("не удается") && !err.trim().is_empty() {
                        return Err(format!("Не удалось отключить автозапуск: {}", err.trim()));
                    }
                }
            }
            return Ok(());
        }

        let exe = std::env::current_exe().map_err(|e| format!("Не найден путь exe: {e}"))?;
        let exe_str = xml_escape(&exe.to_string_lossy());
        let work_dir = exe
            .parent()
            .map(|p| xml_escape(&p.to_string_lossy()))
            .unwrap_or_default();

        // Zero-delay Task Scheduler XML (`Delay=PT0S`, `HighestAvailable` avoids UAC dialog on logon).
        let xml = format!(
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n",
                "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n",
                "  <Triggers>\r\n",
                "    <LogonTrigger>\r\n",
                "      <Enabled>true</Enabled>\r\n",
                "      <Delay>PT0S</Delay>\r\n",
                "    </LogonTrigger>\r\n",
                "  </Triggers>\r\n",
                "  <Principals>\r\n",
                "    <Principal id=\"Author\">\r\n",
                "      <LogonType>InteractiveToken</LogonType>\r\n",
                "      <RunLevel>HighestAvailable</RunLevel>\r\n",
                "    </Principal>\r\n",
                "  </Principals>\r\n",
                "  <Settings>\r\n",
                "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n",
                "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n",
                "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n",
                "    <AllowHardTerminate>false</AllowHardTerminate>\r\n",
                "    <StartWhenAvailable>true</StartWhenAvailable>\r\n",
                "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n",
                "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n",
                "    <Priority>4</Priority>\r\n",
                "  </Settings>\r\n",
                "  <Actions Context=\"Author\">\r\n",
                "    <Exec>\r\n",
                "      <Command>\"{exe}\"</Command>\r\n",
                "      <Arguments>--autostart</Arguments>\r\n",
                "      <WorkingDirectory>{dir}</WorkingDirectory>\r\n",
                "    </Exec>\r\n",
                "  </Actions>\r\n",
                "</Task>\r\n"
            ),
            exe = exe_str,
            dir = work_dir,
        );

        let xml_path = crate::paths::runtime_dir().join("autostart_task.xml");
        if let Some(parent) = xml_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let utf16: Vec<u8> = std::iter::once(0xFEFF_u16)
            .chain(xml.encode_utf16())
            .flat_map(|u| u.to_le_bytes())
            .collect();
        std::fs::write(&xml_path, utf16)
            .map_err(|e| format!("Не удалось записать XML задачи автозапуска: {e}"))?;

        let xml_arg = xml_path.to_string_lossy().to_string();
        let out = std::process::Command::new(&schtasks)
            .args(["/Create", "/TN", AUTOSTART_TASK_NAME, "/XML", &xml_arg, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Ошибка запуска schtasks: {e}"))?;
        let _ = std::fs::remove_file(&xml_path);

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "Не удалось создать задачу автозапуска (проверьте права администратора): {}",
                stderr.trim()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_update_installer_rejects_downgrade_and_missing_sha() {
        assert!(launch_update_installer("nonexistent.exe", "v1.0.0", Some("0000000000000000000000000000000000000000000000000000000000000000")).is_err());
        assert!(launch_update_installer("nonexistent.exe", "v9.9.9", None).is_err());
        assert!(launch_update_installer("nonexistent.exe", "v9.9.9", Some("short")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn resolves_system32_executables_absolutely() {
        let schtasks = system32_exe("schtasks.exe");
        let reg = system32_exe("reg.exe");
        assert!(schtasks.is_absolute());
        assert!(reg.is_absolute());
        assert!(schtasks.to_string_lossy().to_ascii_lowercase().contains("\\system32\\schtasks.exe"));
        assert!(reg.to_string_lossy().to_ascii_lowercase().contains("\\system32\\reg.exe"));
    }
}
