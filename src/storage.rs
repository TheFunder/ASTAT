//! Windows OS integration & byte-compatible v7.0.0 `state.json` storage:
//! - Primary path `%APPDATA%\ASTAT\state.json` with fail-closed DPAPI encryption
//! - One-time idempotent migration from `%APPDATA%\ASTAT-Liquid\state.json` (`.migrated_v7`)
//! - One-time read-only import gate for `%APPDATA%\RemontyashConnect\config.json` (`.imported_remontyash_v7`)
//! - Reparse-point rejection and protected Win32 DACL hardening
//! - `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` autostart (no Admin needed)
//! - Win32 System Proxy save/restore & stale marker cleanup
//! - Win32 clipboard copy/read with SHA-256 auto-clear for secrets
//! - Elevation & SID checks, core/zapret discovery, and safe `winws2.exe` `.bat` parser

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use regex::Regex;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::dpapi;
use crate::model::{PersistedAppData, ZapretPreset};
use crate::security::{AssetIntegrity, ExternalConflictGuard, constant_time_eq};

pub const MIGRATED_V7_MARKER: &str = ".migrated_v7";
pub const REMONTYASH_IMPORTED_MARKER: &str = ".imported_remontyash_v7";
const REG_INET_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const REG_RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_REG_NAME: &str = "ASTAT";
const PROXY_BYPASS: &str = "localhost;127.*;10.*;172.16.*;192.168.*;*.local;<local>";
const MAX_STATE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_BAT_BYTES: u64 = 256 * 1024;
const MAX_WINWS_ARGS: usize = 256;
const MAX_ARG_LENGTH: usize = 4096;
const CLIPBOARD_CLEAR_DELAY: Duration = Duration::from_secs(45);
const ALLOWED_ZERO256_LUA_INIT: &str = "zero256=string.rep(string.char(0),256)";

const ALLOWED_WINWS_FLAGS: &[&str] = &[
    "--blob",
    "--filter-l7",
    "--filter-tcp",
    "--filter-udp",
    "--hostlist",
    "--hostlist-domains",
    "--hostlist-exclude",
    "--hostlist-exclude-domains",
    "--import",
    "--ipcache-hostname",
    "--ipcache-lifetime",
    "--ipset",
    "--ipset-exclude",
    "--lua-desync",
    "--lua-init",
    "--name",
    "--new",
    "--out-range",
    "--payload",
    "--template",
    "--wf-tcp-out",
    "--wf-udp-out",
];

static FORBIDDEN_LUA_DESYNC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:cond_code|loadstring|dofile|loadfile|getfenv|setfenv|rawget|rawset|string\s*(?:\.\s*dump|\[\s*['"]dump['"]\s*\])|\bload\s*\(|\brequire\s*\(|\bos\s*(?:\.|\[)|\bio\s*(?:\.|\[)|\bdebug\s*(?:\.|\[)|\bpackage\s*(?:\.|\[)|_g\s*\[)"#,
    )
    .expect("valid forbidden lua-desync regex")
});
static BAT_FOLD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\^[ \t]*(\r?\n)+").expect("valid bat fold regex"));
static BAT_VAR_BIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)%BIN%").expect("valid bat var regex"));
static BAT_VAR_LISTS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)%LISTS%").expect("valid bat var regex"));
static BAT_VAR_LUA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)%LUA%").expect("valid bat var regex"));
static BAT_VAR_DP0_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)%~dp0").expect("valid bat var regex"));
static BAT_VAR_GAME_FILTER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)%GameFilter(?:TCP|UDP)?%").expect("valid bat var regex"));
static BAT_VAR_YT_WS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)%YoutubeWS(?:Options|Profile)%").expect("valid bat var regex"));

static UNEXPANDED_VAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"%[A-Za-z_][A-Za-z0-9_]*%").expect("valid var regex"));
static BLOB_HEX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_]+:0x[0-9a-fA-F]{2,512}$").expect("valid blob regex"));
static TEMPLATE_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{1,32}$").expect("valid template regex"));

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Отказ работы с символьной ссылкой или reparse point: {0}")]
    ReparsePoint(String),
    #[error("Недопустимый путь: {0}")]
    InvalidPath(String),
    #[error("Ошибка шифрования DPAPI — state.json не перезаписан открытым текстом")]
    DpapiProtectFailed,
    #[error("Не удалось применить защищённый ACL: {0}")]
    AclFailed(String),
    #[error("Ошибка ввода-вывода: {0}")]
    Io(String),
    #[error("Ошибка реестра Windows: {0}")]
    Registry(String),
    #[error("Ошибка буфера обмена: {0}")]
    Clipboard(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyMigrationResult {
    pub migrated_state: bool,
    pub marker_created: bool,
    pub cleaned_legacy_runtime: usize,
    pub stale_legacy_proxy_server: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct SavedProxy {
    enabled: u32,
    server: Option<String>,
    override_list: Option<String>,
}

#[derive(Default)]
struct ProxyState {
    saved: Option<SavedProxy>,
    applied_by_us: bool,
    applied_server: Option<String>,
}

static PROXY_STATE: LazyLock<Mutex<ProxyState>> = LazyLock::new(|| Mutex::new(ProxyState::default()));
static LAST_CLIPBOARD_SECRET_HASH: LazyLock<Mutex<Option<String>>> =
    LazyLock::new(|| Mutex::new(None));

// =========================================================================
// Directory & file paths
// =========================================================================

pub fn app_data_dir() -> PathBuf {
    let base = std::env::var("APPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("USERPROFILE").ok())
        .unwrap_or_else(|| ".".into());
    PathBuf::from(base).join("ASTAT")
}

pub fn legacy_app_data_dir() -> PathBuf {
    let base = std::env::var("APPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("USERPROFILE").ok())
        .unwrap_or_else(|| ".".into());
    PathBuf::from(base).join("ASTAT-Liquid")
}

pub fn local_app_data_dir() -> PathBuf {
    if let Ok(base) = std::env::var("LOCALAPPDATA")
        && !base.trim().is_empty()
    {
        return PathBuf::from(base).join("ASTAT");
    }
    app_data_dir()
}

pub fn runtime_dir() -> PathBuf {
    if is_elevated() {
        let pd = std::env::var("ProgramData")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| r"C:\ProgramData".into());
        PathBuf::from(pd).join("ASTAT").join("runtime")
    } else {
        local_app_data_dir().join("runtime")
    }
}

pub fn state_file() -> PathBuf {
    app_data_dir().join("state.json")
}

pub fn migrated_v7_marker_file() -> PathBuf {
    app_data_dir().join(MIGRATED_V7_MARKER)
}

pub fn remontyash_import_marker_file() -> PathBuf {
    app_data_dir().join(REMONTYASH_IMPORTED_MARKER)
}

pub fn instance_lock_file() -> PathBuf {
    runtime_dir().join("instance.lock")
}

pub fn runtime_config_file() -> PathBuf {
    runtime_dir().join("citrus.json")
}

pub fn proxy_marker_file() -> PathBuf {
    runtime_dir().join("proxy.marker")
}

pub fn legacy_remontyash_config_file() -> PathBuf {
    let base = std::env::var("APPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("USERPROFILE").ok())
        .unwrap_or_else(|| ".".into());
    PathBuf::from(base)
        .join("RemontyashConnect")
        .join("config.json")
}

pub fn reject_reparse_point(path: &Path) -> Result<(), StorageError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StorageError::ReparsePoint(path.display().to_string()));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(StorageError::ReparsePoint(path.display().to_string()));
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(StorageError::Io(format!(
                "Не удалось проверить атрибуты пути {}: {err}",
                path.display()
            )));
        }
    }
    Ok(())
}

pub fn prepare_runtime_dir() -> Result<PathBuf, StorageError> {
    let dir = runtime_dir();
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| StorageError::Io(e.to_string()))?;
    }
    reject_reparse_point(&dir)?;
    if is_elevated() {
        apply_sid_acl(&dir, true, true)?;
    } else {
        let _ = apply_sid_acl(&dir, true, false);
    }
    Ok(dir)
}

// =========================================================================
// Elevation, SID & Win32 DACL hardening
// =========================================================================

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    static CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        let mut token = HANDLE::default();
        // SAFETY: Querying current process token elevation.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened.is_err() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                Some((&mut elev as *mut TOKEN_ELEVATION).cast()),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
        };
        unsafe {
            let _ = CloseHandle(token);
        }
        ok.is_ok() && elev.TokenIsElevated != 0
    })
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
pub fn current_user_sid() -> Option<String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::PWSTR;

    static CACHED: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            let mut token = HANDLE::default();
            unsafe {
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
            }
            let mut needed = 0u32;
            unsafe {
                let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
            }
            if needed == 0 {
                unsafe {
                    let _ = CloseHandle(token);
                }
                return None;
            }
            let mut buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
            let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    Some(buf.as_mut_ptr().cast()),
                    buf_bytes,
                    &mut needed,
                )
            };
            unsafe {
                let _ = CloseHandle(token);
            }
            ok.ok()?;
            if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
                return None;
            }
            let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
            let mut sid_pwstr = PWSTR::null();
            unsafe {
                ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr).ok()?;
                let s = sid_pwstr.to_string().ok();
                let _ = LocalFree(Some(HLOCAL(sid_pwstr.0.cast())));
                s
            }
        })
        .clone()
}

#[cfg(not(windows))]
pub fn current_user_sid() -> Option<String> {
    None
}

#[cfg(windows)]
fn apply_sid_acl(path: &Path, is_dir: bool, admin_only_when_elevated: bool) -> Result<(), StorageError> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        SetFileSecurityW,
    };
    use windows::core::PCWSTR;

    let inherit = if is_dir { "OICI" } else { "" };
    let mut sddl = format!("D:P(A;{inherit};GA;;;SY)(A;{inherit};GA;;;BA)");
    if !admin_only_when_elevated || !is_elevated() {
        let sid = current_user_sid()
            .ok_or_else(|| StorageError::AclFailed("user SID unavailable".into()))?;
        if !sid.starts_with("S-1-")
            || !sid.chars().all(|c| c.is_ascii_digit() || c == '-' || c == 'S')
        {
            return Err(StorageError::AclFailed("invalid SID format".into()));
        }
        sddl.push_str(&format!("(A;{inherit};GA;;;{sid})"));
    }

    let mut sddl_w: Vec<u16> = sddl.encode_utf16().collect();
    sddl_w.push(0);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| StorageError::AclFailed(e.to_string()))?;
    }

    let mut path_w: Vec<u16> = path.as_os_str().encode_wide().collect();
    path_w.push(0);
    let res = unsafe {
        SetFileSecurityW(
            PCWSTR(path_w.as_ptr()),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd,
        )
    };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    if res.as_bool() {
        Ok(())
    } else {
        Err(StorageError::AclFailed("SetFileSecurityW failed".into()))
    }
}

#[cfg(not(windows))]
fn apply_sid_acl(_path: &Path, _is_dir: bool, _admin_only_when_elevated: bool) -> Result<(), StorageError> {
    Ok(())
}

// =========================================================================
// Atomic protected writes + fail-closed state.json load/save
// =========================================================================

pub fn write_protected_file(
    path: &Path,
    bytes: &[u8],
    admin_only_when_elevated: bool,
) -> Result<(), StorageError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| StorageError::InvalidPath(path.display().to_string()))?;
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|e| StorageError::Io(e.to_string()))?;
    }
    reject_reparse_point(parent)?;
    if admin_only_when_elevated && is_elevated() {
        apply_sid_acl(parent, true, true)?;
    }
    reject_reparse_point(path)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let nonce: u64 = rand::random();
    let tmp = parent.join(format!(".{file_name}.{}.{nonce:016x}.tmp", std::process::id()));
    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        open_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut f = open_opts
        .open(&tmp)
        .map_err(|e| StorageError::Io(e.to_string()))?;
    let write_res = (|| -> Result<(), StorageError> {
        reject_reparse_point(&tmp)?;
        // Apply restrictive DACL immediately after creating the empty temp file, before writing data.
        apply_sid_acl(&tmp, false, admin_only_when_elevated)?;
        f.write_all(bytes).map_err(|e| StorageError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| StorageError::Io(e.to_string()))?;
        Ok(())
    })();
    drop(f);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = reject_reparse_point(path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(StorageError::Io(err.to_string()));
    }
    Ok(())
}

pub fn load_state(path: &Path) -> Option<PersistedAppData> {
    if !AssetIntegrity::is_regular_non_reparse_file(path) {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if meta.len() == 0 || meta.len() > MAX_STATE_BYTES * 2 {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let decrypted = if dpapi::is_encrypted(&raw) {
        dpapi::unprotect_utf8(&raw).ok()?
    } else {
        raw.clone()
    };
    let parsed: PersistedAppData = serde_json::from_str(&decrypted).ok()?;
    // Transparently upgrade legacy plaintext state.json to DPAPI (fail-closed: never corrupt on error).
    if !dpapi::is_encrypted(&raw) {
        let _ = save_state(path, &parsed);
    }
    Some(parsed)
}

pub fn save_state(path: &Path, data: &PersistedAppData) -> bool {
    save_state_with_protector(path, data, |pt| dpapi::protect_utf8(pt).ok())
}

/// Fail-closed state persistence: NEVER writes plaintext JSON if `protect_fn` fails
/// or omits the `ASTAT-DPAPI-V1:` envelope header.
pub fn save_state_with_protector<F>(path: &Path, data: &PersistedAppData, protect_fn: F) -> bool
where
    F: FnOnce(&str) -> Option<String>,
{
    let Ok(plaintext) = serde_json::to_string_pretty(data) else {
        return false;
    };
    let Some(encrypted) = protect_fn(&plaintext) else {
        return false;
    };
    if encrypted.trim().is_empty() || !dpapi::is_encrypted(&encrypted) {
        return false;
    }
    write_protected_file(path, encrypted.as_bytes(), false).is_ok()
}

// =========================================================================
// Legacy ASTAT-Liquid -> ASTAT migration & RemontyashConnect import gate
// =========================================================================

fn is_migrated_state_readable(path: &Path) -> bool {
    if !AssetIntegrity::is_regular_non_reparse_file(path) {
        return false;
    }
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if meta.len() == 0 || meta.len() > MAX_STATE_BYTES * 2 {
        return false;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    if raw.trim().is_empty() {
        return false;
    }
    if dpapi::is_encrypted(&raw) {
        dpapi::unprotect_utf8(&raw).is_ok()
    } else {
        serde_json::from_str::<PersistedAppData>(&raw).is_ok()
    }
}

fn read_marker_server(path: &Path) -> Option<String> {
    if !AssetIntegrity::is_regular_non_reparse_file(path) {
        return None;
    }
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

pub fn migrate_legacy_state_if_needed(
    target_dir: &Path,
    legacy_dir: &Path,
    verify_readable: impl Fn(&Path) -> bool,
) -> LegacyMigrationResult {
    let marker = target_dir.join(MIGRATED_V7_MARKER);
    if marker.exists() {
        return LegacyMigrationResult::default();
    }
    let res: Result<LegacyMigrationResult, String> = (|| {
        if !target_dir.exists() {
            fs::create_dir_all(target_dir).map_err(|e| e.to_string())?;
        }
        reject_reparse_point(target_dir).map_err(|e| e.to_string())?;

        let target_state = target_dir.join("state.json");
        let legacy_state = legacy_dir.join("state.json");
        let mut migrated = false;

        if !target_state.exists() && AssetIntegrity::is_regular_non_reparse_file(&legacy_state) {
            let src_len = fs::metadata(&legacy_state).map_err(|e| e.to_string())?.len();
            if src_len == 0 {
                return Err("Исходный state.json пуст".into());
            }
            let nonce: u64 = rand::random();
            let tmp = target_dir.join(format!("astat-mig-{}.{nonce:016x}.tmp", std::process::id()));
            let copy_res: Result<(), String> = (|| {
                fs::copy(&legacy_state, &tmp).map_err(|e| e.to_string())?;
                reject_reparse_point(&tmp).map_err(|e| e.to_string())?;
                if fs::metadata(&tmp).map_err(|e| e.to_string())?.len() != src_len {
                    return Err("Размер скопированного state.json не совпадает".into());
                }
                if !verify_readable(&tmp) {
                    return Err("Скопированный state.json не прошёл проверку чтения".into());
                }
                let _ = apply_sid_acl(&tmp, false, false);
                reject_reparse_point(&target_state).map_err(|e| e.to_string())?;
                fs::rename(&tmp, &target_state).map_err(|e| e.to_string())?;
                if !verify_readable(&target_state) {
                    return Err("Мигрированный state.json не читается после перемещения".into());
                }
                Ok(())
            })();
            if let Err(err) = copy_res {
                let _ = fs::remove_file(&tmp);
                return Err(err);
            }
            migrated = true;
        }

        // One-time cleanup of stale legacy runtime files (never deletes legacy state.json backup!).
        let mut stale_proxy_server = None;
        let mut cleaned = 0usize;
        let legacy_runtime = legacy_dir.join("runtime");
        if AssetIntegrity::is_non_reparse_dir(&legacy_runtime) {
            let old_marker = legacy_runtime.join("proxy.marker");
            stale_proxy_server = read_marker_server(&old_marker);
            for name in [
                "proxy.marker",
                "citrus.json",
                "citrus.json.tmp",
                "probe.json",
                "winws.pid",
                "vkturn.pid",
            ] {
                let f = legacy_runtime.join(name);
                if AssetIntegrity::is_regular_non_reparse_file(&f) && fs::remove_file(&f).is_ok() {
                    cleaned += 1;
                }
            }
        }
        let app_runtime = target_dir.join("runtime");
        if app_runtime != runtime_dir() && AssetIntegrity::is_non_reparse_dir(&app_runtime) {
            if stale_proxy_server.is_none() {
                stale_proxy_server = read_marker_server(&app_runtime.join("proxy.marker"));
            }
            for name in ["proxy.marker", "citrus.json", "citrus.json.tmp", "probe.json"] {
                let f = app_runtime.join(name);
                if AssetIntegrity::is_regular_non_reparse_file(&f) && fs::remove_file(&f).is_ok() {
                    cleaned += 1;
                }
            }
        }

        write_protected_file(&marker, b"v7\n", false).map_err(|e| e.to_string())?;
        Ok(LegacyMigrationResult {
            migrated_state: migrated,
            marker_created: true,
            cleaned_legacy_runtime: cleaned,
            stale_legacy_proxy_server: stale_proxy_server,
            error: None,
        })
    })();
    match res {
        Ok(r) => r,
        Err(e) => LegacyMigrationResult {
            error: Some(e),
            ..Default::default()
        },
    }
}

pub fn migrate_legacy_state_default() -> LegacyMigrationResult {
    migrate_legacy_state_if_needed(
        &app_data_dir(),
        &legacy_app_data_dir(),
        is_migrated_state_readable,
    )
}

pub fn should_import_remontyash_once(
    existing_subscription_count: usize,
    marker_file: &Path,
    legacy_config_file: &Path,
    persisted_flag: bool,
) -> bool {
    if persisted_flag || existing_subscription_count > 0 || marker_file.exists() {
        return false;
    }
    AssetIntegrity::is_regular_non_reparse_file(legacy_config_file)
}

pub fn mark_remontyash_import_completed(marker_file: &Path) {
    let _ = write_protected_file(marker_file, b"imported\n", false);
}

// =========================================================================
// HKCU\Software\Microsoft\Windows\CurrentVersion\Run autostart
// =========================================================================

pub fn build_autostart_run_value(exe_path: &str) -> Result<String, StorageError> {
    if exe_path.trim().is_empty()
        || exe_path.contains("..")
        || exe_path
            .chars()
            .any(|c| (c as u32) < 0x20 || c as u32 == 0x7F || c == '"')
    {
        return Err(StorageError::InvalidPath(
            "Недопустимый путь исполняемого файла для автозапуска".into(),
        ));
    }
    Ok(format!("\"{exe_path}\" --minimized"))
}

#[cfg(windows)]
fn reg_read_string(subkey: &str, value_name: &str) -> Option<String> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };
    use windows::core::PCWSTR;

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    };
    if open_rc != ERROR_SUCCESS {
        return None;
    }
    let mut typ = REG_VALUE_TYPE::default();
    let mut cb = 0u32;
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut typ),
            None,
            Some(&mut cb),
        )
    };
    if q1 != ERROR_SUCCESS || typ != REG_SZ || cb == 0 {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return None;
    }
    let mut buf = vec![0u16; (cb as usize).div_ceil(2)];
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut typ),
            Some(buf.as_mut_ptr().cast()),
            Some(&mut cb),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if q2 != ERROR_SUCCESS {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

#[cfg(windows)]
fn reg_read_dword(subkey: &str, value_name: &str) -> Option<u32> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD, REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };
    use windows::core::PCWSTR;

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    };
    if open_rc != ERROR_SUCCESS {
        return None;
    }
    let mut typ = REG_VALUE_TYPE::default();
    let mut data = 0u32;
    let mut cb = std::mem::size_of::<u32>() as u32;
    let q = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut typ),
            Some((&mut data as *mut u32).cast()),
            Some(&mut cb),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if q == ERROR_SUCCESS && typ == REG_DWORD {
        Some(data)
    } else {
        None
    }
}

#[cfg(windows)]
fn reg_write_string(subkey: &str, value_name: &str, value: &str) -> Result<(), StorageError> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
        RegCreateKeyExW, RegSetValueExW,
    };
    use windows::core::PCWSTR;

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
    let data_w: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = unsafe {
        std::slice::from_raw_parts(data_w.as_ptr().cast::<u8>(), data_w.len() * 2)
    };

    let mut hkey = HKEY::default();
    let res = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    };
    if res != ERROR_SUCCESS {
        return Err(StorageError::Registry(format!("RegCreateKeyExW failed: {res:?}")));
    }
    let set_res = unsafe { RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), Some(0), REG_SZ, Some(bytes)) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_res != ERROR_SUCCESS {
        return Err(StorageError::Registry(format!("RegSetValueExW failed: {set_res:?}")));
    }
    Ok(())
}

#[cfg(windows)]
fn reg_write_dword(subkey: &str, value_name: &str, value: u32) -> Result<(), StorageError> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, RegCloseKey,
        RegCreateKeyExW, RegSetValueExW,
    };
    use windows::core::PCWSTR;

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes = value.to_le_bytes();

    let mut hkey = HKEY::default();
    let res = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    };
    if res != ERROR_SUCCESS {
        return Err(StorageError::Registry(format!("RegCreateKeyExW failed: {res:?}")));
    }
    let set_res =
        unsafe { RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), Some(0), REG_DWORD, Some(&bytes)) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_res != ERROR_SUCCESS {
        return Err(StorageError::Registry(format!("RegSetValueExW failed: {set_res:?}")));
    }
    Ok(())
}

#[cfg(windows)]
fn reg_delete_value(subkey: &str, value_name: &str) -> Result<(), StorageError> {
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_WRITE, RegCloseKey, RegDeleteValueW, RegOpenKeyExW,
    };
    use windows::core::PCWSTR;

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    let open = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            KEY_WRITE,
            &mut hkey,
        )
    };
    if open != ERROR_SUCCESS {
        return Ok(());
    }
    let del = unsafe { RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr())) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if del != ERROR_SUCCESS && del != ERROR_FILE_NOT_FOUND {
        return Err(StorageError::Registry(format!("RegDeleteValueW failed: {del:?}")));
    }
    Ok(())
}

#[cfg(not(windows))]
fn reg_read_string(_subkey: &str, _value_name: &str) -> Option<String> {
    None
}
#[cfg(not(windows))]
fn reg_read_dword(_subkey: &str, _value_name: &str) -> Option<u32> {
    None
}
#[cfg(not(windows))]
fn reg_write_string(_subkey: &str, _value_name: &str, _value: &str) -> Result<(), StorageError> {
    Err(StorageError::Registry("Windows only".into()))
}
#[cfg(not(windows))]
fn reg_write_dword(_subkey: &str, _value_name: &str, _value: u32) -> Result<(), StorageError> {
    Err(StorageError::Registry("Windows only".into()))
}
#[cfg(not(windows))]
fn reg_delete_value(_subkey: &str, _value_name: &str) -> Result<(), StorageError> {
    Ok(())
}

pub fn is_autostart_enabled() -> bool {
    reg_read_string(REG_RUN_KEY, AUTOSTART_REG_NAME)
        .map(|val| {
            let l = val.to_ascii_lowercase();
            l.contains("astat.exe") || l.contains("astat-windows-native.exe")
        })
        .unwrap_or(false)
}

pub fn set_autostart_enabled(enabled: bool) -> Result<(), StorageError> {
    if !enabled {
        return reg_delete_value(REG_RUN_KEY, AUTOSTART_REG_NAME);
    }
    let exe = std::env::current_exe().map_err(|e| StorageError::Io(e.to_string()))?;
    let name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name != "astat.exe" && name != "astat-windows-native.exe" {
        return Err(StorageError::InvalidPath(
            "Автозапуск доступен только в установленной версии ASTAT.exe".into(),
        ));
    }
    reject_reparse_point(&exe)?;
    let real_exe = fs::canonicalize(&exe).map_err(|e| StorageError::Io(e.to_string()))?;
    let clean = real_exe
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_owned();
    let run_value = build_autostart_run_value(&clean)?;
    reg_write_string(REG_RUN_KEY, AUTOSTART_REG_NAME, &run_value)
}

// =========================================================================
// System Proxy management & WinINET refresh
// =========================================================================

pub fn read_pac_auto_config_url() -> Option<String> {
    reg_read_string(REG_INET_KEY, "AutoConfigURL")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

pub fn is_stale_astat_proxy(
    enabled: u32,
    server: Option<&str>,
    known_markers: &BTreeSet<String>,
) -> bool {
    if enabled != 1 {
        return false;
    }
    let srv = server.unwrap_or("").trim();
    !srv.is_empty() && known_markers.contains(srv)
}

fn read_current_proxy() -> SavedProxy {
    SavedProxy {
        enabled: reg_read_dword(REG_INET_KEY, "ProxyEnable").unwrap_or(0),
        server: reg_read_string(REG_INET_KEY, "ProxyServer"),
        override_list: reg_read_string(REG_INET_KEY, "ProxyOverride"),
    }
}

fn collect_known_proxy_markers(extra_marker: Option<&str>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Ok(st) = PROXY_STATE.lock()
        && let Some(ref srv) = st.applied_server
        && !srv.trim().is_empty()
    {
        set.insert(srv.trim().to_owned());
    }
    if let Some(m) = read_marker_server(&proxy_marker_file()) {
        set.insert(m);
    }
    if let Some(e) = extra_marker.map(str::trim).filter(|s| !s.is_empty()) {
        set.insert(e.to_owned());
    }
    set
}

pub fn cleanup_stale_proxy_if_ours(extra_legacy_marker: Option<&str>) {
    let markers = collect_known_proxy_markers(extra_legacy_marker);
    let cur = read_current_proxy();
    if is_stale_astat_proxy(cur.enabled, cur.server.as_deref(), &markers) {
        let _ = reg_write_dword(REG_INET_KEY, "ProxyEnable", 0);
        let _ = reg_delete_value(REG_INET_KEY, "ProxyServer");
        refresh_wininet();
    }
    let _ = fs::remove_file(proxy_marker_file());
}

pub fn enable_system_proxy(port: u16) {
    if port == 0 {
        return;
    }
    let target = format!("127.0.0.1:{port}");
    let markers = collect_known_proxy_markers(None);
    if let Ok(mut st) = PROXY_STATE.lock() {
        if !st.applied_by_us {
            let cur = read_current_proxy();
            st.saved = if is_stale_astat_proxy(cur.enabled, cur.server.as_deref(), &markers) {
                Some(SavedProxy::default())
            } else {
                Some(cur)
            };
        }
        st.applied_server = Some(target.clone());
        st.applied_by_us = true;
    }
    let _ = reg_write_dword(REG_INET_KEY, "ProxyEnable", 1);
    let _ = reg_write_string(REG_INET_KEY, "ProxyServer", &target);
    let _ = reg_write_string(REG_INET_KEY, "ProxyOverride", PROXY_BYPASS);
    let _ = write_protected_file(&proxy_marker_file(), target.as_bytes(), true);
    refresh_wininet();
}

pub fn restore_system_proxy() {
    let (was_applied, prev, applied) = {
        let Ok(mut st) = PROXY_STATE.lock() else {
            return;
        };
        if !st.applied_by_us {
            return;
        }
        let p = st.saved.take();
        let a = st.applied_server.take();
        st.applied_by_us = false;
        (true, p, a)
    };
    if !was_applied {
        return;
    }
    let markers = collect_known_proxy_markers(applied.as_deref());
    let cur = read_current_proxy();
    if applied.is_none() || cur.server.as_deref() == applied.as_deref() {
        if let Some(prev_proxy) = prev
            && !is_stale_astat_proxy(prev_proxy.enabled, prev_proxy.server.as_deref(), &markers)
        {
            let _ = reg_write_dword(REG_INET_KEY, "ProxyEnable", prev_proxy.enabled);
            if let Some(srv) = prev_proxy.server.filter(|s| !s.trim().is_empty()) {
                let _ = reg_write_string(REG_INET_KEY, "ProxyServer", &srv);
            } else {
                let _ = reg_delete_value(REG_INET_KEY, "ProxyServer");
            }
            if let Some(ov) = prev_proxy.override_list.filter(|s| !s.trim().is_empty()) {
                let _ = reg_write_string(REG_INET_KEY, "ProxyOverride", &ov);
            } else {
                let _ = reg_delete_value(REG_INET_KEY, "ProxyOverride");
            }
        } else {
            let _ = reg_write_dword(REG_INET_KEY, "ProxyEnable", 0);
            let _ = reg_delete_value(REG_INET_KEY, "ProxyServer");
        }
        refresh_wininet();
    }
    let _ = fs::remove_file(proxy_marker_file());
}

#[cfg(windows)]
fn refresh_wininet() {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Some(core_dir) = find_core_dir() else {
        return;
    };
    let helper = core_dir.join("wininet-refresh.exe");
    if !AssetIntegrity::is_regular_non_reparse_file(&helper) {
        return;
    }
    let Ok(manifest) = AssetIntegrity::load_bundled_manifest() else {
        return;
    };
    if AssetIntegrity::verify_file("core/wininet-refresh.exe", &helper, &manifest).is_err() {
        return;
    }
    if let Ok(mut child) = Command::new(&helper)
        .current_dir(&core_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(not(windows))]
fn refresh_wininet() {}

// =========================================================================
// Win32 Clipboard with SHA-256 secret auto-clear
// =========================================================================

pub fn sha256_hex_str(text: &str) -> String {
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    hex::encode(h.finalize())
}

pub fn should_clear_clipboard_by_hash(expected_hash: Option<&str>, current_text: Option<&str>) -> bool {
    let (Some(exp), Some(cur)) = (expected_hash, current_text) else {
        return false;
    };
    if exp.is_empty() {
        return false;
    }
    let actual = sha256_hex_str(cur);
    constant_time_eq(exp.as_bytes(), actual.as_bytes())
}

#[cfg(windows)]
pub fn read_from_clipboard() -> Option<String> {
    use windows::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
    use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows::Win32::Foundation::HGLOBAL;

    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        OpenClipboard(None).ok()?;
        let res = (|| -> Option<String> {
            let h = GetClipboardData(CF_UNICODETEXT).ok()?;
            let hg = HGLOBAL(h.0);
            let ptr = GlobalLock(hg) as *const u16;
            if ptr.is_null() {
                return None;
            }
            let max_u16 = (GlobalSize(hg) / 2).min(1024 * 1024);
            let slice = std::slice::from_raw_parts(ptr, max_u16);
            let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let text = String::from_utf16_lossy(&slice[..end]);
            let _ = GlobalUnlock(hg);
            Some(text)
        })();
        let _ = CloseClipboard();
        res
    }
}

#[cfg(windows)]
pub fn copy_to_clipboard(text: &str, sensitive: bool) -> bool {
    use windows::Win32::Foundation::{GlobalFree, HGLOBAL};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};

    const CF_UNICODETEXT: u32 = 13;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * 2;
    let ok = unsafe {
        if OpenClipboard(None).is_err() {
            return false;
        }
        let inner = (|| -> bool {
            if EmptyClipboard().is_err() {
                return false;
            }
            let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, byte_len) else {
                return false;
            };
            let ptr = GlobalLock(hmem) as *mut u16;
            if ptr.is_null() {
                let _ = GlobalFree(Some(hmem));
                return false;
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            let _ = GlobalUnlock(hmem);
            let handle = windows::Win32::Foundation::HANDLE(hmem.0);
            if SetClipboardData(CF_UNICODETEXT, Some(handle)).is_err() {
                let _ = GlobalFree(Some(HGLOBAL(hmem.0)));
                return false;
            }
            true
        })();
        let _ = CloseClipboard();
        inner
    };
    if ok && sensitive {
        let expected = sha256_hex_str(text);
        if let Ok(mut guard) = LAST_CLIPBOARD_SECRET_HASH.lock() {
            *guard = Some(expected.clone());
        }
        std::thread::spawn(move || {
            std::thread::sleep(CLIPBOARD_CLEAR_DELAY);
            let matches_current = LAST_CLIPBOARD_SECRET_HASH
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .as_deref()
                == Some(expected.as_str());
            if !matches_current {
                return;
            }
            let cur = read_from_clipboard();
            if should_clear_clipboard_by_hash(Some(&expected), cur.as_deref()) {
                let _ = copy_to_clipboard("", false);
            }
            if let Ok(mut guard) = LAST_CLIPBOARD_SECRET_HASH.lock()
                && guard.as_deref() == Some(expected.as_str())
            {
                *guard = None;
            }
        });
    }
    ok
}

#[cfg(not(windows))]
pub fn read_from_clipboard() -> Option<String> {
    None
}
#[cfg(not(windows))]
pub fn copy_to_clipboard(_text: &str, _sensitive: bool) -> bool {
    false
}

// =========================================================================
// Core/Zapret discovery, ports, emergency TUN stop, Zapret `.bat` validation
// =========================================================================

fn search_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(p) = exe.parent()
    {
        roots.push(p.to_path_buf());
        if let Some(gp) = p.parent() {
            roots.push(gp.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd.clone());
        if let Some(p) = cwd.parent() {
            roots.push(p.to_path_buf());
        }
    }
    roots
}

pub fn find_core_dir() -> Option<PathBuf> {
    for root in search_roots() {
        let candidate = root.join("core");
        if candidate.join("citrus.exe").is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn find_zapret_dir() -> Option<PathBuf> {
    for root in search_roots() {
        let candidate = root.join("zapret");
        if candidate.join("bin").join("winws2.exe").is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn own_install_root_dirs() -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    if let Some(c) = find_core_dir()
        && let Some(p) = c.parent()
    {
        set.insert(p.to_path_buf());
    }
    if let Some(z) = find_zapret_dir()
        && let Some(p) = z.parent()
    {
        set.insert(p.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(p) = exe.parent()
    {
        set.insert(p.to_path_buf());
    }
    set
}

pub fn find_free_loopback_port(preferred: u16) -> u16 {
    if preferred >= 1024
        && let Ok(l) = TcpListener::bind((Ipv4Addr::LOCALHOST, preferred))
        && let Ok(addr) = l.local_addr()
    {
        return addr.port();
    }
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(17890)
}

pub fn find_free_loopback_tcp_udp_port(preferred: u16) -> u16 {
    let can_bind = |port: u16| -> bool {
        TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
            && UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
    };
    if preferred >= 1024 && can_bind(preferred) {
        return preferred;
    }
    for _ in 0..16 {
        if let Ok(l) = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            && let Ok(addr) = l.local_addr()
        {
            drop(l);
            if can_bind(addr.port()) {
                return addr.port();
            }
        }
    }
    find_free_loopback_port(preferred)
}

#[cfg(windows)]
pub fn is_loopback_tcp_port_owned_by_pid(port: u16, expected_pid: u64) -> bool {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    if port == 0 || expected_pid == 0 {
        return false;
    }
    let root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".into());
    let netstat = PathBuf::from(root).join("System32").join("netstat.exe");
    let Ok(mut child) = Command::new(netstat)
        .args(["-ano", "-p", "tcp"])
        .creation_flags(0x0800_0000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    };
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.by_ref().take(2 * 1024 * 1024).read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    let exited = loop {
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    if !exited {
        return false;
    }
    let out = reader.join().unwrap_or_default();
    let text = String::from_utf8_lossy(&out);
    let needle = format!("127.0.0.1:{port}");
    let pid_str = expected_pid.to_string();
    text.lines().any(|raw| {
        let parts: Vec<&str> = raw.split_whitespace().collect();
        parts.len() >= 5
            && parts[0].eq_ignore_ascii_case("TCP")
            && parts[1] == needle
            && parts[3].eq_ignore_ascii_case("LISTENING")
            && parts[4] == pid_str
    })
}

#[cfg(not(windows))]
pub fn is_loopback_tcp_port_owned_by_pid(_port: u16, _expected_pid: u64) -> bool {
    false
}

pub fn emergency_sync_disable_tun(controller_port: u16, secret: &str) {
    if controller_port == 0
        || secret.is_empty()
        || secret.chars().any(|c| (c as u32) < 0x20 || c == '\r' || c == '\n')
    {
        return;
    }
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, controller_port));
    if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
        let _ = s.set_read_timeout(Some(Duration::from_millis(450)));
        let _ = s.set_write_timeout(Some(Duration::from_millis(250)));
        let body = r#"{"tun":{"enable":false}}"#;
        let req = format!(
            "PATCH /configs HTTP/1.1\r\nHost: 127.0.0.1:{controller_port}\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = s.write_all(req.as_bytes());
        let _ = s.flush();
        let mut buf = [0u8; 256];
        let _ = s.read(&mut buf);
    }
    if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(160)) {
        let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
        let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
        let req = format!(
            "DELETE /connections HTTP/1.1\r\nHost: 127.0.0.1:{controller_port}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n"
        );
        let _ = s.write_all(req.as_bytes());
        let _ = s.flush();
        let mut buf = [0u8; 128];
        let _ = s.read(&mut buf);
    }
}

pub fn remove_runtime_config() {
    let cfg = runtime_config_file();
    let _ = fs::remove_file(&cfg);
    if let Some(parent) = cfg.parent() {
        let _ = fs::remove_file(parent.join("citrus.json.tmp"));
        let _ = fs::remove_file(parent.join("probe.json"));
    }
}

pub fn is_safe_zapret_preset_id(preset_id: &str) -> bool {
    !preset_id.trim().is_empty()
        && preset_id.len() <= 128
        && !preset_id.ends_with('.')
        && !preset_id.ends_with(' ')
        && !preset_id.contains("..")
        && !preset_id.eq_ignore_ascii_case("service")
        && preset_id.chars().all(|c| {
            (c as u32) >= 0x20
                && c as u32 != 0x7F
                && !matches!(
                    c,
                    '/' | '\\' | ':' | '"' | '%' | '^' | '&' | '|' | '<' | '>' | '*' | '?'
                )
        })
}

pub fn discover_zapret_presets() -> Vec<ZapretPreset> {
    let Some(dir) = find_zapret_dir() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("bat"))
                    .unwrap_or(false)
                && !p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.eq_ignore_ascii_case("service.bat"))
                    .unwrap_or(true)
        })
        .collect();
    files.sort_by(|a, b| {
        a.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase()
            .cmp(
                &b.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_lowercase(),
            )
    });
    files
        .into_iter()
        .filter_map(|p| {
            let fname = p.file_name()?.to_str()?.to_owned();
            let name = p.file_stem()?.to_str()?.to_owned();
            let lower = name.to_lowercase();
            let note = if lower.contains("fake tls") {
                "TLS ClientHello десинхр.".to_owned()
            } else if lower.contains("multisplit") {
                "Мультифрагментация".to_owned()
            } else if lower.contains("simple") {
                "Минимальная задержка".to_owned()
            } else if lower.contains("exp") {
                "Экспериментальный профиль".to_owned()
            } else {
                format!("Профиль zapret ({fname})")
            };
            Some(ZapretPreset {
                id: name.clone(),
                name,
                note,
            })
        })
        .collect()
}

fn resolve_safe_real_file(raw: &str, allowed_base: &Path, required_ext: Option<&str>) -> Option<PathBuf> {
    let candidate = Path::new(raw);
    if !AssetIntegrity::is_regular_non_reparse_file(candidate) {
        return None;
    }
    let real = fs::canonicalize(candidate).ok()?;
    if !real.starts_with(allowed_base) {
        return None;
    }
    if let Some(ext) = required_ext {
        let name = real.file_name()?.to_str()?.to_lowercase();
        if !name.ends_with(&ext.to_lowercase()) {
            return None;
        }
    }
    Some(real)
}

pub fn extract_winws_args(bat_path: &Path, zapret_dir: &Path) -> Vec<String> {
    let Ok(meta) = fs::metadata(bat_path) else {
        return Vec::new();
    };
    if meta.len() == 0 || meta.len() > MAX_BAT_BYTES {
        return Vec::new();
    }
    let Ok(content) = fs::read_to_string(bat_path) else {
        return Vec::new();
    };
    let unfolded = BAT_FOLD_RE.replace_all(&content, " ");
    let Some(line) = unfolded
        .lines()
        .find(|l| l.to_lowercase().contains("winws") && l.contains("--"))
    else {
        return Vec::new();
    };
    let lower_line = line.to_lowercase();
    let after_exe = if let Some(idx) = lower_line.find("winws2.exe") {
        &line[idx + "winws2.exe".len()..]
    } else if let Some(idx) = lower_line.find("winws.exe") {
        &line[idx + "winws.exe".len()..]
    } else {
        return Vec::new();
    }
    .trim()
    .trim_start_matches('"')
    .trim();

    let Ok(real_zapret) = fs::canonicalize(zapret_dir) else {
        return Vec::new();
    };
    let bin_dir = real_zapret.join("bin");
    let lists_dir = real_zapret.join("lists");
    let lua_dir = real_zapret.join("lua");
    let clean_base = |p: &Path| -> String {
        p.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_owned()
            + "\\"
    };
    let bin_repl = clean_base(&bin_dir);
    let lists_repl = clean_base(&lists_dir);
    let lua_repl = clean_base(&lua_dir);
    let dp0_repl = clean_base(&real_zapret);
    let expanded = BAT_VAR_BIN_RE.replace_all(after_exe, regex::NoExpand(bin_repl.as_str()));
    let expanded = BAT_VAR_LISTS_RE.replace_all(&expanded, regex::NoExpand(lists_repl.as_str()));
    let expanded = BAT_VAR_LUA_RE.replace_all(&expanded, regex::NoExpand(lua_repl.as_str()));
    let expanded = BAT_VAR_DP0_RE.replace_all(&expanded, regex::NoExpand(dp0_repl.as_str()));
    let expanded = BAT_VAR_GAME_FILTER_RE.replace_all(&expanded, regex::NoExpand("1024-65535"));
    let expanded = BAT_VAR_YT_WS_RE.replace_all(&expanded, regex::NoExpand(""));

    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    for ch in expanded.chars() {
        if (ch as u32) < 0x20 && !ch.is_whitespace() {
            return Vec::new();
        }
        if ch == '"' {
            in_quote = !in_quote;
        } else if ch.is_whitespace() && !in_quote {
            if !cur.is_empty() {
                if cur.len() > MAX_ARG_LENGTH || cur.contains('\0') {
                    return Vec::new();
                }
                tokens.push(std::mem::take(&mut cur));
                if tokens.len() >= MAX_WINWS_ARGS {
                    break;
                }
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() && tokens.len() < MAX_WINWS_ARGS && cur.len() <= MAX_ARG_LENGTH && !cur.contains('\0') {
        tokens.push(cur);
    }

    let real_bin = fs::canonicalize(&bin_dir).ok();
    let real_lists = fs::canonicalize(&lists_dir).ok();
    let real_lua = fs::canonicalize(&lua_dir).ok();
    let mut filtered = Vec::new();
    let mut declared_templates = BTreeSet::new();
    for tok in tokens {
        if UNEXPANDED_VAR_RE.is_match(&tok) && tok.starts_with('%') && tok.ends_with('%') {
            continue;
        }
        if tok.starts_with('>') || tok.starts_with('<') || tok == "|" || tok == "&" || tok == "&&" {
            continue;
        }
        if UNEXPANDED_VAR_RE.is_match(&tok) {
            return Vec::new();
        }
        let (flag, has_val, value) = match tok.split_once('=') {
            Some((f, v)) => (f.to_lowercase(), true, v),
            None => (tok.to_lowercase(), false, ""),
        };
        if !ALLOWED_WINWS_FLAGS.contains(&flag.as_str()) {
            return Vec::new();
        }
        match flag.as_str() {
            "--template" => {
                if !has_val || !TEMPLATE_NAME_RE.is_match(value) {
                    return Vec::new();
                }
                declared_templates.insert(value.to_owned());
            }
            "--import" => {
                if !has_val || !TEMPLATE_NAME_RE.is_match(value) || !declared_templates.contains(value) {
                    return Vec::new();
                }
            }
            "--lua-init" => {
                if !has_val {
                    return Vec::new();
                }
                if value == ALLOWED_ZERO256_LUA_INIT {
                    // allowed static buffer initializer
                } else if let Some(rest) = value.strip_prefix('@') {
                    let Some(base) = real_lua.as_deref() else {
                        return Vec::new();
                    };
                    if resolve_safe_real_file(rest, base, Some(".lua")).is_none() {
                        return Vec::new();
                    }
                } else {
                    return Vec::new();
                }
            }
            "--lua-desync" => {
                if FORBIDDEN_LUA_DESYNC_RE.is_match(value) {
                    return Vec::new();
                }
            }
            "--hostlist" | "--hostlist-exclude" | "--ipset" | "--ipset-exclude" => {
                if !has_val {
                    return Vec::new();
                }
                let Some(base) = real_lists.as_deref() else {
                    return Vec::new();
                };
                if resolve_safe_real_file(value, base, None).is_none() {
                    return Vec::new();
                }
            }
            "--blob" => {
                if !has_val {
                    return Vec::new();
                }
                if !BLOB_HEX_RE.is_match(value) {
                    let raw_ref = value.split_once(':').map(|(_, r)| r).unwrap_or("");
                    let Some(path_str) = raw_ref.strip_prefix('@') else {
                        return Vec::new();
                    };
                    let Some(base) = real_bin.as_deref() else {
                        return Vec::new();
                    };
                    if resolve_safe_real_file(path_str, base, None).is_none() {
                        return Vec::new();
                    }
                }
            }
            _ => {}
        }
        filtered.push(tok);
    }
    filtered
}

// Re-export so callers of `storage` have convenient access to `ExternalConflictGuard`.
pub fn _storage_guard_marker() {
    let _ = ExternalConflictGuard::is_active_service_state("STOPPED");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PersistedNode, PersistedSubscription};

    #[test]
    fn save_state_is_fail_closed_when_dpapi_fails() {
        let tmp = std::env::temp_dir().join(format!("astat-storage-fc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let state_path = tmp.join("state.json");

        let sample = PersistedAppData {
            selected_node_id: "ams".into(),
            lan_password: "do-not-write-plaintext".into(),
            ..Default::default()
        };

        // Failure returning None must NOT create plaintext state.json.
        assert!(!save_state_with_protector(&state_path, &sample, |_| None));
        assert!(!state_path.exists());

        // Returning unencrypted string must NOT be written.
        assert!(!save_state_with_protector(&state_path, &sample, |pt| Some(pt.to_owned())));
        assert!(!state_path.exists());

        // Real Windows DPAPI round-trip.
        assert!(save_state(&state_path, &sample));
        let disk = fs::read_to_string(&state_path).unwrap();
        assert!(dpapi::is_encrypted(&disk));
        assert!(!disk.contains("do-not-write-plaintext"));

        // Existing encrypted file preserved if subsequent protect fails.
        assert!(!save_state_with_protector(&state_path, &sample, |_| None));
        assert_eq!(fs::read_to_string(&state_path).unwrap(), disk);

        let loaded = load_state(&state_path).expect("load encrypted state.json");
        assert_eq!(loaded.selected_node_id, "ams");
        assert_eq!(loaded.lan_password, "do-not-write-plaintext");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn migrate_legacy_state_is_atomic_idempotent_and_preserves_backup() {
        let tmp = std::env::temp_dir().join(format!("astat-mig-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let legacy = tmp.join("ASTAT-Liquid");
        let target = tmp.join("ASTAT");
        fs::create_dir_all(legacy.join("runtime")).unwrap();

        let sample = PersistedAppData {
            subscriptions: vec![PersistedSubscription {
                id: "s1".into(),
                name: "TestSub".into(),
                ..Default::default()
            }],
            nodes: vec![PersistedNode {
                id: "n1".into(),
                city: "Amsterdam".into(),
                server: "nl.example.com".into(),
                port: 443,
                ..Default::default()
            }],
            ..Default::default()
        };
        let enc = dpapi::protect_utf8(&serde_json::to_string(&sample).unwrap()).unwrap();
        let legacy_state = legacy.join("state.json");
        fs::write(&legacy_state, &enc).unwrap();
        fs::write(legacy.join("runtime").join("proxy.marker"), "127.0.0.1:17890").unwrap();
        fs::write(legacy.join("runtime").join("citrus.json"), "{}").unwrap();

        let res = migrate_legacy_state_if_needed(&target, &legacy, is_migrated_state_readable);
        assert!(res.error.is_none());
        assert!(res.migrated_state);
        assert!(res.marker_created);
        assert_eq!(res.cleaned_legacy_runtime, 2);
        assert_eq!(res.stale_legacy_proxy_server.as_deref(), Some("127.0.0.1:17890"));
        assert!(target.join(MIGRATED_V7_MARKER).exists());
        // DPAPI bytes preserved verbatim and legacy backup retained.
        assert_eq!(fs::read_to_string(target.join("state.json")).unwrap(), enc);
        assert_eq!(fs::read_to_string(&legacy_state).unwrap(), enc);

        // Second call is idempotent no-op.
        let res2 = migrate_legacy_state_if_needed(&target, &legacy, is_migrated_state_readable);
        assert!(!res2.migrated_state);
        assert!(!res2.marker_created);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn autostart_value_and_remontyash_gate() {
        let val = build_autostart_run_value(r"C:\Program Files\ASTAT\ASTAT.exe").unwrap();
        assert_eq!(val, r#""C:\Program Files\ASTAT\ASTAT.exe" --minimized"#);
        assert!(build_autostart_run_value(r#"C:\bad"path\ASTAT.exe"#).is_err());
        assert!(build_autostart_run_value(r"C:\..\ASTAT.exe").is_err());

        let tmp = std::env::temp_dir().join(format!("astat-rem-gate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let marker = tmp.join(REMONTYASH_IMPORTED_MARKER);
        let cfg = tmp.join("config.json");
        fs::write(&cfg, "{}").unwrap();
        assert!(should_import_remontyash_once(0, &marker, &cfg, false));
        assert!(!should_import_remontyash_once(1, &marker, &cfg, false));
        assert!(!should_import_remontyash_once(0, &marker, &cfg, true));
        mark_remontyash_import_completed(&marker);
        assert!(!should_import_remontyash_once(0, &marker, &cfg, false));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stale_proxy_and_clipboard_hash() {
        let markers = BTreeSet::from(["127.0.0.1:17890".to_owned()]);
        assert!(is_stale_astat_proxy(1, Some("127.0.0.1:17890"), &markers));
        assert!(!is_stale_astat_proxy(1, Some("127.0.0.1:8080"), &markers));
        assert!(!is_stale_astat_proxy(0, Some("127.0.0.1:17890"), &markers));

        let h = sha256_hex_str("secret-1");
        assert!(should_clear_clipboard_by_hash(Some(&h), Some("secret-1")));
        assert!(!should_clear_clipboard_by_hash(Some(&h), Some("other")));
    }

    #[test]
    fn zapret_preset_id_mirrors_service_allowlist() {
        assert!(is_safe_zapret_preset_id("general (ALT)"));
        assert!(is_safe_zapret_preset_id("general (FAKE TLS AUTO)"));
        assert!(!is_safe_zapret_preset_id(""));
        assert!(!is_safe_zapret_preset_id("service"));
        assert!(!is_safe_zapret_preset_id("SERVICE"));
        assert!(!is_safe_zapret_preset_id(&"a".repeat(129)));
        assert!(!is_safe_zapret_preset_id("general."));
        assert!(!is_safe_zapret_preset_id("general "));
        for bad in [
            "a/b", "a\\b", "a..b", "a:b", "a\"b", "a%b", "a^b", "a&b", "a|b", "a<b", "a>b",
            "a*b", "a?b",
        ] {
            assert!(!is_safe_zapret_preset_id(bad), "expected reject for {bad}");
        }
    }

    #[test]
    fn lua_desync_denylist_blocks_obfuscated_calls() {
        for bad in [
            "os.execute('calc')",
            "os . execute('calc')",
            r#"os["execute"]('calc')"#,
            r#"io['popen']('dir')"#,
            "load ('x')",
            "loadstring('x')",
            "require ('os')",
            "dofile('a.lua')",
            "loadfile('a.lua')",
            "debug.getinfo(1)",
            r#"package["loadlib"]"#,
            r#"_G["os"]"#,
            "cond_code=1",
        ] {
            assert!(
                FORBIDDEN_LUA_DESYNC_RE.is_match(bad),
                "expected denylist match for {bad}"
            );
        }
        assert!(!FORBIDDEN_LUA_DESYNC_RE.is_match("multisplit:pos=1,midsld"));
        assert!(!FORBIDDEN_LUA_DESYNC_RE.is_match("fake:blob=fake_default_tls:repeats=6"));
    }
}
