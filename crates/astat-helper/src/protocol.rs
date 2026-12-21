use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Canonical Named Pipe endpoint for the helper service.
pub const PIPE_NAME: &str = r"\\.\pipe\astat-helper";

/// Hard upper bound for a single newline-delimited JSON frame (256 KB).
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

/// Maximum number of Zapret CLI arguments allowed in one invocation.
const MAX_ZAPRET_ARGS: usize = 256;

/// Maximum length in UTF-8 bytes of a single Zapret CLI argument.
const MAX_ZAPRET_ARG_LEN: usize = 2048;

/// Maximum number of IP/CIDR allowlist entries in a Kill Switch request.
const MAX_ALLOWED_IPS: usize = 64;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HelperRequest {
    pub id: u64,
    #[serde(flatten)]
    pub command: HelperCommand,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HelperCommand {
    Ping,
    Status,
    StartCitrus {
        exe_path: String,
        config_path: String,
    },
    StopCitrus,
    StartZapret {
        exe_path: String,
        zapret_dir: String,
        args: Vec<String>,
    },
    StopZapret,
    EnableKillSwitch {
        #[serde(default)]
        tunnel_luid: Option<u64>,
        #[serde(default)]
        allowed_ips: Vec<String>,
        #[serde(default = "default_true")]
        allow_lan: bool,
        #[serde(default = "default_true")]
        allow_dhcp: bool,
    },
    DisableKillSwitch,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<ResponseData>,
}

impl HelperResponse {
    pub fn ok(id: u64, data: ResponseData) -> Self {
        Self {
            id,
            ok: true,
            error: None,
            data: Some(data),
        }
    }

    pub fn err(id: u64, msg: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            error: Some(msg.into()),
            data: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResponseData {
    Pong {
        version: String,
        pid: u32,
        pipe: String,
    },
    Status {
        version: String,
        citrus_pid: Option<u32>,
        zapret_pid: Option<u32>,
        kill_switch_active: bool,
        kill_switch_filter_count: usize,
        kill_switch_tunnel_luid: Option<u64>,
        kill_switch_allowed_ips: Vec<String>,
    },
    Started {
        process: String,
        pid: u32,
    },
    Stopped {
        process: String,
        was_running: bool,
    },
    KillSwitch {
        active: bool,
        filter_count: usize,
    },
    ShuttingDown,
}

/// Parses and validates a single JSON request line.
pub fn parse_request_line(line: &[u8]) -> Result<HelperRequest, String> {
    if line.len() > MAX_FRAME_BYTES {
        return Err(format!("frame exceeds maximum size of {MAX_FRAME_BYTES} bytes"));
    }
    let text = std::str::from_utf8(line).map_err(|_| "frame is not valid UTF-8".to_string())?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("empty frame".to_string());
    }
    serde_json::from_str::<HelperRequest>(trimmed).map_err(|e| format!("invalid JSON request: {e}"))
}

/// Serializes a response as a single newline-terminated UTF-8 JSON line.
pub fn serialize_response(resp: &HelperResponse) -> Vec<u8> {
    let mut out = serde_json::to_vec(resp).unwrap_or_else(|_| {
        br#"{"id":0,"ok":false,"error":"serialization error"}"#.to_vec()
    });
    if out.len() + 1 > MAX_FRAME_BYTES {
        out = format!(
            r#"{{"id":{},"ok":false,"error":"response exceeds frame limit"}}"#,
            resp.id
        )
        .into_bytes();
    }
    out.push(b'\n');
    out
}

/// Rejects empty strings, control characters, and NUL bytes.
fn reject_control_chars(s: &str, label: &str) -> Result<(), String> {
    if s.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if s.chars().any(|c| c == '\0' || c == '\r' || c == '\n' || c.is_control()) {
        return Err(format!("{label} contains invalid control characters"));
    }
    Ok(())
}

/// Rejects remote UNC paths (`\\server\share` or `//server/share`) while permitting
/// Windows extended local drive prefixes (`\\?\C:\...`).
fn reject_unc_path(raw: &str, label: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        let is_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/');
        if !is_drive {
            return Err(format!("{label} must be a local drive path"));
        }
        return Ok(());
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(format!("{label} must not be a UNC/network path"));
    }
    Ok(())
}

fn has_parent_traversal(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

/// Resolves the helper's own install directory strictly from `std::env::current_exe()`
/// (never from client-supplied input).
pub fn helper_install_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("cannot resolve helper executable path: {e}"))?;
    let canon_exe = std::fs::canonicalize(&exe)
        .map_err(|e| format!("cannot canonicalize helper executable path: {e}"))?;
    canon_exe
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "helper executable has no parent directory".to_string())
}

/// Verifies on Windows that `path` is owned strictly by SYSTEM / Administrators / TrustedInstaller
/// and that no other principal holds write/modify/delete/DACL/owner permissions on it.
/// Fails closed if security info cannot be read or if the DACL is null.
pub fn verify_admin_only_path(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        acl_check::verify_admin_only_path(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(windows)]
mod acl_check {
    use std::ffi::c_void;
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{LocalFree, GENERIC_ALL, GENERIC_WRITE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, ACCESS_ALLOWED_ACE, ACL,
        ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const INHERIT_ONLY_ACE: u8 = 0x08;

    const TRUSTED_SIDS: &[&str] = &[
        "S-1-5-18", // LocalSystem
        "S-1-5-32-544", // Built-in Administrators
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
    ];

    const WRITE_OR_MODIFY_MASK: u32 = GENERIC_ALL
        | GENERIC_WRITE
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
        | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        | 0x0000_0010 // FILE_WRITE_EA
        | 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0000_0100; // FILE_WRITE_ATTRIBUTES

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Strips Windows verbatim local-drive prefix (`\\?\`) before calling Win32 security APIs.
    fn strip_verbatim(path: &Path) -> String {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            let bytes = rest.as_bytes();
            if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                return rest.to_string();
            }
        }
        s.into_owned()
    }

    unsafe fn sid_to_string(sid: PSID) -> Result<String, String> {
        if sid.is_null() {
            return Err("null SID".to_string());
        }
        let mut wide: *mut u16 = null_mut();
        if ConvertSidToStringSidW(sid, &mut wide) == 0 || wide.is_null() {
            return Err("ConvertSidToStringSidW failed".to_string());
        }
        let mut len = 0usize;
        while *wide.add(len) != 0 {
            len += 1;
        }
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(wide, len));
        LocalFree(wide.cast::<c_void>());
        Ok(out)
    }

    fn is_trusted_sid(sid_str: &str) -> bool {
        TRUSTED_SIDS.iter().any(|&t| t.eq_ignore_ascii_case(sid_str))
    }

    pub fn verify_admin_only_path(path: &Path) -> Result<(), String> {
        let path_w = to_wide(&strip_verbatim(path));
        unsafe {
            let mut owner: PSID = null_mut();
            let mut dacl: *mut ACL = null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            let rc = GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            );
            if rc != 0 || sd.is_null() {
                return Err(format!(
                    "cannot inspect ACL for {}: error {rc}",
                    path.display()
                ));
            }

            let res = (|| -> Result<(), String> {
                let owner_sid = sid_to_string(owner)
                    .map_err(|e| format!("cannot read owner SID for {}: {e}", path.display()))?;
                if !is_trusted_sid(&owner_sid) {
                    return Err(format!(
                        "path {} is not owned by SYSTEM/Administrators (owner: {owner_sid})",
                        path.display()
                    ));
                }

                // Null DACL grants Everyone Full Control — always fail closed.
                if dacl.is_null() {
                    return Err(format!("path {} has a null DACL", path.display()));
                }

                let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
                let ok = GetAclInformation(
                    dacl,
                    (&mut info as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                );
                if ok == 0 {
                    return Err(format!("GetAclInformation failed for {}", path.display()));
                }

                for i in 0..info.AceCount {
                    let mut ace_ptr: *mut c_void = null_mut();
                    if GetAce(dacl, i, &mut ace_ptr) == 0 || ace_ptr.is_null() {
                        return Err(format!("GetAce({i}) failed for {}", path.display()));
                    }
                    let ace = &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>());
                    if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                        continue;
                    }
                    // Ignore inherit-only ACEs that do not apply to the object itself.
                    if (ace.Header.AceFlags & INHERIT_ONLY_ACE) != 0 {
                        continue;
                    }
                    if (ace.Mask & WRITE_OR_MODIFY_MASK) != 0 {
                        let sid_ptr = (&ace.SidStart as *const u32).cast::<c_void>() as PSID;
                        let sid_str = sid_to_string(sid_ptr)?;
                        if !is_trusted_sid(&sid_str) {
                            return Err(format!(
                                "path {} grants write/modify access to untrusted SID {sid_str}",
                                path.display()
                            ));
                        }
                    }
                }
                Ok(())
            })();

            LocalFree(sd);
            res
        }
    }
}

/// Validates and canonicalizes `citrus.exe` + config file paths strictly inside the
/// service-owned `install_dir` (`<install_dir>\core\citrus.exe` and `<install_dir>\runtime\*`),
/// enforcing admin-only ACLs on `install_dir`, `exe_path`, and `config_path`.
pub fn validate_citrus_launch_in(
    install_dir: &Path,
    exe_path: &str,
    config_path: &str,
    enforce_admin_acl: bool,
) -> Result<(PathBuf, PathBuf), String> {
    reject_control_chars(exe_path, "exe_path")?;
    reject_control_chars(config_path, "config_path")?;
    reject_unc_path(exe_path, "exe_path")?;
    reject_unc_path(config_path, "config_path")?;

    let canon_install = std::fs::canonicalize(install_dir)
        .map_err(|e| format!("install_dir cannot be resolved: {e}"))?;
    if !canon_install.is_dir() {
        return Err("install_dir is not a directory".to_string());
    }

    let expected_exe = std::fs::canonicalize(canon_install.join("core").join("citrus.exe"))
        .map_err(|e| format!("expected <install>\\core\\citrus.exe cannot be resolved: {e}"))?;

    let exe_p = Path::new(exe_path);
    if has_parent_traversal(exe_p) {
        return Err("exe_path must not contain '..' traversal".to_string());
    }
    let canon_exe = std::fs::canonicalize(exe_p)
        .map_err(|e| format!("citrus exe_path cannot be resolved: {e}"))?;
    if !canon_exe.is_file() {
        return Err("citrus exe_path is not a regular file".to_string());
    }
    if canon_exe != expected_exe {
        return Err("citrus exe_path must equal <install>\\core\\citrus.exe".to_string());
    }

    let runtime_dir = canon_install.join("runtime");
    let canon_runtime = std::fs::canonicalize(&runtime_dir)
        .map_err(|_| "config_path must reside inside <install>\\runtime".to_string())?;

    let cfg_p = Path::new(config_path);
    if has_parent_traversal(cfg_p) {
        return Err("config_path must not contain '..' traversal".to_string());
    }
    let canon_cfg = std::fs::canonicalize(cfg_p)
        .map_err(|e| format!("config_path cannot be resolved: {e}"))?;
    if !canon_cfg.is_file() {
        return Err("config_path is not a regular file".to_string());
    }
    if !canon_cfg.starts_with(&canon_runtime) {
        return Err("config_path must reside inside <install>\\runtime".to_string());
    }
    let ext_ok = canon_cfg
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            e.eq_ignore_ascii_case("json")
                || e.eq_ignore_ascii_case("yaml")
                || e.eq_ignore_ascii_case("yml")
        });
    if !ext_ok {
        return Err("config_path extension must be .json, .yaml, or .yml".to_string());
    }

    if enforce_admin_acl {
        verify_admin_only_path(&canon_install)?;
        verify_admin_only_path(&canon_exe)?;
        verify_admin_only_path(&canon_runtime)?;
        verify_admin_only_path(&canon_cfg)?;
    }

    Ok((canon_exe, canon_cfg))
}

/// Validates and canonicalizes `winws2.exe`/`winws.exe`, `zapret_dir`, and every Zapret CLI
/// argument strictly inside the service-owned `<install_dir>\zapret`, enforcing admin-only ACLs.
pub fn validate_zapret_launch_in(
    install_dir: &Path,
    exe_path: &str,
    zapret_dir: &str,
    args: &[String],
    enforce_admin_acl: bool,
) -> Result<(PathBuf, PathBuf, Vec<String>), String> {
    reject_control_chars(exe_path, "exe_path")?;
    reject_control_chars(zapret_dir, "zapret_dir")?;
    reject_unc_path(exe_path, "exe_path")?;
    reject_unc_path(zapret_dir, "zapret_dir")?;

    let canon_install = std::fs::canonicalize(install_dir)
        .map_err(|e| format!("install_dir cannot be resolved: {e}"))?;
    if !canon_install.is_dir() {
        return Err("install_dir is not a directory".to_string());
    }

    let expected_zdir = std::fs::canonicalize(canon_install.join("zapret"))
        .map_err(|e| format!("expected <install>\\zapret cannot be resolved: {e}"))?;

    let zdir_p = Path::new(zapret_dir);
    if has_parent_traversal(zdir_p) {
        return Err("zapret_dir must not contain '..' traversal".to_string());
    }
    let canon_zdir = std::fs::canonicalize(zdir_p)
        .map_err(|e| format!("zapret_dir cannot be resolved: {e}"))?;
    if !canon_zdir.is_dir() {
        return Err("zapret_dir is not a directory".to_string());
    }
    if canon_zdir != expected_zdir {
        return Err("zapret_dir must equal <install>\\zapret".to_string());
    }

    let exe_p = Path::new(exe_path);
    if has_parent_traversal(exe_p) {
        return Err("exe_path must not contain '..' traversal".to_string());
    }
    let canon_exe = std::fs::canonicalize(exe_p)
        .map_err(|e| format!("zapret exe_path cannot be resolved: {e}"))?;
    if !canon_exe.is_file() {
        return Err("zapret exe_path is not a regular file".to_string());
    }
    let exe_name = canon_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if !exe_name.eq_ignore_ascii_case("winws2.exe") && !exe_name.eq_ignore_ascii_case("winws.exe") {
        return Err("zapret exe_path filename must be winws2.exe or winws.exe".to_string());
    }
    if !canon_exe.starts_with(&canon_zdir) {
        return Err("zapret exe_path must reside inside <install>\\zapret".to_string());
    }

    if enforce_admin_acl {
        verify_admin_only_path(&canon_install)?;
        verify_admin_only_path(&canon_zdir)?;
        verify_admin_only_path(&canon_exe)?;
    }

    let sanitized = validate_zapret_args(args, &canon_zdir)?;
    Ok((canon_exe, canon_zdir, sanitized))
}

/// Strictly validates every Zapret flag against an explicit allowlist and confines
/// all file-referencing arguments (especially `--lua-init=@...`) inside `canon_zdir`.
pub fn validate_zapret_args(args: &[String], canon_zdir: &Path) -> Result<Vec<String>, String> {
    if args.is_empty() {
        return Err("zapret args must not be empty".to_string());
    }
    if args.len() > MAX_ZAPRET_ARGS {
        return Err(format!("too many zapret args (max {MAX_ZAPRET_ARGS})"));
    }

    let mut out = Vec::with_capacity(args.len());
    for raw in args {
        reject_control_chars(raw, "zapret arg")?;
        if raw.len() > MAX_ZAPRET_ARG_LEN {
            return Err("zapret arg exceeds maximum length".to_string());
        }
        if !raw.starts_with("--") {
            return Err(format!("disallowed positional zapret arg: {raw}"));
        }

        let (flag, value_opt) = match raw.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (raw.as_str(), None),
        };
        let flag_lower = flag.to_ascii_lowercase();

        if !is_allowed_zapret_flag(&flag_lower, value_opt.is_some()) {
            return Err(format!("disallowed zapret flag: {flag}"));
        }

        if let Some(val) = value_opt {
            match flag_lower.as_str() {
                "--lua-init" => {
                    validate_lua_init(val, canon_zdir)?;
                }
                "--lua-desync" => {
                    validate_lua_desync(val)?;
                }
                "--blob" => {
                    validate_blob_arg(val, canon_zdir)?;
                }
                "--hostlist"
                | "--hostlist-exclude"
                | "--ipset"
                | "--ipset-exclude"
                | "--dpi-desync-fake-tls"
                | "--dpi-desync-fake-quic"
                | "--dpi-desync-fake-http"
                | "--dpi-desync-fake-unknown"
                | "--dpi-desync-fake-unknown-udp"
                | "--dpi-desync-fake-syndata"
                | "--dpi-desync-split-seqovl-pattern"
                | "--wf-raw-part" => {
                    validate_maybe_confined_file(val, canon_zdir, false, &flag_lower)?;
                }
                "--hostlist-auto" | "--wf-save" => {
                    validate_maybe_confined_file(val, canon_zdir, true, &flag_lower)?;
                }
                "--wf-raw" => {
                    // Reject file inclusion via @ outside zapret_dir.
                    if val.trim_start().starts_with('@') {
                        validate_confined_file(val.trim_start().trim_start_matches('@'), canon_zdir, false, &flag_lower)?;
                    }
                }
                _ => {
                    // Extra defense: disallow '@' file indirection on non-file flags.
                    if val.starts_with('@') {
                        return Err(format!("file indirection '@' not allowed for {flag}"));
                    }
                }
            }
        }

        out.push(raw.clone());
    }

    Ok(out)
}

fn is_allowed_zapret_flag(flag_lower: &str, has_value: bool) -> bool {
    match flag_lower {
        // Standalone flags (value optional or forbidden)
        "--new" | "--skip" | "--ctrack-disable" | "--ipcache-hostname" => !has_value,
        "--debug" => true,

        // Value-required flags
        "--name"
        | "--comment"
        | "--wf-tcp"
        | "--wf-tcp-out"
        | "--wf-tcp-in"
        | "--wf-udp"
        | "--wf-udp-out"
        | "--wf-udp-in"
        | "--wf-l3"
        | "--wf-raw"
        | "--wf-raw-part"
        | "--wf-save"
        | "--wf-iface"
        | "--wf-filter-lan"
        | "--wf-filter-loopback"
        | "--filter-tcp"
        | "--filter-udp"
        | "--filter-l3"
        | "--filter-l7"
        | "--filter-ssid"
        | "--hostlist"
        | "--hostlist-exclude"
        | "--hostlist-auto"
        | "--hostlist-auto-fail-threshold"
        | "--hostlist-auto-fail-time"
        | "--hostlist-auto-retrans-threshold"
        | "--hostlist-domains"
        | "--hostlist-exclude-domains"
        | "--ipset"
        | "--ipset-exclude"
        | "--ipset-ip"
        | "--ipset-exclude-ip"
        | "--lua-init"
        | "--lua-desync"
        | "--lua-gc"
        | "--dpi-desync"
        | "--dpi-desync-ttl"
        | "--dpi-desync-ttl6"
        | "--dpi-desync-autottl"
        | "--dpi-desync-autottl6"
        | "--dpi-desync-fooling"
        | "--dpi-desync-repeats"
        | "--dpi-desync-skip-nosni"
        | "--dpi-desync-split-pos"
        | "--dpi-desync-split-seqovl"
        | "--dpi-desync-split-seqovl-pattern"
        | "--dpi-desync-split-tls"
        | "--dpi-desync-split-http-req"
        | "--dpi-desync-fake-tls"
        | "--dpi-desync-fake-tls-mod"
        | "--dpi-desync-fake-quic"
        | "--dpi-desync-fake-http"
        | "--dpi-desync-fake-unknown"
        | "--dpi-desync-fake-unknown-udp"
        | "--dpi-desync-fake-syndata"
        | "--dpi-desync-badseq-increment"
        | "--dpi-desync-badack-increment"
        | "--dpi-desync-any-protocol"
        | "--dpi-desync-cutoff"
        | "--dpi-desync-start"
        | "--dpi-desync-fwmark"
        | "--dpi-desync-window-div"
        | "--dpi-desync-window-min"
        | "--dpi-desync-window-max"
        | "--import"
        | "--out-range"
        | "--in-range"
        | "--payload"
        | "--blob"
        | "--ctrack-timeouts"
        | "--ipcache-lifetime"
        | "--dup"
        | "--dup-ttl"
        | "--dup-fooling"
        | "--dup-cutoff"
        | "--dup-start"
        | "--orig-ttl"
        | "--orig-autottl"
        | "--orig-mod-start"
        | "--orig-mod-cutoff"
        | "--ws-opt"
        | "--ssid-filter"
        | "--nlm-filter"
        | "--nlm-list" => has_value,

        _ => false,
    }
}

fn strip_outer_quotes(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Strictly confines `--lua-init=@<path>` to existing `.lua` files inside `canon_zdir`.
/// Inline Lua snippets (without `@`) are explicitly rejected.
fn validate_lua_init(val: &str, canon_zdir: &Path) -> Result<(), String> {
    let trimmed = val.trim();
    let Some(after_at) = trimmed.strip_prefix('@') else {
        return Err("--lua-init must reference a .lua file inside zapret directory via '@'".to_string());
    };
    let clean = strip_outer_quotes(after_at);
    let canon = validate_confined_file(clean, canon_zdir, false, "--lua-init")?;
    let is_lua = canon
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("lua"));
    if !is_lua {
        return Err("--lua-init target must have .lua extension".to_string());
    }
    Ok(())
}

/// Defense-in-depth screening for `--lua-desync=<spec>`.
fn validate_lua_desync(val: &str) -> Result<(), String> {
    if val.is_empty() {
        return Err("--lua-desync value must not be empty".to_string());
    }
    let lower = val.to_ascii_lowercase();
    for banned in ["loadfile", "dofile", "os.execute", "io.popen", "package.loadlib"] {
        if lower.contains(banned) {
            return Err(format!("--lua-desync contains forbidden token: {banned}"));
        }
    }
    Ok(())
}

/// Allows `--blob=name:0x...` or `--blob=name:@<file-inside-zapret-dir>`.
fn validate_blob_arg(val: &str, canon_zdir: &Path) -> Result<(), String> {
    let Some((_name, spec)) = val.split_once(':') else {
        return Err("--blob must be formatted as name:spec".to_string());
    };
    if let Some(after_at) = spec.trim().strip_prefix('@') {
        let clean = strip_outer_quotes(after_at);
        validate_confined_file(clean, canon_zdir, false, "--blob")?;
    }
    Ok(())
}

fn validate_maybe_confined_file(
    val: &str,
    canon_zdir: &Path,
    allow_missing_leaf: bool,
    flag: &str,
) -> Result<(), String> {
    let trimmed = val.trim();
    if let Some(after_at) = trimmed.strip_prefix('@') {
        let clean = strip_outer_quotes(after_at);
        validate_confined_file(clean, canon_zdir, allow_missing_leaf, flag)?;
        return Ok(());
    }
    let clean = strip_outer_quotes(trimmed);
    // Built-in token names (e.g. `tls_google`, `fake_default_tls`, `0x1234`) have no separators.
    let looks_like_path = clean.contains('\\')
        || clean.contains('/')
        || clean.contains(':')
        || clean.ends_with(".txt")
        || clean.ends_with(".bin")
        || clean.ends_with(".lua")
        || clean.ends_with(".dat");
    if looks_like_path {
        // Ignore special literal prefix `0x` hex blobs if somehow matched.
        if clean.starts_with("0x") || clean.starts_with("0X") {
            return Ok(());
        }
        // Ignore special winws token `+...` only if no path separator.
        if clean.starts_with('+') && !clean.contains('\\') && !clean.contains('/') && !clean.contains(':') {
            return Ok(());
        }
        validate_confined_file(clean, canon_zdir, allow_missing_leaf, flag)?;
    }
    Ok(())
}

fn validate_confined_file(
    raw_path: &str,
    canon_zdir: &Path,
    allow_missing_leaf: bool,
    flag: &str,
) -> Result<PathBuf, String> {
    reject_control_chars(raw_path, flag)?;
    reject_unc_path(raw_path, flag)?;

    let p = Path::new(raw_path);
    if has_parent_traversal(p) {
        return Err(format!("{flag} path must not contain '..' traversal"));
    }

    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else {
        canon_zdir.join(p)
    };

    if candidate.exists() {
        let canon = std::fs::canonicalize(&candidate)
            .map_err(|e| format!("{flag} path cannot be resolved: {e}"))?;
        if !canon.starts_with(canon_zdir) {
            return Err(format!("{flag} path escapes zapret directory"));
        }
        if !canon.is_file() {
            return Err(format!("{flag} path is not a regular file"));
        }
        Ok(canon)
    } else if allow_missing_leaf {
        let parent = candidate
            .parent()
            .ok_or_else(|| format!("{flag} path has no parent directory"))?;
        let canon_parent = std::fs::canonicalize(parent)
            .map_err(|e| format!("{flag} parent dir cannot be resolved: {e}"))?;
        if !canon_parent.starts_with(canon_zdir) {
            return Err(format!("{flag} path escapes zapret directory"));
        }
        let leaf = candidate
            .file_name()
            .ok_or_else(|| format!("{flag} path missing filename"))?;
        Ok(canon_parent.join(leaf))
    } else {
        Err(format!("{flag} target file does not exist inside zapret directory"))
    }
}

/// Validates and parses an IP or CIDR allowlist entry for the WFP Kill Switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidrRule {
    pub addr: IpAddr,
    pub prefix_len: u8,
    pub original: String,
}

pub fn validate_allowed_ips(entries: &[String]) -> Result<Vec<CidrRule>, String> {
    if entries.len() > MAX_ALLOWED_IPS {
        return Err(format!("allowed_ips exceeds maximum of {MAX_ALLOWED_IPS} entries"));
    }
    let mut out = Vec::with_capacity(entries.len());
    for raw in entries {
        let s = raw.trim();
        if s.is_empty() {
            return Err("allowed_ips contains empty entry".to_string());
        }
        if let Some((ip_s, pfx_s)) = s.split_once('/') {
            let addr: IpAddr = ip_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid IP in allowed_ips: {s}"))?;
            let max_pfx = match addr {
                IpAddr::V4(_) => 32u8,
                IpAddr::V6(_) => 128u8,
            };
            let prefix_len: u8 = pfx_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid CIDR prefix in allowed_ips: {s}"))?;
            if prefix_len > max_pfx {
                return Err(format!("CIDR prefix out of range in allowed_ips: {s}"));
            }
            out.push(CidrRule {
                addr,
                prefix_len,
                original: format!("{addr}/{prefix_len}"),
            });
        } else {
            let addr: IpAddr = s
                .parse()
                .map_err(|_| format!("invalid IP in allowed_ips: {s}"))?;
            let prefix_len = match addr {
                IpAddr::V4(_) => 32u8,
                IpAddr::V6(_) => 128u8,
            };
            out.push(CidrRule {
                addr,
                prefix_len,
                original: addr.to_string(),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_oversized_frame() {
        let big = vec![b'a'; MAX_FRAME_BYTES + 1];
        assert!(parse_request_line(&big).is_err());
    }

    #[test]
    fn parses_ping_and_kill_switch_requests() {
        let r = parse_request_line(br#"{"id":1,"cmd":"ping"}"#).unwrap();
        assert_eq!(r.id, 1);
        assert!(matches!(r.command, HelperCommand::Ping));

        let r2 = parse_request_line(
            br#"{"id":7,"cmd":"enable_kill_switch","tunnel_luid":42,"allowed_ips":["1.1.1.1","198.51.100.0/24","2001:db8::/32"]}"#,
        )
        .unwrap();
        assert_eq!(r2.id, 7);
        assert!(matches!(r2.command, HelperCommand::EnableKillSwitch { .. }));
    }

    #[test]
    fn validates_lua_init_confinement() {
        let tmp = std::env::temp_dir().join(format!("astat-helper-test-{}", std::process::id()));
        let zdir = tmp.join("zapret");
        let lua_dir = zdir.join("lua");
        let outside = tmp.join("evil.lua");
        fs::create_dir_all(&lua_dir).unwrap();
        let good_lua = lua_dir.join("blobs.lua");
        fs::write(&good_lua, "-- ok").unwrap();
        fs::write(&outside, "-- evil").unwrap();

        let canon_zdir = fs::canonicalize(&zdir).unwrap();

        // Allowed: file inside zapret dir
        let ok_args = vec![format!("--lua-init=@{}", good_lua.display())];
        assert!(validate_zapret_args(&ok_args, &canon_zdir).is_ok());

        // Rejected: inline lua without @
        assert!(validate_zapret_args(&["--lua-init=os.execute('calc')".to_string()], &canon_zdir).is_err());

        // Rejected: file outside zapret dir
        let bad_args = vec![format!("--lua-init=@{}", outside.display())];
        assert!(validate_zapret_args(&bad_args, &canon_zdir).is_err());

        // Rejected: traversal
        assert!(validate_zapret_args(&["--lua-init=@..\\evil.lua".to_string()], &canon_zdir).is_err());

        // Rejected: unknown flag
        assert!(validate_zapret_args(&["--exec=cmd.exe".to_string()], &canon_zdir).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn validates_allowed_ips_and_cidrs() {
        let parsed = validate_allowed_ips(&[
            "1.1.1.1".to_string(),
            "203.0.113.0/24".to_string(),
            "2606:4700:4700::1111".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].prefix_len, 32);
        assert_eq!(parsed[1].prefix_len, 24);
        assert_eq!(parsed[2].prefix_len, 128);

        assert!(validate_allowed_ips(&["999.1.1.1".to_string()]).is_err());
        assert!(validate_allowed_ips(&["1.1.1.1/33".to_string()]).is_err());
    }

    #[test]
    fn rejects_external_citrus_and_zapret_paths_and_user_appdata_config() {
        let base = std::env::temp_dir().join(format!("astat-helper-lpe-test-{}", std::process::id()));
        let install_dir = base.join("install");
        let core_dir = install_dir.join("core");
        let runtime_dir = install_dir.join("runtime");
        let zapret_dir = install_dir.join("zapret");
        let zbin_dir = zapret_dir.join("bin");
        let temp_evil_dir = base.join("temp_evil");
        let appdata_dir = base.join("appdata");

        fs::create_dir_all(&core_dir).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();
        fs::create_dir_all(&zbin_dir).unwrap();
        fs::create_dir_all(&temp_evil_dir).unwrap();
        fs::create_dir_all(&appdata_dir).unwrap();

        let good_citrus = core_dir.join("citrus.exe");
        let evil_citrus = temp_evil_dir.join("citrus.exe");
        let good_cfg = runtime_dir.join("citrus.json");
        let evil_cfg = appdata_dir.join("citrus.json");
        let good_winws = zbin_dir.join("winws2.exe");
        let evil_winws = temp_evil_dir.join("winws2.exe");
        fs::write(&good_citrus, b"MZ").unwrap();
        fs::write(&evil_citrus, b"MZ").unwrap();
        fs::write(&good_cfg, b"{}").unwrap();
        fs::write(&evil_cfg, b"{}").unwrap();
        fs::write(&good_winws, b"MZ").unwrap();
        fs::write(&evil_winws, b"MZ").unwrap();

        // Legitimate layout passes path confinement check (ACL check tested separately below).
        assert!(validate_citrus_launch_in(
            &install_dir,
            &good_citrus.to_string_lossy(),
            &good_cfg.to_string_lossy(),
            false,
        )
        .is_ok());

        // C:\Temp\citrus.exe-style hijack MUST be rejected even with matching filename.
        assert!(validate_citrus_launch_in(
            &install_dir,
            &evil_citrus.to_string_lossy(),
            &good_cfg.to_string_lossy(),
            false,
        )
        .is_err());

        // Config outside <install>\runtime (e.g. %APPDATA%) MUST be rejected.
        assert!(validate_citrus_launch_in(
            &install_dir,
            &good_citrus.to_string_lossy(),
            &evil_cfg.to_string_lossy(),
            false,
        )
        .is_err());

        // Alternate zapret_dir outside <install>\zapret MUST be rejected.
        assert!(validate_zapret_launch_in(
            &install_dir,
            &evil_winws.to_string_lossy(),
            &temp_evil_dir.to_string_lossy(),
            &["--wf-tcp=443".to_string()],
            false,
        )
        .is_err());

        // Valid <install>\zapret\bin\winws2.exe passes confinement.
        assert!(validate_zapret_launch_in(
            &install_dir,
            &good_winws.to_string_lossy(),
            &zapret_dir.to_string_lossy(),
            &["--wf-tcp=443".to_string()],
            false,
        )
        .is_ok());

        // On Windows, a user-temp directory MUST FAIL admin-only ACL verification.
        #[cfg(windows)]
        {
            assert!(verify_admin_only_path(&install_dir).is_err());
            assert!(validate_citrus_launch_in(
                &install_dir,
                &good_citrus.to_string_lossy(),
                &good_cfg.to_string_lossy(),
                true,
            )
            .is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }
}
