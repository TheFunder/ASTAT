//! Named Pipe JSON-RPC client for `\\.\pipe\ASTATService` (v7.0.0, protocol 1).
//!
//! Matches `native/service/astat_service.c` and `ServiceIpcClient.kt` byte-for-byte:
//! - Hard allowlist of exactly 10 methods.
//! - Zero arbitrary executable paths, shell commands, or CLI args sent over IPC.
//! - UTF-8 newline-delimited JSON capped strictly at 1 MiB both directions.
//! - `id` verification, strict timeout handling, secret redaction in errors.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::security::redact_sensitive;
use crate::storage::is_safe_zapret_preset_id;

pub const PIPE_PATH: &str = r"\\.\pipe\ASTATService";
pub const MAX_MESSAGE_BYTES: usize = 1_048_576;
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
pub const PING_TIMEOUT_MS: u64 = 800;
pub const PROTOCOL_VERSION: i64 = 1;
pub const DEFAULT_TUN_ALIAS: &str = "ASTAT";

// JSON-RPC error codes matching astat_service.c
pub const ERR_PARSE: i32 = -32700;
pub const ERR_INVALID_REQUEST: i32 = -32600;
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const ERR_INVALID_PARAMS: i32 = -32602;
pub const ERR_CONFLICT: i32 = -32001;
pub const ERR_BINARY_MISSING: i32 = -32002;
pub const ERR_SPAWN_FAILED: i32 = -32003;
pub const ERR_WFP_FAILED: i32 = -32004;
pub const ERR_TRANSPORT: i32 = -32099;
pub const ERR_TIMEOUT: i32 = -32098;

pub const METHOD_PING: &str = "ping";
pub const METHOD_STATUS: &str = "status";
pub const METHOD_VPN_START: &str = "vpn.start";
pub const METHOD_VPN_STOP: &str = "vpn.stop";
pub const METHOD_PROBE_START: &str = "probe.start";
pub const METHOD_PROBE_STOP: &str = "probe.stop";
pub const METHOD_KS_ENGAGE: &str = "ks.engage";
pub const METHOD_KS_DISENGAGE: &str = "ks.disengage";
pub const METHOD_ZAPRET_START: &str = "zapret.start";
pub const METHOD_ZAPRET_STOP: &str = "zapret.stop";

pub const ALLOWED_METHODS: &[&str] = &[
    METHOD_PING,
    METHOD_STATUS,
    METHOD_VPN_START,
    METHOD_VPN_STOP,
    METHOD_PROBE_START,
    METHOD_PROBE_STOP,
    METHOD_KS_ENGAGE,
    METHOD_KS_DISENGAGE,
    METHOD_ZAPRET_START,
    METHOD_ZAPRET_STOP,
];

const AVAILABILITY_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_SERVER_IPS: usize = 64;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct ServiceIpcError {
    pub code: i32,
    pub message: String,
}

impl ServiceIpcError {
    pub fn new(code: i32, raw_message: Option<&str>) -> Self {
        Self {
            code,
            message: humanize_error(code, raw_message),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceStatus {
    pub service: String,
    pub version: String,
    pub vpn_running: bool,
    pub vpn_pid: u64,
    pub vpn_controller_port: u16,
    pub probe_running: bool,
    pub probe_pid: u64,
    pub probe_controller_port: u16,
    pub zapret_running: bool,
    pub zapret_pid: u64,
    pub zapret_preset: String,
    pub ks_engaged: bool,
    pub tun_attached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VkTurnServiceParams {
    pub source: String,
    pub vk_link: String,
    pub broker_url: String,
    pub broker_key: String,
    pub peer: String,
    pub listen: String,
    pub streams: i32,
    pub udp: bool,
    pub watchdog_sec: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnStartResult {
    pub pid: u64,
    pub controller_port: u16,
    pub vkturn_pid: u64,
    pub config_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeStartResult {
    pub pid: u64,
    pub controller_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsEngageResult {
    pub engaged: bool,
    pub tun_attached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZapretStartResult {
    pub pid: u64,
    pub preset: String,
}

/// Injectable transport trait allowing unit tests to mock `\\.\pipe\ASTATService`.
pub trait ServicePipeTransport: Send + Sync {
    fn exchange(&self, request_line: &str, timeout: Duration) -> Result<String, ServiceIpcError>;
}

pub fn humanize_error(code: i32, raw_message: Option<&str>) -> String {
    let safe_detail = raw_message
        .map(|s| redact_sensitive(s).trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(160).collect::<String>());
    match code {
        ERR_METHOD_NOT_FOUND => "Служба ASTATService отклонила недопустимый метод".into(),
        ERR_INVALID_PARAMS => safe_detail
            .map(|d| format!("Некорректные параметры службы: {d}"))
            .unwrap_or_else(|| "Некорректные параметры запроса к службе".into()),
        ERR_CONFLICT => safe_detail
            .map(|d| format!("Конфликт режимов: {d}"))
            .unwrap_or_else(|| "Конфликт VPN и Zapret в службе ASTATService".into()),
        ERR_BINARY_MISSING => safe_detail
            .map(|d| format!("Файл ядра не найден или небезопасен: {d}"))
            .unwrap_or_else(|| "Компоненты ядра не найдены или нарушена проверка пути".into()),
        ERR_SPAWN_FAILED => safe_detail
            .map(|d| format!("Не удалось запустить процесс в службе: {d}"))
            .unwrap_or_else(|| "Служба ASTATService не смогла запустить процесс".into()),
        ERR_WFP_FAILED => safe_detail
            .map(|d| format!("Ошибка Kill Switch (WFP): {d}"))
            .unwrap_or_else(|| "Служба ASTATService не смогла применить Kill Switch (WFP)".into()),
        ERR_PARSE | ERR_INVALID_REQUEST => "Ошибка формата IPC-сообщения ASTATService".into(),
        ERR_TIMEOUT => "Таймаут ответа от службы ASTATService".into(),
        ERR_TRANSPORT => "Служба ASTATService недоступна".into(),
        _ => safe_detail
            .map(|d| format!("Ошибка ASTATService ({code}): {d}"))
            .unwrap_or_else(|| format!("Ошибка ASTATService ({code})")),
    }
}

pub fn validate_method(method: &str) -> Result<(), ServiceIpcError> {
    if ALLOWED_METHODS.contains(&method) {
        Ok(())
    } else {
        Err(ServiceIpcError::new(
            ERR_METHOD_NOT_FOUND,
            Some(&format!("method not allowed: {method}")),
        ))
    }
}

pub fn build_request_json(
    id: u64,
    method: &str,
    params: Value,
) -> Result<String, ServiceIpcError> {
    validate_method(method)?;
    if !params.is_object() {
        return Err(ServiceIpcError::new(
            ERR_INVALID_PARAMS,
            Some("params must be an object"),
        ));
    }
    let obj = json!({
        "id": id,
        "method": method,
        "params": params,
    });
    let encoded = serde_json::to_string(&obj)
        .map_err(|_| ServiceIpcError::new(ERR_PARSE, Some("failed encoding IPC request")))?;
    if encoded.len() + 1 > MAX_MESSAGE_BYTES {
        return Err(ServiceIpcError::new(
            ERR_INVALID_REQUEST,
            Some("IPC request exceeds 1 MiB"),
        ));
    }
    Ok(encoded)
}

pub fn parse_response(raw_line: &str, expected_id: u64) -> Result<Map<String, Value>, ServiceIpcError> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return Err(ServiceIpcError {
            code: ERR_TRANSPORT,
            message: "Пустой ответ от службы ASTATService".into(),
        });
    }
    if trimmed.len() > MAX_MESSAGE_BYTES {
        return Err(ServiceIpcError {
            code: ERR_INVALID_REQUEST,
            message: "Ответ службы ASTATService превышает 1 МБ".into(),
        });
    }
    let root: Value = serde_json::from_str(trimmed).map_err(|_| ServiceIpcError {
        code: ERR_PARSE,
        message: "Некорректный JSON в ответе ASTATService".into(),
    })?;
    let Some(obj) = root.as_object() else {
        return Err(ServiceIpcError {
            code: ERR_PARSE,
            message: "Некорректный JSON в ответе ASTATService".into(),
        });
    };
    let resp_id_opt = obj.get("id").and_then(|v| v.as_u64());
    if let Some(resp_id) = resp_id_opt
        && resp_id != expected_id
    {
        return Err(ServiceIpcError {
            code: ERR_INVALID_REQUEST,
            message: format!("Несовпадение id ответа ASTATService ({resp_id} != {expected_id})"),
        });
    }
    let Some(ok) = obj.get("ok").and_then(|v| v.as_bool()) else {
        return Err(ServiceIpcError {
            code: ERR_PARSE,
            message: "Отсутствует поле ok в ответе ASTATService".into(),
        });
    };
    if !ok {
        let err_obj = obj.get("error").and_then(|v| v.as_object());
        let code = err_obj
            .and_then(|e| e.get("code"))
            .and_then(|v| v.as_i64())
            .map(|c| c as i32)
            .unwrap_or(ERR_INVALID_REQUEST);
        let msg = err_obj
            .and_then(|e| e.get("message"))
            .and_then(|v| v.as_str());
        return Err(ServiceIpcError::new(code, msg));
    }
    if resp_id_opt != Some(expected_id) {
        return Err(ServiceIpcError {
            code: ERR_INVALID_REQUEST,
            message: format!(
                "Отсутствует или некорректен id ответа ASTATService (ожидался {expected_id})"
            ),
        });
    }
    Ok(obj
        .get("result")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default())
}

fn is_disallowed_server_ip(ip: IpAddr, allow_lan: bool) -> bool {
    if !allow_lan {
        return crate::parser::is_disallowed_ssrf_ip(ip);
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o == [0, 0, 0, 0]
                || o == [255, 255, 255, 255]
                || o[0] == 127
                || (o[0] == 169 && o[1] == 254)
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() {
                return true;
            }
            let b = v6.octets();
            if b[0] == 0xFE && (b[1] & 0xC0) == 0x80 {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_server_ip(IpAddr::V4(v4), true);
            }
            false
        }
    }
}

pub fn normalize_server_ips(raw_ips: &[String], allow_lan: bool) -> Vec<String> {
    let mut out = Vec::new();
    for raw in raw_ips {
        let trimmed = raw.trim().trim_matches(|c| c == '[' || c == ']');
        if trimmed.is_empty() || trimmed.len() > 64 {
            continue;
        }
        let Ok(ip) = trimmed.parse::<IpAddr>() else {
            continue;
        };
        if is_disallowed_server_ip(ip, allow_lan) {
            continue;
        }
        let canon = ip.to_string();
        if !out.contains(&canon) {
            out.push(canon);
            if out.len() >= MAX_SERVER_IPS {
                break;
            }
        }
    }
    out
}

pub struct ServiceIpcClient {
    transport: Arc<dyn ServicePipeTransport>,
    default_timeout: Duration,
    request_seq: AtomicU64,
    availability_cache: Mutex<Option<(bool, Instant)>>,
}

impl Default for ServiceIpcClient {
    fn default() -> Self {
        Self::new(Arc::new(NamedPipeTransport::new(PIPE_PATH)))
    }
}

impl ServiceIpcClient {
    pub fn new(transport: Arc<dyn ServicePipeTransport>) -> Self {
        Self {
            transport,
            default_timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            request_seq: AtomicU64::new(1),
            availability_cache: Mutex::new(None),
        }
    }

    pub fn shared() -> Arc<Self> {
        static SHARED: std::sync::LazyLock<Arc<ServiceIpcClient>> =
            std::sync::LazyLock::new(|| Arc::new(ServiceIpcClient::default()));
        Arc::clone(&SHARED)
    }

    pub fn reset_availability_cache(&self) {
        if let Ok(mut guard) = self.availability_cache.lock() {
            *guard = None;
        }
    }

    pub fn is_available(&self, force_refresh: bool) -> bool {
        if !force_refresh
            && let Ok(guard) = self.availability_cache.lock()
            && let Some((cached, at)) = *guard
            && at.elapsed() < AVAILABILITY_CACHE_TTL
        {
            return cached;
        }
        let ok = self
            .ping(Duration::from_millis(PING_TIMEOUT_MS))
            .unwrap_or(false);
        if let Ok(mut guard) = self.availability_cache.lock() {
            *guard = Some((ok, Instant::now()));
        }
        ok
    }

    pub fn call(
        &self,
        method: &str,
        params: Value,
        timeout: Option<Duration>,
    ) -> Result<Map<String, Value>, ServiceIpcError> {
        validate_method(method)?;
        let id = self.request_seq.fetch_add(1, Ordering::Relaxed);
        let payload = build_request_json(id, method, params)?;
        let dur = timeout.unwrap_or(self.default_timeout).max(Duration::from_millis(100));
        let raw_resp = match self.transport.exchange(&payload, dur) {
            Ok(resp) => resp,
            Err(err) => {
                if err.code == ERR_TRANSPORT {
                    self.reset_availability_cache();
                }
                return Err(err);
            }
        };
        parse_response(&raw_resp, id)
    }

    pub fn ping(&self, timeout: Duration) -> Result<bool, ServiceIpcError> {
        let r = self.call(METHOD_PING, json!({}), Some(timeout))?;
        Ok(get_bool(&r, "pong")
            && get_i64(&r, "protocol") == PROTOCOL_VERSION
            && get_str(&r, "service") == "ASTATService")
    }

    pub fn status(&self) -> Result<ServiceStatus, ServiceIpcError> {
        let r = self.call(METHOD_STATUS, json!({}), Some(Duration::from_secs(3)))?;
        let svc = get_str(&r, "service");
        Ok(ServiceStatus {
            service: if svc.is_empty() {
                "ASTATService".into()
            } else {
                svc
            },
            version: get_str(&r, "version"),
            vpn_running: get_bool(&r, "vpnRunning"),
            vpn_pid: get_u64(&r, "vpnPid"),
            vpn_controller_port: get_u16(&r, "vpnControllerPort"),
            probe_running: get_bool(&r, "probeRunning"),
            probe_pid: get_u64(&r, "probePid"),
            probe_controller_port: get_u16(&r, "probeControllerPort"),
            zapret_running: get_bool(&r, "zapretRunning"),
            zapret_pid: get_u64(&r, "zapretPid"),
            zapret_preset: get_str(&r, "zapretPreset"),
            ks_engaged: get_bool(&r, "ksEngaged"),
            tun_attached: get_bool(&r, "tunAttached"),
        })
    }

    pub fn start_vpn(
        &self,
        config_json: &str,
        controller_port: Option<u16>,
        vkturn: Option<&VkTurnServiceParams>,
    ) -> Result<VpnStartResult, ServiceIpcError> {
        if config_json.trim().is_empty() {
            return Err(ServiceIpcError::new(
                ERR_INVALID_PARAMS,
                Some("Пустая конфигурация citrus.json"),
            ));
        }
        let mut params = Map::new();
        params.insert("config".into(), Value::String(config_json.to_owned()));
        if let Some(port) = controller_port
            && port > 0
        {
            params.insert("controllerPort".into(), json!(port));
        }
        if let Some(vk) = vkturn {
            params.insert(
                "vkturn".into(),
                json!({
                    "source": vk.source,
                    "vkLink": vk.vk_link,
                    "brokerUrl": vk.broker_url,
                    "brokerKey": vk.broker_key,
                    "peer": vk.peer,
                    "listen": vk.listen,
                    "streams": vk.streams.clamp(1, 8),
                    "udp": vk.udp,
                    "watchdogSec": vk.watchdog_sec.max(5),
                }),
            );
        }
        let r = match self.call(
            METHOD_VPN_START,
            Value::Object(params),
            Some(Duration::from_secs(35)),
        ) {
            Ok(resp) => resp,
            Err(err) => {
                if err.code == ERR_TIMEOUT {
                    let _ = self.stop_vpn();
                }
                return Err(err);
            }
        };
        Ok(VpnStartResult {
            pid: get_u64(&r, "pid"),
            controller_port: get_u16(&r, "controllerPort"),
            vkturn_pid: get_u64(&r, "vkturnPid"),
            config_path: get_str(&r, "configPath"),
        })
    }

    pub fn stop_vpn(&self) -> Result<bool, ServiceIpcError> {
        let r = self.call(METHOD_VPN_STOP, json!({}), Some(Duration::from_secs(8)))?;
        Ok(get_bool(&r, "stopped"))
    }

    pub fn start_probe(
        &self,
        config_json: &str,
        controller_port: Option<u16>,
    ) -> Result<ProbeStartResult, ServiceIpcError> {
        if config_json.trim().is_empty() {
            return Err(ServiceIpcError::new(
                ERR_INVALID_PARAMS,
                Some("Пустая конфигурация probe.json"),
            ));
        }
        let mut params = Map::new();
        params.insert("config".into(), Value::String(config_json.to_owned()));
        if let Some(port) = controller_port
            && port > 0
        {
            params.insert("controllerPort".into(), json!(port));
        }
        let r = self.call(
            METHOD_PROBE_START,
            Value::Object(params),
            Some(Duration::from_secs(10)),
        )?;
        Ok(ProbeStartResult {
            pid: get_u64(&r, "pid"),
            controller_port: get_u16(&r, "controllerPort"),
        })
    }

    pub fn stop_probe(&self) -> Result<bool, ServiceIpcError> {
        let r = self.call(METHOD_PROBE_STOP, json!({}), Some(Duration::from_secs(5)))?;
        Ok(get_bool(&r, "stopped"))
    }

    pub fn engage_kill_switch(
        &self,
        tun_alias: &str,
        allow_lan: bool,
        server_ips: &[String],
    ) -> Result<KsEngageResult, ServiceIpcError> {
        let alias = {
            let t = tun_alias.trim();
            if t.is_empty() { DEFAULT_TUN_ALIAS } else { t }
        };
        let normalized_ips = normalize_server_ips(server_ips, allow_lan);
        let r = self.call(
            METHOD_KS_ENGAGE,
            json!({
                "tunAlias": alias,
                "allowLan": allow_lan,
                "serverIps": normalized_ips,
            }),
            Some(Duration::from_secs(10)),
        )?;
        Ok(KsEngageResult {
            engaged: get_bool(&r, "engaged"),
            tun_attached: get_bool(&r, "tunAttached"),
        })
    }

    pub fn disengage_kill_switch(&self) -> Result<bool, ServiceIpcError> {
        let r = self.call(METHOD_KS_DISENGAGE, json!({}), Some(Duration::from_secs(8)))?;
        Ok(!get_bool(&r, "engaged"))
    }

    pub fn start_zapret(&self, preset: &str) -> Result<ZapretStartResult, ServiceIpcError> {
        if !is_safe_zapret_preset_id(preset) {
            return Err(ServiceIpcError::new(
                ERR_INVALID_PARAMS,
                Some("Недопустимое имя профиля Zapret"),
            ));
        }
        let r = self.call(
            METHOD_ZAPRET_START,
            json!({ "preset": preset }),
            Some(Duration::from_secs(10)),
        )?;
        let ret_preset = get_str(&r, "preset");
        Ok(ZapretStartResult {
            pid: get_u64(&r, "pid"),
            preset: if ret_preset.is_empty() {
                preset.to_owned()
            } else {
                ret_preset
            },
        })
    }

    pub fn stop_zapret(&self) -> Result<bool, ServiceIpcError> {
        let r = self.call(METHOD_ZAPRET_STOP, json!({}), Some(Duration::from_secs(8)))?;
        Ok(get_bool(&r, "stopped"))
    }
}

fn get_str(m: &Map<String, Value>, k: &str) -> String {
    m.get(k)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned()
}
fn get_bool(m: &Map<String, Value>, k: &str) -> bool {
    m.get(k).and_then(|v| v.as_bool()).unwrap_or(false)
}
fn get_i64(m: &Map<String, Value>, k: &str) -> i64 {
    m.get(k).and_then(|v| v.as_i64()).unwrap_or(0)
}
fn get_u64(m: &Map<String, Value>, k: &str) -> u64 {
    m.get(k).and_then(|v| v.as_u64()).unwrap_or(0)
}
fn get_u16(m: &Map<String, Value>, k: &str) -> u16 {
    m.get(k)
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(0)
}

/// Real Windows Named Pipe transport (`\\.\pipe\ASTATService`) with bounded retry
/// on `ERROR_PIPE_BUSY` (231) and hard timeout via dedicated worker thread.
pub struct NamedPipeTransport {
    pipe_path: String,
}

impl NamedPipeTransport {
    pub fn new(pipe_path: impl Into<String>) -> Self {
        Self {
            pipe_path: pipe_path.into(),
        }
    }
}

#[cfg(windows)]
fn query_astat_service_pid() -> Option<u32> {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Default)]
    struct ServiceStatusProcess {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
        dw_process_id: u32,
        dw_service_flags: u32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenSCManagerW(
            lp_machine_name: *const u16,
            lp_database_name: *const u16,
            dw_desired_access: u32,
        ) -> *mut c_void;
        fn OpenServiceW(
            h_sc_manager: *mut c_void,
            lp_service_name: *const u16,
            dw_desired_access: u32,
        ) -> *mut c_void;
        fn QueryServiceStatusEx(
            h_service: *mut c_void,
            info_level: u32,
            lp_buffer: *mut u8,
            cb_buf_size: u32,
            pcb_bytes_needed: *mut u32,
        ) -> i32;
        fn CloseServiceHandle(h_sc_object: *mut c_void) -> i32;
    }

    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SC_STATUS_PROCESS_INFO: u32 = 0;
    const SERVICE_RUNNING: u32 = 4;

    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return None;
    }
    let name_w: Vec<u16> = "ASTATService"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        unsafe {
            let _ = CloseServiceHandle(scm);
        }
        return None;
    }
    let mut status = ServiceStatusProcess::default();
    let mut needed: u32 = 0;
    let ok = unsafe {
        QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut ServiceStatusProcess).cast(),
            std::mem::size_of::<ServiceStatusProcess>() as u32,
            &mut needed,
        )
    };
    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    if ok == 0 {
        return None;
    }
    if status.dw_current_state == SERVICE_RUNNING && status.dw_process_id != 0 {
        Some(status.dw_process_id)
    } else {
        Some(0)
    }
}

#[cfg(windows)]
fn is_local_system_astat_service_pid(pid: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::core::PWSTR;

    let Ok(proc_h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return false;
    };
    let mut ok_sid = false;
    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(proc_h, TOKEN_QUERY, &mut token) }.is_ok() {
        let mut needed = 0u32;
        unsafe {
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        }
        if needed >= std::mem::size_of::<TOKEN_USER>() as u32 {
            let mut buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
            let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
            if unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    Some(buf.as_mut_ptr().cast()),
                    buf_bytes,
                    &mut needed,
                )
            }
            .is_ok()
            {
                let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
                let mut sid_pwstr = PWSTR::null();
                if unsafe { ConvertSidToStringSidW(tu.User.Sid, &mut sid_pwstr) }.is_ok() {
                    if let Ok(s) = unsafe { sid_pwstr.to_string() } {
                        ok_sid = s == "S-1-5-18"; // LocalSystem
                    }
                    unsafe {
                        let _ = LocalFree(Some(HLOCAL(sid_pwstr.0.cast())));
                    }
                }
            }
        }
        unsafe {
            let _ = CloseHandle(token);
        }
    }
    let mut name_buf = vec![0u16; 512];
    let mut name_len = name_buf.len() as u32;
    let ok_name = unsafe {
        QueryFullProcessImageNameW(
            proc_h,
            PROCESS_NAME_WIN32,
            PWSTR(name_buf.as_mut_ptr()),
            &mut name_len,
        )
    }
    .is_ok()
        && {
            let full = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            full.to_ascii_lowercase().ends_with(r"\astat_service.exe")
        };
    unsafe {
        let _ = CloseHandle(proc_h);
    }
    ok_sid && ok_name
}

#[cfg(windows)]
fn verify_pipe_server_identity(raw_handle: *mut std::ffi::c_void) -> bool {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;

    let mut server_pid: u32 = 0;
    if unsafe { GetNamedPipeServerProcessId(HANDLE(raw_handle), &mut server_pid) }.is_err()
        || server_pid == 0
    {
        return false;
    }
    // Primary check: authoritative Windows SCM PID for ASTATService (works unprivileged).
    if let Some(scm_pid) = query_astat_service_pid() {
        return scm_pid != 0 && server_pid == scm_pid;
    }
    // Fallback when SCM cannot be queried: require LocalSystem + astat_service.exe.
    is_local_system_astat_service_pid(server_pid)
}

#[cfg(windows)]
impl ServicePipeTransport for NamedPipeTransport {
    fn exchange(&self, request_line: &str, timeout: Duration) -> Result<String, ServiceIpcError> {
        use std::ffi::c_void;
        use std::fs::OpenOptions;
        use std::io::{Read, Write};
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CancelIoEx(h_file: *mut c_void, lp_overlapped: *const c_void) -> i32;
        }

        struct ZeroizeVec(Vec<u8>);
        impl Drop for ZeroizeVec {
            fn drop(&mut self) {
                crate::dpapi::secure_zero(&mut self.0);
            }
        }

        const ERROR_PIPE_BUSY_CODE: i32 = 231;
        const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
        const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
        const MAX_SKIPPED_CR: usize = 4096;

        let mut req_buf = Vec::with_capacity(request_line.len() + 1);
        req_buf.extend_from_slice(request_line.as_bytes());
        req_buf.push(b'\n');
        let req_bytes = ZeroizeVec(req_buf);
        if req_bytes.0.len() > MAX_MESSAGE_BYTES {
            return Err(ServiceIpcError::new(
                ERR_INVALID_REQUEST,
                Some("IPC request exceeds 1 MiB"),
            ));
        }

        let pipe_path = self.pipe_path.clone();
        let (tx, rx) = mpsc::channel::<Result<String, ServiceIpcError>>();
        let busy_deadline = Instant::now() + timeout.min(Duration::from_millis(1500));
        let timed_out = Arc::new(AtomicBool::new(false));
        let active_handle: Arc<Mutex<Option<isize>>> = Arc::new(Mutex::new(None));

        let timed_out_w = Arc::clone(&timed_out);
        let active_handle_w = Arc::clone(&active_handle);
        std::thread::Builder::new()
            .name("astat-svc-ipc".into())
            .spawn(move || {
                let req_bytes = req_bytes;
                struct HandleClearGuard<'a>(&'a Mutex<Option<isize>>);
                impl Drop for HandleClearGuard<'_> {
                    fn drop(&mut self) {
                        if let Ok(mut slot) = self.0.lock() {
                            *slot = None;
                        }
                    }
                }

                let mut pipe = loop {
                    if timed_out_w.load(Ordering::SeqCst) {
                        return;
                    }
                    match OpenOptions::new()
                        .read(true)
                        .write(true)
                        .share_mode(0)
                        .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                        .open(&pipe_path)
                    {
                        Ok(f) => break f,
                        Err(e) => {
                            let code = e.raw_os_error().unwrap_or(0);
                            if code == ERROR_PIPE_BUSY_CODE && Instant::now() < busy_deadline {
                                std::thread::sleep(Duration::from_millis(40));
                                continue;
                            }
                            let _ = tx.send(Err(ServiceIpcError::new(
                                ERR_TRANSPORT,
                                Some(&format!("pipe open failed: {code}")),
                            )));
                            return;
                        }
                    }
                };

                // Fail closed if the pipe server is not the authoritative LocalSystem ASTATService.
                if !verify_pipe_server_identity(pipe.as_raw_handle()) {
                    let _ = tx.send(Err(ServiceIpcError::new(
                        ERR_TRANSPORT,
                        Some("pipe server identity verification failed"),
                    )));
                    return;
                }

                // Clear slot before `pipe` drops (reverse declaration order) so `CancelIoEx`
                // cannot race against `CloseHandle`/handle reuse.
                let _clear_guard = HandleClearGuard(&active_handle_w);
                {
                    let Ok(mut slot) = active_handle_w.lock() else {
                        return;
                    };
                    if timed_out_w.load(Ordering::SeqCst) {
                        return;
                    }
                    *slot = Some(pipe.as_raw_handle() as isize);
                }

                if timed_out_w.load(Ordering::SeqCst) {
                    return;
                }
                if let Err(e) = pipe.write_all(&req_bytes.0).and_then(|_| pipe.flush()) {
                    if timed_out_w.load(Ordering::SeqCst) {
                        return;
                    }
                    let _ = tx.send(Err(ServiceIpcError::new(
                        ERR_TRANSPORT,
                        Some(&format!("pipe write failed: {e}")),
                    )));
                    return;
                }

                let mut out = Vec::with_capacity(256);
                let mut buf = [0u8; 4096];
                let mut skipped_cr = 0usize;
                'read: loop {
                    if timed_out_w.load(Ordering::SeqCst) {
                        return;
                    }
                    match pipe.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            for &b in &buf[..n] {
                                if b == b'\n' {
                                    break 'read;
                                }
                                if b == b'\r' {
                                    skipped_cr += 1;
                                    if skipped_cr > MAX_SKIPPED_CR {
                                        let _ = tx.send(Err(ServiceIpcError::new(
                                            ERR_INVALID_REQUEST,
                                            Some("ASTATService response contains excessive CR bytes"),
                                        )));
                                        return;
                                    }
                                    continue;
                                }
                                if out.len() >= MAX_MESSAGE_BYTES {
                                    let _ = tx.send(Err(ServiceIpcError::new(
                                        ERR_INVALID_REQUEST,
                                        Some("ASTATService response exceeds 1 MiB"),
                                    )));
                                    return;
                                }
                                out.push(b);
                            }
                        }
                        Err(e) => {
                            if timed_out_w.load(Ordering::SeqCst) {
                                return;
                            }
                            let _ = tx.send(Err(ServiceIpcError::new(
                                ERR_TRANSPORT,
                                Some(&format!("pipe read failed: {e}")),
                            )));
                            return;
                        }
                    }
                }

                match String::from_utf8(out) {
                    Ok(s) => {
                        let _ = tx.send(Ok(s));
                    }
                    Err(_) => {
                        let _ = tx.send(Err(ServiceIpcError::new(
                            ERR_PARSE,
                            Some("non-UTF-8 response from ASTATService"),
                        )));
                    }
                }
            })
            .map_err(|e| ServiceIpcError::new(ERR_TRANSPORT, Some(&e.to_string())))?;

        match rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                timed_out.store(true, Ordering::SeqCst);
                if let Ok(slot) = active_handle.lock()
                    && let Some(raw) = *slot
                {
                    unsafe {
                        let _ = CancelIoEx(raw as *mut c_void, std::ptr::null());
                    }
                }
                Err(ServiceIpcError::new(ERR_TIMEOUT, Some("pipe read timeout")))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(ServiceIpcError::new(ERR_TRANSPORT, Some("pipe worker disconnected")))
            }
        }
    }
}

#[cfg(not(windows))]
impl ServicePipeTransport for NamedPipeTransport {
    fn exchange(&self, _request_line: &str, _timeout: Duration) -> Result<String, ServiceIpcError> {
        Err(ServiceIpcError::new(
            ERR_TRANSPORT,
            Some("Named pipes are only available on Windows"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockTransport {
        handler: Box<dyn Fn(&str) -> Result<String, ServiceIpcError> + Send + Sync>,
        seen_methods: Mutex<Vec<String>>,
    }

    impl ServicePipeTransport for MockTransport {
        fn exchange(&self, request_line: &str, _timeout: Duration) -> Result<String, ServiceIpcError> {
            let v: Value = serde_json::from_str(request_line).unwrap();
            if let Some(m) = v.get("method").and_then(|x| x.as_str()) {
                self.seen_methods.lock().unwrap().push(m.to_owned());
            }
            (self.handler)(request_line)
        }
    }

    #[test]
    fn ipc_all_ten_methods_round_trip() {
        let transport = Arc::new(MockTransport {
            seen_methods: Mutex::new(Vec::new()),
            handler: Box::new(|req| {
                let v: Value = serde_json::from_str(req).unwrap();
                let id = v["id"].as_u64().unwrap();
                let method = v["method"].as_str().unwrap();
                let result = match method {
                    METHOD_PING => json!({"pong": true, "service": "ASTATService", "version": "7.0.0", "protocol": 1}),
                    METHOD_STATUS => json!({
                        "service": "ASTATService", "version": "7.0.0",
                        "vpnRunning": true, "vpnPid": 4242, "vpnControllerPort": 19090,
                        "probeRunning": false, "probePid": 0, "probeControllerPort": 0,
                        "zapretRunning": false, "zapretPid": 0, "zapretPreset": "",
                        "ksEngaged": true, "tunAttached": true
                    }),
                    METHOD_VPN_START => json!({"pid": 4242, "controllerPort": 19090, "vkturnPid": 5000, "configPath": "C:\\ProgramData\\ASTAT\\runtime\\citrus.json"}),
                    METHOD_VPN_STOP => json!({"stopped": true}),
                    METHOD_PROBE_START => json!({"pid": 5151, "controllerPort": 19191}),
                    METHOD_PROBE_STOP => json!({"stopped": true}),
                    METHOD_KS_ENGAGE => json!({"engaged": true, "tunAttached": true}),
                    METHOD_KS_DISENGAGE => json!({"engaged": false}),
                    METHOD_ZAPRET_START => json!({"pid": 6161, "preset": "general (ALT)"}),
                    METHOD_ZAPRET_STOP => json!({"stopped": true}),
                    other => panic!("unexpected method: {other}"),
                };
                Ok(json!({"id": id, "ok": true, "result": result}).to_string())
            }),
        });
        let client = ServiceIpcClient::new(transport.clone());

        assert!(client.ping(Duration::from_millis(500)).unwrap());
        let st = client.status().unwrap();
        assert!(st.vpn_running && st.ks_engaged && st.tun_attached);
        let vpn = client.start_vpn("{}", Some(19090), None).unwrap();
        assert_eq!(vpn.pid, 4242);
        assert!(client.stop_vpn().unwrap());
        let probe = client.start_probe("{}", Some(19191)).unwrap();
        assert_eq!(probe.controller_port, 19191);
        assert!(client.stop_probe().unwrap());
        let ks = client
            .engage_kill_switch("ASTAT", true, &["1.1.1.1".into(), "0.0.0.0".into(), "not-ip".into()])
            .unwrap();
        assert!(ks.engaged && ks.tun_attached);
        assert!(client.disengage_kill_switch().unwrap());
        let z = client.start_zapret("general (ALT)").unwrap();
        assert_eq!(z.pid, 6161);
        assert!(client.stop_zapret().unwrap());

        assert_eq!(transport.seen_methods.lock().unwrap().len(), 10);
    }

    #[test]
    fn ipc_enforces_allowlist_size_cap_id_check_and_redaction() {
        assert!(validate_method("shell.exec").is_err());
        assert!(validate_method("vpn.start").is_ok());

        let huge = "x".repeat(MAX_MESSAGE_BYTES);
        assert!(build_request_json(1, METHOD_VPN_START, json!({ "config": huge })).is_err());
        assert!(parse_response(&huge, 1).is_ok() == false);

        let mismatch = parse_response(r#"{"id":99,"ok":true,"result":{}}"#, 1);
        assert_eq!(mismatch.unwrap_err().code, ERR_INVALID_REQUEST);
        assert_eq!(
            parse_response(r#"{"ok":true,"result":{}}"#, 1).unwrap_err().code,
            ERR_INVALID_REQUEST
        );
        assert_eq!(
            parse_response(r#"{"id":null,"ok":true,"result":{}}"#, 1)
                .unwrap_err()
                .code,
            ERR_INVALID_REQUEST
        );
        assert_eq!(
            parse_response(r#"{"id":"1","ok":true,"result":{}}"#, 1)
                .unwrap_err()
                .code,
            ERR_INVALID_REQUEST
        );
        assert_eq!(
            parse_response(
                r#"{"id":null,"ok":false,"error":{"code":-32700,"message":"bad"}}"#,
                1
            )
            .unwrap_err()
            .code,
            ERR_PARSE
        );

        let raw_ips = vec![
            "1.1.1.1".to_owned(),
            "192.168.1.10".to_owned(),
            "10.0.0.1".to_owned(),
            "172.16.0.1".to_owned(),
            "127.0.0.1".to_owned(),
            "169.254.169.254".to_owned(),
            "::1".to_owned(),
            "fc00::1".to_owned(),
            "fe80::1".to_owned(),
            "2001:4860:4860::8888".to_owned(),
        ];
        assert_eq!(
            normalize_server_ips(&raw_ips, false),
            vec!["1.1.1.1".to_owned(), "2001:4860:4860::8888".to_owned()]
        );
        assert_eq!(
            normalize_server_ips(&raw_ips, true),
            vec![
                "1.1.1.1".to_owned(),
                "192.168.1.10".to_owned(),
                "10.0.0.1".to_owned(),
                "172.16.0.1".to_owned(),
                "fc00::1".to_owned(),
                "2001:4860:4860::8888".to_owned(),
            ]
        );

        let err = humanize_error(
            ERR_SPAWN_FAILED,
            Some("failed vless://supersecret@1.2.3.4:443#NL password=abc"),
        );
        assert!(!err.contains("supersecret"));
        assert!(!err.contains("password=abc"));
        assert!(err.contains("[REDACTED]"));

        // Reject unsafe zapret preset path traversal.
        let noop = Arc::new(MockTransport {
            seen_methods: Mutex::new(Vec::new()),
            handler: Box::new(|_| unreachable!("should not hit transport")),
        });
        let client = ServiceIpcClient::new(noop);
        assert!(client.start_zapret("../evil").is_err());
        assert!(client.start_zapret("service").is_err());
    }

    #[test]
    fn ipc_ping_checks_service_name_and_vpn_start_stops_on_timeout() {
        let wrong_service = Arc::new(MockTransport {
            seen_methods: Mutex::new(Vec::new()),
            handler: Box::new(|req| {
                let v: Value = serde_json::from_str(req).unwrap();
                let id = v["id"].as_u64().unwrap();
                Ok(json!({"id": id, "ok": true, "result": {"pong": true, "service": "FakeSvc", "protocol": 1}}).to_string())
            }),
        });
        let client_bad = ServiceIpcClient::new(wrong_service);
        assert!(!client_bad.ping(Duration::from_millis(200)).unwrap());

        let timeout_transport = Arc::new(MockTransport {
            seen_methods: Mutex::new(Vec::new()),
            handler: Box::new(|req| {
                let v: Value = serde_json::from_str(req).unwrap();
                let id = v["id"].as_u64().unwrap();
                match v["method"].as_str().unwrap() {
                    METHOD_VPN_START => Err(ServiceIpcError::new(ERR_TIMEOUT, Some("timeout"))),
                    METHOD_VPN_STOP => Ok(json!({"id": id, "ok": true, "result": {"stopped": true}}).to_string()),
                    other => panic!("unexpected: {other}"),
                }
            }),
        });
        let client_to = ServiceIpcClient::new(timeout_transport.clone());
        let err = client_to.start_vpn("{}", Some(19090), None).unwrap_err();
        assert_eq!(err.code, ERR_TIMEOUT);
        assert_eq!(
            *timeout_transport.seen_methods.lock().unwrap(),
            vec![METHOD_VPN_START.to_owned(), METHOD_VPN_STOP.to_owned()]
        );
    }
}
