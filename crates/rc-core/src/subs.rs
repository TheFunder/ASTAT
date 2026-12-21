use std::collections::{BTreeSet, HashMap};
use std::fs;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use chrono::Local;
use serde_json::Value;
use url::Url;

use crate::paths;
use crate::{
    ObfsParams, Protocol, RealityParams, ServerNode, StoredConfig, Subscription, TransportParams,
};

pub fn atomic_write_bytes(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Не удалось создать папку настроек: {e}"))?;
    }
    let tmp_name = format!(
        "{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut f = fs::File::create(&tmp_path)
            .map_err(|e| format!("Не удалось создать временный файл: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("Не удалось записать временный файл: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("Не удалось синхронизировать временный файл: {e}"))?;
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Не удалось заменить файл {}: {e}", path.display()));
    }
    Ok(())
}

fn config_backup_path(cfg_path: &std::path::Path) -> std::path::PathBuf {
    let bak_name = format!(
        "{}.bak",
        cfg_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.json")
    );
    cfg_path.with_file_name(bak_name)
}

pub(crate) fn sanitize_loaded_config(mut cfg: StoredConfig) -> (StoredConfig, bool) {
    let mut touched = false;
    for node in &mut cfg.nodes {
        if node.country_code.is_none() {
            let detected = detect_country_code(&node.name);
            if detected.is_some() {
                node.country_code = detected;
                touched = true;
            }
        }
        let cleaned = crate::clean_node_display_name(&node.name, node.country_code.as_deref());
        if cleaned != node.name {
            node.name = cleaned;
            touched = true;
        }
        if node.skip_cert_verify && !node.insecure {
            node.insecure = true;
            touched = true;
        }
    }
    if cfg.settings.last_seen_version.is_none() {
        cfg.settings.last_seen_version = Some(
            cfg.settings
                .seen_announcement_id
                .clone()
                .unwrap_or_else(|| "2.1.2".to_string()),
        );
        touched = true;
    }
    (cfg, touched)
}

pub fn load_config_from_path(cfg_path: &std::path::Path) -> (StoredConfig, Option<String>) {
    let bak_path = config_backup_path(cfg_path);
    if cfg_path.is_file() {
        match fs::read_to_string(cfg_path).map(|raw| serde_json::from_str::<StoredConfig>(&raw)) {
            Ok(Ok(parsed)) => {
                let (cfg, touched) = sanitize_loaded_config(parsed);
                if touched {
                    let _ = save_config_to_path(&cfg, cfg_path);
                }
                return (cfg, None);
            }
            _ => {
                // Corrupt primary config.json: try .bak backup, and NEVER silently overwrite corrupt file!
                if bak_path.is_file() {
                    if let Ok(bak_raw) = fs::read_to_string(&bak_path) {
                        if let Ok(parsed) = serde_json::from_str::<StoredConfig>(&bak_raw) {
                            let (cfg, _) = sanitize_loaded_config(parsed);
                            let corrupt_path = cfg_path.with_file_name(format!(
                                "config.json.corrupt-{}",
                                Local::now().timestamp()
                            ));
                            let _ = fs::copy(cfg_path, &corrupt_path);
                            let _ = save_config_to_path(&cfg, cfg_path);
                            return (
                                cfg,
                                Some("Файл настроек был повреждён — восстановлена резервная копия (.bak).".to_string()),
                            );
                        }
                    }
                }
                let corrupt_path = cfg_path.with_file_name(format!(
                    "config.json.corrupt-{}",
                    Local::now().timestamp()
                ));
                let _ = fs::copy(cfg_path, &corrupt_path);
                let cfg = StoredConfig {
                    migrated_legacy: true,
                    ..Default::default()
                };
                return (
                    cfg,
                    Some("Файл настроек повреждён и сохранён как копия config.json.corrupt-*. Создана временная пустая конфигурация без перезаписи исходного файла.".to_string()),
                );
            }
        }
    }

    if bak_path.is_file() {
        if let Ok(bak_raw) = fs::read_to_string(&bak_path) {
            if let Ok(parsed) = serde_json::from_str::<StoredConfig>(&bak_raw) {
                let (cfg, _) = sanitize_loaded_config(parsed);
                let _ = save_config_to_path(&cfg, cfg_path);
                return (
                    cfg,
                    Some("Восстановлена резервная копия настроек (.bak).".to_string()),
                );
            }
        }
    }

    let cfg = StoredConfig {
        migrated_legacy: true,
        ..Default::default()
    };
    let _ = save_config_to_path(&cfg, cfg_path);
    (cfg, None)
}

/// Loads `config.json` with `.bak` recovery so a corrupt file is never silently wiped.
/// Returns `(config, optional_migration_notice)`.
pub fn load_or_migrate_config() -> (StoredConfig, Option<String>) {
    load_config_from_path(&paths::config_path())
}

pub fn save_config_to_path(cfg: &StoredConfig, path: &std::path::Path) -> Result<(), String> {
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("Ошибка сериализации конфигурации: {e}"))?;
    if path.is_file() {
        if let Ok(existing) = fs::read_to_string(path) {
            if serde_json::from_str::<StoredConfig>(&existing).is_ok() {
                let _ = atomic_write_bytes(&config_backup_path(path), existing.as_bytes());
            }
        }
    }
    atomic_write_bytes(path, json.as_bytes())
}

pub fn save_config(cfg: &StoredConfig) -> Result<(), String> {
    save_config_to_path(cfg, &paths::config_path())
}

#[derive(Debug, Clone, Default)]
pub struct SubscriptionFetchResult {
    pub nodes: Vec<ServerNode>,
    pub title: Option<String>,
    pub is_mikan_panel: bool,
    pub mikan_conn: Option<String>,
    pub update_interval_hours: Option<u32>,
    pub used_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_ts: Option<i64>,
    pub web_page_url: Option<String>,
}

/// Hard cap for a subscription payload (protects against memory exhaustion).
const MAX_SUBSCRIPTION_BYTES: u64 = 8 * 1024 * 1024;

struct DeviceIdentity {
    hwid: String,
    os: &'static str,
    ver_os: String,
    model: String,
}

fn sanitize_header_token(raw: &str, max_len: usize, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(max_len)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn read_windows_registry_value(subkey: &str, value_name: &str) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let reg = crate::win_sys::system32_exe("reg.exe");
        let out = std::process::Command::new(&reg)
            .args(["query", subkey, "/v", value_name])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.to_ascii_lowercase().starts_with(&value_name.to_ascii_lowercase()) {
                let parts: Vec<&str> = trimmed.splitn(3, "    ").collect();
                if let Some(val) = parts.last() {
                    let v = val.trim();
                    if !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (subkey, value_name);
        None
    }
}

fn device_identity() -> &'static DeviceIdentity {
    static ID: std::sync::OnceLock<DeviceIdentity> = std::sync::OnceLock::new();
    ID.get_or_init(|| {
        use sha2::{Digest, Sha256};

        let seed = read_windows_registry_value(
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "MachineGuid",
        )
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_else(|| "windows-pc".to_string());

        let mut hasher = Sha256::new();
        hasher.update(format!("astat-windows:{seed}").as_bytes());
        let digest = hasher.finalize();
        let hwid: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();

        let ver_os = read_windows_registry_value(
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "CurrentBuildNumber",
        )
        .and_then(|b| b.parse::<u32>().ok())
        .map(|build| if build >= 22000 { "11".to_string() } else { "10".to_string() })
        .unwrap_or_else(|| "10/11".to_string());

        let model = std::env::var("COMPUTERNAME")
            .ok()
            .map(|n| sanitize_header_token(&n, 64, "Windows PC"))
            .unwrap_or_else(|| "Windows PC".to_string());

        DeviceIdentity {
            hwid,
            os: "Windows",
            ver_os,
            model,
        }
    })
}

fn is_https_url(raw: &str) -> bool {
    raw.trim()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

fn validate_web_page_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?;
    if !is_valid_server_host(host) {
        return None;
    }
    Some(trimmed.to_string())
}

fn build_subscription_client(origin_https: bool) -> Result<reqwest::Client, String> {
    let redirect = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        let target = attempt.url();
        if origin_https && target.scheme() != "https" {
            return attempt.error("blocked HTTPS to HTTP downgrade");
        }
        if !matches!(target.scheme(), "https" | "http") {
            return attempt.error("unsupported redirect scheme");
        }
        if !target.host_str().is_some_and(is_valid_server_host) {
            return attempt.error("blocked redirect to private/loopback host");
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .redirect(redirect)
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("Не удалось создать HTTP-клиент подписки: {e}"))
}

async fn fetch_url_with_ua(
    client: &reqwest::Client,
    url: &str,
    user_agent: &str,
    include_mikan_headers: bool,
    send_device_identity: bool,
) -> Result<(reqwest::header::HeaderMap, String), String> {
    let mut req = client.get(url).header("User-Agent", user_agent);
    // NEVER send x-hwid or COMPUTERNAME over cleartext http:// or when disabled by user.
    if send_device_identity && is_https_url(url) {
        let dev = device_identity();
        req = req
            .header("x-hwid", &dev.hwid)
            .header("x-device-os", dev.os)
            .header("x-ver-os", &dev.ver_os)
            .header("x-device-model", &dev.model)
            .header("x-device-locale", "ru");
    }
    if include_mikan_headers {
        req = req
            .header("X-Mikan-App", "kabosu/0.2.1-beta.1")
            .header("X-Mikan-Features", "groups, conn")
            .header("x-app-version", crate::APP_VERSION);
    }
    let mut resp = req.send().await.map_err(|e| classify_http_error(&e))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Сервер подписки вернул код {}", status.as_u16()));
    }
    if resp.content_length().is_some_and(|n| n > MAX_SUBSCRIPTION_BYTES) {
        return Err("Ответ сервера подписки слишком большой".to_string());
    }
    let headers = resp.headers().clone();
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len() as u64 + chunk.len() as u64 > MAX_SUBSCRIPTION_BYTES {
                    return Err("Ответ сервера подписки слишком большой".to_string());
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return Err("Не удалось прочитать ответ сервера подписки".to_string()),
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    Ok((headers, text))
}

fn build_fetch_result(
    headers: &reqwest::header::HeaderMap,
    text: &str,
    fallback_group: &str,
) -> Option<SubscriptionFetchResult> {
    let title = headers
        .get("profile-title")
        .and_then(|v| v.to_str().ok())
        .and_then(decode_profile_title);
    let is_mikan_panel = headers
        .keys()
        .any(|k| k.as_str().to_ascii_lowercase().starts_with("x-mikan-"));
    let mikan_conn = headers
        .get("x-mikan-conn")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let update_interval_hours = headers
        .get("profile-update-interval")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok());
    let web_page_url = headers
        .get("profile-web-page-url")
        .and_then(|v| v.to_str().ok())
        .and_then(validate_web_page_url);
    let (used_bytes, total_bytes, expire_ts) = headers
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(parse_subscription_userinfo)
        .unwrap_or((None, None, None));

    let effective_group = title.as_deref().unwrap_or(fallback_group);
    let parsed = parse_subscription_payload(text, effective_group);
    if parsed.is_empty() {
        return None;
    }
    Some(SubscriptionFetchResult {
        nodes: parsed,
        title,
        is_mikan_panel,
        mikan_conn,
        update_interval_hours,
        used_bytes,
        total_bytes,
        expire_ts,
        web_page_url,
    })
}

/// Fetches a remote subscription URL (Mikan, Clash/Mihomo, Sing-Box, 3X-UI, Marzban, Remnawave,
/// V2RayN Base64, JSON/YAML/URI) with automatic User-Agent fallback.
pub async fn fetch_subscription_nodes(
    _client: &reqwest::Client,
    sub: &Subscription,
    user_agent: &str,
    send_device_identity: bool,
) -> Result<SubscriptionFetchResult, String> {
    fetch_subscription_nodes_impl(sub, user_agent, send_device_identity, false).await
}

async fn fetch_subscription_nodes_impl(
    sub: &Subscription,
    user_agent: &str,
    send_device_identity: bool,
    allow_loopback_for_test: bool,
) -> Result<SubscriptionFetchResult, String> {
    let url = sub.url.trim();
    if url.is_empty() {
        return Err("URL подписки пуст".to_string());
    }

    let is_http = url
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || url
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    if !is_http {
        return Err("Ссылка подписки должна начинаться с http:// или https://".to_string());
    }
    let parsed_url = Url::parse(url)
        .map_err(|_| "Некорректная ссылка подписки".to_string())?;
    let host = parsed_url
        .host_str()
        .ok_or_else(|| "В ссылке подписки не указан хост".to_string())?;
    let host_allowed = is_valid_server_host(host)
        || (allow_loopback_for_test
            && cfg!(test)
            && host.trim_matches(['[', ']']) == "127.0.0.1");
    if !host_allowed {
        return Err("Ссылка подписки указывает на недопустимый локальный или служебный адрес".to_string());
    }
    let origin_https = is_https_url(url);
    let client = build_subscription_client(origin_https)?;

    // The selected mask is always tried first. Generic fallbacks are only used by the Native
    // preset; an explicit mask is never silently replaced by another identity.
    let native = user_agent == crate::ua::UA_PRESETS[0].user_agent;
    let mikan_hdrs = native || user_agent.to_ascii_lowercase().starts_with("kabosu/");
    let mut attempts: Vec<(&str, bool)> = vec![(user_agent, mikan_hdrs)];
    if native {
        attempts.push(("clash-verge/v2.2.3", false));
        attempts.push(("v2rayN/6.45", false));
    }
    let mut last_err: Option<String> = None;
    for (ua, mikan_hdrs) in attempts.iter().copied() {
        match fetch_url_with_ua(&client, url, ua, mikan_hdrs, send_device_identity).await {
            Ok((headers, text)) => {
                if let Some(res) = build_fetch_result(&headers, &text, &sub.name) {
                    return Ok(res);
                }
                last_err = Some("Подписка загружена, но валидные серверы не найдены".to_string());
            }
            Err(e) => {
                last_err = Some(e);
                // Only retry alternate User-Agents on HTTP rejection/empty payload, not DNS/TCP timeouts.
                if last_err
                    .as_deref()
                    .is_some_and(|m| m.contains("тайм-аут") || m.contains("DNS") || m.contains("TLS"))
                {
                    break;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "Не удалось загрузить подписку".to_string()))
}

fn parse_subscription_userinfo(raw: &str) -> (Option<u64>, Option<u64>, Option<i64>) {
    let mut upload: Option<u64> = None;
    let mut download: Option<u64> = None;
    let mut total: Option<u64> = None;
    let mut expire: Option<i64> = None;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "upload" => upload = val.parse::<u64>().ok(),
                "download" => download = val.parse::<u64>().ok(),
                "total" => total = val.parse::<u64>().ok().filter(|&n| n > 0),
                "expire" => expire = val.parse::<i64>().ok().filter(|&n| n > 0),
                _ => {}
            }
        }
    }
    let used = match (upload, download) {
        (Some(u), Some(d)) => Some(u.saturating_add(d)),
        (Some(u), None) => Some(u),
        (None, Some(d)) => Some(d),
        (None, None) => None,
    };
    (used, total, expire)
}

fn sanitize_profile_title(raw: &str) -> Option<String> {
    let filtered: String = raw
        .chars()
        .filter_map(|c| {
            if matches!(c, '\r' | '\n' | '\t') {
                Some(' ')
            } else if c.is_control()
                || matches!(
                    c,
                    '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
                )
            {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    let collapsed = filtered.split_whitespace().collect::<Vec<_>>().join(" ");
    let capped: String = collapsed.chars().take(80).collect();
    let clean = capped.trim();
    (!clean.is_empty()).then(|| clean.to_string())
}

fn decode_profile_title(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(b64) = trimmed.strip_prefix("base64:") {
        let bytes = decode_b64_any(b64.trim())?;
        let s = String::from_utf8(bytes).ok()?;
        sanitize_profile_title(&s)
    } else if !trimmed.is_empty() {
        let dec = percent_decode_str(trimmed);
        sanitize_profile_title(&dec)
    } else {
        None
    }
}

fn classify_http_error(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "Тайм-аут подключения к серверу подписки".to_string()
    } else if err.is_connect() {
        "Не удалось установить соединение с сервером подписки (DNS/TCP/TLS)".to_string()
    } else {
        "Ошибка загрузки подписки с сервера".to_string()
    }
}

const MAX_PARSED_NODES: usize = 2000;
const MAX_JSON_DEPTH: usize = 16;

fn is_valid_ipv4(v4: std::net::Ipv4Addr) -> bool {
    !(v4.is_loopback()
        || v4.is_unspecified()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast())
}

pub(crate) fn is_valid_server_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(['[', ']']);
    if trimmed.is_empty()
        || trimmed.contains('%')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "metadata.google.internal"
    {
        return false;
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                if !is_valid_ipv4(v4) {
                    return false;
                }
            }
            std::net::IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return is_valid_ipv4(mapped);
                }
                let seg0 = v6.segments()[0];
                let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                if v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || is_link_local
                {
                    return false;
                }
            }
        }
    }
    true
}

/// Parses raw URI text, Base64 blobs, JSON arrays (`mikan-external-subs`),
/// sing-box `outbounds`, or Clash/Citrus YAML proxy lists.
pub fn parse_subscription_payload(payload: &str, group: &str) -> Vec<ServerNode> {
    if payload.len() > MAX_SUBSCRIPTION_BYTES as usize {
        return Vec::new();
    }
    let mut trimmed = payload.trim().trim_start_matches('\u{feff}').trim().to_string();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // Decode single or double-wrapped base64 payload if clear URIs/JSON/YAML aren't visible yet.
    for _ in 0..2 {
        if trimmed.contains("://")
            || trimmed.starts_with('{')
            || trimmed.starts_with('[')
            || trimmed.contains("proxies:")
            || trimmed.contains("outbounds")
        {
            break;
        }
        if let Some(decoded) = decode_b64_any(&trimmed).and_then(|b| String::from_utf8(b).ok()) {
            let dec_trim = decoded.trim_start_matches('\u{feff}').trim();
            if dec_trim.is_empty() || dec_trim == trimmed || dec_trim.len() > MAX_SUBSCRIPTION_BYTES as usize {
                break;
            }
            trimmed = dec_trim.to_string();
        } else {
            break;
        }
    }

    let mut nodes = Vec::new();
    let mut seen = BTreeSet::new();

    if let Ok(val) = serde_json::from_str::<Value>(trimmed.trim()) {
        extract_json_nodes(&val, group, &mut nodes, &mut seen, 0);
    }

    if nodes.is_empty() && trimmed.contains("proxies:") {
        extract_yaml_like_proxies(&trimmed, group, &mut nodes, &mut seen);
    }

    for line in trimmed.lines() {
        if nodes.len() >= MAX_PARSED_NODES {
            break;
        }
        let clean = line.trim().trim_start_matches('-').trim();
        if clean.is_empty() || clean.starts_with('#') || clean.starts_with("//") {
            continue;
        }
        if let Some(node) = parse_uri(clean, group) {
            if seen.insert(node.id.clone()) {
                nodes.push(node);
            }
        }
    }

    nodes.retain(|n| !is_addon_placeholder(n));
    nodes.truncate(MAX_PARSED_NODES);
    nodes
}

/// Filters `mikan-external-subs` placeholder entries (e.g., `127.0.0.1:1` or `\u{26D4}` expiry notices).
fn is_addon_placeholder(node: &ServerNode) -> bool {
    let host = node.server.trim();
    node.name.trim_start().starts_with('\u{26D4}')
        || (node.port == 1 && (host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost")))
}

fn extract_json_nodes(
    val: &Value,
    group: &str,
    out: &mut Vec<ServerNode>,
    seen: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth >= MAX_JSON_DEPTH || out.len() >= MAX_PARSED_NODES {
        return;
    }
    if let Some(arr) = val.as_array() {
        for item in arr {
            if out.len() >= MAX_PARSED_NODES {
                break;
            }
            extract_json_nodes(item, group, out, seen, depth + 1);
        }
        return;
    }
    if let Some(s) = val.as_str() {
        if let Some(node) = parse_uri(s.trim(), group) {
            if seen.insert(node.id.clone()) {
                out.push(node);
            }
        }
        return;
    }
    let Some(obj) = val.as_object() else {
        return;
    };

    if let Some(uri) = obj.get("uri").or_else(|| obj.get("link")).and_then(Value::as_str) {
        if let Some(node) = parse_uri(uri.trim(), group) {
            if seen.insert(node.id.clone()) {
                out.push(node);
            }
        }
    }
    for key in [
        "proxies",
        "outbounds",
        "nodes",
        "servers",
        "external_subs",
        "links",
        "data",
        "list",
    ] {
        if out.len() >= MAX_PARSED_NODES {
            break;
        }
        if let Some(sub) = obj.get(key) {
            extract_json_nodes(sub, group, out, seen, depth + 1);
        }
    }
    if out.len() < MAX_PARSED_NODES && obj.get("type").is_some() && (obj.get("server").is_some() || obj.get("peers").is_some()) {
        if let Some(node) = parse_singbox_outbound(val, group) {
            if seen.insert(node.id.clone()) {
                out.push(node);
            }
        }
    }
}

fn extract_yaml_like_proxies(
    text: &str,
    group: &str,
    out: &mut Vec<ServerNode>,
    seen: &mut BTreeSet<String>,
) {
    let mut in_proxies = false;
    let mut current: serde_json::Map<String, Value> = serde_json::Map::new();
    let mut sub_key: Option<(usize, String)> = None;
    let mut sub_map: serde_json::Map<String, Value> = serde_json::Map::new();
    let mut sub_list: Vec<Value> = Vec::new();

    let flush_sub = |cur: &mut serde_json::Map<String, Value>,
                     sk: &mut Option<(usize, String)>,
                     sm: &mut serde_json::Map<String, Value>,
                     sl: &mut Vec<Value>| {
        if let Some((_, k)) = sk.take() {
            if !sl.is_empty() {
                cur.insert(k, Value::Array(std::mem::take(sl)));
            } else if !sm.is_empty() {
                cur.insert(k, Value::Object(std::mem::take(sm)));
            }
        }
    };

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "proxies:" {
            in_proxies = true;
            continue;
        }
        if !in_proxies {
            continue;
        }
        let indent = raw_line.chars().take_while(|c| *c == ' ').count();
        if indent == 0 && !trimmed.starts_with('-') && trimmed.ends_with(':') {
            break;
        }

        if let Some(after_dash) = trimmed.strip_prefix('-') {
            let body = after_dash.trim();
            if let Some((parent_indent, _)) = &sub_key {
                if indent > *parent_indent && !body.starts_with('{') && !body.contains(':') {
                    if !body.is_empty() {
                        sub_list.push(parse_yaml_scalar(body));
                    }
                    continue;
                }
            }
            flush_sub(&mut current, &mut sub_key, &mut sub_map, &mut sub_list);
            flush_yaml_item(&mut current, group, out, seen);
            if body.starts_with('{') && body.ends_with('}') {
                if let Ok(val) = serde_json::from_str::<Value>(body) {
                    if let Some(node) = parse_singbox_outbound(&val, group) {
                        if seen.insert(node.id.clone()) {
                            out.push(node);
                        }
                    }
                }
            } else if let Some((k, v)) = body.split_once(':') {
                let key = k.trim().to_string();
                let val_str = v.trim();
                if val_str.is_empty() {
                    let key_indent = raw_line.trim_end().len().saturating_sub(body.len());
                    sub_key = Some((key_indent, key));
                } else {
                    current.insert(key, parse_yaml_scalar(val_str));
                }
            }
        } else if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_string();
            let val_str = v.trim();
            if let Some((parent_indent, _)) = &sub_key {
                if indent > *parent_indent {
                    if !val_str.is_empty() {
                        sub_map.insert(key, parse_yaml_scalar(val_str));
                    }
                    continue;
                } else {
                    flush_sub(&mut current, &mut sub_key, &mut sub_map, &mut sub_list);
                }
            }
            if val_str.is_empty() {
                sub_key = Some((indent, key));
            } else {
                current.insert(key, parse_yaml_scalar(val_str));
            }
        }
    }
    flush_sub(&mut current, &mut sub_key, &mut sub_map, &mut sub_list);
    flush_yaml_item(&mut current, group, out, seen);
}

fn flush_yaml_item(
    item: &mut serde_json::Map<String, Value>,
    group: &str,
    out: &mut Vec<ServerNode>,
    seen: &mut BTreeSet<String>,
) {
    if item.is_empty() {
        return;
    }
    let obj = Value::Object(std::mem::take(item));
    if let Some(node) = parse_singbox_outbound(&obj, group) {
        if seen.insert(node.id.clone()) {
            out.push(node);
        }
    }
}

const MAX_YAML_SCALAR_DEPTH: usize = 8;

fn parse_yaml_scalar(raw: &str) -> Value {
    parse_yaml_scalar_depth(raw, 0)
}

fn parse_yaml_scalar_depth(raw: &str, depth: usize) -> Value {
    let clean = raw.trim();
    if depth < MAX_YAML_SCALAR_DEPTH && clean.starts_with('[') && clean.ends_with(']') && clean.len() >= 2 {
        let inner = &clean[1..clean.len() - 1];
        let items: Vec<Value> = inner
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| parse_yaml_scalar_depth(s, depth + 1))
            .collect();
        return Value::Array(items);
    }
    let v = clean.trim_matches('"').trim_matches('\'').trim();
    if v.eq_ignore_ascii_case("true") {
        Value::Bool(true)
    } else if v.eq_ignore_ascii_case("false") {
        Value::Bool(false)
    } else if let Ok(n) = v.parse::<u64>() {
        Value::Number(n.into())
    } else {
        Value::String(v.to_string())
    }
}

fn value_is_truthy(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| {
            v.as_u64()
                .map(|n| n != 0)
                .unwrap_or_else(|| {
                    v.as_str()
                        .is_some_and(|s| s == "1" || s.eq_ignore_ascii_case("true"))
                })
        })
}

fn detect_json_insecure(val: &Value) -> bool {
    val.get("tls")
        .and_then(|t| t.get("insecure"))
        .is_some_and(value_is_truthy)
        || val.get("skip-cert-verify").is_some_and(value_is_truthy)
        || val.get("allowInsecure").is_some_and(value_is_truthy)
        || val.get("allow_insecure").is_some_and(value_is_truthy)
        || val.get("insecure").is_some_and(value_is_truthy)
}

fn parse_singbox_outbound(val: &Value, group: &str) -> Option<ServerNode> {
    let ty = val.get("type")?.as_str()?.to_ascii_lowercase();
    if ty == "vmess" {
        // Legacy VMess is explicitly rejected by Citrus ("VMess was removed from Citrus, use VLESS").
        return None;
    }

    // Support both flat `server`+`port`/`server_port` and Sing-Box 1.11+ `peers[0]` WireGuard layout.
    let first_peer = val
        .get("peers")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first());
    let server = val
        .get("server")
        .and_then(Value::as_str)
        .or_else(|| first_peer.and_then(|p| p.get("address").and_then(Value::as_str)))
        .or_else(|| first_peer.and_then(|p| p.get("server").and_then(Value::as_str)))?
        .trim()
        .to_string();
    if !is_valid_server_host(&server) {
        return None;
    }
    let port = val
        .get("server_port")
        .or_else(|| val.get("port"))
        .or_else(|| first_peer.and_then(|p| p.get("port")))
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0)?;
    let raw_name = val
        .get("tag")
        .or_else(|| val.get("name"))
        .and_then(Value::as_str)
        .unwrap_or(&server);
    let country = detect_country_code(raw_name);
    let name = crate::clean_node_display_name(raw_name, country.as_deref());

    // Only keep raw Clash/Mihomo objects verbatim; Sing-Box objects serialize through `node_to_citrus_proxy_named`.
    let is_clash_native = val.get("port").is_some()
        && val.get("server_port").is_none()
        && val.get("transport").is_none()
        && !val.get("tls").is_some_and(Value::is_object);
    let raw_proxy_config = is_clash_native.then(|| val.clone());

    match ty.as_str() {
        "vless" => {
            let uuid = val.get("uuid")?.as_str()?.trim().to_string();
            let flow = val.get("flow").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
            let tls_obj = val.get("tls");
            let tls = tls_obj
                .and_then(|t| t.get("enabled").and_then(Value::as_bool))
                .or_else(|| val.get("tls").and_then(Value::as_bool))
                .unwrap_or(true);
            let sni = tls_obj
                .and_then(|t| t.get("server_name").and_then(Value::as_str))
                .or_else(|| val.get("servername").and_then(Value::as_str))
                .map(str::to_string);
            let reality = tls_obj
                .and_then(|t| t.get("reality"))
                .filter(|r| r.get("enabled").and_then(Value::as_bool).unwrap_or(true))
                .or_else(|| val.get("reality-opts"))
                .and_then(|r| {
                    let pk = r.get("public_key").or_else(|| r.get("public-key")).and_then(Value::as_str)?;
                    let sid = r.get("short_id").or_else(|| r.get("short-id")).and_then(Value::as_str).unwrap_or("");
                    Some(RealityParams {
                        public_key: pk.to_string(),
                        short_id: sid.to_string(),
                        spider_x: None,
                    })
                });
            let network = val
                .get("transport")
                .and_then(|t| t.get("type").and_then(Value::as_str))
                .or_else(|| val.get("network").and_then(Value::as_str))
                .unwrap_or("tcp")
                .to_ascii_lowercase();
            let ws_opts = val.get("ws-opts");
            let xhttp_opts = val.get("xhttp-opts");
            let grpc_opts = val.get("grpc-opts");
            let tr_obj = val.get("transport");
            let tr_path = xhttp_opts
                .or(ws_opts)
                .or(tr_obj)
                .and_then(|o| o.get("path").and_then(Value::as_str))
                .map(str::to_string);
            let tr_host = xhttp_opts
                .and_then(|o| o.get("host").and_then(Value::as_str))
                .or_else(|| {
                    ws_opts
                        .and_then(|o| o.get("headers"))
                        .and_then(|h| h.get("Host").and_then(Value::as_str))
                })
                .or_else(|| {
                    tr_obj
                        .and_then(|o| o.get("headers"))
                        .and_then(|h| h.get("Host").and_then(Value::as_str))
                })
                .map(str::to_string);
            let tr_mode = xhttp_opts
                .or(tr_obj)
                .and_then(|o| o.get("mode").and_then(Value::as_str))
                .map(str::to_string);
            let tr_svc = grpc_opts
                .and_then(|o| o.get("grpc-service-name").and_then(Value::as_str))
                .or_else(|| tr_obj.and_then(|o| o.get("service_name").and_then(Value::as_str)))
                .map(str::to_string);
            let fp = val
                .get("client-fingerprint")
                .and_then(Value::as_str)
                .or_else(|| {
                    tls_obj
                        .and_then(|t| t.get("utls"))
                        .and_then(|u| u.get("fingerprint").and_then(Value::as_str))
                })
                .map(str::to_string)
                .or_else(|| Some("chrome".to_string()));
            let skip_cert_verify = detect_json_insecure(val);
            let id = stable_id("vless", &format!("{server}:{port}:{uuid}:{name}"));
            Some(ServerNode {
                id,
                name,
                group: group.to_string(),
                sub_id: None,
                country_code: country,
                protocol: Protocol::Vless,
                server,
                port,
                mport: None,
                credential: uuid,
                flow,
                tls,
                sni,
                alpn: Vec::new(),
                fingerprint: fp,
                skip_cert_verify,
                insecure: skip_cert_verify,
                pin_sha256: None,
                reality,
                obfs: None,
                up_mbps: None,
                down_mbps: None,
                transport: TransportParams {
                    network,
                    path: tr_path,
                    host: tr_host,
                    mode: tr_mode,
                    service_name: tr_svc,
                },
                cipher: None,
                raw_proxy_config,
                extra_params: None,
                delay_ms: None,
                raw_uri: None,
            })
        }
        "hysteria2" | "hy2" => {
            let password = val.get("password").and_then(Value::as_str).unwrap_or("").to_string();
            let obfs = val.get("obfs").and_then(|o| {
                if let Some(kind) = o.as_str() {
                    let pw = val.get("obfs-password").and_then(Value::as_str).unwrap_or("");
                    Some(ObfsParams {
                        kind: kind.to_string(),
                        password: pw.to_string(),
                        min_packet_size: val.get("obfs-min-packet-size").and_then(Value::as_u64).and_then(|v| u16::try_from(v).ok()),
                        max_packet_size: val.get("obfs-max-packet-size").and_then(Value::as_u64).and_then(|v| u16::try_from(v).ok()),
                    })
                } else {
                    let kind = o.get("type").and_then(Value::as_str)?;
                    let pw = o.get("password").and_then(Value::as_str).unwrap_or("");
                    Some(ObfsParams {
                        kind: kind.to_string(),
                        password: pw.to_string(),
                        min_packet_size: None,
                        max_packet_size: None,
                    })
                }
            });
            let sni = val
                .get("tls")
                .and_then(|t| t.get("server_name").and_then(Value::as_str))
                .or_else(|| val.get("sni").and_then(Value::as_str))
                .map(str::to_string);
            let skip_cert_verify = detect_json_insecure(val);
            let id = stable_id("hy2", &format!("{server}:{port}:{password}:{name}"));
            Some(ServerNode {
                id,
                name,
                group: group.to_string(),
                sub_id: None,
                country_code: country,
                protocol: Protocol::Hysteria2,
                server,
                port,
                mport: val
                    .get("ports")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                credential: password,
                flow: None,
                tls: true,
                sni,
                alpn: vec!["h3".to_string()],
                fingerprint: None,
                skip_cert_verify,
                insecure: skip_cert_verify,
                pin_sha256: val.get("fingerprint").and_then(Value::as_str).map(str::to_string),
                reality: None,
                obfs,
                up_mbps: val.get("up_mbps").and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok()),
                down_mbps: val.get("down_mbps").and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok()),
                transport: TransportParams::default(),
                cipher: None,
                raw_proxy_config,
                extra_params: None,
                delay_ms: None,
                raw_uri: None,
            })
        }
        "trojan" => {
            let password = val.get("password").and_then(Value::as_str)?.to_string();
            let sni = val
                .get("sni")
                .and_then(Value::as_str)
                .or_else(|| val.get("tls").and_then(|t| t.get("server_name").and_then(Value::as_str)))
                .map(str::to_string);
            let id = stable_id("trojan", &format!("{server}:{port}:{password}:{name}"));
            Some(ServerNode {
                id,
                name,
                group: group.to_string(),
                sub_id: None,
                country_code: country,
                protocol: Protocol::Trojan,
                server,
                port,
                mport: None,
                credential: password,
                flow: None,
                tls: true,
                sni,
                alpn: Vec::new(),
                fingerprint: None,
                skip_cert_verify: detect_json_insecure(val),
                insecure: detect_json_insecure(val),
                pin_sha256: None,
                reality: None,
                obfs: None,
                up_mbps: None,
                down_mbps: None,
                transport: TransportParams {
                    network: "tcp".to_string(),
                    ..Default::default()
                },
                cipher: None,
                raw_proxy_config,
                extra_params: None,
                delay_ms: None,
                raw_uri: None,
            })
        }
        "ss" | "shadowsocks" => {
            let method = val
                .get("cipher")
                .or_else(|| val.get("method"))
                .and_then(Value::as_str)?
                .trim()
                .to_string();
            let password = val.get("password").and_then(Value::as_str)?.to_string();
            let id = stable_id("ss", &format!("{server}:{port}:{method}:{name}"));
            Some(ServerNode {
                id,
                name,
                group: group.to_string(),
                sub_id: None,
                country_code: country,
                protocol: Protocol::Shadowsocks,
                server,
                port,
                mport: None,
                credential: password,
                flow: None,
                tls: false,
                sni: None,
                alpn: Vec::new(),
                fingerprint: None,
                skip_cert_verify: false,
                insecure: false,
                pin_sha256: None,
                reality: None,
                obfs: None,
                up_mbps: None,
                down_mbps: None,
                transport: TransportParams {
                    network: "tcp".to_string(),
                    ..Default::default()
                },
                cipher: Some(method),
                raw_proxy_config,
                extra_params: None,
                delay_ms: None,
                raw_uri: None,
            })
        }
        "tuic" => {
            let uuid = val.get("uuid")?.as_str()?.trim().to_string();
            let password = val.get("password").and_then(Value::as_str).unwrap_or("").to_string();
            let sni = val
                .get("sni")
                .and_then(Value::as_str)
                .or_else(|| val.get("tls").and_then(|t| t.get("server_name").and_then(Value::as_str)))
                .map(str::to_string);
            let id = stable_id("tuic", &format!("{server}:{port}:{uuid}:{name}"));
            Some(ServerNode {
                id,
                name,
                group: group.to_string(),
                sub_id: None,
                country_code: country,
                protocol: Protocol::Tuic,
                server,
                port,
                mport: None,
                credential: uuid,
                flow: None,
                tls: true,
                sni,
                alpn: vec!["h3".to_string()],
                fingerprint: None,
                skip_cert_verify: detect_json_insecure(val),
                insecure: detect_json_insecure(val),
                pin_sha256: None,
                reality: None,
                obfs: None,
                up_mbps: None,
                down_mbps: None,
                transport: TransportParams {
                    network: "udp".to_string(),
                    ..Default::default()
                },
                cipher: (!password.is_empty()).then_some(password),
                raw_proxy_config,
                extra_params: None,
                delay_ms: None,
                raw_uri: None,
            })
        }
        "wireguard" | "wg" => {
            let priv_k = val
                .get("private-key")
                .or_else(|| val.get("private_key"))
                .and_then(Value::as_str)?
                .trim()
                .to_string();
            let pub_k = val
                .get("public-key")
                .or_else(|| val.get("peer_public_key"))
                .or_else(|| first_peer.and_then(|p| p.get("public_key")))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let mut extra = serde_json::Map::new();
            if let Some(ip) = val
                .get("ip")
                .and_then(Value::as_str)
                .or_else(|| {
                    val.get("address")
                        .or_else(|| val.get("local_address"))
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(Value::as_str)
                })
            {
                extra.insert("ip".into(), Value::String(ip.to_string()));
            }
            if let Some(mtu) = val.get("mtu").and_then(Value::as_u64) {
                extra.insert("mtu".into(), Value::Number(mtu.into()));
            }
            let id = stable_id("wg", &format!("{server}:{port}:{pub_k}:{name}"));
            Some(ServerNode {
                id,
                name,
                group: group.to_string(),
                sub_id: None,
                country_code: country,
                protocol: Protocol::WireGuard,
                server,
                port,
                mport: None,
                credential: priv_k,
                flow: None,
                tls: false,
                sni: None,
                alpn: Vec::new(),
                fingerprint: None,
                skip_cert_verify: false,
                insecure: false,
                pin_sha256: None,
                reality: (!pub_k.is_empty()).then(|| RealityParams {
                    public_key: pub_k,
                    short_id: String::new(),
                    spider_x: None,
                }),
                obfs: None,
                up_mbps: None,
                down_mbps: None,
                transport: TransportParams {
                    network: "udp".to_string(),
                    ..Default::default()
                },
                cipher: None,
                raw_proxy_config,
                extra_params: (!extra.is_empty()).then_some(extra),
                delay_ms: None,
                raw_uri: None,
            })
        }
        "anytls" => {
            let password = val.get("password").and_then(Value::as_str)?.to_string();
            let sni = val
                .get("sni")
                .and_then(Value::as_str)
                .or_else(|| val.get("tls").and_then(|t| t.get("server_name").and_then(Value::as_str)))
                .map(str::to_string);
            let id = stable_id("anytls", &format!("{server}:{port}:{password}:{name}"));
            Some(ServerNode {
                id,
                name,
                group: group.to_string(),
                sub_id: None,
                country_code: country,
                protocol: Protocol::Anytls,
                server,
                port,
                mport: None,
                credential: password,
                flow: None,
                tls: true,
                sni,
                alpn: Vec::new(),
                fingerprint: val.get("client-fingerprint").and_then(Value::as_str).map(str::to_string),
                skip_cert_verify: detect_json_insecure(val),
                insecure: detect_json_insecure(val),
                pin_sha256: None,
                reality: None,
                obfs: None,
                up_mbps: None,
                down_mbps: None,
                transport: TransportParams {
                    network: "tcp".to_string(),
                    ..Default::default()
                },
                cipher: None,
                raw_proxy_config,
                extra_params: None,
                delay_ms: None,
                raw_uri: None,
            })
        }
        "socks5" | "socks" => {
            let username = val.get("username").and_then(Value::as_str).map(str::to_string);
            let password = val.get("password").and_then(Value::as_str).unwrap_or("").to_string();
            let id = stable_id("socks5", &format!("{server}:{port}:{name}"));
            Some(ServerNode {
                id,
                name,
                group: group.to_string(),
                sub_id: None,
                country_code: country,
                protocol: Protocol::Socks5,
                server,
                port,
                mport: None,
                credential: password,
                flow: username,
                tls: val.get("tls").and_then(Value::as_bool).unwrap_or(false),
                sni: None,
                alpn: Vec::new(),
                fingerprint: None,
                skip_cert_verify: false,
                insecure: false,
                pin_sha256: None,
                reality: None,
                obfs: None,
                up_mbps: None,
                down_mbps: None,
                transport: TransportParams {
                    network: "tcp".to_string(),
                    ..Default::default()
                },
                cipher: None,
                raw_proxy_config,
                extra_params: None,
                delay_ms: None,
                raw_uri: None,
            })
        }
        "http" => {
            let username = val.get("username").and_then(Value::as_str).map(str::to_string);
            let password = val.get("password").and_then(Value::as_str).unwrap_or("").to_string();
            let id = stable_id("http", &format!("{server}:{port}:{name}"));
            Some(ServerNode {
                id,
                name,
                group: group.to_string(),
                sub_id: None,
                country_code: country,
                protocol: Protocol::Http,
                server,
                port,
                mport: None,
                credential: password,
                flow: username,
                tls: val.get("tls").and_then(Value::as_bool).unwrap_or(false),
                sni: val.get("sni").and_then(Value::as_str).map(str::to_string),
                alpn: Vec::new(),
                fingerprint: None,
                skip_cert_verify: false,
                insecure: false,
                pin_sha256: None,
                reality: None,
                obfs: None,
                up_mbps: None,
                down_mbps: None,
                transport: TransportParams {
                    network: "tcp".to_string(),
                    ..Default::default()
                },
                cipher: None,
                raw_proxy_config,
                extra_params: None,
                delay_ms: None,
                raw_uri: None,
            })
        }
        _ => None,
    }
}

/// Parses a single proxy URI (`vless://`, `hysteria2://`/`hy2://`, `trojan://`, `ss://`, `tuic://`,
/// `wireguard://`/`wg://`, `anytls://`, `socks5://`/`socks://`, or authenticated `http://user:pass@host:port`).
pub fn parse_uri(raw: &str, group: &str) -> Option<ServerNode> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("vless://") {
        parse_vless_uri(trimmed, group)
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        parse_hy2_uri(trimmed, group)
    } else if lower.starts_with("trojan://") {
        parse_trojan_uri(trimmed, group)
    } else if lower.starts_with("ss://") {
        parse_ss_uri(trimmed, group)
    } else if lower.starts_with("tuic://") {
        parse_tuic_uri(trimmed, group)
    } else if lower.starts_with("wireguard://") || lower.starts_with("wg://") {
        parse_wireguard_uri(trimmed, group)
    } else if lower.starts_with("anytls://") {
        parse_anytls_uri(trimmed, group)
    } else if lower.starts_with("socks5://") || lower.starts_with("socks://") {
        parse_socks_uri(trimmed, group)
    } else if (lower.starts_with("http://") || lower.starts_with("https://")) && trimmed.contains('@') {
        parse_http_proxy_uri(trimmed, group)
    } else {
        None
    }
}

fn parse_vless_uri(raw: &str, group: &str) -> Option<ServerNode> {
    let url = Url::parse(raw).ok()?;
    let server = url.host_str()?.trim_matches(['[', ']']).to_string();
    let port = url.port().unwrap_or(443);
    if !is_valid_server_host(&server) || port == 0 {
        return None;
    }
    let uuid = url.username().trim().to_string();
    if uuid.is_empty() {
        return None;
    }

    let q = query_map(&url);
    let raw_name = decode_fragment(&url).unwrap_or_else(|| format!("{server}:{port}"));
    let country_code = detect_country_code(&raw_name);
    let name = crate::clean_node_display_name(&raw_name, country_code.as_deref());
    let security = q.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "none".into());
    let tls = security == "tls" || security == "reality";
    let sni = q.get("sni").filter(|s| !s.is_empty()).cloned();
    let fp = q.get("fp").filter(|s| !s.is_empty()).cloned();
    let flow = q.get("flow").filter(|s| !s.is_empty()).cloned();
    let alpn = q
        .get("alpn")
        .map(|a| a.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let skip_cert_verify = q.get("allowinsecure").or_else(|| q.get("insecure")).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let reality = if security == "reality" {
        q.get("pbk").filter(|s| !s.is_empty()).map(|pbk| RealityParams {
            public_key: pbk.clone(),
            short_id: q.get("sid").cloned().unwrap_or_default(),
            spider_x: q.get("spx").filter(|s| !s.is_empty()).cloned(),
        })
    } else {
        None
    };

    let network = q
        .get("type")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tcp".to_string());
    let transport = TransportParams {
        network,
        path: q.get("path").filter(|s| !s.is_empty()).cloned(),
        host: q.get("host").filter(|s| !s.is_empty()).cloned(),
        mode: q.get("mode").filter(|s| !s.is_empty()).cloned(),
        service_name: q.get("servicename").filter(|s| !s.is_empty()).cloned(),
    };

    let id = stable_id("vless", &format!("{server}:{port}:{uuid}:{}:{name}", transport.network));

    Some(ServerNode {
        id,
        name,
        group: group.to_string(),
        sub_id: None,
        country_code,
        protocol: Protocol::Vless,
        server,
        port,
        mport: None,
        credential: uuid,
        flow,
        tls,
        sni,
        alpn,
        fingerprint: fp.or_else(|| Some("chrome".to_string())),
        skip_cert_verify,
        insecure: skip_cert_verify,
        pin_sha256: None,
        reality,
        obfs: None,
        up_mbps: None,
        down_mbps: None,
        transport,
        cipher: None,
        raw_proxy_config: None,
        extra_params: None,
        delay_ms: None,
        raw_uri: Some(raw.to_string()),
    })
}

fn parse_hy2_uri(raw: &str, group: &str) -> Option<ServerNode> {
    // Normalize `hy2://` -> `hysteria2://` for standard `url::Url` parsing.
    let normalized = if raw
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("hy2://"))
    {
        format!("hysteria2://{}", raw.get(6..).unwrap_or(""))
    } else {
        raw.to_string()
    };
    let url = Url::parse(&normalized).ok()?;
    let server = url.host_str()?.trim_matches(['[', ']']).to_string();
    let port = url.port().unwrap_or(443);
    if !is_valid_server_host(&server) || port == 0 {
        return None;
    }

    let user = percent_decode_str(url.username());
    let credential = match url.password() {
        Some(pw) => format!("{user}:{}", percent_decode_str(pw)),
        None => user,
    };

    let q = query_map(&url);
    let raw_name = decode_fragment(&url).unwrap_or_else(|| format!("{server}:{port}"));
    let country_code = detect_country_code(&raw_name);
    let name = crate::clean_node_display_name(&raw_name, country_code.as_deref());
    let sni = q.get("sni").filter(|s| !s.is_empty()).cloned();
    let mport = q.get("mport").filter(|s| !s.is_empty()).cloned();
    let alpn = q
        .get("alpn")
        .map(|a| a.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_else(|| vec!["h3".to_string()]);
    let skip_cert_verify = q.get("insecure").or_else(|| q.get("allowinsecure")).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let pin_sha256 = q.get("pinsha256").filter(|s| !s.is_empty()).cloned();

    let obfs = q.get("obfs").filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none")).map(|kind| ObfsParams {
        kind: kind.to_ascii_lowercase(),
        password: q.get("obfs-password").cloned().unwrap_or_default(),
        min_packet_size: q.get("obfs-min-packet-size").and_then(|v| v.parse().ok()),
        max_packet_size: q.get("obfs-max-packet-size").and_then(|v| v.parse().ok()),
    });

    let up_mbps = q
        .get("upmbps")
        .or_else(|| q.get("up"))
        .and_then(|s| parse_bandwidth_mbps(s));
    let down_mbps = q
        .get("downmbps")
        .or_else(|| q.get("down"))
        .and_then(|s| parse_bandwidth_mbps(s));

    let obfs_tag = obfs.as_ref().map(|o| o.kind.as_str()).unwrap_or("plain");
    let id = stable_id("hy2", &format!("{server}:{port}:{obfs_tag}:{name}"));

    Some(ServerNode {
        id,
        name,
        group: group.to_string(),
        sub_id: None,
        country_code,
        protocol: Protocol::Hysteria2,
        server,
        port,
        mport,
        credential,
        flow: None,
        tls: true,
        sni,
        alpn,
        fingerprint: None,
        skip_cert_verify,
        insecure: skip_cert_verify,
        pin_sha256,
        reality: None,
        obfs,
        up_mbps,
        down_mbps,
        transport: TransportParams {
            network: "udp".to_string(),
            ..Default::default()
        },
        cipher: None,
        raw_proxy_config: None,
        extra_params: None,
        delay_ms: None,
        raw_uri: Some(raw.to_string()),
    })
}

fn parse_trojan_uri(raw: &str, group: &str) -> Option<ServerNode> {
    let url = Url::parse(raw).ok()?;
    let server = url.host_str()?.trim_matches(['[', ']']).to_string();
    let port = url.port().unwrap_or(443);
    if !is_valid_server_host(&server) || port == 0 {
        return None;
    }
    let password = percent_decode_str(url.username());
    if password.is_empty() {
        return None;
    }

    let q = query_map(&url);
    let raw_name = decode_fragment(&url).unwrap_or_else(|| format!("{server}:{port}"));
    let country_code = detect_country_code(&raw_name);
    let name = crate::clean_node_display_name(&raw_name, country_code.as_deref());
    let sni = q.get("sni").filter(|s| !s.is_empty()).cloned();
    let fp = q.get("fp").filter(|s| !s.is_empty()).cloned();
    let skip_cert_verify = q.get("allowinsecure").or_else(|| q.get("insecure")).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let alpn = q
        .get("alpn")
        .map(|a| a.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let network = q
        .get("type")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tcp".to_string());
    let transport = TransportParams {
        network,
        path: q.get("path").filter(|s| !s.is_empty()).cloned(),
        host: q.get("host").filter(|s| !s.is_empty()).cloned(),
        mode: None,
        service_name: q.get("servicename").filter(|s| !s.is_empty()).cloned(),
    };

    let id = stable_id("trojan", &format!("{server}:{port}:{password}:{name}"));

    Some(ServerNode {
        id,
        name,
        group: group.to_string(),
        sub_id: None,
        country_code,
        protocol: Protocol::Trojan,
        server,
        port,
        mport: None,
        credential: password,
        flow: None,
        tls: true,
        sni,
        alpn,
        fingerprint: fp,
        skip_cert_verify,
        insecure: skip_cert_verify,
        pin_sha256: None,
        reality: None,
        obfs: None,
        up_mbps: None,
        down_mbps: None,
        transport,
        cipher: None,
        raw_proxy_config: None,
        extra_params: None,
        delay_ms: None,
        raw_uri: Some(raw.to_string()),
    })
}

fn parse_ss_uri(raw: &str, group: &str) -> Option<ServerNode> {
    let rest = if raw
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("ss://"))
    {
        raw.get(5..)?
    } else {
        return None;
    };
    let (before_frag, frag_opt) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (body, _query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (before_frag, None),
    };
    let body = body.trim().trim_end_matches('/');

    let (method, password, server, port) = if let Some((userinfo, hostport)) = body.rsplit_once('@')
    {
        let (server, port) = parse_host_port(hostport)?;
        let user_decoded = if userinfo.contains(':') {
            percent_decode_str(userinfo)
        } else {
            let bytes = decode_b64_any(userinfo)?;
            String::from_utf8(bytes).ok()?
        };
        let (m, pw) = user_decoded.split_once(':')?;
        (m.trim().to_string(), pw.to_string(), server, port)
    } else {
        let bytes = decode_b64_any(body)?;
        let decoded = String::from_utf8(bytes).ok()?;
        let (userinfo, hostport) = decoded.rsplit_once('@')?;
        let (server, port) = parse_host_port(hostport)?;
        let (m, pw) = userinfo.split_once(':')?;
        (m.trim().to_string(), pw.to_string(), server, port)
    };

    if method.is_empty() || !is_valid_server_host(&server) || port == 0 {
        return None;
    }

    let raw_name = frag_opt
        .map(percent_decode_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));
    let country_code = detect_country_code(&raw_name);
    let name = crate::clean_node_display_name(&raw_name, country_code.as_deref());
    let id = stable_id("ss", &format!("{server}:{port}:{method}:{name}"));

    Some(ServerNode {
        id,
        name,
        group: group.to_string(),
        sub_id: None,
        country_code,
        protocol: Protocol::Shadowsocks,
        server,
        port,
        mport: None,
        credential: password,
        flow: None,
        tls: false,
        sni: None,
        alpn: Vec::new(),
        fingerprint: None,
        skip_cert_verify: false,
        insecure: false,
        pin_sha256: None,
        reality: None,
        obfs: None,
        up_mbps: None,
        down_mbps: None,
        transport: TransportParams {
            network: "tcp".to_string(),
            ..Default::default()
        },
        cipher: Some(method),
        raw_proxy_config: None,
        extra_params: None,
        delay_ms: None,
        raw_uri: Some(raw.to_string()),
    })
}

fn parse_tuic_uri(raw: &str, group: &str) -> Option<ServerNode> {
    let url = Url::parse(raw).ok()?;
    let server = url.host_str()?.trim_matches(['[', ']']).to_string();
    let port = url.port().unwrap_or(443);
    if !is_valid_server_host(&server) || port == 0 {
        return None;
    }
    let uuid = percent_decode_str(url.username());
    if uuid.is_empty() {
        return None;
    }
    let password = url.password().map(percent_decode_str).unwrap_or_default();
    let q = query_map(&url);
    let raw_name = decode_fragment(&url).unwrap_or_else(|| format!("{server}:{port}"));
    let country_code = detect_country_code(&raw_name);
    let name = crate::clean_node_display_name(&raw_name, country_code.as_deref());
    let sni = q.get("sni").filter(|s| !s.is_empty()).cloned();
    let alpn = q
        .get("alpn")
        .map(|a| a.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_else(|| vec!["h3".to_string()]);
    let skip_cert_verify = q
        .get("allowinsecure")
        .or_else(|| q.get("allow_insecure"))
        .or_else(|| q.get("insecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let mut extra = serde_json::Map::new();
    if let Some(cc) = q.get("congestion_control").filter(|s| !s.is_empty()) {
        extra.insert("congestion-controller".into(), Value::String(cc.clone()));
    }
    if let Some(udp_mode) = q.get("udp_relay_mode").filter(|s| !s.is_empty()) {
        extra.insert("udp-relay-mode".into(), Value::String(udp_mode.clone()));
    }
    let id = stable_id("tuic", &format!("{server}:{port}:{uuid}:{name}"));

    Some(ServerNode {
        id,
        name,
        group: group.to_string(),
        sub_id: None,
        country_code,
        protocol: Protocol::Tuic,
        server,
        port,
        mport: None,
        credential: uuid,
        flow: None,
        tls: true,
        sni,
        alpn,
        fingerprint: None,
        skip_cert_verify,
        insecure: skip_cert_verify,
        pin_sha256: None,
        reality: None,
        obfs: None,
        up_mbps: None,
        down_mbps: None,
        transport: TransportParams {
            network: "udp".to_string(),
            ..Default::default()
        },
        cipher: (!password.is_empty()).then_some(password),
        raw_proxy_config: None,
        extra_params: (!extra.is_empty()).then_some(extra),
        delay_ms: None,
        raw_uri: Some(raw.to_string()),
    })
}

fn parse_wireguard_uri(raw: &str, group: &str) -> Option<ServerNode> {
    let normalized = if raw
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("wg://"))
    {
        format!("wireguard://{}", raw.get(5..).unwrap_or(""))
    } else {
        raw.to_string()
    };
    let url = Url::parse(&normalized).ok()?;
    let server = url.host_str()?.trim_matches(['[', ']']).to_string();
    let port = url.port().unwrap_or(51820);
    if !is_valid_server_host(&server) || port == 0 {
        return None;
    }
    let priv_k = percent_decode_str(url.username());
    if priv_k.is_empty() {
        return None;
    }
    let q = query_map(&url);
    let pub_k = q
        .get("publickey")
        .or_else(|| q.get("public-key"))
        .or_else(|| q.get("pk"))
        .cloned()
        .unwrap_or_default();
    let raw_name = decode_fragment(&url).unwrap_or_else(|| format!("{server}:{port}"));
    let country_code = detect_country_code(&raw_name);
    let name = crate::clean_node_display_name(&raw_name, country_code.as_deref());

    let mut extra = serde_json::Map::new();
    if let Some(ip) = q.get("address").or_else(|| q.get("ip")).filter(|s| !s.is_empty()) {
        let first_ip = ip.split(',').next().unwrap_or(ip).trim();
        extra.insert("ip".into(), Value::String(first_ip.to_string()));
    }
    if let Some(mtu) = q.get("mtu").and_then(|m| m.parse::<u64>().ok()) {
        extra.insert("mtu".into(), Value::Number(mtu.into()));
    }
    if let Some(res) = q.get("reserved").filter(|s| !s.is_empty()) {
        let nums: Vec<Value> = res
            .split(',')
            .filter_map(|n| n.trim().parse::<u64>().ok())
            .map(|n| Value::Number(n.into()))
            .collect();
        if !nums.is_empty() {
            extra.insert("reserved".into(), Value::Array(nums));
        }
    }

    let id = stable_id("wg", &format!("{server}:{port}:{pub_k}:{name}"));
    Some(ServerNode {
        id,
        name,
        group: group.to_string(),
        sub_id: None,
        country_code,
        protocol: Protocol::WireGuard,
        server,
        port,
        mport: None,
        credential: priv_k,
        flow: None,
        tls: false,
        sni: None,
        alpn: Vec::new(),
        fingerprint: None,
        skip_cert_verify: false,
        insecure: false,
        pin_sha256: None,
        reality: (!pub_k.is_empty()).then(|| RealityParams {
            public_key: pub_k,
            short_id: String::new(),
            spider_x: None,
        }),
        obfs: None,
        up_mbps: None,
        down_mbps: None,
        transport: TransportParams {
            network: "udp".to_string(),
            ..Default::default()
        },
        cipher: None,
        raw_proxy_config: None,
        extra_params: (!extra.is_empty()).then_some(extra),
        delay_ms: None,
        raw_uri: Some(raw.to_string()),
    })
}

fn parse_anytls_uri(raw: &str, group: &str) -> Option<ServerNode> {
    let url = Url::parse(raw).ok()?;
    let server = url.host_str()?.trim_matches(['[', ']']).to_string();
    let port = url.port().unwrap_or(443);
    if !is_valid_server_host(&server) || port == 0 {
        return None;
    }
    let password = percent_decode_str(url.username());
    if password.is_empty() {
        return None;
    }
    let q = query_map(&url);
    let raw_name = decode_fragment(&url).unwrap_or_else(|| format!("{server}:{port}"));
    let country_code = detect_country_code(&raw_name);
    let name = crate::clean_node_display_name(&raw_name, country_code.as_deref());
    let sni = q.get("sni").filter(|s| !s.is_empty()).cloned();
    let fp = q.get("fp").filter(|s| !s.is_empty()).cloned();
    let skip_cert_verify = q
        .get("insecure")
        .or_else(|| q.get("allowinsecure"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let id = stable_id("anytls", &format!("{server}:{port}:{password}:{name}"));

    Some(ServerNode {
        id,
        name,
        group: group.to_string(),
        sub_id: None,
        country_code,
        protocol: Protocol::Anytls,
        server,
        port,
        mport: None,
        credential: password,
        flow: None,
        tls: true,
        sni,
        alpn: Vec::new(),
        fingerprint: fp,
        skip_cert_verify,
        insecure: skip_cert_verify,
        pin_sha256: None,
        reality: None,
        obfs: None,
        up_mbps: None,
        down_mbps: None,
        transport: TransportParams {
            network: "tcp".to_string(),
            ..Default::default()
        },
        cipher: None,
        raw_proxy_config: None,
        extra_params: None,
        delay_ms: None,
        raw_uri: Some(raw.to_string()),
    })
}

fn parse_socks_uri(raw: &str, group: &str) -> Option<ServerNode> {
    let url = Url::parse(raw).ok()?;
    let server = url.host_str()?.trim_matches(['[', ']']).to_string();
    let port = url.port().unwrap_or(1080);
    if !is_valid_server_host(&server) || port == 0 {
        return None;
    }
    let username = (!url.username().is_empty()).then(|| percent_decode_str(url.username()));
    let password = url.password().map(percent_decode_str).unwrap_or_default();
    let raw_name = decode_fragment(&url).unwrap_or_else(|| format!("{server}:{port}"));
    let country_code = detect_country_code(&raw_name);
    let name = crate::clean_node_display_name(&raw_name, country_code.as_deref());
    let id = stable_id("socks5", &format!("{server}:{port}:{name}"));

    Some(ServerNode {
        id,
        name,
        group: group.to_string(),
        sub_id: None,
        country_code,
        protocol: Protocol::Socks5,
        server,
        port,
        mport: None,
        credential: password,
        flow: username,
        tls: false,
        sni: None,
        alpn: Vec::new(),
        fingerprint: None,
        skip_cert_verify: false,
        insecure: false,
        pin_sha256: None,
        reality: None,
        obfs: None,
        up_mbps: None,
        down_mbps: None,
        transport: TransportParams {
            network: "tcp".to_string(),
            ..Default::default()
        },
        cipher: None,
        raw_proxy_config: None,
        extra_params: None,
        delay_ms: None,
        raw_uri: Some(raw.to_string()),
    })
}

fn parse_http_proxy_uri(raw: &str, group: &str) -> Option<ServerNode> {
    let url = Url::parse(raw).ok()?;
    let server = url.host_str()?.trim_matches(['[', ']']).to_string();
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    let port = url.port().unwrap_or(if is_https { 443 } else { 8080 });
    if !is_valid_server_host(&server) || port == 0 {
        return None;
    }
    let username = (!url.username().is_empty()).then(|| percent_decode_str(url.username()));
    let password = url.password().map(percent_decode_str).unwrap_or_default();
    let raw_name = decode_fragment(&url).unwrap_or_else(|| format!("{server}:{port}"));
    let country_code = detect_country_code(&raw_name);
    let name = crate::clean_node_display_name(&raw_name, country_code.as_deref());
    let id = stable_id("http", &format!("{server}:{port}:{name}"));

    Some(ServerNode {
        id,
        name,
        group: group.to_string(),
        sub_id: None,
        country_code,
        protocol: Protocol::Http,
        server,
        port,
        mport: None,
        credential: password,
        flow: username,
        tls: is_https,
        sni: None,
        alpn: Vec::new(),
        fingerprint: None,
        skip_cert_verify: false,
        insecure: false,
        pin_sha256: None,
        reality: None,
        obfs: None,
        up_mbps: None,
        down_mbps: None,
        transport: TransportParams {
            network: "tcp".to_string(),
            ..Default::default()
        },
        cipher: None,
        raw_proxy_config: None,
        extra_params: None,
        delay_ms: None,
        raw_uri: Some(raw.to_string()),
    })
}

fn parse_host_port(hostport: &str) -> Option<(String, u16)> {
    let clean = hostport.trim();
    if let Some(after_open) = clean.strip_prefix('[') {
        let (host, rest) = after_open.split_once(']')?;
        let port_str = rest.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    } else {
        let (host, port_str) = clean.rsplit_once(':')?;
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    }
}

fn parse_bandwidth_mbps(raw: &str) -> Option<u32> {
    let digits: String = raw.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok().filter(|&v| v > 0)
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect()
}

fn decode_fragment(url: &Url) -> Option<String> {
    let frag = url.fragment()?;
    let decoded = percent_decode_str(frag);
    let t = decoded.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

fn percent_decode_str(input: &str) -> String {
    url::form_urlencoded::parse(format!("k={}", input.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| input.to_string())
}

fn decode_b64_any(raw: &str) -> Option<Vec<u8>> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .ok()
}

pub fn stable_id(prefix: &str, seed: &str) -> String {
    // Deterministic FNV-1a 64-bit digest.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{prefix}-{hash:016x}")
}

pub fn now_label() -> String {
    Local::now().format("%d.%m.%Y %H:%M").to_string()
}

/// Detects an ISO-3166 alpha-2 country code from regional indicator emoji or node naming.
pub fn detect_country_code(name: &str) -> Option<String> {
    let mut chars = name.chars().peekable();
    while let Some(c1) = chars.next() {
        if ('\u{1F1E6}'..='\u{1F1FF}').contains(&c1) {
            if let Some(&c2) = chars.peek() {
                if ('\u{1F1E6}'..='\u{1F1FF}').contains(&c2) {
                    let a = ((c1 as u32 - 0x1F1E6) as u8 + b'A') as char;
                    let b = ((c2 as u32 - 0x1F1E6) as u8 + b'A') as char;
                    return Some(format!("{a}{b}"));
                }
            }
        }
    }

    let upper = name.to_uppercase();
    const CODES: &[(&str, &[&str])] = &[
        ("FI", &["FI-", "FINLAND", "HELSINKI", "ХЕЛЬСИНКИ", "ФИНЛЯНД"]),
        ("DE", &["DE-", "GERMANY", "FRANKFURT", "BERLIN", "ГЕРМАН", "ФРАНКФУРТ"]),
        ("NL", &["NL-", "NETHERLANDS", "AMSTERDAM", "НИДЕРЛАНД", "АМСТЕРДАМ"]),
        ("US", &["US-", "USA", "UNITED STATES", "NEW YORK", "ASHBURN", "LOS ANGELES", "США"]),
        ("GB", &["GB-", "UK-", "UNITED KINGDOM", "LONDON", "ВЕЛИКОБРИТ", "ЛОНДОН"]),
        ("FR", &["FR-", "FRANCE", "PARIS", "ФРАНЦ", "ПАРИЖ"]),
        ("SE", &["SE-", "SWEDEN", "STOCKHOLM", "ШВЕЦ", "СТОКГОЛЬМ"]),
        ("RU", &["RU-", "RUSSIA", "MOSCOW", "SPB", "РОСС", "МОСКВ"]),
        ("TR", &["TR-", "TURKEY", "ISTANBUL", "ТУРЦ", "СТАМБУЛ"]),
        ("PL", &["PL-", "POLAND", "WARSAW", "ПОЛЬШ", "ВАРШАВ"]),
        ("EE", &["EE-", "ESTONIA", "TALLINN", "ЭСТОН"]),
        ("LV", &["LV-", "LATVIA", "RIGA", "ЛАТВ"]),
        ("LT", &["LT-", "LITHUANIA", "VILNIUS", "ЛИТВ"]),
        ("CH", &["CH-", "SWITZERLAND", "ZURICH", "ШВЕЙЦАР"]),
        ("AT", &["AT-", "AUSTRIA", "VIENNA", "АВСТР"]),
        ("CZ", &["CZ-", "CZECH", "PRAGUE", "ЧЕХ"]),
        ("JP", &["JP-", "JAPAN", "TOKYO", "ЯПОН", "ТОКИО"]),
        ("SG", &["SG-", "SINGAPORE", "СИНГАПУР"]),
        ("CA", &["CA-", "CANADA", "TORONTO", "КАНАД"]),
        ("KZ", &["KZ-", "KAZAKHSTAN", "ALMATY", "КАЗАХСТ"]),
        ("UA", &["UA-", "UKRAINE", "KYIV", "УКРАИН"]),
        ("TH", &["TH-", "THAILAND", "BANGKOK", "ТАИЛАНД", "БАНГКОК"]),
    ];

    for (code, hints) in CODES {
        if hints.iter().any(|h| upper.contains(h)) {
            return Some((*code).to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality_and_xhttp() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@fi.example.com:443?encryption=none&security=reality&sni=cdn.example.net&fp=chrome&pbk=AbCdEf123456&sid=a1b2&type=xhttp&path=%2Fxhttp&host=cdn.example.net&mode=auto#%F0%9F%87%AB%F0%9F%87%AE%20FI-Helsinki%20XHTTP";
        let node = parse_uri(uri, "Main").expect("valid vless");
        assert_eq!(node.protocol, Protocol::Vless);
        assert_eq!(node.server, "fi.example.com");
        assert_eq!(node.port, 443);
        assert_eq!(node.country_code.as_deref(), Some("FI"));
        assert_eq!(node.transport.network, "xhttp");
        assert_eq!(node.transport.path.as_deref(), Some("/xhttp"));
        assert_eq!(node.transport.mode.as_deref(), Some("auto"));
        let r = node.reality.expect("reality params");
        assert_eq!(r.public_key, "AbCdEf123456");
        assert_eq!(r.short_id, "a1b2");
    }

    #[test]
    fn parses_hysteria2_gecko_and_salamander() {
        let uri = "hy2://topsecret@95.217.10.20:8443/?obfs=gecko&obfs-password=geckopw&obfs-min-packet-size=120&obfs-max-packet-size=900&sni=edge.example.com&up=80&down=250&pinSHA256=DEADBEEF#DE-Frankfurt%20Gecko";
        let node = parse_uri(uri, "Gecko").expect("valid hy2");
        assert_eq!(node.protocol, Protocol::Hysteria2);
        assert_eq!(node.port, 8443);
        assert_eq!(node.country_code.as_deref(), Some("DE"));
        assert_eq!(node.up_mbps, Some(80));
        assert_eq!(node.down_mbps, Some(250));
        assert_eq!(node.pin_sha256.as_deref(), Some("DEADBEEF"));
        let obfs = node.obfs.expect("gecko obfs");
        assert_eq!(obfs.kind, "gecko");
        assert_eq!(obfs.password, "geckopw");
        assert_eq!(obfs.min_packet_size, Some(120));
        assert_eq!(obfs.max_packet_size, Some(900));
    }

    #[test]
    fn parses_base64_subscription_and_trojan() {
        let raw = "trojan://pw123@nl.example.org:443?sni=nl.example.org#NL-Amsterdam\nvless://11111111-2222-3333-4444-555555555555@us.example.org:443?security=tls&type=ws&path=/ws#US-NY\n";
        let encoded = STANDARD.encode(raw);
        let nodes = parse_subscription_payload(&encoded, "Sub1");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].protocol, Protocol::Trojan);
        assert_eq!(nodes[0].country_code.as_deref(), Some("NL"));
        assert_eq!(nodes[1].transport.network, "ws");
        assert_eq!(nodes[1].country_code.as_deref(), Some("US"));
    }

    #[test]
    fn normalizes_legacy_node_prefix() {
        let node = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls#Lumen-Node-ccdf515bf860fb12cadc",
            "Legacy",
        )
        .unwrap();
        assert_eq!(node.name, "relay-node-ccdf515bf860fb12cadc");
        assert_eq!(
            crate::normalize_node_name("lumen-node-abc123"),
            "relay-node-abc123"
        );
    }

    #[test]
    fn parses_shadowsocks_sip002_and_legacy() {
        let b64_userinfo = STANDARD_NO_PAD.encode("chacha20-ietf-poly1305:my-pw");
        let sip002 = format!("ss://{b64_userinfo}@ss1.example.com:8388#FI-Shadowsocks");
        let n1 = parse_uri(&sip002, "SS").expect("sip002 ss");
        assert_eq!(n1.protocol, Protocol::Shadowsocks);
        assert_eq!(n1.cipher.as_deref(), Some("chacha20-ietf-poly1305"));
        assert_eq!(n1.credential, "my-pw");
        assert_eq!(n1.server, "ss1.example.com");
        assert_eq!(n1.port, 8388);
        assert_eq!(n1.country_code.as_deref(), Some("FI"));

        let legacy_blob = STANDARD_NO_PAD.encode("aes-256-gcm:secpw@9.8.7.6:9443");
        let legacy = format!("ss://{legacy_blob}#DE-LegacySS");
        let n2 = parse_uri(&legacy, "SS").expect("legacy ss");
        assert_eq!(n2.protocol, Protocol::Shadowsocks);
        assert_eq!(n2.cipher.as_deref(), Some("aes-256-gcm"));
        assert_eq!(n2.credential, "secpw");
        assert_eq!(n2.server, "9.8.7.6");
        assert_eq!(n2.port, 9443);
        assert_eq!(n2.country_code.as_deref(), Some("DE"));
    }

    #[test]
    fn parses_multiline_clash_yaml_with_nested_reality_and_xhttp() {
        let yaml = r#"
proxies:
  - name: "FI-YAML-Reality"
    type: vless
    server: fi-yaml.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: cdn.example.com
    network: xhttp
    reality-opts:
      public-key: PubKey123
      short-id: abcd
    xhttp-opts:
      path: /xh
      mode: auto
  - name: "NL-YAML-SS"
    type: ss
    server: nl-ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
"#;
        let nodes = parse_subscription_payload(yaml, "ClashSub");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].protocol, Protocol::Vless);
        assert_eq!(nodes[0].transport.network, "xhttp");
        assert_eq!(nodes[0].transport.path.as_deref(), Some("/xh"));
        assert_eq!(nodes[0].transport.mode.as_deref(), Some("auto"));
        let r = nodes[0].reality.as_ref().expect("nested reality-opts");
        assert_eq!(r.public_key, "PubKey123");
        assert_eq!(r.short_id, "abcd");

        assert_eq!(nodes[1].protocol, Protocol::Shadowsocks);
        assert_eq!(nodes[1].cipher.as_deref(), Some("aes-256-gcm"));
    }

    #[tokio::test]
    async fn fetches_http_subscription_base64_and_updates_title() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().unwrap();

        let body_raw = concat!(
            "vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=tls#FI-Node1\n",
            "hysteria2://pw@2.2.2.2:443/?obfs=gecko&obfs-password=gp#DE-Gecko\n",
            "trojan://trpw@3.3.3.3:443?sni=tr.ex.com#NL-Trojan\n",
            "ss://aes-256-gcm:sspw@4.4.4.4:8388#US-SS\n"
        );
        let b64_body = STANDARD.encode(body_raw);
        let title_b64 = STANDARD.encode("MyRelaySub");

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 2048];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let req_str = String::from_utf8_lossy(&req_buf[..n]).to_ascii_lowercase();
            assert!(req_str.contains("x-mikan-app: kabosu/0.2.1-beta.1"));
            assert!(req_str.contains("x-mikan-features: groups, conn"));
            // Device identity MUST NEVER be sent over cleartext http://
            assert!(!req_str.contains("x-hwid:"));
            assert!(!req_str.contains("x-device-model:"));
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nprofile-title: base64:{title_b64}\r\nprofile-update-interval: 12\r\nsubscription-userinfo: upload=1024; download=2048; total=1048576; expire=1900000000\r\nx-mikan-conn: 1700000000000.0123456789abcdef\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b64_body.len(),
                b64_body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let sub = Subscription {
            id: "sub-test".to_string(),
            name: "Подписка".to_string(),
            url: format!("http://{addr}/sub"),
            ..Default::default()
        };

        let res = fetch_subscription_nodes_impl(&sub, crate::ua::UA_PRESETS[0].user_agent, true, true)
            .await
            .expect("subscription fetch");
        server_task.await.unwrap();

        assert_eq!(res.title.as_deref(), Some("MyRelaySub"));
        assert!(res.is_mikan_panel);
        assert_eq!(res.mikan_conn.as_deref(), Some("1700000000000.0123456789abcdef"));
        assert_eq!(res.update_interval_hours, Some(12));
        assert_eq!(res.used_bytes, Some(3072));
        assert_eq!(res.total_bytes, Some(1048576));
        assert_eq!(res.nodes.len(), 4);
        assert_eq!(res.nodes[0].protocol, Protocol::Vless);
        assert_eq!(res.nodes[1].protocol, Protocol::Hysteria2);
        assert_eq!(res.nodes[2].protocol, Protocol::Trojan);
        assert_eq!(res.nodes[3].protocol, Protocol::Shadowsocks);
    }

    #[test]
    fn parses_inline_json_clash_yaml_proxies() {
        let yaml = r#"
mixed-port: 7890
proxies:
  - {"client-fingerprint":"firefox","flow":"xtls-rprx-vision","name":"🇷🇺 RU-Moscow Vis · az.net","network":"tcp","port":44378,"reality-opts":{"public-key":"DW0fuVKfhlPzFwAErRQIGGfAczUQanESAaphuV9BaHc","short-id":"b57264d09e31565a"},"server":"node.example.com","servername":"node.example.com","tls":true,"type":"vless","udp":true,"uuid":"00000000-0000-0000-0000-000000000000"}
  - {"name":"🇷🇺 RU-Moscow Hy2 · az.net","password":"00000000-0000-0000-0000-000000000000","port":44378,"server":"node.example.com","sni":"node.example.com","type":"hysteria2","udp":true}
  - {"name":"🇹🇭 TH-TH Hy2 · az.net","password":"00000000-0000-0000-0000-000000000000","port":61486,"server":"node.example.com","sni":"node.example.com","type":"hysteria2","udp":true}
proxy-groups:
  - name: PROXY
"#;
        let nodes = parse_subscription_payload(yaml, "Port9099Sub");
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].protocol, Protocol::Vless);
        assert_eq!(nodes[0].port, 44378);
        assert_eq!(nodes[1].protocol, Protocol::Hysteria2);
        assert_eq!(nodes[1].port, 44378);
        assert_eq!(nodes[2].protocol, Protocol::Hysteria2);
        assert_eq!(nodes[2].port, 61486);
    }

    #[test]
    fn strips_unicode_flag_and_country_prefix_cleanly() {
        let se = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@se.example.com:443?security=tls#%F0%9F%87%B8%F0%9F%87%AA%20SE-Stockholm%20XHTTP%20Remontyash",
            "Mikan",
        )
        .expect("se node");
        assert_eq!(se.country_code.as_deref(), Some("SE"));
        assert_eq!(se.name, "Stockholm XHTTP Remontyash");
        assert!(!se.name.chars().any(|c| ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)));

        let fi = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@fi.example.com:443?security=tls#%F0%9F%87%AB%F0%9F%87%AE%20FI-Helsinki%20XHTTP%20Remontyash",
            "Mikan",
        )
        .expect("fi node");
        assert_eq!(fi.country_code.as_deref(), Some("FI"));
        assert_eq!(fi.name, "Helsinki XHTTP Remontyash");
        assert!(!fi.name.chars().any(|c| ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)));
    }

    #[test]
    fn parses_tuic_wireguard_anytls_socks5_singbox_and_skips_vmess() {
        let raw = concat!(
            "vmess://eyJhZGQiOiIxLjEuMS4xIiwicG9ydCI6NDQzfQ==\n",
            "tuic://11111111-2222-3333-4444-555555555555:pw@tuic.ex.com:8443?sni=tuic.ex.com&alpn=h3&congestion_control=bbr#DE-TUIC\n",
            "wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@wg.ex.com:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&address=10.0.0.2/32&mtu=1420#FI-WG\n",
            "anytls://secret@any.ex.com:443?sni=any.ex.com#SE-AnyTLS\n",
            "socks5://user:pass@sk.ex.com:1080#NL-Socks\n"
        );
        let nodes = parse_subscription_payload(raw, "MixedPanel");
        assert_eq!(nodes.len(), 4);
        assert_eq!(nodes[0].protocol, Protocol::Tuic);
        assert_eq!(nodes[1].protocol, Protocol::WireGuard);
        assert_eq!(nodes[2].protocol, Protocol::Anytls);
        assert_eq!(nodes[3].protocol, Protocol::Socks5);

        let sb_json = r#"{"outbounds":[
            {"type":"vmess","tag":"skip-me","server":"9.9.9.9","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"},
            {"type":"vless","tag":"US-SB","server":"sb.ex.com","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true,"server_name":"sb.ex.com"}}
        ]}"#;
        let sb_nodes = parse_subscription_payload(sb_json, "SingBox");
        assert_eq!(sb_nodes.len(), 1);
        assert_eq!(sb_nodes[0].protocol, Protocol::Vless);
        assert!(sb_nodes[0].raw_proxy_config.is_none());
    }

    #[test]
    fn rejects_invalid_ports_hosts_and_deep_json_safely() {
        assert!(parse_uri("vless://11111111-2222-3333-4444-555555555555@example.com:0#BadPort", "G").is_none());
        let nested = format!("{}1{}", "[".repeat(64), "]".repeat(64));
        assert!(parse_subscription_payload(&nested, "Deep").is_empty());
        assert!(parse_uri("vless://11111111-2222-3333-4444-555555555555@%20%20:443#BadHost", "G").is_none());
    }

    #[test]
    fn fresh_config_has_no_last_seen_version_while_legacy_defaults_cleanly() {
        let fresh = StoredConfig::default();
        assert!(fresh.settings.last_seen_version.is_none());
        let legacy_json = r#"{"schema_version":2,"settings":{"dark_mode":true,"backdrop_preset":"SpotifyWrapped","backdrop_intensity":85,"connection_mode":"SystemProxy","routing_mode":"AllExceptRu","selected_server_id":null,"zapret_enabled":false,"selected_zapret_preset":"general","auto_connect_on_start":false,"start_minimized":false,"game_filter":true,"seen_announcement_id":"v2.1.2"},"subscriptions":[],"nodes":[],"migrated_legacy":true}"#;
        let parsed: StoredConfig = serde_json::from_str(legacy_json).expect("legacy config parse");
        assert!(parsed.settings.last_seen_version.is_none());
        assert_eq!(parsed.settings.seen_announcement_id.as_deref(), Some("v2.1.2"));
        assert!(parsed.settings.telegram_dpi_enabled);
    }

    #[tokio::test]
    async fn rejects_yaml_bracket_recursion_bomb_and_local_unc_paths() {
        let bomb = format!(
            "proxies:\n  - name: test\n    server: ex.com\n    port: 443\n    type: vless\n    uuid: 11111111-2222-3333-4444-555555555555\n    alpn: {}h2{}",
            "[".repeat(2000),
            "]".repeat(2000)
        );
        let _ = parse_subscription_payload(&bomb, "Bomb");

        let client = reqwest::Client::new();
        let unc = Subscription {
            id: "s-unc".into(),
            name: "UNC".into(),
            url: r"\\evil-host\share\sub.txt".into(),
            updated_at: None,
            node_count: 0,
            last_error: None,
            is_mikan_panel: false,
            mikan_conn: None,
            update_interval_hours: None,
            used_bytes: None,
            total_bytes: None,
            expire_ts: None,
            web_page_url: None,
            ua_preset: None,
            ua_custom: None,
        };
        assert!(fetch_subscription_nodes(&client, &unc, "Native", true).await.is_err());

        let local = Subscription {
            url: r"C:\Windows\win.ini".into(),
            ..unc
        };
        assert!(fetch_subscription_nodes(&client, &local, "Native", true).await.is_err());

        assert!(parse_uri("tuic://11111111-2222-3333-4444-555555555555:pw@ex.com:0#Bad", "G").is_none());
        assert!(parse_uri("wg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@ex.com:0#Bad", "G").is_none());
        assert!(parse_uri("anytls://pw@ex.com:0#Bad", "G").is_none());
        assert!(parse_uri("socks5://user:pw@ex.com:0#Bad", "G").is_none());
        assert!(parse_uri("http://user:pw@ex.com:0#Bad", "G").is_none());
    }

    #[test]
    fn detects_cyrillic_and_thailand_countries() {
        assert_eq!(detect_country_code("Финляндия Хельсинки"), Some("FI".into()));
        assert_eq!(detect_country_code("Таиланд Бангкок"), Some("TH".into()));
        assert_eq!(detect_country_code("th-bangkok"), Some("TH".into()));
    }

    #[test]
    fn filters_mikan_addon_placeholders() {
        let payload = concat!(
            "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:1#Info\n",
            "vless://11111111-2222-3333-4444-555555555555@example.com:443#%E2%9B%94%20Expired\n",
            "vless://11111111-2222-3333-4444-555555555555@bkk.example.com:443#TH-Bangkok%20Node\n"
        );
        let nodes = parse_subscription_payload(payload, "Mikan");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].country_code.as_deref(), Some("TH"));
        assert_eq!(nodes[0].server, "bkk.example.com");
    }

    #[test]
    fn extract_yaml_like_proxies_preserves_first_line_block_list() {
        let yaml = concat!(
            "proxies:\n",
            "  - alpn:\n",
            "      - h3\n",
            "    name: \"SE-Gecko\"\n",
            "    obfs: gecko\n",
            "    obfs-password: gpass\n",
            "    password: pw\n",
            "    port: 443\n",
            "    server: vpn.example.com\n",
            "    sni: vpn.example.com\n",
            "    type: hysteria2\n",
        );
        let nodes = parse_subscription_payload(yaml, "Mikan");
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.protocol, Protocol::Hysteria2);
        let raw = n.raw_proxy_config.as_ref().expect("raw_proxy_config");
        assert_eq!(raw["alpn"], serde_json::json!(["h3"]));
        assert_eq!(raw["obfs"], serde_json::json!("gecko"));
    }

    #[test]
    fn validates_hosts_urls_titles_and_insecure_flag() {
        assert!(!is_valid_server_host("127.0.0.1"));
        assert!(!is_valid_server_host("localhost"));
        assert!(!is_valid_server_host("0.0.0.0"));
        assert!(!is_valid_server_host("169.254.169.254"));
        assert!(!is_valid_server_host("::1"));
        assert!(!is_valid_server_host("fe80::1"));
        assert!(!is_valid_server_host("::ffff:127.0.0.1"));
        assert!(!is_valid_server_host("::ffff:169.254.169.254"));
        assert!(!is_valid_server_host("::ffff:0.0.0.0"));
        assert!(!is_valid_server_host("metadata.google.internal"));
        assert!(is_valid_server_host("edge.example.com"));
        assert!(is_valid_server_host("1.1.1.1"));

        assert!(validate_web_page_url("https://panel.example.com/user").is_some());
        assert!(validate_web_page_url("http://panel.example.com/user").is_none());
        assert!(validate_web_page_url("javascript:alert(1)").is_none());
        assert!(validate_web_page_url("https://127.0.0.1/admin").is_none());

        let title = decode_profile_title("  Evil\u{202E}Title\r\nHere  ").unwrap();
        assert!(!title.contains('\u{202E}'));
        assert!(!title.contains('\r'));
        assert_eq!(title, "EvilTitle Here");

        let long_title = decode_profile_title(&"A".repeat(200)).unwrap();
        assert_eq!(long_title.len(), 80);

        let insecure_node = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@ex.example.com:443?security=tls&allowInsecure=1#Insec",
            "G",
        )
        .unwrap();
        assert!(insecure_node.skip_cert_verify);
        assert!(insecure_node.insecure);
    }

    #[test]
    fn atomic_config_recovers_from_backup_and_preserves_corrupt_file() {
        let dir = std::env::temp_dir().join(format!("astat-cfg-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        let mut cfg = StoredConfig::default();
        cfg.settings.dns_preset = "quad9".to_string();
        save_config_to_path(&cfg, &cfg_path).unwrap();
        cfg.settings.dns_preset = "cloudflare".to_string();
        save_config_to_path(&cfg, &cfg_path).unwrap();

        // Corrupt primary config.json; loader must recover .bak ("quad9") and keep corrupt copy.
        fs::write(&cfg_path, "{broken json").unwrap();
        let (recovered, notice) = load_config_from_path(&cfg_path);
        assert!(notice.is_some());
        assert_eq!(recovered.settings.dns_preset, "quad9");
        let has_corrupt_copy = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("config.json.corrupt-"));
        assert!(has_corrupt_copy);

        // Corrupt both primary and .bak: must NOT overwrite primary with empty default!
        fs::write(&cfg_path, "{still broken").unwrap();
        fs::write(config_backup_path(&cfg_path), "{bak broken").unwrap();
        let (_, notice2) = load_config_from_path(&cfg_path);
        assert!(notice2.is_some());
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), "{still broken");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rejects_ssrf_initial_subscription_urls() {
        let client = reqwest::Client::new();
        for bad_url in [
            "https://127.0.0.1/sub",
            "https://localhost/sub",
            "https://[::ffff:127.0.0.1]/sub",
            "https://169.254.169.254/latest/meta-data/",
            "https://metadata.google.internal/sub",
        ] {
            let sub = Subscription {
                id: "s-ssrf".into(),
                name: "SSRF".into(),
                url: bad_url.into(),
                ..Default::default()
            };
            assert!(
                fetch_subscription_nodes(&client, &sub, crate::ua::UA_PRESETS[0].user_agent, false)
                    .await
                    .is_err(),
                "expected SSRF rejection for {bad_url}"
            );
        }
    }
}
