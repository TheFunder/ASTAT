//! Subscription, URI, Clash YAML/JSON, AmneziaWG INI, RemontyashConnect import,
//! SSRF/DoH URL validation, and offline QR encode/decode (`qrcode` + `rqrr` + `image`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE as BASE64_URL, URL_SAFE_NO_PAD as BASE64_URL_NP, STANDARD_NO_PAD as BASE64_STD_NP};
use image::{DynamicImage, ImageFormat, Luma};
use qrcode::{EcLevel, QrCode};
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::model::{
    APP_VERSION, CustomRule, RuleAction, RuleKind, ServerNode, Subscription,
};
use crate::security::{AssetIntegrity, redact_sensitive};

pub const DEFAULT_UPDATE_INTERVAL_HOURS: i32 = 6;
pub const MIN_UPDATE_INTERVAL_HOURS: i32 = 1;
pub const MAX_UPDATE_INTERVAL_HOURS: i32 = 24;
const MAX_SUBSCRIPTION_BYTES: usize = 8 * 1024 * 1024;
const MAX_STATE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const MAX_NODES: usize = 2000;
const MAX_YAML_LINES: usize = 50_000;
const MAX_YAML_KEYS: usize = 64;
const MAX_YAML_LIST_ITEMS: usize = 128;
const MAX_FLOW_DEPTH: usize = 8;
const MAX_URI_LINE_LEN: usize = 8192;
const MAX_QUERY_PARAMS: usize = 64;
const MAX_QR_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_QR_IMAGE_DIM: u32 = 4096;
const MULTI_UA_MIN_NODES: usize = 3;

pub const FALLBACK_USER_AGENTS: &[&str] = &[
    "clash-verge/v2.0.0",
    "mihomo/1.19.0",
    "v2rayN/7.0",
    "sing-box/1.11.0",
];

static BASE64_ALPHA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9+/\-_=\s]+$").unwrap());
static IPV4_CANON_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})\.(?:0|[1-9]\d{0,2})$")
        .unwrap()
});
static IPV4_NON_CANON_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\d+|0[xX][0-9a-fA-F]+|0[0-7]+)(?:\.(?:\d+|0[xX][0-9a-fA-F]+|0[0-7]+)){0,3}$")
        .unwrap()
});
static COUNTRY_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(NL|DE|FI|GB|UK|PL|SE|CH|FR|US|JP|SG|TR|KZ|RU|AT|CZ|EE|LV|LT|NO|IT|ES|CA|HK|KR|UA|MD)\b")
        .unwrap()
});
static CLEAN_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\[?[A-Z]{2}\]?\s*[-|·:]\s*").unwrap());
static AWG_RANGE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+(?:-\d+)?$").unwrap());

#[derive(Debug, Error)]
pub enum ParserError {
    #[error("{0}")]
    InvalidUrl(String),
    #[error("{0}")]
    Network(String),
    #[error("{0}")]
    Qr(String),
}

#[derive(Debug, Clone, Default)]
pub struct SubscriptionFetchOutput {
    pub nodes: Vec<ServerNode>,
    pub title: Option<String>,
    pub used_bytes: Option<i64>,
    pub total_bytes: Option<i64>,
    pub expire_ts: Option<i64>,
    pub update_interval_hours: Option<i32>,
}

#[derive(Debug, Clone, Default)]
pub struct RemontyashImportBundle {
    pub subscriptions: Vec<Subscription>,
    pub nodes: Vec<ServerNode>,
    pub rules: Vec<CustomRule>,
    pub favorite_ids: BTreeSet<String>,
    pub selected_node_id: String,
    pub routing_mode: Option<String>,
    pub connection_mode: Option<String>,
    pub dns_preset: Option<String>,
    pub fake_ip_enabled: Option<bool>,
    pub adblock_enabled: Option<bool>,
    pub kill_switch_enabled: Option<bool>,
    pub allow_lan_enabled: Option<bool>,
    pub auto_connect_on_start: Option<bool>,
    pub auto_start_windows: Option<bool>,
    pub auto_fastest_enabled: Option<bool>,
    pub custom_doh_url: Option<String>,
    pub tun_stack: Option<String>,
    pub fingerprint: Option<String>,
    pub fragment_enabled: Option<bool>,
    pub sing_mux_enabled: Option<bool>,
    pub fixed_mixed_port: Option<u16>,
}

pub fn stable_id(seed: &str) -> String {
    let mut h = Sha256::new();
    h.update(seed.as_bytes());
    let digest = h.finalize();
    hex::encode(&digest[..8])
}

pub fn now_short_time() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let tod = secs % 86_400;
    let h = tod / 3600;
    let m = (tod % 3600) / 60;
    format!("{h:02}:{m:02}")
}

pub fn format_expire(epoch_sec: Option<i64>) -> String {
    let Some(ts) = epoch_sec.filter(|&t| t > 0) else {
        return "бессрочно".into();
    };
    let days = ts.div_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("до {d:02}.{m:02}.{y:04}")
}

// Howard Hinnant's civil-from-days algorithm (zero extra date crate needed).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

pub fn parse_profile_update_interval_hours(raw: Option<&str>) -> Option<i32> {
    let parsed: i32 = raw?.trim().parse().ok()?;
    if parsed <= 0 {
        return None;
    }
    Some(parsed.clamp(MIN_UPDATE_INTERVAL_HOURS, MAX_UPDATE_INTERVAL_HOURS))
}

pub fn is_subscription_due_for_update(sub: &Subscription, now_epoch_ms: i64) -> bool {
    if sub.url.trim().is_empty() || sub.is_updating {
        return false;
    }
    let hours = sub
        .update_interval_hours
        .clamp(MIN_UPDATE_INTERVAL_HOURS, MAX_UPDATE_INTERVAL_HOURS) as i64;
    let interval_ms = hours * 3_600_000;
    sub.last_updated_epoch_ms <= 0 || (now_epoch_ms - sub.last_updated_epoch_ms) >= interval_ms
}

pub fn is_valid_server_host(raw: &str) -> bool {
    let s = raw.trim().trim_matches(|c| c == '[' || c == ']');
    if s.is_empty() || s.len() > 253 || s.contains("..") {
        return false;
    }
    if s.chars().any(|c| {
        c.is_whitespace()
            || (c as u32) < 0x20
            || c as u32 == 0x7F
            || matches!(c, '/' | '\\' | '?' | '#' | '@' | ',')
    }) {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
}

fn is_non_canonical_ipv4_literal(host: &str) -> bool {
    if host.contains(':') || !IPV4_NON_CANON_RE.is_match(host) {
        return false;
    }
    if !IPV4_CANON_RE.is_match(host) {
        return true;
    }
    host.parse::<Ipv4Addr>().is_err()
}

fn is_disallowed_ipv4_octets(o: [u8; 4]) -> bool {
    let [a, c, d, _] = o;
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return true;
    }
    if a == 100 && (64..=127).contains(&c) {
        return true;
    }
    if a == 169 && c == 254 {
        return true;
    }
    if a == 172 && (16..=31).contains(&c) {
        return true;
    }
    if a == 192 && (c == 168 || (c == 0 && (d == 0 || d == 2))) {
        return true;
    }
    if a == 198 && ((18..=19).contains(&c) || (c == 51 && d == 100)) {
        return true;
    }
    if a == 203 && c == 0 && d == 113 {
        return true;
    }
    false
}

pub fn is_disallowed_ssrf_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => is_disallowed_ipv4_octets(v4.octets()),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let b = v6.octets();
            if (b[0] & 0xFE) == 0xFC {
                return true; // ULA fc00::/7
            }
            if b[0] == 0xFE && (b[1] & 0xC0) == 0x80 {
                return true; // link-local fe80::/10
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_ipv4_octets(v4.octets());
            }
            // Deprecated IPv4-compatible IPv6 ::a.b.c.d (RFC 4291) e.g. ::127.0.0.1
            if b[0..12] == [0u8; 12] {
                return true;
            }
            // NAT64 64:ff9b::/96, 6to4 2002::/16, Teredo 2001:0000::/32, Doc 2001:0db8::/32
            if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B {
                return true;
            }
            if b[0] == 0x20 && b[1] == 0x02 {
                return true;
            }
            if b[0] == 0x20
                && b[1] == 0x01
                && ((b[2] == 0x00 && b[3] == 0x00) || (b[2] == 0x0D && b[3] == 0xB8))
            {
                return true;
            }
            false
        }
    }
}

pub fn validate_subscription_uri(
    raw: &str,
    allow_insecure_http: bool,
    skip_dns_lookup: bool,
) -> Result<Url, ParserError> {
    if raw.is_empty() || raw.len() > 4096 {
        return Err(ParserError::InvalidUrl("Недопустимая длина ссылки подписки".into()));
    }
    if raw
        .chars()
        .any(|c| (c as u32) < 0x20 || c as u32 == 0x7F || c == '\\')
    {
        return Err(ParserError::InvalidUrl("Ссылка подписки содержит недопустимые символы".into()));
    }
    let uri = Url::parse(raw)
        .map_err(|_| ParserError::InvalidUrl("Некорректный формат ссылки подписки".into()))?;
    let is_https = uri.scheme().eq_ignore_ascii_case("https");
    let is_http = uri.scheme().eq_ignore_ascii_case("http");
    if !is_https && !(allow_insecure_http && is_http) {
        let msg = if is_http {
            "HTTP-подписки отключены — используйте https:// или включите разрешение в настройках"
        } else {
            "Поддерживаются только https:// ссылки"
        };
        return Err(ParserError::InvalidUrl(msg.into()));
    }
    if !uri.username().is_empty() || uri.password().is_some() {
        return Err(ParserError::InvalidUrl(
            "Ссылки подписки с userinfo не поддерживаются".into(),
        ));
    }
    let host = uri
        .host_str()
        .map(|h| h.trim().trim_matches(|c| c == '[' || c == ']'))
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ParserError::InvalidUrl("Недопустимый хост подписки".into()))?;
    if !is_valid_server_host(host) || is_non_canonical_ipv4_literal(host) {
        return Err(ParserError::InvalidUrl("Недопустимый хост подписки".into()));
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".lan")
    {
        return Err(ParserError::InvalidUrl("Локальные адреса подписок запрещены".into()));
    }
    let is_ip_literal = host.contains(':') || IPV4_CANON_RE.is_match(host);
    if is_ip_literal {
        let ip: IpAddr = host
            .parse()
            .map_err(|_| ParserError::InvalidUrl("Недопустимый IP-адрес подписки".into()))?;
        if is_disallowed_ssrf_ip(ip) {
            return Err(ParserError::InvalidUrl(
                "Адрес подписки указывает на локальную или служебную сеть".into(),
            ));
        }
    } else if !skip_dns_lookup {
        let port = uri.port_or_known_default().unwrap_or(443);
        let addrs: Vec<_> = (host, port)
            .to_socket_addrs()
            .map_err(|_| ParserError::InvalidUrl("Не удалось разрешить адрес подписки".into()))?
            .collect();
        if addrs.is_empty() {
            return Err(ParserError::InvalidUrl(
                "Не удалось разрешить адрес подписки".into(),
            ));
        }
        if addrs.iter().any(|sa| is_disallowed_ssrf_ip(sa.ip())) {
            return Err(ParserError::InvalidUrl(
                "Адрес подписки указывает на локальную или служебную сеть".into(),
            ));
        }
    }
    Ok(uri)
}

pub fn validate_custom_doh_url(raw: &str, skip_dns_lookup: bool) -> Result<Url, ParserError> {
    let trimmed = raw.trim();
    if !trimmed.to_ascii_lowercase().starts_with("https://") {
        return Err(ParserError::InvalidUrl(
            "Пользовательский DoH должен использовать https://".into(),
        ));
    }
    validate_subscription_uri(trimmed, false, skip_dns_lookup)
}

pub fn is_valid_broker_url(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 2048 {
        return false;
    }
    if raw
        .chars()
        .any(|c| (c as u32) < 0x20 || c as u32 == 0x7F || c == '\\')
    {
        return false;
    }
    let Ok(uri) = Url::parse(raw) else {
        return false;
    };
    if !uri.username().is_empty() || uri.password().is_some() {
        return false;
    }
    if !uri.scheme().eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(host) = uri
        .host_str()
        .map(|h| h.trim().trim_matches(|c| c == '[' || c == ']'))
    else {
        return false;
    };
    if !is_valid_server_host(host) || is_non_canonical_ipv4_literal(host) {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".lan")
    {
        return false;
    }
    if host.contains(':') || IPV4_CANON_RE.is_match(host) {
        let Ok(ip) = host.parse::<IpAddr>() else {
            return false;
        };
        if is_disallowed_ssrf_ip(ip) {
            return false;
        }
    }
    true
}

pub fn validate_resolved_host_not_ssrf(host: &str) -> Result<(), ParserError> {
    let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    if clean.is_empty() || !is_valid_server_host(clean) || is_non_canonical_ipv4_literal(clean) {
        return Err(ParserError::InvalidUrl("Недопустимый хост TURN-брокера".into()));
    }
    let addrs: Vec<_> = (clean, 443u16)
        .to_socket_addrs()
        .map_err(|_| ParserError::InvalidUrl("Не удалось разрешить адрес TURN-брокера".into()))?
        .collect();
    if addrs.is_empty() {
        return Err(ParserError::InvalidUrl(
            "Не удалось разрешить адрес TURN-брокера".into(),
        ));
    }
    if addrs.iter().any(|sa| is_disallowed_ssrf_ip(sa.ip())) {
        return Err(ParserError::InvalidUrl(
            "Адрес TURN-брокера указывает на локальную или служебную сеть".into(),
        ));
    }
    Ok(())
}

// =========================================================================
// Country / city naming helpers
// =========================================================================

pub fn detect_country_code(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    for pair in chars.windows(2) {
        let a = pair[0] as u32;
        let b = pair[1] as u32;
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let c1 = (b'A' + (a - 0x1F1E6) as u8) as char;
            let c2 = (b'A' + (b - 0x1F1E6) as u8) as char;
            return format!("{c1}{c2}");
        }
    }
    let lower = name.to_lowercase();
    const CITY_HINTS: &[(&str, &str)] = &[
        ("amsterdam", "NL"), ("frankfurt", "DE"), ("berlin", "DE"), ("munich", "DE"),
        ("helsinki", "FI"), ("london", "GB"), ("warsaw", "PL"), ("stockholm", "SE"),
        ("zurich", "CH"), ("paris", "FR"), ("tokyo", "JP"), ("singapore", "SG"),
        ("istanbul", "TR"), ("almaty", "KZ"), ("astana", "KZ"), ("moscow", "RU"),
        ("spb", "RU"), ("vienna", "AT"), ("prague", "CZ"), ("tallinn", "EE"),
        ("riga", "LV"), ("vilnius", "LT"), ("oslo", "NO"), ("milan", "IT"),
        ("madrid", "ES"), ("new york", "US"), ("dallas", "US"), ("miami", "US"),
        ("амстердам", "NL"), ("франкфурт", "DE"), ("хельсинки", "FI"), ("лондон", "GB"),
        ("варшава", "PL"), ("стокгольм", "SE"), ("цюрих", "CH"), ("алматы", "KZ"),
        ("стамбул", "TR"), ("москва", "RU"), ("токио", "JP"), ("сингапур", "SG"),
    ];
    for &(hint, cc) in CITY_HINTS {
        if lower.contains(hint) {
            return cc.to_owned();
        }
    }
    let upper = name.to_uppercase();
    match COUNTRY_TOKEN_RE.find(&upper).map(|m| m.as_str()) {
        Some("UK") => "GB".into(),
        Some(cc) => cc.to_owned(),
        None => "XX".into(),
    }
}

pub fn country_label(cc: &str) -> &'static str {
    match cc.to_ascii_uppercase().as_str() {
        "NL" => "Нидерланды", "DE" => "Германия", "FI" => "Финляндия",
        "GB" | "UK" => "Великобритания", "PL" => "Польша", "SE" => "Швеция",
        "CH" => "Швейцария", "FR" => "Франция", "US" => "США", "JP" => "Япония",
        "SG" => "Сингапур", "TR" => "Турция", "KZ" => "Казахстан", "RU" => "Россия",
        "AT" => "Австрия", "CZ" => "Чехия", "EE" => "Эстония", "LV" => "Латвия",
        "LT" => "Литва", "NO" => "Норвегия", "IT" => "Италия", "ES" => "Испания",
        "CA" => "Канада", "HK" => "Гонконг", "KR" => "Корея", "UA" => "Украина",
        "MD" => "Молдова", _ => "Сервер",
    }
}

pub fn clean_node_name(raw: &str, cc: &str) -> String {
    let stripped: String = raw
        .chars()
        .filter(|&c| !(0x1F1E6..=0x1F1FF).contains(&(c as u32)))
        .collect();
    let trimmed = CLEAN_PREFIX_RE.replace(stripped.trim(), "").trim().to_owned();
    if trimmed.is_empty() {
        country_label(cc).to_owned()
    } else {
        trimmed
    }
}

fn node_code(cc: &str, city: &str) -> String {
    if cc != "XX" {
        cc.to_owned()
    } else {
        city.chars().take(3).collect::<String>().to_uppercase()
    }
}

// =========================================================================
// Async SSRF-guarded HTTP subscription fetch (reqwest + rustls)
// =========================================================================

fn build_sub_client(proxy_port: Option<u16>) -> Result<reqwest::Client, ParserError> {
    let mut b = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(12))
        .timeout(Duration::from_secs(18))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(port) = proxy_port.filter(|&p| p > 0) {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
            .map_err(|e| ParserError::Network(redact_sensitive(&e.to_string())))?;
        b = b.proxy(proxy);
    }
    b.build()
        .map_err(|e| ParserError::Network(redact_sensitive(&e.to_string())))
}

async fn fetch_subscription_single_ua(
    client: &reqwest::Client,
    url: &str,
    sub_id: &str,
    user_agent: &str,
    allow_insecure_http: bool,
    use_proxy: bool,
) -> Result<SubscriptionFetchOutput, ParserError> {
    let mut current_uri = validate_subscription_uri(url.trim(), allow_insecure_http, use_proxy)?;
    let mut redirects = 0usize;
    let mut resp = loop {
        let r = client
            .get(current_uri.as_str())
            .header("User-Agent", user_agent)
            .header("Accept", "*/*")
            .send()
            .await
            .map_err(|e| ParserError::Network(redact_sensitive(&e.to_string())))?;
        let code = r.status().as_u16();
        if matches!(code, 301 | 302 | 303 | 307 | 308) {
            redirects += 1;
            if redirects > MAX_REDIRECTS {
                return Err(ParserError::Network("Слишком много перенаправлений подписки".into()));
            }
            let loc = r
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ParserError::Network("Сервер подписки вернул пустой Location".into()))?;
            let next = current_uri
                .join(&loc)
                .map_err(|_| ParserError::InvalidUrl("Некорректный Location в редиректе".into()))?;
            current_uri = validate_subscription_uri(next.as_str(), allow_insecure_http, use_proxy)?;
            continue;
        }
        break r;
    };

    if !resp.status().is_success() {
        return Err(ParserError::Network(format!(
            "Сервер подписки вернул HTTP {}",
            resp.status().as_u16()
        )));
    }
    if resp.content_length().unwrap_or(0) > MAX_SUBSCRIPTION_BYTES as u64 {
        return Err(ParserError::Network("Ответ подписки слишком большой".into()));
    }
    let user_info = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let profile_title = resp
        .headers()
        .get("profile-title")
        .and_then(|v| v.to_str().ok())
        .and_then(decode_profile_title);
    let update_interval = parse_profile_update_interval_hours(
        resp.headers()
            .get("profile-update-interval")
            .and_then(|v| v.to_str().ok()),
    );

    let mut body_bytes = Vec::with_capacity(65_536);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ParserError::Network(redact_sensitive(&e.to_string())))?
    {
        if body_bytes.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
            return Err(ParserError::Network("Ответ подписки превышает лимит 8 МБ".into()));
        }
        body_bytes.extend_from_slice(&chunk);
    }
    let body_text = String::from_utf8_lossy(&body_bytes);
    let (used, total, expire) = parse_user_info_header(user_info.as_deref());
    let nodes = parse_payload(&body_text, sub_id);

    Ok(SubscriptionFetchOutput {
        nodes,
        title: profile_title,
        used_bytes: used,
        total_bytes: total,
        expire_ts: expire,
        update_interval_hours: update_interval,
    })
}

pub async fn fetch_subscription(
    url: &str,
    sub_id: &str,
    allow_insecure_http: bool,
    proxy_port: Option<u16>,
) -> Result<SubscriptionFetchOutput, ParserError> {
    let use_proxy = proxy_port.is_some_and(|p| p > 0);
    let client = build_sub_client(proxy_port)?;
    let primary_ua = format!("ASTAT/{APP_VERSION}/Windows (citrus/1.0.0-beta.5; webrtc)");
    let mut best = fetch_subscription_single_ua(
        &client,
        url,
        sub_id,
        &primary_ua,
        allow_insecure_http,
        use_proxy,
    )
    .await?;
    if best.nodes.len() >= MULTI_UA_MIN_NODES {
        return Ok(best);
    }
    for ua in FALLBACK_USER_AGENTS {
        if let Ok(cand) = fetch_subscription_single_ua(
            &client,
            url,
            sub_id,
            ua,
            allow_insecure_http,
            use_proxy,
        )
        .await
            && cand.nodes.len() > best.nodes.len()
        {
            best = SubscriptionFetchOutput {
                nodes: cand.nodes,
                title: cand.title.or(best.title),
                used_bytes: cand.used_bytes.or(best.used_bytes),
                total_bytes: cand.total_bytes.or(best.total_bytes),
                expire_ts: cand.expire_ts.or(best.expire_ts),
                update_interval_hours: cand.update_interval_hours.or(best.update_interval_hours),
            };
        }
        if best.nodes.len() >= MULTI_UA_MIN_NODES {
            break;
        }
    }
    Ok(best)
}

fn decode_profile_title(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("base64:")) {
        try_decode_base64_plain(&trimmed[7..])
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    } else {
        Some(trimmed.to_owned())
    }
}

fn parse_user_info_header(header: Option<&str>) -> (Option<i64>, Option<i64>, Option<i64>) {
    let Some(h) = header.filter(|s| !s.trim().is_empty()) else {
        return (None, None, None);
    };
    let mut kv = BTreeMap::new();
    for part in h.split(';') {
        if let Some((k, v)) = part.split_once('=')
            && !k.trim().is_empty()
            && let Ok(num) = v.trim().parse::<i64>()
        {
            kv.insert(k.trim().to_ascii_lowercase(), num);
        }
    }
    let used = if kv.contains_key("upload") || kv.contains_key("download") {
        Some(
            kv.get("upload")
                .copied()
                .unwrap_or(0)
                .saturating_add(kv.get("download").copied().unwrap_or(0)),
        )
    } else {
        None
    };
    (used, kv.get("total").copied(), kv.get("expire").copied())
}

// =========================================================================
// Payload & URI parsers
// =========================================================================

pub fn parse_payload(raw: &str, sub_id: &str) -> Vec<ServerNode> {
    if raw.len() > MAX_SUBSCRIPTION_BYTES {
        return Vec::new();
    }
    let body = raw.trim().trim_start_matches('\u{FEFF}');
    if body.is_empty() {
        return Vec::new();
    }

    if body.starts_with('{') {
        let from_json = parse_clash_json_proxies(body, sub_id);
        if !from_json.is_empty() {
            return from_json.into_iter().take(MAX_NODES).collect();
        }
    }

    let lower = body.to_lowercase();
    if lower.contains("[interface]") && lower.contains("[peer]") {
        if let Some(node) = parse_amnezia_wg_ini(body, sub_id, None, None) {
            return vec![node];
        }
    }

    let direct_uris = parse_uri_lines(body, sub_id);
    if !direct_uris.is_empty() {
        return direct_uris.into_iter().take(MAX_NODES).collect();
    }

    if lower.contains("proxies:") {
        let from_yaml = parse_clash_yaml_proxies(body, sub_id);
        if !from_yaml.is_empty() {
            return from_yaml.into_iter().take(MAX_NODES).collect();
        }
    }

    if let Some(decoded) = try_decode_base64(body) {
        let uri_nodes = parse_uri_lines(&decoded, sub_id);
        if !uri_nodes.is_empty() {
            return uri_nodes.into_iter().take(MAX_NODES).collect();
        }
        if decoded.to_lowercase().contains("proxies:") {
            let yaml_nodes = parse_clash_yaml_proxies(&decoded, sub_id);
            if !yaml_nodes.is_empty() {
                return yaml_nodes.into_iter().take(MAX_NODES).collect();
            }
        }
    }
    Vec::new()
}

fn parse_uri_lines(text: &str, sub_id: &str) -> Vec<ServerNode> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.len() > MAX_URI_LINE_LEN || t.starts_with('#') {
            continue;
        }
        if let Some(node) = parse_single_uri(t, sub_id)
            && seen.insert(node.id.clone())
        {
            out.push(node);
            if out.len() >= MAX_NODES {
                break;
            }
        }
    }
    out
}

pub fn parse_single_uri(raw: &str, sub_id: &str) -> Option<ServerNode> {
    let line = raw.trim();
    if line.len() > MAX_URI_LINE_LEN {
        return None;
    }
    let lower = line.to_ascii_lowercase();
    if lower.starts_with("vless://") {
        parse_vless(line, sub_id)
    } else if lower.starts_with("hysteria2://")
        || lower.starts_with("hy2://")
        || lower.starts_with("aetheria://")
    {
        parse_hysteria2(line, sub_id)
    } else if lower.starts_with("trojan://") {
        parse_trojan(line, sub_id)
    } else if lower.starts_with("ss://") {
        parse_shadowsocks(line, sub_id)
    } else if lower.starts_with("tuic://") {
        parse_tuic(line, sub_id)
    } else if lower.starts_with("wireguard://") || lower.starts_with("wg://") {
        parse_wireguard(line, sub_id)
    } else if lower.starts_with("awg://") {
        parse_amnezia_wg_uri(line, sub_id)
    } else if lower.starts_with("anytls://") {
        parse_anytls(line, sub_id)
    } else if lower.starts_with("socks5://") || lower.starts_with("socks://") {
        parse_socks5(line, sub_id)
    } else if lower.starts_with("http://") || lower.starts_with("https://") {
        parse_http_proxy_uri(line, sub_id)
    } else if lower.starts_with("vkturn://") || lower.starts_with("turn://") {
        parse_vkturn(line, sub_id)
    } else {
        None
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h1), Some(h2)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((h1 << 4) | h2);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_query(query: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(q) = query.filter(|s| !s.is_empty()) else {
        return map;
    };
    for pair in q.split('&').take(MAX_QUERY_PARAMS) {
        if let Some((k, v)) = pair.split_once('=')
            && !k.is_empty()
        {
            map.insert(percent_decode(k).to_ascii_lowercase(), percent_decode(v));
        }
    }
    map
}

fn parse_url_safe(raw: &str) -> Option<Url> {
    if raw
        .chars()
        .any(|c| matches!(c, '\t' | '\r' | '\n' | '\\' | '\0') || (c as u32) < 0x20 || c as u32 == 0x7F)
    {
        return None;
    }
    Url::parse(&raw.replace(' ', "%20")).ok()
}

fn url_userinfo(uri: &Url) -> String {
    let user = percent_decode(uri.username());
    match uri.password() {
        Some(pw) => format!("{user}:{}", percent_decode(pw)),
        None => user,
    }
}

fn non_empty<'a>(opt: Option<&'a String>) -> Option<String> {
    opt.map(|s| s.as_str()).filter(|s| !s.is_empty()).map(str::to_owned)
}

fn parse_vless(line: &str, sub_id: &str) -> Option<ServerNode> {
    let uri = parse_url_safe(line)?;
    let host = uri.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
    let port = uri.port().unwrap_or(443);
    let uuid = percent_decode(uri.username());
    if !is_valid_server_host(&host) || port == 0 || uuid.is_empty() {
        return None;
    }
    let q = parse_query(uri.query());
    let raw_name = uri
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let cc = detect_country_code(&raw_name);
    let city = clean_node_name(&raw_name, &cc);
    let sec = q.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let is_reality = sec == "reality" || non_empty(q.get("pbk")).is_some();
    let tls = is_reality || sec == "tls";
    let net = non_empty(q.get("type"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".into());
    let sni = non_empty(q.get("sni")).or_else(|| non_empty(q.get("servername")));
    let fp = non_empty(q.get("fp"));
    let alpn: Vec<String> = q
        .get("alpn")
        .map(|a| {
            a.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let flow = non_empty(q.get("flow"));
    let insecure = q.get("allowinsecure").is_some_and(|v| v == "1")
        || q.get("insecure").is_some_and(|v| v == "1");
    let proto_label = if is_reality && net == "xhttp" {
        "VLESS REALITY XHTTP"
    } else if is_reality {
        "VLESS REALITY"
    } else {
        "VLESS TLS"
    };
    let transport = match net.as_str() {
        "ws" => "WebSocket".to_owned(),
        "grpc" => "gRPC".to_owned(),
        "xhttp" | "splithttp" => "XHTTP · TLS".to_owned(),
        _ => {
            if flow.as_deref().is_some_and(|f| f.contains("vision")) {
                "TCP · Vision".to_owned()
            } else {
                net.to_ascii_uppercase()
            }
        }
    };
    let security = if is_reality {
        format!(
            "REALITY{}",
            fp.as_deref().map(|f| format!(" · {f}")).unwrap_or_default()
        )
    } else if tls {
        "TLS 1.3".into()
    } else {
        "Plain".into()
    };

    Some(ServerNode {
        id: stable_id(&format!("vless|{host}|{port}|{uuid}|{city}")),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: proto_label.into(),
        transport,
        security,
        sni: sni.unwrap_or_else(|| "—".into()),
        endpoint: format!("{host}:{port}"),
        server: host,
        port,
        protocol_kind: "vless".into(),
        credential: uuid,
        flow,
        tls,
        alpn,
        fingerprint: fp,
        skip_cert_verify: insecure,
        insecure,
        reality_public_key: non_empty(q.get("pbk")),
        reality_short_id: q.get("sid").cloned().unwrap_or_default(),
        network: net,
        transport_path: non_empty(q.get("path")),
        transport_host: non_empty(q.get("host")),
        transport_mode: non_empty(q.get("mode")),
        service_name: non_empty(q.get("servicename")),
        subscription_id: sub_id.into(),
        raw_uri: Some(line.into()),
        ..Default::default()
    })
}

fn parse_hysteria2(line: &str, sub_id: &str) -> Option<ServerNode> {
    let lower = line.to_ascii_lowercase();
    let is_aetheria = lower.starts_with("aetheria://");
    let normalized = if lower.starts_with("hy2://") {
        format!("hysteria2://{}", &line[6..])
    } else if is_aetheria {
        format!("hysteria2://{}", &line[11..])
    } else {
        line.to_owned()
    };
    let uri = parse_url_safe(&normalized)?;
    let host = uri.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
    let port = uri.port().unwrap_or(if is_aetheria { 3478 } else { 443 });
    let password = url_userinfo(&uri);
    if !is_valid_server_host(&host) || port == 0 || password.is_empty() {
        return None;
    }
    let q = parse_query(uri.query());
    let raw_name = uri
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let cc = detect_country_code(&raw_name);
    let city = clean_node_name(&raw_name, &cc);
    let obfs = non_empty(q.get("obfs")).or_else(|| is_aetheria.then(|| "webrtc".into()));
    let obfs_pw = q.get("obfs-password").cloned().unwrap_or_default();
    let obfs_strict = q
        .get("obfs-strict")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .or_else(|| is_aetheria.then_some(true));
    let backup_ports = non_empty(q.get("backup-ports"));
    let is_webrtc = obfs.as_deref().is_some_and(|o| o.eq_ignore_ascii_case("webrtc"));
    let is_gecko = obfs.as_deref().is_some_and(|o| o.eq_ignore_ascii_case("gecko"));
    let cc_algo = non_empty(q.get("congestion-controller"))
        .or_else(|| is_webrtc.then(|| "smart-brutal".into()));
    let sni = non_empty(q.get("sni")).unwrap_or_else(|| host.clone());
    let insecure = q.get("insecure").is_some_and(|v| v == "1");
    let alpn: Vec<String> = q
        .get("alpn")
        .map(|a| {
            a.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    Some(ServerNode {
        id: stable_id(&format!(
            "hy2|{host}|{port}|{password}|{city}|{}",
            obfs.as_deref().unwrap_or("")
        )),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: if is_webrtc {
            "Hy2 · WebRTC".into()
        } else if is_gecko {
            "Hysteria 2 + Gecko".into()
        } else {
            "Hysteria 2".into()
        },
        transport: "QUIC · UDP".into(),
        security: if is_webrtc {
            "WebRTC (STUN/DTLS/SRTP)".into()
        } else {
            obfs.as_deref()
                .map(|o| format!("Obfs: {o}"))
                .unwrap_or_else(|| "TLS 1.3".into())
        },
        sni,
        endpoint: format!("{host}:{port}"),
        server: host,
        port,
        protocol_kind: "hysteria2".into(),
        credential: password,
        tls: true,
        alpn,
        skip_cert_verify: insecure,
        insecure,
        pin_sha256: non_empty(q.get("pinsha256")),
        mport: non_empty(q.get("mport")),
        obfs_kind: obfs,
        obfs_password: obfs_pw,
        obfs_strict,
        backup_ports,
        congestion_controller: cc_algo,
        obfs_min_packet_size: q.get("obfs-min-packet-size").and_then(|v| v.parse().ok()),
        obfs_max_packet_size: q.get("obfs-max-packet-size").and_then(|v| v.parse().ok()),
        up_mbps: q.get("upmbps").and_then(|v| v.parse().ok()),
        down_mbps: q.get("downmbps").and_then(|v| v.parse().ok()),
        network: "udp".into(),
        subscription_id: sub_id.into(),
        raw_uri: Some(line.into()),
        ..Default::default()
    })
}

fn parse_trojan(line: &str, sub_id: &str) -> Option<ServerNode> {
    let uri = parse_url_safe(line)?;
    let host = uri.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
    let port = uri.port().unwrap_or(443);
    let password = url_userinfo(&uri);
    if !is_valid_server_host(&host) || port == 0 || password.is_empty() {
        return None;
    }
    let q = parse_query(uri.query());
    let raw_name = uri
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let cc = detect_country_code(&raw_name);
    let city = clean_node_name(&raw_name, &cc);
    let net = non_empty(q.get("type"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".into());
    let insecure = q.get("allowinsecure").is_some_and(|v| v == "1")
        || q.get("insecure").is_some_and(|v| v == "1");
    Some(ServerNode {
        id: stable_id(&format!("trojan|{host}|{port}|{password}|{city}")),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: "Trojan TLS".into(),
        transport: net.to_ascii_uppercase(),
        security: "TLS 1.3".into(),
        sni: non_empty(q.get("sni")).unwrap_or_else(|| host.clone()),
        endpoint: format!("{host}:{port}"),
        server: host,
        port,
        protocol_kind: "trojan".into(),
        credential: password,
        tls: true,
        fingerprint: non_empty(q.get("fp")),
        skip_cert_verify: insecure,
        insecure,
        network: net,
        transport_path: non_empty(q.get("path")),
        transport_host: non_empty(q.get("host")),
        service_name: non_empty(q.get("servicename")),
        subscription_id: sub_id.into(),
        raw_uri: Some(line.into()),
        ..Default::default()
    })
}

fn parse_shadowsocks(line: &str, sub_id: &str) -> Option<ServerNode> {
    let body = &line[5..];
    let (main_part, raw_name) = match body.split_once('#') {
        Some((m, f)) => (m, percent_decode(f)),
        None => (body, String::new()),
    };
    let (method_pw, host_port) = if let Some((left, right)) = main_part.rsplit_once('@') {
        let dec = try_decode_base64_plain(left).unwrap_or_else(|| percent_decode(left));
        let hp = right.split('?').next().unwrap_or(right).to_owned();
        (dec, hp)
    } else {
        let left = main_part.split('?').next().unwrap_or(main_part);
        let decoded = try_decode_base64_plain(left)?;
        let (mp, hp) = decoded.rsplit_once('@')?;
        (mp.to_owned(), hp.to_owned())
    };
    let (cipher, password) = method_pw.split_once(':')?;
    let (host_raw, port_str) = host_port.rsplit_once(':')?;
    let host = host_raw.trim_matches(|c| c == '[' || c == ']').to_owned();
    let port: u16 = port_str.parse().ok()?;
    if !is_valid_server_host(&host) || port == 0 {
        return None;
    }
    let name = if raw_name.is_empty() {
        format!("{host}:{port}")
    } else {
        raw_name
    };
    let cc = detect_country_code(&name);
    let city = clean_node_name(&name, &cc);
    Some(ServerNode {
        id: stable_id(&format!("ss|{host}|{port}|{cipher}|{city}")),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: "Shadowsocks".into(),
        transport: cipher.into(),
        security: "AEAD".into(),
        sni: "—".into(),
        endpoint: format!("{host}:{port}"),
        server: host,
        port,
        protocol_kind: "ss".into(),
        credential: password.into(),
        cipher: Some(cipher.into()),
        tls: false,
        subscription_id: sub_id.into(),
        raw_uri: Some(line.into()),
        ..Default::default()
    })
}

fn parse_tuic(line: &str, sub_id: &str) -> Option<ServerNode> {
    let uri = parse_url_safe(line)?;
    let host = uri.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
    let port = uri.port().unwrap_or(443);
    let userinfo = url_userinfo(&uri);
    let (uuid, pw) = match userinfo.split_once(':') {
        Some((u, p)) => (u.to_owned(), p.to_owned()),
        None => (userinfo, String::new()),
    };
    if !is_valid_server_host(&host) || port == 0 || uuid.is_empty() {
        return None;
    }
    let q = parse_query(uri.query());
    let raw_name = uri
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let cc = detect_country_code(&raw_name);
    let city = clean_node_name(&raw_name, &cc);
    let insecure = q.get("allow_insecure").is_some_and(|v| v == "1")
        || q.get("insecure").is_some_and(|v| v == "1");
    let alpn: Vec<String> = q
        .get("alpn")
        .map(|a| {
            a.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Some(ServerNode {
        id: stable_id(&format!("tuic|{host}|{port}|{uuid}|{city}")),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: "TUIC v5".into(),
        transport: "QUIC · BBR".into(),
        security: "TLS 1.3".into(),
        sni: non_empty(q.get("sni")).unwrap_or_else(|| host.clone()),
        endpoint: format!("{host}:{port}"),
        server: host,
        port,
        protocol_kind: "tuic".into(),
        credential: uuid,
        cipher: if pw.is_empty() { None } else { Some(pw) },
        tls: true,
        alpn,
        skip_cert_verify: insecure,
        insecure,
        network: "udp".into(),
        subscription_id: sub_id.into(),
        raw_uri: Some(line.into()),
        ..Default::default()
    })
}

fn parse_wireguard(line: &str, sub_id: &str) -> Option<ServerNode> {
    let normalized = if line.len() >= 5 && line[..5].eq_ignore_ascii_case("wg://") {
        format!("wireguard://{}", &line[5..])
    } else {
        line.to_owned()
    };
    let uri = parse_url_safe(&normalized)?;
    let host = uri.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
    let port = uri.port().unwrap_or(51820);
    let priv_key = url_userinfo(&uri);
    if !is_valid_server_host(&host) || port == 0 || priv_key.is_empty() {
        return None;
    }
    let q = parse_query(uri.query());
    let raw_name = uri
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let cc = detect_country_code(&raw_name);
    let city = clean_node_name(&raw_name, &cc);
    Some(ServerNode {
        id: stable_id(&format!("wg|{host}|{port}|{city}")),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: "WireGuard".into(),
        transport: "UDP · Noise".into(),
        security: "Noise IKpsk2".into(),
        sni: "—".into(),
        endpoint: format!("{host}:{port}"),
        server: host,
        port,
        protocol_kind: "wireguard".into(),
        credential: priv_key,
        tls: false,
        reality_public_key: non_empty(q.get("publickey")),
        network: "udp".into(),
        subscription_id: sub_id.into(),
        raw_uri: Some(line.into()),
        ..Default::default()
    })
}

fn parse_anytls(line: &str, sub_id: &str) -> Option<ServerNode> {
    let uri = parse_url_safe(line)?;
    let host = uri.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
    let port = uri.port().unwrap_or(443);
    let password = url_userinfo(&uri);
    if !is_valid_server_host(&host) || port == 0 || password.is_empty() {
        return None;
    }
    let q = parse_query(uri.query());
    let raw_name = uri
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let cc = detect_country_code(&raw_name);
    let city = clean_node_name(&raw_name, &cc);
    let fp = non_empty(q.get("fp"));
    let alpn: Vec<String> = q
        .get("alpn")
        .map(|a| {
            a.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let insecure = q.get("allowinsecure").is_some_and(|v| v == "1")
        || q.get("insecure").is_some_and(|v| v == "1");
    Some(ServerNode {
        id: stable_id(&format!("anytls|{host}|{port}|{password}|{city}")),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: "AnyTLS".into(),
        transport: "TLS".into(),
        security: format!(
            "TLS 1.3{}",
            fp.as_deref().map(|f| format!(" · {f}")).unwrap_or_default()
        ),
        sni: non_empty(q.get("sni")).unwrap_or_else(|| host.clone()),
        endpoint: format!("{host}:{port}"),
        server: host,
        port,
        protocol_kind: "anytls".into(),
        credential: password,
        tls: true,
        alpn,
        fingerprint: fp,
        skip_cert_verify: insecure,
        insecure,
        subscription_id: sub_id.into(),
        raw_uri: Some(line.into()),
        ..Default::default()
    })
}

fn parse_socks5(line: &str, sub_id: &str) -> Option<ServerNode> {
    let normalized = if line.len() >= 8 && line[..8].eq_ignore_ascii_case("socks://") {
        format!("socks5://{}", &line[8..])
    } else {
        line.to_owned()
    };
    let uri = parse_url_safe(&normalized)?;
    let host = uri.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
    let port = uri.port().unwrap_or(1080);
    if !is_valid_server_host(&host) || port == 0 {
        return None;
    }
    let raw_cred = url_userinfo(&uri);
    let dec = if !raw_cred.is_empty() && !raw_cred.contains(':') {
        try_decode_base64_plain(&raw_cred).unwrap_or(raw_cred)
    } else {
        raw_cred
    };
    let (user, pass) = match dec.split_once(':') {
        Some((u, p)) => (if u.is_empty() { None } else { Some(u.to_owned()) }, p.to_owned()),
        None => (None, dec),
    };
    let q = parse_query(uri.query());
    let raw_name = uri
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let cc = detect_country_code(&raw_name);
    let city = clean_node_name(&raw_name, &cc);
    let tls = q.get("tls").is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let insecure = q.get("insecure").is_some_and(|v| v == "1")
        || q.get("allowinsecure").is_some_and(|v| v == "1");
    Some(ServerNode {
        id: stable_id(&format!(
            "socks5|{host}|{port}|{}|{city}",
            user.as_deref().unwrap_or("")
        )),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: "SOCKS5".into(),
        transport: if tls { "TCP · TLS" } else { "TCP · UDP" }.into(),
        security: if tls {
            "TLS 1.3"
        } else if user.is_some() || !pass.is_empty() {
            "Auth"
        } else {
            "Plain"
        }
        .into(),
        sni: non_empty(q.get("sni")).unwrap_or_else(|| "—".into()),
        endpoint: format!("{host}:{port}"),
        server: host,
        port,
        protocol_kind: "socks5".into(),
        credential: pass,
        flow: user,
        tls,
        skip_cert_verify: insecure,
        insecure,
        subscription_id: sub_id.into(),
        raw_uri: Some(line.into()),
        ..Default::default()
    })
}

fn parse_http_proxy_uri(line: &str, sub_id: &str) -> Option<ServerNode> {
    let uri = parse_url_safe(line)?;
    let raw_cred = url_userinfo(&uri);
    if raw_cred.is_empty() {
        return None;
    }
    let host = uri.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
    let is_tls = uri.scheme().eq_ignore_ascii_case("https");
    let port = uri.port().unwrap_or(if is_tls { 443 } else { 8080 });
    if !is_valid_server_host(&host) || port == 0 {
        return None;
    }
    let (user, pass) = match raw_cred.split_once(':') {
        Some((u, p)) => (if u.is_empty() { None } else { Some(u.to_owned()) }, p.to_owned()),
        None => (Some(raw_cred), String::new()),
    };
    let q = parse_query(uri.query());
    let raw_name = uri
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let cc = detect_country_code(&raw_name);
    let city = clean_node_name(&raw_name, &cc);
    let insecure = q.get("insecure").is_some_and(|v| v == "1")
        || q.get("allowinsecure").is_some_and(|v| v == "1");
    Some(ServerNode {
        id: stable_id(&format!(
            "http|{is_tls}|{host}|{port}|{}|{city}",
            user.as_deref().unwrap_or("")
        )),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: if is_tls { "HTTPS Proxy" } else { "HTTP Proxy" }.into(),
        transport: if is_tls { "TLS" } else { "TCP" }.into(),
        security: if is_tls { "TLS 1.3" } else { "Auth" }.into(),
        sni: non_empty(q.get("sni"))
            .unwrap_or_else(|| if is_tls { host.clone() } else { "—".into() }),
        endpoint: format!("{host}:{port}"),
        server: host,
        port,
        protocol_kind: "http".into(),
        credential: pass,
        flow: user,
        tls: is_tls,
        skip_cert_verify: insecure,
        insecure,
        subscription_id: sub_id.into(),
        raw_uri: Some(line.into()),
        ..Default::default()
    })
}

fn build_awg_opts(map: &BTreeMap<String, String>) -> Map<String, Value> {
    let mut out = Map::new();
    for k in ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4"] {
        if let Some(v) = map.get(k).and_then(|s| s.trim().parse::<i64>().ok()) {
            out.insert(k.into(), json!(v));
        }
    }
    for k in ["h1", "h2", "h3", "h4"] {
        if let Some(v) = map.get(k).map(|s| s.trim())
            && AWG_RANGE_RE.is_match(v)
        {
            out.insert(k.into(), Value::String(v.to_owned()));
        }
    }
    out
}

fn parse_amnezia_wg_uri(line: &str, sub_id: &str) -> Option<ServerNode> {
    let body = line[6..].trim();
    let (body_no_frag, frag) = match body.split_once('#') {
        Some((b, f)) => (b, percent_decode(f)),
        None => (body, String::new()),
    };
    if !body_no_frag.contains('@') {
        let decoded = try_decode_base64_plain(body_no_frag)?;
        let dl = decoded.to_lowercase();
        if dl.contains("[interface]") && dl.contains("[peer]") {
            return parse_amnezia_wg_ini(
                &decoded,
                sub_id,
                if frag.is_empty() { None } else { Some(&frag) },
                Some(line),
            );
        }
        return None;
    }
    let normalized = format!("wireguard://{body}");
    let uri = parse_url_safe(&normalized)?;
    let host = uri.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
    let port = uri.port().unwrap_or(51820);
    let priv_key = url_userinfo(&uri);
    if !is_valid_server_host(&host) || port == 0 || priv_key.is_empty() {
        return None;
    }
    let q = parse_query(uri.query());
    let raw_name = if frag.is_empty() {
        format!("{host}:{port}")
    } else {
        frag
    };
    let cc = detect_country_code(&raw_name);
    let city = clean_node_name(&raw_name, &cc);
    let awg_opts = build_awg_opts(&q);
    let mut extra = Map::new();
    if let Some(ip) = q
        .get("address")
        .map(|a| a.split('/').next().unwrap_or("").trim())
        .filter(|s| !s.is_empty())
    {
        extra.insert("ip".into(), Value::String(ip.to_owned()));
    }
    if let Some(psk) = non_empty(q.get("psk")) {
        extra.insert("pre-shared-key".into(), Value::String(psk));
    }
    if let Some(mtu) = q
        .get("mtu")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&m| (576..=1500).contains(&m))
    {
        extra.insert("mtu".into(), json!(mtu));
    }
    if !awg_opts.is_empty() {
        extra.insert("amnezia-wg-option".into(), Value::Object(awg_opts));
    }
    Some(ServerNode {
        id: stable_id(&format!("awg|{host}|{port}|{city}")),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: "AmneziaWG".into(),
        transport: "UDP · AWG".into(),
        security: "Noise + Junk".into(),
        sni: "—".into(),
        endpoint: format!("{host}:{port}"),
        server: host,
        port,
        protocol_kind: "wireguard".into(),
        credential: priv_key,
        tls: false,
        reality_public_key: non_empty(q.get("publickey")).or_else(|| non_empty(q.get("pbk"))),
        network: "udp".into(),
        subscription_id: sub_id.into(),
        raw_uri: Some(line.into()),
        extra_params_json: if extra.is_empty() {
            None
        } else {
            Some(Value::Object(extra).to_string())
        },
        ..Default::default()
    })
}

pub fn parse_amnezia_wg_ini(
    ini: &str,
    sub_id: &str,
    name_override: Option<&str>,
    raw_override: Option<&str>,
) -> Option<ServerNode> {
    let mut section = String::new();
    let mut iface = BTreeMap::new();
    let mut peer = BTreeMap::new();
    let mut comment_name: Option<String> = None;
    for raw in ini.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') || line.starts_with(';') {
            if comment_name.is_none() && line.len() > 2 {
                let hint: String = line
                    .trim_start_matches(['#', ';', ' '])
                    .chars()
                    .take(48)
                    .collect();
                if !hint.is_empty() && !hint.contains('=') {
                    comment_name = Some(hint);
                }
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_owned();
            if section == "interface" {
                iface.insert(kl, vt);
            } else if section == "peer" {
                peer.insert(kl, vt);
            }
        }
    }
    let priv_key = iface.get("privatekey")?.clone();
    let pub_key = peer.get("publickey")?.clone();
    let endpoint = peer.get("endpoint")?;
    let (host_raw, port_str) = endpoint.rsplit_once(':')?;
    let host = host_raw.trim_matches(|c| c == '[' || c == ']').to_owned();
    let port: u16 = port_str.parse().ok()?;
    if priv_key.is_empty() || pub_key.is_empty() || !is_valid_server_host(&host) || port == 0 {
        return None;
    }

    let awg_opts = build_awg_opts(&iface);
    let is_awg = !awg_opts.is_empty();
    let mut extra = Map::new();
    if let Some(addrs) = iface.get("address") {
        let parts: Vec<&str> = addrs.split(',').map(str::trim).collect();
        if let Some(v4) = parts.iter().find(|a| !a.contains(':')) {
            extra.insert(
                "ip".into(),
                Value::String(v4.split('/').next().unwrap_or("").to_owned()),
            );
        }
        if let Some(v6) = parts.iter().find(|a| a.contains(':')) {
            extra.insert(
                "ipv6".into(),
                Value::String(v6.split('/').next().unwrap_or("").to_owned()),
            );
        }
    }
    if let Some(mtu) = iface
        .get("mtu")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&m| (576..=1500).contains(&m))
    {
        extra.insert("mtu".into(), json!(mtu));
    }
    if let Some(psk) = non_empty(peer.get("presharedkey")) {
        extra.insert("pre-shared-key".into(), Value::String(psk));
    }
    if let Some(dns) = iface.get("dns") {
        let list: Vec<Value> = dns
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Value::String(s.to_owned()))
            .collect();
        if !list.is_empty() {
            extra.insert("dns".into(), Value::Array(list));
        }
    }
    if is_awg {
        extra.insert("amnezia-wg-option".into(), Value::Object(awg_opts));
    }

    let fallback = format!("{host}:{port}");
    let raw_name = name_override
        .or(comment_name.as_deref())
        .unwrap_or(&fallback);
    let cc = detect_country_code(raw_name);
    let city = clean_node_name(raw_name, &cc);
    Some(ServerNode {
        id: stable_id(&format!(
            "{}|{host}|{port}|{city}",
            if is_awg { "awg" } else { "wg" }
        )),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: if is_awg { "AmneziaWG" } else { "WireGuard" }.into(),
        transport: if is_awg { "UDP · AWG" } else { "UDP · Noise" }.into(),
        security: if is_awg {
            "Noise + Junk"
        } else {
            "Noise IKpsk2"
        }
        .into(),
        sni: "—".into(),
        endpoint: fallback,
        server: host,
        port,
        protocol_kind: "wireguard".into(),
        credential: priv_key,
        tls: false,
        reality_public_key: Some(pub_key),
        network: "udp".into(),
        subscription_id: sub_id.into(),
        raw_uri: raw_override.map(str::to_owned),
        extra_params_json: if extra.is_empty() {
            None
        } else {
            Some(Value::Object(extra).to_string())
        },
        ..Default::default()
    })
}

fn parse_vkturn(line: &str, sub_id: &str) -> Option<ServerNode> {
    let normalized = if line.len() >= 7 && line[..7].eq_ignore_ascii_case("turn://") {
        format!("vkturn://{}", &line[7..])
    } else {
        line.to_owned()
    };
    let uri = parse_url_safe(&normalized)?;
    let host = uri.host_str()?.trim_matches(|c| c == '[' || c == ']').to_owned();
    let port = uri.port().unwrap_or(56000);
    let cred = url_userinfo(&uri);
    if !is_valid_server_host(&host) || port == 0 || cred.is_empty() {
        return None;
    }
    let q = parse_query(uri.query());
    let source = match q.get("source").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("vk") => "vk",
        _ => "wb",
    };
    let link = non_empty(q.get("link"));
    let raw_broker = q
        .get("broker")
        .or_else(|| q.get("broker_url"))
        .or_else(|| q.get("broker-url"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let broker_key = q
        .get("broker_key")
        .or_else(|| q.get("broker-key"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let broker_url = if raw_broker.is_empty() {
        None
    } else if is_valid_broker_url(&raw_broker) {
        Some(raw_broker)
    } else {
        return None;
    };
    if broker_url.is_some() && broker_key.is_empty() {
        return None;
    }
    if source == "vk" && link.is_none() && broker_url.is_none() {
        return None;
    }
    let streams = q
        .get("streams")
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(4)
        .clamp(1, 8);
    let transport = match q.get("transport").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("udp") => "udp",
        _ => "tcp",
    };
    let mtu = q
        .get("mtu")
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(1280)
        .clamp(1280, 1420);
    let watchdog = q
        .get("watchdog")
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(5)
        .max(5);
    let inner = match q.get("inner").map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("hy2") => "hy2",
        _ => "wg",
    };
    let wg_pub = non_empty(q.get("wg_pub")).or_else(|| non_empty(q.get("publickey")));
    let wg_ip = non_empty(q.get("wg_ip")).unwrap_or_else(|| "10.66.66.2/32".into());
    let raw_name = uri
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{host}:{port}"));
    let cc = detect_country_code(&raw_name);
    let city = clean_node_name(&raw_name, &cc);
    let label = if source == "vk" { "VK · TURN" } else { "WB · TURN" };
    let proto_tr = if transport == "udp" {
        "UDP · DTLS"
    } else {
        "TCP · DTLS"
    };
    let has_broker = broker_url.is_some();

    Some(ServerNode {
        id: stable_id(&format!("vkturn|{source}|{host}|{port}|{city}")),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_label: label.into(),
        transport: format!("TURN · {proto_tr}"),
        security: format!("proxy_v2 · {}", inner.to_ascii_uppercase()),
        sni: "—".into(),
        endpoint: format!("{host}:{port}"),
        server: host,
        port,
        protocol_kind: "vkturn".into(),
        credential: cred,
        tls: false,
        reality_public_key: wg_pub,
        turn_source: Some(source.into()),
        turn_link: link,
        turn_streams: Some(streams),
        turn_transport: Some(transport.into()),
        turn_mtu: Some(mtu),
        turn_watchdog_sec: Some(watchdog),
        turn_inner: Some(inner.into()),
        turn_ip: Some(wg_ip),
        turn_broker_url: broker_url,
        turn_broker_key: has_broker.then_some(broker_key),
        subscription_id: sub_id.into(),
        raw_uri: Some(line.into()),
        ..Default::default()
    })
}

// =========================================================================
// Clash JSON & YAML parsers
// =========================================================================

fn parse_clash_json_proxies(body: &str, sub_id: &str) -> Vec<ServerNode> {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    let Some(Value::Array(arr)) = root.get("proxies") else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| v.as_object())
        .filter_map(|o| clash_proxy_object_to_node(o, sub_id))
        .collect()
}

fn leading_spaces(line: &str) -> usize {
    let mut c = 0;
    for ch in line.chars() {
        match ch {
            ' ' => c += 1,
            '\t' => c += 2,
            _ => break,
        }
    }
    c
}

fn strip_yaml_comment(raw: &str) -> String {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let chars: Vec<(usize, char)> = raw.char_indices().collect();
    for (pos, &(idx, ch)) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_double {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '#'
            && !in_single
            && !in_double
            && (pos == 0 || chars[pos - 1].1.is_whitespace())
        {
            return raw[..idx].trim_end().to_owned();
        }
    }
    raw.trim_end().to_owned()
}

fn split_yaml_kv(line: &str) -> Option<(String, String)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    for (pos, &(idx, ch)) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_double {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == ':' && !in_single && !in_double {
            let at_end_or_ws = pos + 1 == chars.len() || chars[pos + 1].1.is_whitespace();
            if at_end_or_ws {
                let key = line[..idx]
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_owned();
                let val = strip_yaml_comment(line[idx + 1..].trim());
                return if key.is_empty() { None } else { Some((key, val)) };
            }
        }
    }
    None
}

fn split_flow_items(inner: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0isize;
    for ch in inner.chars() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
        } else if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
        } else if !in_single && !in_double && (ch == '{' || ch == '[') {
            depth += 1;
            if depth as usize > MAX_FLOW_DEPTH {
                return None;
            }
            cur.push(ch);
        } else if !in_single && !in_double && (ch == '}' || ch == ']') {
            depth -= 1;
            if depth < 0 {
                return None;
            }
            cur.push(ch);
        } else if !in_single && !in_double && depth == 0 && ch == ',' {
            parts.push(cur.trim().to_owned());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_owned());
    }
    Some(parts)
}

fn parse_inline_flow_array(raw: &str, depth: usize) -> Value {
    if depth > MAX_FLOW_DEPTH {
        return Value::Array(Vec::new());
    }
    let inner = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("")
        .trim();
    if inner.is_empty() {
        return Value::Array(Vec::new());
    }
    let Some(parts) = split_flow_items(inner) else {
        return Value::Array(Vec::new());
    };
    let items: Vec<Value> = parts
        .into_iter()
        .take(128)
        .filter_map(|p| parse_yaml_scalar_or_inline("", &p, depth + 1))
        .collect();
    Value::Array(items)
}

fn parse_inline_flow_map(raw: &str, depth: usize) -> Map<String, Value> {
    if depth > MAX_FLOW_DEPTH {
        return Map::new();
    }
    let inner = raw
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or("");
    let Some(parts) = split_flow_items(inner) else {
        return Map::new();
    };
    let mut map = Map::new();
    for p in parts.into_iter().take(64) {
        if let Some((k, v)) = split_yaml_kv(&p)
            && let Some(val) = parse_yaml_scalar_or_inline(&k, &v, depth + 1)
        {
            map.insert(k, val);
        }
    }
    map
}

fn parse_yaml_scalar_or_inline(key: &str, raw_val: &str, depth: usize) -> Option<Value> {
    if depth > MAX_FLOW_DEPTH {
        return None;
    }
    let v = raw_val.trim();
    if v.is_empty() || v == "null" || v == "~" {
        return None;
    }
    if v.starts_with('{') && v.ends_with('}') {
        return Some(Value::Object(parse_inline_flow_map(v, depth)));
    }
    if v.starts_with('[') && v.ends_with(']') {
        return Some(parse_inline_flow_array(v, depth));
    }
    let was_quoted = (v.starts_with('"') && v.ends_with('"') && v.len() >= 2)
        || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2);
    let unquoted = if was_quoted { &v[1..v.len() - 1] } else { v };
    if key == "port"
        && let Ok(p) = unquoted.parse::<i64>()
    {
        return Some(json!(p));
    }
    if was_quoted {
        return Some(Value::String(unquoted.to_owned()));
    }
    if unquoted.eq_ignore_ascii_case("true") {
        return Some(Value::Bool(true));
    }
    if unquoted.eq_ignore_ascii_case("false") {
        return Some(Value::Bool(false));
    }
    if !matches!(key, "short-id" | "password" | "uuid")
        && let Ok(n) = unquoted.parse::<i64>()
    {
        return Some(json!(n));
    }
    Some(Value::String(unquoted.to_owned()))
}

fn parse_yaml_mapping(
    lines: &[(usize, String)],
    start_idx: usize,
    min_indent: usize,
    depth: usize,
) -> (Map<String, Value>, usize) {
    if depth > MAX_FLOW_DEPTH {
        return (Map::new(), lines.len());
    }
    let mut map = Map::new();
    let mut idx = start_idx;
    while idx < lines.len() && map.len() < MAX_YAML_KEYS {
        let (indent, ref text) = lines[idx];
        if indent < min_indent || text.starts_with("- ") || text == "-" {
            break;
        }
        let Some((key, raw_val)) = split_yaml_kv(text) else {
            idx += 1;
            continue;
        };
        idx += 1;
        if raw_val.is_empty() {
            if idx < lines.len()
                && (lines[idx].0 > indent
                    || (lines[idx].0 == indent && lines[idx].1.starts_with('-')))
            {
                let child_indent = lines[idx].0;
                if lines[idx].1.starts_with("- ") || lines[idx].1 == "-" {
                    let (arr, next) = parse_yaml_sequence(lines, idx, child_indent, depth + 1);
                    if !arr.is_empty() {
                        map.insert(key, Value::Array(arr));
                    }
                    idx = next;
                } else {
                    let (nested, next) = parse_yaml_mapping(lines, idx, child_indent, depth + 1);
                    if !nested.is_empty() {
                        map.insert(key, Value::Object(nested));
                    }
                    idx = next;
                }
            }
        } else if let Some(val) = parse_yaml_scalar_or_inline(&key, &raw_val, depth + 1) {
            map.insert(key, val);
        }
    }
    (map, idx)
}

fn parse_yaml_sequence(
    lines: &[(usize, String)],
    start_idx: usize,
    min_indent: usize,
    depth: usize,
) -> (Vec<Value>, usize) {
    if depth > MAX_FLOW_DEPTH {
        return (Vec::new(), lines.len());
    }
    let mut items = Vec::new();
    let mut idx = start_idx;
    while idx < lines.len() && items.len() < MAX_YAML_LIST_ITEMS {
        let (indent, ref text) = lines[idx];
        if indent < min_indent || !text.starts_with('-') {
            break;
        }
        let after = text[1..].trim_start().to_owned();
        idx += 1;
        if after.is_empty() {
            if idx < lines.len() && lines[idx].0 > indent {
                let (nested, next) = parse_yaml_mapping(lines, idx, lines[idx].0, depth + 1);
                if !nested.is_empty() {
                    items.push(Value::Object(nested));
                }
                idx = next;
            }
        } else if split_yaml_kv(&after).is_some() && !after.starts_with('{') && !after.starts_with('[') {
            let mut sub = vec![(indent + 2, after)];
            while idx < lines.len() && lines[idx].0 > indent {
                sub.push(lines[idx].clone());
                idx += 1;
            }
            let (nested, _) = parse_yaml_mapping(&sub, 0, sub[0].0, depth + 1);
            if !nested.is_empty() {
                items.push(Value::Object(nested));
            }
        } else if let Some(v) = parse_yaml_scalar_or_inline("", &strip_yaml_comment(&after), depth + 1) {
            items.push(v);
        }
    }
    (items, idx)
}

fn parse_clash_yaml_proxies(yaml: &str, sub_id: &str) -> Vec<ServerNode> {
    let lines: Vec<&str> = yaml.lines().collect();
    if lines.len() > MAX_YAML_LINES {
        return Vec::new();
    }
    let Some(start_idx) = lines
        .iter()
        .position(|l| l.trim().eq_ignore_ascii_case("proxies:"))
    else {
        return Vec::new();
    };
    let proxies_indent = leading_spaces(lines[start_idx]);
    let mut out = Vec::new();
    let mut i = start_idx + 1;
    while i < lines.len() && out.len() < MAX_NODES {
        let raw = lines[i];
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let indent = leading_spaces(raw);
        if indent <= proxies_indent && !trimmed.starts_with('-') {
            break;
        }
        if trimmed.starts_with('-') {
            let entry_indent = indent;
            let after_dash = trimmed[1..].trim_start();
            if after_dash.starts_with('{') && after_dash.ends_with('}') {
                let obj = parse_inline_flow_map(after_dash, 0);
                if let Some(node) = clash_proxy_object_to_node(&obj, sub_id) {
                    out.push(node);
                }
                i += 1;
                continue;
            }
            let mut entry_lines = Vec::new();
            if !after_dash.is_empty() {
                entry_lines.push((entry_indent + 2, after_dash.to_owned()));
            }
            i += 1;
            while i < lines.len() {
                let sub_raw = lines[i];
                let sub_trim = sub_raw.trim();
                if sub_trim.is_empty() || sub_trim.starts_with('#') {
                    i += 1;
                    continue;
                }
                let sub_indent = leading_spaces(sub_raw);
                if sub_indent <= entry_indent {
                    break;
                }
                entry_lines.push((sub_indent, sub_trim.to_owned()));
                i += 1;
            }
            if !entry_lines.is_empty() {
                let (obj, _) = parse_yaml_mapping(&entry_lines, 0, entry_lines[0].0, 0);
                if let Some(node) = clash_proxy_object_to_node(&obj, sub_id) {
                    out.push(node);
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

fn jstr<'a>(obj: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    obj.get(k).and_then(|v| v.as_str()).filter(|s| !s.is_empty())
}
fn ji64(obj: &Map<String, Value>, k: &str) -> Option<i64> {
    obj.get(k).and_then(|v| v.as_i64())
}
fn jbool(obj: &Map<String, Value>, k: &str) -> Option<bool> {
    obj.get(k).and_then(|v| v.as_bool())
}

fn clash_proxy_object_to_node(obj: &Map<String, Value>, sub_id: &str) -> Option<ServerNode> {
    let ptype = jstr(obj, "type")?.to_ascii_lowercase();
    let server = jstr(obj, "server")?.to_owned();
    let port = u16::try_from(ji64(obj, "port")?).ok()?;
    if !is_valid_server_host(&server) || port == 0 {
        return None;
    }
    if matches!(ptype.as_str(), "direct" | "reject" | "vmess") {
        return None;
    }
    let raw_name = jstr(obj, "name")
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{server}:{port}"));
    let cc = detect_country_code(&raw_name);
    let city = clean_node_name(&raw_name, &cc);
    let obfs = jstr(obj, "obfs").map(str::to_owned);
    let obfs_pw = obj
        .get("obfs-password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let net = jstr(obj, "network")
        .map(str::to_owned)
        .unwrap_or_else(|| {
            if matches!(ptype.as_str(), "hysteria2" | "tuic") {
                "udp".into()
            } else {
                "tcp".into()
            }
        });
    let reality = obj.get("reality-opts").and_then(|v| v.as_object());
    let reality_pk = reality.and_then(|r| jstr(r, "public-key")).map(str::to_owned);
    let reality_sid = reality
        .and_then(|r| r.get("short-id").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_owned();
    let xhttp = obj.get("xhttp-opts").and_then(|v| v.as_object());
    let ws = obj.get("ws-opts").and_then(|v| v.as_object());
    let grpc = obj.get("grpc-opts").and_then(|v| v.as_object());
    let alpn = match obj.get("alpn") {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
        _ => Vec::new(),
    };
    let fp = jstr(obj, "client-fingerprint").map(str::to_owned);
    let flow = jstr(obj, "flow").map(str::to_owned);
    let proto_label = match ptype.as_str() {
        "hysteria2" => {
            if obfs.as_deref().is_some_and(|o| o.eq_ignore_ascii_case("webrtc")) {
                "Hy2 · WebRTC".to_owned()
            } else if obfs.as_deref().is_some_and(|o| o.eq_ignore_ascii_case("gecko")) {
                "Hysteria 2 + Gecko".to_owned()
            } else {
                "Hysteria 2".to_owned()
            }
        }
        "vless" => {
            if reality.is_some()
                && (net.eq_ignore_ascii_case("xhttp") || net.eq_ignore_ascii_case("splithttp"))
            {
                "VLESS REALITY XHTTP".to_owned()
            } else if reality.is_some() {
                "VLESS REALITY".to_owned()
            } else {
                "VLESS TLS".to_owned()
            }
        }
        "trojan" => "Trojan TLS".to_owned(),
        "ss" => "Shadowsocks".to_owned(),
        "tuic" => "TUIC v5".to_owned(),
        "wireguard" => "WireGuard".to_owned(),
        other => other.to_ascii_uppercase(),
    };
    let transport = if ptype == "hysteria2" {
        "QUIC · UDP".to_owned()
    } else if ptype == "tuic" {
        "QUIC · BBR".to_owned()
    } else if net.eq_ignore_ascii_case("xhttp") || net.eq_ignore_ascii_case("splithttp") {
        "XHTTP · TLS".to_owned()
    } else if net.eq_ignore_ascii_case("ws") {
        "WebSocket".to_owned()
    } else if net.eq_ignore_ascii_case("grpc") {
        "gRPC".to_owned()
    } else if flow.as_deref().is_some_and(|f| f.to_ascii_lowercase().contains("vision")) {
        "TCP · Vision".to_owned()
    } else {
        net.to_ascii_uppercase()
    };
    let security = obfs
        .as_deref()
        .map(|o| format!("Obfs: {o}"))
        .unwrap_or_else(|| {
            if reality.is_some() {
                format!(
                    "REALITY{}",
                    fp.as_deref().map(|f| format!(" · {f}")).unwrap_or_default()
                )
            } else {
                "TLS 1.3".into()
            }
        });
    let skip_cert = jbool(obj, "skip-cert-verify").unwrap_or(false);
    let cred = jstr(obj, "uuid")
        .or_else(|| jstr(obj, "password"))
        .or_else(|| jstr(obj, "private-key"))
        .unwrap_or("")
        .to_owned();

    Some(ServerNode {
        id: stable_id(&format!("clash|{ptype}|{server}|{port}|{city}")),
        code: node_code(&cc, &city),
        country_code: cc.clone(),
        country: country_label(&cc).into(),
        city,
        protocol_kind: ptype.clone(),
        protocol_label: proto_label,
        transport,
        security,
        sni: jstr(obj, "sni")
            .or_else(|| jstr(obj, "servername"))
            .unwrap_or("—")
            .to_owned(),
        endpoint: format!("{server}:{port}"),
        server,
        port,
        credential: cred,
        flow,
        tls: jbool(obj, "tls").unwrap_or(matches!(ptype.as_str(), "hysteria2" | "trojan" | "tuic")),
        alpn,
        fingerprint: fp,
        skip_cert_verify: skip_cert,
        insecure: skip_cert,
        obfs_kind: obfs,
        obfs_password: obfs_pw,
        obfs_strict: jbool(obj, "obfs-strict"),
        backup_ports: jstr(obj, "backup-ports").map(str::to_owned),
        congestion_controller: jstr(obj, "congestion-controller").map(str::to_owned),
        reality_public_key: reality_pk,
        reality_short_id: reality_sid,
        network: net,
        transport_path: xhttp
            .and_then(|o| jstr(o, "path"))
            .or_else(|| ws.and_then(|o| jstr(o, "path")))
            .map(str::to_owned),
        transport_host: xhttp.and_then(|o| jstr(o, "host")).map(str::to_owned),
        transport_mode: xhttp.and_then(|o| jstr(o, "mode")).map(str::to_owned),
        service_name: grpc
            .and_then(|o| jstr(o, "grpc-service-name"))
            .map(str::to_owned),
        subscription_id: sub_id.into(),
        raw_proxy_json: Some(Value::Object(obj.clone()).to_string()),
        ..Default::default()
    })
}

fn try_decode_base64_plain(input: &str) -> Option<String> {
    if input.len() > MAX_SUBSCRIPTION_BYTES || !BASE64_ALPHA_RE.is_match(input) {
        return None;
    }
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() || compact.len() > MAX_SUBSCRIPTION_BYTES {
        return None;
    }
    let bytes = BASE64_STD
        .decode(compact.as_bytes())
        .or_else(|_| BASE64_STD_NP.decode(compact.as_bytes()))
        .or_else(|_| BASE64_URL.decode(compact.as_bytes()))
        .or_else(|_| BASE64_URL_NP.decode(compact.as_bytes()))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn try_decode_base64(input: &str) -> Option<String> {
    if input.len() > MAX_SUBSCRIPTION_BYTES || !BASE64_ALPHA_RE.is_match(input) {
        return None;
    }
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 16 || compact.len() > MAX_SUBSCRIPTION_BYTES {
        return None;
    }
    let text = try_decode_base64_plain(&compact)?;
    if text.contains("://") || text.to_lowercase().contains("proxies:") {
        Some(text)
    } else {
        None
    }
}

// =========================================================================
// Read-only one-time import from RemontyashConnect config.json
// =========================================================================

pub fn parse_remontyash_connect_config(path: &Path) -> Option<RemontyashImportBundle> {
    if !AssetIntegrity::is_regular_non_reparse_file(path) {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if meta.len() == 0 || meta.len() > MAX_STATE_BYTES {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let Value::Object(root) = serde_json::from_str::<Value>(&text).ok()? else {
        return None;
    };

    let subs: Vec<Subscription> = root
        .get("subscriptions")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|el| el.as_object())
        .filter_map(|o| {
            let id = jstr(o, "id")?.to_owned();
            let name = jstr(o, "name").unwrap_or("Подписка").to_owned();
            let raw_url = jstr(o, "url").unwrap_or("").trim().to_owned();
            let url = if raw_url.is_empty() {
                String::new()
            } else if validate_subscription_uri(&raw_url, false, true).is_ok() {
                raw_url
            } else {
                // Reject non-HTTPS / SSRF subscription URLs from legacy configs.
                return None;
            };
            let used = ji64(o, "used_bytes").unwrap_or(0) as f32;
            let total = ji64(o, "total_bytes").unwrap_or(0) as f32;
            let interval = o
                .get("update_interval_hours")
                .and_then(|v| v.as_str().map(str::to_owned).or_else(|| v.as_i64().map(|n| n.to_string())))
                .and_then(|s| parse_profile_update_interval_hours(Some(&s)))
                .unwrap_or(DEFAULT_UPDATE_INTERVAL_HOURS);
            let hint: String = url
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .chars()
                .take(34)
                .collect();
            Some(Subscription {
                id,
                name,
                url_hint: hint,
                url,
                updated_label: jstr(o, "updated_at").unwrap_or("импорт").to_owned(),
                node_count: ji64(o, "node_count").unwrap_or(0) as i32,
                used_gb: used / (1024.0 * 1024.0 * 1024.0),
                total_gb: if total > 0.0 {
                    total / (1024.0 * 1024.0 * 1024.0)
                } else {
                    0.0
                },
                expire_label: format_expire(ji64(o, "expire_ts")),
                is_updating: false,
                last_error: None,
                last_updated_epoch_ms: 0,
                update_interval_hours: interval,
            })
        })
        .collect();

    let default_sub_id = subs.first().map(|s| s.id.clone()).unwrap_or_default();
    let nodes: Vec<ServerNode> = root
        .get("nodes")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|el| el.as_object())
        .filter_map(|o| {
            let id = jstr(o, "id")?.to_owned();
            let server = jstr(o, "server")?.to_owned();
            let port = u16::try_from(ji64(o, "port")?).ok()?;
            if !is_valid_server_host(&server) || port == 0 {
                return None;
            }
            let raw_name = jstr(o, "name")
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{server}:{port}"));
            let cc = jstr(o, "country_code")
                .map(|c| c.to_ascii_uppercase())
                .unwrap_or_else(|| detect_country_code(&raw_name));
            let city = clean_node_name(&raw_name, &cc);
            let proto_kind = match jstr(o, "protocol")
                .unwrap_or("vless")
                .to_ascii_lowercase()
                .as_str()
            {
                "shadowsocks" | "ss" => "ss".to_owned(),
                other => other.to_owned(),
            };
            let obfs = o.get("obfs").and_then(|v| v.as_object());
            let reality = o.get("reality").and_then(|v| v.as_object());
            let transport_obj = o.get("transport").and_then(|v| v.as_object());
            let net = transport_obj
                .and_then(|t| jstr(t, "network"))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| {
                    if matches!(proto_kind.as_str(), "hysteria2" | "tuic") {
                        "udp".into()
                    } else {
                        "tcp".into()
                    }
                });
            let obfs_kind = obfs.and_then(|ob| jstr(ob, "kind")).map(str::to_owned);
            let flow = jstr(o, "flow").map(str::to_owned);
            let fp = jstr(o, "fingerprint").map(str::to_owned);
            let alpn = o
                .get("alpn")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let proto_label = match proto_kind.as_str() {
                "hysteria2" => {
                    if obfs_kind.as_deref().is_some_and(|k| k.eq_ignore_ascii_case("webrtc")) {
                        "Hy2 · WebRTC".to_owned()
                    } else if obfs_kind.as_deref().is_some_and(|k| k.eq_ignore_ascii_case("gecko")) {
                        "Hysteria 2 + Gecko".to_owned()
                    } else {
                        "Hysteria 2".to_owned()
                    }
                }
                "vless" => {
                    if reality.is_some() && (net == "xhttp" || net == "splithttp") {
                        "VLESS REALITY XHTTP".to_owned()
                    } else if reality.is_some() {
                        "VLESS REALITY".to_owned()
                    } else {
                        "VLESS TLS".to_owned()
                    }
                }
                "trojan" => "Trojan TLS".to_owned(),
                "ss" => "Shadowsocks".to_owned(),
                "tuic" => "TUIC v5".to_owned(),
                "wireguard" => "WireGuard".to_owned(),
                other => other.to_ascii_uppercase(),
            };
            let transport_label = if proto_kind == "hysteria2" {
                "QUIC · UDP".to_owned()
            } else if proto_kind == "tuic" {
                "QUIC · BBR".to_owned()
            } else if net == "xhttp" || net == "splithttp" {
                "XHTTP · TLS".to_owned()
            } else if net == "ws" {
                "WebSocket".to_owned()
            } else if net == "grpc" {
                "gRPC".to_owned()
            } else if flow.as_deref().is_some_and(|f| f.contains("vision")) {
                "TCP · Vision".to_owned()
            } else {
                net.to_ascii_uppercase()
            };
            let security = obfs_kind
                .as_deref()
                .map(|k| format!("Obfs: {k}"))
                .unwrap_or_else(|| {
                    if reality.is_some() {
                        format!(
                            "REALITY{}",
                            fp.as_deref().map(|f| format!(" · {f}")).unwrap_or_default()
                        )
                    } else {
                        "TLS 1.3".into()
                    }
                });

            Some(ServerNode {
                id,
                code: node_code(&cc, &city),
                country_code: cc.clone(),
                country: country_label(&cc).into(),
                city,
                protocol_kind: proto_kind,
                protocol_label: proto_label,
                transport: transport_label,
                security,
                sni: jstr(o, "sni").unwrap_or("—").to_owned(),
                endpoint: format!("{server}:{port}"),
                server,
                port,
                base_ping_ms: ji64(o, "delay_ms").unwrap_or(0).max(0) as i32,
                subscription_id: jstr(o, "sub_id")
                    .map(str::to_owned)
                    .unwrap_or_else(|| default_sub_id.clone()),
                credential: o
                    .get("credential")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                flow,
                tls: jbool(o, "tls").unwrap_or(true),
                alpn,
                fingerprint: fp,
                skip_cert_verify: jbool(o, "skip_cert_verify").unwrap_or(false),
                insecure: jbool(o, "insecure").unwrap_or(false),
                pin_sha256: jstr(o, "pin_sha256").map(str::to_owned),
                mport: jstr(o, "mport").map(str::to_owned),
                up_mbps: ji64(o, "up_mbps").map(|n| n as i32),
                down_mbps: ji64(o, "down_mbps").map(|n| n as i32),
                obfs_kind,
                obfs_password: obfs
                    .and_then(|ob| ob.get("password").and_then(|v| v.as_str()))
                    .unwrap_or("")
                    .to_owned(),
                obfs_min_packet_size: obfs
                    .and_then(|ob| ji64(ob, "min_packet_size"))
                    .map(|n| n as i32),
                obfs_max_packet_size: obfs
                    .and_then(|ob| ji64(ob, "max_packet_size"))
                    .map(|n| n as i32),
                reality_public_key: reality
                    .and_then(|r| jstr(r, "public_key"))
                    .map(str::to_owned),
                reality_short_id: reality
                    .and_then(|r| r.get("short_id").and_then(|v| v.as_str()))
                    .unwrap_or("")
                    .to_owned(),
                network: net,
                transport_path: transport_obj
                    .and_then(|t| jstr(t, "path"))
                    .map(str::to_owned),
                transport_host: transport_obj
                    .and_then(|t| jstr(t, "host"))
                    .map(str::to_owned),
                transport_mode: transport_obj
                    .and_then(|t| jstr(t, "mode"))
                    .map(str::to_owned),
                service_name: transport_obj
                    .and_then(|t| jstr(t, "service_name"))
                    .map(str::to_owned),
                cipher: jstr(o, "cipher").map(str::to_owned),
                raw_uri: jstr(o, "raw_uri").map(str::to_owned),
                raw_proxy_json: o
                    .get("raw_proxy_config")
                    .and_then(|v| v.as_object())
                    .map(|m| Value::Object(m.clone()).to_string()),
                extra_params_json: o
                    .get("extra_params")
                    .and_then(|v| v.as_object())
                    .map(|m| Value::Object(m.clone()).to_string()),
                ..Default::default()
            })
        })
        .collect();

    let node_ids: BTreeSet<String> = nodes.iter().map(|n| n.id.clone()).collect();
    let rules: Vec<CustomRule> = root
        .get("rules")
        .or_else(|| root.get("custom_rules"))
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|el| el.as_object())
        .filter_map(|o| {
            let val = jstr(o, "value")
                .or_else(|| jstr(o, "pattern"))
                .or_else(|| jstr(o, "target"))?
                .trim()
                .to_owned();
            if val.is_empty() {
                return None;
            }
            let kind = match jstr(o, "kind")
                .or_else(|| jstr(o, "type"))
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str()
            {
                "domain" | "exact" => RuleKind::Domain,
                "domain_suffix" | "domain-suffix" | "domainsuffix" | "suffix" => {
                    RuleKind::DomainSuffix
                }
                "ip_cidr" | "ip-cidr" | "ipcidr" | "cidr" => RuleKind::IpCidr,
                "process" | "process_name" | "process-name" | "processname" | "app" => {
                    RuleKind::ProcessName
                }
                _ => {
                    if val.contains('/') {
                        RuleKind::IpCidr
                    } else if val.to_ascii_lowercase().ends_with(".exe") {
                        RuleKind::ProcessName
                    } else {
                        RuleKind::DomainSuffix
                    }
                }
            };
            let action = match jstr(o, "action")
                .or_else(|| jstr(o, "policy"))
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str()
            {
                "direct" | "bypass" => RuleAction::Direct,
                "reject" | "block" => RuleAction::Reject,
                _ => RuleAction::Proxy,
            };
            let enabled = jbool(o, "enabled").unwrap_or(true);
            let id = jstr(o, "id")
                .map(str::to_owned)
                .unwrap_or_else(|| format!("rc-{}", stable_id(&format!("{}|{val}|{}", kind.name(), action.name()))));
            Some(CustomRule {
                id,
                kind,
                value: val,
                action,
                enabled,
            })
        })
        .collect();

    if subs.is_empty() && nodes.is_empty() && rules.is_empty() {
        return None;
    }

    let favs: BTreeSet<String> = root
        .get("favorite_ids")
        .or_else(|| root.get("favorites"))
        .or_else(|| root.get("favorite_node_ids"))
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .filter(|id| node_ids.contains(*id))
        .map(str::to_owned)
        .collect();
    let selected_node_id = jstr(&root, "selected_node_id")
        .or_else(|| jstr(&root, "active_node_id"))
        .filter(|id| node_ids.contains(*id))
        .unwrap_or("")
        .to_owned();

    let settings = root.get("settings").and_then(|v| v.as_object());
    let s_str = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|k| jstr(&root, k))
            .or_else(|| settings.and_then(|s| keys.iter().find_map(|k| jstr(s, k))))
            .map(str::to_owned)
    };
    let s_bool = |keys: &[&str]| -> Option<bool> {
        keys.iter()
            .find_map(|k| jbool(&root, k))
            .or_else(|| settings.and_then(|s| keys.iter().find_map(|k| jbool(s, k))))
    };
    let s_int = |keys: &[&str]| -> Option<i64> {
        keys.iter()
            .find_map(|k| ji64(&root, k))
            .or_else(|| settings.and_then(|s| keys.iter().find_map(|k| ji64(s, k))))
    };

    let routing_mode = s_str(&["routing_mode", "routingMode", "route_mode"]).and_then(|v| {
        match v.to_ascii_lowercase().as_str() {
            "allexceptru" | "all_except_ru" | "bypass_ru" | "ru_direct" | "direct_ru" => {
                Some("AllExceptRu".into())
            }
            "rublocked" | "ru_blocked" | "blocked" | "split" => Some("RuBlocked".into()),
            "global" | "all" => Some("Global".into()),
            "onlyru" | "only_ru" | "ru_only" => Some("OnlyRu".into()),
            _ => None,
        }
    });
    let connection_mode = s_str(&["connection_mode", "connectionMode", "mode"]).and_then(|v| {
        match v.to_ascii_lowercase().as_str() {
            "vpntun" | "vpn_tun" | "tun" | "wintun" => Some("VpnTun".into()),
            "systemproxy" | "system_proxy" | "proxy" => Some("SystemProxy".into()),
            "local" | "socks" => Some("Local".into()),
            _ => None,
        }
    });
    let dns_preset = s_str(&["dns_preset", "dnsPreset", "dns"]).and_then(|v| {
        match v.to_ascii_lowercase().as_str() {
            "yandex" | "yandexdoh" | "yandex_doh" => Some("YandexDoh".into()),
            "cloudflare" | "cf" => Some("Cloudflare".into()),
            "quad9" => Some("Quad9".into()),
            "adguard" => Some("AdGuard".into()),
            _ => None,
        }
    });
    let tun_stack = s_str(&["tun_stack", "tunStack"]).and_then(|v| match v.to_ascii_lowercase().as_str() {
        "mixed" => Some("Mixed".into()),
        "system" => Some("System".into()),
        "gvisor" => Some("Gvisor".into()),
        _ => None,
    });
    let fingerprint = s_str(&["fingerprint", "client_fingerprint"]).and_then(|v| {
        match v.to_ascii_lowercase().as_str() {
            "chrome" => Some("Chrome".into()),
            "firefox" => Some("Firefox".into()),
            "safari" => Some("Safari".into()),
            "random" => Some("Random".into()),
            _ => None,
        }
    });
    let custom_doh_url = s_str(&["custom_doh_url", "customDohUrl", "doh_url"])
        .and_then(|c| validate_custom_doh_url(&c, true).ok().map(|u| u.to_string()));
    let fixed_mixed_port = s_int(&["fixed_mixed_port", "fixedMixedPort", "mixed_port"])
        .and_then(|p| (1024..=65535).contains(&p).then_some(p as u16));

    Some(RemontyashImportBundle {
        subscriptions: subs,
        nodes,
        rules,
        favorite_ids: favs,
        selected_node_id,
        routing_mode,
        connection_mode,
        dns_preset,
        fake_ip_enabled: s_bool(&["fake_ip", "fake_ip_enabled", "fakeIpEnabled"]),
        adblock_enabled: s_bool(&["adblock", "adblock_enabled", "adblockEnabled"]),
        kill_switch_enabled: s_bool(&["kill_switch", "kill_switch_enabled", "killSwitchEnabled"]),
        allow_lan_enabled: s_bool(&["allow_lan", "allow_lan_enabled", "allowLanEnabled"]),
        auto_connect_on_start: s_bool(&[
            "auto_connect",
            "auto_connect_on_start",
            "autoConnectOnStart",
        ]),
        auto_start_windows: s_bool(&[
            "auto_start",
            "autostart",
            "launch_on_startup",
            "auto_start_windows",
            "autoStartWindows",
        ]),
        auto_fastest_enabled: s_bool(&[
            "auto_fastest",
            "auto_fastest_enabled",
            "autoFastestEnabled",
        ]),
        custom_doh_url,
        tun_stack,
        fingerprint,
        fragment_enabled: s_bool(&["fragment", "fragment_enabled", "fragmentEnabled"]),
        sing_mux_enabled: s_bool(&["sing_mux", "sing_mux_enabled", "singMuxEnabled", "mux"]),
        fixed_mixed_port,
    })
}

// =========================================================================
// Offline QR encode/decode (`qrcode` + `image` + `rqrr`)
// =========================================================================

pub fn render_qr_png_bytes(content: &str, size_px: u32) -> Result<Vec<u8>, ParserError> {
    if content.is_empty() || content.len() > 2953 {
        return Err(ParserError::Qr("Содержимое QR слишком велико или пусто".into()));
    }
    let sz = size_px.clamp(128, 1024);
    let code = QrCode::with_error_correction_level(content.as_bytes(), EcLevel::M)
        .map_err(|e| ParserError::Qr(format!("Ошибка генерации QR: {e}")))?;
    let img = code
        .render::<Luma<u8>>()
        .quiet_zone(true)
        .min_dimensions(sz, sz)
        .max_dimensions(sz.max(256), sz.max(256))
        .dark_color(Luma([12u8]))
        .light_color(Luma([246u8]))
        .build();
    let mut out = Vec::new();
    DynamicImage::ImageLuma8(img)
        .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .map_err(|e| ParserError::Qr(format!("Ошибка кодирования PNG QR: {e}")))?;
    Ok(out)
}

pub fn save_qr_png(content: &str, dest: &Path, size_px: u32) -> Result<(), ParserError> {
    let bytes = render_qr_png_bytes(content, size_px)?;
    crate::storage::write_protected_file(dest, &bytes, false)
        .map_err(|e| ParserError::Qr(e.to_string()))
}

pub fn decode_qr_from_png_bytes(bytes: &[u8]) -> Result<String, ParserError> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_QR_IMAGE_BYTES {
        return Err(ParserError::Qr("Размер изображения превышает лимит 16 МБ".into()));
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_QR_IMAGE_DIM);
    limits.max_image_height = Some(MAX_QR_IMAGE_DIM);
    limits.max_alloc = Some(64 * 1024 * 1024);

    let mut dim_reader = image::ImageReader::with_format(Cursor::new(bytes), ImageFormat::Png);
    dim_reader.limits(limits.clone());
    let (w, h) = dim_reader
        .into_dimensions()
        .map_err(|_| ParserError::Qr("Недопустимый заголовок или превышено разрешение QR (PNG)".into()))?;
    if w == 0 || h == 0 || w > MAX_QR_IMAGE_DIM || h > MAX_QR_IMAGE_DIM {
        return Err(ParserError::Qr(format!(
            "Разрешение изображения превышает лимит {MAX_QR_IMAGE_DIM}px"
        )));
    }

    let mut reader = image::ImageReader::with_format(Cursor::new(bytes), ImageFormat::Png);
    reader.limits(limits);
    let img = reader
        .decode()
        .map_err(|_| ParserError::Qr("Не удалось прочитать изображение QR (PNG)".into()))?;
    let gray = img.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(gray);
    let grids = prepared.detect_grids();
    let grid = grids
        .first()
        .ok_or_else(|| ParserError::Qr("QR-код на изображении не найден".into()))?;
    let (_, content) = grid
        .decode()
        .map_err(|_| ParserError::Qr("Не удалось декодировать QR-код".into()))?;
    let trimmed = content.trim().to_owned();
    if trimmed.is_empty() {
        Err(ParserError::Qr("QR-код пуст".into()))
    } else {
        Ok(trimmed)
    }
}

pub fn decode_qr_from_file(path: &Path) -> Result<String, ParserError> {
    if !AssetIntegrity::is_regular_non_reparse_file(path) {
        return Err(ParserError::Qr(
            "Выбранный файл недоступен или является ссылкой".into(),
        ));
    }
    let meta = fs::metadata(path).map_err(|e| ParserError::Qr(e.to_string()))?;
    if meta.len() == 0 || meta.len() > MAX_QR_IMAGE_BYTES {
        return Err(ParserError::Qr("Размер изображения превышает лимит 16 МБ".into()));
    }
    let bytes = fs::read(path).map_err(|e| ParserError::Qr(e.to_string()))?;
    decode_qr_from_png_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn parses_vless_hy2_webrtc_awg_ss_trojan_tuic() {
        let vless = "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=reality&pbk=PUBKEY&sid=abcd&sni=www.apple.com&fp=chrome&type=xhttp&path=%2Fx&host=cdn.apple.com&mode=auto#DE%20Frankfurt";
        let n = parse_single_uri(vless, "s1").expect("vless parse");
        assert_eq!(n.protocol_kind, "vless");
        assert_eq!(n.country_code, "DE");
        assert_eq!(n.reality_public_key.as_deref(), Some("PUBKEY"));
        assert_eq!(n.network, "xhttp");
        assert_eq!(n.transport_path.as_deref(), Some("/x"));

        let hy2 = "hy2://pass123@nl.example.com:3478?obfs=webrtc&obfs-password=obfspw&obfs-strict=1&backup-ports=3479,3480&sni=meet.example.com#NL%20Aetheria";
        let h = parse_single_uri(hy2, "s1").expect("hy2 webrtc parse");
        assert_eq!(h.protocol_kind, "hysteria2");
        assert_eq!(h.obfs_kind.as_deref(), Some("webrtc"));
        assert_eq!(h.obfs_strict, Some(true));
        assert_eq!(h.backup_ports.as_deref(), Some("3479,3480"));
        assert_eq!(h.protocol_label, "Hy2 · WebRTC");

        let awg = "awg://PRIVKEY@fi.example.com:51820?publickey=PUBKEY&address=10.8.0.2/32&jc=4&jmin=50&jmax=1000&s1=15&s2=25&h1=100-200&h2=300-400#FI%20AWG";
        let a = parse_single_uri(awg, "s1").expect("awg parse");
        assert_eq!(a.protocol_label, "AmneziaWG");
        let extra = a.extra_params_json.unwrap();
        assert!(extra.contains("\"h1\":\"100-200\""));
        assert!(extra.contains("\"h2\":\"300-400\""));

        let ss = "ss://YWVzLTI1Ni1nY206c2VjcmV0@pl.example.com:8388#PL%20Warsaw";
        assert_eq!(parse_single_uri(ss, "s1").unwrap().protocol_kind, "ss");

        let trojan = "trojan://pw@se.example.com:443?sni=se.example.com#SE%20Stockholm";
        assert_eq!(parse_single_uri(trojan, "s1").unwrap().protocol_kind, "trojan");

        let tuic = "tuic://uuid-1:pass@gb.example.com:443?sni=gb.example.com&alpn=h3#GB%20London";
        assert_eq!(parse_single_uri(tuic, "s1").unwrap().protocol_kind, "tuic");
    }

    #[test]
    fn parses_clash_yaml_and_remontyash_config() {
        let yaml = r#"
proxies:
  - name: "🇳🇱 Amsterdam"
    type: vless
    server: nl.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    network: tcp
    reality-opts:
      public-key: PK123
      short-id: 0102
"#;
        let nodes = parse_payload(yaml, "sub-y");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].country_code, "NL");
        assert_eq!(nodes[0].reality_public_key.as_deref(), Some("PK123"));

        let tmp = std::env::temp_dir().join(format!("astat-rc-imp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let rc = tmp.join("config.json");
        fs::write(
            &rc,
            r#"{
              "subscriptions": [{"id":"sub1","name":"Legacy","url":"https://panel.example.com/sub","used_bytes":1073741824,"total_bytes":10737418240}],
              "nodes": [{"id":"n1","name":"DE Berlin","protocol":"vless","server":"de.example.com","port":443,"credential":"u1"}],
              "rules": [{"kind":"domain_suffix","value":"example.org","action":"direct"}],
              "favorite_ids": ["n1"],
              "selected_node_id": "n1",
              "routing_mode": "ru_blocked",
              "fixed_mixed_port": 18080
            }"#,
        )
        .unwrap();
        let bundle = parse_remontyash_connect_config(&rc).expect("remontyash import");
        assert_eq!(bundle.subscriptions.len(), 1);
        assert_eq!(bundle.nodes.len(), 1);
        assert_eq!(bundle.rules.len(), 1);
        assert!(bundle.favorite_ids.contains("n1"));
        assert_eq!(bundle.routing_mode.as_deref(), Some("RuBlocked"));
        assert_eq!(bundle.fixed_mixed_port, Some(18080));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ssrf_and_doh_validators_block_private_and_http() {
        assert!(validate_subscription_uri("http://example.com/sub", false, true).is_err());
        assert!(validate_subscription_uri("http://example.com/sub", true, true).is_ok());
        assert!(validate_subscription_uri("https://127.0.0.1/sub", false, false).is_err());
        assert!(validate_subscription_uri("https://169.254.169.254/latest/meta-data", false, false).is_err());
        assert!(validate_subscription_uri("https://10.0.0.1/sub", false, false).is_err());
        assert!(validate_subscription_uri("https://[::1]/sub", false, false).is_err());
        assert!(validate_subscription_uri("https://localhost/sub", false, false).is_err());
        assert!(validate_subscription_uri("https://user:pass@example.com/sub", false, true).is_err());
        assert!(validate_subscription_uri("https://2130706433/sub", false, true).is_err());
        assert!(validate_subscription_uri("https://example.com/sub", false, true).is_ok());

        assert!(validate_custom_doh_url("http://1.1.1.1/dns-query", true).is_err());
        assert!(validate_custom_doh_url("https://1.1.1.1/dns-query", false).is_ok());
        assert!(validate_custom_doh_url("https://127.0.0.1/dns-query", false).is_err());
        assert!(is_disallowed_ssrf_ip(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1))));
    }

    #[test]
    fn qr_encode_and_decode_round_trip() {
        let payload = "vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?security=tls#NL";
        let png = render_qr_png_bytes(payload, 320).expect("qr png render");
        let decoded = decode_qr_from_png_bytes(&png).expect("qr decode");
        assert_eq!(decoded, payload);
    }

    #[test]
    fn cyrillic_profile_title_and_header_overflow_and_uppercase_hex_ip() {
        // Byte 7 splits the 4th Cyrillic character — must not panic.
        assert_eq!(decode_profile_title("МойСервер"), Some("МойСервер".into()));
        assert_eq!(
            decode_profile_title(&format!("BASE64:{}", BASE64_STD.encode("МойСервер"))),
            Some("МойСервер".into())
        );

        let (used, total, exp) = parse_user_info_header(Some(&format!(
            "upload={}; download=10; total=100; expire=123",
            i64::MAX
        )));
        assert_eq!(used, Some(i64::MAX));
        assert_eq!(total, Some(100));
        assert_eq!(exp, Some(123));

        assert!(is_non_canonical_ipv4_literal("0X7f000001"));
        assert!(validate_subscription_uri("https://0X7f000001/sub", false, true).is_err());
    }

    #[test]
    fn v701_ssrf_url_smuggling_and_png_bomb_guards() {
        // .internal, .home.arpa, .lan and deprecated IPv4-compatible IPv6 ::127.0.0.1
        assert!(validate_subscription_uri("https://meta.internal/sub", false, true).is_err());
        assert!(validate_subscription_uri("https://router.home.arpa/sub", false, true).is_err());
        assert!(validate_subscription_uri("https://box.lan/sub", false, true).is_err());
        assert!(is_disallowed_ssrf_ip(IpAddr::V6("::127.0.0.1".parse().unwrap())));
        assert!(is_disallowed_ssrf_ip(IpAddr::V6("::10.0.0.1".parse().unwrap())));
        assert!(validate_subscription_uri("https://[::127.0.0.1]/sub", false, false).is_err());

        // Control chars & backslashes rejected in parse_url_safe.
        assert!(parse_url_safe("vless://u@host:443#ok").is_some());
        assert!(parse_url_safe("vless://u@host\t:443#bad").is_none());
        assert!(parse_url_safe("vless://u@host\r\n:443#bad").is_none());
        assert!(parse_url_safe("vless://u@evil\\@good:443#bad").is_none());

        // Minimal valid PNG signature + IHDR claiming 10000x10000 (decompression bomb).
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG magic
        bomb.extend_from_slice(&13u32.to_be_bytes()); // IHDR len
        bomb.extend_from_slice(b"IHDR");
        bomb.extend_from_slice(&10_000u32.to_be_bytes()); // width
        bomb.extend_from_slice(&10_000u32.to_be_bytes()); // height
        bomb.extend_from_slice(&[8, 6, 0, 0, 0]); // bit depth, color type, comp, filter, interlace
        bomb.extend_from_slice(&[0, 0, 0, 0]); // CRC (ignored by dimension read or rejected safely)
        assert!(decode_qr_from_png_bytes(&bomb).is_err());

        // RemontyashConnect import rejects unsafe subscription URLs.
        let tmp = std::env::temp_dir().join(format!("astat-rc-ssrf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let rc = tmp.join("config.json");
        fs::write(
            &rc,
            r#"{"subscriptions":[{"id":"s1","name":"Bad","url":"http://127.0.0.1:8080/sub"},{"id":"s2","name":"Bad2","url":"https://secret.internal/sub"},{"id":"s3","name":"Good","url":"https://panel.example.com/sub"}]}"#,
        )
        .unwrap();
        let bundle = parse_remontyash_connect_config(&rc).expect("parse config");
        assert_eq!(bundle.subscriptions.len(), 1);
        assert_eq!(bundle.subscriptions[0].id, "s3");
        let _ = fs::remove_dir_all(&tmp);
    }
}
