//! Live latency, connectivity, Exit IP, and RFC 5389 STUN leak audit engine.
//!
//! Mirrors `PulseEngine.kt` using `reqwest` (rustls, redirects disabled, SSRF-validated,
//! capped bodies) and `tokio::net::UdpSocket` for STUN checks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::Rng;
use regex::Regex;
use serde_json::Value;
use tokio::net::{TcpStream, UdpSocket};

pub use crate::model::{
    APP_CODENAME, APP_VERSION, ExitIpInfo, LeakAuditResult, PulseSample, PulseStage, PulseUiState,
    PulseVerdict, RoutingMode, ServiceCheck,
};
use crate::parser::{is_disallowed_ssrf_ip, validate_subscription_uri};
use crate::security::redact_sensitive;

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const MAX_JSON_BODY_BYTES: usize = 64 * 1024;
const MAX_DOWNLOAD_BYTES: usize = 16 * 1024 * 1024;
const UPLOAD_BYTES: usize = 512 * 1024;

static IPV4_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap());
static IPV6_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}\b").unwrap());

pub fn is_reachable_http_code(code: u16) -> bool {
    (200..=399).contains(&code) || matches!(code, 401 | 405 | 429)
}

pub fn mask_ip(ip: Option<&str>) -> String {
    let raw = ip.unwrap_or("").trim();
    if raw.is_empty() {
        return "—".into();
    }
    if raw.contains(':') {
        let prefix = raw.split(':').next().filter(|s| !s.is_empty()).unwrap_or("****");
        format!("{prefix}:••••:••••")
    } else {
        let parts: Vec<&str> = raw.split('.').collect();
        if parts.len() == 4 {
            format!("{}.•••.•••.{}", parts[0], parts[3])
        } else {
            "•••.•••.•••.•••".into()
        }
    }
}

pub fn redact_public_ips(text: &str) -> String {
    let s = redact_sensitive(text);
    let s = IPV4_RE.replace_all(&s, |caps: &regex::Captures<'_>| {
        if &caps[0] == "127.0.0.1" {
            caps[0].to_owned()
        } else {
            "[IP]".to_owned()
        }
    });
    IPV6_RE
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            if &caps[0] == "::1" {
                caps[0].to_owned()
            } else {
                "[IPv6]".to_owned()
            }
        })
        .into_owned()
}

pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&0x0000u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

pub fn parse_stun_mapped_address(packet: &[u8], tx_id: &[u8; 12]) -> Option<String> {
    if packet.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != 0x0101 {
        return None;
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let end = 20usize.checked_add(msg_len)?;
    if end > packet.len() {
        return None;
    }
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != STUN_MAGIC_COOKIE || &packet[8..20] != tx_id {
        return None;
    }

    let mut pos = 20usize;
    let mut fallback: Option<String> = None;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let attr_len = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        if (attr_type == 0x0020 || attr_type == 0x0001) && attr_len >= 8 {
            let family = packet[pos + 1];
            let xor = attr_type == 0x0020;
            let addr = match family {
                0x01 => {
                    let mut raw = [0u8; 4];
                    for i in 0..4 {
                        raw[i] = if xor {
                            packet[pos + 4 + i] ^ packet[4 + i]
                        } else {
                            packet[pos + 4 + i]
                        };
                    }
                    Some(IpAddr::V4(Ipv4Addr::from(raw)).to_string())
                }
                0x02 if attr_len >= 20 => {
                    let mut mask = [0u8; 16];
                    mask[0..4].copy_from_slice(&packet[4..8]);
                    mask[4..16].copy_from_slice(tx_id);
                    let mut raw = [0u8; 16];
                    for i in 0..16 {
                        raw[i] = if xor {
                            packet[pos + 4 + i] ^ mask[i]
                        } else {
                            packet[pos + 4 + i]
                        };
                    }
                    Some(IpAddr::V6(Ipv6Addr::from(raw)).to_string())
                }
                _ => None,
            };
            if let Some(ip) = addr {
                if xor {
                    return Some(ip);
                }
                if fallback.is_none() {
                    fallback = Some(ip);
                }
            }
        }
        pos += (attr_len + 3) & !3;
    }
    fallback
}

fn now_epoch_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn build_client(proxy_port: Option<u16>, timeout: Duration) -> Option<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_millis(2500))
        .timeout(timeout);
    if let Some(port) = proxy_port.filter(|&p| p > 0) {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).ok()?;
        b = b.proxy(proxy);
    }
    b.build().ok()
}

async fn read_body_capped(mut resp: reqwest::Response, max_bytes: usize) -> Option<String> {
    let mut out = Vec::with_capacity(max_bytes.min(8192));
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remain = max_bytes.saturating_sub(out.len());
        if remain == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..chunk.len().min(remain)]);
    }
    String::from_utf8(out).ok()
}

async fn query_stun_server(host: &str, port: u16) -> Option<String> {
    let host_owned = host.to_owned();
    let target: SocketAddr = tokio::task::spawn_blocking(move || {
        (host_owned.as_str(), port)
            .to_socket_addrs()
            .ok()?
            .find(|sa| !is_disallowed_ssrf_ip(sa.ip()))
    })
    .await
    .ok()??;

    let mut tx_id = [0u8; 12];
    rand::rng().fill_bytes(&mut tx_id);
    let req = build_stun_binding_request(tx_id);

    let bind_addr: SocketAddr = if target.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    sock.send_to(&req, target).await.ok()?;
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_millis(2000), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    parse_stun_mapped_address(&buf[..n], &tx_id)
}

pub async fn fetch_exit_ip_info(proxy_port: Option<u16>) -> Option<ExitIpInfo> {
    let use_proxy = proxy_port.is_some_and(|p| p > 0);
    let client = build_client(proxy_port, Duration::from_secs(4))?;
    for url in ["https://ipwho.is/", "https://api.ip.sb/geoip"] {
        let Ok(uri) = validate_subscription_uri(url, false, use_proxy) else {
            continue;
        };
        let Ok(resp) = client
            .get(uri.as_str())
            .header("User-Agent", format!("ASTAT/{APP_VERSION} (Windows)"))
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Some(body) = read_body_capped(resp, MAX_JSON_BODY_BYTES).await else {
            continue;
        };
        let Ok(obj) = serde_json::from_str::<Value>(&body) else {
            continue;
        };
        let ip = obj
            .get("ip")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_owned();
        if ip.is_empty() {
            continue;
        }
        let cc = obj
            .get("country_code")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty());
        let isp = obj
            .get("connection")
            .and_then(|c| c.get("isp"))
            .or_else(|| obj.get("isp"))
            .or_else(|| obj.get("organization"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(redact_public_ips);
        return Some(ExitIpInfo {
            ip,
            country_code: cc,
            isp,
            checked_at_epoch_sec: now_epoch_sec(),
        });
    }
    None
}

async fn fetch_ip_from_endpoint(url: &str, proxy_port: Option<u16>) -> Option<String> {
    let use_proxy = proxy_port.is_some_and(|p| p > 0);
    let uri = validate_subscription_uri(url, false, use_proxy).ok()?;
    let client = build_client(proxy_port, Duration::from_secs(3))?;
    let resp = client
        .get(uri.as_str())
        .header("User-Agent", format!("ASTAT/{APP_VERSION} (Windows)"))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = read_body_capped(resp, MAX_JSON_BODY_BYTES).await?;
    let obj: Value = serde_json::from_str(&body).ok()?;
    obj.get("ip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

async fn check_http_service(
    id: &str,
    label: &str,
    category: &str,
    url: &str,
    proxy_port: Option<u16>,
) -> ServiceCheck {
    let use_proxy = proxy_port.is_some_and(|p| p > 0);
    let start = Instant::now();
    let res = async {
        let uri = validate_subscription_uri(url, false, use_proxy).ok()?;
        let client = build_client(proxy_port, Duration::from_millis(2600))?;
        let resp = client
            .get(uri.as_str())
            .header("User-Agent", format!("ASTAT/{APP_VERSION} (Windows)"))
            .send()
            .await
            .ok()?;
        Some(resp.status().as_u16())
    }
    .await;
    match res {
        Some(code) => {
            let ok = is_reachable_http_code(code);
            let ms = start.elapsed().as_millis().max(1) as i32;
            ServiceCheck {
                id: id.into(),
                label: label.into(),
                category: category.into(),
                reachable: ok,
                latency_ms: ok.then_some(ms),
                detail: format!("HTTP {code}"),
            }
        }
        None => ServiceCheck {
            id: id.into(),
            label: label.into(),
            category: category.into(),
            reachable: false,
            latency_ms: None,
            detail: "Недоступно".into(),
        },
    }
}

async fn check_telegram(proxy_port: Option<u16>) -> ServiceCheck {
    let web = check_http_service("telegram", "Telegram", "global", "https://core.telegram.org/", proxy_port).await;
    if web.reachable || proxy_port.is_some() {
        return web;
    }
    let start = Instant::now();
    let ok = tokio::time::timeout(
        Duration::from_millis(1500),
        TcpStream::connect("149.154.167.50:443"),
    )
    .await
    .is_ok_and(|r| r.is_ok());
    if ok {
        ServiceCheck {
            id: "telegram".into(),
            label: "Telegram".into(),
            category: "global".into(),
            reachable: true,
            latency_ms: Some(start.elapsed().as_millis().max(1) as i32),
            detail: "DC2 TCP ok".into(),
        }
    } else {
        web
    }
}

async fn check_all_services(proxy_port: Option<u16>) -> Vec<ServiceCheck> {
    let (a, b, c, d, e, f, g) = tokio::join!(
        check_http_service("gosuslugi", "Госуслуги", "ru", "https://esia.gosuslugi.ru/", proxy_port),
        check_http_service("yandex", "Яндекс", "ru", "https://ya.ru/generate_204", proxy_port),
        check_http_service("vk", "VK", "ru", "https://vk.com/", proxy_port),
        check_http_service("youtube", "YouTube", "global", "https://www.youtube.com/generate_204", proxy_port),
        check_http_service("discord", "Discord", "global", "https://discord.com/api/v10/gateway", proxy_port),
        check_http_service("github", "GitHub", "global", "https://api.github.com/", proxy_port),
        check_telegram(proxy_port),
    );
    vec![a, b, c, d, e, f, g]
}

async fn measure_ping_jitter_loss(proxy_port: Option<u16>) -> (Option<i32>, Option<i32>, i32) {
    let use_proxy = proxy_port.is_some_and(|p| p > 0);
    let Ok(uri) = validate_subscription_uri("https://cp.cloudflare.com/generate_204", false, use_proxy) else {
        return (None, None, 100);
    };
    let Some(client) = build_client(proxy_port, Duration::from_millis(2500)) else {
        return (None, None, 100);
    };
    // Warm-up handshake.
    let _ = client.head(uri.as_str()).send().await;

    let probes = 5i32;
    let mut samples = Vec::new();
    let mut losses = 0i32;
    for i in 0..probes {
        let start = Instant::now();
        let ok = client
            .head(uri.as_str())
            .send()
            .await
            .is_ok_and(|r| (200..=399).contains(&r.status().as_u16()) || r.status().as_u16() == 405);
        if ok {
            samples.push(start.elapsed().as_millis().max(1) as i32);
        } else {
            losses += 1;
        }
        if i + 1 < probes {
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    }
    let loss_pct = (losses * 100) / probes;
    if samples.is_empty() {
        return (None, None, loss_pct);
    }
    let avg = (samples.iter().map(|&x| x as f64).sum::<f64>() / samples.len() as f64).round() as i32;
    let jitter = if samples.len() >= 2 {
        let sum_diff: i32 = samples.windows(2).map(|w| (w[0] - w[1]).abs()).sum();
        sum_diff / (samples.len() as i32 - 1)
    } else {
        0
    };
    (Some(avg), Some(jitter), loss_pct)
}

async fn measure_download_mbps(proxy_port: Option<u16>) -> Option<f64> {
    let use_proxy = proxy_port.is_some_and(|p| p > 0);
    let uri = validate_subscription_uri("https://speed.cloudflare.com/__down?bytes=5000000", false, use_proxy).ok()?;
    let client = build_client(proxy_port, Duration::from_secs(4))?;
    let start = Instant::now();
    let deadline = start + Duration::from_millis(2600);
    let mut resp = client
        .get(uri.as_str())
        .header("User-Agent", format!("ASTAT/{APP_VERSION} (Windows)"))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let mut total = 0usize;
    while Instant::now() < deadline && total < MAX_DOWNLOAD_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => total += chunk.len(),
            _ => break,
        }
    }
    if total < 16_384 {
        return None;
    }
    let secs = start.elapsed().as_secs_f64().max(0.10);
    let mbps = (total as f64 * 8.0) / (secs * 1_000_000.0);
    Some((mbps * 10.0).round() / 10.0)
}

async fn measure_upload_mbps(proxy_port: Option<u16>) -> Option<f64> {
    let use_proxy = proxy_port.is_some_and(|p| p > 0);
    let uri = validate_subscription_uri("https://speed.cloudflare.com/__up", false, use_proxy).ok()?;
    let client = build_client(proxy_port, Duration::from_secs(4))?;
    let mut payload = vec![0u8; UPLOAD_BYTES];
    rand::rng().fill_bytes(&mut payload);
    let len = payload.len();
    let start = Instant::now();
    let resp = client
        .post(uri.as_str())
        .header("Content-Type", "application/octet-stream")
        .header("User-Agent", format!("ASTAT/{APP_VERSION} (Windows)"))
        .body(payload)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let secs = start.elapsed().as_secs_f64().max(0.08);
    let mbps = (len as f64 * 8.0) / (secs * 1_000_000.0);
    Some((mbps * 10.0).round() / 10.0)
}

pub async fn run_full_diagnostic(
    mode_label: &str,
    is_connected: bool,
    is_tun_mode: bool,
    proxy_port: Option<u16>,
    routing_mode: RoutingMode,
    mut on_progress: impl FnMut(i32, &str),
) -> (PulseSample, PulseVerdict) {
    let active_proxy = if is_connected { proxy_port } else { None };
    on_progress(15, "Определение Exit IP и региона…");
    let exit_info = fetch_exit_ip_info(active_proxy).await;

    on_progress(35, "Проверка STUN / IPv6 утечек…");
    let stun_enabled = !is_connected || is_tun_mode;
    let (ipv4_opt, ipv6, stun_cf, stun_g) = tokio::join!(
        async {
            if let Some(ref e) = exit_info {
                Some(e.ip.clone())
            } else {
                fetch_ip_from_endpoint("https://api.ipify.org?format=json", active_proxy).await
            }
        },
        fetch_ip_from_endpoint("https://api6.ipify.org?format=json", active_proxy),
        async {
            if stun_enabled {
                query_stun_server("stun.cloudflare.com", 3478).await
            } else {
                None
            }
        },
        async {
            if stun_enabled {
                query_stun_server("stun.l.google.com", 19302).await
            } else {
                None
            }
        },
    );

    on_progress(55, "Замер пинга, джиттера и потерь…");
    let (ping_ms, jitter_ms, loss_pct) = measure_ping_jitter_loss(active_proxy).await;

    on_progress(72, "Замер скорости канала…");
    let down_mbps = measure_download_mbps(active_proxy).await;
    let up_mbps = measure_upload_mbps(active_proxy).await;

    on_progress(88, "Проверка сервисов РФ и Global…");
    let services = check_all_services(active_proxy).await;

    let mut stun_ips = Vec::new();
    for ip in [stun_cf, stun_g].into_iter().flatten() {
        if !stun_ips.contains(&ip) {
            stun_ips.push(ip);
        }
    }
    let known_egress: Vec<&str> = [ipv4_opt.as_deref(), ipv6.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    let has_leak = is_connected
        && is_tun_mode
        && !known_egress.is_empty()
        && stun_ips.iter().any(|s| !known_egress.contains(&s.as_str()));
    let dns_leak_warning = is_connected
        && is_tun_mode
        && ((ipv4_opt.is_none() && !stun_ips.is_empty())
            || (ipv4_opt.is_some() && stun_ips.is_empty()));

    let leak_audit = LeakAuditResult {
        ipv4: ipv4_opt,
        ipv6,
        stun_ips,
        has_leak,
        dns_leak_warning,
        services: services.clone(),
        checked_at_epoch_sec: now_epoch_sec(),
    };

    let sample = PulseSample {
        timestamp_epoch: now_epoch_sec(),
        mode_label: mode_label.to_owned(),
        country_code: exit_info.as_ref().and_then(|e| e.country_code.clone()),
        isp: exit_info.as_ref().and_then(|e| e.isp.clone()),
        is_ru: exit_info
            .as_ref()
            .and_then(|e| e.country_code.as_deref())
            == Some("RU"),
        ping_ms,
        jitter_ms,
        packet_loss_pct: loss_pct,
        download_mbps: down_mbps,
        upload_mbps: up_mbps,
        services,
    };

    on_progress(98, "Формирование отчёта…");
    let verdict = compute_verdict(&sample, &leak_audit, routing_mode);
    (sample, verdict)
}

pub fn compute_verdict(
    sample: &PulseSample,
    leak_audit: &LeakAuditResult,
    routing_mode: RoutingMode,
) -> PulseVerdict {
    let global_total = sample.services.iter().filter(|s| s.category == "global").count();
    let global_ok = sample
        .services
        .iter()
        .filter(|s| s.category == "global" && s.reachable)
        .count();
    let ru_total = sample.services.iter().filter(|s| s.category == "ru").count();
    let ru_ok = sample
        .services
        .iter()
        .filter(|s| s.category == "ru" && s.reachable)
        .count();

    let unlock_score = if global_total > 0 {
        4.0 * (global_ok as f64 / global_total as f64)
    } else {
        4.0
    };
    let speed_score = match sample.download_mbps {
        Some(dl) => (dl / 25.0).clamp(0.25, 1.0) * 2.5,
        None => 1.0,
    };
    let mut latency_score = 2.0;
    match sample.ping_ms {
        None => latency_score -= 1.0,
        Some(p) if p > 140 => latency_score -= ((p - 140) as f64 / 180.0).min(0.8),
        Some(_) => {}
    }
    if sample.jitter_ms.unwrap_or(0) > 35 {
        latency_score -= 0.4;
    }
    if sample.packet_loss_pct > 0 {
        latency_score -= (sample.packet_loss_pct as f64 / 40.0).min(0.8);
    }
    latency_score = latency_score.clamp(0.0, 2.0);

    let leak_penalty = if leak_audit.has_leak {
        1.5
    } else if leak_audit.dns_leak_warning {
        0.5
    } else {
        0.0
    };
    let ru_score = if routing_mode == RoutingMode::AllExceptRu && ru_total > 0 {
        1.5 * (ru_ok as f64 / ru_total as f64)
    } else {
        1.5
    };

    let raw_score = (unlock_score + speed_score + latency_score + ru_score - leak_penalty).clamp(0.0, 10.0);
    let score = (raw_score * 10.0).round() / 10.0;
    let grade = if score >= 8.5 {
        "Отлично"
    } else if score >= 6.8 {
        "Хорошо"
    } else if score >= 4.5 {
        "Средне"
    } else {
        "Требует настройки"
    };

    let mut findings = Vec::new();
    if leak_audit.has_leak {
        findings.push("Обнаружено расхождение STUN UDP и внешнего IP — возможна утечка.".into());
    } else if leak_audit.dns_leak_warning {
        findings.push("Внимание: STUN/IP ответ неполный — проверьте Kill Switch и DNS.".into());
    } else {
        findings.push("Утечек STUN/IP не выявлено.".into());
    }
    if global_total > 0 && global_ok == global_total {
        findings.push(format!("Все {global_total} глобальных сервиса доступны."));
    } else {
        let blocked: Vec<&str> = sample
            .services
            .iter()
            .filter(|s| s.category == "global" && !s.reachable)
            .map(|s| s.label.as_str())
            .collect();
        if !blocked.is_empty() {
            findings.push(format!("Недоступны: {}.", blocked.join(", ")));
        }
    }
    if sample.packet_loss_pct > 0 {
        findings.push(format!("Потери пакетов: {}%.", sample.packet_loss_pct));
    }

    let headline = if leak_audit.has_leak {
        "Внимание: возможна утечка STUN"
    } else if score >= 8.5 {
        "Канал работает отлично"
    } else if score >= 6.8 {
        "Маршрут стабилен"
    } else {
        "Есть проблемы с откликом или доступом"
    };
    let ping_str = sample
        .ping_ms
        .map(|p| p.to_string())
        .unwrap_or_else(|| "—".into());
    let jitter_str = sample
        .jitter_ms
        .map(|j| j.to_string())
        .unwrap_or_else(|| "—".into());
    let summary = format!(
        "{grade} ({score:.1}/10): Global {global_ok}/{global_total} · RU {ru_ok}/{ru_total} · {ping_str} мс · джиттер {jitter_str} мс"
    );

    let mut report = String::new();
    report.push_str(&format!(
        "ASTAT Pulse v{APP_VERSION} ({APP_CODENAME}) — Обезличенный отчёт\n"
    ));
    report.push_str(&format!("Оценка: {score:.1}/10 ({grade})\n"));
    report.push_str(&format!(
        "Режим: {} | Регион выхода: {}\n",
        sample.mode_label,
        sample.country_code.as_deref().unwrap_or("—")
    ));
    let dl_str = sample
        .download_mbps
        .map(|v| format!("{v}"))
        .unwrap_or_else(|| "—".into());
    let ul_str = sample
        .upload_mbps
        .map(|v| format!("{v}"))
        .unwrap_or_else(|| "—".into());
    report.push_str(&format!(
        "Download: {dl_str} Mbps | Upload: {ul_str} Mbps | Ping: {ping_str} ms | Jitter: {jitter_str} ms | Loss: {}%\n",
        sample.packet_loss_pct
    ));
    report.push_str(&format!(
        "STUN leak: {} | DNS warning: {}\n",
        if leak_audit.has_leak { "YES" } else { "NO" },
        if leak_audit.dns_leak_warning { "YES" } else { "NO" }
    ));
    let svc_line: Vec<String> = sample
        .services
        .iter()
        .map(|s| {
            if s.reachable {
                format!("{}: OK ({} ms)", s.label, s.latency_ms.unwrap_or(0))
            } else {
                format!("{}: {}", s.label, s.detail)
            }
        })
        .collect();
    report.push_str(&format!("Сервисы: {}\n", svc_line.join(" | ")));
    for f in &findings {
        report.push_str(&format!("- {f}\n"));
    }

    PulseVerdict {
        score,
        grade: grade.into(),
        headline: headline.into(),
        summary,
        findings,
        leak_audit: Some(leak_audit.clone()),
        anonymized_report: redact_public_ips(report.trim()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_request_and_xor_mapped_ipv4_parse() {
        let tx = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_stun_binding_request(tx);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&req[8..20], &tx);

        // Craft valid Binding Success Response with XOR-MAPPED-ADDRESS 203.0.113.42
        let ip = [203u8, 0, 113, 42];
        let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x0101u16.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes()); // attr hdr(4) + val(8)
        resp.extend_from_slice(&cookie);
        resp.extend_from_slice(&tx);
        resp.extend_from_slice(&0x0020u16.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0); // reserved
        resp.push(0x01); // IPv4
        resp.extend_from_slice(&[0x12, 0x34]); // xport
        for i in 0..4 {
            resp.push(ip[i] ^ cookie[i]);
        }
        assert_eq!(parse_stun_mapped_address(&resp, &tx).as_deref(), Some("203.0.113.42"));
    }

    #[test]
    fn mask_ip_and_redaction() {
        assert_eq!(mask_ip(Some("203.0.113.42")), "203.•••.•••.42");
        assert_eq!(mask_ip(Some("2001:db8::1")), "2001:••••:••••");
        assert_eq!(mask_ip(None), "—");
        let red = redact_public_ips("egress 203.0.113.42 loopback 127.0.0.1");
        assert!(red.contains("[IP]"));
        assert!(red.contains("127.0.0.1"));
        assert!(is_reachable_http_code(204));
        assert!(is_reachable_http_code(429));
        assert!(!is_reachable_http_code(503));
    }
}
