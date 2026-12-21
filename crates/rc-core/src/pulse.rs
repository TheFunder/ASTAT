use std::time::{Duration, Instant};

use chrono::Local;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

use crate::{MIXED_PROXY_PORT, RoutingMode};

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PulseStage {
    #[default]
    Idle,
    RunningBaseline,
    RunningActive,
    Completed,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCheck {
    pub id: String,
    pub label: String,
    pub category: String,
    pub reachable: bool,
    pub latency_ms: Option<u32>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PulseSample {
    pub timestamp_epoch: i64,
    pub mode_label: String,
    pub country_code: Option<String>,
    pub isp: Option<String>,
    pub is_ru: bool,
    pub ping_ms: Option<u32>,
    pub jitter_ms: Option<u32>,
    pub packet_loss_pct: u8,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub services: Vec<ServiceCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PulseActionHint {
    pub id: String,
    pub label: String,
    pub action_kind: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PulseVerdict {
    pub score: f64,
    pub grade: String,
    pub headline: String,
    pub summary: String,
    pub speed_delta_pct: Option<i32>,
    pub ping_delta_ms: Option<i32>,
    pub unlocked_services: Vec<String>,
    pub ru_direct_ok: bool,
    pub findings: Vec<String>,
    pub hints: Vec<PulseActionHint>,
    pub anonymized_report: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PulseState {
    pub stage: PulseStage,
    pub progress_pct: u8,
    pub current_step: String,
    pub baseline: Option<PulseSample>,
    pub active: Option<PulseSample>,
    pub verdict: Option<PulseVerdict>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PulseProbeMode {
    DirectBaseline,
    LocalProxy,
    SystemTunOrZapret,
}

#[derive(Deserialize)]
struct IpWhoResp {
    #[serde(default)]
    country_code: Option<String>,
    #[serde(default)]
    connection: Option<IpWhoConn>,
}

#[derive(Deserialize)]
struct IpWhoConn {
    #[serde(default)]
    isp: Option<String>,
    #[serde(default)]
    org: Option<String>,
}

#[derive(Deserialize)]
struct IpSbResp {
    #[serde(default)]
    country_code: Option<String>,
    #[serde(default)]
    isp: Option<String>,
    #[serde(default)]
    organization: Option<String>,
}

fn build_probe_client(mode: PulseProbeMode) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent(format!("ASTAT/{}", crate::APP_VERSION))
        .connect_timeout(Duration::from_millis(2500))
        .timeout(Duration::from_secs(6));
    match mode {
        PulseProbeMode::DirectBaseline | PulseProbeMode::SystemTunOrZapret => {
            builder = builder.no_proxy();
        }
        PulseProbeMode::LocalProxy => {
            let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{MIXED_PROXY_PORT}"))
                .map_err(|e| format!("Ошибка конфигурации локального прокси: {e}"))?;
            builder = builder.proxy(proxy);
        }
    }
    builder
        .build()
        .map_err(|e| format!("Не удалось создать HTTP-клиент диагностики: {e}"))
}

async fn detect_geo_isp(client: &reqwest::Client) -> (Option<String>, Option<String>) {
    if let Ok(resp) = client
        .get("https://ipwho.is/")
        .timeout(Duration::from_secs(4))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(parsed) = resp.json::<IpWhoResp>().await {
                let cc = parsed
                    .country_code
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty());
                let isp = parsed
                    .connection
                    .and_then(|c| c.isp.or(c.org))
                    .map(|s| crate::runner::redact_sensitive(s.trim()))
                    .filter(|s| !s.is_empty());
                if cc.is_some() || isp.is_some() {
                    return (cc, isp);
                }
            }
        }
    }

    if let Ok(resp) = client
        .get("https://api.ip.sb/geoip")
        .timeout(Duration::from_secs(4))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(parsed) = resp.json::<IpSbResp>().await {
                let cc = parsed
                    .country_code
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty());
                let isp = parsed
                    .isp
                    .or(parsed.organization)
                    .map(|s| crate::runner::redact_sensitive(s.trim()))
                    .filter(|s| !s.is_empty());
                return (cc, isp);
            }
        }
    }

    (None, None)
}

async fn measure_ping_jitter_loss(
    client: &reqwest::Client,
    mode: PulseProbeMode,
    is_ru: bool,
) -> (Option<u32>, Option<u32>, u8) {
    const PROBES: usize = 5;
    let url = if mode == PulseProbeMode::DirectBaseline && is_ru {
        "https://ya.ru/generate_204"
    } else {
        "https://cp.cloudflare.com/generate_204"
    };

    // Discard cold DNS/TLS handshake so keep-alive probes measure true RTT.
    let _ = client.head(url).timeout(Duration::from_millis(1500)).send().await;

    let mut samples: Vec<u32> = Vec::with_capacity(PROBES);
    let mut losses = 0usize;

    for idx in 0..PROBES {
        let start = Instant::now();
        let ok = match client
            .head(url)
            .timeout(Duration::from_millis(1500))
            .send()
            .await
        {
            Ok(resp) => {
                let code = resp.status().as_u16();
                code < 500 && !matches!(code, 403 | 451)
            }
            Err(_) => false,
        };
        if ok {
            samples.push(start.elapsed().as_millis().max(1) as u32);
        } else {
            losses += 1;
        }
        if idx + 1 < PROBES {
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    }

    let loss_pct = ((losses * 100) / PROBES) as u8;
    if samples.is_empty() {
        return (None, None, loss_pct);
    }
    let avg = (samples.iter().map(|&v| v as u64).sum::<u64>() / samples.len() as u64) as u32;
    let jitter = if samples.len() >= 2 {
        let sum_diff: u64 = samples
            .windows(2)
            .map(|w| w[0].abs_diff(w[1]) as u64)
            .sum();
        Some((sum_diff / (samples.len() - 1) as u64) as u32)
    } else {
        Some(0)
    };
    (Some(avg), jitter, loss_pct)
}

async fn download_stream(client: &reqwest::Client, url: &str, max_dur: Duration) -> u64 {
    let start = Instant::now();
    let Ok(mut resp) = client.get(url).timeout(Duration::from_millis(3200)).send().await else {
        return 0;
    };
    if !resp.status().is_success() {
        return 0;
    }
    let mut total_bytes: u64 = 0;
    const MAX_STREAM_BYTES: u64 = 50 * 1024 * 1024;
    while start.elapsed() < max_dur && total_bytes < MAX_STREAM_BYTES {
        let remaining = max_dur.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => total_bytes += chunk.len() as u64,
            _ => break,
        }
    }
    total_bytes
}

async fn download_parallel_mbps(client: &reqwest::Client, urls: &[&str], max_dur: Duration) -> Option<f64> {
    for &url in urls {
        let start = Instant::now();
        let (b1, b2, b3) = tokio::join!(
            download_stream(client, url, max_dur),
            download_stream(client, url, max_dur),
            download_stream(client, url, max_dur),
        );
        let total_bytes = b1 + b2 + b3;
        if total_bytes >= 32_768 {
            let secs = start.elapsed().as_secs_f64().max(0.10);
            let mbps = (total_bytes as f64 * 8.0) / (secs * 1_000_000.0);
            return Some((mbps * 10.0).round() / 10.0);
        }
    }
    None
}

async fn measure_download_mbps(
    client: &reqwest::Client,
    mode: PulseProbeMode,
    is_ru: bool,
) -> Option<f64> {
    let max_dur = Duration::from_millis(2500);
    if mode == PulseProbeMode::DirectBaseline && is_ru {
        download_parallel_mbps(
            client,
            &[
                "https://mirror.yandex.ru/debian/ls-lR.gz",
                "https://speedtest.selectel.ru/10MB",
                "https://speed.cloudflare.com/__down?bytes=10000000",
            ],
            max_dur,
        )
        .await
    } else {
        download_parallel_mbps(
            client,
            &[
                "https://speed.cloudflare.com/__down?bytes=10000000",
                "https://mirror.yandex.ru/debian/ls-lR.gz",
            ],
            max_dur,
        )
        .await
    }
}

async fn upload_stream(client: &reqwest::Client, url: &str, payload: Vec<u8>) -> u64 {
    let len = payload.len() as u64;
    let Ok(resp) = client
        .post(url)
        .body(payload)
        .timeout(Duration::from_millis(2500))
        .send()
        .await
    else {
        return 0;
    };
    if resp.status().is_success() { len } else { 0 }
}

async fn measure_upload_mbps(client: &reqwest::Client) -> Option<f64> {
    const PAYLOAD_BYTES: usize = 1024 * 1024;
    for url in ["https://speed.cloudflare.com/__up", "https://httpbin.org/post"] {
        let p1 = vec![b'A'; PAYLOAD_BYTES];
        let p2 = vec![b'A'; PAYLOAD_BYTES];
        let start = Instant::now();
        let (b1, b2) = tokio::join!(
            upload_stream(client, url, p1),
            upload_stream(client, url, p2),
        );
        let total = b1 + b2;
        if total > 0 {
            let secs = start.elapsed().as_secs_f64().max(0.08);
            let mbps = (total as f64 * 8.0) / (secs * 1_000_000.0);
            return Some((mbps * 10.0).round() / 10.0);
        }
    }
    None
}

fn is_http_service_reachable(code: u16) -> bool {
    code < 500 && !matches!(code, 403 | 451)
}

async fn check_http_service(
    client: &reqwest::Client,
    id: &str,
    label: &str,
    category: &str,
    url: &str,
) -> ServiceCheck {
    let start = Instant::now();
    match client
        .get(url)
        .timeout(Duration::from_millis(3500))
        .send()
        .await
    {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let reachable = is_http_service_reachable(code);
            let detail = match code {
                403 => "Заблокировано (HTTP 403)".to_string(),
                451 => "Ограничено (HTTP 451)".to_string(),
                _ => format!("HTTP {code}"),
            };
            ServiceCheck {
                id: id.to_string(),
                label: label.to_string(),
                category: category.to_string(),
                reachable,
                latency_ms: reachable.then(|| start.elapsed().as_millis().max(1) as u32),
                detail,
            }
        }
        Err(e) => ServiceCheck {
            id: id.to_string(),
            label: label.to_string(),
            category: category.to_string(),
            reachable: false,
            latency_ms: None,
            detail: if e.is_timeout() {
                "Таймаут".to_string()
            } else {
                "Недоступно".to_string()
            },
        },
    }
}

async fn check_telegram_service(client: &reqwest::Client, mode: PulseProbeMode) -> ServiceCheck {
    let web = check_http_service(
        client,
        "telegram",
        "Telegram",
        "global",
        "https://core.telegram.org/",
    )
    .await;
    if web.reachable || mode == PulseProbeMode::LocalProxy {
        return web;
    }
    let start = Instant::now();
    let dc_ok = tokio::time::timeout(
        Duration::from_millis(2500),
        TcpStream::connect("149.154.167.50:443"),
    )
    .await
    .is_ok_and(|r| r.is_ok());
    if dc_ok {
        ServiceCheck {
            id: "telegram".to_string(),
            label: "Telegram".to_string(),
            category: "global".to_string(),
            reachable: true,
            latency_ms: Some(start.elapsed().as_millis().max(1) as u32),
            detail: "DC2 TCP ok".to_string(),
        }
    } else {
        web
    }
}

async fn check_all_services(client: &reqwest::Client, mode: PulseProbeMode) -> Vec<ServiceCheck> {
    let (r1, r2, r3, g1, g2, g3, g4) = tokio::join!(
        check_http_service(client, "gosuslugi", "Госуслуги", "ru", "https://esia.gosuslugi.ru/"),
        check_http_service(client, "yandex", "Яндекс", "ru", "https://ya.ru/generate_204"),
        check_http_service(client, "vk", "VK", "ru", "https://vk.com/"),
        check_http_service(client, "youtube", "YouTube", "global", "https://www.youtube.com/generate_204"),
        check_http_service(client, "discord", "Discord", "global", "https://discord.com/api/v10/gateway"),
        check_http_service(client, "github", "GitHub", "global", "https://api.github.com/"),
        check_telegram_service(client, mode),
    );
    vec![r1, r2, r3, g1, g2, g3, g4]
}

pub async fn run_pulse_sample<F>(
    mode: PulseProbeMode,
    mode_label: String,
    mut on_progress: F,
) -> Result<PulseSample, String>
where
    F: FnMut(u8, &str),
{
    let client = build_probe_client(mode)?;
    on_progress(12, "Определение маршрута и провайдера...");
    let (country_code, isp) = detect_geo_isp(&client).await;
    let is_ru = country_code.as_deref() == Some("RU");

    on_progress(32, "Замер пинга, джиттера и потерь пакетов...");
    let (ping_ms, jitter_ms, packet_loss_pct) =
        measure_ping_jitter_loss(&client, mode, is_ru).await;

    on_progress(54, "Замер скорости загрузки и отдачи...");
    let download_mbps = measure_download_mbps(&client, mode, is_ru).await;
    let upload_mbps = measure_upload_mbps(&client).await;

    on_progress(82, "Проверка доступности сервисов РФ и Global...");
    let services = check_all_services(&client, mode).await;
    on_progress(96, "Формирование профиля канала...");

    Ok(PulseSample {
        timestamp_epoch: Local::now().timestamp(),
        mode_label,
        country_code,
        isp,
        is_ru,
        ping_ms,
        jitter_ms,
        packet_loss_pct,
        download_mbps,
        upload_mbps,
        services,
    })
}

pub fn compute_pulse_verdict(
    baseline: Option<&PulseSample>,
    active: &PulseSample,
    routing_mode: RoutingMode,
    is_local_dpi: bool,
    telegram_dpi_enabled: bool,
) -> PulseVerdict {
    let global_total = active.services.iter().filter(|s| s.category == "global").count();
    let global_ok = active
        .services
        .iter()
        .filter(|s| s.category == "global" && s.reachable)
        .count();

    let ru_total = active.services.iter().filter(|s| s.category == "ru").count();
    let ru_ok = active
        .services
        .iter()
        .filter(|s| s.category == "ru" && s.reachable)
        .count();

    let unlocked_services: Vec<String> = active
        .services
        .iter()
        .filter(|s| s.category == "global" && s.reachable)
        .filter(|s| {
            baseline
                .and_then(|b| b.services.iter().find(|bs| bs.id == s.id))
                .is_none_or(|bs| !bs.reachable)
        })
        .map(|s| s.label.clone())
        .collect();

    // 1. Global unlock score: 0..4.0
    let unlock_score = if global_total > 0 {
        4.0 * (global_ok as f64 / global_total as f64)
    } else {
        4.0
    };

    // 2. Speed retention score: 0..2.5
    let speed_delta_pct = match (baseline.and_then(|b| b.download_mbps), active.download_mbps) {
        (Some(base), Some(act)) if base > 0.5 => {
            Some((((act - base) / base) * 100.0).round() as i32)
        }
        _ => None,
    };
    let speed_score = match (baseline.and_then(|b| b.download_mbps), active.download_mbps) {
        (Some(base), Some(act)) if base > 0.5 => {
            let ratio = (act / base).clamp(0.0, 1.2);
            if ratio >= 0.80 {
                2.5
            } else if ratio >= 0.50 {
                1.5 + ((ratio - 0.50) / 0.30) * 1.0
            } else {
                (ratio / 0.50) * 1.5
            }
        }
        (_, Some(act)) => ((act / 25.0).clamp(0.25, 1.0)) * 2.5,
        _ => 1.0,
    };

    // 3. Latency & stability: 0..2.0
    let ping_delta_ms = match (baseline.and_then(|b| b.ping_ms), active.ping_ms) {
        (Some(base), Some(act)) => Some(act as i32 - base as i32),
        _ => None,
    };
    let mut latency_score: f64 = 2.0;
    if let Some(delta) = ping_delta_ms {
        if delta > 40 {
            latency_score -= (((delta - 40) as f64) / 140.0).min(1.0);
        }
    } else if let Some(act_ping) = active.ping_ms {
        if act_ping > 140 {
            latency_score -= (((act_ping - 140) as f64) / 180.0).min(0.8);
        }
    } else {
        latency_score -= 1.0;
    }
    if active.jitter_ms.is_some_and(|j| j > 35) {
        latency_score -= 0.4;
    }
    if active.packet_loss_pct > 0 {
        latency_score -= ((active.packet_loss_pct as f64) / 40.0).min(0.8);
    }
    latency_score = latency_score.clamp(0.0, 2.0);

    // 4. RU direct preservation: 0..1.5
    let ru_in_ru = baseline.is_some_and(|b| b.is_ru) || active.is_ru;
    let avg_latency = |sample: &PulseSample, cat: &str| -> Option<u32> {
        let vals: Vec<u32> = sample
            .services
            .iter()
            .filter(|s| s.category == cat && s.reachable)
            .filter_map(|s| s.latency_ms)
            .collect();
        if vals.is_empty() {
            None
        } else {
            Some((vals.iter().map(|&v| v as u64).sum::<u64>() / vals.len() as u64) as u32)
        }
    };
    let ru_latency_jump = match (
        baseline.and_then(|b| avg_latency(b, "ru")),
        avg_latency(active, "ru"),
    ) {
        (Some(b), Some(a)) => a.saturating_sub(b),
        _ => 0,
    };
    let ru_direct_ok = if !ru_in_ru {
        true
    } else {
        ru_total > 0 && ru_ok == ru_total && ru_latency_jump <= 120
    };
    let ru_score = if !ru_in_ru {
        1.5
    } else if ru_total > 0 {
        let base_ru = 1.5 * (ru_ok as f64 / ru_total as f64);
        if ru_latency_jump > 120 {
            (base_ru - 0.5).max(0.0)
        } else {
            base_ru
        }
    } else {
        1.5
    };

    let raw_score = (unlock_score + speed_score + latency_score + ru_score).clamp(0.0, 10.0);
    let score = (raw_score * 10.0).round() / 10.0;

    let grade = if score >= 8.5 {
        "Отлично".to_string()
    } else if score >= 6.8 {
        "Хорошо".to_string()
    } else if score >= 4.5 {
        "Средне".to_string()
    } else {
        "Требует настройки".to_string()
    };

    let mut findings = Vec::new();
    if global_ok == global_total && global_total > 0 {
        findings.push(format!("Все {global_total} глобальных сервиса доступны."));
    } else {
        let blocked: Vec<&str> = active
            .services
            .iter()
            .filter(|s| s.category == "global" && !s.reachable)
            .map(|s| s.label.as_str())
            .collect();
        if !blocked.is_empty() {
            findings.push(format!("Недоступны сервисы: {}.", blocked.join(", ")));
        }
    }

    if !unlocked_services.is_empty() {
        findings.push(format!(
            "Разблокировано маршрутом: {}.",
            unlocked_services.join(", ")
        ));
    }

    if let Some(delta) = speed_delta_pct {
        if delta < -35 {
            findings.push(format!("Скорость загрузки снизилась на {}% относительно эталона.", -delta));
        } else if delta >= -15 {
            findings.push("Скорость канала сохранена близкой к прямому подключению.".to_string());
        }
    }

    if let Some(pdelta) = ping_delta_ms {
        if pdelta > 80 {
            findings.push(format!("Задержка выросла на +{pdelta} ms относительно прямого канала."));
        }
    }
    if active.packet_loss_pct > 0 {
        findings.push(format!("Зафиксированы потери пакетов: {}%.", active.packet_loss_pct));
    }

    if ru_in_ru {
        if ru_direct_ok {
            findings.push("Сервисы РФ (Госуслуги, Яндекс, VK) отвечают напрямую без задержек.".to_string());
        } else {
            findings.push("Замечена деградация доступа к сервисам РФ — проверьте «Умный обход (Без РФ)».".to_string());
        }
    }

    let mut hints = Vec::new();
    let tg_blocked = active
        .services
        .iter()
        .any(|s| s.id == "telegram" && !s.reachable);

    if (global_ok < global_total || speed_delta_pct.is_some_and(|d| d <= -45) || ping_delta_ms.is_some_and(|d| d >= 130))
        && !is_local_dpi
    {
        hints.push(PulseActionHint {
            id: "switch_node".to_string(),
            label: "Сменить сервер или протокол".to_string(),
            action_kind: "switch_node".to_string(),
        });
    }
    if ru_in_ru && !ru_direct_ok && routing_mode != RoutingMode::AllExceptRu {
        hints.push(PulseActionHint {
            id: "enable_smart_ru".to_string(),
            label: "Включить «Умный обход (Без РФ)»".to_string(),
            action_kind: "enable_smart_ru".to_string(),
        });
    }
    if is_local_dpi && tg_blocked && !telegram_dpi_enabled {
        hints.push(PulseActionHint {
            id: "enable_telegram_dpi".to_string(),
            label: "Включить профиль Telegram DPI".to_string(),
            action_kind: "enable_telegram_dpi".to_string(),
        });
    }
    hints.push(PulseActionHint {
        id: "copy_report".to_string(),
        label: "Скопировать отчёт".to_string(),
        action_kind: "copy_report".to_string(),
    });

    let headline = if score >= 8.5 {
        "Канал работает на оптимальной скорости".to_string()
    } else if score >= 6.8 {
        "Маршрут стабилен, есть резерв для ускорения".to_string()
    } else if global_ok < global_total {
        "Часть глобальных сервисов недоступна".to_string()
    } else {
        "Высокая деградация скорости или отклика".to_string()
    };

    let summary = format!(
        "{grade} ({score:.1}/10): Global {global_ok}/{global_total}, RU {ru_ok}/{ru_total}{}{}.",
        speed_delta_pct
            .map(|d| format!(", скорость {d:+}%"))
            .unwrap_or_default(),
        ping_delta_ms
            .map(|d| format!(", пинг {d:+} ms"))
            .unwrap_or_default(),
    );

    let anonymized_report = format_anonymized_report(baseline, active, score, &grade, &findings);

    PulseVerdict {
        score,
        grade,
        headline,
        summary,
        speed_delta_pct,
        ping_delta_ms,
        unlocked_services,
        ru_direct_ok,
        findings,
        hints,
        anonymized_report,
    }
}

fn format_anonymized_report(
    baseline: Option<&PulseSample>,
    active: &PulseSample,
    score: f64,
    grade: &str,
    findings: &[String],
) -> String {
    let mut lines = vec![
        format!("ASTAT Pulse v{} — Обезличенный диагностический отчёт", crate::APP_VERSION),
        format!("Оценка канала: {score:.1}/10 ({grade})"),
        format!("Активный режим: {}", active.mode_label),
    ];
    if let Some(b) = baseline {
        lines.push(format!(
            "До (Прямой канал | {}): Download {} Mbps | Upload {} Mbps | Ping {} ms | Jitter {} ms | Loss {}%",
            b.country_code.as_deref().unwrap_or("??"),
            b.download_mbps.map(|v| format!("{v:.1}")).unwrap_or_else(|| "—".into()),
            b.upload_mbps.map(|v| format!("{v:.1}")).unwrap_or_else(|| "—".into()),
            b.ping_ms.map(|v| v.to_string()).unwrap_or_else(|| "—".into()),
            b.jitter_ms.map(|v| v.to_string()).unwrap_or_else(|| "—".into()),
            b.packet_loss_pct,
        ));
    }
    lines.push(format!(
        "После ({}): Download {} Mbps | Upload {} Mbps | Ping {} ms | Jitter {} ms | Loss {}%",
        active.mode_label,
        active.download_mbps.map(|v| format!("{v:.1}")).unwrap_or_else(|| "—".into()),
        active.upload_mbps.map(|v| format!("{v:.1}")).unwrap_or_else(|| "—".into()),
        active.ping_ms.map(|v| v.to_string()).unwrap_or_else(|| "—".into()),
        active.jitter_ms.map(|v| v.to_string()).unwrap_or_else(|| "—".into()),
        active.packet_loss_pct,
    ));
    let svc_summary: Vec<String> = active
        .services
        .iter()
        .map(|s| {
            format!(
                "{}: {}",
                s.label,
                if s.reachable {
                    s.latency_ms
                        .map(|ms| format!("OK ({ms} ms)"))
                        .unwrap_or_else(|| "OK".to_string())
                } else {
                    s.detail.clone()
                }
            )
        })
        .collect();
    lines.push(format!("Сервисы: {}", svc_summary.join(" | ")));
    if !findings.is_empty() {
        lines.push("Выводы:".to_string());
        for f in findings {
            lines.push(format!("- {f}"));
        }
    }
    crate::runner::redact_sensitive(&lines.join("\n"))
}

// ---------- RFC 5389 STUN UDP Binding Request + Leak Audit ----------

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Builds a minimal RFC 5389 20-byte STUN Binding Request with a random 12-byte transaction ID.
pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Parses `XOR-MAPPED-ADDRESS` (or fallback `MAPPED-ADDRESS`) from an RFC 5389 STUN Binding Response.
pub fn parse_stun_binding_response(pkt: &[u8], expected_tx_id: [u8; 12]) -> Option<std::net::IpAddr> {
    if pkt.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_BINDING_SUCCESS || cookie != STUN_MAGIC_COOKIE || pkt[8..20] != expected_tx_id {
        return None;
    }
    let end = (20 + msg_len).min(pkt.len());
    let mut offset = 20usize;
    let mut fallback: Option<std::net::IpAddr> = None;

    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let attr_len = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            break;
        }
        let val = &pkt[offset..offset + attr_len];
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 {
            match val[1] {
                0x01 if val.len() >= 8 => {
                    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                    let ip = std::net::Ipv4Addr::new(
                        val[4] ^ cookie_bytes[0],
                        val[5] ^ cookie_bytes[1],
                        val[6] ^ cookie_bytes[2],
                        val[7] ^ cookie_bytes[3],
                    );
                    return Some(std::net::IpAddr::V4(ip));
                }
                0x02 if val.len() >= 20 => {
                    let mut octs = [0u8; 16];
                    let mut mask = [0u8; 16];
                    mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                    mask[4..16].copy_from_slice(&expected_tx_id);
                    for i in 0..16 {
                        octs[i] = val[4 + i] ^ mask[i];
                    }
                    return Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octs)));
                }
                _ => {}
            }
        } else if attr_type == STUN_ATTR_MAPPED_ADDRESS && val.len() >= 8 && val[1] == 0x01 {
            let ip = std::net::Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            fallback = Some(std::net::IpAddr::V4(ip));
        }
        // Attributes are padded to 4-byte boundaries.
        offset += (attr_len + 3) & !3;
    }
    fallback
}

async fn probe_stun_server(addr: &str) -> Option<String> {
    let mut tx_id = [0u8; 12];
    getrandom::fill(&mut tx_id).ok()?;
    let req = build_stun_binding_request(tx_id);
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    tokio::time::timeout(Duration::from_millis(2000), sock.send_to(&req, addr))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_millis(2200), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    parse_stun_binding_response(&buf[..n], tx_id).map(|ip| ip.to_string())
}

async fn fetch_egress_ip(client: &reqwest::Client, url: &str) -> Option<String> {
    let resp = client.get(url).timeout(Duration::from_secs(4)).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.text().await.ok()?;
    let trimmed = text.trim();
    trimmed.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
}

pub async fn run_leak_audit(
    mode: PulseProbeMode,
    baseline_country: Option<String>,
    is_system_proxy: bool,
) -> Result<crate::LeakAuditResult, String> {
    let client = build_probe_client(mode)?;
    let (ipv4, ipv6, stun_cf, stun_g, services) = tokio::join!(
        fetch_egress_ip(&client, "https://api.ipify.org"),
        fetch_egress_ip(&client, "https://api64.ipify.org"),
        probe_stun_server("stun.cloudflare.com:3478"),
        probe_stun_server("stun.l.google.com:19302"),
        check_all_services(&client, mode),
    );
    let ipv6_only = ipv6.filter(|ip| ip.contains(':'));
    let mut stun_ips = Vec::new();
    for ip in [stun_cf, stun_g].into_iter().flatten() {
        if !stun_ips.contains(&ip) {
            stun_ips.push(ip);
        }
    }
    let stun_mismatch = ipv4
        .as_deref()
        .is_some_and(|v4| stun_ips.iter().any(|s| s != v4 && !s.contains(':')));
    let webrtc_risk = is_system_proxy || stun_mismatch;
    let (cur_cc, _) = detect_geo_isp(&client).await;
    let dns_leak_warning = baseline_country.as_deref() == Some("RU")
        && cur_cc.as_deref() == Some("RU")
        && mode != PulseProbeMode::DirectBaseline;
    let has_leak = stun_mismatch || dns_leak_warning || ipv6_only.is_some();

    let summary = if has_leak {
        let mut parts = Vec::new();
        if stun_mismatch {
            parts.push("STUN отличается от IPv4");
        }
        if ipv6_only.is_some() {
            parts.push("обнаружен внешний IPv6");
        }
        if dns_leak_warning {
            parts.push("выходной регион совпадает с эталонным (RU)");
        }
        format!("Внимание: {}.", parts.join(", "))
    } else if is_system_proxy {
        "System Proxy активен: UDP/WebRTC могут идти мимо прокси.".to_string()
    } else {
        "Утечек IPv4/IPv6/STUN не обнаружено.".to_string()
    };

    Ok(crate::LeakAuditResult {
        ipv4,
        ipv6: ipv6_only,
        stun_ips,
        dns_leak_warning,
        webrtc_risk,
        has_leak,
        summary,
        services,
        checked_at: Local::now().timestamp(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_service(id: &str, label: &str, cat: &str, ok: bool, ms: Option<u32>) -> ServiceCheck {
        ServiceCheck {
            id: id.to_string(),
            label: label.to_string(),
            category: cat.to_string(),
            reachable: ok,
            latency_ms: ms,
            detail: if ok { "HTTP 204".into() } else { "Таймаут".into() },
        }
    }

    fn mk_sample(mode: &str, is_ru: bool, ping: u32, down: f64, global_ok: bool, ru_ok: bool) -> PulseSample {
        PulseSample {
            timestamp_epoch: 1_700_000_000,
            mode_label: mode.to_string(),
            country_code: Some(if is_ru { "RU" } else { "SE" }.to_string()),
            isp: Some("TestISP".to_string()),
            is_ru,
            ping_ms: Some(ping),
            jitter_ms: Some(4),
            packet_loss_pct: 0,
            download_mbps: Some(down),
            upload_mbps: Some(down * 0.6),
            services: vec![
                mk_service("gosuslugi", "Госуслуги", "ru", ru_ok, ru_ok.then_some(25)),
                mk_service("yandex", "Яндекс", "ru", ru_ok, ru_ok.then_some(18)),
                mk_service("vk", "VK", "ru", ru_ok, ru_ok.then_some(22)),
                mk_service("youtube", "YouTube", "global", global_ok, global_ok.then_some(48)),
                mk_service("discord", "Discord", "global", global_ok, global_ok.then_some(52)),
                mk_service("github", "GitHub", "global", global_ok, global_ok.then_some(55)),
                mk_service("telegram", "Telegram", "global", global_ok, global_ok.then_some(44)),
            ],
        }
    }

    #[test]
    fn scores_optimal_tunnel_high_and_detects_unlocks() {
        let base = mk_sample("Прямой канал", true, 18, 100.0, false, true);
        let active = mk_sample("Tunnel (SE)", false, 45, 88.0, true, true);
        let verdict = compute_pulse_verdict(Some(&base), &active, RoutingMode::AllExceptRu, false, true);
        assert!(verdict.score >= 8.5, "expected high score, got {}", verdict.score);
        assert_eq!(verdict.grade, "Отлично");
        assert!(verdict.ru_direct_ok);
        assert_eq!(verdict.unlocked_services.len(), 4);
        assert!(!active.services.iter().any(|s| s.id == "sber"));
        assert!(!verdict.hints.iter().any(|h| h.action_kind == "switch_node"));
    }

    #[test]
    fn suggests_node_switch_on_severe_speed_drop_and_high_ping() {
        let base = mk_sample("Прямой канал", true, 15, 120.0, false, true);
        let active = mk_sample("Tunnel (Slow)", false, 240, 20.0, true, true);
        let verdict = compute_pulse_verdict(Some(&base), &active, RoutingMode::AllExceptRu, false, true);
        assert!(verdict.score < 7.5);
        assert!(verdict.hints.iter().any(|h| h.action_kind == "switch_node"));
    }

    #[test]
    fn suggests_smart_ru_and_telegram_dpi_when_appropriate() {
        let base = mk_sample("Прямой канал", true, 20, 90.0, false, true);
        let mut active = mk_sample("Zapret Local DPI", true, 22, 88.0, true, false);
        if let Some(tg) = active.services.iter_mut().find(|s| s.id == "telegram") {
            tg.reachable = false;
            tg.latency_ms = None;
        }
        let verdict = compute_pulse_verdict(Some(&base), &active, RoutingMode::Global, true, false);
        assert!(!verdict.ru_direct_ok);
        assert!(verdict.hints.iter().any(|h| h.action_kind == "enable_smart_ru"));
        assert!(verdict.hints.iter().any(|h| h.action_kind == "enable_telegram_dpi"));
        assert!(!verdict.anonymized_report.contains("192."));
    }

    #[test]
    fn treats_403_and_451_as_unreachable() {
        assert!(is_http_service_reachable(200));
        assert!(is_http_service_reachable(204));
        assert!(is_http_service_reachable(302));
        assert!(is_http_service_reachable(401));
        assert!(!is_http_service_reachable(403));
        assert!(!is_http_service_reachable(451));
        assert!(!is_http_service_reachable(502));
    }

    #[test]
    fn builds_and_parses_rfc5389_stun_binding_packets() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_stun_binding_request(tx);
        assert_eq!(req.len(), 20);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&req[8..20], &tx);

        // Craft XOR-MAPPED-ADDRESS response for 203.0.113.42
        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&tx);
        resp.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0x00);
        resp.push(0x01); // IPv4
        resp.extend_from_slice(&[0x12, 0x34]); // XORed port
        let cb = STUN_MAGIC_COOKIE.to_be_bytes();
        resp.extend_from_slice(&[203 ^ cb[0], 0 ^ cb[1], 113 ^ cb[2], 42 ^ cb[3]]);

        assert_eq!(
            parse_stun_binding_response(&resp, tx),
            Some("203.0.113.42".parse().unwrap())
        );
        // Wrong transaction ID rejected
        assert_eq!(parse_stun_binding_response(&resp, [0u8; 12]), None);
    }
}
