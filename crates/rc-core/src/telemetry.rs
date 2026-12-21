use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::{
    APP_VERSION, AppTrafficRow, ConnectionItem, GITHUB_REPO, LEGACY_GITHUB_REPO, UpdateInfo, paths,
};

#[derive(Debug, Deserialize)]
struct ClashConnectionsResp {
    #[serde(rename = "downloadTotal", default)]
    download_total: u64,
    #[serde(rename = "uploadTotal", default)]
    upload_total: u64,
    #[serde(default)]
    connections: Option<Vec<ClashConnection>>,
}

#[derive(Debug, Deserialize)]
struct ClashConnection {
    #[serde(default)]
    id: String,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    start: String,
    #[serde(default)]
    chains: Vec<String>,
    #[serde(default)]
    rule: String,
    #[serde(rename = "rulePayload", default)]
    rule_payload: String,
    metadata: Option<ClashMetadata>,
}

#[derive(Debug, Deserialize)]
struct ClashMetadata {
    #[serde(rename = "process", default)]
    process: String,
    #[serde(rename = "processPath", default)]
    process_path: String,
    #[serde(rename = "sourceIP", default)]
    source_ip: String,
    #[serde(rename = "destinationIP", default)]
    destination_ip: String,
    #[serde(rename = "destinationPort", default)]
    destination_port: String,
    #[serde(rename = "host", default)]
    host: String,
    #[serde(rename = "network", default)]
    network: String,
    #[serde(rename = "type", default)]
    conn_type: String,
}

#[derive(Default)]
pub struct TelemetryState {
    prev_down: u64,
    prev_up: u64,
    prev_at: Option<Instant>,
    /// Tracks `(process_name, last_download, last_upload)` per live Citrus connection ID.
    seen_conns: HashMap<String, (String, u64, u64)>,
    /// Cumulative session `(download_bytes, upload_bytes)` per resolved process name so closed connections never vanish.
    cumulative_apps: HashMap<String, (u64, u64)>,
}

pub struct TelemetrySample {
    pub download_bps: u64,
    pub upload_bps: u64,
    pub session_down: u64,
    pub session_up: u64,
    pub app_traffic: Vec<AppTrafficRow>,
    pub connections: Vec<ConnectionItem>,
}

fn resolve_conn_process_name(meta: Option<&ClashMetadata>) -> String {
    let Some(m) = meta else {
        return "Фоновые службы".to_string();
    };
    let proc_clean = m.process.trim();
    if !proc_clean.is_empty() {
        return proc_clean.to_string();
    }
    let path_clean = m.process_path.trim();
    if !path_clean.is_empty() {
        if let Some(fname) = std::path::Path::new(path_clean)
            .file_name()
            .and_then(|s| s.to_str())
        {
            if !fname.is_empty() {
                return fname.to_string();
            }
        }
    }
    if !m.conn_type.trim().is_empty() {
        format!("Сеть ({})", m.conn_type.trim())
    } else if !m.source_ip.trim().is_empty() {
        m.source_ip.trim().to_string()
    } else {
        "Фоновые службы".to_string()
    }
}

impl TelemetryState {
    pub fn reset(&mut self) {
        self.prev_down = 0;
        self.prev_up = 0;
        self.prev_at = None;
        self.seen_conns.clear();
        self.cumulative_apps.clear();
    }

    fn ingest_connections(&mut self, connections: &[ClashConnection]) -> Vec<AppTrafficRow> {
        let mut live_ids = HashSet::with_capacity(connections.len());
        let mut active_counts: HashMap<String, usize> = HashMap::new();

        for (idx, conn) in connections.iter().enumerate() {
            let name = resolve_conn_process_name(conn.metadata.as_ref());
            *active_counts.entry(name.clone()).or_insert(0) += 1;

            let cid = if conn.id.is_empty() {
                format!("anon-{idx}-{name}")
            } else {
                conn.id.clone()
            };
            live_ids.insert(cid.clone());

            let (d_delta, u_delta) = match self.seen_conns.get_mut(&cid) {
                Some((_, last_d, last_u)) => {
                    let dd = conn.download.saturating_sub(*last_d);
                    let du = conn.upload.saturating_sub(*last_u);
                    *last_d = conn.download;
                    *last_u = conn.upload;
                    (dd, du)
                }
                None => {
                    self.seen_conns
                        .insert(cid, (name.clone(), conn.download, conn.upload));
                    (conn.download, conn.upload)
                }
            };

            let tot = self.cumulative_apps.entry(name).or_insert((0, 0));
            tot.0 = tot.0.saturating_add(d_delta);
            tot.1 = tot.1.saturating_add(u_delta);
        }

        self.seen_conns.retain(|k, _| live_ids.contains(k));

        let mut app_traffic: Vec<AppTrafficRow> = self
            .cumulative_apps
            .iter()
            .filter_map(|(process_name, &(down_bytes, up_bytes))| {
                let active_connections = active_counts.get(process_name).copied().unwrap_or(0);
                if down_bytes == 0 && up_bytes == 0 && active_connections == 0 {
                    return None;
                }
                Some(AppTrafficRow {
                    process_name: process_name.clone(),
                    active_connections,
                    down_bytes,
                    up_bytes,
                })
            })
            .collect();

        app_traffic.sort_by(|a, b| {
            (b.down_bytes + b.up_bytes)
                .cmp(&(a.down_bytes + a.up_bytes))
                .then_with(|| b.active_connections.cmp(&a.active_connections))
                .then_with(|| a.process_name.cmp(&b.process_name))
        });
        if self.cumulative_apps.len() > 128 {
            let mut evict: Vec<(String, u64)> = self
                .cumulative_apps
                .iter()
                .filter(|(k, _)| active_counts.get(*k).copied().unwrap_or(0) == 0)
                .map(|(k, &(d, u))| (k.clone(), d.saturating_add(u)))
                .collect();
            evict.sort_by_key(|(_, total)| *total);
            let to_remove = self.cumulative_apps.len().saturating_sub(128);
            for (k, _) in evict.into_iter().take(to_remove) {
                self.cumulative_apps.remove(&k);
            }
        }
        app_traffic.truncate(24);
        app_traffic
    }

    pub async fn poll(
        &mut self,
        client: &reqwest::Client,
        api_addr: &str,
    ) -> Option<TelemetrySample> {
        let url = format!("http://{api_addr}/connections");
        let resp = client
            .get(&url)
            .bearer_auth(crate::clash_api_secret())
            .timeout(Duration::from_millis(450))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let data = resp.json::<ClashConnectionsResp>().await.ok()?;
        let now = Instant::now();

        let (down_bps, up_bps) = match self.prev_at {
            Some(prev) => {
                let dt = now.duration_since(prev).as_secs_f64().max(0.05);
                let d_down = data.download_total.saturating_sub(self.prev_down);
                let d_up = data.upload_total.saturating_sub(self.prev_up);
                ((d_down as f64 / dt) as u64, (d_up as f64 / dt) as u64)
            }
            None => (0, 0),
        };
        self.prev_down = data.download_total;
        self.prev_up = data.upload_total;
        self.prev_at = Some(now);

        let conns = data.connections.unwrap_or_default();
        let app_traffic = self.ingest_connections(&conns);
        let mut live_items: Vec<ConnectionItem> = conns
            .iter()
            .filter(|c| !c.id.is_empty())
            .take(120)
            .map(|c| {
                let m = c.metadata.as_ref();
                let process = resolve_conn_process_name(m);
                let host = m
                    .map(|mm| mm.host.trim())
                    .filter(|s| !s.is_empty())
                    .or_else(|| m.map(|mm| mm.destination_ip.trim()).filter(|s| !s.is_empty()))
                    .unwrap_or("—")
                    .to_string();
                ConnectionItem {
                    id: c.id.clone(),
                    host,
                    destination_ip: m.map(|mm| mm.destination_ip.trim().to_string()).unwrap_or_default(),
                    port: m.map(|mm| mm.destination_port.trim().to_string()).unwrap_or_default(),
                    network: m
                        .map(|mm| {
                            if !mm.network.trim().is_empty() {
                                mm.network.trim().to_ascii_uppercase()
                            } else {
                                mm.conn_type.trim().to_string()
                            }
                        })
                        .unwrap_or_default(),
                    process,
                    rule: c.rule.clone(),
                    rule_payload: c.rule_payload.clone(),
                    chains: c.chains.clone(),
                    download_bytes: c.download,
                    upload_bytes: c.upload,
                    start: c.start.clone(),
                }
            })
            .collect();
        live_items.sort_by(|a, b| (b.download_bytes + b.upload_bytes).cmp(&(a.download_bytes + a.upload_bytes)));
        live_items.truncate(100);

        Some(TelemetrySample {
            download_bps: down_bps,
            upload_bps: up_bps,
            session_down: data.download_total,
            session_up: data.upload_total,
            app_traffic,
            connections: live_items,
        })
    }
}

pub async fn measure_tcp_delay(server: &str, port: u16) -> Option<u32> {
    let addr = format!("{server}:{port}");
    let start = Instant::now();
    match tokio::time::timeout(Duration::from_millis(2400), TcpStream::connect(&addr)).await {
        Ok(Ok(_stream)) => Some(start.elapsed().as_millis().max(1) as u32),
        _ => None,
    }
}

#[derive(Deserialize)]
struct CitrusDelayResp {
    #[serde(default)]
    delay: u32,
}

/// Measures true end-to-end proxy delay through Citrus REST API (`GET /proxies/{name}/delay`).
pub async fn measure_citrus_proxy_delay(
    client: &reqwest::Client,
    api_addr: &str,
    proxy_name: &str,
) -> Option<u32> {
    let encoded: String = url::form_urlencoded::byte_serialize(proxy_name.as_bytes()).collect();
    let encoded_path = encoded.replace('+', "%20");
    let url = format!(
        "http://{api_addr}/proxies/{encoded_path}/delay?timeout=5000&url=http%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204"
    );
    let resp = client
        .get(&url)
        .bearer_auth(crate::clash_api_secret())
        .timeout(Duration::from_millis(5500))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let parsed = resp.json::<CitrusDelayResp>().await.ok()?;
    (parsed.delay > 0).then_some(parsed.delay)
}

/// Switches the active node inside a running Citrus `select` group (`PUT /proxies/{group}`)
/// without restarting `citrus.exe` or tearing down TUN.
pub async fn select_citrus_proxy(
    client: &reqwest::Client,
    api_addr: &str,
    group: &str,
    proxy_name: &str,
) -> Result<(), String> {
    let encoded_group: String = url::form_urlencoded::byte_serialize(group.as_bytes())
        .collect::<String>()
        .replace('+', "%20");
    let url = format!("http://{api_addr}/proxies/{encoded_group}");
    let body = serde_json::json!({ "name": proxy_name });
    let resp = client
        .put(&url)
        .bearer_auth(crate::clash_api_secret())
        .json(&body)
        .timeout(Duration::from_secs(4))
        .send()
        .await
        .map_err(|e| format!("Ошибка переключения сервера через Citrus API: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "Citrus API отклонил переключение сервера (HTTP {})",
            resp.status().as_u16()
        ));
    }
    Ok(())
}

/// Closes a single active connection socket in Citrus (`DELETE /connections/{id}`).
pub async fn close_citrus_connection(client: &reqwest::Client, api_addr: &str, id: &str) -> bool {
    let clean = id.trim();
    if clean.is_empty() || clean.len() > 128 || clean.contains('/') || clean.contains("..") {
        return false;
    }
    let encoded: String = url::form_urlencoded::byte_serialize(clean.as_bytes()).collect();
    let conn_url = format!("http://{api_addr}/connections/{encoded}");
    client
        .delete(&conn_url)
        .bearer_auth(crate::clash_api_secret())
        .timeout(Duration::from_millis(800))
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
}

/// Closes all active connections in Citrus (`DELETE /connections`) so long-lived streams
/// immediately rebind after a proxy switch or failover.
pub async fn close_citrus_connections(client: &reqwest::Client, api_addr: &str) {
    let conn_url = format!("http://{api_addr}/connections");
    let _ = client
        .delete(&conn_url)
        .bearer_auth(crate::clash_api_secret())
        .timeout(Duration::from_millis(600))
        .send()
        .await;
}

/// Gracefully disables TUN via `PATCH /configs` and closes active connections
/// before stopping `citrus.exe`, preventing orphan Wintun adapters on Windows.
pub async fn graceful_disable_tun(client: &reqwest::Client, api_addr: &str) {
    let cfg_url = format!("http://{api_addr}/configs");
    let _ = client
        .patch(&cfg_url)
        .bearer_auth(crate::clash_api_secret())
        .json(&serde_json::json!({ "tun": { "enable": false } }))
        .timeout(Duration::from_millis(1200))
        .send()
        .await;
    close_citrus_connections(client, api_addr).await;
}

const ALLOWED_UPDATE_API_REDIRECT_HOSTS: &[&str] = &["api.github.com"];
const ALLOWED_UPDATE_DOWNLOAD_REDIRECT_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

fn is_allowed_update_redirect_url(url: &url::Url, allowed_hosts: &[&str]) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.host_str().is_some_and(|h| {
            let lower = h.to_ascii_lowercase();
            allowed_hosts.iter().any(|&ok| lower == ok)
        })
}

fn build_update_http_client(allowed_hosts: &'static [&'static str]) -> Result<reqwest::Client, String> {
    let redirect = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many update redirects");
        }
        if is_allowed_update_redirect_url(attempt.url(), allowed_hosts) {
            attempt.follow()
        } else {
            attempt.error("blocked redirect to untrusted host")
        }
    });
    reqwest::Client::builder()
        .redirect(redirect)
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| format!("Не удалось инициализировать HTTP-клиент обновлений: {e}"))
}

pub(crate) fn is_allowed_release_asset_url(raw: &str) -> bool {
    if raw.contains("..") {
        return false;
    }
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("github.com")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return false;
    }
    [GITHUB_REPO, LEGACY_GITHUB_REPO]
        .iter()
        .any(|repo| raw.starts_with(&format!("https://github.com/{repo}/releases/download/")))
}

fn parse_sha256_digest(raw: Option<&str>) -> Option<String> {
    let value = raw?.trim().to_ascii_lowercase();
    let hex = value.strip_prefix("sha256:")?;
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_string())
    } else {
        None
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(crate) fn verify_pe_and_sha256_sync(path: &std::path::Path) -> Result<String, std::io::Error> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    let mut first = true;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if first {
            if n < 2 || &buf[..2] != b"MZ" {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid PE header",
                ));
            }
            first = false;
        }
        hasher.update(&buf[..n]);
    }
    if first {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "empty installer file",
        ));
    }
    Ok(sha256_hex(&hasher.finalize()))
}

async fn file_sha256_hex(path: &std::path::Path) -> Result<String, std::io::Error> {
    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(sha256_hex(&hasher.finalize()))
}

fn select_release_installer_asset(assets: &[GhAsset]) -> Option<(String, Option<String>)> {
    let exe_assets: Vec<&GhAsset> = assets
        .iter()
        .filter(|a| {
            a.name.to_ascii_lowercase().ends_with(".exe")
                && is_allowed_release_asset_url(&a.browser_download_url)
        })
        .collect();

    exe_assets
        .iter()
        .find(|a| {
            let lower = a.name.to_ascii_lowercase();
            lower.starts_with("astat-") && lower.contains("setup")
        })
        .or_else(|| {
            exe_assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().starts_with("astat-"))
        })
        .or_else(|| {
            exe_assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().contains("setup"))
        })
        .or_else(|| exe_assets.first())
        .map(|a| (a.browser_download_url.clone(), parse_sha256_digest(a.digest.as_deref())))
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

async fn fetch_capped_bytes(
    client: &reqwest::Client,
    url: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let mut resp = client
        .get(url)
        .header("User-Agent", format!("ASTAT/{APP_VERSION}"))
        .timeout(Duration::from_secs(12))
        .send()
        .await
        .map_err(|_| "Не удалось загрузить файл манифеста обновления.".to_string())?;
    if !resp.status().is_success() {
        return Err(format!("Ошибка загрузки манифеста (HTTP {}).", resp.status().as_u16()));
    }
    if resp.content_length().is_some_and(|n| n > max_bytes) {
        return Err("Файл манифеста превышает допустимый размер.".to_string());
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| "Обрыв загрузки манифеста обновления.".to_string())?
    {
        if out.len() as u64 + chunk.len() as u64 > max_bytes {
            return Err("Файл манифеста превышает допустимый размер.".to_string());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Checks GitHub Releases (`TheFunder/ASTAT`) for a newer version, verifying Ed25519-signed
/// `manifest.json` + `manifest.json.sig` whenever present (fail-closed on bad signature/counter),
/// with SHA-256 fallback only for transition releases that omit `manifest.json`.
pub async fn check_github_updates(_client: &reqwest::Client) -> Result<UpdateInfo, String> {
    let client = build_update_http_client(ALLOWED_UPDATE_API_REDIRECT_HOSTS)?;
    let url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");
    let resp = client
        .get(&url)
        .header("User-Agent", format!("ASTAT/{APP_VERSION}"))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "Сервер GitHub не ответил вовремя. Повторите попытку позже.".to_string()
            } else {
                "Нет подключения к серверу обновлений GitHub.".to_string()
            }
        })?;

    if resp.status().as_u16() == 404 {
        return Ok(UpdateInfo {
            tag: format!("v{APP_VERSION}"),
            current_version: APP_VERSION.to_string(),
            has_update: false,
            release_url: format!("https://github.com/{GITHUB_REPO}/releases"),
            asset_url: None,
            asset_sha256: None,
            notes: "Установлена актуальная версия.".to_string(),
        });
    }

    if !resp.status().is_success() {
        return Err(format!(
            "Сервис обновлений временно недоступен (код {}).",
            resp.status().as_u16()
        ));
    }

    let rel = resp
        .json::<GhRelease>()
        .await
        .map_err(|_| "Некорректный формат ответа от GitHub Releases.".to_string())?;

    let latest_ver = parse_semver(&rel.tag_name);
    let cur_ver = parse_semver(APP_VERSION);
    let has_update = latest_ver > cur_ver;

    // If the release ships an Ed25519-signed manifest.json + manifest.json.sig, verify fail-closed.
    let manifest_asset = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("manifest.json") && is_allowed_release_asset_url(&a.browser_download_url));
    let sig_asset = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("manifest.json.sig") && is_allowed_release_asset_url(&a.browser_download_url));

    if has_update && crate::manifest::is_signing_key_configured() {
        let (Some(mf), Some(sg)) = (manifest_asset, sig_asset) else {
            return Err("В релизе отсутствует подписанный манифест Ed25519 (manifest.json / manifest.json.sig).".to_string());
        };
        let dl_client = build_update_http_client(ALLOWED_UPDATE_DOWNLOAD_REDIRECT_HOSTS)?;
        let mf_bytes = fetch_capped_bytes(
            &dl_client,
            &mf.browser_download_url,
            crate::manifest::MAX_MANIFEST_BYTES,
        )
        .await?;
        let sig_bytes = fetch_capped_bytes(
            &dl_client,
            &sg.browser_download_url,
            crate::manifest::MAX_SIG_BYTES,
        )
        .await?;
        let sig_text = String::from_utf8(sig_bytes)
            .map_err(|_| "Подпись манифеста повреждена (не UTF-8).".to_string())?;
        let last_counter = crate::manifest::load_last_seen_counter();
        let verified = crate::manifest::verify_and_parse_manifest(
            &mf_bytes,
            &sig_text,
            crate::manifest::EMBEDDED_UPDATE_PUBKEY_HEX,
            crate::manifest::BUILTIN_MIN_COUNTER,
            last_counter,
        )?;
        if parse_semver(&verified.version) <= cur_ver {
            return Err("Подписанный манифест указывает устаревшую версию.".to_string());
        }
        crate::manifest::persist_last_seen_counter(verified.counter);
        return Ok(UpdateInfo {
            tag: if verified.version.starts_with('v') {
                verified.version
            } else {
                format!("v{}", verified.version)
            },
            current_version: APP_VERSION.to_string(),
            has_update: true,
            release_url: rel.html_url,
            asset_url: Some(verified.asset_url),
            asset_sha256: Some(verified.sha256.to_ascii_lowercase()),
            notes: if verified.notes.trim().is_empty() {
                rel.body
            } else {
                verified.notes
            },
        });
    }

    let (asset_url, asset_sha256) = match select_release_installer_asset(&rel.assets) {
        Some((url, sha)) => (Some(url), sha),
        None => (None, None),
    };

    Ok(UpdateInfo {
        tag: rel.tag_name,
        current_version: APP_VERSION.to_string(),
        has_update,
        release_url: rel.html_url,
        asset_url,
        asset_sha256,
        notes: rel.body,
    })
}

pub fn parse_semver(tag: &str) -> (u32, u32, u32) {
    let clean = tag.trim().trim_start_matches('v');
    let mut parts = clean.split('.').map(|p| {
        p.chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<u32>()
            .unwrap_or(0)
    });
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

/// Streams a release installer `.exe` to `%APPDATA%\RemontyashConnect\runtime\updates\`,
/// reporting `(downloaded_bytes, total_bytes)` progress, validating the PE header (`MZ`),
/// enforcing `tag > APP_VERSION`, restricting redirect hosts, and fail-closed verifying SHA-256 `digest`.
pub async fn download_update_installer<F>(
    _client: &reqwest::Client,
    tag: &str,
    url: &str,
    expected_sha256: Option<&str>,
    mut on_progress: F,
) -> Result<PathBuf, String>
where
    F: FnMut(u64, u64),
{
    if parse_semver(tag) <= parse_semver(APP_VERSION) {
        return Err("Загрузка устаревшей или текущей версии заблокирована.".to_string());
    }
    if !is_allowed_release_asset_url(url) {
        return Err("Недопустимый источник загрузки установщика обновления.".to_string());
    }
    let expected = expected_sha256
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| "В релизе отсутствует обязательная контрольная сумма SHA-256.".to_string())?;
    let client = build_update_http_client(ALLOWED_UPDATE_DOWNLOAD_REDIRECT_HOSTS)?;

    let updates_dir = paths::runtime_dir().join("updates");
    tokio::fs::create_dir_all(&updates_dir)
        .await
        .map_err(|e| format!("Не удалось создать папку обновлений: {e}"))?;

    let safe_tag: String = tag
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect();
    let final_path = updates_dir.join(format!("ASTAT-{safe_tag}-Setup.exe"));
    let part_path = updates_dir.join(format!("ASTAT-{safe_tag}-Setup.exe.part"));

    // Reuse cached verified download if already downloaded for this tag and SHA-256 matches
    if let Ok(meta) = tokio::fs::metadata(&final_path).await {
        if meta.len() > 1_000_000 {
            let mut hdr_ok = false;
            if let Ok(mut f) = tokio::fs::File::open(&final_path).await {
                use tokio::io::AsyncReadExt;
                let mut hdr = [0u8; 2];
                hdr_ok = f.read_exact(&mut hdr).await.is_ok() && &hdr == b"MZ";
            }
            if hdr_ok {
                let sha_ok = file_sha256_hex(&final_path)
                    .await
                    .is_ok_and(|actual| actual.eq_ignore_ascii_case(expected));
                if sha_ok {
                    on_progress(meta.len(), meta.len());
                    return Ok(final_path);
                }
            }
        }
    }

    let mut resp = client
        .get(url)
        .header("User-Agent", format!("ASTAT/{APP_VERSION}"))
        .timeout(Duration::from_secs(300))
        .send()
        .await
        .map_err(|_| "Не удалось скачать установщик обновления.".to_string())?;
    if !resp.status().is_success() {
        return Err(format!(
            "Ошибка загрузки обновления (HTTP {}).",
            resp.status().as_u16()
        ));
    }

    let total = resp.content_length().unwrap_or(0);
    let mut file = tokio::fs::File::create(&part_path)
        .await
        .map_err(|e| format!("Ошибка записи файла обновления: {e}"))?;

    let mut downloaded: u64 = 0;
    let mut last_emit = Instant::now();
    let mut header_ok = false;
    let mut hasher = Sha256::new();

    loop {
        let chunk = match resp.chunk().await {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(_) => {
                drop(file);
                let _ = tokio::fs::remove_file(&part_path).await;
                return Err("Обрыв загрузки установщика обновления.".to_string());
            }
        };
        if downloaded == 0 {
            header_ok = chunk.len() >= 2 && &chunk[..2] == b"MZ";
        }
        hasher.update(&chunk);
        if let Err(e) = file.write_all(&chunk).await {
            drop(file);
            let _ = tokio::fs::remove_file(&part_path).await;
            return Err(format!("Ошибка записи установщика: {e}"));
        }
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        if last_emit.elapsed() >= Duration::from_millis(120) {
            on_progress(downloaded, total.max(downloaded));
            last_emit = Instant::now();
        }
    }

    if let Err(e) = file.flush().await {
        drop(file);
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(format!("Ошибка сохранения установщика: {e}"));
    }
    drop(file);

    if !header_ok || downloaded < 1_000_000 || (total > 0 && downloaded != total) {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err("Скачанный файл обновления повреждён или неполный.".to_string());
    }

    let actual = sha256_hex(&hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected) {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err("Контрольная сумма SHA-256 установщика не совпадает.".to_string());
    }

    let _ = tokio::fs::remove_file(&final_path).await;
    tokio::fs::rename(&part_path, &final_path)
        .await
        .map_err(|e| format!("Не удалось сохранить установщик: {e}"))?;
    on_progress(downloaded, downloaded);
    Ok(final_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accumulates_closed_connections_and_resolves_real_processes() {
        let mut t = TelemetryState::default();
        let c1 = vec![
            ClashConnection {
                id: "id-chrome-1".into(),
                download: 5_000_000,
                upload: 120_000,
                metadata: Some(ClashMetadata {
                    process: "chrome.exe".into(),
                    process_path: String::new(),
                    source_ip: "198.18.0.1".into(),
                    destination_ip: String::new(),
                    destination_port: String::new(),
                    host: String::new(),
                    network: "tcp".into(),
                    conn_type: "TUN".into(),
                }),
                start: String::new(),
                chains: Vec::new(),
                rule: String::new(),
                rule_payload: String::new(),
            },
            ClashConnection {
                id: "id-tg-1".into(),
                download: 2_000_000,
                upload: 50_000,
                metadata: Some(ClashMetadata {
                    process: String::new(),
                    process_path: r"C:\Users\User\AppData\Roaming\Telegram Desktop\Telegram.exe".into(),
                    source_ip: "198.18.0.1".into(),
                    destination_ip: String::new(),
                    destination_port: String::new(),
                    host: String::new(),
                    network: "tcp".into(),
                    conn_type: "TUN".into(),
                }),
                start: String::new(),
                chains: Vec::new(),
                rule: String::new(),
                rule_payload: String::new(),
            },
        ];
        let rows1 = t.ingest_connections(&c1);
        assert_eq!(rows1[0].process_name, "chrome.exe");
        assert_eq!(rows1[0].down_bytes, 5_000_000);
        assert_eq!(rows1[1].process_name, "Telegram.exe");
        assert_eq!(rows1[1].down_bytes, 2_000_000);

        // Chrome closes id-chrome-1 and opens id-chrome-2: total must retain 5_000_000 + new 3_000_000!
        let c2 = vec![ClashConnection {
            id: "id-chrome-2".into(),
            download: 3_000_000,
            upload: 80_000,
            metadata: Some(ClashMetadata {
                process: "chrome.exe".into(),
                process_path: String::new(),
                source_ip: "198.18.0.1".into(),
                destination_ip: String::new(),
                destination_port: String::new(),
                host: String::new(),
                network: "tcp".into(),
                conn_type: "TUN".into(),
            }),
            start: String::new(),
            chains: Vec::new(),
            rule: String::new(),
            rule_payload: String::new(),
        }];
        let rows2 = t.ingest_connections(&c2);
        let chrome = rows2.iter().find(|r| r.process_name == "chrome.exe").unwrap();
        let tg = rows2.iter().find(|r| r.process_name == "Telegram.exe").unwrap();
        assert_eq!(chrome.down_bytes, 8_000_000);
        assert_eq!(chrome.active_connections, 1);
        assert_eq!(tg.down_bytes, 2_000_000);
        assert_eq!(tg.active_connections, 0);
    }

    #[test]
    fn parses_semver_and_validates_release_asset_urls() {
        assert!(parse_semver("v3.0.3") > parse_semver("3.0.2"));
        assert_eq!(parse_semver("v2.1.2-hotfix"), (2, 1, 2));
        assert!(is_allowed_release_asset_url(
            "https://github.com/TheFunder/ASTAT/releases/download/v3.3.2/ASTAT-3.3.2-Setup-windows-x64.exe"
        ));
        assert!(is_allowed_release_asset_url(
            "https://github.com/TheFunder/Remontyash-Relay/releases/download/v3.0.3/ASTAT-3.0.3-Setup-windows-x64.exe"
        ));
        assert!(!is_allowed_release_asset_url(
            "http://github.com/TheFunder/ASTAT/releases/download/v3.3.2/setup.exe"
        ));
        assert!(!is_allowed_release_asset_url(
            "https://github.com/Evil/Repo/releases/download/v3.3.2/setup.exe"
        ));
        assert!(!is_allowed_release_asset_url(
            "https://attacker.invalid/setup.exe"
        ));
        assert!(!is_allowed_release_asset_url(
            "https://github.com/TheFunder/ASTAT/releases/download/../evil.exe"
        ));

        let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let assets = vec![
            GhAsset {
                name: "RemontyashRelay-3.1.0-Setup.exe".to_string(),
                browser_download_url: "https://github.com/TheFunder/Remontyash-Relay/releases/download/v3.3.2/RemontyashRelay-3.1.0-Setup.exe".to_string(),
                digest: None,
            },
            GhAsset {
                name: "ASTAT-3.3.2-Setup-windows-x64.exe".to_string(),
                browser_download_url: "https://github.com/TheFunder/ASTAT/releases/download/v3.3.2/ASTAT-3.3.2-Setup-windows-x64.exe".to_string(),
                digest: Some(format!("sha256:{}", sha.to_ascii_uppercase())),
            },
        ];
        assert_eq!(
            select_release_installer_asset(&assets),
            Some((
                "https://github.com/TheFunder/ASTAT/releases/download/v3.3.2/ASTAT-3.3.2-Setup-windows-x64.exe".to_string(),
                Some(sha.to_string()),
            ))
        );

        let legacy_only = vec![GhAsset {
            name: "RemontyashRelay-Setup.exe".to_string(),
            browser_download_url: "https://github.com/TheFunder/Remontyash-Relay/releases/download/v3.0.3/RemontyashRelay-Setup.exe".to_string(),
            digest: Some("md5:invalid".to_string()),
        }];
        assert_eq!(
            select_release_installer_asset(&legacy_only),
            Some((
                "https://github.com/TheFunder/Remontyash-Relay/releases/download/v3.0.3/RemontyashRelay-Setup.exe".to_string(),
                None,
            ))
        );
        assert_eq!(parse_sha256_digest(Some("sha256:short")), None);
    }

    #[tokio::test]
    async fn updater_rejects_missing_digest_downgrade_and_bad_redirects() {
        let client = reqwest::Client::new();
        let res_no_sha = download_update_installer(
            &client,
            "v9.9.9",
            "https://github.com/TheFunder/ASTAT/releases/download/v9.9.9/ASTAT-9.9.9-Setup-windows-x64.exe",
            None,
            |_, _| {},
        )
        .await;
        assert!(res_no_sha.is_err());

        let res_downgrade = download_update_installer(
            &client,
            "v1.0.0",
            "https://github.com/TheFunder/ASTAT/releases/download/v1.0.0/ASTAT-1.0.0-Setup-windows-x64.exe",
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            |_, _| {},
        )
        .await;
        assert!(res_downgrade.is_err());

        assert!(is_allowed_update_redirect_url(
            &url::Url::parse("https://api.github.com/repositories/123/releases/latest").unwrap(),
            ALLOWED_UPDATE_API_REDIRECT_HOSTS,
        ));
        assert!(!is_allowed_update_redirect_url(
            &url::Url::parse("https://api.github.com/evil").unwrap(),
            ALLOWED_UPDATE_DOWNLOAD_REDIRECT_HOSTS,
        ));
        assert!(is_allowed_update_redirect_url(
            &url::Url::parse("https://objects.githubusercontent.com/abc").unwrap(),
            ALLOWED_UPDATE_DOWNLOAD_REDIRECT_HOSTS,
        ));
        assert!(is_allowed_update_redirect_url(
            &url::Url::parse("https://release-assets.githubusercontent.com/abc").unwrap(),
            ALLOWED_UPDATE_DOWNLOAD_REDIRECT_HOSTS,
        ));
        assert!(!is_allowed_update_redirect_url(
            &url::Url::parse("http://objects.githubusercontent.com/abc").unwrap(),
            ALLOWED_UPDATE_DOWNLOAD_REDIRECT_HOSTS,
        ));
        assert!(!is_allowed_update_redirect_url(
            &url::Url::parse("https://evil.example.com/setup.exe").unwrap(),
            ALLOWED_UPDATE_DOWNLOAD_REDIRECT_HOSTS,
        ));
    }
}
