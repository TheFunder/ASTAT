//! Asynchronous VPN core engine controller (`tokio`).
//!
//! State is owned in `Arc<RwLock<VpnUiState>>` and published over a lock-free
//! `tokio::sync::watch::Receiver<Arc<VpnUiState>>` snapshot channel so the UI
//! thread NEVER blocks on IPC, HTTP, DNS, or disk I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::Rng;
use serde_json::{Map, Value, json};
use tokio::runtime::Handle;
use tokio::sync::{Mutex as AsyncMutex, RwLock, Semaphore, watch};
use tokio::task::JoinHandle;
use url::Url;

use crate::config_builder::{self, MIN_LAN_PASSWORD_LEN};
use crate::ipc::{ServiceIpcClient, VkTurnServiceParams, normalize_server_ips};
use crate::model::{
    APP_CODENAME, APP_VERSION, ActiveConnection, AutoGoal, BackdropPreset, BackdropShape,
    BypassRightTab, ClientFingerprint, ConnectionMode, CustomRule, DnsPreset, EngineLogLine,
    GraphicsMode, LogFilter, LogLevel, NodeHealth, RoutingMode, RuleAction, RuleKind,
    ServerNode, Subscription, TrafficSample, TunStack, VpnStatus, VpnUiState,
};
use crate::parser::{
    self, SubscriptionFetchOutput, decode_qr_from_file, is_subscription_due_for_update,
    is_valid_broker_url, now_short_time, parse_payload, parse_remontyash_connect_config,
    save_qr_png, stable_id, validate_custom_doh_url, validate_resolved_host_not_ssrf,
};
use crate::pulse::{self, PulseStage, PulseUiState};
use crate::security::{
    self, AssetIntegrity, BackupCrypto, ErrorHumanizer, ExternalConflictGuard,
    check_latest_release_with_counter, redact_sensitive, sanitize_running_process_entries,
};
use crate::storage;

const MAX_LOG_LINES: usize = 2000;
pub const PING_CONCURRENCY: usize = 10;
pub const PING_SILENT_RELEASE_MS: u64 = 1500;
pub const PING_MAX_OPEN_PROBES: usize = 30;
pub const CITRUS_DETAIL_DELAY_URL: &str = "https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204";
pub const CITRUS_FALLBACK_DELAY_URL: &str = "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204";
const ACTIVE_RETRY_WAIT_MS: u64 = 800;
pub const DEAD_FAILURE_THRESHOLD: u32 = 2;
const AUTO_UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(30 * 60);
const PERSIST_DEBOUNCE: Duration = Duration::from_millis(250);
const DPAPI_WARN_COOLDOWN: Duration = Duration::from_secs(30);
const UDP_ONLY_PROTOCOLS: &[&str] = &["hysteria2", "tuic", "wireguard", "vkturn"];

// =========================================================================
// Pure testable helpers (True-Probe JSON, /proxies inUse, anti-flap, sub merge)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelayProbeResult {
    pub delay_ms: i32,
    pub jitter_ms: i32,
    pub cached: bool,
    pub url: String,
    pub raced: bool,
}

pub fn parse_delay_response_json(body: &str) -> Option<DelayProbeResult> {
    let root: Value = serde_json::from_str(body).ok()?;
    let obj = root.as_object()?;
    let delay_ms = obj
        .get("delay")
        .and_then(|v| v.as_i64())
        .filter(|&d| d > 0)? as i32;
    let jitter_ms = obj
        .get("jitterMs")
        .or_else(|| obj.get("jitter_ms"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0) as i32;
    let cached = obj.get("cached").and_then(|v| v.as_bool()).unwrap_or(false);
    let url = obj
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let raced = obj.get("raced").and_then(|v| v.as_bool()).unwrap_or(false);
    Some(DelayProbeResult {
        delay_ms,
        jitter_ms,
        cached,
        url,
        raced,
    })
}

pub fn parse_in_use_names(root: &Map<String, Value>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(Value::Object(proxies)) = root.get("proxies") else {
        return out;
    };
    for (name, el) in proxies {
        let Some(obj) = el.as_object() else {
            continue;
        };
        let Some(in_use) = obj.get("inUse").or_else(|| obj.get("in_use")) else {
            continue;
        };
        match in_use {
            Value::Bool(true) => {
                out.insert(name.clone());
            }
            Value::String(s) => {
                let t = s.trim();
                if !t.is_empty() && t != "false" && t != "0" {
                    out.insert(t.to_owned());
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        out.insert(s.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub fn is_subscription_feed_input(raw: &str) -> bool {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return false;
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return false;
    }
    match Url::parse(trimmed) {
        Ok(uri) => uri.username().is_empty() && uri.password().is_none(),
        Err(_) => true,
    }
}

/// Pure traffic-aware anti-flap evaluator matching `CitrusCoreEngine.kt`.
pub fn evaluate_probe_failure(
    consecutive_failures: u32,
    prev_good_ping_ms: i32,
    connected: bool,
    in_use: bool,
    throughput_mbps: f32,
) -> (NodeHealth, i32) {
    let traffic_active = connected && in_use && throughput_mbps > 0.05;
    if traffic_active && prev_good_ping_ms > 0 {
        return (
            NodeHealth::Cached {
                ms: prev_good_ping_ms,
                jitter_ms: 0,
            },
            prev_good_ping_ms,
        );
    }
    if consecutive_failures >= DEAD_FAILURE_THRESHOLD || prev_good_ping_ms <= 0 {
        (
            NodeHealth::Dead {
                reason: "тайм-аут".into(),
            },
            -1,
        )
    } else {
        (
            NodeHealth::Cached {
                ms: prev_good_ping_ms,
                jitter_ms: 0,
            },
            prev_good_ping_ms,
        )
    }
}

/// Pure subscription merge helper preventing deleted-subscription node resurrection (WIN-M1).
pub fn apply_subscription_refresh_result(
    state: &mut VpnUiState,
    sub_id: &str,
    fetched: &SubscriptionFetchOutput,
    updated_at_label: &str,
    updated_epoch_ms: i64,
) -> bool {
    if !state.subscriptions.iter().any(|s| s.id == sub_id) {
        return false;
    }
    let mut next_nodes: Vec<ServerNode> = state
        .nodes
        .iter()
        .filter(|n| n.subscription_id != sub_id)
        .cloned()
        .collect();
    next_nodes.extend(fetched.nodes.iter().cloned());

    let sel_id = if next_nodes.iter().any(|n| n.id == state.selected_node_id) {
        state.selected_node_id.clone()
    } else {
        next_nodes.first().map(|n| n.id.clone()).unwrap_or_default()
    };
    let insp_id = if next_nodes.iter().any(|n| n.id == state.inspected_node_id) {
        state.inspected_node_id.clone()
    } else {
        sel_id.clone()
    };

    for sub in &mut state.subscriptions {
        if sub.id == sub_id {
            if let Some(ref title) = fetched.title {
                sub.name = title.clone();
            }
            sub.is_updating = false;
            sub.last_error = None;
            sub.updated_label = updated_at_label.to_owned();
            sub.last_updated_epoch_ms = updated_epoch_ms;
            if let Some(h) = fetched.update_interval_hours {
                sub.update_interval_hours = h.clamp(
                    parser::MIN_UPDATE_INTERVAL_HOURS,
                    parser::MAX_UPDATE_INTERVAL_HOURS,
                );
            }
            sub.node_count = fetched.nodes.len() as i32;
            if let Some(used) = fetched.used_bytes {
                sub.used_gb = used as f32 / (1024.0 * 1024.0 * 1024.0);
            }
            if let Some(total) = fetched.total_bytes {
                sub.total_gb = total as f32 / (1024.0 * 1024.0 * 1024.0);
            }
            if let Some(exp) = fetched.expire_ts {
                sub.expire_label = parser::format_expire(Some(exp));
            }
        }
    }
    state.nodes = next_nodes;
    state.selected_node_id = sel_id;
    state.inspected_node_id = insp_id;
    true
}

fn url_encode_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn random_hex_secret(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn now_epoch_sec() -> i64 {
    now_epoch_ms() / 1000
}

fn now_log_time() -> String {
    let secs = (now_epoch_sec() as u64) % 86_400;
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

// =========================================================================
// CitrusCoreEngine
// =========================================================================

struct EngineInner {
    handle: Handle,
    ipc: Arc<ServiceIpcClient>,
    http: reqwest::Client,
    state: RwLock<VpnUiState>,
    state_tx: watch::Sender<Arc<VpnUiState>>,
    controller_secret: String,
    lifecycle_lock: AsyncMutex<()>,
    persist_lock: AsyncMutex<()>,
    operation_gen: AtomicU64,
    probe_gen: AtomicU64,
    probe_owner_gen: AtomicU64,
    pending_persist_dirty: AtomicBool,
    imported_from_remontyash: AtomicBool,
    window_minimized: AtomicBool,
    closed: AtomicBool,

    using_service: AtomicBool,
    service_vpn_pid: AtomicU64,
    using_service_probe: AtomicBool,
    using_service_zapret: AtomicBool,
    active_mixed_port: AtomicU16,
    active_controller_port: AtomicU16,
    active_auto_group_emitted: AtomicBool,
    telemetry_tick: AtomicU32,

    citrus_proc: Mutex<Option<Child>>,
    probe_proc: Mutex<Option<Child>>,
    zapret_proc: Mutex<Option<Child>>,
    last_citrus_error: Mutex<Option<String>>,
    id_to_proxy_name: Mutex<BTreeMap<String, String>>,
    consecutive_probe_failures: Mutex<BTreeMap<String, u32>>,
    last_good_ping_ms: Mutex<BTreeMap<String, i32>>,
    prev_traffic: Mutex<(u64, u64, Option<Instant>)>,
    last_dpapi_warn: Mutex<Option<Instant>>,
    probe_creds: Mutex<(u16, String)>,

    telemetry_task: Mutex<Option<JoinHandle<()>>>,
    connect_task: Mutex<Option<JoinHandle<()>>>,
    pulse_task: Mutex<Option<JoinHandle<()>>>,
    auto_update_task: Mutex<Option<JoinHandle<()>>>,
    persist_debounce_task: Mutex<Option<JoinHandle<()>>>,
    service_zapret_watch_task: Mutex<Option<JoinHandle<()>>>,
    active_sub_tasks: Mutex<BTreeMap<String, JoinHandle<()>>>,
    connected_since_sec: AtomicI64,
}

#[derive(Clone)]
pub struct CitrusCoreEngine {
    inner: Arc<EngineInner>,
    state_rx: watch::Receiver<Arc<VpnUiState>>,
}

impl CitrusCoreEngine {
    /// Starts the async core engine on the given Tokio runtime handle and kicks off bootstrap.
    pub fn start(handle: Handle) -> Self {
        Self::start_with_ipc(handle, ServiceIpcClient::shared())
    }

    pub fn start_with_ipc(handle: Handle, ipc: Arc<ServiceIpcClient>) -> Self {
        let initial = Arc::new(VpnUiState::default());
        let (state_tx, state_rx) = watch::channel(Arc::clone(&initial));
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let inner = Arc::new(EngineInner {
            handle: handle.clone(),
            ipc,
            http,
            state: RwLock::new(VpnUiState::default()),
            state_tx,
            controller_secret: random_hex_secret(24),
            lifecycle_lock: AsyncMutex::new(()),
            persist_lock: AsyncMutex::new(()),
            operation_gen: AtomicU64::new(0),
            probe_gen: AtomicU64::new(0),
            probe_owner_gen: AtomicU64::new(0),
            pending_persist_dirty: AtomicBool::new(false),
            imported_from_remontyash: AtomicBool::new(false),
            window_minimized: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            using_service: AtomicBool::new(false),
            service_vpn_pid: AtomicU64::new(0),
            using_service_probe: AtomicBool::new(false),
            using_service_zapret: AtomicBool::new(false),
            active_mixed_port: AtomicU16::new(17890),
            active_controller_port: AtomicU16::new(19090),
            active_auto_group_emitted: AtomicBool::new(false),
            telemetry_tick: AtomicU32::new(0),
            citrus_proc: Mutex::new(None),
            probe_proc: Mutex::new(None),
            zapret_proc: Mutex::new(None),
            last_citrus_error: Mutex::new(None),
            id_to_proxy_name: Mutex::new(BTreeMap::new()),
            consecutive_probe_failures: Mutex::new(BTreeMap::new()),
            last_good_ping_ms: Mutex::new(BTreeMap::new()),
            prev_traffic: Mutex::new((0, 0, None)),
            last_dpapi_warn: Mutex::new(None),
            probe_creds: Mutex::new((0, String::new())),
            telemetry_task: Mutex::new(None),
            connect_task: Mutex::new(None),
            pulse_task: Mutex::new(None),
            auto_update_task: Mutex::new(None),
            persist_debounce_task: Mutex::new(None),
            service_zapret_watch_task: Mutex::new(None),
            active_sub_tasks: Mutex::new(BTreeMap::new()),
            connected_since_sec: AtomicI64::new(0),
        });

        let engine = Self { inner, state_rx };
        let boot_inner = Arc::clone(&engine.inner);
        handle.spawn(async move {
            boot_inner.bootstrap().await;
        });
        engine
    }

    /// Lock-free UI snapshot receiver (zero blocking on the UI thread).
    pub fn subscribe_state(&self) -> watch::Receiver<Arc<VpnUiState>> {
        self.state_rx.clone()
    }

    /// Latest immutable snapshot of `VpnUiState` for immediate UI frame rendering.
    pub fn snapshot(&self) -> Arc<VpnUiState> {
        self.state_rx.borrow().clone()
    }

    pub fn set_window_minimized(&self, minimized: bool) {
        self.inner.window_minimized.store(minimized, Ordering::Relaxed);
    }

    pub fn set_boot_stage(&self, stage: impl Into<String>) {
        let s = stage.into();
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            inner.mutate_state(|st| st.boot_stage = s).await;
        });
    }

    pub fn update_ui<F>(&self, f: F)
    where
        F: FnOnce(&mut VpnUiState) + Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            inner.mutate_state(f).await;
        });
    }

    pub fn set_backdrop_and_save<F>(&self, f: F)
    where
        F: FnOnce(&mut VpnUiState) + Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            inner.mutate_state(f).await;
            inner.persist_async(false);
        });
    }

    pub fn toggle_connect(&self) {
        let status = self.snapshot().status;
        match status {
            VpnStatus::Disconnected => self.connect(),
            VpnStatus::Connecting | VpnStatus::Connected => self.disconnect(),
        }
    }

    pub fn connect(&self) {
        let op_gen = self.inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(prev) = self.inner.connect_task.lock().unwrap().take() {
            prev.abort();
        }
        let inner = Arc::clone(&self.inner);
        let task = self.inner.handle.spawn(async move {
            inner.connect_inner(op_gen).await;
        });
        *self.inner.connect_task.lock().unwrap() = Some(task);
    }

    pub fn disconnect(&self) {
        self.inner.operation_gen.fetch_add(1, Ordering::SeqCst);
        if let Some(prev) = self.inner.connect_task.lock().unwrap().take() {
            prev.abort();
        }
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let _guard = inner.lifecycle_lock.lock().await;
            inner.stop_citrus_internal(true).await;
            inner
                .mutate_state(|s| {
                    s.status = VpnStatus::Disconnected;
                    s.download_mbps = 0.0;
                    s.upload_mbps = 0.0;
                    s.connections.clear();
                    s.history = vec![TrafficSample::default(); 36];
                })
                .await;
            inner.push_log("core", LogLevel::Info, "Туннель остановлен").await;
        });
    }

    pub fn select_node(&self, node_id: String, auto_connect_if_disconnected: bool) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let Some(node) = inner
                .state
                .read()
                .await
                .nodes
                .iter()
                .find(|n| n.id == node_id)
                .cloned()
            else {
                return;
            };
            let status = inner
                .mutate_state(|s| {
                    s.selected_node_id = node.id.clone();
                    s.inspected_node_id = node.id.clone();
                    s.manual_node_pinned = true;
                    s.current_ping_ms = node.base_ping_ms;
                    s.is_node_picker_open = false;
                    s.status
                })
                .await;
            inner.persist_async(true);
            let gen_snap = inner.operation_gen.load(Ordering::SeqCst);
            if status == VpnStatus::Connected {
                let mut needs_reconnect = false;
                {
                    let _guard = inner.lifecycle_lock.lock().await;
                    if gen_snap == inner.operation_gen.load(Ordering::SeqCst)
                        && inner.state.read().await.status == VpnStatus::Connected
                    {
                        let proxy_name = inner.id_to_proxy_name.lock().unwrap().get(&node.id).cloned();
                        if let Some(name) = proxy_name
                            && inner.select_proxy_internal("PROXY", &name).await
                        {
                            inner.controller_delete("/connections").await;
                            inner
                                .push_log("router", LogLevel::Info, &format!("Переключено на {} (вручную)", node.city))
                                .await;
                            inner.spawn_measure_active_node_delay(node.id);
                        } else {
                            needs_reconnect = true;
                        }
                    }
                }
                if needs_reconnect && gen_snap == inner.operation_gen.load(Ordering::SeqCst) {
                    let g = inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
                    inner.connect_inner(g).await;
                }
            } else if auto_connect_if_disconnected {
                let g = inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
                inner.connect_inner(g).await;
            }
        });
    }

    pub fn switch_to_auto(&self, goal: Option<AutoGoal>) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let (prev_goal, next_goal, status) = inner
                .mutate_state(|s| {
                    let prev = s.auto_goal;
                    let next = goal.unwrap_or(prev);
                    s.manual_node_pinned = false;
                    s.auto_fastest_enabled = true;
                    s.auto_goal = next;
                    s.is_node_picker_open = false;
                    s.status_notice = Some(format!("Авто ({})", next.label()));
                    (prev, next, s.status)
                })
                .await;
            inner.persist_async(true);
            if status == VpnStatus::Connected {
                let auto_emitted = inner.active_auto_group_emitted.load(Ordering::Relaxed);
                if next_goal != prev_goal || !auto_emitted {
                    let g = inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
                    inner.connect_inner(g).await;
                } else {
                    let gen_snap = inner.operation_gen.load(Ordering::SeqCst);
                    let _guard = inner.lifecycle_lock.lock().await;
                    if gen_snap == inner.operation_gen.load(Ordering::SeqCst)
                        && inner.state.read().await.status == VpnStatus::Connected
                        && inner.select_proxy_internal("PROXY", "AUTO").await
                    {
                        inner.controller_delete("/connections").await;
                        inner
                            .push_log("router", LogLevel::Info, &format!("Переход на Авто ({})", next_goal.label()))
                            .await;
                        inner.poll_proxies_in_use().await;
                    }
                }
            }
        });
    }

    pub fn set_auto_goal(&self, goal: AutoGoal) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let reconnect = inner
                .mutate_state(|s| {
                    if s.auto_goal == goal && s.auto_fastest_enabled {
                        return false;
                    }
                    s.auto_goal = goal;
                    s.auto_fastest_enabled = true;
                    s.manual_node_pinned = false;
                    s.status_notice = Some(format!("Цель Авто: {}", goal.label()));
                    s.status != VpnStatus::Disconnected
                })
                .await;
            inner.persist_async(true);
            if reconnect {
                let g = inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
                inner.connect_inner(g).await;
            }
        });
    }

    pub fn ping_all_nodes(&self) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            inner.ping_all_nodes_inner().await;
        });
    }

    pub fn refresh_subscription(&self, sub_id: String) {
        let inner = Arc::clone(&self.inner);
        let sub_key = sub_id.clone();
        let task = self.inner.handle.spawn(async move {
            inner.refresh_subscription_inner(&sub_id).await;
        });
        let mut map = self.inner.active_sub_tasks.lock().unwrap();
        if let Some(prev) = map.insert(sub_key, task) {
            prev.abort();
        }
    }

    pub fn submit_import(&self) {
        let snap = self.snapshot();
        let raw = snap.import_value.clone();
        let label = snap.import_name.clone();
        self.submit_import_raw(raw, label);
    }

    pub fn import_from_clipboard(&self) {
        let Some(clip) = storage::read_from_clipboard().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
            self.update_ui(|s| s.status_notice = Some("Буфер обмена пуст".into()));
            return;
        };
        self.submit_import_raw(clip, String::new());
    }

    pub fn import_qr_from_file(&self, path: PathBuf) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let res = tokio::task::spawn_blocking(move || decode_qr_from_file(&path)).await;
            match res {
                Ok(Ok(decoded)) => {
                    let len = decoded.chars().count();
                    inner.submit_import_raw_inner(decoded, String::new()).await;
                    inner
                        .push_log("sub", LogLevel::Info, &format!("QR-код распознан офлайн ({len} симв.)"))
                        .await;
                }
                Ok(Err(err)) => {
                    let msg = ErrorHumanizer::humanize(Some(&err.to_string())).message;
                    inner.mutate_state(|s| s.status_notice = Some(msg)).await;
                    inner
                        .push_log("sub", LogLevel::Warn, &format!("QR импорт: {err}"))
                        .await;
                }
                Err(_) => {}
            }
        });
    }

    pub fn export_qr_png(&self, content: String, dest: PathBuf) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let res = tokio::task::spawn_blocking(move || save_qr_png(&content, &dest, 512)).await;
            match res {
                Ok(Ok(())) => {
                    inner
                        .mutate_state(|s| s.status_notice = Some("QR-код сохранён в PNG".into()))
                        .await;
                }
                Ok(Err(err)) => {
                    let msg = ErrorHumanizer::humanize(Some(&err.to_string())).message;
                    inner.mutate_state(|s| s.status_notice = Some(msg)).await;
                }
                Err(_) => {}
            }
        });
    }

    pub fn submit_import_raw(&self, raw_input: String, label: String) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            inner.submit_import_raw_inner(raw_input, label).await;
        });
    }

    pub fn delete_subscription(&self, sub_id: String) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let was_active_deleted = inner
                .mutate_state(|s| {
                    let Some(target) = s.subscriptions.iter().find(|sub| sub.id == sub_id).cloned() else {
                        return false;
                    };
                    let active_del = s.status != VpnStatus::Disconnected
                        && s.nodes
                            .iter()
                            .any(|n| n.id == s.selected_node_id && n.subscription_id == sub_id);
                    s.subscriptions.retain(|sub| sub.id != sub_id);
                    s.nodes.retain(|n| n.subscription_id != sub_id);
                    let valid_ids: BTreeSet<String> = s.nodes.iter().map(|n| n.id.clone()).collect();
                    s.favorite_ids.retain(|id| valid_ids.contains(id));
                    if s.node_filter_sub_id.as_deref() == Some(sub_id.as_str()) {
                        s.node_filter_sub_id = None;
                    }
                    if !valid_ids.contains(&s.selected_node_id) {
                        s.selected_node_id = s.nodes.first().map(|n| n.id.clone()).unwrap_or_default();
                    }
                    if !valid_ids.contains(&s.inspected_node_id) {
                        s.inspected_node_id = s.selected_node_id.clone();
                    }
                    s.current_ping_ms = s
                        .nodes
                        .iter()
                        .find(|n| n.id == s.selected_node_id)
                        .map(|n| n.base_ping_ms)
                        .unwrap_or(0);
                    s.status_notice = Some(format!("Подписка «{}» удалена", target.name));
                    active_del
                })
                .await;
            inner.persist_async(true);
            if was_active_deleted {
                inner.operation_gen.fetch_add(1, Ordering::SeqCst);
                let _guard = inner.lifecycle_lock.lock().await;
                inner.stop_citrus_internal(true).await;
                inner
                    .mutate_state(|s| {
                        s.status = VpnStatus::Disconnected;
                        s.download_mbps = 0.0;
                        s.upload_mbps = 0.0;
                        s.connections.clear();
                    })
                    .await;
            }
        });
    }

    pub fn delete_node(&self, id: String) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            inner
                .mutate_state(|s| {
                    s.nodes.retain(|n| n.id != id);
                    s.favorite_ids.remove(&id);
                    if s.selected_node_id == id {
                        s.selected_node_id = s.nodes.first().map(|n| n.id.clone()).unwrap_or_default();
                    }
                    if s.inspected_node_id == id {
                        s.inspected_node_id = s.selected_node_id.clone();
                    }
                })
                .await;
            inner.persist_async(true);
        });
    }

    pub fn toggle_favorite(&self, id: String) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            inner
                .mutate_state(|s| {
                    if !s.favorite_ids.remove(&id) {
                        s.favorite_ids.insert(id);
                    }
                })
                .await;
            inner.persist_async(true);
        });
    }

    pub fn set_connection_mode(&self, mode: ConnectionMode) {
        self.update_and_maybe_restart(move |s| s.connection_mode = mode, true);
    }
    pub fn set_routing_mode(&self, mode: RoutingMode) {
        self.update_and_maybe_restart(move |s| s.routing_mode = mode, true);
    }
    pub fn set_dns_preset(&self, preset: DnsPreset) {
        self.update_and_maybe_restart(move |s| s.dns_preset = preset, true);
    }
    pub fn set_tun_stack(&self, stack: TunStack) {
        self.update_and_maybe_restart(move |s| s.tun_stack = stack, true);
    }
    pub fn set_fingerprint(&self, fp: ClientFingerprint) {
        self.update_and_maybe_restart(move |s| s.fingerprint = fp, true);
    }
    pub fn set_graphics_mode(&self, mode: GraphicsMode) {
        self.update_and_maybe_restart(move |s| s.graphics_mode = mode, false);
    }

    pub fn set_kill_switch_enabled(&self, enabled: bool) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let connected = inner
                .mutate_state(|s| {
                    s.kill_switch_enabled = enabled;
                    s.status == VpnStatus::Connected
                })
                .await;
            inner.persist_async(true);
            if !enabled {
                let _guard = inner.lifecycle_lock.lock().await;
                inner.disengage_kill_switch_if_active().await;
            } else if connected {
                let g = inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
                inner.connect_inner(g).await;
            }
        });
    }

    pub fn set_allow_lan_in_kill_switch(&self, allow: bool) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let restart = inner
                .mutate_state(|s| {
                    s.allow_lan_in_kill_switch = allow;
                    s.kill_switch_engaged && s.status == VpnStatus::Connected
                })
                .await;
            inner.persist_async(true);
            if restart {
                let g = inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
                inner.connect_inner(g).await;
            }
        });
    }

    pub fn set_allow_lan_enabled(&self, enabled: bool) {
        self.update_and_maybe_restart(
            move |s| {
                if enabled && s.lan_password.trim().chars().count() < MIN_LAN_PASSWORD_LEN {
                    s.lan_password = config_builder::generate_lan_password(24);
                }
                s.allow_lan_enabled = enabled;
                s.status_notice = Some(if enabled {
                    "Allow LAN включён (защищён паролем)".into()
                } else {
                    "Allow LAN выключен".into()
                });
            },
            true,
        );
    }

    pub fn regenerate_lan_password(&self) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let restart = inner
                .mutate_state(|s| {
                    s.lan_password = config_builder::generate_lan_password(24);
                    s.status_notice = Some("Создан новый пароль Allow LAN".into());
                    s.allow_lan_enabled && s.status != VpnStatus::Disconnected
                })
                .await;
            inner.persist_async(true);
            if restart {
                let g = inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
                inner.connect_inner(g).await;
            }
        });
    }

    pub fn copy_lan_password(&self) {
        let pw = self.snapshot().lan_password.clone();
        if pw.is_empty() {
            return;
        }
        if storage::copy_to_clipboard(&pw, true) {
            self.update_ui(|s| {
                s.status_notice = Some("Пароль Allow LAN скопирован (автоочистка 45с)".into())
            });
        }
    }

    pub fn set_fixed_mixed_port(&self, port: u16) {
        let clean = if port >= 1024 { port } else { 0 };
        self.update_and_maybe_restart(move |s| s.fixed_mixed_port = clean, true);
    }

    pub fn set_lan_port(&self, port: u16) {
        let clean = if port >= 1024 { port } else { 0 };
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let restart = inner
                .mutate_state(|s| {
                    s.lan_port = clean;
                    s.allow_lan_enabled && s.status != VpnStatus::Disconnected
                })
                .await;
            inner.persist_async(true);
            if restart {
                let g = inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
                inner.connect_inner(g).await;
            }
        });
    }

    pub fn set_custom_doh_url(&self, raw: String) {
        let trimmed = raw.trim().to_owned();
        if !trimmed.is_empty()
            && let Err(err) = validate_custom_doh_url(&trimmed, true)
        {
            let msg = ErrorHumanizer::humanize(Some(&err.to_string())).message;
            self.update_ui(|s| s.status_notice = Some(msg));
            return;
        }
        let notice = if trimmed.is_empty() {
            "Используется стандартный DoH"
        } else {
            "Пользовательский DoH сохранён"
        };
        self.update_and_maybe_restart(
            move |s| {
                s.custom_doh_url = trimmed;
                s.status_notice = Some(notice.into());
            },
            true,
        );
    }

    pub fn toggle_autostart_windows(&self) {
        let target = !self.snapshot().auto_start_windows;
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let res = tokio::task::spawn_blocking(move || {
                let r = storage::set_autostart_enabled(target);
                let actual = storage::is_autostart_enabled();
                (r, actual)
            })
            .await;
            let Ok((r, actual)) = res else {
                return;
            };
            let notice = match &r {
                Ok(()) => {
                    if actual {
                        "Автозапуск с Windows включён".to_owned()
                    } else {
                        "Автозапуск с Windows выключен".to_owned()
                    }
                }
                Err(e) => e.to_string(),
            };
            inner
                .mutate_state(|s| {
                    s.auto_start_windows = actual;
                    s.status_notice = Some(notice);
                })
                .await;
            match r {
                Ok(()) => {
                    inner
                        .push_log(
                            "sys",
                            LogLevel::Info,
                            if actual {
                                "Автозапуск добавлен в HKCU\\...\\Run (--minimized)"
                            } else {
                                "Автозапуск удалён из HKCU\\...\\Run"
                            },
                        )
                        .await;
                }
                Err(e) => {
                    inner
                        .push_log("sys", LogLevel::Warn, &format!("Автозапуск: {e}"))
                        .await;
                }
            }
        });
    }

    pub fn check_for_updates(&self) {
        if self.snapshot().update_checking {
            return;
        }
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            inner
                .mutate_state(|s| {
                    s.update_checking = true;
                    s.update_status = "Проверка…".into();
                })
                .await;
            let min_counter = inner.state.read().await.last_release_counter;
            match check_latest_release_with_counter(min_counter).await {
                Ok(res) => {
                    let counter_bumped = inner
                        .mutate_state(|s| {
                            s.update_checking = false;
                            s.update_available_tag = res.tag.clone();
                            s.latest_release_url = Some(res.release_url.clone());
                            s.update_status = res.status_label.clone();
                            let prev = s.last_release_counter;
                            s.last_release_counter = s.last_release_counter.max(res.manifest_counter);
                            s.last_release_counter > prev
                        })
                        .await;
                    if counter_bumped {
                        inner.persist_async(true);
                    }
                    let msg = if let Some(tag) = res.tag {
                        format!("Найдено обновление: {tag}")
                    } else {
                        format!("Установлена актуальная версия v{APP_VERSION}")
                    };
                    inner.push_log("core", LogLevel::Info, &msg).await;
                }
                Err(err) => {
                    let lvl = match err {
                        crate::security::UpdateError::BadSignature
                        | crate::security::UpdateError::DowngradeDetected
                        | crate::security::UpdateError::MissingManifest
                        | crate::security::UpdateError::ManifestVersionMismatch
                        | crate::security::UpdateError::MissingSha256 => LogLevel::Error,
                        _ => LogLevel::Warn,
                    };
                    inner
                        .mutate_state(|s| {
                            s.update_checking = false;
                            s.update_status = "Ошибка проверки".into();
                        })
                        .await;
                    inner
                        .push_log("core", lvl, &format!("Проверка обновлений: {err}"))
                        .await;
                }
            }
        });
    }

    pub fn open_latest_release(&self) {
        let url = self
            .snapshot()
            .latest_release_url
            .clone()
            .filter(|u| security::is_valid_release_url(u))
            .unwrap_or_else(|| security::DEFAULT_RELEASE_URL.to_owned());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            let explorer = PathBuf::from(root).join("explorer.exe");
            let _ = Command::new(explorer)
                .arg(url)
                .creation_flags(0x0800_0000)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }

    pub fn fetch_exit_ip(&self) {
        if self.snapshot().exit_ip_loading {
            return;
        }
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            inner.mutate_state(|s| s.exit_ip_loading = true).await;
            let proxy_port = inner.active_tunnel_proxy_port().await;
            let info = pulse::fetch_exit_ip_info(proxy_port).await;
            let cc = info.as_ref().and_then(|e| e.country_code.clone());
            inner
                .mutate_state(|s| {
                    s.exit_ip_loading = false;
                    s.exit_ip_revealed = false;
                    s.status_notice = if info.is_none() {
                        Some("Не удалось определить Exit IP".into())
                    } else {
                        None
                    };
                    s.exit_ip_info = info;
                })
                .await;
            if let Some(code) = cc {
                inner
                    .push_log("net", LogLevel::Info, &format!("Exit IP проверен ({code})"))
                    .await;
            }
        });
    }

    pub fn run_pulse_diagnostic(&self) {
        if self.snapshot().pulse_ui_state.stage == PulseStage::RunningSample {
            return;
        }
        if let Some(prev) = self.inner.pulse_task.lock().unwrap().take() {
            prev.abort();
        }
        let inner = Arc::clone(&self.inner);
        let task = self.inner.handle.spawn(async move {
            let (is_connected, is_tun, routing_mode, mode_label) = {
                let s = inner.state.read().await;
                let conn = s.status == VpnStatus::Connected;
                let label = if conn {
                    format!("{} ({})", s.connection_mode.label(), s.routing_mode.label())
                } else {
                    "Прямой канал".into()
                };
                (
                    conn,
                    s.connection_mode == ConnectionMode::VpnTun,
                    s.routing_mode,
                    label,
                )
            };
            inner
                .mutate_state(|s| {
                    s.show_pulse_drawer = true;
                    s.pulse_ui_state = PulseUiState {
                        stage: PulseStage::RunningSample,
                        progress_pct: 5,
                        current_step: "Запуск Pulse…".into(),
                        error_message: None,
                        sample: None,
                        verdict: None,
                    };
                })
                .await;
            let proxy_port = inner.active_tunnel_proxy_port().await;
            let progress_inner = Arc::clone(&inner);
            let (sample, verdict) = pulse::run_full_diagnostic(
                &mode_label,
                is_connected,
                is_tun,
                proxy_port,
                routing_mode,
                move |pct, step| {
                    let p_inner = Arc::clone(&progress_inner);
                    let handle = p_inner.handle.clone();
                    let step_s = step.to_owned();
                    handle.spawn(async move {
                        p_inner
                            .mutate_state(|s| {
                                if s.pulse_ui_state.stage == PulseStage::RunningSample
                                    && pct >= s.pulse_ui_state.progress_pct
                                {
                                    s.pulse_ui_state.progress_pct = pct;
                                    s.pulse_ui_state.current_step = step_s;
                                }
                            })
                            .await;
                    });
                },
            )
            .await;
            let score = verdict.score;
            let grade = verdict.grade.clone();
            inner
                .mutate_state(|s| {
                    s.pulse_ui_state = PulseUiState {
                        stage: PulseStage::Completed,
                        progress_pct: 100,
                        current_step: "Готово".into(),
                        error_message: None,
                        sample: Some(sample),
                        verdict: Some(verdict),
                    };
                })
                .await;
            inner
                .push_log("pulse", LogLevel::Info, &format!("Pulse: {score}/10 ({grade})"))
                .await;
        });
        *self.inner.pulse_task.lock().unwrap() = Some(task);
    }

    pub fn copy_pulse_report(&self) {
        if let Some(ref verdict) = self.snapshot().pulse_ui_state.verdict
            && storage::copy_to_clipboard(&verdict.anonymized_report, false)
        {
            self.update_ui(|s| {
                s.status_notice = Some("Обезличенный отчёт Pulse скопирован".into())
            });
        }
    }

    pub fn export_encrypted_backup(&self, dest: PathBuf, passphrase: String) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            struct ZeroizeString(String);
            impl Drop for ZeroizeString {
                fn drop(&mut self) {
                    // SAFETY: overwriting UTF-8 bytes with ASCII zeros leaves valid UTF-8.
                    unsafe { crate::dpapi::secure_zero(self.0.as_bytes_mut()) };
                }
            }
            struct ZeroizeVec(Vec<u8>);
            impl Drop for ZeroizeVec {
                fn drop(&mut self) {
                    crate::dpapi::secure_zero(&mut self.0);
                }
            }

            let data = inner
                .state
                .read()
                .await
                .to_persisted(inner.imported_from_remontyash.load(Ordering::Relaxed));
            let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
                let passphrase = ZeroizeString(passphrase);
                let pt = ZeroizeVec(serde_json::to_vec_pretty(&data).map_err(|e| e.to_string())?);
                let container =
                    BackupCrypto::encrypt(&pt.0, &passphrase.0).map_err(|e| e.to_string())?;
                storage::write_protected_file(&dest, &container, false).map_err(|e| e.to_string())
            })
            .await;
            match res {
                Ok(Ok(())) => {
                    inner
                        .mutate_state(|s| {
                            s.status_notice = Some("Резервная копия ASTATBAK1 сохранена".into())
                        })
                        .await;
                    inner
                        .push_log("sec", LogLevel::Info, "Экспортирована зашифрованная резервная копия ASTATBAK1")
                        .await;
                }
                Ok(Err(err)) => {
                    let msg = ErrorHumanizer::humanize(Some(&err)).message;
                    inner.mutate_state(|s| s.status_notice = Some(msg)).await;
                    inner
                        .push_log("sec", LogLevel::Warn, &format!("Экспорт бэкапа: {err}"))
                        .await;
                }
                Err(_) => {}
            }
        });
    }

    pub fn import_encrypted_backup(&self, src: PathBuf, passphrase: String) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            struct ZeroizeString(String);
            impl Drop for ZeroizeString {
                fn drop(&mut self) {
                    // SAFETY: overwriting UTF-8 bytes with ASCII zeros leaves valid UTF-8.
                    unsafe { crate::dpapi::secure_zero(self.0.as_bytes_mut()) };
                }
            }
            struct ZeroizeVec(Vec<u8>);
            impl Drop for ZeroizeVec {
                fn drop(&mut self) {
                    crate::dpapi::secure_zero(&mut self.0);
                }
            }

            const MAX_BACKUP_FILE_BYTES: u64 = 16 * 1024 * 1024;
            let res = tokio::task::spawn_blocking(
                move || -> Result<crate::model::PersistedAppData, String> {
                    use std::io::Read;
                    let passphrase = ZeroizeString(passphrase);
                    if !AssetIntegrity::is_regular_non_reparse_file(&src) {
                        return Err("Файл резервной копии недоступен".into());
                    }
                    let meta = fs::metadata(&src).map_err(|e| e.to_string())?;
                    if meta.len() == 0 || meta.len() > MAX_BACKUP_FILE_BYTES {
                        return Err("Размер файла резервной копии превышает лимит 16 МБ".into());
                    }
                    let mut file = fs::File::open(&src).map_err(|e| e.to_string())?;
                    let mut bytes = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
                    file.by_ref()
                        .take(MAX_BACKUP_FILE_BYTES + 1)
                        .read_to_end(&mut bytes)
                        .map_err(|e| e.to_string())?;
                    if bytes.len() as u64 > MAX_BACKUP_FILE_BYTES {
                        return Err("Размер файла резервной копии превышает лимит 16 МБ".into());
                    }
                    let pt = ZeroizeVec(
                        BackupCrypto::decrypt(&bytes, &passphrase.0).map_err(|e| e.to_string())?,
                    );
                    serde_json::from_slice(&pt.0).map_err(|e| e.to_string())
                },
            )
            .await;
            match res {
                Ok(Ok(data)) => {
                    let node_count = data.nodes.len();
                    inner
                        .mutate_state(|s| {
                            apply_persisted_backup_fields(s, data);
                            s.status_notice = Some(format!("Импортирован бэкап: {node_count} серверов"));
                        })
                        .await;
                    inner.persist_current_state().await;
                    inner
                        .push_log(
                            "sec",
                            LogLevel::Info,
                            &format!("Восстановлена резервная копия ASTATBAK1 ({node_count} серверов)"),
                        )
                        .await;
                    inner.ping_all_nodes_inner().await;
                }
                Ok(Err(err)) => {
                    let msg = ErrorHumanizer::humanize(Some(&err)).message;
                    inner.mutate_state(|s| s.status_notice = Some(msg)).await;
                    inner
                        .push_log("sec", LogLevel::Warn, &format!("Импорт бэкапа: {err}"))
                        .await;
                }
                Err(_) => {}
            }
        });
    }

    pub fn copy_filtered_logs(&self) {
        let s = self.snapshot();
        let q = s.log_search.trim().to_lowercase();
        let lines: Vec<String> = s
            .logs
            .iter()
            .filter(|log| {
                let lvl_ok = match s.log_filter {
                    LogFilter::All => true,
                    LogFilter::Info => log.level == LogLevel::Info,
                    LogFilter::Warn => log.level == LogLevel::Warn,
                    LogFilter::Error => log.level == LogLevel::Error,
                };
                let q_ok = q.is_empty()
                    || log.message.to_lowercase().contains(&q)
                    || log.source.to_lowercase().contains(&q);
                lvl_ok && q_ok
            })
            .map(|it| {
                format!(
                    "[{}][{}][{}] {}",
                    it.time,
                    it.source,
                    it.level.label(),
                    redact_sensitive(&it.message)
                )
            })
            .collect();
        let count = lines.len();
        if storage::copy_to_clipboard(&lines.join("\n"), false) {
            self.update_ui(move |st| {
                st.logs_copied = true;
                st.status_notice = Some(format!("Скопировано строк: {count}"));
            });
        }
    }

    pub fn copy_node_uri(&self, node_id: &str) {
        let s = self.snapshot();
        let Some(node) = s.nodes.iter().find(|n| n.id == node_id) else {
            return;
        };
        let text = node
            .raw_uri
            .clone()
            .unwrap_or_else(|| format!("{}://{}", node.protocol_kind, node.endpoint));
        let owned = node_id.to_owned();
        if storage::copy_to_clipboard(&text, true) {
            self.update_ui(move |st| st.uri_copied_id = Some(owned));
        }
    }

    pub fn copy_diagnostics_report(&self) {
        let s = self.snapshot();
        let mut report = String::new();
        report.push_str(&format!(
            "ASTAT v{APP_VERSION} ({APP_CODENAME}) Core Diagnostic Report\n"
        ));
        report.push_str(&format!(
            "Status={:?} Mode={:?} Routing={:?} AutoGoal={:?} Pinned={}\n",
            s.status, s.connection_mode, s.routing_mode, s.auto_goal, s.manual_node_pinned
        ));
        report.push_str(&format!(
            "Elevated={} CoreAvailable={} Nodes={} Subs={}\n",
            s.is_elevated,
            s.core_available,
            s.nodes.len(),
            s.subscriptions.len()
        ));
        report.push_str(&format!(
            "DNS={:?} CustomDoH={} FakeIP={} TunStack={:?} AdBlock={} KillSwitch={}(engaged={})\n",
            s.dns_preset,
            if s.custom_doh_url.trim().is_empty() {
                "none"
            } else {
                "set"
            },
            s.fake_ip_enabled,
            s.tun_stack,
            s.adblock_enabled,
            s.kill_switch_enabled,
            s.kill_switch_engaged
        ));
        report.push_str(&format!(
            "AllowLAN={} Fragment={} SingMux={} TransferCheck={}\n",
            s.allow_lan_enabled, s.fragment_enabled, s.sing_mux_enabled, s.transfer_check_enabled
        ));
        report.push_str(&format!("--- Logs ({}) ---\n", s.logs.len()));
        for l in &s.logs {
            report.push_str(&format!(
                "[{}][{}][{}] {}\n",
                l.time,
                l.source,
                l.level.label(),
                redact_sensitive(&l.message)
            ));
        }
        if storage::copy_to_clipboard(&report, false) {
            self.update_ui(|st| st.diag_copied = true);
        }
    }

    pub fn refresh_running_apps(&self) {
        if self.snapshot().running_apps_loading {
            return;
        }
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            inner.mutate_state(|s| s.running_apps_loading = true).await;
            let apps = tokio::task::spawn_blocking(security::enumerate_running_desktop_apps)
                .await
                .unwrap_or_default();
            inner
                .mutate_state(|s| {
                    s.running_apps = apps;
                    s.running_apps_loading = false;
                })
                .await;
        });
    }

    pub fn set_process_rule(&self, exe_name: String, action: Option<RuleAction>) {
        let clean = exe_name
            .trim()
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("")
            .to_owned();
        if clean.is_empty() {
            return;
        }
        let Some(entry) = sanitize_running_process_entries([clean.as_str()])
            .into_iter()
            .next()
        else {
            self.update_ui(move |s| {
                s.status_notice = Some(format!("Недопустимое имя процесса: {clean}"))
            });
            return;
        };
        if entry.is_protected_core {
            let nm = entry.exe_name;
            self.update_ui(move |s| {
                s.status_notice = Some(format!(
                    "{nm} — системный процесс ASTAT (защищён от зацикливания)"
                ))
            });
            return;
        }
        let exe = entry.exe_name;
        self.update_and_maybe_restart(
            move |s| {
                s.rules.retain(|r| {
                    !(r.kind == RuleKind::ProcessName && r.value.eq_ignore_ascii_case(&exe))
                });
                if let Some(act) = action {
                    s.rules.push(CustomRule::new(
                        format!("app-{}", now_epoch_ms()),
                        RuleKind::ProcessName,
                        exe.clone(),
                        act,
                    ));
                    s.status_notice = Some(format!("{exe} → {}", act.label()));
                } else {
                    s.status_notice = Some(format!("Правило для {exe} удалено"));
                }
            },
            true,
        );
    }

    pub fn add_rule(&self) {
        let s = self.snapshot();
        let v = s.new_rule_value.trim().to_owned();
        if v.is_empty() {
            return;
        }
        let kind = if v.contains('/') {
            RuleKind::IpCidr
        } else if v.to_ascii_lowercase().ends_with(".exe") {
            RuleKind::ProcessName
        } else {
            RuleKind::DomainSuffix
        };
        let rule = CustomRule::new(format!("r-{}", now_epoch_ms()), kind, v, s.new_rule_action);
        if config_builder::format_valid_rule(&rule).is_none() {
            self.update_ui(|st| {
                st.status_notice =
                    Some("Некорректное правило: проверьте домен, CIDR или имя .exe".into())
            });
            return;
        }
        self.update_and_maybe_restart(
            move |st| {
                st.rules.push(rule);
                st.new_rule_value.clear();
            },
            true,
        );
    }

    pub fn add_quick_rule(&self, conn: &ActiveConnection, action: RuleAction) {
        let host = conn.host.trim();
        if host.is_empty() || host == "—" {
            return;
        }
        let clean_ip = host.trim_matches(|c| c == '[' || c == ']');
        let (kind, value) = if host.contains('/') {
            (RuleKind::IpCidr, host.to_owned())
        } else if let Ok(ip) = clean_ip.parse::<std::net::IpAddr>() {
            let cidr = match ip {
                std::net::IpAddr::V4(v4) => format!("{v4}/32"),
                std::net::IpAddr::V6(v6) => format!("{v6}/128"),
            };
            (RuleKind::IpCidr, cidr)
        } else if host.to_ascii_lowercase().ends_with(".exe") {
            (RuleKind::ProcessName, host.to_owned())
        } else {
            (RuleKind::DomainSuffix, host.to_owned())
        };
        let rule = CustomRule::new(format!("qc-{}", now_epoch_ms()), kind, value, action);
        if config_builder::format_valid_rule(&rule).is_none() {
            self.update_ui(|st| {
                st.status_notice =
                    Some("Некорректное правило: проверьте домен, CIDR или имя .exe".into())
            });
            return;
        }
        self.update_and_maybe_restart(
            move |st| {
                st.rules.push(rule);
                st.bypass_right_tab = BypassRightTab::Rules;
            },
            true,
        );
    }

    pub fn toggle_rule(&self, id: String) {
        self.update_and_maybe_restart(
            move |s| {
                if let Some(r) = s.rules.iter_mut().find(|r| r.id == id) {
                    r.enabled = !r.enabled;
                }
            },
            true,
        );
    }

    pub fn remove_rule(&self, id: String) {
        self.update_and_maybe_restart(
            move |s| {
                s.rules.retain(|r| r.id != id);
            },
            true,
        );
    }

    pub fn close_all_connections(&self) {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            inner.controller_delete("/connections").await;
            inner.mutate_state(|s| s.connections.clear()).await;
        });
    }

    pub fn toggle_zapret(&self) {
        let op_gen = self.inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(prev) = self.inner.connect_task.lock().unwrap().take() {
            prev.abort();
        }
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let _guard = inner.lifecycle_lock.lock().await;
            if inner.closed.load(Ordering::Relaxed)
                || op_gen != inner.operation_gen.load(Ordering::SeqCst)
            {
                return;
            }
            let (zapret_on, preset, default_preset, vpn_status) = {
                let s = inner.state.read().await;
                (
                    s.zapret_enabled,
                    s.selected_zapret_preset.clone(),
                    s.zapret_presets.first().map(|p| p.id.clone()).unwrap_or_default(),
                    s.status,
                )
            };
            let proc_alive = inner
                .zapret_proc
                .lock()
                .unwrap()
                .as_mut()
                .is_some_and(|c| matches!(c.try_wait(), Ok(None)));
            if zapret_on || proc_alive || inner.using_service_zapret.load(Ordering::Relaxed) {
                inner.stop_zapret_async().await;
                inner.mutate_state(|s| s.zapret_enabled = false).await;
                inner
                    .push_log("dpi", LogLevel::Info, "Zapret DPI и WinDivert остановлены")
                    .await;
                inner.persist_current_state().await;
                return;
            }
            if !inner.check_external_conflicts_or_notify("Zapret", false).await {
                return;
            }
            if op_gen != inner.operation_gen.load(Ordering::SeqCst) {
                return;
            }
            if vpn_status != VpnStatus::Disconnected
                || inner.using_service.load(Ordering::Relaxed)
                || inner.citrus_proc.lock().unwrap().is_some()
            {
                inner.stop_citrus_internal(true).await;
                inner
                    .mutate_state(|s| {
                        s.status = VpnStatus::Disconnected;
                        s.download_mbps = 0.0;
                        s.upload_mbps = 0.0;
                        s.connections.clear();
                        s.status_notice = Some("VPN остановлен — включён Zapret DPI".into());
                    })
                    .await;
                inner
                    .push_log(
                        "core",
                        LogLevel::Info,
                        "VPN остановлен во избежание конфликта с Zapret / WinDivert",
                    )
                    .await;
            }
            let target_preset = if preset.is_empty() { default_preset } else { preset };
            inner.start_zapret_internal(&target_preset, op_gen).await;
            inner.persist_current_state().await;
        });
    }

    pub fn select_zapret_preset(&self, preset_id: String) {
        let op_gen = self.inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let _guard = inner.lifecycle_lock.lock().await;
            let active = inner
                .mutate_state(|s| {
                    s.selected_zapret_preset = preset_id.clone();
                    s.zapret_enabled
                })
                .await
                || inner.using_service_zapret.load(Ordering::Relaxed);
            if active && !inner.closed.load(Ordering::Relaxed) && op_gen == inner.operation_gen.load(Ordering::SeqCst) {
                if !inner.check_external_conflicts_or_notify("Zapret", true).await {
                    inner.persist_current_state().await;
                    return;
                }
                inner.stop_zapret_async().await;
                if op_gen == inner.operation_gen.load(Ordering::SeqCst) {
                    inner.start_zapret_internal(&preset_id, op_gen).await;
                }
            }
            inner.persist_current_state().await;
        });
    }

    /// Graceful synchronous shutdown — stops probe, VPN, Zapret, and flushes dirty state.
    pub fn shutdown(&self) {
        if self.inner.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.inner.operation_gen.fetch_add(1, Ordering::SeqCst);
        if let Some(t) = self.inner.connect_task.lock().unwrap().take() {
            t.abort();
        }
        if let Some(t) = self.inner.telemetry_task.lock().unwrap().take() {
            t.abort();
        }
        if let Some(t) = self.inner.auto_update_task.lock().unwrap().take() {
            t.abort();
        }
        if let Some(t) = self.inner.persist_debounce_task.lock().unwrap().take() {
            t.abort();
        }
        if let Some(t) = self.inner.pulse_task.lock().unwrap().take() {
            t.abort();
        }
        if let Some(t) = self.inner.service_zapret_watch_task.lock().unwrap().take() {
            t.abort();
        }
        let sub_tasks = std::mem::take(&mut *self.inner.active_sub_tasks.lock().unwrap());
        for (_, t) in sub_tasks {
            t.abort();
        }

        let inner = Arc::clone(&self.inner);
        let handle = inner.handle.clone();
        let run_teardown = move || {
            handle.block_on(async move {
                if inner.pending_persist_dirty.load(Ordering::Relaxed) {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(1500),
                        inner.persist_current_state(),
                    )
                    .await;
                }
                let ks_enabled = inner.state.read().await.kill_switch_enabled;
                inner.stop_probe_core_blocking();
                inner.stop_citrus_internal(!ks_enabled).await;
                inner.stop_zapret_internal();
            });
        };
        if tokio::runtime::Handle::try_current().is_err() {
            run_teardown();
        } else {
            // Dropped on a Tokio worker thread: offload full async teardown (including
            // dirty-state flush, service VPN stop, KS disengage, and TUN cleanup) onto a
            // dedicated OS thread with a bounded wait so we never panic or leak VPN state.
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            if std::thread::Builder::new()
                .name("astat-shutdown".into())
                .spawn(move || {
                    run_teardown();
                    let _ = done_tx.send(());
                })
                .is_ok()
            {
                let _ = done_rx.recv_timeout(Duration::from_secs(6));
            }
        }
    }

    pub fn update_and_maybe_restart<F>(&self, f: F, restart: bool)
    where
        F: FnOnce(&mut VpnUiState) + Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        self.inner.handle.spawn(async move {
            let need_restart = inner
                .mutate_state(|s| {
                    f(s);
                    restart && s.status != VpnStatus::Disconnected
                })
                .await;
            inner.persist_async(true);
            if need_restart {
                let g = inner.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
                inner.connect_inner(g).await;
            }
        });
    }
}

impl Drop for CitrusCoreEngine {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) == 1 {
            self.shutdown();
        }
    }
}

// =========================================================================
// EngineInner async implementation
// =========================================================================

impl EngineInner {
    async fn mutate_state<R>(&self, f: impl FnOnce(&mut VpnUiState) -> R) -> R {
        let mut guard = self.state.write().await;
        let ret = f(&mut guard);
        let snap = Arc::new(guard.clone());
        drop(guard);
        let _ = self.state_tx.send(snap);
        ret
    }

    async fn push_log(&self, source: &str, level: LogLevel, msg: &str) {
        let line = EngineLogLine {
            time: now_log_time(),
            source: source.to_owned(),
            level,
            message: redact_sensitive(msg),
        };
        self.mutate_state(|s| {
            s.logs.push(line);
            if s.logs.len() > MAX_LOG_LINES {
                let excess = s.logs.len() - MAX_LOG_LINES;
                s.logs.drain(0..excess);
            }
        })
        .await;
    }

    async fn active_tunnel_proxy_port(&self) -> Option<u16> {
        let connected = self.state.read().await.status == VpnStatus::Connected;
        let port = self.active_mixed_port.load(Ordering::Relaxed);
        (connected && port > 0).then_some(port)
    }

    fn persist_async(self: &Arc<Self>, immediate: bool) {
        self.pending_persist_dirty.store(true, Ordering::Relaxed);
        if let Some(prev) = self.persist_debounce_task.lock().unwrap().take() {
            prev.abort();
        }
        let inner = Arc::clone(self);
        let task = self.handle.spawn(async move {
            if !immediate {
                tokio::time::sleep(PERSIST_DEBOUNCE).await;
            }
            inner.persist_current_state().await;
        });
        *self.persist_debounce_task.lock().unwrap() = Some(task);
    }

    async fn persist_current_state(&self) {
        let _guard = self.persist_lock.lock().await;
        self.pending_persist_dirty.store(false, Ordering::Relaxed);
        let data = self
            .state
            .read()
            .await
            .to_persisted(self.imported_from_remontyash.load(Ordering::Relaxed));
        let path = storage::state_file();
        let ok = tokio::task::spawn_blocking(move || storage::save_state(&path, &data))
            .await
            .unwrap_or(false);
        if !ok {
            let should_warn = {
                let mut last = self.last_dpapi_warn.lock().unwrap();
                match *last {
                    None => {
                        *last = Some(Instant::now());
                        true
                    }
                    Some(t) if t.elapsed() >= DPAPI_WARN_COOLDOWN => {
                        *last = Some(Instant::now());
                        true
                    }
                    _ => false,
                }
            };
            if should_warn {
                self.push_log(
                    "sec",
                    LogLevel::Warn,
                    "Ошибка шифрования DPAPI — state.json не перезаписан открытым текстом",
                )
                .await;
            }
        }
    }

    async fn bootstrap(self: &Arc<Self>) {
        self.mutate_state(|s| s.boot_stage = "Проверка окружения…".into())
            .await;

        let ipc_clone = Arc::clone(&self.ipc);
        let (mig_res, elevated, svc_avail, presets, autostart_initial) =
            tokio::task::spawn_blocking(move || {
                let mig = storage::migrate_legacy_state_default();
                let elev = storage::is_elevated();
                let svc = ipc_clone.is_available(true);
                let z = storage::discover_zapret_presets();
                let auto = storage::is_autostart_enabled();
                (mig, elev, svc, z, auto)
            })
            .await
            .unwrap_or_default();

        if mig_res.migrated_state {
            self.push_log(
                "sys",
                LogLevel::Info,
                "Миграция данных v7: ASTAT-Liquid → ASTAT (state.json сохранён)",
            )
            .await;
        }
        if mig_res.cleaned_legacy_runtime > 0 {
            self.push_log(
                "sys",
                LogLevel::Info,
                &format!("Удалены устаревшие runtime-файлы: {}", mig_res.cleaned_legacy_runtime),
            )
            .await;
        }
        if let Some(ref err) = mig_res.error {
            self.push_log(
                "sys",
                LogLevel::Warn,
                &format!("Ошибка миграции legacy state.json: {err}"),
            )
            .await;
        }

        let ipc_st = Arc::clone(&self.ipc);
        let svc_status = if svc_avail {
            tokio::task::spawn_blocking(move || ipc_st.status().ok())
                .await
                .ok()
                .flatten()
        } else {
            None
        };

        self.mutate_state(|s| s.boot_stage = "Загрузка профилей…".into())
            .await;
        let stale_marker = mig_res.stale_legacy_proxy_server.clone();
        let (persisted, core_dir) = tokio::task::spawn_blocking(move || {
            let p = storage::load_state(&storage::state_file());
            storage::cleanup_stale_proxy_if_ours(stale_marker.as_deref());
            let dir = storage::find_core_dir();
            (p, dir)
        })
        .await
        .unwrap_or((None, None));

        if svc_avail
            && let Some(ref st) = svc_status
            && !st.vpn_running
            && st.ks_engaged
        {
            let ipc_ks = Arc::clone(&self.ipc);
            let recovered = tokio::task::spawn_blocking(move || {
                ipc_ks.disengage_kill_switch().unwrap_or(false)
            })
            .await
            .unwrap_or(false);
            if recovered {
                self.push_log(
                    "ks",
                    LogLevel::Info,
                    "Восстановление: сняты устаревшие фильтры Kill Switch (WFP)",
                )
                .await;
            }
        }
        if svc_avail {
            let ver = svc_status
                .as_ref()
                .map(|s| s.version.as_str())
                .filter(|v| !v.is_empty())
                .unwrap_or(APP_VERSION);
            self.push_log(
                "svc",
                LogLevel::Info,
                &format!("Подключена служба ASTATService ({ver})"),
            )
            .await;
        }

        let mut autostart_enabled = autostart_initial;
        let mut next = VpnUiState {
            is_elevated: elevated,
            core_available: core_dir.is_some(),
            zapret_presets: presets.clone(),
            kill_switch_available: svc_avail,
            kill_switch_engaged: svc_status.as_ref().is_some_and(|s| s.ks_engaged),
            ..Default::default()
        };

        if let Some(p) = persisted {
            self.imported_from_remontyash
                .store(p.imported_from_remontyash, Ordering::Relaxed);
            next.subscriptions = p.subscriptions.iter().map(|s| s.to_runtime()).collect();
            next.nodes = p.nodes.iter().map(|n| n.to_runtime()).collect();
            next.selected_node_id = p.selected_node_id;
            next.favorite_ids = p.favorite_ids.into_iter().collect();
            next.rules = p.rules.iter().map(|r| r.to_runtime()).collect();
            next.connection_mode =
                ConnectionMode::from_name(&p.connection_mode).unwrap_or(ConnectionMode::SystemProxy);
            next.routing_mode =
                RoutingMode::from_name(&p.routing_mode).unwrap_or(RoutingMode::AllExceptRu);
            next.dns_preset =
                DnsPreset::from_name(&p.dns_preset).unwrap_or(DnsPreset::Cloudflare);
            next.fake_ip_enabled = p.fake_ip_enabled;
            next.tun_stack = TunStack::from_name(&p.tun_stack).unwrap_or(TunStack::Mixed);
            next.kill_switch_enabled = p.kill_switch_enabled;
            next.allow_lan_in_kill_switch = p.allow_lan_in_kill_switch;
            next.fixed_mixed_port = if (1024..=65535).contains(&p.fixed_mixed_port) {
                p.fixed_mixed_port as u16
            } else {
                0
            };
            next.allow_lan_enabled = p.allow_lan_enabled;
            next.lan_port = if (1024..=65535).contains(&p.lan_port) {
                p.lan_port as u16
            } else {
                0
            };
            next.lan_password = p.lan_password;
            next.custom_doh_url = p.custom_doh_url;
            next.fragment_enabled = p.fragment_enabled;
            next.sing_mux_enabled = p.sing_mux_enabled;
            next.transfer_check_enabled = p.transfer_check_enabled;
            next.adblock_enabled = p.adblock_enabled;
            next.reject_insecure_tls = p.reject_insecure_tls;
            next.allow_insecure_http_subscriptions = p.allow_insecure_http_subscriptions;
            next.auto_update_subscriptions = p.auto_update_subscriptions;
            next.fingerprint =
                ClientFingerprint::from_name(&p.fingerprint).unwrap_or(ClientFingerprint::Chrome);
            next.auto_connect_on_start = p.auto_connect_on_start;
            next.auto_fastest_enabled = p.auto_fastest_enabled;
            next.auto_goal = AutoGoal::from_name(&p.auto_goal).unwrap_or(AutoGoal::Fastest);
            next.manual_node_pinned = p.manual_node_pinned;
            next.zapret_enabled = false;
            next.selected_zapret_preset = if p.selected_zapret_preset.is_empty() {
                presets.first().map(|z| z.id.clone()).unwrap_or_default()
            } else {
                p.selected_zapret_preset
            };
            next.backdrop_preset = BackdropPreset::from_id(&p.backdrop_preset);
            next.backdrop_shape = BackdropShape::from_id(&p.backdrop_shape);
            next.backdrop_hue_shift_deg = p.backdrop_hue_shift_deg;
            next.backdrop_intensity = p.backdrop_intensity;
            next.flute_strength = p.flute_strength;
            next.graphics_mode =
                GraphicsMode::from_name(&p.graphics_mode).unwrap_or(GraphicsMode::Auto);
            next.last_release_counter = p.last_release_counter;
        } else {
            next.connection_mode = if elevated || svc_avail {
                ConnectionMode::VpnTun
            } else {
                ConnectionMode::SystemProxy
            };
            next.kill_switch_enabled = svc_avail;
            next.selected_zapret_preset = presets.first().map(|z| z.id.clone()).unwrap_or_default();
        }

        // One-time read-only import from %APPDATA%\RemontyashConnect\config.json.
        let mut imported_summary = None;
        let marker = storage::remontyash_import_marker_file();
        let legacy_rc = storage::legacy_remontyash_config_file();
        if storage::should_import_remontyash_once(
            next.subscriptions.len(),
            &marker,
            &legacy_rc,
            self.imported_from_remontyash.load(Ordering::Relaxed),
        ) {
            if let Some(bundle) = parse_remontyash_connect_config(&legacy_rc) {
                imported_summary = Some((
                    bundle.subscriptions.len(),
                    bundle.nodes.len(),
                    bundle.rules.len(),
                ));
                next.subscriptions = bundle.subscriptions;
                if next.nodes.is_empty() {
                    next.nodes = bundle.nodes;
                }
                if next.rules.is_empty() && !bundle.rules.is_empty() {
                    next.rules = bundle.rules;
                }
                next.favorite_ids.extend(bundle.favorite_ids);
                if next.selected_node_id.is_empty() && !bundle.selected_node_id.is_empty() {
                    next.selected_node_id = bundle.selected_node_id;
                }
                if let Some(rm) = bundle.routing_mode.as_deref().and_then(RoutingMode::from_name) {
                    next.routing_mode = rm;
                }
                if let Some(cm) = bundle
                    .connection_mode
                    .as_deref()
                    .and_then(ConnectionMode::from_name)
                    && (cm != ConnectionMode::VpnTun || elevated || svc_avail)
                {
                    next.connection_mode = cm;
                }
                if let Some(dp) = bundle.dns_preset.as_deref().and_then(DnsPreset::from_name) {
                    next.dns_preset = dp;
                }
                if let Some(ts) = bundle.tun_stack.as_deref().and_then(TunStack::from_name) {
                    next.tun_stack = ts;
                }
                if let Some(fp) = bundle
                    .fingerprint
                    .as_deref()
                    .and_then(ClientFingerprint::from_name)
                {
                    next.fingerprint = fp;
                }
                if let Some(v) = bundle.fake_ip_enabled {
                    next.fake_ip_enabled = v;
                }
                if let Some(v) = bundle.adblock_enabled {
                    next.adblock_enabled = v;
                }
                if let Some(v) = bundle.kill_switch_enabled {
                    next.kill_switch_enabled = v;
                }
                if let Some(v) = bundle.allow_lan_enabled {
                    next.allow_lan_enabled = v;
                }
                if let Some(v) = bundle.auto_connect_on_start {
                    next.auto_connect_on_start = v;
                }
                if let Some(v) = bundle.auto_fastest_enabled {
                    next.auto_fastest_enabled = v;
                }
                if let Some(v) = bundle.fragment_enabled {
                    next.fragment_enabled = v;
                }
                if let Some(v) = bundle.sing_mux_enabled {
                    next.sing_mux_enabled = v;
                }
                if let Some(v) = bundle.custom_doh_url
                    && next.custom_doh_url.is_empty()
                {
                    next.custom_doh_url = v;
                }
                if let Some(v) = bundle.fixed_mixed_port
                    && next.fixed_mixed_port == 0
                {
                    next.fixed_mixed_port = v;
                }
                if bundle.auto_start_windows == Some(true) && !autostart_enabled {
                    if storage::set_autostart_enabled(true).is_ok() {
                        autostart_enabled = true;
                    }
                }
            }
            self.imported_from_remontyash.store(true, Ordering::Relaxed);
            storage::mark_remontyash_import_completed(&marker);
        }

        if next.selected_node_id.is_empty()
            || !next.nodes.iter().any(|n| n.id == next.selected_node_id)
        {
            next.selected_node_id = next.nodes.first().map(|n| n.id.clone()).unwrap_or_default();
        }
        next.inspected_node_id = next.selected_node_id.clone();
        next.current_ping_ms = next
            .nodes
            .iter()
            .find(|n| n.id == next.selected_node_id)
            .map(|n| n.base_ping_ms)
            .unwrap_or(0);
        next.auto_start_windows = autostart_enabled;
        let auto_connect = next.auto_connect_on_start;
        let has_nodes = !next.nodes.is_empty();
        let selected_city = next
            .selected_node()
            .map(|n| n.city.clone())
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| "серверу".into());

        self.mutate_state(|s| *s = next).await;

        self.push_log(
            "core",
            LogLevel::Info,
            if core_dir.is_some() {
                "Citrus найден: core/citrus.exe"
            } else {
                "Ядро core/citrus.exe не найдено!"
            },
        )
        .await;
        if let Some((sc, nc, rc)) = imported_summary {
            self.push_log(
                "sub",
                LogLevel::Info,
                &format!("Однократный импорт из RemontyashConnect: {sc} подписок, {nc} узлов, {rc} правил"),
            )
            .await;
            self.persist_async(true);
        }
        if !elevated && !svc_avail {
            self.push_log(
                "net",
                LogLevel::Info,
                "Без прав администратора и без ASTATService — доступен System Proxy / Local",
            )
            .await;
        }
        if auto_connect && has_nodes && core_dir.is_some() {
            self.mutate_state(|s| s.boot_stage = format!("Подключение к {selected_city}…"))
                .await;
            let g = self.operation_gen.fetch_add(1, Ordering::SeqCst) + 1;
            self.connect_inner(g).await;
        } else if has_nodes {
            self.mutate_state(|s| s.boot_stage = "Подготовка графики…".into())
                .await;
            self.ping_all_nodes_inner().await;
        } else {
            self.mutate_state(|s| s.boot_stage = "Подготовка графики…".into())
                .await;
        }
        self.start_auto_update_loop();
    }

    fn start_auto_update_loop(self: &Arc<Self>) {
        if let Some(prev) = self.auto_update_task.lock().unwrap().take() {
            prev.abort();
        }
        let inner = Arc::clone(self);
        let task = self.handle.spawn(async move {
            tokio::time::sleep(Duration::from_secs(8)).await;
            while !inner.closed.load(Ordering::Relaxed) {
                inner.trigger_due_subscription_updates().await;
                tokio::time::sleep(AUTO_UPDATE_CHECK_INTERVAL).await;
            }
        });
        *self.auto_update_task.lock().unwrap() = Some(task);
    }

    async fn trigger_due_subscription_updates(self: &Arc<Self>) {
        let (enabled, due_ids) = {
            let s = self.state.read().await;
            let now = now_epoch_ms();
            let ids: Vec<String> = s
                .subscriptions
                .iter()
                .filter(|sub| is_subscription_due_for_update(sub, now))
                .map(|sub| sub.id.clone())
                .collect();
            (s.auto_update_subscriptions, ids)
        };
        if !enabled || due_ids.is_empty() {
            return;
        }
        let via = if self.active_tunnel_proxy_port().await.is_some() {
            " (через туннель)"
        } else {
            ""
        };
        self.push_log(
            "sub",
            LogLevel::Info,
            &format!("Автообновление подписок: {}{via}", due_ids.len()),
        )
        .await;
        for id in due_ids {
            let inner = Arc::clone(self);
            self.handle.spawn(async move {
                inner.refresh_subscription_inner(&id).await;
            });
        }
    }

    async fn check_external_conflicts_or_notify(&self, action_label: &str, own_zapret_active: bool) -> bool {
        let mut own_pids = BTreeSet::new();
        own_pids.insert(std::process::id());
        if let Some(ref c) = *self.citrus_proc.lock().unwrap() {
            own_pids.insert(c.id());
        }
        if let Some(ref z) = *self.zapret_proc.lock().unwrap() {
            own_pids.insert(z.id());
        }
        let dirs = storage::own_install_root_dirs();
        let report = tokio::task::spawn_blocking(move || {
            ExternalConflictGuard::scan_live(&own_pids, &dirs, own_zapret_active)
        })
        .await
        .unwrap_or_default();
        if !report.has_conflict() {
            return true;
        }
        let msg = report.to_user_message(action_label);
        let detail = report
            .conflicts
            .iter()
            .map(|c| format!("{}: {}", c.label, c.detail))
            .collect::<Vec<_>>()
            .join("; ");
        self.mutate_state(|s| s.status_notice = Some(msg.clone())).await;
        self.push_log("guard", LogLevel::Warn, &format!("{msg} [{detail}]"))
            .await;
        false
    }

    async fn connect_inner(self: &Arc<Self>, op_gen: u64) {
        let _guard = self.lifecycle_lock.lock().await;
        if self.closed.load(Ordering::Relaxed) || op_gen != self.operation_gen.load(Ordering::SeqCst) {
            return;
        }
        let Some(core_dir) = storage::find_core_dir() else {
            self.mutate_state(|s| {
                s.status = VpnStatus::Disconnected;
                s.status_notice = Some("Не найден core/citrus.exe".into());
            })
            .await;
            self.push_log("core", LogLevel::Warn, "core/citrus.exe не найден рядом с приложением")
                .await;
            return;
        };

        let s_init = self.state.read().await.clone();
        if s_init.nodes.is_empty() {
            self.mutate_state(|s| {
                s.status = VpnStatus::Disconnected;
                s.status_notice = Some("Добавьте подписку или URI узла".into());
            })
            .await;
            return;
        }
        let Some(selected) = s_init.selected_node().cloned() else {
            return;
        };

        let own_zapret = s_init.zapret_enabled || self.using_service_zapret.load(Ordering::Relaxed);
        if !self.check_external_conflicts_or_notify("VPN", own_zapret).await {
            return;
        }
        if op_gen != self.operation_gen.load(Ordering::SeqCst) {
            return;
        }

        let ipc_avail = Arc::clone(&self.ipc);
        let svc_available = tokio::task::spawn_blocking(move || ipc_avail.is_available(false))
            .await
            .unwrap_or(false);
        let elevated = storage::is_elevated();
        if s_init.connection_mode == ConnectionMode::VpnTun && !svc_available && !elevated {
            let msg = "Для режима TUN нужна служба ASTATService или запуск от имени администратора";
            self.mutate_state(|s| {
                s.status = VpnStatus::Disconnected;
                s.status_notice = Some(msg.into());
            })
            .await;
            self.push_log("tun", LogLevel::Warn, msg).await;
            return;
        }

        self.stop_citrus_internal(true).await;
        if own_zapret {
            self.stop_zapret_async().await;
            self.mutate_state(|s| {
                s.zapret_enabled = false;
                s.status_notice = Some("Zapret остановлен для запуска VPN".into());
            })
            .await;
            self.push_log("dpi", LogLevel::Info, "Zapret остановлен перед запуском VPN")
                .await;
            self.persist_async(true);
        }

        *self.last_citrus_error.lock().unwrap() = None;
        self.mutate_state(|s| {
            s.status = VpnStatus::Connecting;
            s.is_node_picker_open = false;
            s.download_mbps = 0.0;
            s.upload_mbps = 0.0;
        })
        .await;

        if let Err(err) = config_builder::validate_allow_lan(s_init.allow_lan_enabled, &s_init.lan_password) {
            let msg = ErrorHumanizer::humanize(Some(&err.to_string())).message;
            self.mutate_state(|s| {
                s.status = VpnStatus::Disconnected;
                s.status_notice = Some(msg);
            })
            .await;
            self.push_log("sec", LogLevel::Warn, "Allow LAN отклонён: пароль отсутствует или слабый")
                .await;
            return;
        }

        self.probe_gen.fetch_add(1, Ordering::SeqCst);
        self.stop_probe_core_async().await;
        let preferred_port = if s_init.allow_lan_enabled && s_init.lan_port >= 1024 {
            s_init.lan_port
        } else if s_init.fixed_mixed_port >= 1024 {
            s_init.fixed_mixed_port
        } else {
            0
        };
        let mixed_port = storage::find_free_loopback_port(preferred_port);
        let ctrl_port = storage::find_free_loopback_port(0);
        let dns_port = storage::find_free_loopback_tcp_udp_port(0);
        self.active_mixed_port.store(mixed_port, Ordering::Relaxed);
        self.active_controller_port.store(ctrl_port, Ordering::Relaxed);

        let mut vk_local_port = None;
        let mut vk_params: Option<VkTurnServiceParams> = None;
        if selected.protocol_kind == "vkturn" {
            if !svc_available {
                let msg = "VK/WB TURN требует запущенной службы ASTATService";
                self.mutate_state(|s| {
                    s.status = VpnStatus::Disconnected;
                    s.status_notice = Some(msg.into());
                })
                .await;
                self.push_log("turn", LogLevel::Warn, msg).await;
                return;
            }
            let broker_url = selected.turn_broker_url.as_deref().unwrap_or("").trim().to_owned();
            if !broker_url.is_empty() {
                let broker_ok = is_valid_broker_url(&broker_url)
                    && Url::parse(&broker_url)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_owned))
                        .is_some_and(|h| validate_resolved_host_not_ssrf(&h).is_ok());
                if !broker_ok {
                    let msg = "Недопустимый URL TURN-брокера";
                    self.mutate_state(|s| {
                        s.status = VpnStatus::Disconnected;
                        s.status_notice = Some(msg.into());
                    })
                    .await;
                    self.push_log("turn", LogLevel::Warn, msg).await;
                    return;
                }
            }
            let bp = storage::find_free_loopback_tcp_udp_port(0);
            vk_local_port = Some(bp);
            vk_params = Some(VkTurnServiceParams {
                source: selected
                    .turn_source
                    .as_deref()
                    .unwrap_or("wb")
                    .to_ascii_lowercase(),
                vk_link: selected.turn_link.clone().unwrap_or_default(),
                broker_url,
                broker_key: selected.turn_broker_key.clone().unwrap_or_default(),
                peer: {
                    let h = selected.server.trim().trim_matches(|c| c == '[' || c == ']');
                    if h.contains(':') {
                        format!("[{h}]:{}", selected.port)
                    } else {
                        format!("{h}:{}", selected.port)
                    }
                },
                listen: format!("127.0.0.1:{bp}"),
                streams: selected.turn_streams.unwrap_or(4).clamp(1, 8),
                udp: selected
                    .turn_transport
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("udp")),
                watchdog_sec: selected.turn_watchdog_sec.unwrap_or(5).max(5),
            });
        }

        let latest = self.state.read().await.clone();
        let latest_sel = latest
            .nodes
            .iter()
            .find(|n| n.id == selected.id)
            .cloned()
            .unwrap_or(selected);
        let built = match config_builder::build(
            &latest,
            &latest_sel,
            &core_dir,
            mixed_port,
            ctrl_port,
            &self.controller_secret,
            dns_port,
            vk_local_port,
        ) {
            Ok(b) => b,
            Err(err) => {
                self.mutate_state(|s| {
                    s.status = VpnStatus::Disconnected;
                    s.status_notice = Some(err.to_string());
                })
                .await;
                self.push_log("core", LogLevel::Warn, &err.to_string()).await;
                return;
            }
        };

        let citrus_exe = core_dir.join("citrus.exe");
        if !svc_available {
            let manifest = match AssetIntegrity::load_bundled_manifest() {
                Ok(m) => m,
                Err(e) => {
                    self.mutate_state(|s| {
                        s.status = VpnStatus::Disconnected;
                        s.status_notice = Some("Ошибка целостности ядра Citrus".into());
                    })
                    .await;
                    self.push_log("core", LogLevel::Warn, &e.to_string()).await;
                    return;
                }
            };
            if let Err(e) = AssetIntegrity::verify_file("core/citrus.exe", &citrus_exe, &manifest) {
                self.mutate_state(|s| {
                    s.status = VpnStatus::Disconnected;
                    s.status_notice = Some("Ошибка целостности ядра Citrus".into());
                })
                .await;
                self.push_log("core", LogLevel::Warn, &e.to_string()).await;
                return;
            }
            if latest.connection_mode == ConnectionMode::VpnTun
                && let Err(e) =
                    AssetIntegrity::verify_file("core/wintun.dll", &core_dir.join("wintun.dll"), &manifest)
            {
                self.mutate_state(|s| {
                    s.status = VpnStatus::Disconnected;
                    s.status_notice = Some("Ошибка целостности wintun.dll".into());
                })
                .await;
                self.push_log("core", LogLevel::Warn, &e.to_string()).await;
                return;
            }
            if let Err(e) = storage::write_protected_file(
                &storage::runtime_config_file(),
                built.json_text.as_bytes(),
                true,
            ) {
                storage::remove_runtime_config();
                self.mutate_state(|s| {
                    s.status = VpnStatus::Disconnected;
                    s.status_notice = Some("Ошибка записи citrus.json".into());
                })
                .await;
                self.push_log("core", LogLevel::Warn, &e.to_string()).await;
                return;
            }
        }

        *self.id_to_proxy_name.lock().unwrap() = built.id_to_proxy_name.clone();
        self.active_auto_group_emitted
            .store(built.auto_group_emitted, Ordering::Relaxed);

        let should_ks = latest.kill_switch_enabled && latest.connection_mode == ConnectionMode::VpnTun;
        let server_ips = if should_ks {
            resolve_server_ips(&latest.nodes, latest.allow_lan_in_kill_switch).await
        } else {
            Vec::new()
        };
        if should_ks {
            if !svc_available {
                let msg = "Kill Switch (WFP) требует службы ASTATService";
                storage::remove_runtime_config();
                self.mutate_state(|s| {
                    s.status = VpnStatus::Disconnected;
                    s.kill_switch_engaged = false;
                    s.status_notice = Some(msg.into());
                })
                .await;
                self.push_log("ks", LogLevel::Warn, msg).await;
                return;
            }
            let ipc_ks = Arc::clone(&self.ipc);
            let ips_clone = server_ips.clone();
            let allow_lan = latest.allow_lan_in_kill_switch;
            let ks_res = tokio::task::spawn_blocking(move || {
                ipc_ks.engage_kill_switch("ASTAT", allow_lan, &ips_clone)
            })
            .await;
            match ks_res {
                Ok(Ok(_)) => {
                    self.mutate_state(|s| {
                        s.kill_switch_engaged = true;
                        s.kill_switch_available = true;
                    })
                    .await;
                }
                Ok(Err(e)) => {
                    let msg = format!("Kill Switch (WFP): {}", e.message);
                    self.mutate_state(|s| {
                        s.status = VpnStatus::Disconnected;
                        s.kill_switch_engaged = false;
                        s.status_notice = Some(msg.clone());
                    })
                    .await;
                    self.push_log("ks", LogLevel::Warn, &msg).await;
                    return;
                }
                Err(_) => return,
            }
        } else {
            self.disengage_kill_switch_if_active().await;
        }

        let spawned_pid: u64;
        if svc_available {
            let ipc_start = Arc::clone(&self.ipc);
            let cfg_str = built.json_text.clone();
            let res = tokio::task::spawn_blocking(move || {
                ipc_start.start_vpn(&cfg_str, Some(ctrl_port), vk_params.as_ref())
            })
            .await;
            match res {
                Ok(Ok(started)) => {
                    self.using_service.store(true, Ordering::Relaxed);
                    self.service_vpn_pid.store(started.pid, Ordering::Relaxed);
                    if started.controller_port > 0 {
                        self.active_controller_port
                            .store(started.controller_port, Ordering::Relaxed);
                    }
                    spawned_pid = started.pid;
                    self.push_log(
                        "svc",
                        LogLevel::Info,
                        &format!("ASTATService запустил citrus.exe (pid={spawned_pid})"),
                    )
                    .await;
                }
                Ok(Err(e)) => {
                    self.disengage_kill_switch_if_active().await;
                    self.mutate_state(|s| {
                        s.status = VpnStatus::Disconnected;
                        s.status_notice = Some(e.message.clone());
                    })
                    .await;
                    self.push_log("svc", LogLevel::Warn, &e.message).await;
                    return;
                }
                Err(_) => return,
            }
        } else {
            let cfg_path = storage::runtime_config_file();
            let mut cmd = Command::new(&citrus_exe);
            cmd.args([
                "-d",
                &core_dir.to_string_lossy(),
                "-f",
                &cfg_path.to_string_lossy(),
            ])
            .current_dir(&core_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000);
            }
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    self.disengage_kill_switch_if_active().await;
                    storage::remove_runtime_config();
                    self.mutate_state(|s| {
                        s.status = VpnStatus::Disconnected;
                        s.status_notice = Some("Не удалось запустить citrus.exe".into());
                    })
                    .await;
                    self.push_log("core", LogLevel::Warn, &format!("Запуск citrus.exe: {e}"))
                        .await;
                    return;
                }
            };
            spawned_pid = child.id() as u64;
            if let Some(stdout) = child.stdout.take() {
                self.spawn_log_reader(stdout, "citrus");
            }
            self.using_service.store(false, Ordering::Relaxed);
            self.service_vpn_pid.store(0, Ordering::Relaxed);
            *self.citrus_proc.lock().unwrap() = Some(child);
        }

        // Poll controller API only after verifying PID ownership.
        let mut ready = false;
        let mut pid_verified = false;
        let active_ctrl = self.active_controller_port.load(Ordering::Relaxed);
        for _ in 0..45 {
            if self.closed.load(Ordering::Relaxed) || op_gen != self.operation_gen.load(Ordering::SeqCst) {
                break;
            }
            let alive = if svc_available {
                self.service_vpn_pid.load(Ordering::Relaxed) > 0
            } else {
                self.citrus_proc
                    .lock()
                    .unwrap()
                    .as_mut()
                    .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
            };
            if !alive {
                break;
            }
            if !pid_verified {
                pid_verified = tokio::task::spawn_blocking(move || {
                    storage::is_loopback_tcp_port_owned_by_pid(active_ctrl, spawned_pid)
                })
                .await
                .unwrap_or(false);
                if !pid_verified && svc_available {
                    let ipc_p = Arc::clone(&self.ipc);
                    pid_verified = tokio::task::spawn_blocking(move || {
                        ipc_p.status().ok().is_some_and(|st| {
                            st.vpn_running
                                && st.vpn_pid == spawned_pid
                                && st.vpn_controller_port == active_ctrl
                        })
                    })
                    .await
                    .unwrap_or(false);
                }
            }
            if pid_verified && self.controller_get("/version", active_ctrl, &self.controller_secret, 1200).await.is_some() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

        if self.closed.load(Ordering::Relaxed) || op_gen != self.operation_gen.load(Ordering::SeqCst) {
            self.stop_citrus_internal(true).await;
            return;
        }
        if !ready {
            let detail = self.last_citrus_error.lock().unwrap().clone();
            let notice = detail
                .as_deref()
                .map(|d| format!("Citrus: {}", d.chars().take(120).collect::<String>()))
                .unwrap_or_else(|| "Ядро Citrus не запустилось — см. логи".into());
            self.stop_citrus_internal(true).await;
            self.mutate_state(|s| {
                s.status = VpnStatus::Disconnected;
                s.status_notice = Some(notice);
            })
            .await;
            self.push_log(
                "core",
                LogLevel::Warn,
                detail.as_deref().unwrap_or("Citrus API не ответил вовремя"),
            )
            .await;
            return;
        }

        let use_auto = !latest.manual_node_pinned
            && built.auto_group_emitted
            && latest_sel.protocol_kind != "vkturn";
        if use_auto {
            self.select_proxy_internal("PROXY", "AUTO").await;
            self.push_log(
                "router",
                LogLevel::Info,
                &format!("Выбран балансировщик AUTO ({})", latest.auto_goal.label()),
            )
            .await;
        } else if let Some(pname) = built.id_to_proxy_name.get(&latest_sel.id) {
            self.select_proxy_internal("PROXY", pname).await;
        }

        // Post-attach Kill Switch LUID binding once ASTAT Wintun adapter appears.
        if should_ks {
            let mut tun_ready = false;
            for _ in 0..25 {
                if self.closed.load(Ordering::Relaxed)
                    || op_gen != self.operation_gen.load(Ordering::SeqCst)
                {
                    self.stop_citrus_internal(true).await;
                    return;
                }
                let ipc_t = Arc::clone(&self.ipc);
                let attached = tokio::task::spawn_blocking(move || {
                    ipc_t.status().ok().is_some_and(|st| st.tun_attached)
                })
                .await
                .unwrap_or(false);
                if attached {
                    tun_ready = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            if !tun_ready {
                self.push_log(
                    "ks",
                    LogLevel::Warn,
                    "Kill Switch (WFP): интерфейс ASTAT не найден за 5с — откат чтобы не заблокировать сеть",
                )
                .await;
                self.stop_citrus_internal(true).await;
                self.mutate_state(|s| {
                    s.status = VpnStatus::Disconnected;
                    s.kill_switch_engaged = false;
                    s.status_notice = Some("Kill Switch: Wintun ASTAT не успел подняться".into());
                })
                .await;
                return;
            }
            let ipc_ks = Arc::clone(&self.ipc);
            let allow_lan = latest.allow_lan_in_kill_switch;
            let ks_post = tokio::task::spawn_blocking(move || {
                ipc_ks.engage_kill_switch("ASTAT", allow_lan, &server_ips)
            })
            .await;
            if !matches!(ks_post, Ok(Ok(_))) {
                self.stop_citrus_internal(true).await;
                self.mutate_state(|s| {
                    s.status = VpnStatus::Disconnected;
                    s.kill_switch_engaged = false;
                    s.status_notice = Some("Kill Switch (WFP): ошибка привязки ASTAT".into());
                })
                .await;
                return;
            }
        }

        match latest.connection_mode {
            ConnectionMode::SystemProxy => {
                if let Some(pac) = storage::read_pac_auto_config_url() {
                    self.push_log(
                        "net",
                        LogLevel::Warn,
                        &format!("Обнаружен активный PAC ({pac}) — браузер может обходить системный прокси"),
                    )
                    .await;
                }
                storage::enable_system_proxy(mixed_port);
                self.push_log(
                    "net",
                    LogLevel::Info,
                    &format!("Системный прокси → 127.0.0.1:{mixed_port}"),
                )
                .await;
            }
            ConnectionMode::Local => {
                storage::cleanup_stale_proxy_if_ours(None);
                self.push_log(
                    "net",
                    LogLevel::Info,
                    &format!("Локальный SOCKS/HTTP → 127.0.0.1:{mixed_port}"),
                )
                .await;
            }
            ConnectionMode::VpnTun => {
                storage::cleanup_stale_proxy_if_ours(None);
                self.push_log("tun", LogLevel::Info, "Wintun интерфейс ASTAT активирован")
                    .await;
            }
        }

        *self.prev_traffic.lock().unwrap() = (0, 0, None);
        let since = now_epoch_sec();
        self.connected_since_sec.store(since, Ordering::Relaxed);
        self.mutate_state(|s| {
            s.status = VpnStatus::Connected;
            s.connected_since_sec = since;
            s.session_down_mb = 0.0;
            s.session_up_mb = 0.0;
            s.history = vec![TrafficSample::default(); 36];
        })
        .await;
        self.push_log(
            "core",
            LogLevel::Info,
            &if use_auto {
                format!("Подключено: Авто ({})", latest.auto_goal.label())
            } else {
                format!("Подключено: {} ({})", latest_sel.city, latest_sel.protocol_label)
            },
        )
        .await;
        self.start_telemetry_loop(op_gen, svc_available);
        self.poll_proxies_in_use().await;
        self.spawn_measure_active_node_delay(latest_sel.id);
    }

    fn start_telemetry_loop(self: &Arc<Self>, op_gen: u64, service_mode: bool) {
        if let Some(prev) = self.telemetry_task.lock().unwrap().take() {
            prev.abort();
        }
        self.telemetry_tick.store(0, Ordering::Relaxed);
        let inner = Arc::clone(self);
        let task = self.handle.spawn(async move {
            loop {
                if inner.closed.load(Ordering::Relaxed)
                    || op_gen != inner.operation_gen.load(Ordering::SeqCst)
                {
                    break;
                }
                let alive = if service_mode {
                    inner.using_service.load(Ordering::Relaxed)
                        && inner.service_vpn_pid.load(Ordering::Relaxed) > 0
                } else {
                    inner
                        .citrus_proc
                        .lock()
                        .unwrap()
                        .as_mut()
                        .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
                };
                if !alive {
                    break;
                }
                let delay_ms = if inner.window_minimized.load(Ordering::Relaxed) {
                    2500
                } else {
                    900
                };
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                if op_gen != inner.operation_gen.load(Ordering::SeqCst) {
                    break;
                }
                let tick = inner.telemetry_tick.fetch_add(1, Ordering::Relaxed) + 1;
                if service_mode && tick % 3 == 0 {
                    let ipc_s = Arc::clone(&inner.ipc);
                    let still_up = tokio::task::spawn_blocking(move || ipc_s.status().ok())
                        .await
                        .ok()
                        .flatten()
                        .map(|s| s.vpn_running);
                    if still_up == Some(false) {
                        break;
                    }
                }
                if !inner.window_minimized.load(Ordering::Relaxed) {
                    inner.poll_connections().await;
                    if tick % 3 == 0 {
                        inner.poll_proxies_in_use().await;
                    }
                }
            }
            if inner.closed.load(Ordering::Relaxed) {
                return;
            }
            let _guard = inner.lifecycle_lock.lock().await;
            if op_gen == inner.operation_gen.load(Ordering::SeqCst)
                && inner.state.read().await.status != VpnStatus::Disconnected
            {
                inner.stop_citrus_internal(true).await;
                inner
                    .mutate_state(|s| {
                        s.status = VpnStatus::Disconnected;
                        s.download_mbps = 0.0;
                        s.upload_mbps = 0.0;
                        s.connections.clear();
                        s.history = vec![TrafficSample::default(); 36];
                        s.status_notice = Some("Citrus остановился — проверьте логи".into());
                    })
                    .await;
                inner
                    .push_log(
                        "core",
                        LogLevel::Warn,
                        "Процесс citrus.exe неожиданно завершился — ресурсы очищены",
                    )
                    .await;
            }
        });
        *self.telemetry_task.lock().unwrap() = Some(task);
    }

    async fn poll_connections(&self) {
        let port = self.active_controller_port.load(Ordering::Relaxed);
        let Some(body) = self
            .controller_get("/connections", port, &self.controller_secret, 1200)
            .await
        else {
            return;
        };
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&body) else {
            return;
        };
        let down_tot = root
            .get("downloadTotal")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let up_tot = root
            .get("uploadTotal")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let now = Instant::now();
        let (down_mbps, up_mbps) = {
            let mut prev = self.prev_traffic.lock().unwrap();
            let rates = if let Some(prev_at) = prev.2 {
                let dt = now.duration_since(prev_at).as_secs_f64().max(0.1);
                let dd = down_tot.saturating_sub(prev.0);
                let du = up_tot.saturating_sub(prev.1);
                (
                    ((dd as f64 * 8.0) / (dt * 1_000_000.0)) as f32,
                    ((du as f64 * 8.0) / (dt * 1_000_000.0)) as f32,
                )
            } else {
                (0.0, 0.0)
            };
            *prev = (down_tot, up_tot, Some(now));
            rates
        };

        let name_to_id: BTreeMap<String, String> = self
            .id_to_proxy_name
            .lock()
            .unwrap()
            .iter()
            .map(|(id, name)| (name.clone(), id.clone()))
            .collect();
        let mut chain_in_use = BTreeSet::new();
        let mut parsed_conns = Vec::new();
        if let Some(Value::Array(arr)) = root.get("connections") {
            for el in arr {
                let Some(o) = el.as_object() else {
                    continue;
                };
                let Some(id) = o.get("id").and_then(|v| v.as_str()) else {
                    continue;
                };
                let meta = o.get("metadata").and_then(|v| v.as_object());
                let host = meta
                    .and_then(|m| m.get("host").and_then(|v| v.as_str()))
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        meta.and_then(|m| m.get("destinationIP").and_then(|v| v.as_str()))
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or("—")
                    .to_owned();
                let proc_name = meta
                    .and_then(|m| m.get("process").and_then(|v| v.as_str()))
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        meta.and_then(|m| m.get("processPath").and_then(|v| v.as_str()))
                            .and_then(|p| p.rsplit('\\').next())
                    })
                    .unwrap_or("system")
                    .to_owned();
                let proto = meta
                    .and_then(|m| m.get("network").and_then(|v| v.as_str()))
                    .map(|s| s.to_ascii_uppercase())
                    .unwrap_or_else(|| "TCP".into());
                let chains: Vec<&str> = o
                    .get("chains")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str())
                    .collect();
                for ch in &chains {
                    if let Some(nid) = name_to_id.get(*ch) {
                        chain_in_use.insert(nid.clone());
                    }
                }
                let action = if chains.iter().any(|c| c.to_ascii_uppercase().contains("REJECT")) {
                    RuleAction::Reject
                } else if chains.iter().any(|c| c.to_ascii_uppercase().contains("DIRECT")) {
                    RuleAction::Direct
                } else {
                    RuleAction::Proxy
                };
                let bytes = o.get("download").and_then(|v| v.as_u64()).unwrap_or(0)
                    + o.get("upload").and_then(|v| v.as_u64()).unwrap_or(0);
                parsed_conns.push(ActiveConnection {
                    id: id.to_owned(),
                    host,
                    process: proc_name,
                    proto,
                    action,
                    traffic_mb: bytes as f32 / (1024.0 * 1024.0),
                });
            }
        }
        parsed_conns.sort_by(|a, b| b.traffic_mb.total_cmp(&a.traffic_mb));
        parsed_conns.truncate(12);

        self.mutate_state(|s| {
            if s.status != VpnStatus::Connected {
                return;
            }
            s.download_mbps = down_mbps;
            s.upload_mbps = up_mbps;
            s.session_down_mb = down_tot as f32 / (1024.0 * 1024.0);
            s.session_up_mb = up_tot as f32 / (1024.0 * 1024.0);
            if !s.history.is_empty() {
                s.history.remove(0);
            }
            s.history.push(TrafficSample {
                down_mbps,
                up_mbps,
            });
            s.connections = parsed_conns;
            if !chain_in_use.is_empty() {
                s.in_use_node_ids = chain_in_use;
            }
        })
        .await;
    }

    async fn poll_proxies_in_use(&self) {
        let port = self.active_controller_port.load(Ordering::Relaxed);
        let Some(body) = self
            .controller_get("/proxies", port, &self.controller_secret, 1500)
            .await
        else {
            return;
        };
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&body) else {
            return;
        };
        let name_to_id: BTreeMap<String, String> = self
            .id_to_proxy_name
            .lock()
            .unwrap()
            .iter()
            .map(|(id, name)| (name.clone(), id.clone()))
            .collect();
        let auto_now_id = root
            .get("proxies")
            .and_then(|p| p.get("AUTO"))
            .and_then(|a| a.get("now"))
            .and_then(|v| v.as_str())
            .and_then(|name| name_to_id.get(name))
            .cloned();
        let in_use_ids: BTreeSet<String> = parse_in_use_names(&root)
            .into_iter()
            .filter_map(|name| name_to_id.get(&name).cloned())
            .collect();
        self.mutate_state(|s| {
            if s.status != VpnStatus::Connected {
                return;
            }
            s.auto_active_node_id = auto_now_id;
            let mut fresh = in_use_ids;
            if let Some(ref aid) = s.auto_active_node_id {
                fresh.insert(aid.clone());
            }
            s.in_use_node_ids = fresh;
        })
        .await;
    }

    async fn ping_all_nodes_inner(self: &Arc<Self>) {
        let (pinging, nodes, connected) = {
            let s = self.state.read().await;
            (s.pinging_all, s.nodes.clone(), s.status == VpnStatus::Connected)
        };
        if pinging || nodes.is_empty() {
            return;
        }
        let order: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        self.mutate_state(|s| {
            s.pinging_all = true;
            s.pinned_node_order = order;
            for n in &nodes {
                s.node_health_map.insert(n.id.clone(), NodeHealth::Testing);
            }
            s.ping_tested_count = 0;
            s.ping_total_count = nodes.len() as i32;
            s.ping_notice = Some(if connected {
                "Сквозной тест через ядро (мульти-URL)…".into()
            } else {
                "Подготовка сквозного теста через ядро…".into()
            });
        })
        .await;

        let mut probe_port = self.active_controller_port.load(Ordering::Relaxed);
        let mut probe_secret = self.controller_secret.clone();
        let mut name_map = self.id_to_proxy_name.lock().unwrap().clone();
        let mut using_headless = false;
        let mut my_probe_gen = 0u64;

        if !connected {
            my_probe_gen = self.probe_gen.fetch_add(1, Ordering::SeqCst) + 1;
            let st_snap = self.state.read().await.clone();
            if let Some((p, sec, map)) = self.start_ephemeral_probe_core(&st_snap, my_probe_gen).await {
                probe_port = p;
                probe_secret = sec;
                name_map = map;
                using_headless = true;
                self.mutate_state(|s| {
                    s.ping_notice = Some("Сквозной тест через ядро (мульти-URL)…".into());
                })
                .await;
            }
        }

        let use_real_core = connected || using_headless;
        let to_probe: Vec<ServerNode> = if use_real_core {
            nodes.clone()
        } else {
            let skipped: Vec<String> = nodes
                .iter()
                .filter(|n| UDP_ONLY_PROTOCOLS.contains(&n.protocol_kind.as_str()))
                .map(|n| n.id.clone())
                .collect();
            let filtered: Vec<ServerNode> = nodes
                .into_iter()
                .filter(|n| !UDP_ONLY_PROTOCOLS.contains(&n.protocol_kind.as_str()))
                .collect();
            self.mutate_state(|s| {
                for id in skipped {
                    s.node_health_map.insert(id, NodeHealth::Untested);
                }
                s.ping_total_count = filtered.len() as i32;
                s.ping_notice = Some("Упрощённый TCP-замер (ядро недоступно)".into());
            })
            .await;
            filtered
        };

        let sem = Arc::new(Semaphore::new(PING_CONCURRENCY));
        let open_extra = Arc::new(AtomicU32::new(0));
        let any_alive = Arc::new(AtomicBool::new(false));
        let tested = Arc::new(AtomicU32::new(0));
        let alive_count = Arc::new(AtomicU32::new(0));

        let mut handles = Vec::with_capacity(to_probe.len());
        for node in to_probe.iter().cloned() {
            let inner = Arc::clone(self);
            let sem_c = Arc::clone(&sem);
            let open_c = Arc::clone(&open_extra);
            let any_c = Arc::clone(&any_alive);
            let tested_c = Arc::clone(&tested);
            let alive_c = Arc::clone(&alive_count);
            let p_name = name_map.get(&node.id).cloned();
            let p_secret = probe_secret.clone();

            handles.push(self.handle.spawn(async move {
                let is_cancelled = || {
                    inner.closed.load(Ordering::Relaxed)
                        || (using_headless
                            && inner.probe_gen.load(Ordering::SeqCst) != my_probe_gen)
                };
                let permit = sem_c.acquire_owned().await.ok();
                if is_cancelled() {
                    return;
                }
                let released_early = Arc::new(AtomicBool::new(false));
                let rel_flag = Arc::clone(&released_early);
                let any_timer = Arc::clone(&any_c);
                let open_timer = Arc::clone(&open_c);
                let mut permit_holder = permit;

                let (health, next_ping) = if use_real_core {
                    if let Some(ref proxy_name) = p_name {
                        let timer_fut = async {
                            tokio::time::sleep(Duration::from_millis(PING_SILENT_RELEASE_MS)).await;
                            if !any_timer.load(Ordering::Relaxed)
                                && (open_timer.load(Ordering::Relaxed) as usize) < PING_MAX_OPEN_PROBES
                            {
                                open_timer.fetch_add(1, Ordering::Relaxed);
                                rel_flag.store(true, Ordering::Relaxed);
                                true
                            } else {
                                false
                            }
                        };
                        let probe_fut = async {
                            let mut probe = inner.measure_citrus_delay_rich(proxy_name, probe_port, &p_secret).await;
                            if probe.is_none() && !is_cancelled() {
                                let prev_alive = inner
                                    .last_good_ping_ms
                                    .lock()
                                    .unwrap()
                                    .get(&node.id)
                                    .copied()
                                    .unwrap_or(0)
                                    > 0;
                                if prev_alive {
                                    tokio::time::sleep(Duration::from_millis(ACTIVE_RETRY_WAIT_MS)).await;
                                    if !is_cancelled() {
                                        probe = inner.measure_citrus_delay_rich(proxy_name, probe_port, &p_secret).await;
                                    }
                                }
                            }
                            probe
                        };
                        tokio::pin!(timer_fut);
                        tokio::pin!(probe_fut);
                        let res = tokio::select! {
                            p = &mut probe_fut => p,
                            early = &mut timer_fut => {
                                if early {
                                    drop(permit_holder.take());
                                }
                                probe_fut.await
                            }
                        };
                        if is_cancelled() {
                            if released_early.load(Ordering::Relaxed) {
                                open_c.fetch_sub(1, Ordering::Relaxed);
                            }
                            return;
                        }
                        if let Some(p) = res {
                            any_c.store(true, Ordering::Relaxed);
                            alive_c.fetch_add(1, Ordering::Relaxed);
                            inner.consecutive_probe_failures.lock().unwrap().insert(node.id.clone(), 0);
                            inner.last_good_ping_ms.lock().unwrap().insert(node.id.clone(), p.delay_ms);
                            let h = if p.cached {
                                NodeHealth::Cached {
                                    ms: p.delay_ms,
                                    jitter_ms: p.jitter_ms,
                                }
                            } else {
                                NodeHealth::Alive {
                                    ms: p.delay_ms,
                                    jitter_ms: p.jitter_ms,
                                }
                            };
                            (h, p.delay_ms)
                        } else {
                            let fails = {
                                let mut m = inner.consecutive_probe_failures.lock().unwrap();
                                let e = m.entry(node.id.clone()).or_insert(0);
                                *e += 1;
                                *e
                            };
                            let prev_good = inner
                                .last_good_ping_ms
                                .lock()
                                .unwrap()
                                .get(&node.id)
                                .copied()
                                .unwrap_or(0);
                            let (in_use, tp) = {
                                let s = inner.state.read().await;
                                (s.in_use_node_ids.contains(&node.id), s.download_mbps + s.upload_mbps)
                            };
                            evaluate_probe_failure(fails, prev_good, connected, in_use, tp)
                        }
                    } else {
                        (NodeHealth::Untested, node.base_ping_ms)
                    }
                } else {
                    let srv = node.server.clone();
                    let prt = node.port;
                    let tcp_ms = tokio::task::spawn_blocking(move || measure_tcp_delay(&srv, prt))
                        .await
                        .ok()
                        .flatten();
                    if is_cancelled() {
                        return;
                    }
                    match tcp_ms {
                        Some(ms) => {
                            any_c.store(true, Ordering::Relaxed);
                            alive_c.fetch_add(1, Ordering::Relaxed);
                            (NodeHealth::Alive { ms, jitter_ms: 0 }, ms)
                        }
                        None => (
                            NodeHealth::Dead {
                                reason: "не отвечает".into(),
                            },
                            -1,
                        ),
                    }
                };
                if released_early.load(Ordering::Relaxed) {
                    open_c.fetch_sub(1, Ordering::Relaxed);
                }
                drop(permit_holder);
                if is_cancelled() {
                    return;
                }

                let done = tested_c.fetch_add(1, Ordering::Relaxed) + 1;
                inner
                    .mutate_state(|s| {
                        if let Some(n) = s.nodes.iter_mut().find(|x| x.id == node.id) {
                            n.base_ping_ms = next_ping;
                        }
                        if s.selected_node_id == node.id {
                            s.current_ping_ms = next_ping;
                        }
                        s.node_health_map.insert(node.id, health);
                        s.ping_tested_count = done as i32;
                    })
                    .await;
            }));
        }
        for h in handles {
            let _ = h.await;
        }
        let cancelled = self.closed.load(Ordering::Relaxed)
            || (using_headless && self.probe_gen.load(Ordering::SeqCst) != my_probe_gen);
        if using_headless && self.probe_gen.load(Ordering::SeqCst) == my_probe_gen {
            self.stop_probe_core_async().await;
        }
        if cancelled {
            self.mutate_state(|s| {
                s.pinging_all = false;
                s.pinned_node_order.clear();
            })
            .await;
            return;
        }
        let alive = alive_count.load(Ordering::Relaxed);
        let total = to_probe.len();
        let notice = if use_real_core {
            format!("Сквозной тест: {alive}/{total} живых")
        } else {
            format!("Упрощённый TCP-тест: {alive}/{total} открыты")
        };
        self.mutate_state(|s| {
            s.pinging_all = false;
            s.pinned_node_order.clear();
            s.ping_notice = Some(notice);
        })
        .await;
        let mode_lbl = if use_real_core {
            "True-Probe мульти-URL"
        } else {
            "TCP fallback"
        };
        self.push_log(
            "net",
            LogLevel::Info,
            &format!("Замер ({mode_lbl}) завершён: {alive}/{total} живых"),
        )
        .await;
    }

    async fn start_ephemeral_probe_core(
        &self,
        state: &VpnUiState,
        op_gen: u64,
    ) -> Option<(u16, String, BTreeMap<String, String>)> {
        if self.closed.load(Ordering::Relaxed)
            || state.status != VpnStatus::Disconnected
            || state.nodes.is_empty()
        {
            return None;
        }
        let port = storage::find_free_loopback_port(0);
        let secret = random_hex_secret(24);
        let built = config_builder::build_probe_config(state, port, &secret).ok()?;
        if built.id_to_proxy_name.is_empty() {
            return None;
        }
        self.stop_probe_core_async().await;
        if self.closed.load(Ordering::Relaxed)
            || self.probe_gen.load(Ordering::SeqCst) != op_gen
            || self.state.read().await.status != VpnStatus::Disconnected
        {
            return None;
        }

        let ipc_chk = Arc::clone(&self.ipc);
        let svc_avail = tokio::task::spawn_blocking(move || ipc_chk.is_available(false))
            .await
            .unwrap_or(false);
        if self.closed.load(Ordering::Relaxed)
            || self.probe_gen.load(Ordering::SeqCst) != op_gen
            || self.state.read().await.status != VpnStatus::Disconnected
        {
            return None;
        }
        if svc_avail {
            let ipc_s = Arc::clone(&self.ipc);
            let cfg = built.json_text.clone();
            let started = tokio::task::spawn_blocking(move || ipc_s.start_probe(&cfg, Some(port)))
                .await
                .ok()?
                .ok()?;
            // If probe_gen bumped while `start_probe` was running, stop it directly before
            // touching shared state so it can never leak as an orphan.
            if self.closed.load(Ordering::Relaxed)
                || self.probe_gen.load(Ordering::SeqCst) != op_gen
                || self.state.read().await.status != VpnStatus::Disconnected
            {
                let ipc_cleanup = Arc::clone(&self.ipc);
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = ipc_cleanup.stop_probe();
                })
                .await;
                return None;
            }
            self.probe_owner_gen.store(op_gen, Ordering::SeqCst);
            self.using_service_probe.store(true, Ordering::Relaxed);
            if self.closed.load(Ordering::Relaxed)
                || self.probe_gen.load(Ordering::SeqCst) != op_gen
                || self.state.read().await.status != VpnStatus::Disconnected
            {
                self.stop_probe_core_if_gen(op_gen).await;
                return None;
            }
            let active_port = if started.controller_port > 0 {
                started.controller_port
            } else {
                port
            };
            *self.probe_creds.lock().unwrap() = (active_port, secret.clone());
            for _ in 0..30 {
                if self.closed.load(Ordering::Relaxed)
                    || self.probe_gen.load(Ordering::SeqCst) != op_gen
                    || self.state.read().await.status != VpnStatus::Disconnected
                {
                    self.stop_probe_core_if_gen(op_gen).await;
                    return None;
                }
                if self
                    .controller_get("/version", active_port, &secret, 800)
                    .await
                    .is_some()
                {
                    return Some((active_port, secret, built.id_to_proxy_name));
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            self.stop_probe_core_if_gen(op_gen).await;
            return None;
        }

        let core_dir = storage::find_core_dir()?;
        let citrus_exe = core_dir.join("citrus.exe");
        let manifest = AssetIntegrity::load_bundled_manifest().ok()?;
        AssetIntegrity::verify_file("core/citrus.exe", &citrus_exe, &manifest).ok()?;
        if self.closed.load(Ordering::Relaxed)
            || self.probe_gen.load(Ordering::SeqCst) != op_gen
            || self.state.read().await.status != VpnStatus::Disconnected
        {
            return None;
        }
        let probe_cfg = storage::prepare_runtime_dir().ok()?.join("probe.json");
        storage::write_protected_file(&probe_cfg, built.json_text.as_bytes(), true).ok()?;

        if self.closed.load(Ordering::Relaxed)
            || self.probe_gen.load(Ordering::SeqCst) != op_gen
            || self.state.read().await.status != VpnStatus::Disconnected
        {
            let _ = fs::remove_file(&probe_cfg);
            return None;
        }
        let mut cmd = Command::new(&citrus_exe);
        cmd.args([
            "-d",
            &core_dir.to_string_lossy(),
            "-f",
            &probe_cfg.to_string_lossy(),
        ])
        .current_dir(&core_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let Ok(mut child) = cmd.spawn() else {
            let _ = fs::remove_file(&probe_cfg);
            return None;
        };
        let pid = child.id() as u64;
        // If probe_gen bumped while spawning, terminate this exact child immediately.
        if self.closed.load(Ordering::Relaxed)
            || self.probe_gen.load(Ordering::SeqCst) != op_gen
            || self.state.read().await.status != VpnStatus::Disconnected
        {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&probe_cfg);
            })
            .await;
            return None;
        }
        self.probe_owner_gen.store(op_gen, Ordering::SeqCst);
        self.using_service_probe.store(false, Ordering::Relaxed);
        *self.probe_proc.lock().unwrap() = Some(child);
        *self.probe_creds.lock().unwrap() = (port, secret.clone());
        if self.closed.load(Ordering::Relaxed)
            || self.probe_gen.load(Ordering::SeqCst) != op_gen
            || self.state.read().await.status != VpnStatus::Disconnected
        {
            self.stop_probe_core_if_gen(op_gen).await;
            return None;
        }

        let mut pid_ok = false;
        for _ in 0..30 {
            if self.closed.load(Ordering::Relaxed)
                || self.probe_gen.load(Ordering::SeqCst) != op_gen
                || self.state.read().await.status != VpnStatus::Disconnected
            {
                self.stop_probe_core_if_gen(op_gen).await;
                return None;
            }
            if !pid_ok {
                pid_ok = tokio::task::spawn_blocking(move || {
                    storage::is_loopback_tcp_port_owned_by_pid(port, pid)
                })
                .await
                .unwrap_or(false);
            }
            if pid_ok
                && self
                    .controller_get("/version", port, &secret, 800)
                    .await
                    .is_some()
            {
                return Some((port, secret, built.id_to_proxy_name));
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        self.stop_probe_core_if_gen(op_gen).await;
        None
    }

    async fn stop_probe_core_if_gen(&self, expected_gen: u64) {
        let owns = self
            .probe_owner_gen
            .compare_exchange(expected_gen, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok();
        if owns || self.probe_gen.load(Ordering::SeqCst) == expected_gen {
            self.stop_probe_core_async().await;
        }
    }

    async fn stop_probe_core_async(&self) {
        self.probe_owner_gen.store(0, Ordering::SeqCst);
        let was_svc = self.using_service_probe.swap(false, Ordering::Relaxed);
        let child_opt = self.probe_proc.lock().unwrap().take();
        *self.probe_creds.lock().unwrap() = (0, String::new());
        let ipc_stop = Arc::clone(&self.ipc);
        let _ = tokio::task::spawn_blocking(move || {
            if was_svc {
                let _ = ipc_stop.stop_probe();
            }
            if let Some(mut child) = child_opt {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = fs::remove_file(storage::runtime_dir().join("probe.json"));
        })
        .await;
    }

    fn stop_probe_core_blocking(&self) {
        self.probe_owner_gen.store(0, Ordering::SeqCst);
        let was_svc = self.using_service_probe.swap(false, Ordering::Relaxed);
        if was_svc {
            let _ = self.ipc.stop_probe();
        }
        if let Some(mut child) = self.probe_proc.lock().unwrap().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        *self.probe_creds.lock().unwrap() = (0, String::new());
        let _ = fs::remove_file(storage::runtime_dir().join("probe.json"));
    }

    fn spawn_measure_active_node_delay(self: &Arc<Self>, node_id: String) {
        let inner = Arc::clone(self);
        self.handle.spawn(async move {
            let Some(proxy_name) = inner.id_to_proxy_name.lock().unwrap().get(&node_id).cloned() else {
                return;
            };
            let port = inner.active_controller_port.load(Ordering::Relaxed);
            let mut res = inner
                .measure_citrus_delay_rich(&proxy_name, port, &inner.controller_secret)
                .await;
            if res.is_none() {
                let (traffic_active, prev_good) = {
                    let s = inner.state.read().await;
                    let active = s.in_use_node_ids.contains(&node_id)
                        && (s.download_mbps + s.upload_mbps) > 0.05;
                    let good = inner
                        .last_good_ping_ms
                        .lock()
                        .unwrap()
                        .get(&node_id)
                        .copied()
                        .unwrap_or_else(|| s.current_ping_ms.max(0));
                    (active, good)
                };
                if traffic_active && prev_good > 0 {
                    inner
                        .mutate_state(|s| {
                            s.node_health_map.insert(
                                node_id.clone(),
                                NodeHealth::Cached {
                                    ms: prev_good,
                                    jitter_ms: 0,
                                },
                            );
                        })
                        .await;
                    return;
                }
                tokio::time::sleep(Duration::from_millis(ACTIVE_RETRY_WAIT_MS)).await;
                res = inner
                    .measure_citrus_delay_rich(&proxy_name, port, &inner.controller_secret)
                    .await;
            }
            match res {
                Some(p) => {
                    inner
                        .consecutive_probe_failures
                        .lock()
                        .unwrap()
                        .insert(node_id.clone(), 0);
                    inner
                        .last_good_ping_ms
                        .lock()
                        .unwrap()
                        .insert(node_id.clone(), p.delay_ms);
                    let h = if p.cached {
                        NodeHealth::Cached {
                            ms: p.delay_ms,
                            jitter_ms: p.jitter_ms,
                        }
                    } else {
                        NodeHealth::Alive {
                            ms: p.delay_ms,
                            jitter_ms: p.jitter_ms,
                        }
                    };
                    inner
                        .mutate_state(|s| {
                            if s.selected_node_id == node_id {
                                s.current_ping_ms = p.delay_ms;
                            }
                            if let Some(n) = s.nodes.iter_mut().find(|x| x.id == node_id) {
                                n.base_ping_ms = p.delay_ms;
                            }
                            s.node_health_map.insert(node_id, h);
                        })
                        .await;
                }
                None => {
                    let fails = {
                        let mut m = inner.consecutive_probe_failures.lock().unwrap();
                        let e = m.entry(node_id.clone()).or_insert(0);
                        *e += 1;
                        *e
                    };
                    let prev_good = inner
                        .last_good_ping_ms
                        .lock()
                        .unwrap()
                        .get(&node_id)
                        .copied()
                        .unwrap_or(0);
                    let (h, ping) = evaluate_probe_failure(fails, prev_good, true, false, 0.0);
                    inner
                        .mutate_state(|s| {
                            if s.selected_node_id == node_id {
                                s.current_ping_ms = ping;
                            }
                            if let Some(n) = s.nodes.iter_mut().find(|x| x.id == node_id) {
                                n.base_ping_ms = ping;
                            }
                            s.node_health_map.insert(node_id, h);
                        })
                        .await;
                }
            }
        });
    }

    async fn measure_citrus_delay_rich(
        &self,
        proxy_name: &str,
        port: u16,
        secret: &str,
    ) -> Option<DelayProbeResult> {
        let enc = url_encode_path_segment(proxy_name);
        let raced_path = format!(
            "/proxies/{enc}/delay?timeout=4000&detail=1&race=1&url={CITRUS_DETAIL_DELAY_URL}"
        );
        if let Some(body) = self.controller_get(&raced_path, port, secret, 4600).await
            && let Some(parsed) = parse_delay_response_json(&body)
        {
            return Some(parsed);
        }
        let fb_path = format!(
            "/proxies/{enc}/delay?timeout=3500&detail=1&url={CITRUS_FALLBACK_DELAY_URL}"
        );
        let body = self.controller_get(&fb_path, port, secret, 4100).await?;
        parse_delay_response_json(&body)
    }

    async fn refresh_subscription_inner(&self, sub_id: &str) {
        let (sub, allow_http) = {
            let s = self.state.read().await;
            let Some(sub) = s.subscriptions.iter().find(|x| x.id == sub_id).cloned() else {
                return;
            };
            (sub, s.allow_insecure_http_subscriptions)
        };
        if sub.url.trim().is_empty() {
            return;
        }
        self.mutate_state(|s| {
            if let Some(item) = s.subscriptions.iter_mut().find(|x| x.id == sub_id) {
                item.is_updating = true;
                item.last_error = None;
            }
        })
        .await;
        let proxy_port = self.active_tunnel_proxy_port().await;
        match parser::fetch_subscription(&sub.url, sub_id, allow_http, proxy_port).await {
            Ok(fetched) => {
                if fetched.nodes.is_empty() {
                    let msg = "Пустой список серверов — кэш сохранён";
                    let exists = self
                        .mutate_state(|s| {
                            let Some(item) = s.subscriptions.iter_mut().find(|x| x.id == sub_id) else {
                                return false;
                            };
                            item.is_updating = false;
                            item.last_error = Some(msg.into());
                            if s.status == VpnStatus::Disconnected {
                                s.status_notice = Some(format!("{}: {msg}", sub.name));
                            }
                            true
                        })
                        .await;
                    if exists {
                        self.push_log("sub", LogLevel::Warn, &format!("{}: {msg}", sub.name))
                            .await;
                    }
                    return;
                }
                let count = fetched.nodes.len();
                let applied = self
                    .mutate_state(|s| {
                        apply_subscription_refresh_result(
                            s,
                            sub_id,
                            &fetched,
                            &now_short_time(),
                            now_epoch_ms(),
                        )
                    })
                    .await;
                if applied {
                    self.persist_current_state().await;
                    let via = if proxy_port.is_some() {
                        " (через туннель)"
                    } else {
                        ""
                    };
                    self.push_log(
                        "sub",
                        LogLevel::Info,
                        &format!("{}: получено {count} узлов{via}", sub.name),
                    )
                    .await;
                }
            }
            Err(err) => {
                let safe: String = redact_sensitive(&err.to_string()).chars().take(48).collect();
                let exists = self
                    .mutate_state(|s| {
                        let Some(item) = s.subscriptions.iter_mut().find(|x| x.id == sub_id) else {
                            return false;
                        };
                        item.is_updating = false;
                        item.last_error = Some(safe.clone());
                        if s.status == VpnStatus::Disconnected {
                            s.status_notice = Some(format!("Ошибка подписки: {safe}"));
                        }
                        true
                    })
                    .await;
                if exists {
                    self.push_log("sub", LogLevel::Warn, &format!("{}: {err}", sub.name))
                        .await;
                }
            }
        }
    }

    async fn submit_import_raw_inner(self: &Arc<Self>, raw_input: String, label: String) {
        let raw = raw_input.trim();
        if raw.is_empty() {
            return;
        }
        if is_subscription_feed_input(raw) {
            let sub_id = format!("sub-{}", stable_id(raw));
            let placeholder_name = if label.is_empty() {
                Url::parse(raw)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
                    .unwrap_or_else(|| "Подписка".into())
            } else {
                label.clone()
            };
            let allow_http = self
                .mutate_state(|s| {
                    s.show_import_form = false;
                    s.import_name.clear();
                    s.import_value.clear();
                    s.status_notice = Some("Загрузка подписки…".into());
                    s.allow_insecure_http_subscriptions
                })
                .await;
            let proxy_port = self.active_tunnel_proxy_port().await;
            match parser::fetch_subscription(raw, &sub_id, allow_http, proxy_port).await {
                Ok(fetched) => {
                    if fetched.nodes.is_empty() {
                        self.mutate_state(|s| {
                            s.status_notice = Some("В подписке не найдены серверы".into())
                        })
                        .await;
                        return;
                    }
                    let count = fetched.nodes.len();
                    let sub = Subscription {
                        id: sub_id.clone(),
                        name: if label.is_empty() {
                            fetched.title.unwrap_or(placeholder_name)
                        } else {
                            label
                        },
                        url_hint: raw
                            .trim_start_matches("https://")
                            .trim_start_matches("http://")
                            .chars()
                            .take(34)
                            .collect(),
                        url: raw.to_owned(),
                        updated_label: now_short_time(),
                        last_updated_epoch_ms: now_epoch_ms(),
                        update_interval_hours: fetched
                            .update_interval_hours
                            .unwrap_or(parser::DEFAULT_UPDATE_INTERVAL_HOURS)
                            .clamp(
                                parser::MIN_UPDATE_INTERVAL_HOURS,
                                parser::MAX_UPDATE_INTERVAL_HOURS,
                            ),
                        node_count: count as i32,
                        used_gb: fetched
                            .used_bytes
                            .map(|b| b as f32 / (1024.0 * 1024.0 * 1024.0))
                            .unwrap_or(0.0),
                        total_gb: fetched
                            .total_bytes
                            .map(|b| b as f32 / (1024.0 * 1024.0 * 1024.0))
                            .unwrap_or(0.0),
                        expire_label: parser::format_expire(fetched.expire_ts),
                        is_updating: false,
                        last_error: None,
                    };
                    self.mutate_state(|s| {
                        s.subscriptions.retain(|x| x.id != sub_id);
                        s.subscriptions.push(sub);
                        s.nodes.retain(|n| n.subscription_id != sub_id);
                        s.nodes.extend(fetched.nodes);
                        if !s.nodes.iter().any(|n| n.id == s.selected_node_id) {
                            s.selected_node_id =
                                s.nodes.first().map(|n| n.id.clone()).unwrap_or_default();
                        }
                        s.inspected_node_id = s.selected_node_id.clone();
                        s.status_notice = Some(format!("Добавлено {count} серверов"));
                    })
                    .await;
                    self.persist_current_state().await;
                    self.push_log(
                        "sub",
                        LogLevel::Info,
                        &format!("Импортирована подписка: {count} узлов"),
                    )
                    .await;
                    self.ping_all_nodes_inner().await;
                }
                Err(err) => {
                    let human = ErrorHumanizer::humanize(Some(&err.to_string()));
                    self.mutate_state(|s| s.status_notice = Some(human.title))
                        .await;
                    self.push_log(
                        "sub",
                        LogLevel::Warn,
                        &format!("Ошибка импорта подписки: {err}"),
                    )
                    .await;
                }
            }
        } else {
            let mut parsed = parse_payload(raw, "manual");
            if parsed.is_empty() {
                self.mutate_state(|s| {
                    s.status_notice =
                        Some("Не удалось распознать URI / Base64 / AmneziaWG".into())
                })
                .await;
                return;
            }
            if !label.is_empty() && parsed.len() == 1 {
                parsed[0].city = label;
            }
            let count = parsed.len();
            let first_id = parsed[0].id.clone();
            let parsed_ids: BTreeSet<String> = parsed.iter().map(|n| n.id.clone()).collect();
            self.mutate_state(|s| {
                s.nodes.retain(|n| !parsed_ids.contains(&n.id));
                let mut next = parsed;
                next.append(&mut s.nodes);
                s.nodes = next;
                s.selected_node_id = first_id.clone();
                s.inspected_node_id = first_id;
                s.show_import_form = false;
                s.import_name.clear();
                s.import_value.clear();
                s.status_notice = Some(format!("Добавлено {count} серверов"));
            })
            .await;
            self.persist_current_state().await;
            self.push_log(
                "sub",
                LogLevel::Info,
                &format!("Импортированы ручные узлы: {count}"),
            )
            .await;
            self.ping_all_nodes_inner().await;
        }
    }

    async fn start_zapret_internal(self: &Arc<Self>, preset_id: &str, op_gen: u64) {
        if preset_id.is_empty() {
            self.push_log("dpi", LogLevel::Warn, "Нет доступных профилей zapret/*.bat")
                .await;
            return;
        }
        self.stop_zapret_async().await;

        let ipc_chk = Arc::clone(&self.ipc);
        let svc_avail = tokio::task::spawn_blocking(move || ipc_chk.is_available(false))
            .await
            .unwrap_or(false);
        if svc_avail {
            let ipc_z = Arc::clone(&self.ipc);
            let preset_owned = preset_id.to_owned();
            let res = tokio::task::spawn_blocking(move || ipc_z.start_zapret(&preset_owned)).await;
            match res {
                Ok(Ok(started)) => {
                    if self.closed.load(Ordering::Relaxed)
                        || op_gen != self.operation_gen.load(Ordering::SeqCst)
                    {
                        let ipc_stop = Arc::clone(&self.ipc);
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = ipc_stop.stop_zapret();
                        })
                        .await;
                        return;
                    }
                    self.using_service_zapret.store(true, Ordering::Relaxed);
                    self.mutate_state(|s| s.zapret_enabled = true).await;
                    self.push_log(
                        "dpi",
                        LogLevel::Info,
                        &format!(
                            "Zapret запущен через ASTATService: {} (pid={})",
                            started.preset, started.pid
                        ),
                    )
                    .await;
                    let inner = Arc::clone(self);
                    let watch_task = self.handle.spawn(async move {
                        while inner.using_service_zapret.load(Ordering::Relaxed)
                            && op_gen == inner.operation_gen.load(Ordering::SeqCst)
                        {
                            tokio::time::sleep(Duration::from_millis(1800)).await;
                            let ipc_s = Arc::clone(&inner.ipc);
                            let st = tokio::task::spawn_blocking(move || ipc_s.status().ok())
                                .await
                                .ok()
                                .flatten();
                            if let Some(st) = st
                                && !st.zapret_running
                            {
                                let _guard = inner.lifecycle_lock.lock().await;
                                if inner.using_service_zapret.swap(false, Ordering::Relaxed) {
                                    inner.mutate_state(|s| s.zapret_enabled = false).await;
                                    inner
                                        .push_log(
                                            "dpi",
                                            LogLevel::Info,
                                            "Zapret завершён (служба ASTATService)",
                                        )
                                        .await;
                                    inner.persist_current_state().await;
                                }
                                return;
                            }
                        }
                    });
                    *self.service_zapret_watch_task.lock().unwrap() = Some(watch_task);
                }
                Ok(Err(e)) => {
                    let msg: String = e.message.chars().take(64).collect();
                    self.mutate_state(|s| {
                        s.zapret_enabled = false;
                        s.status_notice = Some(msg);
                    })
                    .await;
                    self.push_log("dpi", LogLevel::Warn, &e.message).await;
                }
                Err(_) => {}
            }
            return;
        }

        if !storage::is_elevated() {
            let msg = "Для Zapret DPI нужна служба ASTATService или запуск от имени администратора";
            self.mutate_state(|s| {
                s.zapret_enabled = false;
                s.status_notice = Some(msg.into());
            })
            .await;
            self.push_log("dpi", LogLevel::Warn, msg).await;
            return;
        }

        let Some(zapret_dir) = storage::find_zapret_dir() else {
            self.push_log("dpi", LogLevel::Warn, "zapret/bin/winws2.exe не найден")
                .await;
            return;
        };
        if !storage::is_safe_zapret_preset_id(preset_id) {
            self.push_log("dpi", LogLevel::Warn, "Недопустимое имя профиля Zapret")
                .await;
            return;
        }
        let bat_path = zapret_dir.join(format!("{preset_id}.bat"));
        let bin_dir = zapret_dir.join("bin");
        let winws_exe = bin_dir.join("winws2.exe");
        let manifest = match AssetIntegrity::load_bundled_manifest() {
            Ok(m) => m,
            Err(e) => {
                self.push_log("dpi", LogLevel::Warn, &e.to_string()).await;
                return;
            }
        };
        let verify_res = AssetIntegrity::verify_file("zapret/bin/winws2.exe", &winws_exe, &manifest)
            .and_then(|_| AssetIntegrity::verify_file("zapret/bin/WinDivert.dll", &bin_dir.join("WinDivert.dll"), &manifest))
            .and_then(|_| AssetIntegrity::verify_file("zapret/bin/WinDivert64.sys", &bin_dir.join("WinDivert64.sys"), &manifest))
            .and_then(|_| AssetIntegrity::verify_file("zapret/bin/cygwin1.dll", &bin_dir.join("cygwin1.dll"), &manifest))
            .and_then(|_| AssetIntegrity::verify_file(&format!("zapret/{preset_id}.bat"), &bat_path, &manifest))
            .and_then(|_| AssetIntegrity::verify_directory_files(&bin_dir, "zapret/bin", ".bin", &manifest))
            .and_then(|_| AssetIntegrity::verify_directory_files(&zapret_dir.join("lua"), "zapret/lua", ".lua", &manifest));
        if let Err(err) = verify_res {
            let msg = format!("Проверка целостности Zapret не пройдена: {err}");
            self.mutate_state(|s| {
                s.zapret_enabled = false;
                s.status_notice = Some(msg.chars().take(64).collect());
            })
            .await;
            self.push_log("dpi", LogLevel::Warn, &msg).await;
            return;
        }
        let args = storage::extract_winws_args(&bat_path, &zapret_dir);
        if args.is_empty() {
            self.push_log(
                "dpi",
                LogLevel::Warn,
                &format!("Не удалось разобрать параметры winws2.exe из {preset_id}.bat"),
            )
            .await;
            return;
        }
        let mut cmd = Command::new(&winws_exe);
        cmd.args(&args)
            .current_dir(&bin_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        match cmd.spawn() {
            Ok(mut child) => {
                if let Some(stdout) = child.stdout.take() {
                    self.spawn_log_reader(stdout, "dpi");
                }
                self.using_service_zapret.store(false, Ordering::Relaxed);
                *self.zapret_proc.lock().unwrap() = Some(child);
                self.mutate_state(|s| s.zapret_enabled = true).await;
                self.push_log("dpi", LogLevel::Info, &format!("Zapret запущен: {preset_id}"))
                    .await;
            }
            Err(e) => {
                self.mutate_state(|s| s.zapret_enabled = false).await;
                self.push_log("dpi", LogLevel::Warn, &format!("Ошибка запуска winws2.exe: {e}"))
                    .await;
            }
        }
    }

    async fn stop_zapret_async(&self) {
        if let Some(t) = self.service_zapret_watch_task.lock().unwrap().take() {
            t.abort();
        }
        let was_svc = self.using_service_zapret.swap(false, Ordering::Relaxed);
        let child_opt = self.zapret_proc.lock().unwrap().take();
        let ipc_stop = Arc::clone(&self.ipc);
        let _ = tokio::task::spawn_blocking(move || {
            if was_svc {
                let _ = ipc_stop.stop_zapret();
            }
            if let Some(mut child) = child_opt {
                let _ = child.kill();
                let _ = child.wait();
            }
        })
        .await;
    }

    fn stop_zapret_internal(&self) {
        if let Some(t) = self.service_zapret_watch_task.lock().unwrap().take() {
            t.abort();
        }
        let was_svc = self.using_service_zapret.swap(false, Ordering::Relaxed);
        if was_svc {
            let _ = self.ipc.stop_zapret();
        }
        if let Some(mut child) = self.zapret_proc.lock().unwrap().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    async fn disengage_kill_switch_if_active(&self) {
        let engaged = self.state.read().await.kill_switch_engaged;
        if !engaged && !self.using_service.load(Ordering::Relaxed) {
            return;
        }
        let ipc_ks = Arc::clone(&self.ipc);
        let res = tokio::task::spawn_blocking(move || {
            // Bypass the 5s availability cache so kill switch disengage never skips cleanup.
            if !ipc_ks.is_available(true) {
                return Ok(false);
            }
            ipc_ks.disengage_kill_switch()
        })
        .await;
        match res {
            Ok(Ok(true)) => {
                self.mutate_state(|s| s.kill_switch_engaged = false).await;
                self.push_log("ks", LogLevel::Info, "Kill Switch (WFP) снят")
                    .await;
            }
            Ok(Err(e)) => {
                self.push_log(
                    "ks",
                    LogLevel::Warn,
                    &format!("Не удалось снять Kill Switch (WFP): {}", e.message),
                )
                .await;
            }
            _ => {}
        }
    }

    async fn stop_citrus_internal(&self, disengage_ks: bool) {
        if let Some(t) = self.telemetry_task.lock().unwrap().take() {
            t.abort();
        }
        if disengage_ks {
            self.disengage_kill_switch_if_active().await;
        }
        let was_svc = self.using_service.swap(false, Ordering::Relaxed);
        self.service_vpn_pid.store(0, Ordering::Relaxed);
        let ctrl_port = self.active_controller_port.load(Ordering::Relaxed);
        let secret = self.controller_secret.clone();
        if was_svc {
            let ipc_stop = Arc::clone(&self.ipc);
            let _ = tokio::task::spawn_blocking(move || {
                storage::emergency_sync_disable_tun(ctrl_port, &secret);
                let _ = ipc_stop.stop_vpn();
            })
            .await;
        }
        let child_opt = self.citrus_proc.lock().unwrap().take();
        if let Some(mut child) = child_opt {
            let secret2 = self.controller_secret.clone();
            let _ = tokio::task::spawn_blocking(move || {
                storage::emergency_sync_disable_tun(ctrl_port, &secret2);
                let _ = child.kill();
                let _ = child.wait();
            })
            .await;
        }
        storage::restore_system_proxy();
        if !was_svc {
            storage::remove_runtime_config();
        }
        self.id_to_proxy_name.lock().unwrap().clear();
        self.active_auto_group_emitted.store(false, Ordering::Relaxed);
        self.mutate_state(|s| {
            s.in_use_node_ids.clear();
            s.auto_active_node_id = None;
        })
        .await;
    }

    async fn select_proxy_internal(&self, group: &str, proxy_name: &str) -> bool {
        let port = self.active_controller_port.load(Ordering::Relaxed);
        let enc = url_encode_path_segment(group);
        let url = format!("http://127.0.0.1:{port}/proxies/{enc}");
        self.http
            .put(url)
            .bearer_auth(&self.controller_secret)
            .timeout(Duration::from_secs(3))
            .json(&json!({ "name": proxy_name }))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }

    async fn controller_get(
        &self,
        path: &str,
        port: u16,
        secret: &str,
        timeout_ms: u64,
    ) -> Option<String> {
        let url = format!("http://127.0.0.1:{port}{path}");
        let resp = self
            .http
            .get(url)
            .bearer_auth(secret)
            .timeout(Duration::from_millis(timeout_ms))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.text().await.ok()
    }

    async fn controller_delete(&self, path: &str) {
        let port = self.active_controller_port.load(Ordering::Relaxed);
        let url = format!("http://127.0.0.1:{port}{path}");
        let _ = self
            .http
            .delete(url)
            .bearer_auth(&self.controller_secret)
            .timeout(Duration::from_millis(800))
            .send()
            .await;
    }

    fn spawn_log_reader(self: &Arc<Self>, stdout: std::process::ChildStdout, source: &'static str) {
        let inner = Arc::clone(self);
        std::thread::Builder::new()
            .name(format!("astat-log-{source}"))
            .spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    let clean = redact_sensitive(&line).trim().to_owned();
                    if clean.is_empty() {
                        continue;
                    }
                    let lower = clean.to_lowercase();
                    let is_err = lower.contains("fatal")
                        || lower.contains("error")
                        || lower.contains("err=")
                        || lower.contains("failed");
                    if source == "citrus" && is_err {
                        let detail = clean
                            .split_once("msg=")
                            .map(|(_, r)| r.trim_matches(['"', ' ']).to_owned())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| clean.clone());
                        *inner.last_citrus_error.lock().unwrap() = Some(detail);
                    }
                    let lvl = if is_err || lower.contains("warn") {
                        LogLevel::Warn
                    } else {
                        LogLevel::Info
                    };
                    let msg: String = clean.chars().take(180).collect();
                    let inner_c = Arc::clone(&inner);
                    inner.handle.spawn(async move {
                        inner_c.push_log(source, lvl, &msg).await;
                    });
                }
            })
            .ok();
    }
}

async fn resolve_server_ips(nodes: &[ServerNode], allow_lan: bool) -> Vec<String> {
    const MAX_RESOLVE_HOSTS: usize = 64;
    let mut seen = BTreeSet::new();
    let mut hosts = Vec::new();
    for n in nodes.iter().filter(|n| n.protocol_kind != "vkturn") {
        let h = n
            .server
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_ascii_lowercase();
        if !h.is_empty() && seen.insert(h.clone()) {
            hosts.push(h);
            if hosts.len() >= MAX_RESOLVE_HOSTS {
                break;
            }
        }
    }
    let resolve_fut = tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut ips = Vec::new();
        for host in hosts {
            if Instant::now() >= deadline {
                break;
            }
            if let Ok(iter) = (host.as_str(), 443u16).to_socket_addrs() {
                for sa in iter {
                    ips.push(sa.ip().to_string());
                }
            }
        }
        ips
    });
    let raw = tokio::time::timeout(Duration::from_secs(5), resolve_fut)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    normalize_server_ips(&raw, allow_lan)
}

fn measure_tcp_delay(host: &str, port: u16) -> Option<i32> {
    let addr: SocketAddr = (host, port).to_socket_addrs().ok()?.next()?;
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_millis(1800)).ok()?;
    Some(start.elapsed().as_millis().max(1) as i32)
}

pub(crate) fn apply_persisted_backup_fields(
    s: &mut VpnUiState,
    data: crate::model::PersistedAppData,
) {
    let next_subs: Vec<Subscription> =
        data.subscriptions.iter().map(|x| x.to_runtime()).collect();
    let next_nodes: Vec<ServerNode> = data.nodes.iter().map(|x| x.to_runtime()).collect();
    let sel = if next_nodes.iter().any(|n| n.id == data.selected_node_id) {
        data.selected_node_id.clone()
    } else {
        next_nodes.first().map(|n| n.id.clone()).unwrap_or_default()
    };
    s.subscriptions = next_subs;
    s.nodes = next_nodes;
    s.selected_node_id = sel.clone();
    s.inspected_node_id = sel;
    s.favorite_ids = data.favorite_ids.iter().cloned().collect();
    s.rules = data.rules.iter().map(|r| r.to_runtime()).collect();
    if let Some(cm) = ConnectionMode::from_name(&data.connection_mode) {
        s.connection_mode = cm;
    }
    if let Some(rm) = RoutingMode::from_name(&data.routing_mode) {
        s.routing_mode = rm;
    }
    if let Some(d) = DnsPreset::from_name(&data.dns_preset) {
        s.dns_preset = d;
    }
    s.fake_ip_enabled = data.fake_ip_enabled;
    if let Some(ts) = TunStack::from_name(&data.tun_stack) {
        s.tun_stack = ts;
    }
    s.kill_switch_enabled = data.kill_switch_enabled;
    s.allow_lan_in_kill_switch = data.allow_lan_in_kill_switch;
    s.adblock_enabled = data.adblock_enabled;
    s.reject_insecure_tls = data.reject_insecure_tls;
    s.allow_insecure_http_subscriptions = data.allow_insecure_http_subscriptions;
    s.auto_update_subscriptions = data.auto_update_subscriptions;
    if let Some(fp) = ClientFingerprint::from_name(&data.fingerprint) {
        s.fingerprint = fp;
    }
    s.auto_connect_on_start = data.auto_connect_on_start;
    s.auto_fastest_enabled = data.auto_fastest_enabled;
    if let Some(g) = AutoGoal::from_name(&data.auto_goal) {
        s.auto_goal = g;
    }
    s.manual_node_pinned = data.manual_node_pinned;
    s.fixed_mixed_port = if (1024..=65535).contains(&data.fixed_mixed_port) {
        data.fixed_mixed_port as u16
    } else {
        0
    };
    s.allow_lan_enabled = data.allow_lan_enabled;
    s.lan_port = if (1024..=65535).contains(&data.lan_port) {
        data.lan_port as u16
    } else {
        0
    };
    s.lan_password = data.lan_password;
    s.custom_doh_url = data.custom_doh_url;
    s.fragment_enabled = data.fragment_enabled;
    s.sing_mux_enabled = data.sing_mux_enabled;
    s.transfer_check_enabled = data.transfer_check_enabled;
    if !data.selected_zapret_preset.is_empty() {
        s.selected_zapret_preset = data.selected_zapret_preset;
    }
    s.last_release_counter = s.last_release_counter.max(data.last_release_counter);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn true_probe_json_parsing_and_anti_flap() {
        let body = r#"{"delay":42,"jitterMs":7,"cached":false,"url":"https://cp.cloudflare.com/generate_204","raced":true}"#;
        let parsed = parse_delay_response_json(body).expect("parse delay json");
        assert_eq!(parsed.delay_ms, 42);
        assert_eq!(parsed.jitter_ms, 7);
        assert!(!parsed.cached);
        assert!(parsed.raced);

        let body_snake = r#"{"delay":65,"jitter_ms":11,"cached":true}"#;
        let p2 = parse_delay_response_json(body_snake).unwrap();
        assert_eq!(p2.delay_ms, 65);
        assert_eq!(p2.jitter_ms, 11);
        assert!(p2.cached);
        assert!(parse_delay_response_json(r#"{"delay":0}"#).is_none());

        // Traffic-aware anti-flap: node carrying real traffic keeps Cached instead of Dead.
        let (h, ping) = evaluate_probe_failure(5, 48, true, true, 1.2);
        assert_eq!(h, NodeHealth::Cached { ms: 48, jitter_ms: 0 });
        assert_eq!(ping, 48);

        // Single failure without traffic holds Cached; second consecutive failure flips Dead.
        let (h1, p1) = evaluate_probe_failure(1, 48, true, false, 0.0);
        assert_eq!(h1, NodeHealth::Cached { ms: 48, jitter_ms: 0 });
        assert_eq!(p1, 48);
        let (h2, p2_ms) = evaluate_probe_failure(2, 48, true, false, 0.0);
        assert!(matches!(h2, NodeHealth::Dead { .. }));
        assert_eq!(p2_ms, -1);

        // First-ever probe failure with no prior good ping goes straight to Dead.
        let (h3, p3) = evaluate_probe_failure(1, 0, false, false, 0.0);
        assert!(matches!(h3, NodeHealth::Dead { .. }));
        assert_eq!(p3, -1);
    }

    #[test]
    fn subscription_refresh_never_resurrects_deleted_sub_and_in_use_parse() {
        let mut st = VpnUiState::default();
        let fetched = SubscriptionFetchOutput {
            nodes: vec![ServerNode {
                id: "n1".into(),
                subscription_id: "gone".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(!apply_subscription_refresh_result(&mut st, "gone", &fetched, "12:00", 1000));
        assert!(st.nodes.is_empty());

        let proxies_val: Map<String, Value> = serde_json::from_str(
            r#"{"proxies":{"AMS":{"inUse":true},"HEL":{"in_use":"false"},"AUTO":{"in_use":["FRA","LON"]}}}"#,
        )
        .unwrap();
        let names = parse_in_use_names(&proxies_val);
        assert!(names.contains("AMS"));
        assert!(names.contains("FRA"));
        assert!(names.contains("LON"));
        assert!(!names.contains("HEL"));

        assert!(is_subscription_feed_input("https://panel.example.com/sub/abc"));
        assert!(!is_subscription_feed_input("https://user:pass@proxy.example.com:443"));
    }

    #[test]
    fn backup_restore_applies_all_security_and_mode_fields() {
        let backup = crate::model::PersistedAppData {
            connection_mode: "SystemProxy".into(),
            routing_mode: "RuBlocked".into(),
            dns_preset: "Quad9".into(),
            fake_ip_enabled: false,
            tun_stack: "Gvisor".into(),
            kill_switch_enabled: true,
            allow_lan_in_kill_switch: false,
            adblock_enabled: false,
            reject_insecure_tls: false,
            allow_insecure_http_subscriptions: true,
            auto_update_subscriptions: false,
            fingerprint: "Firefox".into(),
            auto_connect_on_start: true,
            auto_fastest_enabled: false,
            fixed_mixed_port: 17891,
            allow_lan_enabled: true,
            lan_port: 17892,
            lan_password: "secret-lan-password".into(),
            selected_zapret_preset: "general (ALT)".into(),
            last_release_counter: 42,
            ..Default::default()
        };
        let mut st = VpnUiState::default();
        apply_persisted_backup_fields(&mut st, backup);
        assert_eq!(st.connection_mode, ConnectionMode::SystemProxy);
        assert_eq!(st.routing_mode, RoutingMode::RuBlocked);
        assert_eq!(st.dns_preset, DnsPreset::Quad9);
        assert!(!st.fake_ip_enabled);
        assert_eq!(st.tun_stack, TunStack::Gvisor);
        assert!(st.kill_switch_enabled);
        assert!(!st.allow_lan_in_kill_switch);
        assert!(!st.adblock_enabled);
        assert!(!st.reject_insecure_tls);
        assert!(st.allow_insecure_http_subscriptions);
        assert!(!st.auto_update_subscriptions);
        assert_eq!(st.fingerprint, ClientFingerprint::Firefox);
        assert!(st.auto_connect_on_start);
        assert!(!st.auto_fastest_enabled);
        assert_eq!(st.fixed_mixed_port, 17891);
        assert!(st.allow_lan_enabled);
        assert_eq!(st.lan_port, 17892);
        assert_eq!(st.lan_password, "secret-lan-password");
        assert_eq!(st.selected_zapret_preset, "general (ALT)");
        assert_eq!(st.last_release_counter, 42);
    }

    #[test]
    fn log_error_level_and_filter_roundtrip() {
        assert_eq!(LogLevel::Error.label(), "ERROR");
        assert_eq!(LogFilter::Error.label(), "ERROR");
        assert!(LogFilter::ALL.contains(&LogFilter::Error));
        let json = serde_json::to_string(&LogLevel::Error).unwrap();
        assert_eq!(json, "\"ERROR\"");
        let back: LogLevel = serde_json::from_str(&json).unwrap();
        assert_eq!(back, LogLevel::Error);
    }
}
