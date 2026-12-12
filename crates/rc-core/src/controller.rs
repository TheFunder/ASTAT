use std::collections::{HashMap, VecDeque};
use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use chrono::Local;
use futures_bridge::forward_channel;
use parking_lot::{Mutex, RwLock};
use tokio::sync::mpsc::UnboundedSender;

use crate::config_builder::build_citrus_config;
use crate::pulse::{
    PulseProbeMode, PulseSample, PulseStage, PulseState, compute_pulse_verdict, run_pulse_sample,
};
use crate::runner::{LogBuffer, ProcessRunner, discover_zapret_presets, push_log};
use crate::subs::{
    SubscriptionFetchResult, fetch_subscription_nodes, load_or_migrate_config, now_label,
    parse_subscription_payload, save_config, stable_id,
};
use crate::telemetry::{
    TelemetryState, check_github_updates, download_update_installer, graceful_disable_tun,
    measure_citrus_proxy_delay, measure_tcp_delay, select_citrus_proxy,
};
use crate::win_sys::{
    ProcessJob, cleanup_stale_proxy_on_startup, disable_system_proxy, enable_system_proxy,
    install_shutdown_handler, is_autostart_enabled, is_elevated, launch_update_installer,
    relaunch_elevated, set_autostart,
};
use crate::{
    CLASH_API_ADDR, ConnectionMode, ConnectionState, LogLevel, ServerNode, StoredConfig,
    Subscription, UiAction, UiSnapshot, UpdateState, paths,
};

mod futures_bridge {
    use std::sync::mpsc::Receiver;
    use tokio::sync::mpsc::UnboundedSender;

    pub fn forward_channel<T: Send + 'static>(rx: Receiver<T>, tx: UnboundedSender<T>) {
        std::thread::Builder::new()
            .name("rc-action-bridge".into())
            .spawn(move || {
                while let Ok(msg) = rx.recv() {
                    if tx.send(msg).is_err() {
                        break;
                    }
                }
            })
            .ok();
    }
}

pub struct CoreHandle {
    pub snapshot: Arc<RwLock<UiSnapshot>>,
    pub tx: Sender<UiAction>,
    pub shutdown_done: Arc<AtomicBool>,
    _job: Arc<ProcessJob>,
}

impl CoreHandle {
    pub fn start(on_ui_wake: Arc<dyn Fn() + Send + Sync>) -> Result<Self, String> {
        cleanup_stale_proxy_on_startup();
        install_shutdown_handler();
        let job = Arc::new(ProcessJob::new()?);
        let (mut stored, migration_notice) = load_or_migrate_config();
        stored.settings.auto_start_with_windows = is_autostart_enabled();
        let presets = discover_zapret_presets();
        let admin = is_elevated();

        let initial_snap = UiSnapshot {
            connection: ConnectionState::Disconnected,
            is_admin: admin,
            settings: stored.settings.clone(),
            subscriptions: stored.subscriptions.clone(),
            nodes: stored.nodes.clone(),
            zapret_presets: presets,
            migration_notice: migration_notice.clone(),
            ..Default::default()
        };

        let snapshot = Arc::new(RwLock::new(initial_snap));
        let (std_tx, std_rx) = mpsc::channel::<UiAction>();
        let (tokio_tx, tokio_rx) = tokio::sync::mpsc::unbounded_channel::<UiAction>();
        forward_channel(std_rx, tokio_tx.clone());

        let shutdown_done = Arc::new(AtomicBool::new(false));
        let snap_clone = Arc::clone(&snapshot);
        let job_clone = Arc::clone(&job);
        let wake_clone = Arc::clone(&on_ui_wake);
        let shutdown_clone = Arc::clone(&shutdown_done);

        std::thread::Builder::new()
            .name("rc-core-runtime".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .worker_threads(2)
                    .build()
                    .expect("failed to build tokio runtime");
                rt.block_on(run_backend_loop(
                    stored,
                    snap_clone,
                    job_clone,
                    tokio_tx,
                    tokio_rx,
                    wake_clone,
                    shutdown_clone,
                ));
            })
            .map_err(|e| format!("Не удалось запустить фоновый поток: {e}"))?;

        Ok(Self {
            snapshot,
            tx: std_tx,
            shutdown_done,
            _job: job,
        })
    }

    pub fn send(&self, action: UiAction) {
        let _ = self.tx.send(action);
    }

    pub fn snapshot(&self) -> UiSnapshot {
        self.snapshot.read().clone()
    }
}

enum InternalEvent {
    SubFinished {
        sub_id: String,
        res: Result<SubscriptionFetchResult, String>,
    },
    AllDelaysFinished(Vec<(String, Option<u32>)>),
    ActivePingFinished {
        node_id: String,
        delay: Option<u32>,
    },
    FailoverResult(Option<(String, u32)>),
    UpdatesChecked(Result<crate::UpdateInfo, String>),
    UpdateDownloadProgress {
        tag: String,
        pct: u8,
        downloaded: u64,
        total: u64,
    },
    UpdateDownloaded {
        tag: String,
        path: String,
        notes: String,
    },
    UpdateFailed(String),
    PulseProgress {
        pct: u8,
        step: String,
    },
    PulseBaselineDone(Result<PulseSample, String>),
    PulseActiveDone(Result<PulseSample, String>),
}

/// Effective subscription User-Agent: per-subscription override, else the global mask.
fn effective_ua(cfg: &StoredConfig, sub: &Subscription) -> String {
    crate::ua::resolve_user_agent(
        &cfg.settings.ua_preset,
        &cfg.settings.ua_custom,
        sub.ua_preset.as_deref(),
        sub.ua_custom.as_deref(),
    )
}

fn spawn_active_ping(
    http: &reqwest::Client,
    ev_tx: &UnboundedSender<InternalEvent>,
    node: &ServerNode,
    proxy_name: Option<String>,
) {
    let hc = http.clone();
    let etx = ev_tx.clone();
    let node_id = node.id.clone();
    let host = node.server.clone();
    let port = node.port;
    tokio::spawn(async move {
        let delay = match proxy_name {
            Some(pname) => measure_citrus_proxy_delay(&hc, CLASH_API_ADDR, &pname).await,
            None => measure_tcp_delay(&host, port).await,
        };
        let _ = etx.send(InternalEvent::ActivePingFinished { node_id, delay });
    });
}

fn spawn_update_check(
    http: &reqwest::Client,
    ev_tx: &UnboundedSender<InternalEvent>,
    snapshot: &Arc<RwLock<UiSnapshot>>,
) {
    {
        let mut s = snapshot.write();
        if matches!(
            s.update_state,
            UpdateState::Checking
                | UpdateState::Downloading { .. }
                | UpdateState::Installing { .. }
        ) {
            return;
        }
        s.update_state = UpdateState::Checking;
    }
    let hc = http.clone();
    let etx = ev_tx.clone();
    tokio::spawn(async move {
        let res = check_github_updates(&hc).await;
        let _ = etx.send(InternalEvent::UpdatesChecked(res));
    });
}

async fn run_backend_loop(
    mut cfg: StoredConfig,
    snapshot: Arc<RwLock<UiSnapshot>>,
    job: Arc<ProcessJob>,
    _action_tx: UnboundedSender<UiAction>,
    mut action_rx: tokio::sync::mpsc::UnboundedReceiver<UiAction>,
    wake: Arc<dyn Fn() + Send + Sync>,
    shutdown_done: Arc<AtomicBool>,
) {
    let logs: LogBuffer = Arc::new(Mutex::new(VecDeque::with_capacity(256)));
    push_log(
        &logs,
        "core",
        LogLevel::Info,
        "ASTAT (85 At) запущен (Citrus + Zapret 2.0.0)",
    );

    if let Some(note) = &snapshot.read().migration_notice {
        push_log(&logs, "subs", LogLevel::Info, note.clone());
    }

    let mut runner = ProcessRunner::new(job, Arc::clone(&logs));
    let mut telemetry = TelemetryState::default();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap_or_default();

    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<InternalEvent>();
    let mut conn_state = ConnectionState::Disconnected;
    let mut connected_since: Option<i64> = None;
    let mut connected_server: Option<ServerNode> = None;
    let mut active_proxy_map: HashMap<String, String> = HashMap::new();
    let mut active_zapret: Option<String> = None;
    let mut tick = tokio::time::interval(Duration::from_millis(250));

    let mut ping_in_flight = false;
    let mut failover_in_flight = false;
    let mut ui_sleeping = false;
    let mut consecutive_ping_failures: u32 = 0;
    let mut next_ping_at = tokio::time::Instant::now() + Duration::from_secs(12);
    let mut next_update_at = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut pulse_job: Option<tokio::task::JoinHandle<()>> = None;
    let mut pulse_chain_active = false;
    let mut pulse_resume_tun_node: Option<ServerNode> = None;
    let mut pulse_wait_tun_reconnect: Option<tokio::time::Instant> = None;

    // Auto-start Zapret or Relay if enabled in settings
    if cfg.settings.zapret_enabled {
        if !is_elevated() {
            cfg.settings.zapret_enabled = false;
            let _ = save_config(&cfg);
            push_log(
                &logs,
                "zapret",
                LogLevel::Warn,
                "Автозапуск Zapret 2.0.0 пропущен: требуются права администратора (UAC)",
            );
        } else {
            match runner.start_zapret(
                &cfg.settings.selected_zapret_preset,
                cfg.settings.game_filter,
                cfg.settings.telegram_dpi_enabled,
            ) {
                Ok(()) => active_zapret = Some(cfg.settings.selected_zapret_preset.clone()),
                Err(e) => {
                    cfg.settings.zapret_enabled = false;
                    let _ = save_config(&cfg);
                    push_log(&logs, "zapret", LogLevel::Warn, e);
                }
            }
        }
    }
    if cfg.settings.auto_connect_on_start {
        if let Some(node) = select_node_for_connect(&cfg) {
            let _ = start_connection(
                &node,
                &cfg,
                &mut runner,
                &mut telemetry,
                &mut conn_state,
                &mut connected_since,
                &mut connected_server,
                &mut active_proxy_map,
                &logs,
            );
        }
    }

    sync_snapshot(
        &snapshot,
        &cfg,
        &conn_state,
        connected_since,
        &connected_server,
        &mut runner,
        active_zapret.clone(),
        &logs,
        None,
    );
    wake();

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let now = tokio::time::Instant::now();

                // Scheduled startup + periodic 4-hour background update check
                if now >= next_update_at {
                    next_update_at = now + Duration::from_secs(4 * 3600);
                    spawn_update_check(&http, &ev_tx, &snapshot);
                }

                // Detect unexpected core or zapret exit.
                if matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) && !runner.is_citrus_running() {
                    let reason = logs
                        .lock()
                        .iter()
                        .rev()
                        .find(|e| e.source == "citrus" && matches!(e.level, LogLevel::Error | LogLevel::Warn))
                        .map(|e| format!("Ядро остановлено: {}", e.message))
                        .unwrap_or_else(|| "Процесс ядра завершился неожиданно".to_string());
                    conn_state = ConnectionState::Error(reason.clone());
                    push_log(&logs, "core", LogLevel::Error, reason);
                    connected_since = None;
                    connected_server = None;
                    ping_in_flight = false;
                    failover_in_flight = false;
                    consecutive_ping_failures = 0;
                    let _ = disable_system_proxy();
                    telemetry.reset();
                } else if conn_state == ConnectionState::Connecting && runner.is_citrus_running() {
                    // Transition to Connected once Clash API answers, then immediately measure active node latency.
                    if let Some(sample) = telemetry.poll(&http, CLASH_API_ADDR).await {
                        conn_state = ConnectionState::Connected;
                        connected_since = Some(Local::now().timestamp());
                        consecutive_ping_failures = 0;
                        if let Some(ref node) = connected_server {
                            ping_in_flight = true;
                            next_ping_at = now + Duration::from_secs(12);
                            let pname = active_proxy_map.get(&node.id).cloned();
                            spawn_active_ping(&http, &ev_tx, node, pname);
                        }
                        if pulse_wait_tun_reconnect.take().is_some() && pulse_chain_active {
                            pulse_chain_active = false;
                            let mode_label = connected_server
                                .as_ref()
                                .map(|n| format!("TUN Mode ({})", n.name))
                                .unwrap_or_else(|| "TUN Mode".to_string());
                            {
                                let mut s = snapshot.write();
                                s.pulse.stage = PulseStage::RunningActive;
                                s.pulse.progress_pct = 55;
                                s.pulse.current_step = format!("Замер через {mode_label}...");
                            }
                            pulse_job = Some(spawn_pulse_probe(
                                PulseProbeMode::SystemTunOrZapret,
                                mode_label,
                                false,
                                &ev_tx,
                            ));
                        }
                        sync_snapshot(
                            &snapshot,
                            &cfg,
                            &conn_state,
                            connected_since,
                            &connected_server,
                            &mut runner,
                            active_zapret.clone(),
                            &logs,
                            Some(sample),
                        );
                        wake();
                        continue;
                    }
                }

                if let Some(deadline) = pulse_wait_tun_reconnect {
                    if now >= deadline {
                        pulse_wait_tun_reconnect = None;
                        pulse_chain_active = false;
                        let mut s = snapshot.write();
                        s.pulse.stage = PulseStage::Error(
                            "Таймаут восстановления туннеля для контрольного замера".to_string(),
                        );
                        s.pulse.progress_pct = 0;
                        s.pulse.current_step.clear();
                    }
                }

                // Continuous active-node latency monitoring while Connected
                if conn_state == ConnectionState::Connected && !ping_in_flight && !failover_in_flight && now >= next_ping_at {
                    if let Some(ref node) = connected_server {
                        ping_in_flight = true;
                        next_ping_at = now + Duration::from_secs(12);
                        let pname = active_proxy_map.get(&node.id).cloned();
                        spawn_active_ping(&http, &ev_tx, node, pname);
                    }
                }

                if active_zapret.is_some() && !runner.is_zapret_running() {
                    active_zapret = None;
                    cfg.settings.zapret_enabled = false;
                }

                let sample = if conn_state == ConnectionState::Connected && !ui_sleeping {
                    telemetry.poll(&http, CLASH_API_ADDR).await
                } else {
                    None
                };

                sync_snapshot(
                    &snapshot,
                    &cfg,
                    &conn_state,
                    connected_since,
                    &connected_server,
                    &mut runner,
                    active_zapret.clone(),
                    &logs,
                    sample,
                );
                wake();
            }

            Some(ev) = ev_rx.recv() => {
                match ev {
                    InternalEvent::SubFinished { sub_id, res } => {
                        if let Some(sub) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                            match res {
                                Ok(fetched) => {
                                    let old_grp = sub.name.clone();
                                    if let Some(h) = fetched.title {
                                        sub.name = h;
                                    }
                                    if fetched.is_mikan_panel {
                                        sub.is_mikan_panel = true;
                                    }
                                    if fetched.mikan_conn.is_some() {
                                        sub.mikan_conn = fetched.mikan_conn;
                                    }
                                    if fetched.update_interval_hours.is_some() {
                                        sub.update_interval_hours = fetched.update_interval_hours;
                                    }
                                    if fetched.used_bytes.is_some() {
                                        sub.used_bytes = fetched.used_bytes;
                                    }
                                    if fetched.total_bytes.is_some() {
                                        sub.total_bytes = fetched.total_bytes;
                                    }
                                    if fetched.expire_ts.is_some() {
                                        sub.expire_ts = fetched.expire_ts;
                                    }
                                    if fetched.web_page_url.is_some() {
                                        sub.web_page_url = fetched.web_page_url;
                                    }
                                    let grp = sub.name.clone();
                                    let count = fetched.nodes.len();
                                    cfg.nodes.retain(|n| {
                                        if let Some(nid) = n.sub_id.as_deref() {
                                            nid != sub_id.as_str()
                                        } else {
                                            n.group != old_grp && n.group != grp
                                        }
                                    });
                                    for mut n in fetched.nodes {
                                        n.group = grp.clone();
                                        n.sub_id = Some(sub_id.clone());
                                        // Disambiguate node IDs across multiple subscriptions so identical servers never collide.
                                        n.id = stable_id(&format!("node-{sub_id}"), &n.id);
                                        cfg.nodes.push(n);
                                    }
                                    sub.node_count = count;
                                    sub.updated_at = Some(now_label());
                                    sub.last_error = None;
                                    let sel_valid = cfg
                                        .settings
                                        .selected_server_id
                                        .as_deref()
                                        .is_some_and(|id| cfg.nodes.iter().any(|n| n.id == id));
                                    if !sel_valid {
                                        cfg.settings.selected_server_id =
                                            cfg.nodes.first().map(|n| n.id.clone());
                                    }
                                    let mikan_tag = if sub.is_mikan_panel { " [Mikan]" } else { "" };
                                    push_log(
                                        &logs,
                                        "subs",
                                        LogLevel::Info,
                                        format!("Обновлена подписка «{grp}»{mikan_tag}: {count} серв."),
                                    );
                                }
                                Err(err) => {
                                    sub.last_error = Some(err.clone());
                                    push_log(&logs, "subs", LogLevel::Error, err);
                                }
                            }
                            let _ = save_config(&cfg);
                        }
                        snapshot.write().updating_subs = false;
                    }
                    InternalEvent::AllDelaysFinished(results) => {
                        for (id, delay) in results {
                            if let Some(node) = cfg.nodes.iter_mut().find(|n| n.id == id) {
                                node.delay_ms = delay;
                            }
                            if let Some(ref mut active) = connected_server {
                                if active.id == id {
                                    active.delay_ms = delay;
                                }
                            }
                        }
                        let _ = save_config(&cfg);
                        snapshot.write().testing_delays = false;
                        push_log(&logs, "ping", LogLevel::Info, "Замер задержки серверов завершён");
                    }
                    InternalEvent::ActivePingFinished { node_id, delay } => {
                        ping_in_flight = false;
                        if let Some(n) = cfg.nodes.iter_mut().find(|n| n.id == node_id) {
                            n.delay_ms = delay;
                        }
                        if conn_state == ConnectionState::Connected
                            && connected_server.as_ref().is_some_and(|s| s.id == node_id)
                        {
                            if let Some(ms) = delay {
                                consecutive_ping_failures = 0;
                                if let Some(ref mut active) = connected_server {
                                    active.delay_ms = Some(ms);
                                }
                                next_ping_at = tokio::time::Instant::now() + Duration::from_secs(12);
                            } else {
                                if let Some(ref mut active) = connected_server {
                                    active.delay_ms = None;
                                }
                                consecutive_ping_failures += 1;
                                if consecutive_ping_failures == 1 {
                                    push_log(
                                        &logs,
                                        "ping",
                                        LogLevel::Warn,
                                        "Узел не ответил, повторная проверка через 3 сек...",
                                    );
                                    next_ping_at =
                                        tokio::time::Instant::now() + Duration::from_secs(3);
                                } else if !failover_in_flight {
                                    failover_in_flight = true;
                                    push_log(
                                        &logs,
                                        "core",
                                        LogLevel::Warn,
                                        "Связь с текущим узлом потеряна — поиск живого узла...",
                                    );
                                    let active_grp = connected_server
                                        .as_ref()
                                        .map(|s| s.group.clone())
                                        .unwrap_or_default();
                                    let mut candidates: Vec<(String, String)> = Vec::new();
                                    for n in cfg
                                        .nodes
                                        .iter()
                                        .filter(|n| n.id != node_id && n.group == active_grp)
                                        .chain(
                                            cfg.nodes
                                                .iter()
                                                .filter(|n| n.id != node_id && n.group != active_grp),
                                        )
                                        .take(8)
                                    {
                                        if let Some(pname) = active_proxy_map.get(&n.id) {
                                            candidates.push((n.id.clone(), pname.clone()));
                                        }
                                    }
                                    let hc = http.clone();
                                    let etx = ev_tx.clone();
                                    tokio::spawn(async move {
                                        let mut best: Option<(String, u32)> = None;
                                        for (cid, pname) in candidates {
                                            if let Some(ms) =
                                                measure_citrus_proxy_delay(&hc, CLASH_API_ADDR, &pname)
                                                    .await
                                            {
                                                if best.as_ref().is_none_or(|b| ms < b.1) {
                                                    best = Some((cid, ms));
                                                }
                                            }
                                        }
                                        let _ = etx.send(InternalEvent::FailoverResult(best));
                                    });
                                }
                            }
                        }
                    }
                    InternalEvent::FailoverResult(best_opt) => {
                        failover_in_flight = false;
                        if conn_state == ConnectionState::Connected {
                            let switched = if let Some((new_id, ms)) = best_opt {
                                if let (Some(mut new_node), Some(pname)) = (
                                    cfg.nodes.iter().find(|n| n.id == new_id).cloned(),
                                    active_proxy_map.get(&new_id).cloned(),
                                ) {
                                    if select_citrus_proxy(&http, CLASH_API_ADDR, "PROXY", &pname)
                                        .await
                                        .is_ok()
                                    {
                                        new_node.delay_ms = Some(ms);
                                        if let Some(n) = cfg.nodes.iter_mut().find(|n| n.id == new_id) {
                                            n.delay_ms = Some(ms);
                                        }
                                        cfg.settings.selected_server_id = Some(new_id);
                                        let _ = save_config(&cfg);
                                        push_log(
                                            &logs,
                                            "core",
                                            LogLevel::Info,
                                            format!(
                                                "Автопереключение на живой узел «{}» ({ms} ms)",
                                                new_node.name
                                            ),
                                        );
                                        connected_server = Some(new_node);
                                        consecutive_ping_failures = 0;
                                        next_ping_at =
                                            tokio::time::Instant::now() + Duration::from_secs(12);
                                        true
                                    } else {
                                        false
                                    }
                                } else {
                                    false
                                }
                            } else {
                                false
                            };

                            if !switched {
                                if cfg.settings.connection_mode == ConnectionMode::VpnTun {
                                    graceful_disable_tun(&http, CLASH_API_ADDR).await;
                                }
                                stop_connection(
                                    &mut runner,
                                    &mut telemetry,
                                    &mut conn_state,
                                    &mut connected_since,
                                    &mut connected_server,
                                    &mut active_proxy_map,
                                );
                                consecutive_ping_failures = 0;
                                conn_state = ConnectionState::Error(
                                    "Обрыв связи: узел не отвечает, переподключитесь".to_string(),
                                );
                                push_log(
                                    &logs,
                                    "core",
                                    LogLevel::Error,
                                    "Соединение разорвано: активный и резервные узлы не отвечают",
                                );
                            }
                        }
                    }
                    InternalEvent::UpdatesChecked(res) => {
                        match res {
                            Ok(info) => {
                                if !info.has_update {
                                    snapshot.write().update_state = UpdateState::UpToDate {
                                        version: info.current_version,
                                    };
                                } else if let Some(url) = info.asset_url {
                                    let tag = info.tag.clone();
                                    let notes = info.notes.clone();
                                    snapshot.write().update_state = UpdateState::Downloading {
                                        tag: tag.clone(),
                                        progress_pct: 0,
                                        downloaded: 0,
                                        total: 0,
                                    };
                                    let hc = http.clone();
                                    let etx = ev_tx.clone();
                                    tokio::spawn(async move {
                                        let tag_cb = tag.clone();
                                        let etx_cb = etx.clone();
                                        let res = download_update_installer(
                                            &hc,
                                            &tag,
                                            &url,
                                            move |downloaded, total| {
                                                let pct = if total > 0 {
                                                    ((downloaded as f64 / total as f64) * 100.0)
                                                        .clamp(0.0, 100.0) as u8
                                                } else {
                                                    0
                                                };
                                                let _ = etx_cb.send(
                                                    InternalEvent::UpdateDownloadProgress {
                                                        tag: tag_cb.clone(),
                                                        pct,
                                                        downloaded,
                                                        total,
                                                    },
                                                );
                                            },
                                        )
                                        .await;
                                        match res {
                                            Ok(path) => {
                                                let _ = etx.send(InternalEvent::UpdateDownloaded {
                                                    tag,
                                                    path: path.to_string_lossy().to_string(),
                                                    notes,
                                                });
                                            }
                                            Err(err) => {
                                                let _ = etx.send(InternalEvent::UpdateFailed(err));
                                            }
                                        }
                                    });
                                } else {
                                    snapshot.write().update_state = UpdateState::Failed(
                                        "В релизе не найден установщик .exe".to_string(),
                                    );
                                }
                            }
                            Err(msg) => {
                                snapshot.write().update_state = UpdateState::Failed(msg);
                            }
                        }
                    }
                    InternalEvent::UpdateDownloadProgress {
                        tag,
                        pct,
                        downloaded,
                        total,
                    } => {
                        snapshot.write().update_state = UpdateState::Downloading {
                            tag,
                            progress_pct: pct,
                            downloaded,
                            total,
                        };
                    }
                    InternalEvent::UpdateDownloaded { tag, path, notes } => {
                        push_log(
                            &logs,
                            "upd",
                            LogLevel::Info,
                            format!("Обновление {tag} скачано и готово к установке"),
                        );
                        snapshot.write().update_state = UpdateState::Downloaded {
                            tag,
                            installer_path: path,
                            notes,
                        };
                    }
                    InternalEvent::UpdateFailed(msg) => {
                        push_log(&logs, "upd", LogLevel::Warn, msg.clone());
                        snapshot.write().update_state = UpdateState::Failed(msg);
                    }
                    InternalEvent::PulseProgress { pct, step } => {
                        let mut s = snapshot.write();
                        if matches!(s.pulse.stage, PulseStage::RunningBaseline | PulseStage::RunningActive) {
                            s.pulse.progress_pct = pct;
                            s.pulse.current_step = step;
                        }
                    }
                    InternalEvent::PulseBaselineDone(res) => {
                        pulse_job = None;
                        match res {
                            Ok(sample) => {
                                {
                                    let mut s = snapshot.write();
                                    s.pulse.baseline = Some(sample.clone());
                                }
                                push_log(
                                    &logs,
                                    "pulse",
                                    LogLevel::Info,
                                    format!(
                                        "Pulse эталон: {} Mbps | {} ms | {}%",
                                        sample.download_mbps.map(|v| format!("{v:.1}")).unwrap_or_else(|| "—".into()),
                                        sample.ping_ms.map(|v| v.to_string()).unwrap_or_else(|| "—".into()),
                                        sample.packet_loss_pct
                                    ),
                                );

                                // If TUN was temporarily paused for baseline, reconnect it first
                                if let Some(node) = pulse_resume_tun_node.take() {
                                    let reconnect_ok = start_connection(
                                        &node,
                                        &cfg,
                                        &mut runner,
                                        &mut telemetry,
                                        &mut conn_state,
                                        &mut connected_since,
                                        &mut connected_server,
                                        &mut active_proxy_map,
                                        &logs,
                                    )
                                    .is_ok();
                                    if reconnect_ok && pulse_chain_active {
                                        pulse_wait_tun_reconnect =
                                            Some(tokio::time::Instant::now() + Duration::from_secs(12));
                                        let mut s = snapshot.write();
                                        s.pulse.stage = PulseStage::SwitchingToActive;
                                        s.pulse.progress_pct = 50;
                                        s.pulse.current_step =
                                            "Восстановление TUN Mode перед контрольным замером...".to_string();
                                    } else {
                                        pulse_chain_active = false;
                                        let mut s = snapshot.write();
                                        s.pulse.stage = PulseStage::Completed;
                                        s.pulse.progress_pct = 100;
                                        s.pulse.current_step = "Эталонный профиль готов".to_string();
                                    }
                                } else if pulse_chain_active {
                                    if let Some((probe_mode, label)) =
                                        resolve_active_probe_target(&cfg, &conn_state, &connected_server, active_zapret.is_some())
                                    {
                                        {
                                            let mut s = snapshot.write();
                                            s.pulse.stage = PulseStage::RunningActive;
                                            s.pulse.progress_pct = 55;
                                            s.pulse.current_step = format!("Замер через {label}...");
                                        }
                                        pulse_job = Some(spawn_pulse_probe(probe_mode, label, false, &ev_tx));
                                    } else {
                                        pulse_chain_active = false;
                                        let verdict = compute_pulse_verdict(
                                            Some(&sample),
                                            &sample,
                                            cfg.settings.routing_mode,
                                            false,
                                            cfg.settings.telegram_dpi_enabled,
                                        );
                                        let mut s = snapshot.write();
                                        s.pulse.active = Some(sample);
                                        s.pulse.verdict = Some(verdict);
                                        s.pulse.stage = PulseStage::Completed;
                                        s.pulse.progress_pct = 100;
                                        s.pulse.current_step =
                                            "Эталон измерен (подключите узел или Local DPI для сравнения «До / После»)".to_string();
                                    }
                                } else {
                                    let mut s = snapshot.write();
                                    if let Some(ref act_sample) = s.pulse.active.clone() {
                                        s.pulse.verdict = Some(compute_pulse_verdict(
                                            Some(&sample),
                                            act_sample,
                                            cfg.settings.routing_mode,
                                            active_zapret.is_some() && conn_state != ConnectionState::Connected,
                                            cfg.settings.telegram_dpi_enabled,
                                        ));
                                    }
                                    s.pulse.stage = PulseStage::Completed;
                                    s.pulse.progress_pct = 100;
                                    s.pulse.current_step = "Эталонный профиль обновлён".to_string();
                                }
                            }
                            Err(err) => {
                                pulse_chain_active = false;
                                if let Some(node) = pulse_resume_tun_node.take() {
                                    let _ = start_connection(
                                        &node,
                                        &cfg,
                                        &mut runner,
                                        &mut telemetry,
                                        &mut conn_state,
                                        &mut connected_since,
                                        &mut connected_server,
                                        &mut active_proxy_map,
                                        &logs,
                                    );
                                }
                                let mut s = snapshot.write();
                                s.pulse.stage = PulseStage::Error(err.clone());
                                s.pulse.progress_pct = 0;
                                s.pulse.current_step = err;
                            }
                        }
                    }
                    InternalEvent::PulseActiveDone(res) => {
                        pulse_job = None;
                        pulse_chain_active = false;
                        match res {
                            Ok(sample) => {
                                let is_local_dpi =
                                    active_zapret.is_some() && conn_state != ConnectionState::Connected;
                                let mut s = snapshot.write();
                                let verdict = compute_pulse_verdict(
                                    s.pulse.baseline.as_ref(),
                                    &sample,
                                    cfg.settings.routing_mode,
                                    is_local_dpi,
                                    cfg.settings.telegram_dpi_enabled,
                                );
                                push_log(
                                    &logs,
                                    "pulse",
                                    LogLevel::Info,
                                    format!(
                                        "ASTAT Pulse вердикт: {:.1}/10 ({})",
                                        verdict.score, verdict.grade
                                    ),
                                );
                                s.pulse.active = Some(sample);
                                s.pulse.verdict = Some(verdict);
                                s.pulse.stage = PulseStage::Completed;
                                s.pulse.progress_pct = 100;
                                s.pulse.current_step = "Диагностика завершена".to_string();
                            }
                            Err(err) => {
                                let mut s = snapshot.write();
                                s.pulse.stage = PulseStage::Error(err.clone());
                                s.pulse.progress_pct = 0;
                                s.pulse.current_step = err;
                            }
                        }
                    }
                }
                sync_snapshot(
                    &snapshot,
                    &cfg,
                    &conn_state,
                    connected_since,
                    &connected_server,
                    &mut runner,
                    active_zapret.clone(),
                    &logs,
                    None,
                );
                wake();
            }

            Some(act) = action_rx.recv() => {
                match act {
                    UiAction::ConnectSelected => {
                        if let Some(node) = select_node_for_connect(&cfg) {
                            if cfg.settings.connection_mode == ConnectionMode::VpnTun
                                && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting)
                            {
                                graceful_disable_tun(&http, CLASH_API_ADDR).await;
                            }
                            let _ = start_connection(
                                &node,
                                &cfg,
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                                &logs,
                            );
                        } else {
                            conn_state = ConnectionState::Error("Сначала добавьте сервер или подписку".to_string());
                        }
                    }
                    UiAction::QuickConnect => {
                        if matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            if cfg.settings.connection_mode == ConnectionMode::VpnTun {
                                graceful_disable_tun(&http, CLASH_API_ADDR).await;
                            }
                            stop_connection(&mut runner, &mut telemetry, &mut conn_state, &mut connected_since, &mut connected_server, &mut active_proxy_map);
                        } else if let Some(node) = pick_fastest_or_selected(&cfg) {
                            cfg.settings.selected_server_id = Some(node.id.clone());
                            let _ = save_config(&cfg);
                            let _ = start_connection(
                                &node,
                                &cfg,
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                                &logs,
                            );
                        } else {
                            conn_state = ConnectionState::Error("Нет доступных серверов".to_string());
                        }
                    }
                    UiAction::Disconnect => {
                        if cfg.settings.connection_mode == ConnectionMode::VpnTun
                            && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting)
                        {
                            graceful_disable_tun(&http, CLASH_API_ADDR).await;
                        }
                        stop_connection(&mut runner, &mut telemetry, &mut conn_state, &mut connected_since, &mut connected_server, &mut active_proxy_map);
                    }
                    UiAction::SelectServer(id) => {
                        cfg.settings.selected_server_id = Some(id.clone());
                        let _ = save_config(&cfg);
                        if conn_state == ConnectionState::Connected {
                            if let (Some(node), Some(proxy_name)) = (
                                cfg.nodes.iter().find(|n| n.id == id).cloned(),
                                active_proxy_map.get(&id).cloned(),
                            ) {
                                match select_citrus_proxy(&http, CLASH_API_ADDR, "PROXY", &proxy_name).await {
                                    Ok(()) => {
                                        connected_server = Some(node.clone());
                                        consecutive_ping_failures = 0;
                                        ping_in_flight = true;
                                        next_ping_at = tokio::time::Instant::now() + Duration::from_secs(12);
                                        spawn_active_ping(&http, &ev_tx, &node, Some(proxy_name));
                                        push_log(
                                            &logs,
                                            "core",
                                            LogLevel::Info,
                                            format!("Узел переключён без перезапуска: {}", node.name),
                                        );
                                    }
                                    Err(e) => {
                                        push_log(&logs, "core", LogLevel::Warn, e);
                                    }
                                }
                            }
                        }
                    }
                    UiAction::ToggleFavoriteServer(id) => {
                        if let Some(pos) = cfg.settings.favorite_server_ids.iter().position(|x| x == &id) {
                            cfg.settings.favorite_server_ids.remove(pos);
                        } else {
                            cfg.settings.favorite_server_ids.push(id);
                        }
                        let _ = save_config(&cfg);
                    }
                    UiAction::DeleteServer(id) => {
                        cfg.nodes.retain(|n| n.id != id);
                        cfg.settings.favorite_server_ids.retain(|x| x != &id);
                        if cfg.settings.selected_server_id.as_deref() == Some(&id) {
                            cfg.settings.selected_server_id = cfg.nodes.first().map(|n| n.id.clone());
                        }
                        let _ = save_config(&cfg);
                    }
                    UiAction::RestartCore => {
                        let node_opt = connected_server.clone().or_else(|| select_node_for_connect(&cfg));
                        if let Some(node) = node_opt {
                            if cfg.settings.connection_mode == ConnectionMode::VpnTun
                                && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting)
                            {
                                graceful_disable_tun(&http, CLASH_API_ADDR).await;
                            }
                            if start_connection(
                                &node,
                                &cfg,
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                                &logs,
                            )
                            .is_ok()
                            {
                                push_log(&logs, "core", LogLevel::Info, "Запуск/перезапуск ядра выполнен");
                            }
                        } else {
                            let msg = "Невозможно запустить ядро: сначала добавьте сервер или подписку".to_string();
                            conn_state = ConnectionState::Error(msg.clone());
                            push_log(&logs, "core", LogLevel::Error, msg);
                        }
                    }
                    UiAction::MarkAnnouncementRead(id) => {
                        cfg.settings.seen_announcement_id = Some(id);
                        let _ = save_config(&cfg);
                    }
                    UiAction::MarkVersionSeen(ver) => {
                        cfg.settings.last_seen_version = Some(ver.clone());
                        cfg.settings.seen_announcement_id = Some(format!("v{ver}"));
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetRgbAccentEnabled(v) => {
                        cfg.settings.rgb_accent_enabled = v;
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetTelegramDpiEnabled(v) => {
                        cfg.settings.telegram_dpi_enabled = v;
                        let _ = save_config(&cfg);
                        if cfg.settings.zapret_enabled {
                            match runner.start_zapret(
                                &cfg.settings.selected_zapret_preset,
                                cfg.settings.game_filter,
                                v,
                            ) {
                                Ok(()) => {
                                    active_zapret = Some(cfg.settings.selected_zapret_preset.clone());
                                }
                                Err(e) => push_log(&logs, "zapret", LogLevel::Error, e),
                            }
                        }
                    }
                    UiAction::RunPulseBaseline { force_refresh } => {
                        if let Some(handle) = pulse_job.take() {
                            handle.abort();
                        }
                        pulse_chain_active = false;
                        pulse_wait_tun_reconnect = None;
                        pulse_resume_tun_node = None;

                        let cached_ok = !force_refresh
                            && snapshot.read().pulse.baseline.as_ref().is_some_and(|b| {
                                Local::now().timestamp() - b.timestamp_epoch < 1800
                            });
                        if cached_ok {
                            let mut s = snapshot.write();
                            s.pulse.stage = PulseStage::Completed;
                            s.pulse.progress_pct = 100;
                            s.pulse.current_step = "Использован свежий эталонный замер (< 30 мин)".to_string();
                        } else {
                            if cfg.settings.connection_mode == ConnectionMode::VpnTun
                                && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting)
                            {
                                pulse_resume_tun_node = connected_server.clone();
                                graceful_disable_tun(&http, CLASH_API_ADDR).await;
                                stop_connection(
                                    &mut runner,
                                    &mut telemetry,
                                    &mut conn_state,
                                    &mut connected_since,
                                    &mut connected_server,
                                    &mut active_proxy_map,
                                );
                            }
                            {
                                let mut s = snapshot.write();
                                s.pulse.stage = PulseStage::RunningBaseline;
                                s.pulse.progress_pct = 8;
                                s.pulse.current_step = "Эталонный замер прямого канала...".to_string();
                            }
                            pulse_job = Some(spawn_pulse_probe(
                                PulseProbeMode::DirectBaseline,
                                "Прямой канал".to_string(),
                                true,
                                &ev_tx,
                            ));
                        }
                    }
                    UiAction::RunPulseActive => {
                        if let Some(handle) = pulse_job.take() {
                            handle.abort();
                        }
                        pulse_chain_active = false;
                        pulse_wait_tun_reconnect = None;
                        if let Some((probe_mode, label)) =
                            resolve_active_probe_target(&cfg, &conn_state, &connected_server, active_zapret.is_some())
                        {
                            {
                                let mut s = snapshot.write();
                                s.pulse.stage = PulseStage::RunningActive;
                                s.pulse.progress_pct = 55;
                                s.pulse.current_step = format!("Замер через {label}...");
                            }
                            pulse_job = Some(spawn_pulse_probe(probe_mode, label, false, &ev_tx));
                        } else {
                            let mut s = snapshot.write();
                            s.pulse.stage = PulseStage::Error(
                                "Подключите узел или включите Local DPI для контрольного замера".to_string(),
                            );
                            s.pulse.progress_pct = 0;
                        }
                    }
                    UiAction::RunPulseFull { force_refresh } => {
                        if let Some(handle) = pulse_job.take() {
                            handle.abort();
                        }
                        pulse_wait_tun_reconnect = None;
                        pulse_resume_tun_node = None;

                        let cached_baseline = if !force_refresh {
                            snapshot
                                .read()
                                .pulse
                                .baseline
                                .as_ref()
                                .filter(|b| Local::now().timestamp() - b.timestamp_epoch < 1800)
                                .cloned()
                        } else {
                            None
                        };

                        if cached_baseline.is_some() {
                            if let Some((probe_mode, label)) =
                                resolve_active_probe_target(&cfg, &conn_state, &connected_server, active_zapret.is_some())
                            {
                                pulse_chain_active = false;
                                {
                                    let mut s = snapshot.write();
                                    s.pulse.stage = PulseStage::RunningActive;
                                    s.pulse.progress_pct = 55;
                                    s.pulse.current_step = format!("Эталон в кеше — замер через {label}...");
                                }
                                pulse_job = Some(spawn_pulse_probe(probe_mode, label, false, &ev_tx));
                            } else {
                                pulse_chain_active = true;
                                {
                                    let mut s = snapshot.write();
                                    s.pulse.stage = PulseStage::RunningBaseline;
                                    s.pulse.progress_pct = 8;
                                    s.pulse.current_step = "Эталонный замер прямого канала...".to_string();
                                }
                                pulse_job = Some(spawn_pulse_probe(
                                    PulseProbeMode::DirectBaseline,
                                    "Прямой канал".to_string(),
                                    true,
                                    &ev_tx,
                                ));
                            }
                        } else {
                            pulse_chain_active = true;
                            if cfg.settings.connection_mode == ConnectionMode::VpnTun
                                && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting)
                            {
                                pulse_resume_tun_node = connected_server.clone();
                                graceful_disable_tun(&http, CLASH_API_ADDR).await;
                                stop_connection(
                                    &mut runner,
                                    &mut telemetry,
                                    &mut conn_state,
                                    &mut connected_since,
                                    &mut connected_server,
                                    &mut active_proxy_map,
                                );
                            }
                            {
                                let mut s = snapshot.write();
                                s.pulse.stage = PulseStage::RunningBaseline;
                                s.pulse.progress_pct = 8;
                                s.pulse.current_step = "Шаг 1/2: замер прямого канала без туннеля...".to_string();
                            }
                            pulse_job = Some(spawn_pulse_probe(
                                PulseProbeMode::DirectBaseline,
                                "Прямой канал".to_string(),
                                true,
                                &ev_tx,
                            ));
                        }
                    }
                    UiAction::CancelPulse => {
                        if let Some(handle) = pulse_job.take() {
                            handle.abort();
                        }
                        pulse_chain_active = false;
                        pulse_wait_tun_reconnect = None;
                        if let Some(node) = pulse_resume_tun_node.take() {
                            let _ = start_connection(
                                &node,
                                &cfg,
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                                &logs,
                            );
                        }
                        let mut s = snapshot.write();
                        s.pulse.stage = PulseStage::Idle;
                        s.pulse.progress_pct = 0;
                        s.pulse.current_step.clear();
                    }
                    UiAction::ResetPulse => {
                        if let Some(handle) = pulse_job.take() {
                            handle.abort();
                        }
                        pulse_chain_active = false;
                        pulse_wait_tun_reconnect = None;
                        pulse_resume_tun_node = None;
                        snapshot.write().pulse = PulseState::default();
                    }
                    UiAction::ImportTextOrUri(text) => {
                        let trimmed = text.trim();
                        let single_line = !trimmed.contains('\n') && !trimmed.contains('\r');
                        if single_line
                            && (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                        {
                            let clean_url = trimmed.to_string();
                            let id = stable_id("sub", &clean_url);
                            let sub = Subscription {
                                id: id.clone(),
                                name: "Подписка".to_string(),
                                url: clean_url,
                                ..Default::default()
                            };
                            cfg.subscriptions.retain(|s| s.id != id);
                            cfg.subscriptions.push(sub.clone());
                            let _ = save_config(&cfg);
                            snapshot.write().updating_subs = true;
                            let ua = effective_ua(&cfg, &sub);
                            let hc = http.clone();
                            let etx = ev_tx.clone();
                            tokio::spawn(async move {
                                let res = fetch_subscription_nodes(&hc, &sub, &ua).await;
                                let _ = etx.send(InternalEvent::SubFinished { sub_id: id, res });
                            });
                        } else {
                            let parsed = parse_subscription_payload(trimmed, "Импорт");
                            let count = parsed.len();
                            if count == 0 {
                                push_log(&logs, "subs", LogLevel::Warn, "Не удалось распознать ссылки узлов");
                            } else {
                                for n in parsed {
                                    if !cfg.nodes.iter().any(|ex| ex.id == n.id) {
                                        cfg.nodes.push(n);
                                    }
                                }
                                let sel_valid = cfg
                                    .settings
                                    .selected_server_id
                                    .as_deref()
                                    .is_some_and(|id| cfg.nodes.iter().any(|n| n.id == id));
                                if !sel_valid {
                                    cfg.settings.selected_server_id =
                                        cfg.nodes.first().map(|n| n.id.clone());
                                }
                                let _ = save_config(&cfg);
                                push_log(&logs, "subs", LogLevel::Info, format!("Импортировано серверов: {count}"));
                            }
                        }
                    }
                    UiAction::AddSubscription { name, url } => {
                        let clean_url = url.trim().to_string();
                        if !clean_url.is_empty() {
                            let sub_name = if name.trim().is_empty() {
                                "Подписка".to_string()
                            } else {
                                name.trim().to_string()
                            };
                            let is_http = clean_url.starts_with("http://")
                                || clean_url.starts_with("https://");
                            let direct_parsed = if !is_http {
                                parse_subscription_payload(&clean_url, &sub_name)
                            } else {
                                Vec::new()
                            };
                            if !direct_parsed.is_empty() {
                                let count = direct_parsed.len();
                                for n in direct_parsed {
                                    if !cfg.nodes.iter().any(|ex| ex.id == n.id) {
                                        cfg.nodes.push(n);
                                    }
                                }
                                let sel_valid = cfg
                                    .settings
                                    .selected_server_id
                                    .as_deref()
                                    .is_some_and(|id| cfg.nodes.iter().any(|n| n.id == id));
                                if !sel_valid {
                                    cfg.settings.selected_server_id =
                                        cfg.nodes.first().map(|n| n.id.clone());
                                }
                                let _ = save_config(&cfg);
                                push_log(&logs, "subs", LogLevel::Info, format!("Импортировано серверов: {count}"));
                            } else {
                                let id = stable_id("sub", &clean_url);
                                let sub = Subscription {
                                    id: id.clone(),
                                    name: sub_name,
                                    url: clean_url,
                                    ..Default::default()
                                };
                                cfg.subscriptions.retain(|s| s.id != id);
                                cfg.subscriptions.push(sub.clone());
                                let _ = save_config(&cfg);
                                snapshot.write().updating_subs = true;
                                let ua = effective_ua(&cfg, &sub);
                                let hc = http.clone();
                                let etx = ev_tx.clone();
                                tokio::spawn(async move {
                                    let res = fetch_subscription_nodes(&hc, &sub, &ua).await;
                                    let _ = etx.send(InternalEvent::SubFinished { sub_id: id, res });
                                });
                            }
                        }
                    }
                    UiAction::RefreshSubscription(id) => {
                        if let Some(sub) = cfg.subscriptions.iter().find(|s| s.id == id).cloned() {
                            snapshot.write().updating_subs = true;
                            let ua = effective_ua(&cfg, &sub);
                            let hc = http.clone();
                            let etx = ev_tx.clone();
                            tokio::spawn(async move {
                                let res = fetch_subscription_nodes(&hc, &sub, &ua).await;
                                let _ = etx.send(InternalEvent::SubFinished { sub_id: id, res });
                            });
                        }
                    }
                    UiAction::RefreshAllSubscriptions => {
                        if !cfg.subscriptions.is_empty() {
                            snapshot.write().updating_subs = true;
                            for sub in cfg.subscriptions.clone() {
                                let ua = effective_ua(&cfg, &sub);
                                let hc = http.clone();
                                let etx = ev_tx.clone();
                                let id = sub.id.clone();
                                tokio::spawn(async move {
                                    let res = fetch_subscription_nodes(&hc, &sub, &ua).await;
                                    let _ = etx.send(InternalEvent::SubFinished { sub_id: id, res });
                                });
                            }
                        }
                    }
                    UiAction::DeleteSubscription(id) => {
                        if let Some(pos) = cfg.subscriptions.iter().position(|s| s.id == id) {
                            let grp = cfg.subscriptions[pos].name.clone();
                            cfg.subscriptions.remove(pos);
                            cfg.nodes.retain(|n| {
                                if let Some(nid) = n.sub_id.as_deref() {
                                    nid != id.as_str()
                                } else {
                                    n.group != grp
                                }
                            });
                            if let Some(sel) = &cfg.settings.selected_server_id {
                                if !cfg.nodes.iter().any(|n| &n.id == sel) {
                                    cfg.settings.selected_server_id = cfg.nodes.first().map(|n| n.id.clone());
                                }
                            }
                            let _ = save_config(&cfg);
                        }
                    }
                    UiAction::TestAllDelays => {
                        if !cfg.nodes.is_empty() {
                            snapshot.write().testing_delays = true;
                            let core_up = conn_state == ConnectionState::Connected;
                            let targets: Vec<(String, String, u16, Option<String>)> = cfg
                                .nodes
                                .iter()
                                .map(|n| {
                                    (
                                        n.id.clone(),
                                        n.server.clone(),
                                        n.port,
                                        if core_up {
                                            active_proxy_map.get(&n.id).cloned()
                                        } else {
                                            None
                                        },
                                    )
                                })
                                .collect();
                            let hc = http.clone();
                            let etx = ev_tx.clone();
                            tokio::spawn(async move {
                                let mut handles = Vec::new();
                                for (id, host, port, proxy_name) in targets {
                                    let c = hc.clone();
                                    handles.push(tokio::spawn(async move {
                                        let api_delay = match proxy_name {
                                            Some(name) => {
                                                measure_citrus_proxy_delay(&c, CLASH_API_ADDR, &name).await
                                            }
                                            None => None,
                                        };
                                        let d = match api_delay {
                                            Some(ms) => Some(ms),
                                            None => measure_tcp_delay(&host, port).await,
                                        };
                                        (id, d)
                                    }));
                                }
                                let mut res = Vec::with_capacity(handles.len());
                                for h in handles {
                                    if let Ok(pair) = h.await {
                                        res.push(pair);
                                    }
                                }
                                let _ = etx.send(InternalEvent::AllDelaysFinished(res));
                            });
                        }
                    }
                    UiAction::SetConnectionMode(mode) => {
                        let changed = cfg.settings.connection_mode != mode;
                        let was_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                        cfg.settings.connection_mode = mode;
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            if was_tun {
                                graceful_disable_tun(&http, CLASH_API_ADDR).await;
                            }
                            if let Some(node) = connected_server.clone().or_else(|| select_node_for_connect(&cfg)) {
                                let _ = start_connection(
                                    &node,
                                    &cfg,
                                    &mut runner,
                                    &mut telemetry,
                                    &mut conn_state,
                                    &mut connected_since,
                                    &mut connected_server,
                                    &mut active_proxy_map,
                                    &logs,
                                );
                            }
                        }
                    }
                    UiAction::SetRoutingMode(routing) => {
                        let changed = cfg.settings.routing_mode != routing;
                        cfg.settings.routing_mode = routing;
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            if cfg.settings.connection_mode == ConnectionMode::VpnTun {
                                graceful_disable_tun(&http, CLASH_API_ADDR).await;
                            }
                            if let Some(node) = connected_server.clone().or_else(|| select_node_for_connect(&cfg)) {
                                let _ = start_connection(
                                    &node,
                                    &cfg,
                                    &mut runner,
                                    &mut telemetry,
                                    &mut conn_state,
                                    &mut connected_since,
                                    &mut connected_server,
                                    &mut active_proxy_map,
                                    &logs,
                                );
                            }
                        }
                    }
                    UiAction::SetDarkMode(dark) => {
                        cfg.settings.dark_mode = dark;
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetBackdropPreset(preset) => {
                        cfg.settings.backdrop_preset = preset;
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetBackdropIntensity(val) => {
                        cfg.settings.backdrop_intensity = val.min(100);
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetBackdropAnimated(v) => {
                        cfg.settings.backdrop_animated = v;
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetShowMascot(v) => {
                        cfg.settings.show_mascot = v;
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetSnowEnabled(v) => {
                        cfg.settings.snow_enabled = v;
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetAutoConnect(v) => {
                        cfg.settings.auto_connect_on_start = v;
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetStartMinimized(v) => {
                        cfg.settings.start_minimized = v;
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetAutoStart(v) => {
                        match set_autostart(v) {
                            Ok(()) => {
                                cfg.settings.auto_start_with_windows = v;
                                let _ = save_config(&cfg);
                                push_log(
                                    &logs,
                                    "sys",
                                    LogLevel::Info,
                                    if v {
                                        "Автозапуск Windows включён (быстрый старт PT0S)"
                                    } else {
                                        "Автозапуск Windows отключён"
                                    },
                                );
                            }
                            Err(e) => {
                                cfg.settings.auto_start_with_windows = is_autostart_enabled();
                                push_log(&logs, "sys", LogLevel::Error, e);
                            }
                        }
                    }
                    UiAction::SetGameFilter(v) => {
                        cfg.settings.game_filter = v;
                        let _ = save_config(&cfg);
                    }
                    UiAction::ToggleZapret(enable) => {
                        cfg.settings.zapret_enabled = enable;
                        let _ = save_config(&cfg);
                        if enable {
                            match runner.start_zapret(
                                &cfg.settings.selected_zapret_preset,
                                cfg.settings.game_filter,
                                cfg.settings.telegram_dpi_enabled,
                            ) {
                                Ok(()) => active_zapret = Some(cfg.settings.selected_zapret_preset.clone()),
                                Err(e) => {
                                    cfg.settings.zapret_enabled = false;
                                    let _ = save_config(&cfg);
                                    push_log(&logs, "zapret", LogLevel::Error, e);
                                }
                            }
                        } else {
                            runner.stop_zapret();
                            active_zapret = None;
                        }
                    }
                    UiAction::SelectZapretPreset(preset_id) => {
                        cfg.settings.selected_zapret_preset = preset_id.clone();
                        let _ = save_config(&cfg);
                        if cfg.settings.zapret_enabled {
                            match runner.start_zapret(
                                &preset_id,
                                cfg.settings.game_filter,
                                cfg.settings.telegram_dpi_enabled,
                            ) {
                                Ok(()) => active_zapret = Some(preset_id),
                                Err(e) => push_log(&logs, "zapret", LogLevel::Error, e),
                            }
                        }
                    }
                    UiAction::ClearLogs => {
                        logs.lock().clear();
                    }
                    UiAction::ResetSystemProxy => {
                        match disable_system_proxy() {
                            Ok(()) => push_log(&logs, "sys", LogLevel::Info, "Системный прокси Windows сброшен"),
                            Err(e) => push_log(&logs, "sys", LogLevel::Error, e),
                        }
                    }
                    UiAction::OpenDataDir => {
                        let dir = paths::app_data_dir();
                        let _ = fs::create_dir_all(&dir);
                        crate::win_sys::open_folder(&dir);
                    }
                    UiAction::CheckUpdates => {
                        next_update_at = tokio::time::Instant::now() + Duration::from_secs(4 * 3600);
                        spawn_update_check(&http, &ev_tx, &snapshot);
                    }
                    UiAction::InstallDownloadedUpdate => {
                        let cur_upd = snapshot.read().update_state.clone();
                        if let UpdateState::Downloaded {
                            tag,
                            installer_path,
                            ..
                        } = cur_upd
                        {
                            snapshot.write().update_state = UpdateState::Installing {
                                tag: tag.clone(),
                            };
                            wake();
                            if cfg.settings.connection_mode == ConnectionMode::VpnTun
                                && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting)
                            {
                                graceful_disable_tun(&http, CLASH_API_ADDR).await;
                            }
                            stop_connection(
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                            );
                            runner.stop_zapret();
                            match launch_update_installer(&installer_path) {
                                Ok(()) => {
                                    push_log(
                                        &logs,
                                        "upd",
                                        LogLevel::Info,
                                        format!("Запущена установка {tag}"),
                                    );
                                    shutdown_done.store(true, Ordering::SeqCst);
                                    std::process::exit(0);
                                }
                                Err(e) => {
                                    snapshot.write().update_state = UpdateState::Failed(e.clone());
                                    push_log(&logs, "upd", LogLevel::Error, e);
                                }
                            }
                        }
                    }
                    UiAction::RelaunchElevated => {
                        if let Err(e) = relaunch_elevated() {
                            push_log(&logs, "sys", LogLevel::Error, e);
                        } else {
                            if cfg.settings.connection_mode == ConnectionMode::VpnTun
                                && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting)
                            {
                                graceful_disable_tun(&http, CLASH_API_ADDR).await;
                            }
                            stop_connection(&mut runner, &mut telemetry, &mut conn_state, &mut connected_since, &mut connected_server, &mut active_proxy_map);
                            runner.stop_zapret();
                            shutdown_done.store(true, Ordering::SeqCst);
                            std::process::exit(0);
                        }
                    }
                    UiAction::SetUiSleeping(sleep) => {
                        ui_sleeping = sleep;
                        if !sleep && conn_state == ConnectionState::Connected {
                            let sample = telemetry.poll(&http, CLASH_API_ADDR).await;
                            sync_snapshot(
                                &snapshot,
                                &cfg,
                                &conn_state,
                                connected_since,
                                &connected_server,
                                &mut runner,
                                active_zapret.clone(),
                                &logs,
                                sample,
                            );
                            wake();
                            continue;
                        }
                    }
                    UiAction::Shutdown => {
                        if cfg.settings.connection_mode == ConnectionMode::VpnTun
                            && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting)
                        {
                            graceful_disable_tun(&http, CLASH_API_ADDR).await;
                        }
                        stop_connection(&mut runner, &mut telemetry, &mut conn_state, &mut connected_since, &mut connected_server, &mut active_proxy_map);
                        runner.stop_zapret();
                        shutdown_done.store(true, Ordering::SeqCst);
                        break;
                    }
                    UiAction::SetUaMask { .. } | UiAction::SetSubscriptionUa { .. } => {}
                }
                sync_snapshot(
                    &snapshot,
                    &cfg,
                    &conn_state,
                    connected_since,
                    &connected_server,
                    &mut runner,
                    active_zapret.clone(),
                    &logs,
                    None,
                );
                wake();
            }
        }
    }
}

fn select_node_for_connect(cfg: &StoredConfig) -> Option<ServerNode> {
    if let Some(id) = &cfg.settings.selected_server_id {
        if let Some(found) = cfg.nodes.iter().find(|n| &n.id == id) {
            return Some(found.clone());
        }
    }
    cfg.nodes.first().cloned()
}

fn pick_fastest_or_selected(cfg: &StoredConfig) -> Option<ServerNode> {
    cfg.nodes
        .iter()
        .filter(|n| n.delay_ms.is_some())
        .min_by_key(|n| n.delay_ms.unwrap_or(u32::MAX))
        .cloned()
        .or_else(|| select_node_for_connect(cfg))
}

#[allow(clippy::too_many_arguments)]
fn start_connection(
    node: &ServerNode,
    cfg: &StoredConfig,
    runner: &mut ProcessRunner,
    telemetry: &mut TelemetryState,
    conn_state: &mut ConnectionState,
    connected_since: &mut Option<i64>,
    connected_server: &mut Option<ServerNode>,
    active_proxy_map: &mut HashMap<String, String>,
    logs: &LogBuffer,
) -> Result<(), String> {
    if cfg.settings.connection_mode == ConnectionMode::VpnTun && !is_elevated() {
        let msg = "Для режима TUN Mode требуются права администратора".to_string();
        *conn_state = ConnectionState::Error(msg.clone());
        push_log(logs, "sys", LogLevel::Error, &msg);
        return Err(msg);
    }

    let rdir = paths::runtime_dir();
    if let Err(e) = fs::create_dir_all(&rdir) {
        let msg = format!("Ошибка создания runtime: {e}");
        *conn_state = ConnectionState::Error(msg.clone());
        push_log(logs, "core", LogLevel::Error, &msg);
        return Err(msg);
    }
    let runtime_cfg_path = paths::citrus_runtime_config();
    let (cfg_json, proxy_map) = build_citrus_config(
        node,
        &cfg.nodes,
        cfg.settings.connection_mode,
        cfg.settings.routing_mode,
    );
    let pretty = serde_json::to_string_pretty(&cfg_json).unwrap_or_default();
    if let Err(e) = fs::write(&runtime_cfg_path, pretty) {
        let msg = format!("Не удалось записать citrus.json: {e}");
        *conn_state = ConnectionState::Error(msg.clone());
        push_log(logs, "core", LogLevel::Error, &msg);
        return Err(msg);
    }

    if let Err(e) = runner.start_citrus(&runtime_cfg_path) {
        *conn_state = ConnectionState::Error(e.clone());
        push_log(logs, "core", LogLevel::Error, &e);
        return Err(e);
    }

    if cfg.settings.connection_mode == ConnectionMode::SystemProxy {
        if let Err(e) = enable_system_proxy() {
            push_log(logs, "sys", LogLevel::Error, e.clone());
        }
    } else {
        let _ = disable_system_proxy();
    }

    telemetry.reset();
    *active_proxy_map = proxy_map;
    *connected_server = Some(node.clone());
    *connected_since = None;
    *conn_state = ConnectionState::Connecting;
    push_log(logs, "core", LogLevel::Info, format!("Подключение к {}", node.name));
    Ok(())
}

fn stop_connection(
    runner: &mut ProcessRunner,
    telemetry: &mut TelemetryState,
    conn_state: &mut ConnectionState,
    connected_since: &mut Option<i64>,
    connected_server: &mut Option<ServerNode>,
    active_proxy_map: &mut HashMap<String, String>,
) {
    runner.stop_citrus();
    let _ = disable_system_proxy();
    telemetry.reset();
    active_proxy_map.clear();
    *conn_state = ConnectionState::Disconnected;
    *connected_since = None;
    *connected_server = None;
}

#[allow(clippy::too_many_arguments)]
fn sync_snapshot(
    snapshot: &Arc<RwLock<UiSnapshot>>,
    cfg: &StoredConfig,
    conn_state: &ConnectionState,
    connected_since: Option<i64>,
    connected_server: &Option<ServerNode>,
    runner: &mut ProcessRunner,
    active_zapret: Option<String>,
    logs: &LogBuffer,
    sample: Option<crate::telemetry::TelemetrySample>,
) {
    let mut s = snapshot.write();
    s.connection = conn_state.clone();
    s.connected_since = connected_since;
    s.connected_server = connected_server.clone();
    s.zapret_running = active_zapret.is_some() && runner.is_zapret_running();
    s.active_zapret_preset = active_zapret;
    s.settings = cfg.settings.clone();
    s.subscriptions = cfg.subscriptions.clone();
    s.nodes = cfg.nodes.clone();
    s.logs = logs.lock().iter().cloned().collect();

    if *conn_state != ConnectionState::Connected {
        s.download_bps = 0;
        s.upload_bps = 0;
        s.session_down = 0;
        s.session_up = 0;
        s.app_traffic.clear();
    } else if let Some(sm) = sample {
        s.download_bps = sm.download_bps;
        s.upload_bps = sm.upload_bps;
        s.session_down = sm.session_down;
        s.session_up = sm.session_up;
        s.app_traffic = sm.app_traffic;
    }
}

fn resolve_active_probe_target(
    cfg: &StoredConfig,
    conn_state: &ConnectionState,
    connected_server: &Option<ServerNode>,
    zapret_active: bool,
) -> Option<(PulseProbeMode, String)> {
    if *conn_state == ConnectionState::Connected {
        let node_name = connected_server
            .as_ref()
            .map(|n| crate::clean_node_display_name(&n.name, n.country_code.as_deref()))
            .unwrap_or_else(|| "Relay".to_string());
        match cfg.settings.connection_mode {
            ConnectionMode::VpnTun => Some((PulseProbeMode::SystemTunOrZapret, format!("TUN Mode ({node_name})"))),
            ConnectionMode::SystemProxy | ConnectionMode::Local => {
                Some((PulseProbeMode::LocalProxy, format!("Proxy ({node_name})")))
            }
        }
    } else if zapret_active {
        Some((
            PulseProbeMode::SystemTunOrZapret,
            format!("Local DPI ({})", cfg.settings.selected_zapret_preset),
        ))
    } else {
        None
    }
}

fn spawn_pulse_probe(
    mode: PulseProbeMode,
    mode_label: String,
    is_baseline: bool,
    ev_tx: &UnboundedSender<InternalEvent>,
) -> tokio::task::JoinHandle<()> {
    let etx = ev_tx.clone();
    tokio::spawn(async move {
        let tx_prog = etx.clone();
        let res = run_pulse_sample(mode, mode_label, move |raw_pct, step| {
            let scaled = if is_baseline {
                raw_pct / 2
            } else {
                50 + (raw_pct / 2)
            };
            let _ = tx_prog.send(InternalEvent::PulseProgress {
                pct: scaled.min(98),
                step: step.to_string(),
            });
        })
        .await;
        let ev = if is_baseline {
            InternalEvent::PulseBaselineDone(res)
        } else {
            InternalEvent::PulseActiveDone(res)
        };
        let _ = etx.send(ev);
    })
}
