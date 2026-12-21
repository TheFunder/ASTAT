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

use crate::config_builder::{
    build_citrus_config_with_settings, is_valid_proxy_chain, normalize_client_fingerprint,
    normalize_graphics_quality, normalize_perf_profile, normalize_tun_stack, validate_custom_rule,
    validate_doh_url,
};
use crate::pulse::{
    PulseProbeMode, PulseSample, PulseStage, PulseState, compute_pulse_verdict, run_leak_audit,
    run_pulse_sample,
};
use crate::runner::{LogBuffer, ProcessRunner, discover_zapret_presets, push_log};
use crate::subs::{
    SubscriptionFetchResult, atomic_write_bytes, fetch_subscription_nodes, load_or_migrate_config,
    now_label, parse_subscription_payload, save_config, stable_id,
};
use crate::telemetry::{
    TelemetryState, check_github_updates, close_citrus_connection, close_citrus_connections,
    download_update_installer, graceful_disable_tun, measure_citrus_proxy_delay, measure_tcp_delay,
    select_citrus_proxy,
};
use crate::win_sys::{
    ProcessJob, cleanup_stale_proxy_on_startup, disable_system_proxy, enable_system_proxy,
    install_shutdown_handler, is_autostart_enabled, is_elevated, launch_update_installer,
    reacquire_single_instance, register_power_callback, relaunch_elevated, release_single_instance,
    remove_runtime_citrus_config, set_autostart,
};
use crate::{
    CLASH_API_ADDR, ConnectionMode, ConnectionState, LeakAuditResult, LogLevel, ProxyChain,
    ServerNode, StoredConfig, Subscription, UiAction, UiSnapshot, UpdateState, paths,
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
            helper_available: false,
            settings: stored.settings.clone(),
            subscriptions: stored.subscriptions.clone(),
            nodes: stored.nodes.clone(),
            zapret_presets: presets,
            migration_notice: migration_notice.clone(),
            ..Default::default()
        };

        let snapshot = Arc::new(RwLock::new(initial_snap));
        let (std_tx, std_rx) = mpsc::channel::<UiAction>();
        let power_tx = std_tx.clone();
        register_power_callback(Arc::new(move |resumed| {
            let act = if resumed {
                UiAction::SystemPowerResume
            } else {
                UiAction::SystemPowerSuspend
            };
            let _ = power_tx.send(act);
        }));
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
        sha256: Option<String>,
    },
    UpdateFailed(String),
    LeakAuditDone {
        gen: u64,
        res: Result<LeakAuditResult, String>,
    },
    PulseProgress {
        gen: u64,
        pct: u8,
        step: String,
    },
    PulseBaselineDone {
        gen: u64,
        res: Result<PulseSample, String>,
    },
    PulseActiveDone {
        gen: u64,
        res: Result<PulseSample, String>,
    },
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
        "ASTAT запущен (Citrus + Zapret 2.0.0)",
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
    let mut failover_source_id: Option<String> = None;
    let mut subs_in_flight: usize = 0;
    let mut pulse_gen: u64 = 0;
    let mut leak_audit_gen: u64 = 0;
    let mut ui_sleeping = false;
    let mut consecutive_ping_failures: u32 = 0;
    let mut next_ping_at = tokio::time::Instant::now() + Duration::from_secs(12);
    let mut next_update_at = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut pulse_job: Option<tokio::task::JoinHandle<()>> = None;
    let mut recovery = RecoveryTracker::new(Local::now().timestamp());
    let mut smart_router = crate::smart_router::SmartRouter::new();
    {
        let snap_helper = Arc::clone(&snapshot);
        tokio::spawn(async move {
            let avail = crate::helper_client::is_helper_available_async().await;
            snap_helper.write().helper_available = avail;
        });
    }

    // Auto-start Zapret or Relay if enabled in settings
    if cfg.settings.zapret_enabled {
        if !is_elevated() {
            cfg.settings.zapret_enabled = false;
            let _ = save_config(&cfg);
            push_log(
                &logs,
                "zapret",
                LogLevel::Warn,
                "Автозапуск Zapret 2.0.0 пропущен: требуются права администратора",
            );
        } else {
            match runner.start_zapret(
                &cfg.settings.selected_zapret_preset,
                cfg.settings.game_filter,
                cfg.settings.telegram_dpi_enabled,
            ) {
                Ok(()) => {
                    active_zapret = Some(cfg.settings.selected_zapret_preset.clone());
                    recovery.desired_zapret = true;
                }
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
            let now_mono = tokio::time::Instant::now();
            recovery.on_user_connect(Some(node.id.clone()), now_mono);
            match start_connection(
                &node,
                &cfg,
                &mut runner,
                &mut telemetry,
                &mut conn_state,
                &mut connected_since,
                &mut connected_server,
                &mut active_proxy_map,
                &logs,
            ) {
                Ok(()) => recovery.on_connecting_started(now_mono),
                Err(err) => {
                    recovery.connecting_since = None;
                    if let Some(delay_s) = recovery.schedule_retry(now_mono, &err) {
                        push_log(
                            &logs,
                            "core",
                            LogLevel::Warn,
                            format!(
                                "Автоподключение: сбой ({err}), повтор через {delay_s} сек ({}/4)",
                                recovery.attempts
                            ),
                        );
                    }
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

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let now = tokio::time::Instant::now();
                let wall_now = Local::now().timestamp();
                if recovery.detect_wall_jump(wall_now) && !recovery.suspended {
                    recovery.on_resume(now);
                    if recovery.desired_connected || recovery.desired_zapret {
                        push_log(
                            &logs,
                            "core",
                            LogLevel::Info,
                            "Обнаружен выход системы из сна — проверка соединения через 2.5 сек",
                        );
                    }
                }

                // Scheduled startup + periodic 4-hour background update check
                if now >= next_update_at {
                    next_update_at = now + Duration::from_secs(4 * 3600);
                    spawn_update_check(&http, &ev_tx, &snapshot);
                }

                // Timeout stuck Connecting attempts after 18s and schedule bounded recovery
                if conn_state == ConnectionState::Connecting
                    && recovery
                        .connecting_since
                        .is_some_and(|started| now.saturating_duration_since(started) >= Duration::from_secs(18))
                {
                    let reason = "Тайм-аут запуска ядра (18 сек)".to_string();
                    graceful_disable_tun_if_needed(
                        &http,
                        cfg.settings.connection_mode == ConnectionMode::VpnTun,
                        &conn_state,
                    )
                    .await;
                    stop_connection(
                        &mut runner,
                        &mut telemetry,
                        &mut conn_state,
                        &mut connected_since,
                        &mut connected_server,
                        &mut active_proxy_map,
                    );
                    conn_state = ConnectionState::Error(reason.clone());
                    push_log(&logs, "core", LogLevel::Warn, &reason);
                    recovery.connecting_since = None;
                    if let Some(delay_s) = recovery.schedule_retry(now, &reason) {
                        push_log(
                            &logs,
                            "core",
                            LogLevel::Info,
                            format!("Автовосстановление через {delay_s} сек ({}/4)", recovery.attempts),
                        );
                    }
                }

                // Detect unexpected core exit.
                if matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) && !runner.is_citrus_running() {
                    let reason = logs
                        .lock()
                        .iter()
                        .rev()
                        .find(|e| e.source == "citrus" && matches!(e.level, LogLevel::Error | LogLevel::Warn))
                        .map(|e| format!("Ядро остановлено: {}", e.message))
                        .unwrap_or_else(|| "Процесс ядра завершился неожиданно".to_string());
                    conn_state = ConnectionState::Error(reason.clone());
                    push_log(&logs, "core", LogLevel::Error, &reason);
                    connected_since = None;
                    connected_server = None;
                    ping_in_flight = false;
                    failover_in_flight = false;
                    consecutive_ping_failures = 0;
                    recovery.connecting_since = None;
                    recovery.connected_since_mono = None;
                    let _ = disable_system_proxy();
                    telemetry.reset();
                    if let Some(delay_s) = recovery.schedule_retry(now, &reason) {
                        push_log(
                            &logs,
                            "core",
                            LogLevel::Warn,
                            format!("Автовосстановление после сбоя ядра через {delay_s} сек ({}/4)", recovery.attempts),
                        );
                    }
                } else if conn_state == ConnectionState::Connecting && runner.is_citrus_running() {
                    // Transition to Connected once Clash API answers, then immediately measure active node latency.
                    if let Some(sample) = telemetry.poll(&http, CLASH_API_ADDR).await {
                        conn_state = ConnectionState::Connected;
                        connected_since = Some(Local::now().timestamp());
                        consecutive_ping_failures = 0;
                        recovery.on_connected(now);
                        if let Some(ref node) = connected_server {
                            ping_in_flight = true;
                            next_ping_at = now + Duration::from_secs(12);
                            let pname = active_proxy_map.get(&node.id).cloned();
                            spawn_active_ping(&http, &ev_tx, node, pname);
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

                if conn_state == ConnectionState::Connected {
                    recovery.check_stable_reset(now);
                }

                // Post-wake / crash auto-recovery tick
                if !recovery.suspended && recovery.next_retry_at.is_some_and(|t| now >= t) {
                    recovery.next_retry_at = None;
                    if recovery.desired_zapret && !runner.is_zapret_running() && is_elevated() {
                        match runner.start_zapret(
                            &cfg.settings.selected_zapret_preset,
                            cfg.settings.game_filter,
                            cfg.settings.telegram_dpi_enabled,
                        ) {
                            Ok(()) => {
                                active_zapret = Some(cfg.settings.selected_zapret_preset.clone());
                                push_log(&logs, "zapret", LogLevel::Info, "Zapret автоматически восстановлен после сна");
                            }
                            Err(e) => push_log(&logs, "zapret", LogLevel::Warn, e),
                        }
                    }
                    recovery.zapret_wake_check = false;

                    if recovery.desired_connected {
                        let healthy_running = conn_state == ConnectionState::Connected
                            && runner.is_citrus_running()
                            && telemetry.poll(&http, CLASH_API_ADDR).await.is_some();

                        if healthy_running {
                            recovery.attempts = 0;
                            next_ping_at = now;
                        } else {
                            let target_node = recovery
                                .desired_server_id
                                .as_deref()
                                .and_then(|id| cfg.nodes.iter().find(|n| n.id == id).cloned())
                                .or_else(|| select_node_for_connect(&cfg));

                            if let Some(node) = target_node {
                                let attempt_num = recovery.attempts + 1;
                                push_log(
                                    &logs,
                                    "core",
                                    LogLevel::Info,
                                    format!("Автовосстановление соединения (попытка {attempt_num}/4)..."),
                                );
                                graceful_disable_tun_if_needed(
                                    &http,
                                    cfg.settings.connection_mode == ConnectionMode::VpnTun,
                                    &conn_state,
                                )
                                .await;
                                stop_connection(
                                    &mut runner,
                                    &mut telemetry,
                                    &mut conn_state,
                                    &mut connected_since,
                                    &mut connected_server,
                                    &mut active_proxy_map,
                                );
                                match start_connection(
                                    &node,
                                    &cfg,
                                    &mut runner,
                                    &mut telemetry,
                                    &mut conn_state,
                                    &mut connected_since,
                                    &mut connected_server,
                                    &mut active_proxy_map,
                                    &logs,
                                ) {
                                    Ok(()) => recovery.on_connecting_started(now),
                                    Err(err) => {
                                        recovery.connecting_since = None;
                                        if let Some(delay_s) = recovery.schedule_retry(now, &err) {
                                            push_log(
                                                &logs,
                                                "core",
                                                LogLevel::Warn,
                                                format!(
                                                    "Не удалось восстановить соединение ({err}), повтор через {delay_s} сек"
                                                ),
                                            );
                                        }
                                    }
                                }
                            } else {
                                recovery.desired_connected = false;
                            }
                        }
                    }
                } else if !recovery.suspended && recovery.zapret_wake_check && !recovery.desired_connected {
                    recovery.zapret_wake_check = false;
                    if recovery.desired_zapret && !runner.is_zapret_running() && is_elevated() {
                        if let Ok(()) = runner.start_zapret(
                            &cfg.settings.selected_zapret_preset,
                            cfg.settings.game_filter,
                            cfg.settings.telegram_dpi_enabled,
                        ) {
                            active_zapret = Some(cfg.settings.selected_zapret_preset.clone());
                            push_log(&logs, "zapret", LogLevel::Info, "Zapret автоматически восстановлен после сна");
                        }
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
                    let exit_note = runner
                        .take_zapret_exit_reason()
                        .map(|r| format!(" ({r})"))
                        .unwrap_or_default();
                    active_zapret = None;
                    cfg.settings.zapret_enabled = false;
                    let _ = save_config(&cfg);
                    push_log(
                        &logs,
                        "zapret",
                        LogLevel::Warn,
                        format!("Процесс Zapret завершился неожиданно{exit_note}"),
                    );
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
                        subs_in_flight = subs_in_flight.saturating_sub(1);
                        snapshot.write().updating_subs = subs_in_flight > 0;
                    }
                    InternalEvent::AllDelaysFinished(results) => {
                        let now_sr = std::time::Instant::now();
                        for (id, delay) in results {
                            if let Some(node) = cfg.nodes.iter_mut().find(|n| n.id == id) {
                                node.delay_ms = delay;
                                smart_router.record_sample(&node.id, node.protocol, delay, now_sr);
                            }
                            if let Some(ref mut active) = connected_server {
                                if active.id == id {
                                    active.delay_ms = delay;
                                }
                            }
                        }
                        snapshot.write().smart_status = smart_router.status_label(now_sr);
                        let _ = save_config(&cfg);
                        snapshot.write().testing_delays = false;
                        push_log(&logs, "ping", LogLevel::Info, "Замер задержки серверов завершён");
                    }
                    InternalEvent::ActivePingFinished { node_id, delay } => {
                        ping_in_flight = false;
                        let now_sr = std::time::Instant::now();
                        if let Some(n) = cfg.nodes.iter_mut().find(|n| n.id == node_id) {
                            n.delay_ms = delay;
                            smart_router.record_sample(&n.id, n.protocol, delay, now_sr);
                        }
                        snapshot.write().smart_status = smart_router.status_label(now_sr);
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
                                        "Сервер не ответил, повторная проверка через 3 сек...",
                                    );
                                    next_ping_at =
                                        tokio::time::Instant::now() + Duration::from_secs(3);
                                } else if !failover_in_flight {
                                    failover_in_flight = true;
                                    failover_source_id = Some(node_id.clone());
                                    push_log(
                                        &logs,
                                        "core",
                                        LogLevel::Warn,
                                        "Связь с текущим сервером потеряна — поиск живого сервера...",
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
                        let expected_source = failover_source_id.take();
                        let still_same_node = connected_server
                            .as_ref()
                            .is_some_and(|s| expected_source.as_deref() == Some(s.id.as_str()));
                        if conn_state == ConnectionState::Connected && still_same_node {
                            let switched = if let Some((new_id, ms)) = best_opt {
                                if let (Some(mut new_node), Some(pname)) = (
                                    cfg.nodes.iter().find(|n| n.id == new_id).cloned(),
                                    active_proxy_map.get(&new_id).cloned(),
                                ) {
                                    if select_citrus_proxy(&http, CLASH_API_ADDR, "PROXY", &pname)
                                        .await
                                        .is_ok()
                                    {
                                        close_citrus_connections(&http, CLASH_API_ADDR).await;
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
                                                "Автопереключение на живой сервер «{}» ({ms} ms)",
                                                new_node.name
                                            ),
                                        );
                                        connected_server = Some(new_node.clone());
                                        consecutive_ping_failures = 0;
                                        next_ping_at =
                                            tokio::time::Instant::now() + Duration::from_secs(12);
                                        if cfg.settings.kill_switch_enabled {
                                            sync_kill_switch(&cfg, Some(&new_node), true, &logs, &snapshot).await;
                                        }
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
                                graceful_disable_tun_if_needed(
                                    &http,
                                    cfg.settings.connection_mode == ConnectionMode::VpnTun,
                                    &conn_state,
                                )
                                .await;
                                stop_connection(
                                    &mut runner,
                                    &mut telemetry,
                                    &mut conn_state,
                                    &mut connected_since,
                                    &mut connected_server,
                                    &mut active_proxy_map,
                                );
                                consecutive_ping_failures = 0;
                                recovery.connecting_since = None;
                                recovery.connected_since_mono = None;
                                conn_state = ConnectionState::Error(
                                    "Обрыв связи: сервер не отвечает, переподключитесь".to_string(),
                                );
                                push_log(
                                    &logs,
                                    "core",
                                    LogLevel::Error,
                                    "Соединение разорвано: активный и резервные серверы не отвечают",
                                );
                                let now_mono = tokio::time::Instant::now();
                                if let Some(delay_s) = recovery.schedule_retry(now_mono, "no_responsive_servers") {
                                    push_log(
                                        &logs,
                                        "core",
                                        LogLevel::Warn,
                                        format!(
                                            "Повторная попытка восстановления через {delay_s} сек ({}/4)",
                                            recovery.attempts
                                        ),
                                    );
                                }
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
                                    let expected_sha = info.asset_sha256.clone();
                                    if expected_sha.is_none() {
                                        let msg = "В релизе отсутствует обязательная контрольная сумма SHA-256 установщика.".to_string();
                                        push_log(&logs, "upd", LogLevel::Warn, &msg);
                                        snapshot.write().update_state = UpdateState::Failed(msg);
                                        continue;
                                    }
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
                                            expected_sha.as_deref(),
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
                                                    sha256: expected_sha,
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
                    InternalEvent::UpdateDownloaded { tag, path, notes, sha256 } => {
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
                            sha256,
                        };
                    }
                    InternalEvent::LeakAuditDone { gen, res } => {
                        if gen == leak_audit_gen {
                            let mut s = snapshot.write();
                            s.leak_audit_running = false;
                            match res {
                                Ok(report) => {
                                    push_log(&logs, "pulse", LogLevel::Info, format!("Аудит утечек: {}", report.summary));
                                    s.leak_audit = Some(report);
                                }
                                Err(err) => {
                                    push_log(&logs, "pulse", LogLevel::Warn, format!("Аудит утечек не удался: {err}"));
                                }
                            }
                        }
                    }
                    InternalEvent::UpdateFailed(msg) => {
                        push_log(&logs, "upd", LogLevel::Warn, msg.clone());
                        snapshot.write().update_state = UpdateState::Failed(msg);
                    }
                    InternalEvent::PulseProgress { gen, pct, step } => {
                        if gen == pulse_gen {
                            let mut s = snapshot.write();
                            if matches!(s.pulse.stage, PulseStage::RunningBaseline | PulseStage::RunningActive) {
                                s.pulse.progress_pct = pct;
                                s.pulse.current_step = step;
                            }
                        }
                    }
                    InternalEvent::PulseBaselineDone { gen, res } => {
                        if gen != pulse_gen {
                            continue;
                        }
                        pulse_job = None;
                        match res {
                            Ok(sample) => {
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
                                let mut s = snapshot.write();
                                s.pulse.baseline = Some(sample.clone());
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
                            Err(err) => {
                                let mut s = snapshot.write();
                                s.pulse.stage = PulseStage::Error(err.clone());
                                s.pulse.progress_pct = 0;
                                s.pulse.current_step = err;
                            }
                        }
                    }
                    InternalEvent::PulseActiveDone { gen, res } => {
                        if gen != pulse_gen {
                            continue;
                        }
                        pulse_job = None;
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
                            let now_mono = tokio::time::Instant::now();
                            recovery.on_user_connect(Some(node.id.clone()), now_mono);
                            graceful_disable_tun_if_needed(
                                &http,
                                cfg.settings.connection_mode == ConnectionMode::VpnTun,
                                &conn_state,
                            )
                            .await;
                            match start_connection(
                                &node,
                                &cfg,
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                                &logs,
                            ) {
                                Ok(()) => {
                                    recovery.on_connecting_started(now_mono);
                                    if cfg.settings.kill_switch_enabled {
                                        sync_kill_switch(&cfg, Some(&node), true, &logs, &snapshot).await;
                                    }
                                }
                                Err(err) => {
                                    recovery.connecting_since = None;
                                    let _ = recovery.schedule_retry(now_mono, &err);
                                }
                            }
                        } else {
                            recovery.on_user_disconnect();
                            conn_state = ConnectionState::Error("Сначала добавьте сервер или подписку".to_string());
                        }
                    }
                    UiAction::QuickConnect => {
                        if matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            recovery.on_user_disconnect();
                            if cfg.settings.kill_switch_enabled {
                                sync_kill_switch(&cfg, None, false, &logs, &snapshot).await;
                            }
                            graceful_disable_tun_if_needed(
                                &http,
                                cfg.settings.connection_mode == ConnectionMode::VpnTun,
                                &conn_state,
                            )
                            .await;
                            stop_connection(&mut runner, &mut telemetry, &mut conn_state, &mut connected_since, &mut connected_server, &mut active_proxy_map);
                        } else if let Some(node) = pick_fastest_or_selected(&cfg) {
                            let now_mono = tokio::time::Instant::now();
                            recovery.on_user_connect(Some(node.id.clone()), now_mono);
                            cfg.settings.selected_server_id = Some(node.id.clone());
                            let _ = save_config(&cfg);
                            match start_connection(
                                &node,
                                &cfg,
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                                &logs,
                            ) {
                                Ok(()) => {
                                    recovery.on_connecting_started(now_mono);
                                    if cfg.settings.kill_switch_enabled {
                                        sync_kill_switch(&cfg, Some(&node), true, &logs, &snapshot).await;
                                    }
                                }
                                Err(err) => {
                                    recovery.connecting_since = None;
                                    let _ = recovery.schedule_retry(now_mono, &err);
                                }
                            }
                        } else {
                            recovery.on_user_disconnect();
                            conn_state = ConnectionState::Error("Нет доступных серверов".to_string());
                        }
                    }
                    UiAction::Disconnect => {
                        recovery.on_user_disconnect();
                        if cfg.settings.kill_switch_enabled {
                            sync_kill_switch(&cfg, None, false, &logs, &snapshot).await;
                        }
                        graceful_disable_tun_if_needed(
                            &http,
                            cfg.settings.connection_mode == ConnectionMode::VpnTun,
                            &conn_state,
                        )
                        .await;
                        stop_connection(&mut runner, &mut telemetry, &mut conn_state, &mut connected_since, &mut connected_server, &mut active_proxy_map);
                    }
                    UiAction::SelectServer(id) => {
                        cfg.settings.selected_server_id = Some(id.clone());
                        if recovery.desired_connected {
                            recovery.desired_server_id = Some(id.clone());
                        }
                        let _ = save_config(&cfg);
                        if conn_state == ConnectionState::Connected {
                            if let (Some(node), Some(proxy_name)) = (
                                cfg.nodes.iter().find(|n| n.id == id).cloned(),
                                active_proxy_map.get(&id).cloned(),
                            ) {
                                match select_citrus_proxy(&http, CLASH_API_ADDR, "PROXY", &proxy_name).await {
                                    Ok(()) => {
                                        close_citrus_connections(&http, CLASH_API_ADDR).await;
                                        connected_server = Some(node.clone());
                                        consecutive_ping_failures = 0;
                                        ping_in_flight = true;
                                        next_ping_at = tokio::time::Instant::now() + Duration::from_secs(12);
                                        spawn_active_ping(&http, &ev_tx, &node, Some(proxy_name));
                                        if cfg.settings.kill_switch_enabled {
                                            sync_kill_switch(&cfg, Some(&node), true, &logs, &snapshot).await;
                                        }
                                        push_log(
                                            &logs,
                                            "core",
                                            LogLevel::Info,
                                            format!("Сервер переключён без перезапуска: {}", node.name),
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
                        let was_connected = connected_server.as_ref().is_some_and(|s| s.id == id);
                        if was_connected {
                            recovery.on_user_disconnect();
                            graceful_disable_tun_if_needed(
                                &http,
                                cfg.settings.connection_mode == ConnectionMode::VpnTun,
                                &conn_state,
                            )
                            .await;
                            stop_connection(
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                            );
                        }
                        cfg.nodes.retain(|n| n.id != id);
                        cfg.settings.favorite_server_ids.retain(|x| x != &id);
                        cfg.settings
                            .proxy_chains
                            .retain(|c| c.entry_node_id != id && c.exit_node_id != id);
                        if cfg.settings.selected_server_id.as_deref() == Some(&id) {
                            cfg.settings.selected_server_id = cfg.nodes.first().map(|n| n.id.clone());
                        }
                        if recovery.desired_server_id.as_deref() == Some(&id) {
                            recovery.desired_server_id = cfg.settings.selected_server_id.clone();
                        }
                        let _ = save_config(&cfg);
                    }
                    UiAction::RestartCore => {
                        let node_opt = connected_server.clone().or_else(|| select_node_for_connect(&cfg));
                        if let Some(node) = node_opt {
                            let now_mono = tokio::time::Instant::now();
                            recovery.on_user_connect(Some(node.id.clone()), now_mono);
                            graceful_disable_tun_if_needed(
                                &http,
                                cfg.settings.connection_mode == ConnectionMode::VpnTun,
                                &conn_state,
                            )
                            .await;
                            match start_connection(
                                &node,
                                &cfg,
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                                &logs,
                            ) {
                                Ok(()) => {
                                    recovery.on_connecting_started(now_mono);
                                    push_log(&logs, "core", LogLevel::Info, "Запуск/перезапуск ядра выполнен");
                                }
                                Err(err) => {
                                    recovery.connecting_since = None;
                                    let _ = recovery.schedule_retry(now_mono, &err);
                                }
                            }
                        } else {
                            recovery.on_user_disconnect();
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
                        pulse_gen = pulse_gen.wrapping_add(1);

                        if matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting)
                            || active_zapret.is_some()
                        {
                            let mut s = snapshot.write();
                            s.pulse.stage = PulseStage::Error(
                                "Отключите маршрут на главной, чтобы замерить чистый канал провайдера".to_string(),
                            );
                            s.pulse.progress_pct = 0;
                            s.pulse.current_step.clear();
                        } else {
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
                                {
                                    let mut s = snapshot.write();
                                    s.pulse.stage = PulseStage::RunningBaseline;
                                    s.pulse.progress_pct = 8;
                                    s.pulse.current_step = "Эталонный замер прямого канала...".to_string();
                                }
                                pulse_job = Some(spawn_pulse_probe(
                                    pulse_gen,
                                    PulseProbeMode::DirectBaseline,
                                    "Прямой канал".to_string(),
                                    true,
                                    &ev_tx,
                                ));
                            }
                        }
                    }
                    UiAction::RunPulseActive => {
                        if let Some(handle) = pulse_job.take() {
                            handle.abort();
                        }
                        pulse_gen = pulse_gen.wrapping_add(1);
                        if let Some((probe_mode, label)) =
                            resolve_active_probe_target(&cfg, &conn_state, &connected_server, active_zapret.is_some())
                        {
                            {
                                let mut s = snapshot.write();
                                s.pulse.stage = PulseStage::RunningActive;
                                s.pulse.progress_pct = 8;
                                s.pulse.current_step = format!("Замер через {label}...");
                            }
                            pulse_job = Some(spawn_pulse_probe(pulse_gen, probe_mode, label, false, &ev_tx));
                        } else {
                            let mut s = snapshot.write();
                            s.pulse.stage = PulseStage::Error(
                                "Подключите сервер или включите Local DPI для контрольного замера".to_string(),
                            );
                            s.pulse.progress_pct = 0;
                            s.pulse.current_step.clear();
                        }
                    }
                    UiAction::CancelPulse => {
                        if let Some(handle) = pulse_job.take() {
                            handle.abort();
                        }
                        pulse_gen = pulse_gen.wrapping_add(1);
                        let mut s = snapshot.write();
                        s.pulse.stage = PulseStage::Idle;
                        s.pulse.progress_pct = 0;
                        s.pulse.current_step.clear();
                    }
                    UiAction::ResetPulse => {
                        if let Some(handle) = pulse_job.take() {
                            handle.abort();
                        }
                        pulse_gen = pulse_gen.wrapping_add(1);
                        snapshot.write().pulse = PulseState::default();
                    }
                    UiAction::ImportTextOrUri(text) => {
                        let trimmed = text.trim();
                        let single_line = !trimmed.contains('\n') && !trimmed.contains('\r');
                        let lower_single = trimmed.to_ascii_lowercase();
                        if single_line
                            && (lower_single.starts_with("http://") || lower_single.starts_with("https://"))
                        {
                            let clean_url = trimmed.to_string();
                            let id = stable_id("sub", &clean_url);
                            let sub = upsert_subscription(&mut cfg, id.clone(), None, clean_url);
                            let _ = save_config(&cfg);
                            subs_in_flight += 1;
                            snapshot.write().updating_subs = true;
                            let ua = effective_ua(&cfg, &sub);
                            let send_id = cfg.settings.send_device_identity;
                            let hc = http.clone();
                            let etx = ev_tx.clone();
                            tokio::spawn(async move {
                                let res = fetch_subscription_nodes(&hc, &sub, &ua, send_id).await;
                                let _ = etx.send(InternalEvent::SubFinished { sub_id: id, res });
                            });
                        } else {
                            let parsed = parse_subscription_payload(trimmed, "Импорт");
                            let count = parsed.len();
                            if count == 0 {
                                push_log(&logs, "subs", LogLevel::Warn, "Не удалось распознать ссылки серверов");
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
                            let opt_name = (!name.trim().is_empty()).then(|| name.trim().to_string());
                            let sub_name = opt_name.clone().unwrap_or_else(|| "Подписка".to_string());
                            let lower_url = clean_url.to_ascii_lowercase();
                            let is_http = lower_url.starts_with("http://")
                                || lower_url.starts_with("https://");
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
                            } else if !is_http {
                                push_log(
                                    &logs,
                                    "subs",
                                    LogLevel::Error,
                                    "Ссылка подписки должна начинаться с http:// или https://",
                                );
                            } else {
                                let id = stable_id("sub", &clean_url);
                                let sub = upsert_subscription(&mut cfg, id.clone(), opt_name, clean_url);
                                let _ = save_config(&cfg);
                                subs_in_flight += 1;
                                snapshot.write().updating_subs = true;
                                let ua = effective_ua(&cfg, &sub);
                                let send_id = cfg.settings.send_device_identity;
                                let hc = http.clone();
                                let etx = ev_tx.clone();
                                tokio::spawn(async move {
                                    let res = fetch_subscription_nodes(&hc, &sub, &ua, send_id).await;
                                    let _ = etx.send(InternalEvent::SubFinished { sub_id: id, res });
                                });
                            }
                        }
                    }
                    UiAction::RefreshSubscription(id) => {
                        if let Some(sub) = cfg.subscriptions.iter().find(|s| s.id == id).cloned() {
                            subs_in_flight += 1;
                            snapshot.write().updating_subs = true;
                            let ua = effective_ua(&cfg, &sub);
                            let send_id = cfg.settings.send_device_identity;
                            let hc = http.clone();
                            let etx = ev_tx.clone();
                            tokio::spawn(async move {
                                let res = fetch_subscription_nodes(&hc, &sub, &ua, send_id).await;
                                let _ = etx.send(InternalEvent::SubFinished { sub_id: id, res });
                            });
                        }
                    }
                    UiAction::RefreshAllSubscriptions => {
                        if !cfg.subscriptions.is_empty() {
                            let send_id = cfg.settings.send_device_identity;
                            for sub in cfg.subscriptions.clone() {
                                subs_in_flight += 1;
                                let ua = effective_ua(&cfg, &sub);
                                let hc = http.clone();
                                let etx = ev_tx.clone();
                                let id = sub.id.clone();
                                tokio::spawn(async move {
                                    let res = fetch_subscription_nodes(&hc, &sub, &ua, send_id).await;
                                    let _ = etx.send(InternalEvent::SubFinished { sub_id: id, res });
                                });
                            }
                            snapshot.write().updating_subs = subs_in_flight > 0;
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
                            cfg.settings
                                .favorite_server_ids
                                .retain(|fid| cfg.nodes.iter().any(|n| &n.id == fid));
                            cfg.settings.proxy_chains.retain(|c| {
                                cfg.nodes.iter().any(|n| n.id == c.entry_node_id)
                                    && cfg.nodes.iter().any(|n| n.id == c.exit_node_id)
                            });
                            if let Some(active) = connected_server.as_ref() {
                                if !cfg.nodes.iter().any(|n| n.id == active.id) {
                                    recovery.on_user_disconnect();
                                    graceful_disable_tun_if_needed(
                                        &http,
                                        cfg.settings.connection_mode == ConnectionMode::VpnTun,
                                        &conn_state,
                                    )
                                    .await;
                                    stop_connection(
                                        &mut runner,
                                        &mut telemetry,
                                        &mut conn_state,
                                        &mut connected_since,
                                        &mut connected_server,
                                        &mut active_proxy_map,
                                    );
                                }
                            }
                            if let Some(sel) = &cfg.settings.selected_server_id {
                                if !cfg.nodes.iter().any(|n| &n.id == sel) {
                                    cfg.settings.selected_server_id = cfg.nodes.first().map(|n| n.id.clone());
                                }
                            }
                            if let Some(desired) = &recovery.desired_server_id {
                                if !cfg.nodes.iter().any(|n| &n.id == desired) {
                                    recovery.desired_server_id = cfg.settings.selected_server_id.clone();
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
                                let sem = Arc::new(tokio::sync::Semaphore::new(16));
                                let mut handles = Vec::with_capacity(targets.len());
                                for (id, host, port, proxy_name) in targets {
                                    let c = hc.clone();
                                    let sem_c = Arc::clone(&sem);
                                    handles.push(tokio::spawn(async move {
                                        let _permit = sem_c.acquire_owned().await;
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
                            restart_active_connection(
                                was_tun,
                                &http,
                                &cfg,
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                                &mut recovery,
                                &logs,
                            )
                            .await;
                        }
                    }
                    UiAction::SetRoutingMode(routing) => {
                        let changed = cfg.settings.routing_mode != routing;
                        cfg.settings.routing_mode = routing;
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun,
                                &http,
                                &cfg,
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                                &mut recovery,
                                &logs,
                            )
                            .await;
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
                    UiAction::SetBackdropHueShift(val) => {
                        cfg.settings.backdrop_hue_shift = val.clamp(-180, 180);
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetBackdropSaturation(val) => {
                        cfg.settings.backdrop_saturation = val.clamp(60, 145);
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetBackdropSpeed(val) => {
                        cfg.settings.backdrop_speed = val.min(250);
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetBackdropAnimated(v) => {
                        cfg.settings.backdrop_animated = v;
                        let _ = save_config(&cfg);
                    }
                    UiAction::ResetBackdropTuning => {
                        cfg.settings.backdrop_intensity = 90;
                        cfg.settings.backdrop_hue_shift = 0;
                        cfg.settings.backdrop_saturation = 105;
                        cfg.settings.backdrop_speed = 100;
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetDnsPreset(preset) => {
                        let clean = match preset.trim().to_ascii_lowercase().as_str() {
                            "cloudflare" => "cloudflare",
                            "quad9" => "quad9",
                            "adguard" => "adguard",
                            "custom" => "custom",
                            _ => "yandex_doh",
                        };
                        let changed = cfg.settings.dns_preset != clean;
                        cfg.settings.dns_preset = clean.to_string();
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        }
                    }
                    UiAction::SetCustomDnsUrl(url) => {
                        let trimmed = url.trim();
                        let next_opt = if trimmed.is_empty() {
                            Some(String::new())
                        } else {
                            validate_doh_url(trimmed)
                        };
                        match next_opt {
                            Some(clean) => {
                                let changed = cfg.settings.custom_dns_url != clean;
                                cfg.settings.custom_dns_url = clean;
                                let _ = save_config(&cfg);
                                if changed
                                    && cfg.settings.dns_preset == "custom"
                                    && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting)
                                {
                                    let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                                    restart_active_connection(
                                        is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                        &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                                    ).await;
                                }
                            }
                            None => {
                                push_log(&logs, "dns", LogLevel::Warn, "Укажите корректный DoH URL (только https:// и внешний домен/IP)");
                            }
                        }
                    }
                    UiAction::SetFakeIpEnabled(v) => {
                        let changed = cfg.settings.fake_ip_enabled != v;
                        cfg.settings.fake_ip_enabled = v;
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        }
                    }
                    UiAction::SetTunStack(stack) => {
                        let clean = normalize_tun_stack(&stack);
                        let changed = cfg.settings.tun_stack != clean;
                        cfg.settings.tun_stack = clean.to_string();
                        let _ = save_config(&cfg);
                        if changed
                            && cfg.settings.connection_mode == ConnectionMode::VpnTun
                            && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting)
                        {
                            restart_active_connection(
                                true, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        }
                    }
                    UiAction::SetRejectInsecureTls(v) => {
                        let changed = cfg.settings.reject_insecure_tls != v;
                        cfg.settings.reject_insecure_tls = v;
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        }
                    }
                    UiAction::SetSendDeviceIdentity(v) => {
                        cfg.settings.send_device_identity = v;
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetClientFingerprint(fp) => {
                        let clean = normalize_client_fingerprint(&fp).unwrap_or("");
                        let changed = cfg.settings.client_fingerprint != clean;
                        cfg.settings.client_fingerprint = clean.to_string();
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        }
                    }
                    UiAction::SetAutoFastestEnabled(v) => {
                        let changed = cfg.settings.auto_fastest_enabled != v;
                        cfg.settings.auto_fastest_enabled = v;
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        }
                    }
                    UiAction::SetCustomRules(rules) => {
                        let mut clean = Vec::new();
                        let mut skipped = 0usize;
                        for raw in rules.into_iter().take(200) {
                            if let Some(valid) = validate_custom_rule(&raw) {
                                clean.push(valid);
                            } else if !raw.trim().is_empty() {
                                skipped += 1;
                            }
                        }
                        if skipped > 0 {
                            push_log(
                                &logs,
                                "rules",
                                LogLevel::Warn,
                                format!("Пропущено некорректных пользовательских правил: {skipped}"),
                            );
                        }
                        let changed = cfg.settings.custom_rules != clean;
                        cfg.settings.custom_rules = clean;
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        }
                    }
                    UiAction::SetAdblockEnabled(v) => {
                        let changed = cfg.settings.adblock_enabled != v;
                        cfg.settings.adblock_enabled = v;
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        }
                    }
                    UiAction::SetGraphicsQuality(q) => {
                        cfg.settings.graphics_quality = normalize_graphics_quality(&q).to_string();
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetPerfProfile(p) => {
                        let clean = normalize_perf_profile(&p);
                        let changed = cfg.settings.perf_profile != clean;
                        cfg.settings.perf_profile = clean.to_string();
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        }
                    }
                    UiAction::SetUseMrsRules(v) => {
                        let changed = cfg.settings.use_mrs_rules != v;
                        cfg.settings.use_mrs_rules = v;
                        let _ = save_config(&cfg);
                        if changed && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        }
                    }
                    UiAction::SetKillSwitchEnabled(v) => {
                        cfg.settings.kill_switch_enabled = v;
                        let _ = save_config(&cfg);
                        let is_active = matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting);
                        sync_kill_switch(&cfg, connected_server.as_ref(), is_active, &logs, &snapshot).await;
                    }
                    UiAction::SetUiMode(mode) => {
                        let m = if mode.trim().eq_ignore_ascii_case("advanced") { "advanced" } else { "simple" };
                        cfg.settings.ui_mode = m.to_string();
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetQuicDisableGso(v) => {
                        cfg.settings.quic_disable_gso = v;
                        let _ = save_config(&cfg);
                        if matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        }
                    }
                    UiAction::SetSmartAutoFallback(v) => {
                        cfg.settings.smart_auto_fallback = v;
                        let _ = save_config(&cfg);
                    }
                    UiAction::RunAutoFix => {
                        let now_sr = std::time::Instant::now();
                        push_log(&logs, "smart", LogLevel::Info, "Запущен автоматический подбор лучшего маршрута...");
                        let exclude = connected_server.as_ref().map(|s| s.id.as_str());
                        let picked_info = if cfg.settings.smart_auto_fallback {
                            smart_router.pick_best(&cfg.nodes, exclude, now_sr).map(|(n, _, fb)| (n.clone(), fb))
                        } else {
                            None
                        };
                        if let Some((best, used_tcp_fallback)) = picked_info {
                            cfg.settings.selected_server_id = Some(best.id.clone());
                            let _ = save_config(&cfg);
                            let note = if used_tcp_fallback {
                                format!("Переключились на «{}» (TCP-резерв при проблемах с UDP)", best.name)
                            } else {
                                format!("Переключились на «{}» (лучший EWMA-профиль)", best.name)
                            };
                            push_log(&logs, "smart", LogLevel::Info, note.clone());
                            snapshot.write().smart_status = Some(note);
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                            sync_kill_switch(&cfg, connected_server.as_ref(), matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting), &logs, &snapshot).await;
                        } else if matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                            let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                            restart_active_connection(
                                is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                            ).await;
                        } else {
                            snapshot.write().smart_status = Some("Добавьте подписку или сервер для автовыбора".to_string());
                        }
                    }
                    UiAction::BuildDiagnosticReport => {
                        let tail: Vec<String> = logs
                            .lock()
                            .iter()
                            .rev()
                            .take(20)
                            .rev()
                            .map(|e| format!("[{}] {} {:?}: {}", e.timestamp, e.source, e.level, crate::runner::redact_sensitive(&e.message)))
                            .collect();
                        let snap_cur = snapshot.read().clone();
                        let report = format!(
                            "ASTAT v{}\nСостояние: {:?}\nРежим: {:?} / {:?}\nПрофиль: {} / стек: {} / MRS: {}\nСерверов: {} / Подписок: {}\nZapret: {} ({})\n--- Последние события ---\n{}",
                            crate::APP_VERSION,
                            snap_cur.connection,
                            cfg.settings.connection_mode,
                            cfg.settings.routing_mode,
                            cfg.settings.perf_profile,
                            cfg.settings.tun_stack,
                            cfg.settings.use_mrs_rules,
                            cfg.nodes.len(),
                            cfg.subscriptions.len(),
                            active_zapret.is_some(),
                            cfg.settings.selected_zapret_preset,
                            tail.join("\n")
                        );
                        snapshot.write().diagnostic_report = Some(crate::runner::redact_sensitive(&report));
                    }
                    UiAction::ClearDiagnosticReport => {
                        snapshot.write().diagnostic_report = None;
                    }
                    UiAction::AddProxyChain { name, entry_node_id, exit_node_id } => {
                        let chain = ProxyChain {
                            id: stable_id("chain", &format!("{name}:{entry_node_id}:{exit_node_id}")),
                            name: name.trim().to_string(),
                            entry_node_id,
                            exit_node_id,
                        };
                        if is_valid_proxy_chain(&chain, &cfg.nodes, &cfg.settings.proxy_chains) {
                            let cname = chain.name.clone();
                            cfg.settings.proxy_chains.push(chain);
                            let _ = save_config(&cfg);
                            push_log(&logs, "core", LogLevel::Info, format!("Добавлена цепочка «{cname}»"));
                            if matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                                let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                                restart_active_connection(
                                    is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                    &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                                ).await;
                            }
                        } else {
                            push_log(&logs, "core", LogLevel::Warn, "Некорректная цепочка (совпадают серверы, цикл или дубликат)");
                        }
                    }
                    UiAction::DeleteProxyChain(id) => {
                        let prev = cfg.settings.proxy_chains.len();
                        cfg.settings.proxy_chains.retain(|c| c.id != id);
                        if cfg.settings.proxy_chains.len() != prev {
                            let _ = save_config(&cfg);
                            if matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
                                let is_tun = cfg.settings.connection_mode == ConnectionMode::VpnTun;
                                restart_active_connection(
                                    is_tun, &http, &cfg, &mut runner, &mut telemetry, &mut conn_state,
                                    &mut connected_since, &mut connected_server, &mut active_proxy_map, &mut recovery, &logs,
                                ).await;
                            }
                        }
                    }
                    UiAction::CloseConnection(id) => {
                        if conn_state == ConnectionState::Connected {
                            let ok = close_citrus_connection(&http, CLASH_API_ADDR, &id).await;
                            if ok {
                                if let Some(sm) = telemetry.poll(&http, CLASH_API_ADDR).await {
                                    sync_snapshot(
                                        &snapshot, &cfg, &conn_state, connected_since, &connected_server,
                                        &mut runner, active_zapret.clone(), &logs, Some(sm),
                                    );
                                    wake();
                                    continue;
                                }
                            }
                        }
                    }
                    UiAction::CloseAllConnections => {
                        if conn_state == ConnectionState::Connected {
                            close_citrus_connections(&http, CLASH_API_ADDR).await;
                            snapshot.write().connections.clear();
                            push_log(&logs, "core", LogLevel::Info, "Все активные соединения закрыты");
                        }
                    }
                    UiAction::RunLeakAudit => {
                        leak_audit_gen = leak_audit_gen.wrapping_add(1);
                        let gen = leak_audit_gen;
                        snapshot.write().leak_audit_running = true;
                        let probe_mode = if conn_state == ConnectionState::Connected {
                            match cfg.settings.connection_mode {
                                ConnectionMode::VpnTun => PulseProbeMode::SystemTunOrZapret,
                                ConnectionMode::SystemProxy | ConnectionMode::Local => PulseProbeMode::LocalProxy,
                            }
                        } else if active_zapret.is_some() {
                            PulseProbeMode::SystemTunOrZapret
                        } else {
                            PulseProbeMode::DirectBaseline
                        };
                        let is_sys_proxy = conn_state == ConnectionState::Connected
                            && cfg.settings.connection_mode == ConnectionMode::SystemProxy;
                        let base_cc = snapshot
                            .read()
                            .pulse
                            .baseline
                            .as_ref()
                            .and_then(|b| b.country_code.clone());
                        let etx = ev_tx.clone();
                        tokio::spawn(async move {
                            let res = run_leak_audit(probe_mode, base_cc, is_sys_proxy).await;
                            let _ = etx.send(InternalEvent::LeakAuditDone { gen, res });
                        });
                    }
                    UiAction::ExportBackup { path, passphrase } => {
                        match crate::backup::export_backup_to_file(&cfg, &path, &passphrase) {
                            Ok(saved) => {
                                let msg = format!("Резервная копия сохранена: {}", saved.file_name().and_then(|n| n.to_str()).unwrap_or("backup.astatbak"));
                                snapshot.write().last_backup_notice = Some(msg.clone());
                                push_log(&logs, "sys", LogLevel::Info, msg);
                            }
                            Err(e) => {
                                snapshot.write().last_backup_notice = Some(format!("Ошибка экспорта: {e}"));
                                push_log(&logs, "sys", LogLevel::Error, e);
                            }
                        }
                    }
                    UiAction::ImportBackup { path, passphrase } => {
                        match crate::backup::import_backup_from_file(&path, &passphrase) {
                            Ok(imported_raw) => {
                                recovery.on_user_disconnect();
                                if cfg.settings.kill_switch_enabled {
                                    sync_kill_switch(&cfg, None, false, &logs, &snapshot).await;
                                }
                                graceful_disable_tun_if_needed(
                                    &http,
                                    cfg.settings.connection_mode == ConnectionMode::VpnTun,
                                    &conn_state,
                                )
                                .await;
                                stop_connection(
                                    &mut runner,
                                    &mut telemetry,
                                    &mut conn_state,
                                    &mut connected_since,
                                    &mut connected_server,
                                    &mut active_proxy_map,
                                );
                                let (mut imported, _) = crate::subs::sanitize_loaded_config(imported_raw);
                                // Align OS-backed toggles to real local system state rather than blindly trusting imported flags.
                                imported.settings.auto_start_with_windows = is_autostart_enabled();
                                imported.settings.kill_switch_enabled = false;
                                let sel_ok = imported
                                    .settings
                                    .selected_server_id
                                    .as_deref()
                                    .is_some_and(|id| imported.nodes.iter().any(|n| n.id == id));
                                if !sel_ok {
                                    imported.settings.selected_server_id =
                                        imported.nodes.first().map(|n| n.id.clone());
                                }
                                let nodes_copy = imported.nodes.clone();
                                imported.settings.proxy_chains.retain(|c| {
                                    c.entry_node_id != c.exit_node_id
                                        && nodes_copy.iter().any(|n| n.id == c.entry_node_id)
                                        && nodes_copy.iter().any(|n| n.id == c.exit_node_id)
                                });
                                let node_cnt = imported.nodes.len();
                                let sub_cnt = imported.subscriptions.len();
                                if let Err(e) = save_config(&imported) {
                                    snapshot.write().last_backup_notice = Some(format!("Ошибка сохранения: {e}"));
                                    push_log(&logs, "sys", LogLevel::Error, e);
                                } else {
                                    cfg = imported;
                                    let msg = format!("Резервная копия загружена: {sub_cnt} подп., {node_cnt} серв.");
                                    snapshot.write().last_backup_notice = Some(msg.clone());
                                    push_log(&logs, "sys", LogLevel::Info, msg);
                                }
                            }
                            Err(e) => {
                                snapshot.write().last_backup_notice = Some(format!("Ошибка импорта: {e}"));
                                push_log(&logs, "sys", LogLevel::Error, e);
                            }
                        }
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
                                        "Автозапуск с системой включён (быстрый старт PT0S)"
                                    } else {
                                        "Автозапуск с системой отключён"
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
                        let changed = cfg.settings.game_filter != v;
                        cfg.settings.game_filter = v;
                        let _ = save_config(&cfg);
                        if changed && cfg.settings.zapret_enabled {
                            match runner.start_zapret(
                                &cfg.settings.selected_zapret_preset,
                                v,
                                cfg.settings.telegram_dpi_enabled,
                            ) {
                                Ok(()) => {
                                    active_zapret = Some(cfg.settings.selected_zapret_preset.clone());
                                    push_log(&logs, "zapret", LogLevel::Info, "Zapret перезапущен с новым Game Filter");
                                }
                                Err(e) => {
                                    cfg.settings.zapret_enabled = false;
                                    active_zapret = None;
                                    let _ = save_config(&cfg);
                                    push_log(&logs, "zapret", LogLevel::Error, e);
                                }
                            }
                        }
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
                                Ok(()) => {
                                    active_zapret = Some(cfg.settings.selected_zapret_preset.clone());
                                    recovery.desired_zapret = true;
                                }
                                Err(e) => {
                                    cfg.settings.zapret_enabled = false;
                                    recovery.desired_zapret = false;
                                    let _ = save_config(&cfg);
                                    push_log(&logs, "zapret", LogLevel::Error, e);
                                }
                            }
                        } else {
                            recovery.desired_zapret = false;
                            recovery.zapret_wake_check = false;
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
                            Ok(()) => push_log(&logs, "sys", LogLevel::Info, "Системный прокси сброшен"),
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
                            sha256,
                            ..
                        } = cur_upd
                        {
                            snapshot.write().update_state = UpdateState::Installing {
                                tag: tag.clone(),
                            };
                            wake();
                            graceful_disable_tun_if_needed(
                                &http,
                                cfg.settings.connection_mode == ConnectionMode::VpnTun,
                                &conn_state,
                            )
                            .await;
                            stop_connection(
                                &mut runner,
                                &mut telemetry,
                                &mut conn_state,
                                &mut connected_since,
                                &mut connected_server,
                                &mut active_proxy_map,
                            );
                            runner.stop_zapret();
                            match launch_update_installer(
                                &installer_path,
                                &tag,
                                sha256.as_deref(),
                            ) {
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
                        recovery.on_user_disconnect();
                        graceful_disable_tun_if_needed(
                            &http,
                            cfg.settings.connection_mode == ConnectionMode::VpnTun,
                            &conn_state,
                        )
                        .await;
                        stop_connection(
                            &mut runner,
                            &mut telemetry,
                            &mut conn_state,
                            &mut connected_since,
                            &mut connected_server,
                            &mut active_proxy_map,
                        );
                        runner.stop_zapret();
                        release_single_instance();
                        if let Err(e) = relaunch_elevated() {
                            reacquire_single_instance();
                            push_log(&logs, "sys", LogLevel::Error, e);
                        } else {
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
                    UiAction::SystemPowerSuspend => {
                        recovery.on_suspend();
                        push_log(
                            &logs,
                            "core",
                            LogLevel::Info,
                            "Система переходит в сон — ожидание пробуждения",
                        );
                    }
                    UiAction::SystemPowerResume => {
                        let now_mono = tokio::time::Instant::now();
                        recovery.last_wall_epoch = Local::now().timestamp();
                        recovery.on_resume(now_mono);
                        if recovery.desired_connected || recovery.desired_zapret {
                            push_log(
                                &logs,
                                "core",
                                LogLevel::Info,
                                "Выход из сна — проверка и восстановление соединения через 2.5 сек",
                            );
                        }
                    }
                    UiAction::Shutdown => {
                        recovery.on_user_disconnect();
                        if cfg.settings.kill_switch_enabled {
                            sync_kill_switch(&cfg, None, false, &logs, &snapshot).await;
                        }
                        graceful_disable_tun_if_needed(
                            &http,
                            cfg.settings.connection_mode == ConnectionMode::VpnTun,
                            &conn_state,
                        )
                        .await;
                        stop_connection(&mut runner, &mut telemetry, &mut conn_state, &mut connected_since, &mut connected_server, &mut active_proxy_map);
                        runner.stop_zapret();
                        shutdown_done.store(true, Ordering::SeqCst);
                        break;
                    }
                    UiAction::SetUaMask { preset, custom } => {
                        let clean_preset = if preset == crate::ua::UA_CUSTOM_ID
                            || crate::ua::preset_by_id(&preset).is_some()
                        {
                            preset
                        } else {
                            crate::ua::UA_NATIVE_ID.to_string()
                        };
                        cfg.settings.ua_preset = clean_preset;
                        cfg.settings.ua_custom = crate::ua::sanitize_custom_ua(&custom).unwrap_or_default();
                        let _ = save_config(&cfg);
                    }
                    UiAction::SetSubscriptionUa { id, preset, custom } => {
                        if let Some(sub) = cfg.subscriptions.iter_mut().find(|s| s.id == id) {
                            let clean_preset = preset.and_then(|p| {
                                if p == crate::ua::UA_CUSTOM_ID || crate::ua::preset_by_id(&p).is_some() {
                                    Some(p)
                                } else {
                                    None
                                }
                            });
                            sub.ua_preset = clean_preset;
                            sub.ua_custom = crate::ua::sanitize_custom_ua(&custom);
                            let _ = save_config(&cfg);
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
        }
    }
}

async fn graceful_disable_tun_if_needed(
    http: &reqwest::Client,
    is_tun: bool,
    conn_state: &ConnectionState,
) {
    if is_tun && matches!(conn_state, ConnectionState::Connected | ConnectionState::Connecting) {
        graceful_disable_tun(http, CLASH_API_ADDR).await;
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

async fn resolve_host_ips(host: &str) -> Vec<String> {
    let clean = host.trim().trim_matches(['[', ']']);
    if clean.is_empty() {
        return Vec::new();
    }
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        return vec![ip.to_string()];
    }
    let mut out = Vec::new();
    if let Ok(Ok(addrs)) = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((clean, 443)),
    )
    .await
    {
        for sa in addrs {
            let s = sa.ip().to_string();
            if !out.contains(&s) {
                out.push(s);
            }
            if out.len() >= 16 {
                break;
            }
        }
    }
    out
}

async fn sync_kill_switch(
    cfg: &StoredConfig,
    active_node: Option<&ServerNode>,
    is_active: bool,
    logs: &LogBuffer,
    snapshot: &Arc<RwLock<UiSnapshot>>,
) {
    let avail = crate::helper_client::is_helper_available_async().await;
    snapshot.write().helper_available = avail;
    if !avail {
        if cfg.settings.kill_switch_enabled {
            push_log(
                logs,
                "sys",
                LogLevel::Warn,
                "Kill Switch сохранён, но фоновая служба helper не запущена",
            );
        }
        return;
    }

    if !cfg.settings.kill_switch_enabled || !is_active {
        let _ = crate::helper_client::apply_kill_switch_async(false, Vec::new()).await;
        if cfg.settings.kill_switch_enabled && !is_active {
            push_log(
                logs,
                "sys",
                LogLevel::Info,
                "Kill Switch переведён в режим ожидания (активируется при подключении)",
            );
        }
        return;
    }

    let mut allowed_ips = Vec::new();
    if let Some(node) = active_node {
        for ip in resolve_host_ips(&node.server).await {
            if !allowed_ips.contains(&ip) {
                allowed_ips.push(ip);
            }
        }
        // Include chain entry node IPs if any proxy chain exits via this node.
        for chain in &cfg.settings.proxy_chains {
            if chain.exit_node_id == node.id {
                if let Some(entry) = cfg.nodes.iter().find(|n| n.id == chain.entry_node_id) {
                    for ip in resolve_host_ips(&entry.server).await {
                        if !allowed_ips.contains(&ip) && allowed_ips.len() < 32 {
                            allowed_ips.push(ip);
                        }
                    }
                }
            }
        }
    }
    if allowed_ips.is_empty() {
        push_log(
            logs,
            "sys",
            LogLevel::Warn,
            "Kill Switch не активирован: не удалось разрешить IP-адрес сервера (защита от полной блокировки сети)",
        );
        let _ = crate::helper_client::apply_kill_switch_async(false, Vec::new()).await;
        return;
    }

    match crate::helper_client::apply_kill_switch_async(true, allowed_ips).await {
        Ok(()) => push_log(logs, "sys", LogLevel::Info, "Kill Switch активирован"),
        Err(e) => push_log(logs, "sys", LogLevel::Warn, e),
    }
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
        stop_connection(
            runner,
            telemetry,
            conn_state,
            connected_since,
            connected_server,
            active_proxy_map,
        );
        *conn_state = ConnectionState::Error(msg.clone());
        push_log(logs, "sys", LogLevel::Error, &msg);
        return Err(msg);
    }

    if cfg.settings.reject_insecure_tls && (node.skip_cert_verify || node.insecure) {
        let msg = "Подключение заблокировано: сервер отключает проверку TLS (skip-cert-verify).".to_string();
        stop_connection(
            runner,
            telemetry,
            conn_state,
            connected_since,
            connected_server,
            active_proxy_map,
        );
        *conn_state = ConnectionState::Error(msg.clone());
        push_log(logs, "core", LogLevel::Error, &msg);
        return Err(msg);
    }

    let rdir = paths::runtime_dir();
    if let Err(e) = fs::create_dir_all(&rdir) {
        let msg = format!("Ошибка создания runtime: {e}");
        stop_connection(
            runner,
            telemetry,
            conn_state,
            connected_since,
            connected_server,
            active_proxy_map,
        );
        *conn_state = ConnectionState::Error(msg.clone());
        push_log(logs, "core", LogLevel::Error, &msg);
        return Err(msg);
    }
    let runtime_cfg_path = paths::citrus_runtime_config();
    let (cfg_json, proxy_map) = build_citrus_config_with_settings(node, &cfg.nodes, &cfg.settings);
    let pretty = serde_json::to_string_pretty(&cfg_json).unwrap_or_default();
    if let Err(e) = atomic_write_bytes(&runtime_cfg_path, pretty.as_bytes()) {
        let msg = format!("Не удалось записать citrus.json: {e}");
        stop_connection(
            runner,
            telemetry,
            conn_state,
            connected_since,
            connected_server,
            active_proxy_map,
        );
        *conn_state = ConnectionState::Error(msg.clone());
        push_log(logs, "core", LogLevel::Error, &msg);
        return Err(msg);
    }

    if let Err(e) = runner.start_citrus(&runtime_cfg_path) {
        stop_connection(
            runner,
            telemetry,
            conn_state,
            connected_since,
            connected_server,
            active_proxy_map,
        );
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
    remove_runtime_citrus_config();
    let _ = disable_system_proxy();
    telemetry.reset();
    active_proxy_map.clear();
    *conn_state = ConnectionState::Disconnected;
    *connected_since = None;
    *connected_server = None;
}

fn upsert_subscription(
    cfg: &mut StoredConfig,
    id: String,
    explicit_name: Option<String>,
    url: String,
) -> Subscription {
    if let Some(existing) = cfg.subscriptions.iter_mut().find(|s| s.id == id) {
        existing.url = url;
        if let Some(n) = explicit_name {
            existing.name = n;
        }
        return existing.clone();
    }
    let sub = Subscription {
        id,
        name: explicit_name.unwrap_or_else(|| "Подписка".to_string()),
        url,
        ..Default::default()
    };
    cfg.subscriptions.push(sub.clone());
    sub
}

#[allow(clippy::too_many_arguments)]
async fn restart_active_connection(
    was_tun: bool,
    http: &reqwest::Client,
    cfg: &StoredConfig,
    runner: &mut ProcessRunner,
    telemetry: &mut TelemetryState,
    conn_state: &mut ConnectionState,
    connected_since: &mut Option<i64>,
    connected_server: &mut Option<ServerNode>,
    active_proxy_map: &mut HashMap<String, String>,
    recovery: &mut RecoveryTracker,
    logs: &LogBuffer,
) {
    graceful_disable_tun_if_needed(http, was_tun, conn_state).await;
    if let Some(node) = connected_server.clone().or_else(|| select_node_for_connect(cfg)) {
        let now_mono = tokio::time::Instant::now();
        match start_connection(
            &node,
            cfg,
            runner,
            telemetry,
            conn_state,
            connected_since,
            connected_server,
            active_proxy_map,
            logs,
        ) {
            Ok(()) => recovery.on_connecting_started(now_mono),
            Err(err) => {
                recovery.connecting_since = None;
                if let Some(delay_s) = recovery.schedule_retry(now_mono, &err) {
                    push_log(
                        logs,
                        "core",
                        LogLevel::Warn,
                        format!(
                            "Перезапуск ядра не удался ({err}), повтор через {delay_s} сек ({}/4)",
                            recovery.attempts
                        ),
                    );
                }
            }
        }
    }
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
        s.connections.clear();
    } else if let Some(sm) = sample {
        s.download_bps = sm.download_bps;
        s.upload_bps = sm.upload_bps;
        s.session_down = sm.session_down;
        s.session_up = sm.session_up;
        s.app_traffic = sm.app_traffic;
        s.connections = sm.connections;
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
    gen: u64,
    mode: PulseProbeMode,
    mode_label: String,
    is_baseline: bool,
    ev_tx: &UnboundedSender<InternalEvent>,
) -> tokio::task::JoinHandle<()> {
    let etx = ev_tx.clone();
    tokio::spawn(async move {
        let tx_prog = etx.clone();
        let res = run_pulse_sample(mode, mode_label, move |raw_pct, step| {
            let _ = tx_prog.send(InternalEvent::PulseProgress {
                gen,
                pct: raw_pct.min(98),
                step: step.to_string(),
            });
        })
        .await;
        let ev = if is_baseline {
            InternalEvent::PulseBaselineDone { gen, res }
        } else {
            InternalEvent::PulseActiveDone { gen, res }
        };
        let _ = etx.send(ev);
    })
}

const RECOVERY_MAX_ATTEMPTS: u32 = 4;
const RECOVERY_BACKOFF_SECS: [u64; 4] = [2, 4, 8, 15];

/// Returns true when the error is a permanent setup/permission issue that cannot resolve itself on retry.
fn is_permanent_config_error(reason: &str) -> bool {
    let lower = reason.to_lowercase();
    lower.contains("права администратора")
        || lower.contains("нет доступных серверов")
        || lower.contains("добавьте сервер")
        || lower.contains("не найден")
        || lower.contains("не удалось найти")
}

/// Bounded auto-recovery state machine for startup transient errors and OS sleep/wake transitions.
#[derive(Debug, Clone)]
struct RecoveryTracker {
    desired_connected: bool,
    desired_server_id: Option<String>,
    desired_zapret: bool,
    zapret_wake_check: bool,
    attempts: u32,
    next_retry_at: Option<tokio::time::Instant>,
    connecting_since: Option<tokio::time::Instant>,
    connected_since_mono: Option<tokio::time::Instant>,
    suspended: bool,
    last_wall_epoch: i64,
}

impl RecoveryTracker {
    fn new(wall_epoch: i64) -> Self {
        Self {
            desired_connected: false,
            desired_server_id: None,
            desired_zapret: false,
            zapret_wake_check: false,
            attempts: 0,
            next_retry_at: None,
            connecting_since: None,
            connected_since_mono: None,
            suspended: false,
            last_wall_epoch: wall_epoch,
        }
    }

    fn on_user_connect(&mut self, server_id: Option<String>, _now: tokio::time::Instant) {
        self.desired_connected = true;
        self.desired_server_id = server_id;
        self.attempts = 0;
        self.next_retry_at = None;
        self.connecting_since = None;
        self.connected_since_mono = None;
    }

    fn on_connecting_started(&mut self, now: tokio::time::Instant) {
        self.connecting_since = Some(now);
        self.connected_since_mono = None;
    }

    fn on_user_disconnect(&mut self) {
        self.desired_connected = false;
        self.attempts = 0;
        self.next_retry_at = None;
        self.connecting_since = None;
        self.connected_since_mono = None;
    }

    fn on_connected(&mut self, now: tokio::time::Instant) {
        self.connecting_since = None;
        self.next_retry_at = None;
        self.connected_since_mono = Some(now);
    }

    fn check_stable_reset(&mut self, now: tokio::time::Instant) {
        if self.attempts > 0
            && self
                .connected_since_mono
                .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(30))
        {
            self.attempts = 0;
        }
    }

    fn on_suspend(&mut self) {
        self.suspended = true;
        self.next_retry_at = None;
    }

    fn on_resume(&mut self, now: tokio::time::Instant) {
        self.suspended = false;
        self.attempts = 0;
        self.connecting_since = None;
        if self.desired_connected {
            self.next_retry_at = Some(now + Duration::from_millis(2500));
        }
        if self.desired_zapret {
            self.zapret_wake_check = true;
        }
    }

    /// Fallback wake detector for Modern Standby (S0ix) when wall-clock jumps forward > 15s between ticks.
    fn detect_wall_jump(&mut self, wall_now: i64) -> bool {
        let jumped = wall_now - self.last_wall_epoch > 15;
        self.last_wall_epoch = wall_now;
        jumped
    }

    /// Schedules bounded backoff recovery if enabled, not suspended, and error is transient.
    fn schedule_retry(&mut self, now: tokio::time::Instant, reason: &str) -> Option<u64> {
        if !self.desired_connected || self.suspended || is_permanent_config_error(reason) {
            return None;
        }
        if self.attempts >= RECOVERY_MAX_ATTEMPTS {
            return None;
        }
        let delay_s = RECOVERY_BACKOFF_SECS[self.attempts as usize];
        self.attempts += 1;
        self.next_retry_at = Some(now + Duration::from_secs(delay_s));
        Some(delay_s)
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;

    #[test]
    fn backoff_schedule_caps_at_four_attempts() {
        let t0 = tokio::time::Instant::now();
        let mut tracker = RecoveryTracker::new(1_000);
        tracker.on_user_connect(Some("srv-1".into()), t0);

        let delays: Vec<Option<u64>> = (0..5)
            .map(|i| tracker.schedule_retry(t0 + Duration::from_secs(i), "Ядро завершилось с кодом 1"))
            .collect();
        assert_eq!(delays, vec![Some(2), Some(4), Some(8), Some(15), None]);
    }

    #[test]
    fn permanent_errors_do_not_schedule_retry() {
        let t0 = tokio::time::Instant::now();
        let mut tracker = RecoveryTracker::new(1_000);
        tracker.on_user_connect(Some("srv-1".into()), t0);

        assert_eq!(
            tracker.schedule_retry(t0, "Для режима TUN Mode требуются права администратора"),
            None
        );
        assert_eq!(tracker.schedule_retry(t0, "Бинарник ядра не найден"), None);
        assert_eq!(tracker.schedule_retry(t0, "Нет доступных серверов"), None);
    }

    #[test]
    fn stable_connection_resets_attempts_after_30s() {
        let t0 = tokio::time::Instant::now();
        let mut tracker = RecoveryTracker::new(1_000);
        tracker.on_user_connect(Some("srv-1".into()), t0);
        assert_eq!(tracker.schedule_retry(t0, "transient"), Some(2));
        assert_eq!(tracker.attempts, 1);

        tracker.on_connected(t0 + Duration::from_secs(3));
        tracker.check_stable_reset(t0 + Duration::from_secs(20));
        assert_eq!(tracker.attempts, 1);

        tracker.check_stable_reset(t0 + Duration::from_secs(33));
        assert_eq!(tracker.attempts, 0);
    }

    #[test]
    fn suspend_and_resume_reset_attempts_and_schedule_settle_check() {
        let t0 = tokio::time::Instant::now();
        let mut tracker = RecoveryTracker::new(1_000);
        tracker.on_user_connect(Some("srv-1".into()), t0);
        tracker.desired_zapret = true;
        tracker.schedule_retry(t0, "transient");
        tracker.schedule_retry(t0, "transient");
        assert_eq!(tracker.attempts, 2);

        tracker.on_suspend();
        assert!(tracker.suspended);
        assert!(tracker.next_retry_at.is_none());
        assert_eq!(tracker.schedule_retry(t0, "transient"), None);

        let t1 = t0 + Duration::from_secs(120);
        tracker.on_resume(t1);
        assert!(!tracker.suspended);
        assert_eq!(tracker.attempts, 0);
        assert!(tracker.next_retry_at.is_some());
        assert!(tracker.zapret_wake_check);
    }
}
