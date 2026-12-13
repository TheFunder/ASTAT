#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rc_core::controller::CoreHandle;
use rc_core::{
    APP_DISPLAY_NAME, APP_ELEMENT_SYMBOL, APP_VERSION, GITHUB_REPO, UiAction, UiSnapshot, paths,
};
use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow, Wry};

const WEBVIEW_MEMORY_ARGS: &str = "--js-flags=\"--max-old-space-size=128\" --disk-cache-size=10485760 --media-cache-size=1048576 --renderer-process-limit=1 --disable-background-networking --disable-component-update --disable-sync --disable-default-apps --disable-extensions --disable-speech-api --disable-breakpad --disable-features=msEdgeOnRamp,msEdgeAccountConsistency,Translate,AutofillServerCommunication,OptimizationHints";

struct AppState {
    core: Arc<CoreHandle>,
    quitting: Arc<AtomicBool>,
    sleeping: Arc<AtomicBool>,
    sleep_gen: Arc<AtomicU64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppMeta {
    display_name: String,
    element_symbol: String,
    version: String,
    data_dir: String,
    mixed_proxy_port: u16,
    clash_api_addr: String,
    github_repo: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct MinigameRecords {
    #[serde(default)]
    block_blast_best: u32,
    #[serde(default)]
    snake_best: u32,
}

fn minigame_records_path() -> PathBuf {
    paths::config_path()
        .parent()
        .map(|p| p.join("minigames.txt"))
        .unwrap_or_else(|| PathBuf::from("minigames.txt"))
}

fn load_minigame_records() -> MinigameRecords {
    let mut records = MinigameRecords::default();
    if let Ok(text) = fs::read_to_string(minigame_records_path()) {
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=') {
                if let Ok(n) = value.trim().parse::<u32>() {
                    match key.trim() {
                        "block_blast_best" => records.block_blast_best = n,
                        "snake_best" => records.snake_best = n,
                        _ => {}
                    }
                }
            }
        }
    }
    records
}

#[tauri::command]
fn get_snapshot(state: State<'_, AppState>) -> UiSnapshot {
    state.core.snapshot()
}

#[tauri::command]
fn core_send_action(state: State<'_, AppState>, action: UiAction) -> Result<(), String> {
    match &action {
        UiAction::ImportTextOrUri(text) if text.len() > 8 * 1024 * 1024 => {
            return Err("Превышен допустимый размер импортируемых данных (макс. 8 МБ)".to_string());
        }
        UiAction::AddSubscription { name, url } if url.len() > 8192 || name.len() > 512 => {
            return Err("Некорректная длина параметров подписки".to_string());
        }
        _ => {}
    }
    state.core.send(action);
    Ok(())
}

#[tauri::command]
fn get_app_meta() -> AppMeta {
    AppMeta {
        display_name: APP_DISPLAY_NAME.to_string(),
        element_symbol: APP_ELEMENT_SYMBOL.to_string(),
        version: APP_VERSION.to_string(),
        data_dir: paths::app_data_dir().to_string_lossy().to_string(),
        mixed_proxy_port: rc_core::MIXED_PROXY_PORT,
        clash_api_addr: rc_core::CLASH_API_ADDR.to_string(),
        github_repo: GITHUB_REPO.to_string(),
    }
}

#[tauri::command]
fn load_minigame_records_cmd() -> MinigameRecords {
    load_minigame_records()
}

#[tauri::command]
fn save_minigame_records_cmd(records: MinigameRecords) -> Result<(), String> {
    let path = minigame_records_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let body = format!(
        "block_blast_best={}\nsnake_best={}\n",
        records.block_blast_best, records.snake_best
    );
    fs::write(path, body).map_err(|e| e.to_string())
}

#[tauri::command]
fn win_minimize(window: WebviewWindow) -> Result<(), String> {
    window.minimize().map_err(|e| e.to_string())
}

#[tauri::command]
fn win_toggle_maximize(window: WebviewWindow) -> Result<(), String> {
    let maximized = window.is_maximized().map_err(|e| e.to_string())?;
    if maximized {
        window.unmaximize().map_err(|e| e.to_string())
    } else {
        window.maximize().map_err(|e| e.to_string())
    }
}

#[cfg(target_os = "windows")]
fn suspend_webview(
    window: &WebviewWindow,
    sleeping: Arc<AtomicBool>,
    sleep_gen: Arc<AtomicU64>,
    expected_gen: u64,
) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_3;
    use webview2_com::TrySuspendCompletedHandler;
    use windows_core::Interface;

    if !sleeping.load(Ordering::SeqCst) || sleep_gen.load(Ordering::SeqCst) != expected_gen {
        return;
    }

    let _ = window.with_webview(move |wv| unsafe {
        if !sleeping.load(Ordering::SeqCst) || sleep_gen.load(Ordering::SeqCst) != expected_gen {
            return;
        }
        let controller = wv.controller();
        if let Ok(core) = controller.CoreWebView2() {
            if let Ok(core3) = core.cast::<ICoreWebView2_3>() {
                let core3_cb = core3.clone();
                let sleeping_cb = Arc::clone(&sleeping);
                let gen_cb = Arc::clone(&sleep_gen);
                let handler = TrySuspendCompletedHandler::create(Box::new(move |_res, suspended| {
                    if suspended
                        && (!sleeping_cb.load(Ordering::SeqCst)
                            || gen_cb.load(Ordering::SeqCst) != expected_gen)
                    {
                        let _ = core3_cb.Resume();
                    }
                    Ok(())
                }));
                let _ = core3.TrySuspend(&handler);
            }
        }
    });
}

#[cfg(not(target_os = "windows"))]
fn suspend_webview(
    _window: &WebviewWindow,
    _sleeping: Arc<AtomicBool>,
    _sleep_gen: Arc<AtomicU64>,
    _expected_gen: u64,
) {
}

#[cfg(target_os = "windows")]
fn resume_webview(window: &WebviewWindow) {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_3;
    use windows_core::Interface;

    let _ = window.with_webview(|wv| unsafe {
        let controller = wv.controller();
        if let Ok(core) = controller.CoreWebView2() {
            if let Ok(core3) = core.cast::<ICoreWebView2_3>() {
                let _ = core3.Resume();
            }
        }
    });
}

#[cfg(not(target_os = "windows"))]
fn resume_webview(_window: &WebviewWindow) {}

#[cfg(target_os = "windows")]
fn attach_process_failed_handler(window: &WebviewWindow) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        COREWEBVIEW2_PROCESS_FAILED_KIND,
        COREWEBVIEW2_PROCESS_FAILED_KIND_FRAME_RENDER_PROCESS_EXITED,
        COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED,
        COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_UNRESPONSIVE,
    };
    use webview2_com::ProcessFailedEventHandler;

    let reload_history = Arc::new(Mutex::new(VecDeque::<Instant>::new()));
    let _ = window.with_webview(move |wv| unsafe {
        let controller = wv.controller();
        if let Ok(core) = controller.CoreWebView2() {
            let history = Arc::clone(&reload_history);
            let handler = ProcessFailedEventHandler::create(Box::new(move |webview, args| {
                let mut kind = COREWEBVIEW2_PROCESS_FAILED_KIND(0);
                if let Some(a) = args.as_ref() {
                    let _ = a.ProcessFailedKind(&mut kind);
                }
                let is_render_failure = kind
                    == COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED
                    || kind == COREWEBVIEW2_PROCESS_FAILED_KIND_FRAME_RENDER_PROCESS_EXITED
                    || kind == COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_UNRESPONSIVE;
                if is_render_failure {
                    let should_reload = {
                        let mut guard = history.lock();
                        let now = Instant::now();
                        while guard
                            .front()
                            .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60))
                        {
                            guard.pop_front();
                        }
                        if guard.len() < 3 {
                            guard.push_back(now);
                            true
                        } else {
                            false
                        }
                    };
                    if should_reload {
                        if let Some(wv) = webview {
                            let _ = wv.Reload();
                        }
                    }
                }
                Ok(())
            }));
            let mut token: i64 = 0;
            let _ = core.add_ProcessFailed(&handler, &mut token);
        }
    });
}

#[cfg(not(target_os = "windows"))]
fn attach_process_failed_handler(_window: &WebviewWindow) {}

fn suspend_render_and_webview(app: &AppHandle, window: &WebviewWindow) {
    let Some((sleeping_flag, sleep_gen, expected_gen)) = app.try_state::<AppState>().and_then(|state| {
        if state.sleeping.swap(true, Ordering::SeqCst) {
            return None;
        }
        let gen = state.sleep_gen.fetch_add(1, Ordering::SeqCst) + 1;
        state.core.send(UiAction::SetUiSleeping(true));
        Some((Arc::clone(&state.sleeping), Arc::clone(&state.sleep_gen), gen))
    }) else {
        return;
    };

    let _ = window.emit("app://tray-sleep", true);

    let app_clone = app.clone();
    std::thread::Builder::new()
        .name("astat-webview-sleep".into())
        .spawn(move || {
            std::thread::sleep(Duration::from_millis(220));
            if !sleeping_flag.load(Ordering::SeqCst)
                || sleep_gen.load(Ordering::SeqCst) != expected_gen
            {
                return;
            }
            let app_ui = app_clone.clone();
            let _ = app_clone.run_on_main_thread(move || {
                if !sleeping_flag.load(Ordering::SeqCst)
                    || sleep_gen.load(Ordering::SeqCst) != expected_gen
                {
                    return;
                }
                if let Some(win) = app_ui.get_webview_window("main") {
                    suspend_webview(&win, sleeping_flag, sleep_gen, expected_gen);
                }
            });
        })
        .ok();
}

fn wake_from_sleep(app: &AppHandle, window: &WebviewWindow) {
    let was_sleeping = app
        .try_state::<AppState>()
        .map(|state| {
            state.sleep_gen.fetch_add(1, Ordering::SeqCst);
            let prev = state.sleeping.swap(false, Ordering::SeqCst);
            if prev {
                state.core.send(UiAction::SetUiSleeping(false));
            }
            prev
        })
        .unwrap_or(false);

    if !was_sleeping {
        return;
    }

    resume_webview(window);
    let _ = window.emit("app://tray-sleep", false);
    if let Some(state) = app.try_state::<AppState>() {
        let snap = state.core.snapshot();
        let _ = app.emit("core://snapshot", &snap);
    }
}

fn enter_tray_sleep(app: &AppHandle, window: &WebviewWindow) {
    suspend_render_and_webview(app, window);
    let _ = window.minimize();
    let _ = window.hide();
}

#[tauri::command]
fn win_hide(app: AppHandle, window: WebviewWindow) -> Result<(), String> {
    enter_tray_sleep(&app, &window);
    Ok(())
}

#[tauri::command]
fn win_start_drag(window: WebviewWindow) -> Result<(), String> {
    window.start_dragging().map_err(|e| e.to_string())
}

#[tauri::command]
fn win_is_maximized(window: WebviewWindow) -> Result<bool, String> {
    window.is_maximized().map_err(|e| e.to_string())
}

#[tauri::command]
fn win_is_minimized(window: WebviewWindow) -> Result<bool, String> {
    window.is_minimized().map_err(|e| e.to_string())
}

#[tauri::command]
fn win_is_visible(window: WebviewWindow) -> Result<bool, String> {
    window.is_visible().map_err(|e| e.to_string())
}

#[tauri::command]
fn win_start_resize(window: tauri::Window, direction: String) -> Result<(), String> {
    use tauri_runtime::ResizeDirection;
    let dir = match direction.as_str() {
        "North" => ResizeDirection::North,
        "NorthEast" => ResizeDirection::NorthEast,
        "East" => ResizeDirection::East,
        "SouthEast" => ResizeDirection::SouthEast,
        "South" => ResizeDirection::South,
        "SouthWest" => ResizeDirection::SouthWest,
        "West" => ResizeDirection::West,
        "NorthWest" => ResizeDirection::NorthWest,
        other => return Err(format!("unknown resize direction: {other}")),
    };
    window.start_resize_dragging(dir).map_err(|e| e.to_string())
}

#[tauri::command]
fn refresh_window_effect(window: WebviewWindow, dark: bool) {
    apply_window_effect(&window, dark);
}

#[tauri::command]
fn quit_app(app: AppHandle) {
    graceful_quit(&app);
}

#[cfg(target_os = "windows")]
fn apply_window_effect(window: &WebviewWindow, dark: bool) {
    use window_vibrancy::{apply_acrylic, apply_mica};

    // Windows 11 Mica is the premium look; Windows 10 falls back to Acrylic.
    if apply_mica(window, Some(dark)).is_err() {
        let tint = if dark {
            (17, 22, 29, 200)
        } else {
            (230, 238, 245, 165)
        };
        let _ = apply_acrylic(window, Some(tint));
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_window_effect(window: &WebviewWindow, _dark: bool) {
    use window_vibrancy::{apply_blur, apply_vibrancy, NSVisualEffectMaterial};
    let _ = apply_vibrancy(window, NSVisualEffectMaterial::HudWindow, None, None);
    let _ = apply_blur(window, Some((18, 18, 18, 120)));
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        wake_from_sleep(app, &window);
    }
}

fn graceful_quit(app: &AppHandle) {
    let should_spawn = app
        .try_state::<AppState>()
        .map(|state| !state.quitting.swap(true, Ordering::SeqCst))
        .unwrap_or(false);
    if !should_spawn {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        let core = Arc::clone(&app.state::<AppState>().core);
        core.send(UiAction::Shutdown);
        let start = Instant::now();
        while !core.shutdown_done.load(Ordering::SeqCst)
            && start.elapsed() < Duration::from_millis(3500)
        {
            std::thread::sleep(Duration::from_millis(25));
        }
        rc_core::win_sys::emergency_cleanup();
        app.exit(0);
    });
}

fn main() {
    if std::env::var_os("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").is_none() {
        std::env::set_var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", WEBVIEW_MEMORY_ARGS);
    }

    let _single = match rc_core::win_sys::acquire_single_instance() {
        Some(guard) => guard,
        None => return,
    };
    rc_core::win_sys::install_shutdown_handler();

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        rc_core::win_sys::emergency_cleanup();
        prev_hook(info);
    }));

    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            core_send_action,
            get_app_meta,
            load_minigame_records_cmd,
            save_minigame_records_cmd,
            win_minimize,
            win_toggle_maximize,
            win_hide,
            win_start_drag,
            win_is_maximized,
            win_is_minimized,
            win_is_visible,
            win_start_resize,
            refresh_window_effect,
            quit_app
        ])
        .setup(|app| {
            let core = match CoreHandle::start(Arc::new(|| {})) {
                Ok(handle) => Arc::new(handle),
                Err(err) => {
                    eprintln!("Startup failure: {err}");
                    return Err(Box::<dyn std::error::Error>::from(err));
                }
            };

            let quitting = Arc::new(AtomicBool::new(false));
            let sleeping = Arc::new(AtomicBool::new(false));
            let sleep_gen = Arc::new(AtomicU64::new(0));
            let toggle_item_slot: Arc<Mutex<Option<MenuItem<Wry>>>> = Arc::new(Mutex::new(None));
            app.manage(AppState {
                core: Arc::clone(&core),
                quitting: Arc::clone(&quitting),
                sleeping: Arc::clone(&sleeping),
                sleep_gen: Arc::clone(&sleep_gen),
            });

            let handle = app.handle().clone();
            let window = app
                .get_webview_window("main")
                .ok_or_else(|| "main window is missing".to_string())?;
            attach_process_failed_handler(&window);

            let snapshot = core.snapshot();
            apply_window_effect(&window, snapshot.settings.dark_mode);
            rc_core::win_sys::apply_window_rounding();

            // System tray with a live Connect/Disconnect item.
            let show_item = MenuItem::with_id(app, "show", "Показать окно", true, None::<&str>)?;
            let initial_active = matches!(
                snapshot.connection,
                rc_core::ConnectionState::Connected | rc_core::ConnectionState::Connecting
            );
            let toggle_item = MenuItem::with_id(
                app,
                "toggle",
                if initial_active {
                    "Отключить Relay"
                } else {
                    "Подключить Relay"
                },
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let separator = PredefinedMenuItem::separator(app)?;
            let menu = Menu::with_items(
                app,
                &[&show_item, &toggle_item, &separator, &quit_item],
            )?;
            *toggle_item_slot.lock() = Some(toggle_item);

            if let Some(icon) = app.default_window_icon().cloned() {
                TrayIconBuilder::new()
                    .icon(icon)
                    .tooltip(APP_DISPLAY_NAME)
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "show" => show_main_window(app),
                        "toggle" => {
                            if let Some(state) = app.try_state::<AppState>() {
                                state.core.send(UiAction::QuickConnect);
                            }
                        }
                        "quit" => graceful_quit(app),
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let tauri::tray::TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            show_main_window(tray.app_handle());
                        }
                    })
                    .build(app)?;
            }

            // Snapshot bridge: coalesced `core://snapshot` events at 4 Hz (paused in tray).
            let emitter_app = handle.clone();
            let emitter_core = Arc::clone(&core);
            let emitter_quitting = Arc::clone(&quitting);
            let emitter_sleeping = Arc::clone(&sleeping);
            let emitter_toggle = Arc::clone(&toggle_item_slot);
            std::thread::Builder::new()
                .name("rc-tauri-snapshot".into())
                .spawn(move || {
                    let mut last_json = String::new();
                    let mut last_active: Option<bool> = None;
                    loop {
                        if emitter_quitting.load(Ordering::SeqCst) {
                            break;
                        }
                        let is_sleeping = emitter_sleeping.load(Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(if is_sleeping { 1000 } else { 250 }));
                        let snap = emitter_core.snapshot();
                        let active = matches!(
                            snap.connection,
                            rc_core::ConnectionState::Connected | rc_core::ConnectionState::Connecting
                        );
                        if last_active != Some(active) {
                            last_active = Some(active);
                            if let Some(item) = emitter_toggle.lock().as_ref() {
                                let _ = item.set_text(if active {
                                    "Отключить Relay"
                                } else {
                                    "Подключить Relay"
                                });
                            }
                        }
                        if is_sleeping {
                            continue;
                        }
                        let json = match serde_json::to_string(&snap) {
                            Ok(json) => json,
                            Err(_) => continue,
                        };
                        if json != last_json {
                            last_json = json;
                            let _ = emitter_app.emit("core://snapshot", &snap);
                        }
                    }
                })
                .ok();

            let start_minimized = snapshot.settings.start_minimized
                || std::env::args().any(|a| a == "--autostart");
            if start_minimized {
                enter_tray_sleep(&handle, &window);
            } else {
                let _ = window.show();
                let _ = window.set_focus();
            }

            Ok(())
        })
        .on_window_event(|window, event| match event {
            tauri::WindowEvent::CloseRequested { api, .. } => {
                let app = window.app_handle();
                let quitting = app
                    .try_state::<AppState>()
                    .map(|s| s.quitting.load(Ordering::SeqCst))
                    .unwrap_or(false);
                if !quitting {
                    api.prevent_close();
                    if let Some(ww) = app.get_webview_window("main") {
                        enter_tray_sleep(app, &ww);
                    } else {
                        let _ = window.emit("app://tray-sleep", true);
                        let _ = window.minimize();
                        let _ = window.hide();
                    }
                }
            }
            tauri::WindowEvent::Resized(_) => {
                let app = window.app_handle();
                if let Some(ww) = app.get_webview_window("main") {
                    if window.is_minimized().unwrap_or(false) {
                        suspend_render_and_webview(app, &ww);
                    } else if window.is_visible().unwrap_or(false) {
                        wake_from_sleep(app, &ww);
                    }
                }
            }
            tauri::WindowEvent::Focused(true) => {
                let app = window.app_handle();
                if !window.is_minimized().unwrap_or(false) && window.is_visible().unwrap_or(false) {
                    if let Some(ww) = app.get_webview_window("main") {
                        wake_from_sleep(app, &ww);
                    }
                }
            }
            _ => {}
        })
        .run(tauri::generate_context!())
        .expect("error while running ASTAT");

    rc_core::win_sys::emergency_cleanup();
}
