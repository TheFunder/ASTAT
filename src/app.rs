//! Application runtime loop (`winit` 0.30 + `tokio` + `LiquidGlassRenderer` + `CitrusCoreEngine`).
//!
//! Features:
//! - True adaptive 175/240 Hz redraw during ANY interaction, animation, hover, scroll,
//!   typing, connecting, 5s emerald pulse, or resize; calm ~30 Hz only during true idle
//!   (`>2.5s` no input or animation); 0 Hz when minimized/occluded.
//! - Smooth 280ms bento card morph (`GlassRect::lerp`), 520ms preset color lerp,
//!   460ms two-phase 3D backdrop shape transition (`evaluate_shape_transition`).
//! - Full Cyrillic/Latin keyboard routing, selection, clipboard Ctrl+C/V/A, mouse wheel,
//!   cursor icons, frameless drag strip, Win32 minimize/close, and `F3` diagnostics.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::runtime::Runtime;
use tokio::sync::watch;
use winit::application::ApplicationHandler;
use winit::event::{ElementState, MouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::{Key, KeyCode, ModifiersState, NamedKey, PhysicalKey};
use winit::window::{CursorIcon, Window, WindowId};

use crate::engine::CitrusCoreEngine;
use crate::file_dialog::{self, FileDialogResult};
use crate::model::{
    AstatTab, BackdropShape, ConnectionMode, GraphicsMode, RoutingMode, VpnStatus, VpnUiState,
};
use crate::renderer::{LiquidGlassRenderer, RenderOutcome};
use crate::scene::{GlassFrame, Spring1D, Spring2D, evaluate_shape_transition};
use crate::storage;
use crate::text::FontRole;
use crate::tray::{SystemTrayHandle, TrayCommand};
use crate::ui::theme::{TabCards, UiTheme, compute_tab_cards, palette};
use crate::ui::widgets::{draw_close_glyph, draw_nav_glyph};
use crate::ui::{
    ActiveModal, CursorKind, DragId, FileDialogPurpose, InputId, UiAction, UiWidgetState,
    bypass, dialogs, home, servers, settings,
};
use crate::ui_quads::{DrawList, UiColor};
use crate::window::{
    GpuBackendKind, configure_rounded_frame_for_window, default_window_attributes,
    hide_for_window, minimize_animated_for_window, restore_and_focus_for_window,
};

const APP_ICON_PNG: &[u8] = include_bytes!("../assets/icons/app_icon.png");
const APP_ICON_ATLAS_KEY: u64 = 0xA57A_7001_0000_0001;
const IDLE_ENTER_SEC: f32 = 2.5;
const CONNECTED_GREEN_DURATION_SEC: f32 = 5.0;
const SPARKLINE_ANIM_WINDOW_MS: u64 = 600;

/// Custom events posted to the `winit` event loop by tray and native COM file dialog threads.
#[derive(Debug)]
enum AppEvent {
    RestoreFromTray,
    ToggleConnectFromTray,
    ExitFromTray,
    FileDialogFinished {
        purpose: FileDialogPurpose,
        result: FileDialogResult,
    },
}

/// Lightweight fingerprint of visual properties used to avoid waking the loop to `Poll`
/// on non-animated background telemetry updates while disconnected/idle.
#[derive(Debug, Clone, PartialEq)]
struct VisualStateDigest {
    status: VpnStatus,
    active_tab: AstatTab,
    is_node_picker_open: bool,
    backdrop_preset: crate::model::BackdropPreset,
    backdrop_shape: BackdropShape,
    backdrop_hue_bits: u32,
    backdrop_intensity_bits: u32,
    flute_strength_bits: u32,
    selected_node_id: String,
    status_notice: Option<String>,
    last_traffic_key: (usize, u32, u32),
}

impl VisualStateDigest {
    fn from_state(vpn: &VpnUiState) -> Self {
        let last_traffic_key = vpn
            .history
            .last()
            .map(|s| {
                (
                    vpn.history.len(),
                    s.down_mbps.to_bits(),
                    s.up_mbps.to_bits(),
                )
            })
            .unwrap_or((0, 0, 0));
        Self {
            status: vpn.status,
            active_tab: vpn.active_tab,
            is_node_picker_open: vpn.is_node_picker_open,
            backdrop_preset: vpn.backdrop_preset,
            backdrop_shape: vpn.backdrop_shape,
            backdrop_hue_bits: vpn.backdrop_hue_shift_deg.to_bits(),
            backdrop_intensity_bits: vpn.backdrop_intensity.to_bits(),
            flute_strength_bits: vpn.flute_strength.to_bits(),
            selected_node_id: vpn.selected_node_id.clone(),
            status_notice: vpn.status_notice.clone(),
            last_traffic_key,
        }
    }
}

const APP_ICON_ATLAS_DIM: u32 = 128;

/// Decodes and downscales `APP_ICON_PNG` once into a crisp 128x128 RGBA buffer with
/// softly rounded corners matching the nav rail icon box (avoids taking 25% of the atlas
/// and prevents mip-0 aliasing shimmer or protruding square corners).
fn load_app_icon_rgba() -> Option<(u32, u32, Vec<u8>)> {
    let img = image::load_from_memory(APP_ICON_PNG).ok()?.to_rgba8();
    let mut resized = image::imageops::resize(
        &img,
        APP_ICON_ATLAS_DIM,
        APP_ICON_ATLAS_DIM,
        image::imageops::FilterType::Lanczos3,
    );
    let dim = APP_ICON_ATLAS_DIM as f32;
    let half = dim * 0.5;
    let radius = dim * (10.0 / 36.0);
    for y in 0..APP_ICON_ATLAS_DIM {
        for x in 0..APP_ICON_ATLAS_DIM {
            let px = (x as f32 + 0.5 - half).abs() - (half - radius);
            let py = (y as f32 + 0.5 - half).abs() - (half - radius);
            let ox = px.max(0.0);
            let oy = py.max(0.0);
            let dist = (ox * ox + oy * oy).sqrt() + px.max(py).min(0.0) - radius;
            let cov = (0.5 - dist).clamp(0.0, 1.0);
            if cov < 1.0 {
                let p = resized.get_pixel_mut(x, y);
                p[3] = ((p[3] as f32) * cov).round() as u8;
            }
        }
    }
    Some((APP_ICON_ATLAS_DIM, APP_ICON_ATLAS_DIM, resized.into_raw()))
}

#[inline]
fn fast_out_slow_in(t: f32) -> f32 {
    let x = t.clamp(0.0, 1.0);
    // Smooth cubic ease mirroring FastOutSlowInEasing closely.
    if x < 0.5 {
        4.0 * x * x * x
    } else {
        1.0 - (-2.0 * x + 2.0).powi(3) / 2.0
    }
}

#[inline]
fn lerp_rgb24(a: u32, b: u32, t: f32) -> u32 {
    let k = t.clamp(0.0, 1.0);
    let ch = |shift: u32| -> u32 {
        let ca = ((a >> shift) & 0xFF) as f32;
        let cb = ((b >> shift) & 0xFF) as f32;
        (ca + (cb - ca) * k).round().clamp(0.0, 255.0) as u32
    };
    (ch(16) << 16) | (ch(8) << 8) | ch(0)
}

#[derive(Debug, Clone, Copy)]
struct ColorAnim {
    from_base: u32,
    from_pri: u32,
    from_sec: u32,
    from_hi: u32,
    from_seed: f32,
    to_preset: crate::model::BackdropPreset,
    progress: f32,
}

impl ColorAnim {
    fn new(preset: crate::model::BackdropPreset) -> Self {
        Self {
            from_base: preset.base_hex(),
            from_pri: preset.primary_hex(),
            from_sec: preset.secondary_hex(),
            from_hi: preset.highlight_hex(),
            from_seed: preset.seed(),
            to_preset: preset,
            progress: 1.0,
        }
    }

    fn set_target(&mut self, next: crate::model::BackdropPreset) {
        if next == self.to_preset {
            return;
        }
        let (b, p, s, h, sd) = self.eval();
        self.from_base = b;
        self.from_pri = p;
        self.from_sec = s;
        self.from_hi = h;
        self.from_seed = sd;
        self.to_preset = next;
        self.progress = 0.0;
    }

    fn step(&mut self, dt: f32) -> bool {
        if self.progress < 1.0 {
            self.progress = (self.progress + dt / 0.52).min(1.0);
            true
        } else {
            false
        }
    }

    fn eval(&self) -> (u32, u32, u32, u32, f32) {
        let e = fast_out_slow_in(self.progress);
        (
            lerp_rgb24(self.from_base, self.to_preset.base_hex(), e),
            lerp_rgb24(self.from_pri, self.to_preset.primary_hex(), e),
            lerp_rgb24(self.from_sec, self.to_preset.secondary_hex(), e),
            lerp_rgb24(self.from_hi, self.to_preset.highlight_hex(), e),
            self.from_seed + (self.to_preset.seed() - self.from_seed) * e,
        )
    }
}

struct AstatApp {
    /// Kept alive for the full lifetime of the app so the engine's Tokio handle stays valid.
    _rt: Runtime,
    engine: CitrusCoreEngine,
    state_rx: watch::Receiver<Arc<VpnUiState>>,
    proxy: EventLoopProxy<AppEvent>,
    tray: Option<Arc<SystemTrayHandle>>,
    start_minimized: bool,
    is_hidden_to_tray: bool,
    exiting_app: bool,
    last_visual_digest: VisualStateDigest,
    sparkline_anim_until: Option<Instant>,
    window: Option<Arc<Window>>,
    renderer: Option<LiquidGlassRenderer>,
    app_icon_rgba: Option<(u32, u32, Vec<u8>)>,
    app_icon_uv: Option<[f32; 4]>,
    app_icon_atlas_gen: u64,
    draw_list: DrawList,
    ui: UiWidgetState,

    // Window & timing
    last_frame_instant: Instant,
    last_interaction_instant: Instant,
    last_resize_instant: Option<Instant>,
    is_minimized: bool,
    window_shown: bool,
    is_focused: bool,
    is_occluded: bool,
    cached_cards: std::collections::HashMap<(AstatTab, u32, u32, u32), TabCards>,
    force_lite_override: bool,
    show_diagnostics: bool,
    fps_ema: f32,
    frametime_ms_ema: f32,
    ram_mb_cached: u64,
    last_ram_poll: Instant,
    next_idle_redraw: Instant,
    time_sec: f32,

    // Input state
    modifiers: ModifiersState,
    last_applied_cursor: CursorKind,

    // Transitions & springs
    pointer_spring: Spring2D,
    pointer_active_spring: Spring1D,
    orb_pull_spring: Spring2D,
    orb_scale_spring: Spring1D,
    orb_hover_spring: Spring1D,
    orb_press_spring: Spring1D,
    connect_mix_spring: Spring1D,
    connecting_pulse_spring: Spring1D,
    drawer_spring: Spring1D,
    home_alpha_spring: Spring1D,
    hue_spring: Spring1D,
    intensity_spring: Spring1D,
    flute_spring: Spring1D,
    pointer_initialized: bool,

    // Connected 5s temporary emerald tint
    last_vpn_status: VpnStatus,
    connected_green_until: Option<Instant>,

    // Transient reset timers
    status_notice_clear_at: Option<(String, Instant)>,
    uri_copied_clear_at: Option<Instant>,
    diag_copied_clear_at: Option<Instant>,
    logs_copied_clear_at: Option<Instant>,

    // Card morph & tab crossfade (280ms)
    card_from_tab: AstatTab,
    card_to_tab: AstatTab,
    card_morph_progress: f32,

    // Preset color lerp (520ms) & two-phase 3D shape dissolve (460ms)
    color_anim: ColorAnim,
    shape_from: BackdropShape,
    shape_to: BackdropShape,
    shape_progress: f32,
}

impl AstatApp {
    fn new(rt: Runtime, proxy: EventLoopProxy<AppEvent>, start_minimized: bool) -> Self {
        let engine = CitrusCoreEngine::start(rt.handle().clone());
        let state_rx = engine.subscribe_state();
        let now = Instant::now();
        let snap = engine.snapshot();
        let last_visual_digest = VisualStateDigest::from_state(&snap);

        let tray_proxy = proxy.clone();
        let tray = SystemTrayHandle::spawn(snap.status, move |cmd| {
            let ev = match cmd {
                TrayCommand::Open => AppEvent::RestoreFromTray,
                TrayCommand::ToggleConnect => AppEvent::ToggleConnectFromTray,
                TrayCommand::Exit => AppEvent::ExitFromTray,
            };
            let _ = tray_proxy.send_event(ev);
        })
        .map(Arc::new);

        // Push tray tooltip/menu updates immediately even when window is hidden (0 Hz UI loop).
        if let Some(ref tray_arc) = tray {
            let tray_sync = Arc::clone(tray_arc);
            let mut tray_rx = engine.subscribe_state();
            rt.spawn(async move {
                let mut prev = tray_rx.borrow().status;
                tray_sync.set_status(prev);
                while tray_rx.changed().await.is_ok() {
                    let cur = tray_rx.borrow_and_update().status;
                    if cur != prev {
                        prev = cur;
                        tray_sync.set_status(cur);
                    }
                }
            });
        }

        let start_hidden = start_minimized && tray.is_some();
        if start_hidden {
            engine.set_window_minimized(true);
        }

        Self {
            _rt: rt,
            engine,
            state_rx,
            proxy,
            tray,
            start_minimized: start_hidden,
            is_hidden_to_tray: start_hidden,
            exiting_app: false,
            last_visual_digest,
            sparkline_anim_until: None,
            window: None,
            renderer: None,
            app_icon_rgba: load_app_icon_rgba(),
            app_icon_uv: None,
            app_icon_atlas_gen: u64::MAX,
            draw_list: DrawList::with_capacity(2048),
            ui: UiWidgetState::new(),
            last_frame_instant: now,
            last_interaction_instant: now,
            last_resize_instant: None,
            is_minimized: false,
            window_shown: false,
            is_focused: true,
            is_occluded: false,
            cached_cards: std::collections::HashMap::with_capacity(8),
            force_lite_override: false,
            show_diagnostics: false,
            fps_ema: 60.0,
            frametime_ms_ema: 16.6,
            ram_mb_cached: query_working_set_mb(),
            last_ram_poll: now,
            next_idle_redraw: now,
            time_sec: 0.0,
            modifiers: ModifiersState::empty(),
            last_applied_cursor: CursorKind::Default,
            pointer_spring: Spring2D::new(0.0, 0.0, 150.0, 0.90),
            pointer_active_spring: Spring1D::new(0.3, 110.0, 0.95),
            orb_pull_spring: Spring2D::new(0.0, 0.0, 240.0, 0.90),
            orb_scale_spring: Spring1D::new(1.0, 300.0, 0.92),
            orb_hover_spring: Spring1D::new(0.0, 220.0, 0.92),
            orb_press_spring: Spring1D::new(0.0, 380.0, 0.92),
            connect_mix_spring: Spring1D::new(0.0, 22.0, 0.96),
            connecting_pulse_spring: Spring1D::new(0.0, 34.0, 0.95),
            drawer_spring: Spring1D::new(0.0, 380.0, 1.0),
            home_alpha_spring: Spring1D::new(1.0, 280.0, 0.94),
            hue_spring: Spring1D::new(snap.backdrop_hue_shift_deg, 180.0, 0.92),
            intensity_spring: Spring1D::new(snap.backdrop_intensity, 180.0, 0.92),
            flute_spring: Spring1D::new(snap.flute_strength, 180.0, 0.92),
            pointer_initialized: false,
            last_vpn_status: snap.status,
            connected_green_until: None,
            status_notice_clear_at: None,
            uri_copied_clear_at: None,
            diag_copied_clear_at: None,
            logs_copied_clear_at: None,
            card_from_tab: snap.active_tab,
            card_to_tab: snap.active_tab,
            card_morph_progress: 1.0,
            color_anim: ColorAnim::new(snap.backdrop_preset),
            shape_from: snap.backdrop_shape,
            shape_to: snap.backdrop_shape,
            shape_progress: 1.0,
        }
    }

    fn touch_interaction(&mut self) {
        self.last_interaction_instant = Instant::now();
    }

    fn is_actively_animating(&self, vpn: &VpnUiState) -> bool {
        let now = Instant::now();
        let since_input = now.duration_since(self.last_interaction_instant).as_secs_f32();
        let resizing_recent = self
            .last_resize_instant
            .is_some_and(|t| now.duration_since(t) < Duration::from_millis(250));
        let green_active = self.connected_green_until.is_some_and(|u| now < u);
        let sparkline_active = self.sparkline_anim_until.is_some_and(|u| now < u);
        since_input < IDLE_ENTER_SEC
            || resizing_recent
            || green_active
            || sparkline_active
            || vpn.status == VpnStatus::Connecting
            || vpn.is_node_picker_open
            || self.ui.orb_hovered
            || self.ui.orb_pressed
            || self.ui.active_drag.is_some()
            || self.ui.any_animating
            || self.card_morph_progress < 0.999
            || self.shape_progress < 0.999
            || self.color_anim.progress < 0.999
            || (self.drawer_spring.value() - self.drawer_spring.target).abs() > 0.002
            || (self.home_alpha_spring.value() - self.home_alpha_spring.target).abs() > 0.002
            || (self.nav_capsule_delta() > 0.002)
            || (self.connect_mix_spring.value() - self.connect_mix_spring.target).abs() > 0.002
            || (self.connecting_pulse_spring.value() - self.connecting_pulse_spring.target).abs() > 0.002
            || (self.hue_spring.value() - self.hue_spring.target).abs() > 0.02
            || (self.intensity_spring.value() - self.intensity_spring.target).abs() > 0.002
            || (self.flute_spring.value() - self.flute_spring.target).abs() > 0.002
            || (self.orb_scale_spring.value() - self.orb_scale_spring.target).abs() > 0.001
            || (self.orb_hover_spring.value() - self.orb_hover_spring.target).abs() > 0.002
            || (self.orb_press_spring.value() - self.orb_press_spring.target).abs() > 0.002
            || (self.orb_pull_spring.x() - self.orb_pull_spring.sx.target).abs() > 0.05
            || (self.orb_pull_spring.y() - self.orb_pull_spring.sy.target).abs() > 0.05
            || (self.pointer_active_spring.value() - self.pointer_active_spring.target).abs() > 0.002
            || (self.ui.pointer_inside
                && ((self.pointer_spring.x() - self.pointer_spring.sx.target).abs() > 0.25
                    || (self.pointer_spring.y() - self.pointer_spring.sy.target).abs() > 0.25))
    }

    fn nav_capsule_delta(&self) -> f32 {
        (self.ui.nav_capsule_spring.value() - self.ui.nav_capsule_spring.target).abs()
    }

    fn sync_engine_timers(&mut self, vpn: &VpnUiState) {
        let now = Instant::now();
        if vpn.status != self.last_vpn_status {
            if vpn.status == VpnStatus::Connected {
                self.connected_green_until =
                    Some(now + Duration::from_secs_f32(CONNECTED_GREEN_DURATION_SEC));
            } else {
                self.connected_green_until = None;
            }
            self.last_vpn_status = vpn.status;
            self.touch_interaction();
        }
        if let Some(until) = self.connected_green_until
            && now >= until
        {
            self.connected_green_until = None;
        }

        if vpn.status == VpnStatus::Connected && vpn.connected_since_sec > 0 {
            let epoch_sec = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            self.ui.elapsed_sec = (epoch_sec - vpn.connected_since_sec).max(0) as u64;
        } else {
            self.ui.elapsed_sec = 0;
        }

        // Transient notice auto-clear timers matching LiquidVpnScreen.kt.
        if let Some(ref notice) = vpn.status_notice {
            match &self.status_notice_clear_at {
                Some((prev, when)) if prev == notice => {
                    if now >= *when {
                        self.status_notice_clear_at = None;
                        self.engine.update_ui(|s| s.status_notice = None);
                    }
                }
                _ => {
                    self.status_notice_clear_at =
                        Some((notice.clone(), now + Duration::from_millis(2800)));
                }
            }
        } else {
            self.status_notice_clear_at = None;
        }

        if vpn.uri_copied_id.is_some() {
            match self.uri_copied_clear_at {
                Some(when) if now >= when => {
                    self.uri_copied_clear_at = None;
                    self.engine.update_ui(|s| s.uri_copied_id = None);
                }
                None => self.uri_copied_clear_at = Some(now + Duration::from_millis(1600)),
                _ => {}
            }
        } else {
            self.uri_copied_clear_at = None;
        }

        if vpn.diag_copied {
            match self.diag_copied_clear_at {
                Some(when) if now >= when => {
                    self.diag_copied_clear_at = None;
                    self.engine.update_ui(|s| s.diag_copied = false);
                }
                None => self.diag_copied_clear_at = Some(now + Duration::from_millis(1800)),
                _ => {}
            }
        } else {
            self.diag_copied_clear_at = None;
        }

        if vpn.logs_copied {
            match self.logs_copied_clear_at {
                Some(when) if now >= when => {
                    self.logs_copied_clear_at = None;
                    self.engine.update_ui(|s| s.logs_copied = false);
                }
                None => self.logs_copied_clear_at = Some(now + Duration::from_millis(1800)),
                _ => {}
            }
        } else {
            self.logs_copied_clear_at = None;
        }
    }

    fn toggle_setting_and_maybe_restart<F>(&self, f: F, requires_restart: bool)
    where
        F: FnOnce(&mut VpnUiState) + Send + 'static,
    {
        self.engine.update_and_maybe_restart(f, requires_restart);
    }

    fn hide_to_tray(&mut self) {
        if let Some(ref w) = self.window {
            hide_for_window(w);
        }
        self.is_hidden_to_tray = true;
        self.is_minimized = true;
        self.engine.set_window_minimized(true);
    }

    fn ensure_renderer(&mut self) -> bool {
        if self.renderer.is_some() {
            return true;
        }
        let Some(window) = self.window.clone() else {
            return false;
        };
        match LiquidGlassRenderer::new(window) {
            Ok(r) => {
                if r.auto_lite_mode() {
                    tracing::info!(
                        "Weak/software adapter detected; enabling Lite mode automatically"
                    );
                }
                self.renderer = Some(r);
                true
            }
            Err(err) => {
                tracing::error!("Failed to initialize GPU renderer: {err}");
                false
            }
        }
    }

    fn restore_from_tray(&mut self, event_loop: &ActiveEventLoop) {
        self.is_hidden_to_tray = false;
        self.is_minimized = false;
        self.engine.set_window_minimized(false);
        if !self.ensure_renderer() {
            self.shutdown_and_exit(event_loop);
            return;
        }
        if let Some(ref w) = self.window {
            restore_and_focus_for_window(w);
            let sz = w.inner_size();
            if sz.width > 0
                && sz.height > 0
                && let Some(ref mut r) = self.renderer
            {
                r.resize(sz.width, sz.height);
            }
            w.request_redraw();
        }
        self.touch_interaction();
    }

    fn request_hide_or_exit(&mut self, event_loop: &ActiveEventLoop) {
        if self.tray.is_some() && !self.exiting_app {
            self.hide_to_tray();
        } else {
            self.shutdown_and_exit(event_loop);
        }
    }

    fn shutdown_and_exit(&mut self, event_loop: &ActiveEventLoop) {
        self.exiting_app = true;
        if let Some(tray) = self.tray.take() {
            tray.shutdown();
        }
        self.engine.shutdown();
        event_loop.exit();
    }

    fn open_file_dialog_fallback(&mut self, purpose: FileDialogPurpose) {
        match purpose {
            FileDialogPurpose::ExportBackup => {
                self.ui.backup_passphrase.clear();
                self.ui.input_mut(InputId::BackupPassphrase).clear();
                self.ui.modal = ActiveModal::BackupPassphrase {
                    exporting: true,
                    path: None,
                };
                self.ui.focused_input = Some(InputId::BackupPassphrase);
            }
            FileDialogPurpose::ImportBackup => {
                self.ui.backup_passphrase.clear();
                self.ui.input_mut(InputId::BackupPassphrase).clear();
                self.ui.modal = ActiveModal::BackupPassphrase {
                    exporting: false,
                    path: None,
                };
                self.ui.focused_input = Some(InputId::BackupPassphrase);
            }
            FileDialogPurpose::ImportQrImage | FileDialogPurpose::ExportQrPng => {
                let default_name = match purpose {
                    FileDialogPurpose::ImportQrImage => String::new(),
                    FileDialogPurpose::ExportQrPng => "astat-node-qr.png".into(),
                    _ => String::new(),
                };
                self.ui.file_path_input = default_name.clone();
                self.ui
                    .input_mut(InputId::FilePathPrompt)
                    .sync_external(&default_name);
                self.ui.modal = ActiveModal::FilePathPrompt {
                    purpose,
                    default_name,
                };
                self.ui.focused_input = Some(InputId::FilePathPrompt);
            }
        }
    }

    fn launch_native_file_dialog(&mut self, purpose: FileDialogPurpose) {
        let proxy = self.proxy.clone();
        let started = file_dialog::open_async(purpose, move |p, result| {
            let _ = proxy.send_event(AppEvent::FileDialogFinished { purpose: p, result });
        });
        if !started {
            tracing::warn!("Could not launch native file dialog for {purpose:?}; opening fallback");
            self.open_file_dialog_fallback(purpose);
        }
    }

    fn handle_file_dialog_result(&mut self, purpose: FileDialogPurpose, result: FileDialogResult) {
        self.touch_interaction();
        match result {
            FileDialogResult::Cancelled => {}
            FileDialogResult::Unavailable(reason) => {
                tracing::warn!("Native file dialog unavailable ({reason}); using fallback modal");
                self.open_file_dialog_fallback(purpose);
            }
            FileDialogResult::Selected(path) => match purpose {
                FileDialogPurpose::ImportQrImage => {
                    self.engine.import_qr_from_file(path);
                    self.ui.modal = ActiveModal::None;
                    self.ui.focused_input = None;
                }
                FileDialogPurpose::ExportQrPng => {
                    let uri = self.ui.qr_export_uri.clone().unwrap_or_default();
                    if !uri.is_empty() {
                        self.engine.export_qr_png(uri, path);
                    }
                    self.ui.modal = ActiveModal::None;
                    self.ui.focused_input = None;
                }
                FileDialogPurpose::ExportBackup => {
                    let pstr = path.display().to_string();
                    self.ui.file_path_input = pstr.clone();
                    self.ui.input_mut(InputId::FilePathPrompt).sync_external(&pstr);
                    self.ui.backup_passphrase.clear();
                    self.ui.input_mut(InputId::BackupPassphrase).clear();
                    self.ui.modal = ActiveModal::BackupPassphrase {
                        exporting: true,
                        path: Some(path),
                    };
                    self.ui.focused_input = Some(InputId::BackupPassphrase);
                }
                FileDialogPurpose::ImportBackup => {
                    let pstr = path.display().to_string();
                    self.ui.file_path_input = pstr.clone();
                    self.ui.input_mut(InputId::FilePathPrompt).sync_external(&pstr);
                    self.ui.backup_passphrase.clear();
                    self.ui.input_mut(InputId::BackupPassphrase).clear();
                    self.ui.modal = ActiveModal::BackupPassphrase {
                        exporting: false,
                        path: Some(path),
                    };
                    self.ui.focused_input = Some(InputId::BackupPassphrase);
                }
            },
        }
    }

    fn dispatch_action(&mut self, action: UiAction, event_loop: &ActiveEventLoop) {
        self.touch_interaction();
        match action {
            UiAction::NoOp => {}
            UiAction::MinimizeWindow => {
                if let Some(ref w) = self.window {
                    minimize_animated_for_window(w);
                }
            }
            UiAction::CloseWindow => {
                self.request_hide_or_exit(event_loop);
            }
            UiAction::ToggleDiagnostics => {
                self.show_diagnostics = !self.show_diagnostics;
            }
            UiAction::SwitchTab(tab) => {
                self.ui.focused_input = None;
                self.engine.update_ui(move |s| {
                    s.active_tab = tab;
                    s.is_node_picker_open = false;
                });
            }
            UiAction::DismissNotice => {
                self.engine.update_ui(|s| s.status_notice = None);
            }
            UiAction::ClearToastCopied => {
                self.engine.update_ui(|s| {
                    s.uri_copied_id = None;
                    s.diag_copied = false;
                    s.logs_copied = false;
                });
            }
            UiAction::ToggleConnect => self.engine.toggle_connect(),
            UiAction::Connect => self.engine.connect(),
            UiAction::Disconnect => self.engine.disconnect(),
            UiAction::AutoFixPickFastest => {
                self.engine.switch_to_auto(None);
                self.engine.ping_all_nodes();
            }
            UiAction::SwitchToAuto(goal) => self.engine.switch_to_auto(goal),
            UiAction::SetAutoGoal(goal) => self.engine.set_auto_goal(goal),
            UiAction::ToggleNodePicker => {
                self.engine
                    .update_ui(|s| s.is_node_picker_open = !s.is_node_picker_open);
            }
            UiAction::SetNodePickerOpen(open) => {
                self.engine.update_ui(move |s| s.is_node_picker_open = open);
            }
            UiAction::SetHomeDrawerSearch(v) => {
                self.engine.update_ui(move |s| s.home_drawer_search = v);
            }
            UiAction::SelectNode { node_id, auto_connect } => {
                self.engine.select_node(node_id, auto_connect);
            }
            UiAction::InspectNode(id) => {
                self.engine.update_ui(move |s| s.inspected_node_id = id);
            }
            UiAction::ToggleFavorite(id) => self.engine.toggle_favorite(id),
            UiAction::DeleteNode(id) => self.engine.delete_node(id),
            UiAction::CopyNodeUri(id) => self.engine.copy_node_uri(&id),
            UiAction::SetRoutingMode(m) => self.engine.set_routing_mode(m),
            UiAction::SetConnectionMode(m) => self.engine.set_connection_mode(m),
            UiAction::ToggleTunMode => {
                let next = if self.engine.snapshot().connection_mode == ConnectionMode::VpnTun {
                    ConnectionMode::SystemProxy
                } else {
                    ConnectionMode::VpnTun
                };
                self.engine.set_connection_mode(next);
            }
            UiAction::ToggleSmartRouting => {
                let next = if self.engine.snapshot().routing_mode == RoutingMode::AllExceptRu {
                    RoutingMode::Global
                } else {
                    RoutingMode::AllExceptRu
                };
                self.engine.set_routing_mode(next);
            }
            UiAction::ToggleZapret => self.engine.toggle_zapret(),
            UiAction::FetchExitIp => self.engine.fetch_exit_ip(),
            UiAction::ToggleRevealExitIp => {
                self.engine
                    .update_ui(|s| s.exit_ip_revealed = !s.exit_ip_revealed);
            }
            UiAction::RefreshSubscription(id) => self.engine.refresh_subscription(id),
            UiAction::RefreshAllSubscriptions => {
                let ids: Vec<String> = self
                    .engine
                    .snapshot()
                    .subscriptions
                    .iter()
                    .map(|s| s.id.clone())
                    .collect();
                for id in ids {
                    self.engine.refresh_subscription(id);
                }
            }
            UiAction::DeleteSubscription(id) => self.engine.delete_subscription(id),
            UiAction::ToggleImportForm => {
                self.engine
                    .update_ui(|s| s.show_import_form = !s.show_import_form);
            }
            UiAction::SetImportName(v) => {
                self.engine.update_ui(move |s| s.import_name = v);
            }
            UiAction::SetImportValue(v) => {
                self.engine.update_ui(move |s| s.import_value = v);
            }
            UiAction::SubmitImport => self.engine.submit_import(),
            UiAction::ImportFromClipboard => self.engine.import_from_clipboard(),
            UiAction::OpenImportQrDialog => {
                self.launch_native_file_dialog(FileDialogPurpose::ImportQrImage);
            }
            UiAction::ImportQrFile(path) => {
                self.engine.import_qr_from_file(path);
                self.ui.modal = ActiveModal::None;
                self.ui.focused_input = None;
            }
            UiAction::ShowNodeQr(node_id) => {
                let snap = self.engine.snapshot();
                if let Some(node) = snap.nodes.iter().find(|n| n.id == node_id) {
                    let uri = node
                        .raw_uri
                        .clone()
                        .unwrap_or_else(|| format!("{}://{}", node.protocol_kind, node.endpoint));
                    self.ui.qr_export_uri = Some(uri.clone());
                    self.ui.selected_qr_node_id = Some(node.id.clone());
                    self.ui.modal = ActiveModal::QrCode {
                        node_id: node.id.clone(),
                        title: format!("{} · {}", node.country, node.city),
                        uri,
                    };
                }
            }
            UiAction::ExportQrPng { content, dest } => {
                self.engine.export_qr_png(content, dest);
                self.ui.modal = ActiveModal::None;
                self.ui.focused_input = None;
            }
            UiAction::SetNodeSearch(v) => self.engine.update_ui(move |s| s.node_search = v),
            UiAction::SetNodeFilterSub(id) => {
                self.engine.update_ui(move |s| s.node_filter_sub_id = id);
            }
            UiAction::ToggleOnlyFavorites => {
                self.engine
                    .update_ui(|s| s.only_favorites = !s.only_favorites);
            }
            UiAction::SetNodeHealthFilter(f) => {
                self.engine.update_ui(move |s| s.node_health_filter = f);
            }
            UiAction::SetNodeSort(sort) => self.engine.update_ui(move |s| s.node_sort = sort),
            UiAction::PingAllNodes => self.engine.ping_all_nodes(),
            UiAction::SelectZapretPreset(id) => self.engine.select_zapret_preset(id),
            UiAction::SetBypassRightTab(t) => {
                self.engine.update_ui(move |s| {
                    s.bypass_right_tab = t;
                    s.show_app_picker = false;
                    s.show_pulse_drawer = false;
                });
            }
            UiAction::ToggleAppPicker => {
                let opening = !self.engine.snapshot().show_app_picker;
                self.engine.update_ui(move |s| {
                    s.show_app_picker = opening;
                    s.show_pulse_drawer = false;
                });
                if opening {
                    self.engine.refresh_running_apps();
                }
            }
            UiAction::RefreshRunningApps => self.engine.refresh_running_apps(),
            UiAction::SetAppPickerSearch(q) => {
                self.engine.update_ui(move |s| s.app_picker_search = q);
            }
            UiAction::SetProcessRule { exe_name, action } => {
                self.engine.set_process_rule(exe_name, action);
            }
            UiAction::RunPulseDiagnostic => {
                self.ui.modal = ActiveModal::Pulse;
                self.engine.run_pulse_diagnostic();
            }
            UiAction::TogglePulseDrawer => {
                if matches!(self.ui.modal, ActiveModal::Pulse) {
                    self.ui.modal = ActiveModal::None;
                    self.engine.update_ui(|s| s.show_pulse_drawer = false);
                } else {
                    self.ui.modal = ActiveModal::Pulse;
                    self.engine.update_ui(|s| {
                        s.show_pulse_drawer = true;
                        s.show_app_picker = false;
                    });
                }
            }
            UiAction::SetPulseDrawerOpen(open) => {
                self.ui.modal = if open {
                    ActiveModal::Pulse
                } else {
                    ActiveModal::None
                };
                self.engine.update_ui(move |s| s.show_pulse_drawer = open);
            }
            UiAction::CopyPulseReport => self.engine.copy_pulse_report(),
            UiAction::SetNewRuleValue(v) => {
                self.engine.update_ui(move |s| s.new_rule_value = v);
            }
            UiAction::SetNewRuleAction(a) => {
                self.engine.update_ui(move |s| s.new_rule_action = a);
            }
            UiAction::AddRule => self.engine.add_rule(),
            UiAction::ToggleRule(id) => self.engine.toggle_rule(id),
            UiAction::RemoveRule(id) => self.engine.remove_rule(id),
            UiAction::AddQuickConnRule { conn, action } => {
                self.engine.add_quick_rule(&conn, action);
            }
            UiAction::CloseAllConnections => self.engine.close_all_connections(),
            UiAction::SetAdvancedSettings(v) => {
                self.engine.update_ui(move |s| s.advanced_settings = v);
            }
            UiAction::SetBackdropPreset(p) => {
                self.engine.set_backdrop_and_save(move |s| {
                    s.backdrop_preset = p;
                    s.backdrop_hue_shift_deg = 0.0;
                });
            }
            UiAction::SetBackdropShape(sh) => {
                self.engine.set_backdrop_and_save(move |s| s.backdrop_shape = sh);
            }
            UiAction::SetGraphicsMode(gm) => {
                self.force_lite_override = false;
                self.engine.set_graphics_mode(gm);
            }
            UiAction::ForceLiteMode => {
                self.force_lite_override = true;
                self.engine.set_graphics_mode(GraphicsMode::Lite);
            }
            UiAction::SetBackdropHueShift(h) => {
                let c = h.clamp(-180.0, 180.0);
                self.engine
                    .set_backdrop_and_save(move |s| s.backdrop_hue_shift_deg = c);
            }
            UiAction::SetBackdropIntensity(k) => {
                let c = k.clamp(0.45, 1.35);
                self.engine
                    .set_backdrop_and_save(move |s| s.backdrop_intensity = c);
            }
            UiAction::SetFluteStrength(f) => {
                let c = f.clamp(0.0, 1.0);
                self.engine
                    .set_backdrop_and_save(move |s| s.flute_strength = c);
            }
            UiAction::SetDnsPreset(p) => self.engine.set_dns_preset(p),
            UiAction::SetCustomDohUrl(u) => self.engine.set_custom_doh_url(u),
            UiAction::SetTunStack(st) => self.engine.set_tun_stack(st),
            UiAction::SetFingerprint(fp) => self.engine.set_fingerprint(fp),
            UiAction::ToggleFakeIp => {
                self.toggle_setting_and_maybe_restart(|s| s.fake_ip_enabled = !s.fake_ip_enabled, true);
            }
            UiAction::ToggleKillSwitch => {
                let next = !self.engine.snapshot().kill_switch_enabled;
                self.engine.set_kill_switch_enabled(next);
            }
            UiAction::ToggleAllowLanInKillSwitch => {
                let next = !self.engine.snapshot().allow_lan_in_kill_switch;
                self.engine.set_allow_lan_in_kill_switch(next);
            }
            UiAction::SetFixedMixedPort(p) => self.engine.set_fixed_mixed_port(p),
            UiAction::ToggleAllowLan => {
                let next = !self.engine.snapshot().allow_lan_enabled;
                self.engine.set_allow_lan_enabled(next);
            }
            UiAction::SetLanPort(p) => self.engine.set_lan_port(p),
            UiAction::ToggleShowLanPassword => {
                self.engine
                    .update_ui(|s| s.show_lan_password = !s.show_lan_password);
            }
            UiAction::CopyLanPassword => self.engine.copy_lan_password(),
            UiAction::RegenerateLanPassword => self.engine.regenerate_lan_password(),
            UiAction::ToggleFragment => {
                self.toggle_setting_and_maybe_restart(|s| s.fragment_enabled = !s.fragment_enabled, true);
            }
            UiAction::ToggleSingMux => {
                self.toggle_setting_and_maybe_restart(|s| s.sing_mux_enabled = !s.sing_mux_enabled, true);
            }
            UiAction::ToggleTransferCheck => {
                self.toggle_setting_and_maybe_restart(
                    |s| s.transfer_check_enabled = !s.transfer_check_enabled,
                    true,
                );
            }
            UiAction::OpenExportBackupDialog => {
                self.launch_native_file_dialog(FileDialogPurpose::ExportBackup);
            }
            UiAction::OpenImportBackupDialog => {
                self.launch_native_file_dialog(FileDialogPurpose::ImportBackup);
            }
            UiAction::ExportEncryptedBackup { dest, passphrase } => {
                self.engine.export_encrypted_backup(dest, passphrase);
                self.ui.backup_passphrase.clear();
                self.ui.input_mut(InputId::BackupPassphrase).clear();
                self.ui.modal = ActiveModal::None;
                self.ui.focused_input = None;
            }
            UiAction::ImportEncryptedBackup { src, passphrase } => {
                self.engine.import_encrypted_backup(src, passphrase);
                self.ui.backup_passphrase.clear();
                self.ui.input_mut(InputId::BackupPassphrase).clear();
                self.ui.modal = ActiveModal::None;
                self.ui.focused_input = None;
            }
            UiAction::ToggleAdblock => {
                self.toggle_setting_and_maybe_restart(|s| s.adblock_enabled = !s.adblock_enabled, true);
            }
            UiAction::ToggleRejectInsecureTls => {
                self.toggle_setting_and_maybe_restart(
                    |s| s.reject_insecure_tls = !s.reject_insecure_tls,
                    true,
                );
            }
            UiAction::ToggleAllowInsecureHttpSubscriptions => {
                self.toggle_setting_and_maybe_restart(
                    |s| s.allow_insecure_http_subscriptions = !s.allow_insecure_http_subscriptions,
                    false,
                );
            }
            UiAction::ToggleAutoUpdateSubscriptions => {
                self.toggle_setting_and_maybe_restart(
                    |s| s.auto_update_subscriptions = !s.auto_update_subscriptions,
                    false,
                );
            }
            UiAction::ToggleAutoConnectOnStart => {
                self.toggle_setting_and_maybe_restart(
                    |s| s.auto_connect_on_start = !s.auto_connect_on_start,
                    false,
                );
            }
            UiAction::ToggleAutoStartWindows => self.engine.toggle_autostart_windows(),
            UiAction::ToggleAutoFastest => {
                self.toggle_setting_and_maybe_restart(
                    |s| s.auto_fastest_enabled = !s.auto_fastest_enabled,
                    true,
                );
            }
            UiAction::CopyDiagnosticsReport => self.engine.copy_diagnostics_report(),
            UiAction::CheckOrOpenUpdates => {
                if self.engine.snapshot().update_available_tag.is_some() {
                    self.engine.open_latest_release();
                } else {
                    self.engine.check_for_updates();
                }
            }
            UiAction::ToggleLogsDrawer => {
                if matches!(self.ui.modal, ActiveModal::Logs) {
                    self.ui.modal = ActiveModal::None;
                    self.engine.update_ui(|s| s.show_logs_drawer = false);
                } else {
                    self.ui.modal = ActiveModal::Logs;
                    self.engine.update_ui(|s| s.show_logs_drawer = true);
                }
            }
            UiAction::SetLogsDrawerOpen(open) => {
                self.ui.modal = if open {
                    ActiveModal::Logs
                } else {
                    ActiveModal::None
                };
                self.engine.update_ui(move |s| s.show_logs_drawer = open);
            }
            UiAction::SetLogFilter(f) => self.engine.update_ui(move |s| s.log_filter = f),
            UiAction::SetLogSearch(q) => self.engine.update_ui(move |s| s.log_search = q),
            UiAction::CopyFilteredLogs => self.engine.copy_filtered_logs(),
            UiAction::ClearLogs => self.engine.update_ui(|s| s.logs.clear()),
            UiAction::FocusInput(id) => {
                self.ui.focused_input = Some(id);
                self.ui.caret_blink_sec = 0.0;
            }
            UiAction::CloseAllModals => {
                self.ui.modal = ActiveModal::None;
                self.ui.focused_input = None;
                self.engine.update_ui(|s| {
                    s.show_logs_drawer = false;
                    s.show_pulse_drawer = false;
                });
            }
            UiAction::OpenFileDialog { purpose } => {
                self.launch_native_file_dialog(purpose);
            }
            UiAction::ProceedToBackupPassphrase { exporting, path } => {
                let pstr = path.display().to_string();
                self.ui.file_path_input = pstr.clone();
                self.ui.input_mut(InputId::FilePathPrompt).sync_external(&pstr);
                self.ui.backup_passphrase.clear();
                self.ui.input_mut(InputId::BackupPassphrase).clear();
                self.ui.modal = ActiveModal::BackupPassphrase {
                    exporting,
                    path: Some(path),
                };
                self.ui.focused_input = Some(InputId::BackupPassphrase);
            }
            UiAction::CopyText(txt) => {
                if storage::copy_to_clipboard(&txt, false) {
                    self.engine
                        .update_ui(|s| s.status_notice = Some("Скопировано в буфер обмена".into()));
                }
            }
        }
    }

    fn apply_slider_drag(&mut self, drag_id: DragId, track_x: f32, track_w: f32, px: f32) {
        let frac = ((px - track_x) / track_w.max(1.0)).clamp(0.0, 1.0);
        match drag_id {
            DragId::SliderHueShift => {
                let deg = -180.0 + frac * 360.0;
                self.engine
                    .set_backdrop_and_save(move |s| s.backdrop_hue_shift_deg = deg);
            }
            DragId::SliderBackdropIntensity => {
                let val = 0.45 + frac * 0.90;
                self.engine
                    .set_backdrop_and_save(move |s| s.backdrop_intensity = val);
            }
            DragId::SliderFluteStrength => {
                self.engine
                    .set_backdrop_and_save(move |s| s.flute_strength = frac);
            }
        }
    }

    fn sync_input_to_state(&mut self, id: InputId) {
        let text = self.ui.input_mut(id).text.clone();
        match id {
            InputId::HomeDrawerSearch => {
                self.engine.update_ui(move |s| s.home_drawer_search = text);
            }
            InputId::ServerSearch => {
                self.engine.update_ui(move |s| s.node_search = text);
            }
            InputId::ImportName => {
                self.engine.update_ui(move |s| s.import_name = text);
            }
            InputId::ImportValue => {
                self.engine.update_ui(move |s| s.import_value = text);
            }
            InputId::NewRuleValue => {
                self.engine.update_ui(move |s| s.new_rule_value = text);
            }
            InputId::AppPickerSearch => {
                self.engine.update_ui(move |s| s.app_picker_search = text);
            }
            InputId::LogSearch => {
                self.engine.update_ui(move |s| s.log_search = text);
            }
            InputId::BackupPassphrase => {
                self.ui.backup_passphrase = text;
            }
            InputId::FilePathPrompt => {
                self.ui.file_path_input = text;
            }
            InputId::CustomDohUrl | InputId::FixedMixedPort | InputId::LanPort => {
                // Committed on Enter or Apply button so partial input doesn't flap core.
            }
        }
    }

    fn render_frame(&mut self) {
        let Some(window) = self.window.clone() else {
            return;
        };
        let Some(mut renderer) = self.renderer.take() else {
            return;
        };
        let size = window.inner_size();
        if size.width == 0 || size.height == 0 {
            self.renderer = Some(renderer);
            return;
        }
        let scale = window.scale_factor() as f32;
        let width_px = size.width as f32;
        let height_px = size.height as f32;

        let now = Instant::now();
        let raw_dt = now.duration_since(self.last_frame_instant).as_secs_f32();
        self.last_frame_instant = now;
        let dt = raw_dt.clamp(0.001, 0.05);
        self.time_sec += dt;

        // Smooth FPS / frametime telemetry (for F3 overlay).
        let inst_fps = (1.0 / raw_dt.max(0.001)).min(480.0);
        self.fps_ema += (inst_fps - self.fps_ema) * 0.12;
        self.frametime_ms_ema += (raw_dt * 1000.0 - self.frametime_ms_ema) * 0.12;
        if now.duration_since(self.last_ram_poll) >= Duration::from_secs(1) {
            self.ram_mb_cached = query_working_set_mb();
            self.last_ram_poll = now;
        }

        let vpn = self.state_rx.borrow().clone();
        self.sync_engine_timers(&vpn);

        // Update preset color lerp (520ms).
        self.color_anim.set_target(vpn.backdrop_preset);
        self.color_anim.step(dt);
        let (bg_base, bg_pri, bg_sec, bg_hi, bg_seed) = self.color_anim.eval();

        // Update two-phase 3D backdrop shape transition (460ms).
        if vpn.backdrop_shape != self.shape_to {
            let cur = evaluate_shape_transition(
                self.shape_from.shader_index(),
                self.shape_to.shader_index(),
                self.shape_progress,
                0.22,
                0.93,
            );
            self.shape_from = BackdropShape::ALL
                .into_iter()
                .find(|sh| (sh.shader_index() - cur.shape_id).abs() < 0.1)
                .unwrap_or(self.shape_to);
            self.shape_to = vpn.backdrop_shape;
            self.shape_progress = 0.0;
        }
        if self.shape_progress < 1.0 {
            self.shape_progress = (self.shape_progress + dt / 0.46).min(1.0);
            if self.shape_progress >= 1.0 {
                self.shape_from = self.shape_to;
            }
        }
        let shape_frame = evaluate_shape_transition(
            self.shape_from.shader_index(),
            self.shape_to.shader_index(),
            fast_out_slow_in(self.shape_progress),
            0.22,
            0.93,
        );

        // Update card morph transition (280ms).
        if vpn.active_tab != self.card_to_tab {
            self.card_from_tab = self.card_to_tab;
            self.card_to_tab = vpn.active_tab;
            self.card_morph_progress = 0.0;
        }
        if self.card_morph_progress < 1.0 {
            self.card_morph_progress = (self.card_morph_progress + dt / 0.28).min(1.0);
            if self.card_morph_progress >= 1.0 {
                self.card_from_tab = self.card_to_tab;
            }
        }
        let morph_eased = fast_out_slow_in(self.card_morph_progress);

        // Initialize pointer spring near hero sculpture on first valid size.
        if !self.pointer_initialized && width_px > 10.0 && height_px > 10.0 {
            self.pointer_spring.snap_to(width_px * 0.62, height_px * 0.36);
            self.pointer_initialized = true;
        }

        // Advance serene damped optical springs.
        let target_px = if self.ui.pointer_inside {
            self.ui.pointer_x
        } else {
            width_px * (0.62 + 0.04 * (self.time_sec * 0.25).sin())
        };
        let target_py = if self.ui.pointer_inside {
            self.ui.pointer_y
        } else {
            height_px * (0.36 + 0.03 * (self.time_sec * 0.22).cos())
        };
        self.pointer_spring.set_target(target_px, target_py);
        self.pointer_spring.step(dt);
        self.pointer_active_spring.target = if self.ui.pointer_inside { 1.0 } else { 0.30 };
        self.pointer_active_spring.step(dt);

        let green_on = self.connected_green_until.is_some_and(|u| now < u);
        self.connect_mix_spring.target = if green_on { 1.0 } else { 0.0 };
        self.connect_mix_spring.step(dt);
        self.connecting_pulse_spring.target = if vpn.status == VpnStatus::Connecting {
            1.0
        } else {
            0.0
        };
        self.connecting_pulse_spring.step(dt);

        self.drawer_spring.target = if vpn.is_node_picker_open && vpn.active_tab == AstatTab::Home {
            1.0
        } else {
            0.0
        };
        self.drawer_spring.step(dt);

        self.home_alpha_spring.target = if vpn.active_tab == AstatTab::Home {
            1.0
        } else {
            0.0
        };
        self.home_alpha_spring.step(dt);

        self.hue_spring.target = vpn.backdrop_hue_shift_deg;
        self.hue_spring.step(dt);
        self.intensity_spring.target = vpn.backdrop_intensity;
        self.intensity_spring.step(dt);
        self.flute_spring.target = vpn.flute_strength;
        self.flute_spring.step(dt);

        let tab_idx = match vpn.active_tab {
            AstatTab::Home => 0.0,
            AstatTab::Servers => 1.0,
            AstatTab::Bypass => 2.0,
            AstatTab::Settings => 3.0,
        };
        self.ui.nav_capsule_spring.target = tab_idx;
        self.ui.nav_capsule_spring.step(dt);

        // Compute layout via cached taffy results & interpolate between `from` and `to` tab cards.
        let (wk, hk, sk) = (width_px.to_bits(), height_px.to_bits(), scale.to_bits());
        if self.cached_cards.len() > 4 {
            self.cached_cards
                .retain(|&(_, w, h, s), _| w == wk && h == hk && s == sk);
        }
        let from_cards = *self
            .cached_cards
            .entry((self.card_from_tab, wk, hk, sk))
            .or_insert_with(|| compute_tab_cards(self.card_from_tab, width_px, height_px, scale));
        let to_cards = *self
            .cached_cards
            .entry((self.card_to_tab, wk, hk, sk))
            .or_insert_with(|| compute_tab_cards(self.card_to_tab, width_px, height_px, scale));
        let morph_cards = TabCards::lerp(from_cards, to_cards, morph_eased);
        let home_cards = *self
            .cached_cards
            .entry((AstatTab::Home, wk, hk, sk))
            .or_insert_with(|| compute_tab_cards(AstatTab::Home, width_px, height_px, scale));

        let home_alpha = self.home_alpha_spring.value().clamp(0.0, 1.0);
        let drawer_open = self.drawer_spring.value().clamp(0.0, 1.0);

        // Update Connect Orb magnetic pull & scale springs.
        let s = scale.max(0.5);
        let orb_base_cx = (home_cards.c0.right() - (126.0 * s).round()).round();
        let orb_base_cy = (home_cards.c0.cy - (16.0 * s).round()).round();
        let orb_base_r = (70.0 * s).round();
        let dx_orb = self.pointer_spring.x() - orb_base_cx;
        let dy_orb = self.pointer_spring.y() - orb_base_cy;
        let dist_orb = (dx_orb * dx_orb + dy_orb * dy_orb).sqrt();
        let max_pull = 2.0 * s;
        let pull_w = if self.ui.pointer_inside && dist_orb < orb_base_r * 2.1 {
            (1.0 - dist_orb / (orb_base_r * 2.1)).clamp(0.0, 1.0)
        } else {
            0.0
        };
        self.orb_pull_spring.set_target(
            (dx_orb * 0.025 * pull_w).clamp(-max_pull, max_pull),
            (dy_orb * 0.025 * pull_w).clamp(-max_pull, max_pull),
        );
        self.orb_pull_spring.step(dt);
        self.orb_hover_spring.target = if self.ui.orb_hovered { 1.0 } else { 0.0 };
        self.orb_hover_spring.step(dt);
        self.orb_press_spring.target = if self.ui.orb_pressed { 1.0 } else { 0.0 };
        self.orb_press_spring.step(dt);

        let target_orb_scale = if self.ui.orb_pressed {
            0.985
        } else if self.ui.orb_hovered {
            1.008
        } else if vpn.status == VpnStatus::Connected {
            1.004 + 0.003 * (self.time_sec * 1.8).sin()
        } else {
            1.0
        };
        self.orb_scale_spring.target = target_orb_scale;
        self.orb_scale_spring.step(dt);

        let (orb_rect, node_pill_rect, drawer_rect) = home::compute_home_glass_geometry(
            &home_cards,
            scale,
            drawer_open,
            (self.orb_pull_spring.x(), self.orb_pull_spring.y()),
            self.orb_scale_spring.value(),
        );
        let sat_active = self.connecting_pulse_spring.value().clamp(0.0, 1.0);
        let sat_ang = self.time_sec * 0.85;
        let sat_dist = orb_base_r * (0.98 + 0.18 * (self.time_sec * 0.65).sin());

        self.ui.orb_base_cx = orb_base_cx;
        self.ui.orb_base_cy = orb_base_cy;
        self.ui.orb_base_r = orb_base_r;
        self.ui.node_pill_rect = node_pill_rect;
        self.ui.drawer_rect = drawer_rect;
        self.ui.drawer_open = drawer_open;

        // Build UI draw list for this frame (rebuilding once if the atlas grew/reset mid-frame
        // so neither the app icon nor any text glyph ever samples stale pre-reset UVs).
        let theme = UiTheme::new(scale);
        let mut built_with_gen = renderer.text.atlas_generation();
        for _attempt in 0..2 {
            if self.app_icon_uv.is_none() || self.app_icon_atlas_gen != built_with_gen {
                if let Some((iw, ih, ref raw)) = self.app_icon_rgba {
                    self.app_icon_uv = renderer
                        .text
                        .insert_rgba_icon(APP_ICON_ATLAS_KEY, iw, ih, raw);
                    self.app_icon_atlas_gen = built_with_gen;
                }
            }

            self.draw_list.clear();
            self.draw_list.set_viewport(size.width, size.height);
            self.ui.begin_frame(dt, self.time_sec);

            // Top frameless chrome (brand dot + "astat core" + minimize/close buttons).
            self.draw_top_chrome(&mut renderer.text, &theme, &vpn, width_px, morph_cards.top_bar_h);

            // Left fluted-glass navigation rail.
            self.draw_nav_rail(&mut renderer.text, &theme, &vpn, &morph_cards);

            // Active tab screen (smooth fade during card morph transition).
            let content_alpha = if self.card_morph_progress < 1.0 {
                (self.card_morph_progress * 1.4).clamp(0.0, 1.0)
            } else {
                1.0
            };
            self.ui.alpha_mul = content_alpha;
            match vpn.active_tab {
                AstatTab::Home => {
                    home::render(&mut self.draw_list, &mut renderer.text, &mut self.ui, &theme, &vpn, &to_cards);
                }
                AstatTab::Servers => {
                    servers::render(&mut self.draw_list, &mut renderer.text, &mut self.ui, &theme, &vpn, &to_cards);
                }
                AstatTab::Bypass => {
                    bypass::render(&mut self.draw_list, &mut renderer.text, &mut self.ui, &theme, &vpn, &to_cards);
                }
                AstatTab::Settings => {
                    settings::render(&mut self.draw_list, &mut renderer.text, &mut self.ui, &theme, &vpn, &to_cards);
                }
            }
            self.ui.alpha_mul = 1.0;

            // Obsidian modal overlays (`QrCode`, `Logs`, `Pulse`, `BackupPassphrase`, `FilePathPrompt`).
            if self.ui.modal != ActiveModal::None {
                let prev_z = self.ui.z_base;
                let prev_cap = self.ui.capture_switches;
                self.ui.z_base = 50;
                self.ui.capture_switches = false;
                dialogs::render(
                    &mut self.draw_list,
                    &mut renderer.text,
                    &mut self.ui,
                    &theme,
                    &vpn,
                    width_px,
                    height_px,
                );
                self.ui.capture_switches = prev_cap;
                self.ui.z_base = prev_z;
            }

            let gen_after = renderer.text.atlas_generation();
            if gen_after == built_with_gen {
                break;
            }
            built_with_gen = gen_after;
            self.app_icon_uv = None;
        }

        // Effective Lite mode detection.
        let effective_lite = self.force_lite_override
            || match vpn.graphics_mode {
                GraphicsMode::Lite => true,
                GraphicsMode::Optical => false,
                GraphicsMode::Auto => renderer.auto_lite_mode(),
            };

        // F3 diagnostics readout (FPS · frametime ms · RAM MB · Backend · LITE).
        if self.show_diagnostics {
            let backend_lbl = match renderer.backend() {
                GpuBackendKind::Dx12DirectComposition => "DX12·DComp",
                GpuBackendKind::Dx12Hwnd => "DX12·HWND",
                GpuBackendKind::Vulkan => "Vulkan",
                GpuBackendKind::LiteSoftware => "Software",
            };
            let diag = format!(
                "{:.0} FPS · {:.1} ms · {} MB · {}{}",
                self.fps_ema,
                self.frametime_ms_ema,
                self.ram_mb_cached,
                backend_lbl,
                if effective_lite { " · LITE" } else { "" }
            );
            let df = theme.sp(10.0);
            let (dw, _) = renderer
                .text
                .measure_text(&diag, FontRole::JetBrainsMonoMedium, df, df * 1.2, None);
            renderer.text.draw_text(
                &mut self.draw_list,
                &diag,
                width_px - 26.0 * s - dw,
                height_px - 20.0 * s,
                FontRole::JetBrainsMonoMedium,
                df,
                df * 1.2,
                theme.text_secondary.mul_alpha(0.78),
                None,
                None,
            );
        }

        // Assemble unified GlassFrame snapshot for GPU backdrop + blur + liquid glass shaders.
        let is_resizing_fast = self
            .last_resize_instant
            .is_some_and(|t| now.duration_since(t) < Duration::from_millis(120));
        let word_cx = (home_cards.c1.left() + home_cards.c1.right()) * 0.5;
        let word_by = (home_cards.c1.bottom() + home_cards.stage_bottom) * 0.5 + (22.0 * s).round();

        let frame = GlassFrame {
            width_px,
            height_px,
            scale,
            time_sec: self.time_sec,
            pointer_x: self.pointer_spring.x(),
            pointer_y: self.pointer_spring.y(),
            pointer_active: self.pointer_active_spring.value().clamp(0.0, 1.0),
            connect_mix: self.connect_mix_spring.value().clamp(0.0, 1.0),
            connecting_pulse: self.connecting_pulse_spring.value().clamp(0.0, 1.0),
            bg_base_rgb: bg_base,
            bg_primary_rgb: bg_pri,
            bg_secondary_rgb: bg_sec,
            bg_highlight_rgb: bg_hi,
            bg_seed,
            bg_hue_shift_rad: self.hue_spring.value().to_radians(),
            bg_intensity: self.intensity_spring.value().clamp(0.4, 1.4),
            bg_shape_id: shape_frame.shape_id,
            bg_shape_fade: shape_frame.fade,
            bg_shape_scale: shape_frame.scale,
            bg_shape_twist: shape_frame.twist_rad,
            flute_strength: self.flute_spring.value().clamp(0.0, 1.0),
            is_resizing_fast,
            nav_rail: morph_cards.nav_rail,
            cards: [
                morph_cards.c0,
                morph_cards.c1,
                morph_cards.c2,
                Default::default(),
                Default::default(),
            ],
            orb: orb_rect,
            orb_hover: self.orb_hover_spring.value().clamp(0.0, 1.0),
            orb_press: self.orb_press_spring.value().clamp(0.0, 1.0),
            sat_x: orb_rect.cx + sat_ang.cos() * sat_dist,
            sat_y: orb_rect.cy + sat_ang.sin() * sat_dist,
            sat_radius: orb_base_r * 0.22 * sat_active,
            sat_merge_k: 24.0 * s * sat_active,
            node_pill: node_pill_rect,
            drawer: drawer_rect,
            drawer_open,
            home_alpha,
            switch_tracks: self.ui.switch_tracks.clone(),
            switch_thumbs: self.ui.switch_thumbs.clone(),
            word_center_x: word_cx,
            word_baseline_y: word_by,
            show_hero_word: home_alpha > 0.005,
        };

        // Update OS cursor icon cleanly when hovered primitive changes.
        let cursor = self.ui.update_hover_cursor();
        if cursor != self.last_applied_cursor {
            self.last_applied_cursor = cursor;
            window.set_cursor(match cursor {
                CursorKind::Default => CursorIcon::Default,
                CursorKind::Pointer => CursorIcon::Pointer,
                CursorKind::Text => CursorIcon::Text,
                CursorKind::Grabbing => CursorIcon::Grabbing,
            });
        }

        match renderer.render(&frame, &self.draw_list, effective_lite) {
            RenderOutcome::SkippedOccluded => self.is_occluded = true,
            RenderOutcome::SkippedTimeout => {
                // Transient DX12/DComp swapchain timeout must never latch `is_occluded = true`.
                self.is_occluded = false;
                self.next_idle_redraw = Instant::now() + Duration::from_millis(4);
                window.request_redraw();
            }
            RenderOutcome::AtlasReset => {
                // Wordmark grew/reset the atlas after UI quads were emitted; rebuild immediately.
                self.is_occluded = false;
                self.app_icon_uv = None;
                window.request_redraw();
            }
            RenderOutcome::Rendered => self.is_occluded = false,
            RenderOutcome::DeviceLost => {
                tracing::error!("GPU device lost; forcing Lite fallback mode");
                self.force_lite_override = true;
            }
            _ => {}
        }
        self.renderer = Some(renderer);
    }

    fn draw_top_chrome(
        &mut self,
        text: &mut crate::text::TextEngine,
        theme: &UiTheme,
        vpn: &VpnUiState,
        width_px: f32,
        top_bar_h: f32,
    ) {
        let s = theme.scale;
        let mid_y = top_bar_h * 0.5;
        let dot_col = match vpn.status {
            VpnStatus::Connected => theme.accent_connected,
            VpnStatus::Connecting => theme.accent_connecting,
            VpnStatus::Disconnected => theme.text_muted,
        };
        let lx = 26.0 * s;
        self.draw_list.push_circle(lx + 3.0 * s, mid_y, 3.0 * s, dot_col);
        let aw = text.draw_text(
            &mut self.draw_list,
            "astat",
            lx + 15.0 * s,
            mid_y - theme.sp(7.8),
            FontRole::UnboundedBold,
            theme.sp(13.0),
            theme.sp(15.5),
            theme.text_primary,
            None,
            None,
        )
        .0;
        text.draw_text(
            &mut self.draw_list,
            "core",
            lx + 15.0 * s + aw + 3.0 * s,
            mid_y - theme.sp(8.5),
            FontRole::UnboundedSemiBold,
            theme.sp(7.5),
            theme.sp(9.5),
            theme.text_secondary,
            None,
            None,
        );

        let btn_d = (28.0 * s).round();
        let close_x = width_px - 26.0 * s - btn_d;
        let min_x = close_x - 8.0 * s - btn_d;
        let btn_y = (mid_y - btn_d * 0.5).round();

        let min_hov = self.ui.is_hovered(min_x, btn_y, btn_d, btn_d, None);
        if min_hov {
            self.draw_list
                .push_circle(min_x + btn_d * 0.5, btn_y + btn_d * 0.5, btn_d * 0.5, UiColor::WHITE.with_alpha(0.14));
        }
        draw_close_glyph(
            &mut self.draw_list,
            min_x + btn_d * 0.5,
            btn_y + btn_d * 0.5,
            false,
            if min_hov { UiColor::WHITE } else { theme.text_secondary },
            s,
        );
        self.ui.push_hit(min_x, btn_y, btn_d, btn_d, UiAction::MinimizeWindow, CursorKind::Pointer);

        let cls_hov = self.ui.is_hovered(close_x, btn_y, btn_d, btn_d, None);
        if cls_hov {
            self.draw_list
                .push_circle(close_x + btn_d * 0.5, btn_y + btn_d * 0.5, btn_d * 0.5, palette::accent_danger().with_alpha(0.30));
        }
        draw_close_glyph(
            &mut self.draw_list,
            close_x + btn_d * 0.5,
            btn_y + btn_d * 0.5,
            true,
            if cls_hov { UiColor::WHITE } else { theme.text_secondary },
            s,
        );
        self.ui.push_hit(close_x, btn_y, btn_d, btn_d, UiAction::CloseWindow, CursorKind::Pointer);
    }

    fn draw_nav_rail(
        &mut self,
        text: &mut crate::text::TextEngine,
        theme: &UiTheme,
        vpn: &VpnUiState,
        cards: &TabCards,
    ) {
        let s = theme.scale;
        let rail = cards.nav_rail;
        let icon_box = (36.0 * s).round();
        let ix = (rail.cx - icon_box * 0.5).round();
        let iy = (rail.top() + (70.0 * s - icon_box) * 0.5).round();
        self.draw_list
            .push_round_rect(ix, iy, icon_box, icon_box, 10.0 * s, UiColor::rgb_hex(0x0D1117));
        if let Some(uv) = self.app_icon_uv {
            self.draw_list
                .push_textured_quad(ix + 1.0, iy + 1.0, icon_box - 2.0, icon_box - 2.0, uv, UiColor::WHITE);
        } else {
            let (aw, ah) = text.measure_text("a", FontRole::UnboundedBold, theme.sp(15.5), theme.sp(18.0), None);
            text.draw_text(
                &mut self.draw_list,
                "a",
                ix + (icon_box - aw) * 0.5,
                iy + (icon_box - ah) * 0.5,
                FontRole::UnboundedBold,
                theme.sp(15.5),
                theme.sp(18.0),
                theme.text_primary,
                None,
                None,
            );
        }
        self.draw_list.push_stroke_rect(
            ix,
            iy,
            icon_box,
            icon_box,
            10.0 * s,
            (0.8 * s).max(0.75),
            UiColor::WHITE.with_alpha(0.16),
        );

        let nav_x = rail.left() + 8.0 * s;
        let nav_w = rail.width() - 16.0 * s;
        let nav_top = rail.top() + 70.0 * s;
        let item_h = (62.0 * s).round();
        let item_gap = (8.0 * s).round();

        // Smooth spring active capsule.
        let cap_y = nav_top + (item_h + item_gap) * self.ui.nav_capsule_spring.value();
        self.draw_list
            .push_round_rect(nav_x, cap_y, nav_w, item_h, 15.0 * s, UiColor::WHITE.with_alpha(0.12));
        self.draw_list
            .push_stroke_rect(nav_x, cap_y, nav_w, item_h, 15.0 * s, (0.75 * s).max(0.75), UiColor::WHITE.with_alpha(0.20));

        for (idx, tab) in AstatTab::ALL.into_iter().enumerate() {
            let y = nav_top + (item_h + item_gap) * idx as f32;
            let selected = vpn.active_tab == tab;
            let tint = if selected {
                theme.text_primary
            } else {
                theme.text_secondary.mul_alpha(0.80)
            };
            draw_nav_glyph(&mut self.draw_list, tab, rail.cx, y + 23.0 * s, tint, s);
            let role = if selected { FontRole::InterSemiBold } else { FontRole::InterMedium };
            let lf = theme.sp(9.8);
            let (lw, _) = text.measure_text(tab.label(), role, lf, lf * 1.2, None);
            text.draw_text(
                &mut self.draw_list,
                tab.label(),
                rail.cx - lw * 0.5,
                y + 39.0 * s,
                role,
                lf,
                lf * 1.2,
                tint,
                None,
                None,
            );
            self.ui.push_hit(nav_x, y, nav_w, item_h, UiAction::SwitchTab(tab), CursorKind::Pointer);
        }
    }

    fn handle_key_event(&mut self, event: &winit::event::KeyEvent, event_loop: &ActiveEventLoop) {
        if event.state != ElementState::Pressed {
            return;
        }
        self.touch_interaction();
        let ctrl = self.modifiers.control_key();
        let shift = self.modifiers.shift_key();

        if matches!(event.logical_key, Key::Named(NamedKey::F3)) {
            self.show_diagnostics = !self.show_diagnostics;
            return;
        }
        if matches!(event.logical_key, Key::Named(NamedKey::Escape)) {
            if self.ui.modal != ActiveModal::None {
                self.dispatch_action(UiAction::CloseAllModals, event_loop);
            } else if self.engine.snapshot().is_node_picker_open {
                self.dispatch_action(UiAction::SetNodePickerOpen(false), event_loop);
            } else {
                self.ui.focused_input = None;
            }
            return;
        }

        let Some(input_id) = self.ui.focused_input else {
            return;
        };

        // Ctrl+A / Ctrl+C / Ctrl+X / Ctrl+V clipboard shortcuts matched by physical key
        // so they continue working on Russian/non-Latin keyboard layouts.
        if ctrl {
            match event.physical_key {
                PhysicalKey::Code(KeyCode::KeyA) => {
                    self.ui.input_mut(input_id).select_all();
                    self.ui.caret_blink_sec = 0.0;
                    return;
                }
                PhysicalKey::Code(KeyCode::KeyC) => {
                    let st = self.ui.input_mut(input_id);
                    if !st.masked {
                        let copy_txt = if st.selected_range().is_some() {
                            st.selected_text().to_owned()
                        } else {
                            st.text.clone()
                        };
                        if !copy_txt.is_empty() {
                            storage::copy_to_clipboard(&copy_txt, false);
                        }
                    }
                    return;
                }
                PhysicalKey::Code(KeyCode::KeyX) => {
                    let st = self.ui.input_mut(input_id);
                    if !st.masked {
                        let copy_txt = if st.selected_range().is_some() {
                            st.selected_text().to_owned()
                        } else {
                            st.text.clone()
                        };
                        if !copy_txt.is_empty() {
                            storage::copy_to_clipboard(&copy_txt, false);
                        }
                    }
                    let st = self.ui.input_mut(input_id);
                    if !st.delete_selection() {
                        st.clear();
                    }
                    self.ui.caret_blink_sec = 0.0;
                    self.sync_input_to_state(input_id);
                    return;
                }
                PhysicalKey::Code(KeyCode::KeyV) => {
                    if let Some(clip) = storage::read_from_clipboard() {
                        if input_id == InputId::ImportValue {
                            self.ui.input_mut(input_id).insert_str_multiline(&clip);
                        } else {
                            let first_line = clip.replace(['\r', '\n'], " ");
                            self.ui.input_mut(input_id).insert_str(&first_line);
                        }
                        self.ui.caret_blink_sec = 0.0;
                        self.sync_input_to_state(input_id);
                    }
                    return;
                }
                _ => return,
            }
        }

        match &event.logical_key {
            Key::Named(NamedKey::Backspace) => {
                self.ui.input_mut(input_id).backspace();
                self.ui.caret_blink_sec = 0.0;
                self.sync_input_to_state(input_id);
            }
            Key::Named(NamedKey::Delete) => {
                self.ui.input_mut(input_id).delete_forward();
                self.ui.caret_blink_sec = 0.0;
                self.sync_input_to_state(input_id);
            }
            Key::Named(NamedKey::ArrowLeft) => {
                self.ui.input_mut(input_id).move_left(shift);
                self.ui.caret_blink_sec = 0.0;
            }
            Key::Named(NamedKey::ArrowRight) => {
                self.ui.input_mut(input_id).move_right(shift);
                self.ui.caret_blink_sec = 0.0;
            }
            Key::Named(NamedKey::Home) => {
                self.ui.input_mut(input_id).move_home(shift);
                self.ui.caret_blink_sec = 0.0;
            }
            Key::Named(NamedKey::End) => {
                self.ui.input_mut(input_id).move_end(shift);
                self.ui.caret_blink_sec = 0.0;
            }
            Key::Named(NamedKey::Tab) => {
                self.ui.focused_input = match input_id {
                    InputId::ImportName => Some(InputId::ImportValue),
                    InputId::ImportValue => Some(InputId::ImportName),
                    _ => self.ui.focused_input,
                };
            }
            Key::Named(NamedKey::Enter) => {
                let text = self.ui.input_mut(input_id).text.clone();
                match input_id {
                    InputId::ImportName | InputId::ImportValue => {
                        self.dispatch_action(UiAction::SubmitImport, event_loop);
                    }
                    InputId::NewRuleValue => {
                        self.dispatch_action(UiAction::AddRule, event_loop);
                    }
                    InputId::CustomDohUrl => {
                        self.dispatch_action(UiAction::SetCustomDohUrl(text), event_loop);
                    }
                    InputId::FixedMixedPort => {
                        match crate::ui::settings::parse_port_draft(&text) {
                            Some(port) => {
                                self.dispatch_action(UiAction::SetFixedMixedPort(port), event_loop);
                            }
                            None => {
                                self.engine.update_ui(|s| {
                                    s.status_notice =
                                        Some("Порт должен быть в диапазоне 1–65535 (или пусто для авто)".into());
                                });
                            }
                        }
                    }
                    InputId::LanPort => {
                        match crate::ui::settings::parse_port_draft(&text) {
                            Some(port) => {
                                self.dispatch_action(UiAction::SetLanPort(port), event_loop);
                            }
                            None => {
                                self.engine.update_ui(|s| {
                                    s.status_notice =
                                        Some("Порт LAN должен быть в диапазоне 1–65535 (или пусто для авто)".into());
                                });
                            }
                        }
                    }
                    InputId::BackupPassphrase => {
                        if let ActiveModal::BackupPassphrase { exporting, path } =
                            self.ui.modal.clone()
                        {
                            // Prefer edited path from the modal's editable FilePathPrompt field.
                            let edited = self.ui.file_path_input.trim();
                            let resolved = if !edited.is_empty() {
                                Some(std::path::PathBuf::from(edited))
                            } else {
                                path
                            };
                            if let Some(p) = resolved {
                                if let Err(msg) = crate::ui::dialogs::validate_backup_inputs(
                                    exporting,
                                    &p.to_string_lossy(),
                                    &text,
                                ) {
                                    self.engine
                                        .update_ui(move |s| s.status_notice = Some(msg.to_owned()));
                                } else {
                                    let act = if exporting {
                                        UiAction::ExportEncryptedBackup { dest: p, passphrase: text }
                                    } else {
                                        UiAction::ImportEncryptedBackup { src: p, passphrase: text }
                                    };
                                    self.dispatch_action(act, event_loop);
                                }
                            }
                        }
                    }
                    InputId::FilePathPrompt => {
                        let trimmed = text.trim();
                        if !trimmed.is_empty()
                            && let ActiveModal::FilePathPrompt { purpose, .. } = self.ui.modal.clone()
                        {
                            let path = std::path::PathBuf::from(trimmed);
                            match purpose {
                                FileDialogPurpose::ImportQrImage => {
                                    self.dispatch_action(UiAction::ImportQrFile(path), event_loop);
                                }
                                FileDialogPurpose::ExportQrPng => {
                                    let uri = self.ui.qr_export_uri.clone().unwrap_or_default();
                                    self.dispatch_action(
                                        UiAction::ExportQrPng { content: uri, dest: path },
                                        event_loop,
                                    );
                                }
                                FileDialogPurpose::ExportBackup => {
                                    self.ui.backup_passphrase.clear();
                                    self.ui.input_mut(InputId::BackupPassphrase).clear();
                                    self.ui.modal = ActiveModal::BackupPassphrase {
                                        exporting: true,
                                        path: Some(path),
                                    };
                                    self.ui.focused_input = Some(InputId::BackupPassphrase);
                                }
                                FileDialogPurpose::ImportBackup => {
                                    self.ui.backup_passphrase.clear();
                                    self.ui.input_mut(InputId::BackupPassphrase).clear();
                                    self.ui.modal = ActiveModal::BackupPassphrase {
                                        exporting: false,
                                        path: Some(path),
                                    };
                                    self.ui.focused_input = Some(InputId::BackupPassphrase);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {
                if let Some(txt) = event.text.as_deref() {
                    self.ui.input_mut(input_id).insert_str(txt);
                    self.ui.caret_blink_sec = 0.0;
                    self.sync_input_to_state(input_id);
                }
            }
        }
    }
}

impl ApplicationHandler<AppEvent> for AstatApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.window.is_some() {
            return;
        }
        // Start hidden and reveal only after the first rendered frame (no blank DX12 flash).
        let attrs = default_window_attributes().with_visible(false);
        let window = match event_loop.create_window(attrs) {
            Ok(w) => Arc::new(w),
            Err(err) => {
                tracing::error!("Failed to create window: {err}");
                event_loop.exit();
                return;
            }
        };
        configure_rounded_frame_for_window(&window, true);
        self.window = Some(Arc::clone(&window));

        if self.start_minimized {
            self.is_hidden_to_tray = true;
            self.is_minimized = true;
            self.engine.set_window_minimized(true);
            self.engine.set_boot_stage("Готов к работе");
            return;
        }

        if !self.ensure_renderer() {
            self.shutdown_and_exit(event_loop);
            return;
        }
        self.engine.set_boot_stage("Готов к работе");
        // Render the first frame synchronously BEFORE revealing the window: hidden Windows HWNDs
        // do not reliably receive WM_PAINT / RedrawRequested, so gating set_visible(true) on
        // RedrawRequested left fresh launches invisible forever (no blank DX12 flash either).
        self.render_frame();
        if !self.start_minimized && !self.is_hidden_to_tray {
            window.set_visible(true);
            self.window_shown = true;
            window.request_redraw();
        }
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: AppEvent) {
        match event {
            AppEvent::RestoreFromTray => self.restore_from_tray(event_loop),
            AppEvent::ToggleConnectFromTray => self.engine.toggle_connect(),
            AppEvent::ExitFromTray => self.shutdown_and_exit(event_loop),
            AppEvent::FileDialogFinished { purpose, result } => {
                self.handle_file_dialog_result(purpose, result);
                if !self.is_hidden_to_tray
                    && let Some(ref w) = self.window
                {
                    w.request_redraw();
                }
            }
        }
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        match event {
            WindowEvent::CloseRequested => {
                self.request_hide_or_exit(event_loop);
            }
            WindowEvent::Resized(size) => {
                let min_now = size.width == 0 || size.height == 0;
                self.is_minimized = min_now;
                self.engine.set_window_minimized(min_now);
                if !min_now {
                    self.last_resize_instant = Some(Instant::now());
                    self.touch_interaction();
                    if let Some(ref mut r) = self.renderer {
                        r.resize(size.width, size.height);
                    }
                    if let Some(ref w) = self.window {
                        w.request_redraw();
                    }
                }
            }
            WindowEvent::ScaleFactorChanged { .. } => {
                self.touch_interaction();
                if let Some(ref w) = self.window {
                    let sz = w.inner_size();
                    if let Some(ref mut r) = self.renderer {
                        r.resize(sz.width, sz.height);
                    }
                    w.request_redraw();
                }
            }
            WindowEvent::Focused(focused) => {
                self.is_focused = focused;
                if focused {
                    self.is_occluded = false;
                    self.touch_interaction();
                    if let Some(ref w) = self.window {
                        w.request_redraw();
                    }
                }
            }
            WindowEvent::Occluded(occluded) => {
                self.is_occluded = occluded;
                if !occluded && let Some(ref w) = self.window {
                    w.request_redraw();
                }
            }
            WindowEvent::CursorEntered { .. } => {
                self.ui.pointer_inside = true;
                self.touch_interaction();
            }
            WindowEvent::CursorLeft { .. } => {
                self.ui.pointer_inside = false;
                self.ui.orb_hovered = false;
                self.touch_interaction();
            }
            WindowEvent::CursorMoved { position, .. } => {
                self.ui.pointer_x = position.x as f32;
                self.ui.pointer_y = position.y as f32;
                self.ui.pointer_inside = true;
                self.touch_interaction();
                if let Some((drag_id, tx, tw)) = self.ui.active_drag {
                    self.apply_slider_drag(drag_id, tx, tw, self.ui.pointer_x);
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let px_delta = match delta {
                    MouseScrollDelta::LineDelta(_, y) => y * 48.0,
                    MouseScrollDelta::PixelDelta(p) => p.y as f32,
                };
                if let Some(scroll_id) =
                    self.ui.top_scroll_at(self.ui.pointer_x, self.ui.pointer_y)
                {
                    self.ui.scroll_mut(scroll_id).on_wheel(px_delta);
                    self.touch_interaction();
                }
            }
            WindowEvent::ModifiersChanged(mods) => {
                self.modifiers = mods.state();
            }
            WindowEvent::KeyboardInput { event, .. } => {
                self.handle_key_event(&event, event_loop);
            }
            WindowEvent::MouseInput {
                state: ElementState::Pressed,
                button: MouseButton::Left,
                ..
            } => {
                self.ui.pointer_down = true;
                self.touch_interaction();
                let px = self.ui.pointer_x;
                let py = self.ui.pointer_y;

                let scale = self
                    .window
                    .as_ref()
                    .map(|w| w.scale_factor() as f32)
                    .unwrap_or(1.0);
                let top_bar_h = (48.0 * scale).round();

                if let Some(hit) = self.ui.top_hit_at(px, py).cloned() {
                    if let Some(drag_id) = hit.drag_id {
                        self.ui.active_drag = Some((drag_id, hit.x, hit.w));
                        self.apply_slider_drag(drag_id, hit.x, hit.w, px);
                        self.ui.focused_input = None;
                    } else if matches!(hit.action, UiAction::ToggleConnect) {
                        self.ui.orb_pressed = true;
                        self.ui.focused_input = None;
                        self.dispatch_action(hit.action, event_loop);
                    } else {
                        if !matches!(hit.action, UiAction::FocusInput(_)) {
                            self.ui.focused_input = None;
                        }
                        self.dispatch_action(hit.action, event_loop);
                    }
                } else {
                    self.ui.focused_input = None;
                    if self.ui.modal == ActiveModal::None && py < top_bar_h {
                        if let Some(ref w) = self.window {
                            let _ = w.drag_window();
                        }
                    } else if self.engine.snapshot().is_node_picker_open {
                        self.dispatch_action(UiAction::SetNodePickerOpen(false), event_loop);
                    }
                }
            }
            WindowEvent::MouseInput {
                state: ElementState::Released,
                button: MouseButton::Left,
                ..
            } => {
                self.ui.pointer_down = false;
                self.ui.active_drag = None;
                self.ui.orb_pressed = false;
            }
            WindowEvent::RedrawRequested => {
                self.render_frame();
                if !self.window_shown && !self.start_minimized && !self.is_hidden_to_tray {
                    if let Some(ref w) = self.window {
                        w.set_visible(true);
                    }
                    self.window_shown = true;
                }
            }
            _ => {}
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        if let Some(ref w) = self.window
            && is_window_iconic(w)
        {
            self.is_minimized = true;
        }
        if self.is_hidden_to_tray || self.is_minimized || self.is_occluded {
            event_loop.set_control_flow(ControlFlow::Wait);
            return;
        }
        let Some(window) = self.window.clone() else {
            return;
        };
        let mut vpn = self.state_rx.borrow().clone();
        let mut visual_transition_changed = false;
        let state_changed = self.state_rx.has_changed().unwrap_or(false);
        if state_changed {
            vpn = self.state_rx.borrow_and_update().clone();
            let digest = VisualStateDigest::from_state(&vpn);
            if digest != self.last_visual_digest {
                let traffic_only = digest.status == self.last_visual_digest.status
                    && digest.active_tab == self.last_visual_digest.active_tab
                    && digest.is_node_picker_open == self.last_visual_digest.is_node_picker_open
                    && digest.backdrop_preset == self.last_visual_digest.backdrop_preset
                    && digest.backdrop_shape == self.last_visual_digest.backdrop_shape
                    && digest.backdrop_hue_bits == self.last_visual_digest.backdrop_hue_bits
                    && digest.backdrop_intensity_bits
                        == self.last_visual_digest.backdrop_intensity_bits
                    && digest.flute_strength_bits == self.last_visual_digest.flute_strength_bits
                    && digest.selected_node_id == self.last_visual_digest.selected_node_id
                    && digest.status_notice == self.last_visual_digest.status_notice
                    && digest.last_traffic_key != self.last_visual_digest.last_traffic_key;

                if traffic_only && vpn.status == VpnStatus::Connected {
                    // Brief smooth sparkline animation on 1s traffic tick without permanent Poll.
                    self.sparkline_anim_until =
                        Some(Instant::now() + Duration::from_millis(SPARKLINE_ANIM_WINDOW_MS));
                } else if !traffic_only {
                    visual_transition_changed = true;
                    self.touch_interaction();
                }
                self.last_visual_digest = digest;
            }
        }
        let active = self.is_actively_animating(&vpn);
        if active || visual_transition_changed {
            self.next_idle_redraw = Instant::now();
            window.request_redraw();
            event_loop.set_control_flow(ControlFlow::Poll);
        } else {
            let now = Instant::now();
            let interval = if self.ui.focused_input.is_some() {
                Duration::from_millis(250) // ~2 Hz caret blink without burning Poll/max FPS
            } else if self.is_focused {
                Duration::from_millis(33) // ~30 Hz ambient breathing after >2.5s true idle
            } else {
                Duration::from_millis(66) // ~15 Hz when unfocused
            };
            if state_changed || now >= self.next_idle_redraw {
                if self.ui.focused_input.is_some() && now >= self.next_idle_redraw {
                    self.ui.caret_blink_sec += interval.as_secs_f32();
                }
                self.next_idle_redraw = now + interval;
                window.request_redraw();
            }
            event_loop.set_control_flow(ControlFlow::WaitUntil(self.next_idle_redraw));
        }
    }

    fn exiting(&mut self, _event_loop: &ActiveEventLoop) {
        if let Some(tray) = self.tray.take() {
            tray.shutdown();
        }
        self.engine.shutdown();
    }
}

#[cfg(windows)]
fn query_working_set_mb() -> u64 {
    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut std::ffi::c_void,
            ppsmemcounters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    let mut counters = ProcessMemoryCounters {
        cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
        ..Default::default()
    };
    let ok = unsafe {
        K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb)
    };
    if ok != 0 {
        (counters.working_set_size / (1024 * 1024)) as u64
    } else {
        0
    }
}

#[cfg(not(windows))]
fn query_working_set_mb() -> u64 {
    0
}

/// Launches the native ASTAT Windows client.
pub fn run(start_minimized: bool) -> Result<(), Box<dyn std::error::Error>> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("astat-tokio")
        .build()?;

    let event_loop = EventLoop::<AppEvent>::with_user_event().build()?;
    let proxy = event_loop.create_proxy();
    let mut app = AstatApp::new(rt, proxy, start_minimized);
    event_loop.run_app(&mut app)?;
    Ok(())
}

#[cfg(windows)]
fn is_window_iconic(window: &Window) -> bool {
    use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    if let Ok(handle) = window.window_handle()
        && let RawWindowHandle::Win32(h) = handle.as_raw()
    {
        let hwnd = windows::Win32::Foundation::HWND(h.hwnd.get() as *mut std::ffi::c_void);
        return unsafe { windows::Win32::UI::WindowsAndMessaging::IsIconic(hwnd) }.as_bool();
    }
    false
}

#[cfg(not(windows))]
fn is_window_iconic(_window: &Window) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::BackdropPreset;

    #[test]
    fn color_anim_interpolates_smoothly() {
        let mut anim = ColorAnim::new(BackdropPreset::AstatFrost);
        anim.set_target(BackdropPreset::TokyoSakura);
        assert_eq!(anim.progress, 0.0);
        assert!(anim.step(0.26));
        let (_, p, _, _, sd) = anim.eval();
        assert_ne!(p, BackdropPreset::AstatFrost.primary_hex());
        assert_ne!(p, BackdropPreset::TokyoSakura.primary_hex());
        assert!(sd > BackdropPreset::AstatFrost.seed());
        assert!(anim.step(0.5));
        let (b, p2, _, _, _) = anim.eval();
        assert_eq!(b, BackdropPreset::TokyoSakura.base_hex());
        assert_eq!(p2, BackdropPreset::TokyoSakura.primary_hex());
    }

    #[test]
    fn fast_out_slow_in_endpoints_and_monotonic() {
        assert_eq!(fast_out_slow_in(0.0), 0.0);
        assert_eq!(fast_out_slow_in(1.0), 1.0);
        assert!((fast_out_slow_in(0.5) - 0.5).abs() < 0.001);
        assert!(fast_out_slow_in(0.25) < fast_out_slow_in(0.5));
        assert!(fast_out_slow_in(0.5) < fast_out_slow_in(0.75));
    }
}
