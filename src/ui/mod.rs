//! Shared UI state, hit-testing, actions, theme, flags, widgets, and all 4 screens.

pub mod bypass;
pub mod dialogs;
pub mod flags;
pub mod home;
pub mod servers;
pub mod settings;
pub mod theme;
pub mod widgets;

use std::collections::HashMap;
use std::path::PathBuf;

use crate::model::{
    ActiveConnection, AstatTab, AutoGoal, BackdropPreset, BackdropShape, BypassRightTab,
    ClientFingerprint, ConnectionMode, DnsPreset, GraphicsMode, LogFilter, NodeHealth,
    NodeHealthFilter, NodeSort, RoutingMode, RuleAction, ServerNode, TunStack,
};
use crate::scene::{GlassRect, Spring1D};
use crate::ui_quads::UiColor;

pub use flags::{draw_flag_badge, format_data_gb, format_quota_label, is_known_flag};
pub use theme::{CLEAR_TEXT_SHADOW, TabCards, TextShadow, UiTheme, compute_tab_cards, palette, snap_px};
pub use widgets::{
    draw_action_button, draw_close_glyph, draw_glass_toggle, draw_input_field, draw_mini_tag,
    draw_nav_glyph, draw_power_glyph, draw_rolling_metric, draw_scrollbar, draw_section_cap,
    draw_slim_slider, draw_slim_switch, draw_sparkline, draw_text_shadowed, truncate_to_width,
};

/// Pointer cursor hints surfaced by hit-testing to `winit::window::Window::set_cursor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CursorKind {
    #[default]
    Default,
    Pointer,
    Text,
    Grabbing,
}

/// Identifies draggable hairline sliders so pointer drag persists outside the track.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DragId {
    SliderHueShift,
    SliderBackdropIntensity,
    SliderFluteStrength,
}

/// Stable identifiers for every text input across all 4 tabs and modals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InputId {
    HomeDrawerSearch,
    ServerSearch,
    ImportName,
    ImportValue,
    NewRuleValue,
    AppPickerSearch,
    CustomDohUrl,
    FixedMixedPort,
    LanPort,
    LogSearch,
    BackupPassphrase,
    FilePathPrompt,
}

/// Stable identifiers for scrollable areas across all 4 tabs and modals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScrollId {
    HomeDrawerNodes,
    ServersSubscriptions,
    ServersNodeList,
    ServersDetail,
    BypassZapretPresets,
    BypassRules,
    BypassApps,
    BypassConnections,
    SettingsLeft,
    SettingsRight,
    LogsList,
    PulseBody,
}

/// File picker fallback / Phase 4 native dialog purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileDialogPurpose {
    ImportQrImage,
    ExportQrPng,
    ExportBackup,
    ImportBackup,
}

/// Active obsidian modal overlay rendered above all tabs by `dialogs::render`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ActiveModal {
    #[default]
    None,
    QrCode {
        node_id: String,
        title: String,
        uri: String,
    },
    Logs,
    Pulse,
    BackupPassphrase {
        exporting: bool,
        path: Option<PathBuf>,
    },
    FilePathPrompt {
        purpose: FileDialogPurpose,
        default_name: String,
    },
}

/// Unified action enum covering window chrome, navigation, all 4 tabs, and modals.
#[derive(Debug, Clone, PartialEq)]
pub enum UiAction {
    // Window chrome & diagnostics
    MinimizeWindow,
    CloseWindow,
    ToggleDiagnostics,
    NoOp,

    // Navigation & transient notices
    SwitchTab(AstatTab),
    DismissNotice,
    ClearToastCopied,

    // Home / Connection / Auto / Node Picker
    ToggleConnect,
    Connect,
    Disconnect,
    AutoFixPickFastest,
    SwitchToAuto(Option<AutoGoal>),
    SetAutoGoal(AutoGoal),
    ToggleNodePicker,
    SetNodePickerOpen(bool),
    SetHomeDrawerSearch(String),
    SelectNode { node_id: String, auto_connect: bool },
    InspectNode(String),
    ToggleFavorite(String),
    DeleteNode(String),
    CopyNodeUri(String),
    SetRoutingMode(RoutingMode),
    SetConnectionMode(ConnectionMode),
    ToggleTunMode,
    ToggleSmartRouting,
    ToggleZapret,
    FetchExitIp,
    ToggleRevealExitIp,

    // Servers / Subscriptions / Import / QR
    RefreshSubscription(String),
    RefreshAllSubscriptions,
    DeleteSubscription(String),
    ToggleImportForm,
    SetImportName(String),
    SetImportValue(String),
    SubmitImport,
    ImportFromClipboard,
    OpenImportQrDialog,
    ImportQrFile(PathBuf),
    ShowNodeQr(String),
    ExportQrPng { content: String, dest: PathBuf },
    SetNodeSearch(String),
    SetNodeFilterSub(Option<String>),
    ToggleOnlyFavorites,
    SetNodeHealthFilter(NodeHealthFilter),
    SetNodeSort(NodeSort),
    PingAllNodes,

    // Bypass / Zapret / Rules / Apps / Connections / Pulse
    SelectZapretPreset(String),
    SetBypassRightTab(BypassRightTab),
    ToggleAppPicker,
    RefreshRunningApps,
    SetAppPickerSearch(String),
    SetProcessRule { exe_name: String, action: Option<RuleAction> },
    RunPulseDiagnostic,
    TogglePulseDrawer,
    SetPulseDrawerOpen(bool),
    CopyPulseReport,
    SetNewRuleValue(String),
    SetNewRuleAction(RuleAction),
    AddRule,
    ToggleRule(String),
    RemoveRule(String),
    AddQuickConnRule { conn: ActiveConnection, action: RuleAction },
    CloseAllConnections,

    // Settings / Backdrop / Security / Backup / Logs / Updates
    SetAdvancedSettings(bool),
    SetBackdropPreset(BackdropPreset),
    SetBackdropShape(BackdropShape),
    SetGraphicsMode(GraphicsMode),
    ForceLiteMode,
    SetBackdropHueShift(f32),
    SetBackdropIntensity(f32),
    SetFluteStrength(f32),
    SetDnsPreset(DnsPreset),
    SetCustomDohUrl(String),
    SetTunStack(TunStack),
    SetFingerprint(ClientFingerprint),
    ToggleFakeIp,
    ToggleKillSwitch,
    ToggleAllowLanInKillSwitch,
    SetFixedMixedPort(u16),
    ToggleAllowLan,
    SetLanPort(u16),
    ToggleShowLanPassword,
    CopyLanPassword,
    RegenerateLanPassword,
    ToggleFragment,
    ToggleSingMux,
    ToggleTransferCheck,
    OpenExportBackupDialog,
    OpenImportBackupDialog,
    ExportEncryptedBackup { dest: PathBuf, passphrase: String },
    ImportEncryptedBackup { src: PathBuf, passphrase: String },
    ToggleAdblock,
    ToggleRejectInsecureTls,
    ToggleAllowInsecureHttpSubscriptions,
    ToggleAutoUpdateSubscriptions,
    ToggleAutoConnectOnStart,
    ToggleAutoStartWindows,
    ToggleAutoFastest,
    CopyDiagnosticsReport,
    CheckOrOpenUpdates,
    ToggleLogsDrawer,
    SetLogsDrawerOpen(bool),
    SetLogFilter(LogFilter),
    SetLogSearch(String),
    CopyFilteredLogs,
    ClearLogs,

    // Modals / Focus / Clipboard
    FocusInput(InputId),
    CloseAllModals,
    OpenFileDialog { purpose: FileDialogPurpose },
    ProceedToBackupPassphrase { exporting: bool, path: PathBuf },
    CopyText(String),
}

/// Interactive hit-test region registered during frame emission.
#[derive(Debug, Clone, PartialEq)]
pub struct HitRegion {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub action: UiAction,
    pub cursor: CursorKind,
    pub clip: Option<[f32; 4]>,
    pub drag_id: Option<DragId>,
    pub z_order: i32,
}

impl HitRegion {
    #[inline]
    pub fn contains(&self, px: f32, py: f32) -> bool {
        if let Some([cx, cy, cw, ch]) = self.clip
            && (px < cx || px > cx + cw || py < cy || py > cy + ch)
        {
            return false;
        }
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
}

/// Single-line Cyrillic & Latin aware text input state with caret & selection.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TextInputState {
    pub text: String,
    pub caret: usize,
    pub sel_anchor: Option<usize>,
    pub scroll_x: f32,
    pub masked: bool,
}

impl TextInputState {
    pub fn new(text: impl Into<String>, masked: bool) -> Self {
        let s = text.into();
        let caret = s.len();
        Self {
            text: s,
            caret,
            sel_anchor: None,
            scroll_x: 0.0,
            masked,
        }
    }

    pub fn sync_external(&mut self, value: &str) {
        if self.text != value {
            self.text = value.to_owned();
            self.caret = self.clamp_boundary(self.caret.min(self.text.len()));
            self.sel_anchor = self.sel_anchor.map(|a| self.clamp_boundary(a.min(self.text.len())));
        }
    }

    #[inline]
    fn clamp_boundary(&self, mut idx: usize) -> usize {
        idx = idx.min(self.text.len());
        while idx > 0 && !self.text.is_char_boundary(idx) {
            idx -= 1;
        }
        idx
    }

    #[inline]
    fn prev_char_boundary(&self, idx: usize) -> usize {
        let mut i = self.clamp_boundary(idx);
        if i == 0 {
            return 0;
        }
        i -= 1;
        while i > 0 && !self.text.is_char_boundary(i) {
            i -= 1;
        }
        i
    }

    #[inline]
    fn next_char_boundary(&self, idx: usize) -> usize {
        let mut i = self.clamp_boundary(idx);
        if i >= self.text.len() {
            return self.text.len();
        }
        i += 1;
        while i < self.text.len() && !self.text.is_char_boundary(i) {
            i += 1;
        }
        i
    }

    pub fn selected_range(&self) -> Option<(usize, usize)> {
        let anchor = self.clamp_boundary(self.sel_anchor?);
        let caret = self.clamp_boundary(self.caret);
        if anchor == caret {
            None
        } else {
            Some((anchor.min(caret), anchor.max(caret)))
        }
    }

    pub fn selected_text(&self) -> &str {
        if let Some((a, b)) = self.selected_range() {
            &self.text[a..b]
        } else {
            ""
        }
    }

    pub fn delete_selection(&mut self) -> bool {
        if let Some((a, b)) = self.selected_range() {
            self.text.replace_range(a..b, "");
            self.caret = a;
            self.sel_anchor = None;
            true
        } else {
            false
        }
    }

    pub fn insert_str(&mut self, s: &str) {
        let cleaned: String = s.chars().filter(|c| !c.is_control()).collect();
        if cleaned.is_empty() {
            return;
        }
        self.delete_selection();
        let pos = self.clamp_boundary(self.caret);
        self.text.insert_str(pos, &cleaned);
        self.caret = pos + cleaned.len();
        self.sel_anchor = None;
    }

    /// Inserts pasted text while preserving line breaks (`\r\n` / `\r` normalized to `\n`),
    /// stripping all other control characters. Used for multi-line inputs such as AmneziaWG/URIs.
    pub fn insert_str_multiline(&mut self, s: &str) {
        let normalized = s.replace("\r\n", "\n").replace('\r', "\n");
        let cleaned: String = normalized
            .chars()
            .filter(|c| *c == '\n' || !c.is_control())
            .collect();
        if cleaned.is_empty() {
            return;
        }
        self.delete_selection();
        let pos = self.clamp_boundary(self.caret);
        self.text.insert_str(pos, &cleaned);
        self.caret = pos + cleaned.len();
        self.sel_anchor = None;
    }

    pub fn insert_char(&mut self, ch: char) {
        if ch.is_control() {
            return;
        }
        let mut buf = [0u8; 4];
        self.insert_str(ch.encode_utf8(&mut buf));
    }

    pub fn backspace(&mut self) {
        if self.delete_selection() {
            return;
        }
        let end = self.clamp_boundary(self.caret);
        if end == 0 {
            return;
        }
        let start = self.prev_char_boundary(end);
        self.text.replace_range(start..end, "");
        self.caret = start;
    }

    pub fn delete_forward(&mut self) {
        if self.delete_selection() {
            return;
        }
        let start = self.clamp_boundary(self.caret);
        if start >= self.text.len() {
            return;
        }
        let end = self.next_char_boundary(start);
        self.text.replace_range(start..end, "");
        self.caret = start;
    }

    pub fn move_left(&mut self, shift: bool) {
        if shift {
            if self.sel_anchor.is_none() {
                self.sel_anchor = Some(self.caret);
            }
            self.caret = self.prev_char_boundary(self.caret);
        } else if let Some((a, _)) = self.selected_range() {
            self.caret = a;
            self.sel_anchor = None;
        } else {
            self.caret = self.prev_char_boundary(self.caret);
            self.sel_anchor = None;
        }
    }

    pub fn move_right(&mut self, shift: bool) {
        if shift {
            if self.sel_anchor.is_none() {
                self.sel_anchor = Some(self.caret);
            }
            self.caret = self.next_char_boundary(self.caret);
        } else if let Some((_, b)) = self.selected_range() {
            self.caret = b;
            self.sel_anchor = None;
        } else {
            self.caret = self.next_char_boundary(self.caret);
            self.sel_anchor = None;
        }
    }

    pub fn move_home(&mut self, shift: bool) {
        if shift && self.sel_anchor.is_none() {
            self.sel_anchor = Some(self.caret);
        } else if !shift {
            self.sel_anchor = None;
        }
        self.caret = 0;
    }

    pub fn move_end(&mut self, shift: bool) {
        if shift && self.sel_anchor.is_none() {
            self.sel_anchor = Some(self.caret);
        } else if !shift {
            self.sel_anchor = None;
        }
        self.caret = self.text.len();
    }

    pub fn select_all(&mut self) {
        if self.text.is_empty() {
            self.sel_anchor = None;
            self.caret = 0;
        } else {
            self.sel_anchor = Some(0);
            self.caret = self.text.len();
        }
    }

    pub fn clear(&mut self) {
        self.text.clear();
        self.caret = 0;
        self.sel_anchor = None;
        self.scroll_x = 0.0;
    }

    /// String displayed visually (bullets when masked for passwords).
    pub fn display_text(&self) -> String {
        if self.masked {
            "•".repeat(self.text.chars().count())
        } else {
            self.text.clone()
        }
    }

    /// Caret UTF-8 byte index mapped into `display_text()`.
    pub fn display_caret_byte(&self) -> usize {
        if self.masked {
            let char_idx = self.text[..self.clamp_boundary(self.caret)].chars().count();
            char_idx * '•'.len_utf8()
        } else {
            self.clamp_boundary(self.caret)
        }
    }

    /// Selection byte range mapped into `display_text()`.
    pub fn display_selection_bytes(&self) -> Option<(usize, usize)> {
        let (a, b) = self.selected_range()?;
        if self.masked {
            let ca = self.text[..a].chars().count() * '•'.len_utf8();
            let cb = self.text[..b].chars().count() * '•'.len_utf8();
            Some((ca, cb))
        } else {
            Some((a, b))
        }
    }
}

/// Smooth mouse-wheel scroll state with critically damped interpolation.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct ScrollState {
    pub offset: f32,
    pub target: f32,
    pub max_offset: f32,
    pub viewport_h: f32,
    pub content_h: f32,
}

impl ScrollState {
    pub fn set_bounds(&mut self, viewport_h: f32, content_h: f32) {
        self.viewport_h = viewport_h.max(0.0);
        self.content_h = content_h.max(0.0);
        self.max_offset = (self.content_h - self.viewport_h).max(0.0);
        self.target = self.target.clamp(0.0, self.max_offset);
        self.offset = self.offset.clamp(0.0, self.max_offset);
    }

    pub fn on_wheel(&mut self, delta_px: f32) {
        self.target = (self.target - delta_px).clamp(0.0, self.max_offset);
    }

    pub fn step(&mut self, dt_sec: f32) -> bool {
        let diff = self.target - self.offset;
        if diff.abs() < 0.35 {
            self.offset = self.target;
            return false;
        }
        let alpha = 1.0 - (-dt_sec * 18.0).exp();
        self.offset += diff * alpha;
        true
    }

    #[inline]
    pub fn is_animating(&self) -> bool {
        (self.target - self.offset).abs() >= 0.35
    }
}

/// Vertical drum-roll transition state for numeric metrics (`RollingMetricText`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RollingMetricState {
    pub prev_text: String,
    pub curr_text: String,
    pub curr_value: f32,
    pub progress: f32,
    pub going_up: bool,
}

impl RollingMetricState {
    pub fn update(&mut self, numeric_value: f32, display_text: &str, dt_sec: f32) -> bool {
        if self.curr_text.is_empty() {
            self.prev_text = display_text.to_owned();
            self.curr_text = display_text.to_owned();
            self.curr_value = numeric_value;
            self.progress = 1.0;
            self.going_up = true;
            return false;
        }
        if self.curr_text != display_text {
            self.going_up = numeric_value >= self.curr_value;
            self.prev_text = std::mem::take(&mut self.curr_text);
            self.curr_text = display_text.to_owned();
            self.curr_value = numeric_value;
            self.progress = 0.0;
        }
        if self.progress < 1.0 {
            self.progress = (self.progress + dt_sec / 0.32).min(1.0);
            return true;
        }
        false
    }
}

/// Central mutable UI frame state owned by `app.rs` and borrowed by all screens/widgets.
#[derive(Debug)]
pub struct UiWidgetState {
    // Pointer & interaction
    pub pointer_x: f32,
    pub pointer_y: f32,
    pub pointer_inside: bool,
    pub pointer_down: bool,
    pub active_drag: Option<(DragId, f32, f32)>,
    pub hovered_cursor: CursorKind,
    pub hit_regions: Vec<HitRegion>,
    pub scroll_regions: Vec<(f32, f32, f32, f32, ScrollId, i32)>,

    // Keyboard & text inputs
    pub focused_input: Option<InputId>,
    pub inputs: HashMap<InputId, TextInputState>,
    pub caret_blink_sec: f32,

    // Scrolls
    pub scrolls: HashMap<ScrollId, ScrollState>,

    // Springs & animated transitions
    pub nav_capsule_spring: Spring1D,
    pub toggle_springs: HashMap<u64, Spring1D>,
    pub switch_springs: HashMap<u64, Spring1D>,
    pub rolling_metrics: HashMap<u64, RollingMetricState>,
    pub sparkline_max_smooth: f32,

    // GPU crystal switch capture (fed directly into GlassFrame, max 6)
    pub switch_tracks: Vec<GlassRect>,
    pub switch_thumbs: Vec<GlassRect>,
    pub capture_switches: bool,

    // Modals & transient form fields
    pub modal: ActiveModal,
    pub backup_passphrase: String,
    pub file_path_input: String,
    pub qr_export_uri: Option<String>,
    pub selected_qr_node_id: Option<String>,

    // Per-frame flags / timing
    pub any_animating: bool,
    pub elapsed_sec: u64,
    pub time_sec: f32,
    pub last_dt: f32,
    pub alpha_mul: f32,
    pub z_base: i32,
    pub orb_hovered: bool,
    pub orb_pressed: bool,
    pub orb_base_cx: f32,
    pub orb_base_cy: f32,
    pub orb_base_r: f32,
    pub node_pill_rect: GlassRect,
    pub drawer_rect: GlassRect,
    pub drawer_open: f32,
}

impl Default for UiWidgetState {
    fn default() -> Self {
        Self::new()
    }
}

impl UiWidgetState {
    pub fn new() -> Self {
        let mut inputs = HashMap::new();
        inputs.insert(InputId::BackupPassphrase, TextInputState::new("", true));
        Self {
            pointer_x: 0.0,
            pointer_y: 0.0,
            pointer_inside: false,
            pointer_down: false,
            active_drag: None,
            hovered_cursor: CursorKind::Default,
            hit_regions: Vec::with_capacity(128),
            scroll_regions: Vec::with_capacity(16),
            focused_input: None,
            inputs,
            caret_blink_sec: 0.0,
            scrolls: HashMap::new(),
            nav_capsule_spring: Spring1D::new(0.0, 380.0, 0.90),
            toggle_springs: HashMap::new(),
            switch_springs: HashMap::new(),
            rolling_metrics: HashMap::new(),
            sparkline_max_smooth: 10.0,
            switch_tracks: Vec::with_capacity(6),
            switch_thumbs: Vec::with_capacity(6),
            capture_switches: true,
            modal: ActiveModal::None,
            backup_passphrase: String::new(),
            file_path_input: String::new(),
            qr_export_uri: None,
            selected_qr_node_id: None,
            any_animating: false,
            elapsed_sec: 0,
            time_sec: 0.0,
            last_dt: 1.0 / 60.0,
            alpha_mul: 1.0,
            z_base: 0,
            orb_hovered: false,
            orb_pressed: false,
            orb_base_cx: 0.0,
            orb_base_cy: 0.0,
            orb_base_r: 70.0,
            node_pill_rect: GlassRect::EMPTY,
            drawer_rect: GlassRect::EMPTY,
            drawer_open: 0.0,
        }
    }

    /// Resets transient per-frame lists before building a new UI frame.
    pub fn begin_frame(&mut self, dt_sec: f32, time_sec: f32) {
        self.hit_regions.clear();
        self.scroll_regions.clear();
        self.switch_tracks.clear();
        self.switch_thumbs.clear();
        self.capture_switches = true;
        self.any_animating = false;
        self.last_dt = dt_sec.clamp(0.001, 0.05);
        self.time_sec = time_sec;
        self.caret_blink_sec += self.last_dt;
        self.alpha_mul = 1.0;
        self.z_base = 0;

        for sc in self.scrolls.values_mut() {
            if sc.step(self.last_dt) {
                self.any_animating = true;
            }
        }
    }

    pub fn input_mut(&mut self, id: InputId) -> &mut TextInputState {
        let masked = id == InputId::BackupPassphrase;
        self.inputs
            .entry(id)
            .or_insert_with(|| TextInputState::new("", masked))
    }

    pub fn scroll_mut(&mut self, id: ScrollId) -> &mut ScrollState {
        self.scrolls.entry(id).or_default()
    }

    pub fn register_scroll_area(&mut self, x: f32, y: f32, w: f32, h: f32, id: ScrollId) {
        self.scroll_regions.push((x, y, w, h, id, self.z_base));
    }

    /// Registers a GPU crystal segmented switch (up to 6 slots for `liquid_glass.wgsl`).
    pub fn register_crystal_switch(&mut self, track: GlassRect, thumb: GlassRect) {
        if self.capture_switches && self.switch_tracks.len() < 6 && track.is_visible() {
            self.switch_tracks.push(track);
            self.switch_thumbs.push(thumb);
        }
    }

    pub fn push_hit(&mut self, x: f32, y: f32, w: f32, h: f32, action: UiAction, cursor: CursorKind) {
        self.push_hit_clipped(x, y, w, h, action, cursor, None, None);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push_hit_clipped(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        action: UiAction,
        cursor: CursorKind,
        clip: Option<[f32; 4]>,
        drag_id: Option<DragId>,
    ) {
        self.hit_regions.push(HitRegion {
            x,
            y,
            w,
            h,
            action,
            cursor,
            clip,
            drag_id,
            z_order: self.z_base,
        });
    }

    #[inline]
    pub fn is_hovered(&self, x: f32, y: f32, w: f32, h: f32, clip: Option<[f32; 4]>) -> bool {
        if !self.pointer_inside {
            return false;
        }
        let px = self.pointer_x;
        let py = self.pointer_y;
        if let Some([cx, cy, cw, ch]) = clip
            && (px < cx || px > cx + cw || py < cy || py > cy + ch)
        {
            return false;
        }
        px >= x && px <= x + w && py >= y && py <= y + h
    }

    /// Resolves topmost hit region at `(px, py)` by `(z_order DESC, LIFO order)`.
    pub fn top_hit_at(&self, px: f32, py: f32) -> Option<&HitRegion> {
        let mut best: Option<(i32, usize, &HitRegion)> = None;
        for (idx, region) in self.hit_regions.iter().enumerate() {
            if region.contains(px, py) {
                match best {
                    None => best = Some((region.z_order, idx, region)),
                    Some((bz, bi, _)) => {
                        if region.z_order > bz || (region.z_order == bz && idx > bi) {
                            best = Some((region.z_order, idx, region));
                        }
                    }
                }
            }
        }
        best.map(|(_, _, r)| r)
    }

    /// Resolves topmost scrollable container under `(px, py)`.
    pub fn top_scroll_at(&self, px: f32, py: f32) -> Option<ScrollId> {
        let mut best: Option<(i32, usize, ScrollId)> = None;
        for (idx, &(x, y, w, h, id, z)) in self.scroll_regions.iter().enumerate() {
            if px >= x && px <= x + w && py >= y && py <= y + h {
                match best {
                    None => best = Some((z, idx, id)),
                    Some((bz, bi, _)) => {
                        if z > bz || (z == bz && idx > bi) {
                            best = Some((z, idx, id));
                        }
                    }
                }
            }
        }
        best.map(|(_, _, id)| id)
    }

    pub fn update_hover_cursor(&mut self) -> CursorKind {
        if self.active_drag.is_some() {
            self.hovered_cursor = CursorKind::Grabbing;
            return self.hovered_cursor;
        }
        if !self.pointer_inside {
            self.hovered_cursor = CursorKind::Default;
            return self.hovered_cursor;
        }
        self.hovered_cursor = self
            .top_hit_at(self.pointer_x, self.pointer_y)
            .map(|r| r.cursor)
            .unwrap_or(CursorKind::Default);
        self.hovered_cursor
    }
}

/// Stable FNV-1a 64-bit hash for stateless widget animation keys.
#[inline]
pub fn widget_key(label: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in label.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

/// Formats session uptime matching `formatDuration` in `LiquidVpnScreen.kt`.
pub fn format_duration(total_sec: u64) -> String {
    let h = total_sec / 3600;
    let m = (total_sec % 3600) / 60;
    let s = total_sec % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

/// Color accent for numeric latency values.
pub fn ping_color(ms: i32) -> UiColor {
    if ms <= 0 {
        palette::accent_danger()
    } else if ms < 80 {
        palette::accent_connected()
    } else if ms < 180 {
        palette::accent_warn()
    } else {
        palette::accent_danger()
    }
}

/// Formatted latency text + color for a `NodeHealth` entry.
pub fn ping_display_and_color(health: &NodeHealth) -> (String, UiColor) {
    match health {
        NodeHealth::Untested => ("—".into(), palette::text_muted()),
        NodeHealth::Testing => ("…".into(), palette::accent_connecting()),
        NodeHealth::Alive { ms, jitter_ms } => {
            let txt = if *jitter_ms > 0 {
                format!("{ms}±{jitter_ms} мс")
            } else {
                format!("{ms} мс")
            };
            (txt, ping_color(*ms))
        }
        NodeHealth::Cached { ms, .. } => (format!("{ms} мс"), palette::text_secondary()),
        NodeHealth::Dead { .. } => ("Не отвечает".into(), palette::accent_danger()),
    }
}

/// Returns `true` for protocols highlighted in cyan (`WebRTC` / `vkturn`).
pub fn node_is_accent_proto(node: &ServerNode) -> bool {
    node.obfs_kind
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("webrtc"))
        || node.protocol_kind == "vkturn"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_input_supports_cyrillic_editing_and_caret() {
        let mut inp = TextInputState::new("", false);
        inp.insert_str("Привет");
        assert_eq!(inp.text, "Привет");
        assert_eq!(inp.caret, "Привет".len());
        inp.move_left(false);
        inp.move_left(false);
        inp.insert_char('ё');
        assert_eq!(inp.text, "Привёет");
        inp.backspace();
        assert_eq!(inp.text, "Привет");
        inp.delete_forward();
        assert_eq!(inp.text, "Привт");
        inp.move_home(false);
        inp.delete_forward();
        assert_eq!(inp.text, "ривт");
        inp.select_all();
        assert_eq!(inp.selected_text(), "ривт");
        inp.insert_str("Амстердам");
        assert_eq!(inp.text, "Амстердам");
        assert_eq!(inp.selected_range(), None);
    }

    #[test]
    fn text_input_masked_display_maps_caret_safely() {
        let mut inp = TextInputState::new("пароль123", true);
        assert_eq!(inp.display_text(), "•••••••••");
        inp.move_home(false);
        inp.move_right(false);
        inp.move_right(false);
        assert_eq!(inp.display_caret_byte(), 2 * '•'.len_utf8());
    }

    #[test]
    fn rolling_metric_tracks_rise_and_fall_direction() {
        let mut m = RollingMetricState::default();
        assert!(!m.update(10.0, "10 МБ", 0.016));
        assert_eq!(m.progress, 1.0);
        assert!(m.update(25.0, "25 МБ", 0.016));
        assert!(m.going_up);
        assert_eq!(m.prev_text, "10 МБ");
        assert_eq!(m.curr_text, "25 МБ");
        assert!(m.update(12.0, "12 МБ", 0.016));
        assert!(!m.going_up);
        assert_eq!(m.prev_text, "25 МБ");
    }

    #[test]
    fn hit_test_respects_z_order_lifo_and_clip() {
        let mut ui = UiWidgetState::new();
        ui.z_base = 0;
        ui.push_hit(0.0, 0.0, 100.0, 100.0, UiAction::ToggleConnect, CursorKind::Pointer);
        ui.push_hit_clipped(
            0.0,
            0.0,
            100.0,
            100.0,
            UiAction::ToggleNodePicker,
            CursorKind::Pointer,
            Some([0.0, 0.0, 50.0, 50.0]),
            None,
        );
        ui.z_base = 10;
        ui.push_hit(20.0, 20.0, 40.0, 40.0, UiAction::CloseAllModals, CursorKind::Pointer);

        // Modal z=10 wins over lower z=0.
        assert_eq!(ui.top_hit_at(30.0, 30.0).unwrap().action, UiAction::CloseAllModals);
        // Inside clipped region z=0 LIFO wins.
        assert_eq!(ui.top_hit_at(10.0, 10.0).unwrap().action, UiAction::ToggleNodePicker);
        // Outside clip falls back to unclipped base.
        assert_eq!(ui.top_hit_at(80.0, 80.0).unwrap().action, UiAction::ToggleConnect);
    }

    #[test]
    fn scroll_state_clamps_and_converges() {
        let mut s = ScrollState::default();
        s.set_bounds(100.0, 300.0);
        s.on_wheel(-500.0);
        assert_eq!(s.target, 200.0);
        for _ in 0..80 {
            s.step(1.0 / 60.0);
        }
        assert!((s.offset - 200.0).abs() < 0.5);
        s.on_wheel(999.0);
        assert_eq!(s.target, 0.0);
    }
}
