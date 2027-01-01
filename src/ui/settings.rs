//! Client settings, Kill Switch (WFP), Allow LAN, encrypted backups, and backdrop studio tab.
//!
//! Mirrors `SettingsTabContent` from `Screens.kt`. All switches inside scrolled cards use
//! `self_contained = true` so nothing ghosts through the clip region during scrolling.

use crate::config_builder::LAN_AUTH_USERNAME;
use crate::model::{
    APP_CODENAME, APP_VERSION, BackdropPreset, BackdropShape, ClientFingerprint, ConnectionMode,
    DnsPreset, GraphicsMode, TunStack, VpnUiState,
};
use crate::text::{FontRole, TextEngine};
use crate::ui::theme::{TabCards, UiTheme};
use crate::ui::widgets::{
    draw_action_button, draw_glass_toggle, draw_mini_tag, draw_scrollbar, draw_section_cap,
    draw_slim_slider, draw_slim_switch, draw_text_shadowed, truncate_to_width,
};
use crate::ui::{CursorKind, DragId, InputId, ScrollId, UiAction, UiWidgetState, draw_input_field};
use crate::ui_quads::{DrawList, UiColor};

/// Grid layout constants verified by unit tests so presets/shapes never drop an item.
pub const PRESET_GRID_COLS: usize = 3;
pub const SHAPE_GRID_COLS: usize = 4;

/// `Интенсивность` slider range (matches `apply_slider_drag` + `SetBackdropIntensity` clamp).
pub const INTENSITY_MIN: f32 = 0.45;
pub const INTENSITY_MAX: f32 = 1.35;

// Right appearance card vertical rhythm (dp). Tuned so all 12 palettes + 3 sliders +
// Graphics + all 8 shapes fit without scrolling at the 1140×720 minimum window.
const RC_CAP_H: f32 = 18.0;
const RC_PRESET_H: f32 = 30.0;
const RC_PRESET_GAP: f32 = 5.0;
const RC_AFTER_PRESETS: f32 = 8.0;
const RC_SLIDER_LABEL_H: f32 = 17.0;
const RC_SLIDER_H: f32 = 22.0;
const RC_SUBCAP_H: f32 = 16.0;
const RC_GFX_SW_H: f32 = 28.0;
const RC_AFTER_GFX: f32 = 10.0;
const RC_SHAPE_H: f32 = 28.0;
const RC_SHAPE_GAP: f32 = 5.0;
const RC_BOTTOM_PAD: f32 = 6.0;
const RC_ABOUT_H: f32 = 50.0;
const RC_ABOUT_GAP: f32 = 10.0;

/// Exact scrollable content height of the right appearance card (matches the draw code).
fn right_card_content_h(theme: &UiTheme) -> f32 {
    let preset_rows = BackdropPreset::ALL.len().div_ceil(PRESET_GRID_COLS) as f32;
    let shape_rows = BackdropShape::ALL.len().div_ceil(SHAPE_GRID_COLS) as f32;
    theme.dp(RC_CAP_H)
        + preset_rows * (theme.dp(RC_PRESET_H) + theme.dp(RC_PRESET_GAP))
        + theme.dp(RC_AFTER_PRESETS)
        + 3.0 * (theme.dp(RC_SLIDER_LABEL_H) + theme.dp(RC_SLIDER_H))
        + theme.dp(RC_SUBCAP_H)
        + theme.dp(RC_GFX_SW_H)
        + theme.dp(RC_AFTER_GFX)
        + theme.dp(RC_SUBCAP_H)
        + shape_rows * theme.dp(RC_SHAPE_H)
        + (shape_rows - 1.0).max(0.0) * theme.dp(RC_SHAPE_GAP)
        + theme.dp(RC_BOTTOM_PAD)
}

/// Returns the preserved draft buffer for a deferred-commit input (`CustomDohUrl`, ports).
///
/// Unsaved edits survive re-renders (clicking `Применить` / `OK` never drops them), but when
/// the *external* value changes (backup import, engine rejected/normalised a value) the draft
/// is re-seeded from it.
fn draft_input_value(ui: &mut UiWidgetState, id: InputId, external: &str) -> String {
    thread_local! {
        static DRAFT_SEEDS: std::cell::RefCell<std::collections::HashMap<InputId, String>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    let external_changed = DRAFT_SEEDS.with(|m| {
        let mut m = m.borrow_mut();
        match m.get(&id) {
            Some(prev) if prev == external => false,
            _ => {
                let had_seed = m.contains_key(&id);
                m.insert(id, external.to_owned());
                had_seed
            }
        }
    });
    let st = ui
        .inputs
        .entry(id)
        .or_insert_with(|| crate::ui::TextInputState::new(external, false));
    if external_changed {
        st.sync_external(external);
        st.caret = st.text.len();
        st.sel_anchor = None;
    }
    st.text.clone()
}

/// Strips non-digits from a port draft (max 5 chars) and writes the cleaned text back.
fn port_draft_value(ui: &mut UiWidgetState, id: InputId, external: &str) -> String {
    let draft = draft_input_value(ui, id, external);
    let cleaned: String = draft.chars().filter(|c| c.is_ascii_digit()).take(5).collect();
    if cleaned != draft {
        ui.input_mut(id).sync_external(&cleaned);
    }
    cleaned
}

/// Parses a port draft: empty = `0` (auto), `1..=65535` valid, anything else `None`.
pub(crate) fn parse_port_draft(draft: &str) -> Option<u16> {
    let t = draft.trim();
    if t.is_empty() {
        return Some(0);
    }
    t.parse::<u16>().ok()
}

/// Renders the complete Settings tab (`card0`, `card1`, `card2`).
pub fn render(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    cards: &TabCards,
) {
    render_header_card(dl, text, ui, theme, vpn, cards);
    render_left_settings_card(dl, text, ui, theme, vpn, cards);
    render_right_appearance_card(dl, text, ui, theme, vpn, cards);
}

fn render_header_card(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    cards: &TabCards,
) {
    let c0 = cards.c0;
    if !c0.is_visible() {
        return;
    }
    let pad = theme.dp(18.0);
    let x = c0.left() + pad;
    let y = c0.top() + pad;
    let inner_w = (c0.width() - pad * 2.0).max(160.0);
    let inner_h = (c0.height() - pad * 2.0).max(36.0);
    let alpha = ui.alpha_mul;

    draw_section_cap(dl, text, "КОНФИГУРАЦИЯ КЛИЕНТА", x, y + theme.dp(2.0), theme, alpha);
    let title_px = theme.sp(18.0);
    draw_text_shadowed(
        dl,
        text,
        "Настройки",
        x,
        y + theme.dp(18.0),
        FontRole::UnboundedSemiBold,
        title_px,
        title_px * 1.18,
        theme.text_primary.mul_alpha(alpha),
        None,
        theme,
    );

    let sw_w = theme.dp(236.0);
    let sw_h = theme.dp(32.0);
    let mode_opts = [
        (false, "Простой", UiAction::SetAdvancedSettings(false)),
        (true, "Расширенный", UiAction::SetAdvancedSettings(true)),
    ];
    draw_slim_switch(
        dl,
        text,
        ui,
        "settings_advanced_switch",
        x + inner_w - sw_w,
        y + (inner_h - sw_h) * 0.5,
        sw_w,
        sw_h,
        &mode_opts,
        vpn.advanced_settings,
        10.6,
        true,
        theme,
    );
}

fn render_left_settings_card(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    cards: &TabCards,
) {
    let c1 = cards.c1;
    if !c1.is_visible() {
        return;
    }
    let s = theme.scale;
    let pad = theme.dp(20.0);
    let x = c1.left() + pad;
    let y = c1.top() + pad;
    let inner_w = (c1.width() - pad * 2.0).max(180.0);
    let inner_h = (c1.height() - pad * 2.0).max(120.0);
    let alpha = ui.alpha_mul;

    // Precompute dynamic content height so scroll bounds are exact.
    let mut est_h = theme.dp(26.0) // cap
        + theme.dp(60.0) // ConnectionMode
        + theme.dp(98.0) // DNS + custom DoH
        + theme.dp(13.0) // divider
        + 4.0 * theme.dp(44.0) // 4 core toggles
        + theme.dp(138.0) // Kill Switch WFP box
        + 3.0 * theme.dp(44.0); // AdBlock, RejectInsecure, HTTP subs
    if vpn.advanced_settings {
        est_h += theme.dp(28.0) // divider + cap
            + theme.dp(60.0) // TUN Stack
            + theme.dp(60.0) // Fingerprint
            + theme.dp(44.0) // Fake-IP
            + theme.dp(if vpn.allow_lan_enabled { 174.0 } else { 104.0 }) // Allow LAN box
            + 3.0 * theme.dp(44.0) // Fragment, SingMux, Transfer Check
            + theme.dp(44.0); // Export/Import backup
    }
    est_h += theme.dp(16.0);

    let need_bar = est_h > inner_h + 1.0;
    let cw = if need_bar { (inner_w - theme.dp(9.0)).max(150.0) } else { inner_w };

    ui.register_scroll_area(x, y, inner_w, inner_h, ScrollId::SettingsLeft);
    let scroll_y = {
        let sc = ui.scroll_mut(ScrollId::SettingsLeft);
        sc.set_bounds(inner_h, est_h);
        sc.offset
    };

    dl.with_clip(x, y, cw, inner_h, |dl| {
        let mut cy = y - scroll_y;

        draw_section_cap(
            dl,
            text,
            if vpn.advanced_settings {
                "ЯДРО, СЕТЬ И РАСШИРЕННЫЕ"
            } else {
                "СЕТЬ И ЗАЩИТА"
            },
            x,
            cy,
            theme,
            alpha,
        );
        cy += theme.dp(24.0);

        // Connection Mode
        let lbl_px = theme.sp(12.4);
        draw_text_shadowed(dl, text, "Режим подключения", x, cy, FontRole::InterMedium, lbl_px, lbl_px * 1.25, theme.text_primary.mul_alpha(alpha), None, theme);
        cy += theme.dp(22.0);
        let cm_opts = [
            (ConnectionMode::VpnTun, "TUN", UiAction::SetConnectionMode(ConnectionMode::VpnTun)),
            (ConnectionMode::SystemProxy, "Proxy", UiAction::SetConnectionMode(ConnectionMode::SystemProxy)),
            (ConnectionMode::Local, "Local", UiAction::SetConnectionMode(ConnectionMode::Local)),
        ];
        draw_slim_switch(dl, text, ui, "set_conn_mode", x, cy, cw, theme.dp(30.0), &cm_opts, vpn.connection_mode, 10.6, true, theme);
        cy += theme.dp(40.0);

        // DNS Preset + Custom DoH URL
        draw_text_shadowed(dl, text, "DNS-пресет (DoH)", x, cy, FontRole::InterMedium, lbl_px, lbl_px * 1.25, theme.text_primary.mul_alpha(alpha), None, theme);
        cy += theme.dp(22.0);
        let dns_opts = [
            (DnsPreset::YandexDoh, "Yandex", UiAction::SetDnsPreset(DnsPreset::YandexDoh)),
            (DnsPreset::Cloudflare, "Cloudflare", UiAction::SetDnsPreset(DnsPreset::Cloudflare)),
            (DnsPreset::Quad9, "Quad9", UiAction::SetDnsPreset(DnsPreset::Quad9)),
            (DnsPreset::AdGuard, "AdGuard", UiAction::SetDnsPreset(DnsPreset::AdGuard)),
        ];
        draw_slim_switch(dl, text, ui, "set_dns_preset", x, cy, cw, theme.dp(30.0), &dns_opts, vpn.dns_preset, 10.0, true, theme);
        cy += theme.dp(36.0);

        let doh_apply_lbl = "Применить";
        let fpx = theme.sp(11.2);
        let (ap_tw, _) = text.measure_text(doh_apply_lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
        let ap_w = (ap_tw + theme.dp(24.0)).round();
        let doh_w = (cw - ap_w - theme.dp(6.0)).max(100.0);
        let doh_draft = draft_input_value(ui, InputId::CustomDohUrl, &vpn.custom_doh_url);
        draw_input_field(
            dl,
            text,
            ui,
            InputId::CustomDohUrl,
            x,
            cy,
            doh_w,
            theme.dp(30.0),
            &doh_draft,
            "Свой DoH (https://dns.example/dns-query)",
            theme,
        );
        draw_action_button(
            dl,
            text,
            ui,
            doh_apply_lbl,
            x + doh_w + theme.dp(6.0),
            cy,
            Some(theme.dp(30.0)),
            theme.accent_connected,
            false,
            UiAction::SetCustomDohUrl(doh_draft),
            theme,
        );
        cy += theme.dp(40.0);

        dl.push_round_rect(x, cy, cw, (1.0 * s).max(1.0), 0.5, UiColor::WHITE.with_alpha(0.08 * alpha));
        cy += theme.dp(12.0);

        // Core toggles (always visible!)
        cy += draw_setting_toggle_row(dl, text, ui, "set_auto_conn", "Автоподключение при старте", "Поднимать выбранный узел сразу", vpn.auto_connect_on_start, theme.accent_connected, UiAction::ToggleAutoConnectOnStart, x, cy, cw, theme);
        cy += draw_setting_toggle_row(dl, text, ui, "set_auto_start", "Запускать с Windows", "Тихий старт в системном трее", vpn.auto_start_windows, theme.accent_connected, UiAction::ToggleAutoStartWindows, x, cy, cw, theme);
        cy += draw_setting_toggle_row(dl, text, ui, "set_auto_sub", "Автообновление подписок", "Раз в 6 ч (через туннель при подключении)", vpn.auto_update_subscriptions, theme.accent_connected, UiAction::ToggleAutoUpdateSubscriptions, x, cy, cw, theme);
        cy += draw_setting_toggle_row(dl, text, ui, "set_auto_fast", "Автовыбор быстрого узла", "Балансировщик AUTO по выбранной цели", vpn.auto_fastest_enabled, theme.accent_connected, UiAction::ToggleAutoFastest, x, cy, cw, theme);

        // Kill Switch (WFP) box
        let ks_h = theme.dp(128.0);
        let ks_r = theme.dp(12.0);
        dl.push_round_rect(x, cy, cw, ks_h, ks_r, UiColor::rgb_hex_alpha(0x05080F, 0.42 * alpha));
        dl.push_stroke_rect(
            x,
            cy,
            cw,
            ks_h,
            ks_r,
            (0.75 * s).max(0.75),
            if vpn.kill_switch_engaged {
                theme.accent_connected.with_alpha(0.45 * alpha)
            } else {
                UiColor::WHITE.with_alpha(0.12 * alpha)
            },
        );
        let kp = theme.dp(10.0);
        let kw = cw - kp * 2.0;
        let mut ky = cy + kp;
        draw_text_shadowed(dl, text, "Kill Switch (WFP)", x + kp, ky + theme.dp(1.0), FontRole::InterSemiBold, lbl_px, lbl_px * 1.25, theme.text_primary.mul_alpha(alpha), None, theme);
        let (ks_lbl, ks_col) = if vpn.kill_switch_engaged {
            ("Активен", theme.accent_connected)
        } else if !vpn.kill_switch_enabled {
            ("Выкл.", theme.text_secondary)
        } else if vpn.connection_mode != ConnectionMode::VpnTun || vpn.zapret_enabled {
            ("Только TUN", theme.accent_warn)
        } else {
            ("Ожидает TUN", theme.accent_connecting)
        };
        let tpx = theme.sp(theme.font_tag_sp);
        let (ktw, _) = text.measure_text(ks_lbl, FontRole::JetBrainsMonoMedium, tpx, tpx * 1.2, None);
        draw_mini_tag(dl, text, ks_lbl, x + kp + kw - (ktw + theme.dp(12.0)), ky, ks_col, if vpn.kill_switch_engaged { 0.18 } else { 0.08 }, theme, alpha);
        ky += theme.dp(26.0);
        ky += draw_setting_toggle_row(dl, text, ui, "set_ks_en", "Блокировать трафик вне VPN", "Постоянные фильтры WFP (устойчивы к сбою)", vpn.kill_switch_enabled, theme.accent_connected, UiAction::ToggleKillSwitch, x + kp, ky, kw, theme);
        draw_setting_toggle_row(dl, text, ui, "set_ks_lan", "Разрешить LAN в Kill Switch", "Доступ к локальной сети 10/172.16/192.168", vpn.allow_lan_in_kill_switch, theme.accent_connected, UiAction::ToggleAllowLanInKillSwitch, x + kp, ky, kw, theme);
        cy += ks_h + theme.dp(10.0);

        cy += draw_setting_toggle_row(dl, text, ui, "set_adblock", "AdBlock (MRS)", "Фильтрация рекламы и трекеров", vpn.adblock_enabled, theme.accent_connected, UiAction::ToggleAdblock, x, cy, cw, theme);
        cy += draw_setting_toggle_row(dl, text, ui, "set_reject_tls", "Отклонять insecure TLS", "Принудительно проверять сертификаты", vpn.reject_insecure_tls, theme.accent_connected, UiAction::ToggleRejectInsecureTls, x, cy, cw, theme);
        cy += draw_setting_toggle_row(dl, text, ui, "set_http_sub", "Разрешать HTTP-подписки", "Небезопасный режим (только по доверию)", vpn.allow_insecure_http_subscriptions, theme.accent_warn, UiAction::ToggleAllowInsecureHttpSubscriptions, x, cy, cw, theme);

        // Advanced section
        if vpn.advanced_settings {
            cy += theme.dp(4.0);
            dl.push_round_rect(x, cy, cw, (1.0 * s).max(1.0), 0.5, UiColor::WHITE.with_alpha(0.08 * alpha));
            cy += theme.dp(12.0);
            draw_section_cap(dl, text, "РАСШИРЕННЫЕ ПАРАМЕТРЫ ЯДРА", x, cy, theme, alpha);
            cy += theme.dp(20.0);

            // TUN Stack
            draw_text_shadowed(dl, text, "TUN Stack", x, cy, FontRole::InterMedium, lbl_px, lbl_px * 1.25, theme.text_primary.mul_alpha(alpha), None, theme);
            cy += theme.dp(22.0);
            let ts_opts = [
                (TunStack::Mixed, "mixed", UiAction::SetTunStack(TunStack::Mixed)),
                (TunStack::System, "system", UiAction::SetTunStack(TunStack::System)),
                (TunStack::Gvisor, "gvisor", UiAction::SetTunStack(TunStack::Gvisor)),
            ];
            draw_slim_switch(dl, text, ui, "set_tun_stack", x, cy, cw, theme.dp(30.0), &ts_opts, vpn.tun_stack, 10.4, true, theme);
            cy += theme.dp(40.0);

            // Client Fingerprint
            draw_text_shadowed(dl, text, "Client Fingerprint", x, cy, FontRole::InterMedium, lbl_px, lbl_px * 1.25, theme.text_primary.mul_alpha(alpha), None, theme);
            cy += theme.dp(22.0);
            let fp_opts = [
                (ClientFingerprint::Chrome, "chrome", UiAction::SetFingerprint(ClientFingerprint::Chrome)),
                (ClientFingerprint::Firefox, "firefox", UiAction::SetFingerprint(ClientFingerprint::Firefox)),
                (ClientFingerprint::Safari, "safari", UiAction::SetFingerprint(ClientFingerprint::Safari)),
                (ClientFingerprint::Random, "random", UiAction::SetFingerprint(ClientFingerprint::Random)),
            ];
            draw_slim_switch(dl, text, ui, "set_fingerprint", x, cy, cw, theme.dp(30.0), &fp_opts, vpn.fingerprint, 10.0, true, theme);
            cy += theme.dp(40.0);

            cy += draw_setting_toggle_row(dl, text, ui, "set_fake_ip", "Fake-IP", "Быстрый резолвинг внутри туннеля", vpn.fake_ip_enabled, theme.accent_connected, UiAction::ToggleFakeIp, x, cy, cw, theme);

            // Fixed mixed-port + Allow LAN box
            let lan_h = theme.dp(if vpn.allow_lan_enabled { 166.0 } else { 96.0 });
            dl.push_round_rect(x, cy, cw, lan_h, ks_r, UiColor::rgb_hex_alpha(0x05080F, 0.42 * alpha));
            dl.push_stroke_rect(x, cy, cw, lan_h, ks_r, (0.75 * s).max(0.75), UiColor::WHITE.with_alpha(0.12 * alpha));
            let mut ly = cy + kp;
            draw_section_cap(dl, text, "ПОРТ И ALLOW LAN (CSPRNG)", x + kp, ly, theme, alpha);
            ly += theme.dp(18.0);

            let ok_w = theme.dp(48.0);
            let mp_w = (kw - ok_w - theme.dp(6.0)).max(80.0);
            let mp_default = if vpn.fixed_mixed_port > 0 { vpn.fixed_mixed_port.to_string() } else { String::new() };
            let mp_draft = port_draft_value(ui, InputId::FixedMixedPort, &mp_default);
            draw_input_field(dl, text, ui, InputId::FixedMixedPort, x + kp, ly, mp_w, theme.dp(28.0), &mp_draft, "Fixed mixed-port (0 = авто)", theme);
            let mp_action = parse_port_draft(&mp_draft).map_or(UiAction::NoOp, UiAction::SetFixedMixedPort);
            draw_action_button(dl, text, ui, "OK", x + kp + mp_w + theme.dp(6.0), ly, Some(theme.dp(28.0)), if matches!(mp_action, UiAction::NoOp) { theme.accent_danger } else { theme.accent_connected }, false, mp_action, theme);
            ly += theme.dp(34.0);

            ly += draw_setting_toggle_row(dl, text, ui, "set_allow_lan", "Allow LAN", "Обязателен CSPRNG-пароль", vpn.allow_lan_enabled, theme.accent_connected, UiAction::ToggleAllowLan, x + kp, ly, kw, theme);
            if vpn.allow_lan_enabled {
                let lp_default = if vpn.lan_port > 0 { vpn.lan_port.to_string() } else { String::new() };
                let lp_draft = port_draft_value(ui, InputId::LanPort, &lp_default);
                draw_input_field(dl, text, ui, InputId::LanPort, x + kp, ly, mp_w, theme.dp(28.0), &lp_draft, "LAN порт (0 = авто)", theme);
                let lp_action = parse_port_draft(&lp_draft).map_or(UiAction::NoOp, UiAction::SetLanPort);
                draw_action_button(dl, text, ui, "OK", x + kp + mp_w + theme.dp(6.0), ly, Some(theme.dp(28.0)), if matches!(lp_action, UiAction::NoOp) { theme.accent_danger } else { theme.accent_connected }, false, lp_action, theme);
                ly += theme.dp(34.0);

                let masked = if vpn.show_lan_password {
                    format!("{LAN_AUTH_USERNAME}:{}", vpn.lan_password)
                } else {
                    format!("{LAN_AUTH_USERNAME}:••••••••••••")
                };
                let mut rx = x + kp + kw;
                for (lbl, act) in [
                    ("Нов.", UiAction::RegenerateLanPassword),
                    ("Коп.", UiAction::CopyLanPassword),
                    (if vpn.show_lan_password { "Скр." } else { "Пок." }, UiAction::ToggleShowLanPassword),
                ] {
                    let (btw, _) = text.measure_text(lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
                    let bw = (btw + theme.dp(20.0)).round();
                    rx -= bw;
                    draw_action_button(dl, text, ui, lbl, rx, ly, Some(theme.dp(26.0)), theme.text_primary, false, act, theme);
                    rx -= theme.dp(5.0);
                }
                let mpx = theme.sp(10.0);
                let m_fit = truncate_to_width(text, &masked, FontRole::JetBrainsMonoMedium, mpx, (rx - (x + kp) - theme.dp(6.0)).max(40.0));
                text.draw_text(dl, &m_fit, x + kp, ly + theme.dp(6.0), FontRole::JetBrainsMonoMedium, mpx, mpx * 1.2, theme.text_primary.mul_alpha(alpha), None, None);
            }
            cy += lan_h + theme.dp(10.0);

            let frag_sub = if vpn.zapret_enabled {
                "Внимание: Zapret активен (двойная фрагментация)"
            } else {
                "TLS/TCP десинк; пропуск на Hy2/WebRTC"
            };
            cy += draw_setting_toggle_row(dl, text, ui, "set_frag", "Fragment", frag_sub, vpn.fragment_enabled, theme.accent_connected, UiAction::ToggleFragment, x, cy, cw, theme);
            cy += draw_setting_toggle_row(dl, text, ui, "set_smux", "SingMux", "Мультиплексирование h2mux (TLS/TCP)", vpn.sing_mux_enabled, theme.accent_connected, UiAction::ToggleSingMux, x, cy, cw, theme);
            cy += draw_setting_toggle_row(dl, text, ui, "set_xfer", "Transfer Check (64 KiB)", "DPI-freeze проба пропускной способности", vpn.transfer_check_enabled, theme.accent_connected, UiAction::ToggleTransferCheck, x, cy, cw, theme);

            cy += theme.dp(4.0);
            let b_gap = theme.dp(8.0);
            let bw = ((cw - b_gap) * 0.5).floor();
            draw_wide_button(dl, text, ui, "Экспорт .astatbackup", x, cy, bw, theme.dp(30.0), theme.accent_connected, UiAction::OpenExportBackupDialog, theme);
            draw_wide_button(dl, text, ui, "Импорт .astatbackup", x + bw + b_gap, cy, cw - bw - b_gap, theme.dp(30.0), theme.text_primary, UiAction::OpenImportBackupDialog, theme);
        }
    });
    if need_bar {
        draw_scrollbar(dl, ui, ScrollId::SettingsLeft, x + inner_w - theme.dp(3.0), y, inner_h, theme);
    }
}

fn render_right_appearance_card(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    cards: &TabCards,
) {
    let c2 = cards.c2;
    if !c2.is_visible() {
        return;
    }
    let s = theme.scale;
    let pad = theme.dp(20.0);
    let x = c2.left() + pad;
    let y = c2.top() + pad;
    let inner_w = (c2.width() - pad * 2.0).max(180.0);
    let inner_h = (c2.height() - pad * 2.0).max(140.0);
    let alpha = ui.alpha_mul;

    let accent = UiColor::rgb_hex(vpn.backdrop_preset.accent_hex());

    // Reserve pinned bottom about card
    let about_h = theme.dp(RC_ABOUT_H);
    let top_h = (inner_h - about_h - theme.dp(RC_ABOUT_GAP)).max(100.0);
    let preset_rows = BackdropPreset::ALL.len().div_ceil(PRESET_GRID_COLS);
    let est_h = right_card_content_h(theme);

    let need_bar = est_h > top_h + 1.0;
    let cw = if need_bar { (inner_w - theme.dp(9.0)).max(150.0) } else { inner_w };

    ui.register_scroll_area(x, y, inner_w, top_h, ScrollId::SettingsRight);
    let scroll_y = {
        let sc = ui.scroll_mut(ScrollId::SettingsRight);
        sc.set_bounds(top_h, est_h);
        sc.offset
    };

    dl.with_clip(x, y, cw, top_h, |dl| {
        let mut cy = y - scroll_y;
        draw_section_cap(dl, text, "ЦВЕТ И РИФЛЁНОЕ СТЕКЛО", x, cy, theme, alpha);
        cy += theme.dp(RC_CAP_H);

        // 12 palette presets grid (3 cols x 4 rows)
        let pg = theme.dp(RC_PRESET_GAP);
        let ph = theme.dp(RC_PRESET_H);
        let pw = ((cw - pg * (PRESET_GRID_COLS as f32 - 1.0)) / PRESET_GRID_COLS as f32).floor();
        let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);
        for (idx, preset) in BackdropPreset::ALL.iter().enumerate() {
            let col = idx % PRESET_GRID_COLS;
            let row = idx / PRESET_GRID_COLS;
            let px = x + col as f32 * (pw + pg);
            let py = cy + row as f32 * (ph + pg);
            let sel = *preset == vpn.backdrop_preset;
            let hovered = ui.is_hovered(px, py, pw, ph, clip);
            let r = theme.dp(11.0);
            dl.push_round_rect(
                px,
                py,
                pw,
                ph,
                r,
                if sel {
                    UiColor::rgb_hex_alpha(0x0C1524, 0.56 * alpha)
                } else if hovered {
                    UiColor::rgb_hex_alpha(0x0D1422, 0.44 * alpha)
                } else {
                    UiColor::rgb_hex_alpha(0x060A13, 0.34 * alpha)
                },
            );
            dl.push_stroke_rect(
                px,
                py,
                pw,
                ph,
                r,
                (if sel { 1.2 } else { 0.75 } * s).max(0.75),
                if sel {
                    UiColor::rgb_hex(preset.accent_hex()).with_alpha(0.75 * alpha)
                } else {
                    UiColor::WHITE.with_alpha(0.12 * alpha)
                },
            );

            let dot_r = theme.dp(7.0);
            let dcx = px + theme.dp(16.0);
            let dcy = py + ph * 0.5;
            dl.push_gradient_round_rect(
                dcx - dot_r,
                dcy - dot_r,
                dot_r * 2.0,
                dot_r * 2.0,
                dot_r,
                UiColor::rgb_hex(preset.primary_hex()).mul_alpha(alpha),
                UiColor::rgb_hex(preset.highlight_hex()).mul_alpha(alpha),
                0.8,
            );
            let fpx = theme.sp(11.0);
            let role = if sel { FontRole::InterSemiBold } else { FontRole::InterMedium };
            let lbl_fit = truncate_to_width(text, preset.label(), role, fpx, (pw - theme.dp(34.0)).max(24.0));
            text.draw_text(
                dl,
                &lbl_fit,
                px + theme.dp(29.0),
                py + (ph - fpx * 1.2) * 0.5,
                role,
                fpx,
                fpx * 1.2,
                if sel { theme.text_primary.mul_alpha(alpha) } else { theme.text_secondary.mul_alpha(alpha) },
                None,
                None,
            );
            ui.push_hit_clipped(px, py, pw, ph, UiAction::SetBackdropPreset(*preset), CursorKind::Pointer, clip, None);
        }
        cy += preset_rows as f32 * (ph + pg) + theme.dp(RC_AFTER_PRESETS);

        // 3 Sliders: Рифление стекла, Оттенок, Интенсивность
        cy += draw_slider_row(
            dl,
            text,
            ui,
            "Рифление стекла",
            &format!("{}%", (vpn.flute_strength * 100.0).round() as i32),
            vpn.flute_strength,
            0.0,
            1.0,
            accent,
            DragId::SliderFluteStrength,
            UiAction::SetFluteStrength(vpn.flute_strength),
            x,
            cy,
            cw,
            theme,
        );
        cy += draw_slider_row(
            dl,
            text,
            ui,
            "Оттенок",
            &format!("{:+.0}°", vpn.backdrop_hue_shift_deg),
            vpn.backdrop_hue_shift_deg,
            -180.0,
            180.0,
            accent,
            DragId::SliderHueShift,
            UiAction::SetBackdropHueShift(vpn.backdrop_hue_shift_deg),
            x,
            cy,
            cw,
            theme,
        );
        cy += draw_slider_row(
            dl,
            text,
            ui,
            "Интенсивность",
            &format!("{}%", (vpn.backdrop_intensity * 100.0).round() as i32),
            vpn.backdrop_intensity,
            INTENSITY_MIN,
            INTENSITY_MAX,
            accent,
            DragId::SliderBackdropIntensity,
            UiAction::SetBackdropIntensity(vpn.backdrop_intensity),
            x,
            cy,
            cw,
            theme,
        );

        // Graphics switch
        draw_section_cap(dl, text, "ГРАФИКА", x, cy, theme, alpha);
        cy += theme.dp(RC_SUBCAP_H);
        let gfx_opts = [
            (GraphicsMode::Auto, "Авто", UiAction::SetGraphicsMode(GraphicsMode::Auto)),
            (GraphicsMode::Optical, "Оптика", UiAction::SetGraphicsMode(GraphicsMode::Optical)),
            (GraphicsMode::Lite, "Лёгкий", UiAction::SetGraphicsMode(GraphicsMode::Lite)),
        ];
        draw_slim_switch(dl, text, ui, "set_gfx_mode", x, cy, cw, theme.dp(RC_GFX_SW_H), &gfx_opts, vpn.graphics_mode, 10.6, true, theme);
        cy += theme.dp(RC_GFX_SW_H) + theme.dp(RC_AFTER_GFX);

        // 8-shape 3D backdrop grid (4 cols x 2 rows)
        draw_section_cap(dl, text, "3D-ФИГУРА ФОНА", x, cy, theme, alpha);
        cy += theme.dp(RC_SUBCAP_H);
        let sg = theme.dp(RC_SHAPE_GAP);
        let sh = theme.dp(RC_SHAPE_H);
        let sw = ((cw - sg * (SHAPE_GRID_COLS as f32 - 1.0)) / SHAPE_GRID_COLS as f32).floor();
        for (idx, shape) in BackdropShape::ALL.iter().enumerate() {
            let col = idx % SHAPE_GRID_COLS;
            let row = idx / SHAPE_GRID_COLS;
            let sx = x + col as f32 * (sw + sg);
            let sy = cy + row as f32 * (sh + sg);
            let sel = *shape == vpn.backdrop_shape;
            let hovered = ui.is_hovered(sx, sy, sw, sh, clip);
            let r = theme.dp(10.0);
            dl.push_round_rect(
                sx,
                sy,
                sw,
                sh,
                r,
                UiColor::WHITE.with_alpha((if sel { 0.16 } else if hovered { 0.10 } else { 0.05 }) * alpha),
            );
            dl.push_stroke_rect(
                sx,
                sy,
                sw,
                sh,
                r,
                (0.75 * s).max(0.75),
                if sel { accent.with_alpha(0.75 * alpha) } else { UiColor::WHITE.with_alpha(0.14 * alpha) },
            );
            let fpx = theme.sp(10.4);
            let role = if sel { FontRole::InterSemiBold } else { FontRole::InterMedium };
            let fit = truncate_to_width(text, shape.label(), role, fpx, (sw - theme.dp(8.0)).max(20.0));
            let (tw, th) = text.measure_text(&fit, role, fpx, fpx * 1.2, None);
            text.draw_text(
                dl,
                &fit,
                sx + (sw - tw) * 0.5,
                sy + (sh - th) * 0.5,
                role,
                fpx,
                fpx * 1.2,
                if sel { theme.text_primary.mul_alpha(alpha) } else { theme.text_secondary.mul_alpha(alpha) },
                None,
                None,
            );
            ui.push_hit_clipped(sx, sy, sw, sh, UiAction::SetBackdropShape(*shape), CursorKind::Pointer, clip, None);
        }
    });
    if need_bar {
        draw_scrollbar(dl, ui, ScrollId::SettingsRight, x + inner_w - theme.dp(3.0), y, top_h, theme);
    }

    // Pinned bottom about card
    let ay = y + inner_h - about_h;
    let ar = theme.dp(13.0);
    dl.push_round_rect(x, ay, inner_w, about_h, ar, UiColor::rgb_hex_alpha(0x05080F, 0.44 * alpha));
    dl.push_stroke_rect(x, ay, inner_w, about_h, ar, (0.75 * s).max(0.75), UiColor::WHITE.with_alpha(0.14 * alpha));

    let apad = theme.dp(12.0);
    let mut rx = x + inner_w - apad;
    let bh = theme.dp(28.0);
    let by = ay + (about_h - bh) * 0.5;
    let bpx = theme.sp(11.2);

    let rep_lbl = if vpn.diag_copied { "Готово" } else { "Отчёт" };
    let (rtw, _) = text.measure_text(rep_lbl, FontRole::InterMedium, bpx, bpx * 1.2, None);
    let rw = (rtw + theme.dp(22.0)).round();
    rx -= rw;
    draw_action_button(dl, text, ui, rep_lbl, rx, by, Some(bh), theme.accent_connected, vpn.diag_copied, UiAction::CopyDiagnosticsReport, theme);
    rx -= theme.dp(6.0);

    let log_lbl = "Логи";
    let (ltw, _) = text.measure_text(log_lbl, FontRole::InterMedium, bpx, bpx * 1.2, None);
    let lw = (ltw + theme.dp(22.0)).round();
    rx -= lw;
    draw_action_button(dl, text, ui, log_lbl, rx, by, Some(bh), theme.text_primary, vpn.show_logs_drawer, UiAction::ToggleLogsDrawer, theme);
    rx -= theme.dp(6.0);

    let upd_lbl = if vpn.update_checking {
        "Проверка…".into()
    } else if let Some(ref tag) = vpn.update_available_tag {
        format!("Открыть {tag}")
    } else {
        "Обновления".into()
    };
    let (utw, _) = text.measure_text(&upd_lbl, FontRole::InterMedium, bpx, bpx * 1.2, None);
    let uw = (utw + theme.dp(22.0)).round();
    rx -= uw;
    draw_action_button(
        dl,
        text,
        ui,
        &upd_lbl,
        rx,
        by,
        Some(bh),
        if vpn.update_available_tag.is_some() { theme.accent_connected } else { theme.accent_connecting },
        vpn.update_checking || vpn.update_available_tag.is_some(),
        UiAction::CheckOrOpenUpdates,
        theme,
    );

    let info_w = (rx - (x + apad) - theme.dp(8.0)).max(60.0);
    let v_txt = format!("ASTAT v{APP_VERSION} · {APP_CODENAME}");
    let vpx = theme.sp(12.0);
    let v_fit = truncate_to_width(text, &v_txt, FontRole::InterSemiBold, vpx, info_w);
    text.draw_text(dl, &v_fit, x + apad, ay + theme.dp(9.0), FontRole::InterSemiBold, vpx, vpx * 1.2, theme.text_primary.mul_alpha(alpha), None, None);

    // The default `update_status` is just the version again; don't print it twice.
    let status_line = footer_status_line(&vpn.update_status);
    let spx = theme.sp(10.2);
    let s_fit = truncate_to_width(text, status_line, FontRole::InterRegular, spx, info_w);
    let s_col = if vpn.update_available_tag.is_some() { theme.accent_connected } else { theme.text_secondary };
    text.draw_text(dl, &s_fit, x + apad, ay + theme.dp(27.0), FontRole::InterRegular, spx, spx * 1.2, s_col.mul_alpha(alpha), None, None);
}

/// Secondary footer line: hides the redundant default `v7.0.0 · Prism` status.
fn footer_status_line(update_status: &str) -> &str {
    let t = update_status.trim();
    let default_status = format!("v{APP_VERSION} · {APP_CODENAME}");
    if t.is_empty() || t == default_status {
        "Нативный клиент Windows"
    } else {
        t
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_setting_toggle_row(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    key: &str,
    title: &str,
    subtitle: &str,
    checked: bool,
    accent: UiColor,
    action: UiAction,
    x: f32,
    y: f32,
    w: f32,
    theme: &UiTheme,
) -> f32 {
    let alpha = ui.alpha_mul;
    let tog_w = theme.dp(34.0);
    let text_w = (w - tog_w - theme.dp(12.0)).max(60.0);
    let tpx = theme.sp(12.4);
    let spx = theme.sp(10.4);
    let t_fit = truncate_to_width(text, title, FontRole::InterMedium, tpx, text_w);
    let s_fit = truncate_to_width(text, subtitle, FontRole::InterRegular, spx, text_w);
    draw_text_shadowed(dl, text, &t_fit, x, y, FontRole::InterMedium, tpx, tpx * 1.2, theme.text_primary.mul_alpha(alpha), None, theme);
    draw_text_shadowed(dl, text, &s_fit, x, y + theme.dp(17.0), FontRole::InterRegular, spx, spx * 1.2, theme.text_secondary.mul_alpha(alpha), None, theme);
    draw_glass_toggle(dl, ui, key, x + w - tog_w, y + theme.dp(7.0), checked, accent, action, theme);
    theme.dp(44.0)
}

#[allow(clippy::too_many_arguments)]
fn draw_slider_row(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    label: &str,
    val_text: &str,
    value: f32,
    min_v: f32,
    max_v: f32,
    accent: UiColor,
    drag_id: DragId,
    on_click_action: UiAction,
    x: f32,
    y: f32,
    w: f32,
    theme: &UiTheme,
) -> f32 {
    let alpha = ui.alpha_mul;
    let lpx = theme.sp(12.0);
    let vpx = theme.sp(11.0);
    text.draw_text(dl, label, x, y, FontRole::InterMedium, lpx, lpx * 1.2, theme.text_primary.mul_alpha(alpha), None, None);
    let (vw, _) = text.measure_text(val_text, FontRole::JetBrainsMonoMedium, vpx, vpx * 1.2, None);
    text.draw_text(dl, val_text, x + w - vw, y + theme.dp(1.0), FontRole::JetBrainsMonoMedium, vpx, vpx * 1.2, theme.text_secondary.mul_alpha(alpha), None, None);
    let sh = draw_slim_slider(dl, ui, x, y + theme.dp(RC_SLIDER_LABEL_H), w, value, min_v, max_v, accent, drag_id, on_click_action, theme);
    theme.dp(RC_SLIDER_LABEL_H) + sh
}

#[allow(clippy::too_many_arguments)]
fn draw_wide_button(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    label: &str,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    accent: UiColor,
    action: UiAction,
    theme: &UiTheme,
) {
    let s = theme.scale;
    let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);
    let hovered = ui.is_hovered(x, y, w, h, clip);
    let alpha = ui.alpha_mul;
    let r = h * 0.5;
    dl.push_round_rect(
        x,
        y,
        w,
        h,
        r,
        if hovered {
            UiColor::rgb_hex_alpha(0x0E1420, 0.50 * alpha)
        } else {
            UiColor::rgb_hex_alpha(0x05080F, 0.36 * alpha)
        },
    );
    dl.push_stroke_rect(x, y, w, h, r, (0.8 * s).max(0.8), accent.with_alpha((if hovered { 0.52 } else { 0.28 }) * alpha));
    let fpx = theme.sp(10.8);
    let fit = truncate_to_width(text, label, FontRole::InterMedium, fpx, (w - theme.dp(12.0)).max(20.0));
    let (tw, th) = text.measure_text(&fit, FontRole::InterMedium, fpx, fpx * 1.2, None);
    text.draw_text(dl, &fit, x + (w - tw) * 0.5, y + (h - th) * 0.5, FontRole::InterMedium, fpx, fpx * 1.2, theme.text_primary.mul_alpha(alpha), None, None);
    ui.push_hit_clipped(x, y, w, h, action, CursorKind::Pointer, clip, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_and_shape_grids_cover_all_items() {
        assert_eq!(BackdropPreset::ALL.len(), 12);
        assert_eq!(BackdropPreset::ALL.len().div_ceil(PRESET_GRID_COLS), 4);
        assert_eq!(BackdropShape::ALL.len(), 8);
        assert_eq!(BackdropShape::ALL.len().div_ceil(SHAPE_GRID_COLS), 2);
    }

    #[test]
    fn draft_input_value_preserves_unsaved_edits() {
        let mut ui = UiWidgetState::new();
        assert_eq!(draft_input_value(&mut ui, InputId::CustomDohUrl, "https://a.example/dns-query"), "https://a.example/dns-query");
        ui.input_mut(InputId::CustomDohUrl).clear();
        ui.input_mut(InputId::CustomDohUrl).insert_str("https://custom.example/dns-query");
        assert_eq!(draft_input_value(&mut ui, InputId::CustomDohUrl, "https://a.example/dns-query"), "https://custom.example/dns-query");
        // External change (e.g. backup import) re-seeds the draft.
        assert_eq!(draft_input_value(&mut ui, InputId::CustomDohUrl, "https://b.example/dns-query"), "https://b.example/dns-query");
    }

    #[test]
    fn port_drafts_filter_digits_and_reject_overflow() {
        let mut ui = UiWidgetState::new();
        assert_eq!(port_draft_value(&mut ui, InputId::LanPort, ""), "");
        ui.input_mut(InputId::LanPort).insert_str("7a0-8");
        assert_eq!(port_draft_value(&mut ui, InputId::LanPort, ""), "708");
        assert_eq!(ui.input_mut(InputId::LanPort).text, "708");
        assert_eq!(parse_port_draft(""), Some(0));
        assert_eq!(parse_port_draft("7890"), Some(7890));
        assert_eq!(parse_port_draft("70000"), None);
    }

    #[test]
    fn right_card_fits_without_scrolling_at_min_window() {
        use crate::model::AstatTab;
        use crate::ui::theme::compute_tab_cards;
        for scale in [1.0_f32, 1.25, 1.5, 2.0] {
            let theme = UiTheme::new(scale);
            let cards = compute_tab_cards(AstatTab::Settings, 1140.0 * scale, 720.0 * scale, scale);
            let pad = theme.dp(20.0);
            let inner_h = cards.c2.height() - pad * 2.0;
            let top_h = inner_h - theme.dp(RC_ABOUT_H) - theme.dp(RC_ABOUT_GAP);
            let est = right_card_content_h(&theme);
            assert!(est <= top_h + 1.0, "scale {scale}: content {est} > viewport {top_h}");
        }
    }

    #[test]
    fn footer_does_not_duplicate_version() {
        let dup = format!("v{APP_VERSION} · {APP_CODENAME}");
        assert_ne!(footer_status_line(&dup), dup);
        assert_eq!(footer_status_line("Доступна v7.1.0"), "Доступна v7.1.0");
    }
}
