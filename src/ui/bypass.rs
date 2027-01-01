//! Routing, Zapret 2.0 preset selector, rules, running processes, live connections, and Pulse summary.
//!
//! Mirrors `BypassTabContent` from `Screens.kt` with a crisp 3-segment crystal switch
//! (`Правила / Процессы / Соединения`).

use std::collections::HashMap;

use crate::config_builder;
use crate::model::{
    ActiveConnection, BypassRightTab, CustomRule, PulseStage, RoutingMode, RuleAction, RuleKind,
    VpnUiState,
};
use crate::text::{FontRole, TextEngine};
use crate::ui::theme::{TabCards, UiTheme};
use crate::ui::widgets::{
    draw_action_button, draw_glass_toggle, draw_mini_tag, draw_scrollbar, draw_section_cap,
    draw_slim_switch, draw_text_shadowed, truncate_to_width,
};
use crate::ui::{CursorKind, InputId, ScrollId, UiAction, UiWidgetState, draw_input_field};
use crate::ui_quads::{DrawList, UiColor};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BypassPane {
    Rules,
    Processes,
    Connections,
}

/// Validates a draft rule string against `config_builder::format_valid_rule`.
pub fn validate_rule_draft(raw: &str, action: RuleAction) -> Result<RuleKind, &'static str> {
    let v = raw.trim();
    if v.is_empty() {
        return Err("Введите домен, CIDR или имя .exe");
    }
    let kind = if v.contains('/') {
        RuleKind::IpCidr
    } else if v.to_ascii_lowercase().ends_with(".exe") {
        RuleKind::ProcessName
    } else {
        RuleKind::DomainSuffix
    };
    let rule = CustomRule::new("preview", kind, v, action);
    if config_builder::format_valid_rule(&rule).is_some() {
        Ok(kind)
    } else {
        Err("Некорректный формат правила (домен, CIDR или .exe)")
    }
}

/// Renders the complete Bypass tab (`card0`, `card1`, `card2`).
pub fn render(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    cards: &TabCards,
) {
    render_top_card(dl, text, ui, theme, vpn, cards);
    render_zapret_presets_card(dl, text, ui, theme, vpn, cards);
    render_right_card(dl, text, ui, theme, vpn, cards);
}

fn render_top_card(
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
    let s = theme.scale;
    let pad = theme.dp(20.0);
    let x = c0.left() + pad;
    let y = c0.top() + pad;
    let inner_w = (c0.width() - pad * 2.0).max(160.0);
    let inner_h = (c0.height() - pad * 2.0).max(96.0);
    let alpha = ui.alpha_mul;

    // Header row: title + RoutingMode crystal switch
    draw_section_cap(dl, text, "МАРШРУТИЗАЦИЯ И ЛОКАЛЬНЫЙ ОБХОД", x, y, theme, alpha);
    let title_px = theme.sp(18.0);
    draw_text_shadowed(
        dl,
        text,
        "Обход и правила",
        x,
        y + theme.dp(15.0),
        FontRole::UnboundedSemiBold,
        title_px,
        title_px * 1.18,
        theme.text_primary.mul_alpha(alpha),
        Some(inner_w * 0.44),
        theme,
    );

    let mode_w = theme.dp(360.0).min(inner_w * 0.56);
    let mode_opts = [
        (RoutingMode::AllExceptRu, "Без РФ", UiAction::SetRoutingMode(RoutingMode::AllExceptRu)),
        (RoutingMode::Global, "Global", UiAction::SetRoutingMode(RoutingMode::Global)),
        (RoutingMode::RuBlocked, "Список", UiAction::SetRoutingMode(RoutingMode::RuBlocked)),
        (RoutingMode::OnlyRu, "Только РФ", UiAction::SetRoutingMode(RoutingMode::OnlyRu)),
    ];
    draw_slim_switch(
        dl,
        text,
        ui,
        "bypass_routing_mode",
        x + inner_w - mode_w,
        y + theme.dp(5.0),
        mode_w,
        theme.dp(34.0),
        &mode_opts,
        vpn.routing_mode,
        10.6,
        false,
        theme,
    );

    // Bottom row: Zapret 2.0 toggle tile + Pulse diagnostic summary tile
    let gap = theme.dp(10.0);
    let tile_h = theme.dp(62.0).min((inner_h - theme.dp(52.0)).max(50.0));
    let tile_y = y + inner_h - tile_h;
    let left_w = ((inner_w - gap) * 0.49).floor();
    let right_w = inner_w - left_w - gap;

    // Zapret 2.0 tile
    let tr = theme.dp(13.0);
    dl.push_round_rect(x, tile_y, left_w, tile_h, tr, UiColor::rgb_hex_alpha(0x060A13, 0.34 * alpha));
    dl.push_stroke_rect(
        x,
        tile_y,
        left_w,
        tile_h,
        tr,
        (0.75 * s).max(0.75),
        if vpn.zapret_enabled {
            theme.accent_connected.with_alpha(0.38 * alpha)
        } else {
            UiColor::WHITE.with_alpha(0.12 * alpha)
        },
    );
    let tpad = theme.dp(12.0);
    let z_title_px = theme.sp(12.2);
    let z_sub_px = theme.sp(10.3);
    text.draw_text(
        dl,
        "Zapret 2.0",
        x + tpad,
        tile_y + theme.dp(12.0),
        FontRole::InterSemiBold,
        z_title_px,
        z_title_px * 1.2,
        theme.text_primary.mul_alpha(alpha),
        None,
        None,
    );
    let z_sub = if vpn.zapret_enabled {
        "winws2.exe активен (взаимоисключим с VPN)"
    } else {
        "Остановлен — взаимоисключим с VPN"
    };
    let z_sub_fit = truncate_to_width(text, z_sub, FontRole::InterRegular, z_sub_px, left_w - theme.dp(70.0));
    text.draw_text(
        dl,
        &z_sub_fit,
        x + tpad,
        tile_y + theme.dp(32.0),
        FontRole::InterRegular,
        z_sub_px,
        z_sub_px * 1.2,
        theme.text_secondary.mul_alpha(alpha),
        None,
        None,
    );
    draw_glass_toggle(
        dl,
        ui,
        "bypass_zapret_toggle",
        x + left_w - tpad - theme.dp(34.0),
        tile_y + (tile_h - theme.dp(20.0)) * 0.5,
        vpn.zapret_enabled,
        theme.accent_connected,
        UiAction::ToggleZapret,
        theme,
    );

    // Pulse diagnostic tile
    let px = x + left_w + gap;
    dl.push_round_rect(px, tile_y, right_w, tile_h, tr, UiColor::rgb_hex_alpha(0x060A13, 0.34 * alpha));
    dl.push_stroke_rect(px, tile_y, right_w, tile_h, tr, (0.75 * s).max(0.75), UiColor::WHITE.with_alpha(0.12 * alpha));

    let p_state = &vpn.pulse_ui_state;
    let p_running = p_state.stage == PulseStage::RunningSample;
    let run_lbl = if p_running { "Идёт…" } else { "Pulse" };
    let copy_lbl = "Копировать отчёт";
    let btn_h = theme.dp(27.0);
    let btn_y = tile_y + (tile_h - btn_h) * 0.5;
    let mut rx = px + right_w - tpad;
    let b_px = theme.sp(11.2);
    if p_state.verdict.is_some() {
        let (ctw, _) = text.measure_text(copy_lbl, FontRole::InterMedium, b_px, b_px * 1.2, None);
        let cw = (ctw + theme.dp(24.0)).round();
        rx -= cw;
        draw_action_button(dl, text, ui, copy_lbl, rx, btn_y, Some(btn_h), theme.text_primary, false, UiAction::CopyPulseReport, theme);
        rx -= theme.dp(6.0);
    } else {
        let open_lbl = "Отчёт";
        let (otw, _) = text.measure_text(open_lbl, FontRole::InterMedium, b_px, b_px * 1.2, None);
        let ow = (otw + theme.dp(24.0)).round();
        rx -= ow;
        draw_action_button(dl, text, ui, open_lbl, rx, btn_y, Some(btn_h), theme.text_primary, false, UiAction::TogglePulseDrawer, theme);
        rx -= theme.dp(6.0);
    }
    let (rtw, _) = text.measure_text(run_lbl, FontRole::InterMedium, b_px, b_px * 1.2, None);
    let rw = (rtw + theme.dp(24.0)).round();
    rx -= rw;
    draw_action_button(
        dl,
        text,
        ui,
        run_lbl,
        rx,
        btn_y,
        Some(btn_h),
        if p_running { theme.accent_connecting } else { theme.accent_connected },
        true,
        UiAction::RunPulseDiagnostic,
        theme,
    );

    let p_text_w = (rx - (px + tpad) - theme.dp(10.0)).max(60.0);
    text.draw_text(
        dl,
        "Pulse · STUN аудит",
        px + tpad,
        tile_y + theme.dp(12.0),
        FontRole::InterSemiBold,
        z_title_px,
        z_title_px * 1.2,
        theme.text_primary.mul_alpha(alpha),
        Some(p_text_w),
        None,
    );

    if let Some(ref v) = p_state.verdict {
        let badge = format!("{:.1}/10 · {}", v.score, v.grade);
        let bcol = if v.score >= 7.0 { theme.accent_connected } else { theme.accent_warn };
        draw_mini_tag(dl, text, &badge, px + tpad, tile_y + theme.dp(32.0), bcol, 0.16, theme, alpha);
    } else {
        let sub = if p_running {
            format!("{}% · {}", p_state.progress_pct, p_state.current_step)
        } else {
            "Скорость, сервисы и утечки".into()
        };
        let sub_fit = truncate_to_width(text, &sub, FontRole::InterRegular, z_sub_px, p_text_w);
        text.draw_text(
            dl,
            &sub_fit,
            px + tpad,
            tile_y + theme.dp(32.0),
            FontRole::InterRegular,
            z_sub_px,
            z_sub_px * 1.2,
            theme.text_secondary.mul_alpha(alpha),
            None,
            None,
        );
    }
}

fn render_zapret_presets_card(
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
    let inner_w = (c1.width() - pad * 2.0).max(120.0);
    let inner_h = (c1.height() - pad * 2.0).max(120.0);
    let alpha = ui.alpha_mul;

    let cap = format!("СТРАТЕГИИ ZAPRET 2.0 ({})", vpn.zapret_presets.len());
    draw_section_cap(dl, text, &cap, x, y, theme, alpha);

    // Reserve footer info strip
    let foot_h = theme.dp(36.0);
    let list_y = y + theme.dp(26.0);
    let list_h = (inner_h - theme.dp(26.0) - foot_h - theme.dp(10.0)).max(50.0);
    let row_h = theme.dp(50.0);
    let row_gap = theme.dp(8.0);
    let stride = row_h + row_gap;
    let content_h = if vpn.zapret_presets.is_empty() {
        list_h
    } else {
        vpn.zapret_presets.len() as f32 * row_h + vpn.zapret_presets.len().saturating_sub(1) as f32 * row_gap
    };
    let need_bar = content_h > list_h + 1.0;
    let list_w = if need_bar { (inner_w - theme.dp(8.0)).max(100.0) } else { inner_w };

    ui.register_scroll_area(x, list_y, inner_w, list_h, ScrollId::BypassZapretPresets);
    let scroll_y = {
        let sc = ui.scroll_mut(ScrollId::BypassZapretPresets);
        sc.set_bounds(list_h, content_h);
        sc.offset
    };

    dl.with_clip(x, list_y, list_w, list_h, |dl| {
        if vpn.zapret_presets.is_empty() {
            let msg_px = theme.sp(11.6);
            text.draw_text(
                dl,
                "Профили zapret/*.bat не найдены на диске.",
                x,
                list_y + theme.dp(10.0),
                FontRole::InterRegular,
                msg_px,
                msg_px * 1.3,
                theme.text_secondary.mul_alpha(alpha),
                Some(list_w),
                None,
            );
            return;
        }
        let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);
        for (idx, preset) in vpn.zapret_presets.iter().enumerate() {
            let ry = list_y + idx as f32 * stride - scroll_y;
            if ry + row_h < list_y - 4.0 || ry > list_y + list_h + 4.0 {
                continue;
            }
            let selected = preset.id == vpn.selected_zapret_preset;
            let hovered = ui.is_hovered(x, ry, list_w, row_h, clip);
            let r = theme.dp(12.0);
            let bg = if selected {
                UiColor::rgb_hex_alpha(0x0C1524, 0.44 * alpha)
            } else if hovered {
                UiColor::rgb_hex_alpha(0x0E1522, 0.36 * alpha)
            } else {
                UiColor::rgb_hex_alpha(0x060A13, 0.30 * alpha)
            };
            let border = if selected {
                theme.accent_connected.with_alpha(0.42 * alpha)
            } else {
                UiColor::WHITE.with_alpha(0.11 * alpha)
            };
            dl.push_round_rect(x, ry, list_w, row_h, r, bg);
            dl.push_stroke_rect(x, ry, list_w, row_h, r, (0.75 * s).max(0.75), border);

            let np = theme.sp(11.2);
            let note_p = theme.sp(10.4);
            let tw_max = (list_w - theme.dp(42.0)).max(60.0);
            let name_fit = truncate_to_width(text, &preset.name, FontRole::JetBrainsMonoMedium, np, tw_max);
            let note_fit = truncate_to_width(text, &preset.note, FontRole::InterRegular, note_p, tw_max);
            text.draw_text(dl, &name_fit, x + theme.dp(12.0), ry + theme.dp(10.0), FontRole::JetBrainsMonoMedium, np, np * 1.2, theme.text_primary.mul_alpha(alpha), None, None);
            text.draw_text(dl, &note_fit, x + theme.dp(12.0), ry + theme.dp(27.5), FontRole::InterRegular, note_p, note_p * 1.2, theme.text_secondary.mul_alpha(alpha), None, None);

            let dot_col = if selected {
                if vpn.zapret_enabled { theme.accent_connected } else { theme.accent_connecting }
            } else {
                UiColor::WHITE.with_alpha(0.20)
            };
            dl.push_circle(x + list_w - theme.dp(16.0), ry + row_h * 0.5, theme.dp(4.0), dot_col.mul_alpha(alpha));

            ui.push_hit_clipped(x, ry, list_w, row_h, UiAction::SelectZapretPreset(preset.id.clone()), CursorKind::Pointer, clip, None);
        }
    });
    if need_bar {
        draw_scrollbar(dl, ui, ScrollId::BypassZapretPresets, x + inner_w - theme.dp(3.0), list_y, list_h, theme);
    }

    // Status / info footer notice
    let fy = y + inner_h - foot_h;
    dl.push_round_rect(x, fy, inner_w, foot_h, theme.dp(10.0), UiColor::rgb_hex_alpha(0x05080F, 0.36 * alpha));
    dl.push_stroke_rect(x, fy, inner_w, foot_h, theme.dp(10.0), (0.7 * s).max(0.75), UiColor::WHITE.with_alpha(0.10 * alpha));
    let info_msg = if let Some(ref notice) = vpn.status_notice {
        notice.as_str()
    } else if vpn.zapret_enabled {
        "WinDivert активен — туннель VPN остановлен автоматически."
    } else {
        "Запуск Zapret DPI автоматически отключает VPN (конфликт драйверов)."
    };
    let info_px = theme.sp(10.2);
    let info_fit = truncate_to_width(text, info_msg, FontRole::InterRegular, info_px, inner_w - theme.dp(20.0));
    text.draw_text(
        dl,
        &info_fit,
        x + theme.dp(10.0),
        fy + (foot_h - info_px * 1.2) * 0.5,
        FontRole::InterRegular,
        info_px,
        info_px * 1.2,
        theme.text_secondary.mul_alpha(alpha),
        None,
        None,
    );
}

fn render_right_card(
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
    let inner_w = (c2.width() - pad * 2.0).max(160.0);
    let inner_h = (c2.height() - pad * 2.0).max(120.0);
    let alpha = ui.alpha_mul;

    let active_pane = if vpn.show_app_picker {
        BypassPane::Processes
    } else if vpn.bypass_right_tab == BypassRightTab::Connections {
        BypassPane::Connections
    } else {
        BypassPane::Rules
    };

    // Header: 3-segment crystal switch + contextual action button
    let sw_w = theme.dp(294.0).min(inner_w * 0.68);
    let sw_h = theme.dp(30.0);
    let pane_opts = [
        (BypassPane::Rules, "Правила", UiAction::SetBypassRightTab(BypassRightTab::Rules)),
        (BypassPane::Processes, "Процессы", UiAction::ToggleAppPicker),
        (BypassPane::Connections, "Соединения", UiAction::SetBypassRightTab(BypassRightTab::Connections)),
    ];
    draw_slim_switch(dl, text, ui, "bypass_right_pane", x, y, sw_w, sw_h, &pane_opts, active_pane, 10.4, false, theme);

    match active_pane {
        BypassPane::Processes => {
            let lbl = if vpn.running_apps_loading { "Поиск…" } else { "Обновить" };
            let fpx = theme.sp(11.2);
            let (tw, _) = text.measure_text(lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
            let bw = (tw + theme.dp(24.0)).round();
            draw_action_button(dl, text, ui, lbl, x + inner_w - bw, y, Some(sw_h), theme.accent_connecting, vpn.running_apps_loading, UiAction::RefreshRunningApps, theme);
        }
        BypassPane::Connections => {
            let lbl = "Закрыть все";
            let fpx = theme.sp(11.2);
            let (tw, _) = text.measure_text(lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
            let bw = (tw + theme.dp(24.0)).round();
            draw_action_button(dl, text, ui, lbl, x + inner_w - bw, y, Some(sw_h), theme.accent_danger, false, UiAction::CloseAllConnections, theme);
        }
        BypassPane::Rules => {
            let cnt = format!("{} правил", vpn.rules.len());
            let fpx = theme.sp(10.0);
            let (cw, _) = text.measure_text(&cnt, FontRole::JetBrainsMonoMedium, fpx, fpx * 1.2, None);
            text.draw_text(dl, &cnt, x + inner_w - cw, y + theme.dp(9.0), FontRole::JetBrainsMonoMedium, fpx, fpx * 1.2, theme.text_muted.mul_alpha(alpha), None, None);
        }
    }

    let body_y = y + sw_h + theme.dp(12.0);
    let body_h = (y + inner_h - body_y).max(60.0);

    match active_pane {
        BypassPane::Rules => render_rules_pane(dl, text, ui, theme, vpn, x, body_y, inner_w, body_h, s),
        BypassPane::Processes => render_processes_pane(dl, text, ui, theme, vpn, x, body_y, inner_w, body_h, s),
        BypassPane::Connections => render_connections_pane(dl, text, ui, theme, vpn, x, body_y, inner_w, body_h, s),
    }
}

#[allow(clippy::too_many_arguments)]
fn render_rules_pane(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    s: f32,
) {
    let alpha = ui.alpha_mul;
    let form_h = theme.dp(30.0);
    let gap = theme.dp(6.0);
    let add_w = theme.dp(34.0);
    let act_sw_w = theme.dp(168.0).min(w * 0.42);
    let inp_w = (w - act_sw_w - add_w - gap * 2.0).max(80.0);

    draw_input_field(
        dl,
        text,
        ui,
        InputId::NewRuleValue,
        x,
        y,
        inp_w,
        form_h,
        &vpn.new_rule_value,
        "example.com / 10.0.0.0/8 / app.exe",
        theme,
    );
    let act_opts = [
        (RuleAction::Proxy, "PROXY", UiAction::SetNewRuleAction(RuleAction::Proxy)),
        (RuleAction::Direct, "DIRECT", UiAction::SetNewRuleAction(RuleAction::Direct)),
        (RuleAction::Reject, "BLOCK", UiAction::SetNewRuleAction(RuleAction::Reject)),
    ];
    draw_slim_switch(
        dl,
        text,
        ui,
        "bypass_new_rule_action",
        x + inp_w + gap,
        y,
        act_sw_w,
        form_h,
        &act_opts,
        vpn.new_rule_action,
        9.4,
        false,
        theme,
    );
    draw_action_button(
        dl,
        text,
        ui,
        "+",
        x + inp_w + act_sw_w + gap * 2.0,
        y,
        Some(form_h),
        theme.accent_connected,
        true,
        UiAction::AddRule,
        theme,
    );

    let mut list_y = y + form_h + theme.dp(10.0);
    if !vpn.new_rule_value.trim().is_empty()
        && let Err(msg) = validate_rule_draft(&vpn.new_rule_value, vpn.new_rule_action)
    {
        let epx = theme.sp(9.6);
        text.draw_text(dl, msg, x, list_y - theme.dp(6.0), FontRole::InterMedium, epx, epx * 1.2, theme.accent_warn.mul_alpha(alpha), Some(w), None);
        list_y += theme.dp(14.0);
    }

    let list_h = (y + h - list_y).max(40.0);
    let row_h = theme.dp(44.0);
    let row_gap = theme.dp(7.0);
    let stride = row_h + row_gap;
    let content_h = if vpn.rules.is_empty() {
        list_h
    } else {
        vpn.rules.len() as f32 * row_h + vpn.rules.len().saturating_sub(1) as f32 * row_gap
    };
    let need_bar = content_h > list_h + 1.0;
    let lw = if need_bar { (w - theme.dp(8.0)).max(100.0) } else { w };

    ui.register_scroll_area(x, list_y, w, list_h, ScrollId::BypassRules);
    let scroll_y = {
        let sc = ui.scroll_mut(ScrollId::BypassRules);
        sc.set_bounds(list_h, content_h);
        sc.offset
    };

    dl.with_clip(x, list_y, lw, list_h, |dl| {
        if vpn.rules.is_empty() {
            let px = theme.sp(11.6);
            text.draw_text(dl, "Пользовательских правил пока нет.", x, list_y + theme.dp(10.0), FontRole::InterRegular, px, px * 1.3, theme.text_secondary.mul_alpha(alpha), Some(lw), None);
            return;
        }
        let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);
        for (idx, rule) in vpn.rules.iter().enumerate() {
            let ry = list_y + idx as f32 * stride - scroll_y;
            if ry + row_h < list_y - 4.0 || ry > list_y + list_h + 4.0 {
                continue;
            }
            let act_col = rule_action_color(rule.action, theme);
            let r = theme.dp(11.0);
            dl.push_round_rect(x, ry, lw, row_h, r, UiColor::rgb_hex_alpha(0x060A13, (if rule.enabled { 0.34 } else { 0.20 }) * alpha));
            dl.push_stroke_rect(x, ry, lw, row_h, r, (0.75 * s).max(0.75), UiColor::WHITE.with_alpha(0.11 * alpha));

            let tx = x + theme.dp(10.0);
            let kw = draw_mini_tag(dl, text, rule.kind.label(), tx, ry + (row_h - theme.dp(17.0)) * 0.5, theme.text_secondary, 0.08, theme, alpha);

            // Right: action tag + toggle + delete ×
            let del_sz = theme.dp(22.0);
            let del_x = x + lw - theme.dp(8.0) - del_sz;
            let tog_x = del_x - theme.dp(8.0) - theme.dp(34.0);
            let act_lbl = if rule.action == RuleAction::Reject { "BLOCK" } else { rule.action.label() };
            let tag_px = theme.sp(theme.font_tag_sp);
            let (atw, _) = text.measure_text(act_lbl, FontRole::JetBrainsMonoMedium, tag_px, tag_px * 1.2, None);
            let act_tag_x = tog_x - theme.dp(10.0) - (atw + theme.dp(12.0));

            let val_x = tx + kw + theme.dp(8.0);
            let val_max_w = (act_tag_x - val_x - theme.dp(8.0)).max(40.0);
            let val_px = theme.sp(11.1);
            let val_fit = truncate_to_width(text, &rule.value, FontRole::JetBrainsMonoMedium, val_px, val_max_w);
            text.draw_text(
                dl,
                &val_fit,
                val_x,
                ry + (row_h - val_px * 1.2) * 0.5,
                FontRole::JetBrainsMonoMedium,
                val_px,
                val_px * 1.2,
                if rule.enabled { theme.text_primary.mul_alpha(alpha) } else { theme.text_muted.mul_alpha(alpha) },
                None,
                None,
            );

            draw_mini_tag(dl, text, act_lbl, act_tag_x, ry + (row_h - theme.dp(17.0)) * 0.5, act_col, 0.14, theme, alpha);
            draw_glass_toggle(
                dl,
                ui,
                &format!("rule_tog_{}", rule.id),
                tog_x,
                ry + (row_h - theme.dp(20.0)) * 0.5,
                rule.enabled,
                act_col,
                UiAction::ToggleRule(rule.id.clone()),
                theme,
            );
            let (xw, xh) = text.measure_text("×", FontRole::InterMedium, theme.sp(15.0), theme.sp(15.0), None);
            text.draw_text(
                dl,
                "×",
                del_x + (del_sz - xw) * 0.5,
                ry + (row_h - xh) * 0.5 - theme.dp(1.0),
                FontRole::InterMedium,
                theme.sp(15.0),
                theme.sp(15.0),
                theme.text_muted.mul_alpha(alpha),
                None,
                None,
            );
            ui.push_hit_clipped(del_x, ry + (row_h - del_sz) * 0.5, del_sz, del_sz, UiAction::RemoveRule(rule.id.clone()), CursorKind::Pointer, clip, None);
        }
    });
    if need_bar {
        draw_scrollbar(dl, ui, ScrollId::BypassRules, x + w - theme.dp(3.0), list_y, list_h, theme);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_processes_pane(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    s: f32,
) {
    let alpha = ui.alpha_mul;
    let search_h = theme.dp(30.0);
    draw_input_field(
        dl,
        text,
        ui,
        InputId::AppPickerSearch,
        x,
        y,
        w,
        search_h,
        &vpn.app_picker_search,
        "Поиск .exe (chrome, Discord, Steam…)",
        theme,
    );

    let aq = vpn.app_picker_search.trim().to_lowercase();
    let rule_by_exe: HashMap<String, &CustomRule> = vpn
        .rules
        .iter()
        .filter(|r| r.kind == RuleKind::ProcessName)
        .map(|r| (r.value.to_lowercase(), r))
        .collect();
    let filtered: Vec<_> = vpn
        .running_apps
        .iter()
        .filter(|app| aq.is_empty() || app.exe_name.to_lowercase().contains(&aq))
        .collect();

    let list_y = y + search_h + theme.dp(10.0);
    let list_h = (y + h - list_y).max(40.0);
    let row_h = theme.dp(42.0);
    let row_gap = theme.dp(6.0);
    let stride = row_h + row_gap;
    let content_h = if filtered.is_empty() {
        list_h
    } else {
        filtered.len() as f32 * row_h + filtered.len().saturating_sub(1) as f32 * row_gap
    };
    let need_bar = content_h > list_h + 1.0;
    let lw = if need_bar { (w - theme.dp(8.0)).max(100.0) } else { w };

    ui.register_scroll_area(x, list_y, w, list_h, ScrollId::BypassApps);
    let scroll_y = {
        let sc = ui.scroll_mut(ScrollId::BypassApps);
        sc.set_bounds(list_h, content_h);
        sc.offset
    };

    dl.with_clip(x, list_y, lw, list_h, |dl| {
        if vpn.running_apps_loading && filtered.is_empty() {
            let px = theme.sp(11.4);
            text.draw_text(dl, "Сканирование запущенных процессов…", x, list_y + theme.dp(10.0), FontRole::InterRegular, px, px * 1.3, theme.text_secondary.mul_alpha(alpha), Some(lw), None);
            return;
        }
        if filtered.is_empty() {
            let px = theme.sp(11.4);
            text.draw_text(dl, "Подходящих .exe процессов не найдено. Нажмите «Обновить».", x, list_y + theme.dp(10.0), FontRole::InterRegular, px, px * 1.3, theme.text_secondary.mul_alpha(alpha), Some(lw), None);
            return;
        }

        for (idx, app) in filtered.iter().enumerate() {
            let ry = list_y + idx as f32 * stride - scroll_y;
            if ry + row_h < list_y - 4.0 || ry > list_y + list_h + 4.0 {
                continue;
            }
            let existing = rule_by_exe.get(&app.exe_name.to_lowercase()).copied();
            let is_direct = existing.is_some_and(|r| r.enabled && r.action == RuleAction::Direct);
            let is_proxy = existing.is_some_and(|r| r.enabled && r.action == RuleAction::Proxy);

            let r = theme.dp(11.0);
            let (bg, border) = if is_direct {
                (theme.accent_connected.with_alpha(0.12 * alpha), theme.accent_connected.with_alpha(0.42 * alpha))
            } else if is_proxy {
                (theme.accent_connecting.with_alpha(0.12 * alpha), theme.accent_connecting.with_alpha(0.42 * alpha))
            } else {
                (UiColor::rgb_hex_alpha(0x060A13, 0.30 * alpha), UiColor::WHITE.with_alpha(0.11 * alpha))
            };
            dl.push_round_rect(x, ry, lw, row_h, r, bg);
            dl.push_stroke_rect(x, ry, lw, row_h, r, (0.75 * s).max(0.75), border);

            let tx = x + theme.dp(10.0);
            let tw_tag = draw_mini_tag(
                dl,
                text,
                if app.is_protected_core { "CORE" } else { "EXE" },
                tx,
                ry + (row_h - theme.dp(17.0)) * 0.5,
                if app.is_protected_core { theme.accent_warn } else { theme.text_secondary },
                0.08,
                theme,
                alpha,
            );

            let btn_h = theme.dp(24.0);
            let btn_y = ry + (row_h - btn_h) * 0.5;
            let mut right_x = x + lw - theme.dp(8.0);
            if app.is_protected_core {
                let lbl = "защищено";
                let ppx = theme.sp(10.0);
                let (pw, _) = text.measure_text(lbl, FontRole::InterMedium, ppx, ppx * 1.2, None);
                right_x -= pw;
                text.draw_text(dl, lbl, right_x, ry + (row_h - ppx * 1.2) * 0.5, FontRole::InterMedium, ppx, ppx * 1.2, theme.accent_warn.mul_alpha(alpha), None, None);
            } else {
                let fpx = theme.sp(10.8);
                let (rst_tw, _) = text.measure_text("RESET", FontRole::InterMedium, fpx, fpx * 1.2, None);
                let rst_w = (rst_tw + theme.dp(24.0)).round();
                right_x -= rst_w;
                if existing.is_some() {
                    draw_action_button(
                        dl,
                        text,
                        ui,
                        "RESET",
                        right_x,
                        btn_y,
                        Some(btn_h),
                        theme.text_muted,
                        false,
                        UiAction::SetProcessRule { exe_name: app.exe_name.clone(), action: None },
                        theme,
                    );
                }
                right_x -= theme.dp(5.0);

                let (dir_tw, _) = text.measure_text("DIRECT", FontRole::InterMedium, fpx, fpx * 1.2, None);
                let dir_w = (dir_tw + theme.dp(24.0)).round();
                right_x -= dir_w;
                draw_action_button(
                    dl,
                    text,
                    ui,
                    "DIRECT",
                    right_x,
                    btn_y,
                    Some(btn_h),
                    theme.accent_connected,
                    is_direct,
                    UiAction::SetProcessRule {
                        exe_name: app.exe_name.clone(),
                        action: if is_direct { None } else { Some(RuleAction::Direct) },
                    },
                    theme,
                );
                right_x -= theme.dp(5.0);

                let (prx_tw, _) = text.measure_text("PROXY", FontRole::InterMedium, fpx, fpx * 1.2, None);
                let prx_w = (prx_tw + theme.dp(24.0)).round();
                right_x -= prx_w;
                draw_action_button(
                    dl,
                    text,
                    ui,
                    "PROXY",
                    right_x,
                    btn_y,
                    Some(btn_h),
                    theme.accent_connecting,
                    is_proxy,
                    UiAction::SetProcessRule {
                        exe_name: app.exe_name.clone(),
                        action: if is_proxy { None } else { Some(RuleAction::Proxy) },
                    },
                    theme,
                );
            }

            let exe_x = tx + tw_tag + theme.dp(8.0);
            let exe_max_w = (right_x - exe_x - theme.dp(8.0)).max(40.0);
            let epx = theme.sp(11.0);
            let exe_fit = truncate_to_width(text, &app.exe_name, FontRole::JetBrainsMonoMedium, epx, exe_max_w);
            text.draw_text(dl, &exe_fit, exe_x, ry + (row_h - epx * 1.2) * 0.5, FontRole::JetBrainsMonoMedium, epx, epx * 1.2, theme.text_primary.mul_alpha(alpha), None, None);
        }
    });
    if need_bar {
        draw_scrollbar(dl, ui, ScrollId::BypassApps, x + w - theme.dp(3.0), list_y, list_h, theme);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_connections_pane(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    s: f32,
) {
    let alpha = ui.alpha_mul;
    let row_h = theme.dp(48.0);
    let row_gap = theme.dp(7.0);
    let stride = row_h + row_gap;
    let content_h = if vpn.connections.is_empty() {
        h
    } else {
        vpn.connections.len() as f32 * row_h + vpn.connections.len().saturating_sub(1) as f32 * row_gap
    };
    let need_bar = content_h > h + 1.0;
    let lw = if need_bar { (w - theme.dp(8.0)).max(100.0) } else { w };

    ui.register_scroll_area(x, y, w, h, ScrollId::BypassConnections);
    let scroll_y = {
        let sc = ui.scroll_mut(ScrollId::BypassConnections);
        sc.set_bounds(h, content_h);
        sc.offset
    };

    dl.with_clip(x, y, lw, h, |dl| {
        if vpn.connections.is_empty() {
            let px = theme.sp(11.8);
            text.draw_text(dl, "Активных соединений нет", x, y + theme.dp(10.0), FontRole::InterRegular, px, px * 1.3, theme.text_secondary.mul_alpha(alpha), Some(lw), None);
            return;
        }
        for (idx, conn) in vpn.connections.iter().enumerate() {
            let ry = y + idx as f32 * stride - scroll_y;
            if ry + row_h < y - 4.0 || ry > y + h + 4.0 {
                continue;
            }
            draw_connection_row(dl, text, ui, conn, x, ry, lw, row_h, theme, s);
        }
    });
    if need_bar {
        draw_scrollbar(dl, ui, ScrollId::BypassConnections, x + w - theme.dp(3.0), y, h, theme);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_connection_row(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    conn: &ActiveConnection,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    theme: &UiTheme,
    s: f32,
) {
    let alpha = ui.alpha_mul;
    let r = theme.dp(11.0);
    dl.push_round_rect(x, y, w, h, r, UiColor::rgb_hex_alpha(0x060A13, 0.30 * alpha));
    dl.push_stroke_rect(x, y, w, h, r, (0.75 * s).max(0.75), UiColor::WHITE.with_alpha(0.11 * alpha));

    let btn_h = theme.dp(24.0);
    let btn_y = y + (h - btn_h) * 0.5;
    let mut rx = x + w - theme.dp(8.0);
    let fpx = theme.sp(10.8);

    let (blk_tw, _) = text.measure_text("BLOCK", FontRole::InterMedium, fpx, fpx * 1.2, None);
    let blk_w = (blk_tw + theme.dp(24.0)).round();
    rx -= blk_w;
    draw_action_button(
        dl,
        text,
        ui,
        "BLOCK",
        rx,
        btn_y,
        Some(btn_h),
        theme.accent_danger,
        false,
        UiAction::AddQuickConnRule { conn: conn.clone(), action: RuleAction::Reject },
        theme,
    );
    rx -= theme.dp(5.0);

    let (dir_tw, _) = text.measure_text("DIRECT", FontRole::InterMedium, fpx, fpx * 1.2, None);
    let dir_w = (dir_tw + theme.dp(24.0)).round();
    rx -= dir_w;
    draw_action_button(
        dl,
        text,
        ui,
        "DIRECT",
        rx,
        btn_y,
        Some(btn_h),
        theme.accent_connected,
        false,
        UiAction::AddQuickConnRule { conn: conn.clone(), action: RuleAction::Direct },
        theme,
    );
    rx -= theme.dp(8.0);

    let act_col = rule_action_color(conn.action, theme);
    let act_lbl = if conn.action == RuleAction::Reject { "BLOCK" } else { conn.action.label() };
    let tag_px = theme.sp(theme.font_tag_sp);
    let (atw, _) = text.measure_text(act_lbl, FontRole::JetBrainsMonoMedium, tag_px, tag_px * 1.2, None);
    rx -= atw + theme.dp(12.0);
    draw_mini_tag(dl, text, act_lbl, rx, y + (h - theme.dp(17.0)) * 0.5, act_col, 0.14, theme, alpha);

    let host_max_w = (rx - x - theme.dp(18.0)).max(60.0);
    let hpx = theme.sp(11.0);
    let mpx = theme.sp(9.5);
    let host_fit = truncate_to_width(text, &conn.host, FontRole::JetBrainsMonoMedium, hpx, host_max_w);
    let meta = format!("{} · {} · {:.1} МБ", conn.process, conn.proto, conn.traffic_mb);
    let meta_fit = truncate_to_width(text, &meta, FontRole::JetBrainsMonoMedium, mpx, host_max_w);
    text.draw_text(dl, &host_fit, x + theme.dp(10.0), y + theme.dp(9.0), FontRole::JetBrainsMonoMedium, hpx, hpx * 1.2, theme.text_primary.mul_alpha(alpha), None, None);
    text.draw_text(dl, &meta_fit, x + theme.dp(10.0), y + theme.dp(27.0), FontRole::JetBrainsMonoMedium, mpx, mpx * 1.2, theme.text_muted.mul_alpha(alpha), None, None);
}

fn rule_action_color(action: RuleAction, theme: &UiTheme) -> UiColor {
    match action {
        RuleAction::Direct => theme.accent_connected,
        RuleAction::Proxy => theme.accent_connecting,
        RuleAction::Reject => theme.accent_danger,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_rule_draft_classifies_and_rejects_bad_input() {
        assert_eq!(validate_rule_draft("example.com", RuleAction::Proxy).unwrap(), RuleKind::DomainSuffix);
        assert_eq!(validate_rule_draft("10.0.0.0/8", RuleAction::Direct).unwrap(), RuleKind::IpCidr);
        assert_eq!(validate_rule_draft("Discord.exe", RuleAction::Direct).unwrap(), RuleKind::ProcessName);
        assert!(validate_rule_draft("", RuleAction::Proxy).is_err());
        assert!(validate_rule_draft("bad,injection\n.com", RuleAction::Proxy).is_err());
        assert!(validate_rule_draft("..\\evil.exe", RuleAction::Reject).is_err());
    }
}
