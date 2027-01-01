//! Home tab renderer mirroring `HomeTabContent` in `LiquidVpnScreen.kt`.

use crate::model::{
    AstatTab, AutoGoal, ConnectionMode, RoutingMode, ServerNode, Subscription, VpnStatus,
    VpnUiState,
};
use crate::scene::GlassRect;
use crate::text::{FontRole, TextEngine};
use crate::ui::flags::{draw_flag_badge, format_quota_label};
use crate::ui::theme::{TabCards, UiTheme, palette, snap_px};
use crate::ui::widgets::{
    draw_action_button, draw_glass_toggle, draw_input_field, draw_mini_tag, draw_power_glyph,
    draw_rolling_metric, draw_scrollbar, draw_section_cap, draw_slim_switch, draw_sparkline,
    draw_text_shadowed, truncate_to_width,
};
use crate::ui::{
    CursorKind, InputId, ScrollId, UiAction, UiWidgetState, format_duration, node_is_accent_proto,
    ping_color, ping_display_and_color,
};
use crate::ui_quads::{DrawList, UiColor};

/// Computes the pixel-snapped Home-tab orb, node pill, and morphing drawer geometry.
pub fn compute_home_glass_geometry(
    cards: &TabCards,
    scale: f32,
    drawer_open: f32,
    orb_offset: (f32, f32),
    orb_scale: f32,
) -> (GlassRect, GlassRect, GlassRect) {
    let s = scale.max(0.5);
    let hc0 = cards.c0;
    let orb_base_cx = snap_px(hc0.right() - snap_px(126.0 * s));
    let orb_base_cy = snap_px(hc0.cy - snap_px(16.0 * s));
    let orb_base_r = snap_px(70.0 * s);

    let orb_half = orb_base_r * orb_scale;
    let orb = GlassRect {
        cx: orb_base_cx + orb_offset.0,
        cy: orb_base_cy + orb_offset.1,
        half_w: orb_half,
        half_h: orb_half,
        radius: orb_half,
    };

    let pill_y = snap_px(hc0.bottom() - snap_px(44.0 * s));
    let pad_x = snap_px(26.0 * s);
    let avail_bottom_w = (hc0.width() - pad_x * 2.0).max(360.0 * s);
    let pill_w = snap_px((avail_bottom_w * 0.42).clamp(170.0 * s, 240.0 * s));
    let pill_h = snap_px(40.0 * s);
    let node_pill = GlassRect {
        cx: hc0.left() + pad_x + pill_w * 0.5,
        cy: pill_y,
        half_w: pill_w * 0.5,
        half_h: pill_h * 0.5,
        radius: pill_h * 0.5,
    };

    let open = drawer_open.clamp(0.0, 1.0);
    let drawer_full_h = snap_px(252.0 * s);
    let drawer_h = (drawer_full_h * open).max(0.0);
    let drawer_w = snap_px((332.0 * s).min((hc0.width() - pad_x * 2.0).max(240.0 * s)));
    let drawer = GlassRect {
        cx: node_pill.left() + drawer_w * 0.5,
        cy: node_pill.top() - snap_px(10.0 * s) * open - drawer_h * 0.5,
        half_w: drawer_w * 0.5,
        half_h: drawer_h * 0.5,
        radius: 20.0 * s,
    };

    (orb, node_pill, drawer)
}

/// Renders the entire Home tab into `dl` and registers interactive hit regions into `ui`.
#[allow(clippy::too_many_arguments)]
pub fn render(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    cards: &TabCards,
) {
    let s = theme.scale;
    let alpha = ui.alpha_mul;
    if alpha <= 0.01 {
        return;
    }

    let empty_node = ServerNode::default();
    let non_turn_count = vpn
        .nodes
        .iter()
        .filter(|n| n.protocol_kind != "vkturn")
        .count();
    let using_auto = !vpn.manual_node_pinned && vpn.auto_fastest_enabled && non_turn_count > 1;
    let node = if using_auto {
        vpn.effective_auto_node()
            .or_else(|| vpn.selected_node())
            .unwrap_or(&empty_node)
    } else {
        vpn.selected_node().unwrap_or(&empty_node)
    };
    let node_ping = if using_auto {
        node.base_ping_ms
    } else {
        vpn.current_ping_ms
    };
    let is_connected = vpn.status == VpnStatus::Connected;
    let is_connecting = vpn.status == VpnStatus::Connecting;
    let accent_col = match vpn.status {
        VpnStatus::Connected => theme.accent_connected,
        VpnStatus::Connecting => theme.accent_connecting,
        VpnStatus::Disconnected => theme.text_secondary,
    };
    let drawer_open = ui.drawer_open.clamp(0.0, 1.0);
    let drawer_fade = (1.0 - drawer_open * 2.5).clamp(0.0, 1.0);

    // ---- Card 0: Hero Connection Panel ----
    let c0 = cards.c0;
    let pad0 = 26.0 * s;
    let c0_x = c0.left() + pad0;
    let c0_y = c0.top() + pad0;
    let c0_r = c0.right() - pad0;
    let c0_inner_w = (c0_r - c0_x).max(120.0);

    // Header row: status mono cap + rescue/auto-fix pill + rolling session timer.
    let status_cap = match vpn.status {
        VpnStatus::Disconnected => "ГОТОВ К РАБОТЕ",
        VpnStatus::Connecting => "ТУННЕЛЬ",
        VpnStatus::Connected => "ТУННЕЛЬ АКТИВЕН",
    };
    draw_section_cap(dl, text, status_cap, c0_x, c0_y + 7.0 * s, theme, alpha);

    let timer_str = format_duration(ui.elapsed_sec);
    let timer_px = theme.sp(12.0);
    let (timer_w, timer_h) =
        text.measure_text(&timer_str, FontRole::JetBrainsMonoMedium, timer_px, timer_px * 1.22, None);
    let timer_x = c0_r - timer_w;
    let timer_col = if is_connected {
        theme.text_primary
    } else {
        theme.text_secondary
    }
    .mul_alpha(alpha);
    draw_rolling_metric(
        dl,
        text,
        ui,
        "home-timer",
        timer_x,
        c0_y + (29.0 * s - timer_h) * 0.5,
        ui.elapsed_sec as f32,
        &timer_str,
        FontRole::JetBrainsMonoMedium,
        timer_px,
        timer_col,
        theme,
    );

    let (btn_label, btn_active, btn_accent, btn_action) = if vpn.should_show_auto_rescue_pill() {
        (
            "Перейти на Авто",
            true,
            theme.accent_connected,
            UiAction::SwitchToAuto(None),
        )
    } else {
        ("Не грузит?", false, theme.text_primary, UiAction::AutoFixPickFastest)
    };
    let btn_font = theme.sp(11.2);
    let (bw, _) = text.measure_text(btn_label, FontRole::InterMedium, btn_font, btn_font * 1.2, None);
    let btn_total_w = (bw + 24.0 * s).round();
    draw_action_button(
        dl,
        text,
        ui,
        btn_label,
        timer_x - 10.0 * s - btn_total_w,
        c0_y,
        Some((28.0 * s).round()),
        btn_accent,
        btn_active,
        btn_action,
        theme,
    );

    // Content column constrained away from Connect Lens Orb.
    let content_max_w = (c0_inner_w - 178.0 * s).max(200.0 * s);
    let hero_alpha = alpha * drawer_fade;

    if hero_alpha > 0.01 {
        let mut cy = c0_y + 42.0 * s;
        let headline = match vpn.status {
            VpnStatus::Disconnected => "Не подключён",
            VpnStatus::Connecting => "Подключение…",
            VpnStatus::Connected => "Подключён",
        };
        let hero_px = theme.sp(27.0);
        let (_, hero_h) = draw_text_shadowed(
            dl,
            text,
            headline,
            c0_x,
            cy,
            FontRole::UnboundedSemiBold,
            hero_px,
            hero_px * 1.22,
            theme.text_primary.mul_alpha(hero_alpha),
            Some(content_max_w),
            theme,
        );
        cy += hero_h + 9.0 * s;

        // Node row: optional Auto tag -> flag + name + fav star.
        let mut nx = c0_x;
        let row_h = 20.0 * s;
        if using_auto {
            let auto_lbl = format!("Авто ({})", vpn.auto_goal.label());
            let tw = draw_mini_tag(
                dl,
                text,
                &auto_lbl,
                nx,
                cy + (row_h - 17.0 * s) * 0.5,
                theme.accent_connected,
                0.16,
                theme,
                hero_alpha,
            );
            nx += tw + 6.0 * s;
            let (aw, ah) = text.measure_text("→", FontRole::JetBrainsMonoMedium, theme.sp(12.0), theme.sp(14.0), None);
            text.draw_text(
                dl,
                "→",
                nx,
                cy + (row_h - ah) * 0.5,
                FontRole::JetBrainsMonoMedium,
                theme.sp(12.0),
                theme.sp(14.0),
                theme.text_muted.mul_alpha(hero_alpha),
                None,
                None,
            );
            nx += aw + 6.0 * s;
        }
        if vpn.nodes.is_empty() {
            // Soft empty-state placeholder instead of a "—" flag box.
            draw_empty_flag_placeholder(dl, nx, cy + (row_h - 15.0 * s) * 0.5, 22.0 * s, 15.0 * s, s, hero_alpha);
        } else {
            draw_flag_badge(dl, text, &node.country_code, nx, cy + (row_h - 15.0 * s) * 0.5, 22.0 * s, 15.0 * s, s);
        }
        nx += 29.0 * s;

        let node_text_raw = if using_auto {
            if node_ping > 0 {
                format!("{} · {} мс", node.city, node_ping)
            } else {
                node.city.clone()
            }
        } else {
            format!("{} · {}", node.country, node.city)
        };
        let node_font = theme.sp(13.5);
        let avail_node_w = (c0_x + content_max_w - nx - 26.0 * s).max(40.0 * s);
        let node_fit = truncate_to_width(text, &node_text_raw, FontRole::InterMedium, node_font, avail_node_w);
        let (ntw, nth) = draw_text_shadowed(
            dl,
            text,
            &node_fit,
            nx,
            cy + (row_h - node_font * 1.2) * 0.5,
            FontRole::InterMedium,
            node_font,
            node_font * 1.2,
            theme.text_secondary.mul_alpha(hero_alpha),
            None,
            theme,
        );
        let star_x = nx + ntw + 6.0 * s;
        let is_fav = vpn.favorite_ids.contains(&node.id);
        let star_ch = if is_fav { "★" } else { "☆" };
        let star_col = if is_fav {
            theme.text_primary
        } else {
            theme.text_muted
        }
        .mul_alpha(hero_alpha);
        text.draw_text(
            dl,
            star_ch,
            star_x + 2.0 * s,
            cy + (row_h - nth) * 0.5,
            FontRole::InterMedium,
            theme.sp(13.0),
            theme.sp(15.0),
            star_col,
            None,
            None,
        );
        if !node.id.is_empty() && drawer_fade > 0.5 {
            ui.push_hit(
                star_x,
                cy,
                22.0 * s,
                row_h,
                UiAction::ToggleFavorite(node.id.clone()),
                CursorKind::Pointer,
            );
        }

        cy += row_h + 10.0 * s;

        // Protocol / transport / manual / TLS! tags (hidden on first launch with zero nodes
        // so placeholder "—" tags don't read as broken UI).
        let mut tx = c0_x;
        let accent_proto = node_is_accent_proto(node);
        if vpn.nodes.is_empty() {
            draw_mini_tag(
                dl,
                text,
                "Нет узлов",
                tx,
                cy,
                theme.text_muted,
                0.0,
                theme,
                hero_alpha * 0.75,
            );
        } else {
            tx += draw_mini_tag(
                dl,
                text,
                &node.protocol_label,
                tx,
                cy,
                if accent_proto {
                    palette::accent_webrtc()
                } else {
                    theme.text_secondary
                },
                if accent_proto { 0.16 } else { 0.11 },
                theme,
                hero_alpha,
            ) + 6.0 * s;
            tx += draw_mini_tag(
                dl,
                text,
                &node.transport,
                tx,
                cy,
                theme.text_secondary,
                0.06,
                theme,
                hero_alpha,
            ) + 6.0 * s;
            if vpn.manual_node_pinned {
                tx += draw_mini_tag(
                    dl,
                    text,
                    "Вручную",
                    tx,
                    cy,
                    theme.accent_connecting,
                    0.15,
                    theme,
                    hero_alpha,
                ) + 6.0 * s;
            }
            if node.skip_cert_verify || node.insecure {
                draw_mini_tag(
                    dl,
                    text,
                    "TLS !",
                    tx,
                    cy,
                    theme.accent_warn,
                    0.18,
                    theme,
                    hero_alpha,
                );
            }
        }

        cy += 27.0 * s;

        // Compact 5 AutoGoal chips.
        let mut gx = c0_x;
        let chip_h = (22.0 * s).round();
        let chip_font = theme.sp(9.8);
        for goal in AutoGoal::ALL {
            let active_goal = using_auto && vpn.auto_goal == goal;
            let role = if active_goal {
                FontRole::InterSemiBold
            } else {
                FontRole::InterMedium
            };
            let (gw, gh) = text.measure_text(goal.label(), role, chip_font, chip_font * 1.2, None);
            let cw = (gw + 18.0 * s).round();
            if gx + cw > c0_x + content_max_w + 48.0 * s {
                break;
            }
            let hovered = ui.is_hovered(gx, cy, cw, chip_h, None);
            let bg = if active_goal {
                theme.accent_connected.with_alpha(0.20 * hero_alpha)
            } else if hovered {
                UiColor::rgb_hex_alpha(0x0E1522, 0.56 * hero_alpha)
            } else {
                UiColor::rgb_hex_alpha(0x05080F, 0.30 * hero_alpha)
            };
            let brd = if active_goal {
                theme.accent_connected.with_alpha(0.56 * hero_alpha)
            } else {
                UiColor::WHITE.with_alpha(0.14 * hero_alpha)
            };
            dl.push_round_rect(gx, cy, cw, chip_h, chip_h * 0.5, bg);
            dl.push_stroke_rect(gx, cy, cw, chip_h, chip_h * 0.5, (0.7 * s).max(0.75), brd);
            text.draw_text(
                dl,
                goal.label(),
                gx + (cw - gw) * 0.5,
                cy + (chip_h - gh) * 0.5,
                role,
                chip_font,
                chip_font * 1.2,
                if active_goal {
                    theme.accent_connected
                } else {
                    theme.text_secondary
                }
                .mul_alpha(hero_alpha),
                None,
                None,
            );
            if drawer_fade > 0.5 {
                ui.push_hit(gx, cy, cw, chip_h, UiAction::SetAutoGoal(goal), CursorKind::Pointer);
            }
            gx += cw + 5.0 * s;
        }

        cy += chip_h + 12.0 * s;

        // Fixed 44dp ping box: 35sp rolling ping OR danger pill "• Не отвечает".
        let ping_box_h = 44.0 * s;
        if node_ping < 0 {
            let pill_h = 30.0 * s;
            let py = cy + (ping_box_h - pill_h) * 0.5;
            let p_font = theme.sp(13.5);
            let (pw, ph) = text.measure_text("Не отвечает", FontRole::InterSemiBold, p_font, p_font * 1.2, None);
            let pill_w = pw + 36.0 * s;
            dl.push_round_rect(c0_x, py, pill_w, pill_h, 12.0 * s, theme.accent_danger.with_alpha(0.14 * hero_alpha));
            dl.push_stroke_rect(c0_x, py, pill_w, pill_h, 12.0 * s, (0.8 * s).max(0.8), theme.accent_danger.with_alpha(0.42 * hero_alpha));
            dl.push_circle(c0_x + 14.0 * s, py + pill_h * 0.5, 3.5 * s, theme.accent_danger.mul_alpha(hero_alpha));
            draw_text_shadowed(
                dl,
                text,
                "Не отвечает",
                c0_x + 24.0 * s,
                py + (pill_h - ph) * 0.5,
                FontRole::InterSemiBold,
                p_font,
                p_font * 1.2,
                theme.accent_danger.mul_alpha(hero_alpha),
                None,
                theme,
            );
        } else {
            let has_ping = node_ping > 0;
            let disp = if has_ping {
                format!("{node_ping}")
            } else {
                "—".to_owned()
            };
            let ping_px = theme.sp(35.0);
            // The em-dash sits on the math axis of a 35sp line and floats above "мс";
            // drop it so it visually centres on the unit's x-height.
            let dash_drop = if has_ping { 0.0 } else { 6.0 * s };
            let num_col = if has_ping {
                theme.text_primary
            } else {
                theme.text_secondary.mul_alpha(0.80)
            };
            let (num_w, _) = draw_rolling_metric(
                dl,
                text,
                ui,
                "home-ping",
                c0_x,
                cy + 1.0 * s + dash_drop,
                node_ping as f32,
                &disp,
                FontRole::JetBrainsMonoMedium,
                ping_px,
                num_col.mul_alpha(hero_alpha),
                theme,
            );
            draw_text_shadowed(
                dl,
                text,
                "мс",
                c0_x + num_w + if has_ping { 6.0 * s } else { 8.0 * s },
                cy + 22.0 * s,
                FontRole::InterMedium,
                theme.sp(13.0),
                theme.sp(16.0),
                theme.text_secondary.mul_alpha(hero_alpha * if has_ping { 1.0 } else { 0.75 }),
                None,
                theme,
            );
        }

        cy += ping_box_h + 2.0 * s;
        let sub_line = vpn.status_notice.as_deref().unwrap_or(&node.endpoint);
        let sub_fit = truncate_to_width(text, sub_line, FontRole::JetBrainsMonoMedium, theme.sp(10.0), content_max_w + 30.0 * s);
        draw_text_shadowed(
            dl,
            text,
            &sub_fit,
            c0_x,
            cy,
            FontRole::JetBrainsMonoMedium,
            theme.sp(10.0),
            theme.sp(13.0),
            theme.text_muted.mul_alpha(hero_alpha),
            None,
            theme,
        );
    }

    // ---- Connect Lens Orb (fixed integer bounds, zero text/icon jitter on hover!) ----
    let orb_cx = ui.orb_base_cx;
    let orb_cy = ui.orb_base_cy;
    let orb_r = ui.orb_base_r.max(40.0 * s);
    let orb_dx = ui.pointer_x - orb_cx;
    let orb_dy = ui.pointer_y - orb_cy;
    let orb_hovered = ui.pointer_inside && (orb_dx * orb_dx + orb_dy * orb_dy) <= orb_r * orb_r && drawer_open < 0.4;
    ui.orb_hovered = orb_hovered;
    let orb_label_alpha = (if orb_hovered { 1.0 } else { 0.90 }) * alpha;

    draw_power_glyph(
        dl,
        orb_cx,
        orb_cy - 10.0 * s,
        is_connected,
        is_connecting,
        ui.time_sec,
        theme.text_primary.mul_alpha(orb_label_alpha),
        s,
    );
    let orb_text = match vpn.status {
        VpnStatus::Disconnected => "Подключить",
        VpnStatus::Connecting => "Отмена",
        VpnStatus::Connected => "Отключить",
    };
    let orb_font = theme.sp(11.2);
    let (otw, _) = text.measure_text(orb_text, FontRole::InterMedium, orb_font, orb_font * 1.2, None);
    draw_text_shadowed(
        dl,
        text,
        orb_text,
        orb_cx - otw * 0.5,
        orb_cy + 14.0 * s,
        FontRole::InterMedium,
        orb_font,
        orb_font * 1.2,
        theme.text_primary.mul_alpha(orb_label_alpha),
        None,
        theme,
    );
    ui.push_hit(
        orb_cx - orb_r,
        orb_cy - orb_r,
        orb_r * 2.0,
        orb_r * 2.0,
        UiAction::ToggleConnect,
        CursorKind::Pointer,
    );

    // ---- Node Selector Slim Pill ----
    let pill = ui.node_pill_rect;
    if pill.is_visible() {
        let px = pill.left() + 14.0 * s;
        let py_mid = pill.cy;
        if vpn.nodes.is_empty() {
            draw_empty_flag_placeholder(dl, px, py_mid - 7.5 * s, 22.0 * s, 15.0 * s, s, alpha);
        } else {
            draw_flag_badge(dl, text, &node.country_code, px, py_mid - 7.5 * s, 22.0 * s, 15.0 * s, s);
        }
        let pill_label_raw = if using_auto {
            format!("Авто · {}", node.city)
        } else {
            node.city.clone()
        };
        // Matches the hero: positive = ms, dead (<0) = compact danger "×", unknown = "—".
        let p_str = if node_ping > 0 {
            format!("{node_ping} мс")
        } else if node_ping < 0 {
            "×".to_owned()
        } else {
            "—".to_owned()
        };
        let p_font = theme.sp(11.0);
        let (pw, ph) = text.measure_text(&p_str, FontRole::JetBrainsMonoMedium, p_font, p_font * 1.2, None);
        let chev_w = 14.0 * s;
        let right_cluster_w = pw + chev_w + 18.0 * s;
        let label_max_w = (pill.right() - (px + 29.0 * s) - right_cluster_w).max(28.0 * s);
        let l_font = theme.sp(12.2);
        let l_fit = truncate_to_width(text, &pill_label_raw, FontRole::InterMedium, l_font, label_max_w);
        draw_text_shadowed(
            dl,
            text,
            &l_fit,
            px + 29.0 * s,
            py_mid - l_font * 0.6,
            FontRole::InterMedium,
            l_font,
            l_font * 1.2,
            theme.text_primary.mul_alpha(alpha),
            None,
            theme,
        );
        let ping_x = pill.right() - 14.0 * s - chev_w - pw;
        let p_col = if node_ping > 0 {
            ping_color(node_ping)
        } else if node_ping < 0 {
            theme.accent_danger
        } else {
            theme.text_secondary
        };
        text.draw_text(
            dl,
            &p_str,
            ping_x,
            py_mid - ph * 0.5,
            FontRole::JetBrainsMonoMedium,
            p_font,
            p_font * 1.2,
            p_col.mul_alpha(alpha),
            None,
            None,
        );
        // Clean chevron drawn with lines (rotates subtly upward when open).
        let cx = pill.right() - 18.0 * s;
        let flip = 1.0 - 2.0 * drawer_open;
        let dy = 2.6 * s * flip;
        let dx = 4.2 * s;
        let col = theme.text_secondary.mul_alpha(alpha);
        dl.push_line(cx - dx, py_mid - dy * 0.5, cx, py_mid + dy * 0.5, 1.4 * s, col);
        dl.push_line(cx, py_mid + dy * 0.5, cx + dx, py_mid - dy * 0.5, 1.4 * s, col);

        ui.push_hit(
            pill.left(),
            pill.top(),
            pill.width(),
            pill.height(),
            UiAction::ToggleNodePicker,
            CursorKind::Pointer,
        );
    }

    // ---- Bottom Mode Crystal Switch (exact 40dp match with Node Pill!) ----
    let avail_bottom_dp = (c0.width() / s - 52.0).max(360.0);
    let pill_w_dp = pill.width() / s;
    let switch_w_dp = (avail_bottom_dp - pill_w_dp - 14.0).clamp(202.0, 266.0);
    let sw_w = (switch_w_dp * s).round();
    let sw_h = (40.0 * s).round();
    let sw_x = (c0.right() - (26.0 + switch_w_dp) * s).round();
    let sw_y = (pill.cy - 20.0 * s).round();
    let selected_home_mode = if vpn.routing_mode == RoutingMode::OnlyRu {
        RoutingMode::RuBlocked
    } else {
        vpn.routing_mode
    };
    let home_opts = [
        (RoutingMode::AllExceptRu, "Без РФ", UiAction::SetRoutingMode(RoutingMode::AllExceptRu)),
        (RoutingMode::Global, "Global", UiAction::SetRoutingMode(RoutingMode::Global)),
        (RoutingMode::RuBlocked, "Список", UiAction::SetRoutingMode(RoutingMode::RuBlocked)),
    ];
    draw_slim_switch(
        dl,
        text,
        ui,
        "home-routing-switch",
        sw_x,
        sw_y,
        sw_w,
        sw_h,
        &home_opts,
        selected_home_mode,
        11.4,
        false,
        theme,
    );

    // ---- Card 1: Quick Mode Toggles + Active Subscription Summary ----
    let c1 = cards.c1;
    let pad1 = 22.0 * s;
    let c1_x = c1.left() + pad1;
    let c1_r = c1.right() - pad1;
    let c1_w = (c1_r - c1_x).max(120.0);
    let mut y1 = c1.top() + pad1;

    draw_section_cap(dl, text, "РЕЖИМЫ МАРШРУТА", c1_x, y1, theme, alpha);
    let rhs = "Citrus + DPI";
    let (rw, _) = text.measure_text(rhs, FontRole::JetBrainsMonoMedium, theme.sp(9.8), theme.sp(12.0), None);
    text.draw_text(
        dl,
        rhs,
        c1_r - rw,
        y1,
        FontRole::JetBrainsMonoMedium,
        theme.sp(9.8),
        theme.sp(12.0),
        theme.text_muted.mul_alpha(alpha),
        None,
        None,
    );
    y1 += 32.0 * s;

    y1 += draw_quick_mode_row(
        dl,
        text,
        ui,
        "tun",
        "TUN Mode",
        "Системный перехват",
        vpn.connection_mode.tag(),
        vpn.connection_mode == ConnectionMode::VpnTun,
        c1_x,
        y1,
        c1_w,
        UiAction::ToggleTunMode,
        UiAction::SwitchTab(AstatTab::Settings),
        theme,
    );
    dl.push_round_rect(c1_x, y1 + 12.0 * s, c1_w, 1.0, 0.0, UiColor::WHITE.with_alpha(0.09 * alpha));
    y1 += 25.0 * s;

    y1 += draw_quick_mode_row(
        dl,
        text,
        ui,
        "smart",
        "Smart Routing",
        vpn.routing_mode.caption(),
        vpn.routing_mode.short_tag(),
        vpn.routing_mode == RoutingMode::AllExceptRu,
        c1_x,
        y1,
        c1_w,
        UiAction::ToggleSmartRouting,
        UiAction::SwitchTab(AstatTab::Bypass),
        theme,
    );
    dl.push_round_rect(c1_x, y1 + 12.0 * s, c1_w, 1.0, 0.0, UiColor::WHITE.with_alpha(0.09 * alpha));
    y1 += 25.0 * s;

    draw_quick_mode_row(
        dl,
        text,
        ui,
        "zapret",
        "Zapret DPI",
        "Десинхронизация без прокси",
        "Zapret 2.0",
        vpn.zapret_enabled,
        c1_x,
        y1,
        c1_w,
        UiAction::ToggleZapret,
        UiAction::SwitchTab(AstatTab::Bypass),
        theme,
    );

    // Bottom anchor: "Все серверы и подписки (N) →"
    let all_btn_h = (36.0 * s).round();
    let all_btn_y = c1.bottom() - pad1 - all_btn_h;
    let all_hover = ui.is_hovered(c1_x, all_btn_y, c1_w, all_btn_h, None);
    dl.push_round_rect(
        c1_x,
        all_btn_y,
        c1_w,
        all_btn_h,
        all_btn_h * 0.5,
        UiColor::rgb_hex_alpha(if all_hover { 0x101828 } else { 0x060A14 }, (if all_hover { 0.36 } else { 0.22 }) * alpha),
    );
    dl.push_stroke_rect(
        c1_x,
        all_btn_y,
        c1_w,
        all_btn_h,
        all_btn_h * 0.5,
        (0.8 * s).max(0.8),
        UiColor::WHITE.with_alpha((if all_hover { 0.28 } else { 0.16 }) * alpha),
    );
    let all_label = format!("Все серверы и подписки ({})", vpn.nodes.len());
    let lf = theme.sp(11.8);
    let (_, lh) = text.measure_text(&all_label, FontRole::InterMedium, lf, lf * 1.2, None);
    text.draw_text(
        dl,
        &all_label,
        c1_x + 14.0 * s,
        all_btn_y + (all_btn_h - lh) * 0.5,
        FontRole::InterMedium,
        lf,
        lf * 1.2,
        theme.text_primary.mul_alpha(alpha),
        None,
        None,
    );
    text.draw_text(
        dl,
        "→",
        c1_r - 24.0 * s,
        all_btn_y + (all_btn_h - lh) * 0.5,
        FontRole::InterMedium,
        theme.sp(13.0),
        lf * 1.2,
        theme.text_secondary.mul_alpha(alpha),
        None,
        None,
    );
    ui.push_hit(
        c1_x,
        all_btn_y,
        c1_w,
        all_btn_h,
        UiAction::SwitchTab(AstatTab::Servers),
        CursorKind::Pointer,
    );

    // Compact active subscription + DNS/KS + opt-in Exit IP overview.
    let sub_box_h = (84.0 * s).round();
    let sub_box_y = all_btn_y - 10.0 * s - sub_box_h;
    dl.push_round_rect(c1_x, sub_box_y, c1_w, sub_box_h, 14.0 * s, UiColor::rgb_hex_alpha(0x05080F, 0.34 * alpha));
    dl.push_stroke_rect(c1_x, sub_box_y, c1_w, sub_box_h, 14.0 * s, (0.75 * s).max(0.75), UiColor::WHITE.with_alpha(0.14 * alpha));

    let empty_sub = Subscription::default();
    let active_sub = vpn
        .subscriptions
        .iter()
        .find(|sub| sub.id == node.subscription_id)
        .or_else(|| vpn.subscriptions.first())
        .unwrap_or(&empty_sub);
    let is_unlimited = active_sub.total_gb <= 0.0;
    let quota_frac = if is_unlimited {
        0.0
    } else {
        (active_sub.used_gb / active_sub.total_gb).clamp(0.03, 1.0)
    };
    let sx = c1_x + 12.0 * s;
    let sw_in = c1_w - 24.0 * s;
    let quota_str = format_quota_label(active_sub.used_gb, active_sub.total_gb);
    let qf = theme.sp(10.0);
    let (qw, _) = text.measure_text(&quota_str, FontRole::JetBrainsMonoMedium, qf, qf * 1.2, None);
    let sn_fit = truncate_to_width(text, &active_sub.name, FontRole::InterSemiBold, theme.sp(11.8), (sw_in - qw - 8.0 * s).max(40.0 * s));
    text.draw_text(
        dl,
        &sn_fit,
        sx,
        sub_box_y + 10.0 * s,
        FontRole::InterSemiBold,
        theme.sp(11.8),
        theme.sp(14.5),
        theme.text_primary.mul_alpha(alpha),
        None,
        None,
    );
    text.draw_text(
        dl,
        &quota_str,
        sx + sw_in - qw,
        sub_box_y + 11.0 * s,
        FontRole::JetBrainsMonoMedium,
        qf,
        qf * 1.2,
        theme.text_secondary.mul_alpha(alpha),
        None,
        None,
    );

    let bar_y = sub_box_y + 30.0 * s;
    let bar_h = (3.0 * s).max(2.0);
    dl.push_round_rect(
        sx,
        bar_y,
        sw_in,
        bar_h,
        bar_h * 0.5,
        UiColor::WHITE.with_alpha((if is_unlimited { 0.16 } else { 0.10 }) * alpha),
    );
    if !is_unlimited {
        dl.push_round_rect(
            sx,
            bar_y,
            (sw_in * quota_frac).max(bar_h),
            bar_h,
            bar_h * 0.5,
            theme.accent_connected.with_alpha(0.78 * alpha),
        );
    } else if active_sub.used_gb > 0.0 {
        dl.push_round_rect(
            sx,
            bar_y,
            sw_in,
            bar_h,
            bar_h * 0.5,
            theme.accent_connected.with_alpha(0.25 * alpha),
        );
    }

    let dns_str = if vpn.custom_doh_url.trim().is_empty() {
        format!("DNS: {} DoH", vpn.dns_preset.label())
    } else {
        "DNS: Custom DoH".to_owned()
    };
    let ks_str = if vpn.kill_switch_engaged {
        "WFP KS"
    } else if vpn.adblock_enabled {
        "AdBlock · KS"
    } else {
        "KS"
    };
    let ks_col = if vpn.kill_switch_engaged {
        theme.accent_connected
    } else {
        theme.text_muted
    }
    .mul_alpha(alpha);
    let mf = theme.sp(9.5);
    let (kw, _) = text.measure_text(ks_str, FontRole::JetBrainsMonoMedium, mf, mf * 1.2, None);
    text.draw_text(
        dl,
        &dns_str,
        sx,
        sub_box_y + 40.0 * s,
        FontRole::JetBrainsMonoMedium,
        mf,
        mf * 1.2,
        theme.text_muted.mul_alpha(alpha),
        None,
        None,
    );
    text.draw_text(
        dl,
        ks_str,
        sx + sw_in - kw,
        sub_box_y + 40.0 * s,
        FontRole::JetBrainsMonoMedium,
        mf,
        mf * 1.2,
        ks_col,
        None,
        None,
    );

    let (exit_label, exit_btn_lbl, exit_action) = if vpn.exit_ip_loading {
        ("Exit IP: проверка…".to_owned(), "…", UiAction::NoOp)
    } else if let Some(ref info) = vpn.exit_ip_info {
        let cc = info.country_code.as_deref().unwrap_or("??");
        let ip_disp = if vpn.exit_ip_revealed {
            info.ip.clone()
        } else {
            crate::pulse::mask_ip(Some(&info.ip))
        };
        (
            format!("{cc} · {ip_disp}"),
            if vpn.exit_ip_revealed { "Скрыть" } else { "Показать" },
            UiAction::ToggleRevealExitIp,
        )
    } else {
        ("Exit IP: не проверен".to_owned(), "Проверить", UiAction::FetchExitIp)
    };
    let (ebw, _) = text.measure_text(exit_btn_lbl, FontRole::InterMedium, theme.sp(9.6), theme.sp(12.0), None);
    let exit_fit = truncate_to_width(text, &exit_label, FontRole::JetBrainsMonoMedium, mf, (sw_in - ebw - 8.0 * s).max(40.0 * s));
    let exit_y = sub_box_y + 59.0 * s;
    text.draw_text(
        dl,
        &exit_fit,
        sx,
        exit_y,
        FontRole::JetBrainsMonoMedium,
        mf,
        mf * 1.2,
        theme.text_secondary.mul_alpha(alpha),
        None,
        None,
    );
    text.draw_text(
        dl,
        exit_btn_lbl,
        sx + sw_in - ebw,
        exit_y - 0.5 * s,
        FontRole::InterMedium,
        theme.sp(9.6),
        theme.sp(12.0),
        theme.accent_connecting.mul_alpha(alpha),
        None,
        None,
    );
    if !vpn.exit_ip_loading {
        ui.push_hit(sx, exit_y - 3.0 * s, sw_in, 19.0 * s, exit_action, CursorKind::Pointer);
    }

    // ---- Card 2: Live Smooth Spline Sparkline + Drum-Roll Metrics ----
    let c2 = cards.c2;
    let pad2 = 22.0 * s;
    let c2_x = c2.left() + pad2;
    let c2_y = c2.top() + pad2;
    let c2_w = (c2.width() - pad2 * 2.0).max(120.0);
    let down_val = if is_connected { vpn.download_mbps } else { 0.0 };
    let up_val = if is_connected { vpn.upload_mbps } else { 0.0 };
    let session_val = vpn.session_down_mb + vpn.session_up_mb;
    let m_col = if is_connected {
        theme.text_primary
    } else {
        theme.text_secondary
    }
    .mul_alpha(alpha);

    let w_down = draw_metric_inline(
        dl,
        text,
        ui,
        "home-down",
        "ВХОДЯЩИЙ",
        down_val,
        &format!("{down_val:.1} Мбит/с"),
        c2_x,
        c2_y,
        m_col,
        theme,
    );
    draw_metric_inline(
        dl,
        text,
        ui,
        "home-up",
        "ИСХОДЯЩИЙ",
        up_val,
        &format!("{up_val:.1} Мбит/с"),
        c2_x + w_down + 22.0 * s,
        c2_y,
        m_col,
        theme,
    );
    let sess_str = format!("{session_val:.1} МБ");
    let (sw_val, _) = text.measure_text(&sess_str, FontRole::JetBrainsMonoMedium, theme.sp(15.5), theme.sp(19.0), None);
    let (sw_lbl, _) = text.measure_text("СЕССИЯ", FontRole::JetBrainsMonoMedium, theme.sp(9.5), theme.sp(12.0), None);
    let sess_w = sw_val.max(sw_lbl);
    draw_metric_inline(
        dl,
        text,
        ui,
        "home-session",
        "СЕССИЯ",
        session_val,
        &sess_str,
        c2.right() - pad2 - sess_w,
        c2_y,
        theme.text_primary.mul_alpha(alpha),
        theme,
    );

    let spark_y = c2_y + 44.0 * s;
    let spark_h = (c2.bottom() - pad2 - spark_y).max(28.0 * s);
    draw_sparkline(
        dl,
        ui,
        c2_x,
        spark_y,
        c2_w,
        spark_h,
        &vpn.history,
        is_connected,
        palette::spark_down(),
        palette::spark_up(),
        theme,
    );

    // ---- Morphing Node Drawer (elevated z_order above Card 0!) ----
    let drawer = ui.drawer_rect;
    if drawer_open > 0.04 && drawer.height() > 16.0 * s {
        let prev_z = ui.z_base;
        let prev_a = ui.alpha_mul;
        ui.z_base = 10;
        let da = ((drawer_open - 0.14) / 0.65).clamp(0.0, 1.0) * alpha;
        ui.alpha_mul = da;

        let dx = drawer.left();
        let dy = drawer.top();
        let dw = drawer.width();
        let dh = drawer.height();
        dl.push_round_rect(dx, dy, dw, dh, 20.0 * s, UiColor::rgb_hex_alpha(0x0A101B, 0.88 * da));
        dl.push_stroke_rect(dx, dy, dw, dh, 20.0 * s, (0.9 * s).max(0.8), UiColor::WHITE.with_alpha(0.18 * da));

        // Block clicks behind drawer.
        ui.push_hit(dx, dy, dw, dh, UiAction::NoOp, CursorKind::Default);

        dl.with_clip(dx + 1.0, dy + 1.0, dw - 2.0, dh - 2.0, |dl| {
            let inner_x = dx + 10.0 * s;
            let inner_w = dw - 20.0 * s;
            let top_y = dy + 10.0 * s;

            let alive_count = vpn
                .nodes
                .iter()
                .filter(|n| vpn.health_of(n).is_alive())
                .count();
            let badge_txt = format!("{alive_count}/{} живых", vpn.nodes.len());
            let bf = theme.sp(9.2);
            let (bw, _) = text.measure_text(&badge_txt, FontRole::JetBrainsMonoMedium, bf, bf * 1.2, None);
            let badge_w = bw + 12.0 * s;
            draw_input_field(
                dl,
                text,
                ui,
                InputId::HomeDrawerSearch,
                inner_x,
                top_y,
                (inner_w - badge_w - 8.0 * s).max(80.0 * s),
                (28.0 * s).round(),
                &vpn.home_drawer_search,
                "Поиск сервера…",
                theme,
            );
            draw_mini_tag(
                dl,
                text,
                &badge_txt,
                inner_x + inner_w - badge_w,
                top_y + 5.0 * s,
                if alive_count > 0 {
                    theme.accent_connected
                } else {
                    theme.text_muted
                },
                0.10,
                theme,
                da,
            );

            let list_y = top_y + 36.0 * s;
            let list_h = (dy + dh - 10.0 * s - list_y).max(20.0 * s);
            let dq = vpn.home_drawer_search.trim().to_lowercase();
            let filtered: Vec<&ServerNode> = vpn
                .nodes
                .iter()
                .filter(|n| {
                    dq.is_empty()
                        || n.city.to_lowercase().contains(&dq)
                        || n.country.to_lowercase().contains(&dq)
                        || n.protocol_label.to_lowercase().contains(&dq)
                })
                .collect();

            let auto_row_h = 36.0 * s;
            let node_row_h = 40.0 * s;
            let gap_y = 4.0 * s;
            let content_h = auto_row_h + gap_y + filtered.len() as f32 * (node_row_h + gap_y);
            let scroll = ui.scroll_mut(ScrollId::HomeDrawerNodes);
            scroll.set_bounds(list_h, content_h);
            let scroll_off = scroll.offset;
            ui.register_scroll_area(inner_x, list_y, inner_w, list_h, ScrollId::HomeDrawerNodes);

            let clip = [inner_x, list_y, inner_w, list_h];
            dl.with_clip(inner_x, list_y, inner_w, list_h, |dl| {
                let mut ry = list_y - scroll_off;
                let row_w = inner_w - 8.0 * s;

                // Auto balancer row.
                let auto_bg = if using_auto {
                    theme.accent_connected.with_alpha(0.16 * da)
                } else {
                    UiColor::WHITE.with_alpha(0.05 * da)
                };
                dl.push_round_rect(inner_x, ry, row_w, auto_row_h, 10.0 * s, auto_bg);
                let auto_lbl = format!("Авто ({})", vpn.auto_goal.label());
                text.draw_text(
                    dl,
                    &auto_lbl,
                    inner_x + 10.0 * s,
                    ry + (auto_row_h - theme.sp(14.0)) * 0.5,
                    FontRole::InterSemiBold,
                    theme.sp(11.8),
                    theme.sp(14.0),
                    theme.accent_connected.mul_alpha(da),
                    None,
                    None,
                );
                let bal = "Балансировщик";
                let (blw, _) = text.measure_text(bal, FontRole::JetBrainsMonoMedium, theme.sp(9.2), theme.sp(12.0), None);
                text.draw_text(
                    dl,
                    bal,
                    inner_x + row_w - blw - 10.0 * s,
                    ry + (auto_row_h - theme.sp(11.0)) * 0.5,
                    FontRole::JetBrainsMonoMedium,
                    theme.sp(9.2),
                    theme.sp(12.0),
                    theme.text_muted.mul_alpha(da),
                    None,
                    None,
                );
                ui.push_hit_clipped(
                    inner_x,
                    ry,
                    row_w,
                    auto_row_h,
                    UiAction::SwitchToAuto(None),
                    CursorKind::Pointer,
                    Some(clip),
                    None,
                );
                ry += auto_row_h + gap_y;

                for n in filtered {
                    if ry + node_row_h < list_y {
                        ry += node_row_h + gap_y;
                        continue;
                    }
                    if ry > list_y + list_h {
                        break;
                    }
                    let selected = !using_auto && n.id == vpn.selected_node_id;
                    let in_use = vpn.in_use_node_ids.contains(&n.id);
                    let hov = ui.is_hovered(inner_x, ry, row_w, node_row_h, Some(clip));
                    if selected || hov {
                        dl.push_round_rect(
                            inner_x,
                            ry,
                            row_w,
                            node_row_h,
                            11.0 * s,
                            UiColor::WHITE.with_alpha((if selected { 0.13 } else { 0.06 }) * da),
                        );
                    }
                    let dot_col = if in_use {
                        theme.accent_connected
                    } else if selected {
                        accent_col
                    } else {
                        UiColor::WHITE.with_alpha(0.24)
                    }
                    .mul_alpha(da);
                    dl.push_circle(inner_x + 13.0 * s, ry + node_row_h * 0.5, 3.0 * s, dot_col);
                    draw_flag_badge(
                        dl,
                        text,
                        &n.country_code,
                        inner_x + 23.0 * s,
                        ry + (node_row_h - 14.0 * s) * 0.5,
                        20.0 * s,
                        14.0 * s,
                        s,
                    );
                    let h = vpn.health_of(n);
                    let (p_txt, p_col) = ping_display_and_color(&h);
                    let (ptw, _) = text.measure_text(&p_txt, FontRole::JetBrainsMonoMedium, theme.sp(10.0), theme.sp(12.0), None);
                    let max_city_w = (row_w - 52.0 * s - ptw - 14.0 * s).max(40.0 * s);
                    let city_fit = truncate_to_width(text, &n.city, FontRole::InterMedium, theme.sp(12.0), max_city_w);
                    text.draw_text(
                        dl,
                        &city_fit,
                        inner_x + 50.0 * s,
                        ry + 5.0 * s,
                        if selected {
                            FontRole::InterSemiBold
                        } else {
                            FontRole::InterMedium
                        },
                        theme.sp(12.0),
                        theme.sp(14.5),
                        theme.text_primary.mul_alpha(da),
                        None,
                        None,
                    );
                    let p_col_tag = if node_is_accent_proto(n) {
                        palette::accent_webrtc()
                    } else {
                        theme.text_muted
                    }
                    .mul_alpha(da);
                    let proto_fit = truncate_to_width(text, &n.protocol_label, FontRole::JetBrainsMonoMedium, theme.sp(8.8), max_city_w);
                    text.draw_text(
                        dl,
                        &proto_fit,
                        inner_x + 50.0 * s,
                        ry + 22.0 * s,
                        FontRole::JetBrainsMonoMedium,
                        theme.sp(8.8),
                        theme.sp(11.0),
                        p_col_tag,
                        None,
                        None,
                    );
                    text.draw_text(
                        dl,
                        &p_txt,
                        inner_x + row_w - ptw - 8.0 * s,
                        ry + (node_row_h - theme.sp(12.0)) * 0.5,
                        FontRole::JetBrainsMonoMedium,
                        theme.sp(10.0),
                        theme.sp(12.0),
                        p_col.mul_alpha(da),
                        None,
                        None,
                    );
                    ui.push_hit_clipped(
                        inner_x,
                        ry,
                        row_w,
                        node_row_h,
                        UiAction::SelectNode {
                            node_id: n.id.clone(),
                            auto_connect: false,
                        },
                        CursorKind::Pointer,
                        Some(clip),
                        None,
                    );
                    ry += node_row_h + gap_y;
                }
            });
            draw_scrollbar(dl, ui, ScrollId::HomeDrawerNodes, inner_x + inner_w - 3.5 * s, list_y, list_h, theme);
        });

        ui.z_base = prev_z;
        ui.alpha_mul = prev_a;
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_quick_mode_row(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    key: &str,
    title: &str,
    subtitle: &str,
    tag: &str,
    checked: bool,
    x: f32,
    y: f32,
    w: f32,
    toggle_action: UiAction,
    open_action: UiAction,
    theme: &UiTheme,
) -> f32 {
    let s = theme.scale;
    let alpha = ui.alpha_mul;
    let h = 38.0 * s;
    let toggle_w = 34.0 * s;
    let text_w = (w - toggle_w - 14.0 * s).max(80.0 * s);

    let (tw, _) = draw_text_shadowed(
        dl,
        text,
        title,
        x,
        y + 1.0 * s,
        FontRole::InterSemiBold,
        theme.sp(13.2),
        theme.sp(16.0),
        theme.text_primary.mul_alpha(alpha),
        None,
        theme,
    );
    draw_mini_tag(dl, text, tag, x + tw + 8.0 * s, y + 1.0 * s, theme.text_secondary, 0.08, theme, alpha);
    let sub_fit = truncate_to_width(text, subtitle, FontRole::InterRegular, theme.sp(11.0), text_w);
    draw_text_shadowed(
        dl,
        text,
        &sub_fit,
        x,
        y + 20.0 * s,
        FontRole::InterRegular,
        theme.sp(11.0),
        theme.sp(14.0),
        theme.text_secondary.mul_alpha(alpha),
        None,
        theme,
    );
    ui.push_hit(x, y, text_w, h, open_action, CursorKind::Pointer);
    draw_glass_toggle(
        dl,
        ui,
        key,
        x + w - toggle_w,
        y + (h - 20.0 * s) * 0.5,
        checked,
        theme.accent_connected,
        toggle_action,
        theme,
    );
    h
}

#[allow(clippy::too_many_arguments)]
fn draw_metric_inline(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    key: &str,
    label: &str,
    numeric_value: f32,
    value: &str,
    x: f32,
    y: f32,
    color: UiColor,
    theme: &UiTheme,
) -> f32 {
    let s = theme.scale;
    let lw = draw_section_cap(dl, text, label, x, y, theme, ui.alpha_mul);
    let (vw, _) = draw_rolling_metric(
        dl,
        text,
        ui,
        key,
        x,
        y + 15.0 * s,
        numeric_value,
        value,
        FontRole::JetBrainsMonoMedium,
        theme.sp(15.5),
        color,
        theme,
    );
    lw.max(vw)
}

/// Soft hollow placeholder drawn instead of a `"—"` flag box when there are zero nodes.
fn draw_empty_flag_placeholder(dl: &mut DrawList, x: f32, y: f32, w: f32, h: f32, s: f32, alpha: f32) {
    let r = 3.5 * s;
    dl.push_round_rect(x, y, w, h, r, UiColor::WHITE.with_alpha(0.035 * alpha));
    dl.push_stroke_rect(x, y, w, h, r, (0.65 * s).max(0.75), UiColor::WHITE.with_alpha(0.12 * alpha));
    dl.push_circle_stroke(
        x + w * 0.5,
        y + h * 0.5,
        (h * 0.26).max(2.0),
        (0.7 * s).max(0.7),
        UiColor::WHITE.with_alpha(0.22 * alpha),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AstatTab;
    use crate::ui::theme::compute_tab_cards;

    #[test]
    fn home_glass_geometry_keeps_drawer_and_pill_inside_card0() {
        let cards = compute_tab_cards(AstatTab::Home, 1240.0, 780.0, 1.0);
        let (orb, pill, drawer) = compute_home_glass_geometry(&cards, 1.0, 1.0, (0.0, 0.0), 1.0);
        assert!(orb.is_visible());
        assert!(pill.is_visible());
        assert!(drawer.is_visible());
        assert!(pill.left() >= cards.c0.left());
        assert!(pill.bottom() <= cards.c0.bottom());
        assert!(drawer.left() >= cards.c0.left());
        assert!(drawer.right() <= cards.c0.right());
        assert!(drawer.bottom() <= pill.top());
    }
}
