//! Servers, subscriptions, inline import, health filter/sort, and node inspector tab.
//!
//! Mirrors `ServersTabContent` from `Screens.kt` with virtualized scrolling and zero stubs.

use std::collections::HashMap;
use std::f32::consts::PI;

use crate::model::{NodeHealth, NodeHealthFilter, NodeSort, ServerNode, Subscription, VpnStatus, VpnUiState};
use crate::text::{FontRole, TextEngine};
use crate::ui::theme::{TabCards, UiTheme, palette};
use crate::ui::widgets::{
    draw_action_button, draw_mini_tag, draw_scrollbar, draw_section_cap, draw_slim_switch,
    draw_text_shadowed, truncate_to_width,
};
use crate::ui::{
    CursorKind, InputId, ScrollId, UiAction, UiWidgetState, draw_flag_badge, draw_input_field,
    format_quota_label, node_is_accent_proto, ping_display_and_color,
};
use crate::ui_quads::{DrawList, UiColor};

/// Pure helper returning `(alive, dead, testing)` node health counts.
pub fn compute_health_counts(vpn: &VpnUiState) -> (usize, usize, usize) {
    let mut alive = 0usize;
    let mut dead = 0usize;
    let mut testing = 0usize;
    for node in &vpn.nodes {
        match vpn.health_of(node) {
            NodeHealth::Alive { .. } | NodeHealth::Cached { .. } => alive += 1,
            NodeHealth::Dead { .. } => dead += 1,
            NodeHealth::Testing => testing += 1,
            NodeHealth::Untested => {}
        }
    }
    (alive, dead, testing)
}

/// Pure helper for Prism v7 node filtering and sorting.
///
/// - While `pinging_all` streams updates and `pinned_node_order` is populated, rows lock
///   to the pinned rank so items never jump under the user's cursor.
/// - `NodeSort::Ping` always places untested (`0`) and dead (`-1`) nodes strictly at the end.
pub fn filter_and_sort_nodes(vpn: &VpnUiState) -> Vec<&ServerNode> {
    let query = vpn.node_search.trim().to_lowercase();
    let mut out: Vec<&ServerNode> = vpn
        .nodes
        .iter()
        .filter(|node| {
            let sub_ok = vpn
                .node_filter_sub_id
                .as_deref()
                .is_none_or(|sid| node.subscription_id == sid);
            let fav_ok = !vpn.only_favorites || vpn.favorite_ids.contains(&node.id);
            let h = vpn.health_of(node);
            let health_ok = match vpn.node_health_filter {
                NodeHealthFilter::All => true,
                NodeHealthFilter::Alive => h.is_alive(),
                NodeHealthFilter::HideDead => !matches!(h, NodeHealth::Dead { .. }),
            };
            let q_ok = query.is_empty()
                || node.city.to_lowercase().contains(&query)
                || node.country.to_lowercase().contains(&query)
                || node.protocol_label.to_lowercase().contains(&query)
                || node.endpoint.to_lowercase().contains(&query);
            sub_ok && fav_ok && health_ok && q_ok
        })
        .collect();

    if vpn.pinging_all && !vpn.pinned_node_order.is_empty() {
        let rank: HashMap<&str, usize> = vpn
            .pinned_node_order
            .iter()
            .enumerate()
            .map(|(i, id)| (id.as_str(), i))
            .collect();
        out.sort_by_key(|n| rank.get(n.id.as_str()).copied().unwrap_or(usize::MAX));
        return out;
    }

    match vpn.node_sort {
        NodeSort::Default => {}
        NodeSort::Ping => {
            // (bucket, ms): live = 0, untested/testing = 1, dead = 2. A `Dead` health entry
            // always wins over a stale positive `base_ping_ms`, so dead never precedes live.
            let key = |n: &ServerNode| -> (u8, i32) {
                match vpn.health_of(n) {
                    NodeHealth::Dead { .. } => (2, i32::MAX),
                    h => match h.ping_ms_or_null().unwrap_or(n.base_ping_ms) {
                        p if p > 0 => (0, p),
                        _ => (1, i32::MAX),
                    },
                }
            };
            out.sort_by(|a, b| key(a).cmp(&key(b)).then_with(|| a.city.cmp(&b.city)));
        }
        NodeSort::Name => out.sort_by(|a, b| a.city.to_lowercase().cmp(&b.city.to_lowercase())),
        NodeSort::Protocol => out.sort_by(|a, b| {
            a.protocol_label
                .to_lowercase()
                .cmp(&b.protocol_label.to_lowercase())
                .then_with(|| a.city.cmp(&b.city))
        }),
    }
    out
}

/// Computes an optional quota/expiration warning pill for a subscription card.
pub fn subscription_warning_pill(sub: &Subscription, today_epoch_days: i64) -> Option<(String, UiColor)> {
    if sub.total_gb > 0.0 {
        let pct = (sub.used_gb / sub.total_gb) * 100.0;
        if pct >= 100.0 {
            return Some(("исчерпан".into(), palette::accent_danger()));
        }
        if pct >= 85.0 {
            return Some((format!("{}%", pct.round() as i32), palette::accent_warn()));
        }
    }
    if let Some(exp_days) = parse_dd_mm_yyyy_days(&sub.expire_label) {
        let diff = exp_days - today_epoch_days;
        if diff < 0 {
            return Some(("истекла".into(), palette::accent_danger()));
        }
        if diff <= 7 {
            return Some((format!("ост. {diff}д"), palette::accent_warn()));
        }
    }
    None
}

fn parse_dd_mm_yyyy_days(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.len() < 10 {
        return None;
    }
    for i in 0..=(bytes.len() - 10) {
        let slice = &bytes[i..i + 10];
        if slice[2] == b'.' && slice[5] == b'.' {
            let d = std::str::from_utf8(&slice[0..2]).ok()?.parse::<u32>().ok()?;
            let m = std::str::from_utf8(&slice[3..5]).ok()?.parse::<u32>().ok()?;
            let y = std::str::from_utf8(&slice[6..10]).ok()?.parse::<i64>().ok()?;
            if (1..=12).contains(&m) && (1..=31).contains(&d) && (2000..=2100).contains(&y) {
                return Some(days_from_civil(y, m, d));
            }
        }
    }
    None
}

/// Howard Hinnant's civil-to-days conversion (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = m as i64 + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn today_epoch_days() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    secs.div_euclid(86_400)
}

/// Renders the complete Servers tab (`card0`, `card1`, `card2`).
pub fn render(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    cards: &TabCards,
) {
    render_top_subscriptions_card(dl, text, ui, theme, vpn, cards);
    render_node_list_card(dl, text, ui, theme, vpn, cards);
    render_node_detail_card(dl, text, ui, theme, vpn, cards);
}

fn render_top_subscriptions_card(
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
    let inner_w = (c0.width() - pad * 2.0).max(120.0);
    let inner_h = (c0.height() - pad * 2.0).max(80.0);
    let alpha = ui.alpha_mul;

    // Header: caption + title on the left, action buttons right-to-left. Buttons are never
    // dropped: if full labels don't fit next to the title we switch to compact labels, and
    // the title is truncated to whatever space remains (no overlap at 1140×720).
    let cap = format!("ПОДПИСКИ ({})", vpn.subscriptions.len());
    draw_section_cap(dl, text, &cap, x, y, theme, alpha);
    let title_px = theme.sp(18.0);

    let btn_gap = theme.dp(6.0);
    let btn_h = theme.dp(29.0);
    let btn_y = y + theme.dp(6.0);
    let ping_full = if vpn.pinging_all && vpn.ping_total_count > 0 {
        format!("Замер {}/{}", vpn.ping_tested_count, vpn.ping_total_count)
    } else if vpn.pinging_all {
        "Замер…".into()
    } else {
        "Пинг".into()
    };
    let ping_compact = if vpn.pinging_all && vpn.ping_total_count > 0 {
        format!("{}/{}", vpn.ping_tested_count, vpn.ping_total_count)
    } else {
        ping_full.clone()
    };
    let import_label = if vpn.show_import_form { "Закрыть" } else { "+ Импорт" };
    let import_compact = if vpn.show_import_form { "Закр." } else { "+ Имп." };

    let full: [(&str, UiColor, bool, UiAction); 6] = [
        ("Обновить все", theme.text_primary, false, UiAction::RefreshAllSubscriptions),
        (import_label, theme.text_primary, vpn.show_import_form, UiAction::ToggleImportForm),
        ("QR файл", theme.text_primary, false, UiAction::OpenImportQrDialog),
        ("Из буфера", theme.text_primary, false, UiAction::ImportFromClipboard),
        (ping_full.as_str(), theme.accent_connecting, vpn.pinging_all, UiAction::PingAllNodes),
        ("Авто", theme.accent_connected, !vpn.manual_node_pinned, UiAction::SwitchToAuto(None)),
    ];
    let compact_labels: [&str; 6] = ["Обновить", import_compact, "QR", "Буфер", ping_compact.as_str(), "Авто"];

    let font_px = theme.sp(11.2);
    let row_w = |text: &mut TextEngine, labels: &mut dyn Iterator<Item = &str>| -> f32 {
        let mut total = 0.0;
        let mut n = 0;
        for l in labels {
            let (tw, _) = text.measure_text(l, FontRole::InterMedium, font_px, font_px * 1.2, None);
            total += (tw + theme.dp(24.0)).round();
            n += 1;
        }
        total + btn_gap * (n as f32 - 1.0).max(0.0)
    };
    let (title_w, _) = text.measure_text("Серверы и провайдеры", FontRole::UnboundedSemiBold, title_px, title_px * 1.18, None);
    let title_gap = theme.dp(16.0);
    let full_w = row_w(text, &mut full.iter().map(|b| b.0));
    let use_compact = full_w > inner_w - title_w.min(inner_w * 0.42) - title_gap;
    let used_w = if use_compact {
        row_w(text, &mut compact_labels.iter().copied())
    } else {
        full_w
    };

    let title_max = (inner_w - used_w - title_gap).max(theme.dp(60.0));
    let title_fit = truncate_to_width(text, "Серверы и провайдеры", FontRole::UnboundedSemiBold, title_px, title_max);
    draw_text_shadowed(
        dl,
        text,
        &title_fit,
        x,
        y + theme.dp(15.0),
        FontRole::UnboundedSemiBold,
        title_px,
        title_px * 1.18,
        theme.text_primary.mul_alpha(alpha),
        None,
        theme,
    );

    let mut right_cursor = x + inner_w;
    for (i, (label, accent, active, action)) in full.into_iter().enumerate() {
        let label = if use_compact { compact_labels[i] } else { label };
        let (tw, _) = text.measure_text(label, FontRole::InterMedium, font_px, font_px * 1.2, None);
        let bw = (tw + theme.dp(24.0)).round();
        let bx = right_cursor - bw;
        if bx >= x {
            draw_action_button(dl, text, ui, label, bx, btn_y, Some(btn_h), accent, active, action, theme);
        }
        right_cursor = bx - btn_gap;
    }

    // Body area below header
    let body_y = y + theme.dp(50.0);
    let body_h = (inner_h - theme.dp(50.0)).max(36.0);

    if vpn.show_import_form {
        let form_h = theme.dp(32.0);
        let gap = theme.dp(8.0);
        let add_lbl = "Добавить";
        let font_px = theme.sp(11.2);
        let (add_tw, _) = text.measure_text(add_lbl, FontRole::InterMedium, font_px, font_px * 1.2, None);
        let add_w = (add_tw + theme.dp(26.0)).round();
        let fields_w = (inner_w - add_w - gap * 2.0).max(160.0);
        let name_w = (fields_w * 0.30).round();
        let val_w = (fields_w - name_w).round();

        draw_input_field(
            dl,
            text,
            ui,
            InputId::ImportName,
            x,
            body_y,
            name_w,
            form_h,
            &vpn.import_name,
            "Название (например, Backup EU)",
            theme,
        );
        draw_input_field(
            dl,
            text,
            ui,
            InputId::ImportValue,
            x + name_w + gap,
            body_y,
            val_w,
            form_h,
            &vpn.import_value,
            "https://..., vless://, hy2://, anytls://, socks5://, awg://",
            theme,
        );
        draw_action_button(
            dl,
            text,
            ui,
            add_lbl,
            x + name_w + gap + val_w + gap,
            body_y + (form_h - theme.dp(29.0)) * 0.5,
            Some(theme.dp(29.0)),
            theme.accent_connected,
            true,
            UiAction::SubmitImport,
            theme,
        );

        let hint_px = theme.sp(10.6);
        draw_text_shadowed(
            dl,
            text,
            "Импорт подписок (Base64 / YAML / JSON), URI (VLESS, Hy2, WebRTC, Trojan, SS, TUIC, AnyTLS, SOCKS5, HTTP, WG, AWG) и AmneziaWG INI.",
            x,
            body_y + form_h + theme.dp(10.0),
            FontRole::InterRegular,
            hint_px,
            hint_px * 1.3,
            theme.text_secondary.mul_alpha(alpha),
            Some(inner_w),
            theme,
        );
        if let Some(ref notice) = vpn.ping_notice {
            let n_px = theme.sp(10.0);
            text.draw_text(
                dl,
                notice,
                x,
                body_y + form_h + theme.dp(32.0),
                FontRole::InterMedium,
                n_px,
                n_px * 1.25,
                theme.accent_warn.mul_alpha(alpha),
                Some(inner_w),
                None,
            );
        }
        return;
    }

    // Subscriptions strip (wrapped grid inside clipped scroll area so >3 subs stay accessible!)
    if vpn.subscriptions.is_empty() {
        let msg_px = theme.sp(12.2);
        text.draw_text(
            dl,
            "Подписок пока нет — нажмите «+ Импорт», чтобы загрузить реальные узлы.",
            x,
            body_y + theme.dp(18.0),
            FontRole::InterRegular,
            msg_px,
            msg_px * 1.3,
            theme.text_secondary.mul_alpha(alpha),
            Some(inner_w),
            None,
        );
        return;
    }

    let sub_gap = theme.dp(10.0);
    let cols = vpn.subscriptions.len().clamp(1, 3);
    let tile_w = ((inner_w - sub_gap * (cols as f32 - 1.0)) / cols as f32).floor();
    let tile_h = theme.dp(86.0);
    let rows = vpn.subscriptions.len().div_ceil(cols);
    let content_h = rows as f32 * tile_h + rows.saturating_sub(1) as f32 * sub_gap;

    let today_days = today_epoch_days();
    let need_bar = content_h > body_h + 1.0;
    let scroll_w = if need_bar { (inner_w - theme.dp(8.0)).max(120.0) } else { inner_w };
    let adj_tile_w = if need_bar {
        ((scroll_w - sub_gap * (cols as f32 - 1.0)) / cols as f32).floor()
    } else {
        tile_w
    };

    ui.register_scroll_area(x, body_y, inner_w, body_h, ScrollId::ServersSubscriptions);
    let scroll_y = {
        let sc = ui.scroll_mut(ScrollId::ServersSubscriptions);
        sc.set_bounds(body_h, content_h);
        sc.offset
    };

    dl.with_clip(x, body_y, scroll_w, body_h, |dl| {
        for (idx, sub) in vpn.subscriptions.iter().enumerate() {
            let col = idx % cols;
            let row = idx / cols;
            let tx = x + col as f32 * (adj_tile_w + sub_gap);
            let ty = body_y + row as f32 * (tile_h + sub_gap) - scroll_y;
            if ty + tile_h < body_y - 4.0 || ty > body_y + body_h + 4.0 {
                continue;
            }
            let selected = vpn.node_filter_sub_id.as_deref() == Some(sub.id.as_str());
            draw_subscription_tile(
                dl,
                text,
                ui,
                sub,
                selected,
                today_days,
                tx,
                ty,
                adj_tile_w,
                tile_h,
                theme,
                s,
            );
        }
    });
    if need_bar {
        draw_scrollbar(dl, ui, ScrollId::ServersSubscriptions, x + inner_w - theme.dp(3.0), body_y, body_h, theme);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_subscription_tile(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    sub: &Subscription,
    selected: bool,
    today_days: i64,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    theme: &UiTheme,
    s: f32,
) {
    let alpha = ui.alpha_mul;
    let r = theme.dp(14.0);
    let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);
    let hovered = ui.is_hovered(x, y, w, h, clip);

    let bg = if selected {
        UiColor::rgb_hex_alpha(0x0B1322, 0.44 * alpha)
    } else if hovered {
        UiColor::rgb_hex_alpha(0x0C1320, 0.40 * alpha)
    } else {
        UiColor::rgb_hex_alpha(0x060A13, 0.34 * alpha)
    };
    let border = if selected {
        theme.accent_connected.with_alpha(0.42 * alpha)
    } else if hovered {
        UiColor::WHITE.with_alpha(0.20 * alpha)
    } else {
        UiColor::WHITE.with_alpha(0.13 * alpha)
    };
    dl.push_round_rect(x, y, w, h, r, bg);
    dl.push_stroke_rect(x, y, w, h, r, (0.8 * s).max(0.75), border);

    // Base click toggles subscription filter
    let next_filter = if selected { None } else { Some(sub.id.clone()) };
    ui.push_hit_clipped(x, y, w, h, UiAction::SetNodeFilterSub(next_filter), CursorKind::Pointer, clip, None);

    let pad = theme.dp(12.0);
    let ix = x + pad;
    let iy = y + pad;
    let iw = (w - pad * 2.0).max(80.0);

    // Top-right icon buttons (Refresh + Delete)
    let icon_sz = theme.dp(26.0);
    let icon_gap = theme.dp(5.0);
    let del_x = ix + iw - icon_sz;
    let ref_x = del_x - icon_gap - icon_sz;

    draw_refresh_icon_button(dl, ui, ref_x, iy, icon_sz, sub.is_updating, UiAction::RefreshSubscription(sub.id.clone()), theme, clip);
    draw_trash_icon_button(dl, ui, del_x, iy, icon_sz, UiAction::DeleteSubscription(sub.id.clone()), theme, clip);

    // Name + count tag + optional warning pill
    let title_area_w = (ref_x - ix - theme.dp(8.0)).max(60.0);
    let count_lbl = format!("{} узл.", sub.node_count);
    let tag_px = theme.sp(theme.font_tag_sp);
    let (ctw, _) = text.measure_text(&count_lbl, FontRole::JetBrainsMonoMedium, tag_px, tag_px * 1.2, None);
    let count_tag_w = ctw + theme.dp(12.0);

    let warn_pill = subscription_warning_pill(sub, today_days);
    let warn_w = if let Some((ref wl, _)) = warn_pill {
        let (ww, _) = text.measure_text(wl, FontRole::JetBrainsMonoMedium, tag_px, tag_px * 1.2, None);
        ww + theme.dp(18.0)
    } else {
        0.0
    };
    let max_name_w = (title_area_w - count_tag_w - warn_w - theme.dp(8.0)).max(40.0);
    let name_px = theme.sp(13.0);
    let name_fit = truncate_to_width(text, &sub.name, FontRole::InterSemiBold, name_px, max_name_w);
    let (nw, _) = text.measure_text(&name_fit, FontRole::InterSemiBold, name_px, name_px * 1.2, None);
    text.draw_text(
        dl,
        &name_fit,
        ix,
        iy,
        FontRole::InterSemiBold,
        name_px,
        name_px * 1.2,
        theme.text_primary.mul_alpha(alpha),
        None,
        None,
    );
    let mut tx = ix + nw + theme.dp(6.0);
    tx += draw_mini_tag(dl, text, &count_lbl, tx, iy, theme.text_secondary, 0.08, theme, alpha) + theme.dp(5.0);
    if let Some((wl, wc)) = warn_pill {
        draw_mini_tag(dl, text, &wl, tx, iy, wc, 0.18, theme, alpha);
    }

    // Meta line (error or url_hint + updated_label)
    let (meta_txt, meta_col) = if let Some(ref err) = sub.last_error
        && !err.is_empty()
    {
        (format!("Ошибка: {err} (кэш)"), theme.accent_warn.mul_alpha(alpha))
    } else {
        (format!("{} · {}", sub.url_hint, sub.updated_label), theme.text_muted.mul_alpha(alpha))
    };
    let meta_px = theme.sp(9.5);
    let meta_fit = truncate_to_width(text, &meta_txt, FontRole::JetBrainsMonoMedium, meta_px, title_area_w);
    text.draw_text(dl, &meta_fit, ix, iy + theme.dp(20.0), FontRole::JetBrainsMonoMedium, meta_px, meta_px * 1.2, meta_col, None, None);

    // Quota progress bar
    let bar_y = y + h - pad - theme.dp(21.0);
    let bar_h = theme.dp(3.0).max(2.0);
    let is_unlimited = sub.total_gb <= 0.0;
    dl.push_round_rect(
        ix,
        bar_y,
        iw,
        bar_h,
        bar_h * 0.5,
        UiColor::WHITE.with_alpha((if is_unlimited { 0.16 } else { 0.10 }) * alpha),
    );
    if !is_unlimited {
        let ratio = (sub.used_gb / sub.total_gb).clamp(0.03, 1.0);
        let fill_col = if ratio >= 1.0 {
            theme.accent_danger
        } else if ratio >= 0.85 {
            theme.accent_warn
        } else {
            theme.accent_connected
        };
        dl.push_round_rect(ix, bar_y, iw * ratio, bar_h, bar_h * 0.5, fill_col.with_alpha(0.76 * alpha));
    } else if sub.used_gb > 0.0 {
        dl.push_round_rect(ix, bar_y, iw, bar_h, bar_h * 0.5, theme.accent_connected.with_alpha(0.24 * alpha));
    }

    // Bottom labels: quota + expiry
    let foot_y = y + h - pad - theme.dp(12.0);
    let q_txt = format_quota_label(sub.used_gb, sub.total_gb);
    let q_px = theme.sp(10.0);
    text.draw_text(dl, &q_txt, ix, foot_y, FontRole::JetBrainsMonoMedium, q_px, q_px * 1.2, theme.text_secondary.mul_alpha(alpha), None, None);
    let (ew, _) = text.measure_text(&sub.expire_label, FontRole::InterRegular, q_px, q_px * 1.2, None);
    text.draw_text(dl, &sub.expire_label, ix + iw - ew, foot_y, FontRole::InterRegular, q_px, q_px * 1.2, theme.text_muted.mul_alpha(alpha), None, None);
}

#[allow(clippy::too_many_arguments)]
fn draw_refresh_icon_button(
    dl: &mut DrawList,
    ui: &mut UiWidgetState,
    x: f32,
    y: f32,
    sz: f32,
    is_updating: bool,
    action: UiAction,
    theme: &UiTheme,
    clip: Option<[f32; 4]>,
) {
    let s = theme.scale;
    let alpha = ui.alpha_mul;
    let hovered = ui.is_hovered(x, y, sz, sz, clip);
    if is_updating {
        ui.any_animating = true;
    }
    let bg = if hovered || is_updating {
        UiColor::rgb_hex_alpha(0x0E1420, 0.56 * alpha)
    } else {
        UiColor::rgb_hex_alpha(0x05080F, 0.36 * alpha)
    };
    let border = if is_updating {
        theme.accent_connecting.with_alpha(0.45 * alpha)
    } else {
        UiColor::WHITE.with_alpha((if hovered { 0.25 } else { 0.14 }) * alpha)
    };
    let tint = if is_updating {
        theme.accent_connecting.mul_alpha(alpha)
    } else if hovered {
        theme.text_primary.mul_alpha(alpha)
    } else {
        theme.text_secondary.mul_alpha(alpha)
    };
    let r = theme.dp(8.0);
    dl.push_round_rect(x, y, sz, sz, r, bg);
    dl.push_stroke_rect(x, y, sz, sz, r, (0.75 * s).max(0.75), border);

    let cx = x + sz * 0.5;
    let cy = y + sz * 0.5;
    let arc_r = sz * 0.24;
    let rot = if is_updating { (ui.time_sec * 5.0) % (PI * 2.0) } else { 0.0 };
    dl.push_arc(cx, cy, arc_r, (1.5 * s).max(1.2), -0.6 + rot, 4.9, true, tint);
    let ang = -0.6 + rot + 4.9;
    let ax = cx + ang.cos() * arc_r;
    let ay = cy + ang.sin() * arc_r;
    let tip = sz * 0.14;
    dl.push_line(ax, ay, ax - tip * 0.8, ay - tip * 0.2, (1.4 * s).max(1.1), tint);
    dl.push_line(ax, ay, ax - tip * 0.15, ay + tip * 0.85, (1.4 * s).max(1.1), tint);

    ui.push_hit_clipped(x, y, sz, sz, action, CursorKind::Pointer, clip, None);
}

#[allow(clippy::too_many_arguments)]
fn draw_trash_icon_button(
    dl: &mut DrawList,
    ui: &mut UiWidgetState,
    x: f32,
    y: f32,
    sz: f32,
    action: UiAction,
    theme: &UiTheme,
    clip: Option<[f32; 4]>,
) {
    let s = theme.scale;
    let alpha = ui.alpha_mul;
    let hovered = ui.is_hovered(x, y, sz, sz, clip);
    let bg = if hovered {
        theme.accent_danger.with_alpha(0.20 * alpha)
    } else {
        UiColor::rgb_hex_alpha(0x05080F, 0.36 * alpha)
    };
    let border = if hovered {
        theme.accent_danger.with_alpha(0.48 * alpha)
    } else {
        UiColor::WHITE.with_alpha(0.14 * alpha)
    };
    let tint = if hovered {
        theme.accent_danger.mul_alpha(alpha)
    } else {
        theme.text_muted.mul_alpha(alpha)
    };
    let r = theme.dp(8.0);
    dl.push_round_rect(x, y, sz, sz, r, bg);
    dl.push_stroke_rect(x, y, sz, sz, r, (0.75 * s).max(0.75), border);

    let cx = x + sz * 0.5;
    let cy = y + sz * 0.5;
    let sw = (1.3 * s).max(1.1);
    let hw = sz * 0.19;
    let hh = sz * 0.22;
    dl.push_line(cx - hw - s, cy - hh * 0.65, cx + hw + s, cy - hh * 0.65, sw, tint);
    dl.push_line(cx - hw * 0.45, cy - hh, cx + hw * 0.45, cy - hh, sw, tint);
    dl.push_line(cx - hw * 0.85, cy - hh * 0.6, cx - hw * 0.65, cy + hh * 0.95, sw, tint);
    dl.push_line(cx + hw * 0.85, cy - hh * 0.6, cx + hw * 0.65, cy + hh * 0.95, sw, tint);
    dl.push_line(cx - hw * 0.65, cy + hh * 0.95, cx + hw * 0.65, cy + hh * 0.95, sw, tint);

    ui.push_hit_clipped(x, y, sz, sz, action, CursorKind::Pointer, clip, None);
}

fn render_node_list_card(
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
    let pad = theme.dp(18.0);
    let x = c1.left() + pad;
    let y = c1.top() + pad;
    let inner_w = (c1.width() - pad * 2.0).max(120.0);
    let inner_h = (c1.height() - pad * 2.0).max(120.0);
    let alpha = ui.alpha_mul;

    let (alive, dead, testing) = compute_health_counts(vpn);
    let total_nodes = vpn.nodes.len().max(1);
    let visible = filter_and_sort_nodes(vpn);

    // Health stats summary + live ping notice
    let summary = if vpn.pinging_all && vpn.ping_total_count > 0 {
        format!(
            "{alive} / {} живых · {dead} не отвечают · {testing} тест… ({}/{})",
            vpn.nodes.len(),
            vpn.ping_tested_count,
            vpn.ping_total_count
        )
    } else {
        format!("{alive} / {} живых · {dead} не отвечают · {testing} тест…", vpn.nodes.len())
    };
    let sum_px = theme.sp(10.0);
    text.draw_text(
        dl,
        &summary,
        x,
        y,
        FontRole::JetBrainsMonoMedium,
        sum_px,
        sum_px * 1.25,
        theme.text_secondary.mul_alpha(alpha),
        Some(inner_w * 0.68),
        None,
    );
    if let Some(ref notice) = vpn.ping_notice {
        let n_px = theme.sp(9.6);
        let n_fit = truncate_to_width(text, notice, FontRole::InterMedium, n_px, inner_w * 0.34);
        let (nw, _) = text.measure_text(&n_fit, FontRole::InterMedium, n_px, n_px * 1.2, None);
        text.draw_text(
            dl,
            &n_fit,
            x + inner_w - nw,
            y,
            FontRole::InterMedium,
            n_px,
            n_px * 1.2,
            theme.accent_warn.mul_alpha(alpha),
            None,
            None,
        );
    }

    // Stacked health progress bar
    let bar_y = y + theme.dp(17.0);
    let bar_h = theme.dp(3.0).max(2.5);
    dl.push_round_rect(x, bar_y, inner_w, bar_h, bar_h * 0.5, UiColor::WHITE.with_alpha(0.08 * alpha));
    let mut bx = x;
    if alive > 0 {
        let aw = inner_w * (alive as f32 / total_nodes as f32);
        dl.push_round_rect(bx, bar_y, aw, bar_h, bar_h * 0.5, theme.accent_connected.with_alpha(0.85 * alpha));
        bx += aw;
    }
    if testing > 0 {
        let tw = inner_w * (testing as f32 / total_nodes as f32);
        dl.push_round_rect(bx, bar_y, tw, bar_h, bar_h * 0.5, theme.accent_connecting.with_alpha(0.85 * alpha));
        bx += tw;
    }
    if dead > 0 {
        let dw = inner_w * (dead as f32 / total_nodes as f32);
        dl.push_round_rect(bx, bar_y, dw, bar_h, bar_h * 0.5, theme.accent_danger.with_alpha(0.75 * alpha));
    }

    // Filter row: Search + Health filter switch + Favorites button
    let frow_y = bar_y + theme.dp(11.0);
    let frow_h = theme.dp(30.0);
    let gap = theme.dp(8.0);
    let fav_lbl = format!("Избр. {}", vpn.favorite_ids.len());
    let fav_px = theme.sp(11.2);
    let (fav_tw, _) = text.measure_text(&fav_lbl, FontRole::InterMedium, fav_px, fav_px * 1.2, None);
    let fav_w = (fav_tw + theme.dp(24.0)).round();
    // Sized from the measured labels so "Без мёртвых" never truncates; falls back to a
    // compact label only if the card is too narrow.
    let health_px = theme.sp(9.8);
    let (hd_full_w, _) = text.measure_text("Без мёртвых", FontRole::InterSemiBold, health_px, health_px * 1.2, None);
    let health_need_w = ((hd_full_w + theme.dp(14.0)) * 3.0 + theme.dp(6.0)).ceil();
    let health_sw_w = health_need_w.max(theme.dp(212.0)).min((inner_w * 0.42).max(168.0));
    let health_seg_w = (health_sw_w - theme.dp(6.0)) / 3.0 - theme.dp(8.0);
    let hide_dead_lbl = if hd_full_w <= health_seg_w { "Без мёртвых" } else { "Скр. мёртв." };
    let search_w = (inner_w - fav_w - health_sw_w - gap * 2.0).max(100.0);

    draw_input_field(
        dl,
        text,
        ui,
        InputId::ServerSearch,
        x,
        frow_y,
        search_w,
        frow_h,
        &vpn.node_search,
        "Поиск города, протокола, хоста…",
        theme,
    );

    let health_opts = [
        (NodeHealthFilter::All, "Все", UiAction::SetNodeHealthFilter(NodeHealthFilter::All)),
        (NodeHealthFilter::Alive, "Живые", UiAction::SetNodeHealthFilter(NodeHealthFilter::Alive)),
        (NodeHealthFilter::HideDead, hide_dead_lbl, UiAction::SetNodeHealthFilter(NodeHealthFilter::HideDead)),
    ];
    draw_slim_switch(
        dl,
        text,
        ui,
        "srv_health_filter",
        x + search_w + gap,
        frow_y,
        health_sw_w,
        frow_h,
        &health_opts,
        vpn.node_health_filter,
        9.8,
        false,
        theme,
    );

    draw_action_button(
        dl,
        text,
        ui,
        &fav_lbl,
        x + search_w + gap + health_sw_w + gap,
        frow_y,
        Some(frow_h),
        theme.accent_connected,
        vpn.only_favorites,
        UiAction::ToggleOnlyFavorites,
        theme,
    );

    // Sort row: caption + sort crystal switch
    let srow_y = frow_y + frow_h + theme.dp(9.0);
    let cap = if vpn.pinging_all {
        format!("УЗЛЫ ({}) · ЗАКРЕПЛЕНЫ", visible.len())
    } else {
        format!("УЗЛЫ ({})", visible.len())
    };
    draw_section_cap(dl, text, &cap, x, srow_y + theme.dp(7.0), theme, alpha);

    let sort_w = theme.dp(278.0).min(inner_w * 0.56);
    let sort_opts = [
        (NodeSort::Default, "Обычный", UiAction::SetNodeSort(NodeSort::Default)),
        (NodeSort::Ping, "Пинг", UiAction::SetNodeSort(NodeSort::Ping)),
        (NodeSort::Name, "Имя", UiAction::SetNodeSort(NodeSort::Name)),
        (NodeSort::Protocol, "Протокол", UiAction::SetNodeSort(NodeSort::Protocol)),
    ];
    draw_slim_switch(
        dl,
        text,
        ui,
        "srv_node_sort",
        x + inner_w - sort_w,
        srow_y,
        sort_w,
        theme.dp(28.0),
        &sort_opts,
        vpn.node_sort,
        10.2,
        false,
        theme,
    );

    // Scrollable virtualized node list
    let list_y = srow_y + theme.dp(37.0);
    let list_h = (y + inner_h - list_y).max(40.0);
    let row_h = theme.dp(48.0);
    let row_gap = theme.dp(7.0);
    let stride = row_h + row_gap;
    let content_h = if visible.is_empty() {
        list_h
    } else {
        visible.len() as f32 * row_h + visible.len().saturating_sub(1) as f32 * row_gap
    };
    let need_bar = content_h > list_h + 1.0;
    let list_w = if need_bar { (inner_w - theme.dp(8.0)).max(100.0) } else { inner_w };

    ui.register_scroll_area(x, list_y, inner_w, list_h, ScrollId::ServersNodeList);
    let scroll_y = {
        let sc = ui.scroll_mut(ScrollId::ServersNodeList);
        sc.set_bounds(list_h, content_h);
        sc.offset
    };

    dl.with_clip(x, list_y, list_w, list_h, |dl| {
        if visible.is_empty() {
            let empty_msg = if vpn.nodes.is_empty() {
                "Узлов пока нет — добавьте подписку или URI."
            } else {
                "По текущим фильтрам узлы не найдены."
            };
            let px = theme.sp(11.8);
            text.draw_text(
                dl,
                empty_msg,
                x + theme.dp(4.0),
                list_y + theme.dp(12.0),
                FontRole::InterRegular,
                px,
                px * 1.3,
                theme.text_secondary.mul_alpha(alpha),
                Some(list_w - theme.dp(8.0)),
                None,
            );
            return;
        }

        let first_idx = ((scroll_y - row_h).max(0.0) / stride).floor() as usize;
        let last_idx = (((scroll_y + list_h + row_h) / stride).ceil() as usize).min(visible.len());
        for (idx, node) in visible.iter().enumerate().take(last_idx).skip(first_idx) {
            let ry = list_y + idx as f32 * stride - scroll_y;
            let health = vpn.health_of(node);
            let selected = node.id == vpn.inspected_node_id || (vpn.inspected_node_id.is_empty() && node.id == vpn.selected_node_id);
            let active = node.id == vpn.selected_node_id;
            let live = active && vpn.status == VpnStatus::Connected;
            let in_use = vpn.in_use_node_ids.contains(&node.id);
            let favorite = vpn.favorite_ids.contains(&node.id);
            draw_server_node_row(
                dl,
                text,
                ui,
                node,
                &health,
                selected,
                active,
                live,
                in_use,
                favorite,
                x,
                ry,
                list_w,
                row_h,
                theme,
                s,
            );
        }
    });
    if need_bar {
        draw_scrollbar(dl, ui, ScrollId::ServersNodeList, x + inner_w - theme.dp(3.0), list_y, list_h, theme);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_server_node_row(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    node: &ServerNode,
    health: &NodeHealth,
    selected: bool,
    active: bool,
    live: bool,
    in_use: bool,
    favorite: bool,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    theme: &UiTheme,
    s: f32,
) {
    let alpha = ui.alpha_mul;
    let r = theme.dp(12.0);
    let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);
    let hovered = ui.is_hovered(x, y, w, h, clip);

    let bg = if selected {
        UiColor::rgb_hex_alpha(0x101B2D, 0.42 * alpha)
    } else if hovered {
        UiColor::rgb_hex_alpha(0x0E1522, 0.36 * alpha)
    } else {
        UiColor::rgb_hex_alpha(0x060A13, 0.28 * alpha)
    };
    let border = if in_use || live {
        theme.accent_connected.with_alpha(0.46 * alpha)
    } else if active {
        UiColor::WHITE.with_alpha(0.24 * alpha)
    } else if selected {
        UiColor::WHITE.with_alpha(0.18 * alpha)
    } else {
        UiColor::WHITE.with_alpha(0.08 * alpha)
    };
    dl.push_round_rect(x, y, w, h, r, bg);
    dl.push_stroke_rect(x, y, w, h, r, (0.75 * s).max(0.75), border);

    // Single-click selects node immediately (and inspects it in card2)
    ui.push_hit_clipped(
        x,
        y,
        w,
        h,
        UiAction::SelectNode {
            node_id: node.id.clone(),
            auto_connect: false,
        },
        CursorKind::Pointer,
        clip,
        None,
    );

    let pad_x = theme.dp(12.0);
    let flag_w = theme.dp(24.0);
    let flag_h = theme.dp(16.0);
    draw_flag_badge(dl, text, &node.country_code, x + pad_x, y + (h - flag_h) * 0.5, flag_w, flag_h, s);

    // Right side: favorite star + ping/jitter + live dot
    let fav_sz = theme.dp(24.0);
    let fav_x = x + w - pad_x - fav_sz;
    let fav_y = y + (h - fav_sz) * 0.5;
    let fav_col = if favorite {
        theme.accent_warn.mul_alpha(alpha)
    } else {
        theme.text_muted.mul_alpha(0.75 * alpha)
    };
    let star_px = theme.sp(13.5);
    let star_glyph = if favorite { "★" } else { "☆" };
    let (stw, sth) = text.measure_text(star_glyph, FontRole::InterRegular, star_px, star_px * 1.1, None);
    text.draw_text(
        dl,
        star_glyph,
        fav_x + (fav_sz - stw) * 0.5,
        fav_y + (fav_sz - sth) * 0.5,
        FontRole::InterRegular,
        star_px,
        star_px * 1.1,
        fav_col,
        None,
        None,
    );
    ui.push_hit_clipped(
        fav_x,
        fav_y,
        fav_sz,
        fav_sz,
        UiAction::ToggleFavorite(node.id.clone()),
        CursorKind::Pointer,
        clip,
        None,
    );

    let (p_text, p_col) = match health {
        NodeHealth::Cached { ms, jitter_ms } => {
            let txt = if *jitter_ms > 0 {
                format!("~{ms}±{jitter_ms} мс")
            } else {
                format!("Cached {ms} мс")
            };
            (txt, theme.accent_connecting)
        }
        NodeHealth::Testing => ("Testing…".into(), theme.accent_connecting),
        _ => ping_display_and_color(health),
    };
    let p_px = theme.sp(10.5);
    let (pw, _) = text.measure_text(&p_text, FontRole::JetBrainsMonoMedium, p_px, p_px * 1.2, None);
    let ping_right = fav_x - theme.dp(8.0);
    let ping_x = ping_right - pw;
    let ping_ms = health.ping_ms_or_null().unwrap_or(0);
    let ping_y = if ping_ms > 0 { y + theme.dp(10.0) } else { y + (h - p_px * 1.2) * 0.5 };
    text.draw_text(dl, &p_text, ping_x, ping_y, FontRole::JetBrainsMonoMedium, p_px, p_px * 1.2, p_col.mul_alpha(alpha), None, None);

    if ping_ms > 0 {
        let bar_w = theme.dp(36.0);
        let bar_h = theme.dp(2.5).max(2.0);
        let bar_x = ping_right - bar_w;
        let bar_y = y + theme.dp(29.0);
        let frac = (1.0 - ping_ms as f32 / 350.0).clamp(0.14, 1.0);
        dl.push_round_rect(bar_x, bar_y, bar_w, bar_h, bar_h * 0.5, UiColor::WHITE.with_alpha(0.09 * alpha));
        dl.push_round_rect(bar_x, bar_y, bar_w * frac, bar_h, bar_h * 0.5, p_col.with_alpha(0.85 * alpha));
    }

    if in_use || live {
        let dot_x = ping_x.min(ping_right - theme.dp(44.0)) - theme.dp(10.0);
        dl.push_circle(dot_x, y + h * 0.5, theme.dp(3.5), theme.accent_connected.mul_alpha(alpha));
    }

    // Left text block: City + protocol tag + TLS! badge; endpoint below
    let text_x = x + pad_x + flag_w + theme.dp(10.0);
    let right_limit = ping_x.min(ping_right - theme.dp(44.0)) - theme.dp(22.0);
    let avail_w = (right_limit - text_x).max(60.0);

    let accent_proto = node_is_accent_proto(node);
    let proto_col = if accent_proto { theme.accent_webrtc } else { theme.text_secondary };
    let tag_px = theme.sp(theme.font_tag_sp);
    let (prw, _) = text.measure_text(&node.protocol_label, FontRole::JetBrainsMonoMedium, tag_px, tag_px * 1.2, None);
    let tls_warn = node.skip_cert_verify || node.insecure;
    let tls_w = if tls_warn { theme.dp(42.0) } else { 0.0 };
    let city_max_w = (avail_w - prw - theme.dp(18.0) - tls_w).max(40.0);

    let city_role = if selected || active { FontRole::InterSemiBold } else { FontRole::InterMedium };
    let city_px = theme.sp(12.6);
    let city_fit = truncate_to_width(text, &node.city, city_role, city_px, city_max_w);
    let (cw, _) = text.measure_text(&city_fit, city_role, city_px, city_px * 1.2, None);
    text.draw_text(dl, &city_fit, text_x, y + theme.dp(8.0), city_role, city_px, city_px * 1.2, theme.text_primary.mul_alpha(alpha), None, None);

    let mut tag_x = text_x + cw + theme.dp(6.0);
    tag_x += draw_mini_tag(
        dl,
        text,
        &node.protocol_label,
        tag_x,
        y + theme.dp(7.5),
        proto_col,
        if accent_proto { 0.16 } else { 0.08 },
        theme,
        alpha,
    ) + theme.dp(5.0);
    if tls_warn {
        draw_mini_tag(dl, text, "TLS !", tag_x, y + theme.dp(7.5), theme.accent_warn, 0.18, theme, alpha);
    }

    let sub_txt = if node.country.is_empty() || node.country == "—" {
        node.endpoint.clone()
    } else {
        format!("{} · {}", node.country, node.endpoint)
    };
    let ep_px = theme.sp(9.5);
    let ep_fit = truncate_to_width(text, &sub_txt, FontRole::JetBrainsMonoMedium, ep_px, avail_w);
    text.draw_text(dl, &ep_fit, text_x, y + theme.dp(27.0), FontRole::JetBrainsMonoMedium, ep_px, ep_px * 1.2, theme.text_muted.mul_alpha(alpha), None, None);
}

fn render_node_detail_card(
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
    let inner_w = (c2.width() - pad * 2.0).max(120.0);
    let inner_h = (c2.height() - pad * 2.0).max(140.0);
    let alpha = ui.alpha_mul;

    let Some(node) = vpn.inspected_node().or_else(|| vpn.selected_node()) else {
        draw_section_cap(dl, text, "ИНСПЕКТОР УЗЛА", x, y, theme, alpha);
        let msg_px = theme.sp(12.2);
        text.draw_text(
            dl,
            "Нет выбранного узла.\nИмпортируйте подписку или URI выше.",
            x,
            y + theme.dp(34.0),
            FontRole::InterRegular,
            msg_px,
            msg_px * 1.38,
            theme.text_secondary.mul_alpha(alpha),
            Some(inner_w),
            None,
        );
        return;
    };

    // Reserve fixed footer for action buttons
    let btn_h = theme.dp(29.0);
    let btn_gap = theme.dp(7.0);
    let footer_h = btn_h * 3.0 + btn_gap * 2.0 + theme.dp(10.0);
    let body_h = (inner_h - footer_h).max(80.0);

    let is_selected = node.id == vpn.selected_node_id;
    let is_live = is_selected && vpn.status == VpnStatus::Connected;
    let is_fav = vpn.favorite_ids.contains(&node.id);
    let health = vpn.health_of(node);

    // Measure scrollable detail height
    let mut kv_rows: Vec<(&str, String, UiColor)> = vec![
        ("Адрес", node.endpoint.clone(), theme.text_primary),
        ("Транспорт", node.transport.clone(), theme.text_primary),
        ("Защита", node.security.clone(), theme.text_primary),
    ];
    if let Some(ref cc) = node.congestion_controller
        && !cc.is_empty()
    {
        kv_rows.push(("Контроль", cc.clone(), theme.text_primary));
    }
    if let Some(ref bp) = node.backup_ports
        && !bp.is_empty()
    {
        kv_rows.push(("Backup-порты", bp.clone(), theme.text_primary));
    }
    kv_rows.push(("SNI", node.sni.clone(), theme.text_primary));
    let (ping_txt, ping_col) = ping_display_and_color(&health);
    kv_rows.push(("Пинг", ping_txt, ping_col));
    if let NodeHealth::Alive { jitter_ms, .. } | NodeHealth::Cached { jitter_ms, .. } = &health
        && *jitter_ms > 0
    {
        kv_rows.push(("Джиттер", format!("{jitter_ms} мс"), theme.text_secondary));
    }
    let state_txt = if is_live {
        "Подключён"
    } else if vpn.in_use_node_ids.contains(&node.id) {
        "В работе"
    } else if is_selected {
        "Выбран"
    } else {
        "Ожидание"
    };
    kv_rows.push(("Статус", state_txt.into(), if is_live { theme.accent_connected } else { theme.text_secondary }));

    let row_step = theme.dp(24.0);
    let content_h = theme.dp(116.0) + kv_rows.len() as f32 * row_step;
    let need_bar = content_h > body_h + 1.0;
    let bw = if need_bar { (inner_w - theme.dp(8.0)).max(100.0) } else { inner_w };

    ui.register_scroll_area(x, y, inner_w, body_h, ScrollId::ServersDetail);
    let scroll_y = {
        let sc = ui.scroll_mut(ScrollId::ServersDetail);
        sc.set_bounds(body_h, content_h);
        sc.offset
    };

    dl.with_clip(x, y, bw, body_h, |dl| {
        let mut cy = y - scroll_y;

        draw_section_cap(dl, text, "ИНСПЕКТОР УЗЛА", x, cy, theme, alpha);
        let code_px = theme.sp(theme.font_tag_sp);
        let (ctw, _) = text.measure_text(&node.country_code, FontRole::JetBrainsMonoMedium, code_px, code_px * 1.2, None);
        let code_tag_w = ctw + theme.dp(12.0);
        draw_mini_tag(dl, text, &node.country_code, x + bw - code_tag_w, cy - theme.dp(2.0), theme.text_primary, 0.08, theme, alpha);
        draw_flag_badge(dl, text, &node.country_code, x + bw - code_tag_w - theme.dp(28.0), cy - theme.dp(1.5), theme.dp(22.0), theme.dp(15.0), s);
        cy += theme.dp(24.0);

        let city_px = theme.sp(20.0);
        let city_fit = truncate_to_width(text, &node.city, FontRole::UnboundedSemiBold, city_px, bw);
        draw_text_shadowed(dl, text, &city_fit, x, cy, FontRole::UnboundedSemiBold, city_px, city_px * 1.2, theme.text_primary.mul_alpha(alpha), None, theme);
        cy += theme.dp(28.0);

        let country_px = theme.sp(12.0);
        text.draw_text(dl, &node.country, x, cy, FontRole::InterRegular, country_px, country_px * 1.25, theme.text_secondary.mul_alpha(alpha), Some(bw), None);
        cy += theme.dp(22.0);

        let accent_proto = node_is_accent_proto(node);
        let mut tx = x;
        tx += draw_mini_tag(
            dl,
            text,
            &node.protocol_label,
            tx,
            cy,
            if accent_proto { theme.accent_webrtc } else { theme.text_secondary },
            if accent_proto { 0.16 } else { 0.12 },
            theme,
            alpha,
        ) + theme.dp(6.0);
        tx += draw_mini_tag(dl, text, &node.transport, tx, cy, theme.text_secondary, 0.08, theme, alpha) + theme.dp(6.0);
        if node.skip_cert_verify || node.insecure {
            draw_mini_tag(dl, text, "TLS !", tx, cy, theme.accent_warn, 0.18, theme, alpha);
        }
        cy += theme.dp(28.0);

        dl.push_round_rect(x, cy, bw, (1.0 * s).max(1.0), 0.5, UiColor::WHITE.with_alpha(0.08 * alpha));
        cy += theme.dp(12.0);

        let lbl_px = theme.sp(11.0);
        let val_px = theme.sp(10.8);
        for (k, v, vc) in &kv_rows {
            draw_text_shadowed(dl, text, k, x, cy, FontRole::InterRegular, lbl_px, lbl_px * 1.25, theme.text_muted.mul_alpha(alpha), None, theme);
            let (kw, _) = text.measure_text(k, FontRole::InterRegular, lbl_px, lbl_px * 1.25, None);
            let max_vw = (bw - kw - theme.dp(12.0)).max(60.0);
            let vf = truncate_to_width(text, v, FontRole::JetBrainsMonoMedium, val_px, max_vw);
            let (vw, _) = text.measure_text(&vf, FontRole::JetBrainsMonoMedium, val_px, val_px * 1.25, None);
            draw_text_shadowed(dl, text, &vf, x + bw - vw, cy, FontRole::JetBrainsMonoMedium, val_px, val_px * 1.25, vc.mul_alpha(alpha), None, theme);
            cy += row_step;
        }
    });
    if need_bar {
        draw_scrollbar(dl, ui, ScrollId::ServersDetail, x + inner_w - theme.dp(3.0), y, body_h, theme);
    }

    // Bottom pinned action stack
    let fy = y + inner_h - (btn_h * 3.0 + btn_gap * 2.0);

    // Full-width Connect / Disconnect button
    let (primary_lbl, primary_col, primary_action) = if is_live {
        ("Отключить", theme.accent_danger, UiAction::Disconnect)
    } else {
        (
            "Подключить",
            theme.accent_connected,
            UiAction::SelectNode {
                node_id: node.id.clone(),
                auto_connect: true,
            },
        )
    };
    draw_full_width_button(dl, text, ui, primary_lbl, x, fy, inner_w, btn_h, primary_col, true, primary_action, theme);

    // Row 2: Пинг | Избранное
    let r2y = fy + btn_h + btn_gap;
    let half_w = ((inner_w - btn_gap) * 0.5).floor();
    draw_full_width_button(
        dl,
        text,
        ui,
        if vpn.pinging_all { "Замер…" } else { "Пинг" },
        x,
        r2y,
        half_w,
        btn_h,
        theme.accent_connecting,
        vpn.pinging_all,
        UiAction::PingAllNodes,
        theme,
    );
    draw_full_width_button(
        dl,
        text,
        ui,
        if is_fav { "В избранном" } else { "Избранное" },
        x + half_w + btn_gap,
        r2y,
        inner_w - half_w - btn_gap,
        btn_h,
        theme.accent_warn,
        is_fav,
        UiAction::ToggleFavorite(node.id.clone()),
        theme,
    );

    // Row 3: Копировать URI | QR-код | Удалить
    let r3y = r2y + btn_h + btn_gap;
    let copy_lbl = if vpn.uri_copied_id.as_deref() == Some(node.id.as_str()) {
        "Скопировано"
    } else {
        "Копировать URI"
    };
    let qr_w = theme.dp(66.0);
    let del_w = theme.dp(72.0);
    let copy_w = (inner_w - qr_w - del_w - btn_gap * 2.0).max(80.0);
    draw_full_width_button(
        dl,
        text,
        ui,
        copy_lbl,
        x,
        r3y,
        copy_w,
        btn_h,
        theme.accent_connected,
        vpn.uri_copied_id.as_deref() == Some(node.id.as_str()),
        UiAction::CopyNodeUri(node.id.clone()),
        theme,
    );
    draw_full_width_button(
        dl,
        text,
        ui,
        "QR-код",
        x + copy_w + btn_gap,
        r3y,
        qr_w,
        btn_h,
        theme.text_primary,
        false,
        UiAction::ShowNodeQr(node.id.clone()),
        theme,
    );
    draw_full_width_button(
        dl,
        text,
        ui,
        "Удалить",
        x + copy_w + qr_w + btn_gap * 2.0,
        r3y,
        del_w,
        btn_h,
        theme.accent_danger,
        false,
        UiAction::DeleteNode(node.id.clone()),
        theme,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_full_width_button(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    label: &str,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    accent: UiColor,
    active: bool,
    action: UiAction,
    theme: &UiTheme,
) {
    let s = theme.scale;
    let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);
    let hovered = ui.is_hovered(x, y, w, h, clip);
    let alpha = ui.alpha_mul;

    let bg = if active {
        UiColor::rgb_hex_alpha(0x05080F, 0.44 * alpha)
    } else if hovered {
        UiColor::rgb_hex_alpha(0x0E1420, 0.50 * alpha)
    } else {
        UiColor::rgb_hex_alpha(0x05080F, 0.34 * alpha)
    };
    let border = if active {
        accent.with_alpha(0.42 * alpha)
    } else if hovered {
        UiColor::WHITE.with_alpha(0.28 * alpha)
    } else {
        UiColor::WHITE.with_alpha(0.18 * alpha)
    };
    let r = h * 0.5;
    dl.push_round_rect(x, y, w, h, r, bg);
    dl.push_stroke_rect(x, y, w, h, r, (0.8 * s).max(0.8), border);

    let font_px = theme.sp(11.0);
    let fit = truncate_to_width(text, label, FontRole::InterMedium, font_px, (w - theme.dp(12.0)).max(20.0));
    let (tw, th) = text.measure_text(&fit, FontRole::InterMedium, font_px, font_px * 1.2, None);
    let text_col = if active {
        accent.mul_alpha(alpha)
    } else {
        theme.text_primary.mul_alpha((if hovered { 1.0 } else { 0.92 }) * alpha)
    };
    text.draw_text(dl, &fit, x + (w - tw) * 0.5, y + (h - th) * 0.5, FontRole::InterMedium, font_px, font_px * 1.2, text_col, None, None);

    ui.push_hit_clipped(x, y, w, h, action, CursorKind::Pointer, clip, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_node(id: &str, city: &str, proto: &str, ping: i32, sub_id: &str) -> ServerNode {
        ServerNode {
            id: id.into(),
            city: city.into(),
            protocol_label: proto.into(),
            endpoint: format!("{id}.example.com:443"),
            base_ping_ms: ping,
            subscription_id: sub_id.into(),
            ..Default::default()
        }
    }

    #[test]
    fn sort_and_filter_pin_order_and_ping_dead_last() {
        let mut vpn = VpnUiState::default();
        vpn.nodes = vec![
            mk_node("a", "Berlin", "VLESS", 120, "s1"),
            mk_node("b", "Amsterdam", "Hy2", 0, "s1"),
            mk_node("c", "Zurich", "Trojan", 35, "s2"),
            mk_node("d", "Warsaw", "VLESS", -1, "s2"),
        ];

        // Ping sort puts dead/untested strictly last.
        vpn.node_sort = NodeSort::Ping;
        let ids: Vec<&str> = filter_and_sort_nodes(&vpn).iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["c", "a", "b", "d"]);

        // Pinned order overrides sort while pinging_all streams results.
        vpn.pinging_all = true;
        vpn.pinned_node_order = vec!["d".into(), "b".into(), "a".into(), "c".into()];
        let pinned: Vec<&str> = filter_and_sort_nodes(&vpn).iter().map(|n| n.id.as_str()).collect();
        assert_eq!(pinned, vec!["d", "b", "a", "c"]);

        // Subscription & HideDead filters combine cleanly.
        vpn.pinging_all = false;
        vpn.node_filter_sub_id = Some("s2".into());
        vpn.node_health_filter = NodeHealthFilter::HideDead;
        let filtered: Vec<&str> = filter_and_sort_nodes(&vpn).iter().map(|n| n.id.as_str()).collect();
        assert_eq!(filtered, vec!["c"]);
    }

    #[test]
    fn ping_sort_puts_dead_health_after_live_even_with_stale_base_ping() {
        let mut vpn = VpnUiState::default();
        vpn.nodes = vec![
            mk_node("stale", "Amsterdam", "VLESS", 20, "s1"),
            mk_node("live", "Zurich", "VLESS", 0, "s1"),
            mk_node("untested", "Berlin", "VLESS", 0, "s1"),
        ];
        vpn.node_health_map.insert("stale".into(), NodeHealth::Dead { reason: "тайм-аут".into() });
        vpn.node_health_map.insert("live".into(), NodeHealth::Alive { ms: 300, jitter_ms: 0 });
        vpn.node_sort = NodeSort::Ping;
        let ids: Vec<&str> = filter_and_sort_nodes(&vpn).iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["live", "untested", "stale"]);
    }

    #[test]
    fn subscription_warning_detects_quota_and_expiry() {
        let mut sub = Subscription {
            used_gb: 90.0,
            total_gb: 100.0,
            expire_label: "до 31.12.2030".into(),
            ..Default::default()
        };
        let today = days_from_civil(2027, 1, 1);
        assert_eq!(subscription_warning_pill(&sub, today).unwrap().0, "90%");
        sub.used_gb = 105.0;
        assert_eq!(subscription_warning_pill(&sub, today).unwrap().0, "исчерпан");
        sub.used_gb = 10.0;
        sub.expire_label = "до 05.01.2027".into();
        assert_eq!(subscription_warning_pill(&sub, today).unwrap().0, "ост. 4д");
        sub.expire_label = "до 31.12.2026".into();
        assert_eq!(subscription_warning_pill(&sub, today).unwrap().0, "истекла");
    }
}
