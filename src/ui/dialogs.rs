//! Obsidian glass modal overlays: QR code, Logs, Pulse diagnostics, Backup passphrase, File path prompt.

use std::path::PathBuf;

use qrcode::{Color as QrColor, EcLevel, QrCode};

use crate::model::{LogFilter, LogLevel, PulseStage, VpnUiState};
use crate::pulse;
use crate::security::{BackupCrypto, redact_sensitive};
use crate::text::{FontRole, TextEngine};
use crate::ui::theme::UiTheme;
use crate::ui::widgets::{
    draw_action_button, draw_close_glyph, draw_mini_tag, draw_scrollbar, draw_section_cap,
    draw_slim_switch, truncate_to_width,
};
use crate::ui::{
    ActiveModal, CursorKind, FileDialogPurpose, InputId, ScrollId, UiAction, UiWidgetState,
    draw_input_field,
};
use crate::ui_quads::{DrawList, UiColor};

/// Validates backup modal inputs before dispatching encrypted export/import.
pub fn validate_backup_inputs(exporting: bool, path: &str, passphrase: &str) -> Result<(), &'static str> {
    if path.trim().is_empty() {
        return Err("Укажите путь к файлу резервной копии");
    }
    let len = passphrase.chars().count();
    if len == 0 {
        return Err("Введите пароль резервной копии");
    }
    if exporting && len < BackupCrypto::MIN_PASSPHRASE_LENGTH {
        return Err("Пароль должен быть не короче 10 символов");
    }
    Ok(())
}

/// Renders the active modal overlay (if any) on top of all tabs with a dark obsidian scrim.
pub fn render(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    width_px: f32,
    height_px: f32,
) {
    let modal = ui.modal.clone();
    if matches!(modal, ActiveModal::None) {
        return;
    }

    let prev_z = ui.z_base;
    let prev_capture = ui.capture_switches;
    ui.z_base = 100;
    ui.capture_switches = false;

    // Full-screen obsidian scrim (click outside closes modal)
    dl.push_round_rect(0.0, 0.0, width_px, height_px, 0.0, UiColor::rgb_hex_alpha(0x020408, 0.72));
    ui.push_hit(0.0, 0.0, width_px, height_px, UiAction::CloseAllModals, CursorKind::Default);

    match modal {
        ActiveModal::None => {}
        ActiveModal::QrCode { node_id, title, uri } => {
            render_qr_modal(dl, text, ui, theme, width_px, height_px, &node_id, &title, &uri);
        }
        ActiveModal::Logs => {
            render_logs_modal(dl, text, ui, theme, vpn, width_px, height_px);
        }
        ActiveModal::Pulse => {
            render_pulse_modal(dl, text, ui, theme, vpn, width_px, height_px);
        }
        ActiveModal::BackupPassphrase { exporting, path } => {
            render_backup_modal(dl, text, ui, theme, width_px, height_px, exporting, path.as_ref());
        }
        ActiveModal::FilePathPrompt { purpose, default_name } => {
            render_file_path_modal(dl, text, ui, theme, width_px, height_px, purpose, &default_name);
        }
    }

    ui.z_base = prev_z;
    ui.capture_switches = prev_capture;
}

fn draw_modal_shell(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vp_w: f32,
    vp_h: f32,
    mw: f32,
    mh: f32,
    cap: &str,
    title: &str,
) -> (f32, f32, f32, f32) {
    let s = theme.scale;
    let mx = ((vp_w - mw) * 0.5).round().max(12.0);
    let my = ((vp_h - mh) * 0.5).round().max(12.0);
    let r = theme.dp(24.0);

    dl.push_shadow_rect(mx, my + theme.dp(8.0), mw, mh, r, theme.dp(22.0), UiColor::rgb_hex_alpha(0x000000, 0.55));
    dl.push_round_rect(mx, my, mw, mh, r, UiColor::rgb_hex_alpha(0x080C15, 0.94));
    dl.push_stroke_rect(mx, my, mw, mh, r, (1.0 * s).max(1.0), UiColor::WHITE.with_alpha(0.18));

    // Swallow clicks inside the modal panel so scrim close never fires underneath.
    ui.push_hit(mx, my, mw, mh, UiAction::NoOp, CursorKind::Default);

    let pad = theme.dp(22.0);
    let ix = mx + pad;
    let iy = my + pad;
    let iw = (mw - pad * 2.0).max(120.0);

    // Close button (top-right)
    let csz = theme.dp(28.0);
    let cx = ix + iw - csz;
    let hovered = ui.is_hovered(cx, iy, csz, csz, None);
    dl.push_round_rect(
        cx,
        iy,
        csz,
        csz,
        csz * 0.5,
        if hovered {
            UiColor::WHITE.with_alpha(0.14)
        } else {
            UiColor::WHITE.with_alpha(0.06)
        },
    );
    dl.push_stroke_rect(cx, iy, csz, csz, csz * 0.5, (0.75 * s).max(0.75), UiColor::WHITE.with_alpha(0.16));
    draw_close_glyph(dl, cx + csz * 0.5, iy + csz * 0.5, true, theme.text_primary, s);
    ui.push_hit(cx, iy, csz, csz, UiAction::CloseAllModals, CursorKind::Pointer);

    draw_section_cap(dl, text, cap, ix, iy, theme, 1.0);
    let tpx = theme.sp(17.0);
    let t_fit = truncate_to_width(text, title, FontRole::UnboundedSemiBold, tpx, iw - csz - theme.dp(12.0));
    text.draw_text(dl, &t_fit, ix, iy + theme.dp(15.0), FontRole::UnboundedSemiBold, tpx, tpx * 1.2, theme.text_primary, None, None);

    let body_y = iy + theme.dp(48.0);
    let body_h = (mh - pad * 2.0 - theme.dp(48.0)).max(80.0);
    (ix, body_y, iw, body_h)
}

#[allow(clippy::too_many_arguments)]
fn render_qr_modal(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vp_w: f32,
    vp_h: f32,
    node_id: &str,
    title: &str,
    uri: &str,
) {
    let mw = theme.dp(400.0).min(vp_w - 40.0);
    let mh = theme.dp(460.0).min(vp_h - 40.0);
    let (ix, body_y, iw, body_h) = draw_modal_shell(dl, text, ui, theme, vp_w, vp_h, mw, mh, "QR-КОД УЗЛА", title);

    let qr_card_sz = theme.dp(290.0).min(iw).min(body_h - theme.dp(76.0)).max(160.0);
    let qx = ix + (iw - qr_card_sz) * 0.5;
    let qy = body_y + theme.dp(4.0);

    // Pure white padded card so phone cameras scan reliably.
    dl.push_round_rect(qx, qy, qr_card_sz, qr_card_sz, theme.dp(16.0), UiColor::rgb_hex(0xFFFFFF));

    match QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::M) {
        Ok(code) => {
            let n = code.width();
            let colors = code.to_colors();
            let quiet = 3.0_f32;
            let total = n as f32 + quiet * 2.0;
            let cell = qr_card_sz / total;
            let dark_col = UiColor::rgb_hex(0x0B0F18);
            for row in 0..n {
                for col in 0..n {
                    if colors[row * n + col] == QrColor::Dark {
                        let rx = qx + (col as f32 + quiet) * cell;
                        let ry = qy + (row as f32 + quiet) * cell;
                        dl.push_round_rect(rx, ry, cell + 0.35, cell + 0.35, 0.0, dark_col);
                    }
                }
            }
        }
        Err(_) => {
            let epx = theme.sp(11.4);
            text.draw_text(
                dl,
                "URI слишком длинный для QR-кода",
                qx + theme.dp(16.0),
                qy + qr_card_sz * 0.45,
                FontRole::InterMedium,
                epx,
                epx * 1.3,
                theme.accent_danger,
                Some(qr_card_sz - theme.dp(32.0)),
                None,
            );
        }
    }

    // Bottom truncated URI preview + actions
    let uri_y = qy + qr_card_sz + theme.dp(14.0);
    let upx = theme.sp(9.6);
    let u_fit = truncate_to_width(text, uri, FontRole::JetBrainsMonoMedium, upx, iw);
    text.draw_text(dl, &u_fit, ix, uri_y, FontRole::JetBrainsMonoMedium, upx, upx * 1.2, theme.text_muted, None, None);

    let btn_y = body_y + body_h - theme.dp(30.0);
    let mut bx = ix;
    bx += draw_action_button(
        dl,
        text,
        ui,
        "Копировать URI",
        bx,
        btn_y,
        Some(theme.dp(30.0)),
        theme.accent_connected,
        true,
        if node_id.is_empty() {
            UiAction::CopyText(uri.to_owned())
        } else {
            UiAction::CopyNodeUri(node_id.to_owned())
        },
        theme,
    ) + theme.dp(8.0);
    bx += draw_action_button(
        dl,
        text,
        ui,
        "Сохранить PNG",
        bx,
        btn_y,
        Some(theme.dp(30.0)),
        theme.text_primary,
        false,
        UiAction::OpenFileDialog {
            purpose: FileDialogPurpose::ExportQrPng,
        },
        theme,
    ) + theme.dp(8.0);
    let _ = bx;
    let close_lbl = "Закрыть";
    let fpx = theme.sp(11.2);
    let (cw, _) = text.measure_text(close_lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
    draw_action_button(dl, text, ui, close_lbl, ix + iw - (cw + theme.dp(24.0)).round(), btn_y, Some(theme.dp(30.0)), theme.text_primary, false, UiAction::CloseAllModals, theme);
}

fn render_logs_modal(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    vp_w: f32,
    vp_h: f32,
) {
    let mw = theme.dp(860.0).min(vp_w - 48.0);
    let mh = theme.dp(560.0).min(vp_h - 48.0);
    let q = vpn.log_search.trim().to_lowercase();
    let filtered: Vec<_> = vpn
        .logs
        .iter()
        .filter(|log| {
            let lvl_ok = match vpn.log_filter {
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
        .collect();

    let title = format!("Логи ({}/{})", filtered.len(), vpn.logs.len());
    let (ix, body_y, iw, body_h) = draw_modal_shell(dl, text, ui, theme, vp_w, vp_h, mw, mh, "ЖУРНАЛ СОБЫТИЙ", &title);

    // Filter toolbar
    let bar_h = theme.dp(30.0);
    let gap = theme.dp(8.0);
    let fpx = theme.sp(11.2);
    let clr_lbl = "Очистить";
    let cpy_lbl = if vpn.logs_copied { "Готово" } else { "Копировать" };
    let (cltw, _) = text.measure_text(clr_lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
    let (cptw, _) = text.measure_text(cpy_lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
    let clr_w = (cltw + theme.dp(24.0)).round();
    let cpy_w = (cptw + theme.dp(24.0)).round();
    let sw_w = theme.dp(224.0);
    let inp_w = (iw - sw_w - clr_w - cpy_w - gap * 3.0).max(120.0);

    draw_input_field(dl, text, ui, InputId::LogSearch, ix, body_y, inp_w, bar_h, &vpn.log_search, "Поиск по тексту / модулю…", theme);
    let log_opts = [
        (LogFilter::All, "Все", UiAction::SetLogFilter(LogFilter::All)),
        (LogFilter::Info, "INFO", UiAction::SetLogFilter(LogFilter::Info)),
        (LogFilter::Warn, "WARN", UiAction::SetLogFilter(LogFilter::Warn)),
        (LogFilter::Error, "ERROR", UiAction::SetLogFilter(LogFilter::Error)),
    ];
    draw_slim_switch(dl, text, ui, "modal_log_filter", ix + inp_w + gap, body_y, sw_w, bar_h, &log_opts, vpn.log_filter, 9.8, true, theme);
    draw_action_button(dl, text, ui, cpy_lbl, ix + inp_w + sw_w + gap * 2.0, body_y, Some(bar_h), theme.accent_connected, vpn.logs_copied, UiAction::CopyFilteredLogs, theme);
    draw_action_button(dl, text, ui, clr_lbl, ix + inp_w + sw_w + cpy_w + gap * 3.0, body_y, Some(bar_h), theme.accent_danger, false, UiAction::ClearLogs, theme);

    // Log list container
    let ly = body_y + bar_h + theme.dp(12.0);
    let lh = (body_y + body_h - ly).max(60.0);
    dl.push_round_rect(ix, ly, iw, lh, theme.dp(12.0), UiColor::rgb_hex_alpha(0x04070D, 0.72));
    dl.push_stroke_rect(ix, ly, iw, lh, theme.dp(12.0), 0.75, UiColor::WHITE.with_alpha(0.10));

    let pad = theme.dp(10.0);
    let inner_ly = ly + pad;
    let inner_lh = (lh - pad * 2.0).max(40.0);
    let row_h = theme.dp(24.0);
    let content_h = if filtered.is_empty() { inner_lh } else { filtered.len() as f32 * row_h };
    let need_bar = content_h > inner_lh + 1.0;
    let lw = if need_bar { iw - pad * 2.0 - theme.dp(8.0) } else { iw - pad * 2.0 };

    ui.register_scroll_area(ix + pad, inner_ly, iw - pad * 2.0, inner_lh, ScrollId::LogsList);
    let scroll_y = {
        let sc = ui.scroll_mut(ScrollId::LogsList);
        sc.set_bounds(inner_lh, content_h);
        sc.offset
    };

    dl.with_clip(ix + pad, inner_ly, lw, inner_lh, |dl| {
        if filtered.is_empty() {
            let mpx = theme.sp(11.4);
            text.draw_text(dl, "Логи пусты", ix + pad, inner_ly + theme.dp(4.0), FontRole::JetBrainsMonoMedium, mpx, mpx * 1.2, theme.text_muted, None, None);
            return;
        }
        let first = ((scroll_y - row_h).max(0.0) / row_h).floor() as usize;
        let last = (((scroll_y + inner_lh + row_h) / row_h).ceil() as usize).min(filtered.len());
        let mpx = theme.sp(10.0);
        for (idx, log) in filtered.iter().enumerate().take(last).skip(first) {
            let ry = inner_ly + idx as f32 * row_h - scroll_y;
            let lvl_col = match log.level {
                LogLevel::Error => theme.accent_danger,
                LogLevel::Warn => theme.accent_warn,
                LogLevel::Info => theme.text_secondary,
            };
            text.draw_text(dl, &log.time, ix + pad, ry + theme.dp(4.0), FontRole::JetBrainsMonoMedium, mpx, mpx * 1.2, theme.text_muted, None, None);
            let mut mx = ix + pad + theme.dp(58.0);
            mx += draw_mini_tag(dl, text, log.level.label(), mx, ry + theme.dp(2.0), lvl_col, 0.14, theme, 1.0) + theme.dp(6.0);
            let src_txt = format!("[{}]", log.source);
            let (sw, _) = text.measure_text(&src_txt, FontRole::JetBrainsMonoMedium, mpx, mpx * 1.2, None);
            text.draw_text(dl, &src_txt, mx, ry + theme.dp(4.0), FontRole::JetBrainsMonoMedium, mpx, mpx * 1.2, theme.accent_connecting, None, None);
            mx += sw + theme.dp(6.0);
            let safe_msg = redact_sensitive(&log.message);
            let msg_fit = truncate_to_width(text, &safe_msg, FontRole::JetBrainsMonoMedium, mpx, (ix + pad + lw - mx).max(60.0));
            text.draw_text(dl, &msg_fit, mx, ry + theme.dp(4.0), FontRole::JetBrainsMonoMedium, mpx, mpx * 1.2, theme.text_primary, None, None);
        }
    });
    if need_bar {
        draw_scrollbar(dl, ui, ScrollId::LogsList, ix + iw - pad - theme.dp(3.0), inner_ly, inner_lh, theme);
    }
}

const PULSE_IDLE_HINT: &str = "Нажмите «Запуск», чтобы проверить скорость, пинг, джиттер, доступность сервисов РФ/Global и STUN UDP утечки.";

fn render_pulse_modal(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vpn: &VpnUiState,
    vp_w: f32,
    vp_h: f32,
) {
    let mw = theme.dp(700.0).min(vp_w - 48.0);
    let mh = theme.dp(520.0).min(vp_h - 48.0);
    let (ix, body_y, iw, body_h) = draw_modal_shell(dl, text, ui, theme, vp_w, vp_h, mw, mh, "PULSE · STUN И УТЕЧКИ", "Диагностика сети");

    let p = &vpn.pulse_ui_state;
    let footer_h = theme.dp(38.0);
    let scroll_h = (body_h - footer_h - theme.dp(8.0)).max(60.0);

    let services_len = p.sample.as_ref().map(|s| s.services.len()).unwrap_or(0);
    // Measure wrapped headline/summary/step text so the scroll extent is exact and long
    // verdicts never overlap the chips below. Measured at the narrower (scrollbar) width.
    let measure_w = (iw - theme.dp(8.0)).max(80.0);
    let mut est_h = theme.dp(28.0) + theme.dp(8.0);
    match p.stage {
        PulseStage::Idle => {
            let mpx = theme.sp(12.0);
            est_h += text.measure_text(PULSE_IDLE_HINT, FontRole::InterRegular, mpx, mpx * 1.38, Some(measure_w)).1;
        }
        PulseStage::RunningSample => {
            let spx = theme.sp(12.0);
            let (_, h) = text.measure_text(&p.current_step, FontRole::InterMedium, spx, spx * 1.3, Some(measure_w));
            est_h += (h + theme.dp(6.0)).max(theme.dp(24.0)) + theme.dp(5.0);
        }
        PulseStage::Error => {
            let epx = theme.sp(12.0);
            let err = p.error_message.as_deref().unwrap_or("Ошибка диагностики Pulse");
            est_h += text.measure_text(err, FontRole::InterMedium, epx, epx * 1.35, Some(measure_w)).1;
        }
        PulseStage::Completed => {
            if let Some(verdict) = &p.verdict {
                let hpx = theme.sp(14.5);
                let mpx = theme.sp(10.2);
                let (_, hh) = text.measure_text(&verdict.headline, FontRole::InterSemiBold, hpx, hpx * 1.25, Some((measure_w - theme.dp(110.0)).max(60.0)));
                let (_, sh) = text.measure_text(&verdict.summary, FontRole::JetBrainsMonoMedium, mpx, mpx * 1.3, Some(measure_w));
                est_h += (hh + theme.dp(6.0)).max(theme.dp(24.0))
                    + (sh + theme.dp(6.0)).max(theme.dp(24.0))
                    + theme.dp(28.0)
                    + if verdict.leak_audit.is_some() { theme.dp(24.0) } else { 0.0 }
                    + theme.dp(28.0)
                    + theme.dp(10.0)
                    + services_len as f32 * theme.dp(24.0);
            }
        }
    }
    let need_bar = est_h > scroll_h + 1.0;
    let bw = if need_bar { iw - theme.dp(8.0) } else { iw };

    ui.register_scroll_area(ix, body_y, iw, scroll_h, ScrollId::PulseBody);
    let scroll_y = {
        let sc = ui.scroll_mut(ScrollId::PulseBody);
        sc.set_bounds(scroll_h, est_h);
        sc.offset
    };

    dl.with_clip(ix, body_y, bw, scroll_h, |dl| {
        let mut cy = body_y - scroll_y;

        // Stage banner
        let (stage_lbl, stage_col) = match p.stage {
            PulseStage::Idle => ("Ожидание запуска", theme.text_secondary),
            PulseStage::RunningSample => ("Выполняется замер…", theme.accent_connecting),
            PulseStage::Completed => ("Проверка завершена", theme.accent_connected),
            PulseStage::Error => ("Ошибка диагностики", theme.accent_danger),
        };
        draw_mini_tag(dl, text, stage_lbl, ix, cy, stage_col, 0.16, theme, 1.0);
        cy += theme.dp(28.0);

        match p.stage {
            PulseStage::Idle => {
                let mpx = theme.sp(12.0);
                text.draw_text(
                    dl,
                    PULSE_IDLE_HINT,
                    ix,
                    cy,
                    FontRole::InterRegular,
                    mpx,
                    mpx * 1.38,
                    theme.text_secondary,
                    Some(bw),
                    None,
                );
            }
            PulseStage::RunningSample => {
                let spx = theme.sp(12.0);
                let (_, step_h) = text.draw_text(dl, &p.current_step, ix, cy, FontRole::InterMedium, spx, spx * 1.3, theme.text_primary, Some(bw), None);
                cy += (step_h + theme.dp(6.0)).max(theme.dp(24.0));
                let bh = theme.dp(5.0);
                dl.push_round_rect(ix, cy, bw, bh, bh * 0.5, UiColor::WHITE.with_alpha(0.12));
                let frac = (p.progress_pct as f32 / 100.0).clamp(0.04, 1.0);
                dl.push_round_rect(ix, cy, bw * frac, bh, bh * 0.5, theme.accent_connected);
            }
            PulseStage::Error => {
                let epx = theme.sp(12.0);
                let err = p.error_message.as_deref().unwrap_or("Ошибка диагностики Pulse");
                text.draw_text(dl, err, ix, cy, FontRole::InterMedium, epx, epx * 1.35, theme.accent_danger, Some(bw), None);
            }
            PulseStage::Completed => {
                if let (Some(sample), Some(verdict)) = (&p.sample, &p.verdict) {
                    let hpx = theme.sp(14.5);
                    let (_, head_h) = text.draw_text(dl, &verdict.headline, ix, cy, FontRole::InterSemiBold, hpx, hpx * 1.25, theme.text_primary, Some(bw - theme.dp(110.0)), None);
                    let score_lbl = format!("{:.1}/10 · {}", verdict.score, verdict.grade);
                    let tpx = theme.sp(theme.font_tag_sp);
                    let (stw, _) = text.measure_text(&score_lbl, FontRole::JetBrainsMonoMedium, tpx, tpx * 1.2, None);
                    draw_mini_tag(dl, text, &score_lbl, ix + bw - (stw + theme.dp(12.0)), cy, if verdict.score >= 7.0 { theme.accent_connected } else { theme.accent_warn }, 0.16, theme, 1.0);
                    cy += (head_h + theme.dp(6.0)).max(theme.dp(24.0));

                    let mpx = theme.sp(10.2);
                    let (_, sum_h) = text.draw_text(dl, &verdict.summary, ix, cy, FontRole::JetBrainsMonoMedium, mpx, mpx * 1.3, theme.text_secondary, Some(bw), None);
                    cy += (sum_h + theme.dp(6.0)).max(theme.dp(24.0));

                    // Exit IP masked / reveal row
                    let raw_ip = vpn
                        .exit_ip_info
                        .as_ref()
                        .map(|e| e.ip.as_str())
                        .or_else(|| verdict.leak_audit.as_ref().and_then(|l| l.ipv4.as_deref()));
                    let ip_disp = if vpn.exit_ip_revealed {
                        raw_ip.unwrap_or("—").to_owned()
                    } else {
                        pulse::mask_ip(raw_ip)
                    };
                    let mut tx = ix;
                    tx += draw_mini_tag(dl, text, &format!("Exit IP: {ip_disp}"), tx, cy, theme.text_primary, 0.10, theme, 1.0) + theme.dp(6.0);
                    tx += draw_action_button(
                        dl,
                        text,
                        ui,
                        if vpn.exit_ip_revealed { "Скрыть IP" } else { "Показать IP" },
                        tx,
                        cy - theme.dp(3.0),
                        Some(theme.dp(23.0)),
                        theme.text_primary,
                        false,
                        UiAction::ToggleRevealExitIp,
                        theme,
                    ) + theme.dp(6.0);
                    draw_action_button(
                        dl,
                        text,
                        ui,
                        if vpn.exit_ip_loading { "Замер…" } else { "Обновить IP" },
                        tx,
                        cy - theme.dp(3.0),
                        Some(theme.dp(23.0)),
                        theme.accent_connecting,
                        vpn.exit_ip_loading,
                        UiAction::FetchExitIp,
                        theme,
                    );
                    cy += theme.dp(28.0);

                    // STUN & leak audit chips
                    if let Some(ref leak) = verdict.leak_audit {
                        let (lt, lc) = if leak.has_leak {
                            ("Возможна утечка STUN UDP", theme.accent_danger)
                        } else if leak.dns_leak_warning {
                            ("Неполный STUN/IP ответ", theme.accent_warn)
                        } else {
                            ("Утечек STUN/IP не обнаружено", theme.accent_connected)
                        };
                        draw_mini_tag(dl, text, lt, ix, cy, lc, 0.16, theme, 1.0);
                        cy += theme.dp(24.0);
                    }

                    // Speed & loss chips
                    let dl_lbl = sample.download_mbps.map(|v| format!("↓ {v:.1} Мбит/с")).unwrap_or_else(|| "↓ —".into());
                    let ul_lbl = sample.upload_mbps.map(|v| format!("↑ {v:.1} Мбит/с")).unwrap_or_else(|| "↑ —".into());
                    let loss_lbl = format!("Loss {}%", sample.packet_loss_pct);
                    let mut sx = ix;
                    sx += draw_mini_tag(dl, text, &dl_lbl, sx, cy, theme.accent_connected, 0.12, theme, 1.0) + theme.dp(6.0);
                    sx += draw_mini_tag(dl, text, &ul_lbl, sx, cy, theme.accent_connecting, 0.12, theme, 1.0) + theme.dp(6.0);
                    draw_mini_tag(dl, text, &loss_lbl, sx, cy, if sample.packet_loss_pct > 0 { theme.accent_warn } else { theme.text_secondary }, 0.12, theme, 1.0);
                    cy += theme.dp(28.0);

                    dl.push_round_rect(ix, cy, bw, 1.0, 0.5, UiColor::WHITE.with_alpha(0.08));
                    cy += theme.dp(10.0);

                    // Service checks
                    let spx = theme.sp(11.0);
                    for svc in &sample.services {
                        let left = format!("{} ({})", svc.label, svc.category.to_uppercase());
                        let right = if svc.reachable {
                            format!("OK · {} мс", svc.latency_ms.unwrap_or(0))
                        } else {
                            svc.detail.clone()
                        };
                        let rcol = if svc.reachable { theme.accent_connected } else { theme.accent_danger };
                        let (rw, _) = text.measure_text(&right, FontRole::JetBrainsMonoMedium, mpx, mpx * 1.2, None);
                        // Single line per row (truncate, never wrap into the next row).
                        let left_fit = truncate_to_width(text, &left, FontRole::InterRegular, spx, (bw - rw - theme.dp(12.0)).max(60.0));
                        text.draw_text(dl, &left_fit, ix, cy, FontRole::InterRegular, spx, spx * 1.2, theme.text_primary, None, None);
                        text.draw_text(dl, &right, ix + bw - rw, cy + theme.dp(1.0), FontRole::JetBrainsMonoMedium, mpx, mpx * 1.2, rcol, None, None);
                        cy += theme.dp(24.0);
                    }
                }
            }
        }
    });
    if need_bar {
        draw_scrollbar(dl, ui, ScrollId::PulseBody, ix + iw - theme.dp(3.0), body_y, scroll_h, theme);
    }

    // Footer actions
    let fy = body_y + body_h - theme.dp(30.0);
    let mut bx = ix;
    bx += draw_action_button(
        dl,
        text,
        ui,
        if p.stage == PulseStage::RunningSample { "Идёт…" } else { "Запуск" },
        bx,
        fy,
        Some(theme.dp(30.0)),
        theme.accent_connected,
        true,
        UiAction::RunPulseDiagnostic,
        theme,
    ) + theme.dp(8.0);
    if p.verdict.is_some() {
        draw_action_button(dl, text, ui, "Копировать отчёт", bx, fy, Some(theme.dp(30.0)), theme.text_primary, false, UiAction::CopyPulseReport, theme);
    }
    let close_lbl = "Закрыть";
    let fpx = theme.sp(11.2);
    let (cw, _) = text.measure_text(close_lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
    draw_action_button(dl, text, ui, close_lbl, ix + iw - (cw + theme.dp(24.0)).round(), fy, Some(theme.dp(30.0)), theme.text_primary, false, UiAction::CloseAllModals, theme);
}

#[allow(clippy::too_many_arguments)]
fn render_backup_modal(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vp_w: f32,
    vp_h: f32,
    exporting: bool,
    preset_path: Option<&PathBuf>,
) {
    let mw = theme.dp(460.0).min(vp_w - 40.0);
    let mh = theme.dp(276.0).min(vp_h - 40.0);
    let (cap, title, confirm_lbl) = if exporting {
        ("ASTATBAK1 · ШИФРОВАНИЕ", "Экспорт резервной копии", "Экспортировать")
    } else {
        ("ASTATBAK1 · ВОССТАНОВЛЕНИЕ", "Импорт резервной копии", "Импортировать")
    };
    let (ix, body_y, iw, body_h) = draw_modal_shell(dl, text, ui, theme, vp_w, vp_h, mw, mh, cap, title);

    if ui.file_path_input.is_empty()
        && let Some(p) = preset_path
    {
        ui.file_path_input = p.display().to_string();
    }
    let cur_path = ui.file_path_input.clone();
    let mut cy = body_y + theme.dp(4.0);
    let lpx = theme.sp(11.2);
    text.draw_text(dl, "Путь к файлу (.astatbackup)", ix, cy, FontRole::InterMedium, lpx, lpx * 1.2, theme.text_secondary, None, None);
    cy += theme.dp(20.0);
    draw_input_field(dl, text, ui, InputId::FilePathPrompt, ix, cy, iw, theme.dp(32.0), &cur_path, r"C:\...\astat-backup.astatbackup", theme);
    cy += theme.dp(42.0);

    let pw_label = if exporting {
        format!("Пароль (мин. {} символов)", BackupCrypto::MIN_PASSPHRASE_LENGTH)
    } else {
        "Пароль резервной копии".into()
    };
    text.draw_text(dl, &pw_label, ix, cy, FontRole::InterMedium, lpx, lpx * 1.2, theme.text_secondary, None, None);
    cy += theme.dp(20.0);
    ui.input_mut(InputId::BackupPassphrase).masked = true;
    let cur_pass = ui.backup_passphrase.clone();
    draw_input_field(dl, text, ui, InputId::BackupPassphrase, ix, cy, iw, theme.dp(32.0), &cur_pass, "••••••••••••", theme);
    cy += theme.dp(40.0);

    let valid = validate_backup_inputs(exporting, &cur_path, &cur_pass);
    if let Err(err) = valid {
        let epx = theme.sp(10.0);
        text.draw_text(dl, err, ix, cy, FontRole::InterMedium, epx, epx * 1.2, theme.accent_warn, Some(iw), None);
    }

    let fy = body_y + body_h - theme.dp(30.0);
    let confirm_action = if valid.is_ok() {
        if exporting {
            UiAction::ExportEncryptedBackup {
                dest: PathBuf::from(cur_path.trim()),
                passphrase: cur_pass,
            }
        } else {
            UiAction::ImportEncryptedBackup {
                src: PathBuf::from(cur_path.trim()),
                passphrase: cur_pass,
            }
        }
    } else {
        UiAction::NoOp
    };

    let mut rx = ix + iw;
    let fpx = theme.sp(11.2);
    let (ctw, _) = text.measure_text(confirm_lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
    let cw = (ctw + theme.dp(24.0)).round();
    rx -= cw;
    draw_action_button(
        dl,
        text,
        ui,
        confirm_lbl,
        rx,
        fy,
        Some(theme.dp(30.0)),
        if valid.is_ok() { theme.accent_connected } else { theme.text_muted },
        valid.is_ok(),
        confirm_action,
        theme,
    );
    rx -= theme.dp(8.0);
    let cancel_lbl = "Отмена";
    let (ktw, _) = text.measure_text(cancel_lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
    draw_action_button(dl, text, ui, cancel_lbl, rx - (ktw + theme.dp(24.0)).round(), fy, Some(theme.dp(30.0)), theme.text_primary, false, UiAction::CloseAllModals, theme);
}

#[allow(clippy::too_many_arguments)]
fn render_file_path_modal(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    theme: &UiTheme,
    vp_w: f32,
    vp_h: f32,
    purpose: FileDialogPurpose,
    default_name: &str,
) {
    let mw = theme.dp(460.0).min(vp_w - 40.0);
    let mh = theme.dp(220.0).min(vp_h - 40.0);
    let (cap, title, desc, ok_lbl) = match purpose {
        FileDialogPurpose::ImportQrImage => (
            "ИМПОРТ QR PNG",
            "Открыть изображение с QR-кодом",
            "Укажите путь к файлу .png с QR-кодом подписки или узла.",
            "Распознать",
        ),
        FileDialogPurpose::ExportQrPng => (
            "ЭКСПОРТ QR PNG",
            "Сохранить QR-код в PNG",
            "Укажите полный путь для сохранения PNG-изображения.",
            "Сохранить",
        ),
        FileDialogPurpose::ExportBackup => (
            "ЭКСПОРТ БЭКАПА",
            "Путь для сохранения ASTATBAK1",
            "Укажите путь к файлу .astatbackup для шифрования.",
            "Далее",
        ),
        FileDialogPurpose::ImportBackup => (
            "ИМПОРТ БЭКАПА",
            "Выбор файла ASTATBAK1",
            "Укажите путь к файлу резервной копии .astatbackup.",
            "Далее",
        ),
    };
    let (ix, body_y, iw, body_h) = draw_modal_shell(dl, text, ui, theme, vp_w, vp_h, mw, mh, cap, title);

    let dpx = theme.sp(11.2);
    text.draw_text(dl, desc, ix, body_y + theme.dp(2.0), FontRole::InterRegular, dpx, dpx * 1.3, theme.text_secondary, Some(iw), None);

    let cur_path_raw = ui.file_path_input.clone();
    draw_input_field(dl, text, ui, InputId::FilePathPrompt, ix, body_y + theme.dp(34.0), iw, theme.dp(32.0), &cur_path_raw, default_name, theme);
    let cur_path = cur_path_raw.trim().to_owned();

    let confirm_action = if cur_path.is_empty() {
        UiAction::NoOp
    } else {
        match purpose {
            FileDialogPurpose::ImportQrImage => UiAction::ImportQrFile(PathBuf::from(&cur_path)),
            FileDialogPurpose::ExportQrPng => {
                if let Some(uri) = ui.qr_export_uri.clone() {
                    UiAction::ExportQrPng {
                        content: uri,
                        dest: PathBuf::from(&cur_path),
                    }
                } else {
                    UiAction::NoOp
                }
            }
            FileDialogPurpose::ExportBackup => UiAction::ProceedToBackupPassphrase {
                exporting: true,
                path: PathBuf::from(&cur_path),
            },
            FileDialogPurpose::ImportBackup => UiAction::ProceedToBackupPassphrase {
                exporting: false,
                path: PathBuf::from(&cur_path),
            },
        }
    };

    let fy = body_y + body_h - theme.dp(30.0);
    let mut rx = ix + iw;
    let fpx = theme.sp(11.2);
    let (oktw, _) = text.measure_text(ok_lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
    let ow = (oktw + theme.dp(24.0)).round();
    rx -= ow;
    draw_action_button(
        dl,
        text,
        ui,
        ok_lbl,
        rx,
        fy,
        Some(theme.dp(30.0)),
        if cur_path.is_empty() { theme.text_muted } else { theme.accent_connected },
        !cur_path.is_empty(),
        confirm_action,
        theme,
    );
    rx -= theme.dp(8.0);
    let cancel_lbl = "Отмена";
    let (ctw, _) = text.measure_text(cancel_lbl, FontRole::InterMedium, fpx, fpx * 1.2, None);
    draw_action_button(dl, text, ui, cancel_lbl, rx - (ctw + theme.dp(24.0)).round(), fy, Some(theme.dp(30.0)), theme.text_primary, false, UiAction::CloseAllModals, theme);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_passphrase_validation_enforces_min_length_and_path() {
        assert!(validate_backup_inputs(true, "", "123456789012").is_err());
        assert!(validate_backup_inputs(true, "a.astatbackup", "short").is_err());
        assert!(validate_backup_inputs(true, "a.astatbackup", "1234567890").is_ok());
        assert!(validate_backup_inputs(false, "a.astatbackup", "x").is_ok());
        assert!(validate_backup_inputs(false, "a.astatbackup", "").is_err());
    }

    #[test]
    fn qr_encoder_succeeds_for_typical_node_uri() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@ams.example.com:443?security=reality#AMS";
        let code = QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::M).unwrap();
        assert!(code.width() >= 21);
        assert_eq!(code.to_colors().len(), code.width() * code.width());
    }
}
