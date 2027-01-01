//! Reusable zero-ripple liquid glass widgets rendered with `DrawList` + `TextEngine`.

use std::f32::consts::PI;

use crate::model::{AstatTab, TrafficSample};
use crate::scene::{GlassRect, Spring1D};
use crate::text::{FontRole, TextEngine};
use crate::ui::theme::{UiTheme, palette};
use crate::ui::{CursorKind, DragId, InputId, ScrollId, UiAction, UiWidgetState, widget_key};
use crate::ui_quads::{DrawList, UiColor};

/// Draws text with the subtle dark optical drop shadow from `LiquidPalette.ClearTextShadow`.
#[allow(clippy::too_many_arguments)]
pub fn draw_text_shadowed(
    dl: &mut DrawList,
    text: &mut TextEngine,
    s: &str,
    x: f32,
    y: f32,
    role: FontRole,
    font_size_px: f32,
    line_height_px: f32,
    color: UiColor,
    max_width: Option<f32>,
    theme: &UiTheme,
) -> (f32, f32) {
    if s.is_empty() || color.a <= 0.002 {
        return (0.0, 0.0);
    }
    let sh = theme.text_shadow;
    let shadow_col = sh.color.mul_alpha(color.a);
    text.draw_text(
        dl,
        s,
        x + sh.offset_x_dp * theme.scale,
        y + sh.offset_y_dp * theme.scale,
        role,
        font_size_px,
        line_height_px,
        shadow_col,
        max_width,
        None,
    );
    text.draw_text(
        dl,
        s,
        x,
        y,
        role,
        font_size_px,
        line_height_px,
        color,
        max_width,
        None,
    )
}

/// Truncates `s` with a trailing `…` if wider than `max_w`.
pub fn truncate_to_width(
    text: &mut TextEngine,
    s: &str,
    role: FontRole,
    font_size_px: f32,
    max_w: f32,
) -> String {
    if s.is_empty() || max_w <= 4.0 {
        return String::new();
    }
    let (w, _) = text.measure_text(s, role, font_size_px, font_size_px * 1.25, None);
    if w <= max_w {
        return s.to_owned();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    let mut best = String::from("…");
    while lo <= hi {
        let mid = (lo + hi) / 2;
        let mut cand: String = chars[..mid].iter().collect();
        cand.push('…');
        let (cw, _) = text.measure_text(&cand, role, font_size_px, font_size_px * 1.25, None);
        if cw <= max_w {
            best = cand;
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    best
}

/// Draws a monospace uppercase section caption (`SectionCap`).
pub fn draw_section_cap(
    dl: &mut DrawList,
    text: &mut TextEngine,
    label: &str,
    x: f32,
    y: f32,
    theme: &UiTheme,
    alpha: f32,
) -> f32 {
    let font_px = theme.sp(theme.font_cap_sp);
    let color = theme.text_muted.mul_alpha(alpha);
    if label.is_empty() || color.a <= 0.002 {
        return 0.0;
    }
    // Compose `SectionCap` uses ~1.3sp monospace tracking.
    let tracking = theme.sp(SECTION_CAP_TRACKING_SP);
    let sh = theme.text_shadow;
    text.draw_text_tracked(
        dl,
        label,
        x + sh.offset_x_dp * theme.scale,
        y + sh.offset_y_dp * theme.scale,
        FontRole::JetBrainsMonoMedium,
        font_px,
        font_px * 1.25,
        sh.color.mul_alpha(color.a),
        tracking,
    );
    let (w, _) = text.draw_text_tracked(
        dl,
        label,
        x,
        y,
        FontRole::JetBrainsMonoMedium,
        font_px,
        font_px * 1.25,
        color,
        tracking,
    );
    w
}

/// Letter-spacing (sp) applied to monospace section captions (`SectionCap`).
pub const SECTION_CAP_TRACKING_SP: f32 = 1.3;

/// Draws a compact tinted protocol/status tag (`MiniTag`). Returns rendered width.
#[allow(clippy::too_many_arguments)]
pub fn draw_mini_tag(
    dl: &mut DrawList,
    text: &mut TextEngine,
    label: &str,
    x: f32,
    y: f32,
    color: UiColor,
    bg_alpha: f32,
    theme: &UiTheme,
    alpha: f32,
) -> f32 {
    let s = theme.scale;
    let font_px = theme.sp(theme.font_tag_sp);
    let (tw, th) = text.measure_text(label, FontRole::JetBrainsMonoMedium, font_px, font_px * 1.2, None);
    let pad_x = 6.0 * s;
    let pad_y = 2.5 * s;
    let w = (tw + pad_x * 2.0).round();
    let h = (th + pad_y * 2.0).round().max(16.0 * s);
    let r = 6.0 * s;

    let bg = if bg_alpha > 0.12 {
        color.with_alpha(bg_alpha * alpha)
    } else {
        UiColor::rgb_hex_alpha(0x05080F, 0.36 * alpha)
    };
    dl.push_round_rect(x, y, w, h, r, bg);
    dl.push_stroke_rect(x, y, w, h, r, (0.65 * s).max(0.75), color.with_alpha(0.30 * alpha));
    text.draw_text(
        dl,
        label,
        x + pad_x,
        y + (h - th) * 0.5,
        FontRole::JetBrainsMonoMedium,
        font_px,
        font_px * 1.2,
        color.mul_alpha(alpha),
        None,
        None,
    );
    w
}

/// Pill action button (`GlassActionButton`). Returns button width.
#[allow(clippy::too_many_arguments)]
pub fn draw_action_button(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    label: &str,
    x: f32,
    y: f32,
    height_opt: Option<f32>,
    accent: UiColor,
    active: bool,
    action: UiAction,
    theme: &UiTheme,
) -> f32 {
    let s = theme.scale;
    let font_px = theme.sp(11.2);
    let (tw, th) = text.measure_text(label, FontRole::InterMedium, font_px, font_px * 1.2, None);
    let h = height_opt.unwrap_or((29.0 * s).round());
    let pad_x = 12.0 * s;
    let w = (tw + pad_x * 2.0).round();
    let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);
    let hovered = ui.is_hovered(x, y, w, h, clip);
    let alpha = ui.alpha_mul;

    let bg = if active {
        UiColor::rgb_hex_alpha(0x05080F, 0.42 * alpha)
    } else if hovered {
        UiColor::rgb_hex_alpha(0x0E1420, 0.48 * alpha)
    } else {
        UiColor::rgb_hex_alpha(0x05080F, 0.34 * alpha)
    };
    let border_top = if active {
        accent.with_alpha(0.38 * alpha)
    } else if hovered {
        UiColor::WHITE.with_alpha(0.28 * alpha)
    } else {
        UiColor::WHITE.with_alpha(0.18 * alpha)
    };
    let r = h * 0.5;
    dl.push_round_rect(x, y, w, h, r, bg);
    dl.push_stroke_rect(x, y, w, h, r, (0.8 * s).max(0.8), border_top);

    let text_col = if active {
        accent.mul_alpha(alpha)
    } else {
        theme.text_primary.mul_alpha((if hovered { 1.0 } else { 0.92 }) * alpha)
    };
    text.draw_text(
        dl,
        label,
        x + pad_x,
        y + (h - th) * 0.5,
        FontRole::InterMedium,
        font_px,
        font_px * 1.2,
        text_col,
        None,
        None,
    );

    ui.push_hit_clipped(x, y, w, h, action, CursorKind::Pointer, clip, None);
    w
}

/// Slim hairline toggle switch (`GlassToggle`) with smooth critically-damped slide.
#[allow(clippy::too_many_arguments)]
pub fn draw_glass_toggle(
    dl: &mut DrawList,
    ui: &mut UiWidgetState,
    key: &str,
    x: f32,
    y: f32,
    checked: bool,
    accent: UiColor,
    action: UiAction,
    theme: &UiTheme,
) -> (f32, f32) {
    let s = theme.scale;
    let w = (34.0 * s).round();
    let h = (20.0 * s).round();
    let r = h * 0.5;
    let k = widget_key(key);
    let target = if checked { 1.0 } else { 0.0 };
    let dt = ui.last_dt;
    let spr = ui
        .toggle_springs
        .entry(k)
        .or_insert_with(|| Spring1D::new(target, 380.0, 0.90));
    spr.target = target;
    spr.step(dt);
    let t = spr.value().clamp(0.0, 1.0);
    if (spr.value() - target).abs() > 0.002 || spr.velocity().abs() > 0.005 {
        ui.any_animating = true;
    }

    let alpha = ui.alpha_mul;
    let track_bg = lerp_color(
        UiColor::WHITE.with_alpha(0.06 * alpha),
        accent.with_alpha(0.24 * alpha),
        t,
    );
    let border_col = lerp_color(
        UiColor::WHITE.with_alpha(0.22 * alpha),
        accent.with_alpha(0.45 * alpha),
        t,
    );
    let thumb_col = lerp_color(
        UiColor::WHITE.with_alpha(0.80 * alpha),
        accent.mul_alpha(alpha),
        t,
    );

    dl.push_round_rect(x, y, w, h, r, track_bg);
    dl.push_stroke_rect(x, y, w, h, r, (0.8 * s).max(0.8), border_col);

    let thumb_d = 14.0 * s;
    // Symmetric 3dp inset on all sides: travel = 34 - 14 - 2*3 = 14dp.
    let thumb_x = x + (3.0 + 14.0 * t) * s;
    let thumb_y = y + (h - thumb_d) * 0.5;
    dl.push_circle(thumb_x + thumb_d * 0.5, thumb_y + thumb_d * 0.5, thumb_d * 0.5, thumb_col);

    let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);
    ui.push_hit_clipped(x, y, w, h, action, CursorKind::Pointer, clip, None);
    (w, h)
}

/// Unified GPU crystal segmented switch (`LiquidSlimSwitch`).
///
/// When `self_contained` is `false` and `ui.capture_switches` is enabled (up to 6 slots),
/// track & spring-animated thumb are registered directly into `GlassFrame.switch_tracks/thumbs`
/// so `liquid_glass.wgsl` shades them with Cauchy dispersion and refraction. Otherwise a
/// crisp translucent self-contained crystal capsule is emitted into `DrawList`.
#[allow(clippy::too_many_arguments)]
pub fn draw_slim_switch<T: Copy + PartialEq>(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    key: &str,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    options: &[(T, &str, UiAction)],
    selected: T,
    font_size_sp: f32,
    self_contained: bool,
    theme: &UiTheme,
) {
    if options.is_empty() {
        return;
    }
    let s = theme.scale;
    let pad = 3.0 * s;
    let selected_idx = options
        .iter()
        .position(|(v, _, _)| *v == selected)
        .unwrap_or(0);

    let k = widget_key(key);
    let dt = ui.last_dt;
    let spr = ui
        .switch_springs
        .entry(k)
        .or_insert_with(|| Spring1D::new(selected_idx as f32, 380.0, 0.90));
    spr.target = selected_idx as f32;
    spr.step(dt);
    let anim_idx = spr.value().clamp(0.0, (options.len() - 1) as f32);
    if (spr.value() - spr.target).abs() > 0.002 || spr.velocity().abs() > 0.005 {
        ui.any_animating = true;
    }

    let inner_w = (w - pad * 2.0).max(2.0);
    let inner_h = (h - pad * 2.0).max(2.0);
    let seg_w = inner_w / options.len() as f32;

    let track_rect = GlassRect::from_ltrb(x, y, x + w, y + h, h * 0.5);
    let thumb_cx = x + pad + (anim_idx + 0.5) * seg_w;
    let thumb_rect = GlassRect {
        cx: thumb_cx,
        cy: y + h * 0.5,
        half_w: seg_w * 0.5,
        half_h: inner_h * 0.5,
        radius: inner_h * 0.5,
    };

    let use_gpu_crystal = !self_contained && ui.capture_switches && ui.switch_tracks.len() < 6;
    if use_gpu_crystal {
        ui.register_crystal_switch(track_rect, thumb_rect);
    } else {
        let a = ui.alpha_mul;
        dl.push_round_rect(x, y, w, h, h * 0.5, UiColor::rgb_hex_alpha(0x090E18, 0.62 * a));
        dl.push_stroke_rect(x, y, w, h, h * 0.5, (0.8 * s).max(0.8), UiColor::WHITE.with_alpha(0.20 * a));
        dl.push_gradient_round_rect(
            thumb_rect.left(),
            thumb_rect.top(),
            thumb_rect.width(),
            thumb_rect.height(),
            thumb_rect.radius,
            UiColor::WHITE.with_alpha(0.22 * a),
            UiColor::WHITE.with_alpha(0.10 * a),
            std::f32::consts::FRAC_PI_2,
        );
        dl.push_stroke_rect(
            thumb_rect.left(),
            thumb_rect.top(),
            thumb_rect.width(),
            thumb_rect.height(),
            thumb_rect.radius,
            (0.75 * s).max(0.75),
            UiColor::WHITE.with_alpha(0.26 * a),
        );
    }

    let font_px = theme.sp(font_size_sp);
    let alpha = ui.alpha_mul;
    let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);

    for (i, (val, label, action)) in options.iter().enumerate() {
        let sx = x + pad + i as f32 * seg_w;
        let is_sel = *val == selected;
        let role = if is_sel { FontRole::InterSemiBold } else { FontRole::InterMedium };
        let col = if is_sel {
            theme.text_primary.mul_alpha(alpha)
        } else {
            theme.text_secondary.mul_alpha(0.78 * alpha)
        };
        let label_fit = truncate_to_width(text, label, role, font_px, (seg_w - 8.0 * s).max(8.0));
        let (tw, th) = text.measure_text(&label_fit, role, font_px, font_px * 1.2, None);
        draw_text_shadowed(
            dl,
            text,
            &label_fit,
            sx + (seg_w - tw) * 0.5,
            y + (h - th) * 0.5,
            role,
            font_px,
            font_px * 1.2,
            col,
            None,
            theme,
        );
        ui.push_hit_clipped(sx, y, seg_w, h, action.clone(), CursorKind::Pointer, clip, None);
    }
}

/// Slim hairline horizontal slider (`GlassSlimSlider`) supporting smooth pointer drag.
#[allow(clippy::too_many_arguments)]
pub fn draw_slim_slider(
    dl: &mut DrawList,
    ui: &mut UiWidgetState,
    x: f32,
    y: f32,
    w: f32,
    value: f32,
    min_v: f32,
    max_v: f32,
    accent: UiColor,
    drag_id: DragId,
    on_click_action: UiAction,
    theme: &UiTheme,
) -> f32 {
    let s = theme.scale;
    let h = (22.0 * s).round();
    let span = (max_v - min_v).max(0.001);
    let frac = ((value - min_v) / span).clamp(0.0, 1.0);
    let alpha = ui.alpha_mul;

    let track_h = (3.0 * s).max(2.0);
    let track_y = y + (h - track_h) * 0.5;
    dl.push_round_rect(x, track_y, w, track_h, track_h * 0.5, UiColor::WHITE.with_alpha(0.14 * alpha));
    if frac > 0.005 {
        dl.push_round_rect(
            x,
            track_y,
            (w * frac).max(track_h),
            track_h,
            track_h * 0.5,
            accent.with_alpha(0.82 * alpha),
        );
    }

    let knob_d = (14.0 * s).round();
    let knob_cx = x + knob_d * 0.5 + (w - knob_d) * frac;
    let knob_cy = y + h * 0.5;
    dl.push_circle(knob_cx, knob_cy, knob_d * 0.5, UiColor::WHITE.with_alpha(0.92 * alpha));
    dl.push_circle_stroke(knob_cx, knob_cy, knob_d * 0.5, (0.8 * s).max(0.75), UiColor::WHITE.with_alpha(0.55 * alpha));

    let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);
    ui.push_hit_clipped(x, y, w, h, on_click_action, CursorKind::Pointer, clip, Some(drag_id));
    h
}

/// Interactive single-line glass input field with caret, Cyrillic shaping & selection highlight.
#[allow(clippy::too_many_arguments)]
pub fn draw_input_field(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    id: InputId,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    value: &str,
    placeholder: &str,
    theme: &UiTheme,
) {
    let s = theme.scale;
    let r = h * 0.5;
    let focused = ui.focused_input == Some(id);
    let alpha = ui.alpha_mul;

    let display_text;
    let caret_byte;
    let sel_bytes;
    let mut scroll_x;
    {
        let st = ui.input_mut(id);
        st.sync_external(value);
        display_text = st.display_text();
        caret_byte = st.display_caret_byte();
        sel_bytes = st.display_selection_bytes();
        scroll_x = st.scroll_x;
    }

    let bg = if focused {
        UiColor::rgb_hex_alpha(0x0A101C, 0.72 * alpha)
    } else {
        UiColor::rgb_hex_alpha(0x05080F, 0.36 * alpha)
    };
    let border = if focused {
        palette::accent_connecting().with_alpha(0.58 * alpha)
    } else {
        UiColor::WHITE.with_alpha(0.18 * alpha)
    };
    dl.push_round_rect(x, y, w, h, r, bg);
    dl.push_stroke_rect(x, y, w, h, r, (0.8 * s).max(0.8), border);

    let pad_x = 12.0 * s;
    let inner_w = (w - pad_x * 2.0).max(8.0);
    let font_px = theme.sp(11.4);
    let line_h = font_px * 1.25;
    let text_y = y + (h - line_h) * 0.5;

    let shaped = if !display_text.is_empty() {
        Some(text.shape_text(&display_text, FontRole::InterRegular, font_px, line_h, None, None))
    } else {
        None
    };

    if let Some(ref sh) = shaped {
        let caret_local_x = sh.caret_x_for_byte_index(caret_byte);
        if caret_local_x - scroll_x > inner_w - 4.0 * s {
            scroll_x = caret_local_x - inner_w + 8.0 * s;
        } else if caret_local_x - scroll_x < 0.0 {
            scroll_x = (caret_local_x - 4.0 * s).max(0.0);
        }
        if sh.width <= inner_w {
            scroll_x = 0.0;
        }
        ui.input_mut(id).scroll_x = scroll_x;
    } else {
        ui.input_mut(id).scroll_x = 0.0;
        scroll_x = 0.0;
    }

    dl.with_clip(x + pad_x, y + 1.0, inner_w, (h - 2.0).max(1.0), |dl| {
        if display_text.is_empty() {
            text.draw_text(
                dl,
                placeholder,
                x + pad_x,
                text_y,
                FontRole::InterRegular,
                font_px,
                line_h,
                theme.text_muted.mul_alpha(0.75 * alpha),
                None,
                None,
            );
        } else {
            if let (Some((sa, sb)), Some(sh)) = (sel_bytes, shaped.as_ref()) {
                let x0 = x + pad_x - scroll_x + sh.caret_x_for_byte_index(sa);
                let x1 = x + pad_x - scroll_x + sh.caret_x_for_byte_index(sb);
                if x1 > x0 {
                    dl.push_round_rect(
                        x0,
                        text_y + 1.0,
                        x1 - x0,
                        line_h - 2.0,
                        2.0 * s,
                        palette::accent_connecting().with_alpha(0.35 * alpha),
                    );
                }
            }
            text.draw_text(
                dl,
                &display_text,
                x + pad_x - scroll_x,
                text_y,
                FontRole::InterRegular,
                font_px,
                line_h,
                theme.text_primary.mul_alpha(alpha),
                None,
                None,
            );
        }

        if focused {
            let blink_on = (ui.caret_blink_sec * 2.0).fract() < 0.60;
            if blink_on {
                let cx = x + pad_x - scroll_x
                    + shaped
                        .as_ref()
                        .map(|sh| sh.caret_x_for_byte_index(caret_byte))
                        .unwrap_or(0.0);
                dl.push_round_rect(
                    cx,
                    text_y + 1.5 * s,
                    (1.3 * s).max(1.0),
                    (line_h - 3.0 * s).max(8.0),
                    0.5,
                    theme.text_primary.mul_alpha(0.95 * alpha),
                );
            }
        }
    });

    let clip = dl.current_clip().map(|[cx, cy, cw, ch]| [cx as f32, cy as f32, cw as f32, ch as f32]);
    ui.push_hit_clipped(x, y, w, h, UiAction::FocusInput(id), CursorKind::Text, clip, None);
}

/// Vertical drum-roll animated metric text (`RollingMetricText`).
#[allow(clippy::too_many_arguments)]
pub fn draw_rolling_metric(
    dl: &mut DrawList,
    text: &mut TextEngine,
    ui: &mut UiWidgetState,
    key: &str,
    x: f32,
    y: f32,
    numeric_value: f32,
    display_text: &str,
    role: FontRole,
    font_size_px: f32,
    color: UiColor,
    theme: &UiTheme,
) -> (f32, f32) {
    let k = widget_key(key);
    let dt = ui.last_dt;
    let state = ui.rolling_metrics.entry(k).or_default();
    let animating = state.update(numeric_value, display_text, dt);
    let p = state.progress;
    let going_up = state.going_up;
    let prev = state.prev_text.clone();
    let curr = state.curr_text.clone();
    if animating {
        ui.any_animating = true;
    }

    let line_h = font_size_px * 1.22;
    let (cw, ch) = text.measure_text(&curr, role, font_size_px, line_h, None);
    let (pw, _) = if p < 0.999 {
        text.measure_text(&prev, role, font_size_px, line_h, None)
    } else {
        (cw, ch)
    };
    let clip_w = cw.max(pw) + 4.0;
    let clip_h = line_h.max(ch);

    if p >= 0.999 {
        draw_text_shadowed(dl, text, &curr, x, y, role, font_size_px, line_h, color, None, theme);
        return (cw, clip_h);
    }

    let eased = 1.0 - (1.0 - p).powi(3);
    let enter_dir = if going_up { 1.0 } else { -1.0 };
    let slide_dist = clip_h * 0.85;
    let in_y = y + slide_dist * enter_dir * (1.0 - eased);
    let out_y = y - slide_dist * enter_dir * eased;
    let in_a = (p * 1.35).clamp(0.0, 1.0);
    let out_a = (1.0 - p * 1.45).clamp(0.0, 1.0);

    dl.with_clip(x - 1.0, y - 1.0, clip_w + 2.0, clip_h + 2.0, |dl| {
        if out_a > 0.01 {
            draw_text_shadowed(dl, text, &prev, x, out_y, role, font_size_px, line_h, color.mul_alpha(out_a), None, theme);
        }
        if in_a > 0.01 {
            draw_text_shadowed(dl, text, &curr, x, in_y, role, font_size_px, line_h, color.mul_alpha(in_a), None, theme);
        }
    });
    (cw, clip_h)
}

/// Smooth cubic-Bezier / Catmull-Rom download & upload sparkline chart (`SparklineChart`).
#[allow(clippy::too_many_arguments)]
pub fn draw_sparkline(
    dl: &mut DrawList,
    ui: &mut UiWidgetState,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    history: &[TrafficSample],
    connected: bool,
    accent_down: UiColor,
    accent_up: UiColor,
    theme: &UiTheme,
) {
    let s = theme.scale;
    let alpha = ui.alpha_mul;

    // Faint reference grid hairlines.
    for row in 1..3 {
        let gy = y + h * (row as f32 / 3.0);
        dl.push_line(x, gy, x + w, gy, (0.7 * s).max(0.7), UiColor::WHITE.with_alpha(0.06 * alpha));
    }

    let raw_max = history
        .iter()
        .map(|it| it.down_mbps.max(it.up_mbps))
        .fold(1.0_f32, f32::max)
        .max(2.0);
    let target_max = if connected { raw_max * 1.18 } else { 10.0 };
    ui.sparkline_max_smooth += (target_max - ui.sparkline_max_smooth) * (1.0 - (-ui.last_dt * 4.5).exp());
    let max_v = ui.sparkline_max_smooth.max(2.0);

    let downs: Vec<f32> = if history.len() >= 2 {
        history.iter().map(|it| if connected { it.down_mbps } else { 0.0 }).collect()
    } else {
        vec![0.0; 24]
    };
    let ups: Vec<f32> = if history.len() >= 2 {
        history.iter().map(|it| if connected { it.up_mbps } else { 0.0 }).collect()
    } else {
        vec![0.0; 24]
    };

    let pad_top = 4.0 * s;
    let pad_bot = 3.0 * s;
    let ch = (h - pad_top - pad_bot).max(8.0);
    let cy = y + pad_top;

    let up_alpha = if connected { 0.72 } else { 0.25 } * alpha;
    let down_alpha = if connected { 0.96 } else { 0.30 } * alpha;

    dl.with_clip(x, y, w, h, |dl| {
        dl.push_smooth_sparkline(
            x,
            cy,
            w,
            ch,
            &ups,
            Some(max_v),
            (1.5 * s).max(1.2),
            accent_up.with_alpha(up_alpha),
            accent_up.with_alpha(0.14 * up_alpha),
            UiColor::TRANSPARENT,
        );
        dl.push_smooth_sparkline(
            x,
            cy,
            w,
            ch,
            &downs,
            Some(max_v),
            (2.0 * s).max(1.5),
            accent_down.with_alpha(down_alpha),
            accent_down.with_alpha(0.24 * down_alpha),
            UiColor::TRANSPARENT,
        );
    });

    if connected && !downs.is_empty() {
        let last_v = (*downs.last().unwrap_or(&0.0) / max_v).clamp(0.0, 1.0);
        let dot_y = cy + ch - last_v * ch;
        dl.push_circle(x + w - 2.0 * s, dot_y, 3.2 * s, accent_down.with_alpha(0.95 * alpha));
        dl.push_circle(x + w - 2.0 * s, dot_y, 6.5 * s, accent_down.with_alpha(0.25 * alpha));
    }
}

/// Thin translucent scrollbar indicator rendered along the right edge of a clipped scroll view.
pub fn draw_scrollbar(
    dl: &mut DrawList,
    ui: &UiWidgetState,
    id: ScrollId,
    x: f32,
    y: f32,
    h: f32,
    theme: &UiTheme,
) {
    let Some(st) = ui.scrolls.get(&id) else {
        return;
    };
    let s = theme.scale;
    let Some((thumb_off, thumb_h)) =
        scrollbar_thumb_geometry(st.viewport_h, st.content_h, st.offset, st.max_offset, h, s)
    else {
        return;
    };
    let bar_w = (3.0 * s).max(2.5);
    let thumb_y = y + thumb_off;
    dl.push_round_rect(x, y, bar_w, h, bar_w * 0.5, UiColor::WHITE.with_alpha(0.05 * ui.alpha_mul));
    dl.push_round_rect(x, thumb_y, bar_w, thumb_h, bar_w * 0.5, UiColor::WHITE.with_alpha(0.28 * ui.alpha_mul));
}

/// Computes `(thumb_offset_y, thumb_h)` for a scrollbar track of height `h`.
///
/// Returns `None` when nothing should be drawn. Never panics: the minimum thumb length
/// is capped to the track height (tracks can be tiny during drawer open/close animations).
pub fn scrollbar_thumb_geometry(
    viewport_h: f32,
    content_h: f32,
    offset: f32,
    max_offset: f32,
    h: f32,
    s: f32,
) -> Option<(f32, f32)> {
    if !(h > 1.0) || !(max_offset > 1.0) || !(content_h > 1.0) || !viewport_h.is_finite() {
        return None;
    }
    let min_thumb = (22.0 * s).min(h);
    let thumb_h = ((viewport_h / content_h) * h).clamp(min_thumb, h);
    let frac = (offset / max_offset).clamp(0.0, 1.0);
    let frac = if frac.is_nan() { 0.0 } else { frac };
    Some(((h - thumb_h) * frac, thumb_h))
}

/// Vector icon glyph for the left navigation rail (`NavGlyph`).
pub fn draw_nav_glyph(
    dl: &mut DrawList,
    tab: AstatTab,
    cx: f32,
    cy: f32,
    color: UiColor,
    scale: f32,
) {
    let s = scale.max(0.5);
    let sw = (1.65 * s).max(1.2);
    match tab {
        AstatTab::Home => {
            // Clean house outline + door notch.
            let w = 13.0 * s;
            let hw = w * 0.5;
            dl.push_line(cx - hw - 1.0 * s, cy - 0.5 * s, cx, cy - 7.5 * s, sw, color);
            dl.push_line(cx, cy - 7.5 * s, cx + hw + 1.0 * s, cy - 0.5 * s, sw, color);
            dl.push_line(cx - hw + 1.0 * s, cy - 1.2 * s, cx - hw + 1.0 * s, cy + 6.5 * s, sw, color);
            dl.push_line(cx + hw - 1.0 * s, cy - 1.2 * s, cx + hw - 1.0 * s, cy + 6.5 * s, sw, color);
            dl.push_line(cx - hw + 1.0 * s, cy + 6.5 * s, cx + hw - 1.0 * s, cy + 6.5 * s, sw, color);
        }
        AstatTab::Servers => {
            // Globe circles & equator.
            let r = 7.2 * s;
            dl.push_circle_stroke(cx, cy, r, sw, color);
            dl.push_line(cx - r, cy, cx + r, cy, sw * 0.85, color);
            dl.push_line(cx, cy - r, cx, cy + r, sw * 0.85, color);
            dl.push_circle_stroke(cx, cy, r * 0.52, sw * 0.72, color.mul_alpha(0.65));
        }
        AstatTab::Bypass => {
            // Split routing arrows / shield pulse.
            let r = 6.5 * s;
            dl.push_line(cx - r, cy + 3.0 * s, cx - 1.5 * s, cy + 3.0 * s, sw, color);
            dl.push_line(cx - 1.5 * s, cy + 3.0 * s, cx + 2.0 * s, cy - 3.5 * s, sw, color);
            dl.push_line(cx + 2.0 * s, cy - 3.5 * s, cx + r, cy - 3.5 * s, sw, color);
            dl.push_line(cx + r - 2.6 * s, cy - 6.0 * s, cx + r, cy - 3.5 * s, sw, color);
            dl.push_line(cx + r - 2.6 * s, cy - 1.0 * s, cx + r, cy - 3.5 * s, sw, color);
            dl.push_line(cx - r, cy - 3.0 * s, cx - 2.0 * s, cy - 3.0 * s, sw * 0.8, color.mul_alpha(0.55));
        }
        AstatTab::Settings => {
            // Gear ring + inner axle + 6 teeth.
            let r = 5.4 * s;
            dl.push_circle_stroke(cx, cy, r, sw, color);
            dl.push_circle_stroke(cx, cy, 2.2 * s, sw * 0.9, color);
            for i in 0..6 {
                let ang = i as f32 * PI / 3.0;
                let (sn, cs) = ang.sin_cos();
                dl.push_line(
                    cx + cs * (r + 0.6 * s),
                    cy + sn * (r + 0.6 * s),
                    cx + cs * (r + 2.9 * s),
                    cy + sn * (r + 2.9 * s),
                    sw,
                    color,
                );
            }
        }
    }
}

/// Power button glyph inside the Connect Lens orb (`PowerOpticalGlyph`).
pub fn draw_power_glyph(
    dl: &mut DrawList,
    cx: f32,
    cy: f32,
    connected: bool,
    connecting: bool,
    time_sec: f32,
    color: UiColor,
    scale: f32,
) {
    let s = scale.max(0.5);
    let sw = (2.3 * s).max(1.8);
    let r = 11.2 * s;
    let start_rad = if connecting {
        (time_sec * 1.45) % (PI * 2.0)
    } else {
        (-52.0_f32).to_radians()
    };
    let sweep_rad = if connecting {
        210.0_f32.to_radians()
    } else {
        284.0_f32.to_radians()
    };
    dl.push_arc(
        cx,
        cy,
        r,
        sw,
        start_rad,
        sweep_rad,
        true,
        color.mul_alpha(if connected { 1.0 } else { 0.92 }),
    );
    if !connecting {
        dl.push_line(cx, cy - r * 1.12, cx, cy - r * 0.08, sw, color);
    }
}

/// Window minimize (`—`) or close (`×`) glyph.
pub fn draw_close_glyph(
    dl: &mut DrawList,
    cx: f32,
    cy: f32,
    is_close: bool,
    color: UiColor,
    scale: f32,
) {
    let s = scale.max(0.5);
    let h = 5.0 * s;
    let sw = (1.45 * s).max(1.2);
    if is_close {
        dl.push_line(cx - h, cy - h, cx + h, cy + h, sw, color);
        dl.push_line(cx + h, cy - h, cx - h, cy + h, sw, color);
    } else {
        dl.push_line(cx - h, cy, cx + h, cy, sw, color);
    }
}

#[inline]
fn lerp_color(a: UiColor, b: UiColor, t: f32) -> UiColor {
    let k = t.clamp(0.0, 1.0);
    UiColor::new(
        a.r + (b.r - a.r) * k,
        a.g + (b.g - a.g) * k,
        a.b + (b.b - a.b) * k,
        a.a + (b.a - a.a) * k,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrollbar_never_panics_on_tiny_animating_track() {
        // Drawer list starts at 20dp * 1.5 = 30px while content overflows: used to panic
        // with `clamp(min = 33.0, max = 30.0)`.
        let s = 1.5;
        let h = 20.0 * s;
        let (off, th) = scrollbar_thumb_geometry(h, 600.0, 40.0, 570.0, h, s).expect("visible");
        assert!(th <= h && th > 0.0);
        assert!(off >= 0.0 && off + th <= h + 0.001);

        // Every DPI scale with a 20dp track (22dp min thumb > 20dp).
        for s in [1.0_f32, 1.25, 1.5, 1.75, 2.0, 3.0] {
            let h = 20.0 * s;
            assert!(scrollbar_thumb_geometry(h * 0.5, h * 10.0, h, h * 9.5, h, s).is_some());
        }
    }

    #[test]
    fn scrollbar_hidden_for_degenerate_inputs() {
        assert!(scrollbar_thumb_geometry(100.0, 500.0, 0.0, 400.0, 0.5, 1.5).is_none());
        assert!(scrollbar_thumb_geometry(100.0, 500.0, 0.0, 400.0, f32::NAN, 1.5).is_none());
        assert!(scrollbar_thumb_geometry(100.0, 100.0, 0.0, 0.0, 100.0, 1.5).is_none());
        let (off, th) = scrollbar_thumb_geometry(100.0, 400.0, 300.0, 300.0, 100.0, 1.0).unwrap();
        assert!((th - 25.0).abs() < 0.01);
        assert!((off - 75.0).abs() < 0.01);
    }
}
