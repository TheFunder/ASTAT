//! Crisp DPI-independent vector country flags ported 1:1 from `CountryFlags.kt`.

use crate::text::{FontRole, TextEngine};
use crate::ui_quads::{DrawList, UiColor};

const KNOWN_FLAGS: &[&str] = &[
    "NL", "DE", "FI", "SE", "GB", "UK", "PL", "FR", "CH", "US", "JP", "SG", "TR", "KZ", "RU",
    "AT", "CZ", "EE", "LV", "LT", "NO", "IT", "ES", "CA", "HK", "KR", "UA", "MD", "IN", "BR",
    "AU", "AE", "RO", "BG", "RS", "IL", "TH", "VN", "ID", "BY", "GE", "AM", "UZ", "HU", "IE",
    "PT", "BE",
];

/// Returns `true` if `code` has a bundled vector flag recipe.
pub fn is_known_flag(country_code: &str) -> bool {
    let upper = country_code.trim().to_ascii_uppercase();
    KNOWN_FLAGS.contains(&upper.as_str())
}

/// Formats storage/traffic in GB or TB (matching `formatDataGb` in `CountryFlags.kt`).
pub fn format_data_gb(gb: f32) -> String {
    let safe = gb.max(0.0);
    if safe >= 1000.0 {
        format!("{:.2} ТБ", safe / 1024.0)
    } else {
        format!("{:.1} ГБ", safe)
    }
}

/// Formats subscription quota string (matching `formatQuotaLabel` in `CountryFlags.kt`).
pub fn format_quota_label(used_gb: f32, total_gb: f32) -> String {
    if total_gb > 0.0 {
        format!("{} / {}", format_data_gb(used_gb), format_data_gb(total_gb))
    } else {
        format!("{} · безлимит", format_data_gb(used_gb))
    }
}

/// Renders a crisp vector country flag badge using `DrawList` primitives inside `[x, y, w, h]`.
#[allow(clippy::too_many_arguments)]
pub fn draw_flag_badge(
    dl: &mut DrawList,
    text: &mut TextEngine,
    country_code: &str,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    scale: f32,
) {
    let s = scale.max(0.5);
    let r = 3.5 * s;
    let upper = country_code.trim().to_ascii_uppercase();
    let cc = if upper == "UK" { "GB" } else { upper.as_str() };
    let border_col = UiColor::WHITE.with_alpha(0.22);
    let border_w = (0.65 * s).max(0.75);

    if !KNOWN_FLAGS.contains(&cc) {
        dl.push_round_rect(x, y, w, h, r, UiColor::WHITE.with_alpha(0.11));
        dl.push_stroke_rect(x, y, w, h, r, border_w, border_col);
        let label: String = if cc.is_empty() {
            "—".to_string()
        } else {
            cc.chars().take(2).collect()
        };
        let font_px = (8.0 * s).max(7.0);
        let (tw, th) = text.measure_text(&label, FontRole::JetBrainsMonoMedium, font_px, font_px * 1.15, None);
        text.draw_text(
            dl,
            &label,
            x + (w - tw) * 0.5,
            y + (h - th) * 0.5,
            FontRole::JetBrainsMonoMedium,
            font_px,
            font_px * 1.15,
            UiColor::rgb_hex(0xF6F9FE),
            None,
            None,
        );
        return;
    }

    dl.with_clip(x, y, w, h, |dl| {
        let h_stripes = |dl: &mut DrawList, c1: u32, c2: u32, c3: u32| {
            let s_h = h / 3.0;
            dl.push_round_rect_radii(x, y, w, s_h + 0.6, [r, r, 0.0, 0.0], UiColor::rgb_hex(c1));
            dl.push_round_rect(x, y + s_h, w, s_h + 0.6, 0.0, UiColor::rgb_hex(c2));
            dl.push_round_rect_radii(x, y + s_h * 2.0, w, s_h + 0.6, [0.0, 0.0, r, r], UiColor::rgb_hex(c3));
        };
        let v_stripes = |dl: &mut DrawList, c1: u32, c2: u32, c3: u32| {
            let s_w = w / 3.0;
            dl.push_round_rect_radii(x, y, s_w + 0.6, h, [r, 0.0, 0.0, r], UiColor::rgb_hex(c1));
            dl.push_round_rect(x + s_w, y, s_w + 0.6, h, 0.0, UiColor::rgb_hex(c2));
            dl.push_round_rect_radii(x + s_w * 2.0, y, s_w + 0.6, h, [0.0, r, r, 0.0], UiColor::rgb_hex(c3));
        };
        let bg = |dl: &mut DrawList, c: u32| {
            dl.push_round_rect(x, y, w, h, r, UiColor::rgb_hex(c));
        };
        let rect = |dl: &mut DrawList, rx: f32, ry: f32, rw: f32, rh: f32, c: u32| {
            dl.push_round_rect(x + rx, y + ry, rw, rh, 0.0, UiColor::rgb_hex(c));
        };
        let circle = |dl: &mut DrawList, cx: f32, cy: f32, rad: f32, c: u32| {
            dl.push_circle(x + cx, y + cy, rad, UiColor::rgb_hex(c));
        };

        match cc {
            "NL" => h_stripes(dl, 0xAE1C28, 0xF7F7F7, 0x21468B),
            "DE" => h_stripes(dl, 0x151515, 0xDD0000, 0xFFCE00),
            "RU" => h_stripes(dl, 0xF7F7F7, 0x0039A6, 0xD52B1E),
            "AT" => h_stripes(dl, 0xED2939, 0xF7F7F7, 0xED2939),
            "EE" => h_stripes(dl, 0x0072CE, 0x141414, 0xF7F7F7),
            "LV" => {
                bg(dl, 0x9E3039);
                rect(dl, 0.0, h * 0.40, w, h * 0.20, 0xF7F7F7);
            }
            "LT" => h_stripes(dl, 0xFDB913, 0x006A44, 0xC1272D),
            "HU" => h_stripes(dl, 0xCD2A3E, 0xF7F7F7, 0x436F4D),
            "BG" => h_stripes(dl, 0xF7F7F7, 0x00966E, 0xD62612),
            "RS" => h_stripes(dl, 0xC6363C, 0x0C4076, 0xF7F7F7),
            "AM" => h_stripes(dl, 0xD90012, 0x0033A0, 0xF2A800),
            "UZ" => h_stripes(dl, 0x0099B5, 0xF7F7F7, 0x1EB53A),
            "FR" => v_stripes(dl, 0x002395, 0xF7F7F7, 0xED2939),
            "IT" => v_stripes(dl, 0x009246, 0xF7F7F7, 0xCE2B37),
            "MD" => v_stripes(dl, 0x0046AE, 0xFFD200, 0xCC092F),
            "RO" => v_stripes(dl, 0x002B7F, 0xFCD116, 0xCE1126),
            "BE" => v_stripes(dl, 0x151515, 0xFDDA24, 0xEF3340),
            "IE" => v_stripes(dl, 0x169B62, 0xF7F7F7, 0xFF883E),
            "PL" => {
                dl.push_round_rect_radii(x, y, w, h * 0.5 + 0.6, [r, r, 0.0, 0.0], UiColor::rgb_hex(0xF7F7F7));
                dl.push_round_rect_radii(x, y + h * 0.5, w, h * 0.5 + 0.6, [0.0, 0.0, r, r], UiColor::rgb_hex(0xDC143C));
            }
            "UA" => {
                dl.push_round_rect_radii(x, y, w, h * 0.5 + 0.6, [r, r, 0.0, 0.0], UiColor::rgb_hex(0x005BBB));
                dl.push_round_rect_radii(x, y + h * 0.5, w, h * 0.5 + 0.6, [0.0, 0.0, r, r], UiColor::rgb_hex(0xFFD500));
            }
            "ID" => {
                dl.push_round_rect_radii(x, y, w, h * 0.5 + 0.6, [r, r, 0.0, 0.0], UiColor::rgb_hex(0xCE1126));
                dl.push_round_rect_radii(x, y + h * 0.5, w, h * 0.5 + 0.6, [0.0, 0.0, r, r], UiColor::rgb_hex(0xF7F7F7));
            }
            "FI" => {
                bg(dl, 0xF7F7F7);
                rect(dl, w * 0.28, 0.0, w * 0.17, h, 0x003580);
                rect(dl, 0.0, h * 0.37, w, h * 0.26, 0x003580);
            }
            "SE" => {
                bg(dl, 0x006AA7);
                rect(dl, w * 0.28, 0.0, w * 0.16, h, 0xFECC00);
                rect(dl, 0.0, h * 0.39, w, h * 0.22, 0xFECC00);
            }
            "NO" => {
                bg(dl, 0xBA0C2F);
                rect(dl, w * 0.26, 0.0, w * 0.22, h, 0xF7F7F7);
                rect(dl, 0.0, h * 0.34, w, h * 0.32, 0xF7F7F7);
                rect(dl, w * 0.31, 0.0, w * 0.12, h, 0x00205B);
                rect(dl, 0.0, h * 0.41, w, h * 0.18, 0x00205B);
            }
            "CH" => {
                bg(dl, 0xD52B1E);
                rect(dl, w * 0.42, h * 0.20, w * 0.16, h * 0.60, 0xF7F7F7);
                rect(dl, w * 0.29, h * 0.38, w * 0.42, h * 0.24, 0xF7F7F7);
            }
            "GB" => {
                bg(dl, 0x012169);
                dl.push_line(x, y, x + w, y + h, h * 0.24, UiColor::rgb_hex(0xF7F7F7));
                dl.push_line(x + w, y, x, y + h, h * 0.24, UiColor::rgb_hex(0xF7F7F7));
                dl.push_line(x, y, x + w, y + h, h * 0.10, UiColor::rgb_hex(0xC8102E));
                dl.push_line(x + w, y, x, y + h, h * 0.10, UiColor::rgb_hex(0xC8102E));
                rect(dl, w * 0.40, 0.0, w * 0.20, h, 0xF7F7F7);
                rect(dl, 0.0, h * 0.35, w, h * 0.30, 0xF7F7F7);
                rect(dl, w * 0.44, 0.0, w * 0.12, h, 0xC8102E);
                rect(dl, 0.0, h * 0.41, w, h * 0.18, 0xC8102E);
            }
            "CZ" => {
                dl.push_round_rect_radii(x, y, w, h * 0.5 + 0.6, [r, r, 0.0, 0.0], UiColor::rgb_hex(0xF7F7F7));
                dl.push_round_rect_radii(x, y + h * 0.5, w, h * 0.5 + 0.6, [0.0, 0.0, r, r], UiColor::rgb_hex(0xD7141A));
                // Crisp horizontal scanline triangle for chevron `(0,0) -> (0.48w, 0.5h) -> (0, h)`.
                let rows = (h.ceil() as i32).max(2);
                let tri_col = UiColor::rgb_hex(0x11457E);
                for row in 0..rows {
                    let frac = (row as f32 + 0.5) / rows as f32;
                    let tw = w * 0.48 * (1.0 - (frac - 0.5).abs() * 2.0).max(0.0);
                    if tw > 0.2 {
                        dl.push_round_rect(x, y + row as f32, tw, 1.3, 0.0, tri_col);
                    }
                }
            }
            "ES" => {
                dl.push_round_rect_radii(x, y, w, h * 0.25 + 0.6, [r, r, 0.0, 0.0], UiColor::rgb_hex(0xAA151B));
                rect(dl, 0.0, h * 0.25, w, h * 0.50 + 0.6, 0xF1BF00);
                dl.push_round_rect_radii(x, y + h * 0.75, w, h * 0.25 + 0.6, [0.0, 0.0, r, r], UiColor::rgb_hex(0xAA151B));
            }
            "US" => {
                bg(dl, 0xF7F7F7);
                let sh = h / 7.0;
                for i in 0..7 {
                    if i % 2 == 0 {
                        rect(dl, 0.0, i as f32 * sh, w, sh + 0.5, 0xB22234);
                    }
                }
                dl.push_round_rect_radii(x, y, w * 0.44, h * 0.56, [r, 0.0, 0.0, 0.0], UiColor::rgb_hex(0x3C3B6E));
                for rr in 0..3 {
                    for cc_idx in 0..3 {
                        circle(
                            dl,
                            w * (0.09 + cc_idx as f32 * 0.13),
                            h * (0.14 + rr as f32 * 0.14),
                            h * 0.045,
                            0xF7F7F7,
                        );
                    }
                }
            }
            "JP" => {
                bg(dl, 0xF7F7F7);
                circle(dl, w * 0.5, h * 0.5, h * 0.30, 0xBC002D);
            }
            "KR" => {
                bg(dl, 0xF7F7F7);
                let rad = h * 0.24;
                // Upper red semicircle, lower blue semicircle.
                let rows = (rad * 2.0).ceil() as i32;
                let cy = y + h * 0.5;
                let cx = x + w * 0.5;
                for i in 0..rows {
                    let dy = -rad + (i as f32 + 0.5);
                    if dy.abs() <= rad {
                        let hw = (rad * rad - dy * dy).max(0.0).sqrt();
                        let col = if dy < 0.0 { 0xCD2E3A } else { 0x0047A0 };
                        dl.push_round_rect(cx - hw, cy + dy - 0.5, hw * 2.0, 1.3, 0.0, UiColor::rgb_hex(col));
                    }
                }
            }
            "SG" => {
                dl.push_round_rect_radii(x, y, w, h * 0.5 + 0.6, [r, r, 0.0, 0.0], UiColor::rgb_hex(0xEF3340));
                dl.push_round_rect_radii(x, y + h * 0.5, w, h * 0.5 + 0.6, [0.0, 0.0, r, r], UiColor::rgb_hex(0xF7F7F7));
                circle(dl, w * 0.22, h * 0.25, h * 0.16, 0xF7F7F7);
                circle(dl, w * 0.27, h * 0.25, h * 0.14, 0xEF3340);
            }
            "TR" => {
                bg(dl, 0xE30A17);
                circle(dl, w * 0.36, h * 0.5, h * 0.25, 0xF7F7F7);
                circle(dl, w * 0.41, h * 0.5, h * 0.20, 0xE30A17);
                circle(dl, w * 0.59, h * 0.5, h * 0.08, 0xF7F7F7);
            }
            "KZ" => {
                bg(dl, 0x00AFCA);
                circle(dl, w * 0.5, h * 0.48, h * 0.22, 0xFEC50C);
                rect(dl, w * 0.06, 0.0, w * 0.06, h, 0xFEC50C);
            }
            "CA" => {
                dl.push_round_rect_radii(x, y, w * 0.25, h, [r, 0.0, 0.0, r], UiColor::rgb_hex(0xD80621));
                rect(dl, w * 0.25, 0.0, w * 0.50, h, 0xF7F7F7);
                dl.push_round_rect_radii(x + w * 0.75, y, w * 0.25, h, [0.0, r, r, 0.0], UiColor::rgb_hex(0xD80621));
                circle(dl, w * 0.5, h * 0.5, h * 0.18, 0xD80621);
            }
            "HK" => {
                bg(dl, 0xDE2910);
                circle(dl, w * 0.5, h * 0.5, h * 0.20, 0xF7F7F7);
                circle(dl, w * 0.5, h * 0.5, h * 0.06, 0xDE2910);
            }
            "IN" => {
                h_stripes(dl, 0xFF9933, 0xF7F7F7, 0x138808);
                circle(dl, w * 0.5, h * 0.5, h * 0.13, 0x000080);
                circle(dl, w * 0.5, h * 0.5, h * 0.08, 0xF7F7F7);
            }
            "BR" => {
                bg(dl, 0x009B3A);
                let top = h * 0.14;
                let bot = h * 0.86;
                let mid_y = h * 0.5;
                let half_h = (bot - top) * 0.5;
                let half_w = w * 0.36;
                let rows = (h.ceil() as i32).max(2);
                let dia_col = UiColor::rgb_hex(0xFEDF00);
                for row in 0..rows {
                    let py = row as f32 + 0.5;
                    if py >= top && py <= bot {
                        let hw = half_w * (1.0 - (py - mid_y).abs() / half_h).max(0.0);
                        if hw > 0.2 {
                            dl.push_round_rect(x + w * 0.5 - hw, y + row as f32, hw * 2.0, 1.3, 0.0, dia_col);
                        }
                    }
                }
                circle(dl, w * 0.5, h * 0.5, h * 0.21, 0x002776);
            }
            "PT" => {
                dl.push_round_rect_radii(x, y, w * 0.40, h, [r, 0.0, 0.0, r], UiColor::rgb_hex(0x006600));
                dl.push_round_rect_radii(x + w * 0.40, y, w * 0.60, h, [0.0, r, r, 0.0], UiColor::rgb_hex(0xFF0000));
                circle(dl, w * 0.40, h * 0.5, h * 0.18, 0xFFCC00);
            }
            "TH" => {
                bg(dl, 0xA51931);
                rect(dl, 0.0, h * 0.17, w, h * 0.66, 0xF4F5F8);
                rect(dl, 0.0, h * 0.33, w, h * 0.34, 0x2D2A4A);
            }
            "VN" => {
                bg(dl, 0xDA251D);
                circle(dl, w * 0.5, h * 0.5, h * 0.22, 0xFFFF00);
            }
            "AE" => {
                h_stripes(dl, 0x00732F, 0xF7F7F7, 0x151515);
                dl.push_round_rect_radii(x, y, w * 0.25, h, [r, 0.0, 0.0, r], UiColor::rgb_hex(0xFF0000));
            }
            "IL" => {
                bg(dl, 0xF7F7F7);
                rect(dl, 0.0, h * 0.12, w, h * 0.15, 0x0038B8);
                rect(dl, 0.0, h * 0.73, w, h * 0.15, 0x0038B8);
                circle(dl, w * 0.5, h * 0.5, h * 0.16, 0x0038B8);
                circle(dl, w * 0.5, h * 0.5, h * 0.10, 0xF7F7F7);
            }
            "BY" => {
                dl.push_round_rect_radii(x, y, w, h * 0.67, [r, r, 0.0, 0.0], UiColor::rgb_hex(0xD22730));
                dl.push_round_rect_radii(x, y + h * 0.67, w, h * 0.33, [0.0, 0.0, r, r], UiColor::rgb_hex(0x009739));
                dl.push_round_rect_radii(x, y, w * 0.14, h, [r, 0.0, 0.0, r], UiColor::rgb_hex(0xF7F7F7));
            }
            "GE" => {
                bg(dl, 0xF7F7F7);
                rect(dl, w * 0.42, 0.0, w * 0.16, h, 0xFF0000);
                rect(dl, 0.0, h * 0.38, w, h * 0.24, 0xFF0000);
            }
            "AU" => {
                bg(dl, 0x00008B);
                rect(dl, w * 0.18, 0.0, w * 0.08, h * 0.5, 0xF7F7F7);
                rect(dl, 0.0, h * 0.19, w * 0.44, h * 0.12, 0xF7F7F7);
                rect(dl, w * 0.20, 0.0, w * 0.04, h * 0.5, 0xFF0000);
                rect(dl, 0.0, h * 0.22, w * 0.44, h * 0.06, 0xFF0000);
                circle(dl, w * 0.72, h * 0.32, h * 0.09, 0xF7F7F7);
                circle(dl, w * 0.76, h * 0.68, h * 0.08, 0xF7F7F7);
            }
            _ => {}
        }
    });

    dl.push_stroke_rect(x, y, w, h, r, border_w, border_col);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_lookup_and_quota_formatting() {
        assert!(is_known_flag("NL"));
        assert!(is_known_flag("uk"));
        assert!(is_known_flag("de"));
        assert!(!is_known_flag("ZZ"));
        assert_eq!(format_data_gb(12.34), "12.3 ГБ");
        assert_eq!(format_data_gb(2048.0), "2.00 ТБ");
        assert_eq!(format_quota_label(5.0, 0.0), "5.0 ГБ · безлимит");
        assert_eq!(format_quota_label(5.0, 100.0), "5.0 ГБ / 100.0 ГБ");
    }
}
