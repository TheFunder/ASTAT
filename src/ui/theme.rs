//! Visual tokens, palette, and `taffy`-backed pixel-snapped desktop bento layout.
//!
//! Mirrors `Theme.kt` and `LiquidVpnScreen.kt` from `astat-liquid-poc` 1:1.

use taffy::prelude::*;

use crate::model::AstatTab;
use crate::scene::GlassRect;
use crate::ui_quads::UiColor;

/// Exact color palette from `LiquidPalette` in `Theme.kt`.
pub mod palette {
    use crate::ui_quads::UiColor;

    pub const VOID: u32 = 0x040508;
    pub const TEXT_PRIMARY: u32 = 0xF6F9FE;
    pub const TEXT_SECONDARY: u32 = 0xE0E7F3;
    pub const TEXT_MUTED: u32 = 0xBAC7DB;
    pub const ACCENT_CONNECTED: u32 = 0x4BE8C0;
    pub const ACCENT_CONNECTING: u32 = 0x69AEFF;
    pub const ACCENT_WARN: u32 = 0xE9BA63;
    pub const ACCENT_DANGER: u32 = 0xEA747E;
    pub const ACCENT_IDLE: u32 = 0xDEE4F0;
    pub const ACCENT_WEBRTC: u32 = 0x5AE2E2;
    pub const SPARK_DOWN: u32 = 0x42CFA8;
    pub const SPARK_UP: u32 = 0x6AA4E8;
    pub const OBSIDIAN_CARD_BG: u32 = 0x05080F;
    pub const SHADOW_RGB: u32 = 0x02040A;

    #[inline]
    pub fn void() -> UiColor {
        UiColor::rgb_hex(VOID)
    }

    #[inline]
    pub fn text_primary() -> UiColor {
        UiColor::rgb_hex(TEXT_PRIMARY)
    }

    #[inline]
    pub fn text_secondary() -> UiColor {
        UiColor::rgb_hex(TEXT_SECONDARY)
    }

    #[inline]
    pub fn text_muted() -> UiColor {
        UiColor::rgb_hex(TEXT_MUTED)
    }

    #[inline]
    pub fn hairline() -> UiColor {
        UiColor::argb_hex(0x22FFFFFF)
    }

    #[inline]
    pub fn accent_connected() -> UiColor {
        UiColor::rgb_hex(ACCENT_CONNECTED)
    }

    #[inline]
    pub fn accent_connecting() -> UiColor {
        UiColor::rgb_hex(ACCENT_CONNECTING)
    }

    #[inline]
    pub fn accent_warn() -> UiColor {
        UiColor::rgb_hex(ACCENT_WARN)
    }

    #[inline]
    pub fn accent_danger() -> UiColor {
        UiColor::rgb_hex(ACCENT_DANGER)
    }

    #[inline]
    pub fn accent_idle() -> UiColor {
        UiColor::rgb_hex(ACCENT_IDLE)
    }

    #[inline]
    pub fn accent_webrtc() -> UiColor {
        UiColor::rgb_hex(ACCENT_WEBRTC)
    }

    #[inline]
    pub fn spark_down() -> UiColor {
        UiColor::rgb_hex(SPARK_DOWN)
    }

    #[inline]
    pub fn spark_up() -> UiColor {
        UiColor::rgb_hex(SPARK_UP)
    }

    #[inline]
    pub fn text_shadow() -> UiColor {
        UiColor::argb_hex(0xB802040A)
    }
}

/// Subtle optical text shadow parameters matching `LiquidPalette.ClearTextShadow`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TextShadow {
    pub color: UiColor,
    pub offset_x_dp: f32,
    pub offset_y_dp: f32,
    pub blur_radius_dp: f32,
}

pub const CLEAR_TEXT_SHADOW: TextShadow = TextShadow {
    color: UiColor::new(2.0 / 255.0, 4.0 / 255.0, 10.0 / 255.0, 0xB8 as f32 / 255.0),
    offset_x_dp: 0.0,
    offset_y_dp: 1.2,
    blur_radius_dp: 5.0,
};

/// Active DPI-aware UI theme passed across all screens and widgets.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UiTheme {
    pub scale: f32,
    pub text_primary: UiColor,
    pub text_secondary: UiColor,
    pub text_muted: UiColor,
    pub hairline: UiColor,
    pub accent_connected: UiColor,
    pub accent_connecting: UiColor,
    pub accent_warn: UiColor,
    pub accent_danger: UiColor,
    pub accent_idle: UiColor,
    pub accent_webrtc: UiColor,
    pub text_shadow: TextShadow,
    pub outer_pad_dp: f32,
    pub top_bar_h_dp: f32,
    pub gap_dp: f32,
    pub rail_w_dp: f32,
    pub card_pad_dp: f32,
    pub font_brand_hero_sp: f32,
    pub font_title_sp: f32,
    pub font_body_sp: f32,
    pub font_small_sp: f32,
    pub font_mono_sp: f32,
    pub font_cap_sp: f32,
    pub font_tag_sp: f32,
    pub font_ping_sp: f32,
}

impl Default for UiTheme {
    fn default() -> Self {
        Self::new(1.0)
    }
}

impl UiTheme {
    pub fn new(scale: f32) -> Self {
        let s = scale.max(0.5);
        Self {
            scale: s,
            text_primary: palette::text_primary(),
            text_secondary: palette::text_secondary(),
            text_muted: palette::text_muted(),
            hairline: palette::hairline(),
            accent_connected: palette::accent_connected(),
            accent_connecting: palette::accent_connecting(),
            accent_warn: palette::accent_warn(),
            accent_danger: palette::accent_danger(),
            accent_idle: palette::accent_idle(),
            accent_webrtc: palette::accent_webrtc(),
            text_shadow: CLEAR_TEXT_SHADOW,
            outer_pad_dp: 26.0,
            top_bar_h_dp: 48.0,
            gap_dp: 16.0,
            rail_w_dp: 82.0,
            card_pad_dp: 22.0,
            font_brand_hero_sp: 27.0,
            font_title_sp: 18.0,
            font_body_sp: 13.0,
            font_small_sp: 11.2,
            font_mono_sp: 10.0,
            font_cap_sp: 9.8,
            font_tag_sp: 9.2,
            font_ping_sp: 35.0,
        }
    }

    #[inline]
    pub fn dp(&self, v: f32) -> f32 {
        (v * self.scale).round()
    }

    #[inline]
    pub fn dp_f(&self, v: f32) -> f32 {
        v * self.scale
    }

    #[inline]
    pub fn sp(&self, v: f32) -> f32 {
        (v * self.scale).max(6.0)
    }
}

/// Pixel-snapped layout geometry for the persistent rail and 3 bento cards of a tab.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct TabCards {
    pub nav_rail: GlassRect,
    pub c0: GlassRect,
    pub c1: GlassRect,
    pub c2: GlassRect,
    pub top_bar_h: f32,
    pub outer_pad: f32,
    pub gap: f32,
    pub stage_left: f32,
    pub stage_right: f32,
    pub stage_top: f32,
    pub stage_bottom: f32,
    pub stage_w: f32,
}

impl TabCards {
    pub fn lerp(a: Self, b: Self, t: f32) -> Self {
        Self {
            nav_rail: GlassRect::lerp(a.nav_rail, b.nav_rail, t),
            c0: GlassRect::lerp(a.c0, b.c0, t),
            c1: GlassRect::lerp(a.c1, b.c1, t),
            c2: GlassRect::lerp(a.c2, b.c2, t),
            top_bar_h: a.top_bar_h + (b.top_bar_h - a.top_bar_h) * t,
            outer_pad: a.outer_pad + (b.outer_pad - a.outer_pad) * t,
            gap: a.gap + (b.gap - a.gap) * t,
            stage_left: a.stage_left + (b.stage_left - a.stage_left) * t,
            stage_right: a.stage_right + (b.stage_right - a.stage_right) * t,
            stage_top: a.stage_top + (b.stage_top - a.stage_top) * t,
            stage_bottom: a.stage_bottom + (b.stage_bottom - a.stage_bottom) * t,
            stage_w: a.stage_w + (b.stage_w - a.stage_w) * t,
        }
    }
}

#[inline]
pub fn snap_px(v: f32) -> f32 {
    v.round()
}

/// Computes pixel-snapped desktop bento card layout for `tab` via `taffy` flexbox.
///
/// Proportions match `LiquidVpnScreen.kt` 1:1 (`navRail` 82dp, `outerPad` 26dp,
/// `topBarH` 48dp, `gap` 16dp, tab-specific card splits and corner radii).
pub fn compute_tab_cards(tab: AstatTab, width_px: f32, height_px: f32, scale: f32) -> TabCards {
    let s = scale.max(0.5);
    let w = width_px.max(1.0);
    let h = height_px.max(1.0);

    let outer_pad = snap_px(26.0 * s);
    let top_bar_h = snap_px(48.0 * s);
    let gap = snap_px(16.0 * s);
    let rail_w = snap_px(82.0 * s);
    let rail_top = top_bar_h + snap_px(10.0 * s);
    let rail_bottom = (h - outer_pad).max(rail_top + 120.0 * s);
    let stage_h = (rail_bottom - rail_top).max(120.0 * s);

    // Build outer shell via taffy: [nav_rail | gap | stage]
    let mut tree: TaffyTree<()> = TaffyTree::new();
    let nav_node = tree
        .new_leaf(Style {
            size: Size {
                width: length(rail_w),
                height: percent(1.0),
            },
            flex_shrink: 0.0,
            ..Default::default()
        })
        .ok();
    let stage_node = tree
        .new_leaf(Style {
            flex_grow: 1.0,
            min_size: Size {
                width: length(620.0 * s),
                height: percent(1.0),
            },
            ..Default::default()
        })
        .ok();

    let (nav_rect, stage_left, stage_right) = if let (Some(nn), Some(sn)) = (nav_node, stage_node) {
        let root_style = Style {
            display: Display::Flex,
            flex_direction: FlexDirection::Row,
            size: Size {
                width: length(w),
                height: length(stage_h),
            },
            padding: Rect {
                left: length(outer_pad),
                right: length(outer_pad),
                top: zero(),
                bottom: zero(),
            },
            gap: Size {
                width: length(gap),
                height: zero(),
            },
            ..Default::default()
        };
        if let Ok(root) = tree.new_with_children(root_style, &[nn, sn])
            && tree
                .compute_layout(
                    root,
                    Size {
                        width: AvailableSpace::Definite(w),
                        height: AvailableSpace::Definite(stage_h),
                    },
                )
                .is_ok()
            && let (Ok(nl), Ok(sl)) = (tree.layout(nn), tree.layout(sn))
        {
            let nav_l = snap_px(nl.location.x);
            let nav_r = snap_px(nl.location.x + nl.size.width);
            let st_l = snap_px(sl.location.x);
            let st_r = snap_px(w - outer_pad).max(st_l + 620.0 * s);
            (
                GlassRect::from_ltrb(nav_l, rail_top, nav_r, rail_bottom, 24.0 * s),
                st_l,
                st_r,
            )
        } else {
            let nav_r = outer_pad + rail_w;
            (
                GlassRect::from_ltrb(outer_pad, rail_top, nav_r, rail_bottom, 24.0 * s),
                nav_r + gap,
                (w - outer_pad).max(nav_r + gap + 620.0 * s),
            )
        }
    } else {
        let nav_r = outer_pad + rail_w;
        (
            GlassRect::from_ltrb(outer_pad, rail_top, nav_r, rail_bottom, 24.0 * s),
            nav_r + gap,
            (w - outer_pad).max(nav_r + gap + 620.0 * s),
        )
    };

    let stage_top = rail_top;
    let stage_bottom = rail_bottom;
    let stage_w = (stage_right - stage_left).max(620.0 * s);

    // Solve inner card layout for the active tab via taffy.
    let (c0, c1, c2) = compute_stage_cards_taffy(tab, stage_left, stage_top, stage_w, stage_h, gap, s);

    TabCards {
        nav_rail: nav_rect,
        c0,
        c1,
        c2,
        top_bar_h,
        outer_pad,
        gap,
        stage_left,
        stage_right,
        stage_top,
        stage_bottom,
        stage_w,
    }
}

fn compute_stage_cards_taffy(
    tab: AstatTab,
    sx: f32,
    sy: f32,
    sw: f32,
    sh: f32,
    gap: f32,
    s: f32,
) -> (GlassRect, GlassRect, GlassRect) {
    let mut tree: TaffyTree<()> = TaffyTree::new();
    let stage_right = sx + sw;
    let stage_bottom = sy + sh;

    match tab {
        AstatTab::Home => {
            let left_col_w = snap_px(sw * 0.61);
            let spark_h = snap_px(162.0 * s);
            let fallback = {
                let bot_left_right = sx + left_col_w;
                let top_bottom = stage_bottom - spark_h - gap;
                (
                    GlassRect::from_ltrb(sx, sy, bot_left_right, top_bottom, 32.0 * s),
                    GlassRect::from_ltrb(bot_left_right + gap, sy, stage_right, top_bottom, 30.0 * s),
                    GlassRect::from_ltrb(sx, top_bottom + gap, bot_left_right, stage_bottom, 26.0 * s),
                )
            };

            let Ok(c0_n) = tree.new_leaf(Style {
                flex_grow: 1.0,
                size: Size { width: percent(1.0), height: auto() },
                ..Default::default()
            }) else {
                return fallback;
            };
            let Ok(c2_n) = tree.new_leaf(Style {
                size: Size { width: percent(1.0), height: length(spark_h) },
                flex_shrink: 0.0,
                ..Default::default()
            }) else {
                return fallback;
            };
            let Ok(left_col) = tree.new_with_children(
                Style {
                    display: Display::Flex,
                    flex_direction: FlexDirection::Column,
                    size: Size { width: length(left_col_w), height: percent(1.0) },
                    gap: Size { width: zero(), height: length(gap) },
                    flex_shrink: 0.0,
                    ..Default::default()
                },
                &[c0_n, c2_n],
            ) else {
                return fallback;
            };
            let Ok(c1_n) = tree.new_leaf(Style {
                size: Size { width: percent(1.0), height: length((sh - spark_h - gap).max(120.0 * s)) },
                flex_shrink: 0.0,
                ..Default::default()
            }) else {
                return fallback;
            };
            let Ok(right_col) = tree.new_with_children(
                Style {
                    display: Display::Flex,
                    flex_direction: FlexDirection::Column,
                    flex_grow: 1.0,
                    size: Size { width: auto(), height: percent(1.0) },
                    ..Default::default()
                },
                &[c1_n],
            ) else {
                return fallback;
            };
            let Ok(root) = tree.new_with_children(
                Style {
                    display: Display::Flex,
                    flex_direction: FlexDirection::Row,
                    size: Size { width: length(sw), height: length(sh) },
                    gap: Size { width: length(gap), height: zero() },
                    ..Default::default()
                },
                &[left_col, right_col],
            ) else {
                return fallback;
            };
            if tree
                .compute_layout(root, Size { width: AvailableSpace::Definite(sw), height: AvailableSpace::Definite(sh) })
                .is_err()
            {
                return fallback;
            }
            let (Ok(ll), Ok(rl), Ok(l0), Ok(l1), Ok(l2)) = (
                tree.layout(left_col),
                tree.layout(right_col),
                tree.layout(c0_n),
                tree.layout(c1_n),
                tree.layout(c2_n),
            ) else {
                return fallback;
            };
            let c0 = GlassRect::from_ltrb(
                snap_px(sx + ll.location.x + l0.location.x),
                snap_px(sy + ll.location.y + l0.location.y),
                snap_px(sx + ll.location.x + l0.location.x + l0.size.width),
                snap_px(sy + ll.location.y + l0.location.y + l0.size.height),
                32.0 * s,
            );
            let c1 = GlassRect::from_ltrb(
                snap_px(sx + rl.location.x + l1.location.x),
                snap_px(sy + rl.location.y + l1.location.y),
                snap_px(sx + rl.location.x + l1.location.x + l1.size.width),
                snap_px(sy + rl.location.y + l1.location.y + l1.size.height),
                30.0 * s,
            );
            let c2 = GlassRect::from_ltrb(
                snap_px(sx + ll.location.x + l2.location.x),
                snap_px(sy + ll.location.y + l2.location.y),
                snap_px(sx + ll.location.x + l2.location.x + l2.size.width),
                snap_px(sy + ll.location.y + l2.location.y + l2.size.height),
                26.0 * s,
            );
            (c0, c1, c2)
        }
        AstatTab::Servers => {
            let top_h = snap_px(190.0 * s);
            let detail_w = snap_px(318.0 * s);
            let c0 = GlassRect::from_ltrb(sx, sy, stage_right, sy + top_h, 28.0 * s);
            let c1 = GlassRect::from_ltrb(sx, c0.bottom() + gap, stage_right - detail_w - gap, stage_bottom, 28.0 * s);
            let c2 = GlassRect::from_ltrb(c1.right() + gap, c0.bottom() + gap, stage_right, stage_bottom, 28.0 * s);
            compute_header_split_taffy(&mut tree, sx, sy, sw, sh, top_h, None, Some(detail_w), gap, 28.0 * s, 28.0 * s)
                .unwrap_or((c0, c1, c2))
        }
        AstatTab::Bypass => {
            let top_h = snap_px(174.0 * s);
            let left_w = snap_px(sw * 0.45);
            let c0 = GlassRect::from_ltrb(sx, sy, stage_right, sy + top_h, 28.0 * s);
            let c1 = GlassRect::from_ltrb(sx, c0.bottom() + gap, sx + left_w, stage_bottom, 28.0 * s);
            let c2 = GlassRect::from_ltrb(c1.right() + gap, c0.bottom() + gap, stage_right, stage_bottom, 28.0 * s);
            compute_header_split_taffy(&mut tree, sx, sy, sw, sh, top_h, Some(left_w), None, gap, 28.0 * s, 28.0 * s)
                .unwrap_or((c0, c1, c2))
        }
        AstatTab::Settings => {
            let header_h = snap_px(82.0 * s);
            let left_w = snap_px(sw * 0.50);
            let c0 = GlassRect::from_ltrb(sx, sy, stage_right, sy + header_h, 24.0 * s);
            let c1 = GlassRect::from_ltrb(sx, c0.bottom() + gap, sx + left_w, stage_bottom, 28.0 * s);
            let c2 = GlassRect::from_ltrb(c1.right() + gap, c0.bottom() + gap, stage_right, stage_bottom, 28.0 * s);
            compute_header_split_taffy(&mut tree, sx, sy, sw, sh, header_h, Some(left_w), None, gap, 24.0 * s, 28.0 * s)
                .unwrap_or((c0, c1, c2))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_header_split_taffy(
    tree: &mut TaffyTree<()>,
    sx: f32,
    sy: f32,
    sw: f32,
    sh: f32,
    top_h: f32,
    fixed_left_w: Option<f32>,
    fixed_right_w: Option<f32>,
    gap: f32,
    top_radius: f32,
    bot_radius: f32,
) -> Option<(GlassRect, GlassRect, GlassRect)> {
    let c0_n = tree
        .new_leaf(Style {
            size: Size { width: percent(1.0), height: length(top_h) },
            flex_shrink: 0.0,
            ..Default::default()
        })
        .ok()?;
    let c1_style = match fixed_left_w {
        Some(lw) => Style {
            size: Size { width: length(lw), height: percent(1.0) },
            flex_shrink: 0.0,
            ..Default::default()
        },
        None => Style {
            flex_grow: 1.0,
            size: Size { width: auto(), height: percent(1.0) },
            ..Default::default()
        },
    };
    let c2_style = match fixed_right_w {
        Some(rw) => Style {
            size: Size { width: length(rw), height: percent(1.0) },
            flex_shrink: 0.0,
            ..Default::default()
        },
        None => Style {
            flex_grow: 1.0,
            size: Size { width: auto(), height: percent(1.0) },
            ..Default::default()
        },
    };
    let c1_n = tree.new_leaf(c1_style).ok()?;
    let c2_n = tree.new_leaf(c2_style).ok()?;
    let bot_row = tree
        .new_with_children(
            Style {
                display: Display::Flex,
                flex_direction: FlexDirection::Row,
                flex_grow: 1.0,
                size: Size { width: percent(1.0), height: auto() },
                gap: Size { width: length(gap), height: zero() },
                ..Default::default()
            },
            &[c1_n, c2_n],
        )
        .ok()?;
    let root = tree
        .new_with_children(
            Style {
                display: Display::Flex,
                flex_direction: FlexDirection::Column,
                size: Size { width: length(sw), height: length(sh) },
                gap: Size { width: zero(), height: length(gap) },
                ..Default::default()
            },
            &[c0_n, bot_row],
        )
        .ok()?;
    tree.compute_layout(
        root,
        Size {
            width: AvailableSpace::Definite(sw),
            height: AvailableSpace::Definite(sh),
        },
    )
    .ok()?;

    let l0 = tree.layout(c0_n).ok()?;
    let bl = tree.layout(bot_row).ok()?;
    let l1 = tree.layout(c1_n).ok()?;
    let l2 = tree.layout(c2_n).ok()?;

    let c0 = GlassRect::from_ltrb(
        snap_px(sx + l0.location.x),
        snap_px(sy + l0.location.y),
        snap_px(sx + l0.location.x + l0.size.width),
        snap_px(sy + l0.location.y + l0.size.height),
        top_radius,
    );
    let c1 = GlassRect::from_ltrb(
        snap_px(sx + bl.location.x + l1.location.x),
        snap_px(sy + bl.location.y + l1.location.y),
        snap_px(sx + bl.location.x + l1.location.x + l1.size.width),
        snap_px(sy + bl.location.y + l1.location.y + l1.size.height),
        bot_radius,
    );
    let c2 = GlassRect::from_ltrb(
        snap_px(sx + bl.location.x + l2.location.x),
        snap_px(sy + bl.location.y + l2.location.y),
        snap_px(sx + bl.location.x + l2.location.x + l2.size.width),
        snap_px(sy + bl.location.y + l2.location.y + l2.size.height),
        bot_radius,
    );
    Some((c0, c1, c2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_cards_symmetry_and_min_size_invariants() {
        for scale in [1.0f32, 1.25, 1.5, 2.0] {
            let w = 1140.0 * scale;
            let h = 720.0 * scale;
            for tab in AstatTab::ALL {
                let cards = compute_tab_cards(tab, w, h, scale);
                assert!(cards.nav_rail.is_visible());
                assert!(cards.c0.is_visible());
                assert!(cards.c1.is_visible());
                assert!(cards.c2.is_visible());

                // Nav rail aligns cleanly with top/bottom of stage.
                assert!((cards.nav_rail.top() - cards.stage_top).abs() <= 1.0);
                assert!((cards.nav_rail.bottom() - cards.stage_bottom).abs() <= 1.0);
                assert!((cards.nav_rail.right() + cards.gap - cards.stage_left).abs() <= 1.0);

                // Symmetric outer margins.
                assert!((cards.nav_rail.left() - cards.outer_pad).abs() <= 1.0);
                assert!((w - cards.stage_right - cards.outer_pad).abs() <= 1.0);

                // Pixel snapped coordinates.
                for r in [cards.nav_rail, cards.c0, cards.c1, cards.c2] {
                    assert_eq!(r.left(), r.left().round());
                    assert_eq!(r.top(), r.top().round());
                    assert_eq!(r.right(), r.right().round());
                    assert_eq!(r.bottom(), r.bottom().round());
                }

                // Non-overlapping cards.
                match tab {
                    AstatTab::Home => {
                        assert!((cards.c0.right() + cards.gap - cards.c1.left()).abs() <= 1.0);
                        assert!((cards.c0.bottom() + cards.gap - cards.c2.top()).abs() <= 1.0);
                        assert!((cards.c0.bottom() - cards.c1.bottom()).abs() <= 1.0);
                    }
                    AstatTab::Servers | AstatTab::Bypass | AstatTab::Settings => {
                        assert!((cards.c0.bottom() + cards.gap - cards.c1.top()).abs() <= 1.0);
                        assert!((cards.c0.bottom() + cards.gap - cards.c2.top()).abs() <= 1.0);
                        assert!((cards.c1.right() + cards.gap - cards.c2.left()).abs() <= 1.0);
                        assert!((cards.c1.bottom() - cards.c2.bottom()).abs() <= 1.0);
                    }
                }
            }
        }
    }
}
