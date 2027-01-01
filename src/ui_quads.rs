//! Instanced 2D SDF UI quad batching and draw-list API for Phase 3 (`src/ui/*`).
//!
//! Designed for zero steady-state allocations per frame: call `DrawList::clear()` at
//! the start of each frame to retain heap capacity, emit rounded rects, borders,
//! circles, lines, sparklines, arcs, glyph masks, and RGBA icons, then pass the list
//! to [`crate::renderer::LiquidGlassRenderer::render`].

use bytemuck::{Pod, Zeroable};
use wgpu::{VertexAttribute, VertexBufferLayout, VertexFormat, VertexStepMode};

pub const KIND_ROUND_RECT: u32 = 0;
pub const KIND_STROKE_RECT: u32 = 1;
pub const KIND_CIRCLE: u32 = 2;
pub const KIND_LINE: u32 = 3;
pub const KIND_ARC: u32 = 4;
pub const KIND_GLYPH_MASK: u32 = 5;
pub const KIND_TEXTURE_RGBA: u32 = 6;
pub const KIND_SHADOW_RECT: u32 = 7;

/// Straight sRGB RGBA color in `0.0..=1.0`.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct UiColor {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

impl UiColor {
    pub const TRANSPARENT: Self = Self {
        r: 0.0,
        g: 0.0,
        b: 0.0,
        a: 0.0,
    };
    pub const WHITE: Self = Self {
        r: 1.0,
        g: 1.0,
        b: 1.0,
        a: 1.0,
    };
    pub const BLACK: Self = Self {
        r: 0.0,
        g: 0.0,
        b: 0.0,
        a: 1.0,
    };

    #[inline]
    pub const fn new(r: f32, g: f32, b: f32, a: f32) -> Self {
        Self { r, g, b, a }
    }

    #[inline]
    pub fn rgba8(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self {
            r: r as f32 / 255.0,
            g: g as f32 / 255.0,
            b: b as f32 / 255.0,
            a: a as f32 / 255.0,
        }
    }

    #[inline]
    pub fn rgb_hex(rgb: u32) -> Self {
        Self::argb_hex(0xFF00_0000 | (rgb & 0x00FF_FFFF))
    }

    #[inline]
    pub fn rgb_hex_alpha(rgb: u32, alpha: f32) -> Self {
        Self::rgb_hex(rgb).with_alpha(alpha)
    }

    #[inline]
    pub fn argb_hex(argb: u32) -> Self {
        let a = ((argb >> 24) & 0xFF) as f32 / 255.0;
        let r = ((argb >> 16) & 0xFF) as f32 / 255.0;
        let g = ((argb >> 8) & 0xFF) as f32 / 255.0;
        let b = (argb & 0xFF) as f32 / 255.0;
        Self { r, g, b, a }
    }

    #[inline]
    pub fn with_alpha(self, alpha: f32) -> Self {
        Self {
            a: alpha.clamp(0.0, 1.0),
            ..self
        }
    }

    #[inline]
    pub fn mul_alpha(self, factor: f32) -> Self {
        Self {
            a: (self.a * factor).clamp(0.0, 1.0),
            ..self
        }
    }

    #[inline]
    pub const fn to_array(self) -> [f32; 4] {
        [self.r, self.g, self.b, self.a]
    }
}

/// GPU per-instance payload matching `shaders/quad.wgsl` (`InstanceIn`).
///
/// Exactly 112 bytes (multiple of 16 bytes for clean alignment across DX12/Vulkan).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Default, Pod, Zeroable)]
pub struct QuadInstance {
    /// `(x, y, w, h)` in physical pixels; for `KIND_LINE`, endpoints `(x0, y0, x1, y1)`.
    pub rect: [f32; 4],
    /// `(u0, v0, u1, v1)` atlas UVs for `KIND_GLYPH_MASK` / `KIND_TEXTURE_RGBA`.
    pub uv: [f32; 4],
    /// Primary / start straight sRGB RGBA color.
    pub color_a: [f32; 4],
    /// Secondary / end straight sRGB RGBA color.
    pub color_b: [f32; 4],
    /// Corner radii `(tl, tr, br, bl)` in physical pixels.
    pub radii: [f32; 4],
    /// Kind-specific parameters:
    /// - `ROUND_RECT`: `[0.0, softness, gradient_angle_rad, 0.0]`
    /// - `STROKE_RECT`: `[stroke_width, softness, gradient_angle_rad, 0.0]`
    /// - `CIRCLE`: `[stroke_width (0=fill), softness, 0.0, 0.0]`
    /// - `LINE`: `[thickness, softness, 0.0, 0.0]`
    /// - `ARC`: `[stroke_width, start_angle_rad, sweep_angle_rad, rounded_caps (0/1)]`
    /// - `SHADOW_RECT`: `[blur_sigma, 0.0, 0.0, 0.0]`
    pub params: [f32; 4],
    /// Shape primitive discriminant (`KIND_*`).
    pub kind: u32,
    /// Padding to keep struct size a multiple of 16 bytes.
    pub _pad: [u32; 3],
}

impl QuadInstance {
    const ATTRS: [VertexAttribute; 7] = [
        VertexAttribute {
            offset: 0,
            shader_location: 0,
            format: VertexFormat::Float32x4,
        },
        VertexAttribute {
            offset: 16,
            shader_location: 1,
            format: VertexFormat::Float32x4,
        },
        VertexAttribute {
            offset: 32,
            shader_location: 2,
            format: VertexFormat::Float32x4,
        },
        VertexAttribute {
            offset: 48,
            shader_location: 3,
            format: VertexFormat::Float32x4,
        },
        VertexAttribute {
            offset: 64,
            shader_location: 4,
            format: VertexFormat::Float32x4,
        },
        VertexAttribute {
            offset: 80,
            shader_location: 5,
            format: VertexFormat::Float32x4,
        },
        VertexAttribute {
            offset: 96,
            shader_location: 6,
            format: VertexFormat::Uint32,
        },
    ];

    pub const LAYOUT: VertexBufferLayout<'static> = VertexBufferLayout {
        array_stride: std::mem::size_of::<Self>() as u64,
        step_mode: VertexStepMode::Instance,
        attributes: &Self::ATTRS,
    };
}

/// Contiguous instance slice sharing one scissor clip rectangle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrawBatch {
    /// Physical-pixel scissor rect `[x, y, width, height]`, or `None` for full viewport.
    pub clip: Option<[u32; 4]>,
    pub start: u32,
    pub count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct FloatClip {
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
}

impl FloatClip {
    fn intersect(self, other: Self) -> Self {
        Self {
            x0: self.x0.max(other.x0),
            y0: self.y0.max(other.y0),
            x1: self.x1.min(other.x1),
            y1: self.y1.min(other.y1),
        }
    }

    fn is_empty(self) -> bool {
        self.x1 <= self.x0 + 0.5 || self.y1 <= self.y0 + 0.5
    }

    fn to_scissor(self, vp_w: u32, vp_h: u32) -> [u32; 4] {
        if vp_w == 0 || vp_h == 0 || self.is_empty() {
            return [0, 0, 0, 0];
        }
        let x0 = (self.x0.floor().max(0.0) as u32).min(vp_w);
        let y0 = (self.y0.floor().max(0.0) as u32).min(vp_h);
        let x1 = (self.x1.ceil().max(0.0) as u32).min(vp_w);
        let y1 = (self.y1.ceil().max(0.0) as u32).min(vp_h);
        [x0, y0, x1.saturating_sub(x0), y1.saturating_sub(y0)]
    }
}

/// Reusable per-frame UI draw list with automatic scissor-batch coalescing.
#[derive(Debug, Default, Clone)]
pub struct DrawList {
    instances: Vec<QuadInstance>,
    batches: Vec<DrawBatch>,
    clip_stack: Vec<FloatClip>,
    viewport_w: u32,
    viewport_h: u32,
}

impl DrawList {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(instance_capacity: usize) -> Self {
        Self {
            instances: Vec::with_capacity(instance_capacity),
            batches: Vec::with_capacity(16),
            clip_stack: Vec::with_capacity(8),
            viewport_w: 0,
            viewport_h: 0,
        }
    }

    /// Resets the draw list for the next frame while keeping allocated buffers.
    pub fn clear(&mut self) {
        self.instances.clear();
        self.batches.clear();
        self.clip_stack.clear();
    }

    /// Sets the target viewport size (physical pixels) used to clamp scissor rects.
    pub fn set_viewport(&mut self, width_px: u32, height_px: u32) {
        self.viewport_w = width_px;
        self.viewport_h = height_px;
    }

    #[inline]
    pub fn viewport(&self) -> (u32, u32) {
        (self.viewport_w, self.viewport_h)
    }

    #[inline]
    pub fn instances(&self) -> &[QuadInstance] {
        &self.instances
    }

    #[inline]
    pub fn batches(&self) -> &[DrawBatch] {
        &self.batches
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.instances.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }

    /// Pushes a scissor clip rectangle intersected with the active clip (if any).
    pub fn push_clip(&mut self, x: f32, y: f32, w: f32, h: f32) {
        let next = FloatClip {
            x0: x,
            y0: y,
            x1: x + w.max(0.0),
            y1: y + h.max(0.0),
        };
        let combined = match self.clip_stack.last().copied() {
            Some(prev) => prev.intersect(next),
            None => next,
        };
        self.clip_stack.push(combined);
    }

    /// Pops the most recent clip rectangle.
    pub fn pop_clip(&mut self) {
        self.clip_stack.pop();
    }

    /// Executes `f` with an intersected clip rect pushed, always restoring afterward.
    pub fn with_clip<R>(&mut self, x: f32, y: f32, w: f32, h: f32, f: impl FnOnce(&mut Self) -> R) -> R {
        self.push_clip(x, y, w, h);
        let out = f(self);
        self.pop_clip();
        out
    }

    #[inline]
    pub fn current_clip(&self) -> Option<[u32; 4]> {
        let c = self.clip_stack.last().copied()?;
        if self.viewport_w > 0 && self.viewport_h > 0 {
            Some(c.to_scissor(self.viewport_w, self.viewport_h))
        } else {
            let x0 = c.x0.floor().max(0.0) as u32;
            let y0 = c.y0.floor().max(0.0) as u32;
            let x1 = c.x1.ceil().max(0.0) as u32;
            let y1 = c.y1.ceil().max(0.0) as u32;
            Some([x0, y0, x1.saturating_sub(x0), y1.saturating_sub(y0)])
        }
    }

    #[inline]
    pub fn push_raw(&mut self, inst: QuadInstance) {
        let clip = self.current_clip();
        // Skip geometry completely clipped away by an empty scissor rect.
        if let Some([_, _, cw, ch]) = clip
            && (cw == 0 || ch == 0)
        {
            return;
        }
        let idx = self.instances.len() as u32;
        self.instances.push(inst);
        if let Some(last) = self.batches.last_mut()
            && last.clip == clip
        {
            last.count += 1;
        } else {
            self.batches.push(DrawBatch {
                clip,
                start: idx,
                count: 1,
            });
        }
    }

    #[inline]
    pub fn push_round_rect(&mut self, x: f32, y: f32, w: f32, h: f32, radius: f32, color: UiColor) {
        self.push_round_rect_radii(x, y, w, h, [radius; 4], color);
    }

    #[inline]
    pub fn push_round_rect_radii(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radii: [f32; 4],
        color: UiColor,
    ) {
        if w <= 0.0 || h <= 0.0 || color.a <= 0.001 {
            return;
        }
        let c = color.to_array();
        self.push_raw(QuadInstance {
            rect: [x, y, w, h],
            uv: [0.0; 4],
            color_a: c,
            color_b: c,
            radii,
            params: [0.0, 1.0, 0.0, 0.0],
            kind: KIND_ROUND_RECT,
            _pad: [0; 3],
        });
    }

    #[inline]
    pub fn push_gradient_round_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        color_a: UiColor,
        color_b: UiColor,
        angle_rad: f32,
    ) {
        if w <= 0.0 || h <= 0.0 || (color_a.a <= 0.001 && color_b.a <= 0.001) {
            return;
        }
        self.push_raw(QuadInstance {
            rect: [x, y, w, h],
            uv: [0.0; 4],
            color_a: color_a.to_array(),
            color_b: color_b.to_array(),
            radii: [radius; 4],
            params: [0.0, 1.0, angle_rad, 0.0],
            kind: KIND_ROUND_RECT,
            _pad: [0; 3],
        });
    }

    #[inline]
    pub fn push_stroke_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        stroke_width: f32,
        color: UiColor,
    ) {
        if w <= 0.0 || h <= 0.0 || stroke_width <= 0.0 || color.a <= 0.001 {
            return;
        }
        let c = color.to_array();
        self.push_raw(QuadInstance {
            rect: [x, y, w, h],
            uv: [0.0; 4],
            color_a: c,
            color_b: c,
            radii: [radius; 4],
            params: [stroke_width, 1.0, 0.0, 0.0],
            kind: KIND_STROKE_RECT,
            _pad: [0; 3],
        });
    }

    #[inline]
    pub fn push_shadow_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        blur_sigma: f32,
        color: UiColor,
    ) {
        if w <= 0.0 || h <= 0.0 || blur_sigma <= 0.1 || color.a <= 0.001 {
            return;
        }
        let c = color.to_array();
        self.push_raw(QuadInstance {
            rect: [x, y, w, h],
            uv: [0.0; 4],
            color_a: c,
            color_b: c,
            radii: [radius; 4],
            params: [blur_sigma, 0.0, 0.0, 0.0],
            kind: KIND_SHADOW_RECT,
            _pad: [0; 3],
        });
    }

    #[inline]
    pub fn push_circle(&mut self, cx: f32, cy: f32, radius: f32, color: UiColor) {
        if radius <= 0.0 || color.a <= 0.001 {
            return;
        }
        let c = color.to_array();
        let d = radius * 2.0;
        self.push_raw(QuadInstance {
            rect: [cx - radius, cy - radius, d, d],
            uv: [0.0; 4],
            color_a: c,
            color_b: c,
            radii: [0.0; 4],
            params: [0.0, 1.0, 0.0, 0.0],
            kind: KIND_CIRCLE,
            _pad: [0; 3],
        });
    }

    #[inline]
    pub fn push_circle_stroke(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        stroke_width: f32,
        color: UiColor,
    ) {
        if radius <= 0.0 || stroke_width <= 0.0 || color.a <= 0.001 {
            return;
        }
        let c = color.to_array();
        let d = radius * 2.0;
        self.push_raw(QuadInstance {
            rect: [cx - radius, cy - radius, d, d],
            uv: [0.0; 4],
            color_a: c,
            color_b: c,
            radii: [0.0; 4],
            params: [stroke_width, 1.0, 0.0, 0.0],
            kind: KIND_CIRCLE,
            _pad: [0; 3],
        });
    }

    #[inline]
    pub fn push_line(
        &mut self,
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        thickness: f32,
        color: UiColor,
    ) {
        self.push_line_gradient(x0, y0, x1, y1, thickness, color, color);
    }

    #[inline]
    pub fn push_line_gradient(
        &mut self,
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        thickness: f32,
        color_a: UiColor,
        color_b: UiColor,
    ) {
        if thickness <= 0.0 || (color_a.a <= 0.001 && color_b.a <= 0.001) {
            return;
        }
        self.push_raw(QuadInstance {
            rect: [x0, y0, x1, y1],
            uv: [0.0; 4],
            color_a: color_a.to_array(),
            color_b: color_b.to_array(),
            radii: [0.0; 4],
            params: [thickness, 1.0, 0.0, 0.0],
            kind: KIND_LINE,
            _pad: [0; 3],
        });
    }

    /// Emits a smooth connected capsule-SDF polyline.
    pub fn push_polyline(&mut self, points: &[[f32; 2]], thickness: f32, color: UiColor) {
        for pair in points.windows(2) {
            self.push_line(
                pair[0][0], pair[0][1], pair[1][0], pair[1][1], thickness, color,
            );
        }
    }

    /// Emits a smooth Catmull-Rom / cubic-Bezier interpolated sparkline with optional area fill.
    #[allow(clippy::too_many_arguments)]
    pub fn push_smooth_sparkline(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        values: &[f32],
        max_value_opt: Option<f32>,
        thickness: f32,
        line_color: UiColor,
        fill_top: UiColor,
        fill_bottom: UiColor,
    ) {
        if w <= 1.0 || h <= 1.0 || values.len() < 2 {
            return;
        }
        let max_v = max_value_opt
            .unwrap_or_else(|| values.iter().copied().fold(1.0_f32, f32::max))
            .max(1e-3);
        let n = values.len();
        let step_x = w / (n - 1) as f32;
        let pt = |i: usize| -> [f32; 2] {
            let v = (values[i] / max_v).clamp(0.0, 1.0);
            [x + i as f32 * step_x, y + h - v * h]
        };

        let samples_per_seg = 4_usize;
        let draw_fill = fill_top.a > 0.002 || fill_bottom.a > 0.002;
        let base_y = y + h;
        let fill_col_w = (w / ((n - 1) * samples_per_seg) as f32).max(1.5) + 0.6;

        let mut prev = pt(0);
        for i in 0..(n - 1) {
            let p0 = pt(i.saturating_sub(1));
            let p1 = pt(i);
            let p2 = pt(i + 1);
            let p3 = pt((i + 2).min(n - 1));

            for s_idx in 1..=samples_per_seg {
                let t = s_idx as f32 / samples_per_seg as f32;
                let t2 = t * t;
                let t3 = t2 * t;
                // Uniform Catmull-Rom spline evaluation.
                let px = 0.5
                    * ((2.0 * p1[0])
                        + (-p0[0] + p2[0]) * t
                        + (2.0 * p0[0] - 5.0 * p1[0] + 4.0 * p2[0] - p3[0]) * t2
                        + (-p0[0] + 3.0 * p1[0] - 3.0 * p2[0] + p3[0]) * t3);
                let py = (0.5
                    * ((2.0 * p1[1])
                        + (-p0[1] + p2[1]) * t
                        + (2.0 * p0[1] - 5.0 * p1[1] + 4.0 * p2[1] - p3[1]) * t2
                        + (-p0[1] + 3.0 * p1[1] - 3.0 * p2[1] + p3[1]) * t3))
                    .clamp(y, base_y);

                if draw_fill {
                    let col_h = (base_y - py).max(0.0);
                    if col_h > 0.5 {
                        self.push_gradient_round_rect(
                            px - fill_col_w * 0.5,
                            py,
                            fill_col_w,
                            col_h,
                            0.0,
                            fill_top,
                            fill_bottom,
                            std::f32::consts::FRAC_PI_2,
                        );
                    }
                }
                self.push_line(prev[0], prev[1], px, py, thickness, line_color);
                prev = [px, py];
            }
        }
    }

    /// Emits an anti-aliased SDF arc (angles in radians, clockwise from +X).
    #[allow(clippy::too_many_arguments)]
    pub fn push_arc(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        stroke_width: f32,
        start_angle_rad: f32,
        sweep_angle_rad: f32,
        rounded_caps: bool,
        color: UiColor,
    ) {
        self.push_arc_gradient(
            cx,
            cy,
            radius,
            stroke_width,
            start_angle_rad,
            sweep_angle_rad,
            rounded_caps,
            color,
            color,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push_arc_gradient(
        &mut self,
        cx: f32,
        cy: f32,
        radius: f32,
        stroke_width: f32,
        start_angle_rad: f32,
        sweep_angle_rad: f32,
        rounded_caps: bool,
        color_a: UiColor,
        color_b: UiColor,
    ) {
        if radius <= 0.0 || stroke_width <= 0.0 || sweep_angle_rad.abs() <= 1e-4 {
            return;
        }
        let d = radius * 2.0;
        self.push_raw(QuadInstance {
            rect: [cx - radius, cy - radius, d, d],
            uv: [0.0; 4],
            color_a: color_a.to_array(),
            color_b: color_b.to_array(),
            radii: [0.0; 4],
            params: [
                stroke_width,
                start_angle_rad,
                sweep_angle_rad,
                if rounded_caps { 1.0 } else { 0.0 },
            ],
            kind: KIND_ARC,
            _pad: [0; 3],
        });
    }

    #[inline]
    pub fn push_glyph_quad(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        uv: [f32; 4],
        color: UiColor,
    ) {
        if w <= 0.0 || h <= 0.0 || color.a <= 0.001 {
            return;
        }
        let c = color.to_array();
        self.push_raw(QuadInstance {
            rect: [x, y, w, h],
            uv,
            color_a: c,
            color_b: c,
            radii: [0.0; 4],
            params: [0.0; 4],
            kind: KIND_GLYPH_MASK,
            _pad: [0; 3],
        });
    }

    #[inline]
    pub fn push_textured_quad(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        uv: [f32; 4],
        tint: UiColor,
    ) {
        if w <= 0.0 || h <= 0.0 || tint.a <= 0.001 {
            return;
        }
        let c = tint.to_array();
        self.push_raw(QuadInstance {
            rect: [x, y, w, h],
            uv,
            color_a: c,
            color_b: c,
            radii: [0.0; 4],
            params: [0.0; 4],
            kind: KIND_TEXTURE_RGBA,
            _pad: [0; 3],
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quad_instance_is_16_byte_aligned_and_112_bytes() {
        assert_eq!(std::mem::size_of::<QuadInstance>(), 112);
        assert_eq!(std::mem::size_of::<QuadInstance>() % 16, 0);
        assert_eq!(std::mem::align_of::<QuadInstance>(), 4);
        assert_eq!(QuadInstance::LAYOUT.array_stride, 112);
    }

    #[test]
    fn draw_list_coalesces_batches_and_clips() {
        let mut dl = DrawList::with_capacity(16);
        dl.set_viewport(1200, 800);
        dl.push_round_rect(10.0, 10.0, 100.0, 40.0, 12.0, UiColor::WHITE);
        dl.push_circle(60.0, 30.0, 8.0, UiColor::rgb_hex(0x34D399));
        assert_eq!(dl.batches().len(), 1);
        assert_eq!(dl.batches()[0].count, 2);

        dl.push_clip(20.0, 20.0, 50.0, 50.0);
        dl.push_stroke_rect(0.0, 0.0, 200.0, 200.0, 8.0, 1.0, UiColor::WHITE);
        dl.push_clip(100.0, 100.0, 20.0, 20.0); // disjoint -> empty clip
        dl.push_round_rect(100.0, 100.0, 10.0, 10.0, 2.0, UiColor::WHITE);
        dl.pop_clip();
        dl.pop_clip();
        dl.push_arc(50.0, 50.0, 16.0, 2.0, 0.0, std::f32::consts::PI, true, UiColor::WHITE);

        assert_eq!(dl.len(), 4);
        assert_eq!(dl.batches().len(), 3);
        assert_eq!(dl.batches()[0].clip, None);
        assert_eq!(dl.batches()[1].clip, Some([20, 20, 50, 50]));
        assert_eq!(dl.batches()[2].clip, None);
        assert_eq!(dl.batches()[2].start, 3);

        dl.clear();
        assert!(dl.is_empty());
        assert!(dl.batches().is_empty());
    }

    #[test]
    fn sparkline_and_polyline_emit_segments() {
        let mut dl = DrawList::new();
        dl.push_polyline(&[[0.0, 0.0], [10.0, 5.0], [20.0, 2.0]], 2.0, UiColor::WHITE);
        assert_eq!(dl.len(), 2);

        dl.clear();
        dl.push_smooth_sparkline(
            0.0,
            0.0,
            120.0,
            40.0,
            &[0.0, 10.0, 4.0, 12.0, 8.0],
            None,
            1.8,
            UiColor::rgb_hex(0x34D399),
            UiColor::rgb_hex_alpha(0x34D399, 0.25),
            UiColor::TRANSPARENT,
        );
        assert!(dl.len() >= 16);
    }
}
