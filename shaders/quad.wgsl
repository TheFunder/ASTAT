// Instanced 2D SDF UI Overlay & Glyph Atlas Shader (WGSL)
// Kinds:
//   0 = ROUND_RECT    (solid or linear gradient rounded rectangle)
//   1 = STROKE_RECT   (hollow hairline/thick rounded border)
//   2 = CIRCLE        (filled or stroked circle / ring)
//   3 = LINE          (capsule-capped anti-aliased SDF line segment)
//   4 = ARC           (anti-aliased SDF arc / spinner / progress ring)
//   5 = GLYPH_MASK    (alpha-channel glyph from atlas tinted by color_a)
//   6 = TEXTURE_RGBA  (full RGBA sprite/icon/emoji/flag from atlas * color_a)
//   7 = SHADOW_RECT   (soft outer Gaussian-approximated rounded-box shadow)

struct QuadUniforms {
    // x = viewport_w, y = viewport_h, z = srgb_to_linear flag, w = unused
    viewport: vec4<f32>,
};

@group(0) @binding(0)
var<uniform> u: QuadUniforms;

@group(0) @binding(1)
var t_atlas: texture_2d<f32>;

@group(0) @binding(2)
var s_atlas: sampler;

struct InstanceIn {
    @location(0) rect: vec4<f32>,     // (x, y, w, h) or for LINE: (x0, y0, x1, y1)
    @location(1) uv: vec4<f32>,       // (u0, v0, u1, v1)
    @location(2) color_a: vec4<f32>,  // primary / start color (straight sRGB RGBA 0..1)
    @location(3) color_b: vec4<f32>,  // secondary / end color
    @location(4) radii: vec4<f32>,    // corner radii (tl, tr, br, bl)
    @location(5) params: vec4<f32>,   // per-kind params
    @location(6) kind: u32,
};

struct VsOut {
    @builtin(position) clip_pos: vec4<f32>,
    @location(0) frag_px: vec2<f32>,
    @location(1) uv: vec2<f32>,
    @location(2) @interpolate(flat) rect: vec4<f32>,
    @location(3) @interpolate(flat) color_a: vec4<f32>,
    @location(4) @interpolate(flat) color_b: vec4<f32>,
    @location(5) @interpolate(flat) radii: vec4<f32>,
    @location(6) @interpolate(flat) params: vec4<f32>,
    @location(7) @interpolate(flat) kind: u32,
};

const KIND_ROUND_RECT: u32 = 0u;
const KIND_STROKE_RECT: u32 = 1u;
const KIND_CIRCLE: u32 = 2u;
const KIND_LINE: u32 = 3u;
const KIND_ARC: u32 = 4u;
const KIND_GLYPH_MASK: u32 = 5u;
const KIND_TEXTURE_RGBA: u32 = 6u;
const KIND_SHADOW_RECT: u32 = 7u;

const PI: f32 = 3.14159265359;
const TAU: f32 = 6.28318530718;

fn srgb_to_linear_ch(c: f32) -> f32 {
    if (c <= 0.04045) {
        return c / 12.92;
    }
    return pow((c + 0.055) / 1.055, 2.4);
}

fn encode_color(col: vec4<f32>) -> vec4<f32> {
    if (u.viewport.z > 0.5) {
        return vec4<f32>(
            srgb_to_linear_ch(col.r),
            srgb_to_linear_ch(col.g),
            srgb_to_linear_ch(col.b),
            col.a,
        );
    }
    return col;
}

@vertex
fn vs_main(@builtin(vertex_index) vid: u32, inst: InstanceIn) -> VsOut {
    // 2 triangles = 6 vertices covering unit quad [0..1] x [0..1]
    var corners = array<vec2<f32>, 6>(
        vec2<f32>(0.0, 0.0),
        vec2<f32>(1.0, 0.0),
        vec2<f32>(0.0, 1.0),
        vec2<f32>(1.0, 0.0),
        vec2<f32>(1.0, 1.0),
        vec2<f32>(0.0, 1.0),
    );
    let corner = corners[vid];

    var box_pos = inst.rect.xy;
    var box_size = inst.rect.zw;

    if (inst.kind == KIND_LINE) {
        let p0 = inst.rect.xy;
        let p1 = inst.rect.zw;
        let pad = inst.params.x * 0.5 + inst.params.y + 2.0;
        let mn = min(p0, p1) - vec2<f32>(pad);
        let mx = max(p0, p1) + vec2<f32>(pad);
        box_pos = mn;
        box_size = mx - mn;
    } else if (inst.kind == KIND_SHADOW_RECT) {
        let pad = max(inst.params.x, 1.0) * 3.0 + 4.0;
        box_pos -= vec2<f32>(pad);
        box_size += vec2<f32>(pad * 2.0);
    } else if (inst.kind == KIND_ARC) {
        let pad = max(inst.params.x * 0.5, 0.0) + 3.0;
        box_pos -= vec2<f32>(pad);
        box_size += vec2<f32>(pad * 2.0);
    } else if (inst.kind == KIND_ROUND_RECT || inst.kind == KIND_STROKE_RECT || inst.kind == KIND_CIRCLE) {
        let pad = max(inst.params.x * 0.5, 0.0) + max(inst.params.y, 0.0) + 2.0;
        box_pos -= vec2<f32>(pad);
        box_size += vec2<f32>(pad * 2.0);
    }

    let px = box_pos + corner * box_size;
    let vp = max(u.viewport.xy, vec2<f32>(1.0));
    let ndc = vec2<f32>(
        (px.x / vp.x) * 2.0 - 1.0,
        1.0 - (px.y / vp.y) * 2.0,
    );

    var out: VsOut;
    out.clip_pos = vec4<f32>(ndc, 0.0, 1.0);
    out.frag_px = px;
    out.uv = mix(inst.uv.xy, inst.uv.zw, corner);
    out.rect = inst.rect;
    out.color_a = inst.color_a;
    out.color_b = inst.color_b;
    out.radii = inst.radii;
    out.params = inst.params;
    out.kind = inst.kind;
    return out;
}

fn sd_round_box_corners(p: vec2<f32>, b: vec2<f32>, r_in: vec4<f32>) -> f32 {
    // r_in = (tl, tr, br, bl)
    let r_top = select(r_in.x, r_in.y, p.x > 0.0);
    let r_bot = select(r_in.w, r_in.z, p.x > 0.0);
    let r = clamp(select(r_top, r_bot, p.y > 0.0), 0.0, min(b.x, b.y));
    let q = abs(p) - b + vec2<f32>(r);
    return min(max(q.x, q.y), 0.0) + length(max(q, vec2<f32>(0.0))) - r;
}

fn sd_segment(p: vec2<f32>, a: vec2<f32>, b: vec2<f32>) -> vec2<f32> {
    let pa = p - a;
    let ba = b - a;
    let denom = max(dot(ba, ba), 1e-6);
    let h = clamp(dot(pa, ba) / denom, 0.0, 1.0);
    return vec2<f32>(length(pa - ba * h), h);
}

fn wrap_angle_0_tau(a: f32) -> f32 {
    var r = a - floor(a / TAU) * TAU;
    if (r < 0.0) {
        r += TAU;
    }
    return r;
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    var out_col = vec4<f32>(0.0);

    if (in.kind == KIND_GLYPH_MASK) {
        let alpha = textureSampleLevel(t_atlas, s_atlas, in.uv, 0.0).a;
        out_col = vec4<f32>(in.color_a.rgb, in.color_a.a * alpha);
    } else if (in.kind == KIND_TEXTURE_RGBA) {
        let tex = textureSampleLevel(t_atlas, s_atlas, in.uv, 0.0);
        out_col = tex * in.color_a;
    } else if (in.kind == KIND_ROUND_RECT) {
        let half = in.rect.zw * 0.5;
        let center = in.rect.xy + half;
        let p = in.frag_px - center;
        let d = sd_round_box_corners(p, half, in.radii);
        let soft = max(in.params.y, 0.75);
        let cov = 1.0 - smoothstep(-soft * 0.5, soft * 0.5, d);

        let angle = in.params.z;
        let dir = vec2<f32>(cos(angle), sin(angle));
        let span = max(abs(dir.x) * half.x + abs(dir.y) * half.y, 1.0);
        let g = clamp(dot(p, dir) / (span * 2.0) + 0.5, 0.0, 1.0);
        let fill = mix(in.color_a, in.color_b, g);
        out_col = vec4<f32>(fill.rgb, fill.a * cov);
    } else if (in.kind == KIND_STROKE_RECT) {
        let half = in.rect.zw * 0.5;
        let center = in.rect.xy + half;
        let p = in.frag_px - center;
        let stroke_w = max(in.params.x, 0.5);
        let d_outer = sd_round_box_corners(p, half, in.radii);
        // Center stroke along the rounded border contour for razor-clean hairlines.
        let d_stroke = abs(d_outer + stroke_w * 0.5) - stroke_w * 0.5;
        let soft = max(in.params.y, 0.75);
        let cov = 1.0 - smoothstep(-soft * 0.5, soft * 0.5, d_stroke);

        let angle = in.params.z;
        let dir = vec2<f32>(cos(angle), sin(angle));
        let span = max(abs(dir.x) * half.x + abs(dir.y) * half.y, 1.0);
        let g = clamp(dot(p, dir) / (span * 2.0) + 0.5, 0.0, 1.0);
        let col = mix(in.color_a, in.color_b, g);
        out_col = vec4<f32>(col.rgb, col.a * cov);
    } else if (in.kind == KIND_CIRCLE) {
        let half = in.rect.zw * 0.5;
        let center = in.rect.xy + half;
        let r = min(half.x, half.y);
        let dist = length(in.frag_px - center);
        let stroke_w = in.params.x;
        let soft = max(in.params.y, 0.75);
        var d = dist - r;
        var g = clamp(dist / max(r, 1.0), 0.0, 1.0);
        if (stroke_w > 0.0) {
            d = abs(dist - (r - stroke_w * 0.5)) - stroke_w * 0.5;
            g = 0.0;
        }
        let cov = 1.0 - smoothstep(-soft * 0.5, soft * 0.5, d);
        let col = mix(in.color_a, in.color_b, g);
        out_col = vec4<f32>(col.rgb, col.a * cov);
    } else if (in.kind == KIND_LINE) {
        let seg = sd_segment(in.frag_px, in.rect.xy, in.rect.zw);
        let half_t = max(in.params.x * 0.5, 0.35);
        let soft = max(in.params.y, 0.85);
        let cov = 1.0 - smoothstep(half_t - soft * 0.5, half_t + soft * 0.5, seg.x);
        let col = mix(in.color_a, in.color_b, seg.y);
        out_col = vec4<f32>(col.rgb, col.a * cov);
    } else if (in.kind == KIND_ARC) {
        let half = in.rect.zw * 0.5;
        let center = in.rect.xy + half;
        let stroke_w = max(in.params.x, 0.5);
        let r_mid = max(min(half.x, half.y) - stroke_w * 0.5, 0.5);
        let start_a = in.params.y;
        let sweep_a = in.params.z;
        let rounded = in.params.w > 0.5;

        let p = in.frag_px - center;
        let ang = atan2(p.y, p.x);
        var abs_sweep = abs(sweep_a);
        var eff_start = start_a;
        if (sweep_a < 0.0) {
            eff_start = start_a + sweep_a;
        }

        var d = 1e5;
        var t_along = 0.0;
        if (abs_sweep >= TAU - 0.001) {
            d = abs(length(p) - r_mid) - stroke_w * 0.5;
            t_along = wrap_angle_0_tau(ang - start_a) / TAU;
        } else if (abs_sweep > 0.0005) {
            let rel = wrap_angle_0_tau(ang - eff_start);
            if (rel <= abs_sweep) {
                d = abs(length(p) - r_mid) - stroke_w * 0.5;
                t_along = rel / abs_sweep;
            } else {
                let p0 = vec2<f32>(cos(eff_start), sin(eff_start)) * r_mid;
                let p1 = vec2<f32>(cos(eff_start + abs_sweep), sin(eff_start + abs_sweep)) * r_mid;
                let d0 = length(p - p0);
                let d1 = length(p - p1);
                if (rounded) {
                    d = min(d0, d1) - stroke_w * 0.5;
                } else {
                    // Hard radial end cut.
                    d = 1e5;
                }
                t_along = select(1.0, 0.0, d0 < d1);
            }
            if (sweep_a < 0.0) {
                t_along = 1.0 - t_along;
            }
        }
        let soft = 0.85;
        let cov = 1.0 - smoothstep(-soft * 0.5, soft * 0.5, d);
        let col = mix(in.color_a, in.color_b, clamp(t_along, 0.0, 1.0));
        out_col = vec4<f32>(col.rgb, col.a * cov);
    } else if (in.kind == KIND_SHADOW_RECT) {
        let half = in.rect.zw * 0.5;
        let center = in.rect.xy + half;
        let p = in.frag_px - center;
        let d = sd_round_box_corners(p, half, in.radii);
        let sigma = max(in.params.x, 1.0);
        // Smooth exponential shadow falloff outside the caster box.
        let t_sh = max(d, 0.0) / sigma;
        let a_sh = exp(-t_sh * t_sh * 0.9);
        out_col = vec4<f32>(in.color_a.rgb, in.color_a.a * a_sh);
    }

    if (out_col.a <= 0.001) {
        discard;
    }
    return encode_color(out_col);
}
