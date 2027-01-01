// Pure Obsidian Studio + 8 Analytical O(1) 3D Sculptural Figures (WGSL)
// Faithful 1:1 port of `backdrop.sksl` from `astat-liquid-poc` v7.0.0 with
// zero raymarching loops and warp-coherent branching on `shape_params.x`.
// Also exposes `fs_lite` for weak GPUs / `GraphicsMode::Lite`.

struct BackdropUniforms {
    // x = width_px, y = height_px, z = scale, w = time_sec
    resolution_scale_time: vec4<f32>,
    // x = pointer_x, y = pointer_y, z = pointer_active, w = connect_mix
    pointer_connect: vec4<f32>,
    // x = connecting_pulse, y = seed, z = hue_shift_rad, w = intensity
    pulse_style: vec4<f32>,
    // xyz = sRGB palette colors (0..1), w unused
    base_color: vec4<f32>,
    primary_color: vec4<f32>,
    secondary_color: vec4<f32>,
    highlight_color: vec4<f32>,
    // x = shape_id (0..7), y = shape_fade (0..1), z = shape_scale (~0.93..1.0), w = shape_twist (rad)
    shape_params: vec4<f32>,
    // x = srgb_to_linear flag (1.0 if target surface is *Srgb, 0.0 for Unorm direct parity), yzw unused
    output_params: vec4<f32>,
};

@group(0) @binding(0)
var<uniform> u: BackdropUniforms;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) vid: u32) -> VsOut {
    // Oversized fullscreen triangle (0, 1, 2) covering NDC [-1..1] with zero vertex buffers.
    let x = f32((vid << 1u) & 2u) * 2.0 - 1.0;
    let y = f32(vid & 2u) * 2.0 - 1.0;
    var out: VsOut;
    out.pos = vec4<f32>(x, y, 0.0, 1.0);
    return out;
}

fn srgb_to_linear_ch(c: f32) -> f32 {
    if (c <= 0.04045) {
        return c / 12.92;
    }
    return pow((c + 0.055) / 1.055, 2.4);
}

fn encode_output(col: vec3<f32>) -> vec3<f32> {
    if (u.output_params.x > 0.5) {
        return vec3<f32>(
            srgb_to_linear_ch(col.r),
            srgb_to_linear_ch(col.g),
            srgb_to_linear_ch(col.b),
        );
    }
    return col;
}

fn safe_pow(base: f32, exp_v: f32) -> f32 {
    return pow(max(base, 0.0), exp_v);
}

fn hash21(p: vec2<f32>) -> f32 {
    return fract(sin(dot(p, vec2<f32>(127.1, 311.7))) * 43758.5453);
}

fn rot2(p: vec2<f32>, a: f32) -> vec2<f32> {
    let c = cos(a);
    let s = sin(a);
    return vec2<f32>(c * p.x - s * p.y, s * p.x + c * p.y);
}

fn shift_hue(col: vec3<f32>, angle: f32) -> vec3<f32> {
    if (abs(angle) < 0.002) {
        return col;
    }
    let c = cos(angle);
    let s = sin(angle);
    let k = vec3<f32>(0.57735027);
    return col * c + cross(k, col) * s + k * dot(k, col) * (1.0 - c);
}

fn eval_arc(
    p: vec2<f32>,
    center: vec2<f32>,
    axis_scale: vec2<f32>,
    rot: f32,
    major_r: f32,
    tube_w: f32,
) -> vec3<f32> {
    let r = rot2(p - center, rot) * axis_scale;
    let dist_center = length(r);
    let d_ring = abs(dist_center - major_r) - tube_w;
    let cross_tube = (dist_center - major_r) / max(tube_w, 1e-4);
    let ang = select(0.0, atan2(r.y, r.x), dist_center > 1e-4);
    return vec3<f32>(d_ring, cross_tube, ang);
}

fn sd_round_box2(p: vec2<f32>, b: vec2<f32>, r: f32) -> f32 {
    let q = abs(p) - b + vec2<f32>(r);
    return length(max(q, vec2<f32>(0.0))) + min(max(q.x, q.y), 0.0) - r;
}

fn sd_capsule2(p: vec2<f32>, a: vec2<f32>, b: vec2<f32>, r: f32) -> f32 {
    let pa = p - a;
    let ba = b - a;
    let h = clamp(dot(pa, ba) / max(dot(ba, ba), 1e-4), 0.0, 1.0);
    return length(pa - ba * h) - r;
}

fn sd_diamond2(p: vec2<f32>, size: f32, bevel: f32) -> f32 {
    let q = abs(p);
    let d = (q.x + q.y * 0.86) * 0.7071 - size;
    return d + bevel * 0.35;
}

fn shade_tube(
    arc: vec3<f32>,
    c_prim: vec3<f32>,
    c_sec: vec3<f32>,
    c_hi: vec3<f32>,
    l_key: vec3<f32>,
    l_rim: vec3<f32>,
    phase: f32,
    sharpness: f32,
) -> vec3<f32> {
    let d = arc.x;
    if (d > 0.24) {
        return vec3<f32>(0.0);
    }
    let ct = clamp(arc.y, -1.0, 1.0);
    let ang = arc.z;

    let z = sqrt(max(1.0 - ct * ct, 0.01));
    let twist = sin(ang * 2.0 + phase) * 0.42;
    let tan_dir = vec2<f32>(cos(ang), sin(ang));
    let n = normalize(vec3<f32>(tan_dir * ct + vec2<f32>(-tan_dir.y, tan_dir.x) * twist * 0.24, z));
    let v = vec3<f32>(0.0, 0.0, 1.0);

    let core_band = 1.0 - smoothstep(-0.008, 0.008, d);
    let soft_halo = exp(-max(d, 0.0) * 15.0) * 0.30;
    let diff_key = safe_pow(clamp(dot(n, l_key) * 0.55 + 0.45, 0.0, 1.0), 1.35);
    let rim = safe_pow(clamp(1.0 - abs(dot(n, v)), 0.0, 1.0), 2.2);
    let spec_key = safe_pow(clamp(dot(reflect(-l_key, n), v), 0.0, 1.0), sharpness);
    let spec_rim = safe_pow(clamp(dot(reflect(-l_rim, n), v), 0.0, 1.0), sharpness * 0.65);

    let color_flow = 0.5 + 0.5 * sin(ang * 1.6 + phase * 1.1);
    let albedo = mix(c_prim, c_sec, smoothstep(0.15, 0.85, color_flow));
    let rib_mod = 0.74 + 0.26 * smoothstep(-0.2, 0.9, sin(ct * 6.0 + ang * 2.0 - phase * 0.8));

    var body = albedo * (0.20 + 0.82 * diff_key) * rib_mod;
    body += mix(albedo, c_hi, 0.52) * rim * 0.56;
    body += c_hi * (spec_key * 0.62 + spec_rim * 0.26);

    return body * core_band + albedo * soft_halo * (0.48 + 0.34 * color_flow);
}

fn shade_glass_volume(
    d: f32,
    grad_dir: vec2<f32>,
    depth_frac: f32,
    c_prim: vec3<f32>,
    c_sec: vec3<f32>,
    c_hi: vec3<f32>,
    l_key: vec3<f32>,
    l_rim: vec3<f32>,
) -> vec3<f32> {
    if (d > 0.20) {
        return vec3<f32>(0.0);
    }
    let mask = 1.0 - smoothstep(-0.005, 0.006, d);
    let nz = sqrt(max(1.0 - depth_frac * depth_frac, 0.02));
    let n = normalize(vec3<f32>(grad_dir * (0.86 * depth_frac), nz));
    let v = vec3<f32>(0.0, 0.0, 1.0);
    let diff = clamp(dot(n, l_key) * 0.58 + 0.42, 0.0, 1.0);
    let fres = safe_pow(max(1.0 - nz, 0.0), 2.5);
    let spec = safe_pow(clamp(dot(reflect(-l_key, n), v), 0.0, 1.0), 30.0);
    let spec2 = safe_pow(clamp(dot(reflect(-l_rim, n), v), 0.0, 1.0), 18.0);

    var body = mix(c_prim * 0.50, c_sec * 0.80, diff * 0.78);
    body += mix(c_sec, c_hi, 0.52) * fres * 0.62;
    body += c_hi * (spec * 0.64 + spec2 * 0.24);

    let halo = exp(-max(d, 0.0) * 14.0) * 0.22;
    return body * mask + mix(c_prim, c_sec, 0.35) * halo;
}

fn finalize_obsidian(col_in: vec3<f32>, frag_coord: vec2<f32>, t: f32) -> vec4<f32> {
    // Clean filmic shoulder keeps highlights jewel-toned & prevents blown-out white behind UI text.
    var col = col_in / (1.0 + col_in * 0.62);

    let dither = (hash21(frag_coord + vec2<f32>(fract(t * 7.3))) - 0.5) * (0.85 / 255.0);
    col = clamp(col + vec3<f32>(dither), vec3<f32>(0.016, 0.019, 0.026), vec3<f32>(0.96));
    if (max(col.r, max(col.g, col.b)) < 0.08 && abs(col.r - col.g) < 0.015 && abs(col.r - col.b) < 0.015) {
        col.b = max(col.b, col.r + 0.012);
    }
    return vec4<f32>(encode_output(col), 1.0);
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    let frag_coord = in.pos.xy;
    let res = max(u.resolution_scale_time.xy, vec2<f32>(1.0));
    let scale = max(u.resolution_scale_time.z, 0.5);
    let t = u.resolution_scale_time.w;
    let pointer = u.pointer_connect.xy;
    let pointer_active = u.pointer_connect.z;
    let conn_m = clamp(u.pointer_connect.w, 0.0, 1.0);
    let conn_p = clamp(u.pulse_style.x, 0.0, 1.0);
    let seed = u.pulse_style.y;
    let hue_shift = u.pulse_style.z;
    let intensity = u.pulse_style.w;

    let uv = frag_coord / res;
    let aspect = res.x / res.y;
    let p_base = (uv - vec2<f32>(0.5)) * vec2<f32>(aspect, 1.0);
    let shape_id = u.shape_params.x;
    let shape_fade = clamp(u.shape_params.y, 0.0, 1.0);
    let shape_scale = max(u.shape_params.z, 0.5);
    let shape_twist = u.shape_params.w;
    let p = rot2(p_base / shape_scale, shape_twist);

    let c_base = shift_hue(u.base_color.xyz, hue_shift * 0.20);
    let speed = 0.14 + 0.07 * conn_p + 0.02 * conn_m;

    var c_prim = shift_hue(u.primary_color.xyz, hue_shift);
    var c_sec = shift_hue(u.secondary_color.xyz, hue_shift);
    var c_hi = shift_hue(u.highlight_color.xyz, hue_shift * 0.45);
    c_prim = mix(c_prim, vec3<f32>(0.06, 0.25, 0.66), conn_p * 0.72);
    c_sec = mix(c_sec, vec3<f32>(0.16, 0.44, 0.90), conn_p * 0.72);
    c_hi = mix(c_hi, vec3<f32>(0.76, 0.86, 0.99), conn_p * 0.55);
    c_prim = mix(c_prim, vec3<f32>(0.05, 0.37, 0.31), conn_m * 0.78);
    c_sec = mix(c_sec, vec3<f32>(0.12, 0.61, 0.47), conn_m * 0.78);
    c_hi = mix(c_hi, vec3<f32>(0.75, 0.94, 0.88), conn_m * 0.52);

    let amp = clamp(intensity, 0.35, 1.35) * (0.76 + 0.05 * conn_m + 0.05 * conn_p);
    let radial = length(p_base * vec2<f32>(0.75, 1.0));
    var col = mix(c_base * 1.35, c_base * 0.72, smoothstep(0.0, 1.05, radial));

    let l_key = normalize(vec3<f32>(0.58 + sin(t * 0.18) * 0.16, -0.54, 0.62));
    let l_rim = normalize(vec3<f32>(-0.72, 0.52, 0.46));

    var figure = vec3<f32>(0.0);
    if (shape_fade > 0.002) {
        if (shape_id < 0.5) {
            // 0: Rings combo
            let arc_main = eval_arc(
                p,
                vec2<f32>(
                    -0.14 + sin(t * 0.16 + seed) * 0.05 + 0.03 * conn_m - 0.02 * conn_p,
                    0.04 + cos(t * 0.13) * 0.04 - 0.02 * conn_m,
                ),
                vec2<f32>(0.84 + 0.04 * conn_m, 1.24 - 0.05 * conn_m),
                -0.46 + sin(t * 0.11 + seed * 0.4) * 0.06 + 0.14 * conn_m - 0.10 * conn_p,
                0.54 + 0.02 * conn_m,
                0.088,
            );
            let col_main = shade_tube(arc_main, c_prim, c_sec, c_hi, l_key, l_rim, t * speed + seed, 24.0);

            let arc_cross = eval_arc(
                p,
                vec2<f32>(
                    0.28 + cos(t * 0.18 - seed * 0.6) * 0.05 - 0.03 * conn_m,
                    -0.10 + sin(t * 0.15 + seed) * 0.04 + 0.03 * conn_p,
                ),
                vec2<f32>(1.06, 0.78 + 0.04 * conn_p),
                0.58 + cos(t * 0.10) * 0.05 - 0.12 * conn_m + 0.09 * conn_p,
                0.46,
                0.064,
            );
            let col_cross = shade_tube(arc_cross, mix(c_prim, c_sec, 0.45), c_hi * 0.92, c_hi, l_rim, l_key, -t * speed * 1.15 + seed * 1.3, 28.0);

            let arc_echo = eval_arc(p, vec2<f32>(-0.62 + cos(t * 0.12) * 0.04, -0.22 + sin(t * 0.14) * 0.04), vec2<f32>(1.05, 0.92), 0.35, 0.28, 0.048);
            let col_echo = shade_tube(arc_echo, c_sec, c_prim, c_hi, l_key, l_rim, t * speed * 0.85 + 2.1, 24.0) * 0.84;

            let arc_br = eval_arc(p, vec2<f32>(0.60 + sin(t * 0.13) * 0.03, 0.30 + cos(t * 0.11) * 0.03), vec2<f32>(0.95, 1.05), -0.32, 0.25, 0.042);
            let col_br = shade_tube(arc_br, c_prim, c_sec, c_hi, l_rim, l_key, -t * speed * 0.95 + 0.8, 22.0) * 0.80;

            let arc_thin = eval_arc(p, vec2<f32>(-0.02 + sin(t * 0.14) * 0.04, 0.02 + cos(t * 0.16) * 0.03), vec2<f32>(0.92, 1.06), 0.18, 0.72, 0.012);
            let thin_ratio = max(arc_thin.x, 0.0) / 0.016;
            let thin_line = exp(-(thin_ratio * thin_ratio));
            let col_thin = mix(c_sec, c_hi, 0.45) * thin_line * (0.30 + 0.18 * sin(arc_thin.z * 2.0 + t * 0.6));

            let sph_c = vec2<f32>(-0.34 + sin(t * 0.19 + seed) * 0.06, -0.24 + cos(t * 0.15) * 0.04);
            let col_sph = shade_glass_volume(length(p - sph_c) - 0.19, normalize(p - sph_c + vec2<f32>(1e-4)), clamp(length(p - sph_c) / 0.19, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim);
            let sph2_c = vec2<f32>(0.56 + cos(t * 0.14) * 0.04, -0.26 + sin(t * 0.17) * 0.03);
            let col_sph2 = shade_glass_volume(length(p - sph2_c) - 0.15, normalize(p - sph2_c + vec2<f32>(1e-4)), clamp(length(p - sph2_c) / 0.15, 0.0, 1.0), c_sec, c_prim, c_hi, l_rim, l_key);

            figure = col_echo + col_br + col_sph + col_sph2 + col_cross * 0.92 + col_main + col_thin;
            if (conn_p > 0.01) {
                let p_ratio = abs(arc_main.x) / 0.035;
                let p_band = exp(-(p_ratio * p_ratio)) * (0.5 + 0.5 * sin(arc_main.z * 3.0 - t * 1.5));
                figure += mix(c_sec, vec3<f32>(0.45, 0.80, 1.0), 0.5) * p_band * conn_p * 0.35;
            }
        } else if (shape_id < 1.5) {
            // 1: Torus combo
            let center = vec2<f32>(-0.08 + sin(t * 0.12) * 0.05, 0.02 + cos(t * 0.10) * 0.03);
            let axis = vec2<f32>(0.88, 1.20 + 0.05 * sin(t * 0.14));
            let rot = -0.35 + sin(t * 0.08) * 0.18 + 0.12 * conn_m;
            let arc = eval_arc(p, center, axis, rot, 0.44, 0.135);
            let arc_inner = eval_arc(p, center, axis, rot, 0.44 + 0.036 * sin(arc.z * 3.0 - t * 0.65), 0.036);
            let inner_t = max(arc_inner.x, 0.0) / 0.042;
            let inner_glow = mix(c_sec, c_hi, 0.42) * exp(-(inner_t * inner_t)) * 0.54;

            let arc_l = eval_arc(p, vec2<f32>(-0.62 + cos(t * 0.14) * 0.03, -0.26 + sin(t * 0.12) * 0.03), vec2<f32>(1.0, 1.15), 0.48, 0.26, 0.072);
            let arc_r = eval_arc(p, vec2<f32>(0.56 + sin(t * 0.11) * 0.04, 0.24 + cos(t * 0.13) * 0.03), vec2<f32>(1.12, 0.90), -0.52, 0.29, 0.078);
            let sph_c = vec2<f32>(0.48 + cos(t * 0.13) * 0.04, -0.28 + sin(t * 0.16) * 0.03);
            let sph = shade_glass_volume(length(p - sph_c) - 0.14, normalize(p - sph_c + vec2<f32>(1e-4)), clamp(length(p - sph_c) / 0.14, 0.0, 1.0), c_sec, c_prim, c_hi, l_rim, l_key);
            figure = shade_tube(arc_l, c_sec, c_prim, c_hi, l_rim, l_key, -t * speed * 0.9 + 1.1, 24.0) * 0.82
                + shade_tube(arc_r, c_prim, c_sec, c_hi, l_key, l_rim, t * speed * 1.05 + 2.4, 24.0) * 0.86
                + sph
                + shade_tube(arc, c_prim, c_sec, c_hi, l_key, l_rim, t * speed + seed, 28.0)
                + inner_glow;
        } else if (shape_id < 2.5) {
            // 2: Mobius combo
            let q = rot2(p, -0.24 + sin(t * 0.09) * 0.10 + 0.10 * conn_m);
            let left_loop = eval_arc(q, vec2<f32>(-0.34, 0.0), vec2<f32>(1.0, 1.06), 0.0, 0.30, 0.084);
            let right_loop = eval_arc(q, vec2<f32>(0.34, 0.0), vec2<f32>(1.0, 1.06), 0.0, 0.30, 0.084);
            let c_l = shade_tube(left_loop, c_prim, c_sec, c_hi, l_key, l_rim, t * speed + seed, 26.0);
            let c_r = shade_tube(right_loop, c_sec, c_prim, c_hi, l_rim, l_key, -t * speed * 1.05 + 1.57 + seed, 26.0);
            let twist_blend = smoothstep(-0.20, 0.20, q.x * q.y * 8.0);
            let hero = mix(c_l + c_r * 0.85, c_r + c_l * 0.85, twist_blend);

            let top_halo = eval_arc(p, vec2<f32>(-0.56, 0.30), vec2<f32>(1.12, 0.86), 0.30, 0.28, 0.044);
            let bot_halo = eval_arc(p, vec2<f32>(0.58, -0.28), vec2<f32>(0.92, 1.12), -0.40, 0.26, 0.044);
            figure = shade_tube(top_halo, c_sec, c_prim, c_hi, l_key, l_rim, t * speed * 0.8 + 0.7, 22.0) * 0.76
                + shade_tube(bot_halo, c_prim, c_sec, c_hi, l_rim, l_key, -t * speed * 0.9 + 2.0, 22.0) * 0.78
                + hero;
        } else if (shape_id < 3.5) {
            // 3: Sphere combo
            let c = vec2<f32>(-0.04 + sin(t * 0.11) * 0.04, 0.02 + cos(t * 0.09) * 0.03);
            let r = 0.38 + 0.018 * conn_m;
            let d = length(p - c) - r;
            let q = rot2(p - c, 0.42 + t * speed * 0.45);
            let inner_ring = eval_arc(q, vec2<f32>(0.0), vec2<f32>(1.0, 2.35), 0.0, 0.28, 0.032);
            let ir_t = max(inner_ring.x, 0.0) / 0.056;
            let ir_glow = exp(-(ir_t * ir_t)) * (1.0 - smoothstep(-0.01, 0.04, d));
            let ir_col = mix(c_sec, c_hi, 0.40);
            let orb = shade_glass_volume(d, normalize(p - c + vec2<f32>(1e-4)), clamp(length(p - c) / r, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim);

            let s1 = vec2<f32>(-0.62 + sin(t * 0.14) * 0.04, -0.22 + cos(t * 0.12) * 0.03);
            let s2 = vec2<f32>(0.58 + cos(t * 0.13) * 0.04, -0.24 + sin(t * 0.15) * 0.03);
            let s3 = vec2<f32>(0.46 + sin(t * 0.12) * 0.03, 0.30 + cos(t * 0.14) * 0.03);
            let s4 = vec2<f32>(-0.48 + cos(t * 0.15) * 0.03, 0.32 + sin(t * 0.11) * 0.03);
            let c1 = shade_glass_volume(length(p - s1) - 0.19, normalize(p - s1 + vec2<f32>(1e-4)), clamp(length(p - s1) / 0.19, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim);
            let c2 = shade_glass_volume(length(p - s2) - 0.22, normalize(p - s2 + vec2<f32>(1e-4)), clamp(length(p - s2) / 0.22, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim);
            let c3 = shade_glass_volume(length(p - s3) - 0.14, normalize(p - s3 + vec2<f32>(1e-4)), clamp(length(p - s3) / 0.14, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim);
            let c4 = shade_glass_volume(length(p - s4) - 0.13, normalize(p - s4 + vec2<f32>(1e-4)), clamp(length(p - s4) / 0.13, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim);
            let big_orbit = eval_arc(p, c, vec2<f32>(1.0, 0.62), -0.35, 0.72, 0.014);
            let bo_t = max(big_orbit.x, 0.0) / 0.018;
            let bo_col = mix(c_sec, c_hi, 0.35) * exp(-(bo_t * bo_t)) * 0.34;
            figure = c1 + c2 + c3 + c4 + bo_col + orb + ir_col * ir_glow * 0.72;
        } else if (shape_id < 4.5) {
            // 4: Cube combo
            let q = rot2(p - vec2<f32>(-0.04, 0.0), 0.36 + sin(t * 0.10) * 0.24 + 0.12 * conn_m);
            let d = sd_round_box2(q, vec2<f32>(0.31, 0.31), 0.105);
            let hero = shade_glass_volume(d, normalize(q + vec2<f32>(1e-4)), clamp(length(q) / 0.38, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim);

            let q1 = rot2(p - vec2<f32>(-0.62, -0.22 + sin(t * 0.14) * 0.03), -0.28 + cos(t * 0.08) * 0.12);
            let q2 = rot2(p - vec2<f32>(0.56, -0.20 + cos(t * 0.13) * 0.03), 0.52 + sin(t * 0.09) * 0.14);
            let q3 = rot2(p - vec2<f32>(0.46, 0.30 + sin(t * 0.11) * 0.03), -0.44 + cos(t * 0.07) * 0.10);
            let q4 = rot2(p - vec2<f32>(-0.46, 0.32 + cos(t * 0.12) * 0.03), 0.22 + sin(t * 0.08) * 0.10);
            let b1 = shade_glass_volume(sd_round_box2(q1, vec2<f32>(0.19, 0.19), 0.065), normalize(q1 + vec2<f32>(1e-4)), clamp(length(q1) / 0.24, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim);
            let b2 = shade_glass_volume(sd_round_box2(q2, vec2<f32>(0.21, 0.21), 0.072), normalize(q2 + vec2<f32>(1e-4)), clamp(length(q2) / 0.26, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim);
            let b3 = shade_glass_volume(sd_round_box2(q3, vec2<f32>(0.15, 0.15), 0.052), normalize(q3 + vec2<f32>(1e-4)), clamp(length(q3) / 0.19, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim);
            let b4 = shade_glass_volume(sd_round_box2(q4, vec2<f32>(0.14, 0.14), 0.050), normalize(q4 + vec2<f32>(1e-4)), clamp(length(q4) / 0.18, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim);
            figure = b1 + b2 + b3 + b4 + hero;
        } else if (shape_id < 5.5) {
            // 5: Capsule combo
            let q = rot2(p, -0.32 + sin(t * 0.09) * 0.05);
            let c1 = vec2<f32>(-0.14, 0.10 + sin(t * 0.15) * 0.03);
            let c2 = vec2<f32>(0.18, -0.11 + cos(t * 0.14) * 0.03);
            let c3 = vec2<f32>(-0.58, -0.22 + cos(t * 0.13) * 0.03);
            let c4 = vec2<f32>(0.58, 0.24 + sin(t * 0.12) * 0.03);
            let c5 = vec2<f32>(0.46, -0.36 + cos(t * 0.16) * 0.025);
            let g1 = shade_glass_volume(sd_capsule2(q, c1 + vec2<f32>(-0.28, 0.0), c1 + vec2<f32>(0.28, 0.0), 0.118), vec2<f32>(0.0, sign(q.y - c1.y)), clamp(abs(q.y - c1.y) / 0.118, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim);
            let g2 = shade_glass_volume(sd_capsule2(q, c2 + vec2<f32>(-0.24, 0.0), c2 + vec2<f32>(0.24, 0.0), 0.098), vec2<f32>(0.0, sign(q.y - c2.y)), clamp(abs(q.y - c2.y) / 0.098, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim);
            let g3 = shade_glass_volume(sd_capsule2(q, c3 + vec2<f32>(-0.24, 0.0), c3 + vec2<f32>(0.24, 0.0), 0.092), vec2<f32>(0.0, sign(q.y - c3.y)), clamp(abs(q.y - c3.y) / 0.092, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim);
            let g4 = shade_glass_volume(sd_capsule2(q, c4 + vec2<f32>(-0.26, 0.0), c4 + vec2<f32>(0.26, 0.0), 0.096), vec2<f32>(0.0, sign(q.y - c4.y)), clamp(abs(q.y - c4.y) / 0.096, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim);
            let g5 = shade_glass_volume(sd_capsule2(q, c5 + vec2<f32>(-0.19, 0.0), c5 + vec2<f32>(0.19, 0.0), 0.078), vec2<f32>(0.0, sign(q.y - c5.y)), clamp(abs(q.y - c5.y) / 0.078, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim);
            figure = g3 + g4 + g5 + g2 * 0.92 + g1;
        } else if (shape_id < 6.5) {
            // 6: Wave combo
            let q = rot2(p, -0.22);
            let w1 = q.y - 0.16 * sin(q.x * 2.8 + t * speed * 1.6 + seed) + 0.10;
            let w2 = q.y - 0.14 * cos(q.x * 2.5 - t * speed * 1.3 + seed) - 0.14;
            let w3 = q.y - 0.12 * sin(q.x * 2.2 - t * speed * 1.1 + seed + 1.4) + 0.36;
            let w4 = q.y - 0.11 * cos(q.x * 2.4 + t * speed * 1.0 + seed + 2.2) - 0.38;
            let g1 = shade_glass_volume(abs(w1) - 0.092, vec2<f32>(0.0, sign(w1)), clamp(abs(w1) / 0.092, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim);
            let g2 = shade_glass_volume(abs(w2) - 0.070, vec2<f32>(0.0, sign(w2)), clamp(abs(w2) / 0.070, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim);
            let g3 = shade_glass_volume(abs(w3) - 0.056, vec2<f32>(0.0, sign(w3)), clamp(abs(w3) / 0.056, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim) * 0.78;
            let g4 = shade_glass_volume(abs(w4) - 0.052, vec2<f32>(0.0, sign(w4)), clamp(abs(w4) / 0.052, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim) * 0.76;
            figure = g3 + g4 + g2 * 0.88 + g1;
        } else {
            // 7: Crystal combo
            let q = rot2(p - vec2<f32>(-0.02, 0.0), sin(t * 0.09) * 0.14 + 0.08 * conn_m);
            let d = sd_diamond2(q, 0.34, 0.075);
            let f_norm = normalize(vec2<f32>(mix(-0.75, 0.75, smoothstep(-0.01, 0.01, q.x)), q.y * 0.85) + vec2<f32>(1e-4, 0.0));
            let hero = shade_glass_volume(d, f_norm, clamp(length(q) / 0.42, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim)
                + c_hi * exp(-abs(q.x) * 32.0) * (1.0 - smoothstep(-0.004, 0.004, d)) * 0.24;

            let q1 = rot2(p - vec2<f32>(-0.62, -0.18 + sin(t * 0.13) * 0.03), -0.32);
            let q2 = rot2(p - vec2<f32>(0.58, -0.20 + cos(t * 0.14) * 0.03), 0.38);
            let q3 = rot2(p - vec2<f32>(0.46, 0.30 + sin(t * 0.12) * 0.03), -0.24);
            let q4 = rot2(p - vec2<f32>(-0.46, 0.32 + cos(t * 0.11) * 0.03), 0.28);
            let s1 = shade_glass_volume(sd_diamond2(q1, 0.22, 0.05), normalize(vec2<f32>(mix(-0.7, 0.7, smoothstep(-0.01, 0.01, q1.x)), q1.y * 0.8) + vec2<f32>(1e-4, 0.0)), clamp(length(q1) / 0.28, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim);
            let s2 = shade_glass_volume(sd_diamond2(q2, 0.24, 0.055), normalize(vec2<f32>(mix(-0.7, 0.7, smoothstep(-0.01, 0.01, q2.x)), q2.y * 0.8) + vec2<f32>(1e-4, 0.0)), clamp(length(q2) / 0.30, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim);
            let s3 = shade_glass_volume(sd_diamond2(q3, 0.16, 0.04), normalize(vec2<f32>(mix(-0.7, 0.7, smoothstep(-0.01, 0.01, q3.x)), q3.y * 0.8) + vec2<f32>(1e-4, 0.0)), clamp(length(q3) / 0.20, 0.0, 1.0), c_sec, c_prim, c_hi, l_key, l_rim);
            let s4 = shade_glass_volume(sd_diamond2(q4, 0.15, 0.04), normalize(vec2<f32>(mix(-0.7, 0.7, smoothstep(-0.01, 0.01, q4.x)), q4.y * 0.8) + vec2<f32>(1e-4, 0.0)), clamp(length(q4) / 0.19, 0.0, 1.0), c_prim, c_sec, c_hi, l_key, l_rim);
            figure = s1 + s2 + s3 + s4 + hero;
        }
    }

    col += figure * amp * shape_fade;

    let d_ptr = length((frag_coord - pointer) / (260.0 * scale));
    col += mix(c_sec, c_hi, 0.4) * exp(-(d_ptr * d_ptr)) * pointer_active * 0.025;

    return finalize_obsidian(col, frag_coord, t);
}

// Ultra-cheap obsidian studio aurora for weak GPUs / GraphicsMode::Lite (0 blur, 0 SDF branching).
@fragment
fn fs_lite(in: VsOut) -> @location(0) vec4<f32> {
    let frag_coord = in.pos.xy;
    let res = max(u.resolution_scale_time.xy, vec2<f32>(1.0));
    let t = u.resolution_scale_time.w;
    let conn_m = clamp(u.pointer_connect.w, 0.0, 1.0);
    let conn_p = clamp(u.pulse_style.x, 0.0, 1.0);
    let hue_shift = u.pulse_style.z;
    let intensity = clamp(u.pulse_style.w, 0.35, 1.35);

    let uv = frag_coord / res;
    let aspect = res.x / res.y;
    let p = (uv - vec2<f32>(0.5)) * vec2<f32>(aspect, 1.0);

    let c_base = shift_hue(u.base_color.xyz, hue_shift * 0.20);
    var c_prim = shift_hue(u.primary_color.xyz, hue_shift);
    var c_sec = shift_hue(u.secondary_color.xyz, hue_shift);
    c_prim = mix(c_prim, vec3<f32>(0.06, 0.25, 0.66), conn_p * 0.72);
    c_sec = mix(c_sec, vec3<f32>(0.16, 0.44, 0.90), conn_p * 0.72);
    c_prim = mix(c_prim, vec3<f32>(0.05, 0.37, 0.31), conn_m * 0.78);
    c_sec = mix(c_sec, vec3<f32>(0.12, 0.61, 0.47), conn_m * 0.78);

    let radial = length(p * vec2<f32>(0.75, 1.0));
    var col = mix(c_base * 1.40, c_base * 0.72, smoothstep(0.0, 1.05, radial));

    let g1_c = vec2<f32>(-0.22 + sin(t * 0.12) * 0.06, -0.06 + cos(t * 0.09) * 0.04);
    let g2_c = vec2<f32>(0.26 + cos(t * 0.10) * 0.05, 0.14 + sin(t * 0.11) * 0.04);
    let g1 = exp(-dot(p - g1_c, p - g1_c) * 3.1);
    let g2 = exp(-dot(p - g2_c, p - g2_c) * 3.8);
    let sheen_t = abs(p.y + p.x * 0.28 + sin(t * 0.08) * 0.05) * 4.5;
    let sheen = exp(-(sheen_t * sheen_t)) * 0.12;

    col += (c_prim * g1 * 0.56 + c_sec * g2 * 0.44 + mix(c_prim, c_sec, 0.5) * sheen) * intensity;
    return finalize_obsidian(col, frag_coord, t);
}
