// True Architectural Optical Fluted (Reeded) Glass + Unified Crystal Capsule Optics (WGSL)
// Faithful 1:1 port + Rgba16Float pyramid refinement of `liquid_glass.sksl` (astat-liquid-poc v7.0.0).
//
// Inputs:
//   t_sharp : full-res obsidian studio + 3D sculptural figures + scene-plane "astat^core"
//   t_soft  : half-res Dual-Kawase soft blur (2 levels — silky crystal bevel diffusion)
//   t_deep  : half-res Dual-Kawase deep blur (4 levels — creamy Node Pill & Switch capsules)
//
// Also exposes `fs_lite` for zero-blur specular hairline glass cards on weak GPUs.

struct GlassUniforms {
    // x = width_px, y = height_px, z = scale, w = time_sec
    resolution_scale_time: vec4<f32>,
    // x = pointer_x, y = pointer_y, z = connect_mix, w = connecting_pulse
    pointer_mix_pulse: vec4<f32>,
    // x = flute_strength, y = home_alpha, z = drawer_open, w = srgb_to_linear flag
    flags: vec4<f32>,
    // Centered (cx, cy, half_w, half_h) in physical px
    nav_rail_rect: vec4<f32>,
    card0_rect: vec4<f32>,
    card1_rect: vec4<f32>,
    card2_rect: vec4<f32>,
    card3_rect: vec4<f32>,
    card4_rect: vec4<f32>,
    // x = nav_rail_r, y = card0_r, z = card1_r, w = card2_r
    radii_a: vec4<f32>,
    // x = card3_r, y = card4_r, z = node_pill_r, w unused
    radii_b: vec4<f32>,
    // Home Connect Lens orb + satellite droplet
    orb_rect: vec4<f32>,
    // x = orb_hover, y = orb_press, zw unused
    orb_params: vec4<f32>,
    // x = sat_x, y = sat_y, z = sat_radius, w = sat_merge_k
    satellite: vec4<f32>,
    // Home Node Pill + morphing liquid drawer
    node_pill_rect: vec4<f32>,
    drawer_rect: vec4<f32>,
    // Up to 6 unified crystal segmented switches (track + thumb)
    sw_t: array<vec4<f32>, 6>,
    sw_k: array<vec4<f32>, 6>,
};

@group(0) @binding(0)
var<uniform> u: GlassUniforms;

@group(0) @binding(1)
var t_sharp: texture_2d<f32>;

@group(0) @binding(2)
var t_soft: texture_2d<f32>;

@group(0) @binding(3)
var t_deep: texture_2d<f32>;

@group(0) @binding(4)
var s_linear: sampler;

struct VsOut {
    @builtin(position) pos: vec4<f32>,
};

@vertex
fn vs_main(@builtin(vertex_index) vid: u32) -> VsOut {
    let x = f32((vid << 1u) & 2u) * 2.0 - 1.0;
    let y = f32(vid & 2u) * 2.0 - 1.0;
    var out: VsOut;
    out.pos = vec4<f32>(x, y, 0.0, 1.0);
    return out;
}

fn safe_pow(base: f32, exp_v: f32) -> f32 {
    return pow(max(base, 0.0), exp_v);
}

fn srgb_to_linear_ch(c: f32) -> f32 {
    if (c <= 0.04045) {
        return c / 12.92;
    }
    return pow((c + 0.055) / 1.055, 2.4);
}

fn encode_output(col: vec3<f32>) -> vec3<f32> {
    if (u.flags.w > 0.5) {
        return vec3<f32>(
            srgb_to_linear_ch(col.r),
            srgb_to_linear_ch(col.g),
            srgb_to_linear_ch(col.b),
        );
    }
    return col;
}

fn smax(a: f32, b: f32, k: f32) -> f32 {
    if (k <= 0.001) {
        return max(a, b);
    }
    let h = clamp(0.5 + 0.5 * (b - a) / k, 0.0, 1.0);
    return mix(a, b, h) + k * h * (1.0 - h);
}

fn smin(a: f32, b: f32, k: f32) -> f32 {
    if (k <= 0.001) {
        return min(a, b);
    }
    let h = clamp(0.5 + 0.5 * (b - a) / k, 0.0, 1.0);
    return mix(b, a, h) - k * h * (1.0 - h);
}

// Crease-free C2-smooth Rounded Box SDF (zero 45-degree diagonal seams)
fn sd_smooth_box(p: vec2<f32>, half_size: vec2<f32>, radius: f32) -> f32 {
    if (half_size.x <= 1.0 || half_size.y <= 1.0) {
        return 1e5;
    }
    let r = clamp(radius, 0.0, min(half_size.x, half_size.y));
    let q = abs(p) - half_size + vec2<f32>(r);
    let o = max(q, vec2<f32>(0.0));
    let outside = length(o);
    let smooth_k = max(r * 0.72, 12.0);
    let inside = min(smax(q.x, q.y, smooth_k), 0.0);
    return outside + inside - r;
}

// Exact stadium/pill SDF for slim switches and node selector (sharp crisp capsule edges)
fn sd_pill(p: vec2<f32>, half_size: vec2<f32>) -> f32 {
    if (half_size.x <= 1.0 || half_size.y <= 1.0) {
        return 1e5;
    }
    let r = min(half_size.x, half_size.y);
    let q = abs(p) - half_size + vec2<f32>(r);
    return length(max(q, vec2<f32>(0.0))) + min(max(q.x, q.y), 0.0) - r;
}

fn sd_ellipse_orb(p: vec2<f32>, half_size: vec2<f32>) -> f32 {
    if (half_size.x <= 1.0 || half_size.y <= 1.0) {
        return 1e5;
    }
    let q = p / half_size;
    let k = length(q);
    if (k < 1e-5) {
        return -min(half_size.x, half_size.y);
    }
    return (k - 1.0) * min(half_size.x, half_size.y);
}

fn hash21(p: vec2<f32>) -> f32 {
    return fract(sin(dot(p, vec2<f32>(127.1, 311.7))) * 43758.5453);
}

fn bevel_height(d: f32, bevel_w: f32, softness: f32) -> f32 {
    let x = max(-d / max(bevel_w, 1.0), 0.0);
    let smooth_exp = 1.0 - exp(-x * 2.15);
    let rim = sqrt(max(1.0 - exp(-x * 3.85), 0.0));
    return mix(rim, smooth_exp, clamp(softness, 0.0, 1.0));
}

fn sample_sharp_px(coord: vec2<f32>) -> vec3<f32> {
    let res = max(u.resolution_scale_time.xy, vec2<f32>(1.0));
    let uv = clamp(coord, vec2<f32>(1.0), res - vec2<f32>(1.0)) / res;
    return textureSampleLevel(t_sharp, s_linear, uv, 0.0).rgb;
}

fn sample_pyramid(coord: vec2<f32>, frost: f32, deep_mix: f32) -> vec3<f32> {
    let res = max(u.resolution_scale_time.xy, vec2<f32>(1.0));
    let uv = clamp(coord, vec2<f32>(1.0), res - vec2<f32>(1.0)) / res;
    let sharp = textureSampleLevel(t_sharp, s_linear, uv, 0.0).rgb;
    if (frost <= 0.01 && deep_mix <= 0.005) {
        return sharp;
    }
    let soft = textureSampleLevel(t_soft, s_linear, uv, 0.0).rgb;
    var col = mix(sharp, soft, clamp(frost, 0.0, 1.0));
    if (deep_mix > 0.005) {
        let deep = textureSampleLevel(t_deep, s_linear, uv, 0.0).rgb;
        col = mix(col, deep, clamp(deep_mix, 0.0, 1.0));
    }
    return col;
}

// 5-band Cauchy spectral dispersion along refracted ray
fn refract_spectral(
    coord: vec2<f32>,
    n: vec3<f32>,
    i_dir: vec3<f32>,
    base_ior: f32,
    cauchy_b: f32,
    ray_scale: f32,
    frost: f32,
    deep_mix: f32,
) -> vec3<f32> {
    let r0 = refract(i_dir, n, 1.0 / (base_ior + cauchy_b * 1.05));
    let r1 = refract(i_dir, n, 1.0 / (base_ior + cauchy_b * 0.55));
    let r2 = refract(i_dir, n, 1.0 / (base_ior));
    let r3 = refract(i_dir, n, 1.0 / max(base_ior - cauchy_b * 0.30, 1.01));
    let r4 = refract(i_dir, n, 1.0 / max(base_ior - cauchy_b * 0.58, 1.01));

    let s0 = sample_pyramid(coord + r0.xy * ray_scale, frost, deep_mix);
    let s1 = sample_pyramid(coord + r1.xy * ray_scale, frost, deep_mix);
    let s2 = sample_pyramid(coord + r2.xy * ray_scale, frost, deep_mix);
    let s3 = sample_pyramid(coord + r3.xy * ray_scale, frost, deep_mix);
    let s4 = sample_pyramid(coord + r4.xy * ray_scale, frost, deep_mix);

    return s0 * vec3<f32>(0.06, 0.04, 0.50)
        + s1 * vec3<f32>(0.04, 0.28, 0.44)
        + s2 * vec3<f32>(0.18, 0.48, 0.06)
        + s3 * vec3<f32>(0.38, 0.20, 0.00)
        + s4 * vec3<f32>(0.34, 0.00, 0.00);
}

// =========================================================================
// TRUE THICK ARCHITECTURAL FLUTED (REEDED) OPTICAL GLASS
// Wide plano-convex vertical glass cylinders (24-29dp pitch) with strong
// image shear/stepping, Cauchy R/G/B edge fringes, noble quartz smoke tint,
// tight specular ridge highlights & razor-clean bright inter-reed cusps.
// =========================================================================
fn shade_fluted_card(
    frag_coord: vec2<f32>,
    under_col: vec3<f32>,
    rect: vec4<f32>,
    radius: f32,
    s: f32,
    bevel_width_dp: f32,
    shadow_spread_dp: f32,
    flute_pitch_dp: f32,
    reed_amp: f32,
    tint_opacity: f32,
    state_tint_mix: f32,
    rim_accent: vec3<f32>,
) -> vec3<f32> {
    let pointer = u.pointer_mix_pulse.xy;
    let flute_strength = clamp(u.flags.x, 0.0, 1.0);

    let d = sd_smooth_box(frag_coord - rect.xy, rect.zw, radius);
    let shadow_mask = 1.0 - smoothstep(-6.0 * s, shadow_spread_dp * s, d);
    let bg = under_col * (1.0 - 0.42 * shadow_mask);
    if (d > 2.2) {
        return bg;
    }

    let bevel_w = bevel_width_dp * s;
    let eps = 3.2 * s;
    let d_l = sd_smooth_box(frag_coord - vec2<f32>(eps, 0.0) - rect.xy, rect.zw, radius);
    let d_r = sd_smooth_box(frag_coord + vec2<f32>(eps, 0.0) - rect.xy, rect.zw, radius);
    let d_u = sd_smooth_box(frag_coord - vec2<f32>(0.0, eps) - rect.xy, rect.zw, radius);
    let d_d = sd_smooth_box(frag_coord + vec2<f32>(0.0, eps) - rect.xy, rect.zw, radius);

    let h_l = bevel_height(d_l, bevel_w, 0.62);
    let h_r = bevel_height(d_r, bevel_w, 0.62);
    let h_u = bevel_height(d_u, bevel_w, 0.62);
    let h_d = bevel_height(d_d, bevel_w, 0.62);

    var bevel_grad = vec2<f32>(h_l - h_r, h_u - h_d) * (1.9 / eps) * (11.5 * s);
    let bg_len = length(bevel_grad);
    if (bg_len > 0.88) {
        bevel_grad *= (0.88 / bg_len);
    }
    let out_dir = normalize(vec2<f32>(d_r - d_l, d_d - d_u) + vec2<f32>(1e-4, 0.0));

    let x_in = max(-d / bevel_w, 0.0);
    let bevel_band = exp(-x_in * 2.35);

    // Broad optical cylindrical lenses (24-29dp wide glass rods).
    let flute_amt = flute_strength * reed_amp;
    let pitch = max(flute_pitch_dp * s, 12.0);
    let local_x = frag_coord.x - rect.x + rect.z;
    let cell_u = fract(local_x / pitch) - 0.5;
    let cyl_x = cell_u * 2.0;
    let cyl_z = sqrt(max(1.0 - cyl_x * cyl_x * 0.86, 0.10));
    let reed_fade = smoothstep(0.0, 8.0 * s, -d);

    let lens_curve = 0.64 * sin(cell_u * 3.14159265) + 0.36 * cyl_x * cyl_x * cyl_x;
    let bend_x = lens_curve * 36.0 * s * flute_amt * reed_fade;
    let bend_y = -cyl_x * cyl_x * 6.0 * s * flute_amt * reed_fade;
    let sample_base = frag_coord + vec2<f32>(bend_x, bend_y) + bevel_grad * (26.0 * bevel_band * s);

    // Crisp spectral edge dispersion near reed curvatures and card chamfer.
    let edge_factor = clamp(0.28 + 0.72 * cyl_x * cyl_x + 0.60 * bevel_band, 0.0, 1.25);
    let disp_px = 4.6 * s * flute_amt * reed_fade * edge_factor + 4.4 * bevel_band * s;

    // Silky Dual-Kawase low frost preserves crisp stepped arcs inside every rod.
    let frost = clamp(0.18 + 0.24 * bevel_band + 0.06 * abs(cyl_x) * flute_amt, 0.0, 0.48);
    let deep_mix = clamp(0.08 * bevel_band, 0.0, 0.14);

    let s_r = sample_pyramid(sample_base + vec2<f32>(disp_px, 0.0) - out_dir * (3.0 * bevel_band * s), frost, deep_mix);
    let s_g = sample_pyramid(sample_base, frost, deep_mix);
    let s_b = sample_pyramid(sample_base - vec2<f32>(disp_px, 0.0) + out_dir * (3.4 * bevel_band * s), frost, deep_mix);
    let refracted = vec3<f32>(s_r.r, s_g.g, s_b.b);

    // Noble Beer-Lambert quartz smoke tint (0.27-0.32).
    var glass_col = refracted * (1.0 - tint_opacity) + vec3<f32>(0.012, 0.016, 0.024) * tint_opacity;
    let lens_focus = safe_pow(max(0.0, 1.0 - abs(cyl_x - 0.08)), 2.2) * reed_fade * flute_amt;
    glass_col *= (1.0 + 0.14 * lens_focus);

    let tight_ridge = safe_pow(max(0.0, 1.0 - abs(cyl_x + 0.36) * 2.1), 8.0) * reed_fade * flute_amt;
    let broad_sheen = safe_pow(max(0.0, 1.0 - abs(cyl_x + 0.18)), 3.2) * reed_fade * flute_amt;
    let cusp_ratio = (0.5 - abs(cell_u)) / 0.032;
    let joint_cusp = exp(-(cusp_ratio * cusp_ratio)) * reed_fade * flute_amt;
    let tiny_groove = safe_pow(clamp(abs(cyl_x), 0.0, 1.0), 8.0) * reed_fade * flute_amt;

    let light_col = mix(vec3<f32>(0.92, 0.96, 1.0), rim_accent, 0.20 * state_tint_mix);
    glass_col *= (1.0 - 0.055 * tiny_groove);
    glass_col += light_col * (tight_ridge * 0.12 + broad_sheen * 0.028 + joint_cusp * 0.072);

    let eff_cyl_z = mix(1.0, cyl_z, clamp(flute_amt * reed_fade, 0.0, 1.0));
    let n = normalize(vec3<f32>(bevel_grad + vec2<f32>(cyl_x * 0.42 * flute_amt * reed_fade, 0.0), eff_cyl_z));
    let v = vec3<f32>(0.0, 0.0, 1.0);
    let ndv = clamp(dot(n, v), 0.0, 1.0);
    let fresnel = 0.03 + 0.97 * safe_pow(max(1.0 - ndv, 0.0), 3.6);

    let l_ptr = normalize(vec3<f32>(pointer.x - frag_coord.x, pointer.y - frag_coord.y, 900.0 * s));
    let h_ptr = normalize(l_ptr + v);
    let ptr_spec = safe_pow(max(dot(n, h_ptr), 0.0), 30.0);
    glass_col += light_col * (ptr_spec * 0.072 + fresnel * 0.13 * bevel_band);

    let rim_ratio = d / (1.05 * s);
    let razor_rim = exp(-(rim_ratio * rim_ratio));
    let wrap_top = 0.5 + 0.5 * dot(out_dir, normalize(vec2<f32>(-0.35, -0.94)));
    let wrap_bot = 0.5 + 0.5 * dot(out_dir, normalize(vec2<f32>(0.35, 0.94)));
    glass_col += light_col * razor_rim * (0.095 + 0.145 * wrap_top + 0.085 * wrap_bot);

    let coverage = 1.0 - smoothstep(-0.75, 0.75, d);
    return mix(bg, glass_col, coverage);
}

fn sd_node_group(p: vec2<f32>, s: f32) -> f32 {
    let drawer_open = u.flags.z;
    let d_pill = sd_pill(p - u.node_pill_rect.xy, u.node_pill_rect.zw);
    if (drawer_open > 0.01 && u.drawer_rect.w > 1.0) {
        let d_drawer = sd_smooth_box(p - u.drawer_rect.xy, u.drawer_rect.zw, 20.0 * s);
        return smin(d_pill, d_drawer, 18.0 * s * drawer_open * (1.0 - 0.35 * drawer_open));
    }
    return d_pill;
}

fn sd_orb_group(p: vec2<f32>) -> f32 {
    var d_orb = sd_ellipse_orb(p - u.orb_rect.xy, u.orb_rect.zw);
    if (u.satellite.z > 0.5) {
        let d_sat = length(p - u.satellite.xy) - u.satellite.z;
        d_orb = smin(d_orb, d_sat, u.satellite.w);
    }
    return d_orb;
}

// Shared crystal lens shader used identically by Node Pill, Drawer, Connect Orb, and Switches.
fn shade_crystal_lens(
    frag_coord: vec2<f32>,
    under_col: vec3<f32>,
    d: f32,
    grad_in: vec2<f32>,
    out_dir: vec2<f32>,
    bevel_w: f32,
    s: f32,
    ior: f32,
    disp_strength: f32,
    smoke_strength: f32,
    accent_strength: f32,
    deep_frost: f32,
    accent_color: vec3<f32>,
    hover_glow: f32,
    shadow_spread: f32,
) -> vec3<f32> {
    let pointer = u.pointer_mix_pulse.xy;
    let shadow = 1.0 - smoothstep(-2.0 * s, shadow_spread, d);
    let bg = under_col * (1.0 - 0.38 * shadow);
    if (d > 2.2) {
        return bg;
    }

    var grad = grad_in;
    let g_len = length(grad);
    if (g_len > 0.90) {
        grad *= (0.90 / g_len);
    }
    let n = normalize(vec3<f32>(grad, 1.0));
    let v = vec3<f32>(0.0, 0.0, 1.0);
    let i_dir = -v;

    let x_in = max(-d / max(bevel_w, 1.0), 0.0);
    let bevel_band = exp(-x_in * 2.25);
    let slope_mag = clamp(length(grad) * 1.05, 0.0, 1.0);

    let frost = clamp(0.28 + 0.52 * bevel_band + deep_frost * 0.44, 0.0, 0.92);
    let ray_scale = (12.0 + 26.0 * bevel_band) * s;
    let cauchy_b = disp_strength * (0.18 + slope_mag) * (0.18 + 0.85 * bevel_band);

    let refracted = refract_spectral(frag_coord, n, i_dir, ior, cauchy_b, ray_scale, frost, deep_frost);
    var glass_col = refracted * (1.0 - smoke_strength) + vec3<f32>(0.016, 0.020, 0.030) * (smoke_strength * 0.92);
    glass_col += accent_color * accent_strength * (0.04 + 0.12 * bevel_band + 0.05 * hover_glow);

    let ndv = clamp(dot(n, v), 0.0, 1.0);
    let fresnel = 0.03 + 0.97 * safe_pow(max(1.0 - ndv, 0.0), 3.8);

    let l_ptr = normalize(vec3<f32>(pointer.x - frag_coord.x, pointer.y - frag_coord.y, 820.0 * s));
    let h_ptr = normalize(l_ptr + v);
    let soft_key = safe_pow(max(dot(n, h_ptr), 0.0), 20.0);

    let rim_tint = mix(vec3<f32>(0.92, 0.95, 1.0), accent_color, clamp(accent_strength * 0.48, 0.0, 0.45));
    glass_col += rim_tint * (soft_key * (0.08 + 0.04 * hover_glow) + fresnel * 0.145 * bevel_band);

    let rim_ratio = d / (1.05 * s);
    let razor_rim = exp(-(rim_ratio * rim_ratio));
    let wrap_top = 0.5 + 0.5 * dot(out_dir, normalize(vec2<f32>(-0.35, -0.94)));
    let wrap_bot = 0.5 + 0.5 * dot(out_dir, normalize(vec2<f32>(0.35, 0.94)));
    glass_col += rim_tint * razor_rim * (0.085 + 0.135 * wrap_top + 0.085 * wrap_bot + 0.04 * hover_glow);

    let coverage = 1.0 - smoothstep(-0.75, 0.75, d);
    return mix(bg, glass_col, coverage);
}

fn shade_glass_switch(
    frag_coord: vec2<f32>,
    col: vec3<f32>,
    track: vec4<f32>,
    thumb: vec4<f32>,
    s: f32,
    accent: vec3<f32>,
) -> vec3<f32> {
    if (track.z <= 1.0 || track.w <= 1.0) {
        return col;
    }
    let connect_mix = u.pointer_mix_pulse.z;
    let d_t = sd_pill(frag_coord - track.xy, track.zw);
    if (d_t > 24.0 * s) {
        return col;
    }

    let eps = 2.8 * s;
    let bevel_w = 15.0 * s;
    let d_l = sd_pill(frag_coord - vec2<f32>(eps, 0.0) - track.xy, track.zw);
    let d_r = sd_pill(frag_coord + vec2<f32>(eps, 0.0) - track.xy, track.zw);
    let d_u = sd_pill(frag_coord - vec2<f32>(0.0, eps) - track.xy, track.zw);
    let d_d = sd_pill(frag_coord + vec2<f32>(0.0, eps) - track.xy, track.zw);
    let h_l = bevel_height(d_l, bevel_w, 0.62);
    let h_r = bevel_height(d_r, bevel_w, 0.62);
    let h_u = bevel_height(d_u, bevel_w, 0.62);
    let h_d = bevel_height(d_d, bevel_w, 0.62);
    let grad = vec2<f32>(h_l - h_r, h_u - h_d) * (1.42 / eps) * (6.2 * s);
    let out_dir = normalize(vec2<f32>(d_r - d_l, d_d - d_u) + vec2<f32>(1e-4, 0.0));

    var out_col = shade_crystal_lens(
        frag_coord, col, d_t, grad, out_dir, bevel_w, s,
        1.46, 0.09, 0.56, 0.025 + 0.02 * connect_mix, 0.50, accent, 0.06, 20.0 * s,
    );

    if (thumb.z > 1.0 && thumb.w > 1.0 && d_t < 0.5) {
        let d_k = sd_pill(frag_coord - thumb.xy, thumb.zw);
        if (d_k < 10.0 * s) {
            let sh = 1.0 - smoothstep(-1.0 * s, 9.0 * s, d_k);
            let inside_track = 1.0 - smoothstep(-0.75, 0.75, d_t);
            out_col *= (1.0 - 0.24 * sh * inside_track);

            if (d_k < 1.2) {
                let eps_k = 2.2 * s;
                let b_k = 10.0 * s;
                let k_l = bevel_height(sd_pill(frag_coord - vec2<f32>(eps_k, 0.0) - thumb.xy, thumb.zw), b_k, 0.60);
                let k_r = bevel_height(sd_pill(frag_coord + vec2<f32>(eps_k, 0.0) - thumb.xy, thumb.zw), b_k, 0.60);
                let k_u = bevel_height(sd_pill(frag_coord - vec2<f32>(0.0, eps_k) - thumb.xy, thumb.zw), b_k, 0.60);
                let k_d = bevel_height(sd_pill(frag_coord + vec2<f32>(0.0, eps_k) - thumb.xy, thumb.zw), b_k, 0.60);
                let grad_k = vec2<f32>(k_l - k_r, k_u - k_d) * (1.25 / eps_k) * (4.8 * s);
                let dir_k = normalize(vec2<f32>(k_r - k_l, k_d - k_u) + vec2<f32>(1e-4, 0.0));

                var thumb_col = out_col * 1.18 + vec3<f32>(0.055, 0.065, 0.085);
                let x_k = max(-d_k / b_k, 0.0);
                let bev_k = exp(-x_k * 2.4);
                let rim_k_ratio = d_k / (0.95 * s);
                let rim_k = exp(-(rim_k_ratio * rim_k_ratio));
                let wrap_top_k = 0.5 + 0.5 * dot(dir_k, normalize(vec2<f32>(-0.32, -0.95)));
                let wrap_bot_k = 0.5 + 0.5 * dot(dir_k, normalize(vec2<f32>(0.32, 0.95)));
                let fres_k = safe_pow(clamp(length(grad_k) * 0.72, 0.0, 1.0), 2.4);

                let t_tint = mix(vec3<f32>(0.92, 0.96, 1.0), accent, 0.16 * connect_mix);
                thumb_col += t_tint * (fres_k * 0.12 * bev_k + rim_k * (0.095 + 0.145 * wrap_top_k + 0.075 * wrap_bot_k));

                let cov_k = (1.0 - smoothstep(-0.75, 0.75, d_k)) * inside_track;
                out_col = mix(out_col, thumb_col, cov_k);
            }
        }
    }
    return out_col;
}

fn finalize_glass(col_in: vec3<f32>, frag_coord: vec2<f32>, t: f32) -> vec4<f32> {
    let dither = (hash21(frag_coord + vec2<f32>(fract(t * 8.1))) - 0.5) * (0.75 / 255.0);
    var col = clamp(col_in + vec3<f32>(dither), vec3<f32>(0.014, 0.017, 0.024), vec3<f32>(1.0));
    if (max(col.r, max(col.g, col.b)) < 0.08 && abs(col.r - col.g) < 0.015 && abs(col.r - col.b) < 0.015) {
        col.b = max(col.b, col.r + 0.012);
    }
    return vec4<f32>(encode_output(col), 1.0);
}

@fragment
fn fs_main(in: VsOut) -> @location(0) vec4<f32> {
    let frag_coord = in.pos.xy;
    let s = max(u.resolution_scale_time.z, 0.5);
    let t = u.resolution_scale_time.w;
    let connect_mix = clamp(u.pointer_mix_pulse.z, 0.0, 1.0);
    let connecting_pulse = clamp(u.pointer_mix_pulse.w, 0.0, 1.0);
    let home_alpha = clamp(u.flags.y, 0.0, 1.0);
    let drawer_open = clamp(u.flags.z, 0.0, 1.0);

    let base = sample_sharp_px(frag_coord);

    // Fast early out for clean obsidian studio pixels outside all glass surfaces.
    var d_min = sd_smooth_box(frag_coord - u.nav_rail_rect.xy, u.nav_rail_rect.zw, u.radii_a.x);
    if (u.card0_rect.z > 1.0) { d_min = min(d_min, sd_smooth_box(frag_coord - u.card0_rect.xy, u.card0_rect.zw, u.radii_a.y)); }
    if (u.card1_rect.z > 1.0) { d_min = min(d_min, sd_smooth_box(frag_coord - u.card1_rect.xy, u.card1_rect.zw, u.radii_a.z)); }
    if (u.card2_rect.z > 1.0) { d_min = min(d_min, sd_smooth_box(frag_coord - u.card2_rect.xy, u.card2_rect.zw, u.radii_a.w)); }
    if (u.card3_rect.z > 1.0) { d_min = min(d_min, sd_smooth_box(frag_coord - u.card3_rect.xy, u.card3_rect.zw, u.radii_b.x)); }
    if (u.card4_rect.z > 1.0) { d_min = min(d_min, sd_smooth_box(frag_coord - u.card4_rect.xy, u.card4_rect.zw, u.radii_b.y)); }
    if (home_alpha > 0.005) {
        if (u.orb_rect.z > 1.0) { d_min = min(d_min, sd_orb_group(frag_coord)); }
        if (u.node_pill_rect.z > 1.0) { d_min = min(d_min, sd_node_group(frag_coord, s)); }
    }
    for (var i = 0; i < 6; i = i + 1) {
        let tr = u.sw_t[i];
        if (tr.z > 1.0) {
            d_min = min(d_min, sd_pill(frag_coord - tr.xy, tr.zw));
        }
    }

    if (d_min > 46.0 * s) {
        return vec4<f32>(encode_output(base), 1.0);
    }

    var accent = mix(vec3<f32>(0.86, 0.90, 0.98), vec3<f32>(0.36, 0.72, 1.0), connecting_pulse);
    accent = mix(accent, vec3<f32>(0.28, 0.92, 0.76), connect_mix);

    var col = base;

    // 1. Left Thick Fluted-Glass Navigation Rail (24dp rods, 0.30 noble quartz tint).
    col = shade_fluted_card(frag_coord, col, u.nav_rail_rect, u.radii_a.x, s, 18.0, 26.0, 24.0, 0.90, 0.30, 0.35, accent);

    // 2. Screen cards (26-29dp broad optical cylinders, 0.27-0.32 noble quartz tint).
    if (u.card0_rect.z > 1.0) {
        col = shade_fluted_card(frag_coord, col, u.card0_rect, u.radii_a.y, s, 34.0, 36.0, 29.0, 1.00, 0.27, 0.55, accent);
    }
    if (u.card1_rect.z > 1.0) {
        col = shade_fluted_card(frag_coord, col, u.card1_rect, u.radii_a.z, s, 28.0, 30.0, 28.0, 0.96, 0.30, 0.40, accent);
    }
    if (u.card2_rect.z > 1.0) {
        col = shade_fluted_card(frag_coord, col, u.card2_rect, u.radii_a.w, s, 26.0, 28.0, 27.0, 0.95, 0.31, 0.38, accent);
    }
    if (u.card3_rect.z > 1.0) {
        col = shade_fluted_card(frag_coord, col, u.card3_rect, u.radii_b.x, s, 24.0, 24.0, 26.0, 0.92, 0.32, 0.34, accent);
    }
    if (u.card4_rect.z > 1.0) {
        col = shade_fluted_card(frag_coord, col, u.card4_rect, u.radii_b.y, s, 24.0, 24.0, 26.0, 0.92, 0.32, 0.34, accent);
    }

    // 3. Unified Smooth Crystal Segmented Switches (uSw0..uSw5).
    for (var i = 0; i < 6; i = i + 1) {
        col = shade_glass_switch(frag_coord, col, u.sw_t[i], u.sw_k[i], s, accent);
    }

    // 4. Node Selector Pill + Morphing Liquid Drawer (smin bridge).
    if (home_alpha > 0.005 && u.node_pill_rect.z > 1.0) {
        let d_node = sd_node_group(frag_coord, s);
        if (d_node < 26.0 * s) {
            let eps = 3.0 * s;
            let bevel_w = mix(15.0, 22.0, drawer_open) * s;
            let d_l = sd_node_group(frag_coord - vec2<f32>(eps, 0.0), s);
            let d_r = sd_node_group(frag_coord + vec2<f32>(eps, 0.0), s);
            let d_u = sd_node_group(frag_coord - vec2<f32>(0.0, eps), s);
            let d_d = sd_node_group(frag_coord + vec2<f32>(0.0, eps), s);
            let h_l = bevel_height(d_l, bevel_w, 0.62);
            let h_r = bevel_height(d_r, bevel_w, 0.62);
            let h_u = bevel_height(d_u, bevel_w, 0.62);
            let h_d = bevel_height(d_d, bevel_w, 0.62);
            let grad = vec2<f32>(h_l - h_r, h_u - h_d) * (1.42 / eps) * (6.2 * s);
            let out_dir = normalize(vec2<f32>(d_r - d_l, d_d - d_u) + vec2<f32>(1e-4, 0.0));
            let node_col = shade_crystal_lens(
                frag_coord, col, d_node, grad, out_dir, bevel_w, s,
                1.46, 0.09, mix(0.56, 0.72, drawer_open), 0.025 + 0.025 * connect_mix,
                mix(0.50, 0.85, drawer_open), accent, 0.06, 20.0 * s,
            );
            col = mix(col, node_col, home_alpha);
        }
    }

    // 5. Hero Connect Lens Orb (+ smin satellite droplet while connecting).
    if (home_alpha > 0.005 && u.orb_rect.z > 1.0) {
        let d_orb = sd_orb_group(frag_coord);
        if (d_orb < 36.0 * s) {
            let orb_hover = u.orb_params.x;
            let orb_press = u.orb_params.y;
            let eps = 3.0 * s;
            let bevel_w = min(u.orb_rect.z, u.orb_rect.w) * 0.70;
            let d_l = sd_orb_group(frag_coord - vec2<f32>(eps, 0.0));
            let d_r = sd_orb_group(frag_coord + vec2<f32>(eps, 0.0));
            let d_u = sd_orb_group(frag_coord - vec2<f32>(0.0, eps));
            let d_d = sd_orb_group(frag_coord + vec2<f32>(0.0, eps));
            let h_l = bevel_height(d_l, bevel_w, 0.58);
            let h_r = bevel_height(d_r, bevel_w, 0.58);
            let h_u = bevel_height(d_u, bevel_w, 0.58);
            let h_d = bevel_height(d_d, bevel_w, 0.58);
            let grad = vec2<f32>(h_l - h_r, h_u - h_d) * (2.0 / eps) * (9.5 * s);
            let out_dir = normalize(vec2<f32>(d_r - d_l, d_d - d_u) + vec2<f32>(1e-4, 0.0));

            let orb_smoke = mix(0.36, 0.24, connect_mix);
            let orb_accent = 0.04 + 0.16 * connect_mix + 0.14 * connecting_pulse + 0.05 * orb_hover;
            var orb_col = shade_crystal_lens(
                frag_coord, col, d_orb, grad, out_dir, bevel_w, s,
                1.52, 0.16 + 0.04 * orb_hover, orb_smoke, orb_accent, 0.24,
                accent, orb_hover * 0.4 + orb_press * 0.25, 30.0 * s,
            );

            if (d_orb < 0.0) {
                let inner_r = abs(d_orb + 10.0 * s);
                let iris_ratio = inner_r / (1.8 * s);
                let iris = exp(-(iris_ratio * iris_ratio));
                let rel = frag_coord - u.orb_rect.xy;
                let ang = select(0.0, atan2(rel.y, rel.x), length(rel) > 1e-4);
                let sweep = mix(
                    1.0,
                    0.24 + 0.76 * safe_pow(max(0.0, 0.5 + 0.5 * cos(ang - t * 1.25)), 2.5),
                    connecting_pulse,
                );
                let iris_strength = (0.09 + 0.22 * connect_mix + 0.25 * connecting_pulse + 0.06 * orb_hover) * sweep;
                orb_col += mix(vec3<f32>(0.88, 0.92, 0.98), accent, clamp(connect_mix + connecting_pulse, 0.0, 1.0)) * iris * iris_strength;
            }
            col = mix(col, orb_col, home_alpha);
        }
    }

    return finalize_glass(col, frag_coord, t);
}

// =========================================================================
// ZERO-BLUR LITE MODE GLASS OVERLAY
// Rich obsidian translucent quartz surfaces with crisp specular hairline rims.
// Reads ONLY `t_sharp` (zero blur pyramid passes!).
// =========================================================================
fn shade_lite_card(
    frag_coord: vec2<f32>,
    under_col: vec3<f32>,
    rect: vec4<f32>,
    radius: f32,
    s: f32,
    fill_alpha: f32,
    rim_alpha: f32,
    accent: vec3<f32>,
) -> vec3<f32> {
    if (rect.z <= 1.0 || rect.w <= 1.0 || fill_alpha <= 0.005) {
        return under_col;
    }
    let d = sd_smooth_box(frag_coord - rect.xy, rect.zw, radius);
    if (d > 2.0) {
        return under_col;
    }
    let cov = 1.0 - smoothstep(-0.75, 0.75, d);
    let fill = mix(under_col, vec3<f32>(0.043, 0.066, 0.110), fill_alpha);
    let rim_ratio = d / (1.0 * s);
    let rim = exp(-(rim_ratio * rim_ratio));
    let top_bias = clamp(1.0 - (frag_coord.y - (rect.y - rect.w)) / max(rect.w * 2.0, 1.0), 0.0, 1.0);
    let rim_col = mix(vec3<f32>(0.94, 0.97, 1.0), accent, 0.18) * (rim_alpha * (0.75 + 0.55 * top_bias));
    return mix(under_col, fill + rim_col * rim, cov);
}

@fragment
fn fs_lite(in: VsOut) -> @location(0) vec4<f32> {
    let frag_coord = in.pos.xy;
    let s = max(u.resolution_scale_time.z, 0.5);
    let t = u.resolution_scale_time.w;
    let connect_mix = clamp(u.pointer_mix_pulse.z, 0.0, 1.0);
    let connecting_pulse = clamp(u.pointer_mix_pulse.w, 0.0, 1.0);
    let home_alpha = clamp(u.flags.y, 0.0, 1.0);
    let drawer_open = clamp(u.flags.z, 0.0, 1.0);

    var accent = mix(vec3<f32>(0.86, 0.90, 0.98), vec3<f32>(0.36, 0.72, 1.0), connecting_pulse);
    accent = mix(accent, vec3<f32>(0.28, 0.92, 0.76), connect_mix);

    var col = sample_sharp_px(frag_coord);
    col = shade_lite_card(frag_coord, col, u.nav_rail_rect, u.radii_a.x, s, 0.60, 0.16, accent);
    col = shade_lite_card(frag_coord, col, u.card0_rect, u.radii_a.y, s, 0.58, 0.17, accent);
    col = shade_lite_card(frag_coord, col, u.card1_rect, u.radii_a.z, s, 0.60, 0.16, accent);
    col = shade_lite_card(frag_coord, col, u.card2_rect, u.radii_a.w, s, 0.60, 0.16, accent);
    col = shade_lite_card(frag_coord, col, u.card3_rect, u.radii_b.x, s, 0.60, 0.15, accent);
    col = shade_lite_card(frag_coord, col, u.card4_rect, u.radii_b.y, s, 0.60, 0.15, accent);

    for (var i = 0; i < 6; i = i + 1) {
        let tr = u.sw_t[i];
        let th = u.sw_k[i];
        if (tr.z > 1.0 && tr.w > 1.0) {
            let d_t = sd_pill(frag_coord - tr.xy, tr.zw);
            if (d_t < 2.0) {
                let cov = 1.0 - smoothstep(-0.75, 0.75, d_t);
                var sc = mix(col, vec3<f32>(0.035, 0.052, 0.088), 0.70);
                sc += vec3<f32>(0.9, 0.95, 1.0) * exp(-pow(d_t / s, 2.0)) * 0.14;
                if (th.z > 1.0 && th.w > 1.0) {
                    let d_k = sd_pill(frag_coord - th.xy, th.zw);
                    if (d_k < 1.5) {
                        let kc = (1.0 - smoothstep(-0.75, 0.75, d_k)) * cov;
                        let tk = mix(sc, vec3<f32>(0.22, 0.28, 0.38), 0.48)
                            + mix(vec3<f32>(1.0), accent, 0.20) * exp(-pow(d_k / s, 2.0)) * 0.20;
                        sc = mix(sc, tk, kc);
                    }
                }
                col = mix(col, sc, cov);
            }
        }
    }

    if (home_alpha > 0.01) {
        if (u.node_pill_rect.z > 1.0) {
            let d_n = sd_node_group(frag_coord, s);
            if (d_n < 2.0) {
                let cov = (1.0 - smoothstep(-0.75, 0.75, d_n)) * home_alpha;
                let fill = mix(col, vec3<f32>(0.045, 0.068, 0.112), mix(0.68, 0.80, drawer_open));
                let rim = exp(-pow(d_n / s, 2.0)) * 0.18;
                col = mix(col, fill + vec3<f32>(0.94, 0.97, 1.0) * rim, cov);
            }
        }
        if (u.orb_rect.z > 1.0) {
            let d_o = sd_orb_group(frag_coord);
            if (d_o < 2.0) {
                let cov = (1.0 - smoothstep(-0.75, 0.75, d_o)) * home_alpha;
                var fill = mix(col, vec3<f32>(0.06, 0.09, 0.145), 0.70);
                fill += accent * (0.06 + 0.14 * connect_mix + 0.14 * connecting_pulse);
                let rim = exp(-pow(d_o / (1.15 * s), 2.0)) * (0.24 + 0.12 * connect_mix);
                col = mix(col, fill + mix(vec3<f32>(0.95), accent, 0.45) * rim, cov);
            }
        }
    }

    return finalize_glass(col, frag_coord, t);
}
