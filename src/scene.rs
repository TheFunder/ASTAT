//! Shared GPU scene snapshot and spring physics contracts.
//!
//! Mirrors `GlassScene.kt` and `SpringRig.kt` from `astat-liquid-poc` so Phase 1,
//! Phase 2 (`rs-gpu`), and Phase 3 (`rs-ui`) compile against identical types and
//! transition curves.

/// Default maximum optical twist (radians) during a 3D backdrop shape switch.
pub const DEFAULT_MAX_TWIST_RAD: f32 = 0.22;

/// Default minimum scale factor at the nadir of a 3D backdrop shape switch.
pub const DEFAULT_MIN_SCALE: f32 = 0.93;

/// Pixel-space geometry for a centered, crease-free rounded-box glass element:
/// - `(cx, cy)`: center in physical pixels
/// - `(half_w, half_h)`: half extents in physical pixels
/// - `radius`: corner radius in physical pixels
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct GlassRect {
    pub cx: f32,
    pub cy: f32,
    pub half_w: f32,
    pub half_h: f32,
    pub radius: f32,
}

impl GlassRect {
    pub const EMPTY: Self = Self {
        cx: 0.0,
        cy: 0.0,
        half_w: 0.0,
        half_h: 0.0,
        radius: 0.0,
    };

    #[inline]
    pub fn from_ltrb(left: f32, top: f32, right: f32, bottom: f32, radius: f32) -> Self {
        Self {
            cx: (left + right) * 0.5,
            cy: (top + bottom) * 0.5,
            half_w: ((right - left) * 0.5).max(0.0),
            half_h: ((bottom - top) * 0.5).max(0.0),
            radius,
        }
    }

    #[inline]
    pub fn left(self) -> f32 {
        self.cx - self.half_w
    }

    #[inline]
    pub fn right(self) -> f32 {
        self.cx + self.half_w
    }

    #[inline]
    pub fn top(self) -> f32 {
        self.cy - self.half_h
    }

    #[inline]
    pub fn bottom(self) -> f32 {
        self.cy + self.half_h
    }

    #[inline]
    pub fn width(self) -> f32 {
        self.half_w * 2.0
    }

    #[inline]
    pub fn height(self) -> f32 {
        self.half_h * 2.0
    }

    #[inline]
    pub fn is_visible(self) -> bool {
        self.half_w > 1.0 && self.half_h > 1.0
    }

    /// Linear interpolation between two `GlassRect`s for seamless tab transitions.
    #[inline]
    pub fn lerp(a: Self, b: Self, fraction: f32) -> Self {
        let t = fraction.clamp(0.0, 1.0);
        Self {
            cx: a.cx + (b.cx - a.cx) * t,
            cy: a.cy + (b.cy - a.cy) * t,
            half_w: a.half_w + (b.half_w - a.half_w) * t,
            half_h: a.half_h + (b.half_h - a.half_h) * t,
            radius: a.radius + (b.radius - a.radius) * t,
        }
    }
}

/// Output of the two-phase optical dissolve calculation for 3D backdrop shape switches (~460ms):
/// - Phase 1 (`0.0..0.5`): fade `1 -> 0`, scale `1 -> min_scale`, twist `0 -> +max_twist_rad`
/// - Nadir (`0.5`): displayed shape swaps while invisible (single shape per frame)
/// - Phase 2 (`0.5..1.0`): fade `0 -> 1`, scale `min_scale -> 1`, twist `-max_twist_rad -> 0`
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ShapeTransitionFrame {
    pub shape_id: f32,
    pub fade: f32,
    pub scale: f32,
    pub twist_rad: f32,
}

/// Evaluates the pure two-phase optical dissolve curve for switching backdrop shapes.
pub fn evaluate_shape_transition(
    from_shape_id: f32,
    to_shape_id: f32,
    progress01: f32,
    max_twist_rad: f32,
    min_scale: f32,
) -> ShapeTransitionFrame {
    let p = progress01.clamp(0.0, 1.0);
    if p >= 1.0 {
        return ShapeTransitionFrame {
            shape_id: to_shape_id,
            fade: 1.0,
            scale: 1.0,
            twist_rad: 0.0,
        };
    }
    if p <= 0.0 {
        return ShapeTransitionFrame {
            shape_id: from_shape_id,
            fade: 1.0,
            scale: 1.0,
            twist_rad: 0.0,
        };
    }
    if p < 0.5 {
        let local = p * 2.0;
        let eased = local * local * (3.0 - 2.0 * local);
        ShapeTransitionFrame {
            shape_id: from_shape_id,
            fade: (1.0 - eased).clamp(0.0, 1.0),
            scale: 1.0 - (1.0 - min_scale) * eased,
            twist_rad: max_twist_rad * eased,
        }
    } else {
        let local = (p - 0.5) * 2.0;
        let eased = local * local * (3.0 - 2.0 * local);
        ShapeTransitionFrame {
            shape_id: to_shape_id,
            fade: eased.clamp(0.0, 1.0),
            scale: min_scale + (1.0 - min_scale) * eased,
            twist_rad: -max_twist_rad * (1.0 - eased),
        }
    }
}

/// Unified GPU frame snapshot shared 1:1 between backdrop shader, liquid glass
/// shader, and UI quad/text overlays. Structural geometry stays pixel-snapped to
/// prevent shimmer.
#[derive(Debug, Clone, PartialEq)]
pub struct GlassFrame {
    pub width_px: f32,
    pub height_px: f32,
    pub scale: f32,
    pub time_sec: f32,
    pub pointer_x: f32,
    pub pointer_y: f32,
    pub pointer_active: f32,
    pub connect_mix: f32,
    pub connecting_pulse: f32,
    // Customizable live abstract backdrop palette uniforms (0xRRGGBB).
    pub bg_base_rgb: u32,
    pub bg_primary_rgb: u32,
    pub bg_secondary_rgb: u32,
    pub bg_highlight_rgb: u32,
    pub bg_seed: f32,
    pub bg_hue_shift_rad: f32,
    pub bg_intensity: f32,
    pub bg_shape_id: f32,
    pub bg_shape_fade: f32,
    pub bg_shape_scale: f32,
    pub bg_shape_twist: f32,
    pub flute_strength: f32,
    pub is_resizing_fast: bool,
    // Persistent left fluted-glass navigation rail.
    pub nav_rail: GlassRect,
    // Dynamic fluted-glass cards for the active screen (`card0..card4` in GlassScene.kt).
    pub cards: [GlassRect; 5],
    // Home optical Connect Lens orb + satellite droplet (smin liquid merge).
    pub orb: GlassRect,
    pub orb_hover: f32,
    pub orb_press: f32,
    pub sat_x: f32,
    pub sat_y: f32,
    pub sat_radius: f32,
    pub sat_merge_k: f32,
    // Home Node Pill + morphing liquid drawer (smin bridge).
    pub node_pill: GlassRect,
    pub drawer: GlassRect,
    pub drawer_open: f32,
    // Smooth fade for Home-only glass elements (orb, node_pill, drawer, wordmark).
    pub home_alpha: f32,
    // Unified GPU crystal segmented switches.
    pub switch_tracks: Vec<GlassRect>,
    pub switch_thumbs: Vec<GlassRect>,
    // Scene-plane hero wordmark anchor.
    pub word_center_x: f32,
    pub word_baseline_y: f32,
    pub show_hero_word: bool,
}

impl Default for GlassFrame {
    fn default() -> Self {
        Self {
            width_px: 0.0,
            height_px: 0.0,
            scale: 1.0,
            time_sec: 0.0,
            pointer_x: 0.0,
            pointer_y: 0.0,
            pointer_active: 0.0,
            connect_mix: 0.0,
            connecting_pulse: 0.0,
            bg_base_rgb: 0,
            bg_primary_rgb: 0,
            bg_secondary_rgb: 0,
            bg_highlight_rgb: 0,
            bg_seed: 0.0,
            bg_hue_shift_rad: 0.0,
            bg_intensity: 1.0,
            bg_shape_id: 0.0,
            bg_shape_fade: 1.0,
            bg_shape_scale: 1.0,
            bg_shape_twist: 0.0,
            flute_strength: 0.0,
            is_resizing_fast: false,
            nav_rail: GlassRect::EMPTY,
            cards: [GlassRect::EMPTY; 5],
            orb: GlassRect::EMPTY,
            orb_hover: 0.0,
            orb_press: 0.0,
            sat_x: 0.0,
            sat_y: 0.0,
            sat_radius: 0.0,
            sat_merge_k: 0.0,
            node_pill: GlassRect::EMPTY,
            drawer: GlassRect::EMPTY,
            drawer_open: 0.0,
            home_alpha: 1.0,
            switch_tracks: Vec::new(),
            switch_thumbs: Vec::new(),
            word_center_x: 0.0,
            word_baseline_y: 0.0,
            show_hero_word: true,
        }
    }
}

/// Critically/under-damped second-order harmonic oscillator driving tactile liquid
/// glass motion, magnetic cursor pull, press squish, and droplet stretching at
/// arbitrary refresh rates (60–240 Hz).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spring1D {
    value: f32,
    velocity: f32,
    pub target: f32,
    pub stiffness: f32,
    pub damping_ratio: f32,
}

impl Default for Spring1D {
    fn default() -> Self {
        Self::new(0.0, 260.0, 0.72)
    }
}

impl Spring1D {
    pub fn new(initial: f32, stiffness: f32, damping_ratio: f32) -> Self {
        Self {
            value: initial,
            velocity: 0.0,
            target: initial,
            stiffness,
            damping_ratio,
        }
    }

    #[inline]
    pub fn value(&self) -> f32 {
        self.value
    }

    #[inline]
    pub fn velocity(&self) -> f32 {
        self.velocity
    }

    #[inline]
    pub fn snap_to(&mut self, v: f32) {
        self.value = v;
        self.target = v;
        self.velocity = 0.0;
    }

    #[inline]
    pub fn impulse(&mut self, dv: f32) {
        self.velocity += dv;
    }

    pub fn step(&mut self, dt_seconds: f32) {
        let dt = dt_seconds.clamp(0.0, 1.0 / 20.0);
        if dt == 0.0 {
            return;
        }
        // Sub-step large deltas so stiff springs stay stable across monitors.
        let sub_steps = if dt > 1.0 / 120.0 { 2 } else { 1 };
        let h = dt / sub_steps as f32;
        let k = self.stiffness;
        let c = 2.0 * self.damping_ratio * k.sqrt();
        for _ in 0..sub_steps {
            let disp = self.value - self.target;
            let accel = -k * disp - c * self.velocity;
            self.velocity += accel * h;
            self.value += self.velocity * h;
        }
        if (self.value - self.target).abs() < 0.0005 && self.velocity.abs() < 0.005 {
            self.value = self.target;
            self.velocity = 0.0;
        }
    }
}

/// Coupled 2D spring built from two independent `Spring1D` axes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spring2D {
    pub sx: Spring1D,
    pub sy: Spring1D,
}

impl Default for Spring2D {
    fn default() -> Self {
        Self::new(0.0, 0.0, 220.0, 0.78)
    }
}

impl Spring2D {
    pub fn new(x: f32, y: f32, stiffness: f32, damping_ratio: f32) -> Self {
        Self {
            sx: Spring1D::new(x, stiffness, damping_ratio),
            sy: Spring1D::new(y, stiffness, damping_ratio),
        }
    }

    #[inline]
    pub fn x(&self) -> f32 {
        self.sx.value()
    }

    #[inline]
    pub fn y(&self) -> f32 {
        self.sy.value()
    }

    #[inline]
    pub fn set_target(&mut self, tx: f32, ty: f32) {
        self.sx.target = tx;
        self.sy.target = ty;
    }

    #[inline]
    pub fn snap_to(&mut self, tx: f32, ty: f32) {
        self.sx.snap_to(tx);
        self.sy.snap_to(ty);
    }

    #[inline]
    pub fn tune(&mut self, stiffness: f32, damping_ratio: f32) {
        self.sx.stiffness = stiffness;
        self.sx.damping_ratio = damping_ratio;
        self.sy.stiffness = stiffness;
        self.sy.damping_ratio = damping_ratio;
    }

    pub fn step(&mut self, dt_seconds: f32) {
        self.sx.step(dt_seconds);
        self.sy.step(dt_seconds);
    }
}
