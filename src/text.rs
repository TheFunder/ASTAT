//! `cosmic-text` font loading, shaping, hit-testing, and GPU shelf glyph atlas.
//!
//! All 9 application fonts from `assets/fonts/` are bundled via `include_bytes!` so
//! the executable renders identically with zero runtime font-path failures.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use cosmic_text::{
    Align, Attrs, Buffer, CacheKey, Family, FontSystem, Metrics, Shaping, SwashCache,
    SwashContent, Weight, Wrap, fontdb,
};

use crate::scene::GlassFrame;
use crate::ui_quads::{DrawList, UiColor};

const INITIAL_ATLAS_SIZE: u32 = 1024;
const MAX_ATLAS_SIZE: u32 = 2048;
const ATLAS_PADDING: u32 = 2;

const FONT_INTER_REGULAR: &[u8] = include_bytes!("../assets/fonts/Inter-Regular.ttf");
const FONT_INTER_MEDIUM: &[u8] = include_bytes!("../assets/fonts/Inter-Medium.ttf");
const FONT_INTER_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/Inter-SemiBold.ttf");
const FONT_INTER_BOLD: &[u8] = include_bytes!("../assets/fonts/Inter-Bold.ttf");
const FONT_UNBOUNDED_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/Unbounded-SemiBold.ttf");
const FONT_UNBOUNDED_BOLD: &[u8] = include_bytes!("../assets/fonts/Unbounded-Bold.ttf");
const FONT_JETBRAINS_MONO_MEDIUM: &[u8] =
    include_bytes!("../assets/fonts/JetBrainsMono-Medium.ttf");
const FONT_SPACE_GROTESK_MEDIUM: &[u8] =
    include_bytes!("../assets/fonts/SpaceGrotesk-StaticMedium.ttf");
const FONT_SPACE_GROTESK_BOLD: &[u8] =
    include_bytes!("../assets/fonts/SpaceGrotesk-StaticBold.ttf");

/// Bundled font roles matching `astat-liquid-poc` v7.0.0 typography.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FontRole {
    UnboundedSemiBold,
    UnboundedBold,
    InterRegular,
    InterMedium,
    InterSemiBold,
    InterBold,
    JetBrainsMonoMedium,
    SpaceGroteskMedium,
    SpaceGroteskBold,
}

impl FontRole {
    pub const ALL: [FontRole; 9] = [
        Self::UnboundedSemiBold,
        Self::UnboundedBold,
        Self::InterRegular,
        Self::InterMedium,
        Self::InterSemiBold,
        Self::InterBold,
        Self::JetBrainsMonoMedium,
        Self::SpaceGroteskMedium,
        Self::SpaceGroteskBold,
    ];

    pub const fn family_name(self) -> &'static str {
        match self {
            Self::UnboundedSemiBold | Self::UnboundedBold => "Unbounded",
            Self::InterRegular | Self::InterMedium | Self::InterSemiBold | Self::InterBold => {
                "Inter"
            }
            Self::JetBrainsMonoMedium => "JetBrains Mono",
            Self::SpaceGroteskMedium | Self::SpaceGroteskBold => "Space Grotesk",
        }
    }

    pub const fn weight(self) -> Weight {
        match self {
            Self::InterRegular => Weight::NORMAL,
            Self::InterMedium | Self::JetBrainsMonoMedium | Self::SpaceGroteskMedium => {
                Weight::MEDIUM
            }
            Self::UnboundedSemiBold | Self::InterSemiBold => Weight::SEMIBOLD,
            Self::UnboundedBold | Self::InterBold | Self::SpaceGroteskBold => Weight::BOLD,
        }
    }

    pub fn attrs(self) -> Attrs<'static> {
        Attrs::new()
            .family(Family::Name(self.family_name()))
            .weight(self.weight())
    }
}

/// Packed rectangle entry inside the RGBA8 atlas texture.
#[derive(Debug, Clone, Copy)]
struct AtlasEntry {
    uv: [f32; 4],
    left: i32,
    top: i32,
    width: u32,
    height: u32,
    is_color: bool,
    last_used_frame: u64,
}

#[derive(Debug, Clone)]
struct AtlasUpload {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

/// Simple shelf packer backed by a CPU dirty-upload queue (and automatic grow/evict).
struct ShelfAtlas {
    size: u32,
    cursor_x: u32,
    cursor_y: u32,
    shelf_h: u32,
    generation: u64,
    frame_counter: u64,
    glyphs: HashMap<CacheKey, Option<AtlasEntry>>,
    icons: HashMap<u64, [f32; 4]>,
    pending_uploads: Vec<AtlasUpload>,
    needs_full_clear: bool,
    texture_resized: bool,
}

impl ShelfAtlas {
    fn new(size: u32) -> Self {
        Self {
            size,
            cursor_x: ATLAS_PADDING,
            cursor_y: ATLAS_PADDING,
            shelf_h: 0,
            generation: 0,
            frame_counter: 1,
            glyphs: HashMap::with_capacity(512),
            icons: HashMap::with_capacity(32),
            pending_uploads: Vec::with_capacity(64),
            needs_full_clear: false,
            texture_resized: false,
        }
    }

    fn alloc(&mut self, w: u32, h: u32) -> Option<(u32, u32)> {
        if w == 0 || h == 0 || w + ATLAS_PADDING * 2 > self.size || h + ATLAS_PADDING * 2 > self.size
        {
            return None;
        }
        if self.cursor_x + w + ATLAS_PADDING > self.size {
            self.cursor_x = ATLAS_PADDING;
            self.cursor_y += self.shelf_h + ATLAS_PADDING;
            self.shelf_h = 0;
        }
        if self.cursor_y + h + ATLAS_PADDING > self.size {
            return None;
        }
        let pos = (self.cursor_x, self.cursor_y);
        self.cursor_x += w + ATLAS_PADDING;
        self.shelf_h = self.shelf_h.max(h);
        Some(pos)
    }

    fn grow_or_reset(&mut self) {
        if self.size < MAX_ATLAS_SIZE {
            self.size = (self.size * 2).min(MAX_ATLAS_SIZE);
            self.texture_resized = true;
        }
        self.cursor_x = ATLAS_PADDING;
        self.cursor_y = ATLAS_PADDING;
        self.shelf_h = 0;
        self.glyphs.clear();
        self.icons.clear();
        self.pending_uploads.clear();
        self.needs_full_clear = true;
        self.generation = self.generation.wrapping_add(1);
    }

    fn uv_for(&self, x: u32, y: u32, w: u32, h: u32) -> [f32; 4] {
        let inv = 1.0 / self.size as f32;
        [
            x as f32 * inv,
            y as f32 * inv,
            (x + w) as f32 * inv,
            (y + h) as f32 * inv,
        ]
    }

    fn insert_pixels(
        &mut self,
        w: u32,
        h: u32,
        rgba: Vec<u8>,
    ) -> Option<[f32; 4]> {
        if w == 0 || h == 0 {
            return None;
        }
        let pos = match self.alloc(w, h) {
            Some(p) => p,
            None => {
                self.grow_or_reset();
                self.alloc(w, h)?
            }
        };
        let uv = self.uv_for(pos.0, pos.1, w, h);
        self.pending_uploads.push(AtlasUpload {
            x: pos.0,
            y: pos.1,
            width: w,
            height: h,
            pixels: rgba,
        });
        Some(uv)
    }
}

/// GPU texture handle for the RGBA8 glyph/icon atlas.
struct GpuAtlas {
    texture: wgpu::Texture,
    view: wgpu::TextureView,
    size: u32,
}

impl GpuAtlas {
    fn create(device: &wgpu::Device, size: u32) -> Self {
        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some("astat-glyph-atlas"),
            size: wgpu::Extent3d {
                width: size,
                height: size,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: wgpu::TextureFormat::Rgba8Unorm,
            usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
            texture_binding_view_dimension: None,
            view_formats: &[],
        });
        let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
        Self {
            texture,
            view,
            size,
        }
    }

    fn clear_zero(&self, queue: &wgpu::Queue) {
        let zeros = vec![0u8; (self.size * self.size * 4) as usize];
        queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &self.texture,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            &zeros,
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(self.size * 4),
                rows_per_image: Some(self.size),
            },
            wgpu::Extent3d {
                width: self.size,
                height: self.size,
                depth_or_array_layers: 1,
            },
        );
    }
}

/// Result of shaping text for measurement, hit-testing, and cursor placement.
pub struct ShapedText {
    pub buffer: Buffer,
    pub width: f32,
    pub height: f32,
    pub baseline_y: f32,
}

impl ShapedText {
    /// Returns the UTF-8 byte index in line 0 closest to local `(x, y)` coordinates.
    pub fn hit_test_byte_index(&self, x: f32, y: f32) -> Option<usize> {
        let cursor = self.buffer.hit(x, y)?;
        Some(cursor.index)
    }

    /// Returns the horizontal offset (in pixels from the layout origin) of a UTF-8 byte cursor
    /// on line 0, suitable for rendering a text-input caret.
    pub fn caret_x_for_byte_index(&self, byte_index: usize) -> f32 {
        let Some(run) = self.buffer.layout_runs().next() else {
            return 0.0;
        };
        let target = byte_index.min(run.text.len());
        for glyph in run.glyphs {
            if target <= glyph.start {
                return glyph.x;
            }
            if target < glyph.end {
                let frac = (target - glyph.start) as f32 / (glyph.end - glyph.start).max(1) as f32;
                return glyph.x + glyph.w * frac;
            }
        }
        run.line_w
    }
}

/// Unified font shaping, measurement, hero wordmark, and GPU glyph atlas engine.
pub struct TextEngine {
    font_system: FontSystem,
    swash_cache: SwashCache,
    atlas: ShelfAtlas,
    gpu: Option<GpuAtlas>,
    scratch_buffer: Buffer,
    /// Reused per-call glyph list (avoids a fresh heap `Vec` for every `draw_text`).
    glyph_scratch: Vec<(CacheKey, i32, i32)>,
    /// Reused per-call resolved atlas quad list for single-shape shadow + foreground emission.
    resolved_scratch: Vec<(f32, f32, f32, f32, [f32; 4], bool)>,
    /// Extra horizontal advance (px) inserted between glyphs by `emit_scratch_buffer`.
    tracking_px: f32,
}

impl TextEngine {
    /// Builds a `TextEngine` backed by a GPU RGBA8 atlas texture.
    pub fn new(device: &wgpu::Device, queue: &wgpu::Queue) -> Self {
        let mut engine = Self::new_cpu_only();
        let gpu = GpuAtlas::create(device, engine.atlas.size);
        gpu.clear_zero(queue);
        engine.gpu = Some(gpu);
        engine
    }

    /// Builds a CPU-only `TextEngine` (for headless layout/shaping/Cyrillic unit tests).
    pub fn new_cpu_only() -> Self {
        let font_system = load_bundled_font_system();
        let mut font_system = font_system;
        let scratch_buffer = Buffer::new(&mut font_system, Metrics::new(14.0, 20.0));
        Self {
            font_system,
            swash_cache: SwashCache::new(),
            atlas: ShelfAtlas::new(INITIAL_ATLAS_SIZE),
            gpu: None,
            scratch_buffer,
            glyph_scratch: Vec::with_capacity(256),
            resolved_scratch: Vec::with_capacity(256),
            tracking_px: 0.0,
        }
    }

    /// Active atlas texture view for binding into the quad pipeline.
    pub fn atlas_view(&self) -> Option<&wgpu::TextureView> {
        self.gpu.as_ref().map(|g| &g.view)
    }

    /// Active atlas pixel dimension.
    pub fn atlas_size(&self) -> u32 {
        self.atlas.size
    }

    /// Generation counter incremented when the atlas resets/grows.
    pub fn atlas_generation(&self) -> u64 {
        self.atlas.generation
    }

    /// Advances the internal frame clock used by atlas eviction diagnostics.
    pub fn begin_frame(&mut self) {
        self.atlas.frame_counter = self.atlas.frame_counter.wrapping_add(1);
    }

    /// Flushes dirty CPU glyph uploads to the GPU atlas texture.
    ///
    /// Returns `true` if the underlying `wgpu::Texture` was reallocated (grown) so the
    /// renderer knows to rebuild its quad bind group.
    pub fn flush_atlas(&mut self, device: &wgpu::Device, queue: &wgpu::Queue) -> bool {
        let mut recreated = false;
        let target_size = self.atlas.size;
        if self.gpu.as_ref().is_none_or(|g| g.size != target_size) || self.atlas.texture_resized {
            let gpu = GpuAtlas::create(device, target_size);
            gpu.clear_zero(queue);
            self.gpu = Some(gpu);
            self.atlas.texture_resized = false;
            self.atlas.needs_full_clear = false;
            recreated = true;
        }
        let Some(gpu) = self.gpu.as_ref() else {
            return recreated;
        };
        if self.atlas.needs_full_clear {
            gpu.clear_zero(queue);
            self.atlas.needs_full_clear = false;
        }
        if self.atlas.pending_uploads.is_empty() {
            return recreated;
        }
        for upload in self.atlas.pending_uploads.drain(..) {
            debug_assert_eq!(
                upload.pixels.len(),
                (upload.width as usize) * (upload.height as usize) * 4,
                "atlas upload buffer size must match width * height * 4 RGBA bytes"
            );
            queue.write_texture(
                wgpu::TexelCopyTextureInfo {
                    texture: &gpu.texture,
                    mip_level: 0,
                    origin: wgpu::Origin3d {
                        x: upload.x,
                        y: upload.y,
                        z: 0,
                    },
                    aspect: wgpu::TextureAspect::All,
                },
                &upload.pixels,
                wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(upload.width * 4),
                    rows_per_image: Some(upload.height),
                },
                wgpu::Extent3d {
                    width: upload.width,
                    height: upload.height,
                    depth_or_array_layers: 1,
                },
            );
        }
        recreated
    }

    /// Uploads a custom RGBA icon/QR/flag bitmap into the shared atlas and returns its UV rect.
    pub fn insert_rgba_icon(&mut self, key: u64, width: u32, height: u32, rgba: &[u8]) -> Option<[f32; 4]> {
        if let Some(uv) = self.atlas.icons.get(&key).copied() {
            return Some(uv);
        }
        let expected = (width as usize).checked_mul(height as usize)?.checked_mul(4)?;
        if rgba.len() != expected {
            return None;
        }
        let uv = self.atlas.insert_pixels(width, height, rgba.to_vec())?;
        self.atlas.icons.insert(key, uv);
        Some(uv)
    }

    /// Returns the loaded `fontdb` face count (bundled fonts + any system fallbacks).
    pub fn loaded_face_count(&self) -> usize {
        self.font_system.db().faces().count()
    }

    /// Returns unique loaded family names matching our bundled fonts.
    pub fn loaded_bundled_families(&self) -> Vec<String> {
        let mut names = Vec::new();
        for face in self.font_system.db().faces() {
            for (family, _) in &face.families {
                if !names.contains(family) {
                    names.push(family.clone());
                }
            }
        }
        names
    }

    /// Measures text bounding box `(width, height)` in pixels.
    pub fn measure_text(
        &mut self,
        text: &str,
        role: FontRole,
        font_size_px: f32,
        line_height_px: f32,
        max_width: Option<f32>,
    ) -> (f32, f32) {
        let size = font_size_px.max(1.0);
        let lh = line_height_px.max(size);
        let attrs = role.attrs();
        self.scratch_buffer
            .set_metrics(Metrics::new(size, lh));
        self.scratch_buffer
            .set_wrap(if max_width.is_some() {
                Wrap::WordOrGlyph
            } else {
                Wrap::None
            });
        self.scratch_buffer.set_size(max_width, None);
        self.scratch_buffer
            .set_text(text, &attrs, Shaping::Advanced, None);
        self.scratch_buffer.shape_until_scroll(&mut self.font_system, false);

        let mut max_w = 0.0_f32;
        let mut total_h = 0.0_f32;
        for run in self.scratch_buffer.layout_runs() {
            max_w = max_w.max(run.line_w);
            total_h = total_h.max(run.line_top + run.line_height);
        }
        (max_w, total_h)
    }

    /// Shapes text into an owned [`ShapedText`] for cursor placement and hit-testing.
    pub fn shape_text(
        &mut self,
        text: &str,
        role: FontRole,
        font_size_px: f32,
        line_height_px: f32,
        max_width: Option<f32>,
        align: Option<Align>,
    ) -> ShapedText {
        let size = font_size_px.max(1.0);
        let lh = line_height_px.max(size);
        let mut buffer = Buffer::new(&mut self.font_system, Metrics::new(size, lh));
        buffer.set_wrap(if max_width.is_some() {
            Wrap::WordOrGlyph
        } else {
            Wrap::None
        });
        buffer.set_size(max_width, None);
        buffer.set_text(text, &role.attrs(), Shaping::Advanced, align);
        buffer.shape_until_scroll(&mut self.font_system, false);

        let mut width = 0.0_f32;
        let mut height = 0.0_f32;
        let mut baseline_y = size;
        for (idx, run) in buffer.layout_runs().enumerate() {
            if idx == 0 {
                baseline_y = run.line_y;
            }
            width = width.max(run.line_w);
            height = height.max(run.line_top + run.line_height);
        }
        ShapedText {
            buffer,
            width,
            height,
            baseline_y,
        }
    }

    /// Shapes and emits text quads anchored at top-left `(x, y)`.
    /// Returns `(measured_width, measured_height)`.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text(
        &mut self,
        draw_list: &mut DrawList,
        text: &str,
        x: f32,
        y: f32,
        role: FontRole,
        font_size_px: f32,
        line_height_px: f32,
        color: UiColor,
        max_width: Option<f32>,
        align: Option<Align>,
    ) -> (f32, f32) {
        if text.is_empty() || color.a <= 0.001 {
            return (0.0, 0.0);
        }
        let size = font_size_px.max(1.0);
        let lh = line_height_px.max(size);
        let attrs = role.attrs();
        self.scratch_buffer
            .set_metrics(Metrics::new(size, lh));
        self.scratch_buffer
            .set_wrap(if max_width.is_some() {
                Wrap::WordOrGlyph
            } else {
                Wrap::None
            });
        self.scratch_buffer.set_size(max_width, None);
        self.scratch_buffer
            .set_text(text, &attrs, Shaping::Advanced, align);
        self.scratch_buffer.shape_until_scroll(&mut self.font_system, false);

        self.emit_scratch_buffer(draw_list, x, y, color, false, None)
    }

    /// Shapes and emits text once with an optional drop shadow `(dx, dy, shadow_color)`.
    /// Avoids calling HarfBuzz/rustybuzz shaping twice for every shadowed UI label.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text_with_shadow(
        &mut self,
        draw_list: &mut DrawList,
        text: &str,
        x: f32,
        y: f32,
        role: FontRole,
        font_size_px: f32,
        line_height_px: f32,
        color: UiColor,
        max_width: Option<f32>,
        align: Option<Align>,
        shadow: Option<(f32, f32, UiColor)>,
    ) -> (f32, f32) {
        if text.is_empty() || color.a <= 0.001 {
            return (0.0, 0.0);
        }
        let size = font_size_px.max(1.0);
        let lh = line_height_px.max(size);
        let attrs = role.attrs();
        self.scratch_buffer
            .set_metrics(Metrics::new(size, lh));
        self.scratch_buffer
            .set_wrap(if max_width.is_some() {
                Wrap::WordOrGlyph
            } else {
                Wrap::None
            });
        self.scratch_buffer.set_size(max_width, None);
        self.scratch_buffer
            .set_text(text, &attrs, Shaping::Advanced, align);
        self.scratch_buffer.shape_until_scroll(&mut self.font_system, false);

        self.emit_scratch_buffer(draw_list, x, y, color, false, shadow)
    }

    /// Like [`Self::draw_text`] (single line, no wrap) but inserts `letter_spacing_px` between
    /// glyphs, matching Compose `letterSpacing` on monospace section captions.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text_tracked(
        &mut self,
        draw_list: &mut DrawList,
        text: &str,
        x: f32,
        y: f32,
        role: FontRole,
        font_size_px: f32,
        line_height_px: f32,
        color: UiColor,
        letter_spacing_px: f32,
    ) -> (f32, f32) {
        self.tracking_px = letter_spacing_px.max(0.0);
        let out = self.draw_text(draw_list, text, x, y, role, font_size_px, line_height_px, color, None, None);
        self.tracking_px = 0.0;
        out
    }

    /// Like [`Self::draw_text_tracked`] but shapes once and emits both shadow and foreground.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text_tracked_with_shadow(
        &mut self,
        draw_list: &mut DrawList,
        text: &str,
        x: f32,
        y: f32,
        role: FontRole,
        font_size_px: f32,
        line_height_px: f32,
        color: UiColor,
        letter_spacing_px: f32,
        shadow: Option<(f32, f32, UiColor)>,
    ) -> (f32, f32) {
        self.tracking_px = letter_spacing_px.max(0.0);
        let out = self.draw_text_with_shadow(
            draw_list,
            text,
            x,
            y,
            role,
            font_size_px,
            line_height_px,
            color,
            None,
            None,
            shadow,
        );
        self.tracking_px = 0.0;
        out
    }

    /// Measures single-line text including `letter_spacing_px` between glyphs.
    pub fn measure_text_tracked(
        &mut self,
        text: &str,
        role: FontRole,
        font_size_px: f32,
        line_height_px: f32,
        letter_spacing_px: f32,
    ) -> (f32, f32) {
        let (w, h) = self.measure_text(text, role, font_size_px, line_height_px, None);
        let gaps = text.chars().count().saturating_sub(1) as f32;
        (w + gaps * letter_spacing_px.max(0.0), h)
    }

    /// Shapes and emits single-line text anchored at `(x, baseline_y)` to match Skia `drawString`.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_text_baseline(
        &mut self,
        draw_list: &mut DrawList,
        text: &str,
        x: f32,
        baseline_y: f32,
        role: FontRole,
        font_size_px: f32,
        color: UiColor,
    ) -> f32 {
        if text.is_empty() || color.a <= 0.001 {
            return 0.0;
        }
        let size = font_size_px.max(1.0);
        let attrs = role.attrs();
        self.scratch_buffer
            .set_metrics(Metrics::new(size, size * 1.25));
        self.scratch_buffer.set_wrap(Wrap::None);
        self.scratch_buffer.set_size(None, None);
        self.scratch_buffer
            .set_text(text, &attrs, Shaping::Advanced, None);
        self.scratch_buffer.shape_until_scroll(&mut self.font_system, false);

        let (w, _) = self.emit_scratch_buffer(draw_list, x, baseline_y, color, true, None);
        w
    }

    /// Emits the signature centered `"astat^core"` hero wordmark into `draw_list`.
    ///
    /// Render this into the scene-plane pass (before Dual-Kawase blur) so the fluted
    /// glass cards and Connect Orb refract the wordmark naturally.
    pub fn draw_hero_wordmark(&mut self, draw_list: &mut DrawList, frame: &GlassFrame) {
        let word_alpha = frame.home_alpha.clamp(0.0, 1.0);
        if !frame.show_hero_word || word_alpha <= 0.01 {
            return;
        }
        let s = frame.scale.max(0.5);
        let hero_px = (68.0 * s).round().max(12.0);
        let sub_px = (13.5 * s).round().max(8.0);
        let (astat_w, _) =
            self.measure_text("astat", FontRole::UnboundedBold, hero_px, hero_px * 1.2, None);
        let (core_w, _) =
            self.measure_text("core", FontRole::UnboundedSemiBold, sub_px, sub_px * 1.2, None);

        let gap_px = 5.0 * s;
        let total_w = astat_w + gap_px + core_w;
        let word_x = (frame.word_center_x - total_w * 0.5).round();
        let word_y = frame.word_baseline_y.round();
        let core_x = (word_x + astat_w + gap_px).round();
        let core_y = (word_y - 34.0 * s).round();

        let shadow_col = UiColor::rgb_hex_alpha(0x04070D, (0x42 as f32 / 255.0) * word_alpha);
        let main_col = UiColor::rgb_hex_alpha(0xF2F5FA, (0xEA as f32 / 255.0) * word_alpha);
        let core_col = UiColor::rgb_hex_alpha(0xE6ECF4, (0xC6 as f32 / 255.0) * word_alpha);

        self.draw_text_baseline(
            draw_list,
            "astat",
            word_x,
            word_y + 2.0 * s,
            FontRole::UnboundedBold,
            hero_px,
            shadow_col,
        );
        self.draw_text_baseline(
            draw_list,
            "core",
            core_x,
            core_y + 1.5 * s,
            FontRole::UnboundedSemiBold,
            sub_px,
            shadow_col,
        );
        self.draw_text_baseline(
            draw_list,
            "astat",
            word_x,
            word_y,
            FontRole::UnboundedBold,
            hero_px,
            main_col,
        );
        self.draw_text_baseline(
            draw_list,
            "core",
            core_x,
            core_y,
            FontRole::UnboundedSemiBold,
            sub_px,
            core_col,
        );
    }

    fn emit_scratch_buffer(
        &mut self,
        draw_list: &mut DrawList,
        origin_x: f32,
        origin_y: f32,
        color: UiColor,
        anchor_baseline: bool,
        shadow: Option<(f32, f32, UiColor)>,
    ) -> (f32, f32) {
        let mut max_w = 0.0_f32;
        let mut total_h = 0.0_f32;
        let mut first_baseline: Option<f32> = None;

        // Collect physical glyphs first so we don't hold an immutable borrow on `scratch_buffer`
        // while mutably rasterizing missing glyphs into the atlas. The list is reused across calls.
        let mut glyphs_to_draw = std::mem::take(&mut self.glyph_scratch);
        glyphs_to_draw.clear();
        let tracking = self.tracking_px;
        for run in self.scratch_buffer.layout_runs() {
            let bl = *first_baseline.get_or_insert(run.line_y);
            let y_shift = if anchor_baseline {
                origin_y - bl
            } else {
                origin_y
            };
            let extra_w = tracking * run.glyphs.len().saturating_sub(1) as f32;
            max_w = max_w.max(run.line_w + extra_w);
            total_h = total_h.max(run.line_top + run.line_height);
            for (gi, glyph) in run.glyphs.iter().enumerate() {
                let shift_x = origin_x + tracking * gi as f32;
                let phys = glyph.physical((shift_x, y_shift + run.line_y), 1.0);
                glyphs_to_draw.push((phys.cache_key, phys.x, phys.y));
            }
        }

        let frame_no = self.atlas.frame_counter;
        let mut resolved = std::mem::take(&mut self.resolved_scratch);
        resolved.clear();
        let mut atlas_gen = self.atlas.generation;
        for &(cache_key, gx, gy) in &glyphs_to_draw {
            let entry_opt = if let Some(existing) = self.atlas.glyphs.get_mut(&cache_key) {
                if let Some(entry) = existing.as_mut() {
                    entry.last_used_frame = frame_no;
                }
                *existing
            } else {
                let rasterized = self.rasterize_glyph(cache_key, frame_no);
                if self.atlas.generation != atlas_gen {
                    // Atlas reset/grew while rasterizing this string; discard earlier UVs so
                    // shadow and foreground stay synchronized with the new atlas generation.
                    atlas_gen = self.atlas.generation;
                    resolved.clear();
                }
                self.atlas.glyphs.insert(cache_key, rasterized);
                rasterized
            };

            if let Some(entry) = entry_opt {
                let px = (gx + entry.left) as f32;
                let py = (gy - entry.top) as f32;
                let pw = entry.width as f32;
                let ph = entry.height as f32;
                resolved.push((px, py, pw, ph, entry.uv, entry.is_color));
            }
        }

        if let Some((dx, dy, sh_col)) = shadow
            && sh_col.a > 0.001
        {
            for &(px, py, pw, ph, uv, is_color) in &resolved {
                if !is_color {
                    draw_list.push_glyph_quad(px + dx, py + dy, pw, ph, uv, sh_col);
                }
            }
        }
        for &(px, py, pw, ph, uv, is_color) in &resolved {
            if is_color {
                draw_list.push_textured_quad(px, py, pw, ph, uv, UiColor::WHITE.mul_alpha(color.a));
            } else {
                draw_list.push_glyph_quad(px, py, pw, ph, uv, color);
            }
        }
        resolved.clear();
        self.resolved_scratch = resolved;
        glyphs_to_draw.clear();
        self.glyph_scratch = glyphs_to_draw;

        (max_w, total_h)
    }

    fn rasterize_glyph(&mut self, cache_key: CacheKey, frame_no: u64) -> Option<AtlasEntry> {
        let image = self
            .swash_cache
            .get_image_uncached(&mut self.font_system, cache_key)?;
        let w = image.placement.width;
        let h = image.placement.height;
        if w == 0 || h == 0 {
            return None;
        }
        let (rgba, is_color) = match image.content {
            SwashContent::Mask => {
                let mut buf = Vec::with_capacity((w * h * 4) as usize);
                for &alpha in &image.data {
                    buf.extend_from_slice(&[255, 255, 255, alpha]);
                }
                (buf, false)
            }
            SwashContent::Color => (image.data, true),
            SwashContent::SubpixelMask => {
                let mut buf = Vec::with_capacity((w * h * 4) as usize);
                for chunk in image.data.chunks_exact(3) {
                    let a = ((u16::from(chunk[0]) + u16::from(chunk[1]) + u16::from(chunk[2])) / 3)
                        as u8;
                    buf.extend_from_slice(&[255, 255, 255, a]);
                }
                (buf, false)
            }
        };
        let uv = self.atlas.insert_pixels(w, h, rgba)?;
        Some(AtlasEntry {
            uv,
            left: image.placement.left,
            top: image.placement.top,
            width: w,
            height: h,
            is_color,
            last_used_frame: frame_no,
        })
    }
}

/// Ensures `wgpu::Device::limits()` can fit the atlas safely.
pub fn recommended_atlas_size(max_texture_dimension_2d: u32) -> NonZeroU32 {
    let clamped = max_texture_dimension_2d.clamp(512, MAX_ATLAS_SIZE);
    NonZeroU32::new(clamped.min(INITIAL_ATLAS_SIZE)).unwrap_or(NonZeroU32::MIN)
}

fn load_bundled_font_system() -> FontSystem {
    let sources: [&[u8]; 9] = [
        FONT_INTER_REGULAR,
        FONT_INTER_MEDIUM,
        FONT_INTER_SEMIBOLD,
        FONT_INTER_BOLD,
        FONT_UNBOUNDED_SEMIBOLD,
        FONT_UNBOUNDED_BOLD,
        FONT_JETBRAINS_MONO_MEDIUM,
        FONT_SPACE_GROTESK_MEDIUM,
        FONT_SPACE_GROTESK_BOLD,
    ];
    let iter = sources
        .into_iter()
        .map(|bytes: &'static [u8]| fontdb::Source::Binary(Arc::new(bytes)));
    FontSystem::new_with_fonts(iter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_fonts_load_all_families() {
        let engine = TextEngine::new_cpu_only();
        assert!(engine.loaded_face_count() >= 9);
        let families = engine.loaded_bundled_families();
        for required in ["Unbounded", "Inter", "JetBrains Mono", "Space Grotesk"] {
            assert!(
                families.iter().any(|f| f.eq_ignore_ascii_case(required)),
                "missing bundled font family `{required}` in {families:?}"
            );
        }
    }

    #[test]
    fn shapes_latin_and_cyrillic_with_atlas_uploads() {
        let mut engine = TextEngine::new_cpu_only();
        let mut dl = DrawList::new();
        let (w_ru, h_ru) = engine.draw_text(
            &mut dl,
            "Подключено • Нидерланды",
            10.0,
            10.0,
            FontRole::InterSemiBold,
            15.0,
            20.0,
            UiColor::WHITE,
            None,
            None,
        );
        assert!(w_ru > 40.0 && h_ru >= 15.0);
        assert!(!dl.is_empty());

        let (w_mono, _) = engine.measure_text(
            "vless://edge-01.example:443",
            FontRole::JetBrainsMonoMedium,
            13.0,
            18.0,
            None,
        );
        assert!(w_mono > 80.0);

        let shaped = engine.shape_text(
            "Привет ASTAT",
            FontRole::UnboundedSemiBold,
            18.0,
            24.0,
            None,
            None,
        );
        assert!(shaped.width > 40.0);
        assert_eq!(shaped.caret_x_for_byte_index(0), 0.0);
        assert!(shaped.caret_x_for_byte_index("Привет ASTAT".len()) > 40.0);
    }

    #[test]
    fn hero_wordmark_emits_shadow_and_foreground_quads() {
        let mut engine = TextEngine::new_cpu_only();
        let mut dl = DrawList::new();
        let mut frame = GlassFrame::default();
        frame.show_hero_word = true;
        frame.home_alpha = 1.0;
        frame.scale = 1.25;
        frame.word_center_x = 640.0;
        frame.word_baseline_y = 220.0;

        engine.draw_hero_wordmark(&mut dl, &frame);
        // "astat" (5) + "core" (4) drawn twice (shadow + main) = 18 glyphs minimum.
        assert!(dl.len() >= 18);
    }

    #[test]
    fn icon_reupload_after_atlas_grow_produces_valid_uv_and_rgba_bytes() {
        let mut engine = TextEngine::new_cpu_only();
        assert_eq!(engine.atlas_size(), 1024);
        let gen0 = engine.atlas_generation();

        // Insert a 128x128 RGBA icon and verify exact byte layout & normalized UVs.
        let icon_px = vec![0xABu8; 128 * 128 * 4];
        let uv0 = engine
            .insert_rgba_icon(0xA57A_0001, 128, 128, &icon_px)
            .expect("initial icon insert should succeed");
        let w0 = uv0[2] - uv0[0];
        let h0 = uv0[3] - uv0[1];
        assert!((w0 - 128.0 / 1024.0).abs() < 1e-5);
        assert!((h0 - 128.0 / 1024.0).abs() < 1e-5);

        // Force ShelfAtlas::grow_or_reset() by filling past 1024x1024.
        let filler = vec![0x7Fu8; 512 * 512 * 4];
        for i in 0..4u64 {
            assert!(engine.insert_rgba_icon(100 + i, 512, 512, &filler).is_some());
        }
        assert_eq!(engine.atlas_size(), 2048);
        assert!(engine.atlas_generation() > gen0);
        assert!(!engine.atlas.icons.contains_key(&0xA57A_0001));

        // Re-inserting after generation bump must allocate a fresh UV scaled to 2048x2048
        // and queue an RGBA8 upload matching width * height * 4.
        let uv1 = engine
            .insert_rgba_icon(0xA57A_0001, 128, 128, &icon_px)
            .expect("re-insert after grow should succeed");
        let w1 = uv1[2] - uv1[0];
        let h1 = uv1[3] - uv1[1];
        assert!((w1 - 128.0 / 2048.0).abs() < 1e-5);
        assert!((h1 - 128.0 / 2048.0).abs() < 1e-5);
        assert_ne!(uv0, uv1);

        let last = engine
            .atlas
            .pending_uploads
            .last()
            .expect("re-inserted icon should be queued for upload");
        assert_eq!(last.width, 128);
        assert_eq!(last.height, 128);
        assert_eq!(last.pixels.len(), 128 * 128 * 4);
    }
}
