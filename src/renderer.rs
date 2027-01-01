//! `wgpu` Liquid Glass 2.0 renderer with half-resolution Dual-Kawase blur pyramid,
//! instanced 2D SDF UI quads, `cosmic-text` GPU atlas, and automatic
//! `DX12 (DirectComposition) -> DX12 (HWND) -> Vulkan -> Lite` fallback.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytemuck::{Pod, Zeroable};
use thiserror::Error;
use winit::window::Window;

use crate::scene::{GlassFrame, GlassRect};
use crate::text::TextEngine;
use crate::ui_quads::{DrawList, QuadInstance, UiColor};
use crate::window::{GpuBackendKind, is_weak_adapter_name};

const BACKDROP_WGSL: &str = include_str!("../shaders/backdrop.wgsl");
const BLUR_WGSL: &str = include_str!("../shaders/blur.wgsl");
const LIQUID_GLASS_WGSL: &str = include_str!("../shaders/liquid_glass.wgsl");
const QUAD_WGSL: &str = include_str!("../shaders/quad.wgsl");

const PYRAMID_FORMAT: wgpu::TextureFormat = wgpu::TextureFormat::Rgba16Float;

#[derive(Debug, Error)]
pub enum RendererError {
    #[error("failed to create GPU surface: {0}")]
    Surface(String),
    #[error("no compatible GPU adapter found across DX12/Vulkan")]
    NoAdapter,
    #[error("failed to request GPU device: {0}")]
    Device(String),
    #[error("surface does not report any supported texture formats")]
    NoSurfaceFormat,
    #[error("WGSL shader validation failed for {shader}: {message}")]
    ShaderValidation { shader: String, message: String },
}

/// Active rendering outcome returned by [`LiquidGlassRenderer::render`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderOutcome {
    Rendered,
    SkippedMinimized,
    SkippedOccluded,
    SkippedTimeout,
    AtlasReset,
    SurfaceOutdated,
    DeviceLost,
}

/// Metadata emitted by [`validate_all_wgsl`] for CI / unit tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShaderValidationInfo {
    pub name: &'static str,
    pub entry_points: Vec<String>,
}

/// Uniform buffer layout matching `shaders/backdrop.wgsl` (`BackdropUniforms`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Pod, Zeroable)]
pub struct BackdropUniforms {
    pub resolution_scale_time: [f32; 4],
    pub pointer_connect: [f32; 4],
    pub pulse_style: [f32; 4],
    pub base_color: [f32; 4],
    pub primary_color: [f32; 4],
    pub secondary_color: [f32; 4],
    pub highlight_color: [f32; 4],
    pub shape_params: [f32; 4],
    pub output_params: [f32; 4],
}

/// Uniform buffer layout matching `shaders/blur.wgsl` (`BlurUniforms`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Pod, Zeroable)]
pub struct BlurUniforms {
    pub params: [f32; 4],
}

/// Uniform buffer layout matching `shaders/liquid_glass.wgsl` (`GlassUniforms`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Pod, Zeroable)]
pub struct GlassUniforms {
    pub resolution_scale_time: [f32; 4],
    pub pointer_mix_pulse: [f32; 4],
    pub flags: [f32; 4],
    pub nav_rail_rect: [f32; 4],
    pub card0_rect: [f32; 4],
    pub card1_rect: [f32; 4],
    pub card2_rect: [f32; 4],
    pub card3_rect: [f32; 4],
    pub card4_rect: [f32; 4],
    pub radii_a: [f32; 4],
    pub radii_b: [f32; 4],
    pub orb_rect: [f32; 4],
    pub orb_params: [f32; 4],
    pub satellite: [f32; 4],
    pub node_pill_rect: [f32; 4],
    pub drawer_rect: [f32; 4],
    pub sw_t: [[f32; 4]; 6],
    pub sw_k: [[f32; 4]; 6],
}

/// Uniform buffer layout matching `shaders/quad.wgsl` (`QuadUniforms`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Pod, Zeroable)]
pub struct QuadUniforms {
    pub viewport: [f32; 4],
}

/// Computes `(width, height)` for the 4 Dual-Kawase mip levels `[half, quarter, eighth, sixteenth]`.
pub fn dual_kawase_dims(width: u32, height: u32) -> [(u32, u32); 4] {
    let w1 = (width.div_ceil(2)).max(1);
    let h1 = (height.div_ceil(2)).max(1);
    let w2 = (w1.div_ceil(2)).max(1);
    let h2 = (h1.div_ceil(2)).max(1);
    let w3 = (w2.div_ceil(2)).max(1);
    let h3 = (h2.div_ceil(2)).max(1);
    let w4 = (w3.div_ceil(2)).max(1);
    let h4 = (h3.div_ceil(2)).max(1);
    [(w1, h1), (w2, h2), (w3, h3), (w4, h4)]
}

/// Parses and validates every bundled `.wgsl` shader via `wgpu::naga`.
pub fn validate_all_wgsl() -> Result<Vec<ShaderValidationInfo>, RendererError> {
    let shaders = [
        ("backdrop.wgsl", BACKDROP_WGSL),
        ("blur.wgsl", BLUR_WGSL),
        ("liquid_glass.wgsl", LIQUID_GLASS_WGSL),
        ("quad.wgsl", QUAD_WGSL),
    ];
    let mut results = Vec::with_capacity(shaders.len());
    for (name, source) in shaders {
        let module = wgpu::naga::front::wgsl::parse_str(source).map_err(|err| {
            RendererError::ShaderValidation {
                shader: name.to_string(),
                message: err.emit_to_string(source),
            }
        })?;
        let mut validator = wgpu::naga::valid::Validator::new(
            wgpu::naga::valid::ValidationFlags::all(),
            wgpu::naga::valid::Capabilities::default(),
        );
        validator
            .validate(&module)
            .map_err(|err| RendererError::ShaderValidation {
                shader: name.to_string(),
                message: err.emit_to_string(source),
            })?;
        let entry_points = module
            .entry_points
            .iter()
            .map(|ep| ep.name.clone())
            .collect();
        results.push(ShaderValidationInfo { name, entry_points });
    }
    Ok(results)
}

#[inline]
fn rgb_to_f32(hex: u32) -> [f32; 4] {
    [
        ((hex >> 16) & 0xFF) as f32 / 255.0,
        ((hex >> 8) & 0xFF) as f32 / 255.0,
        (hex & 0xFF) as f32 / 255.0,
        1.0,
    ]
}

#[inline]
fn rect_to_vec4(rect: GlassRect) -> [f32; 4] {
    [rect.cx, rect.cy, rect.half_w, rect.half_h]
}

impl BackdropUniforms {
    pub fn from_frame(frame: &GlassFrame, srgb_to_linear: bool) -> Self {
        Self {
            resolution_scale_time: [
                frame.width_px.max(1.0),
                frame.height_px.max(1.0),
                frame.scale.max(0.5),
                frame.time_sec,
            ],
            pointer_connect: [
                frame.pointer_x,
                frame.pointer_y,
                frame.pointer_active,
                frame.connect_mix.clamp(0.0, 1.0),
            ],
            pulse_style: [
                frame.connecting_pulse.clamp(0.0, 1.0),
                frame.bg_seed,
                frame.bg_hue_shift_rad,
                frame.bg_intensity,
            ],
            base_color: rgb_to_f32(frame.bg_base_rgb),
            primary_color: rgb_to_f32(frame.bg_primary_rgb),
            secondary_color: rgb_to_f32(frame.bg_secondary_rgb),
            highlight_color: rgb_to_f32(frame.bg_highlight_rgb),
            shape_params: [
                frame.bg_shape_id,
                frame.bg_shape_fade.clamp(0.0, 1.0),
                frame.bg_shape_scale.max(0.5),
                frame.bg_shape_twist,
            ],
            output_params: [if srgb_to_linear { 1.0 } else { 0.0 }, 0.0, 0.0, 0.0],
        }
    }
}

impl GlassUniforms {
    pub fn from_frame(frame: &GlassFrame, srgb_to_linear: bool) -> Self {
        let mut sw_t = [[0.0f32; 4]; 6];
        let mut sw_k = [[0.0f32; 4]; 6];
        for i in 0..6 {
            if let Some(tr) = frame.switch_tracks.get(i) {
                sw_t[i] = rect_to_vec4(*tr);
            }
            if let Some(th) = frame.switch_thumbs.get(i) {
                sw_k[i] = rect_to_vec4(*th);
            }
        }
        Self {
            resolution_scale_time: [
                frame.width_px.max(1.0),
                frame.height_px.max(1.0),
                frame.scale.max(0.5),
                frame.time_sec,
            ],
            pointer_mix_pulse: [
                frame.pointer_x,
                frame.pointer_y,
                frame.connect_mix.clamp(0.0, 1.0),
                frame.connecting_pulse.clamp(0.0, 1.0),
            ],
            flags: [
                frame.flute_strength.clamp(0.0, 1.0),
                frame.home_alpha.clamp(0.0, 1.0),
                frame.drawer_open.clamp(0.0, 1.0),
                if srgb_to_linear { 1.0 } else { 0.0 },
            ],
            nav_rail_rect: rect_to_vec4(frame.nav_rail),
            card0_rect: rect_to_vec4(frame.cards[0]),
            card1_rect: rect_to_vec4(frame.cards[1]),
            card2_rect: rect_to_vec4(frame.cards[2]),
            card3_rect: rect_to_vec4(frame.cards[3]),
            card4_rect: rect_to_vec4(frame.cards[4]),
            radii_a: [
                frame.nav_rail.radius,
                frame.cards[0].radius,
                frame.cards[1].radius,
                frame.cards[2].radius,
            ],
            radii_b: [
                frame.cards[3].radius,
                frame.cards[4].radius,
                frame.node_pill.radius,
                0.0,
            ],
            orb_rect: rect_to_vec4(frame.orb),
            orb_params: [frame.orb_hover, frame.orb_press, 0.0, 0.0],
            satellite: [frame.sat_x, frame.sat_y, frame.sat_radius, frame.sat_merge_k],
            node_pill_rect: rect_to_vec4(frame.node_pill),
            drawer_rect: rect_to_vec4(frame.drawer),
            sw_t,
            sw_k,
        }
    }
}

struct TexTarget {
    _texture: wgpu::Texture,
    view: wgpu::TextureView,
    width: u32,
    height: u32,
}

impl TexTarget {
    fn new(device: &wgpu::Device, label: &str, width: u32, height: u32) -> Self {
        let w = width.max(1);
        let h = height.max(1);
        let texture = device.create_texture(&wgpu::TextureDescriptor {
            label: Some(label),
            size: wgpu::Extent3d {
                width: w,
                height: h,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: PYRAMID_FORMAT,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::TEXTURE_BINDING,
            texture_binding_view_dimension: None,
            view_formats: &[],
        });
        let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
        Self {
            _texture: texture,
            view,
            width: w,
            height: h,
        }
    }
}

/// Persistent half-res Dual-Kawase blur pyramid textures and pre-built bind groups.
struct DualKawaseTargets {
    width: u32,
    height: u32,
    scene: TexTarget,
    mip1: TexTarget,
    mip2: TexTarget,
    mip3: TexTarget,
    mip4: TexTarget,
    soft: TexTarget,
    deep: TexTarget,
    blur_bind_groups: [wgpu::BindGroup; 8],
    glass_bind_group: wgpu::BindGroup,
}

impl DualKawaseTargets {
    #[allow(clippy::too_many_arguments)]
    fn create(
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        width: u32,
        height: u32,
        linear_sampler: &wgpu::Sampler,
        blur_bgl: &wgpu::BindGroupLayout,
        blur_ubos: &[wgpu::Buffer; 8],
        glass_bgl: &wgpu::BindGroupLayout,
        glass_ubo: &wgpu::Buffer,
    ) -> Self {
        let w = width.max(1);
        let h = height.max(1);
        let [(w1, h1), (w2, h2), (w3, h3), (w4, h4)] = dual_kawase_dims(w, h);

        let scene = TexTarget::new(device, "astat-scene", w, h);
        let mip1 = TexTarget::new(device, "astat-blur-mip1", w1, h1);
        let mip2 = TexTarget::new(device, "astat-blur-mip2", w2, h2);
        let mip3 = TexTarget::new(device, "astat-blur-mip3", w3, h3);
        let mip4 = TexTarget::new(device, "astat-blur-mip4", w4, h4);
        let soft = TexTarget::new(device, "astat-blur-soft", w1, h1);
        let deep = TexTarget::new(device, "astat-blur-deep", w1, h1);

        // Pass layout: (src_view, src_w, src_h, offset)
        //   0: DOWN scene -> mip1
        //   1: DOWN mip1  -> mip2
        //   2: UP   mip2  -> soft  (2-level silky soft blur)
        //   3: DOWN mip2  -> mip3
        //   4: DOWN mip3  -> mip4
        //   5: UP   mip4  -> mip3  (reuses mip3 safely)
        //   6: UP   mip3  -> mip2  (reuses mip2 safely; soft already read it)
        //   7: UP   mip2  -> deep  (4-level creamy deep blur)
        let specs: [(&wgpu::TextureView, u32, u32, f32); 8] = [
            (&scene.view, scene.width, scene.height, 1.00),
            (&mip1.view, mip1.width, mip1.height, 1.25),
            (&mip2.view, mip2.width, mip2.height, 1.00),
            (&mip2.view, mip2.width, mip2.height, 1.50),
            (&mip3.view, mip3.width, mip3.height, 1.75),
            (&mip4.view, mip4.width, mip4.height, 1.40),
            (&mip3.view, mip3.width, mip3.height, 1.20),
            (&mip2.view, mip2.width, mip2.height, 1.10),
        ];

        for (i, (_, sw, sh, offset)) in specs.iter().enumerate() {
            let ubo = BlurUniforms {
                params: [1.0 / (*sw).max(1) as f32, 1.0 / (*sh).max(1) as f32, *offset, 0.0],
            };
            queue.write_buffer(&blur_ubos[i], 0, bytemuck::bytes_of(&ubo));
        }

        let make_bg = |i: usize, src_view: &wgpu::TextureView| {
            device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: Some("astat-blur-bg"),
                layout: blur_bgl,
                entries: &[
                    wgpu::BindGroupEntry {
                        binding: 0,
                        resource: blur_ubos[i].as_entire_binding(),
                    },
                    wgpu::BindGroupEntry {
                        binding: 1,
                        resource: wgpu::BindingResource::TextureView(src_view),
                    },
                    wgpu::BindGroupEntry {
                        binding: 2,
                        resource: wgpu::BindingResource::Sampler(linear_sampler),
                    },
                ],
            })
        };

        let blur_bind_groups = [
            make_bg(0, specs[0].0),
            make_bg(1, specs[1].0),
            make_bg(2, specs[2].0),
            make_bg(3, specs[3].0),
            make_bg(4, specs[4].0),
            make_bg(5, specs[5].0),
            make_bg(6, specs[6].0),
            make_bg(7, specs[7].0),
        ];

        let glass_bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("astat-glass-bg"),
            layout: glass_bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: glass_ubo.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: wgpu::BindingResource::TextureView(&scene.view),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: wgpu::BindingResource::TextureView(&soft.view),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: wgpu::BindingResource::TextureView(&deep.view),
                },
                wgpu::BindGroupEntry {
                    binding: 4,
                    resource: wgpu::BindingResource::Sampler(linear_sampler),
                },
            ],
        });

        Self {
            width: w,
            height: h,
            scene,
            mip1,
            mip2,
            mip3,
            mip4,
            soft,
            deep,
            blur_bind_groups,
            glass_bind_group,
        }
    }
}

struct DynamicInstanceBuffer {
    buffer: wgpu::Buffer,
    capacity: usize,
}

impl DynamicInstanceBuffer {
    fn new(device: &wgpu::Device, label: &str, initial_capacity: usize) -> Self {
        let cap = initial_capacity.max(16);
        let buffer = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some(label),
            size: (cap * std::mem::size_of::<QuadInstance>()) as u64,
            usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        Self {
            buffer,
            capacity: cap,
        }
    }

    fn upload(&mut self, device: &wgpu::Device, queue: &wgpu::Queue, label: &str, items: &[QuadInstance]) {
        if items.is_empty() {
            return;
        }
        if items.len() > self.capacity {
            let new_cap = (items.len() * 2).next_power_of_two().max(64);
            self.buffer = device.create_buffer(&wgpu::BufferDescriptor {
                label: Some(label),
                size: (new_cap * std::mem::size_of::<QuadInstance>()) as u64,
                usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            });
            self.capacity = new_cap;
        }
        queue.write_buffer(&self.buffer, 0, bytemuck::cast_slice(items));
    }
}

/// Complete Liquid Glass 2.0 + Dual-Kawase + SDF UI + `cosmic-text` GPU renderer.
pub struct LiquidGlassRenderer {
    _instance: wgpu::Instance,
    surface: wgpu::Surface<'static>,
    device: wgpu::Device,
    queue: wgpu::Queue,
    config: wgpu::SurfaceConfiguration,
    adapter_name: String,
    backend: GpuBackendKind,
    auto_lite_mode: bool,
    surface_is_srgb: bool,
    device_lost: Arc<AtomicBool>,

    linear_sampler: wgpu::Sampler,

    backdrop_pipeline_hdr: wgpu::RenderPipeline,
    backdrop_pipeline_surface: wgpu::RenderPipeline,
    backdrop_lite_pipeline: wgpu::RenderPipeline,
    backdrop_ubo: wgpu::Buffer,
    backdrop_bg: wgpu::BindGroup,

    blur_bgl: wgpu::BindGroupLayout,
    blur_down_pipeline: wgpu::RenderPipeline,
    blur_up_pipeline: wgpu::RenderPipeline,
    blur_ubos: [wgpu::Buffer; 8],

    glass_bgl: wgpu::BindGroupLayout,
    glass_pipeline: wgpu::RenderPipeline,
    glass_lite_pipeline: wgpu::RenderPipeline,
    glass_ubo: wgpu::Buffer,

    quad_bgl: wgpu::BindGroupLayout,
    quad_pipeline_hdr: wgpu::RenderPipeline,
    quad_pipeline_surface: wgpu::RenderPipeline,
    quad_ubo_scene: wgpu::Buffer,
    quad_ubo_ui: wgpu::Buffer,
    quad_bg_scene: wgpu::BindGroup,
    quad_bg_ui: wgpu::BindGroup,

    scene_instances: DynamicInstanceBuffer,
    ui_instances: DynamicInstanceBuffer,
    scene_draw_list: DrawList,

    targets: Option<DualKawaseTargets>,
    pub text: TextEngine,
}

impl LiquidGlassRenderer {
    /// Initializes the renderer with automatic backend fallback:
    /// `DX12 (DirectComposition)` -> `DX12 (HWND)` -> `Vulkan` -> software/WARP (`auto_lite_mode = true`).
    pub fn new(window: Arc<Window>) -> Result<Self, RendererError> {
        let size = window.inner_size();
        let width = size.width.max(1);
        let height = size.height.max(1);

        let (instance, surface, adapter, backend) = create_backend_stack(window)?;
        let info = adapter.get_info();
        let adapter_name = info.name.clone();
        let is_software = matches!(info.device_type, wgpu::DeviceType::Cpu);
        let is_weak = is_weak_adapter_name(&adapter_name);
        let auto_lite_mode =
            is_software || is_weak || matches!(backend, GpuBackendKind::LiteSoftware);

        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("astat-wgpu-device"),
            required_features: wgpu::Features::empty(),
            required_limits: wgpu::Limits::downlevel_defaults().using_resolution(adapter.limits()),
            ..Default::default()
        }))
        .map_err(|e| RendererError::Device(e.to_string()))?;

        let device_lost = Arc::new(AtomicBool::new(false));
        let lost_flag = Arc::clone(&device_lost);
        device.set_device_lost_callback(move |reason, msg| {
            tracing::error!("wgpu device lost ({reason:?}): {msg}");
            lost_flag.store(true, Ordering::SeqCst);
        });

        let caps = surface.get_capabilities(&adapter);
        if caps.formats.is_empty() {
            return Err(RendererError::NoSurfaceFormat);
        }
        // Prefer non-sRGB Unorm so shader colors match Skia/Compose v7.0.0 1:1 without double gamma.
        let surface_format = caps
            .formats
            .iter()
            .copied()
            .find(|f| {
                matches!(
                    f,
                    wgpu::TextureFormat::Bgra8Unorm | wgpu::TextureFormat::Rgba8Unorm
                )
            })
            .unwrap_or(caps.formats[0]);
        let surface_is_srgb = matches!(
            surface_format,
            wgpu::TextureFormat::Bgra8UnormSrgb | wgpu::TextureFormat::Rgba8UnormSrgb
        );

        let alpha_mode = caps
            .alpha_modes
            .iter()
            .copied()
            .find(|m| *m == wgpu::CompositeAlphaMode::Opaque)
            .unwrap_or(wgpu::CompositeAlphaMode::Auto);

        let config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format: surface_format,
            color_space: wgpu::SurfaceColorSpace::Auto,
            width,
            height,
            present_mode: wgpu::PresentMode::AutoVsync,
            desired_maximum_frame_latency: 2,
            alpha_mode,
            view_formats: vec![],
        };
        surface.configure(&device, &config);

        let linear_sampler = device.create_sampler(&wgpu::SamplerDescriptor {
            label: Some("astat-linear-clamp"),
            address_mode_u: wgpu::AddressMode::ClampToEdge,
            address_mode_v: wgpu::AddressMode::ClampToEdge,
            address_mode_w: wgpu::AddressMode::ClampToEdge,
            mag_filter: wgpu::FilterMode::Linear,
            min_filter: wgpu::FilterMode::Linear,
            mipmap_filter: wgpu::MipmapFilterMode::Linear,
            ..Default::default()
        });

        let backdrop_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("backdrop.wgsl"),
            source: wgpu::ShaderSource::Wgsl(BACKDROP_WGSL.into()),
        });
        let blur_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("blur.wgsl"),
            source: wgpu::ShaderSource::Wgsl(BLUR_WGSL.into()),
        });
        let glass_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("liquid_glass.wgsl"),
            source: wgpu::ShaderSource::Wgsl(LIQUID_GLASS_WGSL.into()),
        });
        let quad_mod = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("quad.wgsl"),
            source: wgpu::ShaderSource::Wgsl(QUAD_WGSL.into()),
        });

        // ---- Backdrop pipeline ----
        let backdrop_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("astat-backdrop-bgl"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            }],
        });
        let backdrop_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("astat-backdrop-layout"),
            bind_group_layouts: &[Some(&backdrop_bgl)],
            immediate_size: 0,
        });
        let backdrop_pipeline_hdr =
            create_fullscreen_pipeline(&device, "backdrop-hdr", &backdrop_layout, &backdrop_mod, "fs_main", PYRAMID_FORMAT);
        let backdrop_pipeline_surface =
            create_fullscreen_pipeline(&device, "backdrop-surface", &backdrop_layout, &backdrop_mod, "fs_main", surface_format);
        let backdrop_lite_pipeline =
            create_fullscreen_pipeline(&device, "backdrop-lite", &backdrop_layout, &backdrop_mod, "fs_lite", surface_format);

        let backdrop_ubo = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("astat-backdrop-ubo"),
            size: std::mem::size_of::<BackdropUniforms>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let backdrop_bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("astat-backdrop-bg"),
            layout: &backdrop_bgl,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: backdrop_ubo.as_entire_binding(),
            }],
        });

        // ---- Dual-Kawase blur pipelines ----
        let blur_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("astat-blur-bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 1,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: true },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });
        let blur_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("astat-blur-layout"),
            bind_group_layouts: &[Some(&blur_bgl)],
            immediate_size: 0,
        });
        let blur_down_pipeline =
            create_fullscreen_pipeline(&device, "blur-down", &blur_layout, &blur_mod, "fs_downsample", PYRAMID_FORMAT);
        let blur_up_pipeline =
            create_fullscreen_pipeline(&device, "blur-up", &blur_layout, &blur_mod, "fs_upsample", PYRAMID_FORMAT);
        let blur_ubos = std::array::from_fn(|_| {
            device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("astat-blur-ubo"),
                size: std::mem::size_of::<BlurUniforms>() as u64,
                usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            })
        });

        // ---- Liquid Glass pipeline ----
        let tex_entry = |binding: u32| wgpu::BindGroupLayoutEntry {
            binding,
            visibility: wgpu::ShaderStages::FRAGMENT,
            ty: wgpu::BindingType::Texture {
                sample_type: wgpu::TextureSampleType::Float { filterable: true },
                view_dimension: wgpu::TextureViewDimension::D2,
                multisampled: false,
            },
            count: None,
        };
        let glass_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("astat-glass-bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                tex_entry(1),
                tex_entry(2),
                tex_entry(3),
                wgpu::BindGroupLayoutEntry {
                    binding: 4,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });
        let glass_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("astat-glass-layout"),
            bind_group_layouts: &[Some(&glass_bgl)],
            immediate_size: 0,
        });
        let glass_pipeline =
            create_fullscreen_pipeline(&device, "liquid-glass", &glass_layout, &glass_mod, "fs_main", surface_format);
        let glass_lite_pipeline =
            create_fullscreen_pipeline(&device, "liquid-glass-lite", &glass_layout, &glass_mod, "fs_lite", surface_format);
        let glass_ubo = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("astat-glass-ubo"),
            size: std::mem::size_of::<GlassUniforms>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        // ---- Instanced SDF Quad & Text Atlas pipeline ----
        let text = TextEngine::new(&device, &queue);
        let quad_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("astat-quad-bgl"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                    count: None,
                },
                tex_entry(1),
                wgpu::BindGroupLayoutEntry {
                    binding: 2,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Sampler(wgpu::SamplerBindingType::Filtering),
                    count: None,
                },
            ],
        });
        let quad_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("astat-quad-layout"),
            bind_group_layouts: &[Some(&quad_bgl)],
            immediate_size: 0,
        });
        let quad_pipeline_hdr = create_quad_pipeline(&device, "quad-hdr", &quad_layout, &quad_mod, PYRAMID_FORMAT);
        let quad_pipeline_surface = create_quad_pipeline(&device, "quad-surface", &quad_layout, &quad_mod, surface_format);

        let quad_ubo_scene = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("astat-quad-scene-ubo"),
            size: std::mem::size_of::<QuadUniforms>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let quad_ubo_ui = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("astat-quad-ui-ubo"),
            size: std::mem::size_of::<QuadUniforms>() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let atlas_view = text
            .atlas_view()
            .expect("GPU TextEngine must initialize an atlas texture");
        let quad_bg_scene = create_quad_bg(&device, &quad_bgl, &quad_ubo_scene, atlas_view, &linear_sampler);
        let quad_bg_ui = create_quad_bg(&device, &quad_bgl, &quad_ubo_ui, atlas_view, &linear_sampler);

        let targets = if auto_lite_mode {
            None
        } else {
            Some(DualKawaseTargets::create(
                &device,
                &queue,
                width,
                height,
                &linear_sampler,
                &blur_bgl,
                &blur_ubos,
                &glass_bgl,
                &glass_ubo,
            ))
        };

        tracing::info!(
            backend = ?backend,
            adapter = %adapter_name,
            format = ?surface_format,
            auto_lite_mode,
            "LiquidGlassRenderer initialized"
        );

        let scene_instances = DynamicInstanceBuffer::new(&device, "astat-scene-quads", 64);
        let ui_instances = DynamicInstanceBuffer::new(&device, "astat-ui-quads", 1024);

        Ok(Self {
            _instance: instance,
            surface,
            device,
            queue,
            config,
            adapter_name,
            backend,
            auto_lite_mode,
            surface_is_srgb,
            device_lost,
            linear_sampler,
            backdrop_pipeline_hdr,
            backdrop_pipeline_surface,
            backdrop_lite_pipeline,
            backdrop_ubo,
            backdrop_bg,
            blur_bgl,
            blur_down_pipeline,
            blur_up_pipeline,
            blur_ubos,
            glass_bgl,
            glass_pipeline,
            glass_lite_pipeline,
            glass_ubo,
            quad_bgl,
            quad_pipeline_hdr,
            quad_pipeline_surface,
            quad_ubo_scene,
            quad_ubo_ui,
            quad_bg_scene,
            quad_bg_ui,
            scene_instances,
            ui_instances,
            scene_draw_list: DrawList::with_capacity(64),
            targets,
            text,
        })
    }

    pub fn backend(&self) -> GpuBackendKind {
        self.backend
    }

    pub fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    pub fn auto_lite_mode(&self) -> bool {
        self.auto_lite_mode
    }

    pub fn surface_size(&self) -> (u32, u32) {
        (self.config.width, self.config.height)
    }

    pub fn is_device_lost(&self) -> bool {
        self.device_lost.load(Ordering::SeqCst)
    }

    /// Reconfigures the swapchain (skipping 0-sized minimized states).
    /// Offscreen blur pyramid targets are rebuilt lazily on non-lite frames only when size changes.
    pub fn resize(&mut self, width: u32, height: u32) {
        if width == 0 || height == 0 || self.is_device_lost() {
            return;
        }
        if self.config.width == width && self.config.height == height {
            return;
        }
        self.config.width = width;
        self.config.height = height;
        self.surface.configure(&self.device, &self.config);
    }

    fn ensure_targets(&mut self, width: u32, height: u32) {
        // Match exact `(width, height)` so `liquid_glass.wgsl` and `quad_ubo_scene` UVs stay
        // 1:1 with `t_sharp`/`t_soft`/`t_deep` (no stretch/blur overdraw after unmaximize).
        // `fast_path` already skips `ensure_targets` completely during live drag resize.
        let needs_rebuild = match self.targets.as_ref() {
            Some(t) => t.width != width || t.height != height,
            None => true,
        };
        if needs_rebuild {
            self.targets = Some(DualKawaseTargets::create(
                &self.device,
                &self.queue,
                width,
                height,
                &self.linear_sampler,
                &self.blur_bgl,
                &self.blur_ubos,
                &self.glass_bgl,
                &self.glass_ubo,
            ));
        }
    }

    /// Renders a full frame (backdrop + scene-plane wordmark + Dual-Kawase blur + Liquid Glass + UI quads).
    pub fn render(&mut self, frame: &GlassFrame, ui_quads: &DrawList, lite_mode: bool) -> RenderOutcome {
        if self.is_device_lost() {
            return RenderOutcome::DeviceLost;
        }
        if self.config.width == 0 || self.config.height == 0 {
            return RenderOutcome::SkippedMinimized;
        }

        let w = self.config.width;
        let h = self.config.height;

        // Build scene-plane "astat^core" wordmark (and fast-path translucent cards if lite/resizing).
        let use_lite = lite_mode || self.auto_lite_mode;
        let fast_path = use_lite || frame.is_resizing_fast;

        self.text.begin_frame();
        self.scene_draw_list.clear();
        self.scene_draw_list.set_viewport(w, h);
        let atlas_gen_before = self.text.atlas_generation();
        self.text.draw_hero_wordmark(&mut self.scene_draw_list, frame);
        let atlas_reset_mid_render = self.text.atlas_generation() != atlas_gen_before;
        if fast_path {
            emit_fast_glass_cards(&mut self.scene_draw_list, frame);
        }

        // Flush any newly rasterized glyphs into the GPU atlas texture.
        if self.text.flush_atlas(&self.device, &self.queue)
            && let Some(atlas_view) = self.text.atlas_view()
        {
            self.quad_bg_scene = create_quad_bg(
                &self.device,
                &self.quad_bgl,
                &self.quad_ubo_scene,
                atlas_view,
                &self.linear_sampler,
            );
            self.quad_bg_ui = create_quad_bg(
                &self.device,
                &self.quad_bgl,
                &self.quad_ubo_ui,
                atlas_view,
                &self.linear_sampler,
            );
        }
        // If `draw_hero_wordmark` grew/reset the atlas, `ui_quads` holds pre-reset UVs.
        // Skip presenting this torn frame so the caller immediately rebuilds against the new atlas.
        if atlas_reset_mid_render {
            return RenderOutcome::AtlasReset;
        }

        let (surface_tex, suboptimal) = match self.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(tex) => (tex, false),
            wgpu::CurrentSurfaceTexture::Suboptimal(tex) => (tex, true),
            wgpu::CurrentSurfaceTexture::Timeout => return RenderOutcome::SkippedTimeout,
            wgpu::CurrentSurfaceTexture::Occluded => return RenderOutcome::SkippedOccluded,
            wgpu::CurrentSurfaceTexture::Outdated => {
                self.surface.configure(&self.device, &self.config);
                return RenderOutcome::SurfaceOutdated;
            }
            wgpu::CurrentSurfaceTexture::Lost => {
                self.surface.configure(&self.device, &self.config);
                return RenderOutcome::SurfaceOutdated;
            }
            wgpu::CurrentSurfaceTexture::Validation => return RenderOutcome::DeviceLost,
        };
        let swapchain_view = surface_tex
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());

        // Upload uniforms & instance buffers before recording passes.
        let backdrop_srgb = fast_path && self.surface_is_srgb;
        let backdrop_u = BackdropUniforms::from_frame(frame, backdrop_srgb);
        self.queue
            .write_buffer(&self.backdrop_ubo, 0, bytemuck::bytes_of(&backdrop_u));

        let scene_quad_u = QuadUniforms {
            viewport: [w as f32, h as f32, if fast_path && self.surface_is_srgb { 1.0 } else { 0.0 }, 0.0],
        };
        self.queue
            .write_buffer(&self.quad_ubo_scene, 0, bytemuck::bytes_of(&scene_quad_u));

        let ui_quad_u = QuadUniforms {
            viewport: [w as f32, h as f32, if self.surface_is_srgb { 1.0 } else { 0.0 }, 0.0],
        };
        self.queue
            .write_buffer(&self.quad_ubo_ui, 0, bytemuck::bytes_of(&ui_quad_u));

        self.scene_instances
            .upload(&self.device, &self.queue, "astat-scene-quads", self.scene_draw_list.instances());
        self.ui_instances
            .upload(&self.device, &self.queue, "astat-ui-quads", ui_quads.instances());

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("astat-frame-encoder"),
            });

        if fast_path {
            // Fast zero-blur path for active window resize or weak/Lite GPUs.
            {
                let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("astat-fast-backdrop"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &swapchain_view,
                        depth_slice: None,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    ..Default::default()
                });
                rp.set_pipeline(if use_lite {
                    &self.backdrop_lite_pipeline
                } else {
                    &self.backdrop_pipeline_surface
                });
                rp.set_bind_group(0, &self.backdrop_bg, &[]);
                rp.draw(0..3, 0..1);
            }
            if !self.scene_draw_list.is_empty() || !ui_quads.is_empty() {
                let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("astat-fast-overlay"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &swapchain_view,
                        depth_slice: None,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Load,
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    ..Default::default()
                });
                rp.set_pipeline(&self.quad_pipeline_surface);
                draw_list_batches(&mut rp, &self.quad_bg_scene, &self.scene_instances.buffer, &self.scene_draw_list, w, h);
                draw_list_batches(&mut rp, &self.quad_bg_ui, &self.ui_instances.buffer, ui_quads, w, h);
            }
        } else {
            self.ensure_targets(w, h);
            let glass_u = GlassUniforms::from_frame(frame, self.surface_is_srgb);
            self.queue
                .write_buffer(&self.glass_ubo, 0, bytemuck::bytes_of(&glass_u));

            let Some(targets) = self.targets.as_ref() else {
                return RenderOutcome::DeviceLost;
            };

            // Pass 1: Full-res sculptural 3D backdrop -> Rgba16Float scene texture.
            {
                let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("astat-scene-backdrop"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &targets.scene.view,
                        depth_slice: None,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    ..Default::default()
                });
                rp.set_pipeline(&self.backdrop_pipeline_hdr);
                rp.set_bind_group(0, &self.backdrop_bg, &[]);
                rp.draw(0..3, 0..1);
            }

            // Pass 1b: Scene-plane "astat^core" wordmark (refracted naturally by fluted glass!).
            if !self.scene_draw_list.is_empty() {
                let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("astat-scene-wordmark"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &targets.scene.view,
                        depth_slice: None,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Load,
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    ..Default::default()
                });
                rp.set_pipeline(&self.quad_pipeline_hdr);
                draw_list_batches(
                    &mut rp,
                    &self.quad_bg_scene,
                    &self.scene_instances.buffer,
                    &self.scene_draw_list,
                    w,
                    h,
                );
            }

            // Passes 2-9: Half-res Dual-Kawase blur pyramid producing `soft` & `deep`.
            let blur_passes: [(&wgpu::RenderPipeline, &wgpu::TextureView, usize); 8] = [
                (&self.blur_down_pipeline, &targets.mip1.view, 0),
                (&self.blur_down_pipeline, &targets.mip2.view, 1),
                (&self.blur_up_pipeline, &targets.soft.view, 2),
                (&self.blur_down_pipeline, &targets.mip3.view, 3),
                (&self.blur_down_pipeline, &targets.mip4.view, 4),
                (&self.blur_up_pipeline, &targets.mip3.view, 5),
                (&self.blur_up_pipeline, &targets.mip2.view, 6),
                (&self.blur_up_pipeline, &targets.deep.view, 7),
            ];
            for (pipeline, dst_view, bg_idx) in blur_passes {
                let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("astat-dual-kawase"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: dst_view,
                        depth_slice: None,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::DontCare(unsafe {
                                wgpu::LoadOpDontCare::enabled()
                            }),
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    ..Default::default()
                });
                rp.set_pipeline(pipeline);
                rp.set_bind_group(0, &targets.blur_bind_groups[bg_idx], &[]);
                rp.draw(0..3, 0..1);
            }

            // Pass 10: Liquid Glass 2.0 optical refraction + Cauchy dispersion -> swapchain.
            {
                let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("astat-liquid-glass"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &swapchain_view,
                        depth_slice: None,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    ..Default::default()
                });
                rp.set_pipeline(&self.glass_pipeline);
                rp.set_bind_group(0, &targets.glass_bind_group, &[]);
                rp.draw(0..3, 0..1);
            }

            // Pass 11: Crisp instanced SDF UI quads + text glyphs -> swapchain.
            if !ui_quads.is_empty() {
                let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("astat-ui-overlay"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &swapchain_view,
                        depth_slice: None,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Load,
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    ..Default::default()
                });
                rp.set_pipeline(&self.quad_pipeline_surface);
                draw_list_batches(&mut rp, &self.quad_bg_ui, &self.ui_instances.buffer, ui_quads, w, h);
            }
        }

        // Keep glass_lite_pipeline referenced cleanly for optional runtime switch API.
        let _ = &self.glass_lite_pipeline;

        self.queue.submit(std::iter::once(encoder.finish()));
        self.queue.present(surface_tex);
        if suboptimal {
            self.surface.configure(&self.device, &self.config);
        }
        RenderOutcome::Rendered
    }

    /// Re-exposes the zero-blur `fs_lite` glass shader pipeline handle if a caller builds custom passes.
    pub fn has_lite_glass_pipeline(&self) -> bool {
        let _ = &self.glass_lite_pipeline;
        true
    }
}

fn create_backend_stack(
    window: Arc<Window>,
) -> Result<(wgpu::Instance, wgpu::Surface<'static>, wgpu::Adapter, GpuBackendKind), RendererError> {
    let attempts = [
        (
            wgpu::Backends::DX12,
            wgpu::Dx12SwapchainKind::DxgiFromVisual,
            GpuBackendKind::Dx12DirectComposition,
            false,
        ),
        (
            wgpu::Backends::DX12,
            wgpu::Dx12SwapchainKind::DxgiFromHwnd,
            GpuBackendKind::Dx12Hwnd,
            false,
        ),
        (
            wgpu::Backends::VULKAN,
            wgpu::Dx12SwapchainKind::DxgiFromHwnd,
            GpuBackendKind::Vulkan,
            false,
        ),
        (
            wgpu::Backends::DX12 | wgpu::Backends::VULKAN,
            wgpu::Dx12SwapchainKind::DxgiFromHwnd,
            GpuBackendKind::LiteSoftware,
            true,
        ),
    ];

    let mut last_err = String::new();
    for (backends, dx12_kind, kind, force_fallback) in attempts {
        let mut desc = wgpu::InstanceDescriptor::new_without_display_handle();
        desc.backends = backends;
        desc.backend_options.dx12.presentation_system = dx12_kind;
        let instance = wgpu::Instance::new(desc);
        let surface = match instance.create_surface(Arc::clone(&window)) {
            Ok(s) => s,
            Err(e) => {
                last_err = e.to_string();
                tracing::warn!(backend = ?kind, error = %last_err, "surface creation failed, trying fallback");
                continue;
            }
        };
        let adapter_opt = pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            force_fallback_adapter: force_fallback,
            compatible_surface: Some(&surface),
            apply_limit_buckets: false,
        }))
        .ok();

        if let Some(adapter) = adapter_opt {
            return Ok((instance, surface, adapter, kind));
        }
        tracing::warn!(backend = ?kind, "no compatible adapter, trying fallback");
    }

    if !last_err.is_empty() {
        Err(RendererError::Surface(last_err))
    } else {
        Err(RendererError::NoAdapter)
    }
}

fn create_fullscreen_pipeline(
    device: &wgpu::Device,
    label: &str,
    layout: &wgpu::PipelineLayout,
    module: &wgpu::ShaderModule,
    fs_entry: &str,
    target_format: wgpu::TextureFormat,
) -> wgpu::RenderPipeline {
    device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
        label: Some(label),
        layout: Some(layout),
        vertex: wgpu::VertexState {
            module,
            entry_point: Some("vs_main"),
            compilation_options: Default::default(),
            buffers: &[],
        },
        primitive: wgpu::PrimitiveState {
            topology: wgpu::PrimitiveTopology::TriangleList,
            ..Default::default()
        },
        depth_stencil: None,
        multisample: wgpu::MultisampleState::default(),
        fragment: Some(wgpu::FragmentState {
            module,
            entry_point: Some(fs_entry),
            compilation_options: Default::default(),
            targets: &[Some(wgpu::ColorTargetState {
                format: target_format,
                blend: None,
                write_mask: wgpu::ColorWrites::ALL,
            })],
        }),
        multiview_mask: None,
        cache: None,
    })
}

fn create_quad_pipeline(
    device: &wgpu::Device,
    label: &str,
    layout: &wgpu::PipelineLayout,
    module: &wgpu::ShaderModule,
    target_format: wgpu::TextureFormat,
) -> wgpu::RenderPipeline {
    device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
        label: Some(label),
        layout: Some(layout),
        vertex: wgpu::VertexState {
            module,
            entry_point: Some("vs_main"),
            compilation_options: Default::default(),
            buffers: &[Some(QuadInstance::LAYOUT)],
        },
        primitive: wgpu::PrimitiveState {
            topology: wgpu::PrimitiveTopology::TriangleList,
            ..Default::default()
        },
        depth_stencil: None,
        multisample: wgpu::MultisampleState::default(),
        fragment: Some(wgpu::FragmentState {
            module,
            entry_point: Some("fs_main"),
            compilation_options: Default::default(),
            targets: &[Some(wgpu::ColorTargetState {
                format: target_format,
                blend: Some(wgpu::BlendState::ALPHA_BLENDING),
                write_mask: wgpu::ColorWrites::ALL,
            })],
        }),
        multiview_mask: None,
        cache: None,
    })
}

fn create_quad_bg(
    device: &wgpu::Device,
    bgl: &wgpu::BindGroupLayout,
    ubo: &wgpu::Buffer,
    atlas_view: &wgpu::TextureView,
    sampler: &wgpu::Sampler,
) -> wgpu::BindGroup {
    device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("astat-quad-bg"),
        layout: bgl,
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: ubo.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: wgpu::BindingResource::TextureView(atlas_view),
            },
            wgpu::BindGroupEntry {
                binding: 2,
                resource: wgpu::BindingResource::Sampler(sampler),
            },
        ],
    })
}

fn draw_list_batches<'a>(
    rp: &mut wgpu::RenderPass<'a>,
    bind_group: &'a wgpu::BindGroup,
    vertex_buf: &'a wgpu::Buffer,
    list: &DrawList,
    vp_w: u32,
    vp_h: u32,
) {
    if list.is_empty() {
        return;
    }
    rp.set_bind_group(0, bind_group, &[]);
    rp.set_vertex_buffer(0, vertex_buf.slice(..));
    for batch in list.batches() {
        if batch.count == 0 {
            continue;
        }
        match batch.clip {
            Some([x, y, cw, ch]) => {
                let cx = x.min(vp_w);
                let cy = y.min(vp_h);
                let rw = cw.min(vp_w.saturating_sub(cx));
                let rh = ch.min(vp_h.saturating_sub(cy));
                if rw == 0 || rh == 0 {
                    continue;
                }
                rp.set_scissor_rect(cx, cy, rw, rh);
            }
            None => rp.set_scissor_rect(0, 0, vp_w, vp_h),
        }
        rp.draw(0..6, batch.start..(batch.start + batch.count));
    }
}

fn emit_fast_glass_cards(dl: &mut DrawList, frame: &GlassFrame) {
    let s = frame.scale.max(0.5);
    let stroke_w = (1.0 * s).max(1.0);
    let emit_card = |dl: &mut DrawList, rect: GlassRect, fill_a: f32, stroke_a: f32| {
        if !rect.is_visible() || fill_a <= 0.01 {
            return;
        }
        // Vertical-gradient smoked glass matching Compose Lite mode so mid-resize has no flat pop.
        dl.push_gradient_round_rect(
            rect.left(),
            rect.top(),
            rect.width(),
            rect.height(),
            rect.radius,
            UiColor::rgb_hex_alpha(0x162033, fill_a * 0.96),
            UiColor::rgb_hex_alpha(0x070B13, fill_a),
            std::f32::consts::FRAC_PI_2,
        );
        dl.push_stroke_rect(
            rect.left(),
            rect.top(),
            rect.width(),
            rect.height(),
            rect.radius,
            stroke_w,
            UiColor::WHITE.with_alpha(stroke_a),
        );
    };

    emit_card(dl, frame.nav_rail, 0.58, 0.16);
    emit_card(dl, frame.cards[0], 0.56, 0.17);
    emit_card(dl, frame.cards[1], 0.58, 0.16);
    emit_card(dl, frame.cards[2], 0.58, 0.16);
    emit_card(dl, frame.cards[3], 0.58, 0.15);
    emit_card(dl, frame.cards[4], 0.58, 0.15);

    let ha = frame.home_alpha.clamp(0.0, 1.0);
    if ha > 0.02 {
        emit_card(dl, frame.node_pill, 0.68 * ha, 0.18 * ha);
        if frame.drawer_open > 0.04 {
            let da = (frame.drawer_open * ha).clamp(0.0, 1.0);
            emit_card(dl, frame.drawer, 0.78 * da, 0.18 * da);
        }
        if frame.orb.is_visible() {
            let r = frame.orb.half_w.min(frame.orb.half_h);
            // Soft ambient halo behind the orb.
            dl.push_circle(
                frame.orb.cx,
                frame.orb.cy,
                r * 1.18,
                UiColor::rgb_hex_alpha(0x3B82F6, 0.09 * ha),
            );
            dl.push_gradient_round_rect(
                frame.orb.cx - r,
                frame.orb.cy - r,
                r * 2.0,
                r * 2.0,
                r,
                UiColor::rgb_hex_alpha(0x1E2D45, 0.78 * ha),
                UiColor::rgb_hex_alpha(0x0B1220, 0.82 * ha),
                std::f32::consts::FRAC_PI_2,
            );
            dl.push_circle_stroke(
                frame.orb.cx,
                frame.orb.cy,
                r,
                (1.4 * s).max(1.0),
                UiColor::WHITE.with_alpha(0.28 * ha),
            );
        }
    }
    for tr in &frame.switch_tracks {
        emit_card(dl, *tr, 0.68, 0.14);
    }
    for th in &frame.switch_thumbs {
        emit_card(dl, *th, 0.22, 0.22);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_wgsl_shaders_parse_and_validate() {
        let info = validate_all_wgsl().expect("every bundled WGSL shader must validate");
        assert_eq!(info.len(), 4);
        assert!(info[0].entry_points.contains(&"fs_main".to_string()));
        assert!(info[0].entry_points.contains(&"fs_lite".to_string()));
        assert!(info[1].entry_points.contains(&"fs_downsample".to_string()));
        assert!(info[1].entry_points.contains(&"fs_upsample".to_string()));
        assert!(info[2].entry_points.contains(&"fs_main".to_string()));
        assert!(info[2].entry_points.contains(&"fs_lite".to_string()));
        assert!(info[3].entry_points.contains(&"vs_main".to_string()));
        assert!(info[3].entry_points.contains(&"fs_main".to_string()));
    }

    #[test]
    fn uniform_structs_are_16_byte_aligned() {
        assert_eq!(std::mem::size_of::<BackdropUniforms>(), 144);
        assert_eq!(std::mem::size_of::<BackdropUniforms>() % 16, 0);
        assert_eq!(std::mem::size_of::<BlurUniforms>(), 16);
        assert_eq!(std::mem::size_of::<GlassUniforms>(), 448);
        assert_eq!(std::mem::size_of::<GlassUniforms>() % 16, 0);
        assert_eq!(std::mem::size_of::<QuadUniforms>(), 16);
    }

    #[test]
    fn dual_kawase_mip_dimensions_match_half_res_pyramid() {
        assert_eq!(
            dual_kawase_dims(1920, 1080),
            [(960, 540), (480, 270), (240, 135), (120, 68)]
        );
        assert_eq!(
            dual_kawase_dims(3840, 2160),
            [(1920, 1080), (960, 540), (480, 270), (240, 135)]
        );
        // Tiny/odd dimensions never collapse to zero.
        assert_eq!(dual_kawase_dims(1, 1), [(1, 1), (1, 1), (1, 1), (1, 1)]);
        assert_eq!(dual_kawase_dims(13, 7), [(7, 4), (4, 2), (2, 1), (1, 1)]);
    }
}
