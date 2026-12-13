import { useEffect, useRef, useState } from "react";
import type { BackdropPreset } from "../types";
import { getGlassPalette, type RgbVec } from "../lib/themes";

export interface RippleOrigin {
  x: number;
  y: number;
}

interface GlassBackdropProps {
  dark: boolean;
  preset: BackdropPreset;
  animated: boolean;
  connected: boolean;
  rippleOrigin: RippleOrigin;
  rippleSeq: number;
}

const VERT_SRC = `#version 300 es
in vec2 a_pos;
void main() {
  gl_Position = vec4(a_pos, 0.0, 1.0);
}
`;

const FRAG_SRC = `#version 300 es
precision highp float;

uniform vec2 u_resolution;
uniform float u_time;
uniform float u_connected;
uniform float u_dark;
uniform float u_shape_seed;
uniform vec2 u_ripple_origin;
uniform float u_ripple_time;
uniform vec3 u_base;
uniform vec3 u_core;
uniform vec3 u_mid;
uniform vec3 u_crown;
uniform vec3 u_bloom;

out vec4 fragColor;

float hash12(vec2 p) {
  vec3 p3 = fract(vec3(p.xyx) * 0.1031);
  p3 += dot(p3, p3.yzx + 33.33);
  return fract((p3.x + p3.y) * p3.z);
}

float smin(float a, float b, float k) {
  float h = clamp(0.5 + 0.5 * (b - a) / k, 0.0, 1.0);
  return mix(b, a, h) - k * h * (1.0 - h);
}

float mapOrb(vec2 q, float t, float seed, float conn) {
  vec2 c1 = vec2(0.055 * sin(t * 0.31 + seed), 0.042 * cos(t * 0.25 + seed * 1.3));
  vec2 c2 = vec2(0.175 * cos(t * 0.22 + seed * 0.7), 0.145 * sin(t * 0.27 - seed * 0.5));
  vec2 c3 = vec2(-0.165 * sin(t * 0.18 + seed * 1.6), 0.135 * cos(t * 0.24 + seed));

  float r1 = 0.38 + 0.018 * conn + 0.012 * sin(t * 0.42 + seed);
  float r2 = 0.265 + 0.012 * conn;
  float r3 = 0.215;

  float d1 = length(q - c1) - r1;
  float d2 = length(q - c2) - r2;
  float d3 = length(q - c3) - r3;

  float d = smin(d1, d2, 0.34);
  d = smin(d, d3, 0.38);
  d += 0.016 * sin(q.x * 2.3 + t * 0.36 + seed) * cos(q.y * 2.1 - t * 0.31);
  return d;
}

void main() {
  vec2 res = max(u_resolution, vec2(1.0));
  vec2 uv = vec2(gl_FragCoord.x / res.x, 1.0 - gl_FragCoord.y / res.y);
  float aspect = res.x / res.y;
  vec2 aspectScale = vec2(aspect, 1.0);

  // Subtle slow organic drift; subtly livelier when connected
  float t = u_time * (0.68 + 0.28 * u_connected);

  // Connect wavefront propagation from Power button center
  float wave = 0.0;
  float waveTrail = 0.0;
  vec2 waveDir = vec2(0.0, 1.0);
  if (u_ripple_time >= 0.0 && u_ripple_time < 2.25) {
    float prog = clamp(u_ripple_time / 2.25, 0.0, 1.0);
    float maxRadius = length(aspectScale) * 1.18;
    float radius = pow(max(prog, 0.0001), 0.72) * maxRadius;
    vec2 diff = (uv - u_ripple_origin) * aspectScale;
    float dist = length(diff);
    waveDir = dist > 0.0001 ? diff / dist : vec2(0.0, 1.0);
    float fade = (1.0 - smoothstep(0.58, 1.0, prog)) * smoothstep(0.0, 0.05, prog);
    float sigma = mix(0.032, 0.082, prog);
    float w1 = exp(-((dist - radius) * (dist - radius)) / (2.0 * sigma * sigma));
    float r2 = max(radius - 0.10, 0.0);
    float w2 = exp(-((dist - r2) * (dist - r2)) / (2.0 * (sigma * 0.88) * (sigma * 0.88))) * 0.42;
    wave = w1 * fade;
    waveTrail = w2 * fade;
  }

  // Aspect-corrected sculptural coordinate space + gentle liquid wave displacement
  vec2 p = (uv - vec2(0.54, 0.48)) * aspectScale;
  p -= waveDir * (wave * 0.032 + waveTrail * 0.012);

  float d = mapOrb(p, t, u_shape_seed, u_connected);
  float eps = 0.008;
  float dx = mapOrb(p + vec2(eps, 0.0), t, u_shape_seed, u_connected) - d;
  float dy = mapOrb(p + vec2(0.0, eps), t, u_shape_seed, u_connected) - d;
  vec2 grad = vec2(dx, dy) / eps;
  float gradSq = dot(grad, grad);
  vec3 normal = normalize(vec3(grad * 0.90, sqrt(max(0.09, 1.0 - min(gradSq * 0.70, 0.88)))));

  vec3 keyLight = normalize(vec3(0.58 + 0.08 * sin(t * 0.18), -0.62 + 0.06 * cos(t * 0.15), 0.52));
  float ndotl = dot(normal, keyLight);
  float lightTerm = smoothstep(-0.62, 0.92, ndotl);

  float body = smoothstep(0.30, -0.17, d);
  float shadowCore = smoothstep(0.24, -0.75, ndotl) * smoothstep(0.22, -0.08, d);
  float crescent = pow(smoothstep(0.20, 0.96, ndotl), 1.65)
                 * smoothstep(0.26, -0.02, d)
                 * (1.0 - 0.32 * smoothstep(-0.18, -0.40, d));

  float radialDir = smoothstep(-0.25, 0.85, dot(normalize(p + vec2(0.0001)), normalize(vec2(0.56, -0.54))));
  float outerBleed = exp(-max(d, 0.0) * 4.2) * radialDir;
  float ambientHalo = exp(-max(d, 0.0) * 2.8) * 0.28;

  // Clean studio canvas base with subtle radial depth vignette
  float vignette = length((uv - vec2(0.5, 0.5)) * vec2(1.0, 0.88));
  vec3 col = u_base * (1.0 - vignette * (u_dark > 0.5 ? 0.14 : 0.06));

  // Soft ambient outer aura
  col = mix(col, mix(u_mid, u_crown, 0.55), clamp(ambientHalo * (0.28 + 0.14 * u_connected), 0.0, 0.45));
  col = mix(col, mix(u_crown, u_bloom, 0.45), clamp(outerBleed * (0.42 + 0.16 * u_connected), 0.0, 0.62));

  // Sculpted volumetric gradient orb
  vec3 volCol = mix(u_core, u_mid, smoothstep(0.05, 0.72, lightTerm));
  volCol = mix(volCol, u_crown, smoothstep(0.50, 0.98, lightTerm) * 0.92);
  volCol = mix(volCol, u_core * (u_dark > 0.5 ? 0.55 : 0.72), shadowCore * 0.62);
  volCol += u_bloom * crescent * (u_dark > 0.5 ? (0.26 + 0.08 * u_connected) : (0.20 + 0.06 * u_connected));

  col = mix(col, volCol, body * (u_dark > 0.5 ? 0.94 : 0.88));

  // Connect luminous silk wavefront
  if (wave + waveTrail > 0.001) {
    vec3 waveCol = mix(u_crown, u_bloom, 0.55);
    col += waveCol * (wave * 0.28 + waveTrail * 0.12) * (u_dark > 0.5 ? 1.0 : 0.65);
    col += vec3(1.0) * wave * (u_dark > 0.5 ? 0.11 : 0.16);
  }

  // 2-sample triangular dithering eliminates 8-bit gradient banding
  float dither = (hash12(gl_FragCoord.xy) + hash12(gl_FragCoord.xy + vec2(17.3, 31.7)) - 1.0) / 255.0;
  col += vec3(dither);

  fragColor = vec4(clamp(col, 0.0, 1.0), 1.0);
}
`;

function compileShader(gl: WebGL2RenderingContext, type: number, src: string): WebGLShader | null {
  const shader = gl.createShader(type);
  if (!shader) return null;
  gl.shaderSource(shader, src);
  gl.compileShader(shader);
  if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
    console.warn("GlassBackdrop shader error:", gl.getShaderInfoLog(shader));
    gl.deleteShader(shader);
    return null;
  }
  return shader;
}

function lerpVec(cur: [number, number, number], target: RgbVec, factor: number): boolean {
  let moved = false;
  for (let i = 0; i < 3; i += 1) {
    const diff = target[i] - cur[i];
    if (Math.abs(diff) > 0.0015) {
      cur[i] += diff * factor;
      moved = true;
    } else {
      cur[i] = target[i];
    }
  }
  return moved;
}

export function GlassBackdrop({
  dark,
  preset,
  animated,
  connected,
  rippleOrigin,
  rippleSeq,
}: GlassBackdropProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [fallback, setFallback] = useState(false);

  const propsRef = useRef({ dark, preset, animated, connected, rippleOrigin });
  propsRef.current = { dark, preset, animated, connected, rippleOrigin };

  const initialTheme = (() => {
    const p = getGlassPalette(preset);
    return { colors: dark ? p.dark : p.light, seed: p.shapeSeed };
  })();

  const animRef = useRef({
    connectedBlend: connected ? 1 : 0,
    darkBlend: dark ? 1 : 0,
    shapeSeed: initialTheme.seed,
    base: [...initialTheme.colors.base] as [number, number, number],
    core: [...initialTheme.colors.core] as [number, number, number],
    mid: [...initialTheme.colors.mid] as [number, number, number],
    crown: [...initialTheme.colors.crown] as [number, number, number],
    bloom: [...initialTheme.colors.bloom] as [number, number, number],
    floatTime: 0,
    rippleStartMs: -1,
    lastSeq: rippleSeq,
    dirty: true,
    wake: () => {},
  });

  useEffect(() => {
    const a = animRef.current;
    if (rippleSeq > a.lastSeq) {
      a.lastSeq = rippleSeq;
      a.rippleStartMs = performance.now();
    }
    a.dirty = true;
    a.wake();
  }, [dark, preset, animated, connected, rippleOrigin.x, rippleOrigin.y, rippleSeq]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const gl = canvas.getContext("webgl2", {
      alpha: false,
      antialias: false,
      depth: false,
      stencil: false,
      powerPreference: "low-power",
      preserveDrawingBuffer: false,
    });
    if (!gl) {
      setFallback(true);
      return;
    }

    let program: WebGLProgram | null = null;
    let vao: WebGLVertexArrayObject | null = null;
    let vbo: WebGLBuffer | null = null;
    let uRes: WebGLUniformLocation | null = null;
    let uTime: WebGLUniformLocation | null = null;
    let uConnected: WebGLUniformLocation | null = null;
    let uDark: WebGLUniformLocation | null = null;
    let uShapeSeed: WebGLUniformLocation | null = null;
    let uRippleOrigin: WebGLUniformLocation | null = null;
    let uRippleTime: WebGLUniformLocation | null = null;
    let uBase: WebGLUniformLocation | null = null;
    let uCore: WebGLUniformLocation | null = null;
    let uMid: WebGLUniformLocation | null = null;
    let uCrown: WebGLUniformLocation | null = null;
    let uBloom: WebGLUniformLocation | null = null;
    let contextLost = false;
    let disposed = false;

    const disposePipeline = () => {
      if (vbo) {
        gl.deleteBuffer(vbo);
        vbo = null;
      }
      if (vao) {
        gl.deleteVertexArray(vao);
        vao = null;
      }
      if (program) {
        gl.deleteProgram(program);
        program = null;
      }
    };

    const initPipeline = (): boolean => {
      disposePipeline();
      const vs = compileShader(gl, gl.VERTEX_SHADER, VERT_SRC);
      const fs = compileShader(gl, gl.FRAGMENT_SHADER, FRAG_SRC);
      if (!vs || !fs) {
        if (vs) gl.deleteShader(vs);
        if (fs) gl.deleteShader(fs);
        return false;
      }
      const prog = gl.createProgram();
      if (!prog) {
        gl.deleteShader(vs);
        gl.deleteShader(fs);
        return false;
      }
      gl.attachShader(prog, vs);
      gl.attachShader(prog, fs);
      gl.linkProgram(prog);
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
        console.warn("GlassBackdrop link error:", gl.getProgramInfoLog(prog));
        gl.deleteProgram(prog);
        return false;
      }

      const nextVao = gl.createVertexArray();
      const nextVbo = gl.createBuffer();
      if (!nextVao || !nextVbo) {
        if (nextVbo) gl.deleteBuffer(nextVbo);
        if (nextVao) gl.deleteVertexArray(nextVao);
        gl.deleteProgram(prog);
        return false;
      }

      gl.bindVertexArray(nextVao);
      gl.bindBuffer(gl.ARRAY_BUFFER, nextVbo);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
      const loc = gl.getAttribLocation(prog, "a_pos");
      gl.enableVertexAttribArray(loc);
      gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
      gl.bindVertexArray(null);

      program = prog;
      vao = nextVao;
      vbo = nextVbo;
      uRes = gl.getUniformLocation(prog, "u_resolution");
      uTime = gl.getUniformLocation(prog, "u_time");
      uConnected = gl.getUniformLocation(prog, "u_connected");
      uDark = gl.getUniformLocation(prog, "u_dark");
      uShapeSeed = gl.getUniformLocation(prog, "u_shape_seed");
      uRippleOrigin = gl.getUniformLocation(prog, "u_ripple_origin");
      uRippleTime = gl.getUniformLocation(prog, "u_ripple_time");
      uBase = gl.getUniformLocation(prog, "u_base");
      uCore = gl.getUniformLocation(prog, "u_core");
      uMid = gl.getUniformLocation(prog, "u_mid");
      uCrown = gl.getUniformLocation(prog, "u_crown");
      uBloom = gl.getUniformLocation(prog, "u_bloom");
      return true;
    };

    if (!initPipeline()) {
      setFallback(true);
      return;
    }

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.25);
      const w = Math.max(1, Math.round(window.innerWidth * dpr));
      const h = Math.max(1, Math.round(window.innerHeight * dpr));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
      if (!contextLost) {
        gl.viewport(0, 0, w, h);
      }
      animRef.current.dirty = true;
      animRef.current.wake();
    };

    let rafId = 0;
    let lastDrawMs = 0;
    let lastTickMs = performance.now();

    const drawFrame = (now: number) => {
      rafId = 0;
      if (disposed || contextLost || !program || !vao) return;

      const dt = Math.min(Math.max((now - lastTickMs) / 1000, 0), 0.1);
      lastTickMs = now;

      const {
        dark: isDark,
        preset: activePreset,
        animated: isAnimated,
        connected: isConn,
        rippleOrigin: origin,
      } = propsRef.current;
      const a = animRef.current;
      if (isAnimated) {
        a.floatTime = (a.floatTime + dt) % 10000;
      }

      const pal = getGlassPalette(activePreset);
      const targetColors = isDark ? pal.dark : pal.light;
      const factor = 1 - Math.exp(-dt * 5.5);

      let transitioning = false;
      const connDiff = (isConn ? 1 : 0) - a.connectedBlend;
      if (Math.abs(connDiff) > 0.002) {
        a.connectedBlend += connDiff * factor;
        transitioning = true;
      } else {
        a.connectedBlend = isConn ? 1 : 0;
      }

      const darkDiff = (isDark ? 1 : 0) - a.darkBlend;
      if (Math.abs(darkDiff) > 0.002) {
        a.darkBlend += darkDiff * factor;
        transitioning = true;
      } else {
        a.darkBlend = isDark ? 1 : 0;
      }

      const seedDiff = pal.shapeSeed - a.shapeSeed;
      if (Math.abs(seedDiff) > 0.002) {
        a.shapeSeed += seedDiff * factor;
        transitioning = true;
      } else {
        a.shapeSeed = pal.shapeSeed;
      }

      if (lerpVec(a.base, targetColors.base, factor)) transitioning = true;
      if (lerpVec(a.core, targetColors.core, factor)) transitioning = true;
      if (lerpVec(a.mid, targetColors.mid, factor)) transitioning = true;
      if (lerpVec(a.crown, targetColors.crown, factor)) transitioning = true;
      if (lerpVec(a.bloom, targetColors.bloom, factor)) transitioning = true;

      const rippleElapsed =
        a.rippleStartMs >= 0 ? (now - a.rippleStartMs) / 1000 : -1;
      const rippling = rippleElapsed >= 0 && rippleElapsed < 2.25;
      if (!rippling) {
        a.rippleStartMs = -1;
      }

      const needsHighRate = rippling || transitioning || a.dirty;
      if (needsHighRate || (isAnimated && now - lastDrawMs >= 33)) {
        lastDrawMs = now;
        a.dirty = false;

        gl.useProgram(program);
        gl.bindVertexArray(vao);
        gl.uniform2f(uRes, canvas.width, canvas.height);
        gl.uniform1f(uTime, a.floatTime);
        gl.uniform1f(uConnected, a.connectedBlend);
        gl.uniform1f(uDark, a.darkBlend);
        gl.uniform1f(uShapeSeed, a.shapeSeed);
        gl.uniform2f(uRippleOrigin, origin.x, origin.y);
        gl.uniform1f(uRippleTime, rippling ? rippleElapsed : -1.0);
        gl.uniform3f(uBase, a.base[0], a.base[1], a.base[2]);
        gl.uniform3f(uCore, a.core[0], a.core[1], a.core[2]);
        gl.uniform3f(uMid, a.mid[0], a.mid[1], a.mid[2]);
        gl.uniform3f(uCrown, a.crown[0], a.crown[1], a.crown[2]);
        gl.uniform3f(uBloom, a.bloom[0], a.bloom[1], a.bloom[2]);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
        gl.bindVertexArray(null);
      }

      if (rippling || transitioning || isAnimated) {
        rafId = window.requestAnimationFrame(drawFrame);
      }
    };

    const schedule = () => {
      if (disposed || contextLost) return;
      if (rafId === 0) {
        lastTickMs = performance.now();
        rafId = window.requestAnimationFrame(drawFrame);
      }
    };

    animRef.current.wake = schedule;

    const onContextLost = (event: Event) => {
      event.preventDefault();
      contextLost = true;
      if (rafId !== 0) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      }
    };

    const onContextRestored = () => {
      contextLost = false;
      if (initPipeline()) {
        resize();
        schedule();
      }
    };

    canvas.addEventListener("webglcontextlost", onContextLost);
    canvas.addEventListener("webglcontextrestored", onContextRestored);
    window.addEventListener("resize", resize);

    resize();
    schedule();

    return () => {
      disposed = true;
      animRef.current.wake = () => {};
      if (rafId !== 0) {
        window.cancelAnimationFrame(rafId);
      }
      window.removeEventListener("resize", resize);
      canvas.removeEventListener("webglcontextlost", onContextLost);
      canvas.removeEventListener("webglcontextrestored", onContextRestored);
      disposePipeline();
      canvas.width = 0;
      canvas.height = 0;
      gl.getExtension("WEBGL_lose_context")?.loseContext();
    };
  }, []);

  if (fallback) {
    return (
      <div
        className={`glass-backdrop-fallback ${connected ? "connected" : ""}`}
        aria-hidden="true"
      />
    );
  }

  return (
    <canvas
      ref={canvasRef}
      className="glass-backdrop-canvas"
      aria-hidden="true"
    />
  );
}
