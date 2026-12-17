import { useEffect, useRef, useState } from "react";
import type { BackdropPreset } from "../types";
import { getGlassPalette, getTunedGlassColors, type RgbVec } from "../lib/themes";

export interface RippleOrigin {
  x: number;
  y: number;
}

interface GlassBackdropProps {
  dark: boolean;
  preset: BackdropPreset;
  intensity: number;
  hueShift: number;
  saturation: number;
  speed?: number;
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
uniform float u_intensity;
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

float gauss(vec2 p, vec2 c, float r) {
  vec2 d = (p - c) / max(r, 0.001);
  return exp(-dot(d, d) * 1.35);
}

void main() {
  vec2 res = max(u_resolution, vec2(1.0));
  vec2 uv = vec2(gl_FragCoord.x / res.x, 1.0 - gl_FragCoord.y / res.y);
  float minDim = max(min(res.x, res.y), 1.0);
  vec2 aspectScale = res / minDim;

  // Constant-phase time progression (connected speed boost integrated differentially in JS)
  float t = u_time;

  // Soft velvet radial bloom from Power button center
  float wave = 0.0;
  vec2 waveDir = vec2(0.0, 1.0);
  if (u_ripple_time >= 0.0 && u_ripple_time < 1.85) {
    float prog = clamp(u_ripple_time / 1.85, 0.0, 1.0);
    float maxRadius = length(aspectScale) * 1.05;
    float radius = pow(max(prog, 0.0001), 0.78) * maxRadius;
    vec2 diff = (uv - u_ripple_origin) * aspectScale;
    float dist = length(diff);
    waveDir = dist > 0.0001 ? diff / dist : vec2(0.0, 1.0);
    float fade = (1.0 - smoothstep(0.28, 1.0, prog)) * smoothstep(0.0, 0.14, prog);
    float sigma = mix(0.11, 0.22, prog);
    wave = exp(-((dist - radius) * (dist - radius)) / (2.0 * sigma * sigma)) * fade;
  }

  // Smooth C-infinity coordinate space with multi-harmonic organic contour warp
  vec2 p = (uv - vec2(0.50, 0.46)) * aspectScale;
  p -= waveDir * (wave * 0.007);
  vec2 warp = vec2(
    0.082 * sin(p.y * 2.1 + t * 0.67 + u_shape_seed) + 0.044 * cos(p.x * 1.4 - t * 0.431 + u_shape_seed * 1.7),
    0.076 * cos(p.x * 1.9 - t * 0.583 + u_shape_seed * 1.2) + 0.040 * sin(p.y * 1.5 + t * 0.379 - u_shape_seed * 0.9)
  );
  vec2 q = p + warp;

  // Aperiodic non-repeating multi-harmonic trajectories across 5 lobes
  vec2 center = vec2(
    0.16 * sin(t * 0.53 + u_shape_seed) + 0.08 * cos(t * 0.857 - u_shape_seed * 0.7),
    0.14 * cos(t * 0.413 + u_shape_seed * 1.3) + 0.07 * sin(t * 0.719)
  );
  vec2 corePos = center + vec2(
    -0.14 + 0.18 * cos(t * 0.371 + u_shape_seed * 1.1) + 0.09 * sin(t * 0.643),
    0.15 + 0.16 * sin(t * 0.467 - u_shape_seed) + 0.08 * cos(t * 0.791)
  );
  vec2 crownPos = center + vec2(
    0.16 + 0.20 * sin(t * 0.443 + u_shape_seed * 0.8) + 0.09 * cos(t * 0.733),
    -0.15 + 0.18 * cos(t * 0.389 + u_shape_seed * 1.4) + 0.08 * sin(t * 0.691)
  );
  vec2 bloomPos = center + vec2(
    0.18 + 0.19 * cos(t * 0.317 - u_shape_seed * 1.5) + 0.08 * sin(t * 0.593),
    -0.16 + 0.17 * sin(t * 0.491 + u_shape_seed * 0.6) + 0.07 * cos(t * 0.823)
  );
  vec2 counterPos = vec2(
    -0.22 * aspectScale.x + 0.17 * sin(t * 0.409 + u_shape_seed * 2.1) + 0.08 * cos(t * 0.677),
    0.24 * aspectScale.y + 0.16 * cos(t * 0.347 - u_shape_seed * 1.2) + 0.07 * sin(t * 0.761)
  );

  float breatheMain = 1.0 + 0.11 * sin(t * 0.61 + u_shape_seed) + 0.025 * u_connected;
  float breatheAlt = 1.0 + 0.12 * cos(t * 0.53 - u_shape_seed * 1.4) + 0.02 * u_connected;
  float breatheCrown = 1.0 + 0.13 * sin(t * 0.73 + u_shape_seed * 0.5) + 0.03 * u_connected;

  float gOuter = gauss(q, bloomPos, 0.94 * breatheAlt);
  float gCounter = gauss(q, counterPos, 0.76 * breatheMain);
  float gMid = gauss(q, center, 0.60 * breatheMain);
  float gCore = gauss(q, corePos, 0.54 * breatheAlt);
  float gCrown = gauss(q, crownPos, 0.50 * breatheCrown);

  // Clean canvas base (zero edge darkening vignette in light mode)
  float vignette = dot(uv - vec2(0.5), uv - vec2(0.5));
  float vignetteDark = mix(0.0, vignette * 0.14, u_dark);
  vec3 col = u_base * (1.0 - vignetteDark);

  float strength = clamp(0.45 + u_intensity * 0.75, 0.38, 1.24);
  float lightTrim = mix(0.76, 1.0, u_dark);
  float orbGain = strength * lightTrim;

  // Smooth layered gradient volume (zero hard edges, zero cone pinches)
  col = mix(col, mix(u_mid, u_crown, 0.50), clamp(gOuter * (0.42 + 0.05 * u_connected) * orbGain, 0.0, 0.66));
  col = mix(col, mix(u_core, u_mid, 0.45), clamp(gCounter * 0.32 * orbGain, 0.0, 0.48));
  col = mix(col, u_core, clamp(gCore * (u_dark > 0.5 ? 0.82 : 0.70) * orbGain, 0.0, 0.86));
  col = mix(col, u_mid, clamp(gMid * (0.80 + 0.04 * u_connected) * orbGain, 0.0, 0.86));
  col = mix(col, u_crown, clamp(gCrown * (0.76 + 0.05 * u_connected) * orbGain, 0.0, 0.84));
  col += u_bloom * pow(clamp(gCrown, 0.0, 1.0), 1.75) * (u_dark > 0.5 ? 0.22 : 0.16) * strength;

  // Soft velvet connect glow (non-additive mix, zero flash)
  if (wave > 0.001) {
    vec3 waveCol = mix(u_crown, u_bloom, 0.55);
    col = mix(col, waveCol, clamp(wave * (u_dark > 0.5 ? 0.10 : 0.06), 0.0, 0.12));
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
  intensity,
  hueShift,
  saturation,
  speed = 100,
  animated,
  connected,
  rippleOrigin,
  rippleSeq,
}: GlassBackdropProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [fallback, setFallback] = useState(false);

  const propsRef = useRef({ dark, preset, intensity, hueShift, saturation, speed, animated, connected, rippleOrigin });
  propsRef.current = { dark, preset, intensity, hueShift, saturation, speed, animated, connected, rippleOrigin };

  const initialTheme = (() => {
    const p = getGlassPalette(preset);
    const colors = getTunedGlassColors(preset, dark, hueShift, saturation);
    return { colors, seed: p.shapeSeed };
  })();

  const animRef = useRef({
    connectedBlend: connected ? 1 : 0,
    darkBlend: dark ? 1 : 0,
    intensityBlend: Math.min(Math.max(intensity, 20), 100) / 100,
    speedBlend: animated ? Math.min(Math.max(speed, 0), 250) / 100 : 0,
    shapeSeed: initialTheme.seed,
    base: [...initialTheme.colors.base] as [number, number, number],
    core: [...initialTheme.colors.core] as [number, number, number],
    mid: [...initialTheme.colors.mid] as [number, number, number],
    crown: [...initialTheme.colors.crown] as [number, number, number],
    bloom: [...initialTheme.colors.bloom] as [number, number, number],
    floatTime: Math.random() * 1000,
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
  }, [dark, preset, intensity, hueShift, saturation, speed, animated, connected, rippleOrigin.x, rippleOrigin.y, rippleSeq]);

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
    let uIntensity: WebGLUniformLocation | null = null;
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
      uIntensity = gl.getUniformLocation(prog, "u_intensity");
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
        intensity: rawIntensity,
        hueShift: activeHue,
        saturation: activeSat,
        speed: activeSpeed,
        animated: isAnimated,
        connected: isConn,
        rippleOrigin: origin,
      } = propsRef.current;
      const a = animRef.current;

      const pal = getGlassPalette(activePreset);
      const targetColors = getTunedGlassColors(activePreset, isDark, activeHue, activeSat);
      const factor = 1 - Math.exp(-dt * 5.5);

      let transitioning = false;
      const targetSpeed = isAnimated ? Math.min(Math.max(activeSpeed, 0), 250) / 100 : 0;
      const speedDiff = targetSpeed - a.speedBlend;
      if (Math.abs(speedDiff) > 0.002) {
        a.speedBlend += speedDiff * factor;
        transitioning = true;
      } else {
        a.speedBlend = targetSpeed;
      }
      const connFactor = 1 - Math.exp(-dt * 2.8);
      const connDiff = (isConn ? 1 : 0) - a.connectedBlend;
      if (Math.abs(connDiff) > 0.002) {
        a.connectedBlend += connDiff * connFactor;
        transitioning = true;
      } else {
        a.connectedBlend = isConn ? 1 : 0;
      }
      if (a.speedBlend > 0.001) {
        a.floatTime = (a.floatTime + dt * a.speedBlend * (1.0 + 0.12 * a.connectedBlend)) % 100000;
      }

      const darkDiff = (isDark ? 1 : 0) - a.darkBlend;
      if (Math.abs(darkDiff) > 0.002) {
        a.darkBlend += darkDiff * factor;
        transitioning = true;
      } else {
        a.darkBlend = isDark ? 1 : 0;
      }

      const targetInt = Math.min(Math.max(rawIntensity, 20), 100) / 100;
      const intDiff = targetInt - a.intensityBlend;
      if (Math.abs(intDiff) > 0.002) {
        a.intensityBlend += intDiff * factor;
        transitioning = true;
      } else {
        a.intensityBlend = targetInt;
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
      const rippling = rippleElapsed >= 0 && rippleElapsed < 1.85;
      if (!rippling) {
        a.rippleStartMs = -1;
      }

      const moving = a.speedBlend > 0.002;
      const needsHighRate = rippling || transitioning || a.dirty;
      if (needsHighRate || (moving && now - lastDrawMs >= 33)) {
        lastDrawMs = now;
        a.dirty = false;

        gl.useProgram(program);
        gl.bindVertexArray(vao);
        gl.uniform2f(uRes, canvas.width, canvas.height);
        gl.uniform1f(uTime, a.floatTime);
        gl.uniform1f(uConnected, a.connectedBlend);
        gl.uniform1f(uDark, a.darkBlend);
        gl.uniform1f(uIntensity, a.intensityBlend);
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

      if (rippling || transitioning || moving) {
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
