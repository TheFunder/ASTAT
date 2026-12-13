import { useEffect, useRef, useState } from "react";
import type { BackdropPreset, ConnectionState } from "../types";

interface BackdropProps {
  dark: boolean;
  preset: BackdropPreset;
  intensity: number;
  animated: boolean;
  connection: ConnectionState;
  paused: boolean;
}

type Rgb = [number, number, number];
type Palette = [Rgb, Rgb, Rgb, Rgb];

const DARK_BASE: Rgb = [17 / 255, 22 / 255, 29 / 255];
const LIGHT_BASE: Rgb = [231 / 255, 239 / 255, 246 / 255];

const DARK_DISCONNECTED: Record<BackdropPreset, Palette> = {
  SpotifyWrapped: [[0.06, 0.48, 0.58], [0.09, 0.34, 0.58], [0.06, 0.52, 0.44], [0.22, 0.24, 0.56]],
  GraphiteCore: [[0.14, 0.19, 0.27], [0.19, 0.25, 0.35], [0.23, 0.29, 0.39], [0.13, 0.29, 0.35]],
  KernelMatrix: [[0.05, 0.33, 0.24], [0.06, 0.42, 0.32], [0.1, 0.37, 0.2], [0.06, 0.32, 0.42]],
  BiosMidnight: [[0.07, 0.18, 0.45], [0.09, 0.3, 0.56], [0.2, 0.2, 0.55], [0.06, 0.36, 0.52]],
  ThermalThrottling: [[0.4, 0.15, 0.12], [0.5, 0.26, 0.1], [0.42, 0.12, 0.25], [0.52, 0.33, 0.12]],
  CyberdeckCrt: [[0.3, 0.12, 0.48], [0.08, 0.32, 0.54], [0.46, 0.12, 0.38], [0.1, 0.44, 0.5]],
  SiliconFrost: [[0.1, 0.3, 0.48], [0.14, 0.42, 0.58], [0.22, 0.48, 0.6], [0.26, 0.48, 0.58]],
};

const LIGHT_DISCONNECTED: Record<BackdropPreset, Palette> = {
  SpotifyWrapped: [[0.35, 0.72, 0.62], [0.32, 0.67, 0.82], [0.48, 0.52, 0.86], [0.6, 0.82, 0.76]],
  GraphiteCore: [[0.68, 0.72, 0.78], [0.61, 0.66, 0.73], [0.74, 0.78, 0.84], [0.81, 0.84, 0.89]],
  KernelMatrix: [[0.34, 0.71, 0.59], [0.3, 0.68, 0.73], [0.5, 0.78, 0.45], [0.62, 0.84, 0.72]],
  BiosMidnight: [[0.42, 0.56, 0.89], [0.36, 0.7, 0.89], [0.54, 0.58, 0.91], [0.66, 0.78, 0.94]],
  ThermalThrottling: [[0.91, 0.61, 0.46], [0.93, 0.72, 0.42], [0.89, 0.53, 0.54], [0.95, 0.8, 0.62]],
  CyberdeckCrt: [[0.69, 0.52, 0.91], [0.35, 0.74, 0.84], [0.86, 0.5, 0.69], [0.66, 0.77, 0.91]],
  SiliconFrost: [[0.39, 0.69, 0.83], [0.47, 0.75, 0.88], [0.56, 0.82, 0.87], [0.7, 0.87, 0.93]],
};

const DARK_CONNECTED: Palette = [[0.07, 0.45, 0.54], [0.06, 0.36, 0.5], [0.09, 0.5, 0.4], [0.12, 0.52, 0.56]];
const DARK_CONNECTING: Palette = [[0.4, 0.25, 0.07], [0.5, 0.32, 0.08], [0.45, 0.2, 0.07], [0.52, 0.36, 0.12]];
const DARK_ERROR: Palette = [[0.42, 0.1, 0.14], [0.52, 0.14, 0.2], [0.36, 0.08, 0.16], [0.48, 0.16, 0.18]];
const LIGHT_CONNECTED: Palette = [[0.34, 0.76, 0.62], [0.31, 0.73, 0.79], [0.48, 0.81, 0.56], [0.58, 0.85, 0.76]];
const LIGHT_CONNECTING: Palette = [[0.92, 0.72, 0.42], [0.945, 0.785, 0.48], [0.93, 0.68, 0.45], [0.96, 0.84, 0.6]];
const LIGHT_ERROR: Palette = [[0.91, 0.49, 0.54], [0.935, 0.58, 0.62], [0.86, 0.41, 0.48], [0.95, 0.67, 0.7]];

const PRESET_FREQ: Record<BackdropPreset, number> = {
  SpotifyWrapped: 1.0,
  GraphiteCore: 0.92,
  KernelMatrix: 1.1,
  BiosMidnight: 0.96,
  ThermalThrottling: 1.06,
  CyberdeckCrt: 1.16,
  SiliconFrost: 0.94,
};

function paletteFor(preset: BackdropPreset, conn: ConnectionState, dark: boolean): Palette {
  if (!dark) {
    if (conn === "Connecting") return LIGHT_CONNECTING;
    if (typeof conn === "object") return LIGHT_ERROR;
    return LIGHT_DISCONNECTED[preset];
  }
  if (conn === "Connecting") return DARK_CONNECTING;
  if (typeof conn === "object") return DARK_ERROR;
  return DARK_DISCONNECTED[preset];
}

const VERTEX = `#version 300 es
precision highp float;
const vec2 positions[3] = vec2[3](vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));
void main() {
  gl_Position = vec4(positions[gl_VertexID], 0.0, 1.0);
}`;

const FRAGMENT = `#version 300 es
precision highp float;

uniform vec2 uRes;
uniform float uTime;
uniform float uIntensity;
uniform vec3 uPal0;
uniform vec3 uPal1;
uniform vec3 uPal2;
uniform vec3 uPal3;
uniform vec3 uBase;
uniform float uDark;
uniform float uFreq;
uniform float uFlash;

out vec4 outColor;

float hash(vec2 p) {
  p = fract(p * vec2(123.34, 345.45));
  p += dot(p, p + 34.345);
  return fract(p.x * p.y);
}

float noise(vec2 p) {
  vec2 i = floor(p);
  vec2 f = fract(p);
  vec2 u = f * f * (3.0 - 2.0 * f);
  float a = hash(i);
  float b = hash(i + vec2(1.0, 0.0));
  float c = hash(i + vec2(0.0, 1.0));
  float d = hash(i + vec2(1.0, 1.0));
  return mix(mix(a, b, u.x), mix(c, d, u.x), u.y);
}

mat2 rot(float a) {
  float c = cos(a), s = sin(a);
  return mat2(c, -s, s, c);
}

float fbm(vec2 p) {
  float v = 0.0;
  float a = 0.52;
  for (int i = 0; i < 4; i++) {
    v += a * noise(p);
    p = rot(0.62) * p * 2.03 + vec2(11.7, 5.3);
    a *= 0.5;
  }
  return v;
}

void main() {
  vec2 frag = gl_FragCoord.xy;
  vec2 uv = (frag - 0.5 * uRes) / uRes.y;
  float t = uTime * 2.15;
  vec2 p = uv * (1.16 * uFreq) + vec2(0.0, 0.12);

  // Clean silky domain-warped fBm mesh field.
  vec2 q = vec2(
    fbm(p * 1.35 + vec2(t * 0.065, -t * 0.038)),
    fbm(p * 1.35 + vec2(5.2, 1.3) - vec2(t * 0.048, t * 0.032))
  );
  vec2 r = vec2(
    fbm(p * 1.9 + q * 1.55 + vec2(t * 0.088, t * 0.044)),
    fbm(p * 1.8 + q * 1.35 + vec2(-t * 0.062, t * 0.072))
  );
  float f = fbm(p * 1.08 + r * 1.28 + q * 0.25);
  float breath = 0.5 + 0.5 * sin(t * 0.22 + f * 3.2);

  // Main colour lobes with soft radial anchors — a luminous emerald/teal/cyan mesh.
  vec2 a0 = vec2(-0.62 + 0.19 * sin(t * 0.08), 0.46 + 0.12 * cos(t * 0.06));
  vec2 a1 = vec2(0.70 + 0.16 * cos(t * 0.055 + 1.7), 0.30 + 0.14 * sin(t * 0.072));
  vec2 a2 = vec2(-0.24 + 0.22 * sin(t * 0.04 + 3.1), -0.58 + 0.12 * cos(t * 0.052));
  vec2 a3 = vec2(0.48 + 0.2 * sin(t * 0.064 + 4.4), -0.36 + 0.2 * cos(t * 0.045));

  float d0 = exp(-1.95 * length(uv - a0 - r * 0.24));
  float d1 = exp(-2.3 * length(uv - a1 + q * 0.2));
  float d2 = exp(-2.15 * length(uv - a2 - q * 0.22));
  float d3 = exp(-2.45 * length(uv - a3 + r * 0.18));

  float w0 = d0 * (0.5 + 0.5 * smoothstep(0.22, 0.9, f));
  float w1 = d1 * (0.45 + 0.55 * smoothstep(0.18, 0.85, r.x));
  float w2 = d2 * (0.5 + 0.5 * smoothstep(0.22, 0.9, 1.0 - r.y));
  float w3 = d3 * (0.45 + 0.55 * smoothstep(0.18, 0.9, q.x));
  float wsum = max(0.0001, w0 + w1 + w2 + w3);

  vec3 mesh = (uPal0 * w0 + uPal1 * w1 + uPal2 * w2 + uPal3 * w3) / wsum;
  mesh = mix(mesh, (uPal0 + uPal1 + uPal2 + uPal3) * 0.25, 0.16 + 0.12 * breath);

  // Luminous velvet bands + aurora ribbons.
  float band = smoothstep(0.24, 0.92, fbm(p * 0.62 + q * 0.6 + vec2(t * 0.02, 0.0)));
  mesh += (uPal2 * 0.3 + uPal1 * 0.18) * band * 0.44;
  float ribbon = sin((uv.x * 2.1 + uv.y * 0.8 + f * 3.6 + t * 0.13) * 3.14159);
  ribbon = smoothstep(0.68, 1.0, ribbon) * smoothstep(0.08, 0.92, f);
  mesh += uPal3 * ribbon * 0.11;

  // Imperceptible 1-bit blue dithering only (prevents banding without dirty noise).
  float grain = hash(frag + fract(t) * 91.7) - 0.5;
  mesh += grain * 0.0025;

  float intensity = mix(0.42, 1.0, clamp(uIntensity, 0.0, 1.0));
  vec3 col = mix(uBase, mesh, intensity);
  col = mix(uBase, col, mix(0.86, 1.0, intensity));

  // Soft edge vignette & crisp cool rim highlight.
  float vig = smoothstep(1.48, 0.25, length(uv * vec2(0.82, 1.05)));
  col *= mix(0.84, 1.0, vig);
  col += vec3(0.045, 0.11, 0.11) * exp(-2.2 * length(uv - vec2(-0.75, 0.62))) * mix(0.4, 1.0, uDark);

  if (uFlash > 0.0 && uFlash < 1.0) {
    float waveR = uFlash * 1.85;
    float dist = length(uv);
    float ring = exp(-pow((dist - waveR) * 3.6, 2.0));
    float env = sin(uFlash * 3.14159265) * (1.0 - uFlash * 0.3);
    vec3 flashCol = vec3(0.08, 0.78, 0.72);
    col += flashCol * (ring * 0.42 + 0.08) * env;
  }

  outColor = vec4(clamp(col, 0.0, 1.0), 1.0);
}`;

export function Backdrop({ dark, preset, intensity, animated, connection, paused }: BackdropProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const pauseRef = useRef(paused);
  const stateRef = useRef({ dark, preset, intensity, animated, connection });
  const currentPalette = useRef<Float32Array>(new Float32Array(12));
  const initializedPalette = useRef(false);
  const prevConnRef = useRef<ConnectionState>(connection);
  const flashElapsedRef = useRef(0);
  const wakeRef = useRef<() => void>(() => {});
  const [ctxEpoch, setCtxEpoch] = useState(0);

  pauseRef.current = paused;
  stateRef.current = { dark, preset, intensity, animated, connection };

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
      canvas.style.display = "none";
      return;
    }

    const compile = (type: number, source: string) => {
      const shader = gl.createShader(type);
      if (!shader) throw new Error("shader alloc failed");
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
        const msg = gl.getShaderInfoLog(shader) ?? "shader compile failed";
        gl.deleteShader(shader);
        throw new Error(msg);
      }
      return shader;
    };

    let program: WebGLProgram | null = null;
    let vs: WebGLShader | null = null;
    let fs: WebGLShader | null = null;
    try {
      vs = compile(gl.VERTEX_SHADER, VERTEX);
      fs = compile(gl.FRAGMENT_SHADER, FRAGMENT);
      program = gl.createProgram();
      if (!program) throw new Error("program alloc failed");
      gl.attachShader(program, vs);
      gl.attachShader(program, fs);
      gl.linkProgram(program);
      if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
        throw new Error(gl.getProgramInfoLog(program) ?? "link failed");
      }
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      vs = null;
      fs = null;
    } catch (err) {
      if (vs) gl.deleteShader(vs);
      if (fs) gl.deleteShader(fs);
      if (program) gl.deleteProgram(program);
      console.error("Backdrop shader error", err);
      canvas.style.display = "none";
      return;
    }

    const vao = gl.createVertexArray();
    gl.bindVertexArray(vao);
    gl.useProgram(program);

    const uRes = gl.getUniformLocation(program, "uRes");
    const uTime = gl.getUniformLocation(program, "uTime");
    const uIntensity = gl.getUniformLocation(program, "uIntensity");
    const uDark = gl.getUniformLocation(program, "uDark");
    const uFreq = gl.getUniformLocation(program, "uFreq");
    const uBase = gl.getUniformLocation(program, "uBase");
    const uFlash = gl.getUniformLocation(program, "uFlash");
    const paletteLocs = [0, 1, 2, 3].map((i) => gl.getUniformLocation(program, `uPal${i}`));

    let raf = 0;
    let elapsed = 0;
    let last = 0;
    let lastDrawState = "";
    let disposed = false;

    const targetPalette = (state: typeof stateRef.current) => {
      const pal = paletteFor(state.preset, state.connection, state.dark);
      return new Float32Array(pal.flat());
    };

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.35);
      const width = Math.max(1, Math.floor(canvas.clientWidth * dpr));
      const height = Math.max(1, Math.floor(canvas.clientHeight * dpr));
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
        gl.viewport(0, 0, width, height);
        lastDrawState = "";
      }
    };

    const easePalette = (target: Float32Array, dt: number) => {
      if (!initializedPalette.current) {
        currentPalette.current.set(target);
        initializedPalette.current = true;
        return;
      }
      const cur = currentPalette.current;
      const k = 1 - Math.exp(-Math.min(dt, 0.1) * 3.8);
      for (let i = 0; i < cur.length; i += 1) cur[i] += (target[i] - cur[i]) * k;
    };

    const draw = (now: number) => {
      if (disposed) return;
      raf = 0;
      const state = stateRef.current;
      resize();
      const dt = last === 0 ? 1 / 60 : Math.min(Math.max((now - last) / 1000, 0), 0.05);
      last = now;
      if (state.animated && !pauseRef.current) elapsed += dt;
      else if (!state.animated) elapsed = 12.0;

      if (flashElapsedRef.current > 0 && !pauseRef.current) {
        flashElapsedRef.current += dt;
        if (flashElapsedRef.current >= 1.8) {
          flashElapsedRef.current = 0;
        }
      }
      const flashNorm = flashElapsedRef.current > 0 ? Math.min(flashElapsedRef.current / 1.8, 0.999) : 0;

      const target = targetPalette(state);
      easePalette(target, state.animated ? dt : 0.1);
      const cur = currentPalette.current;

      gl.useProgram(program);
      gl.bindVertexArray(vao);
      gl.uniform2f(uRes, canvas.width, canvas.height);
      gl.uniform1f(uTime, elapsed);
      gl.uniform1f(uIntensity, state.intensity / 100);
      gl.uniform1f(uDark, state.dark ? 1 : 0);
      gl.uniform1f(uFreq, PRESET_FREQ[state.preset]);
      gl.uniform1f(uFlash, flashNorm);
      const base = state.dark ? DARK_BASE : LIGHT_BASE;
      gl.uniform3f(uBase, base[0], base[1], base[2]);
      for (let i = 0; i < 4; i += 1) {
        gl.uniform3f(
          paletteLocs[i],
          cur[i * 3],
          cur[i * 3 + 1],
          cur[i * 3 + 2],
        );
      }
      gl.drawArrays(gl.TRIANGLES, 0, 3);

      const stateKey = `${canvas.width}x${canvas.height}:${state.animated}:${pauseRef.current}:${state.preset}:${state.intensity}:${state.dark}:${JSON.stringify(state.connection)}`;
      if ((state.animated || flashElapsedRef.current > 0) && !pauseRef.current) {
        raf = requestAnimationFrame(draw);
      } else if (stateKey !== lastDrawState) {
        lastDrawState = stateKey;
        raf = requestAnimationFrame(draw);
      }
    };

    const observer = new ResizeObserver(() => {
      resize();
      lastDrawState = "";
      last = 0;
      if (!raf) raf = requestAnimationFrame(draw);
    });
    observer.observe(canvas);

    wakeRef.current = () => {
      if (disposed) return;
      lastDrawState = "";
      last = 0;
      if (!raf) raf = requestAnimationFrame(draw);
    };

    const onContextLost = (e: Event) => {
      e.preventDefault();
      cancelAnimationFrame(raf);
      raf = 0;
    };
    const onContextRestored = () => {
      setCtxEpoch((n) => n + 1);
    };
    canvas.addEventListener("webglcontextlost", onContextLost);
    canvas.addEventListener("webglcontextrestored", onContextRestored);

    raf = requestAnimationFrame(draw);

    return () => {
      disposed = true;
      cancelAnimationFrame(raf);
      observer.disconnect();
      canvas.removeEventListener("webglcontextlost", onContextLost);
      canvas.removeEventListener("webglcontextrestored", onContextRestored);
      gl.deleteVertexArray(vao);
      gl.deleteProgram(program);
      gl.getExtension("WEBGL_lose_context")?.loseContext();
      canvas.width = 0;
      canvas.height = 0;
      initializedPalette.current = false;
      wakeRef.current = () => {};
    };
  }, [ctxEpoch]);

  // Trigger 1.8s connect light wave on transition to Connected
  useEffect(() => {
    const prev = prevConnRef.current;
    prevConnRef.current = connection;
    if (connection === "Connected" && prev !== "Connected") {
      flashElapsedRef.current = 0.001;
      wakeRef.current();
    }
  }, [connection]);

  // The animation loop self-schedules while active; wake it up after prop changes.
  useEffect(() => {
    wakeRef.current();
  }, [paused, animated, dark, preset, intensity, connection]);

  return <canvas ref={canvasRef} className="shader-canvas" aria-hidden="true" />;
}
