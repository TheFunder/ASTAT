import { useEffect, useRef, useState } from "react";

export interface RippleOrigin {
  x: number;
  y: number;
}

interface ObsidianBackdropProps {
  dark: boolean;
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
uniform float u_dpr;
uniform float u_time;
uniform float u_connected;
uniform vec2 u_ripple_origin;
uniform float u_ripple_time;
uniform float u_dark;

out vec4 fragColor;

float hash12(vec2 p) {
  vec3 p3 = fract(vec3(p.xyx) * 0.1031);
  p3 += dot(p3, p3.yzx + 33.33);
  return fract((p3.x + p3.y) * p3.z);
}

float noise2d(vec2 p) {
  vec2 i = floor(p);
  vec2 f = fract(p);
  vec2 u = f * f * (3.0 - 2.0 * f);
  return mix(
    mix(hash12(i), hash12(i + vec2(1.0, 0.0)), u.x),
    mix(hash12(i + vec2(0.0, 1.0)), hash12(i + vec2(1.0, 1.0)), u.x),
    u.y
  );
}

float sdRoundBox(vec2 p, vec2 b, float r) {
  vec2 q = abs(p) - b + r;
  return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
}

float tileBevelHeight(vec2 local, out float dTop) {
  dTop = sdRoundBox(local, vec2(0.415), 0.075);
  float edge = clamp(-dTop / 0.072, 0.0, 1.0);
  return 1.0 - pow(max(1.0 - edge, 0.0001), 2.1);
}

void main() {
  vec2 res = max(u_resolution, vec2(1.0));
  vec2 uv = vec2(gl_FragCoord.x / res.x, 1.0 - gl_FragCoord.y / res.y);
  float aspect = res.x / res.y;
  vec2 aspectScale = vec2(aspect, 1.0);

  // Subtle ambient motion only when connected (otherwise static 0-cost frame).
  float drift = u_time * (0.28 + 0.18 * u_connected);

  // Wavefront propagation from Power button center
  float wave = 0.0;
  float waveTrail = 0.0;
  vec2 waveDir = vec2(0.0, 1.0);
  if (u_ripple_time >= 0.0 && u_ripple_time < 2.35) {
    float prog = clamp(u_ripple_time / 2.25, 0.0, 1.0);
    float maxRadius = length(aspectScale) * 1.18;
    float radius = pow(max(prog, 0.0001), 0.72) * maxRadius;
    vec2 diff = (uv - u_ripple_origin) * aspectScale;
    float dist = length(diff);
    waveDir = dist > 0.0001 ? diff / dist : vec2(0.0, 1.0);
    float fade = (1.0 - smoothstep(0.60, 1.0, prog)) * smoothstep(0.0, 0.05, prog);
    float sigma = mix(0.032, 0.075, prog);
    float w1 = exp(-((dist - radius) * (dist - radius)) / (2.0 * sigma * sigma));
    float r2 = max(radius - 0.11, 0.0);
    float w2 = exp(-((dist - r2) * (dist - r2)) / (2.0 * (sigma * 0.85) * (sigma * 0.85))) * 0.45;
    wave = w1 * fade;
    waveTrail = w2 * fade;
  }

  // Palette anchors
  vec3 voidBase = u_dark > 0.5 ? vec3(0.018, 0.025, 0.044) : vec3(0.922, 0.946, 0.980);
  vec3 cobaltDeep = u_dark > 0.5 ? vec3(0.035, 0.135, 0.440) : vec3(0.110, 0.340, 0.780);
  vec3 cobaltBright = u_dark > 0.5 ? vec3(0.145, 0.415, 0.940) : vec3(0.090, 0.440, 0.910);
  vec3 cyanIce = u_dark > 0.5 ? vec3(0.220, 0.745, 0.975) : vec3(0.020, 0.520, 0.820);
  vec3 rimWhite = u_dark > 0.5 ? vec3(0.870, 0.945, 1.000) : vec3(1.000, 1.000, 1.000);

  vec3 col = voidBase;

  // Soft directional cobalt underglow in lower-right + behind hero zone
  vec2 heroGlowPos = uv - vec2(0.38 + 0.02 * sin(drift * 0.7), 0.30);
  float heroGlow = exp(-dot(heroGlowPos * vec2(1.1, 1.5), heroGlowPos * vec2(1.1, 1.5)) * 5.2);
  col += cobaltDeep * heroGlow * mix(0.24, 0.42, u_connected) * (u_dark > 0.5 ? 1.0 : 0.22);

  // Layer 2: Vertical Fluted Refractive Glass Optical Band (Ref 2)
  float ribPitchPx = max(16.0 * u_dpr, 12.0);
  float flutePhase = fract(gl_FragCoord.x / ribPitchPx);
  float cylCurve = (flutePhase - 0.5) * 2.0; // -1..1 across each vertical rib
  float refractedX = uv.x + cylCurve * 0.024;
  vec2 fluteCenter = vec2(0.76, 0.29);
  vec2 fluteDelta = (uv - fluteCenter) * vec2(1.0, 1.25);
  float fluteMask = 1.0 - smoothstep(0.12, 0.52, length(fluteDelta));
  // Keep vertical fluted curtain rich on the right, gently tapering toward the middle
  fluteMask *= smoothstep(0.32, 0.64, uv.x) * (1.0 - smoothstep(0.55, 0.88, uv.y));

  if (fluteMask > 0.002) {
    float waveAlongY = sin(uv.y * 5.5 - drift * 0.9 + sin(refractedX * 9.0) * 0.8);
    float lightRibbon = smoothstep(-0.3, 0.95, waveAlongY) * smoothstep(0.18, 0.92, refractedX);
    float caustic = pow(max(1.0 - abs(cylCurve + 0.16), 0.0001), 5.0);
    float ribHighlight = smoothstep(0.82, 0.98, flutePhase) * 0.55 + smoothstep(0.14, 0.0, flutePhase) * 0.22;
    float ribDarkGroove = smoothstep(0.06, 0.0, flutePhase) + smoothstep(0.95, 1.0, flutePhase);

    vec3 fluteCol = mix(cobaltDeep, cobaltBright, 0.45 + 0.55 * lightRibbon);
    fluteCol = mix(fluteCol, cyanIce, 0.26 * u_connected + 0.48 * wave);
    float fluteEnergy = (0.14 + 0.34 * lightRibbon + 0.20 * u_connected + 0.65 * (wave + waveTrail));

    if (u_dark > 0.5) {
      col = mix(col, col * (1.0 - 0.38 * ribDarkGroove) + fluteCol * fluteEnergy * (0.45 + 0.65 * caustic) + rimWhite * ribHighlight * (0.10 + 0.25 * lightRibbon + 0.35 * wave), fluteMask);
    } else {
      col = mix(col, col - vec3(0.03 * ribDarkGroove) + cobaltBright * fluteEnergy * 0.22 * caustic + rimWhite * ribHighlight * 0.28, fluteMask);
    }
  }

  // Layer 3: Perspective Isometric Matrix of Beveled Obsidian Glass Tiles (Ref 1)
  float horizonMask = smoothstep(0.18, 0.46, uv.y + 0.14 * (uv.x - 0.32));
  if (horizonMask > 0.002) {
    float py = uv.y - 0.10;
    float perspY = max(py + 0.34, 0.09);
    float depth = 1.0 / perspY;
    vec2 plane = vec2((uv.x - 0.52) * aspect * depth * 0.56, depth * 0.94);

    // 45 deg isometric diamond grid
    float c45 = 0.70710678;
    vec2 iso = mat2(c45, -c45, c45, c45) * (plane * 2.55 + vec2(0.45, -0.35));
    vec2 cell = floor(iso);
    vec2 local = fract(iso) - 0.5;

    float dTop = 0.0;
    float hC = tileBevelHeight(local, dTop);

    // Extruded glass thickness lip shifted slightly down-right
    float dSide = sdRoundBox(local - vec2(0.036, 0.044), vec2(0.422), 0.078);
    float aa = clamp(0.009 * depth, 0.008, 0.032);
    float topMask = 1.0 - smoothstep(-aa, aa, dTop);
    float sideMask = (1.0 - smoothstep(-aa, aa, dSide)) * (1.0 - topMask);

    // Finite-difference bevel normal
    float eps = 0.0055;
    float dummy = 0.0;
    float hX = tileBevelHeight(local + vec2(eps, 0.0), dummy);
    float hY = tileBevelHeight(local + vec2(0.0, eps), dummy);
    vec3 normal = normalize(vec3(-(hX - hC) / eps, -(hY - hC) / eps, 1.35));

    // Per-tile deterministic micro variation
    float cellSeed = hash12(cell);
    float tileGrain = (noise2d(iso * 24.0) - 0.5) * 0.032;

    // Sculpted chiaroscuro light sweep across lower-right tile cluster (Ref 1)
    vec2 lightPool1 = (uv - vec2(0.76 + 0.025 * cos(drift * 0.6), 0.74)) * vec2(1.15, 1.55);
    vec2 lightPool2 = (uv - vec2(0.43, 0.87)) * vec2(1.3, 1.8);
    float pool = exp(-dot(lightPool1, lightPool1) * 4.2) * 1.05
               + exp(-dot(lightPool2, lightPool2) * 5.0) * 0.72;
    pool = clamp(pool * (0.88 + 0.24 * cellSeed), 0.0, 1.25);

    // Directional key light for crisp specular bevel edges
    vec3 keyDir = normalize(vec3(-0.48, -0.58, 0.66));
    vec3 halfVec = normalize(keyDir + vec3(0.0, 0.0, 1.0));
    float diff = clamp(dot(normal, keyDir), 0.0, 1.0);
    float spec = pow(max(dot(normal, halfVec), 0.0001), 28.0);
    float bevelEdge = smoothstep(-0.065, -0.004, dTop) * topMask;

    // Physical ripple interaction on tile bevel normals & faces
    vec2 waveIsoDir = normalize(mat2(c45, -c45, c45, c45) * waveDir);
    float waveHit = clamp(dot(normal.xy, -waveIsoDir) * 2.2 + 0.45, 0.0, 1.0);
    float rippleLight = wave * (0.75 + 1.45 * bevelEdge * waveHit) + waveTrail * 0.55;

    vec3 tileFace;
    vec3 tileRim;
    if (u_dark > 0.5) {
      vec3 obsidianDark = vec3(0.022, 0.028, 0.044);
      float sheen = pool * (0.25 + 0.75 * diff) + 0.14 * u_connected * diff;
      tileFace = obsidianDark + cobaltDeep * sheen * 0.95 + cobaltBright * pow(max(pool, 0.0001), 1.4) * (0.28 + 0.25 * diff) + tileGrain;
      tileFace += mix(cobaltBright, cyanIce, 0.55) * rippleLight * 0.72;
      tileFace += rimWhite * spec * (0.14 + 0.72 * pool + 0.55 * wave);
      tileRim = mix(vec3(0.06, 0.12, 0.25), mix(cobaltBright, rimWhite, 0.78), clamp(pool * 0.95 + 0.20 * u_connected + 1.15 * wave, 0.0, 1.0));
    } else {
      vec3 frostTile = vec3(0.86, 0.90, 0.955);
      tileFace = frostTile + cobaltBright * (0.18 * pool * diff + 0.36 * rippleLight) + rimWhite * spec * (0.35 + 0.45 * pool) + tileGrain * 0.5;
      tileRim = mix(vec3(0.72, 0.80, 0.92), cobaltBright, clamp(0.3 + 0.6 * pool + wave, 0.0, 1.0));
    }

    vec3 gapCol = u_dark > 0.5 ? vec3(0.006, 0.008, 0.014) : vec3(0.79, 0.84, 0.91);
    vec3 matrixCol = gapCol;
    matrixCol = mix(matrixCol, tileRim * (u_dark > 0.5 ? 0.52 : 0.85), sideMask);
    matrixCol = mix(matrixCol, tileFace, topMask);
    // Razor-sharp inner bevel highlight along top/left edges of each tile
    float innerRim = bevelEdge * clamp(dot(normal.xy, normalize(vec2(-0.55, -0.68))) * 1.4 + 0.32, 0.0, 1.0);
    matrixCol += rimWhite * innerRim * (0.05 + 0.48 * pool + 0.12 * u_connected + 0.75 * rippleLight);

    col = mix(col, matrixCol, horizonMask);
  }

  // Layer 4: Global atmospheric ripple wave crossing all layers
  if (wave + waveTrail > 0.001) {
    vec3 waveTint = mix(cobaltBright, cyanIce, 0.58);
    col += waveTint * (wave * 0.26 + waveTrail * 0.12) * (u_dark > 0.5 ? 1.0 : 0.6);
    col += rimWhite * wave * 0.08;
  }

  // Layer 5: Optical micro-grain + anti-banding triangular dither
  float grain = (hash12(gl_FragCoord.xy + fract(u_time * 13.7)) - 0.5) * 0.020;
  col += grain;

  fragColor = vec4(clamp(col, 0.0, 1.0), 1.0);
}
`;

function compileShader(gl: WebGL2RenderingContext, type: number, src: string): WebGLShader | null {
  const shader = gl.createShader(type);
  if (!shader) return null;
  gl.shaderSource(shader, src);
  gl.compileShader(shader);
  if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
    console.warn("ObsidianBackdrop shader error:", gl.getShaderInfoLog(shader));
    gl.deleteShader(shader);
    return null;
  }
  return shader;
}

export function ObsidianBackdrop({
  dark,
  connected,
  rippleOrigin,
  rippleSeq,
}: ObsidianBackdropProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [fallback, setFallback] = useState(false);

  const propsRef = useRef({ dark, connected, rippleOrigin });
  propsRef.current = { dark, connected, rippleOrigin };

  const animRef = useRef({
    connectedBlend: connected ? 1 : 0,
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
  }, [dark, connected, rippleOrigin.x, rippleOrigin.y, rippleSeq]);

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
    let uDpr: WebGLUniformLocation | null = null;
    let uTime: WebGLUniformLocation | null = null;
    let uConnected: WebGLUniformLocation | null = null;
    let uRippleOrigin: WebGLUniformLocation | null = null;
    let uRippleTime: WebGLUniformLocation | null = null;
    let uDark: WebGLUniformLocation | null = null;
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
        console.warn("ObsidianBackdrop link error:", gl.getProgramInfoLog(prog));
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
      uDpr = gl.getUniformLocation(prog, "u_dpr");
      uTime = gl.getUniformLocation(prog, "u_time");
      uConnected = gl.getUniformLocation(prog, "u_connected");
      uRippleOrigin = gl.getUniformLocation(prog, "u_ripple_origin");
      uRippleTime = gl.getUniformLocation(prog, "u_ripple_time");
      uDark = gl.getUniformLocation(prog, "u_dark");
      return true;
    };

    if (!initPipeline()) {
      setFallback(true);
      return;
    }

    let currentDpr = 1;
    const resize = () => {
      currentDpr = Math.min(window.devicePixelRatio || 1, 1.25);
      const w = Math.max(1, Math.round(window.innerWidth * currentDpr));
      const h = Math.max(1, Math.round(window.innerHeight * currentDpr));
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

      const { dark: isDark, connected: isConn, rippleOrigin: origin } = propsRef.current;
      const a = animRef.current;
      const targetBlend = isConn ? 1 : 0;
      const blendDiff = targetBlend - a.connectedBlend;
      const blending = Math.abs(blendDiff) > 0.004;
      if (blending) {
        a.connectedBlend += blendDiff * (1 - Math.exp(-dt * 4.5));
      } else {
        a.connectedBlend = targetBlend;
      }

      const rippleElapsed =
        a.rippleStartMs >= 0 ? (now - a.rippleStartMs) / 1000 : -1;
      const rippling = rippleElapsed >= 0 && rippleElapsed < 2.35;
      if (!rippling) {
        a.rippleStartMs = -1;
      }

      const needsHighRate = rippling || blending || a.dirty;
      // Throttle idle connected drift to ~20 FPS to minimize GPU usage.
      if (needsHighRate || (isConn && now - lastDrawMs >= 50)) {
        lastDrawMs = now;
        a.dirty = false;

        gl.useProgram(program);
        gl.bindVertexArray(vao);
        gl.uniform2f(uRes, canvas.width, canvas.height);
        gl.uniform1f(uDpr, currentDpr);
        gl.uniform1f(uTime, now * 0.001);
        gl.uniform1f(uConnected, a.connectedBlend);
        gl.uniform2f(uRippleOrigin, origin.x, origin.y);
        gl.uniform1f(uRippleTime, rippling ? rippleElapsed : -1.0);
        gl.uniform1f(uDark, isDark ? 1.0 : 0.0);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
        gl.bindVertexArray(null);
      }

      if (rippling || blending || isConn) {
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
        className={`obsidian-fallback ${connected ? "connected" : ""}`}
        aria-hidden="true"
      />
    );
  }

  return (
    <canvas
      ref={canvasRef}
      className="obsidian-canvas"
      aria-hidden="true"
    />
  );
}
