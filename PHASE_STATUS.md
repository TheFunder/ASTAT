# ASTAT Windows Native — Phase Status

Native Rust Windows client (`x86_64-pc-windows-msvc`, Rust `1.100.0`).
Reference-only repos (never modified here):
- `C:\Users\vladi\.gemini\antigravity\scratch\astat-liquid-poc`
- `C:\Users\vladi\Documents\RemontyashRelay-Android`

## Key Architectural Decisions

- **State & Backup Compatibility**: 100% byte-compatible v7.0.0 DPAPI `state.json`, `.astatbackup` format, and Ed25519 signed manifest verification.
- **Rendering Pipeline**: Half-resolution Dual-Kawase blur + GPU glyph/UI atlas (`wgpu` + `cosmic-text` + `taffy` + WGSL shaders).
- **Backend Fallback Chain**: Automatic `DX12 -> Vulkan -> Lite` fallback.
- **Existing Native Services Reused**: `ASTATService.exe` (`astat_service.exe`), `citrus.exe`, Zapret (`winws2.exe`), and `astat_ks.dll`. Binaries are NOT copied into this repository; Phase 4 installer packages them from `astat-liquid-poc`.
- **TLS Stack**: Pure Rust (`reqwest` with rustls TLS, no OpenSSL dependency).
- **Shared Scene Contract**: `src/scene.rs` defines `GlassRect`, `GlassFrame`, `ShapeTransitionFrame`, `evaluate_shape_transition`, `Spring1D`, and `Spring2D` mirroring `GlassScene.kt` and `SpringRig.kt`.

## Phase Plan

| Phase | Owner | Scope | Status |
| --- | --- | --- | --- |
| Phase 0 | `rs-scaffold` | Repo init, safe static assets (9 fonts, icons, `asset-sha256.txt`), `Cargo.toml`/`Cargo.lock`, module skeletons, `src/scene.rs` contracts | DONE |
| Phase 1 | `rs-core` | `model`, `dpapi`, `storage`, `ipc`, `parser`, `config_builder`, `security`, `pulse`, `engine` + byte-compat & fail-closed tests | PENDING |
| Phase 2 | `rs-gpu` | `window`, `renderer`, `text`, `ui_quads`, `shaders/` (WGSL Dual-Kawase + liquid glass + DX12->Vulkan->Lite fallback) | PENDING |
| Phase 3 | `rs-ui` | `src/ui/` screens, layout via `taffy`, spring choreography, tray & app wiring in `src/app.rs` | PENDING |
| Phase 4 | Packaging | Installer/bundling referencing `core/` and `zapret/` from `astat-liquid-poc`, SHA-256 verification | PENDING |
| Phase 5 | Verification | End-to-end QA, parity audit, perf/memory checks | PENDING |
