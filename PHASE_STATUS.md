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
| Phase 0 | `rs-scaffold` | Repo init, safe static assets (9 fonts, icons, `asset-sha256.txt`), `Cargo.toml`/`Cargo.lock`, module skeletons, `src/scene.rs` contracts | DONE (`4116d0b`) |
| Phase 1 | `rs-core` | `model`, `dpapi`, `storage`, `ipc`, `parser`, `config_builder`, `security`, `pulse`, `engine` + 24 byte-compat & fail-closed tests | DONE |
| Phase 2 | `rs-gpu` | `window`, `renderer`, `text`, `ui_quads`, `shaders/` (WGSL Dual-Kawase + liquid glass + `DxgiFromVisual` DirectComposition + DX12->Vulkan->Lite fallback) + 12 naga/unit tests | DONE |
| Phase 3 | `rs-ui-shell`, `rs-ui-tabs` | `src/ui/` all 4 screens, 47 vector flags, 5 obsidian modals, `taffy` layout, spring choreography, `RollingMetricText`, smooth Bezier sparkline, `app.rs` 175/240 Hz loop | DONE (53 tests) |
| Phase 4 | `rs-win-sys` | Tray (`Shell_NotifyIconW`), single-instance wake, native `IFileOpenDialog`/`IFileSaveDialog`, `--minimized`, release EXE (25.1 MiB) & `ASTAT-7.0.0-Native-Setup-windows-x64.exe` (49.3 MiB) | DONE (59 tests) |
| Phase 5 | 4 read-only auditors + `fix-core`/`fix-ui-gpu` | `audit-security`, `audit-visual`, `audit-perf`, `audit-stubs` + all CRITICAL/HIGH fixes (`67/67` tests PASS), final release EXE (`24.2 MiB`) & `ASTAT-7.0.0-Native-Setup-windows-x64.exe` (`49.4 MiB`) | DONE (`cbe138e`) |
| Phase 6 | `qa-code-2`, `qa-sec-2`, `qa-visual-2` + `fix-icon-anim` | Independent final audit + fixes for corrupted nav icon (atlas gen UV invalidation + 128×128 squircle), `HighPerformance` GPU (`41→200–235 FPS`), `Timeout` deadlock, missing animation springs, hidden-on-launch P0, Dual-Kawase exact sizing, single-shape shadowed text, plus 8 security/correctness items (`68/68` tests PASS, 0 warnings) | DONE |
