# ASTAT Windows Native (`v7.0.0` «Prism»)

Нативный Windows-клиент **ASTAT** на **Rust** (`x86_64-pc-windows-msvc`, edition 2024):

- **Рендер:** `wgpu` DX12 + `DxgiFromVisual` DirectComposition + half-res `Rgba16Float` Dual-Kawase blur + WGSL Liquid Glass 2.0 (автоматический fallback `DX12 → Vulkan → Лёгкий`).
- **Текст и раскладка:** `cosmic-text` + `taffy` + `winit`.
- **UI:** 4 вкладки (`Главная`, `Серверы`, `Обход`, `Настройки`), 5 модалок, 47 векторных флагов, 8 3D-фигур, 12 палитр, плавный live-resize.
- **Производительность (RTX 4070 Laptop GPU, 1.5× DPI):** `200–235 FPS` (`4.4–6.2 мс`), `~266 МБ` ОЗУ (`~234 МБ` / `0% CPU` свёрнуто), установщик `49.4 МБ`.
- **Совместимость:** 100% байтовая совместимость с `ASTAT-DPAPI-V1`, `ASTATBAK1`, `Ed25519`-подписью манифестов и `ASTATService` Named Pipe IPC (`citrus.exe`, `astat_service.exe`, `winws2.exe`, `astat_ks.dll`).

## Сборка и тесты

```powershell
cargo test --lib
cargo build --release
ISCC.exe /Q installer\ASTAT-native-setup.iss
```

Готовый установщик: `dist/ASTAT-7.0.0-Native-Setup-windows-x64.exe`.
Основная страница проекта и релизы: [TheFunder/ASTAT](https://github.com/TheFunder/ASTAT/releases/latest).
