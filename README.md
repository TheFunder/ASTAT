# ASTAT `v6.2.0` для Windows («Liquid · WebRTC»)

Десктопный VPN/Relay- и Local DPI-клиент **ASTAT `v6.2.0`** для Windows на **Kotlin**, **Compose Multiplatform `1.13.0`** и **Skiko `0.156.1` / SkSL** со встроенным нативным ядром **Citrus `v1.0.0-beta.5-webrtc`** (`citrus.exe`, `wintun.dll`, `.mrs`, `GeoIP.dat`, `GeoSite.dat`) и **Zapret 2.0** (`winws2.exe`).

## Скачать

- **Актуальный релиз (`Latest` — `v6.2.0`):** https://github.com/TheFunder/ASTAT/releases/latest
- **Страница релиза `v6.2.0`:** https://github.com/TheFunder/ASTAT/releases/tag/v6.2.0
  - `ASTAT-6.2.0-Setup-windows-x64.exe`
  - `windows-SHA256SUMS.txt`
- **Клиент для Android (`ASTAT-Android`):** https://github.com/TheFunder/ASTAT-Android/releases/latest
- **Форк ядра (`Citrus-WebRTC`):** https://github.com/TheFunder/Citrus-WebRTC

## Возможности `v6.2.0`

- **Нативный стек `Hy2 · WebRTC` (Aetheria):** маскировка QUIC/Hysteria 2 под WebRTC (RFC 7983: STUN + DTLS 1.2 + SRTP) внутри ядра Citrus без sidecar-процессов, с fail-closed защитой от активного пробирования и поддержкой `backup-ports`.
- **Smart-Brutal:** адаптивное управление скоростью для Hysteria 2 со снижением темпа при сильных потерях (>20%) и anti-bufferbloat защитой.
- **Стек протоколов и маршрутизация:** Hysteria 2 (`WebRTC` / `Gecko` / `Salamander`), VLESS REALITY XHTTP, Trojan, Shadowsocks, TUIC, WireGuard, TUN-режим, системный прокси, правила `.mrs` и `Zapret 2.0`.
- **Обратная совместимость:** сохраняется совместимость со старыми профилями и конфигурациями (`Gecko`, `Salamander`, `VLESS XHTTP`, `relay_state.json` / `state.json`).
- **UI и производительность:** Liquid Glass / Frosted Glass на `Skiko` / `SkSL`, акцентный бейдж `Hy2 · WebRTC`, Windows 10/11 x64 (`AUTO`: `DIRECT3D → OPENGL → SOFTWARE`), `direct3DSynchronousLiveResize=true`, пауза в свёрнутом состоянии, ~20 FPS в фоне и 160–180 Гц в фокусе.
- **Установка и безопасность:** однократный UAC через задачу `ASTATElevated` (`RunLevel Highest`), SSRF-защита редиректов, лимит 16 МБ, ACL на `citrus.json`, маскирование секретов (включая `aetheria://`), `CoreSecurityTest.kt` и `WebRtcRegressionTest.kt`.

## Сборка из исходников

```powershell
# Требуются: JDK 17, Gradle 9.3.1, Inno Setup 6
gradle build test createDistributable --no-daemon

# Скопировать core\ и zapret\ в build\compose\binaries\main\app\ASTAT\
ISCC.exe installer\ASTAT-6.0.0.iss
```

Готовый установщик: `dist/ASTAT-6.2.0-Setup-windows-x64.exe`.

> Исходники legacy-версии на старом стеке сохранены в ветке `main` (без удаления и перезаписи); актуальные исходники находятся в ветке `liquid-v6.2`.
