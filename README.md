# ASTAT `v6.2.4` для Windows («Liquid · WebRTC»)

Десктопный VPN/Relay- и Local DPI-клиент **ASTAT `v6.2.4`** для Windows на **Kotlin**, **Compose Multiplatform `1.13.0`** и **Skiko `0.156.1` / SkSL** со встроенным нативным ядром **Citrus `v1.0.0-beta.5-webrtc`** (`citrus.exe`, `wintun.dll`, `.mrs`, `GeoIP.dat`, `GeoSite.dat`) и **Zapret 2.0** (`winws2.exe`).

## Скачать

- **Актуальный релиз (`Latest` — `v6.2.4`):** https://github.com/TheFunder/ASTAT/releases/latest
- **Страница релиза `v6.2.4`:** https://github.com/TheFunder/ASTAT/releases/tag/v6.2.4
  - `ASTAT-6.2.4-Setup-windows-x64.exe`
  - `windows-SHA256SUMS.txt`
- **Клиент для Android (`ASTAT-Android`):** https://github.com/TheFunder/ASTAT-Android/releases/latest
- **Форк ядра (`Citrus-WebRTC`):** https://github.com/TheFunder/Citrus-WebRTC

## Возможности `v6.2.4`

- **Защита жизненного цикла и конфликтов:** единый `lifecycleMutex` + generation token для VPN/Zapret/hot-switch/shutdown, строгое взаимоисключение `Zapret` и всех режимов VPN (`TUN`, `Proxy`, `Local`), автоматическая проверка сторонних VPN/туннелей/Zapret/WinDivert (`ExternalConflictGuard`).
- **Надёжность и безопасность хранения:** fail-closed DPAPI (`state.json` никогда не перезаписывается открытым текстом), потоковое чтение stdout без pipe deadlock, объединённая запись `persistMutex`, запрет воскрешения удалённых подписок, SHA-256 хеш секрета в буфере обмена, `instance.lock` в `%ProgramData%\ASTAT\runtime` при повышенных правах, реальное управление задачей автозапуска `ASTATAutostart` (`--minimized`) и zero-PowerShell `wininet-refresh.exe`.
- **Нативный стек `Hy2 · WebRTC` (Aetheria):** маскировка QUIC/Hysteria 2 под WebRTC (RFC 7983: STUN + DTLS 1.2 + SRTP) внутри ядра Citrus без sidecar-процессов, с fail-closed защитой от активного пробирования и поддержкой `backup-ports`.
- **Smart-Brutal:** адаптивное управление скоростью для Hysteria 2 со снижением темпа при сильных потерях (>20%) и anti-bufferbloat защитой.
- **Стек протоколов и маршрутизация:** Hysteria 2 (`WebRTC` / `Gecko` / `Salamander`), VLESS REALITY XHTTP, Trojan, Shadowsocks, TUIC, WireGuard, TUN-режим, системный прокси, правила `.mrs` и `Zapret 2.0`.
- **UI и производительность:** Liquid Glass / Frosted Glass на `Skiko` / `SkSL`, Windows 10/11 x64 (`AUTO`: `DIRECT3D → OPENGL → SOFTWARE`), `direct3DSynchronousLiveResize=true`, пауза в свёрнутом состоянии.
- **Установка и целостность:** однократный UAC через задачу `ASTATElevated` (`RunLevel Highest`, определение SID интерактивного пользователя), опрос остановки `WinDivert`, полная SHA-256 проверка `core/*`, `zapret/bin/*`, `zapret/lists/*`, `zapret/lua/*` и пресетов `zapret/*.bat`.

## Сборка из исходников

```powershell
# Требуются: JDK 17, Gradle 9.3.1, Inno Setup 6
gradle generateAssetSha256 test build createDistributable --no-daemon
ISCC.exe installer\ASTAT-setup.iss
```

Готовый установщик: `dist/ASTAT-6.2.4-Setup-windows-x64.exe`.

> Исходники legacy-версии на старом стеке сохранены в ветке `main` (без удаления и перезаписи); актуальные исходники находятся в ветке `liquid-v6.2`.
