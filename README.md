# ASTAT `v6.3.1` для Windows («Liquid · Optical»)

Десктопный VPN/Relay- и Local DPI-клиент **ASTAT `v6.3.1`** для Windows на **Kotlin**, **Compose Multiplatform `1.13.0`** и **Skiko `0.156.1` / SkSL** со встроенным нативным ядром **Citrus `v1.0.0-beta.5-webrtc`** (`citrus.exe`, `wintun.dll`, `.mrs`, `GeoIP.dat`, `GeoSite.dat`), **Zapret 2.0** (`winws2.exe`) и проверенной нативной библиотекой **`astat_win.dll`**.

## Скачать

- **Актуальный релиз (`Latest` — `v6.3.1`):** https://github.com/TheFunder/ASTAT/releases/latest
- **Страница релиза `v6.3.1`:** https://github.com/TheFunder/ASTAT/releases/tag/v6.3.1
  - `ASTAT-6.3.1-Setup-windows-x64.exe`
  - `windows-SHA256SUMS.txt`
  - `manifest.json` + `manifest.json.sig` (Ed25519)
- **Клиент для Android (`ASTAT-Android`):** https://github.com/TheFunder/ASTAT-Android/releases/latest
- **Форк ядра (`Citrus-WebRTC`):** https://github.com/TheFunder/Citrus-WebRTC

## Что нового в `v6.3.1`

- **Настоящее аппаратное скругление и чистая рамка окна (`core/astat_win.dll`):** удалён грубый 1-битный GDI `SetWindowRgn` / `CreateRoundRectRgn`; добавлены `WM_NCCALCSIZE`/`WM_NCHITTEST` subclassing, `DWMWCP_ROUND`, `DWMWA_COLOR_NONE` и мягкая DWM-тень без светлой верхней полосы (с сохранением нативной анимации сворачивания Windows).
- **Иконка приложения и новый `StartupSplash`:** возвращён фирменный значок `app_icon.png` в верхнюю часть боковой навигации; загрузочный экран пересобран как попиксельно прозрачная обсидиановая карточка со сглаженными углами, эмблемой `ASTAT`, бейджем версии и плавным индикатором прогресса.
- **Устойчивый fallback рендера и отображение пинга:** при runtime-ошибке GPU приложение переключается в `Лёгкий` режим даже при ручном выборе `Оптики` (с уведомлением и возможностью повторного включения); вместо `0 мс` до замера показывается `—`.

## Возможности `v6.3.x`

- **Плавные переходы и чистый интерфейс:** синхронная морфинг-анимация стеклянных карточек и текста при смене вкладок (`tween 280ms`, `uHomeAlpha`), плавная двухфазная смена 3D-фигур фона (`uShapeFade` / `uShapeScale` / `uShapeTwist`), удалены блок «Нагрузка 0%» и «RGB-лента внутри» (включая шейдерный код).
- **Быстрый старт и нативное окно:** мгновенный загрузочный экран **StartupSplash** на Java2D с реальными этапами загрузки (`bootStage`; тихий старт в трее при `--minimized`), режимы графики **`Авто / Оптика / Лёгкий`** (автопереключение в `Лёгкий` при ошибке/таймауте шейдеров `> 8 с` или старой/программной GPU), восстановление после трея, а также `core/astat_win.dll` (скругление углов, нативная анимация сворачивания Windows, in-process WinINET refresh).
- **Обновление подписок через VPN-туннель и автообновление:** при активном подключении запросы подписок идут через `127.0.0.1:<mixedPort>`, автообновление включено по умолчанию (интервал по умолчанию `6 ч`, уважает `profile-update-interval` `[1..24] ч`, переключатель в Настройках).
- **Унифицированная защита TLS (`rejectInsecureTls`):** узлы не скрываются молча — при включённой защите принудительно выставляется `skip-cert-verify: false` и отображается предупреждающий бейдж **`TLS !`**.
- **Ed25519-проверка обновлений:** встроен публичный ключ проверки подписи `manifest.json.sig` в релизах GitHub.
- **Защита жизненного цикла и конфликтов:** единый `lifecycleMutex` + generation token для VPN/Zapret/hot-switch/shutdown, взаимоисключение `Zapret` и всех режимов VPN (`TUN`, `Proxy`, `Local`), проверка сторонних VPN/Zapret/WinDivert (`ExternalConflictGuard`).
- **Надёжность и безопасность хранения:** fail-closed DPAPI (`state.json`), потоковое чтение stdout без pipe deadlock, объединённая запись `persistMutex`, запрет воскрешения удалённых подписок, SHA-256 хеш секрета в буфере обмена, `instance.lock` в `%ProgramData%\ASTAT\runtime` при повышенных правах, реальное управление задачей автозапуска `ASTATAutostart` (`--minimized`).
- **Стек протоколов и маршрутизация:** Hysteria 2 (`WebRTC` / `Gecko` / `Salamander`), VLESS REALITY XHTTP, Trojan, Shadowsocks, TUIC, WireGuard, TUN-режим, системный прокси, правила `.mrs` и `Zapret 2.0`.

## Сборка из исходников

```powershell
# Требуются: JDK 17, Gradle 9.3.1, MinGW-w64 gcc, Inno Setup 6
gradle generateAssetSha256 test build createDistributable --no-daemon
ISCC.exe installer\ASTAT-setup.iss
```

Готовый установщик: `dist/ASTAT-6.3.1-Setup-windows-x64.exe`.

> Исходники legacy-версии на старом стеке сохранены в ветке `main` (без удаления и перезаписи); актуальные исходники находятся в ветке `liquid-v6.2`.
