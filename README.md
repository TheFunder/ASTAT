# ASTAT `v7.0.0` для Windows («Prism»)

<p align="center">
  <strong>Нативный Rust-клиент (<code>wgpu</code> DX12 + DirectComposition + WGSL Liquid Glass 2.0) для Windows со встроенным ядром Citrus WebRTC v7, Zapret 2.0, службой <code>ASTATService</code> и настоящим WFP Kill Switch</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-7.0.0%20Prism-38BDF8?style=flat-square" alt="Version 7.0.0 Prism" />
  <img src="https://img.shields.io/badge/UI-Rust%20%2B%20wgpu%20DX12-F97316?style=flat-square" alt="Rust wgpu DX12" />
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-2563EB?style=flat-square" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/Android-Companion%20v7.0.0-34D399?style=flat-square" alt="Android Companion v7.0.0" />
</p>

---

> [!IMPORTANT]
> В **`v7.0.0` («Prism»)** интерфейс Windows-клиента **полностью переписан с Kotlin/Compose (JVM/Skiko) на нативный Rust** (`wgpu` DX12 + `DirectComposition` + WGSL half-res Dual-Kawase blur + `cosmic-text` + `taffy` + `winit`). Исходный код нового клиента находится в ветке [`native-rust`](https://github.com/TheFunder/ASTAT/tree/native-rust), а в ветке `liquid-v6.2` остаются исходники системных компонентов (`ASTATService`, `astat_ks.dll`, `citrus` config-builder) и резервная ветка Compose v7.0.0.
>
> Установщик **перезаписывает `v5.x`/`v6.x` поверх** (`AppId` сохранён) и **100% совместим по байтам** с профилями `ASTAT-DPAPI-V1`, бэкапами `ASTATBAK1` и ключом подписи `Ed25519`.

## Производительность нового нативного клиента (Windows x64)

- **FPS в оптическом режиме (Liquid Glass 2.0):** `200–235 FPS` (`4.4–6.2 мс` на кадр на dGPU, автоматический fallback `DX12 → Vulkan → Лёгкий`).
- **ОЗУ в покое / свёрнуто:** `~266 МБ` (после сворачивания `~234 МБ`, `0% CPU` в трее).
- **Размер установщика:** **`49.4 МБ`** (`51 788 563` байт) — вместо `~90 МБ` у JVM-версии.
- **Плавный live-resize:** без чёрных L-полос и фризов.

## Что нового в `v7.0.0` («Prism»)

- **Полный перенос UI на Rust ([`native-rust`](https://github.com/TheFunder/ASTAT/tree/native-rust)):** все 4 вкладки (`Главная`, `Серверы`, `Обход`, `Настройки`), 5 обсидиановых модалок, 47 векторных флагов, 8 3D-фигур фона с плавной сменой, 12 цветовых палитр, системный трей (`Shell_NotifyIconW`), single-instance wake, нативные диалоги (`IFileOpenDialog`/`IFileSaveDialog`).
- **Balancer-first `AUTO` и 5 целей (`AutoGoal`):** `Быстрый`, `Стабильный`, `Игры`, `Стриминг`, `Баланс` (`vkturn` изолирован от `AUTO`). В «Серверах» — `«X / Y живых · Z не отвечают · W тест…»`, прогресс-бар, фильтры `Все / Живые / Без мёртвых`, `_pinned` порядок строк, индикатор `inUse`, предупреждения об истечении/квоте.
- **True-Probe:** многопоточный замер с одновременной гонкой по 3 URL и строгой проверкой статусов `204`/`200` (анти-captive-portal) в `citrus.exe`.
- **Настоящий Windows Kill Switch (WFP):** нативная библиотека `core/astat_ks.dll` и служба `ASTATService` с постоянным sublayer GUID, безопасным флагом `Allow LAN`, автоочисткой при отключении/удалении (`ASTAT.exe --disengage-ks`) и восстановлением на старте.
- **Архитектура `ASTATService` (без UAC при каждом запуске):** обычный UI-процесс работает без `RUNASADMIN` и общается со службой по защищённому Named Pipe `\\.\pipe\ASTATService` (`PIPE_REJECT_REMOTE_CLIENTS`, fail-closed SDDL, строгий allowlist из 10 команд, Job Object `KILL_ON_CLOSE`).
- **Кроссплатформенный паритет с [ASTAT Android v7.0.0](https://github.com/TheFunder/ASTAT-Android/releases/latest):** фиксированный `mixed-port` + защищённый `Allow LAN` (CSPRNG-пароль), `fragment-opts` / `SingMux` (выключены по умолчанию), парсеры `anytls://`, `socks5://`, `http://`, `awg://` / AmneziaWG INI, свой DoH с SSRF-защитой, `ErrorHumanizer`, зашифрованные бэкапы **`ASTATBAK1`**, офлайн QR-импорт/экспорт, журнал на `2000` строк, **Pulse + STUN leak audit**, opt-in `Exit IP / Country`.
- **Безопасность и аудит:** Ed25519-подписанные манифесты обновлений, fail-closed `asset-sha256.txt`, DPAPI, `ExternalConflictGuard`, Zapret 2.0 mutex, `is_reparse_point_win32` fail-closed, защита от TOCTOU в `probe_gen` и таймаут-гонок IPC, безопасный `shutdown()` из Tokio-воркера.

## Установка

Скачайте установщик со страницы [Releases](https://github.com/TheFunder/ASTAT/releases/latest):

- **`ASTAT-7.0.0-Native-Setup-windows-x64.exe`** (`49.4 МБ`) — нативный Rust-клиент Windows 10/11 x64.
- Проверяйте целостность по `windows-SHA256SUMS.txt` и Ed25519-подписи `manifest.json` / `manifest.json.sig`.
- Для Android: [ASTAT-Android v7.0.0 «Prism»](https://github.com/TheFunder/ASTAT-Android/releases/latest).

## Сборка

### Нативный Rust-клиент (ветка `native-rust`)
```powershell
git checkout native-rust
cargo test --lib
cargo build --release
ISCC.exe /Q installer\ASTAT-native-setup.iss
```

### Системные компоненты (`ASTATService`, `astat_ks.dll`) и резервный Compose-клиент (`liquid-v6.2`)
```powershell
# Требуются: JDK 17, Gradle 9.3.1, MinGW-w64 gcc, Inno Setup 6
C:\msys64\ucrt64\bin\gcc.exe -O2 -Wall -Wextra -Werror -s -municode native\service\astat_service.c -o core\astat_service.exe -ladvapi32 -lfwpuclnt -lws2_32 -liphlpapi -lole32
gradle generateAssetSha256 test build createDistributable --no-daemon
ISCC.exe /Q installer\ASTAT-setup.iss
```
