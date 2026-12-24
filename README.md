# ASTAT `6.0.0` для Windows

<p align="center">
  <strong>Оптический клиент нового поколения для Windows с интерфейсом Liquid Glass (Skiko/SkSL), ядром Citrus v1.0.0-beta.4 и обходом DPI Zapret 2.0</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-6.0.0%20Liquid-38BDF8?style=flat-square" alt="Version 6.0.0" />
  <img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-34D399?style=flat-square" alt="Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/Compose%20%2B%20SkSL-Citrus%20%2B%20Zapret%202.0-2563EB?style=flat-square" alt="Compose SkSL Citrus Zapret" />
  <img src="https://img.shields.io/badge/License-MIT-64748B?style=flat-square" alt="MIT License" />
</p>

---

**ASTAT для Windows** — десктопный Relay- и Local DPI-клиент для Windows 10 (1507–22H2) и Windows 11 x64. Начиная с ветки **`6.0.0` «Liquid»**, приложение переведено на нативный рендер **Compose Multiplatform `1.13.0` + Skiko `0.156.1` / SkSL** с полным встроенным ядром **Citrus (`v1.0.0-beta.4`)** и **Zapret 2.0 (`winws2.exe`)**.

> [!IMPORTANT]
> Установщик `ASTAT-6.0.0-Setup-windows-x64.exe` сохраняет `AppId={{8D6B4A31-9C2F-4E7A-A142-F921A0E4C102}}` и каталог `{autopf}\Remontyash Relay` — он **полностью заменяет предыдущую версию `5.x`** (останавливает старую службу `ASTATHelper` и процессы, удаляет старые файлы в папке установки), **сохраняя все пользовательские конфиги в `%APPDATA%`** (с read-only импортом подписок и узлов из `%APPDATA%\RemontyashConnect\config.json` при первом запуске).

---

## Что нового в `v6.0.0` «Liquid»

### Интерфейс Liquid Glass (Skiko / SkSL)
- **Честная GPU-оптика:** широкое рифлёное стекло с дисперсией (`liquid_glass.sksl`), гладкие кристаллические переключатели и орб, живая 3D-скульптура на фоне (`backdrop.sksl`) с мягкой цветовой реакцией на состояние туннеля и 5 глубокими пресетами палитр + ручной настройкой оттенка, глубины и рифления.
- **Шрифт `Unbounded` и знак `astat^core`**, 4 полноценных раздела (`Главная`, `Серверы`, `Обход`, `Настройки`), плавный спарклайн `Catmull-Rom`, барабанная анимация цифр (`RollingMetricText`) и отсутствие ripple-эффектов.
- **Совместимость с Windows 10 и старыми драйверами:** автоматический fallback рендера **`AUTO` (`DIRECT3D → OPENGL → SOFTWARE`)**, `sun.java2d.d3d=false`, `sun.java2d.noddraw=true`, синхронный ресайз D3D12 без фризов (`direct3DSynchronousLiveResize=true`).
- **Экономия GPU:** при потере фокуса окна рендер автоматически опускается до **~20 FPS**, при сворачивании — ставится на паузу, при возврате фокуса мгновенно возвращается к полному vsync (160–180 Гц).

### Полное встроенное ядро Citrus + Zapret 2.0
- **Протоколы:** `VLESS` (`REALITY`, `XHTTP`, `Vision`, `gRPC`, `WS`), `Hysteria 2` (`obfs=gecko`, `mport`), `Trojan`, `Shadowsocks`, `TUIC v5`, `WireGuard`, `AnyTLS`, `SOCKS5`, `HTTP`.
- **Подписки и импорт:** реальная загрузка HTTPS/Base64/Clash YAML/JSON, парсинг одиночных URI, живой замер пинга (`/proxies/{name}/delay` и TCP RTT), hot-switch узлов (`PUT /proxies/PROXY`) без разрыва туннеля, живая телеметрия `/connections` и таблица активных соединений.
- **Полный офлайн-набор правил:** 5 компактных `.mrs` rule-sets (`category-ru`, `ru-ip`, `ru-blocked-domain`, `ru-blocked-ip`, `category-ads-all`) + `GeoIP.dat` и `GeoSite.dat` в комплекте.
- **Режимы:** `TUN Mode (Wintun)`, `System Proxy` (с безопасным откатом по маркеру `proxy.marker`), `Local SOCKS/HTTP`; маршрутизация `Без РФ`, `Список` (только заблокированное), `Global`, `Только РФ`.
- **Zapret 2.0 (`winws2.exe`):** автоматический поиск всех стратегий `zapret/*.bat`, переключатели `Telegram DPI` и `GameFilter`.

### Однократный запрос прав администратора (Windows 10 / 11)
- Установщик **один раз** запрашивает UAC и через локаль-независимый PowerShell 5.0/5.1 `Register-ScheduledTask` создаёт задачу Планировщика **`ASTATElevated`** (`RunLevel Highest`, без триггера).
- Ярлыки на рабочем столе и в меню «Пуск» всегда запускают `ASTAT` с правами администратора **без повторных UAC-окон** (для `Wintun TUN` и `Zapret DPI`).
- `HKLM\...\AppCompatFlags\Layers = ~ RUNASADMIN` добавлен как подстраховка на прямой запуск `ASTAT.exe`; `ASTATAutostart` (по чекбоксу) также работает с `/RL HIGHEST`.

### Безопасность
- Прямые вызовы системных утилит через абсолютные пути `%SystemRoot%\System32` (`net.exe`, `reg.exe`, `icacls.exe`, `powershell.exe`), защита `presetId` через `toRealPath()`, ограничение ACL на временный `citrus.json`, автоматическое удаление конфига при остановке и сбоях.
- SSRF-защита загрузок подписок (`Redirect.NEVER` + ручные редиректы до 5 шагов, блокировка `file://`, loopback, RFC1918, `100.64.0.0/10`, link-local/metadata, IPv6 ULA, userinfo), лимит `16 МБ`, строгая валидация правил (`DOMAIN`, `IP-CIDR`, `PROCESS-NAME`), CSPRNG-секрет контроллера (24 байта) и маскирование секретов в логах и отчётах.
- Схема конфига адаптирована под **`Citrus v1.0.0-beta.4`** (`client-fingerprint` задаётся на уровне каждого прокси; `citrus.exe -t` проходит чисто).

---

## Установка

1. Скачайте [`ASTAT-6.0.0-Setup-windows-x64.exe`](https://github.com/TheFunder/ASTAT/releases/latest) (`80.03 МиБ`) со страницы [Releases](https://github.com/TheFunder/ASTAT/releases).
2. Запустите установщик от имени администратора (один запрос UAC — и прошлые версии `5.x` будут полностью заменены, данные в `%APPDATA%` сохранятся).

---

## Сборка и тесты (Windows x64)

Требования: **JDK 17**, **Gradle 9.3.1**, **Inno Setup 6**.

```powershell
# Сборка, юнит-тесты ядра (CoreSecurityTest) и упаковка приложения
gradle build test createDistributable --no-daemon

# Сборка полного установщика (с core/ и zapret/ внутри build\compose\binaries\main\app\ASTAT\)
ISCC.exe installer\ASTAT-6.0.0.iss
```

---

## Лицензия

[MIT](LICENSE) © TheFunder
