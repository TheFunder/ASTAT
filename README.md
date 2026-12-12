# ASTAT `3.0.0` • Element 85 `[At]`

<p align="center">
  <strong>Сатинированный Frosted Glass клиент для децентрализованной маршрутизации (Citrus Core) и локального обхода DPI (Zapret 2.0) для Windows</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-3.0.0-22D3EE?style=flat-square" alt="Version 3.0.0" />
  <img src="https://img.shields.io/badge/Element-85%20At-A78BFA?style=flat-square" alt="85 At" />
  <img src="https://img.shields.io/badge/Rust-Tauri%20v2-34D399?style=flat-square" alt="Rust + Tauri v2" />
  <img src="https://img.shields.io/badge/Core-Citrus%20%2B%20Zapret%202.0-0EA5E9?style=flat-square" alt="Citrus + Zapret 2.0" />
  <img src="https://img.shields.io/badge/License-MIT-64748B?style=flat-square" alt="MIT License" />
</p>

---

**ASTAT (`85 At`)** — высокопроизводительный десктопный Relay- и Local DPI-клиент для Windows x64 на базе **Rust + Tauri v2 + React**, объединяющий сетевое ядро **Citrus (`getmikan/Citrus`)** и движок десинхронизации **Flowseal Zapret 2.0 (`winws2.exe`)**.

> [!IMPORTANT]
> Релиз `3.0.0` полностью совместим по данным и профилям с предыдущими версиями (`%APPDATA%\RemontyashConnect`, Inno `AppId`, канал релизов GitHub) — обновление устанавливается поверх без потери подписок, узлов и избранного.

---

## Ключевые возможности v3.0.0

### Дизайн-система Frosted Glass 3.0
- Палитра **Satin Graphite `#11161D`** с живым procedural WebGL2 fBm mesh-градиентом, циановым акцентом `#22D3EE` и нативным эффектом Windows 11 **Mica / Acrylic** (`window-vibrancy`).
- Плоское матовое стекло (`20px`), табличная моноширинная типографика (`tabular-nums`) для таймеров, скорости и пинга, а также опциональная ультратонкая **RGB-обводка `1px`** только на 4 главных фокусных элементах.
- **Глубокий сон в трее (`< 100 МБ` RAM в простое):** `ICoreWebView2_3::TrySuspend()`, принудительная очистка `EmptyWorkingSet` / `SetProcessWorkingSetSize(-1, -1)` дерева процессов WebView2, пауза CSS/WebGL циклов (`html.tray-sleeping`) и остановка IPC-поллинга.

### ASTAT Pulse — диагностика «До / После»
- **Шаг 1 (Эталон без туннеля):** определяет страну и провайдера, замеряет прямой Download/Upload, RTT-пинг, джиттер и потери пакетов, а также матрицу доступности ключевых ресурсов РФ и Global (`Госуслуги`, `Сбербанк`, `Яндекс`, `YouTube`, `Discord`, `GitHub`, `Telegram`).
- **Умный замер:** в режимах `System proxy` / `Local` эталонный замер идёт напрямую в обход прокси без разрыва текущей сессии; в `TUN Mode` туннель безопасно ставится на паузу и автоматически восстанавливается перед шагом 2. Эталон кешируется на 30 минут.
- **Шаг 2 (Вердикт до `10.0` баллов):** рассчитывает взвешенную оценку маршрута, показывает дельты скорости и пинга, предлагает контекстные действия (смена узла, включение `Smart Routing (Bypass RU)`, включение `Telegram DPI`) и формирует обезличенный отчёт в буфер обмена без IP/UUID/ключей.

### Onboarding & What's New
- **Чистая установка:** 3-шаговый стеклянный мастер — настройка темы/RGB, вставка подписки или URI из буфера обмена (либо кнопка **«Нет ключа — запустить локальный режим»**) и калибровка через **ASTAT Pulse**.
- **Обновление с `< 3.0.0`:** компактное окно **«Что нового в ASTAT 3.0»** с сохранением всех настроек и узлов.

### Local DPI (`Zapret 2.0`) + Telegram
- Наряду с 24 стратегиями Flowseal Zapret 2.0 и `GameFilter`, в **v3.0.0** добавлен переключатель **Telegram DPI**:
  - Автоматически разворачивается `lists/ipset-telegram.txt` с актуальными подсетями DC/медиа Telegram.
  - Пробрасываются порты TCP `80,443,5222` (MTProto + TLS) и UDP `1024-65535` (звонки WebRTC) с Lua-профилями `multisplit` + `fake` (`tls_google`, `stun`) для `winws2.exe`.

### Сетевое ядро Citrus & Безопасность
- **Протоколы:** `VLESS` (`REALITY`, `XHTTP`, `Vision`, `gRPC`, `WS`), `Hysteria 2` (`obfs=gecko`, `salamander`, `mport`), `Trojan`, `Shadowsocks`, `TUIC`, `WireGuard`, `AnyTLS`, `SOCKS5`, `HTTP`.
- **Защита от утечек:** `strict-route: true`, `respect-rules: true`, перехват IPv6 (`IP-CIDR6,::/0,REJECT,no-resolve`), локальный DNS-листенер `127.0.0.1:1053` + DoH, маскирование секретов/URI/IP в логах и гарантированная очистка Wintun/системного прокси при выходе.
- **Универсальный парсер подписок:** Mikan (включая нативные заголовки и raw-параметры `gecko`/`xhttp`), Remnawave, Marzban, 3x-ui, Sing-Box JSON, Clash YAML, Base64 и URI.

---

## Установка

1. Скачайте [`ASTAT-3.0.0-Setup-windows-x64.exe`](https://github.com/TheFunder/Remontyash-Relay/releases/latest) со страницы [Releases](https://github.com/TheFunder/Remontyash-Relay/releases).
2. Запустите установщик (все предыдущие подписки и серверы подхватятся автоматически).
3. Пройдите быстрый онбординг или запустите **ASTAT Pulse** для проверки вашего маршрута.

---

## Сборка из исходников

Требования: **Windows 10/11 (x64)**, **Rust toolchain**, **Node.js 20+**, **Python 3.10+**, **Inno Setup 6**.

```powershell
# Проверка линтов и прогон всех юнит-тестов
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Сборка фронтенда
npm ci
npm run build

# Полная упаковка зависимостей (Citrus, Zapret 2.0, Wintun, GeoIP/GeoSite) и сборка установщика
python build.py --no-zip
```

Готовый установщик создаётся в `dist/ASTAT-3.0.0-Setup-windows-x64.exe`.

---

## Лицензия

[MIT](LICENSE) © TheFunder
