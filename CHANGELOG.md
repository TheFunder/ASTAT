# Changelog — ASTAT (Windows)

## [3.0.0] — 2026-12-13 • Element 85 `[At]`

### Главные нововведения
- **Дизайн-система Frosted Glass 3.0:**
  - Обновлённая палитра `#11161D` Satin Graphite + циановый акцент `#22D3EE` + `window-vibrancy` (Mica / Acrylic).
  - Карточки плоского сатинированного стекла с радиусом `20px`, табличной типографикой (`tabular-nums`) и упругой физикой контролов.
  - Настраиваемая `1px` RGB-обводка (`rgb_accent_enabled`) строго для 4 главных фокусных элементов.
- **ASTAT Pulse («До / После»)** (`crates/rc-core/src/pulse.rs`, `src/components/PulseModal.tsx`):
  - Двухшаговый диагностический движок с кешированием эталона на 30 мин, автоматической паузой/восстановлением `TUN Mode`, проверкой скорости Download/Upload, Ping/Jitter/Loss и матрицы сервисов РФ/Global.
  - Взвешенная 10-балльная оценка канала, контекстные подсказки и экспорт обезличенного отчёта (без IP, UUID и ключей).
- **Onboarding и What's New:**
  - Для чистых установок (`last_seen_version == null`) — 3-шаговый стеклянный мастер с подхватом ссылки из буфера обмена и кнопкой **«Нет ключа — запустить локальный режим»**.
  - Для пользователей, обновляющихся с `< 3.0.0`, — окно **«Что нового в ASTAT 3.0»** с полным сохранением данных.
- **Telegram в Zapret 2.0 (Local DPI)** (`crates/rc-core/src/runner.rs`, `build.py`):
  - Добавлен список подсетей `lists/ipset-telegram.txt` и профили десинхронизации `winws2.exe` для TCP `80,443,5222` (TLS/HTTP + MTProto) и UDP `1024-65535` (звонки).
- **Zero-VPN брендинг и бесшовное обновление:**
  - Полный перевод видимого UI на терминологию `ASTAT`, `Relay`, `Node`, `TUN Mode`, `Local DPI`.
  - Сохранены `%APPDATA%\RemontyashConnect`, Inno `AppId`, `RemontyashConnect.exe` и автообновление из `TheFunder/Remontyash-Relay`.

## [2.1.2]
- Ребрендинг в `ASTAT` (`85 At`), глубокий сон WebView2 в трее (`TrySuspend` + `EmptyWorkingSet`), аудит утечек DNS/IPv6 и маскирование секретов в логах.
