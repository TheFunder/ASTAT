# Changelog — ASTAT (Windows)

## [3.0.3] — 2026-12-13 • Element 85 `[At]`

### Сетевое ядро, TUN и завершение сессии
- Закрыта утечка IPv6/IPv6 DNS в `TUN Mode`: добавлен `tun.inet6-address: ["fdfe:dcba:9876::1/126"]` вместе с `IP-CIDR6,::/0,REJECT,no-resolve`; убран открытый `77.88.8.8` с первой позиции `default-nameserver`/`proxy-server-nameserver`; `nameserver-policy` для `geosite:category-ru` применяется строго в режиме «Умный обход (Без РФ)», добавлен локальный резолв `*.lan`/`*.local`.
- Безопасный жизненный цикл процессов и откат: сброс `CITRUS_PID`/`ZAPRET_PID` при выходе процесса, проверка имени образа (`QueryFullProcessImageNameW`) перед `TerminateProcess` в `emergency_cleanup()`, чтение ответа в `emergency_sync_disable_tun()`, гарантированный `stop_connection()` на каждом error-path `start_connection()`, вызов `DELETE /connections` при смене сервера и auto-failover.
- Обработка `WM_QUERYENDSESSION`/`WM_ENDSESSION` для очистки прокси и TUN при выключении ПК и исправлена гонка мьютекса в `RelaunchElevated`.

### WebView2, производительность, парсеры и автообновление
- Устранена гонка `TrySuspend`/`Resume` через поколение `sleep_gen: AtomicU64`, `ProcessFailedEventHandler` перезагружает только падения рендера (не `GPU_PROCESS_EXITED`, до 3 раз за 60с), синхронизирован `--max-old-space-size=128`, исправлена потеря/утечка WebGL2-контекста в `Backdrop.tsx` (`WEBGL_lose_context`, `low-power`) и убран 60fps React-шторм `useSmoothNumber`.
- Усилена безопасность: строгий CSP в `tauri.conf.json`, лимит глубины рекурсии `[...]` в YAML (`MAX_YAML_SCALAR_DEPTH = 8`), allowlist полей для `raw_proxy_config`, переименование зарезервированных имён (`PROXY`, `DIRECT` и др.), удаление чтения локальных/UNC-путей из подписок, валидация `downloaded == content_length`, домена релиза и UAC-повышение через `ShellExecuteW("runas")` в автообновлении.

## [3.0.2] — 2026-12-13 • Element 85 `[At]`

### Обновление фирменных иконок и логотипа
- Обновлена иконка приложения (`src-tauri/icons/icon.ico`, `icon.png`, `assets/app_icon.ico`, `assets/app_icon.png`, иконка трея) на очищенную монограмму ASTAT (`#22D3EE` на монолитном фоне `#11161D`).
- Логотип в боковой панели (`Sidebar.tsx`) обновлён на прозрачную векторно-чёткую монограмму `public/astat-logo.png`.

## [3.0.1] — 2026-12-13 • Element 85 `[At]`

### Стабильность WebView2 и энергосбережение
- **Устранён краш `Error code: Out of Memory`:** удалён принудительный сброс `EmptyWorkingSet` / `SetProcessWorkingSetSize` с дочерних процессов WebView2 при переходе в сон. Экономия GPU и ОЗУ достигается безопасным `ICoreWebView2_3::TrySuspend()` + `Resume()` и остановкой WebGL2/Canvas-рендеров (`app://tray-sleep`, `html.tray-sleeping`).
- **Сон при обычном `Minimize` (`_`):** обработчик `WindowEvent::Resized` + `window.is_minimized()` переводит WebView2 и анимации в спящий режим не только в трее, но и при сворачивании в панель задач (`0% GPU` в простое).
- **Автовосстановление рендера (`ProcessFailed`):** подписка на WebView2 `ProcessFailed` выполняет тихую перезагрузку (`Reload`) при сбое процесса рендерера.

### Frosted Glass 3.0.1
- Убрана постоянная бирюзовая заливка в статусе `Connected`: сохранён выбранный пресет градиента и добавлена плавная **1.8-секундная** изумрудно-бирюзовая световая волна при подключении.
- Тёмные контрастные карточки (`rgba(15, 20, 28, 0.78)`), удалены грязные внешние тени, выровнены радиусы (`20px` / `14px`), ровная `1px` RGB-обводка через `background-clip: padding-box, border-box` и единый читаемый цвет вторичного текста `#A3B1C6`.
- Скроллбары модальных окон перенесены во внутренний `.modal-body`, тултипы шапки переведены вниз (`top: calc(100% + 8px)`), убран блок мини-игр с главной, старый логотип сайдбара заменён на бейдж `85 At`, имена `RemontyashVPN` в UI отображаются как `ASTAT Cloud`.

### ASTAT Pulse 3.0.1
- Удалён автотест с переключением туннеля: оставлены только ручные кнопки **«Замерить прямой канал (До)»** и **«Замерить активный маршрут (После)»**.
- Удалён `sberbank.ru` из матрицы проверок; для РФ проверяются `Госуслуги`, `Яндекс`, `VK`.
- 3-поточный параллельный замер Download (2.5 с) по быстрым CDN (`mirror.yandex.ru`, `speedtest.selectel.ru`, `speed.cloudflare.com`), 2-поточный Upload и 5-пробный пинг после прогрева холодного TLS-рукопожатия.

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
