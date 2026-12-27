# ASTAT `6.0.0` для Windows («Liquid»)

Полная версия десктопного клиента **ASTAT `6.0.0`** на **Compose Multiplatform `1.13.0` + Skiko `0.156.1` / SkSL** со встроенным ядром **Citrus `v1.0.0-beta.4`** (`citrus.exe`, `wintun.dll`, `.mrs`, `GeoIP.dat`, `GeoSite.dat`) и **Zapret 2.0** (`winws2.exe`).

- **Поддержка:** Windows 10 (1507–22H2) и Windows 11 x64 (`AUTO`: `DIRECT3D → OPENGL → SOFTWARE`).
- **Установка поверх `5.x`:** `installer/ASTAT-6.0.0.iss` сохраняет `AppId={{8D6B4A31-9C2F-4E7A-A142-F921A0E4C102}}` и `{autopf}\Remontyash Relay`, останавливает старые процессы и службу `ASTATHelper`, очищает `{app}` и сохраняет пользовательские данные в `%APPDATA%`.
- **Однократный UAC:** создаётся локаль-независимая задача `ASTATElevated` (`Register-ScheduledTask`, `RunLevel Highest`) + `~ RUNASADMIN` на прямой запуск `ASTAT.exe`.
- **Производительность:** `direct3DSynchronousLiveResize=true`, пауза в свёрнутом состоянии, **~20 FPS** без фокуса окна, полные 160–180 Гц в фокусе.
- **Безопасность и тесты:** `CoreSecurityTest.kt` (6/6 passed), SSRF-защита редиректов, лимит 16 МБ, строгие правила маршрутизации, ACL на `citrus.json`, маскирование секретов, `citrus.exe -t` exit `0`.

## Сборка

```powershell
# Требуются: JDK 17, Gradle 9.3.1, Inno Setup 6
gradle build test createDistributable --no-daemon

# Скопировать core\ и zapret\ в build\compose\binaries\main\app\ASTAT\
ISCC.exe installer\ASTAT-6.0.0.iss
```

Готовый установщик: `dist/ASTAT-6.0.0-Setup-windows-x64.exe` (`80.03 МиБ`, `ProductVersion=6.0.0`).
