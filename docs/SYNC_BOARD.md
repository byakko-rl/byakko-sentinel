# Byakko Sentinel — Доска координации (Sync Board)

> **Единый центр управления** для всех профильных агентов (Linux, Windows, Android / Android TV).  
> **Владелец доски**: Основной мозг (`byakko-main`). Профильные мозги **не редактируют** этот файл — отчитываются в своих профильных отчётах.  
> **Обновлено**: 2026-12-29 (Релиз **`v0.5.3`** — адаптивные шрифты + `uiScale`, фикс Windows UAC, самопроверки на Обзоре Android, единые диагностические логи)

---

## 1. Протокол работы для профильных мозгов

1. **Перед началом задачи** прочитай свою секцию ниже и блок «Глобальные инварианты».
2. **Работай СТРОГО в своей зоне файлов**, указанной в наряде — это гарантирует параллельную работу без конфликтов.
3. **Не выполняй `git commit` / `git push` / `git reset` / `git checkout -- .`** — итоговый коммит, бамп версии до `v0.5.3` и публикацию релиза делает Основной мозг (`byakko-main`) после сквозной приёмки.
4. **После завершения работы** прогони проверки (`npx tsc --noEmit && npm run build`, `cargo test`, `cargo clippy --all-targets -- -D warnings`, паритет `en.json` / `ru.json`) и обнови свой профильный отчёт.

---

## 2. Реестр чатов (мозгов)

| Роль | Тег | Conversation ID | Профильный отчёт |
| :--- | :--- | :--- | :--- |
| **Основной мозг** | `byakko-main` | `75e9355f-b243-4959-9169-d89b53b119ef` | `docs/SYNC_BOARD.md` |
| **Мозг Linux** | `byakko-linux` | `e9631808-591a-426d-8200-52d2cabe5a8b` | `docs/LINUX_AUDIT_REPORT.txt` |
| **Мозг Windows** | `byakko-windows` | `8f6dcb41-7698-4bdc-83f3-c6c982323a02` | `docs/WINDOWS_AUDIT.md` |
| **Мозг Android** | `byakko-android` | `b38de724-113a-40de-8abe-a1cf5ae90bbc` | `docs/ANDROID_AUDIT_REPORT.txt` |
| **Мозг маркетинга** | `byakko-marketing` | `801f511c-4c2a-47ec-9563-6a6913c86a3f` | `docs/MARKETING_PLAN.md` *(локальный, НЕ публиковать в public GitHub)* |

---

## 3. Глобальные инварианты (НЕ НАРУШАТЬ)

- **Строго read-only аудит**: никаких автоизменений настроек ОС, установки пакетов или мутации состояния системы.
- **Local-first и приватность логов**: логи никогда не отправляются автоматически; никогда не логировать пароли, ключи подписи, токены, содержимое `/etc/shadow`; права на файл логов — `0600` на Unix.
- **Качество кода**: `0` блоков `unsafe` в Rust, `0` предупреждений Clippy (`-D warnings`), `0` ошибок TypeScript (`strict`, `noUncheckedIndexedAccess`).
- **Локализация**: дефолтный язык UI — `en`, строгий 100% паритет ключей между `en.json` и `ru.json`.

---

## 4. Готовый общий контракт диагностики (создан `byakko-main`)

Уже скомпилировано и зарегистрировано в ядре:
- **Rust**: `src-tauri/src/diagnostics/mod.rs` — `diagnostics::log_info(tag, msg)`, `diagnostics::log_warn(tag, msg)`, `diagnostics::log_error(tag, msg)`, `diagnostics::append_event(level, tag, msg)`, `diagnostics::read_diagnostics_bundle()`, `diagnostics::export_diagnostics_log(path)`, `diagnostics::clear_diagnostics_log()`.
- **IPC-команды** (`lib.rs`, `commands/mod.rs`): `append_client_log`, `get_diagnostics_log`, `export_diagnostics_log`, `clear_diagnostics_log`.
- **Frontend API** (`src/shared/api/sentinelApi.ts`): `appendClientLog`, `getDiagnosticsLog`, `pickDiagnosticsLogSavePath`, `exportDiagnosticsLog`, `clearDiagnosticsLog`.
- **Ключи i18n** (`en.json` / `ru.json`, уже добавлены, 100% паритет): `diagnostics.sectionTitle`, `diagnostics.sectionDescription`, `diagnostics.exportButton`, `diagnostics.shareButton`, `diagnostics.clearButton`, `diagnostics.exportedNotice`, `diagnostics.sharedNotice`, `diagnostics.clearedNotice`, `diagnostics.exportError`.

---

## 5. НАРЯД #4 — Подключение диагностических логов на всех 3 ОС (для релиза `v0.5.3`)

### Мозг Linux (`byakko-linux`) — НАРЯД #4: Фронтенд-перехват ошибок + блок логов в Настройках + Linux-логирование
**Разрешённые файлы (строго без пересечений)**:
- `src/App.tsx`
- `src/features/settings/SettingsPage.tsx`
- `src-tauri/src/platform/linux/*.rs` (при необходимости — логировать сбои/недоступность модулей)
- `docs/LINUX_AUDIT_REPORT.txt`
*(НЕ трогать `ReportsPage.tsx`, `command_runner.rs`, `privileged.rs`, `en.json`/`ru.json`, `gen/android/`!)*

**Что сделать**:
- [ ] **Глобальный перехват ошибок UI (`src/App.tsx`)**:
  - Подключить `window.addEventListener("error", ...)` и `window.addEventListener("unhandledrejection", ...)` с отправкой в `appendClientLog("ERROR", "ui", ...)` (включая запись текущего `window.innerWidth x window.innerHeight`, `devicePixelRatio` и `uiScale` при старте приложения!).
  - Логировать в `appendClientLog` ошибки `handleRunAudit`, `handleRunElevatedAudit`, `loadBootstrap` (с уровнем `ERROR` или `WARN` при `CANCELLED`).
- [ ] **Секция «Диагностические логи» в `SettingsPage.tsx`** (используя готовые ключи `diagnostics.*` и API из `sentinelApi.ts`):
  - Кнопка **«Выгрузить логи (.txt)»** (`diagnostics.exportButton`): на десктопе вызывает `pickDiagnosticsLogSavePath("byakko-sentinel-logs-YYYYMMDD-HHMMSS.txt")` → `exportDiagnosticsLog(path)` и показывает уведомление с путём; на Android вызывает `getDiagnosticsLog()` → `saveAndroidReportToDownloads(fileName, content, "text/plain")`.
  - На Android дополнительно показывать кнопку **«Поделиться логами»** (`diagnostics.shareButton`) через `shareAndroidReport(fileName, content, "text/plain")`.
  - Кнопка **«Очистить логи»** (`diagnostics.clearButton`) → `clearDiagnosticsLog()`.
- [ ] Прогнать `npx tsc --noEmit`, `npm run build`, `cargo test`, `clippy -D warnings` и обновить `docs/LINUX_AUDIT_REPORT.txt`.

---

### Мозг Windows (`byakko-windows`) — НАРЯД #4: Подробное логирование `command_runner`, `privileged` (UAC & pkexec) и Windows-модулей
**Разрешённые файлы (строго без пересечений)**:
- `src-tauri/src/engine/command_runner.rs`
- `src-tauri/src/engine/privileged.rs`
- `src-tauri/src/platform/windows/*.rs` (при необходимости — логировать сбои PowerShell/BitLocker/Defender)
- `docs/WINDOWS_AUDIT.md`
*(НЕ трогать `App.tsx`, `SettingsPage.tsx`, `ReportsPage.tsx`, `en.json`/`ru.json`, `gen/android/`!)*

**Что сделать**:
- [ ] **Логирование в `command_runner.rs`**:
  - В `run_readonly_command_with_timeout`: при таймауте (`timed_out`), ошибке запуска (`spawn`), или ненулевом коде выхода логировать `crate::diagnostics::log_warn("cmd", ...)` с именем бинарника (без чувствительных аргументов/содержимого файлов), кодом выхода и кратким `stderr` (до 200 символов).
  - В `run_self_windows_elevated_probe` (и `run_self_privileged_probe` на Linux): логировать старт elevated-пробы (`modules_csv`, путь probe-файла), результат (код выхода, `timed_out`, `UAC_CANCELLED` или точный `stderr`).
- [ ] **Логирование в `privileged.rs`**:
  - В `run_combined_privileged_audit`: логировать старт (`os_family`, `is_privileged`, выбранные модули), результат (успех, отмена UAC/pkexec, или ошибка парсинга/чтения JSON-файла) с тегом `"privileged"`.
- [ ] Прогнать `cargo test`, `cargo clippy --all-targets -- -D warnings` и обновить `docs/WINDOWS_AUDIT.md`.

---

### Мозг Android (`byakko-android`) — НАРЯД #4: Логирование Kotlin-моста + кнопка выгрузки/шеринга логов в «Отчётах»
**Разрешённые файлы (строго без пересечений)**:
- `src-tauri/gen/android/app/src/main/java/com/byakko/sentinel/AndroidAuditBridge.kt`
- `src-tauri/src/platform/android/mod.rs` (при необходимости — подмешивать Kotlin-лог или логировать ошибки чтения телеметрии)
- `src/features/reports/ReportsPage.tsx`
- `docs/ANDROID_AUDIT_REPORT.txt`
*(НЕ трогать `App.tsx`, `SettingsPage.tsx`, `command_runner.rs`, `privileged.rs`, `en.json`/`ru.json`!)*

**Что сделать**:
- [ ] **Логирование в `AndroidAuditBridge.kt`**:
  - Записывать ключевые ошибки и сбои (исключения при сборе SDK-телеметрии, ошибки `MediaStore.Downloads`, ошибки `FileProvider` Share, ошибки `openSystemSettings`) в локальный файл `filesDir/diagnostics.log` в том же формате `[YYYY-MM-DDTHH:MM:SSZ] [WARN|ERROR] [android-bridge] ...` (с ограничением длины сообщения и без чувствительных данных).
- [ ] **Отдельная кнопка выгрузки логов в `ReportsPage.tsx`** (используя готовые ключи `diagnostics.*` и API из `sentinelApi.ts`):
  - В шапке экрана «Отчёты и история» (аккуратная компактная панель/кнопки, не ломающая мобильную верстку Honor/Samsung и Android TV D-pad!) добавить кнопку **«Выгрузить логи (.txt)»** (`diagnostics.exportButton`) и на Android рядом **«Поделиться логами»** (`diagnostics.shareButton`), чтобы юзер мог забрать логи прямо рядом с отчётами в один клик (и показывать краткий статус сохранения/ошибки).
- [ ] Прогнать `npx tsc --noEmit && npm run build`, `cargo test`, `clippy -D warnings` и обновить `docs/ANDROID_AUDIT_REPORT.txt`.

---

## 6. Журнал синхронизации

- **2026-12-28 (`byakko-main`)**: Опубликован и полностью подписан релиз `v0.5.2` (все 3 ОС + загружены `ANDROID_KEYSTORE_*` в GitHub Secrets).
- **2026-12-29 (`byakko-main`)**: Принят **НАРЯД #3** (`29dd875` локально: `72/72` тестов, `288/288` ключей, `0` Clippy). Создан единый контракт `src-tauri/src/diagnostics/mod.rs` + 4 IPC-команды + ключи `diagnostics.*`. Выписан **НАРЯД #4** со строгим разделением файлов для всех 3 платформ.
- **2026-12-29 (`byakko-main`)**: Принят **НАРЯД #4** (все 3 мозга без конфликтов: `tsc`, `vite build`, i18n `297/297`, `cargo test` `74/74`, `clippy -D warnings`, `0 unsafe`). Версия поднята до **`v0.5.3`** (`versionCode 5003`), запущен авто-релиз CI для всех 3 ОС.
- **2026-12-29 (`byakko-main`)**: Зарегистрирован новый член команды — **Мозг маркетинга** (`byakko-marketing`, `801f511c-4c2a-47ec-9563-6a6913c86a3f`, отчёт `docs/MARKETING_PLAN.md`). План проверен и согласован (GPLv3 + защита бренда, витрина + органика, ноль телеметрии).
