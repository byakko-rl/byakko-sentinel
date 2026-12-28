# Byakko Sentinel — Доска координации (Sync Board)

> **Единый центр управления** для всех профильных агентов (Linux, Windows, Android / Android TV).  
> **Владелец доски**: Основной мозг (`byakko-main`). Профильные мозги **не редактируют** этот файл — отчитываются в своих профильных отчётах.  
> **Обновлено**: 2026-12-28 (НАРЯД #3 — Исправление замечаний по итогам живого тестирования `v0.5.2`)

---

## 1. Протокол работы для профильных мозгов

1. **Перед началом задачи** прочитай свою секцию ниже и блок «Глобальные инварианты».
2. **Работай СТРОГО в своей зоне файлов**, указанной в наряде — это гарантирует параллельную работу без конфликтов.
3. **Не выполняй `git commit` / `git push` / `git reset` / `git checkout -- .`** — итоговый коммит, бамп версии до `v0.5.3` и публикацию релиза делает Основной мозг (`byakko-main`) после сквозной приёмки.
4. **После завершения работы** прогони проверки (`npx tsc --noEmit && npm run build`, `cargo test`, `cargo clippy --all-targets -- -D warnings`, паритет `en.json` / `ru.json`) и обнови свой профильный отчёт.

---

## 2. Реестр чатов (мозгов)

| Роль | Тег | Conversation ID | Зона ответственности | Профильный отчёт |
| :--- | :--- | :--- | :--- | :--- |
| **Основной мозг** | `byakko-main` | `75e9355f-b243-4959-9169-d89b53b119ef` | Все платформы, общие контракты, ревью, Git и релизы | `docs/SYNC_BOARD.md` |
| **Мозг Linux** | `byakko-linux` | `e9631808-591a-426d-8200-52d2cabe5a8b` | Linux + сейчас: адаптивная типографика и `uiScale` | `docs/LINUX_AUDIT_REPORT.txt` |
| **Мозг Windows** | `byakko-windows` | `8f6dcb41-7698-4bdc-83f3-c6c982323a02` | Windows + сейчас: критический фикс UAC Deep Audit | `docs/WINDOWS_AUDIT.md` |
| **Мозг Android** | `byakko-android` | `b38de724-113a-40de-8abe-a1cf5ae90bbc` | Android/TV + сейчас: отражение ручных самопроверок на Обзоре | `docs/ANDROID_AUDIT_REPORT.txt` |

---

## 3. Глобальные инварианты (НЕ НАРУШАТЬ)

- **Строго read-only аудит**: никаких автоизменений настроек ОС, установки пакетов или мутации состояния системы.
- **Local-first**: никакой телеметрии наружу; автономный HTML-экспорт с XSS-экранированием и строгим CSP (`default-src 'none'; style-src 'unsafe-inline';`).
- **Качество кода**: `0` блоков `unsafe` в Rust, `0` предупреждений Clippy (`-D warnings`), `0` ошибок TypeScript (`strict`, `noUncheckedIndexedAccess`).
- **Локализация**: дефолтный язык UI — `en`, строгий 100% паритет ключей между `src/shared/i18n/locales/en.json` и `ru.json`.
- **Безопасность секретов**: никогда не выводить, не логировать и не коммитить `updater.key`, `android-release.jks`, `keystore.properties`.
- **Целостность доказательств**: ручные отметки пользователя (`manualSelfCheck`) хранятся только в `findings.params_json` и никогда не изменяют `technical_evidence`.

---

## 4. НАРЯД #3 — Исправление замечаний живых тестов `v0.5.2` (готовим `v0.5.3`)

### Полевые замечания от пользователей (`Windows 1920×1080`, `Samsung`, `Honor X7c`)
1. **Шрифты супер мелкие на мониторе `1920×1080`** и приложение не адаптирует размер текста под разрешение экрана / удобство пользователя.
2. **Windows Deep Audit (Admin / UAC)** при попытке запуска ничего не делает и окно запроса UAC не всплывает.
3. **Самостоятельные проверки на Android (`manualSelfCheck`)** попадают только в отчёт, а на экране **Обзора (Dashboard)** ничего не меняется.

---

### Мозг Linux (`byakko-linux`) — НАРЯД #3: Адаптивные шрифты и масштаб интерфейса (`UI Scale`)
**Разрешённые файлы (строго без пересечений)**:
- `src/styles/globals.css`
- `src/features/settings/SettingsPage.tsx`
- `src/App.tsx`
- `src/shared/types/index.ts`
- `src-tauri/src/models/mod.rs`
- `src-tauri/src/storage/repository.rs`
- `src/shared/i18n/locales/en.json` и `src/shared/i18n/locales/ru.json`
- `docs/LINUX_AUDIT_REPORT.txt`
*(НЕ трогать `DashboardPage.tsx`, `FindingCard.tsx`, `ElevatedAuditModal.tsx`, `command_runner.rs`, `privileged.rs`!)*

**Что сделать**:
- [ ] **Причина мелких шрифтов**: в `src/styles/globals.css` стоит `html { font-size: 13px; }`, что уменьшает весь Tailwind `rem`-масштаб на ~20% (`text-xs` = `9.75px` на 1920×1080!).
  - Поднять дефолтный базовый размер `html` до комфортного читаемого стандарта (`15px` на обычных экранах, `16px` на `min-width: 1600px` / FullHD+ и `17px` на `min-width: 2200px` / 2K-4K, с сохранением компактной мобильной раскладки на `< 640px`).
- [ ] **Настройка `uiScale` (сохраняется в SQLite без миграции схемы)**:
  - Добавить поле `ui_scale` (`uiScale` в JSON/TS) в `AppPreferences` (`models/mod.rs`, `repository.rs`, `types/index.ts`, `App.tsx`) со значениями `"compact"` (`0.9`), `"standard"` (`1.0`, дефолт), `"comfortable"` (`1.12`), `"large"` (`1.25`) + `#[serde(default)]` для обратной совместимости со старыми записями.
  - Синхронизировать `data-scale` на `<html>` в `App.tsx`, чтобы в `globals.css` множитель масштаба плавно применялся поверх адаптивного базового `font-size`.
  - Добавить удобный переключатель **Масштаб интерфейса / Interface Scale** в `SettingsPage.tsx` (в секцию Appearance / Внешний вид) с полным паритетом ключей EN/RU.
- [ ] Добавить unit-тесты в `repository.rs` для сохранения и валидации `ui_scale`, прогнать все проверки (`tsc`, `vite build`, i18n parity, `cargo test`, `clippy -D warnings`) и обновить `docs/LINUX_AUDIT_REPORT.txt`.

---

### Мозг Windows (`byakko-windows`) — НАРЯД #3: Критический фикс UAC Deep Audit
**Разрешённые файлы (строго без пересечений)**:
- `src-tauri/src/engine/command_runner.rs` *(только блок `#[cfg(target_os = "windows")]` и тесты)*
- `src-tauri/src/engine/privileged.rs` *(только блок `#[cfg(target_os = "windows")]` и тесты)*
- `src-tauri/src/main.rs`
- `src/shared/ui/ElevatedAuditModal.tsx`
- `docs/WINDOWS_AUDIT.md`
*(НЕ трогать `globals.css`, `SettingsPage.tsx`, `DashboardPage.tsx`, `en.json`/`ru.json`!)*

**Что сделать**:
- [ ] **Диагностика и фикс `run_self_windows_elevated_probe` (`command_runner.rs` + `privileged.rs` + `main.rs`)**:
  - **Баг #1 (пробел в пути `%LOCALAPPDATA%\Byakko Sentinel\probes\...`)**: в PowerShell 5.1 `Start-Process -ArgumentList @('--privileged-probe-file', $csv, $out)` **НЕ оборачивает в кавычки** аргументы с пробелами! В результате `main.rs` получает `args.len() == 5` вместо `4` и не попадает в ветку `--privileged-probe-file`.
    - Исправить: формировать корректно закавыченную строку аргументов (`'--privileged-probe-file ' + $csv + ' "' + $out + '"'` с проверкой отсутствия `"` в пути) **и/или** использовать подпапку без пробелов (`ByakkoSentinel\probes`) + в `main.rs` надёжно принимать аргументы.
  - **Баг #2 (окно UAC не всплывает)**: в `run_self_windows_elevated_probe` убрать конфликтующую комбинацию `-NonInteractive` / `-WindowStyle Hidden` на `Start-Process -Verb RunAs` (сам `byakko-sentinel.exe` уже имеет `windows_subsystem = "windows"`, поэтому консольное окно у него и так не открывается; а `Start-Process -Verb RunAs -Wait -PassThru` без `-WindowStyle Hidden` и без `-NonInteractive` корректно поднимает системный диалог UAC поверх окна приложения). Проверить, нужен ли `CREATE_NO_WINDOW` на внешнем `powershell.exe` или лучше `powershell.exe -NoProfile -WindowStyle Hidden` с `Start-Process -Verb RunAs` без `-WindowStyle Hidden`.
  - **Баг #3 (тихий сбой без ошибки)**: если `$p -eq $null` или файл результата не создан — явно писать диагностическую ошибку в `stderr` и возвращать ненулевой код выхода, чтобы пользователь видел причину, а не тишину.
- [ ] **Диагностика и фикс `ElevatedAuditModal.tsx`**:
  - Сейчас `getPrivilegedAuditPlan().catch(() => setPlan(null))` молча глотает ошибку загрузки плана, из-за чего кнопка запуска остаётся неактивной (`disabled`) без объяснения. Сохранять и отображать ошибку загрузки плана!
  - Убедиться, что при нажатии «Запустить через UAC» кнопка не остаётся в тихом состоянии и чётко отображает прогресс/ошибку/отмену UAC.
- [ ] Добавить unit-тесты на формирование/экранирование аргументов UAC с пробелами в пути (`Byakko Sentinel`), прогнать `tsc`, `vite build`, `cargo test`, `clippy -D warnings` и обновить `docs/WINDOWS_AUDIT.md`.

---

### Мозг Android (`byakko-android`) — НАРЯД #3: Отражение ручных самопроверок на экране Обзора
**Разрешённые файлы (строго без пересечений)**:
- `src/shared/ui/androidSelfCheck.ts`
- `src/shared/ui/AndroidSelfCheckPanel.tsx`
- `src/features/dashboard/DashboardPage.tsx`
- `src/shared/ui/FindingCard.tsx`
- `docs/ANDROID_AUDIT_REPORT.txt`
*(НЕ трогать `globals.css`, `SettingsPage.tsx`, `en.json`/`ru.json` — чтобы не конфликтовать с Linux-мозгом, локализованные RU/EN подписи для ручного бейджа можно держать в `androidSelfCheck.ts` по `locale === "ru"`!)*

**Что сделать**:
- [ ] **Мгновенное отражение `manualSelfCheck` на экране Обзора (`DashboardPage.tsx`) и в карточках (`FindingCard.tsx`)**:
  - Добавить хелпер в `androidSelfCheck.ts` (например, `resolveManualSelfCheck(finding, locale)`), который по `finding.params?.manualSelfCheck.optionId` возвращает выбранный вариант (`tone: "safe" | "warn" | "high"`, короткий бейдж для списка: например `✓ Вручную: OK` / `⚠ Вручную: Риск` / `✕ Вручную: Высокий риск` на RU и EN).
  - В списке находок на **Обзоре (`DashboardPage.tsx`)** и в **`FindingCard.tsx`**: если для `inconclusive`-находки пользователь выбрал вариант самопроверки, показывать цветной бейдж ручного вердикта вместо серого «Неопределённо / Inconclusive» (и обновлять индикатор прямо в момент клика без перезагрузки экрана!).
  - В **матрице модулей `2×4`** и в **верхней ленте телеметрии** на Обзоре: учитывать ручные проверки (если все `inconclusive` в модуле проверены вручную как `safe` — карточка модуля визуально показывает зелёный/проверенный статус с пометкой ручной проверки; если выбран `warn`/`high` — подсвечивать соответствующим цветом; в счётчике «Неопределённо / Inconclusive» уменьшать число непроверенных или показывать сколько проверено вручную).
  - **Инвариант**: `technical_evidence` не изменяется, исходный `finding.status` в БД не ломается, ручная проверка явно отличима от автоматической.
- [ ] Прогнать `npx tsc --noEmit && npm run build`, `cargo test`, `clippy -D warnings` и обновить `docs/ANDROID_AUDIT_REPORT.txt`.

---

## 5. Журнал синхронизации

- **2026-12-28 (`byakko-main`)**: Опубликован и полностью подписан релиз **`v0.5.2`** (Linux `.deb`, Windows `.exe`, Android universal `.apk` + `latest.json`, загружены `ANDROID_KEYSTORE_*` в GitHub Secrets).
- **2026-12-28 (`byakko-main`)**: Проведена диагностика 3 замечаний с живых тестов `v0.5.2` (мелкие шрифты на 1920×1080 из-за `html { font-size: 13px }`, неработающий UAC на Windows из-за незакавыченного пути с пробелом `Byakko Sentinel` + `-WindowStyle Hidden`/`-NonInteractive`, отсутствие отображения `manualSelfCheck` на экране Обзора Android). Выписан **НАРЯД #3** со строгим разделением файлов.
