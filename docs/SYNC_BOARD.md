# Byakko Sentinel — Доска координации (Sync Board)

> **Единый центр управления** для всех профильных агентов (Linux, Windows, Android / Android TV).  
> **Владелец доски**: Основной мозг (`byakko-main`).  
> **Обновлено**: 2026-12-28

---

## 1. Протокол работы для профильных мозгов

1. **Перед началом задачи** прочитай свою секцию ниже и блок «Глобальные инварианты».
2. **Работай в своей зоне ответственности**: платформенный код (`src-tauri/src/platform/<os>/`) и платформенные ресурсы.
3. **Общие файлы** (`src/App.tsx`, `Layout.tsx`, `DashboardPage.tsx`, `ReportsPage.tsx`, `SettingsPage.tsx`, `src/shared/i18n/*`, `src-tauri/src/commands/*`, `engine/*`, `storage/*`, `reporting/*`, `.github/workflows/*`) правь аккуратно, без регрессий для других ОС, и обязательно фиксируй такие правки в отчёте для Основного мозга.
4. **Не трогай чужой незакоммиченный код** и не выполняй деструктивные git-команды (`git reset --hard`, `git checkout -- .`).
5. **После завершения работы** прогоняй проверки (`npx tsc --noEmit && npm run build`, `cargo test`, `cargo clippy --all-targets -- -D warnings`, паритет ключей `en.json` / `ru.json`) и обновляй свой профильный отчёт.

---

## 2. Реестр чатов (мозгов)

| Роль | Тег | Conversation ID | Зона ответственности | Профильный отчёт |
| :--- | :--- | :--- | :--- | :--- |
| **Основной мозг** | `byakko-main` | `75e9355f-b243-4959-9169-d89b53b119ef` | Все платформы, общие контракты, ревью, Git и релизы | `docs/SYNC_BOARD.md` |
| **Мозг Linux** | `byakko-linux` | `e9631808-591a-426d-8200-52d2cabe5a8b` | `src-tauri/src/platform/linux/`, `.deb`, `pkexec` | `docs/LINUX_AUDIT_REPORT.txt` |
| **Мозг Windows** | `byakko-windows` | `8f6dcb41-7698-4bdc-83f3-c6c982323a02` | `src-tauri/src/platform/windows/`, NSIS `.exe`, UAC | `docs/WINDOWS_AUDIT.md` |
| **Мозг Android** | `byakko-android` | `b38de724-113a-40de-8abe-a1cf5ae90bbc` | `src-tauri/src/platform/android/`, `src-tauri/gen/android/`, Android TV | `docs/ANDROID_AUDIT_REPORT.txt` |

---

## 3. Глобальные инварианты (НЕ НАРУШАТЬ)

- **Строго read-only аудит**: никаких автоизменений настроек ОС, установки пакетов или мутации состояния системы.
- **Local-first**: никакой телеметрии наружу; автономный HTML-экспорт с XSS-экранированием и строгим CSP (`default-src 'none'; style-src 'unsafe-inline';`).
- **Качество кода**: `0` блоков `unsafe` в Rust, `0` предупреждений Clippy (`-D warnings`), `0` ошибок TypeScript (`strict`, `noUncheckedIndexedAccess`).
- **Локализация**: дефолтный язык UI — `en`, строгий 100% паритет ключей между `src/shared/i18n/locales/en.json` и `ru.json` (текущий базис: `282 / 282` ключей).
- **Безопасность секретов**: никогда не выводить, не логировать и не коммитить `updater.key`, `android-release.jks`, `keystore.properties`.
- **Целостность доказательств**: ручные отметки пользователя (`manualSelfCheck`) хранятся только в `findings.params_json` и никогда не изменяют `technical_evidence`.

---

## 4. Текущий статус репозитория и версий

- **Git `HEAD`**: синхронизируется с `v0.5.1` (`main`).
- **Актуальные артефакты**:
  - Linux: `.deb` v0.5.0 (собран локально; требует синхронизации до v0.5.1 после коммита).
  - Windows: `.exe` v0.5.0 (опубликован в GitHub Releases `v0.5.0`).
  - Android / Android TV: универсальный `.apk` v0.5.1 (`versionCode 5001`, 4 ABI, опубликован в GitHub Releases `v0.5.1`).

---

## 5. Текущие задания и директивы по платформам

### Основной мозг (`byakko-main`)
- [x] Провести ревью всех незакоммиченных изменений `v0.5.1` (проверить отсутствие регрессий на Linux/Windows и отсутствие секретов в diff).
- [x] Закоммитить и запушить стабильный базис `v0.5.1` в `origin/main` после подтверждения пользователя.
- [ ] Координировать синхронизацию релизных артефактов `v0.5.1` между Linux (`.deb`), Windows (`.exe`) и Android (`.apk`).

### Мозг Linux (`byakko-linux`)
- [x] Проверить отсутствие регрессий в Linux-части после правок `v0.5.1` в общих файлах (найдены и исправлены баг глотания ошибок в `checkForAppUpdate` и fallback `"auto"` в `write_rendered_report_file` / `export_audit_report`).
- [x] Проверить экспорт отчётов (JSON/HTML, RU/EN) на Linux через `write_rendered_report_file` (права `0600`) и работу `Deep Audit (pkexec)` (покрыто новыми unit-тестами).
- [ ] Пересобрать подписанный `.deb` под `v0.5.1` (после коммита `v0.5.1` Основным мозгом).
- [ ] *(Бэклог)* Поддержка не-Debian дистрибутивов (Fedora / Arch / openSUSE).

### Мозг Windows (`byakko-windows`)
- [x] **P1 — Учёт стороннего антивируса (`security_config.rs`)**: при `RealTimeProtectionEnabled == false` (или недоступном Defender) проверяется `root/SecurityCenter2` (`AntiVirusProduct`) и выдаётся `WIN_SEC_THIRD_PARTY_AV_ACTIVE` (`Informational / Pass`) вместо ложного `Critical / Fail`.
- [x] **P1 — Локаль-независимый BitLocker (`security_config.rs`)**: `Get-BitLockerVolume` используется как основной источник, `manage-bde` оставлен как fallback.
- [x] **P1 — Платформенные формулировки UI**: добавлены Windows-формулировки (`Deep Audit (Admin)`, UAC-описание в Settings, Windows-описания всех 8 модулей в AuditPage, нейтральный бейдж прав); `en.json` / `ru.json` = `282 / 282` *(зафиксировано в `docs/WINDOWS_AUDIT.md` для ревью `byakko-main`)*.
- [x] *(P2)* Ускорение CI через `Swatinem/rust-cache@v2` и перенос временного файла UAC из `%TEMP%` в приватную папку `%LOCALAPPDATA%\Byakko Sentinel\probes\` с проверкой `symlink_metadata`.

### Мозг Android (`byakko-android`)
- [ ] Зафиксировать результаты тестирования APK `v0.5.1` на Honor X7c (сохранение `manualSelfCheck` в отчётах HTML/JSON на RU и EN, единые подписи «Потенциальное влияние» / «Рекомендуемое действие»).
- [ ] При наличии устройства/эмулятора проверить D-pad навигацию и баннер на Android TV.
- [ ] *(CI)* После добавления GitHub Secrets (`ANDROID_KEYSTORE_*`) проверить автоматическую сборку `publish-android` в `.github/workflows/release.yml`.

---

## 6. Журнал синхронизации

- **2026-12-28 (`byakko-main`)**: Создана доска координации `docs/SYNC_BOARD.md`. Зарегистрированы и промаркированы тегами все 4 чата (`byakko-main`, `byakko-linux`, `byakko-windows`, `byakko-android`). Зафиксирован текущий статус `v0.5.0` → `v0.5.1` и приоритетные задачи по всем платформам.
- **2026-12-28 (`byakko-windows`)**: Выполнены все P1 и P2 директивы Windows-секции (сторонний АВ через `SecurityCenter2`, локаленезависимый BitLocker через `Get-BitLockerVolume`, платформенные формулировки UI/i18n `282/282`, приватная папка `%LOCALAPPDATA%\Byakko Sentinel\probes\` + `symlink_metadata` для UAC, `Swatinem/rust-cache@v2` в CI). Все проверки (`tsc`, `vite build`, `cargo test` 69+1, `clippy -D warnings`) пройдены; отчёт обновлён в `docs/WINDOWS_AUDIT.md`.
- **2026-12-28 (`byakko-main`)**: Проведено сквозное ревью после правок `byakko-linux` и `byakko-windows`. Все проверки зелёные (`tsc`, `vite build`, i18n `282/282`, `cargo test` `69/69`, `clippy -D warnings`, `0 unsafe`, секреты в `.gitignore`). Кодовая база `v0.5.1` готова к коммиту в `main`.
