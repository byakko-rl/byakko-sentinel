# Byakko Sentinel — Доска координации (Sync Board)

> **Единый центр управления** для всех профильных агентов (Linux, Windows, Android / Android TV).  
> **Владелец доски**: Основной мозг (`byakko-main`). Профильные мозги **не редактируют** этот файл — отчитываются в своих профильных отчётах.  
> **Обновлено**: 2026-12-29 (Релиз **`v0.6.0`** — Профили аудита + «Принять риск» + Fedora/Arch/openSUSE + Windows HVCI/TPM/Tasks/SMBv1 + Android Private DNS/Sideload/Device Admin)

---

## 1. Протокол работы для профильных мозгов

1. **Перед началом задачи** прочитай свою секцию ниже и блок «Глобальные инварианты».
2. **Работай СТРОГО в своей зоне файлов**, указанной в наряде — это гарантирует параллельную работу без конфликтов.
3. **Не выполняй `git commit` / `git push` / `git reset` / `git checkout -- .`** — итоговый коммит, бамп версии и публикацию релиза делает Основной мозг (`byakko-main`) после сквозной приёмки.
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

## 5. НАРЯД #7 — `v0.6.0` Волна 1: Параллельный апгрейд движков всех 3 ОС

> **План `v0.6.0`:**
> - **Волна 1 (сейчас, НАРЯД #7):** параллельный глубокий апгрейд проверок Linux, Windows и Android / Android TV с **0% пересечений файлов**.
> - **Волна 2 (после приёмки Волны 1):** «Принять риск» (исключения с причиной в SQLite) + Профили аудита (*Домашний*, *Публичный Wi-Fi*, *Разработчик / Сервер*).
> - **Готовые общие контракты (созданы `byakko-main`):**
>   - `src-tauri/src/engine/command_runner.rs`: добавлены read-only бинарники `Dnf`, `Pacman`, `Checkupdates`, `Zypper`, `Getenforce`, `Sestatus`, `Rpm` (плюс уже есть `FirewallCmd`, `WinSchtasks`, `WinPowerShell`, `WinReg`).
>   - `src/shared/i18n/findingLocalizer.ts`: подключены 3 изолированных файла переводов новых правил `v0.6.0`: `findingLocalizerLinuxV6.ts`, `findingLocalizerWindowsV6.ts`, `findingLocalizerAndroidV6.ts` — сам `findingLocalizer.ts` трогать НЕ нужно!

---

### Мозг Linux (`byakko-linux`) — НАРЯД #7: Поддержка Fedora / RHEL, Arch Linux и openSUSE
**Разрешённые файлы (строго без пересечений)**:
- `src-tauri/src/platform/mod.rs` *(только Linux `parse_linux_os_release` и unit-тесты для Fedora/Arch/openSUSE)*
- `src-tauri/src/platform/linux/*.rs`
- `src/shared/i18n/findingLocalizerLinuxV6.ts`
- `docs/LINUX_AUDIT_REPORT.txt`
*(НЕ трогать `command_runner.rs`, `findingLocalizer.ts`, `platform/windows/`, `platform/android/`, `en.json`/`ru.json`, `docs/SYNC_BOARD.md`, НЕ делать `git commit`!)*

**Что сделать**:
- [ ] **1. Распознавание дистрибутивов (`platform/mod.rs`)**: расширить `parse_linux_os_release()` так, чтобы `supported_for_audit = true` выставлялось для семейств **Debian/Ubuntu**, **Fedora/RHEL/Rocky/Alma/CentOS**, **Arch/Manjaro/EndeavourOS/CachyOS** и **openSUSE/SLES** (проверять и `ID`, и `ID_LIKE`). Обновить/добавить unit-тесты.
- [ ] **2. Обновления (`platform/linux/updates.rs`)**: помимо APT (`apt-check`/`apt-get -s`), добавить честную read-only поддержку:
  - **Fedora/RHEL**: `dnf check-update --quiet` (exit code `100` = есть обновления, `0` = актуально; без мутации кэша) + `dnf-automatic` статус.
  - **Arch**: `checkupdates` (если установлен, read-only без `sudo`) или `pacman -Qu` (с честным пояснением, если база не синхронизирована).
  - **openSUSE**: `zypper --non-interactive --no-refresh list-updates` (строго `--no-refresh`, read-only!).
- [ ] **3. Брандмауэр (`platform/linux/firewall.rs`)**: полноценная read-only проверка **`firewalld`** (`firewall-cmd --state`, `--get-default-zone`, `--list-services` или статус `systemctl is-active firewalld`) с сохранением VPN-предупреждений.
- [ ] **4. Безопасность системы (`platform/linux/security_config.rs`)**: добавить проверку **SELinux** (`getenforce` / `/sys/fs/selinux/enforce` + `sestatus`) наравне с AppArmor: `Enforcing` = Pass, `Permissive` = Warn/Medium, `Disabled` = Fail/High (если AppArmor не активен).
- [ ] **5. Приложения (`platform/linux/applications.rs`)**: на RPM/Arch/openSUSE не выдавать ошибку отсутствия `/etc/apt`, а корректно инвентаризировать репозитории (`/etc/yum.repos.d/*.repo` — проверять `gpgcheck=0` и `http://`, или `/etc/pacman.conf` — `SigLevel = Never`), плюс уже работающие Snap/Flatpak.
- [ ] **6. Локализация + проверки**: добавить RU-переводы всех новых `ruleId` в `src/shared/i18n/findingLocalizerLinuxV6.ts`, покрыть новые парсеры unit-тестами, прогнать `npx tsc --noEmit && npm run build`, `cargo test --lib`, `cargo clippy --all-targets -- -D warnings`, обновить `docs/LINUX_AUDIT_REPORT.txt`.

---

### Мозг Windows (`byakko-windows`) — НАРЯД #7: Планировщик задач, HVCI / Core Isolation, TPM 2.0 и SMBv1
**Разрешённые файлы (строго без пересечений)**:
- `src-tauri/src/platform/windows/*.rs`
- `src/shared/i18n/findingLocalizerWindowsV6.ts`
- `docs/WINDOWS_AUDIT.md`
*(НЕ трогать `command_runner.rs`, `findingLocalizer.ts`, `platform/linux/`, `platform/android/`, `en.json`/`ru.json`, `docs/SYNC_BOARD.md`, НЕ делать `git commit`!)*

**Что сделать**:
- [ ] **1. Планировщик задач (`platform/windows/startup.rs`)**: добавить read-only аудит пользовательских / нестандартных задач через `AllowedBinary::WinSchtasks` (`schtasks /query /fo CSV /v` или `PowerShell Get-ScheduledTask` без мутации) — фильтровать штатные `\Microsoft\Windows\*`, выявлять задачи, запускающие скрипты/бинарники из подозрительных путей (`%TEMP%`, `%APPDATA%`, `Downloads`, `Public`, `powershell -enc`), с чистым парсером и unit-тестами.
- [ ] **2. Изоляция ядра / HVCI и TPM 2.0 (`platform/windows/security_config.rs`)**:
  - Читать статус **HVCI (Memory Integrity / Core Isolation)** из реестра (`HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity` → `Enabled`) и/или `Win32_DeviceGuard` (read-only).
  - Читать статус **TPM 2.0** (read-only PowerShell `Get-Tpm` или `Win32_Tpm` / реестр; при отсутствии прав админа — честно `Inconclusive`, без ложного Fail).
- [ ] **3. Устаревший протокол SMBv1 (`platform/windows/network.rs` или `security_config.rs`)**: read-only проверка включения **SMBv1** (`HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` → `SMB1` / `Get-SmbServerConfiguration`): если явно включён (`1` / `True`) — `High / Fail` (риск WannaCry / EternalBlue), если отключён — `Pass`.
- [ ] **4. Локализация + проверки**: добавить RU-переводы всех новых `WIN_*` правил в `src/shared/i18n/findingLocalizerWindowsV6.ts`, покрыть все новые парсеры unit-тестами (на Linux `#[cfg(any(target_os = "windows", test))]` они гоняются прямо в `cargo test --lib`!), прогнать `npx tsc --noEmit && npm run build`, `cargo test --lib`, `cargo clippy --all-targets -- -D warnings`, обновить `docs/WINDOWS_AUDIT.md`.

---

### Мозг Android (`byakko-android`) — НАРЯД #7: Private DNS, Sideloaded APK и Device Admin приложения
**Разрешённые файлы (строго без пересечений)**:
- `src-tauri/gen/android/app/src/main/java/com/byakko/sentinel/AndroidAuditBridge.kt`
- `src-tauri/src/platform/android/*.rs`
- `src/shared/i18n/findingLocalizerAndroidV6.ts`
- `docs/ANDROID_AUDIT_REPORT.txt`
*(НЕ трогать `command_runner.rs`, `findingLocalizer.ts`, `platform/linux/`, `platform/windows/`, `AndroidManifest.xml`, `en.json`/`ru.json`, `docs/SYNC_BOARD.md`, НЕ делать `git commit`!)*

**Что сделать**:
- [ ] **1. Private DNS / DNS-over-TLS (`AndroidAuditBridge.kt` + `platform/android/network.rs`)**:
  - Читать `Settings.Global.getString(cr, "private_dns_mode")` (`off` / `opportunistic` / `hostname`) и `"private_dns_specifier"` (имя DoT-сервера) в `android_telemetry.json`.
  - В `network.rs`: `hostname` (строгий DoT) → `Pass` (`Informational`), `opportunistic` (Авто) → `Pass` (`Informational` с заметкой), `off` → `Warn` (`Low`, рекомендация включить Private DNS).
- [ ] **2. Детектор сторонних (sideloaded) APK (`AndroidAuditBridge.kt` + `platform/android/applications.rs`)**:
  - Через `PackageManager.getInstallSourceInfo(pkg)` (API 30+) / `getInstallerPackageName(pkg)` (API < 30) для видимых пользовательских пакетов определять `installingPackageName`: если установщик не из доверенных магазинов (`com.android.vending`, `com.huawei.appmarket`, `com.hihonor.appmarket`, `com.sec.android.app.samsungapps`, `com.xiaomi.market`, `com.heytap.market`, `com.oppo.market`, `ru.vk.store`, `com.amazon.venezia`) и не пустой системный преинсталл — фиксировать список `sideloadedPackages` (исключая сам `com.byakko.sentinel` из тревоги, но можно упомянуть в evidence).
  - В `applications.rs`: если обнаружены сторонние sideloaded-приложения — `Medium / Warn` со списком пакетов и установщиков в `technical_evidence` (на Android TV особенно ценно!).
- [ ] **3. Приложения с правами Device Admin (`AndroidAuditBridge.kt` + `platform/android/permissions.rs`)**:
  - Через `DevicePolicyManager.activeAdmins` собрать список активных администраторов устройства (разделяя системные/GMS и сторонние пакеты).
  - В `permissions.rs`: сторонние активные Device Admin → `Medium / Warn` (с перечнем пакетов), только системные или 0 → `Pass`.
- [ ] **4. Локализация + проверки**: добавить RU-переводы всех новых `AND_*` правил в `src/shared/i18n/findingLocalizerAndroidV6.ts`, покрыть новые парсеры unit-тестами, прогнать `npx tsc --noEmit && npm run build`, `:app:compileUniversalReleaseKotlin`, `cargo test --lib`, `cargo clippy --all-targets -- -D warnings`, обновить `docs/ANDROID_AUDIT_REPORT.txt`.

---

## 6. Предыдущий этап — НАРЯД #6 (ЗАВЕРШЁН в обновлённой `v0.5.4`)

### Мозг Android (`byakko-android`) — НАРЯД #6: Проверка обновлений через `latest.json` + открытие GitHub Releases
**Разрешённые файлы**:
- `src-tauri/gen/android/app/src/main/java/com/byakko/sentinel/MainActivity.kt`
- `src-tauri/gen/android/app/src/main/java/com/byakko/sentinel/AndroidAuditBridge.kt`
- `src/shared/api/sentinelApi.ts`
- `src/App.tsx`
- `src/features/settings/SettingsPage.tsx`
- `src/shared/i18n/locales/en.json`
- `src/shared/i18n/locales/ru.json`
- `docs/ANDROID_AUDIT_REPORT.txt`
*(НЕ трогать `tauri.conf.json` CSP, `AndroidManifest.xml` — НЕ добавлять `REQUEST_INSTALL_PACKAGES`, НЕ трогать `docs/SYNC_BOARD.md`, НЕ делать `git commit`!)*

**Что сделать**:
- [ ] **1. Асинхронная проверка обновлений и безопасный переход в браузер в Kotlin (`MainActivity.kt` + `AndroidAuditBridge.kt`)**:
  - В `MainActivity.kt` добавить хелпер для доставки результата из фонового потока в WebView (`evaluateJavascript` на `runOnUiThread` с корректным экранированием).
  - В `ByakkoAndroidJsBridge` добавить:
    - `@JavascriptInterface fun startUpdateCheck(currentVersion: String, callbackId: String)`: запускает фоновый `Thread` (НЕ блокировать JS/UI поток!), делает HTTPS GET на `https://github.com/byakko-rl/byakko-sentinel/releases/latest/download/latest.json` через `HttpURLConnection` (таймауты connect/read по 8 сек, поддержка 302 редиректов, строго HTTPS). Парсит `version` и `notes` из JSON, сравнивает `remoteVersion` и `currentVersion` как числовой SemVer (`major.minor.patch`, с отбрасыванием ведущего `v`). Возвращает в callback JSON:
      - `{"status":"available","version":"...","notes":"...","downloadUrl":"https://github.com/byakko-rl/byakko-sentinel/releases/tag/v..."}`
      - или `{"status":"up_to_date","version":"..."}`
      - или `{"status":"error","error":"..."}`
    - `@JavascriptInterface fun openExternalUrl(url: String): Boolean`: строго валидирует, что `url` начинается с `https://github.com/byakko-rl/byakko-sentinel/` (белый список!), открывает через `Intent(Intent.ACTION_VIEW, Uri.parse(url))` с `FLAG_ACTIVITY_NEW_TASK`, возвращает `true`/`false` (при `ActivityNotFoundException` на Android TV без браузера не падать, вернуть `false`).
- [ ] **2. Frontend API (`src/shared/api/sentinelApi.ts`)**:
  - Расширить `ByakkoAndroidBridgeApi` методами `startUpdateCheck` и `openExternalUrl`.
  - Добавить `AndroidUpdateCheckResult`, `checkForAndroidUpdate(currentVersion: string): Promise<AndroidUpdateCheckResult>` (с таймаутом 12 сек и очисткой callback) и `openAndroidExternalUrl(url: string): boolean`.
- [ ] **3. Автопроверка при старте (`src/App.tsx`)**:
  - Если включён `prefs.autoCheckUpdates`, на Android (`osFamily === "android"`) вызывать `checkForAndroidUpdate(info.version)` и при `status === "available"` выставлять `setAvailableUpdateVersion(res.version)` (как на десктопе).
- [ ] **4. Секция «Обновления» в `SettingsPage.tsx` + i18n (`en.json`, `ru.json`)**:
  - Убрать скрытие секции обновлений для `isAndroid`: показывать на Android тумблер `autoCheckUpdates`, текущую версию, источник `GitHub Releases (byakko-rl/byakko-sentinel)` и кнопку «Проверить обновления».
  - Оставить скрытым на Android только нижний блок про `rootAccessTitle` / `winRootAccessTitle` (`!isAndroid && (...)`).
  - В `handleCheckUpdates()` на Android вызывать `checkForAndroidUpdate(appVersion)` (логируя ошибки в `appendClientLog`).
  - При `status === "available"` на Android показывать версию, changelog (`notes`) и кнопку «Скачать APK (GitHub Releases)» (`settings.downloadApkOnGithub`), которая вызывает `openAndroidExternalUrl(downloadUrl)`. Если `openAndroidExternalUrl` вернул `false` (например, Android TV без браузера), показать аккуратную подсказку со ссылкой (`settings.openBrowserFallback`).
  - Добавить новые ключи в `en.json` и `ru.json` со строгим 100% паритетом.
- [ ] **5. Верификация**:
  - Прогнать `npx tsc --noEmit && npm run build`, паритет `en.json`/`ru.json`, `:app:compileUniversalReleaseKotlin`, `cargo test --lib`, `cargo clippy --all-targets -- -D warnings`.
  - Записать отчёт в `docs/ANDROID_AUDIT_REPORT.txt`.

---

## 6. Предыдущий этап — НАРЯД #5 (ЗАВЕРШЁН в `v0.5.4`)

### Мозг Android (`byakko-android`) — НАРЯД #5: Закрыть 3 OEM-ловушки на Android / Android TV
**Разрешённые файлы (строго без пересечений)**:
- `src-tauri/gen/android/app/src/main/java/com/byakko/sentinel/AndroidAuditBridge.kt`
- `src-tauri/src/platform/android/mod.rs`
- `src-tauri/src/platform/android/security_config.rs`
- `src-tauri/src/platform/android/applications.rs`
- `src-tauri/src/platform/android/startup.rs`
- `src/shared/i18n/findingLocalizer.ts` *(только кейсы `AND_*`)*
- `docs/ANDROID_AUDIT_REPORT.txt`
*(НЕ трогать `README.md`, `README.ru.md`, `en.json`/`ru.json`, `docs/SYNC_BOARD.md`, не делать `git commit`!)*

**Что сделать**:
- [ ] **1. Шифрование (`security_config.rs`)**: если `ro.crypto.state == "encrypted"`, не выдавать ложный `AND_ENCRYPTION_DISABLED` (`High / Fail`) при `DevicePolicyManager` `UNSUPPORTED`/`INACTIVE` (частый кейс на Android TV и части OEM). Указывать оба источника в `technical_evidence`.
- [ ] **2. Play Protect без GMS (`AndroidAuditBridge.kt` + `applications.rs`)**: собирать `hasGms: Boolean` (наличие пакета `com.google.android.gms`) в `android_telemetry.json`. Если `hasGms == false`, не выставлять ложный `AND_PLAY_PROTECT_DISABLED` (`High / Fail`), а честно фиксировать `Informational / Inconclusive` (устройство без Google Play Services).
- [ ] **3. Системные vs сторонние Accessibility-службы (`startup.rs`)**: в `AND_ACCESSIBILITY_SERVICES_ENABLED` отличать штатные системные пакеты (`com.android.*`, `com.google.android.*`, `com.samsung.*`, `com.miui.*`, `com.xiaomi.*`, `com.coloros.*`, `com.oplus.*`, `com.hihonor.*`, `com.huawei.*`) от сторонних. Если включены только системные службы — понижать уровень до `Informational / Pass` (с явным списком в `technical_evidence`), чтобы не пугать пользователя; если есть сторонние — оставлять `Medium / Warn` с акцентом на сторонние пакеты.
- [ ] Покрыть все 3 фикса unit-тестами, прогнать `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo check --target aarch64-linux-android --lib`, `:app:compileUniversalReleaseKotlin`, `npx tsc --noEmit && npm run build`, обновить `docs/ANDROID_AUDIT_REPORT.txt`.

---

### Мозг маркетинга (`byakko-marketing`) — НАРЯД #5: Публичная витрина GitHub (`README.md` + `README.ru.md`)
**Разрешённые файлы (строго без пересечений)**:
- `README.md`
- `README.ru.md`
- `docs/MARKETING_PLAN.md` *(локальный, в `.gitignore`)*
*(НЕ трогать `src/`, `src-tauri/`, `docs/SYNC_BOARD.md`, не делать `git commit`!)*

**Что сделать**:
- [ ] Оформить чистую, убедительную публичную витрину **`README.md`** (EN) и **`README.ru.md`** (RU) для открытого репозитория `https://github.com/byakko-rl/byakko-sentinel`:
  - В шапке: логотип Арктической Лисы (`src-tauri/icons/icon.png`, `width="120"`), переключение языка `English | Русский`, лаконичные бейджи (`GPLv3`, `Latest Release`, `Linux / Windows / Android & TV`, `Local-First`, `Read-Only`).
  - Понятное описание ценности за 10 секунд + таблица платформ и возможностей (8 read-only модулей, `pkexec` / Windows UAC, Android TV D-pad, автономные RU/EN HTML/JSON отчёты, диагностические логи).
  - Секция **Download / Скачать** со ссылками на `https://github.com/byakko-rl/byakko-sentinel/releases/latest` (`.deb`, `.exe`, `.apk`) и командой проверки `SHA-256`.
  - Сохранить блок **License & Brand Notice** (GNU GPLv3 на код + права на имя Byakko Sentinel и арт Арктической Лисы) и ссылки на `ARCHITECTURE.md`, `SECURITY.md`, `CHANGELOG.md`.
  - НЕ выдумывать фейковые адреса криптокошельков/Boosty (пока достаточно аккуратной строки про GitHub Stars / Issues).
- [ ] Обновить актуальный статус в `docs/MARKETING_PLAN.md` (актуальный релиз — `v0.5.3`, репо уже Public под GPLv3).

---

## 6. Предыдущий этап — НАРЯД #4 (ЗАВЕРШЁН в `v0.5.3`)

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
- **2026-12-29 (`byakko-main`)**: Репозиторий `byakko-rl/byakko-sentinel` открыт в **Public** под **GNU GPLv3** (`ef71042`, `docs/MARKETING_PLAN.md` в `.gitignore`, хотфикс Android 16 / realme в `main`). Выписан **НАРЯД #5** (параллельно: OEM-устойчивость Android + витрина `README.md` / `README.ru.md`).
- **2026-12-29 (`byakko-main`)**: Принят **НАРЯД #5** (`80/80` Rust unit-тестов, `0` Clippy, `tsc`/`vite build` PASS, `0 unsafe`, уточнены имена файлов артефактов в `README.md` и `README.ru.md`). Версия поднята до **`v0.5.4`** (`versionCode 5004`), запущен авто-релиз CI.
